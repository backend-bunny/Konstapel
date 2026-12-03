package controller

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/external/externaltest"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// replayFixture is a registered provider's package retained in the
// repository: the replay walkthrough in
// docs/integration/external-provider-protocol.md replays it with no source,
// and its tests replay it with an operator evaluator. Regenerate it with
// KONSTAPEL_UPDATE_REPLAY_FIXTURE=1 go test ./internal/controller -run TestExternalReplayFixture.
const replayFixture = "../../testdata/providers/replay/package"

func copyTree(t *testing.T, from, to string) {
	t.Helper()
	if err := os.RemoveAll(to); err != nil {
		t.Fatal(err)
	}
	err := filepath.WalkDir(from, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		if e.IsDir() {
			return os.MkdirAll(filepath.Join(to, rel), 0o755)
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, rel), raw, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestExternalReplayFixture(t *testing.T) {
	if os.Getenv("KONSTAPEL_UPDATE_REPLAY_FIXTURE") != "" {
		doc := extDoc(t, map[string]any{"evidence": []any{extEvidence("e-a", [2]string{extDepA, "posture"}), extEvidence("e-b", [2]string{extDepB, "posture"})}})
		e := newExtEnv(t, func(*providerv1.CollectRequest) string { return doc })
		_, dir := e.published(e.started())
		if dir == "" {
			t.Fatal("not published")
		}
		copyTree(t, dir, replayFixture)
	}
	ctx := context.Background()

	// With no evaluator: the stored evaluation, never presented as recomputed.
	got, err := c2p.ReplayPackage(replayFixture)
	if err != nil || got.Status != c2p.Unavailable || got.Recomputed != nil || got.Reason == nil || !errors.Is(got.Reason, collector.ErrReevaluationUnavailable) {
		t.Fatalf("stored replay %+v: %v", got, err)
	}

	// With a compatible operator evaluator of another release, no source.
	ca := externaltest.NewCA(t)
	desc := externaltest.Description()
	desc.Capabilities = []providerv1.Capability{providerv1.Capability_CAPABILITY_EVALUATE}
	desc.Implementation = externaltest.OtherRelease
	srv := externaltest.Serve(t, externaltest.ServerOptions{CA: ca, Description: desc, ServerNames: []string{externaltest.EvaluatorServerName},
		Handlers: &providerkit.Handlers{Evaluator: &extStager{evaluate: attest}}})
	ap := externaltest.Registration("replay", func(ap *v1alpha1.AssessmentProvider) {
		ap.Spec.Provider.ReleaseDigest = externaltest.OtherRelease
		ap.Spec.Endpoint = nil
		ap.Spec.Capabilities = []v1alpha1.AssessmentProviderCapability{v1alpha1.ProviderCapabilityEvaluate}
	})
	dialer := &external.Dialer{Credentials: external.CredentialsDir(externaltest.ClientDir(t, ca)),
		Trust:   func(context.Context, string, string) ([]byte, error) { return ca.PEM, nil },
		Address: func(external.Endpoint) string { return srv.Addr }}
	rp := &external.Replayer{Dialer: dialer, Frozen: external.Expected(ap), Timeout: 10 * time.Second}
	got, err = c2p.ReplayRegistered(ctx, replayFixture, rp)
	if err != nil || got.Status != c2p.Recomputed || got.Recomputed == nil || !collector.SameEvaluation(*got.Recomputed, got.Stored) {
		t.Fatalf("recomputed replay %+v: %v", got, err)
	}
	other := *rp
	other.Frozen.ContractVersion++
	if _, err := c2p.ReplayRegistered(ctx, replayFixture, &other); err == nil || !strings.Contains(err.Error(), "replay unavailable") {
		t.Fatalf("incompatible contract: %v", err)
	}
}

// Unsupported historical versions fail explicitly: a capture whose envelope
// or payload version is not read, whose provider or evaluator is another,
// and a package altered after publication are all refused by name, never
// replayed with other semantics.
func TestExternalReplayRefusesUnsupportedVersions(t *testing.T) {
	var rec external.Record
	readJSON(t, filepath.Join(replayFixture, collector.RegisteredRecordFile), &rec)
	raw, err := os.ReadFile(filepath.Join(replayFixture, collector.CaptureFile))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	readers := rec.Registration.CaptureReaders()
	if _, err := collector.ReadCapture(raw, readers); err != nil {
		t.Fatalf("the fixture's own capture is refused: %v", err)
	}
	set := func(k, v string) []byte {
		f := map[string]json.RawMessage{}
		for a, b := range fields {
			f[a] = b
		}
		if v == "" {
			delete(f, k)
		} else {
			f[k] = json.RawMessage(v)
		}
		out, _ := json.Marshal(f)
		return out
	}
	for name, tc := range map[string][]byte{
		"future envelope version": set("version", "4"),
		"no envelope version":     set("version", ""),
		"payload version 9":       set("payloadVersion", "9"),
		"payload version 0":       set("payloadVersion", "0"),
		"another provider":        set("provider", `"other.example/v1"`),
		"no provider":             set("provider", ""),
		"no registration":         set("registration", ""),
	} {
		if _, err := collector.ReadCapture(tc, readers); !errors.Is(err, collector.ErrUnsupportedCapture) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The same capture is not read by the built-in providers' readers.
	if _, err := collector.ReadCapture(raw, installed.Registry()); !errors.Is(err, collector.ErrUnsupportedCapture) {
		t.Errorf("built-in readers: %v", err)
	}

	// A package altered after publication does not replay.
	dir := t.TempDir()
	copyTree(t, replayFixture, dir)
	if err := os.WriteFile(filepath.Join(dir, collector.CaptureFile), set("payloadVersion", "9"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := c2p.ReplayPackage(dir); err == nil {
		t.Fatal("an altered package replayed")
	}
}
