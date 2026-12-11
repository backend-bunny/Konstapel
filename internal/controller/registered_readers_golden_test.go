package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/s3store"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
)

// registeredReadersGolden pins what every reader of a registered package
// (provider record versions 1 and 2) returns for each kind of package,
// recorded on main before provider record version 3 was added
// (add-trivy-vulnerability-assessment tasks 3.6 and 3.7): the bytes of the
// retained fixtures, that every record is exactly its type's encoding,
// the storage validation verdict, and the external and c2p replays.
// Generated packages carry the real run time, so their closure is left
// out of the pinned replay; everything else is compared byte for byte.
// Regenerate only for an intended, versioned change with
// KONSTAPEL_UPDATE_GOLDEN=1.
const registeredReadersGolden = "../../testdata/providers/replay/registered-readers.golden.json"

type registeredReaderResult struct {
	RecordVersion int `json:"recordVersion"`
	// Files are the sha256 digests of a retained fixture's files.
	Files map[string]string `json:"files,omitempty"`
	// Reencodes reports that the record is byte for byte the indented
	// encoding of its type (Record or CombinedRecord), as writers write it.
	Reencodes  bool   `json:"reencodes"`
	Validation string `json:"validation"`
	// Replay is c2p.ReplayPackage's report, which `konstapel replay`
	// prints; External is external.ReplayPackage's result without an
	// evaluator.
	Replay   json.RawMessage `json:"replay"`
	External json.RawMessage `json:"external"`
}

func readRegisteredGolden(t *testing.T, dir string, retained bool) registeredReaderResult {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, collector.RegisteredRecordFile))
	if err != nil {
		t.Fatal(err)
	}
	var out registeredReaderResult
	if out.RecordVersion, err = external.RecordVersionOf(raw); err != nil {
		t.Fatal(err)
	}
	var rec any = &external.Record{}
	if out.RecordVersion == external.RecordVersionCombined {
		rec = &external.CombinedRecord{}
	}
	if err := json.Unmarshal(raw, rec); err != nil {
		t.Fatal(err)
	}
	again, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	out.Reencodes = bytes.Equal(append(again, '\n'), raw)
	if retained {
		out.Files = map[string]string{}
		err := filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(dir, p)
			sum := sha256.Sum256(b)
			out.Files[filepath.ToSlash(rel)] = hex.EncodeToString(sum[:])
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s3store.ValidatePackage(dir); err != nil {
		out.Validation = err.Error()
	}
	r, err := c2p.ReplayPackage(dir)
	if err != nil {
		out.Replay, _ = json.Marshal(map[string]string{"error": err.Error()})
	} else {
		rep := r.Report()
		if !retained {
			rep.EvaluatedAt = time.Time{}
		}
		out.Replay, _ = json.Marshal(rep)
	}
	x, err := external.ReplayPackage(context.Background(), dir, nil)
	if err != nil {
		out.External, _ = json.Marshal(map[string]string{"error": err.Error()})
	} else {
		reason := ""
		if x.Reason != nil {
			reason = x.Reason.Error()
		}
		if !retained {
			x.EvaluatedAt = time.Time{}
		}
		out.External, _ = json.Marshal(struct {
			Header      collector.CaptureHeader   `json:"header"`
			Stored      collector.Evaluation      `json:"stored"`
			Recomputed  bool                      `json:"recomputed"`
			EvaluatedAt time.Time                 `json:"evaluatedAt"`
			Reason      string                    `json:"reason"`
			Sources     []external.ReplayedSource `json:"sources,omitempty"`
		}{x.Header, x.Stored, x.Recomputed != nil, x.EvaluatedAt, reason, x.Sources})
	}
	return out
}

func TestRegisteredReadersAreUnchanged(t *testing.T) {
	got := map[string]registeredReaderResult{}
	for kind, dir := range registeredPackages(t) {
		got[kind] = readRegisteredGolden(t, dir, kind == "captured" || kind == "combined")
	}

	// Namespace packages: a captured projection and a collection that
	// closed without a capture.
	doc := func(req *providerv1.CollectRequest) string {
		var ev []any
		for _, s := range req.GetInventory().GetSubjects() {
			ev = append(ev, extEvidence("e-"+s.GetUid(), [2]string{s.GetUid(), "posture"}))
		}
		if len(ev) == 1 {
			ev = append(ev, extEvidence("e-other", [2]string{extDepB, "posture"}))
		}
		return extDoc(t, map[string]any{"evidence": ev})
	}
	e := newExtEnv(t, doc)
	if _, dir := e.published(e.namespaceRun("team-a")); dir == "" {
		t.Fatal("the namespace package was not published")
	} else {
		got["namespace"] = readRegisteredGolden(t, dir, false)
	}
	doc = func(req *providerv1.CollectRequest) string {
		if len(req.GetInventory().GetSubjects()) == 1 {
			return `{"reports":[]}`
		}
		var ev []any
		for _, s := range req.GetInventory().GetSubjects() {
			ev = append(ev, extEvidence("e-"+s.GetUid(), [2]string{s.GetUid(), "posture"}))
		}
		return extDoc(t, map[string]any{"evidence": ev})
	}
	e = newExtEnv(t, doc)
	if _, dir := e.published(e.namespaceRun("team-a")); dir == "" {
		t.Fatal("the uncaptured namespace package was not published")
	} else {
		got["namespace uncaptured Diagnostic"] = readRegisteredGolden(t, dir, false)
	}

	b, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	if os.Getenv("KONSTAPEL_UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(registeredReadersGolden, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(registeredReadersGolden)
	if err != nil {
		t.Fatalf("%v (regenerate with KONSTAPEL_UPDATE_GOLDEN=1)", err)
	}
	if !bytes.Equal(want, b) {
		t.Fatalf("the registered readers' results changed\n--- golden\n%s\n--- got\n%s", want, b)
	}
}
