package controller

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/s3store"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Registered packages refuse an incomplete registration identity
// (add-trivy-vulnerability-assessment task 3.6.1, design Decision 5).
// 0.5.0's readers checked only the record's version and unknown members:
// a package without a capture took its header from the record alone, so
// a record with an empty or made-up registration was validated for
// storage and replayed as a registered provider's package.

// registeredPackages are a registered package of each kind: the retained
// single-source package (written by the 0.5.0 writer and unchanged since
// the v0.5.0 tag), a collection that closed without a capture (a
// Diagnostic) and an inventory without subjects (the NoTargets
// Assessment), both published by this build's writer and validated by
// published, and the retained combined package. Each is copied into its
// own directory.
func registeredPackages(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for name, from := range map[string]string{"captured": replayFixture, "combined": combinedFixture} {
		dir := filepath.Join(t.TempDir(), "package")
		copyTree(t, from, dir)
		out[name] = dir
	}

	e := newExtEnv(t, func(*providerv1.CollectRequest) string { return `{"reports":[]}` })
	if _, dir := e.published(e.started()); dir == "" {
		t.Fatal("the uncaptured Diagnostic was not published")
	} else {
		out["uncaptured Diagnostic"] = dir
	}

	e = newExtEnv(t, func(*providerv1.CollectRequest) string { return `{"evidence":[]}` })
	for _, ns := range []string{"team-a", "team-b"} {
		if err := e.c.Delete(context.Background(), &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "web"}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, dir := e.published(e.started()); dir == "" {
		t.Fatal("the empty scope was not published")
	} else {
		out["uncaptured NoSubjects"] = dir
	}
	return out
}

// readRegistered is every reader of a registered package: storage
// validation, external replay with no evaluator, and c2p replay (which
// `konstapel replay` and the C2P plugin use). It returns the first
// refusal, and fails the test when the readers disagree.
func readRegistered(t *testing.T, dir string) error {
	t.Helper()
	_, validate := s3store.ValidatePackage(dir)
	_, replay := external.ReplayPackage(context.Background(), dir, nil)
	_, c2pReplay := c2p.ReplayPackage(dir)
	if (validate == nil) != (replay == nil) || (replay == nil) != (c2pReplay == nil) {
		t.Fatalf("the readers disagree: validation %v, replay %v, c2p replay %v", validate, replay, c2pReplay)
	}
	return validate
}

func TestRegisteredPackagesRefuseAnIncompleteRegistration(t *testing.T) {
	editRegistration := func(f func(reg, rec map[string]any)) func(t *testing.T, dir string) {
		return func(t *testing.T, dir string) {
			var rec map[string]any
			readJSON(t, filepath.Join(dir, collector.RegisteredRecordFile), &rec)
			reg, _ := rec["registration"].(map[string]any)
			f(reg, rec)
			b, err := json.MarshalIndent(rec, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			probeFile(t, dir, collector.RegisteredRecordFile, string(publication.RoleEvidenceExtract), append(b, '\n'))
		}
	}
	blank := func(members ...string) func(reg, rec map[string]any) {
		return func(reg, _ map[string]any) {
			for _, m := range members {
				switch reg[m].(type) {
				case string:
					reg[m] = ""
				default:
					reg[m] = 0
				}
			}
		}
	}
	refusals := map[string]func(reg, rec map[string]any){
		"no registration":    func(_, rec map[string]any) { delete(rec, "registration") },
		"empty registration": func(_, rec map[string]any) { rec["registration"] = map[string]any{} },
		"every member blank": blank("registration", "uid", "revision", "provider", "contractVersion", "releaseDigest", "protocol", "protocolRevision",
			"evaluatorVersion", "payloadVersion"),
		"a built-in provider's identity": func(reg, _ map[string]any) { reg["provider"] = "konstapel-kyverno" },
		"a made-up release":              func(reg, _ map[string]any) { reg["releaseDigest"] = "unknown" },
		"endpoint configuration": func(reg, _ map[string]any) {
			reg["endpoint"] = map[string]any{"namespace": "p", "service": "s", "port": 443, "serverName": "s.p.svc", "trustConfigMap": "ca", "trustKey": "ca.crt"}
		},
	}
	for _, m := range []string{"registration", "uid", "revision", "provider", "contractVersion", "releaseDigest", "protocol", "protocolRevision",
		"evaluatorVersion", "payloadVersion"} {
		refusals["no "+m] = func(reg, _ map[string]any) { delete(reg, m) }
		refusals["blank "+m] = blank(m)
	}

	for kind, base := range registeredPackages(t) {
		t.Run(kind, func(t *testing.T) {
			if err := readRegistered(t, base); err != nil {
				t.Fatalf("the package as written: %v", err)
			}
			for name, f := range refusals {
				t.Run(name, func(t *testing.T) {
					dir := filepath.Join(t.TempDir(), "package")
					copyTree(t, base, dir)
					editRegistration(f)(t, dir)
					if err := readRegistered(t, dir); !errors.Is(err, external.ErrIncompleteRegistration) {
						t.Fatalf("got %v, want %v", err, external.ErrIncompleteRegistration)
					}
				})
			}
		})
	}
}

// A capture binds the record's whole registration identity: besides its
// registration, contract and payload version (checked before), the
// record's evaluator version must be the capture's, because replay and
// the record's evaluation inputs use it. 0.5.0's readers did not compare
// it. Packages without a capture have nothing to compare it with.
func TestRegisteredPackagesBindTheCapturesEvaluatorVersion(t *testing.T) {
	for kind, base := range map[string]string{"captured": replayFixture, "combined": combinedFixture} {
		t.Run(kind, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "package")
			copyTree(t, base, dir)
			var rec map[string]any
			readJSON(t, filepath.Join(dir, collector.RegisteredRecordFile), &rec)
			rec["registration"].(map[string]any)["evaluatorVersion"] = 2
			b, err := json.MarshalIndent(rec, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			probeFile(t, dir, collector.RegisteredRecordFile, string(publication.RoleEvidenceExtract), append(b, '\n'))
			err = readRegistered(t, dir)
			if !errors.Is(err, collector.ErrUnsupportedCapture) || !strings.Contains(err.Error(), "with evaluator 2 only") {
				t.Fatalf("got %v, want the capture's evaluator refused", err)
			}
		})
	}
}
