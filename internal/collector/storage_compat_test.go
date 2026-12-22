package collector_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/s3store"
)

func envelope(t *testing.T, contract string, payloadVersion, evaluatorVersion int, payload []byte) []byte {
	t.Helper()
	b, err := json.Marshal(collector.CaptureEnvelope{Version: collector.CaptureEnvelopeVersion, Provider: contract,
		PayloadVersion: payloadVersion, EvaluatorVersion: evaluatorVersion, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A package of the vendored tree with the named baseline (task 6.1) records
// a payload 4 capture. The storage backend validates it, binding and
// namespace scope alike, and keeps its bytes.
func TestStorageValidationOfNamedVendoredPackages(t *testing.T) {
	for name, build := range map[string]func(*testing.T) (string, publication.Descriptor){
		"binding":   collector.ExportedPackage,
		"namespace": collector.NamespacePackage,
	} {
		t.Run(name, func(t *testing.T) {
			dir, d := build(t)
			path := filepath.Join(dir, collector.CaptureFile)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := collector.ReadCapture(raw, installed.Registry().Readers())
			if err != nil || doc.Header.PayloadVersion != collector.CaptureV4Version {
				t.Fatalf("capture %s: %v", doc.Header, err)
			}
			got, err := s3store.ValidatePackage(dir)
			if err != nil {
				t.Fatalf("a named vendored package does not validate: %v", err)
			}
			if got.Digest() != d.Digest() {
				t.Fatal("validation changed the descriptor")
			}
			if after, _ := os.ReadFile(path); !bytes.Equal(after, raw) {
				t.Fatal("validation rewrote the capture")
			}
		})
	}
}

// The storage backend's pre-archive validation reads a package's capture
// through the boundary, against the production registry. A legacy package
// (of the historical vendored tree) validates as before and keeps its
// bytes. A Kyverno envelope package
// validates with the same meaning, so this build can archive what a later
// writer staged. Unknown providers, payloads and evaluators are refused.
func TestStorageValidationOfCapturePackages(t *testing.T) {
	for name, build := range map[string]func(*testing.T) (string, publication.Descriptor){
		"binding":   collector.HistoricalExportedPackage,
		"namespace": collector.HistoricalNamespacePackage,
	} {
		t.Run(name, func(t *testing.T) {
			dir, d := build(t)
			path := filepath.Join(dir, "capture.json")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			got, err := s3store.ValidatePackage(dir)
			if err != nil {
				t.Fatalf("a legacy package no longer validates: %v", err)
			}
			if got.Digest() != d.Digest() {
				t.Fatal("validation changed the descriptor")
			}
			if after, _ := os.ReadFile(path); !bytes.Equal(after, raw) {
				t.Fatal("validation rewrote the capture")
			}
			write := func(b []byte) {
				t.Helper()
				if err := os.WriteFile(path, b, 0o644); err != nil {
					t.Fatal(err)
				}
				collector.Rehash(t, dir, d)
			}
			write(envelope(t, collector.LegacyProvider, 2, collector.LegacyEvaluatorVersion, raw))
			env, err := s3store.ValidatePackage(dir)
			if err != nil {
				t.Fatalf("a Kyverno envelope package does not validate: %v", err)
			}
			if env.PackageKind != d.PackageKind || !reflect.DeepEqual(env.Scope, d.Scope) || env.Evidence != d.Evidence || env.Outcomes != d.Outcomes {
				t.Fatalf("the envelope package means something else: %+v", env)
			}
			for name, tc := range map[string]struct {
				raw    []byte
				reason provider.SelectionReason
			}{
				"unknown provider":         {envelope(t, "example-scanner/v1", 1, 1, raw), provider.ReasonUnknownProvider},
				"test-only provider":       {envelope(t, "konstapel-reporttest/v1", 1, 1, []byte(`{"payloadVersion":1}`)), provider.ReasonUnknownProvider},
				"no provider":              {envelope(t, "", 2, 1, raw), ""},
				"unknown payload":          {envelope(t, collector.LegacyProvider, 5, 1, raw), provider.ReasonIncompatibleVersion},
				"payload 3 of a CaptureV2": {envelope(t, collector.LegacyProvider, 3, 1, raw), ""},
				"payload 4 of a CaptureV2": {envelope(t, collector.LegacyProvider, 4, 1, raw), ""},
				"unknown evaluator":        {envelope(t, collector.LegacyProvider, 2, 2, raw), provider.ReasonIncompatibleVersion},
				"unknown version":          {[]byte(`{"version": 4}`), ""},
				"appended to legacy":       {append(bytes.TrimSuffix(bytes.TrimSpace(raw), []byte("}")), []byte(`,"evaluatorVersion":2}`)...), ""},
				"another Kyverno form":     {envelope(t, collector.LegacyProvider, 1, 1, raw), ""},
			} {
				write(tc.raw)
				_, err := s3store.ValidatePackage(dir)
				var serr *provider.SelectionError
				switch {
				case !errors.Is(err, collector.ErrUnsupportedCapture):
					t.Errorf("%s: validated (%v)", name, err)
				case tc.reason != "" && (!errors.As(err, &serr) || serr.Reason != tc.reason):
					t.Errorf("%s: %v, want reason %s", name, err, tc.reason)
				}
			}
		})
	}
}

// A package that records its evaluation inputs (Kyverno payload 3)
// validates, binding and namespace scope alike, only when the recorded
// inputs re-evaluate to its stored evaluation. Validation never rewrites
// it.
func TestStorageValidationOfFrozenInputPackages(t *testing.T) {
	for name, namespace := range map[string]bool{"binding": false, "namespace": true} {
		t.Run(name, func(t *testing.T) {
			dir, d, p := collector.FrozenPackage(t, namespace)
			path := filepath.Join(dir, collector.CaptureFile)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			got, err := s3store.ValidatePackage(dir)
			if err != nil {
				t.Fatalf("a payload 3 package does not validate: %v", err)
			}
			if got.Digest() != d.Digest() {
				t.Fatal("validation changed the descriptor")
			}
			if after, _ := os.ReadFile(path); !bytes.Equal(after, raw) {
				t.Fatal("validation rewrote the capture")
			}
			// Another recorded limit is a valid payload 3, but not the one
			// the stored evaluation was made with.
			p.EvaluationInputs.MaxEvidenceAge = "10m0s"
			other, err := collector.EncodeCaptureV3(p, collector.LegacyEvaluatorVersion)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, other, 0o644); err != nil {
				t.Fatal(err)
			}
			collector.Rehash(t, dir, d)
			if _, err := s3store.ValidatePackage(dir); err == nil || !strings.Contains(err.Error(), "not the re-evaluation") {
				t.Fatalf("a package whose inputs do not reproduce its evaluation validated: %v", err)
			}
		})
	}
}

// Readers before writers for the scan disposition (owner decision
// 2026-12-04). It is a member of summary.json, which no reader before it
// parses: the descriptor, inventory, capture, evaluation, verification and
// replay a package is read with are unchanged by it, so a package that
// carries one keeps exactly its meaning for them, binding and namespace
// scope alike. This build's storage validation reads it, refuses a
// disposition it does not know (fail closed), and reads earlier packages
// as having none.
func TestScanDispositionReadersBeforeWriters(t *testing.T) {
	at := func(s string) *time.Time {
		v, _ := time.Parse(time.RFC3339, s)
		return &v
	}
	scan := &publication.ScanDisposition{Version: publication.ScanDispositionVersion, Disposition: publication.ScanStarted, Authorization: "Authorized",
		Reason: publication.ScanReasonResultNotRetrieved, ReservedAt: at("2026-12-04T10:00:00Z"), Deadline: at("2026-12-04T12:00:00Z"), OperationID: "scan-0123abcd"}
	for name, namespace := range map[string]bool{"binding": false, "namespace": true} {
		t.Run(name, func(t *testing.T) {
			without, with := collector.ScanPackages(t, namespace, scan)
			read := func(dir string) (publication.Descriptor, c2p.Replay) {
				t.Helper()
				d, err := publication.LoadDescriptor(dir)
				if err != nil {
					t.Fatal(err)
				}
				if err := publication.VerifyDir(dir, d); err != nil {
					t.Fatal(err)
				}
				if _, err := s3store.ValidatePackage(dir); err != nil {
					t.Fatalf("storage validation: %v", err)
				}
				r, err := c2p.ReplayPackage(dir)
				if err != nil {
					t.Fatalf("replay: %v", err)
				}
				return d, r
			}
			d0, r0 := read(without)
			d1, r1 := read(with)
			if d1.PackageKind != d0.PackageKind || d1.Evidence != d0.Evidence || d1.Outcomes != d0.Outcomes || !reflect.DeepEqual(d1.Scope, d0.Scope) ||
				!reflect.DeepEqual(d1.Revisions, d0.Revisions) || !reflect.DeepEqual(d1.Producer.Checks, d0.Producer.Checks) {
				t.Fatalf("the disposition changed the package's meaning:\n%+v\n%+v", d0, d1)
			}
			if !reflect.DeepEqual(r1, r0) {
				t.Fatalf("the disposition changed replay:\n%+v\n%+v", r0, r1)
			}
			// Only summary.json differs, apart from the OSCAL documents,
			// whose UUIDs and timestamps differ in every export.
			generated := []publication.FileRole{publication.RoleAssessmentResults, publication.RoleAssessmentPlan, publication.RoleSystemSecurityPlan}
			if len(d1.Files) != len(d0.Files) {
				t.Fatalf("files %d, was %d", len(d1.Files), len(d0.Files))
			}
			for i, f := range d1.Files {
				g := d0.Files[i]
				switch {
				case f.Path != g.Path || f.Role != g.Role:
					t.Fatalf("file %d is %s (%s), was %s (%s)", i, f.Path, f.Role, g.Path, g.Role)
				case f.Path == publication.SummaryFile && f.SHA256 == g.SHA256:
					t.Fatal("summary.json carries no disposition")
				case f.Path != publication.SummaryFile && f.SHA256 != g.SHA256 && !slices.Contains(generated, f.Role):
					t.Fatalf("%s changed", f.Path)
				}
			}
			for _, f := range []string{collector.CaptureFile, collector.EvaluationFile} {
				a, _ := os.ReadFile(filepath.Join(without, f))
				b, _ := os.ReadFile(filepath.Join(with, f))
				if !bytes.Equal(a, b) {
					t.Fatalf("%s changed", f)
				}
			}
			// This build's reader: none in the earlier package, the
			// disposition for the package's scope in the new one.
			if s, err := publication.ReadScanDisposition(without, d0); s != nil || err != nil {
				t.Fatalf("an earlier package: %+v %v", s, err)
			}
			want := scan.ForScope(d1.Scope.Kind)
			s, err := publication.ReadScanDisposition(with, d1)
			if err != nil || s == nil || !reflect.DeepEqual(*s, want) {
				t.Fatalf("read %+v %v, want %+v", s, err, want)
			}
			if namespace != (s.OperationID == "") {
				t.Fatalf("operation identity %q in a %s package", s.OperationID, d1.Scope.Kind)
			}
			// It never conceals the evidence beside it.
			var summary map[string]json.RawMessage
			raw, _ := os.ReadFile(filepath.Join(with, publication.SummaryFile))
			if err := json.Unmarshal(raw, &summary); err != nil || summary["evidence"] == nil || summary["outcomes"] == nil || summary["export"] == nil {
				t.Fatalf("summary %s", raw)
			}
			// Fail closed on a disposition this build does not know.
			for name, edit := range map[string]func(map[string]any){
				"unknown version":   func(m map[string]any) { m["version"] = "konstapel.io/scan-disposition/v2" },
				"unknown member":    func(m map[string]any) { m["message"] = "completed" },
				"unknown outcome":   func(m map[string]any) { m["disposition"] = "Succeeded" },
				"no reservation":    func(m map[string]any) { delete(m, "reservedAt") },
				"namespace op leak": func(m map[string]any) { m["operationID"] = "scan-0123abcd"; m["disposition"] = "Started" },
			} {
				if name == "namespace op leak" && !namespace {
					continue
				}
				dir := t.TempDir()
				if err := os.CopyFS(dir, os.DirFS(with)); err != nil {
					t.Fatal(err)
				}
				var m map[string]any
				if err := json.Unmarshal(raw, &m); err != nil {
					t.Fatal(err)
				}
				member := m["scan"].(map[string]any)
				edit(member)
				b, _ := json.Marshal(m)
				if err := os.WriteFile(filepath.Join(dir, publication.SummaryFile), b, 0o644); err != nil {
					t.Fatal(err)
				}
				collector.Rehash(t, dir, d1)
				if _, err := s3store.ValidatePackage(dir); err == nil || !strings.Contains(err.Error(), "scan disposition") {
					t.Errorf("%s: validated (%v)", name, err)
				}
			}
		})
	}
}
