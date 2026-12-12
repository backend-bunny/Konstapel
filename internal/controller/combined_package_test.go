package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/external/externaltest"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/s3store"
	"github.com/backend-bunny/Konstapel/internal/targeting"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// Readers of combined packages (add-narrow-scan-combined-evidence tasks
// 2.3 and 2.4, owner decision 2026-12-08). The retained fixture predates
// the writer (assessment_combined.go, tasks 3.1 and 3.2), so
// combinePackage builds one from a published single-source package as
// the writer does: each
// provider result attributed and projected within its source's partition
// of the run's inventory, evaluated, the assessments combined into
// provider record version 2, the existing evidence retained as its own
// capture and the scan recorded Completed.

// combinedFixture is the retained combined package: the replay
// walkthrough in docs/integration/external-provider-protocol.md replays
// it. It is combinePackage of replayFixture with combinedFixtureSpec;
// regenerate it with
// KONSTAPEL_UPDATE_COMBINED_FIXTURE=1 go test ./internal/controller -run TestCombinedReplayFixture.
const combinedFixture = "../../testdata/providers/replay/combined-package"

// combineSpec is a combined package of a single-source package.
type combineSpec struct {
	// scanned are the subjects whose expectations the scan source holds;
	// the existing evidence holds the rest.
	scanned []string
	// scan and existing are the provider results; existing is empty when
	// the existing evidence was not captured (uncaptured is its reason).
	scan, existing, uncaptured string
	// operationID is the scan's operation identity (binding packages).
	operationID string
	// reason is the scan disposition's reason.
	reason string
	// narrower adds the ScanScopeNarrower limitation although both sources
	// were captured (an inconsistent package).
	narrower bool
}

// combinedFixtureSpec scans team-a and collects existing evidence for
// team-b. The existing result also reports team-a's workload (an
// overlapping report), which is withheld from it: the retained existing
// capture is the projection to team-b.
var combinedFixtureSpec = combineSpec{
	scanned:     []string{extDepA},
	scan:        mustJSON(map[string]any{"evidence": []any{extEvidence("e-a", [2]string{extDepA, "posture"})}}),
	existing:    mustJSON(map[string]any{"evidence": []any{extEvidence("e-b", [2]string{extDepB, "posture"}), extEvidence("e-a-earlier", [2]string{extDepA, "posture"})}}),
	operationID: "op-0001",
	reason:      "ResultAssessedWithExistingEvidence",
}

// attested is the controller tests' evaluator (attest) answer for payload
// as the host records it.
func attested(t *testing.T, payload []byte, implementation string) external.Evaluated {
	t.Helper()
	res, err := providerkit.ParseCollectionResult(payload, nil)
	if err != nil {
		t.Fatal(err)
	}
	ev := external.Evaluated{Implementation: implementation, Observations: []external.EvaluatorObservation{}}
	for _, e := range res.GetEvidence() {
		at := e.GetObserved().AsTime().UTC()
		for _, a := range e.GetAttributions() {
			ev.Observations = append(ev.Observations, external.EvaluatorObservation{Subject: a.GetSubject(), Check: a.GetCheck(),
				State: providerv1.EvidenceState_EVIDENCE_STATE_ATTRIBUTABLE.String(), Raw: "present", Outcome: providerv1.Outcome_OUTCOME_PASS.String(), Evaluated: &at})
		}
	}
	return ev
}

// combinePackage writes into dir the combined package of the published
// single-source package base (see the file comment).
func combinePackage(t *testing.T, base, dir string, spec combineSpec) {
	t.Helper()
	copyTree(t, base, dir)
	d, err := publication.LoadDescriptor(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, collector.RegisteredRecordFile))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := external.ReadRecord(raw)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := os.ReadFile(filepath.Join(dir, collector.CaptureFile))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := collector.ReadCapture(envelope, rec.Registration.CaptureReaders())
	if err != nil {
		t.Fatal(err)
	}
	e, namespace := rec.Inventory, d.Scope.Kind == publication.ScopeNamespace
	part := func(scanned bool) external.Inventory {
		p := external.Inventory{Scope: provider.Scope{Cluster: e.Scope.Cluster}, Subjects: []external.Subject{}, Supplements: e.Supplements, CheckKinds: slices.Clone(e.CheckKinds)}
		ns := map[string]bool{}
		for _, s := range e.Subjects {
			if slices.Contains(spec.scanned, s.UID) == scanned {
				p.Subjects, ns[s.NamespaceUID] = append(p.Subjects, s), true
			}
		}
		for _, n := range e.Scope.Namespaces {
			if ns[n.UID] {
				p.Scope.Namespaces = append(p.Scope.Namespaces, n)
			}
		}
		return p
	}
	source := func(kind external.SourceKind, p external.Inventory, result, file string) (external.Source, []byte) {
		res, err := providerkit.ParseCollectionResult([]byte(result), nil)
		if err != nil {
			t.Fatal(err)
		}
		a := external.AttributeWithin(e, p, res)
		payload, err := external.ProjectWithin(e, p, []byte(result))
		if err != nil {
			t.Fatal(err)
		}
		s := external.Source{Source: kind, CaptureFile: file, Inventory: p, ResultSizeBytes: uint64(len(result)), ResultSHA256: providerkit.Digest([]byte(result)),
			Projected: !bytes.Equal(payload, []byte(result)), Evaluation: attested(t, payload, rec.Evaluation.Implementation)}
		if !namespace {
			s.Withheld, s.Diagnostics = a.Withheld, a.Diagnostics
			for i, x := range s.Diagnostics {
				if kind == external.SourceExisting && x.Reason == external.DiagnosticOutsideScanScope {
					// The existing evidence's item of a scanned expectation.
					s.Diagnostics[i] = external.Diagnostic{Reason: "InsideScanScope", Item: x.Item, Message: "withheld: it names an expectation the run's scan assesses"}
				}
			}
		}
		capture, err := collector.EncodeEnvelope(doc.Header, payload)
		if err != nil {
			t.Fatal(err)
		}
		probeFile(t, dir, file, string(publication.RoleCapture), capture)
		return s, payload
	}
	scan, sp := source(external.SourceScan, part(true), spec.scan, collector.CaptureFile)
	if !namespace {
		scan.OperationID = spec.operationID
	}
	view := rec.View
	view.Stale = slices.Clone(view.Stale)
	var existing external.Source
	var ep []byte
	if spec.existing == "" {
		existing = external.Source{Source: external.SourceExisting, Inventory: part(false), Uncaptured: &external.Uncaptured{Reason: spec.uncaptured}}
	} else {
		existing, ep = source(external.SourceExisting, part(false), spec.existing, collector.ExistingCaptureFile)
	}
	if spec.existing == "" || spec.narrower {
		msg := "the existing evidence for the expectations outside the scan was not collected"
		if namespace {
			msg = collector.RedactedInNamespace
		}
		view.Stale = append(view.Stale, targeting.StaleScope{Binding: targeting.ObjectRevision{Name: "rep", UID: "uid-rep", Generation: 1},
			Reason: v1alpha1.ReasonScanScopeNarrower, Message: msg})
	}
	c := external.CombinedRecord{Version: external.RecordVersionCombined, Registration: rec.Registration, Inventory: e, View: view, EvaluatedAt: rec.EvaluatedAt,
		Content: rec.Content, Checks: rec.Checks, Limitations: rec.Limitations, Sources: []external.Source{scan, existing}}
	parts, combined, ev, err := c.Derive([][]byte{sp, ep}, []*external.Evaluated{&c.Sources[0].Evaluation, &c.Sources[1].Evaluation})
	if err != nil {
		t.Fatal(err)
	}
	c.Sources[0].Assessed, c.Sources[1].Assessed, c.Assessed = parts[0], parts[1], combined
	out, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	probeFile(t, dir, collector.RegisteredRecordFile, string(publication.RoleEvidenceExtract), append(out, '\n'))
	// The stored evaluation stays as published when the combination
	// evaluates as the single source did.
	var stored collector.Evaluation
	readJSON(t, filepath.Join(dir, collector.EvaluationFile), &stored)
	if !collector.SameEvaluation(stored, ev) {
		b, err := json.MarshalIndent(ev, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		probeFile(t, dir, collector.EvaluationFile, string(publication.RoleEvidenceExtract), append(b, '\n'))
	}
	var summary map[string]json.RawMessage
	readJSON(t, filepath.Join(dir, publication.SummaryFile), &summary)
	reserved := rec.View.Window.Started.UTC()
	deadline := reserved.Add(2 * time.Hour)
	disp := publication.ScanDisposition{Version: publication.ScanDispositionVersion, Disposition: publication.ScanCompleted, Authorization: "Authorized",
		Reason: spec.reason, ReservedAt: &reserved, Deadline: &deadline, OperationID: spec.operationID}.ForScope(d.Scope.Kind)
	if summary["scan"], err = json.Marshal(disp); err != nil {
		t.Fatal(err)
	}
	b, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	probeFile(t, dir, publication.SummaryFile, string(publication.RoleSummary), append(b, '\n'))
}

// sameTree reports the first file that differs between two directories.
func sameTree(t *testing.T, a, b string) string {
	t.Helper()
	files := func(root string) map[string][]byte {
		out := map[string][]byte{}
		err := filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			out[rel], err = os.ReadFile(p)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	x, y := files(a), files(b)
	for name, raw := range x {
		if !bytes.Equal(raw, y[name]) {
			return name
		}
	}
	for name := range y {
		if _, ok := x[name]; !ok {
			return name
		}
	}
	return ""
}

func readCombined(dir string) error {
	if _, err := s3store.ValidatePackage(dir); err != nil {
		return err
	}
	_, err := c2p.ReplayPackage(dir)
	return err
}

// The retained combined package is exactly the combination of the
// retained single-source package. Storage validation and replay read both
// captures under the recorded registration: without an evaluator the
// stored evaluation, with an operator's evaluator a recomputation of each
// source from its recorded input alone.
func TestCombinedReplayFixture(t *testing.T) {
	fresh := filepath.Join(t.TempDir(), "package")
	combinePackage(t, replayFixture, fresh, combinedFixtureSpec)
	if os.Getenv("KONSTAPEL_UPDATE_COMBINED_FIXTURE") != "" {
		copyTree(t, fresh, combinedFixture)
	}
	if f := sameTree(t, fresh, combinedFixture); f != "" {
		t.Fatalf("the retained combined package is not the combination of the retained package (%s differs); regenerate it", f)
	}
	if _, err := s3store.ValidatePackage(combinedFixture); err != nil {
		t.Fatalf("storage validation: %v", err)
	}
	got, err := c2p.ReplayPackage(combinedFixture)
	if err != nil || got.Status != c2p.Unavailable || got.Recomputed != nil || !errors.Is(got.Reason, collector.ErrReevaluationUnavailable) {
		t.Fatalf("stored replay %+v: %v", got, err)
	}
	if got.Stored.Evidence.Expected != 2 || got.Stored.Evidence.Attributable != 2 || len(got.Sources) != 2 {
		t.Fatalf("stored replay %+v", got)
	}
	want := []external.ReplayedSource{
		{Source: external.SourceScan, CaptureFile: collector.CaptureFile, ResultSHA256: providerkit.Digest([]byte(combinedFixtureSpec.scan)), Expected: 1, Attributable: 1},
		{Source: external.SourceExisting, CaptureFile: collector.ExistingCaptureFile, ResultSHA256: providerkit.Digest([]byte(combinedFixtureSpec.existing)), Projected: true,
			Expected: 1, Attributable: 1},
	}
	if !slices.Equal(got.Sources, want) {
		t.Fatalf("sources %+v", got.Sources)
	}
	report, err := json.Marshal(got.Report())
	if err != nil || !strings.Contains(string(report), `"sources":[{"source":"Scan"`) {
		t.Fatalf("report %s: %v", report, err)
	}

	// Replay after live configuration changes: the operator's evaluator is
	// another release at a later registration revision, and the binding
	// and scan selector that produced the package are gone. Each source is
	// evaluated with its recorded partition, checks and closure only.
	ca := externaltest.NewCA(t)
	desc := externaltest.Description()
	desc.Capabilities = []providerv1.Capability{providerv1.Capability_CAPABILITY_EVALUATE}
	desc.Implementation = externaltest.OtherRelease
	st := &extStager{evaluate: attest}
	srv := externaltest.Serve(t, externaltest.ServerOptions{CA: ca, Description: desc, ServerNames: []string{externaltest.EvaluatorServerName},
		Handlers: &providerkit.Handlers{Evaluator: st}})
	ap := externaltest.Registration("replay", func(ap *v1alpha1.AssessmentProvider) {
		ap.Generation = 7
		ap.Spec.Provider.ReleaseDigest = externaltest.OtherRelease
		ap.Spec.Endpoint = nil
		ap.Spec.Capabilities = []v1alpha1.AssessmentProviderCapability{v1alpha1.ProviderCapabilityEvaluate}
	})
	rp := &external.Replayer{Dialer: &external.Dialer{Credentials: external.CredentialsDir(externaltest.ClientDir(t, ca)),
		Trust:   func(context.Context, string, string) ([]byte, error) { return ca.PEM, nil },
		Address: func(external.Endpoint) string { return srv.Addr }}, Frozen: external.Expected(ap), Timeout: 10 * time.Second}
	again, err := c2p.ReplayRegistered(context.Background(), combinedFixture, rp)
	if err != nil || again.Status != c2p.Recomputed || again.Recomputed == nil || !collector.SameEvaluation(*again.Recomputed, again.Stored) {
		t.Fatalf("recomputed replay %+v: %v", again, err)
	}
	var rec external.CombinedRecord
	readJSON(t, filepath.Join(combinedFixture, collector.RegisteredRecordFile), &rec)
	starts := st.starts
	if len(starts) != 2 {
		t.Fatalf("%d evaluations, want one per source", len(starts))
	}
	for i, s := range rec.Sources {
		in := starts[i]
		var ns []string
		for _, n := range in.GetScope().GetNamespaces() {
			ns = append(ns, n.GetUid())
		}
		var want []string
		for _, n := range s.Inventory.Scope.Namespaces {
			want = append(want, n.UID)
		}
		if !slices.Equal(ns, want) || !in.GetEvaluationTime().AsTime().Equal(rec.EvaluatedAt) || len(in.GetChecks()) != 1 || in.GetChecks()[0].GetName() != "posture" {
			t.Fatalf("the %s source was evaluated with %v at %v, not its recorded partition %v at %v", s.Source, ns, in.GetEvaluationTime().AsTime(), want, rec.EvaluatedAt)
		}
	}
	other := *rp
	other.Frozen.EvaluatorVersion++
	if _, err := c2p.ReplayRegistered(context.Background(), combinedFixture, &other); err == nil || !strings.Contains(err.Error(), "replay unavailable") {
		t.Fatalf("incompatible evaluator: %v", err)
	}
}

// A combined package whose existing evidence was not captured (Collect
// stopped) is read: the scan's expectations are assessed, the others
// missing with the stop's reason and ScanScopeNarrower.
func TestCombinedPackageWithoutExistingCapture(t *testing.T) {
	spec := combinedFixtureSpec
	spec.existing, spec.uncaptured, spec.reason = "", string(external.StopDeadline), v1alpha1.ReasonScanScopeNarrower
	dir := t.TempDir()
	combinePackage(t, replayFixture, dir, spec)
	if err := readCombined(dir); err != nil {
		t.Fatal(err)
	}
	r, err := c2p.ReplayPackage(dir)
	if err != nil || r.Stored.Evidence.Attributable != 1 || r.Stored.Evidence.Missing != 1 || r.Stored.Evidence.StaleScopes != 1 ||
		len(r.Sources) != 2 || r.Sources[1].Uncaptured != string(external.StopDeadline) || r.Sources[1].CaptureFile != "" {
		t.Fatalf("replay %+v: %v", r, err)
	}
}

// Every combined package that is inconsistent, ambiguous or incomplete is
// refused by storage validation and by replay: never read as one source,
// never repaired by choosing a source.
func TestCombinedPackageMutationsAreRefused(t *testing.T) {
	editRecord := func(f func(m map[string]any)) func(t *testing.T, dir string) {
		return func(t *testing.T, dir string) {
			var m map[string]any
			readJSON(t, filepath.Join(dir, collector.RegisteredRecordFile), &m)
			f(m)
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			probeFile(t, dir, collector.RegisteredRecordFile, string(publication.RoleEvidenceExtract), b)
		}
	}
	sources := func(m map[string]any) []any { return m["sources"].([]any) }
	source := func(m map[string]any, i int) map[string]any { return sources(m)[i].(map[string]any) }
	file := func(t *testing.T, dir, name string) []byte {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	removeFile := func(t *testing.T, dir, name string) {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
		var d map[string]any
		readJSON(t, filepath.Join(dir, publication.DescriptorFile), &d)
		d["files"] = slices.DeleteFunc(d["files"].([]any), func(f any) bool { return f.(map[string]any)["path"] == name })
		b, _ := json.MarshalIndent(d, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, publication.DescriptorFile), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, mutate := range map[string]func(t *testing.T, dir string){
		"swapped captures": func(t *testing.T, dir string) {
			scan, existing := file(t, dir, collector.CaptureFile), file(t, dir, collector.ExistingCaptureFile)
			probeFile(t, dir, collector.CaptureFile, string(publication.RoleCapture), existing)
			probeFile(t, dir, collector.ExistingCaptureFile, string(publication.RoleCapture), scan)
		},
		"swapped partitions": editRecord(func(m map[string]any) {
			a, b := source(m, 0)["inventory"], source(m, 1)["inventory"]
			source(m, 0)["inventory"], source(m, 1)["inventory"] = b, a
		}),
		"overlapping partitions": editRecord(func(m map[string]any) { source(m, 1)["inventory"] = m["inventory"] }),
		"a partition without a subject": editRecord(func(m map[string]any) {
			inv := source(m, 1)["inventory"].(map[string]any)
			inv["subjects"], inv["scope"].(map[string]any)["namespaces"] = []any{}, []any{}
		}),
		"one source":                 editRecord(func(m map[string]any) { m["sources"] = sources(m)[:1] }),
		"the second capture missing": func(t *testing.T, dir string) { removeFile(t, dir, collector.ExistingCaptureFile) },
		"the second capture not a capture": func(t *testing.T, dir string) {
			probeFile(t, dir, collector.ExistingCaptureFile, string(publication.RoleProvenance), file(t, dir, collector.ExistingCaptureFile))
		},
		"a third capture": func(t *testing.T, dir string) {
			probeFile(t, dir, "other-capture.json", string(publication.RoleCapture), file(t, dir, collector.ExistingCaptureFile))
		},
		"a stored evaluation from the scan only": func(t *testing.T, dir string) {
			var rec external.CombinedRecord
			readJSON(t, filepath.Join(dir, collector.RegisteredRecordFile), &rec)
			scanOnly := rec.Sources[0].Assessed
			scanOnly.Results = append(scanOnly.Results, external.UncapturedAssessment(rec.Sources[1].Inventory, "scan only").Results...)
			ev, err := scanOnly.Evaluation(rec.View)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := json.Marshal(ev)
			probeFile(t, dir, collector.EvaluationFile, string(publication.RoleEvidenceExtract), b)
		},
		"a combined assessment of the scan only": editRecord(func(m map[string]any) {
			a := m["assessed"].(map[string]any)
			a["results"] = slices.DeleteFunc(a["results"].([]any), func(r any) bool { return r.(map[string]any)["source"] == "Existing" })
		}),
		"a result from the wrong source": editRecord(func(m map[string]any) {
			for _, r := range m["assessed"].(map[string]any)["results"].([]any) {
				r.(map[string]any)["source"] = "Scan"
			}
		}),
		"existing evidence completing the scan (no projection)": func(t *testing.T, dir string) {
			var rec external.CombinedRecord
			readJSON(t, filepath.Join(dir, collector.RegisteredRecordFile), &rec)
			doc, err := collector.ReadCapture(file(t, dir, collector.ExistingCaptureFile), rec.Registration.CaptureReaders())
			if err != nil {
				t.Fatal(err)
			}
			capture, err := collector.EncodeEnvelope(doc.Header, []byte(combinedFixtureSpec.existing))
			if err != nil {
				t.Fatal(err)
			}
			probeFile(t, dir, collector.ExistingCaptureFile, string(publication.RoleCapture), capture)
			editRecord(func(m map[string]any) { source(m, 1)["projected"] = false })(t, dir)
		},
		"a version 1 record beside the second capture": func(t *testing.T, dir string) {
			probeFile(t, dir, collector.RegisteredRecordFile, string(publication.RoleEvidenceExtract), file(t, replayFixture, collector.RegisteredRecordFile))
			probeFile(t, dir, collector.CaptureFile, string(publication.RoleCapture), file(t, replayFixture, collector.CaptureFile))
		},
		"a record of version 3":                 editRecord(func(m map[string]any) { m["version"] = 3 }),
		"another operation":                     editRecord(func(m map[string]any) { source(m, 0)["operationID"] = "op-0002" }),
		"an operation of the existing evidence": editRecord(func(m map[string]any) { source(m, 1)["operationID"] = "op-0001" }),
		"no scan disposition": func(t *testing.T, dir string) {
			var s map[string]any
			readJSON(t, filepath.Join(dir, publication.SummaryFile), &s)
			delete(s, "scan")
			b, _ := json.Marshal(s)
			probeFile(t, dir, publication.SummaryFile, string(publication.RoleSummary), b)
		},
		"both captured but ScanScopeNarrower": func(t *testing.T, dir string) {
			spec := combinedFixtureSpec
			spec.narrower = true
			combinePackage(t, replayFixture, dir, spec)
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "package")
			copyTree(t, combinedFixture, dir)
			mutate(t, dir)
			if _, err := s3store.ValidatePackage(dir); err == nil {
				t.Error("storage validation read it")
			} else {
				t.Log("storage validation:", err)
			}
			if _, err := c2p.ReplayPackage(dir); err == nil {
				t.Error("replay read it")
			} else {
				t.Log("replay:", err)
			}
		})
	}
}

// A namespace's combined package: both partitions and both payloads name
// only the namespace, no source counts withheld items or names the scan's
// operation identity.
func TestCombinedNamespacePackage(t *testing.T) {
	const extDepA2 = "uid-dep-a2"
	doc := extDoc(t, map[string]any{"evidence": []any{extEvidence("e-a", [2]string{extDepA, "posture"}), extEvidence("e-a2", [2]string{extDepA2, "posture"})}})
	e := newExtEnv(t, func(*providerv1.CollectRequest) string { return doc })
	if err := e.c.Create(context.Background(), extDeployment("team-a", "api", extDepA2, nil)); err != nil {
		t.Fatal(err)
	}
	r, base := e.published(e.namespaceRun("team-a"))
	if base == "" || r.Spec.Scope != v1alpha1.RunScopeNamespace {
		t.Fatalf("no namespace package: %+v", r.Status.Conditions)
	}
	spec := combineSpec{scanned: []string{extDepA}, operationID: "op-0001", reason: "ResultAssessedWithExistingEvidence",
		scan:     mustJSON(map[string]any{"evidence": []any{extEvidence("e-a", [2]string{extDepA, "posture"})}}),
		existing: mustJSON(map[string]any{"evidence": []any{extEvidence("e-a2", [2]string{extDepA2, "posture"})}})}
	dir := filepath.Join(t.TempDir(), "package")
	combinePackage(t, base, dir, spec)
	if err := readCombined(dir); err != nil {
		t.Fatal(err)
	}
	var rec external.CombinedRecord
	readJSON(t, filepath.Join(dir, collector.RegisteredRecordFile), &rec)
	if rec.Sources[0].OperationID != "" || rec.View.Projection == nil || rec.Sources[1].Inventory.Subjects[0].UID != extDepA2 {
		t.Fatalf("record %+v", rec.Sources)
	}
	for name, edit := range map[string]func(m map[string]any){
		"a withheld count":       func(m map[string]any) { m["sources"].([]any)[1].(map[string]any)["withheld"] = 1 },
		"the operation identity": func(m map[string]any) { m["sources"].([]any)[0].(map[string]any)["operationID"] = "op-0001" },
		"the binding's view":     func(m map[string]any) { delete(m["view"].(map[string]any), "projection") },
	} {
		t.Run(name, func(t *testing.T) {
			bad := filepath.Join(t.TempDir(), "package")
			copyTree(t, dir, bad)
			var m map[string]any
			readJSON(t, filepath.Join(bad, collector.RegisteredRecordFile), &m)
			edit(m)
			b, _ := json.Marshal(m)
			probeFile(t, bad, collector.RegisteredRecordFile, string(publication.RoleEvidenceExtract), b)
			if _, err := s3store.ValidatePackage(bad); err == nil {
				t.Fatal("storage validation read it")
			} else {
				t.Log("storage validation:", err)
			}
		})
	}
}
