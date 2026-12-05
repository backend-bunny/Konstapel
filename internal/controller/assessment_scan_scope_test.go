package controller

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/publication"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// A retrieved scan result counts only within the scan's authorized scope
// (add-narrow-scan-combined-evidence task 2.1, owner interim contract of
// 2026-12-04): the run's frozen inventory stays the denominator, evidence
// the provider reports outside the scope is withheld with a diagnostic
// and never packaged, evaluated or attributed to the scan, and the
// expectations outside it stay missing under ScanScopeNarrower.

// scanResultOf makes the scanner's operations succeed with doc as their
// result, whatever their input.
func (e *scanEnv) scanResultOf(doc string) {
	e.sc.setProgress(func(s *extScanner, op *providerv1.Operation, call string) error {
		switch {
		case call == "get" && !opTerminal(op):
			s.stage(op, []byte(doc))
		case call == "cancel" && !opTerminal(op):
			op.State = providerv1.OperationState_OPERATION_STATE_CANCELED
		}
		return nil
	})
}

// packageDir is the directory of a completed run's published package,
// which the storage backend validated.
func (e *scanEnv) packageDir(r *v1alpha1.AssessmentRun) string {
	e.t.Helper()
	e.packagedScan(r)
	rc, _, err := e.pub.Open(context.Background(), e.ref(r))
	if err != nil {
		e.t.Fatal(err)
	}
	defer rc.Close()
	archive, err := io.ReadAll(rc)
	if err != nil {
		e.t.Fatal(err)
	}
	return unpackFake(e.t, archive)
}

// bothNamespaces is a scan result with evidence for the workload of
// team-a and for the workload of team-b, and a limitation about team-b's
// workload. (An item about both is withheld whole too: see the external
// package's scan scope tests.)
func bothNamespaces(t *testing.T) string {
	return extDoc(t, map[string]any{
		"evidence": []any{
			extEvidence("scanned-team-a", [2]string{extDepA, "posture"}),
			extEvidence("scanned-team-b", [2]string{extDepB, "posture"}),
		},
		"limitations": []any{map[string]string{"subject": extDepB, "message": "about team-b"}},
	})
}

func TestNarrowScanCountsOnlyItsAuthorizedScope(t *testing.T) {
	e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) {
		s.Targets.NamespaceSelector = &v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"scan": "yes"}}
	}))
	e.setNamespace("team-a", func(n *corev1.Namespace) { n.Labels["scan"] = "yes" })
	e.scanResultOf(bothNamespaces(t))
	var evaluated strings.Builder
	evaluate := e.st.evaluate
	e.st.evaluate = func(start *providerv1.EvaluateStart, payload []byte) (*providerkit.Evaluation, error) {
		evaluated.Write(payload)
		return evaluate(start, payload)
	}
	name := e.started()
	e.now = e.now.Add(time.Second)
	r := e.finish(name)
	ev := r.Status.Summary.Evidence
	msg := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionEvidenceComplete).Message
	switch {
	case r.Status.Scan.State != v1alpha1.RunScanCompleted || len(e.st.sent()) != 0:
		t.Fatalf("scan %+v, %d collections", r.Status.Scan, len(e.st.sent()))
	case ev.Expected != 2 || ev.Attributable != 1 || ev.Missing != 1 || ev.Completeness != "Incomplete":
		// Without the scan's scope the team-b item would count: 2
		// attributable, none missing.
		t.Fatalf("evidence %+v", ev)
	case !strings.Contains(msg, v1alpha1.ReasonScanScopeNarrower+": 1 of 2 expected observations") || !strings.Contains(msg, string(external.DiagnosticOutsideScanScope)):
		t.Fatalf("status does not explain the narrower scan: %s", msg)
	}
	if got := e.packagedScan(r); got.Disposition != publication.ScanCompleted || got.Reason != v1alpha1.ReasonScanScopeNarrower {
		t.Fatalf("packaged scan %+v", got)
	}
	if reasons := e.staleReasons(r); !slices.Contains(reasons, v1alpha1.ReasonScanScopeNarrower) {
		t.Fatalf("package stale scopes %v", reasons)
	}
	dir := e.packageDir(r)
	var rec external.Record
	readJSON(t, filepath.Join(dir, collector.RegisteredRecordFile), &rec)
	var reasons []string
	for _, d := range rec.Diagnostics {
		reasons = append(reasons, string(d.Reason)+" "+d.Item)
	}
	want := []string{"OutsideScanScope evidence[1]", "OutsideScanScope limitations[0]"}
	if rec.Withheld != 1 || !rec.Projected || !slices.Equal(reasons, want) || len(rec.Inventory.Subjects) != 2 {
		t.Fatalf("record withheld %d projected %v diagnostics %v inventory %d subjects", rec.Withheld, rec.Projected, reasons, len(rec.Inventory.Subjects))
	}
	states := map[string]collector.ObservationState{}
	for _, res := range rec.Assessed.Results {
		states[res.Subject] = res.State
	}
	if states[extDepA] != collector.Attributable || states[extDepB] != collector.Missing {
		t.Fatalf("assessed %+v", rec.Assessed.Results)
	}
	// The package retains, and the evaluator saw, the projection to the
	// scan's scope only.
	capture, err := os.ReadFile(filepath.Join(dir, collector.CaptureFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{extDepB, "scanned-team-b", "about team-b"} {
		if strings.Contains(string(capture), leak) {
			t.Errorf("the capture retains %q", leak)
		}
	}
	if strings.Contains(evaluated.String(), extDepB) || evaluated.Len() == 0 {
		t.Errorf("the evaluator was sent %q", evaluated.String())
	}
	// It replays to the stored assessment with the run's whole inventory.
	if _, err := external.ReplayPackage(context.Background(), dir, nil); err != nil {
		t.Fatalf("replay: %v", err)
	}
	// A projection is not the result's bytes: it is left to expire.
	if _, _, _, released := e.sc.counts(); released != 0 {
		t.Fatalf("%d scan results acknowledged", released)
	}
}

// A scan that covers the run is attributed as before: everything the
// provider reports for the inventory counts, the result is captured byte
// for byte and acknowledged.
func TestFullScanCountsItsWholeResult(t *testing.T) {
	e := newScanEnv(t, scanAuth())
	e.scanResultOf(bothNamespaces(t))
	name := e.started()
	e.now = e.now.Add(time.Second)
	r := e.finish(name)
	ev := r.Status.Summary.Evidence
	if ev.Expected != 2 || ev.Attributable != 2 || ev.Missing != 0 || ev.Rejected != 0 {
		t.Fatalf("evidence %+v", ev)
	}
	if got := e.packagedScan(r); got.Disposition != publication.ScanCompleted || got.Reason != publication.ScanReasonResultAssessed {
		t.Fatalf("packaged scan %+v", got)
	}
	var rec external.Record
	readJSON(t, filepath.Join(e.packageDir(r), collector.RegisteredRecordFile), &rec)
	if rec.Withheld != 0 || rec.Projected || len(rec.Diagnostics) != 0 {
		t.Fatalf("record withheld %d projected %v diagnostics %+v", rec.Withheld, rec.Projected, rec.Diagnostics)
	}
	if _, _, _, released := e.sc.counts(); released != 1 {
		t.Fatalf("%d scan results acknowledged", released)
	}
}

// Without the frozen scan input the scan's authorized scope is unknown:
// the retrieved result is not attributed or published.
func TestScanResultWithoutItsInputIsNotAttributed(t *testing.T) {
	e := newScanEnv(t, scanAuth())
	e.scanResultOf(bothNamespaces(t))
	var name string
	e.st.scanResult = func(id string) (*providerv1.ResultReference, []byte, error) {
		path := filepath.Join(e.rr.staging(e.run(name)), scanInputStaged)
		if err := os.WriteFile(path, []byte(`{"version":1}`), 0o600); err != nil {
			e.t.Error(err)
		}
		return e.sc.result(id)
	}
	name = e.started()
	e.now = e.now.Add(time.Second)
	r := e.finish(name)
	c := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionPublished)
	if r.Status.Phase != v1alpha1.RunFailed || c == nil || c.Reason != v1alpha1.ReasonCaptureLost || !strings.Contains(c.Message, "authorized scope is unknown") {
		t.Fatalf("%s %+v", r.Status.Phase, c)
	}
}

// The scan partition is the inventory's subjects the frozen input names,
// with the checks it expects for them.
func TestScanPartitionOfTheStagedInput(t *testing.T) {
	inv := external.Inventory{Subjects: []external.Subject{
		{UID: "a", NamespaceUID: "ns", Checks: []string{"one", "two"}},
		{UID: "b", NamespaceUID: "ns", Checks: []string{"one"}},
	}}
	got := external.ScanPartition(inv, &providerkit.ScanInput{Subjects: []providerkit.ScanSubject{{UID: "a", Checks: []string{"two"}}, {UID: "c", Checks: []string{"one"}}}})
	if len(got.Subjects) != 1 || got.Subjects[0].UID != "a" || !slices.Equal(got.Subjects[0].Checks, []string{"two"}) {
		t.Fatalf("partition %+v", got.Subjects)
	}
	if l := narrowerScan(&externalPlan{Inventory: inv}, got); l == nil || !strings.HasPrefix(l.Message, "2 of 3 expected observations") {
		t.Fatalf("limitation %+v", l)
	}
	if l := narrowerScan(&externalPlan{Inventory: inv}, inv); l != nil {
		t.Fatalf("a full scan's limitation %+v", l)
	}
}
