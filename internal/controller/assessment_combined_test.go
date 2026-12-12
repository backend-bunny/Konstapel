package controller

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/external/externaltest"
	"github.com/backend-bunny/Konstapel/internal/publication"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// The combined evidence writer (add-narrow-scan-combined-evidence tasks
// 3.1 and 3.2, owner decision 2026-12-08). A retrieved scan narrower than
// its run is assessed for its partition of the run's frozen inventory,
// and existing evidence, collected within the scan's collection window,
// for the rest: each expectation from exactly one source, the inventory
// the denominator, nothing falling back from one source to the other.
// The published package is read by the readers of group 2 (storage
// validation and replay) exactly as they read the retained fixture.

// combinedEnv is a scanEnv with the combined writer setting on, whose
// scan is authorized for team-a only (the run expects posture of
// team-a's and team-b's workloads): the scan's result is scanDoc and
// Collect stages existingDoc.
func combinedEnv(t *testing.T, scanDoc, existingDoc string, mutate ...func(*v1alpha1.ScanAuthorization)) *scanEnv {
	t.Helper()
	sel := func(s *v1alpha1.ScanAuthorization) {
		s.Targets.NamespaceSelector = &v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"scan": "yes"}}
	}
	e := newScanEnv(t, scanAuth(append([]func(*v1alpha1.ScanAuthorization){sel}, mutate...)...))
	e.setNamespace("team-a", func(n *corev1.Namespace) { n.Labels["scan"] = "yes" })
	e.ar.External.CombinedEvidence = true
	e.scanResultOf(scanDoc)
	e.st.doc = func(*providerv1.CollectRequest) string { return existingDoc }
	return e
}

// evaluations records what the evaluator was sent.
type evaluations struct {
	mu       sync.Mutex
	starts   []*providerv1.EvaluateStart
	payloads []string
}

func (v *evaluations) record(e *scanEnv, answer func(*providerv1.EvaluateStart, []byte) (*providerkit.Evaluation, error)) {
	e.st.evaluate = func(start *providerv1.EvaluateStart, payload []byte) (*providerkit.Evaluation, error) {
		v.mu.Lock()
		v.starts, v.payloads = append(v.starts, start), append(v.payloads, string(payload))
		v.mu.Unlock()
		return answer(start, payload)
	}
}

func namespacesOf(start *providerv1.EvaluateStart) []string {
	var out []string
	for _, n := range start.GetScope().GetNamespaces() {
		out = append(out, n.GetUid())
	}
	return out
}

// combinedRecord reads a package's provider record version 2.
func combinedRecord(t *testing.T, dir string) external.CombinedRecord {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, collector.RegisteredRecordFile))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := external.ReadCombinedRecord(raw)
	if err != nil {
		t.Fatalf("not a combined record: %v", err)
	}
	return rec
}

func diagnosticsOf(ds []external.Diagnostic) []string {
	out := []string{}
	for _, d := range ds {
		out = append(out, string(d.Reason)+" "+d.Item)
	}
	return out
}

func subjectsOf(inv external.Inventory) []string {
	var out []string
	for _, s := range inv.Subjects {
		for _, c := range s.Checks {
			out = append(out, s.UID+"/"+c)
		}
	}
	return out
}

// sourcedStates are a combined record's results as "subject/check" to
// "source state".
func sourcedStates(rec external.CombinedRecord) map[string]string {
	out := map[string]string{}
	for _, r := range rec.Assessed.Results {
		out[r.Subject+"/"+r.Check] = string(r.Source) + " " + string(r.State)
	}
	return out
}

// oscalSources are the evidence-source properties of a package's OSCAL
// subjects, by resource UID: source, operation and result digest.
func oscalSources(t *testing.T, dir string) map[string][3]string {
	t.Helper()
	var doc struct {
		AR struct {
			Results []struct {
				Observations []struct {
					Subjects []struct {
						Props []struct{ Name, Ns, Value string } `json:"props"`
					} `json:"subjects"`
				} `json:"observations"`
			} `json:"results"`
		} `json:"assessment-results"`
	}
	readJSON(t, filepath.Join(dir, "assessment-results.json"), &doc)
	out := map[string][3]string{}
	for _, r := range doc.AR.Results {
		for _, o := range r.Observations {
			for _, s := range o.Subjects {
				var uid string
				var src [3]string
				for _, p := range s.Props {
					switch {
					case p.Name == "resource-uid":
						uid = p.Value
					case p.Name == "evidence-source" && p.Ns == "https://konstapel.dev/ns":
						src[0] = p.Value
					case p.Name == "evidence-source-operation":
						src[1] = p.Value
					case p.Name == "evidence-source-result-sha256":
						src[2] = p.Value
					}
				}
				out[uid] = src
			}
		}
	}
	return out
}

// Both results report both namespaces' workloads: the scan's team-b item
// and limitation are withheld from the scan (OutsideScanScope), the
// existing evidence's team-a item from it (InsideScanScope), and each
// expectation is assessed once, from its own source. Collect is sent for
// team-b only, and each source is evaluated with its partition only.
func TestCombinedRunAssessesEachExpectationFromItsSource(t *testing.T) {
	existingDoc := extDoc(t, map[string]any{"evidence": []any{extEvidence("existing-team-a", [2]string{extDepA, "posture"}),
		extEvidence("existing-team-b", [2]string{extDepB, "posture"})}})
	e := combinedEnv(t, bothNamespaces(t), existingDoc)
	var ev evaluations
	ev.record(e, attest)
	name := e.started()
	e.now = e.now.Add(time.Second)
	r := e.finish(name)
	if got := e.packagedScan(r); got.Disposition != publication.ScanCompleted || got.Reason != publication.ScanReasonResultAssessedWithExistingEvidence {
		t.Fatalf("packaged scan %+v", got)
	}
	sum := r.Status.Summary.Evidence
	msg := condOf(r, v1alpha1.ConditionEvidenceComplete).Message
	switch {
	case r.Status.Scan.State != v1alpha1.RunScanCompleted:
		t.Fatalf("scan %+v", r.Status.Scan)
	case sum.Expected != 2 || sum.Attributable != 2 || sum.Missing != 0 || sum.Completeness != "Complete" || sum.StaleScopes != 0:
		// The denominator is the run's inventory, each expectation once.
		t.Fatalf("evidence %+v", sum)
	case !strings.Contains(msg, "scan result 1 of 1") || !strings.Contains(msg, "existing evidence 1 of 1") ||
		!strings.Contains(msg, "scan result OutsideScanScope evidence[1]") || !strings.Contains(msg, "existing evidence InsideScanScope evidence[0]"):
		t.Fatalf("the evidence message does not count each source: %s", msg)
	case strings.Contains(msg, v1alpha1.ReasonScanScopeNarrower):
		t.Fatalf("a combined run with both sources names %s: %s", v1alpha1.ReasonScanScopeNarrower, msg)
	}
	// Collect was sent once, for the expectations outside the scan only.
	sent := e.st.sent()
	if len(sent) != 1 || len(sent[0].GetInventory().GetSubjects()) != 1 || sent[0].GetInventory().GetSubjects()[0].GetUid() != extDepB ||
		len(sent[0].GetScope().GetNamespaces()) != 1 || sent[0].GetScope().GetNamespaces()[0].GetUid() != "uid-team-b" {
		t.Fatalf("Collect requests %v", sent)
	}
	// Each source was evaluated once, with its partition and its payload
	// projected to it.
	if len(ev.starts) != 2 || !slices.Equal(namespacesOf(ev.starts[0]), []string{"uid-team-a"}) || !slices.Equal(namespacesOf(ev.starts[1]), []string{"uid-team-b"}) ||
		strings.Contains(ev.payloads[0], extDepB) || strings.Contains(ev.payloads[1], extDepA) {
		t.Fatalf("evaluations %v %q", ev.starts, ev.payloads)
	}
	dir := e.packageDir(r)
	rec := combinedRecord(t, dir)
	scan, existing := rec.Sources[0], rec.Sources[1]
	switch {
	case !slices.Equal(subjectsOf(scan.Inventory), []string{extDepA + "/posture"}) || !slices.Equal(subjectsOf(existing.Inventory), []string{extDepB + "/posture"}):
		t.Fatalf("partitions %v %v", subjectsOf(scan.Inventory), subjectsOf(existing.Inventory))
	case len(rec.Inventory.Subjects) != 2:
		t.Fatalf("the run's inventory %+v", rec.Inventory)
	case scan.OperationID != r.Status.Scan.Operation.ID || existing.OperationID != "":
		t.Fatalf("operation identities %q %q", scan.OperationID, existing.OperationID)
	case !slices.Equal(diagnosticsOf(scan.Diagnostics), []string{"OutsideScanScope evidence[1]", "OutsideScanScope limitations[0]"}) || scan.Withheld != 1:
		t.Fatalf("scan diagnostics %v, %d withheld", diagnosticsOf(scan.Diagnostics), scan.Withheld)
	case !slices.Equal(diagnosticsOf(existing.Diagnostics), []string{"InsideScanScope evidence[0]"}) || existing.Withheld != 1:
		t.Fatalf("existing evidence diagnostics %v, %d withheld", diagnosticsOf(existing.Diagnostics), existing.Withheld)
	case !scan.Projected || !existing.Projected || scan.ResultSHA256 != providerkit.Digest([]byte(bothNamespaces(t))) || existing.ResultSHA256 != providerkit.Digest([]byte(existingDoc)):
		t.Fatalf("result identities %+v %+v", scan, existing)
	}
	want := map[string]string{extDepA + "/posture": "Scan Attributable", extDepB + "/posture": "Existing Attributable"}
	if got := sourcedStates(rec); len(got) != 2 || got[extDepA+"/posture"] != want[extDepA+"/posture"] || got[extDepB+"/posture"] != want[extDepB+"/posture"] {
		t.Fatalf("combined results %v", got)
	}
	// Each retained capture is its source's projection only.
	for file, leaks := range map[string][]string{collector.CaptureFile: {extDepB, "about team-b"}, collector.ExistingCaptureFile: {extDepA, "existing-team-a"}} {
		raw, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		for _, leak := range leaks {
			if strings.Contains(string(raw), leak) {
				t.Errorf("%s retains %q", file, leak)
			}
		}
	}
	// The OSCAL subjects name their sources.
	srcs := oscalSources(t, dir)
	if srcs[extDepA] != [3]string{"Scan", scan.OperationID, scan.ResultSHA256} || srcs[extDepB] != [3]string{"Existing", "", existing.ResultSHA256} {
		t.Fatalf("OSCAL sources %v", srcs)
	}
	// The readers of group 2 read it, without and with an evaluator.
	got, err := c2p.ReplayPackage(dir)
	if err != nil || len(got.Sources) != 2 || got.Sources[0].Attributable != 1 || got.Sources[1].Attributable != 1 {
		t.Fatalf("replay %+v: %v", got, err)
	}
	if again, err := external.ReplayPackage(context.Background(), dir, e.replayer()); err != nil || again.Recomputed == nil {
		t.Fatalf("recomputed replay %+v: %v", again, err)
	}
	// Both packages retain projections, so neither result is acknowledged.
	pub := condOf(r, v1alpha1.ConditionPublished).Message
	if _, _, _, released := e.sc.counts(); released != 0 || e.st.released() != 0 || !strings.Contains(pub, "scan result's provider result is not acknowledged") {
		t.Fatalf("%d scan and %d existing results acknowledged: %s", released, e.st.released(), pub)
	}
}

// replayer is an operator's evaluator for e's registration, as installed
// now.
func (e *scanEnv) replayer() *external.Replayer {
	e.t.Helper()
	ap := &v1alpha1.AssessmentProvider{}
	if err := e.c.Get(context.Background(), client.ObjectKey{Name: "reporting"}, ap); err != nil {
		e.t.Fatal(err)
	}
	return &external.Replayer{Dialer: e.ar.External.dialer(), Frozen: external.Expected(ap), Timeout: 10 * time.Second}
}

// Results that report only their own source's expectations are retained
// byte for byte, and both are acknowledged once the package is published.
func TestCombinedRunAcknowledgesBothResults(t *testing.T) {
	scanDoc := extDoc(t, map[string]any{"evidence": []any{extEvidence("scanned-team-a", [2]string{extDepA, "posture"})}})
	existingDoc := extDoc(t, map[string]any{"evidence": []any{extEvidence("existing-team-b", [2]string{extDepB, "posture"})}})
	e := combinedEnv(t, scanDoc, existingDoc)
	name := e.started()
	e.now = e.now.Add(time.Second)
	r := e.finish(name)
	rec := combinedRecord(t, e.packageDir(r))
	pub := condOf(r, v1alpha1.ConditionPublished).Message
	_, _, _, released := e.sc.counts()
	switch {
	case rec.Sources[0].Projected || rec.Sources[1].Projected:
		t.Fatalf("projected %v %v", rec.Sources[0].Projected, rec.Sources[1].Projected)
	case released != 1 || e.st.released() != 1 || e.pub.Commits() != 1:
		t.Fatalf("%d scan and %d existing results acknowledged after %d commits", released, e.st.released(), e.pub.Commits())
	case !strings.Contains(pub, "scan result's provider result is acknowledged") || !strings.Contains(pub, "existing evidence's provider result is acknowledged") ||
		strings.Contains(pub, "result-1") || strings.Contains(pub, "scan-result-"):
		t.Fatalf("published %s", pub)
	}
}

// A scan that covers the run's whole inventory needs no existing
// evidence: no Collect is sent and the package is a single-source package
// as before, even with the writer setting on.
func TestCombinedRunWithEmptyComplementIsSingleSource(t *testing.T) {
	e := combinedEnv(t, bothNamespaces(t), `{}`)
	e.setNamespace("team-b", func(n *corev1.Namespace) { n.Labels["scan"] = "yes" })
	name := e.started()
	e.now = e.now.Add(time.Second)
	r := e.finish(name)
	if got := e.packagedScan(r); got.Disposition != publication.ScanCompleted || got.Reason != publication.ScanReasonResultAssessed {
		t.Fatalf("packaged scan %+v", got)
	}
	dir := e.packageDir(r)
	raw, err := os.ReadFile(filepath.Join(dir, collector.RegisteredRecordFile))
	if err != nil {
		t.Fatal(err)
	}
	if v, err := external.RecordVersionOf(raw); err != nil || v != external.RecordVersion {
		t.Fatalf("record version %d: %v", v, err)
	}
	if _, err := os.Stat(filepath.Join(dir, collector.ExistingCaptureFile)); !os.IsNotExist(err) {
		t.Fatal("a single-source package retains existing evidence")
	}
	if len(e.st.sent()) != 0 || r.Status.Summary.Evidence.Attributable != 2 {
		t.Fatalf("%d collections, %+v", len(e.st.sent()), r.Status.Summary.Evidence)
	}
}

// When Collect for the other expectations stops, the scan's expectations
// are still assessed and the others are missing with the stop's reason
// and ScanScopeNarrower; the package is an Assessment the readers read.
func TestCombinedRunWithStoppedCollect(t *testing.T) {
	scanDoc := extDoc(t, map[string]any{"evidence": []any{extEvidence("scanned-team-a", [2]string{extDepA, "posture"})}})
	e := combinedEnv(t, scanDoc, `{}`)
	e.st.collect = func(context.Context) error {
		return providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST, "the provider refuses this inventory")
	}
	name := e.started()
	e.now = e.now.Add(time.Second)
	r := e.finish(name)
	checkUncapturedExisting(t, e, r, string(external.StopRefused), 1)
}

// checkUncapturedExisting checks a completed combined run whose existing
// evidence was not captured, for reason, after collections Collects.
func checkUncapturedExisting(t *testing.T, e *scanEnv, r *v1alpha1.AssessmentRun, reason string, collections int) {
	t.Helper()
	if got := e.packagedScan(r); got.Disposition != publication.ScanCompleted || got.Reason != v1alpha1.ReasonScanScopeNarrower {
		t.Fatalf("packaged scan %+v", got)
	}
	sum := r.Status.Summary.Evidence
	msg := condOf(r, v1alpha1.ConditionEvidenceComplete).Message
	switch {
	case len(e.st.sent()) != collections:
		t.Fatalf("%d collections", len(e.st.sent()))
	case sum.Expected != 2 || sum.Attributable != 1 || sum.Missing != 1 || sum.Completeness != "Incomplete":
		t.Fatalf("evidence %+v", sum)
	case !strings.Contains(msg, "existing evidence 0 of 1 (not captured: "+reason+")") || !strings.Contains(msg, v1alpha1.ReasonScanScopeNarrower+": 1 of 2"):
		t.Fatalf("message %s", msg)
	}
	if reasons := e.staleReasons(r); !slices.Contains(reasons, v1alpha1.ReasonScanScopeNarrower) {
		t.Fatalf("package stale scopes %v", reasons)
	}
	dir := e.packageDir(r)
	d, err := publication.LoadDescriptor(dir)
	if err != nil || d.PackageKind != publication.KindAssessment {
		t.Fatalf("package %s: %v", d.PackageKind, err)
	}
	rec := combinedRecord(t, dir)
	if u := rec.Sources[1].Uncaptured; u == nil || u.Reason != reason || rec.Sources[1].CaptureFile != "" {
		t.Fatalf("existing source %+v", rec.Sources[1])
	}
	if got := sourcedStates(rec); got[extDepA+"/posture"] != "Scan Attributable" || got[extDepB+"/posture"] != "Existing Missing" {
		t.Fatalf("combined results %v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, collector.ExistingCaptureFile)); !os.IsNotExist(err) {
		t.Fatal("an uncaptured source retains a capture")
	}
	if _, err := c2p.ReplayPackage(dir); err != nil {
		t.Fatalf("replay: %v", err)
	}
	// The scan's result is retained byte for byte and acknowledged.
	if _, _, _, released := e.sc.counts(); released != 1 || e.st.released() != 0 {
		t.Fatalf("%d scan and %d existing results acknowledged", released, e.st.released())
	}
}

// cancelBeforeCollect ends the reconcile that retrieved the scan's result
// right before Collect would connect: the host context ends (a restart
// between the two transfers), and nothing of the existing evidence is
// sent or recorded. It returns the run's name.
func cancelBeforeCollect(t *testing.T, e *scanEnv) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The first connection after the scan's result was served is
	// Collect's.
	var retrieved, tripped atomic.Bool
	result := e.st.scanResult
	e.st.scanResult = func(id string) (*providerv1.ResultReference, []byte, error) {
		retrieved.Store(true)
		return result(id)
	}
	addr := e.ar.External.Dialer.Address
	e.ar.External.Dialer.Address = func(ep external.Endpoint) string {
		if retrieved.Load() && tripped.CompareAndSwap(false, true) {
			cancel()
		}
		return addr(ep)
	}
	defer func() { e.ar.External.Dialer.Address = addr }()
	name := e.started()
	e.now = e.now.Add(time.Second)
	if err := reconcileUntil(e, ctx, name); !errors.Is(err, context.Canceled) {
		t.Fatalf("the reconcile was not ended between the transfers: %v", err)
	}
	r := e.run(name)
	if r.Status.Scan.State != v1alpha1.RunScanRetrieved || len(e.st.sent()) != 0 {
		t.Fatalf("scan %s, %d collections", r.Status.Scan.State, len(e.st.sent()))
	}
	if _, err := os.Stat(filepath.Join(e.rr.staging(r), combinedClosed)); !os.IsNotExist(err) {
		t.Fatal("the run closed before its existing evidence was collected")
	}
	return name
}

// reconcileUntil reconciles a run with ctx, a few times, until a
// reconcile fails or the run is done, and returns that failure.
func reconcileUntil(e *scanEnv, ctx context.Context, name string) error {
	e.t.Helper()
	for range 5 {
		if _, err := e.rr.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: name}}); err != nil {
			return err
		}
		if runDone(e.run(name)) {
			return nil
		}
	}
	return nil
}

// The collection window ends (a restart, a delayed reconciliation) before
// the existing evidence is collected: it is never extended, no Collect is
// sent, and the scan's expectations are still assessed.
func TestCombinedRunWindowEndsBeforeCollect(t *testing.T) {
	scanDoc := extDoc(t, map[string]any{"evidence": []any{extEvidence("scanned-team-a", [2]string{extDepA, "posture"})}})
	e := combinedEnv(t, scanDoc, extDoc(t, map[string]any{"evidence": []any{extEvidence("existing-team-b", [2]string{extDepB, "posture"})}}))
	name := cancelBeforeCollect(t, e)
	deadline := e.run(name).Status.Scan.Deadlines.Collection.Time
	e.now = deadline.Add(time.Second)
	r := e.finish(name)
	checkUncapturedExisting(t, e, r, string(external.StopDeadline), 0)
}

// A controller restart between the two transfers: after the scan's result
// was retrieved, and again after Collect's result reference was recorded
// but before its bytes were read. The successor with the run's staging
// sends one Collect in all and resumes its result.
func TestCombinedRunResumesAcrossRestarts(t *testing.T) {
	scanDoc := extDoc(t, map[string]any{"evidence": []any{extEvidence("scanned-team-a", [2]string{extDepA, "posture"})}})
	e := combinedEnv(t, scanDoc, extDoc(t, map[string]any{"evidence": []any{extEvidence("existing-team-b", [2]string{extDepB, "posture"})}}))
	name := cancelBeforeCollect(t, e)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := true
	e.st.result = func(pctx context.Context) error {
		if first {
			first = false
			cancel()
			<-pctx.Done()
			return pctx.Err()
		}
		return nil
	}
	if _, err := e.rr.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: name}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("host context ended: %v", err)
	}
	dir := e.rr.staging(e.run(name))
	if _, err := os.Stat(filepath.Join(dir, combinedTransfer, "result.json")); err != nil {
		t.Fatal("the existing evidence's result reference was not recorded:", err)
	}
	if _, err := os.Stat(filepath.Join(dir, externalTransfer)); !os.IsNotExist(err) {
		t.Fatal("the existing evidence used the single-source transfer")
	}
	r := e.finish(name)
	_, _, reads, released := e.sc.counts()
	switch {
	case len(e.st.sent()) != 1:
		t.Fatalf("%d collections across the restarts", len(e.st.sent()))
	case reads != 2:
		// Once retrieved, once checked by its acknowledgement: never
		// retrieved again after a restart.
		t.Fatalf("the scan's result was read %d times", reads)
	case r.Status.Summary.Evidence.Attributable != 2 || r.Status.Summary.Evidence.Completeness != "Complete":
		t.Fatalf("evidence %+v", r.Status.Summary.Evidence)
	case released != 1 || e.st.released() != 1:
		t.Fatalf("%d scan and %d existing results acknowledged", released, e.st.released())
	}
	if got := e.packagedScan(r); got.Reason != publication.ScanReasonResultAssessedWithExistingEvidence {
		t.Fatalf("packaged scan %+v", got)
	}
}

// A scan revoked before its result was retrieved contributes no source:
// the run collects existing evidence for its whole inventory and
// publishes a single-source package, as without the writer setting.
func TestCombinedRunRevokedBeforeRetrievalIsSingleSource(t *testing.T) {
	e := combinedEnv(t, `{}`, extDoc(t, map[string]any{"evidence": []any{extEvidence("e-a", [2]string{extDepA, "posture"}), extEvidence("e-b", [2]string{extDepB, "posture"})}}))
	run, _ := e.dispatched()
	e.setBinding(func(b *v1alpha1.ComplianceBinding) { b.Spec.Assessment.Scan.Mode = v1alpha1.ScanModeDisabled })
	e.now = e.now.Add(time.Minute)
	r := e.finish(run)
	sent := e.st.sent()
	switch {
	case r.Status.Scan.State != v1alpha1.RunScanRevoked:
		t.Fatalf("scan %+v", r.Status.Scan)
	case len(sent) != 1 || len(sent[0].GetInventory().GetSubjects()) != 2:
		t.Fatalf("Collect requests %v", sent)
	case r.Status.Summary.Evidence.Attributable != 2 || !strings.Contains(condOf(r, v1alpha1.ConditionEvidenceComplete).Message, v1alpha1.ReasonScanRevoked):
		t.Fatalf("closure %+v %s", r.Status.Summary.Evidence, condOf(r, v1alpha1.ConditionEvidenceComplete).Message)
	}
	raw, err := os.ReadFile(filepath.Join(e.packageDir(r), collector.RegisteredRecordFile))
	if err != nil {
		t.Fatal(err)
	}
	if v, err := external.RecordVersionOf(raw); err != nil || v != external.RecordVersion {
		t.Fatalf("record version %d: %v", v, err)
	}
}

// A rollback build (the reading release, or this build with the writer
// setting off) does not read a combined closure: it closes the run from
// the retained scan result with the interim behavior, and the existing
// evidence's result is never acknowledged; it expires at the provider.
func TestCombinedRunRollbackClosesWithTheInterimBehavior(t *testing.T) {
	scanDoc := extDoc(t, map[string]any{"evidence": []any{extEvidence("scanned-team-a", [2]string{extDepA, "posture"})}})
	e := combinedEnv(t, scanDoc, extDoc(t, map[string]any{"evidence": []any{extEvidence("existing-team-b", [2]string{extDepB, "posture"})}}))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.st.evaluate = func(*providerv1.EvaluateStart, []byte) (*providerkit.Evaluation, error) {
		cancel()
		return nil, context.Canceled
	}
	name := e.started()
	e.now = e.now.Add(time.Second)
	if err := reconcileUntil(e, ctx, name); err == nil {
		t.Fatal("the evaluation was not interrupted")
	}
	dir := e.rr.staging(e.run(name))
	if _, err := os.Stat(filepath.Join(dir, combinedClosed)); err != nil {
		t.Fatal("the combined closure was not staged:", err)
	}
	if len(e.st.sent()) != 1 {
		t.Fatalf("%d collections", len(e.st.sent()))
	}
	// The rollback.
	e.ar.External.CombinedEvidence = false
	e.st.evaluate = attest
	r := e.finish(name)
	if got := e.packagedScan(r); got.Disposition != publication.ScanCompleted || got.Reason != v1alpha1.ReasonScanScopeNarrower {
		t.Fatalf("packaged scan %+v", got)
	}
	ev := r.Status.Summary.Evidence
	if ev.Expected != 2 || ev.Attributable != 1 || ev.Missing != 1 || !strings.Contains(condOf(r, v1alpha1.ConditionEvidenceComplete).Message, "interim limitation") {
		t.Fatalf("closure %+v %s", ev, condOf(r, v1alpha1.ConditionEvidenceComplete).Message)
	}
	raw, err := os.ReadFile(filepath.Join(e.packageDir(r), collector.RegisteredRecordFile))
	if err != nil {
		t.Fatal(err)
	}
	if v, err := external.RecordVersionOf(raw); err != nil || v != external.RecordVersion {
		t.Fatalf("record version %d: %v", v, err)
	}
	if _, _, _, released := e.sc.counts(); released != 1 || e.st.released() != 0 || len(e.st.sent()) != 1 {
		t.Fatalf("%d scan and %d existing results acknowledged, %d collections", released, e.st.released(), len(e.st.sent()))
	}
}

// Without the writer setting a narrower scan keeps the interim behavior:
// no Collect, ScanScopeNarrower, a single-source package.
func TestCombinedWritingIsOffByDefault(t *testing.T) {
	e := combinedEnv(t, bothNamespaces(t), `{}`)
	e.ar.External.CombinedEvidence = false
	name := e.started()
	e.now = e.now.Add(time.Second)
	r := e.finish(name)
	if got := e.packagedScan(r); got.Reason != v1alpha1.ReasonScanScopeNarrower || len(e.st.sent()) != 0 {
		t.Fatalf("packaged scan %+v, %d collections", got, len(e.st.sent()))
	}
	if (ExternalProviders{}).CombinedEvidence {
		t.Fatal("the writer setting is on by default")
	}
	if err := (ExternalProviders{CombinedEvidence: true}).Validate(); err == nil {
		t.Fatal("the writer setting was accepted without external providers")
	}
}

// Missing, stale or rejected scan evidence never falls back to existing
// evidence: the scan's expectation stays incomplete with the scan's
// state, and the existing evidence's item for it is withheld.
func TestCombinedRunNeverFallsBackInsideTheScan(t *testing.T) {
	existingDoc := extDoc(t, map[string]any{"evidence": []any{extEvidence("existing-team-a", [2]string{extDepA, "posture"}),
		extEvidence("existing-team-b", [2]string{extDepB, "posture"})}})
	for name, c := range map[string]struct {
		scanDoc string
		// reject makes the evaluator reject the scan's evidence.
		reject bool
		state  collector.ObservationState
	}{
		"missing from the scan's result": {scanDoc: extDoc(t, map[string]any{"evidence": []any{extEvidence("scanned-team-b", [2]string{extDepB, "posture"})}}),
			state: collector.Missing},
		"rejected by the evaluator": {scanDoc: extDoc(t, map[string]any{"evidence": []any{extEvidence("scanned-team-a", [2]string{extDepA, "posture"})}}),
			reject: true, state: collector.Rejected},
	} {
		t.Run(name, func(t *testing.T) {
			e := combinedEnv(t, c.scanDoc, existingDoc)
			e.st.evaluate = func(start *providerv1.EvaluateStart, payload []byte) (*providerkit.Evaluation, error) {
				ev, err := attest(start, payload)
				if err == nil && c.reject && slices.Equal(namespacesOf(start), []string{"uid-team-a"}) {
					for _, o := range ev.Observations {
						o.State, o.Raw, o.Outcome, o.Evaluated = providerv1.EvidenceState_EVIDENCE_STATE_REJECTED, "", providerv1.Outcome_OUTCOME_UNSPECIFIED, nil
					}
				}
				return ev, err
			}
			run := e.started()
			e.now = e.now.Add(time.Second)
			r := e.finish(run)
			rec := combinedRecord(t, e.packageDir(r))
			got := sourcedStates(rec)
			if got[extDepA+"/posture"] != "Scan "+string(c.state) || got[extDepB+"/posture"] != "Existing Attributable" {
				t.Fatalf("combined results %v", got)
			}
			if !slices.Contains(diagnosticsOf(rec.Sources[1].Diagnostics), "InsideScanScope evidence[0]") {
				t.Fatalf("existing evidence diagnostics %v", diagnosticsOf(rec.Sources[1].Diagnostics))
			}
			if ev := r.Status.Summary.Evidence; ev.Attributable != 1 || ev.Completeness != "Incomplete" {
				t.Fatalf("evidence %+v", ev)
			}
		})
	}
}

// Each source's evaluator stale scopes are recorded with the source and
// summed in the package's view: the run is incomplete.
func TestCombinedRunSumsEachSourcesStaleScopes(t *testing.T) {
	scanDoc := extDoc(t, map[string]any{"evidence": []any{extEvidence("scanned-team-a", [2]string{extDepA, "posture"})}})
	e := combinedEnv(t, scanDoc, extDoc(t, map[string]any{"evidence": []any{extEvidence("existing-team-b", [2]string{extDepB, "posture"})}}))
	e.st.evaluate = func(start *providerv1.EvaluateStart, payload []byte) (*providerkit.Evaluation, error) {
		ev, err := attest(start, payload)
		if err == nil {
			ev.StaleScopes = 1
			if slices.Equal(namespacesOf(start), []string{"uid-team-b"}) {
				ev.StaleScopes = 2
			}
		}
		return ev, err
	}
	name := e.started()
	e.now = e.now.Add(time.Second)
	r := e.finish(name)
	rec := combinedRecord(t, e.packageDir(r))
	n := 0
	for _, s := range rec.View.Stale {
		if s.Reason == external.ReasonEvaluatorStaleScope {
			n++
		}
	}
	switch {
	case rec.Sources[0].Assessed.StaleScopes != 1 || rec.Sources[1].Assessed.StaleScopes != 2 || rec.Assessed.StaleScopes != 3 || n != 3:
		t.Fatalf("stale scopes %d %d %d, view %d", rec.Sources[0].Assessed.StaleScopes, rec.Sources[1].Assessed.StaleScopes, rec.Assessed.StaleScopes, n)
	case r.Status.Summary.Evidence.StaleScopes != 3 || r.Status.Summary.Evidence.Completeness != "Incomplete":
		t.Fatalf("evidence %+v", r.Status.Summary.Evidence)
	}
}

// twoChecks gives e's run two checks of the same kind, owner-label and
// posture, for every workload.
func twoChecks(t *testing.T, e *scanEnv) {
	t.Helper()
	src := newFrozenReportingFor(t, externaltest.Provider+"/v1", externaltest.CheckKindName, "owner-label", "posture")
	e.ar.Content = src
	p := &v1alpha1.ComplianceProfile{}
	if err := e.c.Get(context.Background(), client.ObjectKey{Name: "rep"}, p); err != nil {
		t.Fatal(err)
	}
	p.Spec.Bundle, p.Spec.Policies = src.ref, []v1alpha1.ProfilePolicy{{Name: "owner-label"}, {Name: "posture"}}
	if err := e.c.Update(context.Background(), p); err != nil {
		t.Fatal(err)
	}
}

// The scan is authorized for posture only; the run also expects
// owner-label of the same workloads. Both results report both checks:
// each check is assessed from its own source only, and an item naming
// both checks of a workload is withheld whole in either result
// (CrossesSourcePartition), its expectations kept in the denominator.
func TestCombinedRunSplitsChecksOfOneWorkload(t *testing.T) {
	scanDoc := extDoc(t, map[string]any{"evidence": []any{
		extEvidence("scan-posture", [2]string{extDepA, "posture"}),
		extEvidence("scan-owner", [2]string{extDepA, "owner-label"}),
		extEvidence("scan-both", [2]string{extDepB, "posture"}, [2]string{extDepB, "owner-label"}),
	}})
	existingDoc := extDoc(t, map[string]any{"evidence": []any{
		extEvidence("existing-owner", [2]string{extDepA, "owner-label"}),
		extEvidence("existing-posture", [2]string{extDepA, "posture"}),
		extEvidence("existing-both", [2]string{extDepB, "owner-label"}, [2]string{extDepB, "posture"}),
	}})
	e := combinedEnv(t, scanDoc, existingDoc, func(s *v1alpha1.ScanAuthorization) {
		s.Targets.NamespaceSelector = &v1alpha1.NamespaceSelector{}
		s.Checks = []v1alpha1.ScanCheckName{"posture"}
	})
	twoChecks(t, e)
	var ev evaluations
	ev.record(e, attest)
	name := e.started()
	e.now = e.now.Add(time.Second)
	r := e.finish(name)
	if got := e.packagedScan(r); got.Reason != publication.ScanReasonResultAssessedWithExistingEvidence {
		t.Fatalf("packaged scan %+v", got)
	}
	rec := combinedRecord(t, e.packageDir(r))
	scan, existing := rec.Sources[0], rec.Sources[1]
	want := map[string]string{
		extDepA + "/owner-label": "Existing Attributable", extDepA + "/posture": "Scan Attributable",
		extDepB + "/owner-label": "Existing Missing", extDepB + "/posture": "Scan Missing",
	}
	got := sourcedStates(rec)
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("combined results %v, want %v", got, want)
		}
	}
	switch {
	case len(got) != 4 || r.Status.Summary.Evidence.Expected != 4 || r.Status.Summary.Evidence.Attributable != 2:
		t.Fatalf("results %v, evidence %+v", got, r.Status.Summary.Evidence)
	case !slices.Equal(subjectsOf(scan.Inventory), []string{extDepA + "/posture", extDepB + "/posture"}) ||
		!slices.Equal(subjectsOf(existing.Inventory), []string{extDepA + "/owner-label", extDepB + "/owner-label"}):
		t.Fatalf("partitions %v %v", subjectsOf(scan.Inventory), subjectsOf(existing.Inventory))
	case !slices.Equal(diagnosticsOf(scan.Diagnostics), []string{"OutsideScanScope evidence[1]", "CrossesSourcePartition evidence[2]"}):
		t.Fatalf("scan diagnostics %v", diagnosticsOf(scan.Diagnostics))
	case !slices.Equal(diagnosticsOf(existing.Diagnostics), []string{"InsideScanScope evidence[1]", "CrossesSourcePartition evidence[2]"}):
		t.Fatalf("existing evidence diagnostics %v", diagnosticsOf(existing.Diagnostics))
	case !strings.Contains(condOf(r, v1alpha1.ConditionEvidenceComplete).Message, "cannot be split"):
		t.Fatalf("the diagnostic is not actionable: %s", condOf(r, v1alpha1.ConditionEvidenceComplete).Message)
	}
	// Collect named owner-label only; each evaluation was sent its
	// partition's check definitions only.
	for _, s := range e.st.sent()[0].GetInventory().GetSubjects() {
		if !slices.Equal(s.GetChecks(), []string{"owner-label"}) {
			t.Fatalf("Collect inventory %v", e.st.sent()[0].GetInventory())
		}
	}
	for i, want := range []string{"posture", "owner-label"} {
		if checks := ev.starts[i].GetChecks(); len(checks) != 1 || checks[0].GetName() != want {
			t.Fatalf("evaluation %d checks %v", i, checks)
		}
	}
}

// A namespace's combined package: both sources, no withheld counts or
// diagnostics, and the scan source and the OSCAL subjects never name the
// provider's operation identity.
func TestCombinedNamespaceRun(t *testing.T) {
	scanDoc := extDoc(t, map[string]any{"evidence": []any{extEvidence("scan-posture", [2]string{extDepA, "posture"}),
		extEvidence("scan-owner", [2]string{extDepA, "owner-label"})}})
	existingDoc := extDoc(t, map[string]any{"evidence": []any{extEvidence("existing-owner", [2]string{extDepA, "owner-label"})}})
	e := combinedEnv(t, scanDoc, existingDoc, func(s *v1alpha1.ScanAuthorization) {
		s.Triggers = []v1alpha1.TriggerType{v1alpha1.TriggerRequest}
		s.Checks = []v1alpha1.ScanCheckName{"posture"}
	})
	twoChecks(t, e)
	name := e.namespaceRun("team-a")
	e.now = e.now.Add(time.Second)
	r := e.finish(name)
	if r.Spec.Scope != v1alpha1.RunScopeNamespace || r.Status.Scan.Authorization != v1alpha1.RunScanAuthorized {
		t.Fatalf("run %s scan %+v", r.Spec.Scope, r.Status.Scan)
	}
	if got := e.packagedScan(r); got.Reason != publication.ScanReasonResultAssessedWithExistingEvidence || got.OperationID != "" {
		t.Fatalf("packaged scan %+v", got)
	}
	dir := e.packageDir(r)
	rec := combinedRecord(t, dir)
	for _, s := range rec.Sources {
		if s.OperationID != "" || s.Withheld != 0 || len(s.Diagnostics) > 0 {
			t.Fatalf("namespace source %+v", s)
		}
	}
	if rec.View.Projection == nil || r.Status.Summary.Evidence.Attributable != 2 || r.Status.Summary.Evidence.Expected != 2 {
		t.Fatalf("view %+v, evidence %+v", rec.View.Projection, r.Status.Summary.Evidence)
	}
	if srcs := oscalSources(t, dir); srcs[extDepA][0] == "" || srcs[extDepA][1] != "" {
		t.Fatalf("OSCAL sources %v", srcs)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "assessment-results.json"))
	if err != nil {
		t.Fatal(err)
	}
	if op := r.Status.Scan.Operation.ID; strings.Contains(string(raw), op) {
		t.Fatalf("the namespace package names operation %s", op)
	}
	if _, err := c2p.ReplayPackage(dir); err != nil {
		t.Fatal(err)
	}
}

// The writer's package is exactly what the readers of group 2 accept: a
// package built by the writer is refused by the version 1 reader (the
// 0.5.0 behavior) and read by this build's storage validation, which the
// fake publisher ran before accepting it.
func TestCombinedRunPackageIsRefusedByTheVersionOneReader(t *testing.T) {
	scanDoc := extDoc(t, map[string]any{"evidence": []any{extEvidence("scanned-team-a", [2]string{extDepA, "posture"})}})
	e := combinedEnv(t, scanDoc, extDoc(t, map[string]any{"evidence": []any{extEvidence("existing-team-b", [2]string{extDepB, "posture"})}}))
	name := e.started()
	e.now = e.now.Add(time.Second)
	dir := e.packageDir(e.finish(name))
	raw, err := os.ReadFile(filepath.Join(dir, collector.RegisteredRecordFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := external.ReadRecord(raw); err == nil {
		t.Fatal("the version 1 reader read a combined record")
	}
	d, err := publication.LoadDescriptor(dir)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(d.Files, func(f publication.File) bool { return f.Path == collector.ExistingCaptureFile })
	if i < 0 || d.Files[i].Role != publication.RoleCapture {
		t.Fatalf("files %+v", d.Files)
	}
	var summary map[string]json.RawMessage
	readJSON(t, filepath.Join(dir, publication.SummaryFile), &summary)
	if !strings.Contains(string(summary["scan"]), publication.ScanReasonResultAssessedWithExistingEvidence) {
		t.Fatalf("summary %s", summary["scan"])
	}
}
