package controller

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/observability"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/external/externaltest"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest/intreetest"
	"github.com/backend-bunny/Konstapel/internal/publication"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
)

// Last-assessment current status (add-reporting-current-status tasks 3.1
// to 3.3).

// currentOf is the binding's current evidence and its basis.
func (e *assessEnv) currentOf(name string) (*v1alpha1.CurrentEvidence, *v1alpha1.CurrentBasis) {
	e.t.Helper()
	cur := e.current(name)
	if cur.Basis == nil {
		e.t.Fatalf("%s has no last-assessment basis: %+v", name, cur)
	}
	return cur, cur.Basis
}

// wantBasis checks the basis state and run, and that a basis that is not
// Usable reports unavailable counts and never a pass.
func wantBasis(t *testing.T, cur *v1alpha1.CurrentEvidence, state v1alpha1.CurrentBasisState, run string) {
	t.Helper()
	b := cur.Basis
	switch {
	case b == nil:
		t.Fatalf("no basis: %+v", cur)
	case b.Source != v1alpha1.CurrentBasisLastAssessment || b.State != state:
		t.Fatalf("basis %s %s (%s), want %s", b.Source, b.State, b.Reason, state)
	case run == "" && b.Run != nil, run != "" && (b.Run == nil || b.Run.Name != run):
		t.Fatalf("basis run %+v, want %q", b.Run, run)
	}
	if state == v1alpha1.BasisUsable {
		if b.Reason != "" {
			t.Fatalf("a usable basis has a reason: %s", b.Reason)
		}
		return
	}
	if cur.Evidence != (v1alpha1.EvidenceSummary{Completeness: "Incomplete"}) || cur.Outcomes != (v1alpha1.OutcomeCounts{}) || cur.OldestEvaluation != nil {
		t.Fatalf("a %s basis reports counts: %+v %+v %v", state, cur.Evidence, cur.Outcomes, cur.OldestEvaluation)
	}
	if b.Reason == "" && state != v1alpha1.BasisNoAssessment || len(cur.Limitations) == 0 || !strings.Contains(cur.Limitations[0], "unavailable, not zero") {
		t.Fatalf("a %s basis does not say why: %q %v", state, b.Reason, cur.Limitations)
	}
	if state != v1alpha1.BasisExpired && cur.NextExpiry != nil {
		t.Fatalf("a %s basis has an expiry %v", state, cur.NextExpiry)
	}
	// Every consumer of the status reads the counts as unavailable: the
	// metrics projection marks the view (projected unknown, counts
	// omitted); the policy preview judges it by its basis state
	// (internal/preview).
	if v := observability.CurrentFromStatus(cur); v == nil || !v.Unavailable {
		t.Fatalf("a %s basis is available to the metrics projection", state)
	}
}

// freshExtEnv is an external environment whose provider reports evidence
// for both expected observations, observed 30 minutes before the run
// starts, and whose first scheduled run completed.
func freshExtEnv(t *testing.T) (*extEnv, string) {
	t.Helper()
	var e *extEnv
	e = newExtEnv(t, func(*providerv1.CollectRequest) string {
		ev := func(id, subject string) map[string]any {
			m := extEvidence(id, [2]string{subject, "posture"})
			m["observed"] = e.now.Add(-30 * time.Minute).Format(time.RFC3339)
			return m
		}
		return extDoc(t, map[string]any{"evidence": []any{ev("e-a", extDepA), ev("e-b", extDepB)}})
	})
	name := e.started()
	if r, _ := e.published(name); r.Status.Phase != v1alpha1.RunCompleted {
		t.Fatalf("the first run did not complete: %+v", r.Status.Conditions)
	}
	return e, name
}

// concluded creates run name of the binding from base's status, offset
// later, with mutate applied, as a run that concluded. It is recorded as
// started by this process when continuous is set.
func (e *runEnv) concluded(base *v1alpha1.AssessmentRun, name string, offset time.Duration, continuous bool, mutate func(*v1alpha1.AssessmentRun)) *v1alpha1.AssessmentRun {
	e.t.Helper()
	r := &v1alpha1.AssessmentRun{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID("uid-" + name), Labels: map[string]string{LabelRunBinding: base.Labels[LabelRunBinding]},
		CreationTimestamp: metav1.NewTime(base.Status.Window.Closed.Add(offset))}, Spec: *base.Spec.DeepCopy()}
	r.Spec.Trigger = nil
	st := base.Status.DeepCopy()
	if w := st.Window; w != nil {
		w.Started = metav1.NewTime(w.Started.Add(offset))
		if w.Closed != nil {
			w.Closed = ptr(metav1.NewTime(w.Closed.Add(offset)))
		}
	}
	r.Status = *st
	if mutate != nil {
		mutate(r)
	}
	status := r.Status
	if err := e.c.Create(context.Background(), r); err != nil {
		e.t.Fatal(err)
	}
	r.Status = status
	if err := e.c.Status().Update(context.Background(), r); err != nil {
		e.t.Fatal(err)
	}
	if continuous && r.Status.Applicability != nil {
		e.ar.continuity.started(string(r.UID), base.Labels[LabelRunBinding], r.Status.Applicability, r.CreationTimestamp.Time)
	}
	return e.run(name)
}

// restart replaces the assessment reconciler with a new instance with
// empty memory, as after a restart or a leader change.
func (e *runEnv) newProcess() {
	old := e.ar
	e.ar = &AssessmentReconciler{Client: old.Client, Reader: old.Reader, Content: old.Content, Engine: old.Engine, Reports: old.Reports, Cluster: old.Cluster,
		Boundaries: NewBoundaryTracker(), Now: old.Now, Runtime: old.Runtime, CollectionLimits: old.CollectionLimits, External: old.External, InTree: old.InTree}
	e.rr.Assess = e.ar
}

// providerCalls counts the requests the registered provider received.
func (e *extEnv) providerCalls() int {
	e.st.mu.Lock()
	defer e.st.mu.Unlock()
	return len(e.st.requests) + len(e.st.starts)
}

func TestControllerRunLabelIsTheSharedSelectionLabel(t *testing.T) {
	if LabelRunBinding != observability.RunBindingLabel {
		t.Fatalf("%s != %s", LabelRunBinding, observability.RunBindingLabel)
	}
}

// 3.3: a complete run gives Usable with the run's own counts and oldest
// source evaluation, a "based on the last assessment" limitation and the
// run's expiry; the run's summary and the latest closed view stay as
// they are, and the requeue is the expiry.
func TestLastAssessmentCompleteRunIsUsable(t *testing.T) {
	e, name := freshExtEnv(t)
	run := e.run(name)
	before, _ := json.Marshal(run.Status)
	sum := run.Status.Summary
	if sum.Evidence.Completeness != "Complete" || sum.Outcomes.Pass != 2 || sum.OldestEvaluation == nil || run.Status.Applicability == nil {
		t.Fatalf("fixture: %+v %+v", sum, run.Status.Applicability)
	}
	res := e.assess("rep")
	cur, basis := e.currentOf("rep")
	wantBasis(t, cur, v1alpha1.BasisUsable, name)
	expiry := sum.OldestEvaluation.Add(2 * time.Hour)
	switch {
	case cur.Evidence != sum.Evidence || cur.Outcomes != sum.Outcomes || !cur.OldestEvaluation.Equal(sum.OldestEvaluation):
		t.Fatalf("current %+v %+v %v, run %+v %+v %v", cur.Evidence, cur.Outcomes, cur.OldestEvaluation, sum.Evidence, sum.Outcomes, sum.OldestEvaluation)
	case basis.Closed == nil || !basis.Closed.Equal(run.Status.Window.Closed) || basis.Run.UID != string(run.UID):
		t.Fatalf("basis %+v, run closed %v", basis, run.Status.Window.Closed)
	case basis.Watermark == nil || basis.Watermark.Run.UID != string(run.UID) || basis.ChangedAt != nil:
		t.Fatalf("basis watermark %+v changedAt %v", basis.Watermark, basis.ChangedAt)
	case cur.NextExpiry == nil || !cur.NextExpiry.Time.Equal(expiry) || basis.EarliestExpiry == nil || !basis.EarliestExpiry.Time.Equal(expiry):
		t.Fatalf("expiry %v / %v, want %v", cur.NextExpiry, basis.EarliestExpiry, expiry)
	case !strings.HasPrefix(cur.Limitations[0], "based on the last assessment "+name+", closed ") || !strings.Contains(cur.Limitations[0], "not continuously observed"):
		t.Fatalf("limitations %v", cur.Limitations)
	}
	// The expiry is later than the bounded recheck, which fires first.
	if want := recheckAfter(string(e.bindingNamed("rep").UID)); expiry.Sub(e.now)+time.Second < want || res.RequeueAfter != want {
		t.Fatalf("requeue after %v, want the recheck %v (the expiry is %v)", res.RequeueAfter, want, expiry)
	}
	after, _ := json.Marshal(e.run(name).Status)
	if string(before) != string(after) {
		t.Fatal("the derivation changed the run")
	}
	want, _ := observability.ClosedFromRun(run)
	if got := observability.LatestClosed(string(e.bindingNamed("rep").UID), e.runs()); got == nil || !equalJSON(got, want) {
		t.Fatalf("latest closed %+v, want %+v", got, want)
	}
	// Repeating the derivation writes nothing.
	rv := e.bindingNamed("rep").ResourceVersion
	e.now = e.now.Add(time.Minute)
	e.assess("rep")
	if e.bindingNamed("rep").ResourceVersion != rv {
		t.Fatal("an unchanged basis rewrote the binding status")
	}
}

// 3.3: without any concluded full-binding run or watermark the status is
// NoAssessment and never a pass; an admitted run in progress changes
// nothing.
func TestLastAssessmentNoRunIsNoAssessment(t *testing.T) {
	e := newExtEnv(t, func(*providerv1.CollectRequest) string { return `{"evidence":[]}` })
	e.assess("rep")
	cur, _ := e.currentOf("rep")
	wantBasis(t, cur, v1alpha1.BasisNoAssessment, "")
	if cur.Basis.Watermark != nil || cur.Basis.EarliestExpiry != nil {
		t.Fatalf("basis %+v", cur.Basis)
	}
	name := e.schedule("rep").ActiveRun.Name
	e.step(name) // started, collecting
	if r := e.run(name); r.Status.Phase != v1alpha1.RunCollecting {
		t.Fatalf("run %s", r.Status.Phase)
	}
	e.assess("rep")
	cur, _ = e.currentOf("rep")
	wantBasis(t, cur, v1alpha1.BasisNoAssessment, "")
}

// 3.3: newer runs decide the basis. A newer incomplete run reports its own
// counts; a newer diagnostic, lost capture or run that failed without a
// closure is Unusable and names it; namespace and in-progress runs change
// nothing; a deleted basis with only older runs left is Unknown, also
// after a restart (3.1: the persisted watermark), and a newer run replaces
// it. None of this calls the provider or creates anything.
func TestLastAssessmentFollowsTheNewestConcludedRun(t *testing.T) {
	e, first := freshExtEnv(t)
	base := e.run(first)
	calls := e.providerCalls()
	rec := recordCalls(e.assessEnv)
	derive := func() (*v1alpha1.CurrentEvidence, *v1alpha1.CurrentBasis) {
		t.Helper()
		e.assess("rep")
		return e.currentOf("rep")
	}

	cur, _ := derive()
	wantBasis(t, cur, v1alpha1.BasisUsable, first)

	// A namespace request run that closes later changes nothing.
	ns := e.concluded(base, "ns-run", time.Hour, true, func(r *v1alpha1.AssessmentRun) {
		r.Spec.Scope = v1alpha1.RunScopeNamespace
		r.Spec.Request = &v1alpha1.RequestReference{Namespace: "prod", Name: "q", UID: "uid-q"}
		r.Spec.Trigger = &v1alpha1.RunTrigger{Type: v1alpha1.TriggerRequest}
		r.Status.Summary.Outcomes.Pass = 9
	})
	if cur, _ = derive(); cur.Basis.Run.Name != first || cur.Outcomes.Pass != 2 {
		t.Fatalf("a namespace run %s replaced the basis: %+v", ns.Name, cur.Basis)
	}

	// A newer incomplete run reports its own incomplete counts.
	incomplete := e.concluded(base, "incomplete", 2*time.Hour, true, func(r *v1alpha1.AssessmentRun) {
		r.Status.Summary.Evidence = v1alpha1.EvidenceSummary{Completeness: "Incomplete", Expected: 2, Attributable: 1, Missing: 1}
		r.Status.Summary.Outcomes = v1alpha1.OutcomeCounts{Pass: 1}
	})
	cur, _ = derive()
	wantBasis(t, cur, v1alpha1.BasisUsable, incomplete.Name)
	if cur.Evidence != incomplete.Status.Summary.Evidence || cur.Outcomes.Pass != 1 || !strings.Contains(strings.Join(cur.Limitations, ";"), "1 of 2 expected observations lack attributable evidence") {
		t.Fatalf("incomplete basis: %+v %+v %v", cur.Evidence, cur.Outcomes, cur.Limitations)
	}

	// A valid assessment summary whose publication failed stays usable:
	// publication health is reported separately.
	pubFailed := e.concluded(base, "publication-failed", 150*time.Minute, true, func(r *v1alpha1.AssessmentRun) {
		r.Status.Phase = v1alpha1.RunFailed
		if r.Status.Publication != nil {
			r.Status.Publication.Phase = v1alpha1.PublicationPhase(publication.PhaseFailed)
		}
		r.Status.Summary.Evidence = incomplete.Status.Summary.Evidence
		r.Status.Summary.Outcomes = incomplete.Status.Summary.Outcomes
	})
	cur, _ = derive()
	wantBasis(t, cur, v1alpha1.BasisUsable, pubFailed.Name)
	incomplete = pubFailed

	// A run in progress changes nothing.
	e.concluded(base, "in-progress", 3*time.Hour, true, func(r *v1alpha1.AssessmentRun) {
		r.Status.Phase, r.Status.Window.Closed, r.Status.Summary = v1alpha1.RunCollecting, nil, nil
	})
	if cur, _ = derive(); cur.Basis.Run.Name != incomplete.Name || cur.Basis.State != v1alpha1.BasisUsable {
		t.Fatalf("an in-progress run replaced the basis: %+v", cur.Basis)
	}

	// Newer diagnostic, lost capture and no-summary closures, and a run
	// that failed at its start, are Unusable and name the run.
	for i, c := range []struct {
		name   string
		mutate func(*v1alpha1.AssessmentRun)
	}{
		{"diagnostic", func(r *v1alpha1.AssessmentRun) { r.Status.Summary.Export = "Diagnostic" }},
		{"lost", func(r *v1alpha1.AssessmentRun) {
			r.Status.Phase = v1alpha1.RunFailed
			r.Status.Summary = &v1alpha1.AssessmentSummary{Export: "CaptureLost", Evidence: v1alpha1.EvidenceSummary{Completeness: "Incomplete"}}
		}},
		{"no-summary", func(r *v1alpha1.AssessmentRun) { r.Status.Phase, r.Status.Summary = v1alpha1.RunFailed, nil }},
		{"failed", func(r *v1alpha1.AssessmentRun) {
			// ProviderUnavailable at start: no binding, window or summary.
			r.Status = v1alpha1.AssessmentRunStatus{Phase: v1alpha1.RunFailed}
			meta.SetStatusCondition(&r.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionScoped, Status: metav1.ConditionFalse, Reason: ReasonProviderUnavailable, Message: "x"})
		}},
	} {
		r := e.concluded(base, c.name, time.Duration(4+i)*time.Hour, true, c.mutate)
		cur, _ = derive()
		wantBasis(t, cur, v1alpha1.BasisUnusable, r.Name)
		if !strings.Contains(cur.Basis.Reason, r.Name) {
			t.Fatalf("%s: reason %q", c.name, cur.Basis.Reason)
		}
	}
	if cur.Basis.Closed != nil || cur.Basis.Watermark.Created == nil || !strings.Contains(cur.Basis.Reason, ReasonProviderUnavailable) {
		t.Fatalf("failed-without-closure basis %+v", cur.Basis)
	}

	// The failed basis is deleted: only older passing runs remain. Unknown,
	// also after a restart, never the older passes.
	if err := e.c.Delete(context.Background(), e.run("failed")); err != nil {
		t.Fatal(err)
	}
	for _, restart := range []bool{false, true} {
		if restart {
			e.newProcess()
			rec = recordCalls(e.assessEnv)
		}
		cur, _ = derive()
		wantBasis(t, cur, v1alpha1.BasisUnknown, "failed")
		if cur.Basis.Watermark == nil || cur.Basis.Watermark.Run.Name != "failed" || !strings.Contains(cur.Basis.Reason, "no longer exists") {
			t.Fatalf("restart %v: deleted basis %+v", restart, cur.Basis)
		}
	}

	// A newer run started by this process replaces the watermark.
	newer := e.concluded(base, "newer", 10*time.Hour, true, nil)
	cur, _ = derive()
	wantBasis(t, cur, v1alpha1.BasisUsable, newer.Name)

	// Deleting a closed basis leaves only older runs: Unknown.
	if err := e.c.Delete(context.Background(), newer); err != nil {
		t.Fatal(err)
	}
	cur, _ = derive()
	wantBasis(t, cur, v1alpha1.BasisUnknown, newer.Name)

	if n := e.providerCalls(); n != calls {
		t.Fatalf("the derivation reached the provider: %d calls, want %d", n, calls)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	for _, w := range rec.writes {
		if strings.HasPrefix(w, "create") {
			t.Fatalf("the derivation created %s", w)
		}
	}
}

// 3.3: applicability that cannot be established is Unknown: a run without
// a recorded applicability basis (pre-upgrade), a selection that resolves
// no provider (also after it resolves again: owner decision B), and a
// basis run this process did not start. Identity, not readiness, decides
// applicability: an unready registration keeps Usable.
func TestLastAssessmentUnknownApplicability(t *testing.T) {
	e, first := freshExtEnv(t)
	base := e.run(first)
	calls := e.providerCalls()

	// The registration is not Ready: identity still resolves.
	ap := &v1alpha1.AssessmentProvider{}
	if err := e.c.Get(context.Background(), clientKey(e.ap.Name), ap); err != nil {
		t.Fatal(err)
	}
	ap.Status.Conditions = nil
	ap.Status.Identity = nil
	// The fake client keeps a registration's status on Update.
	if err := e.c.Update(context.Background(), ap); err != nil {
		t.Fatal(err)
	}
	e.assess("rep")
	cur, _ := e.currentOf("rep")
	wantBasis(t, cur, v1alpha1.BasisUsable, first)

	// Without the registration nothing resolves the contract.
	if err := e.c.Delete(context.Background(), ap); err != nil {
		t.Fatal(err)
	}
	e.assess("rep")
	cur, _ = e.currentOf("rep")
	wantBasis(t, cur, v1alpha1.BasisUnknown, first)
	if !strings.Contains(cur.Basis.Reason, "does not resolve its provider") {
		t.Fatalf("reason %q", cur.Basis.Reason)
	}
	if g := cur.Basis.ContinuityLost; g == nil || g.Restored != nil {
		t.Fatalf("no open continuity gap: %+v", g)
	}
	// The registration returns with its UID: the present inputs are equal
	// to the frozen ones again, but the window in which they could not be
	// read lost observation continuity. The basis stays Unknown until a
	// run that starts after the restoration concludes (owner decision B,
	// 2026-12-17).
	ap.ResourceVersion = ""
	if err := e.c.Create(context.Background(), ap); err != nil {
		t.Fatal(err)
	}
	if rec := e.presentRecord("rep"); rec.SHA256 != base.Status.Applicability.SHA256 {
		t.Fatal("fixture: the returned registration changed the inputs")
	}
	for range 2 {
		e.assess("rep")
		cur, _ = e.currentOf("rep")
		wantBasis(t, cur, v1alpha1.BasisUnknown, first)
		if g := cur.Basis.ContinuityLost; g == nil || g.Restored == nil || !strings.Contains(cur.Basis.Reason, "present inputs could not be read from") {
			t.Fatalf("the registration returned with its UID: %s %s %+v", cur.Basis.State, cur.Basis.Reason, cur.Basis.ContinuityLost)
		}
		e.now = e.now.Add(time.Minute)
	}

	// A newer run that recorded no applicability basis.
	pre := e.concluded(base, "pre-upgrade", time.Hour, true, func(r *v1alpha1.AssessmentRun) { r.Status.Applicability = nil })
	e.assess("rep")
	cur, _ = e.currentOf("rep")
	wantBasis(t, cur, v1alpha1.BasisUnknown, pre.Name)
	if !strings.Contains(cur.Basis.Reason, "no applicability basis") {
		t.Fatalf("reason %q", cur.Basis.Reason)
	}

	// A newer run with the same inputs that another process started.
	other := e.concluded(base, "other-process", 2*time.Hour, false, nil)
	e.assess("rep")
	cur, _ = e.currentOf("rep")
	wantBasis(t, cur, v1alpha1.BasisUnknown, other.Name)
	if !strings.Contains(cur.Basis.Reason, "continuously") {
		t.Fatalf("reason %q", cur.Basis.Reason)
	}

	// The present inputs differ from what the basis froze: Changed, and it
	// stays Changed after the inputs return.
	newer := e.concluded(base, "newer", 3*time.Hour, true, nil)
	e.assess("rep")
	if cur, _ = e.currentOf("rep"); cur.Basis.State != v1alpha1.BasisUsable {
		t.Fatalf("newer run: %s %s", cur.Basis.State, cur.Basis.Reason)
	}
	moveOut(t, e.c)
	e.assess("rep")
	cur, _ = e.currentOf("rep")
	wantBasis(t, cur, v1alpha1.BasisChanged, newer.Name)
	if cur.Basis.ChangedAt == nil {
		t.Fatal("no changedAt")
	}
	if n := e.providerCalls(); n != calls {
		t.Fatalf("the derivation reached the provider: %d calls, want %d", n, calls)
	}
}

// 3.2: a registered binding on a controller without external collection
// takes the derivation, never the policy-engine stale-scope view: before
// any run it is NoAssessment, and its run (on the policy-engine run path,
// so without an applicability basis) gives Unknown.
func TestRegisteredBindingWithoutExternalCollectionIsUnknown(t *testing.T) {
	e := newExtEnv(t, func(*providerv1.CollectRequest) string { return `{"evidence":[]}` })
	e.ar.External = nil
	e.assess("rep")
	cur, _ := e.currentOf("rep")
	wantBasis(t, cur, v1alpha1.BasisNoAssessment, "")
	name := e.schedule("rep").ActiveRun.Name
	e.step(name)
	// A policy-engine run closes at its collection timeout.
	e.now = e.now.Add(6 * time.Minute)
	for range 3 {
		e.step(name)
	}
	r := e.run(name)
	if r.Status.Window == nil || r.Status.Window.Closed == nil || r.Status.Applicability != nil {
		t.Fatalf("policy-engine run: %s %+v %+v", r.Status.Phase, r.Status.Window, r.Status.Applicability)
	}
	e.assess("rep")
	cur, _ = e.currentOf("rep")
	if r.Status.Summary != nil && r.Status.Summary.Export == "Assessment" {
		wantBasis(t, cur, v1alpha1.BasisUnknown, name)
	} else {
		wantBasis(t, cur, v1alpha1.BasisUnusable, name)
	}
	if strings.Contains(strings.Join(cur.Limitations, ";"), "stale scope") {
		t.Fatalf("the stale-scope view: %v", cur.Limitations)
	}
}

// 3.2 and 3.3: an in-tree reporting provider shares the derivation, its
// rules and fields, and the derivation never reads the provider's source.
func TestInTreeLastAssessmentIsUsable(t *testing.T) {
	e := newInTreeEnv(t, intreetest.ContainerRegistry(t), inTreeOptions{})
	name := e.started()
	if r, _ := e.published(name); r.Status.Phase != v1alpha1.RunCompleted {
		t.Fatalf("run: %+v", r.Status.Conditions)
	}
	rec := recordCalls(e.assessEnv)
	e.assess("rep")
	cur, _ := e.currentOf("rep")
	wantBasis(t, cur, v1alpha1.BasisUsable, name)
	sum := e.run(name).Status.Summary
	if cur.Evidence != sum.Evidence || cur.Outcomes != sum.Outcomes || cur.NextExpiry == nil {
		t.Fatalf("current %+v %+v, run %+v %+v", cur.Evidence, cur.Outcomes, sum.Evidence, sum.Outcomes)
	}
	for _, l := range rec.lists {
		if strings.HasPrefix(l, postureGVK.Kind) {
			t.Fatalf("the derivation read the provider's source: %v", rec.lists)
		}
	}
	// A restarted controller did not observe the inputs since the run
	// started: Unknown until a run it starts concludes.
	e.newProcess()
	e.assess("rep")
	cur, _ = e.currentOf("rep")
	wantBasis(t, cur, v1alpha1.BasisUnknown, name)
}

// 3.2: a policy-engine binding's status, requeue and limitations are the
// policy-engine evaluation's, with no basis, whether or not the controller
// collects from registered providers or installs in-tree reporting
// providers.
func TestPolicyEngineBindingIsUnchanged(t *testing.T) {
	e := newAssessEnv(t, nsObj("prod", "environment", "production"), profileObj(t, "baseline", pol),
		epochBinding("audit-prod", map[string]v1alpha1.LabelValue{"environment": "production"}), privilegedPod("prod", "web", "pod-1"))
	e.deliver("audit-prod")
	e.assess("audit-prod") // observe the pod
	e.report("prod", "pod-1", e.enginePolicy(), "fail", a0.Add(5*time.Minute))
	e.now = a0.Add(6 * time.Minute)

	type outcome struct {
		cur   *v1alpha1.CurrentEvidence
		after time.Duration
	}
	run := func(configure func(*AssessmentReconciler)) outcome {
		t.Helper()
		configure(e.ar)
		want, err := e.ar.evaluatePolicyEngine(context.Background(), e.bindingNamed("audit-prod"), e.now)
		if err != nil {
			t.Fatal(err)
		}
		got, err := e.ar.evaluate(context.Background(), e.bindingNamed("audit-prod"), e.now)
		if err != nil {
			t.Fatal(err)
		}
		if !equalJSON(got, want) || got.Basis != nil {
			t.Fatalf("evaluate %+v, policy engine %+v", got, want)
		}
		res := e.assess("audit-prod")
		return outcome{e.current("audit-prod"), res.RequeueAfter}
	}
	plain := run(func(r *AssessmentReconciler) { r.External, r.InTree = nil, nil })
	if plain.cur.Basis != nil || plain.cur.Outcomes.Fail != 1 || plain.cur.NextExpiry == nil {
		t.Fatalf("policy-engine status %+v", plain.cur)
	}
	if want := plain.cur.NextExpiry.Sub(e.now) + time.Second; plain.after != want {
		t.Fatalf("requeue %v, want %v", plain.after, want)
	}
	reporting := run(func(r *AssessmentReconciler) {
		r.InTree = intreetest.InTreeRegistry(t)
		r.External = &ExternalCollection{Catalog: &ProviderCatalog{Reader: e.c, BuiltIn: installed.Registry(), External: true, Now: func() time.Time { return providersNow }}}
	})
	if !equalJSON(plain.cur, reporting.cur) || plain.after != reporting.after {
		t.Fatalf("with reporting providers configured: %+v %v, without %+v %v", reporting.cur, reporting.after, plain.cur, plain.after)
	}
}

// The identity-only catalog selection ignores readiness and probe age but
// keeps every other rule.
func TestCatalogResolveIdentityIgnoresReadiness(t *testing.T) {
	unready := externaltest.Registration("reporting")
	cat, err := external.NewCatalog(external.CatalogOptions{BuiltIn: installed.Registry(), External: true, Registrations: []v1alpha1.AssessmentProvider{*unready}, Now: providersNow})
	if err != nil {
		t.Fatal(err)
	}
	contract := external.Expected(unready).Contract()
	if _, serr := cat.Resolve(contract); serr == nil {
		t.Fatal("an unprobed registration resolves for new work")
	}
	sel, serr := cat.ResolveIdentity(contract)
	if serr != nil || sel.External == nil || sel.External.UID != string(unready.UID) {
		t.Fatalf("identity %+v %v", sel, serr)
	}
	disabled := unready.DeepCopy()
	disabled.Spec.NewRequests = v1alpha1.ProviderNewRequestsDisabled
	cat, _ = external.NewCatalog(external.CatalogOptions{BuiltIn: installed.Registry(), External: true, Registrations: []v1alpha1.AssessmentProvider{*disabled}, Now: providersNow})
	if _, serr := cat.ResolveIdentity(contract); serr == nil {
		t.Fatal("a disabled registration resolves by identity")
	}
}

// Decision 4: while the binding records a basis, content that cannot be
// read gives Unknown, never the policy-engine view.
func TestLastAssessmentUnreadableContentIsUnknown(t *testing.T) {
	e, first := freshExtEnv(t)
	e.assess("rep")
	cur, _ := e.currentOf("rep")
	wantBasis(t, cur, v1alpha1.BasisUsable, first)

	if err := e.c.Delete(context.Background(), profileNamed("rep")); err != nil {
		t.Fatal(err)
	}
	e.assess("rep")
	cur, _ = e.currentOf("rep")
	wantBasis(t, cur, v1alpha1.BasisUnknown, first)
	if !strings.Contains(cur.Basis.Reason, "content cannot be read") {
		t.Fatalf("reason %q", cur.Basis.Reason)
	}
	if strings.Contains(strings.Join(cur.Limitations, ";"), "stale scope") {
		t.Fatalf("the policy-engine view: %v", cur.Limitations)
	}
}

// Decision 4: a recorded applicability version that this controller does
// not compute gives Unknown.
func TestLastAssessmentUnsupportedApplicabilityVersionIsUnknown(t *testing.T) {
	e, first := freshExtEnv(t)
	base := e.run(first)
	newer := e.concluded(base, "future-version", time.Hour, true, func(r *v1alpha1.AssessmentRun) {
		r.Status.Applicability.Version = applicabilityVersion + 1
	})
	e.assess("rep")
	cur, _ := e.currentOf("rep")
	wantBasis(t, cur, v1alpha1.BasisUnknown, newer.Name)
	if !strings.Contains(cur.Basis.Reason, "applicability version") {
		t.Fatalf("reason %q", cur.Basis.Reason)
	}
}

// Decision 4: present inputs that cannot be read give Unknown.
func TestLastAssessmentUnreadablePresentInputsAreUnknown(t *testing.T) {
	e, first := freshExtEnv(t)
	e.assess("rep")
	cur, _ := e.currentOf("rep")
	wantBasis(t, cur, v1alpha1.BasisUsable, first)

	fail := errors.New("injected inventory failure")
	e.ar.Client = interceptor.NewClient(e.c.(client.WithWatch), interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*appsv1.DeploymentList); ok {
				return fail
			}
			return c.List(ctx, list, opts...)
		},
	})
	e.assess("rep")
	cur, _ = e.currentOf("rep")
	wantBasis(t, cur, v1alpha1.BasisUnknown, first)
	if !strings.Contains(cur.Basis.Reason, "present inputs cannot be read") {
		t.Fatalf("reason %q", cur.Basis.Reason)
	}
}

// 3.5 for an in-tree provider: with a fake clock and no event, the basis
// moves from Usable to Expired, and the derivation starts no work.
func TestInTreeLastAssessmentExpiresWithoutAnEvent(t *testing.T) {
	e := newInTreeEnv(t, intreetest.ContainerRegistry(t), inTreeOptions{})
	name := e.started()
	if r, _ := e.published(name); r.Status.Phase != v1alpha1.RunCompleted {
		t.Fatalf("run: %+v", r.Status.Conditions)
	}
	runs := len(e.runs())
	cur, _ := e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisUsable, name)
	if cur.NextExpiry == nil {
		t.Fatal("no expiry")
	}
	expiry := cur.NextExpiry.Time

	e.now = expiry.Add(-time.Second)
	cur, _ = e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisUsable, name)

	e.now = expiry
	cur, res := e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisExpired, name)
	if cur.NextExpiry == nil || !cur.NextExpiry.Time.Equal(expiry) {
		t.Fatalf("expiry %v, want %v kept", cur.NextExpiry, expiry)
	}
	wantRecheckOnly(t, res, e.bindingNamed("rep").UID)
	if len(e.runs()) != runs {
		t.Fatalf("the expiry started a run: %d, was %d", len(e.runs()), runs)
	}
}
