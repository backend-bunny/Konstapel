package observability

import (
	"slices"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/publication"
)

// labelled is r carrying its binding UID label, as the controller creates
// runs.
func labelled(r v1alpha1.AssessmentRun) v1alpha1.AssessmentRun {
	r.Labels = map[string]string{RunBindingLabel: r.Status.Binding.UID}
	r.UID = types.UID("uid-" + r.Name)
	return r
}

// failedUnclosed is a full-binding run of the binding with uid that failed
// at its start, before it recorded its binding or a window.
func failedUnclosed(name, uid string, created time.Time) v1alpha1.AssessmentRun {
	r := v1alpha1.AssessmentRun{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID("uid-" + name), CreationTimestamp: metav1.NewTime(created),
		Labels: map[string]string{RunBindingLabel: uid}}, Spec: v1alpha1.AssessmentRunSpec{Scope: v1alpha1.RunScopeBinding}}
	r.Status.Phase = v1alpha1.RunFailed
	return r
}

func runName(r *v1alpha1.AssessmentRun) string {
	if r == nil {
		return ""
	}
	return r.Name
}

// add-reporting-current-status 3.1: one selection gives both the history
// view and the current basis. They pick the same closed run, and only a
// full-binding run that failed without a closure after the newest closure
// supersedes current, never history. Namespace runs, runs in progress and
// runs of another binding object with the same name are never selected.
func TestSelectRunsSharesTheLatestClosedRun(t *testing.T) {
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	good := labelled(run("good", "uid-1", v1alpha1.RunScopeBinding, at(0), at(5), statusSummary(v1alpha1.EvidenceCompleteness(publication.Complete), 4, 0, "Assessment")))
	incomplete := labelled(run("incomplete", "uid-1", v1alpha1.RunScopeBinding, at(60), at(66), statusSummary(v1alpha1.EvidenceCompleteness(publication.Incomplete), 1, 3, "Assessment")))
	request := labelled(run("request", "uid-1", v1alpha1.RunScopeNamespace, at(70), at(71), statusSummary(v1alpha1.EvidenceCompleteness(publication.Complete), 9, 0, "Assessment")))
	open := labelled(run("open", "uid-1", v1alpha1.RunScopeBinding, at(80), time.Time{}, nil))
	former := labelled(run("former", "uid-0", v1alpha1.RunScopeBinding, at(90), at(95), statusSummary(v1alpha1.EvidenceCompleteness(publication.Complete), 9, 0, "Assessment")))
	// The earlier object's run failed at start: only its label names it.
	formerFailed := failedUnclosed("former-failed", "uid-0", at(96))
	all := []v1alpha1.AssessmentRun{good, incomplete, request, open, former, formerFailed}

	sel := SelectRuns("uid-1", all)
	if runName(sel.LatestClosed) != "incomplete" || runName(sel.Current) != "incomplete" {
		t.Fatalf("history %q, current %q; want both the incomplete run", runName(sel.LatestClosed), runName(sel.Current))
	}
	// latest_closed keeps its values: LatestClosed is the history view.
	want, _ := ClosedFromRun(&incomplete)
	if got := LatestClosed("uid-1", all); got == nil || *got != *want {
		t.Fatalf("LatestClosed = %+v, want %+v", got, want)
	}
	if s := SelectRuns("uid-1", []v1alpha1.AssessmentRun{request, open, former, formerFailed}); s.LatestClosed != nil || s.Current != nil {
		t.Fatalf("namespace, open or another object's runs selected: %q %q", runName(s.LatestClosed), runName(s.Current))
	}

	// A failure without a closure created after the newest closure
	// concludes the sequence for current only.
	failed := failedUnclosed("failed", "uid-1", at(67))
	sel = SelectRuns("uid-1", append(all, failed))
	if runName(sel.LatestClosed) != "incomplete" || runName(sel.Current) != "failed" {
		t.Fatalf("after a newer failure: history %q, current %q", runName(sel.LatestClosed), runName(sel.Current))
	}
	if got := LatestClosed("uid-1", append(all, failed)); got == nil || *got != *want {
		t.Fatalf("a failure changed latest_closed: %+v", got)
	}
	// An older failure never supersedes a newer closure, and a failure
	// created in the closure's second is the newer one.
	older := failedUnclosed("older", "uid-1", at(30))
	if sel = SelectRuns("uid-1", append(all, older)); runName(sel.Current) != "incomplete" {
		t.Fatalf("an older failure superseded: %q", runName(sel.Current))
	}
	tie := failedUnclosed("tie", "uid-1", at(66).Add(400*time.Millisecond))
	if sel = SelectRuns("uid-1", append(all, tie)); runName(sel.Current) != "tie" {
		t.Fatalf("a failure in the closure's second: %q", runName(sel.Current))
	}
	// The tie rule applies only to times that are equal at the precision
	// the API stores (seconds, the only precision AssessmentRun records): a
	// failure created in the second before the closure is the older one
	// (owner decision D, 2026-12-17).
	justBefore := failedUnclosed("just-before", "uid-1", at(66).Add(-time.Second))
	if sel = SelectRuns("uid-1", append(all, justBefore)); runName(sel.Current) != "incomplete" {
		t.Fatalf("a failure one second before the closure superseded it: %q", runName(sel.Current))
	}
	// Two failures in the same second are ordered by name, whatever the
	// list order, so every process and restart picks the same one.
	tieA, tieB := failedUnclosed("tie-a", "uid-1", at(67)), failedUnclosed("tie-b", "uid-1", at(67).Add(700*time.Millisecond))
	for _, order := range [][]v1alpha1.AssessmentRun{append(slices.Clone(all), tieA, tieB), append(slices.Clone(all), tieB, tieA)} {
		if sel = SelectRuns("uid-1", order); runName(sel.Current) != "tie-b" {
			t.Fatalf("failures in one second: %q, want tie-b", runName(sel.Current))
		}
	}
	// A failed run that recorded another binding UID is not this object's.
	other := failedUnclosed("other", "uid-1", at(100))
	other.Status.Binding = &v1alpha1.ResolvedBinding{Name: "alpha", UID: "uid-0"}
	if sel = SelectRuns("uid-1", append(all, other)); runName(sel.Current) != "incomplete" {
		t.Fatalf("another object's failure selected: %q", runName(sel.Current))
	}
	// Current takes only labelled runs; history keeps its own rule.
	unlabelled := run("unlabelled", "uid-1", v1alpha1.RunScopeBinding, at(200), at(201), statusSummary("Complete", 1, 0, "Assessment"))
	if sel = SelectRuns("uid-1", append(all, unlabelled)); runName(sel.LatestClosed) != "unlabelled" || runName(sel.Current) != "incomplete" {
		t.Fatalf("unlabelled run: history %q, current %q", runName(sel.LatestClosed), runName(sel.Current))
	}

	// The order does not depend on the input order.
	a := labelled(run("a", "uid-1", v1alpha1.RunScopeBinding, at(0), at(5), statusSummary("Complete", 1, 0, "Assessment")))
	b := labelled(run("b", "uid-1", v1alpha1.RunScopeBinding, at(0), at(5), statusSummary("Complete", 2, 0, "Assessment")))
	if x, y := SelectRuns("uid-1", []v1alpha1.AssessmentRun{a, b}), SelectRuns("uid-1", []v1alpha1.AssessmentRun{b, a}); runName(x.Current) != "b" || runName(y.Current) != "b" ||
		runName(x.LatestClosed) != "b" || runName(y.LatestClosed) != "b" {
		t.Fatal("tie-break depends on input order")
	}
}

// The ordering keys survive a round trip through status: a watermark
// compares equal to the run it was taken from, at the API's precision.
func TestWatermarkOrdering(t *testing.T) {
	closed := labelled(run("closed", "uid-1", v1alpha1.RunScopeBinding, t0, t0.Add(5*time.Minute+300*time.Millisecond), statusSummary("Complete", 1, 0, "Assessment")))
	w, ok := WatermarkOf(&closed)
	if !ok || w.Created != nil || w.Closed == nil || w.Started == nil || w.Run.UID != "uid-closed" {
		t.Fatalf("closed watermark %+v", w)
	}
	stored := w.DeepCopy()
	stored.Closed = &metav1.Time{Time: w.Closed.Truncate(time.Second)}
	if CompareConclusions(w, *stored) != 0 {
		t.Fatal("a stored watermark does not equal its run")
	}
	failed := failedUnclosed("failed", "uid-1", t0.Add(6*time.Minute))
	f, ok := WatermarkOf(&failed)
	if !ok || f.Closed != nil || f.Started != nil || f.Created == nil {
		t.Fatalf("failed watermark %+v", f)
	}
	if CompareConclusions(f, w) <= 0 || CompareConclusions(w, f) >= 0 {
		t.Fatal("a later failure is not newer than the closure")
	}
	open := labelled(run("open", "uid-1", v1alpha1.RunScopeBinding, t0, time.Time{}, nil))
	if _, ok := WatermarkOf(&open); ok {
		t.Fatal("a run in progress has a watermark")
	}
}
