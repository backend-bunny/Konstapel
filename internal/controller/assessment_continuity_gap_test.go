package controller

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/observability"
)

// Owner decision B (2026-12-17) on add-reporting-current-status: a time
// window in which the binding's present inputs cannot be read loses
// observation continuity. The binding status records it
// (current.basis.continuityLost), so restored identical inputs, repeated
// reconciliation and a restart never make the old basis Usable again. Only
// a full-binding run whose collection started in a later second than the
// restoration can restore usability; the normal checks still apply to it.

// unreadable makes the env's assessment reconciler unable to list the
// binding's workloads, as an API or cache failure would, and returns a
// function that restores the readable client.
func unreadable(e *runEnv) (restore func()) {
	readable := e.ar.Client
	fail := errors.New("injected inventory failure")
	e.ar.Client = interceptor.NewClient(readable.(client.WithWatch), interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*appsv1.DeploymentList); ok {
				return fail
			}
			return c.List(ctx, list, opts...)
		},
	})
	return func() { e.ar.Client = readable }
}

// startedAt is a run of the binding, concluded offset after base, whose
// collection started at started, with the present applicability record.
func (e *runEnv) startedAt(base *v1alpha1.AssessmentRun, name string, offset time.Duration, started time.Time) *v1alpha1.AssessmentRun {
	e.t.Helper()
	rec := e.presentRecord("rep")
	return e.concluded(base, name, offset, true, func(r *v1alpha1.AssessmentRun) {
		r.Status.Window.Started = metav1.NewTime(started)
		r.Status.Applicability = rec
	})
}

// wantGap checks the recorded continuity gap: since, and restored (zero
// for an open gap).
func wantGap(t *testing.T, b *v1alpha1.CurrentBasis, since, restored time.Time) {
	t.Helper()
	g := b.ContinuityLost
	switch {
	case g == nil:
		t.Fatalf("no continuity gap recorded: %+v", b)
	case !g.Since.Time.Equal(since):
		t.Fatalf("gap since %v, want %v", g.Since, since)
	case restored.IsZero() && g.Restored != nil:
		t.Fatalf("gap restored %v, want open", g.Restored)
	case !restored.IsZero() && (g.Restored == nil || !g.Restored.Time.Equal(restored)):
		t.Fatalf("gap restored %v, want %v", g.Restored, restored)
	}
}

// Restored identical inputs stay Unknown, also on repeated reconciliation
// and after a restart. Runs that started before the gap, during it, or in
// the restoration's second never restore usability; a run that started
// after the restoration does. Historical results stay visible, and
// nothing reaches the provider.
func TestLastAssessmentUnreadableInputsNeedARunStartedAfterRestore(t *testing.T) {
	e, first := freshExtEnv(t)
	base := e.run(first)
	uid := string(e.bindingNamed("rep").UID)
	calls := e.providerCalls()
	cur, _ := e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisUsable, first)
	history := observability.LatestClosed(uid, e.runs())

	restore := unreadable(e.runEnv)
	e.now = e.now.Add(time.Minute)
	lost := e.now.UTC().Truncate(time.Second)
	for range 2 {
		cur, _ = e.derive("rep")
		wantBasis(t, cur, v1alpha1.BasisUnknown, first)
		wantGap(t, cur.Basis, lost, time.Time{})
		if !strings.Contains(cur.Basis.Reason, "present inputs cannot be read") {
			t.Fatalf("reason %q", cur.Basis.Reason)
		}
		e.now = e.now.Add(time.Minute)
	}

	// The same inputs can be read again.
	restore()
	restored := e.now.UTC().Truncate(time.Second)
	if rec := e.presentRecord("rep"); rec.SHA256 != base.Status.Applicability.SHA256 {
		t.Fatal("fixture: the restored inputs differ from the frozen ones")
	}
	for range 3 {
		cur, _ = e.derive("rep")
		wantBasis(t, cur, v1alpha1.BasisUnknown, first)
		wantGap(t, cur.Basis, lost, restored)
		if !strings.Contains(cur.Basis.Reason, "present inputs could not be read from") || cur.Basis.ChangedAt != nil {
			t.Fatalf("basis %+v", cur.Basis)
		}
		e.now = e.now.Add(time.Minute)
	}
	if got := observability.LatestClosed(uid, e.runs()); !equalJSON(got, history) {
		t.Fatalf("the history changed: %+v, was %+v", got, history)
	}

	// Runs this process started before the gap, during it and in the
	// restoration's second conclude later: none restores usability.
	for i, c := range []struct {
		name    string
		started time.Time
	}{
		{"started-before", lost.Add(-30 * time.Second)},
		{"started-during", lost.Add(30 * time.Second)},
		{"started-in-restore-second", restored.Add(500 * time.Millisecond)},
	} {
		r := e.startedAt(base, c.name, time.Duration(i+1)*time.Hour, c.started)
		cur, _ = e.derive("rep")
		wantBasis(t, cur, v1alpha1.BasisUnknown, r.Name)
		wantGap(t, cur.Basis, lost, restored)
		if !strings.Contains(cur.Basis.Reason, "after "+restored.Format(time.RFC3339)) {
			t.Fatalf("%s: reason %q", c.name, cur.Basis.Reason)
		}
	}

	// A restart keeps the recorded gap.
	recorded := cur.Basis.ContinuityLost.DeepCopy()
	e.newProcess()
	cur, _ = e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisUnknown, "started-in-restore-second")
	if !equalJSON(cur.Basis.ContinuityLost, recorded) {
		t.Fatalf("the restart changed the gap: %+v, was %+v", cur.Basis.ContinuityLost, recorded)
	}

	// A run that started after the restoration concludes: Usable, and the
	// gap stays recorded for runs that conclude later.
	after := e.startedAt(base, "started-after", 4*time.Hour, restored.Add(time.Second))
	cur, _ = e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisUsable, after.Name)
	if !equalJSON(cur.Basis.ContinuityLost, recorded) || cur.Outcomes != after.Status.Summary.Outcomes {
		t.Fatalf("usable basis %+v %+v", cur.Basis, cur.Outcomes)
	}
	// A run that started during the gap and concludes after it is newer,
	// but never restores usability.
	late := e.startedAt(base, "late-from-the-gap", 5*time.Hour, lost.Add(45*time.Second))
	cur, _ = e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisUnknown, late.Name)

	if n := e.providerCalls(); n != calls {
		t.Fatalf("the derivation reached the provider: %d calls, want %d", n, calls)
	}
}

// An open gap survives a restart. The new process, with empty memory,
// records the restoration when it first reads the inputs: a run it
// started before then does not restore usability, and a run it started
// after does. A run the new process starts is Changed, not Usable, when
// its inputs differ: the normal checks still apply.
func TestLastAssessmentOpenGapSurvivesRestart(t *testing.T) {
	e, first := freshExtEnv(t)
	base := e.run(first)
	cur, _ := e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisUsable, first)

	restore := unreadable(e.runEnv)
	e.now = e.now.Add(time.Minute)
	lost := e.now.UTC().Truncate(time.Second)
	cur, _ = e.derive("rep")
	wantGap(t, cur.Basis, lost, time.Time{})

	// The controller restarts while the gap is open; the new process can
	// read the inputs, and starts a run before it first derives.
	restore()
	e.newProcess()
	e.now = e.now.Add(time.Minute)
	early := e.startedAt(base, "early", time.Hour, e.now)
	e.now = e.now.Add(time.Minute)
	restored := e.now.UTC().Truncate(time.Second)
	cur, _ = e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisUnknown, early.Name)
	wantGap(t, cur.Basis, lost, restored)

	// A run that started after the restoration with other inputs: Changed.
	changed := e.startedAt(base, "changed", 2*time.Hour, restored.Add(time.Second))
	moveOut(t, e.c)
	cur, _ = e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisChanged, changed.Name)

	// A run with the present inputs that started after the restoration.
	later := e.startedAt(base, "later", 3*time.Hour, e.now.Add(time.Second))
	cur, _ = e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisUsable, later.Name)
	wantGap(t, cur.Basis, lost, restored)
}

// The gap bookkeeping: an unreadable observation opens a gap unless one is
// open; the first readable one records the restoration, never before the
// gap's start (another process's clock); the more restrictive of two
// records wins, so a failed status write never loses a gap this process
// observed; only a collection start in a later second qualifies.
func TestContinuityGapBookkeeping(t *testing.T) {
	t0 := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	at := func(d time.Duration) metav1.Time { return metav1.NewTime(t0.Add(d)) }
	open := trackGap(nil, false, t0.Add(300*time.Millisecond))
	if open == nil || !open.Since.Equal(ptr(at(0))) || open.Restored != nil {
		t.Fatalf("opened %+v", open)
	}
	if g := trackGap(open, false, t0.Add(time.Minute)); !equalJSON(g, open) {
		t.Fatalf("an open gap moved: %+v", g)
	}
	if g := trackGap(nil, true, t0); g != nil {
		t.Fatalf("a readable observation opened a gap: %+v", g)
	}
	closed := trackGap(open, true, t0.Add(2*time.Minute))
	if !closed.Since.Equal(ptr(at(0))) || closed.Restored == nil || !closed.Restored.Equal(ptr(at(2*time.Minute))) {
		t.Fatalf("restored %+v", closed)
	}
	if g := trackGap(closed, true, t0.Add(time.Hour)); !equalJSON(g, closed) {
		t.Fatalf("a restored gap moved: %+v", g)
	}
	if g := trackGap(closed, false, t0.Add(time.Hour)); !g.Since.Equal(ptr(at(time.Hour))) || g.Restored != nil {
		t.Fatalf("a newer gap did not replace the record: %+v", g)
	}
	if g := trackGap(open, true, t0.Add(-time.Minute)); g.Restored == nil || g.Restored.Before(&g.Since) {
		t.Fatalf("restored before since: %+v", g)
	}

	// The status write of the open gap failed: memory keeps it.
	var c basisContinuity
	c.setGap("b", open)
	if g := trackGap(laterGap(nil, c.gap("b")), true, t0.Add(2*time.Minute)); !equalJSON(g, closed) {
		t.Fatalf("a lost status write dropped the gap: %+v", g)
	}
	newer := &v1alpha1.ContinuityGap{Since: at(time.Hour), Restored: ptr(at(2 * time.Hour))}
	for _, pair := range [][2]*v1alpha1.ContinuityGap{{closed, newer}, {newer, closed}} {
		if g := laterGap(pair[0], pair[1]); g != newer {
			t.Fatalf("laterGap kept the earlier restoration: %+v", g)
		}
	}
	for _, pair := range [][2]*v1alpha1.ContinuityGap{{newer, open}, {open, newer}} {
		if g := laterGap(pair[0], pair[1]); g != open {
			t.Fatalf("laterGap dropped an open gap: %+v", g)
		}
	}
	c.reset()
	if c.gap("b") != nil {
		t.Fatal("a new process remembers a gap")
	}

	run := func(started time.Duration) *v1alpha1.AssessmentRun {
		return &v1alpha1.AssessmentRun{Status: v1alpha1.AssessmentRunStatus{Window: &v1alpha1.CaptureWindow{Started: at(started)}}}
	}
	for _, x := range []struct {
		g       *v1alpha1.ContinuityGap
		started time.Duration
		want    bool
	}{
		{nil, 0, true},
		{open, time.Hour, false},
		{closed, time.Minute, false},
		{closed, 2*time.Minute + 900*time.Millisecond, false},
		{closed, 2*time.Minute + time.Second, true},
	} {
		if got := startedAfterGap(run(x.started), x.g); got != x.want {
			t.Errorf("gap %+v, started %v: %v, want %v", x.g, x.started, got, x.want)
		}
	}
}
