package controller

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest/intreetest"
)

// Restart and binding identity of last-assessment current status
// (add-reporting-current-status tasks 4.1 and 4.2, design Decision 7).

// coldStart removes the per-Pod staging directory and then replaces the
// assessment and run reconcilers with new instances with empty memory, as
// a new controller Pod or a new leader starts. After it, the derivation
// can read only durable records and the present cluster state.
func (e *runEnv) coldStart() {
	e.t.Helper()
	dir := e.rr.Runtime.StagingDir
	if dir == "" {
		e.t.Fatal("fixture: no staging directory")
	}
	if err := os.RemoveAll(dir); err != nil {
		e.t.Fatal(err)
	}
	e.newProcess()
	e.rr = &AssessmentRunReconciler{Client: e.c, Assess: e.ar, Runtime: e.rr.Runtime, Now: e.rr.Now, Instance: e.rr.Instance + "-next"}
	e.wantNoStaging()
}

// wantNoStaging checks that the staging directory removed by coldStart
// was neither read back into existence nor written.
func (e *runEnv) wantNoStaging() {
	e.t.Helper()
	if _, err := os.Stat(e.rr.Runtime.StagingDir); !os.IsNotExist(err) {
		e.t.Fatalf("the staging directory exists after a cold start: %v", err)
	}
}

// durableBasis is the part of a basis that durable records decide: the
// watermark, the basis run, its closure, the sticky change, the earliest
// expiry and the recorded continuity gap. The state and its reason also
// depend on this process's observation continuity.
func durableBasis(b *v1alpha1.CurrentBasis) *v1alpha1.CurrentBasis {
	d := b.DeepCopy()
	d.State, d.Reason = "", ""
	return d
}

func wantSameDurableBasis(t *testing.T, step string, got, want *v1alpha1.CurrentBasis) {
	t.Helper()
	if !equalJSON(durableBasis(got), durableBasis(want)) {
		t.Fatalf("%s: basis %+v, want the durable basis %+v", step, got, want)
	}
}

// reportingSetup is a binding "rep" whose first full-binding run, started
// by the env's process, completed.
type reportingSetup struct {
	name string
	// setup returns the env, the run and, for a registered external
	// provider, the name of its registration ("" for in-tree).
	setup func(t *testing.T) (e *runEnv, run, registration string)
}

var reportingSetups = []reportingSetup{
	{name: "registered", setup: func(t *testing.T) (*runEnv, string, string) {
		e, name := freshExtEnv(t)
		return e.runEnv, name, e.ap.Name
	}},
	{name: "in-tree", setup: func(t *testing.T) (*runEnv, string, string) {
		e := newInTreeEnv(t, intreetest.ContainerRegistry(t), inTreeOptions{})
		name := e.started()
		if r, _ := e.published(name); r.Status.Phase != v1alpha1.RunCompleted {
			t.Fatalf("run: %+v", r.Status.Conditions)
		}
		return e.runEnv, name, ""
	}},
}

func setMaxEvidenceAge(t *testing.T, e *runEnv, age v1alpha1.Duration) {
	t.Helper()
	edit(t, e.c, bindingRef("rep"), func(b *v1alpha1.ComplianceBinding) {
		if b.Spec.Assessment == nil {
			b.Spec.Assessment = &v1alpha1.BindingAssessment{}
		}
		b.Spec.Assessment.MaxEvidenceAge = age
		b.Generation++
	})
}

// 4.1: a restart before the expiry reconstructs the same durable basis
// and the earliest expiry from the binding status and the runs, with the
// staging directory removed. Equal present inputs are not proof of
// uninterrupted observation: the basis is Unknown, also while the
// provider does not resolve, until a run the new process starts concludes.
func TestRestartReconstructsTheDurableBasis(t *testing.T) {
	for _, c := range reportingSetups {
		t.Run(c.name, func(t *testing.T) {
			e, name, registration := c.setup(t)
			run := e.run(name)
			uid := e.bindingNamed("rep").UID
			cur, _ := e.derive("rep")
			wantBasis(t, cur, v1alpha1.BasisUsable, name)
			first := cur.NextExpiry.Time
			if !first.After(e.now) {
				t.Fatalf("fixture: expiry %v is not after %v", first, e.now)
			}

			// A temporary shorter limit keeps an earliest expiry that only
			// the binding status records: the run's records give a later one.
			oldest := run.Status.Summary.OldestEvaluation.Time
			kept := e.now.Add(first.Sub(e.now) / 2).Truncate(time.Minute)
			original := v1alpha1.Duration("")
			if a := e.bindingNamed("rep").Spec.Assessment; a != nil {
				original = a.MaxEvidenceAge
			}
			setMaxEvidenceAge(t, e, v1alpha1.Duration(kept.Sub(oldest).String()))
			cur, _ = e.derive("rep")
			wantBasis(t, cur, v1alpha1.BasisUsable, name)
			setMaxEvidenceAge(t, e, original)
			cur, _ = e.derive("rep")
			wantBasis(t, cur, v1alpha1.BasisUsable, name)
			if !cur.NextExpiry.Time.Equal(kept) || !kept.After(e.now) || !kept.Before(first) {
				t.Fatalf("fixture: expiry %v, want the kept %v between %v and %v", cur.NextExpiry, kept, e.now, first)
			}
			before := cur.Basis.DeepCopy()
			if rec := e.presentRecord("rep"); rec.SHA256 != run.Status.Applicability.SHA256 || rec.Version != run.Status.Applicability.Version {
				t.Fatal("fixture: the present inputs differ from the basis run's")
			}

			e.coldStart()
			if _, ok := e.ar.continuity.lookup(string(run.UID)); ok {
				t.Fatal("the new instance has memory of the old process")
			}
			for _, step := range []string{"first", "repeated"} {
				cur, res := e.derive("rep")
				wantBasis(t, cur, v1alpha1.BasisUnknown, name)
				wantSameDurableBasis(t, step, cur.Basis, before)
				if !cur.Basis.EarliestExpiry.Time.Equal(kept) || !strings.Contains(cur.Basis.Reason, "continuously") {
					t.Fatalf("%s: basis %+v", step, cur.Basis)
				}
				wantRequeueAt(t, res, uid, e.now, kept)
				e.wantNoStaging()
				e.now = e.now.Add(time.Minute)
			}

			if registration != "" {
				// The provider identity cannot be established: Unknown, with
				// the same durable basis; its return keeps Unknown.
				ap := &v1alpha1.AssessmentProvider{}
				if err := e.c.Get(context.Background(), clientKey(registration), ap); err != nil {
					t.Fatal(err)
				}
				if err := e.c.Delete(context.Background(), ap); err != nil {
					t.Fatal(err)
				}
				cur, _ = e.derive("rep")
				wantBasis(t, cur, v1alpha1.BasisUnknown, name)
				// The window in which the inputs cannot be read is recorded
				// (owner decision B); the rest of the basis stays durable.
				if g := cur.Basis.ContinuityLost; g == nil || g.Restored != nil {
					t.Fatalf("no open continuity gap: %+v", g)
				}
				before.ContinuityLost = cur.Basis.ContinuityLost.DeepCopy()
				wantSameDurableBasis(t, "no registration", cur.Basis, before)
				if !strings.Contains(cur.Basis.Reason, "does not resolve its provider") {
					t.Fatalf("reason %q", cur.Basis.Reason)
				}
				ap.ResourceVersion = ""
				if err := e.c.Create(context.Background(), ap); err != nil {
					t.Fatal(err)
				}
				cur, _ = e.derive("rep")
				wantBasis(t, cur, v1alpha1.BasisUnknown, name)
				if g := cur.Basis.ContinuityLost; g == nil || g.Restored == nil || !g.Since.Equal(&before.ContinuityLost.Since) {
					t.Fatalf("the restoration is not recorded: %+v", g)
				}
				before.ContinuityLost = cur.Basis.ContinuityLost.DeepCopy()
				wantSameDurableBasis(t, "registration returned", cur.Basis, before)
				e.wantNoStaging()
			}

			// New evidence resolves the uncertainty: a run the new process
			// started (after any recorded restoration) concludes.
			newer := e.concluded(run, "newer", e.now.Sub(run.Status.Window.Started.Time)+time.Minute, true, func(r *v1alpha1.AssessmentRun) { r.Status.Applicability = e.presentRecord("rep") })
			cur, _ = e.derive("rep")
			wantBasis(t, cur, v1alpha1.BasisUsable, newer.Name)
		})
	}
}

// 4.1: an expiry that passed while no controller ran is Expired at the
// first reconciliation of a new instance, whether or not the old process
// reconciled the binding after the closure, and is never requeued at the
// passed time.
func TestRestartAfterTheExpiryIsExpired(t *testing.T) {
	for _, reconciled := range []bool{true, false} {
		t.Run(map[bool]string{true: "reconciled before", false: "not reconciled after closure"}[reconciled], func(t *testing.T) {
			e, name := freshExtEnv(t)
			uid := e.bindingNamed("rep").UID
			expiry := e.run(name).Status.Summary.OldestEvaluation.Add(2 * time.Hour)
			if reconciled {
				cur, _ := e.derive("rep")
				wantBasis(t, cur, v1alpha1.BasisUsable, name)
			} else if b := e.bindingNamed("rep").Status.Assessment.Current.Basis; b.EarliestExpiry != nil || b.Run != nil {
				t.Fatalf("fixture: the binding was reconciled after the closure: %+v", b)
			}

			e.coldStart()
			for _, at := range []time.Time{expiry.Add(3 * time.Hour), expiry.Add(4 * time.Hour)} {
				e.now = at
				cur, res := e.derive("rep")
				wantBasis(t, cur, v1alpha1.BasisExpired, name)
				switch {
				case cur.NextExpiry == nil || !cur.NextExpiry.Time.Equal(expiry):
					t.Fatalf("at %v: nextExpiry %v, want %v", at, cur.NextExpiry, expiry)
				case cur.Basis.EarliestExpiry == nil || !cur.Basis.EarliestExpiry.Time.Equal(expiry):
					t.Fatalf("at %v: earliest expiry %v, want %v", at, cur.Basis.EarliestExpiry, expiry)
				}
				wantRecheckOnly(t, res, uid)
				e.wantNoStaging()
			}
		})
	}
	t.Run("at the expiry", func(t *testing.T) {
		e, name := freshExtEnv(t)
		expiry := e.run(name).Status.Summary.OldestEvaluation.Add(2 * time.Hour)
		e.coldStart()
		e.now = expiry
		cur, _ := e.derive("rep")
		wantBasis(t, cur, v1alpha1.BasisExpired, name)
	})
}

// 4.1: an observed Changed stays Changed after a restart, also when the
// inputs returned before it, with the first changedAt kept.
func TestRestartKeepsAnObservedChange(t *testing.T) {
	e, name := freshExtEnv(t)
	changed := wantChanged(t, e.runEnv, name, e.providerCalls, func() { moveOut(t, e.c) })
	edit(t, e.c, namespaceNamed("team-b"), func(ns *corev1.Namespace) { ns.Labels["team"] = "yes" })
	if rec := e.presentRecord("rep"); rec.SHA256 != e.run(name).Status.Applicability.SHA256 {
		t.Fatal("fixture: the inputs did not return")
	}
	cur, _ := e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisChanged, name)
	before := cur.Basis.DeepCopy()
	for i := range 2 {
		e.coldStart()
		cur, _ = e.derive("rep")
		wantBasis(t, cur, v1alpha1.BasisChanged, name)
		wantSameDurableBasis(t, "restart", cur.Basis, before)
		if !cur.Basis.ChangedAt.Equal(changed.ChangedAt) {
			t.Fatalf("restart %d: changedAt %v, want %v", i, cur.Basis.ChangedAt, changed.ChangedAt)
		}
		e.wantNoStaging()
	}
}

// 4.1: a leader change between the closure of the basis run and the next
// reconciliation of the binding derives the same durable basis that the
// old leader would have derived; only the new leader's lack of observation
// continuity makes it Unknown. A further leader change derives it again
// and rewrites nothing.
func TestLeaderChangeAfterClosureDerivesTheSameBasis(t *testing.T) {
	for _, c := range reportingSetups {
		t.Run(c.name, func(t *testing.T) {
			e, name, _ := c.setup(t)
			ctx := context.Background()
			b := e.bindingNamed("rep")
			if a := b.Status.Assessment; a != nil && a.Current != nil && a.Current.Basis != nil && a.Current.Basis.Run != nil {
				t.Fatalf("fixture: the binding was reconciled after the closure: %+v", a.Current.Basis)
			}
			old := e.ar
			kind, why, err := old.reportingContract(ctx, b)
			if err != nil {
				t.Fatal(err)
			}
			// What the old leader would have derived, without writing it.
			was, err := old.lastAssessment(ctx, b, e.now, kind, why)
			if err != nil {
				t.Fatal(err)
			}
			wantBasis(t, was, v1alpha1.BasisUsable, name)
			if was.Basis.EarliestExpiry == nil || was.Basis.Watermark == nil {
				t.Fatalf("old leader basis %+v", was.Basis)
			}

			e.coldStart()
			cur, _ := e.derive("rep")
			wantBasis(t, cur, v1alpha1.BasisUnknown, name)
			wantSameDurableBasis(t, "new leader", cur.Basis, was.Basis)
			if !strings.Contains(cur.Basis.Reason, "continuously") {
				t.Fatalf("reason %q", cur.Basis.Reason)
			}
			rv := e.bindingNamed("rep").ResourceVersion

			e.coldStart()
			again, _ := e.derive("rep")
			wantBasis(t, again, v1alpha1.BasisUnknown, name)
			wantSameDurableBasis(t, "next leader", again.Basis, was.Basis)
			if e.bindingNamed("rep").ResourceVersion != rv {
				t.Fatal("a further leader change rewrote the same basis")
			}
			e.wantNoStaging()
		})
	}
}

// 4.2: a binding deleted with closed runs and created again under the same
// name is a new object. It reports NoAssessment, never the old object's
// runs, watermark or Changed record, also after a restart and while its
// own first run is in progress, until its own full-binding run closes; then
// it is Usable from that run only. The old object's metric series
// disappear with it, and the new object's start without values.
func TestRecreatedBindingStartsWithoutTheOldIdentity(t *testing.T) {
	e, first := freshExtEnv(t)
	ctx := context.Background()
	oldUID := e.bindingNamed("rep").UID

	// The old object has a closed basis, a later closed run and an
	// observed change that stays sticky after the inputs return.
	later := e.concluded(e.run(first), "later", time.Minute, true, nil)
	wantChanged(t, e.runEnv, later.Name, e.providerCalls, func() { moveOut(t, e.c) })
	edit(t, e.c, namespaceNamed("team-b"), func(ns *corev1.Namespace) { ns.Labels["team"] = "yes" })
	cur, _ := e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisChanged, later.Name)
	m := assessmentMetrics(t, e.runEnv, e.now)
	if m[`konstapel_binding_last_closed_timestamp_seconds{binding="rep"}`] != ts(later.Status.Window.Closed.Time) ||
		m[`konstapel_binding_assessment_status{binding="rep",status="known",view="latest_closed"}`] != 1 {
		t.Fatalf("fixture: the old object's series %v", m)
	}

	// The binding is deleted; its runs stay (they have no owner reference
	// and a retention finalizer).
	old := e.bindingNamed("rep")
	if err := e.c.Delete(ctx, old); err != nil {
		t.Fatal(err)
	}
	if n := len(e.runs()); n < 2 {
		t.Fatalf("fixture: %d runs left", n)
	}
	m = assessmentMetrics(t, e.runEnv, e.now)
	for k := range m {
		if strings.Contains(k, `binding="rep"`) {
			t.Errorf("a series of the deleted object remains: %s", k)
		}
	}

	// It is created again under the same name, with a new UID and an
	// empty status.
	again := &v1alpha1.ComplianceBinding{ObjectMeta: metav1.ObjectMeta{Name: "rep", UID: types.UID("uid-rep-recreated"), Generation: 1,
		Labels: old.Labels, Annotations: old.Annotations}, Spec: *old.Spec.DeepCopy()}
	if err := e.c.Create(ctx, again); err != nil {
		t.Fatal(err)
	}
	newUID := e.bindingNamed("rep").UID
	if newUID == oldUID {
		t.Fatal("fixture: the recreated binding has the old UID")
	}
	// A closed run that carries the new object's label but records the
	// old object never becomes a candidate.
	e.concluded(e.run(first), "mislabelled", 2*time.Minute, false, func(r *v1alpha1.AssessmentRun) {
		r.Labels[LabelRunBinding] = string(newUID)
		r.Status.Applicability = nil
	})

	wantNoAssessment := func(step string) {
		t.Helper()
		cur, basis := e.currentOf("rep")
		wantBasis(t, cur, v1alpha1.BasisNoAssessment, "")
		if basis.Watermark != nil || basis.ChangedAt != nil || basis.EarliestExpiry != nil || basis.Closed != nil {
			t.Fatalf("%s: the new object inherited %+v", step, basis)
		}
		m := assessmentMetrics(t, e.runEnv, e.now)
		if m[`konstapel_binding_assessment_status{binding="rep",status="unknown",view="current"}`] != 1 ||
			m[`konstapel_binding_assessment_status{binding="rep",status="no_assessment",view="latest_closed"}`] != 1 {
			t.Fatalf("%s: the new object's status series %v", step, m)
		}
		for k := range m {
			if !strings.Contains(k, `binding="rep"`) {
				continue
			}
			for _, valued := range []string{"konstapel_binding_assessment_checks{", "konstapel_binding_assessment_complete{",
				"konstapel_binding_oldest_evaluation_timestamp_seconds{", "konstapel_binding_current_evidence_expiry_timestamp_seconds{",
				"konstapel_binding_last_closed_timestamp_seconds{", "konstapel_binding_snapshot_collection_started_timestamp_seconds{",
				"konstapel_binding_current_basis_closed_timestamp_seconds{"} {
				if strings.HasPrefix(k, valued) {
					t.Errorf("%s: the new object has the value %s = %v", step, k, m[k])
				}
			}
		}
	}

	// The first reconciliation plans the new object's run and derives
	// NoAssessment; so does a restarted controller.
	e.assess("rep")
	wantNoAssessment("recreated")
	e.newProcess()
	e.assess("rep")
	wantNoAssessment("restarted")
	s := e.schedule("rep")
	if s.ActiveRun == nil {
		t.Fatalf("no run admitted for the new object: %+v", s)
	}
	name := s.ActiveRun.Name
	e.step(name)
	if r := e.run(name); r.Labels[LabelRunBinding] != string(newUID) || r.Status.Binding == nil || r.Status.Binding.UID != string(newUID) {
		t.Fatalf("the new run %s is not the new object's: %v %+v", name, r.Labels, r.Status.Binding)
	}
	e.assess("rep")
	wantNoAssessment("in progress")

	// Its own run closes: Usable from that run only.
	r, _ := e.published(name)
	if r.Status.Phase != v1alpha1.RunCompleted {
		t.Fatalf("the new object's run: %+v", r.Status.Conditions)
	}
	cur, _ = e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisUsable, name)
	switch b := cur.Basis; {
	case b.Run.UID != string(r.UID) || b.Watermark == nil || b.Watermark.Run.UID != string(r.UID) || b.ChangedAt != nil:
		t.Fatalf("basis %+v", b)
	case cur.Evidence != r.Status.Summary.Evidence || cur.Outcomes != r.Status.Summary.Outcomes || !cur.OldestEvaluation.Equal(r.Status.Summary.OldestEvaluation):
		t.Fatalf("current %+v %+v, run %+v", cur.Evidence, cur.Outcomes, r.Status.Summary)
	}
	m = assessmentMetrics(t, e.runEnv, e.now)
	if m[`konstapel_binding_last_closed_timestamp_seconds{binding="rep"}`] != ts(r.Status.Window.Closed.Time) ||
		m[`konstapel_binding_snapshot_collection_started_timestamp_seconds{binding="rep"}`] != ts(r.Status.Window.Started.Time) ||
		m[`konstapel_binding_assessment_status{binding="rep",status="known",view="current"}`] != 1 {
		t.Fatalf("the new object's series %v", m)
	}
}
