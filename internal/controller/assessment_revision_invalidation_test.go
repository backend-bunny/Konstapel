package controller

import (
	"slices"
	"strings"
	"testing"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider/external/externaltest"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest/intreetest"
)

// Owner decision D2 (2026-12-17) on add-reporting-current-status: strict
// revision-based invalidation. A profile spec edit that changes the
// expected check revision (targeting.CheckRevision for in-tree checks,
// targeting.EnforcementRevision for registered ones: both hash the profile
// generation and the policy's configuration digest) makes the basis
// Changed, also when the edit means the same. Reverting the edit never
// revives the old basis. Only a new run whose recorded inputs match the
// expected revision restores Usable; a run that froze the old revision
// stays Changed. Each profile edit here advances the generation, as the
// API server does for a spec change (the fake client does not). An empty
// parameters object is no parameter for the selection (registered checks
// accept it), but it changes the configuration digest.

// revisionPath is a reporting-only binding "rep" whose profile selects
// the checks "posture" and "images", in this order, and whose first run,
// started by the env's process, completed.
type revisionPath struct {
	name  string
	start func(t *testing.T) (e *runEnv, run string, calls func() int)
}

var revisionPaths = []revisionPath{
	{"registered", func(t *testing.T) (*runEnv, string, func() int) {
		e, name := freshExtEnvWith(t, func(e *extEnv) {
			src := newFrozenReportingFor(t, externaltest.Provider+"/v1", externaltest.CheckKindName, "posture", "images")
			e.ar.Content = src
			edit(t, e.c, profileNamed("rep"), func(p *v1alpha1.ComplianceProfile) {
				p.Spec.Bundle = src.ref
				p.Spec.Policies = []v1alpha1.ProfilePolicy{{Name: "posture"}, {Name: "images"}}
			})
		})
		return e.runEnv, name, e.providerCalls
	}},
	{"in-tree", func(t *testing.T) (*runEnv, string, func() int) {
		e := newInTreeEnv(t, intreetest.ContainerRegistry(t), inTreeOptions{policies: []string{"posture", "images"}})
		name := e.started()
		if r, _ := e.published(name); r.Status.Phase != v1alpha1.RunCompleted {
			t.Fatalf("run: %+v", r.Status.Conditions)
		}
		return e.runEnv, name, func() int { return 0 }
	}},
}

// editProfile applies mutate to the profile "rep" as a spec edit.
func editProfile(t *testing.T, e *runEnv, mutate func(p *v1alpha1.ComplianceProfile)) {
	t.Helper()
	edit(t, e.c, profileNamed("rep"), func(p *v1alpha1.ComplianceProfile) {
		mutate(p)
		p.Generation++
	})
}

// stillChanged checks that the basis is Changed for run with the first
// observed changedAt kept, on repeated reconciliation.
func stillChanged(t *testing.T, e *runEnv, run string, changed *v1alpha1.CurrentBasis) {
	t.Helper()
	for range 2 {
		e.now = e.now.Add(time.Minute)
		cur, _ := e.derive("rep")
		wantBasis(t, cur, v1alpha1.BasisChanged, run)
		if !cur.Basis.ChangedAt.Equal(changed.ChangedAt) {
			t.Fatalf("changedAt moved from %v to %v", changed.ChangedAt, cur.Basis.ChangedAt)
		}
	}
}

// wantRecovery checks that only a new run whose recorded inputs match the
// present expected revision restores Usable: a newer run that froze the
// recorded inputs of the old run stays Changed.
func wantRecovery(t *testing.T, e *runEnv, run string, old *v1alpha1.RunApplicability) {
	t.Helper()
	base := e.run(run)
	after := e.now.Sub(base.Status.Window.Started.Time)
	stale := e.concluded(base, "old-revision", after+time.Minute, true, func(r *v1alpha1.AssessmentRun) { r.Status.Applicability = old.DeepCopy() })
	cur, _ := e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisChanged, stale.Name)

	rec := e.presentRecord("rep")
	if rec.SHA256 == old.SHA256 {
		t.Fatal("fixture: the expected revision equals the old one")
	}
	newer := e.concluded(base, "expected-revision", after+2*time.Minute, true, func(r *v1alpha1.AssessmentRun) { r.Status.Applicability = rec })
	cur, _ = e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisUsable, newer.Name)
	if cur.Basis.ChangedAt != nil || cur.Outcomes != newer.Status.Summary.Outcomes {
		t.Fatalf("recovered basis %+v %+v", cur.Basis, cur.Outcomes)
	}
}

func TestLastAssessmentRevisionEditsStayChanged(t *testing.T) {
	for _, path := range revisionPaths {
		t.Run(path.name, func(t *testing.T) {
			for _, c := range []struct {
				name   string
				edit   func(p *v1alpha1.ComplianceProfile)
				revert func(p *v1alpha1.ComplianceProfile)
			}{
				{"policy reordering",
					func(p *v1alpha1.ComplianceProfile) { slices.Reverse(p.Spec.Policies) },
					func(p *v1alpha1.ComplianceProfile) { slices.Reverse(p.Spec.Policies) }},
				{"omitted versus empty parameters",
					func(p *v1alpha1.ComplianceProfile) {
						p.Spec.Policies[0].Parameters = &apiextensionsv1.JSON{Raw: []byte(`{}`)}
					},
					func(p *v1alpha1.ComplianceProfile) { p.Spec.Policies[0].Parameters = nil }},
			} {
				t.Run(c.name, func(t *testing.T) {
					e, run, calls := path.start(t)
					old := e.run(run).Status.Applicability.DeepCopy()
					before := calls()
					cur, _ := e.derive("rep")
					wantBasis(t, cur, v1alpha1.BasisUsable, run)

					editProfile(t, e, c.edit)
					cur, _ = e.derive("rep")
					wantBasis(t, cur, v1alpha1.BasisChanged, run)
					if rec := e.presentRecord("rep"); rec.SHA256 == old.SHA256 {
						t.Fatal("the edit did not change the expected revision")
					}

					// The revert restores the spec values, not the revision.
					editProfile(t, e, c.revert)
					cur, _ = e.derive("rep")
					wantBasis(t, cur, v1alpha1.BasisChanged, run)
					if !strings.Contains(cur.Basis.Reason, "changed after the basis run "+run) {
						t.Fatalf("reason %q", cur.Basis.Reason)
					}
					stillChanged(t, e, run, cur.Basis)
					if rec := e.presentRecord("rep"); rec.SHA256 == old.SHA256 {
						t.Fatal("the revert restored the old expected revision")
					}
					wantRecovery(t, e, run, old)
					if n := calls(); n != before {
						t.Fatalf("the derivation reached the provider: %d calls, want %d", n, before)
					}
				})
			}

			// A change and its revert that no reconciliation observed:
			// the revision still moved, so the basis is Changed.
			t.Run("unobserved change then revert", func(t *testing.T) {
				e, run, _ := path.start(t)
				old := e.run(run).Status.Applicability.DeepCopy()
				cur, _ := e.derive("rep")
				wantBasis(t, cur, v1alpha1.BasisUsable, run)
				editProfile(t, e, func(p *v1alpha1.ComplianceProfile) { slices.Reverse(p.Spec.Policies) })
				editProfile(t, e, func(p *v1alpha1.ComplianceProfile) { slices.Reverse(p.Spec.Policies) })
				cur, _ = e.derive("rep")
				wantBasis(t, cur, v1alpha1.BasisChanged, run)
				stillChanged(t, e, run, cur.Basis)
				wantRecovery(t, e, run, old)
			})
		})
	}
}
