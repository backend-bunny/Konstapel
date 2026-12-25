package controller

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle/vendored/vendoredtest"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// The 0.7.0 upgrade (owner decisions 11 and 12, 2026-12-24). A release
// before 0.7.0 wrote profiles without spec.baseline and delivered engine
// policies whose contributions record no baseline. These tests simulate
// that state after the upgrade: the profile's baseline is cleared (the
// fake client does not apply the CRD schema of 0.7.0), and the delivered
// policies lose their baseline annotation and, where stated, name the
// historical vendored digest that 0.7.0 no longer serves.

// asDeliveredBefore070 rewrites each delivered engine policy as a release
// before 0.7.0 delivered it: no baseline annotation and, with historical,
// the historical vendored digest.
func asDeliveredBefore070(t *testing.T, c client.Client, historical bool) {
	t.Helper()
	ctx := context.Background()
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(targeting.ValidatingPolicyGVK.GroupVersion().WithKind("ValidatingPolicyList"))
	if err := c.List(ctx, list); err != nil || len(list.Items) == 0 {
		t.Fatalf("no delivered policies: %v", err)
	}
	for i := range list.Items {
		p := &list.Items[i]
		ann := p.GetAnnotations()
		delete(ann, targeting.AnnotationBaseline)
		if historical {
			ann[targeting.AnnotationBundleDigest] = vendoredtest.HistoricalDigest
		}
		p.SetAnnotations(ann)
		if err := c.Update(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
}

// clearBaseline makes the profile a profile written before 0.7.0. The CRD
// now requires spec.baseline, so c is the unvalidated client of the test
// environment: the stored profile predates the rule.
func clearBaseline(t *testing.T, c client.Client, name string) {
	t.Helper()
	p := &v1alpha1.ComplianceProfile{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: name}, p); err != nil {
		t.Fatal(err)
	}
	p.Spec.Baseline = ""
	p.Generation++
	if err := c.Update(context.Background(), p); err != nil {
		t.Fatal(err)
	}
}

func requireUnsupported(t *testing.T, r *v1alpha1.AssessmentRun, want string) {
	t.Helper()
	c := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionPublished)
	if r.Status.Phase != v1alpha1.RunFailed || c == nil || c.Status != metav1.ConditionFalse || c.Reason != ReasonUnsupportedContent ||
		!strings.Contains(c.Message, want) || !strings.Contains(c.Message, "start a new assessment") {
		t.Fatalf("run %s: phase %s Published %+v, want UnsupportedContent with %q", r.Name, r.Status.Phase, c, want)
	}
}

// A run that starts after the upgrade on a binding of a profile without
// spec.baseline, which keeps the engine policies of an earlier release,
// ends with UnsupportedContent before it freezes or publishes anything.
// It is not assessed against the current vendored content or its baseline,
// it is not retried, and it frees the binding's slot. Scheduled, manual and
// requested runs get the same result.
func TestOldContentRunAfterUpgradeIsUnsupported(t *testing.T) {
	for _, tc := range []struct {
		name       string
		historical bool
	}{{"same digest", false}, {"historical vendored digest", true}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newRunEnv(t, shortTimeout(epochBinding("audit-prod", map[string]v1alpha1.LabelValue{"environment": "production"})))
			e.deliver("audit-prod")
			asDeliveredBefore070(t, e.c, tc.historical)
			clearBaseline(t, e.raw, "baseline")
			e.deliver("audit-prod")
			if c := cond(e.binding("audit-prod"), v1alpha1.ConditionResolved); c.Reason != v1alpha1.ReasonInvalidConfiguration {
				t.Fatalf("Resolved %+v", c)
			}

			// The scheduler still creates the run: there is no pause.
			e.assess("audit-prod")
			name := e.schedule("audit-prod").ActiveRun.Name
			e.step(name)
			r := e.run(name)
			requireUnsupported(t, r, "selects no baseline")
			if r.Status.Scope != nil || r.Status.Window != nil || r.Status.Summary != nil {
				t.Fatalf("an unsupported run froze or summarized something: %+v", r.Status)
			}
			if _, err := os.Stat(e.rr.staging(r)); !os.IsNotExist(err) {
				t.Fatal("an unsupported run left staging")
			}
			// Terminal: later reconciles change nothing and publish nothing.
			before := r.Status.DeepCopy()
			e.now = a0.Add(10 * time.Minute)
			e.step(name)
			if got := e.run(name).Status; !equality.Semantic.DeepEqual(&got, before) || e.pub.Commits() != 0 {
				t.Fatalf("an unsupported run changed or published: %s", statusJSON(got))
			}
			e.assess("audit-prod")
			if s := e.schedule("audit-prod"); s.ActiveRun != nil {
				t.Fatalf("the slot was not released: %+v", s.ActiveRun)
			}

			// A requested namespace run gets a sanitized failure.
			q := &v1alpha1.AssessmentRequest{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "after-upgrade", CreationTimestamp: metav1.NewTime(e.now)},
				Spec: v1alpha1.AssessmentRequestSpec{BindingRef: v1alpha1.BindingReference{Name: "audit-prod"}}}
			if err := e.c.Create(context.Background(), q); err != nil {
				t.Fatal(err)
			}
			e.assess("audit-prod")
			rq := e.requestStatus("prod", "after-upgrade")
			if rq.Run == nil {
				t.Fatalf("request not admitted: %+v", rq)
			}
			e.step(rq.Run.Name)
			requireUnsupported(t, e.run(rq.Run.Name), "selects no baseline")
			rq = e.requestStatus("prod", "after-upgrade")
			c := meta.FindStatusCondition(rq.Conditions, v1alpha1.ConditionPublished)
			if rq.Phase != v1alpha1.RequestFailed || c == nil || c.Reason != ReasonUnsupportedContent || c.Message != requestMessages[ReasonUnsupportedContent] {
				t.Fatalf("request status %+v", rq)
			}
			if e.pub.Commits() != 0 {
				t.Fatal("an unsupported run published a package")
			}
		})
	}
}

// A profile with a baseline whose binding still holds engine policies of
// an earlier release (an in-place edit whose replacement is not ready)
// also ends a run with UnsupportedContent: the kept policies record no
// baseline, and they are not assessed under the current content.
func TestKeptPoliciesWithoutBaselineAreUnsupported(t *testing.T) {
	e := newRunEnv(t, shortTimeout(epochBinding("audit-prod", map[string]v1alpha1.LabelValue{"environment": "production"})))
	e.deliver("audit-prod")
	asDeliveredBefore070(t, e.c, false)
	// An earlier release named the policy for its own revision (targeting
	// contract version 1), so the profile's current revision is not
	// delivered and the kept policy is the applied one.
	ctx := context.Background()
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(targeting.ValidatingPolicyGVK.GroupVersion().WithKind("ValidatingPolicyList"))
	if err := e.c.List(ctx, list); err != nil || len(list.Items) != 1 {
		t.Fatalf("%v %d", err, len(list.Items))
	}
	old := list.Items[0].DeepCopy()
	ann := old.GetAnnotations()
	ann[targeting.AnnotationRevision] = "contract-1-revision"
	old.SetAnnotations(ann)
	c, _ := targeting.AppliedContribution(old.Object)
	if err := e.c.Delete(ctx, &list.Items[0]); err != nil {
		t.Fatal(err)
	}
	old.SetName(targeting.PolicyName(c))
	old.SetResourceVersion("")
	if err := e.c.Create(ctx, old); err != nil {
		t.Fatal(err)
	}
	e.assess("audit-prod")
	name := e.schedule("audit-prod").ActiveRun.Name
	// The previous revision is still applied, so the run does not wait for
	// delivery: it would assess the kept policy, and it ends instead.
	e.step(name)
	requireUnsupported(t, e.run(name), "records no baseline")
	if e.pub.Commits() != 0 {
		t.Fatal("published")
	}
}

// A run whose staged capture an earlier release froze, and that survives
// the upgrade with its staging directory, ends with UnsupportedContent at
// its next reconcile. It is not closed, exported or published with the
// current content. (With the runtime chart, staging is a per-pod emptyDir:
// an upgrade replaces the pods, and such a run ends CaptureLost instead,
// TestLostCaptureIsExplicit.)
func TestStagedOldCaptureSurvivingUpgradeIsUnsupported(t *testing.T) {
	e := newRunEnv(t, shortTimeout(epochBinding("audit-prod", map[string]v1alpha1.LabelValue{"environment": "production"})))
	e.deliver("audit-prod")
	e.assess("audit-prod")
	name := e.schedule("audit-prod").ActiveRun.Name
	e.step(name)
	r := e.run(name)
	if r.Status.Phase != v1alpha1.RunCollecting {
		t.Fatalf("phase %s", r.Status.Phase)
	}
	// Make the staged capture the capture of an earlier release.
	path := filepath.Join(e.rr.staging(r), "capture.json")
	var c collector.CaptureV2
	if err := assessment.Read(path, &c); err != nil {
		t.Fatal(err)
	}
	for i := range c.Contributions {
		c.Contributions[i].Baseline = ""
	}
	for i := range c.Subjects {
		c.Subjects[i].Baseline = ""
	}
	if err := assessment.Write(path, c); err != nil {
		t.Fatal(err)
	}
	e.restart()
	e.now = a0.Add(time.Minute)
	e.step(name)
	requireUnsupported(t, e.run(name), "frozen before the upgrade")
	e.now = a0.Add(10 * time.Minute)
	e.step(name)
	if e.run(name).Status.Phase != v1alpha1.RunFailed || e.pub.Commits() != 0 {
		t.Fatal("an unsupported staged run was finished or published")
	}
}

// Decision 12: after the upgrade a Deny binding of a profile without
// spec.baseline reports InvalidConfiguration and keeps the engine policies
// that it applied before, byte for byte: they still enforce in Deny mode,
// but the controller no longer maintains them (EngineReady is not current).
// The documented migration then adds a new profile and a new binding
// beside the old ones; the new binding resolves and applies its own
// policies with the baseline, and the old policies stay until the old
// binding is deleted. Each old policy has the old binding as its
// controller owner, so the garbage collector removes it with that binding.
func TestUpgradeKeepsDeliveredDenyPoliciesUntilMigration(t *testing.T) {
	sel := map[string]v1alpha1.LabelValue{"environment": "production"}
	e := newEnv(t, nsObj("prod", "environment", "production"), profileObj(t, "baseline", pol),
		bindingObj("deny-prod", "baseline", v1alpha1.ModeDeny, sel))
	e.reconcile("deny-prod")
	e.markAllReady()
	e.reconcile("deny-prod")
	asDeliveredBefore070(t, e.c, true)
	kept := e.policies()
	if len(kept) != 1 {
		t.Fatalf("applied %d", len(kept))
	}

	clearBaseline(t, e.raw, "baseline")
	e.reconcile("deny-prod")
	b := e.binding("deny-prod")
	if c := cond(b, v1alpha1.ConditionResolved); c.Status != metav1.ConditionFalse || c.Reason != v1alpha1.ReasonInvalidConfiguration ||
		!strings.Contains(c.Message, "no baseline is selected") {
		t.Fatalf("Resolved %+v", c)
	}
	requireNotCurrent(t, b, v1alpha1.ReasonStaleRevision)
	if !strings.Contains(cond(b, v1alpha1.ConditionEngineReady).Message, kept[0].GetName()) {
		t.Fatal("EngineReady does not name the kept policy")
	}
	got := e.policies()
	if len(got) != 1 || !equality.Semantic.DeepEqual(got[0].Object, kept[0].Object) {
		t.Fatalf("the kept Deny policy changed:\n%v\n%v", kept[0].Object, got)
	}
	if actions, _, _ := unstructured.NestedStringSlice(got[0].Object, "spec", "validationActions"); len(actions) != 1 || actions[0] != "Deny" {
		t.Fatalf("kept policy actions %v", actions)
	}
	owners := got[0].GetOwnerReferences()
	if len(owners) != 1 || owners[0].UID != b.UID || owners[0].Controller == nil || !*owners[0].Controller {
		t.Fatalf("kept policy owners %+v", owners)
	}

	// Migration: a new profile with the baseline and a new Deny binding.
	np := profileObj(t, "baseline-v2", pol)
	np.UID = "uid-baseline-v2"
	nb := bindingObj("deny-prod-v2", "baseline-v2", v1alpha1.ModeDeny, sel)
	for _, o := range []client.Object{np, nb} {
		if err := e.c.Create(context.Background(), o); err != nil {
			t.Fatal(err)
		}
	}
	e.reconcile("deny-prod-v2")
	e.markAllReady()
	e.reconcile("deny-prod-v2")
	nbs := e.binding("deny-prod-v2")
	if c := cond(nbs, v1alpha1.ConditionResolved); c.Status != metav1.ConditionTrue {
		t.Fatalf("new binding Resolved %+v", c)
	}
	if c := cond(nbs, v1alpha1.ConditionEngineReady); c.Status != metav1.ConditionTrue {
		t.Fatalf("new binding EngineReady %+v", c)
	}
	all := e.policies()
	if len(all) != 2 {
		t.Fatalf("want the kept and the new policy, have %d", len(all))
	}
	for _, p := range all {
		if p.GetName() == kept[0].GetName() {
			continue
		}
		if p.GetAnnotations()[targeting.AnnotationBaseline] != vendoredBaseline || p.GetOwnerReferences()[0].UID != nbs.UID {
			t.Fatalf("new policy %s: baseline %q owners %+v", p.GetName(), p.GetAnnotations()[targeting.AnnotationBaseline], p.GetOwnerReferences())
		}
	}
}
