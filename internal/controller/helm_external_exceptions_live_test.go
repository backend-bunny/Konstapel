//go:build live

package controller

// Registered SelfService on the installed controller (owner decision
// 2026-12-11), step 15 of TestLiveHelmExternalProviders (acceptance group
// "external-providers"). A binding of the registered reporting content
// resolves; once its profile sets SelfService for the registered check the
// installed controller reports Resolved=False InvalidConfiguration naming
// the check, keeps the profile as written, and refuses new runs of the
// binding before any provider contact; the other binding of the same
// content and earlier packages are unaffected. Setting Forbidden resolves
// the binding again and its next run completes as before.

import (
	"context"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
)

func (l *live) hxRegisteredSelfService(bundle v1alpha1.BundleReference, dest *v1alpha1.EvidenceDestination, dl hxDownloader, retained, other string) {
	t := l.t
	t.Helper()
	const name = "hx-selfservice"
	p := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: v1alpha1.ComplianceProfileSpec{Bundle: bundle,
		Baseline: reportingBaseline, Policies: []v1alpha1.ProfilePolicy{{Name: hxCheck}}}}
	b := &v1alpha1.ComplianceBinding{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: v1alpha1.ComplianceBindingSpec{
		ProfileRef: v1alpha1.ProfileReference{Name: name}, Mode: v1alpha1.ModeAudit,
		NamespaceSelector: &v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"hx-runs": "bound"}}}}
	l.createWhenServed(p)
	l.createWhenServed(b)
	t.Cleanup(func() {
		l.dropRuns(name)
		_ = l.c.Delete(context.Background(), b)
		_ = l.c.Delete(context.Background(), p)
	})
	resolved := func(what string, ok func(*metav1.Condition) bool) *metav1.Condition {
		t.Helper()
		var out *metav1.Condition
		l.eventually(what, func() (bool, string) {
			got := l.binding(name)
			c := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionResolved)
			cur := &v1alpha1.ComplianceProfile{}
			_ = l.c.Get(l.ctx, client.ObjectKey{Name: name}, cur)
			if got.Status.ObservedGeneration != got.Generation || c == nil || c.ObservedGeneration != got.Generation ||
				got.Status.Profile == nil || got.Status.Profile.Generation != cur.Generation || !ok(c) {
				return false, toJSON(got.Status)
			}
			out = c
			return true, ""
		})
		return out
	}
	setEligibility := func(ex v1alpha1.ExceptionSettings) {
		t.Helper()
		if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			cur := &v1alpha1.ComplianceProfile{}
			if err := l.c.Get(l.ctx, client.ObjectKey{Name: name}, cur); err != nil {
				return err
			}
			cur.Spec.Policies[0].Exceptions = ex
			return l.c.Update(l.ctx, cur)
		}); err != nil {
			t.Fatal(err)
		}
	}

	resolved("the registered binding resolves with the default eligibility", func(c *metav1.Condition) bool { return c.Status == metav1.ConditionTrue })

	// SelfService for the registered check: rejected by the installed
	// controller, naming the check; the profile keeps what was written.
	setEligibility(v1alpha1.ExceptionSettings{Eligibility: v1alpha1.ExceptionsSelfService, MaxLifetime: &metav1.Duration{Duration: 720 * time.Hour}})
	rejected := resolved("SelfService on the registered check is InvalidConfiguration", func(c *metav1.Condition) bool {
		return c.Status == metav1.ConditionFalse && c.Reason == v1alpha1.ReasonInvalidConfiguration && strings.Contains(c.Message, `"`+hxCheck+`"`) &&
			strings.Contains(c.Message, "workload exceptions are unsupported")
	})
	cur := &v1alpha1.ComplianceProfile{}
	if err := l.c.Get(l.ctx, client.ObjectKey{Name: name}, cur); err != nil {
		t.Fatal(err)
	}
	if ex := cur.Spec.Policies[0].Exceptions; ex.Eligibility != v1alpha1.ExceptionsSelfService || ex.MaxLifetime == nil {
		t.Fatalf("the profile was rewritten: %s", toJSON(cur.Spec))
	}
	// The other binding of the same content is unaffected.
	if c := meta.FindStatusCondition(l.binding(other).Status.Conditions, v1alpha1.ConditionResolved); c == nil || c.Status != metav1.ConditionTrue {
		t.Fatalf("binding %s: %s", other, toJSON(l.binding(other).Status))
	}
	l.record("registered SelfService rejected", map[string]any{"binding": name, "resolved": rejected, "profile": cur.Spec})

	// A new run of the binding is refused before any provider contact.
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		got := l.binding(name)
		got.Spec.Assessment = &v1alpha1.BindingAssessment{Interval: "24h", CollectionTimeout: "1m",
			DestinationRef: &v1alpha1.DestinationReference{Name: dest.Name, UID: string(dest.UID)}}
		return l.c.Update(l.ctx, got)
	}); err != nil {
		t.Fatal(err)
	}
	r := l.hxFinished(name, "")
	l.hxFailed("registered SelfService", r, map[string]string{v1alpha1.ConditionScoped: ReasonProviderUnavailable})
	if c := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionScoped); !strings.Contains(c.Message, `"`+hxCheck+`"`) {
		t.Fatalf("the refused run does not name the check: %s", toJSON(r.Status))
	}
	// Packages published before are unchanged.
	if rp, err := c2p.ReplayPackage(retained); err != nil || rp.Status != c2p.Unavailable || rp.Stored.Outcomes.Pass != 1 || rp.Stored.Outcomes.Fail != 1 {
		t.Fatalf("the first package after the rejection: %+v %v", rp, err)
	}

	// Remediation: Forbidden set explicitly. The binding resolves and its
	// next run completes.
	setEligibility(v1alpha1.ExceptionSettings{Eligibility: v1alpha1.ExceptionsForbidden})
	resolved("Forbidden resolves again", func(c *metav1.Condition) bool { return c.Status == metav1.ConditionTrue })
	dl.assessment("after the registered SelfService remediation", l.hxFinished(name, l.manualRun(name, "hx-selfservice-remediated")))
}
