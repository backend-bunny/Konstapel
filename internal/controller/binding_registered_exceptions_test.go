package controller

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider/external/externaltest"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// registeredChecks serves one verified reporting-only bundle of the
// registered example contract with the named checks, and the vendored
// content otherwise.
type registeredChecks struct {
	ref    v1alpha1.BundleReference
	checks []string
}

func (s registeredChecks) Content(ctx context.Context, ref v1alpha1.BundleReference) (*targeting.Content, error) {
	if ref != s.ref {
		return content.Content(ctx, ref)
	}
	c := &targeting.Content{Bundle: targeting.Bundle{Name: ref.Name, Digest: ref.Digest, Provider: externaltest.Provider + "/v1"},
		Policies: map[string]targeting.PolicySource{}}
	for _, name := range s.checks {
		c.Bundle.Policies = append(c.Bundle.Policies, targeting.BundlePolicy{Name: name, Scope: targeting.ScopeNamespaced, Kind: externaltest.CheckKindName})
		c.Policies[name] = targeting.PolicySource{Manifest: map[string]any{"apiVersion": "reporting.example.io/v1", "kind": "Posture"},
			ParametersValidated: true, Resources: []schema.GroupVersionResource{{Group: "apps", Version: "v1", Resource: "deployments"}}}
	}
	return withReportingBaseline(c), nil
}

// Owner decision 2026-12-11, through the binding controller with the
// production registry and a Ready registration: SelfService on a
// registered reporting check makes the binding Resolved=False
// InvalidConfiguration naming exactly that check, and is never rewritten,
// ignored or treated as Forbidden; its Forbidden and unset siblings still
// contribute. A Kyverno Deny binding with SelfService over the same
// namespace keeps resolving, and its applied engine policies are never
// touched. Removing the setting, or setting Forbidden, resolves the
// binding again, and the verdict is never cached.
func TestRegisteredSelfServiceIsInvalidConfiguration(t *testing.T) {
	ref := v1alpha1.BundleReference{Name: "reporting-checks", Digest: "sha256:" + strings.Repeat("3", 64)}
	selfService := v1alpha1.ExceptionSettings{Eligibility: v1alpha1.ExceptionsSelfService, MaxLifetime: &metav1.Duration{Duration: time.Hour}}
	rp := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "rep", UID: "uid-rep", Generation: 1},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: ref, Baseline: reportingBaseline, Policies: []v1alpha1.ProfilePolicy{
			{Name: "self", Exceptions: selfService},
			{Name: "forbidden", Exceptions: v1alpha1.ExceptionSettings{Eligibility: v1alpha1.ExceptionsForbidden}},
			{Name: "unset"},
		}}}
	kp := profileObj(t, "kyv", pol)
	kp.Spec.Policies[0].Exceptions = selfService
	e := newEnv(t, nsObj("team", "t", "x"), rp, bindingObj("rep", "rep", v1alpha1.ModeAudit, nil), kp, bindingObj("kyv", "kyv", v1alpha1.ModeDeny, nil),
		readyRegistration())
	e.r.Content = registeredChecks{ref: ref, checks: []string{"self", "forbidden", "unset"}}
	e.r.Providers = &ProviderCatalog{Reader: e.c, BuiltIn: installed.Registry(), External: true, Now: func() time.Time { return providersNow }}

	// The Kyverno binding's applied, Ready enforcement.
	e.reconcile("kyv")
	e.markAllReady()
	e.reconcile("kyv")
	applied := func() []string {
		var out []string
		for _, p := range e.policies() {
			out = append(out, p.GetName()+"@"+p.GetResourceVersion())
		}
		return out
	}
	kyverno := applied()
	if len(kyverno) != 1 || cond(e.binding("kyv"), v1alpha1.ConditionEngineReady).Status != metav1.ConditionTrue {
		t.Fatalf("Kyverno binding: %v %+v", kyverno, e.binding("kyv").Status)
	}
	kyvStatus := e.binding("kyv").Status

	profile := func() *v1alpha1.ComplianceProfile {
		p := &v1alpha1.ComplianceProfile{}
		if err := e.c.Get(context.Background(), client.ObjectKey{Name: "rep"}, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	rejected := func(step string) {
		t.Helper()
		before := profile()
		e.reconcile("rep")
		b := e.binding("rep")
		r := cond(b, v1alpha1.ConditionResolved)
		if r.Status != metav1.ConditionFalse || r.Reason != v1alpha1.ReasonInvalidConfiguration || !strings.Contains(r.Message, `"self"`) ||
			!strings.Contains(r.Message, "exception-ineligible") || !strings.Contains(r.Message, "workload exceptions are unsupported") ||
			strings.Contains(r.Message, `"forbidden"`) || strings.Contains(r.Message, `"unset"`) {
			t.Fatalf("%s: Resolved %+v", step, r)
		}
		if eng := cond(b, v1alpha1.ConditionEngineReady); eng.Status == metav1.ConditionTrue {
			t.Fatalf("%s: EngineReady %+v", step, eng)
		}
		// The Forbidden and unset siblings still contribute.
		if b.Status.TargetCount == nil || *b.Status.TargetCount != 1 || b.Status.ConfigurationRevision == "" {
			t.Fatalf("%s: targets %v, revision %q", step, b.Status.TargetCount, b.Status.ConfigurationRevision)
		}
		// Nothing is rewritten: the profile keeps the rejected setting.
		after := profile()
		if after.ResourceVersion != before.ResourceVersion || after.Spec.Policies[0].Exceptions.Eligibility != v1alpha1.ExceptionsSelfService {
			t.Fatalf("%s: profile rewritten: %+v", step, after.Spec)
		}
		// Applied Kyverno enforcement is untouched and keeps resolving.
		if got := applied(); !slices.Equal(got, kyverno) {
			t.Fatalf("%s: engine policies %v, want %v", step, got, kyverno)
		}
		e.reconcile("kyv")
		if got := e.binding("kyv").Status; !conditionsEqual(got.Conditions, kyvStatus.Conditions) || !slices.Equal(applied(), kyverno) {
			t.Fatalf("%s: Kyverno binding changed: %+v", step, got)
		}
	}
	resolved := func(step string) {
		t.Helper()
		e.reconcile("rep")
		b := e.binding("rep")
		if r := cond(b, v1alpha1.ConditionResolved); r.Status != metav1.ConditionTrue {
			t.Fatalf("%s: Resolved %+v", step, r)
		}
		if eng := cond(b, v1alpha1.ConditionEngineReady); eng.Status == metav1.ConditionTrue || eng.Reason != ReasonReportingOnly {
			t.Fatalf("%s: EngineReady %+v", step, eng)
		}
		if got := applied(); !slices.Equal(got, kyverno) {
			t.Fatalf("%s: engine policies %v", step, got)
		}
	}
	setSelf := func(ex v1alpha1.ExceptionSettings) {
		t.Helper()
		p := profile()
		p.Spec.Policies[0].Exceptions = ex
		p.Generation++
		if err := e.c.Update(context.Background(), p); err != nil {
			t.Fatal(err)
		}
	}

	rejected("SelfService")
	setSelf(v1alpha1.ExceptionSettings{Eligibility: v1alpha1.ExceptionsForbidden})
	resolved("Forbidden set explicitly")
	setSelf(selfService)
	rejected("SelfService again")
	setSelf(v1alpha1.ExceptionSettings{})
	resolved("setting removed, Forbidden by default")
}

// conditionsEqual compares conditions without their transition times.
func conditionsEqual(a, b []metav1.Condition) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		x.LastTransitionTime, y.LastTransitionTime = metav1.Time{}, metav1.Time{}
		if x != y {
			return false
		}
	}
	return true
}
