package controller

import (
	"context"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// trivySource serves one verified Trivy bundle by reference, and the
// vendored content otherwise.
type trivySource struct{ ref v1alpha1.BundleReference }

func (s trivySource) Content(ctx context.Context, ref v1alpha1.BundleReference) (*targeting.Content, error) {
	if ref != s.ref {
		return content.Content(ctx, ref)
	}
	deployments := []schema.GroupVersionResource{{Group: "apps", Version: "v1", Resource: "deployments"}}
	return withReportingBaseline(&targeting.Content{
		Bundle: targeting.Bundle{Name: ref.Name, Digest: ref.Digest, Provider: trivy.Contract, Policies: []targeting.BundlePolicy{
			{Name: "coverage", Scope: targeting.ScopeNamespaced, Kind: trivy.CoverageKind},
			{Name: "exposure", Scope: targeting.ScopeNamespaced, Kind: trivy.ExposureKind},
		}},
		Policies: map[string]targeting.PolicySource{
			"coverage": {Manifest: map[string]any{"apiVersion": trivy.CheckAPIVersion, "kind": "ImageScanCoverage"}, ParametersValidated: true, Resources: deployments},
			"exposure": {Manifest: map[string]any{"apiVersion": trivy.CheckAPIVersion, "kind": "ImageVulnerabilityExposure"}, ParametersValidated: true, Resources: deployments},
		},
	}), nil
}

// add-trivy-vulnerability-assessment 2.5, through the binding controller with
// a test registry that installs Trivy beside Kyverno (production does not):
// SelfService on a Trivy check makes the binding unresolved with
// InvalidConfiguration naming the check, never a silently Forbidden or
// partially applied setting; the binding delivers nothing (no engine policy,
// so nothing a Kyverno PolicyException could attach to); and once the
// profile uses the Forbidden default it resolves reporting-only. A Kyverno
// binding with SelfService over the same namespace resolves and delivers as
// before.
func TestTrivySelfServiceMakesTheBindingInvalid(t *testing.T) {
	ref := v1alpha1.BundleReference{Name: "trivy-image-checks", Digest: "sha256:" + strings.Repeat("3", 64)}
	selfService := v1alpha1.ExceptionSettings{Eligibility: v1alpha1.ExceptionsSelfService, MaxLifetime: &metav1.Duration{Duration: time.Hour}}
	tp := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "trivy", UID: "uid-trivy", Generation: 1},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: ref, Baseline: reportingBaseline, Policies: []v1alpha1.ProfilePolicy{{Name: "coverage"}, {Name: "exposure", Exceptions: selfService}}}}
	kp := profileObj(t, "kyv", pol)
	kp.Spec.Policies[0].Exceptions = selfService
	e := newEnv(t, nsObj("team", "t", "x"), tp, bindingObj("trivy", "trivy", v1alpha1.ModeAudit, nil), kp, bindingObj("kyv", "kyv", v1alpha1.ModeDeny, nil))
	e.r.Content = trivySource{ref: ref}
	reg, err := provider.New(kyverno.Contract, kyverno.Descriptor(), trivy.Descriptor())
	if err != nil {
		t.Fatal(err)
	}
	e.r.Providers = &ProviderCatalog{Reader: e.c, BuiltIn: reg}

	e.reconcile("trivy")
	b := e.binding("trivy")
	if r := cond(b, v1alpha1.ConditionResolved); r.Status != metav1.ConditionFalse || r.Reason != v1alpha1.ReasonInvalidConfiguration ||
		!strings.Contains(r.Message, `"exposure"`) || !strings.Contains(r.Message, "exception-ineligible") {
		t.Fatalf("Resolved %+v", r)
	}
	if eng := cond(b, v1alpha1.ConditionEngineReady); eng.Status == metav1.ConditionTrue {
		t.Fatalf("EngineReady %+v", eng)
	}
	if len(e.policies()) != 0 {
		t.Fatalf("engine policies %v", e.policies())
	}

	e.reconcile("kyv")
	if r := cond(e.binding("kyv"), v1alpha1.ConditionResolved); r.Status != metav1.ConditionTrue {
		t.Fatalf("Kyverno binding Resolved %+v", r)
	}
	if ps := e.policies(); len(ps) != 1 {
		t.Fatalf("Kyverno binding renders %d policies", len(ps))
	}

	cur := &v1alpha1.ComplianceProfile{}
	if err := e.c.Get(context.Background(), client.ObjectKey{Name: "trivy"}, cur); err != nil {
		t.Fatal(err)
	}
	cur.Spec.Policies[1].Exceptions = v1alpha1.ExceptionSettings{}
	cur.Generation++
	if err := e.c.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	e.reconcile("trivy")
	b = e.binding("trivy")
	if r := cond(b, v1alpha1.ConditionResolved); r.Status != metav1.ConditionTrue {
		t.Fatalf("Forbidden default: Resolved %+v", r)
	}
	if eng := cond(b, v1alpha1.ConditionEngineReady); eng.Status == metav1.ConditionTrue || eng.Reason != ReasonReportingOnly {
		t.Fatalf("Forbidden default: EngineReady %+v", eng)
	}
	if ps := e.policies(); len(ps) != 1 {
		t.Fatalf("Trivy binding delivered: %d policies", len(ps))
	}
}
