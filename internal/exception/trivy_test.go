package exception

import (
	"context"
	"strings"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// add-trivy-vulnerability-assessment 2.5: workload-selector
// ComplianceExceptions are Kyverno-only. One naming a Trivy check is refused
// at admission whatever eligibility the Trivy profile sets, so no acceptance
// is recorded and nothing downstream (a Kyverno PolicyException, a Trivy
// outcome) can depend on it; a Kyverno exception in the same namespace is
// admitted exactly as before.

// The Trivy contract and kinds are trivy.Contract, trivy.CoverageKind and
// trivy.ExposureKind, spelled out: importing the provider here would put
// this package in the CI test closure of every provider dependency
// (scripts/ci/test_scope.py).
const (
	trivyDigest       = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
	trivyExposure     = "trivy-image-vulnerability-exposure"
	trivyCoverage     = "trivy-image-scan-coverage"
	trivyContract     = "konstapel-trivy/v1"
	trivyCoverageKind = "trivy.konstapel.io/v1/ImageScanCoverage"
	trivyExposureKind = "trivy.konstapel.io/v1/ImageVulnerabilityExposure"
)

// trivyContent serves verified Trivy content, as OCIContent states it (the
// konstapel-trivy/v1 contract and each check's kind), beside the Kyverno
// example content.
type trivyContent struct{}

func (trivyContent) Content(ctx context.Context, ref v1alpha1.BundleReference) (*targeting.Content, error) {
	if ref.Digest != trivyDigest {
		return content{}.Content(ctx, ref)
	}
	return &targeting.Content{Bundle: targeting.Bundle{Name: ref.Name, Digest: trivyDigest, Provider: trivyContract,
		Policies: []targeting.BundlePolicy{
			{Name: trivyCoverage, Scope: targeting.ScopeNamespaced, Kind: trivyCoverageKind},
			{Name: trivyExposure, Scope: targeting.ScopeNamespaced, Kind: trivyExposureKind},
		},
		Baselines: []targeting.BundleBaseline{{Name: testBaseline, Policies: []string{trivyCoverage, trivyExposure}}}}}, nil
}

func trivyProfile(ex v1alpha1.ExceptionSettings) *v1alpha1.ComplianceProfile {
	p := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "trivy", UID: types.UID("p-trivy"), Generation: 1}}
	p.Spec.Bundle = v1alpha1.BundleReference{Name: "trivy-image-checks", Digest: trivyDigest}
	p.Spec.Baseline = testBaseline
	p.Spec.Policies = []v1alpha1.ProfilePolicy{{Name: trivyCoverage, Exceptions: ex}, {Name: trivyExposure, Exceptions: ex}}
	return p
}

func TestTrivyChecksRefuseWorkloadExceptions(t *testing.T) {
	for name, ex := range map[string]v1alpha1.ExceptionSettings{
		"unset":       {},
		"Forbidden":   {Eligibility: v1alpha1.ExceptionsForbidden},
		"SelfService": {Eligibility: v1alpha1.ExceptionsSelfService, MaxLifetime: &metav1.Duration{Duration: 720 * time.Hour}},
	} {
		t.Run(name, func(t *testing.T) {
			tb := binding("trivy", "trivy", nil)
			tb.Spec.Mode = v1alpha1.ModeAudit
			c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-a", UID: "ns-a-1"}},
				profile("self-service", v1alpha1.ExceptionsSelfService, 720*time.Hour), binding("baseline", "self-service", nil),
				trivyProfile(ex), tb,
			).Build()
			m, v := NewHandlers(scheme(t), c, trivyContent{}, cluster, historyNamespace, nil)
			m.Now = func() time.Time { return t0 }
			v.Now = m.Now

			for _, check := range []string{trivyCoverage, trivyExposure} {
				obj := exceptionObj("team-a", 1, nil)
				obj.Spec.Policy = check
				resp := m.Handle(context.Background(), request(t, admissionv1.Create, alice, obj, nil))
				if resp.Allowed || resp.Result == nil || !strings.Contains(resp.Result.Message, `"`+check+`"`) {
					t.Fatalf("exception naming %s: %+v", check, resp.Result)
				}
			}

			// The Kyverno exception beside it is admitted, accepted against
			// the Kyverno contribution alone.
			got, err := admit(t, m, v, request(t, admissionv1.Create, alice, exceptionObj("team-a", 1, nil), nil))
			if err != nil {
				t.Fatalf("Kyverno exception: %v", err)
			}
			a := acceptanceOf(t, got)
			if a.Eligibility == nil || a.Eligibility.Effective != v1alpha1.ExceptionsSelfService || len(a.Eligibility.Errors) != 0 ||
				len(revisions(a)) != 1 || !strings.HasPrefix(revisions(a)[0], "baseline@") {
				t.Fatalf("Kyverno acceptance: %+v", a.Eligibility)
			}
		})
	}
}
