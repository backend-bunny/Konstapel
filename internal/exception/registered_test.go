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

// Owner decision 2026-12-11: checks of registered external providers are
// exception-ineligible, like Trivy's (trivy_test.go). Binding resolution
// rejects SelfService for them; admission, which selects no provider,
// refuses a workload-selector ComplianceException naming one whatever
// eligibility its profile sets, so no acceptance is ever recorded for a
// registered check, and a Kyverno exception beside it is admitted as
// before.

// The example registered contract and check kind
// (externaltest.Provider, externaltest.CheckKindName), spelled out so this
// package stays out of the provider test closure.
const (
	registeredDigest   = "sha256:5555555555555555555555555555555555555555555555555555555555555555"
	registeredCheck    = "workload-owner"
	registeredContract = "example-reporting/v1"
	registeredKind     = "reporting.example.io/v1/Posture"
)

// registeredContent serves verified reporting content of the registered
// contract, as OCIContent states it, beside the Kyverno example content.
type registeredContent struct{}

func (registeredContent) Content(ctx context.Context, ref v1alpha1.BundleReference) (*targeting.Content, error) {
	if ref.Digest != registeredDigest {
		return content{}.Content(ctx, ref)
	}
	return &targeting.Content{Bundle: targeting.Bundle{Name: ref.Name, Digest: registeredDigest, Provider: registeredContract,
		Policies:  []targeting.BundlePolicy{{Name: registeredCheck, Scope: targeting.ScopeNamespaced, Kind: registeredKind}},
		Baselines: []targeting.BundleBaseline{{Name: testBaseline, Policies: []string{registeredCheck}}}}}, nil
}

func TestRegisteredChecksRefuseWorkloadExceptions(t *testing.T) {
	for name, ex := range map[string]v1alpha1.ExceptionSettings{
		"unset":       {},
		"Forbidden":   {Eligibility: v1alpha1.ExceptionsForbidden},
		"SelfService": {Eligibility: v1alpha1.ExceptionsSelfService, MaxLifetime: &metav1.Duration{Duration: 720 * time.Hour}},
	} {
		t.Run(name, func(t *testing.T) {
			rp := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "registered", UID: types.UID("p-registered"), Generation: 1}}
			rp.Spec.Bundle = v1alpha1.BundleReference{Name: "reporting-checks", Digest: registeredDigest}
			rp.Spec.Baseline = testBaseline
			rp.Spec.Policies = []v1alpha1.ProfilePolicy{{Name: registeredCheck, Exceptions: ex}}
			rb := binding("registered", "registered", nil)
			rb.Spec.Mode = v1alpha1.ModeAudit
			c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-a", UID: "ns-a-1"}},
				profile("self-service", v1alpha1.ExceptionsSelfService, 720*time.Hour), binding("baseline", "self-service", nil),
				rp, rb,
			).Build()
			m, v := NewHandlers(scheme(t), c, registeredContent{}, cluster, historyNamespace, nil)
			m.Now = func() time.Time { return t0 }
			v.Now = m.Now

			obj := exceptionObj("team-a", 1, nil)
			obj.Spec.Policy = registeredCheck
			resp := m.Handle(context.Background(), request(t, admissionv1.Create, alice, obj, nil))
			if resp.Allowed || resp.Result == nil || !strings.Contains(resp.Result.Message, `"`+registeredCheck+`"`) {
				t.Fatalf("exception naming %s: %+v", registeredCheck, resp.Result)
			}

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
