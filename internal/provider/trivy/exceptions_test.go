package trivy_test

// Task 2.5: Trivy checks are exception-ineligible in the initial slice
// (design Decision 6). The rule is the descriptor's: neither Trivy kind
// declares provider.CheckKind.WorkloadExceptions, so the shared
// Registry.Select rejects SelfService eligibility for a Trivy check with
// IneligibleExceptions, which the binding reports as InvalidConfiguration
// naming the check. Nothing here is a Trivy-specific rule. Exception
// admission of a workloadSelector ComplianceException naming a Trivy check
// is covered in internal/exception (TestTrivyChecksRefuseWorkloadExceptions).

import (
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// withExceptions sets the profile's exception settings of the named check.
func withExceptions(in targeting.Input, check string, ex v1alpha1.ExceptionSettings) targeting.Input {
	for i := range in.Profiles[0].Spec.Policies {
		if in.Profiles[0].Spec.Policies[i].Name == check {
			in.Profiles[0].Spec.Policies[i].Exceptions = ex
		}
	}
	return in
}

func selfService(d time.Duration) v1alpha1.ExceptionSettings {
	ex := v1alpha1.ExceptionSettings{Eligibility: v1alpha1.ExceptionsSelfService}
	if d > 0 {
		ex.MaxLifetime = &metav1.Duration{Duration: d}
	}
	return ex
}

// kyvernoBeside adds a Kyverno binding over the same namespace whose profile
// permits SelfService exceptions for its one policy.
func kyvernoBeside(in targeting.Input) targeting.Input {
	ref := v1alpha1.BundleReference{Name: "baseline", Digest: "sha256:" + strings.Repeat("4", 64)}
	bp := []targeting.BundlePolicy{{Name: "disallow-privileged-containers", Scope: targeting.ScopeNamespaced, Kind: kyverno.CheckKind}}
	in.Bundles = append(in.Bundles, targeting.Bundle{Name: ref.Name, Digest: ref.Digest, Provider: kyverno.Contract,
		Policies: bp, Baselines: namedBaseline(bp)})
	in.Profiles = append(in.Profiles, v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "k", UID: "k-uid", Generation: 1},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: ref, Baseline: testBaseline, Policies: []v1alpha1.ProfilePolicy{{Name: "disallow-privileged-containers", Exceptions: selfService(time.Hour)}}}})
	in.Bindings = append(in.Bindings, v1alpha1.ComplianceBinding{ObjectMeta: metav1.ObjectMeta{Name: "k", UID: "k-b-uid", Generation: 1},
		Spec: v1alpha1.ComplianceBindingSpec{ProfileRef: v1alpha1.ProfileReference{Name: "k"}, NamespaceSelector: &v1alpha1.NamespaceSelector{}, Mode: v1alpha1.ModeDeny}})
	return in
}

func bindingNamed(t *testing.T, res targeting.Result, name string) targeting.BindingResult {
	t.Helper()
	for _, b := range res.Bindings {
		if b.Binding.Name == name {
			return b
		}
	}
	t.Fatalf("no binding %s in %+v", name, res.Bindings)
	return targeting.BindingResult{}
}

// Neither Trivy kind accepts workload-selector exceptions, and the shared
// descriptor rules refuse a reporting-only kind that claims to.
func TestTrivyKindsAreExceptionIneligible(t *testing.T) {
	for _, k := range trivy.Descriptor().Checks {
		if k.WorkloadExceptions {
			t.Errorf("%s accepts workload exceptions", k.Kind)
		}
	}
	d := trivy.Descriptor()
	d.Checks[1].WorkloadExceptions = true
	if _, err := provider.New(kyverno.Contract, kyverno.Descriptor(), d); err == nil || !strings.Contains(err.Error(), "cannot accept workload-selector exceptions") {
		t.Fatalf("a Trivy kind with workload exceptions registered: %v", err)
	}
}

// SelfService on a Trivy check rejects that check, with InvalidConfiguration
// naming it, under the binding; the other Trivy check still resolves with the
// Forbidden default, and its configuration is exactly what it is without the
// rejected sibling's setting. Forbidden is the default: unset and explicit
// Forbidden resolve to the same contribution. A Kyverno binding over the same
// namespace keeps its SelfService eligibility, and no Trivy check is ever
// eligible in the namespace.
func TestTrivySelfServiceIsRejectedNamingTheCheck(t *testing.T) {
	sel := registryWith(t, trivy.Descriptor()).TargetingSelector()
	base := func() targeting.Input {
		return kyvernoBeside(trivyInput(trivy.Contract, v1alpha1.ModeAudit, "", `{"minimumSeverity":"High"}`))
	}
	resolve := func(in targeting.Input) targeting.Result {
		in.Selector = sel
		return targeting.Resolve(in)
	}
	unset := bindingNamed(t, resolve(base()), "b")
	if len(unset.Errors) > 0 || len(unset.Contributions) != 2 || !unset.ReportingOnly {
		t.Fatalf("unset eligibility: %+v", unset)
	}
	for _, c := range unset.Contributions {
		if c.Exceptions.Eligibility != v1alpha1.ExceptionsForbidden || c.Exceptions.MaxLifetime != nil {
			t.Fatalf("default eligibility of %s: %+v", c.Policy, c.Exceptions)
		}
	}
	forbidden := bindingNamed(t, resolve(withExceptions(withExceptions(base(), coverageCheck,
		v1alpha1.ExceptionSettings{Eligibility: v1alpha1.ExceptionsForbidden}), exposureCheck, v1alpha1.ExceptionSettings{Eligibility: v1alpha1.ExceptionsForbidden})), "b")
	if !slices.EqualFunc(unset.Contributions, forbidden.Contributions, func(a, b targeting.Contribution) bool {
		return a.Policy == b.Policy && a.ConfigurationDigest == b.ConfigurationDigest && a.Revision == b.Revision
	}) || len(forbidden.Errors) > 0 {
		t.Fatalf("explicit Forbidden differs from the default:\n%+v\n%+v", unset, forbidden)
	}

	for _, c := range []struct {
		name     string
		in       targeting.Input
		rejected []string
	}{
		{"exposure SelfService", withExceptions(base(), exposureCheck, selfService(24*time.Hour)), []string{exposureCheck}},
		{"coverage SelfService", withExceptions(base(), coverageCheck, selfService(24*time.Hour)), []string{coverageCheck}},
		// Rejected for the kind, not for the missing lifetime.
		{"SelfService without maxLifetime", withExceptions(base(), coverageCheck, selfService(0)), []string{coverageCheck}},
		{"both SelfService", withExceptions(withExceptions(base(), coverageCheck, selfService(time.Hour)), exposureCheck, selfService(time.Hour)),
			[]string{coverageCheck, exposureCheck}},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := resolve(c.in)
			br := bindingNamed(t, res, "b")
			var rejected []string
			for _, e := range br.Errors {
				rejected = append(rejected, e.Policy)
				if e.Reason != targeting.ReasonInvalidConfiguration || e.Binding != "b" || e.Profile != "p" ||
					!strings.Contains(e.Message, `"`+e.Policy+`"`) || !strings.Contains(e.Message, "exception-ineligible") {
					t.Errorf("rejection %+v", e)
				}
			}
			if !slices.Equal(rejected, c.rejected) {
				t.Fatalf("rejected %v, want %v; errors %+v", rejected, c.rejected, br.Errors)
			}
			// The rejected check contributes nothing, never a Forbidden
			// contribution; the other resolves exactly as without the setting.
			for _, k := range br.Contributions {
				if slices.Contains(c.rejected, k.Policy) {
					t.Fatalf("rejected check %s contributes: %+v", k.Policy, k)
				}
				i := slices.IndexFunc(unset.Contributions, func(u targeting.Contribution) bool { return u.Policy == k.Policy })
				if i < 0 || unset.Contributions[i].ConfigurationDigest != k.ConfigurationDigest || unset.Contributions[i].Revision != k.Revision {
					t.Fatalf("sibling %s changed: %+v", k.Policy, k)
				}
			}
			if len(br.Contributions)+len(c.rejected) != 2 || !br.ReportingOnly {
				t.Fatalf("binding %+v", br)
			}
			assertNoTrivyEligibility(t, res)
			kb := bindingNamed(t, res, "k")
			if len(kb.Errors) > 0 || len(kb.Contributions) != 1 || kb.ReportingOnly {
				t.Fatalf("Kyverno binding affected: %+v", kb)
			}
		})
	}
}

// assertNoTrivyEligibility: no Trivy check is SelfService in any namespace,
// and the Kyverno policy beside it keeps SelfService with its lifetime.
func assertNoTrivyEligibility(t *testing.T, res targeting.Result) {
	t.Helper()
	kyvernoEligible := false
	for _, el := range res.Eligibility {
		switch el.Policy {
		case coverageCheck, exposureCheck:
			if el.Effective != v1alpha1.ExceptionsForbidden || el.MaxLifetime != nil {
				t.Errorf("Trivy check %s is eligible: %+v", el.Policy, el)
			}
		case "disallow-privileged-containers":
			kyvernoEligible = el.Effective == v1alpha1.ExceptionsSelfService && el.MaxLifetime != nil && el.MaxLifetime.Duration == time.Hour && len(el.Errors) == 0
		}
	}
	if !kyvernoEligible {
		t.Errorf("Kyverno policy lost SelfService eligibility: %+v", res.Eligibility)
	}
}

// Exception eligibility for a Trivy check is Forbidden in every resolver,
// whether it selects the Trivy provider (binding resolution) or selects none
// (exception admission and preview resolve Trivy content as unsupported).
func TestTrivyChecksAreNeverEligibleInAnyResolver(t *testing.T) {
	in := withExceptions(withExceptions(kyvernoBeside(trivyInput(trivy.Contract, v1alpha1.ModeAudit, "", "")),
		coverageCheck, selfService(time.Hour)), exposureCheck, selfService(time.Hour))
	for name, sel := range map[string]targeting.ProviderSelector{
		"Trivy selected": registryWith(t, trivy.Descriptor()).TargetingSelector(),
		"no selection":   nil,
	} {
		t.Run(name, func(t *testing.T) {
			in.Selector = sel
			res := targeting.Resolve(in)
			if len(bindingNamed(t, res, "b").Contributions) != 0 {
				t.Fatalf("a SelfService Trivy check contributes: %+v", bindingNamed(t, res, "b"))
			}
			assertNoTrivyEligibility(t, res)
		})
	}
}
