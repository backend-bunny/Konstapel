package external_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/external/externaltest"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// Registered external checks are exception-ineligible (owner decision
// 2026-12-11): the capability validation is the installed providers'
// (provider.ExceptionProblem), applied to the capability contract every
// registered kind has (external.RegisteredCheckKind), which never declares
// workload exceptions. A registration, whatever it allows, and the
// reporting capability imply no exception support.

var selfService = v1alpha1.ExceptionSettings{Eligibility: v1alpha1.ExceptionsSelfService, MaxLifetime: &metav1.Duration{Duration: time.Hour}}

func withChecks(req targeting.SelectionRequest, ex ...v1alpha1.ExceptionEligibility) targeting.SelectionRequest {
	for i := range req.Checks {
		req.Checks[i].Exceptions = ex[i]
	}
	return req
}

// ineligible checks that errs is exactly one IneligibleExceptions rejection
// of check, reported as InvalidConfiguration, naming it and explaining that
// workload exceptions are unsupported.
func ineligible(t *testing.T, errs []targeting.ResolutionError, check string) {
	t.Helper()
	if len(errs) != 1 {
		t.Fatalf("errors %+v, want one rejection of %s", errs, check)
	}
	e := errs[0]
	if e.Reason != targeting.ReasonInvalidConfiguration || e.Policy != check || !strings.Contains(e.Message, `"`+check+`"`) ||
		!strings.Contains(e.Message, "exception-ineligible") || !strings.Contains(e.Message, "workload exceptions are unsupported") {
		t.Fatalf("rejection %+v", e)
	}
}

func TestRegisteredChecksAreExceptionIneligible(t *testing.T) {
	// Every protocol capability a registration can allow, Scan included:
	// none of them is exception support.
	everything := func(ap *v1alpha1.AssessmentProvider) {
		ap.Spec.Capabilities = []v1alpha1.AssessmentProviderCapability{v1alpha1.ProviderCapabilityCollect,
			v1alpha1.ProviderCapabilityEvaluate, v1alpha1.ProviderCapabilityScan}
	}
	cat := catalog(t, ready(externaltest.Registration("reporting", everything)))
	sel := cat.TargetingSelector()
	kind := externaltest.CheckKindName

	// SelfService on one check rejects that check alone; Forbidden, set or
	// by default, resolves for its siblings.
	v := sel(withChecks(request(contract, v1alpha1.ModeAudit, kind, kind, kind),
		v1alpha1.ExceptionsSelfService, v1alpha1.ExceptionsForbidden, ""))
	ineligible(t, v.Errors, "ca")
	if !v.Registered || v.Delivery {
		t.Fatalf("verdict %+v", v)
	}
	for _, ex := range []v1alpha1.ExceptionEligibility{v1alpha1.ExceptionsForbidden, ""} {
		if v := sel(withChecks(request(contract, v1alpha1.ModeAudit, kind), ex)); len(v.Errors) != 0 || !v.Registered {
			t.Fatalf("eligibility %q: %+v", ex, v)
		}
	}
	// Each SelfService check is named.
	v = sel(withChecks(request(contract, v1alpha1.ModeAudit, kind, kind), v1alpha1.ExceptionsSelfService, v1alpha1.ExceptionsSelfService))
	var named []string
	for _, e := range v.Errors {
		if e.Reason == targeting.ReasonInvalidConfiguration && strings.Contains(e.Message, `"`+e.Policy+`"`) {
			named = append(named, e.Policy)
		}
	}
	if slices.Sort(named); !slices.Equal(named, []string{"ca", "cb"}) || len(v.Errors) != 2 {
		t.Fatalf("rejections %+v", v.Errors)
	}
	// The rejection does not depend on the registration's state: it is
	// stated beside an unavailable registration, never instead of it.
	v = catalog(t, ready(externaltest.Registration("reporting", disabled))).TargetingSelector()(
		withChecks(request(contract, v1alpha1.ModeAudit, kind), v1alpha1.ExceptionsSelfService))
	if got := reasons(v); !slices.Equal(got, []targeting.Reason{targeting.ReasonContentUnavailable, targeting.ReasonInvalidConfiguration}) ||
		v.Errors[1].Policy != "ca" {
		t.Fatalf("disabled registration: %+v", v)
	}
}

// The registered capability contract is a valid reporting-only check kind
// that declares no workload exceptions, and the shared rule gives the same
// verdict whichever path resolves it: an installed (test-only) provider
// whose kind has exactly that contract, selected by Registry.Select, and
// the registered provider, selected by the catalog.
func TestExceptionValidationIsTheSameForInstalledAndRegisteredKinds(t *testing.T) {
	k := external.RegisteredCheckKind(externaltest.CheckKindName)
	if k.WorkloadExceptions || k.Delivery || !slices.Equal(k.Modes, []v1alpha1.EnforcementMode{v1alpha1.ModeAudit}) ||
		k.Parameters.Source != provider.ParametersNone {
		t.Fatalf("registered kind %+v", k)
	}
	installed := provider.Descriptor{Name: "installed-reporting", Version: 1, EvaluatorVersion: 1, Checks: []provider.CheckKind{k},
		Capture: provider.CaptureCompatibility{Write: 1, Read: []int{1}}, TestOnly: true}
	if err := installed.Validate(); err != nil {
		t.Fatal(err)
	}
	reg, err := provider.New(kyverno.Contract, kyverno.Descriptor(), installed)
	if err != nil {
		t.Fatal(err)
	}
	// The kind cannot be given exception support while reporting-only.
	broken := installed
	bk := external.RegisteredCheckKind(k.Kind)
	bk.WorkloadExceptions = true
	broken.Checks = []provider.CheckKind{bk}
	if err := broken.Validate(); err == nil {
		t.Fatal("a reporting-only kind declared workload exceptions")
	}

	builtIn := reg.TargetingSelector()
	registered := catalog(t, ready(externaltest.Registration("reporting"))).TargetingSelector()
	for _, ex := range []v1alpha1.ExceptionEligibility{v1alpha1.ExceptionsSelfService, v1alpha1.ExceptionsForbidden, ""} {
		a := builtIn(withChecks(request("installed-reporting/v1", v1alpha1.ModeAudit, k.Kind), ex))
		b := registered(withChecks(request(contract, v1alpha1.ModeAudit, k.Kind), ex))
		ja, _ := json.Marshal(a.Errors)
		jb, _ := json.Marshal(b.Errors)
		if string(ja) != string(jb) || (ex == v1alpha1.ExceptionsSelfService) != (len(a.Errors) == 1) {
			t.Fatalf("eligibility %q: installed %s, registered %s", ex, ja, jb)
		}
	}
	// A kind that declares workload exceptions (Kyverno) still accepts
	// SelfService, through either selector.
	for _, sel := range []targeting.ProviderSelector{builtIn, registered} {
		if v := sel(withChecks(request(kyverno.Contract, v1alpha1.ModeDeny, kyverno.CheckKind), v1alpha1.ExceptionsSelfService)); len(v.Errors) != 0 {
			t.Fatalf("Kyverno SelfService: %+v", v)
		}
	}
}

// Mixed profiles through the shared resolver: a Kyverno Deny binding with
// SelfService and a registered Audit binding over the same namespace. The
// registered binding rejects only its SelfService check; its Forbidden and
// unset checks contribute with Forbidden eligibility; the Kyverno binding,
// its revision and its SelfService eligibility are exactly as when it is
// resolved alone; and no profile is rewritten. Remediation by setting
// Forbidden, or by removing the setting, resolves every check.
func TestMixedProfilesRejectOnlyRegisteredSelfService(t *testing.T) {
	const kyvPolicy = "disallow-privileged-containers"
	// Both contents declare one named baseline that maps all their checks
	// (enable-independent-bundle-authoring 6.1).
	const baseline = "nist-800-53-rev5-moderate"
	kyvRef := v1alpha1.BundleReference{Name: "pod-baseline", Digest: "sha256:" + strings.Repeat("4", 64)}
	repRef := v1alpha1.BundleReference{Name: "reporting-checks", Digest: "sha256:" + strings.Repeat("3", 64)}
	bundles := []targeting.Bundle{
		{Name: kyvRef.Name, Digest: kyvRef.Digest, Provider: kyverno.Contract,
			Policies:  []targeting.BundlePolicy{{Name: kyvPolicy, Scope: targeting.ScopeNamespaced, Kind: kyverno.CheckKind}},
			Baselines: []targeting.BundleBaseline{{Name: baseline, Policies: []string{kyvPolicy}}}},
		{Name: repRef.Name, Digest: repRef.Digest, Provider: contract, Policies: []targeting.BundlePolicy{
			{Name: "self", Scope: targeting.ScopeNamespaced, Kind: externaltest.CheckKindName},
			{Name: "forbidden", Scope: targeting.ScopeNamespaced, Kind: externaltest.CheckKindName},
			{Name: "unset", Scope: targeting.ScopeNamespaced, Kind: externaltest.CheckKindName},
		}, Baselines: []targeting.BundleBaseline{{Name: baseline, Policies: []string{"forbidden", "self", "unset"}}}},
	}
	kyvProfile := v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "kyv", UID: "uid-kyv", Generation: 1},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: kyvRef, Baseline: baseline, Policies: []v1alpha1.ProfilePolicy{{Name: kyvPolicy, Exceptions: selfService}}}}
	repProfile := v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "rep", UID: "uid-rep", Generation: 1},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: repRef, Baseline: baseline, Policies: []v1alpha1.ProfilePolicy{
			{Name: "self", Exceptions: selfService},
			{Name: "forbidden", Exceptions: v1alpha1.ExceptionSettings{Eligibility: v1alpha1.ExceptionsForbidden}},
			{Name: "unset"},
		}}}
	binding := func(name, profile string, mode v1alpha1.EnforcementMode) v1alpha1.ComplianceBinding {
		return v1alpha1.ComplianceBinding{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID("uid-" + name), Generation: 1},
			Spec: v1alpha1.ComplianceBindingSpec{ProfileRef: v1alpha1.ProfileReference{Name: profile}, Mode: mode, EnforcementEpoch: 1,
				NamespaceSelector: &v1alpha1.NamespaceSelector{}}}
	}
	ns := []targeting.Namespace{{Name: "team", UID: "uid-team"}}
	sel := catalog(t, ready(externaltest.Registration("reporting"))).TargetingSelector()
	resolve := func(profiles []v1alpha1.ComplianceProfile, bindings ...v1alpha1.ComplianceBinding) targeting.Result {
		return targeting.Resolve(targeting.Input{Cluster: "kube-system:test", Bundles: bundles, Profiles: profiles, Bindings: bindings, Namespaces: ns, Selector: sel})
	}
	byName := func(res targeting.Result, name string) targeting.BindingResult {
		for _, b := range res.Bindings {
			if b.Binding.Name == name {
				return b
			}
		}
		t.Fatalf("no result for %s", name)
		return targeting.BindingResult{}
	}
	find := func(res targeting.Result, policy string) (targeting.Eligibility, bool) {
		for _, e := range res.Eligibility {
			if e.Policy == policy {
				return e, true
			}
		}
		return targeting.Eligibility{}, false
	}
	eligibility := func(res targeting.Result, policy string) targeting.Eligibility {
		e, ok := find(res, policy)
		if !ok {
			t.Fatalf("no eligibility for %s", policy)
		}
		return e
	}
	repBefore, _ := json.Marshal(repProfile)

	kyvBinding, repBinding := binding("kyv", "kyv", v1alpha1.ModeDeny), binding("rep", "rep", v1alpha1.ModeAudit)
	alone := resolve([]v1alpha1.ComplianceProfile{kyvProfile}, kyvBinding)
	mixed := resolve([]v1alpha1.ComplianceProfile{kyvProfile, repProfile}, kyvBinding, repBinding)

	// The Kyverno binding and its eligibility are unchanged by the rejected
	// registered binding beside it.
	ja, _ := json.Marshal(byName(alone, "kyv"))
	jm, _ := json.Marshal(byName(mixed, "kyv"))
	ea, _ := json.Marshal(eligibility(alone, kyvPolicy))
	em, _ := json.Marshal(eligibility(mixed, kyvPolicy))
	if string(ja) != string(jm) || string(ea) != string(em) {
		t.Fatalf("Kyverno resolution changed:\n alone %s %s\n mixed %s %s", ja, ea, jm, em)
	}
	if k := byName(mixed, "kyv"); len(k.Errors) != 0 || len(k.Contributions) != 1 || k.ReportingOnly || k.Registered {
		t.Fatalf("Kyverno binding %+v", k)
	}
	if e := eligibility(mixed, kyvPolicy); e.Effective != v1alpha1.ExceptionsSelfService || e.MaxLifetime == nil || len(e.Errors) != 0 {
		t.Fatalf("Kyverno eligibility %+v", e)
	}

	// The registered binding rejects exactly the SelfService check.
	rep := byName(mixed, "rep")
	ineligible(t, rep.Errors, "self")
	if !rep.Registered || !rep.ReportingOnly {
		t.Fatalf("registered binding %+v", rep)
	}
	var contributed []string
	for _, c := range rep.Contributions {
		if c.Exceptions.Eligibility != v1alpha1.ExceptionsForbidden || c.Exceptions.MaxLifetime != nil {
			t.Fatalf("contribution %s eligibility %+v", c.Policy, c.Exceptions)
		}
		contributed = append(contributed, c.Policy)
	}
	if !slices.Equal(contributed, []string{"forbidden", "unset"}) {
		t.Fatalf("contributions %v", contributed)
	}
	// The rejected check contributes nothing, so no exception can be
	// accepted for it (admission: UnknownPolicy).
	if e, ok := find(mixed, "self"); ok {
		t.Fatalf("eligibility of the rejected check %+v", e)
	}
	for _, p := range []string{"forbidden", "unset"} {
		if e := eligibility(mixed, p); e.Effective != v1alpha1.ExceptionsForbidden || len(e.Errors) != 0 {
			t.Fatalf("eligibility of %s %+v", p, e)
		}
	}
	// Resolution never rewrites the profile.
	if after, _ := json.Marshal(repProfile); string(after) != string(repBefore) {
		t.Fatalf("profile rewritten:\n%s\n%s", repBefore, after)
	}

	// Remediation: Forbidden explicitly, or the setting removed.
	for name, ex := range map[string]v1alpha1.ExceptionSettings{"Forbidden": {Eligibility: v1alpha1.ExceptionsForbidden}, "removed": {}} {
		fixed := *repProfile.DeepCopy()
		fixed.Spec.Policies[0].Exceptions = ex
		fixed.Generation = 2
		res := resolve([]v1alpha1.ComplianceProfile{kyvProfile, fixed}, kyvBinding, repBinding)
		if r := byName(res, "rep"); len(r.Errors) != 0 || len(r.Contributions) != 3 {
			t.Fatalf("%s: %+v", name, r)
		}
		if jr, _ := json.Marshal(byName(res, "kyv")); string(jr) != string(ja) {
			t.Fatalf("%s: Kyverno resolution changed: %s", name, jr)
		}
	}
}
