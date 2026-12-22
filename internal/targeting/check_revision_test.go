package targeting

// Reporting-only check revisions (add-trivy-vulnerability-assessment 2.2):
// provider-neutral, computed at resolution from the selection's evaluator
// and never from engine resources, distinct from enforcement revisions, and
// following the existing epoch rules for restores and timing-only edits.

import (
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

func baseCheckInput() CheckInput {
	return CheckInput{
		Cluster:             "kube-system:cluster-a",
		BindingUID:          "b-report",
		BindingEpoch:        1,
		ProfileUID:          "p-report",
		ProfileGeneration:   1,
		Provider:            "example-reporting/v1",
		EvaluatorVersion:    1,
		Kind:                "reporting.example.test/v1/Check",
		Policy:              "image-check",
		BundleName:          "reporting-checks",
		BundleDigest:        "sha256:1111111111111111111111111111111111111111111111111111111111111111",
		ConfigurationDigest: "sha256:aaaa",
	}
}

// The check revision is pinned like the enforcement revision: changing the
// algorithm or CheckInput re-identifies every reporting-only check, so it
// needs a CheckRevisionVersion bump and a deliberate update here.
const pinnedCheckRevision = "sha256:f142ad7a608c94b6b4d97322390fe271c6da4c460e1879847f5e67f0c9432da3"

func TestCheckRevisionIsPinned(t *testing.T) {
	if got := CheckRevision(baseCheckInput()); got != pinnedCheckRevision {
		t.Fatalf("CheckRevision changed: got %s", got)
	}
}

// Every semantic input changes the revision: the provider evaluation
// contract and evaluator version, the bundle and mapping identity, the
// logical check and its kind, the parameters, and the existing epochs.
func TestCheckRevisionChangesWithEverySemanticInput(t *testing.T) {
	base := CheckRevision(baseCheckInput())
	mutations := map[string]func(*CheckInput){
		"cluster":              func(i *CheckInput) { i.Cluster = "kube-system:cluster-b" },
		"binding uid":          func(i *CheckInput) { i.BindingUID = "b-other" },
		"binding epoch":        func(i *CheckInput) { i.BindingEpoch = 2 },
		"profile uid":          func(i *CheckInput) { i.ProfileUID = "p-other" },
		"profile generation":   func(i *CheckInput) { i.ProfileGeneration = 2 },
		"provider contract":    func(i *CheckInput) { i.Provider = "example-reporting/v2" },
		"evaluator version":    func(i *CheckInput) { i.EvaluatorVersion = 2 },
		"kind":                 func(i *CheckInput) { i.Kind = "reporting.example.test/v1/Other" },
		"policy":               func(i *CheckInput) { i.Policy = "other-check" },
		"bundle name":          func(i *CheckInput) { i.BundleName = "other-checks" },
		"bundle digest":        func(i *CheckInput) { i.BundleDigest = "sha256:2222" },
		"configuration digest": func(i *CheckInput) { i.ConfigurationDigest = "sha256:bbbb" },
	}
	seen := map[string]string{base: "base"}
	for name, mutate := range mutations {
		in := baseCheckInput()
		mutate(&in)
		got := CheckRevision(in)
		if prev, dup := seen[got]; dup {
			t.Errorf("%s: revision collides with %s", name, prev)
		}
		seen[got] = name
	}
}

// A check revision is never an enforcement revision, even over the same
// shared inputs: the reporting-only algorithm is domain-separated.
func TestCheckRevisionIsNotAnEnforcementRevision(t *testing.T) {
	c := baseCheckInput()
	e := EnforcementRevision(EnforcementInput{Cluster: c.Cluster, BindingUID: c.BindingUID, BindingEpoch: c.BindingEpoch,
		ProfileUID: c.ProfileUID, ProfileGeneration: c.ProfileGeneration, Policy: c.Policy, BundleDigest: c.BundleDigest,
		ConfigurationDigest: c.ConfigurationDigest, Mode: v1alpha1.ModeAudit})
	if CheckRevision(c) == e {
		t.Fatal("check revision equals the enforcement revision")
	}
}

// reportingSelector accepts every selection as reporting-only; evaluator
// is the identity it states (nil for a selector that knows none, as a
// registered provider's).
func reportingSelector(evaluator *Evaluator, registered bool) ProviderSelector {
	return func(req SelectionRequest) SelectionVerdict {
		return SelectionVerdict{Evaluator: evaluator, Registered: registered}
	}
}

func reportingInput(sel ProviderSelector, params string) Input {
	b := testBundle()
	b.Provider = "example-reporting/v1"
	b.Policies = []BundlePolicy{{Name: "p1", Scope: ScopeNamespaced, Kind: "reporting.example.test/v1/Check"}}
	pol := v1alpha1.ProfilePolicy{Name: "p1"}
	if params != "" {
		pol.Parameters = &apiextensionsv1.JSON{Raw: []byte(params)}
	}
	bd := binding("r", "pr", v1alpha1.ModeAudit, v1alpha1.NamespaceSelector{})
	bd.Spec.EnforcementEpoch = 1
	return Input{Cluster: "kube-system:abc", Bundles: []Bundle{b}, Profiles: []v1alpha1.ComplianceProfile{profile("pr", pol)},
		Bindings: []v1alpha1.ComplianceBinding{bd}, Namespaces: []Namespace{ns("a")}, Selector: sel}
}

// A selection that states its evaluator gives each reporting-only
// contribution a CheckRevision and its evaluation identity, with the
// validated parameters in canonical JSON. A selection without one (a
// registered provider's) keeps the EnforcementRevision unchanged.
func TestResolverIdentifiesReportingChecksByCheckRevision(t *testing.T) {
	ev := &Evaluator{Provider: "example-reporting/v1", Version: 3}
	c := Resolve(reportingInput(reportingSelector(ev, false), `{ "z": 1, "a": "x" }`)).Bindings[0].Contributions[0]
	want := CheckRevision(CheckInput{Cluster: c.Cluster, BindingUID: c.Binding.UID, BindingEpoch: 1, ProfileUID: c.Profile.UID,
		ProfileGeneration: c.Profile.Generation, Provider: ev.Provider, EvaluatorVersion: ev.Version, Kind: "reporting.example.test/v1/Check",
		Policy: "p1", BundleName: c.BundleName, BundleDigest: c.BundleDigest, Baseline: testBaseline, ConfigurationDigest: c.ConfigurationDigest})
	if c.Baseline != testBaseline || c.Revision != want || c.Check == nil {
		t.Fatalf("contribution %+v, want check revision %s", c, want)
	}
	if c.Check.Provider != ev.Provider || c.Check.EvaluatorVersion != 3 || c.Check.Kind != "reporting.example.test/v1/Check" ||
		string(c.Check.Parameters) != `{"a":"x","z":1}` {
		t.Fatalf("check identity %+v params %s", c.Check, c.Check.Parameters)
	}
	for _, none := range []string{"", "null", "{}", " { } "} {
		if c := Resolve(reportingInput(reportingSelector(ev, false), none)).Bindings[0].Contributions[0]; c.Check.Parameters != nil {
			t.Errorf("parameters %q exposed as %s", none, c.Check.Parameters)
		}
	}

	for name, sel := range map[string]ProviderSelector{
		"registered":   reportingSelector(nil, true),
		"no evaluator": reportingSelector(nil, false),
	} {
		in := reportingInput(sel, "")
		br := Resolve(in).Bindings[0]
		c := br.Contributions[0]
		b, p := in.Bindings[0], in.Profiles[0]
		want := EnforcementRevision(EnforcementInput{Cluster: c.Cluster, BindingUID: b.UID, BindingEpoch: 1, ProfileUID: p.UID,
			ProfileGeneration: p.Generation, Policy: "p1", BundleDigest: c.BundleDigest, Baseline: testBaseline, ConfigurationDigest: c.ConfigurationDigest,
			Mode: v1alpha1.ModeAudit, NamespaceSelector: v1alpha1.NamespaceSelector{}})
		if !br.ReportingOnly || c.Check != nil || c.Revision != want {
			t.Errorf("%s: %+v, want enforcement revision %s", name, c, want)
		}
	}
}

// The check revision follows the existing epoch rules: a timing-only
// binding edit (generation advances, epoch does not) keeps it, an epoch
// change rotates it, and restoring earlier profile parameters (A, B, A)
// yields a third revision rather than reusing the first.
func TestCheckRevisionFollowsEpochRules(t *testing.T) {
	ev := &Evaluator{Provider: "example-reporting/v1", Version: 1}
	rev := func(in Input) string {
		t.Helper()
		br := Resolve(in).Bindings[0]
		if len(br.Contributions) != 1 || br.Contributions[0].Check == nil {
			t.Fatalf("unexpected %+v", br)
		}
		return br.Contributions[0].Revision
	}
	base := reportingInput(reportingSelector(ev, false), `{"t":"A"}`)
	first := rev(base)

	timing := reportingInput(reportingSelector(ev, false), `{"t":"A"}`)
	timing.Bindings[0].Generation = 2
	timing.Bindings[0].Spec.Assessment = &v1alpha1.BindingAssessment{Interval: "1h", MaxEvidenceAge: "2h", CollectionTimeout: "5m", Retention: "24h"}
	if rev(timing) != first {
		t.Error("a timing-only binding edit rotated the check revision")
	}
	epoch := reportingInput(reportingSelector(ev, false), `{"t":"A"}`)
	epoch.Bindings[0].Generation, epoch.Bindings[0].Spec.EnforcementEpoch = 2, 2
	if rev(epoch) == first {
		t.Error("an epoch change kept the check revision")
	}

	changed := reportingInput(reportingSelector(ev, false), `{"t":"B"}`)
	changed.Profiles[0].Generation = 2
	restored := reportingInput(reportingSelector(ev, false), `{"t":"A"}`)
	restored.Profiles[0].Generation = 3
	second, third := rev(changed), rev(restored)
	if second == first || third == first || third == second {
		t.Fatalf("A→B→A revisions %s %s %s are not distinct", first, second, third)
	}
}
