package targeting

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
)

// Effective parameters and baseline identity in contributions and
// revisions (enable-independent-bundle-authoring task 3.3).

const otherDigest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"

// genericBundle is format v2 content: require-labels declares the
// documented structured-label schema, p2 has no schema, and both baselines
// map both policies.
func genericBundle(t *testing.T, schema []byte) Bundle {
	t.Helper()
	if schema == nil {
		schema = paramsSource(t).ParameterSchema
	}
	return Bundle{Name: "b", Digest: testDigest, Policies: []BundlePolicy{
		{Name: "require-labels", Scope: ScopeNamespaced, GenericParameters: true, ParameterContract: parameters.ContractV1, ParameterSchema: schema},
		{Name: "p2", Scope: ScopeNamespaced},
	}, Baselines: []BundleBaseline{
		{Name: "custom", Policies: []string{"p2", "require-labels"}},
		{Name: "ccm", Policies: []string{"p2", "require-labels"}},
	}}
}

func labelsPolicy(params string) v1alpha1.ProfilePolicy {
	p := v1alpha1.ProfilePolicy{Name: "require-labels"}
	if params != "" {
		p.Parameters = &apiextensionsv1.JSON{Raw: []byte(params)}
	}
	return p
}

// genericContribution resolves one profile generation and returns its
// require-labels contribution (or fails).
func genericContribution(t *testing.T, b Bundle, baseline string, generation int64, params string) Contribution {
	t.Helper()
	p := baselineProfile(baseline, labelsPolicy(params))
	p.Generation = generation
	br := resolveOne(b, p, nil)
	if len(br.Errors) > 0 || len(br.Contributions) != 1 {
		t.Fatalf("generation %d %s: contributions %v errors %+v", generation, params, contributedPolicies(br), br.Errors)
	}
	return br.Contributions[0]
}

const suppliedLabels = `{"labels":[{"key":"app","allowedValues":["web"]}]}`

// Spec: Nested default. The resolver records the canonical effective
// parameters, which Render renders unchanged into variables.params.
func TestResolverComputesEffectiveParameters(t *testing.T) {
	c := genericContribution(t, genericBundle(t, nil), "custom", 1, `{"settings":{"allowedTeams":["payments"]},"labels":[{"key":"app","allowedValues":["web"]}]}`)
	const want = `{"labels":[{"allowedValues":["web"],"key":"app"}],"settings":{"allowedTeams":["payments"],"enforce":true,"minimumReplicas":2}}`
	if string(c.Parameters) != want {
		t.Fatalf("effective parameters\ngot  %s\nwant %s", c.Parameters, want)
	}
	if c.Baseline != "custom" {
		t.Errorf("baseline %q", c.Baseline)
	}
	if c.ConfigurationDigest != EffectiveConfigurationDigest(parameters.ContractV1, c.Parameters, v1alpha1.ExceptionSettings{}) {
		t.Error("configuration digest does not cover the effective parameters")
	}
	// The same library: the resolver's value is the effective value that
	// the documented helper and Render compute.
	if got := effectiveParameters(t, paramsSource(t).ParameterSchema, `{"settings":{"allowedTeams":["payments"]},"labels":[{"key":"app","allowedValues":["web"]}]}`); !bytes.Equal(got, c.Parameters) {
		t.Errorf("resolver %s, parameters library %s", c.Parameters, got)
	}
	obj, err := Render(c, paramsSource(t))
	if err != nil {
		t.Fatalf("render of the resolved contribution: %v", err)
	}
	if obj.GetAnnotations()[AnnotationParameters] != want || obj.GetAnnotations()[AnnotationBaseline] != "custom" {
		t.Errorf("annotations %v", obj.GetAnnotations())
	}
	// Drift: the applied contribution renders the same policy again.
	applied, err := AppliedContribution(obj.Object)
	if err != nil {
		t.Fatal(err)
	}
	if applied.Baseline != "custom" || !bytes.Equal(applied.Parameters, c.Parameters) {
		t.Fatalf("applied contribution %+v", applied)
	}
	again, err := Render(applied, paramsSource(t))
	if err != nil || !reflect.DeepEqual(again.Object, obj.Object) {
		t.Fatalf("re-render of the applied contribution differs: %v", err)
	}
}

// Defaults fill absence: a profile that writes out a default value has the
// same effective parameters and configuration digest as one that omits it.
// With the same generation it has the same revision; parameters are never
// identified by their spelling.
func TestWrittenOutDefaultIsTheSameConfiguration(t *testing.T) {
	b := genericBundle(t, nil)
	omitted := genericContribution(t, b, "custom", 4, suppliedLabels)
	written := genericContribution(t, b, "custom", 4, `{"labels":[{"key":"app","allowedValues":["web"]}],"settings":{"minimumReplicas":2,"enforce":true,"allowedTeams":["platform"]}}`)
	if !bytes.Equal(omitted.Parameters, written.Parameters) || omitted.ConfigurationDigest != written.ConfigurationDigest || omitted.Revision != written.Revision {
		t.Fatalf("written-out defaults changed the configuration:\n%+v\n%+v", omitted, written)
	}
}

// Required values without a default fail, also when the profile sets no
// parameters at all; invalid values fail with their path. Only the policy
// is rejected: its sibling still resolves, and nothing is delivered
// without effective parameters.
func TestInvalidEffectiveParametersRejectThePolicy(t *testing.T) {
	for name, tc := range map[string]struct {
		params string
		want   []string
	}{
		"no parameters":      {"", []string{`policy "require-labels" parameters`, "labels"}},
		"empty object":       {"{}", []string{"labels"}},
		"null value":         {`{"labels":null}`, []string{"null"}},
		"unknown property":   {`{"labels":[{"key":"app","allowedValues":["web"]}],"extra":1}`, []string{"extra"}},
		"nested type":        {`{"labels":[{"key":"app","allowedValues":["web"]}],"settings":{"minimumReplicas":"2"}}`, []string{"/settings/minimumReplicas"}},
		"enum":               {`{"labels":[{"key":"app","allowedValues":["web"]}],"settings":{"allowedTeams":["other"]}}`, []string{"/settings/allowedTeams/0"}},
		"duplicate key":      {`{"labels":[],"labels":[]}`, []string{"labels"}},
		"not an object":      {`[]`, []string{"JSON object"}},
		"duplicate elements": {`{"labels":[{"key":"app","allowedValues":["web"]},{"key":"app","allowedValues":["web"]}]}`, []string{"/labels"}},
	} {
		t.Run(name, func(t *testing.T) {
			p := baselineProfile("custom", labelsPolicy(tc.params), v1alpha1.ProfilePolicy{Name: "p2"})
			br := resolveOne(genericBundle(t, nil), p, nil)
			if got := contributedPolicies(br); !reflect.DeepEqual(got, []string{"p2"}) {
				t.Fatalf("contributions %v", got)
			}
			if len(br.Errors) != 1 || br.Errors[0].Policy != "require-labels" || br.Errors[0].Reason != ReasonInvalidConfiguration {
				t.Fatalf("errors %+v", br.Errors)
			}
			for _, w := range tc.want {
				if !strings.Contains(br.Errors[0].Message, w) {
					t.Errorf("message %q does not contain %q", br.Errors[0].Message, w)
				}
			}
			if _, err := EffectiveParameters(genericBundle(t, nil).Policies[0], labelsPolicy(tc.params)); err == nil || err.Error() != br.Errors[0].Message {
				t.Errorf("EffectiveParameters %v, resolver %q: the profile status and the resolver must agree", err, br.Errors[0].Message)
			}
		})
	}
}

// Parameter edits, array order and change-then-revert follow the existing
// epoch rules: an effective change is a configuration change, and every
// profile edit is a new generation, so a revert never revives the earlier
// revision although its configuration digest is the earlier one.
func TestParameterEditsAndRevert(t *testing.T) {
	b := genericBundle(t, nil)
	first := genericContribution(t, b, "custom", 1, suppliedLabels)
	edited := genericContribution(t, b, "custom", 2, `{"labels":[{"key":"app","allowedValues":["web","api"]}]}`)
	reordered := genericContribution(t, b, "custom", 3, `{"labels":[{"key":"app","allowedValues":["api","web"]}]}`)
	reverted := genericContribution(t, b, "custom", 4, suppliedLabels)
	if first.ConfigurationDigest == edited.ConfigurationDigest || edited.ConfigurationDigest == reordered.ConfigurationDigest {
		t.Error("an edit or a reordered array kept the configuration digest")
	}
	if reverted.ConfigurationDigest != first.ConfigurationDigest || !bytes.Equal(reverted.Parameters, first.Parameters) {
		t.Error("the reverted values must have the earlier configuration")
	}
	seen := map[string]int{}
	for i, c := range []Contribution{first, edited, reordered, reverted} {
		if j, dup := seen[c.Revision]; dup {
			t.Fatalf("generation %d revives the revision of generation %d", i+1, j+1)
		}
		seen[c.Revision] = i
		if _, dup := seen[PolicyName(c)]; dup {
			t.Fatalf("generation %d reuses an engine policy name", i+1)
		}
		seen[PolicyName(c)] = i
	}
}

// Spec: Bundle defaults change. Profiles pinned to the earlier digest keep
// their effective values; adopting the new content is a pin edit that
// changes the effective value and the revision.
func TestBundleDefaultChangeIsExplicit(t *testing.T) {
	raw := paramsSource(t).ParameterSchema
	changed := bytes.Replace(raw, []byte(`"default": 2`), []byte(`"default": 3`), 1)
	if bytes.Equal(raw, changed) {
		t.Fatal("fixture schema has no minimumReplicas default 2")
	}
	oldB, newB := genericBundle(t, raw), genericBundle(t, changed)
	newB.Digest = otherDigest
	p := baselineProfile("custom", labelsPolicy(suppliedLabels))
	r := Resolve(Input{Cluster: "c", Bundles: []Bundle{oldB, newB}, Profiles: []v1alpha1.ComplianceProfile{p},
		Bindings: []v1alpha1.ComplianceBinding{binding("bind", p.Name, v1alpha1.ModeDeny, v1alpha1.NamespaceSelector{})}, Namespaces: []Namespace{ns("a")}})
	pinned := r.Bindings[0].Contributions[0]
	if !strings.Contains(string(pinned.Parameters), `"minimumReplicas":2`) {
		t.Fatalf("the pinned digest must keep its default: %s", pinned.Parameters)
	}
	p.Spec.Bundle.Digest, p.Generation = otherDigest, 2
	adopted := resolveOne(newB, p, nil).Contributions[0]
	if !strings.Contains(string(adopted.Parameters), `"minimumReplicas":3`) || adopted.ConfigurationDigest == pinned.ConfigurationDigest || adopted.Revision == pinned.Revision {
		t.Fatalf("adoption of the new default is not a visible change: %+v", adopted)
	}
}

// Baseline identity is a revision input (contract version 2): another
// baseline is another revision even at the same profile generation, and a
// change to another baseline and back never revives a revision.
func TestBaselineIsARevisionInput(t *testing.T) {
	b := genericBundle(t, nil)
	custom := genericContribution(t, b, "custom", 1, suppliedLabels)
	ccm := genericContribution(t, b, "ccm", 1, suppliedLabels)
	if custom.Revision == ccm.Revision || PolicyName(custom) == PolicyName(ccm) {
		t.Fatal("the baseline does not reach the revision")
	}
	if custom.ConfigurationDigest != ccm.ConfigurationDigest {
		t.Error("the baseline is not a parameter configuration")
	}
	switched := genericContribution(t, b, "ccm", 2, suppliedLabels)
	reverted := genericContribution(t, b, "custom", 3, suppliedLabels)
	for _, c := range []Contribution{switched, reverted} {
		if c.Revision == custom.Revision || c.Revision == ccm.Revision {
			t.Fatal("a baseline change and revert revived a revision")
		}
	}
	// The input itself, at fixed other values.
	in := EnforcementInput{Cluster: "c", BindingUID: "b", BindingEpoch: 1, ProfileUID: "p", ProfileGeneration: 1, Policy: "x",
		BundleDigest: testDigest, ConfigurationDigest: "sha256:aaaa", Mode: v1alpha1.ModeAudit}
	other := in
	other.Baseline = "ccm"
	if EnforcementRevision(in) == EnforcementRevision(other) {
		t.Fatal("EnforcementInput.Baseline is not hashed")
	}
}

// A contribution without a baseline renders no baseline annotation, even
// when the source sets one, and the contribution's baseline overrides the
// source's. Content without named baselines no longer resolves (task
// 6.1), so it produces no contribution to render.
func TestNoBaselineWithoutNamedBaselines(t *testing.T) {
	src := paramsSource(t)
	src.Manifest["metadata"].(map[string]any)["annotations"].(map[string]any)[AnnotationBaseline] = "forged"
	c := paramsContribution(t, suppliedLabels)
	obj, err := Render(c, src)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := obj.GetAnnotations()[AnnotationBaseline]; ok {
		t.Fatalf("baseline annotation %q without a contribution baseline", v)
	}
	c.Baseline = "custom"
	if obj, err = Render(c, src); err != nil || obj.GetAnnotations()[AnnotationBaseline] != "custom" {
		t.Fatalf("source annotation overrides the contribution baseline: %v %v", err, obj.GetAnnotations())
	}
	br := resolveOne(v1Bundle(), v1Profile("prof", v1alpha1.ProfilePolicy{Name: "p1"}), nil)
	if len(br.Contributions) != 0 || len(br.Errors) != 1 || br.Errors[0].Reason != ReasonInvalidConfiguration ||
		!strings.Contains(br.Errors[0].Message, "declares no named baselines") {
		t.Fatalf("format v1 content: contributions %+v, errors %+v", br.Contributions, br.Errors)
	}
}

// The provider selection sees a generic-contract policy as rendering its
// parameters, so supplied values reach the resolver's effective-parameter
// check instead of a generic "does not accept parameters"; a policy of the
// same content without a schema still accepts none.
func TestGenericParametersThroughProviderSelection(t *testing.T) {
	b := genericBundle(t, nil)
	b.Provider = "konstapel-kyverno/v1"
	sel := func(req SelectionRequest) SelectionVerdict {
		v := SelectionVerdict{Delivery: true}
		for _, c := range req.Checks {
			if HasParameters(v1alpha1.ProfilePolicy{Parameters: c.Parameters}) && !c.Rendered {
				v.Errors = append(v.Errors, ResolutionError{Reason: ReasonInvalidConfiguration, Policy: c.Name, Message: "does not accept parameters"})
			}
		}
		return v
	}
	p := baselineProfile("custom", labelsPolicy(suppliedLabels), v1alpha1.ProfilePolicy{Name: "p2", Parameters: &apiextensionsv1.JSON{Raw: []byte(`{"x":1}`)}})
	br := resolveOne(b, p, sel)
	if got := contributedPolicies(br); !reflect.DeepEqual(got, []string{"require-labels"}) {
		t.Fatalf("contributions %v errors %+v", got, br.Errors)
	}
	if len(br.Errors) != 1 || br.Errors[0].Policy != "p2" {
		t.Fatalf("errors %+v", br.Errors)
	}
	if len(br.Contributions[0].Parameters) == 0 {
		t.Fatal("a selected generic policy has no effective parameters")
	}

	// A reporting-only selection never renders parameters: refused.
	reporting := func(req SelectionRequest) SelectionVerdict {
		return SelectionVerdict{Evaluator: &Evaluator{Provider: "x/v1", Version: 1}}
	}
	br = resolveOne(b, baselineProfile("custom", labelsPolicy(suppliedLabels)), reporting)
	if len(br.Contributions) != 0 || len(br.Errors) != 1 || !strings.Contains(br.Errors[0].Message, "rendered only into engine policies") {
		t.Fatalf("reporting-only generic parameters: %+v %+v", br.Contributions, br.Errors)
	}
}

func TestEffectiveParametersRefusesOtherContracts(t *testing.T) {
	bp := genericBundle(t, nil).Policies[0]
	for name, mutate := range map[string]func(*BundlePolicy){
		"unknown contract": func(b *BundlePolicy) { b.ParameterContract = "konstapel.policy.parameters/v9" },
		"no schema":        func(b *BundlePolicy) { b.ParameterSchema = nil },
		"not generic":      func(b *BundlePolicy) { b.GenericParameters = false },
		"invalid schema":   func(b *BundlePolicy) { b.ParameterSchema = []byte(`{"type":"object"}`) },
	} {
		t.Run(name, func(t *testing.T) {
			x := bp
			mutate(&x)
			if _, err := EffectiveParameters(x, labelsPolicy(suppliedLabels)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// The effective configuration digest is domain-separated from the profile
// configuration digest and covers the contract.
func TestEffectiveConfigurationDigest(t *testing.T) {
	eff := json.RawMessage(`{"a":1}`)
	d := EffectiveConfigurationDigest(parameters.ContractV1, eff, v1alpha1.ExceptionSettings{})
	if d != EffectiveConfigurationDigest(parameters.ContractV1, eff, v1alpha1.ExceptionSettings{Eligibility: v1alpha1.ExceptionsForbidden}) {
		t.Error("the Forbidden default is not normalized")
	}
	if d == EffectiveConfigurationDigest("konstapel.policy.parameters/v2", eff, v1alpha1.ExceptionSettings{}) {
		t.Error("the contract is not covered")
	}
	if d == EffectiveConfigurationDigest(parameters.ContractV1, json.RawMessage(`{"a":2}`), v1alpha1.ExceptionSettings{}) {
		t.Error("the effective parameters are not covered")
	}
	cfg, err := ConfigurationDigest(v1alpha1.ProfilePolicy{Name: "x", Parameters: &apiextensionsv1.JSON{Raw: eff}})
	if err != nil || cfg == d {
		t.Error("not domain-separated from ConfigurationDigest")
	}
}

// The rendered generic fixture resolves from the documented example
// profile values: resolver output and the Kyverno CLI fixture agree.
func TestRenderedFixtureMatchesResolver(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/targeting/rendered/params/rendered.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParsePolicyManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	recorded := m["metadata"].(map[string]any)["annotations"].(map[string]any)[AnnotationParameters].(string)
	bp := genericBundle(t, nil).Policies[0]
	got, err := EffectiveParameters(bp, labelsPolicy(recorded))
	if err != nil || string(got) != recorded {
		t.Fatalf("the recorded fixture value is not its own effective value: %s %v", got, err)
	}
}
