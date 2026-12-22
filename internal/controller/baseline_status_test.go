package controller

import (
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	bundlecontent "github.com/backend-bunny/Konstapel/internal/bundle/content"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// The profile condition and the binding report the same baseline
// selection problems (targeting.SelectBaseline), and nothing is applied for
// an invalid selection. Content with named baselines is simulated by
// replacing the baselines of the vendored content: "custom" maps the
// policy, "other" does not. Content without baselines is simulated by
// removing them (the vendored content declares the named baseline
// nist-800-53-rev5-moderate since enable-independent-bundle-authoring 6.1).
func TestBaselineSelectionStatus(t *testing.T) {
	withBaselines := func(c *targeting.Content) {
		c.Bundle.Baselines = []targeting.BundleBaseline{{Name: "custom", Policies: []string{pol}}, {Name: "other", Policies: []string{"another-policy"}}}
	}
	withoutBaselines := func(c *targeting.Content) { c.Bundle.Baselines = nil }
	cases := []struct {
		name      string
		baselines bool
		baseline  string
		params    string
		want      string // "" means resolved and applied
	}{
		{name: "named baselines without a selection", baselines: true, want: "no baseline is selected"},
		{name: "unknown baseline", baselines: true, baseline: "nist", want: `baseline "nist" is not declared`},
		{name: "unmapped policy", baselines: true, baseline: "other", want: `has no mapping in baseline "other"`},
		{name: "unmapped policy with parameters", baselines: true, baseline: "other", params: `{"x":1}`, want: `has no mapping in baseline "other"`},
		{name: "baseline on content without baselines", baseline: "custom", want: "declares no named baselines"},
		{name: "mapped policy", baselines: true, baseline: "custom"},
		// v1 targeting is removed (enable-independent-bundle-authoring
		// 6.1): content without named baselines does not resolve, also
		// without a selection.
		{name: "content without baselines, no selection", want: "declares no named baselines"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := profileObj(t, "baseline", pol)
			p.Spec.Baseline = tc.baseline
			if tc.params != "" {
				p.Spec.Policies[0].Parameters = &apiextensionsv1.JSON{Raw: []byte(tc.params)}
			}
			e := newEnv(t, nsObj("prod"), p, bindingObj("all", "baseline", v1alpha1.ModeAudit, nil))
			sc := &switchContent{inner: content, edit: withoutBaselines}
			if tc.baselines {
				sc.edit = withBaselines
			}
			e.r.Content, e.r.ValidateParameters = sc, bundlecontent.ValidateParameters
			pr := &ProfileReconciler{Client: e.c, Content: sc, ValidateParameters: bundlecontent.ValidateParameters}
			reconcileProfile(t, pr, "baseline")
			pc, _ := e.profileCond("baseline")
			e.reconcile("all")
			bc := cond(e.binding("all"), v1alpha1.ConditionResolved)
			// The binding records the baseline of the profile revision it
			// resolved (task 4.2: attachment associations compare it).
			if rp := e.binding("all").Status.Profile; rp == nil || rp.Baseline != tc.baseline {
				t.Fatalf("binding status profile %+v, want baseline %q", rp, tc.baseline)
			}
			if tc.want == "" {
				if pc.Status != metav1.ConditionTrue || bc.Status != metav1.ConditionTrue || len(e.policies()) != 1 {
					t.Fatalf("profile %+v binding %+v applied %d", pc, bc, len(e.policies()))
				}
				if tc.baseline != "" && !strings.Contains(pc.Message, `under baseline "`+tc.baseline+`"`) {
					t.Fatalf("profile message %q does not name the baseline", pc.Message)
				}
				return
			}
			for what, c := range map[string]metav1.Condition{"profile": pc, "binding": bc} {
				if c.Status != metav1.ConditionFalse || c.Reason != v1alpha1.ReasonInvalidConfiguration || !strings.Contains(c.Message, tc.want) {
					t.Fatalf("%s %+v, want %q", what, c, tc.want)
				}
			}
			if len(e.policies()) != 0 {
				t.Fatal("an invalid baseline selection was applied")
			}
		})
	}
}

// Effective parameters (task 3.3): the vendored policy is given a schema
// under the generic parameter contract and the reserved params variable.
// The profile condition and the binding report the same parameter problem,
// and a valid profile delivers the effective parameters and the baseline.
func TestEffectiveParametersStatusAndDelivery(t *testing.T) {
	const schema = `{"type":"object","additionalProperties":false,"required":["team"],"properties":{"team":{"type":"string","minLength":1},"replicas":{"type":"integer","default":2}}}`
	generic := func(c *targeting.Content) {
		c.Bundle.Baselines = []targeting.BundleBaseline{{Name: "custom", Policies: []string{pol}}}
		for i := range c.Bundle.Policies {
			if c.Bundle.Policies[i].Name == pol {
				c.Bundle.Policies[i].GenericParameters, c.Bundle.Policies[i].ParameterContract, c.Bundle.Policies[i].ParameterSchema = true, parameters.ContractV1, []byte(schema)
			}
		}
		src := c.Policies[pol]
		src.ParametersValidated, src.ParameterContract, src.ParameterSchema = true, parameters.ContractV1, []byte(schema)
		spec := src.Manifest["spec"].(map[string]any)
		vars, _ := spec["variables"].([]any)
		spec["variables"] = append([]any{map[string]any{"name": "params", "expression": "{}"}}, vars...)
		c.Policies[pol] = src
	}
	for _, tc := range []struct {
		name, params, want string
	}{
		{name: "required value missing", want: "team"},
		{name: "invalid value", params: `{"team":""}`, want: "/team"},
		{name: "unknown property", params: `{"team":"a","other":1}`, want: "other"},
		{name: "valid with default", params: `{"team":"a"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := profileObj(t, "baseline", pol)
			p.Spec.Baseline = "custom"
			if tc.params != "" {
				p.Spec.Policies[0].Parameters = &apiextensionsv1.JSON{Raw: []byte(tc.params)}
			}
			e := newEnv(t, nsObj("prod"), p, bindingObj("all", "baseline", v1alpha1.ModeAudit, nil))
			sc := &switchContent{inner: content, edit: generic}
			e.r.Content, e.r.ValidateParameters = sc, bundlecontent.ValidateParameters
			pr := &ProfileReconciler{Client: e.c, Content: sc, ValidateParameters: bundlecontent.ValidateParameters}
			reconcileProfile(t, pr, "baseline")
			pc, _ := e.profileCond("baseline")
			e.reconcile("all")
			bc := cond(e.binding("all"), v1alpha1.ConditionResolved)
			if tc.want != "" {
				for what, c := range map[string]metav1.Condition{"profile": pc, "binding": bc} {
					if c.Status != metav1.ConditionFalse || c.Reason != v1alpha1.ReasonInvalidConfiguration || !strings.Contains(c.Message, tc.want) {
						t.Fatalf("%s %+v, want %q", what, c, tc.want)
					}
				}
				if len(e.policies()) != 0 {
					t.Fatal("a policy without valid effective parameters was applied")
				}
				return
			}
			applied := e.policies()
			if pc.Status != metav1.ConditionTrue || bc.Status != metav1.ConditionTrue || len(applied) != 1 {
				t.Fatalf("profile %+v binding %+v applied %d", pc, bc, len(applied))
			}
			ann := applied[0].GetAnnotations()
			if ann[targeting.AnnotationParameters] != `{"replicas":2,"team":"a"}` || ann[targeting.AnnotationBaseline] != "custom" {
				t.Fatalf("annotations %v", ann)
			}
		})
	}
}
