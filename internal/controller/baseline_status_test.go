package controller

import (
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	bundlecontent "github.com/backend-bunny/Konstapel/internal/bundle/content"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// The profile condition and the binding report the same baseline
// selection problems (targeting.SelectBaseline), and nothing is applied for
// an invalid selection. Content with named baselines is simulated by adding
// baselines to the vendored content: "custom" maps the policy, "other" does
// not.
func TestBaselineSelectionStatus(t *testing.T) {
	withBaselines := func(c *targeting.Content) {
		c.Bundle.Baselines = []targeting.BundleBaseline{{Name: "custom", Policies: []string{pol}}, {Name: "other", Policies: []string{"another-policy"}}}
	}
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
		{name: "content without baselines, no selection"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := profileObj(t, "baseline", pol)
			p.Spec.Baseline = tc.baseline
			if tc.params != "" {
				p.Spec.Policies[0].Parameters = &apiextensionsv1.JSON{Raw: []byte(tc.params)}
			}
			e := newEnv(t, nsObj("prod"), p, bindingObj("all", "baseline", v1alpha1.ModeAudit, nil))
			sc := &switchContent{inner: content}
			if tc.baselines {
				sc.edit = withBaselines
			}
			e.r.Content, e.r.ValidateParameters = sc, bundlecontent.ValidateParameters
			pr := &ProfileReconciler{Client: e.c, Content: sc, ValidateParameters: bundlecontent.ValidateParameters}
			reconcileProfile(t, pr, "baseline")
			pc, _ := e.profileCond("baseline")
			e.reconcile("all")
			bc := cond(e.binding("all"), v1alpha1.ConditionResolved)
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
