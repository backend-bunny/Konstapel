package controller

import (
	"context"
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	bundlecontent "github.com/backend-bunny/Konstapel/internal/bundle/content"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// The Kyverno CEL expression limit (owner decision 2026-12-24): parameters
// that satisfy the schema and the 64 KiB budget, but whose rendered
// expression is longer than Kyverno accepts, make the profile and the
// binding report InvalidConfiguration with the renderer's error: the
// policy, the reserved variable, the rendered size and the limit, never a
// value. The policy is held: what is applied for it stays, and nothing is
// truncated.
func TestExpressionLimitStatus(t *testing.T) {
	const schema = `{"type":"object","additionalProperties":false,"properties":{"v":{"type":"array","maxItems":256,"items":{"type":"string"}}}}`
	const marker = "CANARY-5f0b2c91-param-value"
	items := make([]string, 200)
	for i := range items {
		items[i] = `"` + marker + strings.Repeat("é", 120) + `"`
	}
	tooLarge := `{"v":[` + strings.Join(items, ",") + `]}`
	size := 11 + 200*(2+len(marker)+6*120) + 2*199 + 3
	want := (&parameters.ExpressionTooLargeError{Policy: pol, Size: size, Limit: parameters.MaxExpressionSize}).Error()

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
	p := profileObj(t, "baseline", pol)
	p.Spec.Baseline = "custom"
	p.Spec.Policies[0].Parameters = &apiextensionsv1.JSON{Raw: []byte(`{"v":["a"]}`)}
	e := newEnv(t, nsObj("prod"), p, bindingObj("all", "baseline", v1alpha1.ModeAudit, nil))
	sc := &switchContent{inner: content, edit: generic}
	e.r.Content, e.r.ValidateParameters = sc, bundlecontent.ValidateParameters
	pr := &ProfileReconciler{Client: e.c, Content: sc, ValidateParameters: bundlecontent.ValidateParameters}
	reconcileProfile(t, pr, "baseline")
	e.reconcile("all")
	applied := e.policies()
	if len(applied) != 1 || applied[0].GetAnnotations()[targeting.AnnotationParameters] != `{"v":["a"]}` {
		t.Fatalf("the valid parameters were not applied: %d policies", len(applied))
	}

	cur := &v1alpha1.ComplianceProfile{}
	if err := e.c.Get(context.Background(), client.ObjectKey{Name: "baseline"}, cur); err != nil {
		t.Fatal(err)
	}
	cur.Spec.Policies[0].Parameters = &apiextensionsv1.JSON{Raw: []byte(tooLarge)}
	cur.Generation++
	if err := e.c.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	reconcileProfile(t, pr, "baseline")
	e.reconcile("all")
	pc, _ := e.profileCond("baseline")
	bc := cond(e.binding("all"), v1alpha1.ConditionResolved)
	for what, c := range map[string]metav1.Condition{"profile": pc, "binding": bc} {
		if c.Status != metav1.ConditionFalse || c.Reason != v1alpha1.ReasonInvalidConfiguration || c.Message != want {
			t.Fatalf("%s %+v\nwant the message %s", what, c, want)
		}
		if strings.Contains(c.Message, marker[:8]) || strings.Contains(c.Message, "dyn(") {
			t.Fatalf("%s shows a parameter value: %s", what, c.Message)
		}
	}
	held := e.policies()
	if len(held) != 1 || held[0].GetName() != applied[0].GetName() ||
		held[0].GetAnnotations()[targeting.AnnotationParameters] != `{"v":["a"]}` {
		t.Fatalf("the applied policy was not held unchanged: %d policies", len(held))
	}
}
