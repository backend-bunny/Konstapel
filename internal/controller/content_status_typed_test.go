package controller

import (
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// Profile status reports what the resolver decides for typed parameters,
// including missing ones, whatever the configured schema validator says.
func TestParameterProblemTypedParameters(t *testing.T) {
	bp := targeting.BundlePolicy{Name: "restrict-image-registries", Scope: targeting.ScopeNamespaced, Parameters: true,
		ParameterTypes: []targeting.TypedParameter{{Name: "allowedRegistries", Type: targeting.ParameterRegistryAuthorities}}}
	content := &targeting.Content{Policies: map[string]targeting.PolicySource{bp.Name: {ParametersValidated: true}}}
	accept := func(targeting.PolicySource, string, []byte) error { return nil }
	pol := func(raw string) v1alpha1.ProfilePolicy {
		p := v1alpha1.ProfilePolicy{Name: bp.Name}
		if raw != "" {
			p.Parameters = &apiextensionsv1.JSON{Raw: []byte(raw)}
		}
		return p
	}
	if msg := parameterProblem(accept, content, bp, pol(`{"allowedRegistries":["quay.io"]}`)); msg != "" {
		t.Errorf("valid parameters: %s", msg)
	}
	for raw, want := range map[string]string{
		"":                                    `requires parameter "allowedRegistries"`,
		`{}`:                                  `requires parameter "allowedRegistries"`,
		`{"allowedRegistries":[]}`:            "at least one",
		`{"allowedRegistries":["quay.io/x"]}`: "entry 0",
		`{"allowedRegistries":["quay.io"],"x":1}`: "unknown parameters",
	} {
		for _, validate := range []ParameterValidator{nil, accept} {
			if msg := parameterProblem(validate, content, bp, pol(raw)); !strings.Contains(msg, want) {
				t.Errorf("%q: %q, want %q", raw, msg, want)
			}
		}
	}
}
