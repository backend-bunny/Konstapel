package controller

import (
	"os"
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// Profile status reports what the resolver decides for parameters under the
// generic parameter contract, including missing ones, whatever the
// configured schema validator says. The schema is the registry allowlist of
// the image-sources content, which replaced the removed typed
// RegistryAuthorities parameters (task 6.1 of
// enable-independent-bundle-authoring).
func TestParameterProblemGenericParameters(t *testing.T) {
	schema, err := os.ReadFile("../../content/image-sources/schemas/restrict-image-registries.json")
	if err != nil {
		t.Fatal(err)
	}
	bp := targeting.BundlePolicy{Name: "restrict-image-registries", Scope: targeting.ScopeNamespaced, GenericParameters: true,
		ParameterContract: parameters.ContractV1, ParameterSchema: schema}
	content := &targeting.Content{Policies: map[string]targeting.PolicySource{bp.Name: {ParametersValidated: true,
		ParameterContract: parameters.ContractV1, ParameterSchema: schema}}}
	accept := func(targeting.PolicySource, string, []byte) error { return nil }
	pol := func(raw string) v1alpha1.ProfilePolicy {
		p := v1alpha1.ProfilePolicy{Name: bp.Name}
		if raw != "" {
			p.Parameters = &apiextensionsv1.JSON{Raw: []byte(raw)}
		}
		return p
	}
	if msg := parameterProblem(accept, content, bp, pol(`{"allowedRegistries":["quay.io","docker.io"]}`)); msg != "" {
		t.Errorf("valid parameters: %s", msg)
	}
	for _, raw := range []string{"", `{}`, `{"allowedRegistries":[]}`, `{"allowedRegistries":["quay.io/x"]}`,
		`{"allowedRegistries":["Quay.io"]}`, `{"allowedRegistries":["[::1]:5000"]}`, `{"allowedRegistries":["quay.io"],"x":1}`} {
		for _, validate := range []ParameterValidator{nil, accept} {
			msg := parameterProblem(validate, content, bp, pol(raw))
			_, want := targeting.EffectiveParameters(bp, pol(raw))
			if msg == "" || want == nil || msg != want.Error() || !strings.Contains(msg, "restrict-image-registries") {
				t.Errorf("%q: %q, want the resolver's error %v", raw, msg, want)
			}
		}
	}
}
