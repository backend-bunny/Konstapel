package installed_test

import (
	"os"
	"testing"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// Parameters under the generic parameter contract resolve through the
// production provider selection (OCI content states its provider), and an
// invalid value is rejected by the resolver there exactly as without a
// selector. The schema is the registry allowlist of the image-sources
// content, which replaced the removed typed RegistryAuthorities parameters
// (task 6.1 of enable-independent-bundle-authoring).
func TestGenericParametersThroughProductionSelection(t *testing.T) {
	schema, err := os.ReadFile("../../../content/image-sources/schemas/restrict-image-registries.json")
	if err != nil {
		t.Fatal(err)
	}
	for params, valid := range map[string]bool{
		`{"allowedRegistries":["quay.io"]}`:       true,
		``:                                        false,
		`{"allowedRegistries":[]}`:                false,
		`{"allowedRegistries":["quay.io/team"]}`:  false,
		`{"allowedRegistries":["Quay.io"]}`:       false,
		`{"allowedRegistries":["quay.io"],"x":1}`: false,
	} {
		for _, selector := range []targeting.ProviderSelector{nil, installed.Registry().TargetingSelector()} {
			in := matrixInput(v1alpha1.ModeDeny, targeting.ScopeNamespaced, true, params)
			in.Bundles[0].Provider = kyverno.Contract
			in.Bundles[0].Policies[0].ParameterContract, in.Bundles[0].Policies[0].ParameterSchema = parameters.ContractV1, schema
			in.Bundles[0].Policies[0].Kind = targeting.ValidatingPolicyKind
			in.Bundles[0].Policies[1].Kind = targeting.ValidatingPolicyKind
			in.Selector = selector
			br := targeting.Resolve(in).Bindings[0]
			var checked *targeting.Contribution
			for i := range br.Contributions {
				if br.Contributions[i].Policy == "checked" {
					checked = &br.Contributions[i]
				}
			}
			switch {
			case valid && (checked == nil || string(checked.Parameters) != `{"allowedRegistries":["quay.io"]}` || len(br.Errors) != 0):
				t.Errorf("%q (selector %v): %+v", params, selector != nil, br)
			case !valid && (checked != nil || len(br.Errors) != 1 || br.Errors[0].Reason != targeting.ReasonInvalidConfiguration || br.Errors[0].Policy != "checked"):
				t.Errorf("%q (selector %v): %+v", params, selector != nil, br)
			}
		}
	}
}
