package installed_test

import (
	"testing"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// Typed parameters resolve through the production provider selection
// (OCI content states its provider), and an invalid value is rejected by the
// resolver there exactly as without a selector.
func TestTypedParametersThroughProductionSelection(t *testing.T) {
	typed := []targeting.TypedParameter{{Name: "allowedRegistries", Type: targeting.ParameterRegistryAuthorities}}
	for params, valid := range map[string]bool{
		`{"allowedRegistries":["quay.io"]}`:      true,
		``:                                       false,
		`{"allowedRegistries":[]}`:               false,
		`{"allowedRegistries":["quay.io/team"]}`: false,
		`{"allowedRegistries":["quay.io"],"x":1}`: false,
	} {
		for _, selector := range []targeting.ProviderSelector{nil, installed.Registry().TargetingSelector()} {
			in := matrixInput(v1alpha1.ModeDeny, targeting.ScopeNamespaced, true, params)
			in.Bundles[0].Provider = kyverno.Contract
			in.Bundles[0].Policies[0].ParameterTypes = typed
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
