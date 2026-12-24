package targeting

import (
	"encoding/json"
	"fmt"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
)

// Effective parameters under the generic parameter contract
// (enable-independent-bundle-authoring task 3.3).
//
// A policy with a parameter schema under the contract (BundlePolicy
// GenericParameters) is delivered with its effective parameters: the
// profile's spec.policies[].parameters with the defaults of the pinned
// schema applied, validated and in canonical JSON
// (parameters.Schema.EffectiveJSON). They come only from the profile and the
// pinned content: never from OSCAL control parameters (set-parameters of a
// baseline's profile), the cluster or a later bundle. The resolver, the
// profile status and the policy-change preview use EffectiveParameters, and
// Render checks the recorded value with the same library, so they cannot
// disagree.

// EffectiveParameters returns the canonical effective parameters of one
// profile policy for a policy with GenericParameters. An absent parameters
// object means no supplied values ({}), so the schema defaults apply and a
// required property without a default fails. Effective parameters whose
// rendered expression is too long for Kyverno fail with
// parameters.ExpressionTooLargeError. Errors name the policy and the path of
// each problem, never a value of a too-long expression.
func EffectiveParameters(bp BundlePolicy, pol v1alpha1.ProfilePolicy) (json.RawMessage, error) {
	schema, err := compilePolicySchema(bp)
	if err != nil {
		return nil, err
	}
	return effectiveWith(schema, pol)
}

func compilePolicySchema(bp BundlePolicy) (*parameters.Schema, error) {
	switch {
	case !bp.GenericParameters:
		return nil, fmt.Errorf("policy %q declares no parameter schema under the generic parameter contract", bp.Name)
	case bp.ParameterContract != parameters.ContractV1:
		return nil, fmt.Errorf("policy %q: unsupported parameter contract %q; this controller resolves %s", bp.Name, bp.ParameterContract, parameters.ContractV1)
	case len(bp.ParameterSchema) == 0:
		return nil, fmt.Errorf("policy %q: the content gives no parameter schema", bp.Name)
	}
	schema, err := parameters.CompileSchema(bp.ParameterSchema)
	if err != nil {
		return nil, fmt.Errorf("policy %q parameter schema: %w", bp.Name, err)
	}
	return schema, nil
}

func effectiveWith(schema *parameters.Schema, pol v1alpha1.ProfilePolicy) (json.RawMessage, error) {
	raw := []byte("{}")
	if pol.Parameters != nil && len(pol.Parameters.Raw) > 0 {
		raw = pol.Parameters.Raw
	}
	effective, canonical, err := schema.EffectiveJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("policy %q parameters: %w", pol.Name, err)
	}
	// The effective parameters must also render: the shared renderer
	// measures the final expression of variables.params against the limit
	// of Kyverno, so a profile, a binding, the preview and the authoring
	// tools refuse the same values with the same error as Render.
	if err := parameters.CheckExpression(effective); err != nil {
		if located := parameters.AtPolicy(err, pol.Name); located != nil {
			return nil, located
		}
		return nil, fmt.Errorf("policy %q parameters: %w", pol.Name, err)
	}
	return canonical, nil
}

// schemaCache compiles each policy schema once per Resolve call, per bundle
// reference (name and digest) and policy: bindings
// that share a profile, or profiles that share content, apply the same
// compiled schema. A compiled schema is immutable.
type schemaCache map[[3]string]*parameters.Schema

func (c schemaCache) effective(ref v1alpha1.BundleReference, bp BundlePolicy, pol v1alpha1.ProfilePolicy) (json.RawMessage, error) {
	key := [3]string{ref.Name, ref.Digest, bp.Name}
	schema, ok := c[key]
	if !ok {
		var err error
		if schema, err = compilePolicySchema(bp); err != nil {
			return nil, err
		}
		c[key] = schema
	}
	return effectiveWith(schema, pol)
}
