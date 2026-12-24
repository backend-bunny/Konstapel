package targeting

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
)

// ValidatingPolicyGVK is the engine resource Konstapel delivers.
var ValidatingPolicyGVK = schema.GroupVersionKind{Group: "policies.kyverno.io", Version: "v1", Kind: "ValidatingPolicy"}

// Labels and annotations on delivered engine policies. Labels support
// selection; annotations carry full provenance. There is deliberately no
// binding-generation annotation: reporting-only binding edits advance the
// generation, and must not write to engine policies. The revision identifies
// the enforcement configuration.
const (
	LabelManagedBy  = "app.kubernetes.io/managed-by"
	ManagedByValue  = "konstapel"
	LabelBindingUID = "compliance.erenius.io/binding-uid"
	// LabelPolicyHash is the first 40 hex characters of the sha256 of the
	// logical policy name, which may be longer than a label value allows.
	LabelPolicyHash = "compliance.erenius.io/policy-hash"

	annotationPrefix        = "compliance.erenius.io/"
	AnnotationRevision      = annotationPrefix + "revision"
	AnnotationPolicy        = annotationPrefix + "policy"
	AnnotationBinding       = annotationPrefix + "binding"
	AnnotationProfile       = annotationPrefix + "profile"
	AnnotationProfileUID    = annotationPrefix + "profile-uid"
	AnnotationProfileGen    = annotationPrefix + "profile-generation"
	AnnotationBundle        = annotationPrefix + "bundle"
	AnnotationBundleDigest  = annotationPrefix + "bundle-digest"
	AnnotationConfiguration = annotationPrefix + "configuration-digest"
	AnnotationSourceDigest  = annotationPrefix + "source-digest"
	AnnotationCluster       = annotationPrefix + "cluster"
	AnnotationMode          = annotationPrefix + "mode"
	// AnnotationParameterTypes declared the typed parameters of
	// expand-workload-policy-bundles, which were never released and are
	// removed: a source that sets it is refused (CheckSourceAnnotations).
	AnnotationParameterTypes = annotationPrefix + "parameter-types"
	// AnnotationParameters records, on a rendered policy, the parameters
	// it was rendered with (Contribution.Parameters): under the generic
	// contract the canonical effective parameters of a policy with a
	// schema. It is absent when the policy has none.
	AnnotationParameters = annotationPrefix + "parameters"
	// AnnotationBaseline records, on a rendered policy, the named baseline
	// of its contribution (Contribution.Baseline). It is absent for content
	// without named baselines.
	AnnotationBaseline = annotationPrefix + "baseline"
)

var nameUnsafe = regexp.MustCompile(`[^a-z0-9-]+`)

// PolicyName is the engine resource name for a contribution. It is derived
// from the revision, so changed semantics always get a new name. The readable
// part is truncated so names fit in 63 characters, the limit for names Kyverno
// derives other resources from; the 16-hex suffix keeps names unique. Exceptions bind to
// this name, so it must never be reused for another revision.
func PolicyName(c Contribution) string {
	readable := strings.Trim(nameUnsafe.ReplaceAllString(strings.ToLower(c.Policy), "-"), "-")
	if len(readable) > 36 {
		readable = strings.TrimRight(readable[:36], "-")
	}
	suffix := hexSum([]byte(string(c.Binding.UID) + "\x00" + c.Policy + "\x00" + c.Revision))[:16]
	return "konstapel-" + readable + "-" + suffix
}

// PolicyHash is the LabelPolicyHash value for a logical policy name.
func PolicyHash(policy string) string { return hexSum([]byte(policy))[:40] }

// Render produces the engine policy for one contribution from its unmodified
// source. It replaces only what Konstapel owns: name, labels, annotations,
// owner, validation action, background evaluation and namespace selector, and
// for content under the generic parameter contract
// (PolicySource.ParameterContract) the expression of the reserved variable
// params, which becomes the CEL literal of the contribution's effective
// parameters (parameters.RenderPolicy, the shared bounded encoder
// parameters.Literal). The source's rules, other variables and validations
// are untouched, and the owned fields are set after the parameters, so no
// parameter value can change them. Parameters are never dropped: a
// contribution with parameters for content without the contract, or with
// parameters that are not the canonical effective ones, is an error. A
// source that sets an owned or removed annotation (CheckSourceAnnotations)
// is an error. Effective parameters whose rendered expression is longer than
// Kyverno accepts are a parameters.ExpressionTooLargeError with the policy
// name, the same error as EffectiveParameters.
func Render(c Contribution, src PolicySource) (*unstructured.Unstructured, error) {
	if s, err := PolicyScopeOf(src.Manifest, StandardWorkloadScopes); err != nil {
		return nil, err
	} else if s != ScopeNamespaced {
		return nil, fmt.Errorf("policy %s: only namespaced workload policies can be namespace-targeted", c.Policy)
	}
	raw, err := json.Marshal(src.Manifest)
	if err != nil {
		return nil, err
	}
	obj := &unstructured.Unstructured{}
	if err := obj.UnmarshalJSON(raw); err != nil {
		return nil, err
	}
	if _, found, _ := unstructured.NestedFieldNoCopy(obj.Object, "spec", "matchConstraints", "namespaceSelector"); found {
		return nil, fmt.Errorf("policy %s: source sets its own namespaceSelector; Konstapel owns namespace scope", c.Policy)
	}
	if c.Mode != v1alpha1.ModeAudit && c.Mode != v1alpha1.ModeDeny {
		return nil, fmt.Errorf("policy %s: unsupported mode %q", c.Policy, c.Mode)
	}
	recordParameters := false
	if src.ParameterContract != "" {
		if err := renderGenericParameters(c, src, obj.Object); err != nil {
			if located := parameters.AtPolicy(err, c.Policy); located != nil {
				// The same text as the resolver, the profile status and
				// the authoring tools (EffectiveParameters).
				return nil, located
			}
			return nil, fmt.Errorf("policy %s: %w", c.Policy, err)
		}
		recordParameters = len(src.ParameterSchema) > 0
	} else {
		if err := CheckSourceAnnotations(src.Manifest); err != nil {
			return nil, fmt.Errorf("policy %s: %w", c.Policy, err)
		}
		if len(c.Parameters) > 0 {
			return nil, fmt.Errorf("policy %s: the content declares no parameter contract; parameters are rejected, never dropped", c.Policy)
		}
	}

	obj.SetName(PolicyName(c))
	obj.SetNamespace("")
	obj.SetLabels(map[string]string{
		LabelManagedBy:  ManagedByValue,
		LabelBindingUID: string(c.Binding.UID),
		LabelPolicyHash: PolicyHash(c.Policy),
	})
	annotations := obj.GetAnnotations()
	if annotations == nil {
		annotations = map[string]string{}
	}
	for k, v := range map[string]string{
		AnnotationRevision:      c.Revision,
		AnnotationPolicy:        c.Policy,
		AnnotationBinding:       c.Binding.Name,
		AnnotationProfile:       c.Profile.Name,
		AnnotationProfileUID:    string(c.Profile.UID),
		AnnotationProfileGen:    strconv.FormatInt(c.Profile.Generation, 10),
		AnnotationBundle:        c.BundleName,
		AnnotationBundleDigest:  c.BundleDigest,
		AnnotationConfiguration: c.ConfigurationDigest,
		AnnotationSourceDigest:  src.SourceDigest,
		AnnotationCluster:       c.Cluster,
		AnnotationMode:          string(c.Mode),
	} {
		annotations[k] = v
	}
	delete(annotations, AnnotationParameters)
	if recordParameters {
		annotations[AnnotationParameters] = string(c.Parameters)
	}
	delete(annotations, AnnotationBaseline)
	if c.Baseline != "" {
		annotations[AnnotationBaseline] = c.Baseline
	}
	obj.SetAnnotations(annotations)
	controller := true
	obj.SetOwnerReferences([]metav1.OwnerReference{{
		APIVersion: v1alpha1.GroupVersion.String(),
		Kind:       "ComplianceBinding",
		Name:       c.Binding.Name,
		UID:        c.Binding.UID,
		Controller: &controller,
	}})

	sel, err := toUnstructured(c.NamespaceSelector.LabelSelector())
	if err != nil {
		return nil, err
	}
	for _, set := range []struct {
		value  any
		fields []string
	}{
		{[]any{string(c.Mode)}, []string{"spec", "validationActions"}},
		{true, []string{"spec", "evaluation", "background", "enabled"}},
		{sel, []string{"spec", "matchConstraints", "namespaceSelector"}},
	} {
		if err := unstructured.SetNestedField(obj.Object, set.value, set.fields...); err != nil {
			return nil, err
		}
	}
	return obj, nil
}

func toUnstructured(v any) (map[string]any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	return out, json.Unmarshal(raw, &out)
}

// renderGenericParameters renders a policy under the generic parameter
// contract. A policy with a schema needs the contribution's canonical
// effective parameters: Render recomputes them from c.Parameters with the
// schema and requires the same bytes, so a delivered, previewed or replayed
// policy renders exactly the value that its contribution records. A policy
// without a schema accepts no parameters and must not declare the reserved
// variable. The shared check also refuses typed-parameter annotations.
func renderGenericParameters(c Contribution, src PolicySource, obj map[string]any) error {
	if src.ParameterContract != parameters.ContractV1 {
		return fmt.Errorf("unsupported parameter contract %q; this controller renders %s", src.ParameterContract, parameters.ContractV1)
	}
	if len(src.ParameterSchema) == 0 {
		if len(c.Parameters) > 0 {
			return errors.New("the source declares no parameter schema; parameters are rejected, never dropped")
		}
		return parameters.CheckPolicy(obj, false)
	}
	if len(c.Parameters) == 0 {
		return errors.New("the source declares a parameter schema, but the contribution has no effective parameters")
	}
	schema, err := parameters.CompileSchema(src.ParameterSchema)
	if err != nil {
		return err
	}
	effective, canonical, err := schema.EffectiveJSON(c.Parameters)
	if err != nil {
		return err
	}
	if !bytes.Equal(canonical, c.Parameters) {
		return errors.New("contribution parameters are not the canonical effective parameters")
	}
	return parameters.RenderPolicy(obj, effective)
}
