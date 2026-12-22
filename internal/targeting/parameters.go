package targeting

import (
	"fmt"

	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
)

// Profile parameters reach a policy only through the generic parameter
// contract (parameters.ContractV1, enable-independent-bundle-authoring):
// format v2 content declares a parameter schema for the policy, the
// resolver computes the effective parameters (EffectiveParameters) and
// Render renders them into the reserved variable params. Content without a
// parameter contract accepts no parameters; they are rejected, never
// dropped.
//
// The typed RegistryAuthorities parameters of expand-workload-policy-bundles
// (the source annotation AnnotationParameterTypes) were never released and
// are removed (task 6.1): the image-sources content now validates its
// registry list with its parameter schema and compares registries in its
// own CEL. A source that still declares typed parameters is refused, so a
// policy whose allowlist could never be rendered is never delivered.

// CheckSourceAnnotations refuses a source policy that sets the annotation
// AnnotationParameters, which Konstapel owns on rendered policies, or that
// declares the removed typed parameters (AnnotationParameterTypes). Every
// content source and Render apply it.
func CheckSourceAnnotations(m map[string]any) error {
	annotations, _ := nested(m, "metadata", "annotations").(map[string]any)
	if _, ok := annotations[AnnotationParameters]; ok {
		return fmt.Errorf("source sets annotation %s, which Konstapel owns", AnnotationParameters)
	}
	if _, ok := annotations[AnnotationParameterTypes]; ok {
		return fmt.Errorf("source sets annotation %s: typed parameters are not supported; declare a parameter schema under the parameter contract %s and read variables.params", AnnotationParameterTypes, parameters.ContractV1)
	}
	return nil
}
