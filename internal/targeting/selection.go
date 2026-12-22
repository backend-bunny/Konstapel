package targeting

import (
	"fmt"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

// Provider selection (add-assessment-provider-contract 6.3). The provider
// owns the provider dimensions of a binding's selection: which check kinds
// it evaluates, the modes and parameters they accept, and that a binding
// uses one provider. Targeting cannot import the provider registry, so the
// resolver takes the selection as a function. A resolution without one
// keeps the resolver's own rules and treats every check that is not an
// engine policy as unsupported, so no resolver that does not select a
// provider (assessment, exception admission, preview) can resolve
// reporting-only content.

// ValidatingPolicyKind is the check kind of engine policy content.
var ValidatingPolicyKind = ValidatingPolicyGVK.Group + "/" + ValidatingPolicyGVK.Version + "/" + ValidatingPolicyGVK.Kind

// SelectionRequest is one binding's selection: the content's provider
// contract, the binding's mode and the checks of its profile that the
// content defines with a supported scope.
type SelectionRequest struct {
	Provider string
	Mode     v1alpha1.EnforcementMode
	Checks   []SelectedCheck
}

// SelectedCheck is one selected check.
type SelectedCheck struct {
	Name string
	// Kind is the check's kind in content (BundlePolicy.Kind).
	Kind string
	// Parameters are the profile's parameters for the check.
	Parameters *apiextensionsv1.JSON
	// Rendered is BundlePolicy.GenericParameters.
	Rendered bool
	// Exceptions is the profile's exception eligibility for the check as
	// set: the provider rejects SelfService for a kind that does not accept
	// exceptions, rather than the resolver treating it as Forbidden.
	Exceptions v1alpha1.ExceptionEligibility
}

// SelectionVerdict is a provider's decision on a selection.
type SelectionVerdict struct {
	// Errors reject the selection. An error without a Policy rejects the
	// whole binding; one with a Policy rejects that check. Reason and
	// Message are used; the resolver fills in the binding and profile.
	Errors []ResolutionError
	// Delivery is false for a reporting-only selection: its checks are
	// never rendered or delivered as engine policies.
	Delivery bool
	// Registered is true when an administrator-registered provider was
	// selected: the selection depends on that registration's state, which
	// the caller must re-check (requeue) as it changes.
	Registered bool
	// Evaluator identifies the evaluation semantics of an accepted
	// reporting-only selection. A selector sets it only when an installed
	// descriptor states both the contract and the evaluator version; the
	// resolver then identifies each contribution by its CheckRevision
	// instead of an EnforcementRevision. A delivered selection, and a
	// registered one, whose evaluator is known only when a run freezes its
	// registration, leave it nil and keep EnforcementRevision.
	Evaluator *Evaluator
}

// Evaluator is the provider evaluation contract of reporting-only checks:
// the provider contract ("name/vN") and its evaluator version.
type Evaluator struct {
	Provider string `json:"provider"`
	Version  int    `json:"evaluatorVersion"`
}

// ProviderSelector decides a selection. It must be a pure function of the
// request and the provider state it was built from.
type ProviderSelector func(SelectionRequest) SelectionVerdict

// CheckScopeOf is the scope of a reporting-only check definition: the
// resources it expects evidence for, judged by the same scope function as
// an engine policy's match rules. A definition is Namespaced only when it
// expects at least one resource and every one is a known namespaced
// workload resource.
func CheckScopeOf(resources []schema.GroupVersionResource, scope ScopeFunc) PolicyScope {
	if len(resources) == 0 {
		return ScopeUnsupported
	}
	for _, r := range resources {
		if namespaced, known := scope(r.Group, r.Resource); !namespaced || !known {
			return ScopeCluster
		}
	}
	return ScopeNamespaced
}

func unselectedKind(policy, kind string) string {
	return fmt.Sprintf("policy %q is a %s check; this resolution selects no reporting-only provider", policy, kind)
}
