package targeting

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

// PolicyScope is the resource scope a bundle policy evaluates.
type PolicyScope string

const (
	// ScopeNamespaced policies match only namespaced workload resources.
	ScopeNamespaced PolicyScope = "Namespaced"
	// ScopeCluster policies match cluster-scoped resources. Namespace targeting
	// cannot constrain them, so they are rejected.
	ScopeCluster PolicyScope = "Cluster"
	// ScopeUnsupported policies are not a supported policy API or kind
	// (PolicyScopeOf fails). A content source that reports scope per policy
	// uses it instead of failing the whole bundle; like Cluster, it is
	// rejected as UnsupportedScope.
	ScopeUnsupported PolicyScope = "Unsupported"
)

// BundlePolicy is the resolver's view of one logical policy in pinned content.
type BundlePolicy struct {
	Name  string      `json:"name"`
	Scope PolicyScope `json:"scope"`
	// Parameters is true when the content defines how profile parameters are
	// rendered. Parameters for any other policy are rejected, never dropped.
	// Content sources set it exactly when the source policy declares typed
	// parameters (ParameterTypes).
	Parameters bool `json:"parameters,omitempty"`
	// ParameterTypes are the typed parameters the source policy declares
	// (PolicyParameterTypes), sorted by name. Every one is required: the
	// resolver validates and canonicalizes the profile's parameters against
	// them for every contribution of the policy.
	ParameterTypes []TypedParameter `json:"parameterTypes,omitempty"`
	// Kind is the policy document's check kind ("<group>/<version>/<Kind>")
	// when the content source states it; empty for a source that does not
	// (LocalContent), whose policies are engine policies.
	Kind string `json:"kind,omitempty"`
	// GenericParameters is true when the policy declares a parameter
	// schema under the generic parameter contract
	// (PolicySource.ParameterContract): ParameterContract and
	// ParameterSchema are then set, and the resolver computes the
	// contribution's effective parameters (EffectiveParameters).
	GenericParameters bool `json:"genericParameters,omitempty"`
	// ParameterContract is the generic parameter contract of the content
	// (PolicySource.ParameterContract) when the policy declares a schema
	// under it; EffectiveConfigurationDigest covers it.
	ParameterContract string `json:"parameterContract,omitempty"`
	// ParameterSchema is the verified parameter schema of a policy with
	// GenericParameters (PolicySource.ParameterSchema): the same bytes that
	// Render compiles, so resolution and rendering apply one schema.
	ParameterSchema json.RawMessage `json:"parameterSchema,omitempty"`
}

// Bundle is the metadata of one available, pinned bundle.
type Bundle struct {
	Name     string         `json:"name"`
	Digest   string         `json:"digest"`
	Policies []BundlePolicy `json:"policies"`
	// Provider is the content's provider contract when the content source
	// states it (verified OCI content). Provider selection runs only for
	// such content.
	Provider string `json:"provider,omitempty"`
	// Baselines are the named baselines of content that declares them
	// (bundle format v2), each with the policies it maps. Empty for content
	// without named baselines (format v1, LocalContent). SelectBaseline
	// applies a profile's spec.baseline to them.
	Baselines []BundleBaseline `json:"baselines,omitempty"`
}

// Ref is the bundle's resolution identity: its name and digest together.
// Content is resolved, accepted and consumed per name and digest, never per
// digest alone: the same digest under another name is another reference,
// resolved through that name's source and trust, and whether it resolves
// says nothing about this one.
func (b Bundle) Ref() v1alpha1.BundleReference {
	return v1alpha1.BundleReference{Name: b.Name, Digest: b.Digest}
}

// Namespace is the resolver's view of a Namespace.
type Namespace struct {
	Name   string            `json:"name"`
	UID    types.UID         `json:"uid"`
	Labels map[string]string `json:"labels"`
}

// Input is a complete snapshot of the configuration to resolve. The resolver
// is pure: the same snapshot in any order produces the same Result.
type Input struct {
	Cluster string
	// Bundles is the content that resolved, each identified by its Ref
	// (name and digest). A profile resolves only against the entry with its
	// exact pinned name and digest.
	Bundles    []Bundle
	Profiles   []v1alpha1.ComplianceProfile
	Bindings   []v1alpha1.ComplianceBinding
	Namespaces []Namespace
	// Selector, when set, decides the provider dimensions of every binding
	// whose content states its provider (Bundle.Provider). Without one,
	// the resolver's own rules apply and checks that are not engine
	// policies are unsupported.
	Selector ProviderSelector `json:"-"`
}

// BindingEpoch returns the binding-side input to EnforcementRevision: the
// admission-maintained spec.enforcementEpoch, which changes only when
// profileRef, namespaceSelector or mode change. Bindings written before the
// konstapel-binding-enforcement-epoch policy existed have no epoch; their
// metadata.generation is the epoch their current revisions were computed with,
// and the policy initializes the epoch from it on their next write, so their
// revisions do not rotate.
func BindingEpoch(b *v1alpha1.ComplianceBinding) int64 {
	if e := b.Spec.EnforcementEpoch; e > 0 {
		return e
	}
	return b.Generation
}

// Resolve computes every binding's targets and contributions and the
// effective exception eligibility per namespace and policy.
func Resolve(in Input) Result {
	profiles := make(map[string]*v1alpha1.ComplianceProfile, len(in.Profiles))
	for i := range in.Profiles {
		profiles[in.Profiles[i].Name] = &in.Profiles[i]
	}
	bundles := make(map[v1alpha1.BundleReference]*Bundle, len(in.Bundles))
	for i := range in.Bundles {
		bundles[in.Bundles[i].Ref()] = &in.Bundles[i]
	}
	namespaces := slices.SortedFunc(slices.Values(in.Namespaces), func(a, b Namespace) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.UID, b.UID))
	})

	res := Result{ContractVersion: ContractVersion, Cluster: in.Cluster, Bindings: []BindingResult{}, Eligibility: []Eligibility{}}
	schemas := schemaCache{}
	// Per namespace UID: contributions that apply, and binding-level errors that
	// make every policy there ineligible for exceptions.
	type nsState struct {
		ns            Namespace
		contributions []Contribution
		blocking      []ResolutionError
		policyErrors  map[string][]ResolutionError
	}
	states := map[types.UID]*nsState{}
	state := func(ns Namespace) *nsState {
		s := states[ns.UID]
		if s == nil {
			s = &nsState{ns: ns, policyErrors: map[string][]ResolutionError{}}
			states[ns.UID] = s
		}
		return s
	}

	for i := range in.Bindings {
		b := &in.Bindings[i]
		br := resolveBinding(in.Cluster, b, profiles, bundles, namespaces, in.Selector, schemas)
		for _, t := range br.Targets {
			s := state(Namespace{Name: t.Name, UID: t.UID})
			s.contributions = append(s.contributions, br.Contributions...)
			for _, e := range br.Errors {
				if e.Policy == "" {
					s.blocking = append(s.blocking, e)
				} else {
					s.policyErrors[e.Policy] = append(s.policyErrors[e.Policy], e)
				}
			}
		}
		res.Bindings = append(res.Bindings, br)
	}
	slices.SortFunc(res.Bindings, func(a, b BindingResult) int {
		return cmp.Or(cmp.Compare(a.Binding.Name, b.Binding.Name), cmp.Compare(a.Binding.UID, b.Binding.UID))
	})

	for _, s := range states {
		byPolicy := map[string][]Contribution{}
		for _, c := range s.contributions {
			byPolicy[c.Policy] = append(byPolicy[c.Policy], c)
		}
		for policy, cs := range byPolicy {
			errs := append(slices.Clone(s.blocking), s.policyErrors[policy]...)
			res.Eligibility = append(res.Eligibility, eligibility(NamespaceRef{Name: s.ns.Name, UID: s.ns.UID}, policy, cs, errs))
		}
	}
	slices.SortFunc(res.Eligibility, func(a, b Eligibility) int {
		return cmp.Or(cmp.Compare(a.Namespace.Name, b.Namespace.Name), cmp.Compare(a.Namespace.UID, b.Namespace.UID), cmp.Compare(a.Policy, b.Policy))
	})
	return res
}

func resolveBinding(cluster string, b *v1alpha1.ComplianceBinding, profiles map[string]*v1alpha1.ComplianceProfile, bundles map[v1alpha1.BundleReference]*Bundle, namespaces []Namespace, selectProvider ProviderSelector, schemas schemaCache) (br BindingResult) {
	br = BindingResult{
		Binding:       ObjectRevision{Name: b.Name, UID: b.UID, Generation: b.Generation},
		Targets:       []NamespaceRef{},
		Contributions: []Contribution{},
	}
	fail := func(reason Reason, profile, policy, format string, args ...any) {
		br.Errors = append(br.Errors, ResolutionError{Reason: reason, Binding: b.Name, Profile: profile, Policy: policy, Message: fmt.Sprintf(format, args...)})
	}
	defer func() {
		br.TargetCount = len(br.Targets)
		slices.SortFunc(br.Contributions, func(x, y Contribution) int {
			return cmp.Or(cmp.Compare(x.Policy, y.Policy), cmp.Compare(x.Revision, y.Revision))
		})
		slices.SortFunc(br.Errors, func(x, y ResolutionError) int {
			return cmp.Or(cmp.Compare(x.Reason, y.Reason), cmp.Compare(x.Policy, y.Policy), cmp.Compare(x.Message, y.Message))
		})
	}()

	// Targets resolve from the selector alone, so status reports scope even
	// when the profile or content does not resolve.
	selector, err := b.Spec.NamespaceSelector.AsSelector()
	if err != nil {
		fail(ReasonInvalidSelector, "", "", "namespaceSelector: %v", err)
		return br
	}
	for _, ns := range namespaces {
		if selector.Matches(labels.Set(ns.Labels)) {
			br.Targets = append(br.Targets, NamespaceRef{Name: ns.Name, UID: ns.UID})
		}
	}

	if b.Spec.Mode != v1alpha1.ModeAudit && b.Spec.Mode != v1alpha1.ModeDeny {
		fail(ReasonInvalidConfiguration, "", "", "mode %q is not Audit or Deny", b.Spec.Mode)
		return br
	}
	p := profiles[b.Spec.ProfileRef.Name]
	if p == nil {
		fail(ReasonProfileNotFound, b.Spec.ProfileRef.Name, "", "ComplianceProfile %q not found", b.Spec.ProfileRef.Name)
		return br
	}
	// Exactly the pinned name and digest: content available under another
	// name with the same digest neither satisfies nor blocks this profile.
	bundle := bundles[p.Spec.Bundle]
	if bundle == nil {
		fail(ReasonContentUnavailable, p.Name, "", "bundle %s@%s is not available", p.Spec.Bundle.Name, p.Spec.Bundle.Digest)
		return br
	}
	// The profile's baseline selection: an invalid selection resolves no
	// policy, and under a valid one only mapped policies are selectable.
	baseline := ProfileBaseline(p, bundle)
	if baseline.Problem != "" {
		fail(ReasonInvalidConfiguration, p.Name, "", "%s", baseline.Problem)
		return br
	}
	meta := make(map[string]BundlePolicy, len(bundle.Policies))
	for _, bp := range bundle.Policies {
		meta[bp.Name] = bp
	}

	profileRev := ObjectRevision{Name: p.Name, UID: p.UID, Generation: p.Generation}
	selectorCopy := *b.Spec.NamespaceSelector

	// Provider selection decides kinds, modes, parameters and one provider
	// per binding for content that states its provider. It sees exactly the
	// checks targeting itself accepts (known, namespaced); a binding-level
	// rejection leaves the binding without contributions, never partially
	// applied.
	selecting := selectProvider != nil && bundle.Provider != ""
	blocked := false
	var evaluator *Evaluator // a reporting-only selection's, when stated
	checkErrs := map[string][]ResolutionError{}
	if selecting {
		req := SelectionRequest{Provider: bundle.Provider, Mode: b.Spec.Mode}
		for _, pol := range p.Spec.Policies {
			if bp, known := meta[pol.Name]; known && bp.Scope == ScopeNamespaced && baseline.Unmapped(pol.Name) == "" {
				req.Checks = append(req.Checks, SelectedCheck{Name: pol.Name, Kind: bp.Kind, Parameters: pol.Parameters, Rendered: bp.Parameters || bp.GenericParameters,
					Exceptions: pol.Exceptions.Eligibility})
			}
		}
		if len(req.Checks) > 0 {
			v := selectProvider(req)
			for _, e := range v.Errors {
				if e.Policy == "" {
					fail(e.Reason, p.Name, "", "%s", e.Message)
					blocked = true
				} else {
					checkErrs[e.Policy] = append(checkErrs[e.Policy], e)
				}
			}
			br.ReportingOnly, br.Registered = !v.Delivery, v.Registered
			if br.ReportingOnly && v.Evaluator != nil {
				evaluator = v.Evaluator
			}
		}
	}
	for _, pol := range p.Spec.Policies {
		bp, known := meta[pol.Name]
		scope := bp.Scope
		switch {
		case !known:
			fail(ReasonUnknownPolicy, p.Name, pol.Name, "policy %q is not in bundle %s@%s", pol.Name, bundle.Name, bundle.Digest)
			continue
		case !selecting && scope == ScopeNamespaced && bp.Kind != "" && bp.Kind != ValidatingPolicyKind:
			fail(ReasonUnsupportedScope, p.Name, pol.Name, "%s", unselectedKind(pol.Name, bp.Kind))
			continue
		case scope != ScopeNamespaced:
			fail(ReasonUnsupportedScope, p.Name, pol.Name, "policy %q has %s scope; namespace targeting supports only namespaced workload resources", pol.Name, scope)
			continue
		case baseline.Unmapped(pol.Name) != "":
			fail(ReasonInvalidConfiguration, p.Name, pol.Name, "%s", baseline.Unmapped(pol.Name))
			continue
		case selecting && len(checkErrs[pol.Name]) > 0:
			for _, e := range checkErrs[pol.Name] {
				fail(e.Reason, p.Name, pol.Name, "%s", e.Message)
			}
			continue
		case !selecting && hasParameters(pol) && !bp.Parameters && !bp.GenericParameters:
			fail(ReasonInvalidConfiguration, p.Name, pol.Name, "policy %q does not accept parameters", pol.Name)
			continue
		case blocked:
			continue // the selection itself is rejected
		}
		ex, err := normalizeExceptions(pol.Exceptions)
		if err != nil {
			fail(ReasonInvalidConfiguration, p.Name, pol.Name, "policy %q: %v", pol.Name, err)
			continue
		}
		pol.Exceptions = ex
		var cfg string
		var typed json.RawMessage
		if bp.GenericParameters {
			// The effective parameters are the configuration: the profile
			// values with the pinned schema's defaults, validated and
			// canonical. Render renders exactly them into variables.params.
			if evaluator != nil {
				fail(ReasonInvalidConfiguration, p.Name, pol.Name, "policy %q: parameters under the generic parameter contract are rendered only into engine policies", pol.Name)
				continue
			}
			if typed, err = schemas.effective(bundle.Ref(), bp, pol); err != nil {
				fail(ReasonInvalidConfiguration, p.Name, pol.Name, "%v", err)
				continue
			}
			cfg = EffectiveConfigurationDigest(bp.ParameterContract, typed, ex)
		} else if cfg, err = ConfigurationDigest(pol); err != nil {
			fail(ReasonInvalidConfiguration, p.Name, pol.Name, "%v", err)
			continue
		}
		if len(bp.ParameterTypes) > 0 {
			if evaluator != nil {
				fail(ReasonInvalidConfiguration, p.Name, pol.Name, "policy %q: typed parameters are rendered only into engine policies", pol.Name)
				continue
			}
			var raw []byte
			if pol.Parameters != nil {
				raw = pol.Parameters.Raw
			}
			if typed, err = CanonicalTypedParameters(pol.Name, bp.ParameterTypes, raw); err != nil {
				fail(ReasonInvalidConfiguration, p.Name, pol.Name, "%v", err)
				continue
			}
		}
		c := Contribution{
			Cluster:             cluster,
			Binding:             br.Binding,
			Profile:             profileRev,
			Policy:              pol.Name,
			BundleName:          bundle.Name,
			BundleDigest:        bundle.Digest,
			Baseline:            baseline.Baseline,
			ConfigurationDigest: cfg,
			Mode:                b.Spec.Mode,
			NamespaceSelector:   selectorCopy,
			Exceptions:          ex,
			Parameters:          typed,
		}
		if evaluator != nil {
			// A reporting-only check: identified by its CheckRevision,
			// never by an invented enforcement revision.
			params, err := CanonicalParameters(pol)
			if err != nil {
				fail(ReasonInvalidConfiguration, p.Name, pol.Name, "%v", err)
				continue
			}
			c.Check = &ReportingCheck{Provider: evaluator.Provider, EvaluatorVersion: evaluator.Version, Kind: bp.Kind, Parameters: params}
			c.Revision = reportingRevision(c, b, p)
		} else {
			c.Revision = EnforcementRevision(EnforcementInput{
				Cluster:             cluster,
				BindingUID:          b.UID,
				BindingEpoch:        BindingEpoch(b),
				ProfileUID:          p.UID,
				ProfileGeneration:   p.Generation,
				Policy:              pol.Name,
				BundleDigest:        bundle.Digest,
				Baseline:            baseline.Baseline,
				ConfigurationDigest: cfg,
				Mode:                b.Spec.Mode,
				NamespaceSelector:   selectorCopy,
			})
		}
		br.Contributions = append(br.Contributions, c)
	}
	return br
}

// reportingRevision is the CheckRevision of a reporting-only contribution c
// of binding b and profile p.
func reportingRevision(c Contribution, b *v1alpha1.ComplianceBinding, p *v1alpha1.ComplianceProfile) string {
	return CheckRevision(CheckInput{
		Cluster:             c.Cluster,
		BindingUID:          b.UID,
		BindingEpoch:        BindingEpoch(b),
		ProfileUID:          p.UID,
		ProfileGeneration:   p.Generation,
		Provider:            c.Check.Provider,
		EvaluatorVersion:    c.Check.EvaluatorVersion,
		Kind:                c.Check.Kind,
		Policy:              c.Policy,
		BundleName:          c.BundleName,
		BundleDigest:        c.BundleDigest,
		Baseline:            c.Baseline,
		ConfigurationDigest: c.ConfigurationDigest,
	})
}

// normalizeExceptions applies the Forbidden default and re-checks what
// admission enforces, so stored objects that bypassed validation cannot
// grant eligibility.
func normalizeExceptions(ex v1alpha1.ExceptionSettings) (v1alpha1.ExceptionSettings, error) {
	switch ex.Eligibility {
	case "", v1alpha1.ExceptionsForbidden:
		return v1alpha1.ExceptionSettings{Eligibility: v1alpha1.ExceptionsForbidden}, nil
	case v1alpha1.ExceptionsSelfService:
		if ex.MaxLifetime == nil || ex.MaxLifetime.Duration <= 0 {
			return ex, fmt.Errorf("SelfService requires a positive maxLifetime")
		}
		return ex, nil
	default:
		return ex, fmt.Errorf("unknown exception eligibility %q", ex.Eligibility)
	}
}

// eligibility applies Forbidden precedence and the shortest lifetime across
// every contribution for one policy in one namespace. Mode does not matter:
// a Forbidden Audit contribution still forbids. Any error forbids.
func eligibility(ns NamespaceRef, policy string, cs []Contribution, errs []ResolutionError) Eligibility {
	e := Eligibility{Namespace: ns, Policy: policy, Effective: v1alpha1.ExceptionsSelfService, Contributors: []ContributionRef{}}
	var shortest time.Duration
	for _, c := range cs {
		e.Contributors = append(e.Contributors, ContributionRef{Binding: c.Binding, Profile: c.Profile, Mode: c.Mode, Revision: c.Revision})
		if c.Exceptions.Eligibility != v1alpha1.ExceptionsSelfService || c.Exceptions.MaxLifetime == nil {
			e.Effective = v1alpha1.ExceptionsForbidden
			continue
		}
		if d := c.Exceptions.MaxLifetime.Duration; shortest == 0 || d < shortest {
			shortest = d
		}
	}
	if len(errs) > 0 || len(cs) == 0 {
		e.Effective = v1alpha1.ExceptionsForbidden
	}
	if e.Effective == v1alpha1.ExceptionsSelfService {
		e.MaxLifetime = &Duration{shortest}
	}
	slices.SortFunc(e.Contributors, func(a, b ContributionRef) int {
		return cmp.Or(cmp.Compare(a.Binding.Name, b.Binding.Name), cmp.Compare(a.Revision, b.Revision))
	})
	if len(errs) > 0 {
		e.Errors = slices.Clone(errs)
		slices.SortFunc(e.Errors, func(a, b ResolutionError) int {
			return cmp.Or(cmp.Compare(a.Reason, b.Reason), cmp.Compare(a.Binding, b.Binding), cmp.Compare(a.Policy, b.Policy), cmp.Compare(a.Message, b.Message))
		})
	}
	return e
}

// HasParameters reports whether a profile policy sets parameters: an empty
// object or null counts as none, as in the resolver's parameter gate.
func HasParameters(p v1alpha1.ProfilePolicy) bool { return hasParameters(p) }

func hasParameters(p v1alpha1.ProfilePolicy) bool {
	if p.Parameters == nil {
		return false
	}
	raw := strings.TrimSpace(string(p.Parameters.Raw))
	return raw != "" && raw != "null" && raw != "{}"
}
