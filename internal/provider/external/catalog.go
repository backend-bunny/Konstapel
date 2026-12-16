package external

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// DefaultMaxStatusAge bounds how old a registration's last compatible
// observation may be for new work to select it. The controller re-probes
// every registration well within it, so only a status nobody refreshes,
// for example while no controller leads, goes stale.
const DefaultMaxStatusAge = 5 * time.Minute

// CatalogOptions configure a Catalog.
type CatalogOptions struct {
	// BuiltIn is the compiled-in registry (installed.Registry()). Required.
	BuiltIn *provider.Registry
	// External enables registered external providers. When false,
	// Registrations are ignored and every contract that is not built in is
	// UnknownProvider, exactly as without registration support.
	External bool
	// Registrations are the AssessmentProviders, in any order.
	Registrations []v1alpha1.AssessmentProvider
	// Now is the selection time; MaxStatusAge (default DefaultMaxStatusAge)
	// bounds the age of the observation a selection relies on.
	Now          time.Time
	MaxStatusAge time.Duration
}

// Catalog resolves provider contracts for new work: built-in providers
// first, then registered external providers. It is an immutable, pure
// function of its options; it reads no cluster and contacts no endpoint.
type Catalog struct {
	builtIn  *provider.Registry
	external bool
	regs     []v1alpha1.AssessmentProvider
	now      time.Time
	maxAge   time.Duration
}

// NewCatalog builds a catalog.
func NewCatalog(o CatalogOptions) (*Catalog, error) {
	if o.BuiltIn == nil {
		return nil, errors.New("provider catalog: no built-in registry")
	}
	c := &Catalog{builtIn: o.BuiltIn, external: o.External, now: o.Now, maxAge: o.MaxStatusAge}
	if c.maxAge <= 0 {
		c.maxAge = DefaultMaxStatusAge
	}
	if o.External {
		c.regs = make([]v1alpha1.AssessmentProvider, 0, len(o.Registrations))
		for i := range o.Registrations {
			c.regs = append(c.regs, *o.Registrations[i].DeepCopy())
		}
		slices.SortFunc(c.regs, func(a, b v1alpha1.AssessmentProvider) int { return cmp.Compare(a.Name, b.Name) })
	}
	return c, nil
}

// Selected is a resolved contract: a built-in provider's descriptor, or the
// frozen identity of the one selected registration.
type Selected struct {
	Contract string
	BuiltIn  *provider.Descriptor
	External *Frozen
}

// BuiltIn reports whether a provider name is built into Konstapel, at any
// contract version. Such a name is never resolved to a registration.
func (c *Catalog) BuiltIn(name string) bool {
	return slices.ContainsFunc(c.builtIn.Descriptors(), func(d provider.Descriptor) bool { return d.Name == name })
}

// Resolve selects the provider of contract for new work that needs the
// given capabilities. Rules, in order:
//
//   - An empty contract is the built-in default; a malformed one is
//     InvalidSelection.
//   - A built-in provider name resolves only to the built-in provider
//     (IncompatibleVersion for another version); registrations are not
//     consulted, so a built-in provider is never shadowed.
//   - Without external providers enabled, or without a registration of
//     the name, the contract is UnknownProvider. Registrations of the name
//     at other contract versions only are IncompatibleVersion.
//   - Of the registrations of the contract, those with newRequests
//     Disabled are never selected: none Enabled is ProviderDisabled, more
//     than one Enabled is AmbiguousProvider. Selection never picks among
//     registrations, so it does not depend on order, age or health.
//   - The one Enabled registration must allow every needed capability
//     (UnsupportedCapability), and its status must show it Ready, with a
//     compatible identity, for its current revision, observed within the
//     maximum status age (ProviderUnavailable otherwise).
//
// The result freezes the selected registration's current revision.
func (c *Catalog) Resolve(contract string, need ...v1alpha1.AssessmentProviderCapability) (Selected, *provider.SelectionError) {
	return c.resolve(contract, false, need)
}

// ResolveIdentity selects the provider of contract by identity only: the
// rules of Resolve without its capability and readiness rules. The one
// Enabled registration of the contract is selected whatever its status
// shows (Ready or not, probed or not, observed how long ago), and its
// identity is the registration's own (Expected), never an observation.
// It starts no work: the current derivation of a reporting-only binding
// (add-reporting-current-status design Decision 4) compares the identity
// with the one a run froze, and readiness or probe age never decides
// that comparison.
func (c *Catalog) ResolveIdentity(contract string) (Selected, *provider.SelectionError) {
	return c.resolve(contract, true, nil)
}

func (c *Catalog) resolve(contract string, identityOnly bool, need []v1alpha1.AssessmentProviderCapability) (Selected, *provider.SelectionError) {
	if contract == "" {
		contract = c.builtIn.Default()
	}
	name, version, err := provider.ParseContract(contract)
	if err != nil {
		return Selected{}, &provider.SelectionError{Reason: provider.ReasonInvalidSelection, Message: err.Error()}
	}
	if c.BuiltIn(name) {
		d, serr := c.builtIn.Lookup(contract)
		if serr != nil {
			return Selected{}, serr
		}
		return Selected{Contract: d.Contract(), BuiltIn: &d}, nil
	}
	fail := func(reason provider.SelectionReason, format string, a ...any) (Selected, *provider.SelectionError) {
		return Selected{}, &provider.SelectionError{Reason: reason, Message: fmt.Sprintf(format, a...)}
	}
	if !c.external {
		return fail(provider.ReasonUnknownProvider, "provider %s is not installed (installed: %s); registered external providers are not enabled on this controller",
			contract, strings.Join(c.builtIn.Contracts(), ", "))
	}
	var named, matching, enabled []v1alpha1.AssessmentProvider
	for _, ap := range c.regs {
		if ap.Spec.Provider.Name != name {
			continue
		}
		named = append(named, ap)
		if int(ap.Spec.Compatibility.ContractVersion) != version {
			continue
		}
		matching = append(matching, ap)
		if enabledForNew(&ap) {
			enabled = append(enabled, ap)
		}
	}
	switch {
	case len(named) == 0:
		return fail(provider.ReasonUnknownProvider, "provider %s is neither installed (installed: %s) nor registered", contract, strings.Join(c.builtIn.Contracts(), ", "))
	case len(matching) == 0:
		var versions []string
		for _, ap := range named {
			versions = append(versions, Expected(&ap).Contract())
		}
		slices.Sort(versions)
		return fail(provider.ReasonIncompatibleVersion, "provider contract %s is not registered; registrations name %s", contract, list(slices.Compact(versions)))
	case len(enabled) == 0:
		return fail(provider.ReasonProviderDisabled, "every registration of %s (%s) has newRequests Disabled or is being deleted", contract, names(matching))
	case len(enabled) > 1:
		return fail(provider.ReasonAmbiguousProvider, "registrations %s all name %s with newRequests Enabled; disable all but one", names(enabled), contract)
	}
	ap := &enabled[0]
	f := Expected(ap)
	if identityOnly {
		return Selected{Contract: f.Contract(), External: &f}, nil
	}
	for _, n := range need {
		if !f.Allows(n) {
			return fail(provider.ReasonUnsupportedCapability, "registration %s of %s does not allow %s (allows %v)", ap.Name, contract, n, f.Capabilities)
		}
	}
	if msg := c.unready(ap, need); msg != "" {
		return fail(provider.ReasonProviderUnavailable, "registration %s of %s: %s", ap.Name, contract, msg)
	}
	return Selected{Contract: f.Contract(), External: &f}, nil
}

// unready explains why the registration's status does not show it Ready
// for its current revision, or is "".
func (c *Catalog) unready(ap *v1alpha1.AssessmentProvider, need []v1alpha1.AssessmentProviderCapability) string {
	st := ap.Status
	gen := ap.Generation
	if st.ObservedGeneration != gen {
		return fmt.Sprintf("its status describes revision %d, not the current revision %d", st.ObservedGeneration, gen)
	}
	ready := meta.FindStatusCondition(st.Conditions, v1alpha1.ProviderConditionReady)
	switch {
	case ready == nil || ready.ObservedGeneration != gen:
		return fmt.Sprintf("revision %d is not probed yet", gen)
	case ready.Status != metav1.ConditionTrue:
		return fmt.Sprintf("not Ready (%s): %s", ready.Reason, bound(ready.Message, 256))
	}
	id := st.Identity
	f := Expected(ap)
	switch {
	case id == nil:
		return "no compatible identity is observed"
	case id.Name != f.Provider || id.ReleaseDigest != f.ReleaseDigest || id.Protocol != f.Protocol || id.ContractVersion != f.ContractVersion ||
		id.EvaluatorVersion != f.EvaluatorVersion || id.PayloadVersion != f.PayloadVersion:
		return "the observed identity differs from the registration"
	case c.now.Sub(id.ObservedAt.Time) > c.maxAge:
		return fmt.Sprintf("it was last observed compatible at %s, more than %s ago", id.ObservedAt.UTC().Format(time.RFC3339), c.maxAge)
	}
	for _, n := range need {
		if !slices.Contains(id.Capabilities, n) {
			return fmt.Sprintf("the endpoint was not observed serving %s", n)
		}
	}
	return ""
}

// Conflicts are the other registrations that make ap's contract
// ambiguous: every other registration of the same provider name and
// contract version with newRequests Enabled, sorted. It is empty while ap
// itself is Disabled.
func (c *Catalog) Conflicts(ap *v1alpha1.AssessmentProvider) []string {
	if !enabledForNew(ap) {
		return nil
	}
	var out []string
	for _, o := range c.regs {
		if o.Name != ap.Name && o.Spec.Provider.Name == ap.Spec.Provider.Name &&
			o.Spec.Compatibility.ContractVersion == ap.Spec.Compatibility.ContractVersion && enabledForNew(&o) {
			out = append(out, o.Name)
		}
	}
	return out
}

// Registration returns the registration of the given name, or nil.
func (c *Catalog) Registration(name string) *v1alpha1.AssessmentProvider {
	i := slices.IndexFunc(c.regs, func(ap v1alpha1.AssessmentProvider) bool { return ap.Name == name })
	if i < 0 {
		return nil
	}
	return c.regs[i].DeepCopy()
}

// enabledForNew: newRequests is Enabled (the default) and the registration
// is not being deleted.
func enabledForNew(ap *v1alpha1.AssessmentProvider) bool {
	return ap.Spec.NewRequests != v1alpha1.ProviderNewRequestsDisabled && ap.DeletionTimestamp == nil
}

func names(aps []v1alpha1.AssessmentProvider) string {
	out := make([]string, 0, len(aps))
	for _, ap := range aps {
		out = append(out, ap.Name)
	}
	return list(out)
}

// list joins at most eight names, then counts the rest.
func list(s []string) string {
	const shown = 8
	if len(s) <= shown {
		return strings.Join(s, ", ")
	}
	return strings.Join(s[:shown], ", ") + " and " + strconv.Itoa(len(s)-shown) + " more"
}

// TargetingSelector is the targeting resolver's provider selection over
// this catalog (add-assessment-provider-contract 6.3, Decision 8 option a).
// A built-in contract, an empty or a malformed one is the built-in
// registry's Select. Any other contract is a registered one, validated here
// on every resolution with Resolve: unknown, disabled, ambiguous, unready
// and stale registrations reject the binding (ContentUnavailable), and an
// earlier verdict is never reused. Registered checks are reporting-only:
// Audit only, of kinds no built-in provider owns, without parameters (no
// provider-supplied parameter schema is known at selection, so parameters
// are rejected rather than dropped), and exception-ineligible: SelfService
// is rejected by the same rule as for installed kinds
// (provider.ExceptionProblem over RegisteredCheckKind), whatever the
// registration allows.
func (c *Catalog) TargetingSelector() targeting.ProviderSelector {
	return c.selector(func(contract string) *provider.SelectionError {
		_, serr := c.Resolve(contract)
		return serr
	})
}

// IdentitySelector is TargetingSelector with registered contracts
// resolved by ResolveIdentity: a registration that is not Ready, not yet
// probed or observed too long ago does not reject the binding. Every other
// rule is TargetingSelector's. Only the current derivation of a
// reporting-only binding uses it, to resolve what a run starting now
// would freeze without depending on readiness; no work is started from it.
func (c *Catalog) IdentitySelector() targeting.ProviderSelector {
	return c.selector(func(contract string) *provider.SelectionError {
		_, serr := c.ResolveIdentity(contract)
		return serr
	})
}

func (c *Catalog) selector(resolve func(contract string) *provider.SelectionError) targeting.ProviderSelector {
	builtIn := c.builtIn.TargetingSelector()
	return func(req targeting.SelectionRequest) targeting.SelectionVerdict {
		name, _, err := provider.ParseContract(req.Provider)
		if req.Provider == "" || err != nil || c.BuiltIn(name) {
			return builtIn(req)
		}
		var errs []provider.SelectionError
		if serr := resolve(req.Provider); serr != nil {
			errs = append(errs, *serr)
		}
		for _, chk := range req.Checks {
			if owner, ok := c.builtIn.KindOwner(chk.Kind); ok {
				errs = append(errs, provider.SelectionError{Reason: provider.ReasonMixedProviders, Check: chk.Name,
					Message: fmt.Sprintf("kind %s belongs to the built-in %s, not the registered %s", chk.Kind, owner, req.Provider)})
				continue
			}
			k := RegisteredCheckKind(chk.Kind)
			if !slices.Contains(k.Modes, req.Mode) {
				errs = append(errs, provider.SelectionError{Reason: provider.ReasonUnsupportedMode, Check: chk.Name,
					Message: fmt.Sprintf("%s checks are reporting-only and accept Audit, not %s", req.Provider, req.Mode)})
			}
			if chk.Parameters != nil {
				// No provider-supplied parameter schema is held here, and no
				// verdict that would depend on one is cached: parameters are
				// rejected, never dropped.
				errs = append(errs, provider.SelectionError{Reason: provider.ReasonInvalidParameters, Check: chk.Name,
					Message: fmt.Sprintf("check %s of registered provider %s does not accept parameters", chk.Name, req.Provider)})
			}
			if e := provider.ExceptionProblem(k, provider.CheckSelection{Name: chk.Name, Kind: chk.Kind, Exceptions: chk.Exceptions}); e != nil {
				errs = append(errs, *e)
			}
		}
		v := provider.Verdict(errs)
		v.Registered = true
		return v
	}
}

// RegisteredCheckKind is the capability contract of every check kind a
// registered external provider evaluates: reporting-only (no delivery),
// Audit only, no parameters, and no workload exceptions. An
// AssessmentProvider declares no check-kind capability: it names a
// provider, its versions and the protocol capabilities it allows
// (Collect, Evaluate, Scan), none of which is exception support. So
// selection never infers exception support from a registration, its
// reporting capability or its Audit mode (owner decision 2026-12-11);
// reporting-specific risk acceptance would need its own explicit
// contract first.
func RegisteredCheckKind(kind string) provider.CheckKind {
	return provider.CheckKind{Kind: kind, Delivery: false, Modes: []v1alpha1.EnforcementMode{v1alpha1.ModeAudit},
		Parameters: provider.ParameterContract{Source: provider.ParametersNone}}
}
