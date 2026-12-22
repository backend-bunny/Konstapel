package provider

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// SelectionReason is a bounded explanation of a rejected selection.
type SelectionReason string

const (
	// ReasonInvalidSelection: the selection itself is malformed (no checks,
	// a repeated check, an unparseable provider contract).
	ReasonInvalidSelection SelectionReason = "InvalidSelection"
	// ReasonUnknownProvider: no installed provider has the requested name.
	ReasonUnknownProvider SelectionReason = "UnknownProvider"
	// ReasonIncompatibleVersion: the provider is installed at another
	// contract version, cannot read the capture version, or does not
	// evaluate with the recorded evaluator version.
	ReasonIncompatibleVersion SelectionReason = "IncompatibleVersion"
	// ReasonMixedProviders: the checks belong to more than one provider, or
	// to a provider other than the selected one. A binding uses one provider.
	ReasonMixedProviders SelectionReason = "MixedProviders"
	// ReasonUnsupportedCheck: no installed provider evaluates the check kind.
	ReasonUnsupportedCheck SelectionReason = "UnsupportedCheck"
	// ReasonUnsupportedMode: the check kind does not accept the binding mode
	// (Deny for a reporting-only kind).
	ReasonUnsupportedMode SelectionReason = "UnsupportedMode"
	// ReasonInvalidParameters: the parameters violate the check's contract.
	ReasonInvalidParameters SelectionReason = "InvalidParameters"
	// ReasonIneligibleExceptions: the profile sets SelfService exception
	// eligibility for a check whose kind does not declare
	// CheckKind.WorkloadExceptions, which no registered external kind does
	// (ExceptionProblem). The check is rejected, never resolved as
	// Forbidden.
	ReasonIneligibleExceptions SelectionReason = "IneligibleExceptions"

	// Registered external providers (add-external-assessment-providers
	// 2.2). Each is a reason new work cannot select a registration; none
	// falls back to another registration, release or provider.

	// ReasonProviderDisabled: every registration of the contract has
	// newRequests Disabled. Work already frozen to one may still drain.
	ReasonProviderDisabled SelectionReason = "ProviderDisabled"
	// ReasonAmbiguousProvider: more than one Enabled registration names the
	// contract. Neither is chosen; all but one must be Disabled.
	ReasonAmbiguousProvider SelectionReason = "AmbiguousProvider"
	// ReasonUnsupportedCapability: the registration does not allow, or its
	// endpoint does not serve, a capability the work needs.
	ReasonUnsupportedCapability SelectionReason = "UnsupportedCapability"
	// ReasonProviderUnavailable: the registration is not Ready for its
	// current revision: its endpoint is unavailable, incompatible or not
	// yet probed, or its status is stale.
	ReasonProviderUnavailable SelectionReason = "ProviderUnavailable"
)

// BindingReason maps a selection reason to the existing ComplianceBinding
// condition reason that reports it, so surfacing selection errors needs no
// new API reason: provider contracts are already reported as unavailable
// (Incompatible) content, unsupported policy types as UnsupportedScope, and
// configuration the provider cannot honour as InvalidConfiguration.
//
// Every reason a registered external provider cannot be selected is the
// provider contract being unavailable: ContentUnavailable.
func (r SelectionReason) BindingReason() string {
	switch r {
	case ReasonUnknownProvider, ReasonIncompatibleVersion,
		ReasonProviderDisabled, ReasonAmbiguousProvider, ReasonUnsupportedCapability, ReasonProviderUnavailable:
		return v1alpha1.ReasonContentUnavailable
	case ReasonUnsupportedCheck:
		return v1alpha1.ReasonUnsupportedScope
	case ReasonIneligibleExceptions:
		// Exception eligibility the kind cannot honour is configuration,
		// named on the check, never a silent Forbidden.
		return v1alpha1.ReasonInvalidConfiguration
	default:
		return v1alpha1.ReasonInvalidConfiguration
	}
}

// SelectionError is one attributable reason a selection was rejected.
type SelectionError struct {
	Reason SelectionReason `json:"reason"`
	// Check is the check the error concerns; empty for the whole selection.
	Check   string `json:"check,omitempty"`
	Message string `json:"message"`
}

func (e *SelectionError) Error() string {
	if e.Check == "" {
		return fmt.Sprintf("%s: %s", e.Reason, e.Message)
	}
	return fmt.Sprintf("%s: check %s: %s", e.Reason, e.Check, e.Message)
}

// Selection is one binding's request: one provider, one mode, and the
// checks its profile selects from verified content.
type Selection struct {
	// Provider is the content's provider contract ("name/vN"); empty means
	// the registry default, which is the Kyverno provider in production, so
	// existing bindings keep resolving as before.
	Provider string
	Mode     v1alpha1.EnforcementMode
	Checks   []CheckSelection
}

// CheckSelection is one selected check.
type CheckSelection struct {
	// Name is the logical check (policy) name within the content.
	Name string
	// Kind is the check definition's "<group>/<version>/<Kind>".
	Kind string
	// Parameters are the profile's parameters for the check; nil, null and
	// {} mean none, as in targeting.HasParameters.
	Parameters *apiextensionsv1.JSON
	// Content is the verified content's parameter contract for the check,
	// used by kinds whose parameters come from content.
	Content ContentParameters
	// Exceptions is the profile's exception eligibility for the check as
	// set (empty when unset, which means Forbidden).
	Exceptions v1alpha1.ExceptionEligibility
}

// ContentParameters is what verified content and delivery state about a
// check's parameters, for ParametersFromContent kinds.
type ContentParameters struct {
	// Declared is true when the content declares a parameter contract
	// (targeting.PolicySource.ParametersValidated); Schema is then the
	// policy's schema, nil meaning it accepts none.
	Declared bool
	Schema   []byte
	// Rendered is true when delivery renders the parameters
	// (targeting.BundlePolicy.GenericParameters). Unrendered parameters are
	// rejected, never dropped.
	Rendered bool
}

// Plan is an accepted selection. It exists only when every check is
// supported; a rejected selection yields no plan, so nothing is partially
// applied.
type Plan struct {
	Provider         string                   `json:"provider"`
	EvaluatorVersion int                      `json:"evaluatorVersion"`
	CaptureVersion   int                      `json:"captureVersion"`
	Mode             v1alpha1.EnforcementMode `json:"mode"`
	// Delivery is true when every check is delivered as an engine policy by
	// the delivery owner; false for reporting-only selections, which must
	// not claim engine readiness or produce engine resources.
	Delivery bool           `json:"delivery"`
	Checks   []PlannedCheck `json:"checks"`
}

// PlannedCheck is one accepted check.
type PlannedCheck struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// Select validates a selection against the installed providers. It returns
// a plan, or every reason the selection is rejected and no plan. It is pure:
// it reads no cluster, registry or file, and never executes anything.
func (r *Registry) Select(sel Selection) (*Plan, []SelectionError) {
	var errs []SelectionError
	fail := func(reason SelectionReason, check, format string, a ...any) {
		errs = append(errs, SelectionError{Reason: reason, Check: check, Message: fmt.Sprintf(format, a...)})
	}
	if sel.Mode != v1alpha1.ModeAudit && sel.Mode != v1alpha1.ModeDeny {
		fail(ReasonInvalidSelection, "", "mode %q is not Audit or Deny", sel.Mode)
	}
	if len(sel.Checks) == 0 {
		fail(ReasonInvalidSelection, "", "selects no checks")
	}
	d, lerr := r.Lookup(sel.Provider)
	if lerr != nil {
		errs = append(errs, *lerr)
	}

	// Which providers own the selected kinds, independent of the request.
	owners := map[string]bool{}
	for _, c := range sel.Checks {
		if o, ok := r.byKind[c.Kind]; ok {
			owners[o] = true
		}
	}
	if len(owners) > 1 {
		fail(ReasonMixedProviders, "", "checks belong to providers %s; a binding uses one provider", strings.Join(slices.Sorted(maps.Keys(owners)), ", "))
	}

	plan := &Plan{Provider: d.Contract(), EvaluatorVersion: d.EvaluatorVersion, CaptureVersion: d.Capture.Write, Mode: sel.Mode, Delivery: true, Checks: []PlannedCheck{}}
	seen := map[string]bool{}
	for _, c := range sel.Checks {
		if c.Name == "" || seen[c.Name] {
			fail(ReasonInvalidSelection, c.Name, "check names must be non-empty and unique")
			continue
		}
		seen[c.Name] = true
		owner, owned := r.byKind[c.Kind]
		switch {
		case !owned:
			fail(ReasonUnsupportedCheck, c.Name, "no installed provider evaluates %q", c.Kind)
			continue
		case lerr != nil:
			continue // the provider itself is the error
		case owner != d.Name:
			if len(owners) == 1 {
				fail(ReasonMixedProviders, c.Name, "kind %s belongs to %s, not the selected %s", c.Kind, owner, d.Contract())
			}
			continue
		}
		k := kindOf(d, c.Kind)
		if !slices.Contains(k.Modes, sel.Mode) && (sel.Mode == v1alpha1.ModeAudit || sel.Mode == v1alpha1.ModeDeny) {
			fail(ReasonUnsupportedMode, c.Name, "%s accepts %s, not %s", c.Kind, modes(k.Modes), sel.Mode)
		}
		if msg := parameterProblem(k, c); msg != "" {
			fail(ReasonInvalidParameters, c.Name, "%s", msg)
		}
		if e := ExceptionProblem(k, c); e != nil {
			errs = append(errs, *e)
		}
		plan.Delivery = plan.Delivery && k.Delivery
		plan.Checks = append(plan.Checks, PlannedCheck{Name: c.Name, Kind: c.Kind})
	}
	if len(errs) > 0 {
		slices.SortStableFunc(errs, func(a, b SelectionError) int {
			return cmp.Or(cmp.Compare(a.Check, b.Check), cmp.Compare(a.Reason, b.Reason))
		})
		return nil, errs
	}
	slices.SortFunc(plan.Checks, func(a, b PlannedCheck) int { return cmp.Compare(a.Name, b.Name) })
	return plan, nil
}

// ExceptionProblem applies a check kind's declared exception capability to
// one selected check. It is the one rule for every provider: Registry.Select
// applies it to installed kinds, and external.Catalog.TargetingSelector to
// the kinds of registered external providers (external.RegisteredCheckKind),
// so exception support comes only from an explicit
// CheckKind.WorkloadExceptions declaration, never from registration, the
// Audit mode or a reporting capability (owner decision 2026-12-11).
// SelfService for a kind without that declaration is rejected, naming the
// check (IneligibleExceptions, reported as InvalidConfiguration): never
// ignored, downgraded to Forbidden or rewritten. Forbidden, set or by
// default, is always accepted.
func ExceptionProblem(k CheckKind, c CheckSelection) *SelectionError {
	if c.Exceptions != v1alpha1.ExceptionsSelfService || k.WorkloadExceptions {
		return nil
	}
	return &SelectionError{Reason: ReasonIneligibleExceptions, Check: c.Name, Message: fmt.Sprintf(
		"check %q (%s) is exception-ineligible: workload exceptions are unsupported for it, so %s exception eligibility is rejected; remove the setting or set %s, the default",
		c.Name, c.Kind, v1alpha1.ExceptionsSelfService, v1alpha1.ExceptionsForbidden)}
}

// parameterProblem applies the kind's parameter contract. Content-defined
// contracts keep the existing Kyverno semantics exactly: parameters must
// satisfy the content's declared schema when there is one, and are rejected
// unless delivery renders them.
func parameterProblem(k CheckKind, c CheckSelection) string {
	if !targeting.HasParameters(v1alpha1.ProfilePolicy{Parameters: c.Parameters}) {
		return ""
	}
	raw := c.Parameters.Raw
	switch k.Parameters.Source {
	case ParametersFromContent:
		if c.Content.Declared {
			if err := bundle.ValidatePolicyParameters(c.Name, c.Content.Schema, raw); err != nil {
				return err.Error()
			}
		}
		if !c.Content.Rendered {
			return fmt.Sprintf("policy %q does not accept parameters", c.Name)
		}
		return ""
	case ParametersFromDescriptor:
		if err := bundle.ValidatePolicyParameters(c.Name, k.Parameters.Schema, raw); err != nil {
			return err.Error()
		}
		return ""
	default:
		return fmt.Sprintf("%s accepts no parameters", k.Kind)
	}
}

func kindOf(d Descriptor, kind string) CheckKind {
	for _, k := range d.Checks {
		if k.Kind == kind {
			return k
		}
	}
	return CheckKind{}
}

func modes(ms []v1alpha1.EnforcementMode) string {
	s := make([]string, len(ms))
	for i, m := range ms {
		s[i] = string(m)
	}
	return strings.Join(s, ", ")
}

// KindOwner returns the installed provider that evaluates a check kind.
func (r *Registry) KindOwner(kind string) (string, bool) {
	name, ok := r.byKind[kind]
	return name, ok
}

// TargetingSelector is Select as the targeting resolver's provider
// selection (add-assessment-provider-contract 6.3). It is pure: a function
// of the request and this immutable registry, evaluated on every
// resolution, so no verdict is cached. Content parameter contracts are not
// declared here (Declared false): the resolver's message for parameters it
// does not render stays exactly the existing one, and the controller's
// parameter validator refines it as before.
func (r *Registry) TargetingSelector() targeting.ProviderSelector {
	return func(req targeting.SelectionRequest) targeting.SelectionVerdict {
		sel := Selection{Provider: req.Provider, Mode: req.Mode}
		for _, c := range req.Checks {
			sel.Checks = append(sel.Checks, CheckSelection{Name: c.Name, Kind: c.Kind, Parameters: c.Parameters, Content: ContentParameters{Rendered: c.Rendered},
				Exceptions: c.Exceptions})
		}
		plan, errs := r.Select(sel)
		v := Verdict(errs)
		switch {
		case plan != nil:
			v.Delivery = plan.Delivery
		default:
			reporting, err := r.ReportingOnly(req.Provider)
			v.Delivery = err != nil || !reporting
		}
		if !v.Delivery {
			// The installed reporting-only provider's evaluation identity,
			// which its checks' CheckRevision covers. It is stated also
			// when a sibling check is rejected, so the checks that do
			// resolve keep the same revision kind.
			if d, lerr := r.Lookup(req.Provider); lerr == nil {
				v.Evaluator = &targeting.Evaluator{Provider: d.Contract(), Version: d.EvaluatorVersion}
			}
		}
		return v
	}
}

// Verdict maps selection errors to the resolver's errors, with the
// existing binding reason of each (SelectionReason.BindingReason). Delivery
// and Registered are the caller's.
func Verdict(errs []SelectionError) targeting.SelectionVerdict {
	var v targeting.SelectionVerdict
	for _, e := range errs {
		v.Errors = append(v.Errors, targeting.ResolutionError{Reason: targeting.Reason(e.Reason.BindingReason()), Policy: e.Check, Message: e.Message})
	}
	return v
}
