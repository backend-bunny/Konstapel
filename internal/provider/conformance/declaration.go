package conformance

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// The reviewed outcome-capability declaration (add-trivy-vulnerability-
// assessment owner decision D, task 4.6). A provider states, for each
// payload and evaluator version it evaluates, which observation states and
// outcomes its evaluator can produce, and gives a reviewed reason for each
// one it never produces. The harness then
//
//   - refuses a declaration that is incomplete, names a capability it does
//     not know, states one capability both ways, or contradicts itself
//     (an attributable state without any outcome, or an outcome without
//     the attributable state);
//   - fails every evaluation output that the declaration does not allow
//     (KindUndeclared), so tests and the runtime output checks of every
//     evaluation the suite makes enforce the declaration;
//   - skips a mutation only when every capability it requires is declared
//     unsupported, and then reports it as not applicable with the
//     declaration's own reviewed justification for that mutation, never as
//     caught (RunMutations);
//   - requires every other mutation to be exposed by a case and caught: a
//     supported capability without a case that exposes its mutations fails.
//
// A declaration is a reviewed claim, enforced by tests and output checks.
// A finite set of cases does not prove that an undeclared outcome can never
// occur.
//
// An attributable unknown outcome (CapUnknown), an unknown evidence state
// (Missing, Rejected or Unresolved) and incomplete evidence are three
// different things: the declaration names the first two separately, and
// completeness is never a capability (it follows from the states by the
// summary rules).

// Capability is one observation state or outcome an evaluator can produce.
type Capability string

// The observation states.
const (
	// CapAttributable: usable evidence that carries an outcome.
	CapAttributable Capability = "state:Attributable"
	CapMissing      Capability = "state:Missing"
	CapRejected     Capability = "state:Rejected"
	CapUnresolved   Capability = "state:Unresolved"
)

// The outcomes of attributable evidence.
const (
	CapPass  Capability = "outcome:pass"
	CapFail  Capability = "outcome:fail"
	CapError Capability = "outcome:error"
	CapSkip  Capability = "outcome:skip"
	// CapUnknown: an attributable observation whose normalized outcome is
	// unknown (a warning, say). It is not an unknown evidence state and
	// not incomplete evidence.
	CapUnknown Capability = "outcome:unknown"
	// CapNotApplicable: attributable evidence outside the check's scope,
	// never counted as a pass.
	CapNotApplicable Capability = "outcome:not-applicable"
)

// AllCapabilities are every capability, in declaration order. A
// declaration states each one exactly once.
var AllCapabilities = []Capability{CapAttributable, CapMissing, CapRejected, CapUnresolved,
	CapPass, CapFail, CapError, CapSkip, CapUnknown, CapNotApplicable}

// outcomeCapabilities are the capabilities that need attributable
// evidence.
var outcomeCapabilities = []Capability{CapPass, CapFail, CapError, CapSkip, CapUnknown, CapNotApplicable}

// Versions are the payload and evaluator versions an input is evaluated
// with. They key a provider's declarations.
type Versions struct {
	Payload   int `json:"payload"`
	Evaluator int `json:"evaluator"`
}

func (v Versions) String() string {
	return fmt.Sprintf("payload version %d, evaluator version %d", v.Payload, v.Evaluator)
}

// Declaration is a provider's reviewed outcome-capability declaration for
// one payload and evaluator version.
type Declaration struct {
	// Contract is the provider contract ("name/vN").
	Contract string
	Versions Versions
	// Supported are the capabilities the evaluator can produce.
	Supported []Capability
	// Unsupported are the capabilities the evaluator never produces under
	// these versions, each with its reviewed reason.
	Unsupported map[Capability]string
	// NotApplicable holds, for each mutation whose every required
	// capability is unsupported, its own reviewed justification. It has
	// no entry for any other mutation.
	NotApplicable map[string]string
}

// Supports reports whether the declaration states c as supported.
func (d Declaration) Supports(c Capability) bool { return slices.Contains(d.Supported, c) }

// Validate refuses a declaration that is not one complete, consistent,
// reviewed statement for contract.
func (d Declaration) Validate(contract string) error {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if d.Contract != contract {
		fail("the declaration is for %q, the adapter implements %q", d.Contract, contract)
	}
	if d.Versions.Payload <= 0 || d.Versions.Evaluator <= 0 {
		fail("the declaration needs a positive payload and evaluator version, not %+v", d.Versions)
	}
	stated := map[Capability]int{}
	for _, c := range d.Supported {
		stated[c]++
	}
	for c, reason := range d.Unsupported {
		stated[c]++
		if strings.TrimSpace(reason) == "" {
			fail("%s is unsupported without a reviewed reason", c)
		}
	}
	for c, n := range stated {
		switch {
		case !slices.Contains(AllCapabilities, c):
			fail("capability %q is not one the harness knows", c)
		case n > 1:
			fail("%s is stated %d times (supported and unsupported, or repeated)", c, n)
		}
	}
	for _, c := range AllCapabilities {
		if stated[c] == 0 {
			fail("%s is stated neither as supported nor as unsupported", c)
		}
	}
	outcomes := slices.ContainsFunc(outcomeCapabilities, d.Supports)
	switch {
	case d.Supports(CapAttributable) && !outcomes:
		fail("%s is supported but no outcome is: attributable evidence always carries one", CapAttributable)
	case !d.Supports(CapAttributable) && outcomes:
		fail("an outcome is supported but %s is not: only attributable evidence carries an outcome", CapAttributable)
	}
	known := map[string]mutation{}
	for _, m := range mutations() {
		known[m.name] = m
	}
	for name, why := range d.NotApplicable {
		m, ok := known[name]
		switch {
		case !ok:
			fail("a justification names %q, which is not a mutation", name)
		case d.applicable(m):
			fail("mutation %q is applicable (it requires one of %v), so it cannot be excluded", name, m.requires)
		case strings.TrimSpace(why) == "":
			fail("mutation %q is excluded without a reviewed justification", name)
		}
	}
	for _, m := range mutations() {
		if _, ok := d.NotApplicable[m.name]; !ok && !d.applicable(m) {
			fail("mutation %q requires one of %v, all unsupported, and has no reviewed justification of its own", m.name, m.requires)
		}
	}
	slices.SortFunc(errs, func(a, b error) int { return strings.Compare(a.Error(), b.Error()) })
	return errors.Join(errs...)
}

// applicable reports whether m can apply under the declaration: it
// requires nothing, or some capability it requires is supported.
func (d Declaration) applicable(m mutation) bool {
	return len(m.requires) == 0 || slices.ContainsFunc(m.requires, d.Supports)
}

// notApplicable is why m is skipped: the unsupported prerequisites with
// the declaration's reasons, and the mutation's own justification.
func (d Declaration) notApplicable(m mutation) string {
	var why []string
	for _, c := range m.requires {
		why = append(why, fmt.Sprintf("%s unsupported (%s)", c, d.Unsupported[c]))
	}
	return fmt.Sprintf("%s %s: %s; %s", d.Contract, d.Versions, strings.Join(why, "; "), d.NotApplicable[m.name])
}

// CheckDeclarations validates a provider's declarations: each one is
// valid for contract, and no two are for the same versions.
func CheckDeclarations(contract string, ds []Declaration) (map[Versions]Declaration, error) {
	if len(ds) == 0 {
		return nil, fmt.Errorf("%s supplies no outcome-capability declaration", contract)
	}
	out := map[Versions]Declaration{}
	var errs []error
	for _, d := range ds {
		if err := d.Validate(contract); err != nil {
			errs = append(errs, fmt.Errorf("the declaration for %s: %w", d.Versions, err))
			continue
		}
		if _, dup := out[d.Versions]; dup {
			errs = append(errs, fmt.Errorf("%s is declared twice", d.Versions))
			continue
		}
		out[d.Versions] = d
	}
	return out, errors.Join(errs...)
}

// declarationFor is the validated declaration that applies to input.
func declarationFor(a Adapter, input []byte) (Declaration, error) {
	ds, err := CheckDeclarations(a.Contract(), a.Declarations())
	if err != nil {
		return Declaration{}, err
	}
	v, err := a.Versions(input)
	if err != nil {
		return Declaration{}, fmt.Errorf("versions: %w", err)
	}
	d, ok := ds[v]
	if !ok {
		return Declaration{}, fmt.Errorf("%s has no outcome-capability declaration for %s", a.Contract(), v)
	}
	return d, nil
}

// capabilitiesOf are the capabilities one observation exercises. A state
// or outcome outside the shared vocabulary exercises none: KindState and
// KindNormalizedOutcome report it.
func capabilitiesOf(o Observation) []Capability {
	switch o.State {
	case Missing:
		return []Capability{CapMissing}
	case Rejected:
		return []Capability{CapRejected}
	case Unresolved:
		return []Capability{CapUnresolved}
	case Attributable:
		out := []Capability{CapAttributable}
		if o.NotApplicable {
			return append(out, CapNotApplicable)
		}
		switch o.Outcome {
		case Pass:
			out = append(out, CapPass)
		case Fail:
			out = append(out, CapFail)
		case Error:
			out = append(out, CapError)
		case Skip:
			out = append(out, CapSkip)
		case Unknown:
			out = append(out, CapUnknown)
		}
		return out
	}
	return nil
}

// undeclaredErrors are the observations of ev that the declaration does
// not allow.
func undeclaredErrors(d Declaration, what string, ev Evaluation) []error {
	var errs []error
	for _, o := range ev.Observations {
		for _, c := range capabilitiesOf(o) {
			if !d.Supports(c) {
				errs = append(errs, violation(KindUndeclared, "%s%s / %s: %s is not declared for %s %s (%s)", what, o.Subject, o.Check, c, d.Contract, d.Versions, d.Unsupported[c]))
			}
		}
	}
	return errs
}
