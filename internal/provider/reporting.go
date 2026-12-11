package provider

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/backend-bunny/Konstapel/internal/provider/projection"
)

// In-tree reporting implementations (add-trivy-vulnerability-assessment
// design Decision 5, owner decision 2026-12-11). An in-tree reporting-only
// provider's packages use the shared record path: provider record version
// 3 records the frozen inputs of the provider's evaluation, and record
// validation recomputes the stored evaluation with the provider's pure
// evaluator and checks a namespace package through the provider's
// namespace extractor. Both are code compiled in beside the descriptor
// and looked up by contract. Nothing in bundle content, a profile, a
// binding or a package names, adds or replaces one, and no registration,
// endpoint or remote identity is involved.
//
// The production registry installs none (internal/provider/installed):
// no in-tree reporting-only provider is registered, so production reads
// no in-tree package and writes none. Test registries install the
// test-only provider's (internal/provider/reporttest).

// Reporting is an installed reporting-only provider's in-tree
// implementation of the shared record path.
type Reporting interface {
	// Evaluate evaluates a retained payload with the frozen inputs its
	// provider record records, at in.At. It is pure: it reads only in,
	// never a clock, cluster, registry, binding, profile, content cache or
	// scanner. It fails, never guesses, for a payload or evaluator
	// version it does not implement and for a payload that does not
	// belong to the frozen inputs. It returns exactly one observation
	// per expectation of in.Subjects.
	Evaluate(in ReportingInput) (ReportingEvaluation, error)
	// Extractor is the namespace extractor of the provider's payload
	// version, nil when that payload has no namespace packages: such a
	// capture is never disclosed in a namespace package.
	Extractor(payloadVersion int) projection.Extractor
}

// ReportingInput is one evaluation's frozen input: what a provider record
// of version 3 records and the payload its capture retains.
type ReportingInput struct {
	// PayloadVersion and EvaluatorVersion are the capture's.
	PayloadVersion   int
	EvaluatorVersion int
	// Payload is the capture's payload, as retained.
	Payload json.RawMessage
	// At is the explicit evaluation time: the run's closure.
	At time.Time
	// Subjects are the frozen workload subjects, each with the names of
	// the checks expected for it. They are the denominator.
	Subjects []ReportingSubject
	// Containers is the frozen container and image inventory exactly as
	// recorded (collector.ContainerInventory, read with
	// collector.ReadContainerInventory) when the descriptor's inventory
	// shape is InventoryContainers, and nil otherwise.
	Containers json.RawMessage
	// Checks are the frozen checks the run assesses.
	Checks []ReportingCheck
	// MaxEvidenceAge is the frozen effective evidence-age bound.
	MaxEvidenceAge time.Duration
}

// ReportingSubject is one frozen workload subject.
type ReportingSubject struct {
	UID          string
	NamespaceUID string
	// Resource is "group/version/resource", "" for the core group.
	Resource string
	Name     string
	// Revision is the host's revision of the workload's state.
	Revision string
	// Checks are the names of the checks expected for the subject.
	Checks []string
}

// ReportingCheck is one frozen check: its verified definition, the
// canonical parameters its selection validated (absent when the profile
// sets none, so the evaluator's defaults apply) and its check revision.
type ReportingCheck struct {
	Name          string
	Kind          string
	Definition    json.RawMessage
	Parameters    json.RawMessage
	CheckRevision string
}

// ReportingEvaluation is a pure evaluator's answer.
type ReportingEvaluation struct {
	Observations []ReportingObservation
	// StaleScopes counts scopes whose expected checks the evaluator could
	// not determine.
	StaleScopes int
}

// ReportingObservation is the observation of one expectation: a check of
// a frozen subject.
type ReportingObservation struct {
	Subject string
	Check   string
	// State is a collector observation state: Attributable, Missing,
	// Rejected or Unresolved.
	State string
	// Outcome ("pass", "fail", "error", "skip" or "unknown"), Raw,
	// NotApplicable and Evaluated are set only for attributable evidence.
	Outcome       string
	Raw           string
	NotApplicable bool
	Evaluated     *time.Time
	// Reasons explain evidence that is not attributable, and which
	// evidence decided an attributable observation.
	Reasons []string
}

// WithReporting returns a registry with r's descriptors that also
// installs the in-tree reporting implementations of the given contracts.
// Each contract must be installed in r and reporting-only (no check kind
// delivers), and each implementation must be set. r is not changed.
func (r *Registry) WithReporting(impls map[string]Reporting) (*Registry, error) {
	out := *r
	out.reporting = maps.Clone(r.reporting)
	if out.reporting == nil {
		out.reporting = map[string]Reporting{}
	}
	var errs []error
	for _, contract := range slices.Sorted(maps.Keys(impls)) {
		d, ok := r.lookupContract(contract)
		switch {
		case !ok:
			errs = append(errs, fmt.Errorf("reporting implementation of %s: the contract is not installed", contract))
		case impls[contract] == nil:
			errs = append(errs, fmt.Errorf("reporting implementation of %s is not set", contract))
		case slices.ContainsFunc(d.Checks, func(k CheckKind) bool { return k.Delivery }):
			errs = append(errs, fmt.Errorf("reporting implementation of %s: the provider delivers engine resources, so it is not reporting-only", contract))
		case out.reporting[contract] != nil:
			errs = append(errs, fmt.Errorf("reporting implementation of %s is installed twice", contract))
		default:
			out.reporting[contract] = impls[contract]
		}
	}
	if len(errs) > 0 {
		return nil, joinErrors("provider registry", errs)
	}
	return &out, nil
}

// ErrNoReporting marks a contract without an installed in-tree reporting
// implementation.
var ErrNoReporting = errors.New("no in-tree reporting implementation is installed")

// Reporting returns the in-tree reporting implementation of an installed
// contract. It never falls back to the default, another provider or
// another version: an empty or uninstalled contract, and one without an
// implementation, are errors.
func (r *Registry) Reporting(contract string) (Reporting, error) {
	if contract == "" {
		return nil, &SelectionError{Reason: ReasonInvalidSelection, Message: "no provider contract is named"}
	}
	if _, serr := r.Lookup(contract); serr != nil {
		return nil, serr
	}
	impl := r.reporting[contract]
	if impl == nil {
		return nil, fmt.Errorf("%w for %s", ErrNoReporting, contract)
	}
	return impl, nil
}
