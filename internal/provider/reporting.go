package provider

import (
	"context"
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
// The production registry registers none (internal/provider/installed),
// so production writes no in-tree package. It installs one package reader,
// Trivy's (owner decision B, task 3.14), so it reads Trivy's supported
// in-tree packages and no other. Test registries install the
// test-only provider's (internal/provider/reporttest).
//
// Reading and running are separate installations (owner decision B,
// task 3.12). A runtime registration (New and WithReporting) makes a
// provider selectable and lets the in-tree run collect and write its
// packages. A reader capability (WithReaders) only reads them: through
// the registry's reader set (Readers), storage validation, offline replay
// and C2P conversion validate, replay and convert its packages, and no
// runtime lookup sees it.
//
// The implementation also collects (task 3.9): the host's in-tree run
// (internal/controller, assessment_intree.go) calls Collect through the
// host's bounded Collect, over the readers of the descriptor's declared
// reads only. Collection is the in-tree execution adapter; the external
// protocol adapter of registered providers is separate, and neither calls
// the other.

// Reporting is an installed reporting-only provider's in-tree
// implementation of the shared record path: its package reader
// (ReportingReader) and its collection, which only a runtime registration
// (WithReporting) installs.
type Reporting interface {
	ReportingReader
	// Collect reads the provider's evidence for one run's frozen inputs and
	// returns the capture payload and the limitations it met. The host
	// calls it through Collect only: src grants the readers of the
	// descriptor's declared reads, limited to in.Scope and sharing the
	// host's bounds, and Collect decides what a stopped or canceled
	// collection means. It never widens the scope, never derives expected
	// subjects from what it reads, never writes and never evaluates. The
	// payload repeats nothing the record does not freeze: Evaluate, given
	// the same frozen inputs, is what reads it.
	Collect(ctx context.Context, in ReportingCollection, src Sources) (json.RawMessage, []string, error)
}

// ReportingReader is the package-reader part of an in-tree reporting
// implementation (add-trivy-vulnerability-assessment owner decision B):
// the pure evaluator and the namespace extractor. Storage validation,
// offline replay and C2P conversion read a package with it, from the
// package's frozen inputs only. It cannot collect: a reader capability
// installed without a runtime registration (WithReaders) holds only this.
type ReportingReader interface {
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

// PackageConsistency is implemented by a package reader
// (ReportingReader, of a runtime registration or a reader capability)
// whose payload repeats a frozen input of its provider record, for
// example Trivy's frozen maxEvidenceAge (add-trivy-vulnerability-
// assessment owner decision C, task 3.13).
// Reading a package (external.ReadInTreePackage, which storage
// validation and offline replay share) calls it for every retained
// capture, also when the recorded evaluator version is not installed and
// nothing is recomputed.
//
// It is package consistency validation only: the package's files agree
// with each other. It is not cryptographic verification. A change of both
// copies of a value to one new value is consistent; only the package's
// signature and the run's receipt detect it.
type PackageConsistency interface {
	// CheckPackageConsistency decodes in.Payload of in.PayloadVersion and
	// refuses it when a frozen input it repeats is not the record's value
	// in in. It reads only in and evaluates nothing.
	CheckPackageConsistency(in ReportingInput) error
}

// ReferenceTimeFreezer is implemented by an in-tree reporting
// implementation whose payload freezes the evidence-age reference time,
// for example Trivy's freshnessAssessedAt (add-trivy-vulnerability-
// assessment owner decision O3). The in-tree run calls FreezeReferenceTime
// once per capture, after collection and before the capture is encoded,
// written or hashed, with the run's closure: the time the provider record
// records as evaluatedAt and the evaluation's ReportingInput.At. Package
// readers never call it. A PackageConsistency check then requires the
// payload's copy to be the record's.
type ReferenceTimeFreezer interface {
	// FreezeReferenceTime returns the collected payload with at frozen
	// as its reference time. It refuses a payload whose reference time is
	// frozen already, and a zero time.
	FreezeReferenceTime(payload json.RawMessage, at time.Time) (json.RawMessage, error)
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

// ReportingCollection is one in-tree collection's frozen input: what the
// host froze at the run's start, before anything is read. Its members are
// those of the evaluation's input (ReportingInput) that exist before
// collection, and the host-frozen scope.
type ReportingCollection struct {
	// Scope is the host-frozen collection scope: the cluster and the
	// namespace instances of the inventory.
	Scope Scope
	// Subjects, Containers, Checks and MaxEvidenceAge are the frozen
	// inputs the run's provider record records, as in ReportingInput.
	Subjects       []ReportingSubject
	Containers     json.RawMessage
	Checks         []ReportingCheck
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

// ReportingContracts lists, sorted, the contracts with an installed
// in-tree reporting implementation: the in-tree reporting-only providers
// whose runs take the shared record path and write provider record
// version 3. The production registry lists none, which is what keeps its
// runs from writing such a record (readers before writers).
func (r *Registry) ReportingContracts() []string {
	return slices.Sorted(maps.Keys(r.reporting))
}

// ReportingReader is the package reader of the runtime-registered
// in-tree implementation of contract (Reporting): the same lookup, with
// only the evaluator and the extractor. A reader capability installed
// without a runtime registration is not seen here; Readers sees it.
func (r *Registry) ReportingReader(contract string) (ReportingReader, error) {
	impl, err := r.Reporting(contract)
	if err != nil {
		return nil, err
	}
	return impl, nil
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
