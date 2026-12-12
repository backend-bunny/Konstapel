package publication

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"
)

// A package's scan disposition (add-external-assessment-providers 4.1.2,
// owner decision 2026-12-04). A run whose binding carries a scan block
// records, informationally, what became of its scan: whether it was
// requested from the provider, started, completed or not performed, and
// why, with the reservation's timing and the operation identity when they
// exist. The disposition is a member of summary.json ("scan"), never of
// the descriptor, the capture or the evaluation:
//
//   - it never changes evidence completeness, outcomes or the package
//     kind, which still follow the assessment contract, and a scan that
//     was not performed never makes attributable, fresh evidence
//     incomplete. It never conceals missing or stale evidence either:
//     those stay in the evidence summary beside it;
//   - readers that predate it never parse summary.json (it is covered by
//     the descriptor's checksums only), so a package carrying it stays
//     readable by them, with the same evidence, outcomes and replay. This
//     release's storage backend reads it (ReadScanDisposition) and refuses
//     a disposition it does not know (fail closed);
//   - a package whose binding has no scan block has no "scan" member.
//
// Built-in (Kyverno) and registered provider packages use the same
// semantics; a built-in provider serves no scans, so its packages only
// ever record NotPerformed.

// SummaryFile is the package's summary, role RoleSummary.
const SummaryFile = "summary.json"

// ScanDispositionVersion versions the summary's scan disposition. A
// reader that does not know a package's version refuses the package.
const ScanDispositionVersion = "konstapel.io/scan-disposition/v1"

// ScanOutcome is what became of a run's scan.
type ScanOutcome string

const (
	// ScanRequested: Start was, or may have been, sent to the provider, and
	// no operation was confirmed (the answer was lost, timed out, or the
	// scan was revoked or lost before it was). The provider may hold an
	// operation this run does not track; nothing of it is assessed.
	ScanRequested ScanOutcome = "Requested"
	// ScanStarted: the provider confirmed an operation whose result is not
	// the package's capture (it failed, timed out, was revoked, or its
	// result was lost or not retrieved), so the assessment uses existing
	// evidence only: a started scan is never presented as completed.
	ScanStarted ScanOutcome = "Started"
	// ScanCompleted: the scan's result was retrieved, verified and is the
	// package's capture, assessed in it (design 4K). Provider completion
	// alone is never Completed.
	ScanCompleted ScanOutcome = "Completed"
	// ScanNotPerformed: no Start was sent. Reason says why: the binding did
	// not authorize the run's scan (authorization NotAuthorized), the
	// authorization could not be honored (Refused), or the authorized scan
	// was not dispatched (for example MinIntervalNotElapsed, or
	// DispatchUnavailable in packages of earlier builds, whose dispatch
	// gate was off).
	ScanNotPerformed ScanOutcome = "NotPerformed"
)

// ScanReasonResultNotRetrieved is the reason of a Started scan whose
// result this controller does not retrieve.
const ScanReasonResultNotRetrieved = "ResultNotRetrieved"

// ScanReasonResultAssessed is the reason of a Completed scan whose result
// covers the run's whole inventory.
const ScanReasonResultAssessed = "ResultAssessed"

// ScanReasonResultAssessedWithExistingEvidence is the reason of a
// Completed scan narrower than its run whose result is assessed for the
// scan's expectations and existing evidence, collected in the same run,
// for the others (a combined package, add-narrow-scan-combined-evidence).
const ScanReasonResultAssessedWithExistingEvidence = "ResultAssessedWithExistingEvidence"

var (
	scanOutcomes       = []ScanOutcome{ScanRequested, ScanStarted, ScanCompleted, ScanNotPerformed}
	scanAuthorizations = []string{"Authorized", "NotAuthorized", "Refused"}
	// scanReason is a stable reason code; the set stays open within the
	// version, so later reasons need no new version.
	scanReason = regexp.MustCompile(`^[A-Z][A-Za-z0-9]{0,63}$`)
	// scanOperationID is the operation identity's pattern (the run status
	// pattern, at most 253 bytes).
	scanOperationID = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._:-]*[A-Za-z0-9])?$`)
)

// ScanDisposition is a package's informational scan disposition: stable
// codes and times, no free text, so it is the same in namespace packages.
type ScanDisposition struct {
	Version string `json:"version"`
	// Disposition is what became of the scan.
	Disposition ScanOutcome `json:"disposition"`
	// Authorization is the run's frozen authorization result:
	// Authorized, NotAuthorized or Refused.
	Authorization string `json:"authorization"`
	// Reason is a stable reason code: the NotAuthorized or Refused reason,
	// or why an Authorized scan ended as it did.
	Reason string `json:"reason"`
	// ReservedAt and Deadline are the binding's minInterval reservation the
	// run took before its first Start and the deadline every Start carried;
	// absent when nothing was reserved.
	ReservedAt *time.Time `json:"reservedAt,omitempty"`
	Deadline   *time.Time `json:"deadline,omitempty"`
	// OperationID is the provider's operation identity, when Start
	// returned one. Namespace packages never carry it: it is a
	// provider-supplied identifier, which namespace users do not see.
	OperationID string `json:"operationID,omitempty"`
}

// ForScope is the disposition a package of scope kind may carry: a
// namespace package's has no operation identity.
func (s ScanDisposition) ForScope(kind ScopeKind) ScanDisposition {
	if kind == ScopeNamespace {
		s.OperationID = ""
	}
	return s
}

// Validate checks a disposition for a package of scope kind.
func (s ScanDisposition) Validate(kind ScopeKind) error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf("scan disposition: "+format, a...)) }
	if s.Version != ScanDispositionVersion {
		// Fail closed: this reader cannot tell what the disposition says.
		return fmt.Errorf("scan disposition: unsupported version %q", s.Version)
	}
	if !slices.Contains(scanOutcomes, s.Disposition) {
		fail("unknown disposition %q", s.Disposition)
	}
	if !slices.Contains(scanAuthorizations, s.Authorization) {
		fail("unknown authorization %q", s.Authorization)
	}
	if !scanReason.MatchString(s.Reason) {
		fail("the reason must be a stable reason code")
	}
	if s.Authorization != "Authorized" && (s.Disposition != ScanNotPerformed || s.ReservedAt != nil || s.Deadline != nil || s.OperationID != "") {
		fail("a scan that was not authorized is NotPerformed, with no reservation or operation")
	}
	switch {
	case (s.ReservedAt == nil) != (s.Deadline == nil):
		fail("reservedAt and deadline are recorded together")
	case s.ReservedAt != nil && !s.ReservedAt.Before(*s.Deadline):
		fail("reservedAt must be before deadline")
	}
	if s.Disposition != ScanNotPerformed && s.ReservedAt == nil {
		fail("a %s scan was reserved before its Start", s.Disposition)
	}
	if s.OperationID != "" {
		switch {
		case kind == ScopeNamespace:
			fail("a namespace package carries no operation identity")
		case s.Disposition != ScanStarted && s.Disposition != ScanCompleted:
			fail("only a Started or Completed scan has an operation identity")
		case len(s.OperationID) > 253 || !scanOperationID.MatchString(s.OperationID):
			fail("the operation identity is not a recordable identity")
		}
	}
	return errors.Join(errs...)
}

// maxSummaryBytes bounds the summary a reader parses.
const maxSummaryBytes = 1 << 20

// ReadScanDisposition reads the scan disposition of the package in dir,
// described by d (already verified against dir): nil when its summary
// has none, an error when the summary is not an inventoried JSON object
// or its disposition does not validate for the package's scope.
func ReadScanDisposition(dir string, d Descriptor) (*ScanDisposition, error) {
	i := slices.IndexFunc(d.Files, func(f File) bool { return f.Path == SummaryFile })
	switch {
	case i < 0:
		return nil, nil
	case d.Files[i].Role != RoleSummary || d.Files[i].Size > maxSummaryBytes:
		return nil, fmt.Errorf("%s is not a bounded summary", SummaryFile)
	}
	raw, err := os.ReadFile(filepath.Join(dir, SummaryFile))
	if err != nil {
		return nil, err
	}
	return ParseScanDisposition(raw, d.Scope.Kind)
}

// ParseScanDisposition reads the scan disposition of summary bytes for a
// package of scope kind: nil without one. The disposition is decoded
// strictly; the summary's other members are not interpreted here.
func ParseScanDisposition(summary []byte, kind ScopeKind) (*ScanDisposition, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(summary, &members); err != nil {
		return nil, fmt.Errorf("%s: %w", SummaryFile, err)
	}
	raw, ok := members["scan"]
	if !ok {
		return nil, nil
	}
	var s ScanDisposition
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("%s: scan disposition: %w", SummaryFile, err)
	}
	if err := s.Validate(kind); err != nil {
		return nil, fmt.Errorf("%s: %w", SummaryFile, err)
	}
	return &s, nil
}
