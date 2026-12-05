package conformance

import (
	"errors"
	"fmt"
)

// Kind names the rule a violation breaks.
type Kind string

// The rules the suite checks.
const (
	// KindSetup: the case or the target could not be run, or would pass
	// vacuously (for example a collection without evidence).
	KindSetup Kind = "setup"
	// KindCredential: an unauthenticated or unauthorized client was
	// admitted, or the authorized host was refused.
	KindCredential Kind = "credential"
	// KindRequest: a malformed or incompatible request was not refused
	// with its protocol reason.
	KindRequest Kind = "malformed-request"
	// KindResponse: a response to a well-formed request failed, or broke
	// the protocol.
	KindResponse Kind = "malformed-response"
	// KindScope: a collection reached beyond the frozen inventory.
	KindScope Kind = "negative-scope"
	// KindTransfer: a result transfer broke its size, chunk, digest or
	// offset bounds, or an oversized input was not refused.
	KindTransfer Kind = "bounded-transfer"
	// KindDuplicate: a repeated Collect or Acknowledge, or one with the
	// wrong digest, was not handled as the protocol requires.
	KindDuplicate Kind = "duplicate-operation"
	// KindDeterminism: the same captured payload evaluated differently.
	KindDeterminism Kind = "deterministic-evaluation"

	// Scan rules (Scan, CheckScan).

	// KindInput: a Start whose input is not scan input version 1 exactly
	// for the provider's contract, or whose scope is not the input's
	// namespace subjects, was not refused with its protocol reason, or a
	// refused Start started work.
	KindInput Kind = "scan-input"
	// KindIdempotency: a repeated or concurrent Start of one key returned
	// another operation, or started a second logical scan.
	KindIdempotency Kind = "idempotent-start"
	// KindConflict: a Start of a recorded key with another input digest
	// was not ERROR_REASON_OPERATION_CONFLICT, or changed the operation.
	KindConflict Kind = "conflicting-input"
	// KindOperation: an operation's state moved backwards or out of a
	// terminal state, its key or creation changed, it did not report the
	// success of its work, or an unknown operation was not
	// ERROR_REASON_NOT_FOUND.
	KindOperation Kind = "operation-state"
	// KindCancel: a Cancel failed when repeated, reported CANCELED while
	// the operation's work still ran, left a running operation running,
	// or changed a terminal operation.
	KindCancel Kind = "cancellation"
	// KindBudget: an operation's work may run past the frozen deadline or
	// the input's timeout, or the operation reports or runs more attempts
	// than the input's maxAttempts.
	KindBudget Kind = "scan-budget"
)

// AllKinds lists every Kind.
var AllKinds = []Kind{KindSetup, KindCredential, KindRequest, KindResponse, KindScope, KindTransfer, KindDuplicate, KindDeterminism,
	KindInput, KindIdempotency, KindConflict, KindOperation, KindCancel, KindBudget}

// ReportingKinds are the Kinds Check reports for a Reporting case.
var ReportingKinds = []Kind{KindSetup, KindCredential, KindRequest, KindResponse, KindScope, KindTransfer, KindDuplicate, KindDeterminism}

// ScanKinds are the Kinds CheckScan reports for a Scan case.
var ScanKinds = []Kind{KindSetup, KindCredential, KindRequest, KindResponse, KindScope, KindTransfer, KindDuplicate,
	KindInput, KindIdempotency, KindConflict, KindOperation, KindCancel, KindBudget}

// Violation is one failed check.
type Violation struct {
	Kind   Kind
	Detail string
}

func (v *Violation) Error() string { return string(v.Kind) + ": " + v.Detail }

func violation(k Kind, format string, args ...any) error {
	return &Violation{Kind: k, Detail: fmt.Sprintf(format, args...)}
}

// KindOf is err's Kind, or "" when err is not a *Violation.
func KindOf(err error) Kind {
	var v *Violation
	if errors.As(err, &v) {
		return v.Kind
	}
	return ""
}
