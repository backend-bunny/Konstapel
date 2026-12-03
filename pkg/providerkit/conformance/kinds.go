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
)

// AllKinds lists every Kind.
var AllKinds = []Kind{KindSetup, KindCredential, KindRequest, KindResponse, KindScope, KindTransfer, KindDuplicate, KindDeterminism}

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
