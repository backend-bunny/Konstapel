package trivy

import (
	"encoding/json"
	"time"

	"github.com/backend-bunny/Konstapel/internal/provider"
)

// Test-only access to the payload codec. The production writer of the
// konstapel-trivy/v1 payload is Reporting.Collect, which only test
// registries install (task 3.4; readers before writers, task 3.3).
var (
	EncodePayload = encodePayload
	DecodePayload = decodePayload
)

// EvaluateWithProvenEvaluationTimes is Evaluate with a proof of each
// report's evaluation time for the freshness decision (task 4.2). No
// production contract proves one (design open point O1): synthetic tests
// only, never evidence that real Trivy assessments are ready.
func EvaluateWithProvenEvaluationTimes(in provider.ReportingInput, proof func(Report) (time.Time, bool)) (provider.ReportingEvaluation, error) {
	return evaluate(in, proof)
}

// WithAssessedAt is payload, frozen or only collected, with its
// freshnessAssessedAt set to at. Test inputs only: it builds the payload a
// run that closes at at would freeze, so one collection can be evaluated
// at several times. The in-tree run freezes the time once
// (Reporting.FreezeReferenceTime), and no production path changes it.
func WithAssessedAt(payload json.RawMessage, at time.Time) (json.RawMessage, error) {
	p, err := decodeMembers(CaptureVersion, payload)
	if err != nil {
		return nil, err
	}
	age, err := p.Age()
	if err != nil {
		return nil, err
	}
	return encodePayload(p.Collection, age, at)
}
