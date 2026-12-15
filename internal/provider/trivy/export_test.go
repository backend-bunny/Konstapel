package trivy

import (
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
