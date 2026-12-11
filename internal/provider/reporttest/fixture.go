package reporttest

import (
	"encoding/json"
	"time"

	"github.com/backend-bunny/Konstapel/internal/bundle/reportfixture"
)

// FixtureEvaluator is the synthetic provider's release fixture evaluator
// (add-policy-bundle-distribution 6.6): the pure Evaluate over a strictly
// decoded payload. It is test-only, so it validates the shared fixture
// runner and never a real release.
type FixtureEvaluator struct{}

var _ reportfixture.Evaluator = FixtureEvaluator{}

// Contract implements reportfixture.Evaluator.
func (FixtureEvaluator) Contract() string { return Contract }

// Identity implements reportfixture.Evaluator: the evaluator version of
// Descriptor.
func (FixtureEvaluator) Identity() reportfixture.Identity {
	return reportfixture.Identity{Name: Name + "-evaluator", Version: "1"}
}

// TestOnly implements reportfixture.Evaluator.
func (FixtureEvaluator) TestOnly() bool { return Descriptor().TestOnly }

// Evaluate implements reportfixture.Evaluator.
func (FixtureEvaluator) Evaluate(raw json.RawMessage, at time.Time) (reportfixture.Evaluation, error) {
	ev, err := Adapter{}.Evaluate(raw, at)
	if err != nil {
		return reportfixture.Evaluation{}, err
	}
	out := reportfixture.Evaluation{StaleScopes: ev.StaleScopes, Observations: make([]reportfixture.Observation, 0, len(ev.Observations))}
	for _, o := range ev.Observations {
		out.Observations = append(out.Observations, reportfixture.Observation{
			Subject: o.Subject, Check: o.Check, State: reportfixture.State(o.State), Raw: o.Raw,
			Outcome: reportfixture.Outcome(o.Outcome), NotApplicable: o.NotApplicable, Evaluated: o.Evaluated,
		})
	}
	return out, nil
}
