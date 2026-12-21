package fixtures

import (
	"context"
	"fmt"
	"os"
)

// Progress receives the outcome of each configuration while Run runs.
type Progress func(policy PolicyPlan, cp ConfigurationPlan, outcomes []Outcome)

// Run checks the Kyverno CLI (Kyverno.Check) and evaluates every rendered
// configuration of the plan with it, offline. It returns the result with
// the outcome of each case; Result.Passed is false when a case does not
// have its expected result. An error means that no result exists: the
// toolchain is missing or unsupported, the tool failed, or it tried to use
// the network.
func Run(ctx context.Context, p *Plan, k Kyverno, progress Progress) (*Result, error) {
	tc, err := k.Check(ctx)
	if err != nil {
		return nil, err
	}
	work, err := os.MkdirTemp("", "konstapel-bundle-test-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	outcomes := make([][][]Outcome, len(p.Policies))
	for i, pp := range p.Policies {
		outcomes[i] = make([][]Outcome, len(pp.Configurations))
		for j, cp := range pp.Configurations {
			o, err := k.runConfiguration(ctx, tc, work, cp)
			if err != nil {
				return nil, fmt.Errorf("policy %s, configuration %s: %w", pp.Name, cp.Name, err)
			}
			outcomes[i][j] = o
			if progress != nil {
				progress(pp, cp, o)
			}
		}
	}
	return newResult(p, tc.Version, outcomes), nil
}
