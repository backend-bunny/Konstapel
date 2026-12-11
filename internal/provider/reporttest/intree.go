package reporttest

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/projection"
)

// Reporting is the synthetic provider's in-tree implementation of the
// shared record path (add-trivy-vulnerability-assessment design Decision
// 5): its pure evaluator over a retained payload and the frozen inputs
// of a provider record version 3, and its namespace extractor. Test
// registries install it beside Descriptor; the production registry never
// does, so production refuses the synthetic provider's packages.
//
// The synthetic payload repeats the frozen inputs it was collected for
// (its subjects, checks and maxEvidenceAge). Evaluate refuses a payload
// whose copy differs from the record's: the record, not the payload, is
// what the evaluation used. Each frozen workload subject runs exactly one
// container in the payload, so a container's observation is its
// workload's: aggregating several containers is a real provider's
// semantics (Trivy, design Decision 4), not the shared path's.
type Reporting struct{}

var _ provider.Reporting = Reporting{}

// Evaluate implements provider.Reporting.
func (Reporting) Evaluate(in provider.ReportingInput) (provider.ReportingEvaluation, error) {
	switch d := Descriptor(); {
	case in.EvaluatorVersion != d.EvaluatorVersion:
		return provider.ReportingEvaluation{}, fmt.Errorf("evaluator version %d is not supported (evaluates with %d)", in.EvaluatorVersion, d.EvaluatorVersion)
	case in.PayloadVersion != PayloadVersion:
		return provider.ReportingEvaluation{}, fmt.Errorf("payload version %d is not supported (reads %d)", in.PayloadVersion, PayloadVersion)
	case len(in.Containers) > 0:
		return provider.ReportingEvaluation{}, fmt.Errorf("the synthetic provider's inventory is workload-level; it receives no container inventory")
	}
	payload, age, err := decode(in.Payload)
	if err != nil {
		return provider.ReportingEvaluation{}, err
	}
	if age != in.MaxEvidenceAge {
		return provider.ReportingEvaluation{}, fmt.Errorf("the payload's maxEvidenceAge %s is not the frozen %s", age, in.MaxEvidenceAge)
	}
	var frozen []string
	for _, c := range in.Checks {
		frozen = append(frozen, c.Name)
	}
	slices.Sort(frozen)
	if got := slices.Sorted(slices.Values(payload.Checks)); !slices.Equal(got, frozen) {
		return provider.ReportingEvaluation{}, fmt.Errorf("the payload's checks %v are not the frozen checks %v", got, frozen)
	}
	expected := map[string]provider.ReportingSubject{}
	for _, s := range in.Subjects {
		expected[s.NamespaceUID+"/"+s.UID] = s
	}
	workload := map[string]provider.ReportingSubject{} // container key -> its frozen subject
	seen := map[string]bool{}
	for _, s := range payload.Subjects {
		w, ok := expected[s.NamespaceUID+"/"+s.WorkloadUID]
		switch {
		case !ok:
			return provider.ReportingEvaluation{}, fmt.Errorf("the payload's subject %s is not a frozen subject", s.key())
		case seen[w.UID]:
			return provider.ReportingEvaluation{}, fmt.Errorf("frozen subject %s runs more than one container in the payload", w.UID)
		}
		seen[w.UID], workload[s.key()] = true, w
	}
	if len(workload) != len(in.Subjects) {
		return provider.ReportingEvaluation{}, fmt.Errorf("the payload has %d of the %d frozen subjects", len(workload), len(in.Subjects))
	}
	ev, err := Evaluate(payload, in.At)
	if err != nil {
		return provider.ReportingEvaluation{}, err
	}
	out := provider.ReportingEvaluation{StaleScopes: ev.StaleScopes, Observations: []provider.ReportingObservation{}}
	for _, o := range ev.Observations {
		w := workload[o.Subject]
		if !slices.Contains(w.Checks, o.Check) {
			// The check is not expected of this workload's resource.
			continue
		}
		x := provider.ReportingObservation{Subject: w.UID, Check: o.Check, State: string(o.State)}
		if o.State == "Attributable" {
			x.Outcome, x.Raw, x.NotApplicable, x.Evaluated = string(o.Outcome), o.Raw, o.NotApplicable, o.Evaluated
			x.Reasons = []string{"container " + o.Subject}
		}
		out.Observations = append(out.Observations, x)
	}
	return out, nil
}

// WorkloadContainer is the container name of a payload subject that
// stands for a whole frozen workload: a workload-level inventory names no
// container or image.
const WorkloadContainer = "workload"

// Collect implements provider.Reporting for the workload-level inventory
// (add-trivy-vulnerability-assessment task 3.9). That inventory names no
// container or image, so each frozen workload subject is one payload
// subject without an image reference: Collect, which reads only for a
// digest some subject runs, reads nothing, and Evaluate leaves every
// check unresolved, never passing. It never derives a subject from what
// it reads. The container-shaped variant (intreetest.Containers) reads
// the postures of the frozen container inventory's digests.
func (Reporting) Collect(ctx context.Context, in provider.ReportingCollection, src provider.Sources) (json.RawMessage, []string, error) {
	if len(in.Containers) > 0 {
		return nil, nil, fmt.Errorf("the synthetic provider's inventory is workload-level; it receives no container inventory")
	}
	subjects := []Subject{}
	for _, s := range in.Subjects {
		subjects = append(subjects, Subject{NamespaceUID: s.NamespaceUID, WorkloadUID: s.UID, Container: WorkloadContainer})
	}
	reports, limits, err := Collect(ctx, in.Scope, subjects, src)
	if err != nil {
		return nil, nil, err
	}
	payload, err := Payload(Input{MaxEvidenceAge: in.MaxEvidenceAge.String(), Checks: CheckNames(in.Checks), Subjects: subjects, Reports: reports})
	return payload, limits, err
}

// CheckNames are the frozen checks' names, sorted, as a payload lists
// them.
func CheckNames(checks []provider.ReportingCheck) []string {
	out := []string{}
	for _, c := range checks {
		out = append(out, c.Name)
	}
	slices.Sort(out)
	return out
}

// Key is the subject's identity in the payload and in its observations:
// namespace UID, workload UID and container.
func (s Subject) Key() string { return s.key() }

// Extractor implements provider.Reporting: the synthetic namespace
// extractor reads payload version 1 only.
func (Reporting) Extractor(payloadVersion int) projection.Extractor {
	if payloadVersion != PayloadVersion {
		return nil
	}
	return Extractor{}
}

// Payload encodes in as the synthetic provider's payload, compact, as a
// capture envelope retains it.
func Payload(in Input) (json.RawMessage, error) {
	in.PayloadVersion = PayloadVersion
	return json.Marshal(in)
}
