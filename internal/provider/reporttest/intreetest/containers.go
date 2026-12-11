package intreetest

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/conformance"
	"github.com/backend-bunny/Konstapel/internal/provider/projection"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest"
)

// The container-shaped synthetic provider (add-trivy-vulnerability-
// assessment task 3.9). The shared in-tree run freezes the container
// inventory (collector.FreezeContainers) for a provider whose descriptor
// declares provider.InventoryContainers; this variant of the test-only
// provider declares it, so the run's container path is exercised without
// Trivy. It is reporttest.Descriptor() with the container shape
// (ContainerDescriptor) and the implementation Containers, installed only
// by ContainerRegistry. It establishes no producer support, and its
// aggregation is not Trivy's (design Decision 4, task 4.1): it is a
// deterministic rule that never prefers a passing container.

// ContainerDescriptor is the synthetic descriptor with the container
// inventory shape.
func ContainerDescriptor() provider.Descriptor {
	d := reporttest.Descriptor()
	d.Inventory = provider.InventoryContainers
	return d
}

// ContainerRegistry is a test registry: the production Kyverno provider
// (the default) and the container-shaped synthetic provider with its
// in-tree implementation (Containers).
func ContainerRegistry(t testing.TB) *provider.Registry {
	t.Helper()
	return RegistryWith(t, func(d *provider.Descriptor) { d.Inventory = provider.InventoryContainers }, Containers{})
}

// Containers is the container-shaped synthetic provider's in-tree
// implementation. Each included container use of the frozen container
// inventory is one payload subject: its workload, a label naming its Pod
// (or the workload template) and container, and the image digest the
// kubelet resolved, when the inventory resolved one. Excluded and
// unsupported uses are outside the denominator; a use without a resolved
// digest stays in it, unresolved. Postures are read for those digests
// only (reporttest.Collect).
//
// Evaluate evaluates each use with the synthetic pure evaluator
// (reporttest.Evaluate) and aggregates the uses of each frozen workload
// into one observation per check, as a function of the set of uses (in
// canonical key order, never in arrival or payload order):
//
//   - A use whose attributable evidence fails decides a failure, whatever
//     the other uses' evidence: the reasons name each failing use and
//     each use that lacks evidence.
//   - Otherwise, when every use is attributable, the outcome is the most
//     severe one (error, unknown, skip, pass, in that order; a
//     not-applicable use is unknown), and the workload is not applicable
//     only when every use is. The evaluation time is the oldest use's.
//   - Otherwise the observation is not attributable: unresolved when any
//     use is unresolved, rejected when any is rejected, missing else, and
//     never a pass. A workload with no included use is unresolved.
type Containers struct{}

var _ provider.Reporting = Containers{}

// Collect implements provider.Reporting.
func (Containers) Collect(ctx context.Context, in provider.ReportingCollection, src provider.Sources) (json.RawMessage, []string, error) {
	inv, err := frozenUses(in.Containers, in.Subjects)
	if err != nil {
		return nil, nil, err
	}
	subjects := useSubjects(inv)
	reports, limits, err := reporttest.Collect(ctx, in.Scope, subjects, src)
	if err != nil {
		return nil, nil, err
	}
	payload, err := reporttest.Payload(reporttest.Input{MaxEvidenceAge: in.MaxEvidenceAge.String(), Checks: reporttest.CheckNames(in.Checks),
		Subjects: subjects, Reports: reports})
	return payload, limits, err
}

// Evaluate implements provider.Reporting. It refuses a payload whose
// subjects, checks or maxEvidenceAge are not those of the frozen inputs:
// the record, not the payload, is what the evaluation used.
func (Containers) Evaluate(in provider.ReportingInput) (provider.ReportingEvaluation, error) {
	switch d := ContainerDescriptor(); {
	case in.EvaluatorVersion != d.EvaluatorVersion:
		return provider.ReportingEvaluation{}, fmt.Errorf("evaluator version %d is not supported (evaluates with %d)", in.EvaluatorVersion, d.EvaluatorVersion)
	case in.PayloadVersion != reporttest.PayloadVersion:
		return provider.ReportingEvaluation{}, fmt.Errorf("payload version %d is not supported (reads %d)", in.PayloadVersion, reporttest.PayloadVersion)
	}
	inv, err := frozenUses(in.Containers, in.Subjects)
	if err != nil {
		return provider.ReportingEvaluation{}, err
	}
	var p reporttest.Input
	dec := json.NewDecoder(bytes.NewReader(in.Payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return provider.ReportingEvaluation{}, fmt.Errorf("payload: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return provider.ReportingEvaluation{}, errors.New("payload: data after the payload")
	}
	age, err := time.ParseDuration(p.MaxEvidenceAge)
	switch {
	case err != nil || age != in.MaxEvidenceAge:
		return provider.ReportingEvaluation{}, fmt.Errorf("the payload's maxEvidenceAge %q is not the frozen %s", p.MaxEvidenceAge, in.MaxEvidenceAge)
	case !slices.Equal(slices.Sorted(slices.Values(p.Checks)), reporttest.CheckNames(in.Checks)):
		return provider.ReportingEvaluation{}, fmt.Errorf("the payload's checks %v are not the frozen checks %v", p.Checks, reporttest.CheckNames(in.Checks))
	case !slices.Equal(p.Subjects, useSubjects(inv)):
		return provider.ReportingEvaluation{}, errors.New("the payload's subjects are not the frozen container inventory's included uses")
	}
	ev, err := reporttest.Evaluate(p, in.At)
	if err != nil {
		return provider.ReportingEvaluation{}, err
	}
	perUse := map[string]conformance.Observation{}
	for _, o := range ev.Observations {
		perUse[o.Subject+"\x00"+o.Check] = o
	}
	byWorkload := map[string][]reporttest.Subject{}
	for _, s := range p.Subjects {
		byWorkload[s.NamespaceUID+"/"+s.WorkloadUID] = append(byWorkload[s.NamespaceUID+"/"+s.WorkloadUID], s)
	}
	out := provider.ReportingEvaluation{StaleScopes: ev.StaleScopes, Observations: []provider.ReportingObservation{}}
	for _, w := range in.Subjects {
		uses := slices.SortedFunc(slices.Values(byWorkload[w.NamespaceUID+"/"+w.UID]), func(a, b reporttest.Subject) int { return cmp.Compare(a.Key(), b.Key()) })
		for _, c := range w.Checks {
			var obs []useObservation
			for _, u := range uses {
				o, ok := perUse[u.Key()+"\x00"+c]
				if !ok {
					return provider.ReportingEvaluation{}, fmt.Errorf("no observation of container %s for check %s", u.Key(), c)
				}
				obs = append(obs, useObservation{label: u.Container, o: o})
			}
			x := aggregate(obs)
			x.Subject, x.Check = w.UID, c
			out.Observations = append(out.Observations, x)
		}
	}
	return out, nil
}

// Extractor implements provider.Reporting: the synthetic namespace
// extractor, whose subjects are container uses here.
func (Containers) Extractor(payloadVersion int) projection.Extractor {
	return reporttest.Reporting{}.Extractor(payloadVersion)
}

type useObservation struct {
	label string
	o     conformance.Observation
}

// severity orders attributable outcomes, most severe first; a
// not-applicable use counts as unknown.
func severity(o conformance.Observation) int {
	if o.NotApplicable {
		return 2
	}
	switch o.Outcome {
	case conformance.Fail:
		return 0
	case conformance.Error:
		return 1
	case conformance.Unknown:
		return 2
	case conformance.Skip:
		return 3
	case conformance.Pass:
		return 4
	}
	return 2
}

// aggregate is the observation of one workload and check over its uses,
// which are in canonical key order (see Containers).
func aggregate(uses []useObservation) provider.ReportingObservation {
	if len(uses) == 0 {
		return provider.ReportingObservation{State: string(conformance.Unresolved), Reasons: []string{"no included container use in the frozen container inventory"}}
	}
	var lacking []string
	var attributable []useObservation
	states := map[conformance.State]bool{}
	worst := math.MaxInt // no attributable use
	for _, u := range uses {
		if u.o.State != conformance.Attributable {
			lacking = append(lacking, fmt.Sprintf("container %s: %s", u.label, u.o.State))
			states[u.o.State] = true
			continue
		}
		attributable = append(attributable, u)
		worst = min(worst, severity(u.o))
	}
	failed := worst == 0
	if !failed && (len(lacking) > 0 || len(attributable) == 0) {
		// Missing or unresolved evidence never passes, and only an
		// established failure decides without it.
		x := provider.ReportingObservation{State: string(conformance.Missing), Reasons: lacking}
		switch {
		case states[conformance.Unresolved]:
			x.State = string(conformance.Unresolved)
		case states[conformance.Rejected]:
			x.State = string(conformance.Rejected)
		}
		return x
	}
	// The deciding uses: the failing ones, or, when every use is
	// attributable, those of the most severe outcome.
	x := provider.ReportingObservation{State: string(conformance.Attributable), NotApplicable: !failed}
	for _, u := range attributable {
		if !failed {
			// Every use is attributable: a workload is not applicable
			// only when every use is, and its oldest evidence bounds it.
			x.NotApplicable = x.NotApplicable && u.o.NotApplicable
		}
		if severity(u.o) != worst {
			if !failed && u.o.Evaluated != nil && (x.Evaluated == nil || u.o.Evaluated.Before(*x.Evaluated)) {
				t := *u.o.Evaluated
				x.Evaluated = &t
			}
			continue
		}
		if x.Outcome == "" {
			x.Outcome, x.Raw = string(u.o.Outcome), u.o.Raw
		}
		if u.o.Evaluated != nil && (x.Evaluated == nil || u.o.Evaluated.Before(*x.Evaluated)) {
			t := *u.o.Evaluated
			x.Evaluated = &t
		}
		x.Reasons = append(x.Reasons, fmt.Sprintf("container %s: %s (%s)", u.label, u.o.Outcome, u.o.Raw))
	}
	x.Reasons = append(x.Reasons, lacking...)
	return x
}

// frozenUses reads the frozen container inventory and requires every use
// and unattributed Pod to belong to a frozen workload subject's scope.
func frozenUses(raw json.RawMessage, subjects []provider.ReportingSubject) (collector.ContainerInventory, error) {
	if len(raw) == 0 {
		return collector.ContainerInventory{}, errors.New("the container-shaped synthetic provider needs the frozen container inventory")
	}
	inv, err := collector.ReadContainerInventory(raw)
	if err != nil {
		return collector.ContainerInventory{}, err
	}
	frozen := map[string]bool{}
	for _, s := range subjects {
		frozen[s.NamespaceUID+"/"+s.UID] = true
	}
	for i, u := range inv.Uses {
		if !frozen[u.Workload.NamespaceUID+"/"+u.Workload.UID] {
			return collector.ContainerInventory{}, fmt.Errorf("container use %d is of workload %s, which is not a frozen subject", i, u.Workload.UID)
		}
	}
	return inv, nil
}

// useSubjects are the payload subjects of the inventory's included uses,
// in the inventory's canonical order.
func useSubjects(inv collector.ContainerInventory) []reporttest.Subject {
	out := []reporttest.Subject{}
	for _, u := range inv.Uses {
		if u.Scope != collector.UseIncluded {
			continue
		}
		pod := "template"
		if u.Pod != nil {
			pod = "pod/" + u.Pod.UID
		}
		image := ""
		if u.Image.Digest != "" {
			image = "image@" + u.Image.Digest
		}
		out = append(out, reporttest.Subject{NamespaceUID: u.Workload.NamespaceUID, WorkloadUID: u.Workload.UID,
			Container: pod + "/" + string(u.Container.Kind) + "/" + u.Container.Name, Image: image})
	}
	return out
}
