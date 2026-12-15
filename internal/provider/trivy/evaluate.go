package trivy

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
)

// The pure evaluator (add-trivy-vulnerability-assessment task 4.1, design
// Decision 4 and its aggregation rules, owner decision 2026-12-11).
//
// Evaluate is the in-tree reporting evaluator of the shared seam
// (provider.Reporting.Evaluate, task 3.8): it evaluates a retained
// konstapel-trivy/v1 payload with the frozen inputs its provider record
// version 3 records, at the record's explicit time. It reads no clock,
// cluster, registry, binding, profile, content cache or scanner, so a
// closing run, a current-status evaluation and an offline replay of the
// same frozen inputs give the same answer.
//
// It makes exactly one observation per frozen workload subject and
// expected check. The denominator of each observation is the workload's
// included runtime container uses in the frozen container inventory
// (task 3.1); reports never define or shrink it. Excluded (Windows) and
// unsupported (ephemeral) uses are scope limitations outside it, named in
// the reasons. The attribution of every use is the payload's (task 3.2),
// bound to the inventory by Payload.CheckInventory before anything is
// evaluated.
//
// Exposure (ExposureKind) fails when any report that passes the
// correlation rule for a use of the workload (Correlated, Competing or
// Unresolved, whatever its age or writer) lists a finding whose reported
// severity is at or above minimumSeverity (default High), fixed or not.
// Missing or unresolved evidence of other uses never replaces that
// failure: the failing observation also names them.
//
// Without a failure, exposure needs, for every use, attributable, fresh,
// complete and unfiltered evidence with the required scanner provenance.
// Payload version 1 can state none of that provenance (design seam row
// 13, "Blocked upstream: scan attribution"): every report's scanner
// configuration is an Unattributed observation, and freshness needs
// operator settings that no report records. So under the current contract
// exposure never passes. It is not attributable, with the reasons of
// every use, and the provenance limitation stays explicit
// (ScannerConfigurationUnknown, OperatorConfigurationUnknown).
//
// Coverage (CoverageKind) never reads findings or filtering: a passing
// coverage check would not prove unfiltered findings. It needs, for every
// use, an attributed report that is fresh under the task 1.3 rule. Under
// payload version 1 a report can be stale but never fresh, so coverage is
// never attributable either; its reasons name each use and why.
//
// This file holds no passing outcome. A pass needs a payload version
// that records scan provenance and a new evaluator version.

// Reasons of the evaluator, beside the attribution reasons of task 3.2,
// the provenance reasons of the payload and the inventory reasons of
// task 3.1.
const (
	// ReasonOlderThanMaxEvidenceAge: the report's processing time is older
	// than the frozen maxEvidenceAge at the evaluation time, so the scan
	// was too (task 1.3 rule 2).
	ReasonOlderThanMaxEvidenceAge = "OlderThanMaxEvidenceAge"
	// ReasonEvaluationTimeInFuture: the report's processing time is after
	// the evaluation time (task 1.3 rule 1).
	ReasonEvaluationTimeInFuture = "EvaluationTimeInFuture"
	// ReasonOperatorConfigurationUnknown: the report is not stale, but
	// freshness needs the earliest possible scan time, which needs operator
	// settings proven to be the scan-time ones. No report records them
	// (task 1.3 rule 3, design seam row 13).
	ReasonOperatorConfigurationUnknown = "OperatorConfigurationUnknown"
	// ReasonUnknownSeverity: a finding's reported severity is UNKNOWN or
	// not recognized, so it cannot be ranked against the threshold.
	ReasonUnknownSeverity = "UnknownSeverity"
	// ReasonFindingsTruncated: the report's summary is absent or disagrees
	// with its listed findings.
	ReasonFindingsTruncated = "FindingsTruncated"
	// ReasonOSNotDetected: the scanner detected no operating system, so OS
	// packages were not assessed (task 1.1, busybox).
	ReasonOSNotDetected = "OperatingSystemNotDetected"
	// ReasonOSEndOfSupport: the detected operating system is end of
	// support, so advisories are no longer published (os.eosl).
	ReasonOSEndOfSupport = "OperatingSystemEndOfSupport"
	// ReasonNoIncludedContainerUse: the workload has no included runtime
	// container use, so nothing establishes its evidence.
	ReasonNoIncludedContainerUse = "NoIncludedContainerUse"
	// ReasonScanProvenanceUnavailable: no use lacks evidence for another
	// stated reason, but payload version 1 records no scan provenance, so
	// nothing can pass (design seam row 13).
	ReasonScanProvenanceUnavailable = "ScanProvenanceUnavailable"
)

// DefaultMinimumSeverity is the exposure threshold when the profile sets
// none.
const DefaultMinimumSeverity = "High"

// severityRanks ranks the severities a report states, as the operator
// reports them. Any other value (UNKNOWN, an empty or unrecognized value)
// is not ranked and stays unresolved.
var severityRanks = map[string]int{"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

// maxNamedFindings bounds the finding IDs a reason names; the capture
// retains every finding.
const maxNamedFindings = 5

// Evaluate evaluates in at in.At (task 4.1), the record's evaluatedAt
// (the view's closure), with the payload's frozen maxEvidenceAge (task
// 3.13). It fails, never guesses, for a payload or evaluator version it
// does not implement, a payload whose frozen maxEvidenceAge is not the
// record's (CheckPackageConsistency), a payload that does not belong to
// the frozen container inventory, an inventory use of
// a workload that is not a frozen subject, and a check, kind or parameter
// it does not know. It returns exactly one observation per expectation of
// in.Subjects, in subject and check order.
func Evaluate(in provider.ReportingInput) (provider.ReportingEvaluation, error) {
	switch {
	case in.At.IsZero():
		return provider.ReportingEvaluation{}, fmt.Errorf("%s evaluation needs an explicit evaluation time", Contract)
	case in.EvaluatorVersion != EvaluatorVersion:
		return provider.ReportingEvaluation{}, fmt.Errorf("%s evaluator version %d is not implemented (this build evaluates with %d)", Contract, in.EvaluatorVersion, EvaluatorVersion)
	case in.MaxEvidenceAge <= 0:
		return provider.ReportingEvaluation{}, fmt.Errorf("%s evaluation needs a positive maxEvidenceAge, not %s", Contract, in.MaxEvidenceAge)
	case len(in.Containers) == 0:
		return provider.ReportingEvaluation{}, fmt.Errorf("%s evaluation needs the frozen container inventory", Contract)
	}
	inv, err := collector.ReadContainerInventory(in.Containers)
	if err != nil {
		return provider.ReportingEvaluation{}, err
	}
	// The payload's frozen maxEvidenceAge must be the record's (owner
	// decision C, task 3.13); the evaluation applies the payload's frozen
	// value, never the binding's current one.
	p, err := CheckPackageConsistency(in)
	if err != nil {
		return provider.ReportingEvaluation{}, err
	}
	age, _ := p.Age()
	if err := p.CheckInventory(inv); err != nil {
		return provider.ReportingEvaluation{}, err
	}
	checks, err := frozenChecks(in.Checks)
	if err != nil {
		return provider.ReportingEvaluation{}, err
	}
	byWorkload, err := usesByWorkload(inv, in.Subjects)
	if err != nil {
		return provider.ReportingEvaluation{}, err
	}
	attributions := map[string]UseAttribution{}
	for _, a := range p.Uses {
		attributions[a.UseKey()] = a
	}
	reports := map[ReportRef]Report{}
	for _, r := range p.Reports {
		reports[r.ReportRef] = r
	}
	e := evaluation{at: in.At, maxAge: age}
	out := provider.ReportingEvaluation{Observations: []provider.ReportingObservation{}}
	for _, s := range in.Subjects {
		uses, err := e.uses(byWorkload[s.NamespaceUID+"/"+s.UID], attributions, reports)
		if err != nil {
			return provider.ReportingEvaluation{}, fmt.Errorf("subject %s: %w", s.UID, err)
		}
		for _, name := range s.Checks {
			c, ok := checks[name]
			if !ok {
				return provider.ReportingEvaluation{}, fmt.Errorf("subject %s expects check %s, which is not a frozen check", s.UID, name)
			}
			o := e.observe(c, uses)
			o.Subject, o.Check = s.UID, name
			out.Observations = append(out.Observations, o)
		}
	}
	return out, nil
}

// check is one frozen check as the evaluator applies it.
type check struct {
	kind string
	// minimum is the exposure threshold's rank (severityRanks) and name.
	minimum     int
	minimumName string
}

// frozenChecks reads the frozen checks: each name once, each kind one of
// the descriptor's, coverage with no parameters, and exposure with
// absent parameters (the default threshold) or exactly a valid
// minimumSeverity.
func frozenChecks(cs []provider.ReportingCheck) (map[string]check, error) {
	out := map[string]check{}
	for _, c := range cs {
		if _, dup := out[c.Name]; dup || c.Name == "" {
			return nil, fmt.Errorf("check %q is frozen twice or has no name", c.Name)
		}
		switch c.Kind {
		case CoverageKind:
			if len(c.Parameters) != 0 {
				return nil, fmt.Errorf("check %s: %s accepts no parameters", c.Name, CoverageKind)
			}
			out[c.Name] = check{kind: c.Kind}
		case ExposureKind:
			name, err := minimumSeverity(c.Parameters)
			if err != nil {
				return nil, fmt.Errorf("check %s: %w", c.Name, err)
			}
			out[c.Name] = check{kind: c.Kind, minimum: severityRanks[strings.ToUpper(name)], minimumName: name}
		default:
			return nil, fmt.Errorf("check %s: kind %q is not a %s check kind", c.Name, c.Kind, Contract)
		}
	}
	return out, nil
}

// minimumSeverity reads the exposure check's canonical parameters: absent
// for the default, otherwise exactly {"minimumSeverity": one of
// Severities}. Selection validated them; anything else here is refused,
// never replaced by the default.
func minimumSeverity(raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		return DefaultMinimumSeverity, nil
	}
	var p struct {
		MinimumSeverity *string `json:"minimumSeverity"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return "", fmt.Errorf("parameters: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return "", errors.New("parameters: data after the parameters")
	}
	if p.MinimumSeverity == nil || !slices.Contains(severities, *p.MinimumSeverity) {
		return "", fmt.Errorf("parameters %s: minimumSeverity must be one of %v", raw, severities)
	}
	return *p.MinimumSeverity, nil
}

// usesByWorkload groups the inventory's uses by their workload
// association. Every use must be of a frozen subject, and every subject
// is frozen once.
func usesByWorkload(inv collector.ContainerInventory, subjects []provider.ReportingSubject) (map[string][]collector.ContainerUse, error) {
	frozen := map[string]bool{}
	for _, s := range subjects {
		k := s.NamespaceUID + "/" + s.UID
		if frozen[k] {
			return nil, fmt.Errorf("subject %s is frozen twice", s.UID)
		}
		frozen[k] = true
	}
	out := map[string][]collector.ContainerUse{}
	for _, u := range inv.Uses {
		k := u.Workload.NamespaceUID + "/" + u.Workload.UID
		if !frozen[k] {
			return nil, fmt.Errorf("container use %s/%s of %s %s/%s is not of a frozen subject", u.Workload.Namespace, u.Container.Name,
				u.Workload.Resource, u.Workload.Namespace, u.Workload.Name)
		}
		out[k] = append(out[k], u)
	}
	return out, nil
}

// evaluation is one evaluation's frozen time and age bound.
type evaluation struct {
	at     time.Time
	maxAge time.Duration
}

// use is one container use of a workload with its evidence.
type use struct {
	key   string
	label string
	scope collector.UseScope
	// inventory are the use's frozen inventory reasons.
	inventory []collector.UseReason
	// attribution and reports are set for an included use only: reports
	// are those that pass the correlation rule, competing ones included.
	attribution UseAttribution
	reports     []Report
}

// uses are the workload's container uses in UseKey order, one per
// runtime container, each included one with its attribution.
func (e evaluation) uses(us []collector.ContainerUse, attributions map[string]UseAttribution, reports map[ReportRef]Report) ([]use, error) {
	seen := map[string]bool{}
	var out []use
	for _, u := range us {
		if seen[u.UseKey()] {
			continue
		}
		seen[u.UseKey()] = true
		x := use{key: u.UseKey(), label: label(u), scope: u.Scope, inventory: u.Reasons}
		if u.Scope == collector.UseIncluded {
			a, ok := attributions[u.UseKey()]
			if !ok {
				return nil, fmt.Errorf("the payload has no attribution of the included use %s", x.label)
			}
			x.attribution = a
			for _, ref := range a.Reports {
				r, ok := reports[ref]
				if !ok {
					return nil, fmt.Errorf("report %s/%s of %s is not retained", ref.Namespace, ref.Name, x.label)
				}
				x.reports = append(x.reports, r)
			}
		}
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b use) int { return cmp.Compare(a.key, b.key) })
	return out, nil
}

// label names a use in reasons: its container kind and name and the Pod
// it runs in, or the workload template without a Pod.
func label(u collector.ContainerUse) string {
	where := "the template of " + u.Workload.Resource + " " + u.Workload.Namespace + "/" + u.Workload.Name
	if u.Pod != nil {
		where = "Pod " + u.Workload.Namespace + "/" + u.Pod.Name
	}
	return fmt.Sprintf("%s container %s of %s", strings.ToLower(string(u.Container.Kind)), u.Container.Name, where)
}

// observe is the observation of one check over a workload's uses.
func (e evaluation) observe(c check, uses []use) provider.ReportingObservation {
	var included, limitations []string
	var failing [][]string
	var evaluated *time.Time
	lacking := map[collector.ObservationState]bool{}
	n := 0
	for _, u := range uses {
		if u.scope != collector.UseIncluded {
			// A scope limitation outside the denominator: never evidence.
			limitations = append(limitations, fmt.Sprintf("%s (%s): %s", u.label, u.scope, joinReasons(u.inventory)))
			continue
		}
		n++
		state, reasons := e.lack(c, u)
		var ids []string
		if c.kind == ExposureKind {
			ids, evaluated = e.failing(c, u, evaluated)
		}
		line := fmt.Sprintf("%s (%s)", u.label, u.attribution.Status)
		if len(ids) > 0 {
			failing = append(failing, ids)
			line += fmt.Sprintf(": fails: %s", findingsAt(ids, c.minimumName))
		}
		if len(reasons) > 0 {
			line += ": " + strings.Join(reasons, ", ")
			if len(ids) == 0 {
				lacking[state] = true
			}
		}
		included = append(included, line)
	}
	reasons := append(included, limitations...)
	switch {
	case len(failing) > 0:
		// An established failure decides, whatever the other uses'
		// evidence; the reasons name the failing uses and those that lack
		// evidence.
		if evaluated == nil {
			t := e.at
			evaluated = &t
		}
		return provider.ReportingObservation{State: string(collector.Attributable), Outcome: "fail", Evaluated: evaluated, Reasons: reasons}
	case n == 0:
		return provider.ReportingObservation{State: string(collector.Unresolved), Reasons: append([]string{ReasonNoIncludedContainerUse}, reasons...)}
	case lacking[collector.Unresolved]:
		return provider.ReportingObservation{State: string(collector.Unresolved), Reasons: reasons}
	case lacking[collector.Rejected]:
		return provider.ReportingObservation{State: string(collector.Rejected), Reasons: reasons}
	case lacking[collector.Missing]:
		return provider.ReportingObservation{State: string(collector.Missing), Reasons: reasons}
	}
	// No use states a lack, yet payload version 1 records no scan
	// provenance: nothing passes (seam row 13).
	return provider.ReportingObservation{State: string(collector.Unresolved), Reasons: append([]string{ReasonScanProvenanceUnavailable}, reasons...)}
}

// lack is why an included use's evidence is not sufficient for the
// check, and the observation state that lack stands for: Missing,
// Rejected (only reports that are not usable, or only stale evidence) or
// Unresolved. No reason means sufficient evidence, which payload version
// 1 never gives.
func (e evaluation) lack(c check, u use) (collector.ObservationState, []string) {
	a := u.attribution
	reasons := map[string]bool{}
	for _, r := range a.Reasons {
		reasons[r] = true
	}
	// Unresolved platform, identity or owner: never passing Linux
	// evidence, whatever a report says.
	for _, r := range u.inventory {
		reasons[string(r)] = true
	}
	state := collector.Unresolved
	switch a.Status {
	case Missing:
		state = collector.Missing
	case Rejected:
		state = collector.Rejected
	case Correlated:
		stale := false
		for _, r := range u.reports {
			s, reason := e.freshness(r)
			stale = stale || s
			reasons[reason] = true
		}
		if stale {
			state = collector.Rejected
		}
	}
	if c.kind == ExposureKind {
		for _, r := range u.reports {
			for _, reason := range exposureLimitations(r) {
				reasons[reason] = true
			}
		}
	}
	return state, sortedReasons(reasons)
}

// freshness is the task 1.3 rule for one report at the evaluation time:
// whether its evidence is stale, and the reason. A report is never fresh
// under payload version 1: freshness needs operator settings proven to be
// the scan-time ones (OperatorConfigurationUnknown).
func (e evaluation) freshness(r Report) (bool, string) {
	pv := r.Provenance
	switch {
	case pv.WriterProblem != "":
		return false, pv.WriterProblem
	case pv.ProcessedAtProblem != "":
		return false, pv.ProcessedAtProblem
	}
	t, err := time.Parse(time.RFC3339, pv.ProcessedAt)
	switch {
	case err != nil:
		return false, ReasonEvaluationTimeInvalid
	case t.After(e.at):
		return false, ReasonEvaluationTimeInFuture
	case e.at.Sub(t) > e.maxAge:
		return true, ReasonOlderThanMaxEvidenceAge
	}
	return false, ReasonOperatorConfigurationUnknown
}

// exposureLimitations are the reasons a report cannot establish clean
// exposure (design, Rule: incomplete output never establishes clean
// exposure): its unattributed scanner configuration, unknown severities,
// a summary that does not match its findings, and an undetected or
// end-of-support operating system.
func exposureLimitations(r Report) []string {
	// Payload version 1 keeps the configuration only as an Unattributed
	// observation (the decoder refuses anything else), so its reason
	// (ScannerConfigurationUnknown) always applies.
	out := []string{r.Provenance.Configuration.Reason}
	counts := map[string]int{}
	for _, f := range r.Findings {
		counts[f.Severity]++
		if severityRanks[f.Severity] == 0 {
			out = append(out, ReasonUnknownSeverity)
		}
	}
	if s := r.Summary; s == nil || s.Critical != counts["CRITICAL"] || s.High != counts["HIGH"] || s.Medium != counts["MEDIUM"] ||
		s.Low != counts["LOW"] || s.Unknown != counts["UNKNOWN"] {
		out = append(out, ReasonFindingsTruncated)
	}
	if r.OS.Family == "" {
		out = append(out, ReasonOSNotDetected)
	}
	if r.OS.EOSL != nil && *r.OS.EOSL {
		out = append(out, ReasonOSEndOfSupport)
	}
	return out
}

// failing are the IDs, sorted and unique, of the findings at or above the
// threshold in the reports that pass the correlation rule for u, whatever
// the use's status or the reports' age. It also returns the evaluation
// time of the failure so far: the oldest valid processing time of a
// failing report that is not after the evaluation time.
func (e evaluation) failing(c check, u use, evaluated *time.Time) ([]string, *time.Time) {
	var ids []string
	for _, r := range u.reports {
		failed := false
		for _, f := range r.Findings {
			if rank := severityRanks[f.Severity]; rank > 0 && rank >= c.minimum {
				ids = append(ids, f.VulnerabilityID)
				failed = true
			}
		}
		if !failed {
			continue
		}
		if t, err := time.Parse(time.RFC3339, r.Provenance.ProcessedAt); err == nil && !t.After(e.at) && (evaluated == nil || t.Before(*evaluated)) {
			t = t.UTC()
			evaluated = &t
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids), evaluated
}

// findingsAt describes failing findings, naming at most maxNamedFindings.
func findingsAt(ids []string, minimum string) string {
	named := ids[:min(len(ids), maxNamedFindings)]
	s := fmt.Sprintf("%d findings at or above %s (%s", len(ids), minimum, strings.Join(named, ", "))
	if len(ids) > len(named) {
		s += fmt.Sprintf(" and %d more", len(ids)-len(named))
	}
	return s + ")"
}

func joinReasons(rs []collector.UseReason) string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, string(r))
	}
	return strings.Join(out, ", ")
}

func sortedReasons(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for r := range set {
		if r != "" {
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return out
}
