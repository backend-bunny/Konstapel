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
// Only usable evidence decides an outcome (owner decision A,
// 2026-12-15, task 4.2). A report is usable when it is provably fresh: the
// operator wrote its body, and a proven evaluation time of its evidence is
// not after the evaluation time and not older than the frozen
// maxEvidenceAge. A report is stale (Rejected) when its processing time
// (processedAt, an upper bound of the scan time by the task 1.3 rule) or
// its proven evaluation time is older than maxEvidenceAge. Any other
// report is neither fresh nor stale and stays Unresolved.
//
// processedAt is never an evaluation time: the 1.3 contract proves only
// that the scan was not later, never how much earlier. Payload version 1
// records nothing else, so it proves no evaluation time and no payload
// version 1 report is usable (design open point O1). Under payload
// version 1 exposure can therefore neither pass nor fail. Synthetic tests
// supply a proven evaluation time through a test-only proof of the
// freshness decision (evaluate); production passes none.
//
// Exposure (ExposureKind) fails when a usable report that passes the
// correlation rule for a use of the workload (Correlated, Competing or
// Unresolved) lists a finding whose reported severity is at or above
// minimumSeverity (default High), fixed or not. The failure's evaluation
// time is the oldest proven evaluation time of the usable failing
// reports. Missing or unresolved evidence of other uses never replaces
// that failure: the failing observation also names them (incompleteness
// never hides a failure that usable evidence establishes).
//
// A disallowed finding in a report that is not usable never fails and is
// never erased: the capture keeps it with its attribution and original
// timestamps, and the observation's reasons name it. A stale report's
// finding is labelled StaleFindingLabel; a finding in a report that is
// neither fresh nor stale is named beside its blocking freshness reason
// (design open point O2). Nothing keeps a stale finding failing until a
// newer scan clears it (no retain-until-cleared policy).
//
// Without a failure, exposure needs, for every use, attributable, fresh,
// complete and unfiltered evidence with the required scanner provenance.
// Payload version 1 can state none of that provenance (design seam row
// 13, "Blocked upstream: scan attribution"): every report's scanner
// configuration is an Unattributed observation. So under the current
// contract exposure never passes. It is not attributable, with the
// reasons of every use, and the provenance limitation stays explicit
// (ScannerConfigurationUnknown, OperatorConfigurationUnknown).
//
// Coverage (CoverageKind) never reads findings or filtering: a passing
// coverage check would not prove unfiltered findings. It needs, for every
// use, an attributed report that is usable. Under payload version 1 a
// report can be stale but never fresh, so coverage is never attributable
// either; its reasons name each use and why.
//
// This file holds no passing outcome. A pass needs a payload version
// that records scan provenance and a new evaluator version.

// Reasons of the evaluator, beside the attribution reasons of task 3.2,
// the provenance reasons of the payload and the inventory reasons of
// task 3.1.
const (
	// ReasonOlderThanMaxEvidenceAge: the report's processing time, or its
	// proven evaluation time, is older than the frozen maxEvidenceAge at
	// the evaluation time, so the scan was too (task 1.3 rule 2). The
	// report is stale and Rejected for both checks, whatever it holds
	// (owner decision A).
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

// StaleFindingLabel labels a disallowed finding of stale evidence where
// it is shown (owner decision A): the finding is kept, never erased or
// refreshed, and decides nothing.
const StaleFindingLabel = "previously reported; current evidence stale"

// UnverifiedFindingLabel labels a disallowed finding of a report whose
// scan time is unproven where it is shown (owner decision O2): the
// finding is kept and inspectable, but its freshness is unverified. The
// label never says the scan is old, because its age is unknown.
const UnverifiedFindingLabel = "reported; freshness unverified"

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
	// Payload version 1 proves no evaluation time (design open point O1).
	return evaluate(in, nil)
}

// evaluationTimeProof returns a report's proven evaluation time: the
// time at which its evidence was established, proven by the producer
// contract. No production contract proves one (design open point O1), so
// production passes nil. Only synthetic tests pass a proof, and they are
// not evidence that real Trivy assessments are ready.
type evaluationTimeProof func(Report) (time.Time, bool)

// evaluate is Evaluate with a proof of evaluation times for the freshness
// decision; nil proves none.
func evaluate(in provider.ReportingInput, proof evaluationTimeProof) (provider.ReportingEvaluation, error) {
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
	// The reference time of evidence age is the payload's frozen
	// freshnessAssessedAt, which package consistency requires to be the
	// record's evaluatedAt (owner decision O3): never a clock or the
	// binding's current configuration.
	at, _ := p.AssessedAt()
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
	e := evaluation{at: at, maxAge: age, proof: proof}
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

// evaluation is one evaluation's frozen time and age bound, and the
// proof of evaluation times (nil in production).
type evaluation struct {
	at     time.Time
	maxAge time.Duration
	proof  evaluationTimeProof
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
	failed := false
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
		line := fmt.Sprintf("%s (%s)", u.label, u.attribution.Status)
		var f findings
		if c.kind == ExposureKind {
			f = e.disallowed(c, u)
		}
		if len(f.usable) > 0 {
			failed = true
			line += ": fails: " + findingsAt(f.usable, c.minimumName)
			if evaluated == nil || f.evaluated.Before(*evaluated) {
				evaluated = f.evaluated
			}
		}
		if len(f.stale) > 0 {
			line += ": " + StaleFindingLabel + ": " + findingsAt(f.stale, c.minimumName)
		}
		if len(f.unresolved) > 0 {
			line += ": " + UnverifiedFindingLabel + ": " + findingsAt(f.unresolved, c.minimumName)
		}
		if len(reasons) > 0 {
			line += ": " + strings.Join(reasons, ", ")
			if len(f.usable) == 0 {
				lacking[state] = true
			}
		}
		included = append(included, line)
	}
	reasons := append(included, limitations...)
	switch {
	case failed:
		// A failure that usable evidence establishes decides, whatever the
		// other uses' evidence; the reasons name the failing uses and those
		// that lack evidence. Its time is a proven evaluation time.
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
// Rejected (only reports that are not usable, or stale evidence) or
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
	}
	// Every report that passes the correlation rule states its freshness,
	// whatever the use's status. A Correlated use with stale evidence is
	// Rejected, whatever the evidence holds (owner decision A).
	stale := false
	for _, r := range u.reports {
		f := e.freshness(r)
		stale = stale || f.state == staleEvidence
		reasons[f.reason] = true
	}
	if a.Status == Correlated && stale {
		state = collector.Rejected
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

// freshnessState is what a report's evidence is at the evaluation time.
type freshnessState int

const (
	// unprovenEvidence: not provably fresh and not provably stale (Unresolved).
	unprovenEvidence freshnessState = iota
	// staleEvidence: provably older than maxEvidenceAge (Rejected).
	staleEvidence
	// usableEvidence: provably fresh, so it can decide an outcome.
	usableEvidence
)

// reportFreshness is one report's freshness, its reason (none when
// usable) and, when usable, its proven evaluation time.
type reportFreshness struct {
	state  freshnessState
	reason string
	at     time.Time
}

// freshness is the task 1.3 rule for one report at the evaluation time,
// as owner decision A applies it. A body the operator did not write is
// never usable and never provably stale. processedAt is the operator's
// processing time, an upper bound of the scan time: it can show the
// evidence stale or from the future, never fresh. Only a proven
// evaluation time (e.proof) can make a report usable, and none exists
// under payload version 1 (OperatorConfigurationUnknown, design open
// point O1).
func (e evaluation) freshness(r Report) reportFreshness {
	pv := r.Provenance
	switch {
	case pv.WriterProblem != "":
		return reportFreshness{reason: pv.WriterProblem}
	case pv.ProcessedAtProblem != "":
		return reportFreshness{reason: pv.ProcessedAtProblem}
	}
	processed, err := time.Parse(time.RFC3339, pv.ProcessedAt)
	switch {
	case err != nil:
		return reportFreshness{reason: ReasonEvaluationTimeInvalid}
	case processed.After(e.at):
		return reportFreshness{reason: ReasonEvaluationTimeInFuture}
	case e.at.Sub(processed) > e.maxAge:
		return reportFreshness{state: staleEvidence, reason: ReasonOlderThanMaxEvidenceAge}
	}
	if e.proof == nil {
		return reportFreshness{reason: ReasonOperatorConfigurationUnknown}
	}
	t, ok := e.proof(r)
	switch {
	case !ok:
		return reportFreshness{reason: ReasonOperatorConfigurationUnknown}
	case t.After(processed):
		// The evidence cannot be later than its processing, which is not
		// after the evaluation time.
		return reportFreshness{reason: ReasonEvaluationTimeInvalid}
	case e.at.Sub(t) > e.maxAge:
		return reportFreshness{state: staleEvidence, reason: ReasonOlderThanMaxEvidenceAge}
	}
	return reportFreshness{state: usableEvidence, at: t.UTC()}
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

// findings are the IDs, sorted and unique, of a use's findings at or
// above the threshold in the reports that pass the correlation rule, by
// the freshness of their report: usable ones fail, stale ones are
// labelled StaleFindingLabel, and the others are named with their
// blocking reason. evaluated is the oldest proven evaluation time of a
// usable failing report.
type findings struct {
	usable, stale, unresolved []string
	evaluated                 *time.Time
}

func (e evaluation) disallowed(c check, u use) findings {
	var out findings
	for _, r := range u.reports {
		var ids []string
		for _, f := range r.Findings {
			if rank := severityRanks[f.Severity]; rank > 0 && rank >= c.minimum {
				ids = append(ids, f.VulnerabilityID)
			}
		}
		if len(ids) == 0 {
			continue
		}
		switch fr := e.freshness(r); fr.state {
		case usableEvidence:
			out.usable = append(out.usable, ids...)
			if out.evaluated == nil || fr.at.Before(*out.evaluated) {
				t := fr.at
				out.evaluated = &t
			}
		case staleEvidence:
			out.stale = append(out.stale, ids...)
		default:
			out.unresolved = append(out.unresolved, ids...)
		}
	}
	for _, ids := range []*[]string{&out.usable, &out.stale, &out.unresolved} {
		slices.Sort(*ids)
		*ids = slices.Compact(*ids)
	}
	return out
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
