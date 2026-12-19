package usercmd

// Status reports (add-kubectl-plugin 2.2): the text and the versioned JSON
// form of a StatusObservation.
//
// buildStatusReport turns the observation into one view model. The text and
// the JSON are two renderings of that model, so they state the same facts.
// The model follows these rules:
//
//   - assessment.current is the controller's current view. Run summaries
//     are historical and are labeled so.
//   - Resolved and EngineReady are configuration conditions. They are shown
//     apart from the evidence and never change it.
//   - A basis that is not Usable (Expired, Changed, Unusable, Unknown,
//     NoAssessment) makes the evidence and outcome counts unavailable. The
//     zero values are not known zeroes. A Usable basis without attributable
//     evidence is incomplete, not a clean assessment, and shows no outcome
//     counts.
//   - A recorded expiry before the read time is a separate warning. It never
//     extends the validity and never re-evaluates a finding.
//   - A condition of an older observed generation is marked stale.
//   - Scan and publication are separate states. A successful publication
//     does not show complete evidence.
//   - The report has no compliance verdict. The exit status 0 means that the
//     query completed.
//   - The report shows no credential reference. The publication destination
//     shows its ID only.

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

const (
	// StatusReportKind and StatusReportSchemaVersion identify the JSON
	// report. A change that removes or renames a field, or changes its
	// meaning, increments the version. Added fields do not.
	StatusReportKind          = "KonstapelStatusReport"
	StatusReportSchemaVersion = 1
)

// Availability values of an evidence or outcome block.
const (
	reportAvailable   = "available"
	reportUnavailable = "unavailable"
)

// StatusReport is the JSON report, schema version StatusReportSchemaVersion.
type StatusReport struct {
	Kind          string `json:"kind"`
	SchemaVersion int    `json:"schemaVersion"`
	View          string `json:"view"`
	Name          string `json:"name,omitempty"`
	ReadAt        string `json:"readAt"`
	// Complete is true when every required read succeeded and verified. It
	// is not a compliance result.
	Complete bool            `json:"complete"`
	Bindings []BindingReport `json:"bindings"`
	Runs     []RunEntry      `json:"runs"`
	Errors   []ErrorReport   `json:"errors"`
}

// ErrorReport is one failed or unverified read.
type ErrorReport struct {
	Reason  string   `json:"reason"`
	Kind    string   `json:"kind"`
	Name    string   `json:"name,omitempty"`
	Verb    string   `json:"verb,omitempty"`
	Roles   []string `json:"roles,omitempty"`
	Message string   `json:"message"`
}

// ConditionReport is a recorded condition. Stale is true when the condition
// records an older observed generation than the object has.
type ConditionReport struct {
	Type               string `json:"type"`
	Status             string `json:"status"`
	Reason             string `json:"reason,omitempty"`
	Message            string `json:"message,omitempty"`
	ObservedGeneration int64  `json:"observedGeneration,omitempty"`
	Stale              bool   `json:"stale"`
}

// BindingReport is one ComplianceBinding.
type BindingReport struct {
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Generation int64  `json:"generation"`
	// ObservedGeneration is status.observedGeneration. StatusStale is true
	// when it differs from Generation.
	ObservedGeneration int64 `json:"observedGeneration"`
	StatusStale        bool  `json:"statusStale"`
	// TargetCount is absent when the controller recorded none (unknown).
	TargetCount *int32            `json:"targetCount,omitempty"`
	Conditions  []ConditionReport `json:"conditions"`
	Current     CurrentReport     `json:"current"`
	LatestRun   *RunRefReport     `json:"latestRun,omitempty"`
}

// RunRefReport is a run name and, when recorded, its UID.
type RunRefReport struct {
	Name string `json:"name"`
	UID  string `json:"uid,omitempty"`
}

// CurrentReport is assessment.current, the controller's current view.
type CurrentReport struct {
	// Recorded is false when the status has no assessment.current: an older
	// controller, or no evaluation yet. Everything else is then unavailable.
	Recorded    bool          `json:"recorded"`
	EvaluatedAt string        `json:"evaluatedAt,omitempty"`
	Basis       *BasisReport  `json:"basis,omitempty"`
	Evidence    EvidenceBlock `json:"evidence"`
	Outcomes    OutcomeBlock  `json:"outcomes"`
	// OldestEvaluation is the source evaluation time of the oldest
	// attributable observation.
	OldestEvaluation string `json:"oldestEvaluation,omitempty"`
	// NextExpiry is the recorded value. ExpiryElapsed is true when the
	// query clock passed a recorded expiry while the state still shows
	// usable evidence. It does not change the recorded state.
	NextExpiry    string          `json:"nextExpiry,omitempty"`
	ExpiryElapsed bool            `json:"expiryElapsed"`
	Limitations   []string        `json:"limitations"`
	Coverage      *CoverageReport `json:"coverage,omitempty"`
}

// BasisReport is current.basis.
type BasisReport struct {
	Source         string            `json:"source"`
	State          string            `json:"state"`
	Reason         string            `json:"reason,omitempty"`
	Run            *RunRefReport     `json:"run,omitempty"`
	Closed         string            `json:"closed,omitempty"`
	ChangedAt      string            `json:"changedAt,omitempty"`
	EarliestExpiry string            `json:"earliestExpiry,omitempty"`
	ContinuityLost *ContinuityReport `json:"continuityLost,omitempty"`
}

// ContinuityReport is the window in which the controller could not observe
// the inputs. Restored is empty while it still cannot.
type ContinuityReport struct {
	Since    string `json:"since"`
	Restored string `json:"restored,omitempty"`
}

// CoverageReport is the state of the control coverage report. The counts
// stay in the package.
type CoverageReport struct {
	State string        `json:"state"`
	Run   *RunRefReport `json:"run,omitempty"`
}

// EvidenceBlock is the evidence coverage of a current view or of a run.
// Counts are present only when Availability is "available". Incomplete is
// true when the completeness is not Complete or nothing is attributable: it
// is never a clean assessment.
type EvidenceBlock struct {
	Availability string          `json:"availability"`
	Reason       string          `json:"reason,omitempty"`
	Completeness string          `json:"completeness,omitempty"`
	Counts       *EvidenceCounts `json:"counts,omitempty"`
	Incomplete   bool            `json:"incomplete"`
	// NoAttributableEvidence is true when the counts are available and
	// nothing is attributable: incomplete, not a clean assessment.
	NoAttributableEvidence bool `json:"noAttributableEvidence"`
}

// EvidenceCounts counts the expected checks by evidence state.
type EvidenceCounts struct {
	Expected     int32 `json:"expected"`
	Attributable int32 `json:"attributable"`
	Missing      int32 `json:"missing"`
	Rejected     int32 `json:"rejected"`
	Unresolved   int32 `json:"unresolved"`
	StaleScopes  int32 `json:"staleScopes"`
}

// OutcomeBlock holds the outcome counts. Counts are present only when
// Availability is "available".
type OutcomeBlock struct {
	Availability string          `json:"availability"`
	Reason       string          `json:"reason,omitempty"`
	Counts       *OutcomeNumbers `json:"counts,omitempty"`
}

// OutcomeNumbers counts the check outcomes.
type OutcomeNumbers struct {
	Pass          int32 `json:"pass"`
	Fail          int32 `json:"fail"`
	Error         int32 `json:"error"`
	Skip          int32 `json:"skip"`
	AcceptedRisk  int32 `json:"acceptedRisk"`
	NotApplicable int32 `json:"notApplicable"`
	Unknown       int32 `json:"unknown"`
}

// RunEntry is a run of the binding view or the run view. Run is null when
// the read failed or the run could not be verified; Errors has the reason.
type RunEntry struct {
	Roles    []string     `json:"roles"`
	Ref      RunRefReport `json:"ref"`
	Resolved bool         `json:"resolved"`
	Run      *RunReport   `json:"run"`
}

// RunReport is one AssessmentRun. It is always a historical record.
type RunReport struct {
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Generation int64  `json:"generation"`
	Historical bool   `json:"historical"`
	Phase      string `json:"phase,omitempty"`
	Scope      string `json:"scope"`
	Trigger    string `json:"trigger,omitempty"`
	// Binding is the binding the run assesses. UIDRecorded is false for a
	// run that has no status.binding yet.
	Binding          RunBindingReport  `json:"binding"`
	FrozenScope      *FrozenScopeBlock `json:"frozenScope,omitempty"`
	WindowStarted    string            `json:"windowStarted,omitempty"`
	WindowClosed     string            `json:"windowClosed,omitempty"`
	Evidence         EvidenceBlock     `json:"evidence"`
	Outcomes         OutcomeBlock      `json:"outcomes"`
	Export           string            `json:"export,omitempty"`
	OldestEvaluation string            `json:"oldestEvaluation,omitempty"`
	Conditions       []ConditionReport `json:"conditions"`
	// Scan and Publication are independent states. They are null when the
	// run records none.
	Scan        *ScanReport        `json:"scan"`
	Publication *PublicationReport `json:"publication"`
}

// RunBindingReport identifies the binding of a run.
type RunBindingReport struct {
	Name        string `json:"name"`
	UID         string `json:"uid,omitempty"`
	UIDRecorded bool   `json:"uidRecorded"`
}

// FrozenScopeBlock is the scope frozen when the run started.
type FrozenScopeBlock struct {
	NamespaceCount int32  `json:"namespaceCount"`
	Revision       string `json:"revision,omitempty"`
}

// ScanReport is the scan state of a run.
type ScanReport struct {
	Authorization     string `json:"authorization"`
	Reason            string `json:"reason,omitempty"`
	State             string `json:"state,omitempty"`
	Trigger           string `json:"trigger"`
	BindingGeneration int64  `json:"bindingGeneration"`
	Checks            int    `json:"checks"`
	Cancellation      string `json:"cancellation,omitempty"`
	CancellationCause string `json:"cancellationCause,omitempty"`
}

// PublicationReport is the publication state of a run. It has no credential
// reference and shows the destination ID only.
type PublicationReport struct {
	Phase         string `json:"phase"`
	Availability  string `json:"availability"`
	Cleanup       string `json:"cleanup"`
	DestinationID string `json:"destinationID,omitempty"`
	PublishedAt   string `json:"publishedAt,omitempty"`
	ExpiresAt     string `json:"expiresAt,omitempty"`
	FailureReason string `json:"failureReason,omitempty"`
	FailureMsg    string `json:"failureMessage,omitempty"`
	Retryable     *bool  `json:"failureRetryable,omitempty"`
}

func ts(t *metav1.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func runRefReport(r *v1alpha1.RunReference) *RunRefReport {
	if r == nil {
		return nil
	}
	return &RunRefReport{Name: r.Name, UID: r.UID}
}

func conditionReports(cs []metav1.Condition, generation int64) []ConditionReport {
	out := make([]ConditionReport, 0, len(cs))
	for _, c := range cs {
		out = append(out, ConditionReport{Type: c.Type, Status: string(c.Status), Reason: c.Reason, Message: c.Message,
			ObservedGeneration: c.ObservedGeneration, Stale: c.ObservedGeneration != 0 && c.ObservedGeneration != generation})
	}
	slices.SortFunc(out, func(a, b ConditionReport) int { return strings.Compare(a.Type, b.Type) })
	return out
}

// evidenceBlocks states the evidence and outcomes. unavailable, when not
// empty, is why no count is known.
func evidenceBlocks(ev v1alpha1.EvidenceSummary, out v1alpha1.OutcomeCounts, unavailable string) (EvidenceBlock, OutcomeBlock) {
	if unavailable != "" {
		return EvidenceBlock{Availability: reportUnavailable, Reason: unavailable, Incomplete: true},
			OutcomeBlock{Availability: reportUnavailable, Reason: unavailable}
	}
	eb := EvidenceBlock{Availability: reportAvailable, Completeness: string(ev.Completeness),
		Counts: &EvidenceCounts{Expected: ev.Expected, Attributable: ev.Attributable, Missing: ev.Missing,
			Rejected: ev.Rejected, Unresolved: ev.Unresolved, StaleScopes: ev.StaleScopes},
		Incomplete:             ev.Completeness != v1alpha1.EvidenceCompleteness("Complete") || ev.Attributable == 0,
		NoAttributableEvidence: ev.Attributable == 0}
	if ev.Attributable == 0 {
		return eb, OutcomeBlock{Availability: reportUnavailable, Reason: "no attributable evidence: the zero counts are not a pass"}
	}
	return eb, OutcomeBlock{Availability: reportAvailable, Counts: &OutcomeNumbers{Pass: out.Pass, Fail: out.Fail, Error: out.Error,
		Skip: out.Skip, AcceptedRisk: out.AcceptedRisk, NotApplicable: out.NotApplicable, Unknown: out.Unknown}}
}

func currentReport(c *v1alpha1.CurrentEvidence, readAt time.Time) CurrentReport {
	if c == nil {
		eb, ob := evidenceBlocks(v1alpha1.EvidenceSummary{}, v1alpha1.OutcomeCounts{},
			"the binding status records no current evidence (no assessment.current): an older controller, or no evaluation yet")
		return CurrentReport{Evidence: eb, Outcomes: ob, Limitations: []string{}}
	}
	r := CurrentReport{Recorded: true, EvaluatedAt: ts(&c.EvaluatedAt), OldestEvaluation: ts(c.OldestEvaluation),
		NextExpiry: ts(c.NextExpiry), Limitations: append([]string{}, c.Limitations...)}
	usable := true
	unavailable := ""
	if b := c.Basis; b != nil {
		r.Basis = &BasisReport{Source: string(b.Source), State: string(b.State), Reason: b.Reason, Run: runRefReport(b.Run),
			Closed: ts(b.Closed), ChangedAt: ts(b.ChangedAt), EarliestExpiry: ts(b.EarliestExpiry)}
		if b.ContinuityLost != nil {
			r.Basis.ContinuityLost = &ContinuityReport{Since: ts(&b.ContinuityLost.Since), Restored: ts(b.ContinuityLost.Restored)}
		}
		if b.State != v1alpha1.BasisUsable {
			usable = false
			unavailable = fmt.Sprintf("the current basis is %s: the counts are not known and are not zero", b.State)
			if b.Reason != "" {
				unavailable += ": " + b.Reason
			}
		}
		// Elapsed is judged for a state that still claims usable evidence.
		r.ExpiryElapsed = usable && (elapsed(c.NextExpiry, readAt) || elapsed(b.EarliestExpiry, readAt))
	} else {
		r.ExpiryElapsed = elapsed(c.NextExpiry, readAt)
	}
	r.Evidence, r.Outcomes = evidenceBlocks(c.Evidence, c.Outcomes, unavailable)
	if cv := c.Coverage; cv != nil {
		r.Coverage = &CoverageReport{State: string(cv.State), Run: runRefReport(cv.Run)}
	}
	return r
}

func elapsed(t *metav1.Time, now time.Time) bool { return t != nil && !t.IsZero() && now.After(t.Time) }

func bindingReport(b *v1alpha1.ComplianceBinding, readAt time.Time) BindingReport {
	r := BindingReport{Name: b.Name, UID: string(b.UID), Generation: b.Generation, ObservedGeneration: b.Status.ObservedGeneration,
		StatusStale: b.Status.ObservedGeneration != b.Generation, TargetCount: b.Status.TargetCount,
		Conditions: conditionReports(b.Status.Conditions, b.Generation)}
	var cur *v1alpha1.CurrentEvidence
	if a := b.Status.Assessment; a != nil {
		cur = a.Current
		r.LatestRun = runRefReport(a.LatestRun)
	}
	r.Current = currentReport(cur, readAt)
	return r
}

func runReport(run *v1alpha1.AssessmentRun) *RunReport {
	r := &RunReport{Name: run.Name, UID: string(run.UID), Generation: run.Generation, Historical: true,
		Phase: string(run.Status.Phase), Scope: string(run.Spec.Scope),
		Binding:    RunBindingReport{Name: run.Spec.BindingRef.Name},
		Conditions: conditionReports(run.Status.Conditions, run.Generation), Export: ""}
	if t := run.Spec.Trigger; t != nil {
		r.Trigger = string(t.Type)
	}
	if b := run.Status.Binding; b != nil {
		r.Binding = RunBindingReport{Name: b.Name, UID: b.UID, UIDRecorded: b.UID != ""}
	}
	if s := run.Status.Scope; s != nil {
		r.FrozenScope = &FrozenScopeBlock{NamespaceCount: s.NamespaceCount, Revision: s.Revision}
	}
	if w := run.Status.Window; w != nil {
		r.WindowStarted, r.WindowClosed = ts(&w.Started), ts(w.Closed)
	}
	if s := run.Status.Summary; s != nil {
		r.Export = string(s.Export)
		r.OldestEvaluation = ts(s.OldestEvaluation)
		r.Evidence, r.Outcomes = evidenceBlocks(s.Evidence, s.Outcomes, "")
		if s.Export != v1alpha1.ExportState("Assessment") {
			// The evidence counts stay as recorded. The outcomes of a
			// diagnostic or lost capture are not an assessment.
			r.Outcomes = OutcomeBlock{Availability: reportUnavailable, Reason: fmt.Sprintf("the export is %s, not an assessment", s.Export)}
		}
	} else {
		r.Evidence, r.Outcomes = evidenceBlocks(v1alpha1.EvidenceSummary{}, v1alpha1.OutcomeCounts{},
			"the run records no summary")
	}
	if sc := run.Status.Scan; sc != nil {
		s := &ScanReport{Authorization: string(sc.Authorization), Reason: string(sc.Reason), State: string(sc.State),
			Trigger: string(sc.Trigger), BindingGeneration: sc.BindingGeneration, Checks: len(sc.Checks)}
		if c := sc.Cancellation; c != nil {
			s.Cancellation, s.CancellationCause = string(c.State), c.Cause
		}
		r.Scan = s
	}
	if p := run.Status.Publication; p != nil {
		pr := &PublicationReport{Phase: string(p.Phase), Availability: string(p.Availability), Cleanup: string(p.Cleanup.State),
			PublishedAt: ts(p.PublishedAt), ExpiresAt: ts(p.ExpiresAt)}
		if p.Destination != nil {
			pr.DestinationID = p.Destination.ID
		}
		if f := p.Failure; f != nil {
			retry := f.Retryable
			pr.FailureReason, pr.FailureMsg, pr.Retryable = f.Reason, f.Message, &retry
		}
		r.Publication = pr
	}
	return r
}

// buildStatusReport is the view model of an observation. It copies no
// credential reference.
func buildStatusReport(o *StatusObservation) *StatusReport {
	rep := &StatusReport{Kind: StatusReportKind, SchemaVersion: StatusReportSchemaVersion, View: string(o.View), Name: o.Name,
		ReadAt: o.ReadAt.UTC().Format(time.RFC3339), Complete: o.Complete(),
		Bindings: []BindingReport{}, Runs: []RunEntry{}, Errors: []ErrorReport{}}
	for i := range o.Bindings {
		rep.Bindings = append(rep.Bindings, bindingReport(&o.Bindings[i], o.ReadAt))
	}
	for _, r := range o.Runs {
		e := RunEntry{Roles: []string{}, Ref: RunRefReport{Name: r.Ref.Name, UID: r.Ref.UID}, Resolved: r.Run != nil}
		for _, role := range r.Roles {
			e.Roles = append(e.Roles, string(role))
		}
		if r.Run != nil {
			e.Run = runReport(r.Run)
		}
		rep.Runs = append(rep.Runs, e)
	}
	for _, e := range o.Errors {
		er := ErrorReport{Reason: string(e.Reason), Kind: e.Kind, Name: e.Name, Verb: e.Verb, Message: e.Message}
		for _, role := range e.Roles {
			er.Roles = append(er.Roles, string(role))
		}
		rep.Errors = append(rep.Errors, er)
	}
	return rep
}

// writeStatusJSON writes the report as indented JSON and nothing else.
func writeStatusJSON(w io.Writer, rep *StatusReport) error {
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// writeStatusVerbose writes the verbose text form. It is one write, so a
// failed output is one error.
func writeStatusVerbose(w io.Writer, rep *StatusReport) error {
	t := &textReport{}
	t.render(rep)
	_, err := io.WriteString(w, t.String())
	return err
}

type textReport struct{ strings.Builder }

func (t *textReport) f(indent int, format string, args ...any) {
	t.WriteString(strings.Repeat("  ", indent))
	fmt.Fprintf(t, format, args...)
	t.WriteByte('\n')
}

func (t *textReport) render(rep *StatusReport) {
	t.f(0, "Read at: %s (recorded status, not an atomic snapshot)", rep.ReadAt)
	if rep.View == string(StatusOverview) && len(rep.Bindings) == 0 && rep.Complete {
		t.f(0, "No ComplianceBindings.")
	}
	detail := rep.View != string(StatusOverview)
	for i := range rep.Bindings {
		t.binding(&rep.Bindings[i], detail)
	}
	for i := range rep.Runs {
		t.runEntry(&rep.Runs[i])
	}
	if rep.View == string(StatusRun) {
		t.f(0, "This view does not show whether a run is the current basis of its binding. Use the binding view for that.")
	}
	for _, e := range rep.Errors {
		t.f(0, "Error: %v", ReadError{Reason: ReadErrorReason(e.Reason), Kind: e.Kind, Name: e.Name, Verb: e.Verb,
			Roles: toRoles(e.Roles), Message: e.Message})
	}
	if rep.Complete {
		t.f(0, "Query: complete. Every required read succeeded. This is not a compliance verdict.")
	} else {
		t.f(0, "Query: INCOMPLETE. %d required reads failed or were not verified. This is not a compliance verdict.", len(rep.Errors))
	}
}

func toRoles(s []string) []RunRole {
	var out []RunRole
	for _, r := range s {
		out = append(out, RunRole(r))
	}
	return out
}

func staleNote(c ConditionReport, generation int64) string {
	if !c.Stale {
		return ""
	}
	return fmt.Sprintf(" [STALE: observed generation %d, current generation %d]", c.ObservedGeneration, generation)
}

func (t *textReport) conditions(indent int, cs []ConditionReport, generation int64, first ...string) {
	if len(cs) == 0 {
		t.f(indent, "Conditions: none recorded")
		return
	}
	// The named conditions come first, in the given order.
	ordered := make([]ConditionReport, 0, len(cs))
	for _, name := range first {
		for _, c := range cs {
			if c.Type == name {
				ordered = append(ordered, c)
			}
		}
	}
	for _, c := range cs {
		if !slices.Contains(first, c.Type) {
			ordered = append(ordered, c)
		}
	}
	for _, c := range ordered {
		line := fmt.Sprintf("%s: %s", c.Type, c.Status)
		if c.Reason != "" {
			line += ", " + c.Reason
		}
		if c.Message != "" {
			line += " (" + c.Message + ")"
		}
		t.f(indent, "%s%s", line, staleNote(c, generation))
	}
}

func (t *textReport) binding(b *BindingReport, detail bool) {
	t.f(0, "ComplianceBinding %s (uid %s, generation %d)", b.Name, b.UID, b.Generation)
	t.f(1, "Recorded configuration (readiness of the setup, not evidence):")
	if b.StatusStale {
		t.f(2, "STALE status: observed generation %d, current generation %d", b.ObservedGeneration, b.Generation)
	}
	if b.TargetCount != nil {
		t.f(2, "Target namespaces: %d", *b.TargetCount)
	}
	if !hasCondition(b.Conditions, "Resolved") {
		t.f(2, "Resolved: not recorded")
	}
	if !hasCondition(b.Conditions, "EngineReady") {
		t.f(2, "EngineReady: not recorded")
	}
	if len(b.Conditions) > 0 {
		t.conditions(2, b.Conditions, b.Generation, "Resolved", "EngineReady")
	}
	t.f(1, "Current evidence (assessment.current, the current view of the controller):")
	c := &b.Current
	if !c.Recorded {
		t.f(2, "UNAVAILABLE: %s", c.Evidence.Reason)
	} else {
		if detail {
			t.f(2, "Evaluated at: %s", c.EvaluatedAt)
		}
		t.basis(c.Basis, detail)
		t.evidence(2, &c.Evidence, &c.Outcomes)
		if detail && c.OldestEvaluation != "" {
			t.f(2, "Oldest source evaluation: %s", c.OldestEvaluation)
		}
		if c.NextExpiry != "" {
			t.f(2, "Next expiry (recorded): %s", c.NextExpiry)
		}
		if c.ExpiryElapsed {
			t.f(2, "WARNING: a recorded expiry is before the read time. The controller has not recorded the change yet. Do not read this evidence as valid now.")
		}
		if detail {
			for _, l := range c.Limitations {
				t.f(2, "Limitation: %s", l)
			}
			if c.Coverage != nil {
				run := ""
				if c.Coverage.Run != nil {
					run = " (run " + c.Coverage.Run.Name + ")"
				}
				t.f(2, "Control coverage report: %s%s", c.Coverage.State, run)
			}
		}
	}
	if b.LatestRun != nil {
		t.f(1, "Latest run: %s (historical)", b.LatestRun.Name)
	}
}

func hasCondition(cs []ConditionReport, typ string) bool {
	return slices.ContainsFunc(cs, func(c ConditionReport) bool { return c.Type == typ })
}

func (t *textReport) basis(b *BasisReport, detail bool) {
	if b == nil {
		t.f(2, "Basis: none recorded (continuous observation)")
		return
	}
	line := fmt.Sprintf("Basis: %s (source %s", b.State, b.Source)
	if b.Run != nil {
		line += ", run " + b.Run.Name
	}
	line += ")"
	if b.Reason != "" {
		line += ": " + b.Reason
	}
	t.f(2, "%s", line)
	if b.ContinuityLost != nil {
		restored := "not restored"
		if b.ContinuityLost.Restored != "" {
			restored = "restored " + b.ContinuityLost.Restored
		}
		t.f(2, "Observation gap: the controller could not observe the inputs since %s (%s)", b.ContinuityLost.Since, restored)
	}
	if detail {
		if b.Closed != "" {
			t.f(2, "Basis run closed: %s", b.Closed)
		}
		if b.ChangedAt != "" {
			t.f(2, "Inputs changed at: %s", b.ChangedAt)
		}
		if b.EarliestExpiry != "" {
			t.f(2, "Earliest expiry of the basis (recorded): %s", b.EarliestExpiry)
		}
	}
}

func (t *textReport) evidence(indent int, e *EvidenceBlock, o *OutcomeBlock) {
	if e.Availability != reportAvailable {
		t.f(indent, "Evidence: UNAVAILABLE (%s)", e.Reason)
	} else {
		c := e.Counts
		t.f(indent, "Evidence: %s. Expected %d, attributable %d, missing %d, rejected %d, unresolved %d, stale scopes %d",
			e.Completeness, c.Expected, c.Attributable, c.Missing, c.Rejected, c.Unresolved, c.StaleScopes)
	}
	if o.Availability != reportAvailable {
		t.f(indent, "Outcomes: UNAVAILABLE (%s)", o.Reason)
	} else {
		c := o.Counts
		t.f(indent, "Outcomes: pass %d, fail %d, error %d, skip %d, accepted risk %d, not applicable %d, unknown %d",
			c.Pass, c.Fail, c.Error, c.Skip, c.AcceptedRisk, c.NotApplicable, c.Unknown)
	}
	switch {
	case e.NoAttributableEvidence:
		t.f(indent, "Evidence state: INCOMPLETE, NOT A CLEAN ASSESSMENT (no attributable evidence)")
	case e.Availability == reportAvailable && e.Incomplete:
		t.f(indent, "Evidence state: incomplete. The outcomes cover the attributable evidence only.")
	}
}

func (t *textReport) runEntry(r *RunEntry) {
	roles := ""
	if len(r.Roles) > 0 {
		roles = ", " + strings.Join(r.Roles, ", ")
	}
	if r.Run == nil {
		t.f(0, "AssessmentRun %s (%s): not shown, see the error below", r.Ref.Name, strings.TrimPrefix(roles, ", "))
		return
	}
	x := r.Run
	t.f(0, "AssessmentRun %s (uid %s%s)", x.Name, x.UID, roles)
	t.f(1, "Historical record (this run at its own time, not the current evidence):")
	t.f(2, "Phase: %s", orDash(x.Phase))
	if x.Binding.UIDRecorded {
		t.f(2, "Binding: %s (uid %s)", x.Binding.Name, x.Binding.UID)
	} else {
		t.f(2, "Binding: %s (binding UID not recorded)", x.Binding.Name)
	}
	trigger := ""
	if x.Trigger != "" {
		trigger = ", trigger " + x.Trigger
	}
	t.f(2, "Scope: %s%s", x.Scope, trigger)
	if x.FrozenScope != nil {
		t.f(2, "Frozen scope: %d namespaces, revision %s", x.FrozenScope.NamespaceCount, orDash(x.FrozenScope.Revision))
	}
	if x.WindowStarted != "" {
		closed := "not closed"
		if x.WindowClosed != "" {
			closed = "closed " + x.WindowClosed
		}
		t.f(2, "Capture window: started %s, %s", x.WindowStarted, closed)
	}
	t.evidence(2, &x.Evidence, &x.Outcomes)
	if x.Export != "" {
		t.f(2, "Export: %s", x.Export)
	}
	if x.OldestEvaluation != "" {
		t.f(2, "Oldest source evaluation: %s", x.OldestEvaluation)
	}
	t.conditions(2, x.Conditions, x.Generation)
	if s := x.Scan; s == nil {
		t.f(2, "Scan: not recorded")
	} else {
		line := fmt.Sprintf("Scan: authorization %s", s.Authorization)
		if s.Reason != "" {
			line += " (" + s.Reason + ")"
		}
		if s.State != "" {
			line += ", state " + s.State
		}
		line += fmt.Sprintf(", trigger %s, binding generation %d, %d checks", s.Trigger, s.BindingGeneration, s.Checks)
		if s.Cancellation != "" {
			line += ", cancellation " + s.Cancellation + " (" + s.CancellationCause + ")"
		}
		t.f(2, "%s", line)
	}
	if p := x.Publication; p == nil {
		t.f(2, "Publication: not recorded")
	} else {
		line := fmt.Sprintf("Publication: phase %s, availability %s, cleanup %s", p.Phase, p.Availability, p.Cleanup)
		if p.DestinationID != "" {
			line += ", destination " + p.DestinationID
		}
		if p.PublishedAt != "" {
			line += ", published " + p.PublishedAt
		}
		if p.ExpiresAt != "" {
			line += ", expires " + p.ExpiresAt
		}
		t.f(2, "%s", line)
		if p.FailureReason != "" {
			t.f(2, "Publication failure: %s (retryable %t) %s", p.FailureReason, *p.Retryable, p.FailureMsg)
		}
		t.f(2, "Publication is the storage state of the package. It does not show complete evidence.")
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
