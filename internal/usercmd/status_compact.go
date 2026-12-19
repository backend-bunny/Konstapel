package usercmd

// Compact status text (add-kubectl-plugin 5.3).
//
// The compact text is a third rendering of the StatusReport model of
// status_report.go. It makes no read and adds no field to the model. The JSON
// and the verbose text do not change. The rules of the model apply:
//
//   - The text has plain ASCII only. It has no color and no terminal escape
//     code. The output is the same on a terminal and in a file or a pipe, so
//     the command needs no terminal detection.
//   - The text never cuts a name, a reason or an error to fit a line.
//   - An absent count is "unavailable", never zero. A reason shows once, in
//     the notes of the binding or the run.
//   - The text has no query-success line and no repeated disclaimer. An
//     incomplete query has one line that gives the number of failed reads.

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

// writeStatusText writes the text form. It is one write, so a failed output
// is one error. The verbose form is the full diagnostic text.
func writeStatusText(w io.Writer, rep *StatusReport, verbose bool) error {
	if verbose {
		return writeStatusVerbose(w, rep)
	}
	c := &compactReport{}
	c.render(rep)
	_, err := io.WriteString(w, c.String())
	return err
}

type compactReport struct{ strings.Builder }

func (c *compactReport) f(indent int, format string, args ...any) {
	c.WriteString(strings.Repeat("  ", indent))
	fmt.Fprintf(c, format, args...)
	c.WriteByte('\n')
}

// table writes rows with space-aligned columns. The last column is not padded.
func (c *compactReport) table(indent int, rows [][]string) {
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	for _, r := range rows {
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	_ = tw.Flush()
	for _, line := range strings.Split(strings.TrimRight(b.String(), "\n"), "\n") {
		c.f(indent, "%s", line)
	}
}

func (c *compactReport) render(rep *StatusReport) {
	switch rep.View {
	case string(StatusOverview):
		c.overview(rep)
	case string(StatusBinding):
		for i := range rep.Bindings {
			c.bindingDetail(&rep.Bindings[i], rep)
		}
		for i := range rep.Runs {
			if rep.Runs[i].Run == nil {
				c.f(0, "AssessmentRun %s (%s): not shown, see the error below", rep.Runs[i].Ref.Name, strings.Join(rep.Runs[i].Roles, ", "))
			}
		}
	case string(StatusRun):
		for i := range rep.Runs {
			c.runDetail(&rep.Runs[i])
		}
		c.f(0, "This view does not show whether a run is the current basis of its binding. Use the binding view for that.")
	}
	for _, e := range rep.Errors {
		c.f(0, "Error: %v", ReadError{Reason: ReadErrorReason(e.Reason), Kind: e.Kind, Name: e.Name, Verb: e.Verb,
			Roles: toRoles(e.Roles), Message: e.Message})
	}
	if !rep.Complete {
		c.f(0, "Query: INCOMPLETE. %d required reads failed or were not verified.", len(rep.Errors))
	}
}

// readiness summarizes Resolved and EngineReady. It is configuration, not
// evidence.
func readiness(b *BindingReport) string {
	var res, eng *ConditionReport
	for i := range b.Conditions {
		switch b.Conditions[i].Type {
		case "Resolved":
			res = &b.Conditions[i]
		case "EngineReady":
			eng = &b.Conditions[i]
		}
	}
	switch {
	case res == nil || eng == nil:
		return "not recorded"
	case res.Status == "True" && eng.Status == "True" && !res.Stale && !eng.Stale:
		return "ready"
	}
	return "not ready"
}

// evidenceCell is the evidence state in one line.
func evidenceCell(e *EvidenceBlock) string {
	if e.Availability != reportAvailable {
		return "unavailable"
	}
	c := e.Counts
	completeness := e.Completeness
	if completeness == "" {
		completeness = "completeness not recorded"
	}
	s := fmt.Sprintf("%s, %d of %d attributable", completeness, c.Attributable, c.Expected)
	var extra []string
	for _, p := range []struct {
		n    int32
		name string
	}{{c.Missing, "missing"}, {c.Rejected, "rejected"}, {c.Unresolved, "unresolved"}, {c.StaleScopes, "stale scopes"}} {
		if p.n != 0 {
			extra = append(extra, fmt.Sprintf("%s %d", p.name, p.n))
		}
	}
	if len(extra) > 0 {
		s += " (" + strings.Join(extra, ", ") + ")"
	}
	return s
}

// outcomeCell is the outcome counts in one line. Pass and fail always show.
// The other outcomes show when they are not zero.
func outcomeCell(o *OutcomeBlock) string {
	if o.Availability != reportAvailable {
		return "unavailable"
	}
	n := o.Counts
	parts := []string{fmt.Sprintf("pass %d", n.Pass), fmt.Sprintf("fail %d", n.Fail)}
	for _, p := range []struct {
		n    int32
		name string
	}{{n.Error, "error"}, {n.Skip, "skip"}, {n.AcceptedRisk, "accepted risk"}, {n.NotApplicable, "not applicable"}, {n.Unknown, "unknown"}} {
		if p.n != 0 {
			parts = append(parts, fmt.Sprintf("%s %d", p.name, p.n))
		}
	}
	return strings.Join(parts, ", ")
}

func basisCell(cur *CurrentReport) string {
	switch {
	case !cur.Recorded:
		return "none recorded"
	case cur.Basis == nil:
		return "continuous"
	}
	return cur.Basis.State
}

func conditionNote(c ConditionReport, generation int64) string {
	line := fmt.Sprintf("%s: %s", c.Type, c.Status)
	if c.Reason != "" {
		line += ", " + c.Reason
	}
	if c.Message != "" {
		line += " (" + c.Message + ")"
	}
	return line + staleNote(c, generation)
}

// bindingNotes gives each reason once. The reason that the evidence is
// unavailable is the basis reason. It shows here and not in the table.
func bindingNotes(b *BindingReport) []string {
	var notes []string
	if b.StatusStale {
		notes = append(notes, fmt.Sprintf("STALE status: observed generation %d, current generation %d", b.ObservedGeneration, b.Generation))
	}
	for _, name := range []string{"Resolved", "EngineReady"} {
		if !hasCondition(b.Conditions, name) {
			notes = append(notes, name+": not recorded")
		}
	}
	for _, c := range b.Conditions {
		if c.Status != "True" || c.Stale {
			notes = append(notes, conditionNote(c, b.Generation))
		}
	}
	cur := &b.Current
	if !cur.Recorded {
		return append(notes, cur.Evidence.Reason)
	}
	if bs := cur.Basis; bs != nil {
		if bs.State != "Usable" {
			line := fmt.Sprintf("Basis %s: the counts are not known and are not zero", bs.State)
			if bs.Reason != "" {
				line += ": " + bs.Reason
			}
			notes = append(notes, line)
		} else if bs.Reason != "" {
			notes = append(notes, "Basis reason: "+bs.Reason)
		}
		if cg := bs.ContinuityLost; cg != nil {
			restored := "not restored"
			if cg.Restored != "" {
				restored = "restored " + cg.Restored
			}
			notes = append(notes, fmt.Sprintf("Observation gap: the controller could not observe the inputs since %s (%s)", cg.Since, restored))
		}
	}
	switch e := &cur.Evidence; {
	case e.NoAttributableEvidence:
		notes = append(notes, "INCOMPLETE, NOT A CLEAN ASSESSMENT: no attributable evidence, so the outcomes are unavailable")
	case e.Availability == reportAvailable && e.Incomplete:
		notes = append(notes, "Evidence is incomplete: the outcomes cover the attributable evidence only")
	}
	if cur.ExpiryElapsed {
		notes = append(notes, "WARNING: a recorded expiry is before the read time. The controller has not recorded the change yet. Do not read this evidence as valid now")
	}
	seen := map[string]bool{}
	for _, l := range cur.Limitations {
		if !seen[l] {
			seen[l] = true
			notes = append(notes, "Limitation: "+l)
		}
	}
	return notes
}

func (c *compactReport) overview(rep *StatusReport) {
	if len(rep.Bindings) == 0 {
		if rep.Complete {
			c.f(0, "No ComplianceBindings.")
		}
		return
	}
	rows := [][]string{{"NAME", "CONFIG", "BASIS", "EVIDENCE", "OUTCOMES", "HISTORICAL RUN"}}
	for i := range rep.Bindings {
		b := &rep.Bindings[i]
		run := "-"
		if b.LatestRun != nil {
			run = b.LatestRun.Name
		}
		rows = append(rows, []string{b.Name, readiness(b), basisCell(&b.Current), evidenceCell(&b.Current.Evidence),
			outcomeCell(&b.Current.Outcomes), run})
	}
	c.table(0, rows)
	first := true
	for i := range rep.Bindings {
		for _, n := range bindingNotes(&rep.Bindings[i]) {
			if first {
				c.f(0, "")
				c.f(0, "Notes:")
				first = false
			}
			c.f(1, "%s: %s", rep.Bindings[i].Name, n)
		}
	}
}

func (c *compactReport) bindingDetail(b *BindingReport, rep *StatusReport) {
	c.f(0, "ComplianceBinding %s", b.Name)
	if b.TargetCount != nil {
		c.f(1, "Target namespaces:  %d", *b.TargetCount)
	}
	c.f(1, "Configuration:      %s (Resolved and EngineReady, not evidence)", readiness(b))
	cur := &b.Current
	c.f(1, "Current evidence (assessment.current, the controller view):")
	c.f(2, "Basis:     %s", basisLine(cur))
	c.f(2, "Evidence:  %s", evidenceCell(&cur.Evidence))
	c.f(2, "Outcomes:  %s", outcomeCell(&cur.Outcomes))
	if cur.NextExpiry != "" {
		c.f(2, "Expires:   %s (recorded)", cur.NextExpiry)
	}
	if notes := bindingNotes(b); len(notes) > 0 {
		c.f(1, "Notes:")
		for _, n := range notes {
			c.f(2, "- %s", n)
		}
	}
	var rows [][]string
	var notes []string
	for i := range rep.Runs {
		r := &rep.Runs[i]
		if r.Run == nil {
			continue
		}
		x := r.Run
		rows = append(rows, []string{x.Name, strings.Join(r.Roles, ","), orDash(x.Phase), evidenceCell(&x.Evidence), outcomeCell(&x.Outcomes),
			scanCell(x.Scan), publicationCell(x.Publication)})
		notes = append(notes, runNotes(x)...)
	}
	if len(rows) == 0 {
		return
	}
	c.f(1, "Historical runs (each run at its own time, not the current evidence):")
	c.table(2, append([][]string{{"RUN", "ROLE", "PHASE", "EVIDENCE", "OUTCOMES", "SCAN", "PUBLICATION"}}, rows...))
	for _, n := range notes {
		c.f(2, "%s", n)
	}
}

func basisLine(cur *CurrentReport) string {
	switch {
	case !cur.Recorded:
		return "none recorded"
	case cur.Basis == nil:
		return "none recorded (continuous observation)"
	}
	s := fmt.Sprintf("%s (source %s", cur.Basis.State, cur.Basis.Source)
	if cur.Basis.Run != nil {
		s += ", run " + cur.Basis.Run.Name
	}
	return s + ")"
}

func scanCell(s *ScanReport) string {
	switch {
	case s == nil:
		return "not recorded"
	case s.State != "":
		return s.Authorization + ", " + s.State
	}
	return s.Authorization
}

func publicationCell(p *PublicationReport) string {
	if p == nil {
		return "not recorded"
	}
	s := p.Phase + ", " + p.Availability
	if p.FailureReason != "" {
		s += ", failed: " + p.FailureReason
	}
	return s
}

// runNotes are the reasons of a run that the table cells do not carry. Each
// starts with the run name.
func runNotes(x *RunReport) []string {
	var notes []string
	add := func(format string, args ...any) { notes = append(notes, x.Name+": "+fmt.Sprintf(format, args...)) }
	if x.Export != "" && x.Export != "Assessment" {
		add("export is %s, not an assessment, so the outcomes are unavailable", x.Export)
	}
	if x.Evidence.Availability != reportAvailable {
		add("%s", x.Evidence.Reason)
	}
	if x.Scan != nil && x.Scan.Cancellation != "" {
		add("scan cancellation %s (%s)", x.Scan.Cancellation, x.Scan.CancellationCause)
	}
	if p := x.Publication; p != nil && p.FailureReason != "" {
		retry := ""
		if p.Retryable != nil {
			retry = fmt.Sprintf(" (retryable %t)", *p.Retryable)
		}
		add("publication failure %s%s %s", p.FailureReason, retry, p.FailureMsg)
	}
	for _, cd := range x.Conditions {
		if cd.Status != "True" || cd.Stale {
			add("%s", conditionNote(cd, x.Generation))
		}
	}
	if !x.Binding.UIDRecorded {
		add("binding UID not recorded")
	}
	return notes
}

func (c *compactReport) runDetail(r *RunEntry) {
	if r.Run == nil {
		c.f(0, "AssessmentRun %s: not shown, see the error below", r.Ref.Name)
		return
	}
	x := r.Run
	c.f(0, "AssessmentRun %s (historical record, not the current evidence)", x.Name)
	c.f(1, "Binding:      %s", x.Binding.Name)
	c.f(1, "Phase:        %s", orDash(x.Phase))
	trigger := ""
	if x.Trigger != "" {
		trigger = ", trigger " + x.Trigger
	}
	c.f(1, "Scope:        %s%s", x.Scope, trigger)
	c.f(1, "Evidence:     %s", evidenceCell(&x.Evidence))
	c.f(1, "Outcomes:     %s", outcomeCell(&x.Outcomes))
	c.f(1, "Scan:         %s", scanCell(x.Scan))
	c.f(1, "Publication:  %s", publicationCell(x.Publication))
	notes := runNotes(x)
	if x.Evidence.NoAttributableEvidence {
		notes = append(notes, x.Name+": INCOMPLETE, NOT A CLEAN ASSESSMENT: no attributable evidence")
	}
	if len(notes) > 0 {
		c.f(1, "Notes:")
		for _, n := range notes {
			c.f(2, "- %s", strings.TrimPrefix(n, x.Name+": "))
		}
	}
}
