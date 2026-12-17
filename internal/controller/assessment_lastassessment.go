package controller

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/coverage"
	"github.com/backend-bunny/Konstapel/internal/observability"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// Last-assessment current status of reporting-only bindings
// (add-reporting-current-status tasks 3.2 and 3.3, design Decisions 1, 2,
// 4, 5 and 7).
//
// evaluate dispatches on the provider contract the binding's content
// names (reportingContract). A binding whose content names a registered
// or an in-tree reporting-only contract takes lastAssessment, whether or
// not this controller collects from registered providers. Every other
// binding runs the policy-engine code unchanged and never has a basis.
//
// lastAssessment reads only Kubernetes objects, the installed registry,
// the content source and this process's own record of the runs it started
// (basisContinuity). It never calls a provider endpoint, never reads a
// provider's source and never creates a run, request or scan. Its result is
// status.assessment.current with a basis:
//
//   - The basis run is the newest concluded full-binding run of the binding
//     object (observability.SelectRuns). The binding status keeps its
//     ordering key as the watermark. An older run never replaces the
//     watermark, also after the watermark run is deleted or the controller
//     restarts.
//   - The state precedence is NoAssessment, Unusable, Unknown, Changed,
//     Expired, Usable (most conservative first).
//   - changedAt is kept for the watermark run in the binding status: once
//     observed, a relevant change keeps the basis Changed, also while a
//     state of higher precedence is shown, until a newer run concludes.
//   - The expiry is the oldest recorded source evaluation time plus the
//     smaller of the run's recorded and the binding's present
//     maxEvidenceAge. The earliest expiry derived for the watermark run is
//     kept, so a longer limit never extends it.
//   - Only a run whose applicability basis this process recorded at its
//     start has observation continuity. A basis run started by another
//     process (before a restart or a leader change) is Unknown: equal
//     digests alone do not prove that nothing changed while no controller
//     observed the inputs. A change or an expiry that durable records and
//     the present inputs establish still shows as Changed or Expired.
//   - A time window in which the present inputs cannot be read is a lost
//     continuity too. The binding status records it (continuityLost) and
//     keeps it across basis runs: a basis run whose collection did not
//     start in a later second than the inputs were read again is Unknown,
//     also after the inputs return, the digests are equal again or the
//     controller restarts (owner decision B, 2026-12-17). It ranks with
//     the restart rule, below Changed and Expired.
//   - Counts are current only when the summary proves the source
//     evaluation times behind them (unprovenFreshness). Usable describes
//     the basis, not the evidence: a Usable basis without attributable
//     evidence says so in its limitations (owner decision C).
//
// Task 4.1 verifies the restart behavior and task 4.2 the binding identity
// (assessment_restart_test.go).

// reportingKind is how evaluate derives a binding's current status.
type reportingKind int

const (
	// notReporting: the policy-engine path, unchanged.
	notReporting reportingKind = iota
	// reportingRegistered: the content names a contract that no built-in
	// provider owns (a registered external provider).
	reportingRegistered
	// reportingInTree: the content names a contract with an installed
	// in-tree reporting implementation.
	reportingInTree
	// reportingUndetermined: the content cannot be read, and the binding
	// already records a last-assessment basis. Its current status is
	// Unknown; it never falls back to the policy-engine view.
	reportingUndetermined
)

// reportingContract classifies b by the provider contract its content
// names, in the order a run start resolves it (AssessmentRunReconciler.start):
// a registered contract first when this controller collects from
// registered providers, then an in-tree reporting contract, then a
// registered contract on a controller that does not collect from them.
// why is set for reportingUndetermined.
func (r *AssessmentReconciler) reportingContract(ctx context.Context, b *v1alpha1.ComplianceBinding) (kind reportingKind, why string, _ error) {
	if r.Content == nil {
		return notReporting, "", nil
	}
	hasBasis := b.Status.Assessment != nil && b.Status.Assessment.Current != nil && b.Status.Assessment.Current.Basis != nil
	p := &v1alpha1.ComplianceProfile{}
	err := r.Client.Get(ctx, client.ObjectKey{Name: b.Spec.ProfileRef.Name}, p)
	var contract string
	if err == nil {
		var c *targeting.Content
		if c, err = r.Content.Content(ctx, p.Spec.Bundle); err == nil {
			contract = c.Bundle.Provider
		}
	}
	switch {
	case ctx.Err() != nil:
		return notReporting, "", ctx.Err()
	case err != nil && hasBasis:
		return reportingUndetermined, "the binding's content cannot be read: " + err.Error(), nil
	case err != nil:
		// The policy-engine path reads the same objects and reports the
		// same failure as before.
		return notReporting, "", nil
	}
	name, _, perr := provider.ParseContract(contract)
	if contract == "" || perr != nil {
		return notReporting, "", nil
	}
	builtIn := installed.Registry()
	if x := r.External; x != nil && x.Catalog != nil && x.Catalog.BuiltIn != nil {
		builtIn = x.Catalog.BuiltIn
	}
	registered := !slices.ContainsFunc(builtIn.Descriptors(), func(d provider.Descriptor) bool { return d.Name == name })
	inTree := r.InTree != nil && slices.Contains(r.InTree.ReportingContracts(), contract)
	switch {
	case registered && r.External != nil:
		return reportingRegistered, "", nil
	case inTree:
		return reportingInTree, "", nil
	case registered:
		return reportingRegistered, "", nil
	}
	return notReporting, "", nil
}

// presentInputs are the applicability inputs a full-binding run of the
// binding starting now would record, or why they cannot be established.
type presentInputs struct {
	in *applicabilityInputs
	// coverage is the binding's current coverage inputs digest
	// (currentCoverage); "" when the inputs are not available.
	coverage string
	why      string
}

// presentInputs resolves b's present applicability inputs with the
// planner of its run path, without readiness: the registered planner
// selects the registration by identity only (ExternalCollection.presentPlan).
// Nothing is dispatched or read from a provider.
func (r *AssessmentReconciler) presentInputs(ctx context.Context, b *v1alpha1.ComplianceBinding, kind reportingKind) (presentInputs, error) {
	var (
		in      *applicabilityInputs
		inv     external.Inventory
		profile *v1alpha1.ComplianceProfile
		serr    *provider.SelectionError
		err     error
		planned bool
	)
	switch kind {
	case reportingRegistered:
		if r.External == nil {
			return presentInputs{why: "registered external providers are not enabled on this controller, so the binding's provider is not resolved"}, nil
		}
		var p *externalPlan
		if p, profile, serr, err = r.External.presentPlan(ctx, r, b); p != nil {
			in, inv, planned = p.applicability, p.Inventory, true
		}
	case reportingInTree:
		var p *inTreePlan
		if p, profile, serr, err = r.planInTree(ctx, b, ""); p != nil {
			in, inv, planned = p.applicability, p.Inventory, true
		}
	}
	switch {
	case ctx.Err() != nil:
		return presentInputs{}, ctx.Err()
	case err != nil:
		return presentInputs{why: "the binding's present inputs cannot be read: " + err.Error()}, nil
	case serr != nil:
		return presentInputs{why: "the binding's selection does not resolve its provider: " + serr.Error()}, nil
	case !planned || in == nil || profile == nil:
		return presentInputs{why: "the binding's profile and content do not resolve a reporting-only provider"}, nil
	}
	ns := make([]string, 0, len(inv.Scope.Namespaces))
	for _, n := range inv.Scope.Namespaces {
		ns = append(ns, n.UID)
	}
	slices.Sort(ns)
	sel := coverage.SelectionOf(profile.Spec)
	return presentInputs{in: in, coverage: coverage.InputsDigest(string(b.UID), ns, &sel)}, nil
}

// lastAssessment is the current status of a reporting-only binding b at
// time now, derived from its newest concluded full-binding run.
func (r *AssessmentReconciler) lastAssessment(ctx context.Context, b *v1alpha1.ComplianceBinding, now time.Time, kind reportingKind, why string) (*v1alpha1.CurrentEvidence, error) {
	var runs v1alpha1.AssessmentRunList
	if err := r.Client.List(ctx, &runs, client.MatchingLabels{LabelRunBinding: string(b.UID)}); err != nil {
		return nil, err
	}
	present := presentInputs{why: why}
	if kind != reportingUndetermined {
		var err error
		if present, err = r.presentInputs(ctx, b, kind); err != nil {
			return nil, err
		}
	}
	in := basisInput{binding: string(b.UID), runs: runs.Items, present: present.in, why: present.why, now: now, continuity: &r.continuity}
	if a := b.Status.Assessment; a != nil && a.Current != nil {
		in.prev = a.Current.Basis
	}
	in.presentAge, in.ageErr = bindingMaxEvidenceAge(b)
	cur := deriveBasis(in)
	var err error
	if cur.Coverage, err = r.currentCoverage(ctx, b, now, present.coverage); err != nil {
		return nil, err
	}
	return cur, nil
}

// basisInput is what deriveBasis reads.
type basisInput struct {
	binding string
	runs    []v1alpha1.AssessmentRun
	// prev is the basis the binding status records (nil when none).
	prev *v1alpha1.CurrentBasis
	// present is nil when the present inputs cannot be established, why
	// says why.
	present    *applicabilityInputs
	why        string
	presentAge time.Duration
	ageErr     error
	continuity *basisContinuity
	now        time.Time
}

// deriveBasis is the last-assessment current status (design Decision 4).
func deriveBasis(in basisInput) *v1alpha1.CurrentEvidence {
	now := metav1.NewTime(in.now)
	cur := &v1alpha1.CurrentEvidence{EvaluatedAt: now, Evidence: v1alpha1.EvidenceSummary{Completeness: v1alpha1.EvidenceCompleteness(publication.Incomplete)}}
	basis := &v1alpha1.CurrentBasis{Source: v1alpha1.CurrentBasisLastAssessment}
	cur.Basis = basis

	presentSHA := ""
	if in.present != nil {
		if d, err := in.present.digest(); err == nil {
			presentSHA = d
		} else {
			in.present, in.why = nil, "the binding's present inputs cannot be digested: "+err.Error()
		}
	}
	in.continuity.observe(in.binding, presentSHA, applicabilityVersion, in.now)
	// A time window in which the present inputs cannot be read is a loss
	// of observation continuity. It is recorded in the binding status and
	// kept across basis runs, so restored reads, equal digests and a
	// restart never make a basis run that started before the inputs were
	// read again Usable (owner decision B, 2026-12-17).
	var prevGap *v1alpha1.ContinuityGap
	if in.prev != nil {
		prevGap = in.prev.ContinuityLost
	}
	basis.ContinuityLost = trackGap(laterGap(prevGap, in.continuity.gap(in.binding)), in.present != nil, in.now)
	in.continuity.setGap(in.binding, basis.ContinuityLost)

	sel := observability.SelectRuns(in.binding, in.runs)
	var prevW *v1alpha1.BasisWatermark
	if in.prev != nil && in.prev.Watermark != nil {
		prevW = in.prev.Watermark
	}
	run := sel.Current
	if run != nil && prevW != nil && string(run.UID) != prevW.Run.UID {
		if w, _ := observability.WatermarkOf(run); observability.CompareConclusions(w, *prevW) <= 0 {
			run = nil // the watermark run is gone; an older run never replaces it
		}
	}
	switch {
	case run == nil && prevW == nil:
		basis.State = v1alpha1.BasisNoAssessment
		basis.Reason = "no full-binding assessment run of this binding concluded"
		cur.Limitations = limitationsFor(basis)
		return cur
	case run == nil:
		// Deleted basis (design Decision 2): Unknown, never an older run.
		w := prevW.DeepCopy()
		basis.Watermark, basis.Run, basis.Closed = w, w.Run.DeepCopy(), w.Closed.DeepCopy()
		basis.ChangedAt, basis.EarliestExpiry = in.prev.ChangedAt.DeepCopy(), in.prev.EarliestExpiry.DeepCopy()
		basis.State = v1alpha1.BasisUnknown
		basis.Reason = boundReason(fmt.Sprintf("the basis run %s no longer exists, and an older run never replaces it", w.Run.Name))
		in.continuity.prune(in.binding, *w)
		cur.Limitations = limitationsFor(basis)
		return cur
	}

	w, _ := observability.WatermarkOf(run)
	basis.Watermark, basis.Run = &w, w.Run.DeepCopy()
	basis.Closed = w.Closed.DeepCopy()
	if prevW != nil && prevW.Run.UID == w.Run.UID {
		basis.ChangedAt, basis.EarliestExpiry = in.prev.ChangedAt.DeepCopy(), in.prev.EarliestExpiry.DeepCopy()
	}
	in.continuity.prune(in.binding, w)

	var unusable, unknown string
	sum := run.Status.Summary
	switch {
	case w.Closed == nil:
		unusable = fmt.Sprintf("the newest full-binding run %s failed without a closure%s", run.Name, failureReason(run))
	case sum == nil:
		unusable = fmt.Sprintf("the newest full-binding run %s closed without a summary", run.Name)
	case string(sum.Export) != string(publication.ExportAssessment):
		unusable = fmt.Sprintf("the newest full-binding run %s closed with a %s export, not an assessment", run.Name, sum.Export)
	}

	rec := run.Status.Applicability
	// discontinuous says why this process cannot show that the basis
	// still applies. It ranks below Changed and Expired: those follow from
	// durable records and present inputs alone, so a restart never hides
	// them (design Decision 7).
	var discontinuous string
	switch {
	case unusable != "":
	case rec == nil:
		unknown = fmt.Sprintf("the basis run %s recorded no applicability basis (it started before this controller version, or on the policy-engine path)", run.Name)
	case rec.Version != applicabilityVersion:
		unknown = fmt.Sprintf("the basis run %s recorded applicability version %d, and this controller computes version %d", run.Name, rec.Version, applicabilityVersion)
	default:
		if in.present != nil && presentSHA != rec.SHA256 {
			basis.ChangedAt = earlier(basis.ChangedAt, now)
		}
		entry, continuous := in.continuity.lookup(string(run.UID))
		continuous = continuous && entry.version == rec.Version && entry.sha == rec.SHA256
		if continuous && entry.changedAt != nil {
			basis.ChangedAt = earlier(basis.ChangedAt, metav1.NewTime(*entry.changedAt))
		}
		basis.EarliestExpiry = basisExpiry(basis.EarliestExpiry, rec, sum, in)
		switch {
		case in.present == nil:
			unknown = in.why
		case in.ageErr != nil:
			unknown = "the binding's maxEvidenceAge is not valid: " + in.ageErr.Error()
		default:
			unknown = unprovenFreshness(run, basis.EarliestExpiry)
		}
		switch {
		case !continuous:
			discontinuous = fmt.Sprintf("this controller process did not observe the inputs of the basis run %s continuously since its start, so equal inputs do not prove that it still applies", run.Name)
		case !startedAfterGap(run, basis.ContinuityLost):
			discontinuous = gapReason(run, basis.ContinuityLost)
		}
	}

	switch {
	case unusable != "":
		basis.State, basis.Reason = v1alpha1.BasisUnusable, boundReason(unusable)
	case unknown != "":
		basis.State, basis.Reason = v1alpha1.BasisUnknown, boundReason(unknown)
	case basis.ChangedAt != nil:
		basis.State = v1alpha1.BasisChanged
		basis.Reason = boundReason(fmt.Sprintf("the binding's inputs changed after the basis run %s froze them (observed %s); a newer full-binding run must conclude",
			run.Name, basis.ChangedAt.UTC().Format(time.RFC3339)))
	case basis.EarliestExpiry != nil && !in.now.Before(basis.EarliestExpiry.Time):
		basis.State = v1alpha1.BasisExpired
		basis.Reason = boundReason(fmt.Sprintf("the oldest source evaluation of the basis run %s (%s) is older than the evidence-age limit since %s",
			run.Name, sum.OldestEvaluation.UTC().Format(time.RFC3339), basis.EarliestExpiry.UTC().Format(time.RFC3339)))
		cur.NextExpiry = basis.EarliestExpiry.DeepCopy()
	case discontinuous != "":
		basis.State, basis.Reason = v1alpha1.BasisUnknown, boundReason(discontinuous)
	default:
		basis.State = v1alpha1.BasisUsable
		cur.Evidence, cur.Outcomes, cur.OldestEvaluation = sum.Evidence, sum.Outcomes, sum.OldestEvaluation.DeepCopy()
		cur.NextExpiry = basis.EarliestExpiry.DeepCopy()
	}
	cur.Limitations = limitationsFor(basis)
	if basis.State == v1alpha1.BasisUsable {
		// Usable describes the basis, not the evidence: zero pass and fail
		// counts without attributable evidence are never a clean
		// assessment (owner decision C, 2026-12-17).
		e := cur.Evidence
		switch {
		case e.Attributable == 0 && e.Expected > 0:
			cur.Limitations = append(cur.Limitations, "the basis applies, but no expected observation has attributable evidence with a proven source evaluation time: the zero pass and fail counts are not a clean assessment, and nothing expires")
		case e.Attributable == 0:
			cur.Limitations = append(cur.Limitations, "the basis applies, but its run expected no observation (no targets): this is not a pass")
		}
		if e.Expected > e.Attributable {
			cur.Limitations = append(cur.Limitations, fmt.Sprintf("%d of %d expected observations lack attributable evidence (missing %d, rejected %d, unresolved %d)",
				e.Expected-e.Attributable, e.Expected, e.Missing, e.Rejected, e.Unresolved))
		}
		cur.Limitations = boundLimitations(cur.Limitations)
	}
	return cur
}

// trackGap is the binding's recorded continuity gap g after an
// observation at now that could (readable) or could not read the present
// inputs: an unreadable observation opens a new gap unless one is open,
// and the first readable observation after it records the restoration.
// Times have the API's precision, so a restart reads the same values.
func trackGap(g *v1alpha1.ContinuityGap, readable bool, now time.Time) *v1alpha1.ContinuityGap {
	t := metav1.NewTime(now.UTC().Truncate(time.Second))
	switch {
	case !readable && (g == nil || g.Restored != nil):
		return &v1alpha1.ContinuityGap{Since: t}
	case readable && g != nil && g.Restored == nil:
		out := g.DeepCopy()
		if t.Before(&out.Since) {
			t = out.Since // another process's clock; restored is never before since
		}
		out.Restored = &t
		return out
	}
	return g.DeepCopy()
}

// laterGap is the more restrictive of two recorded gaps: an open one, or
// else the later restoration.
func laterGap(a, b *v1alpha1.ContinuityGap) *v1alpha1.ContinuityGap {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	case a.Restored == nil && b.Restored == nil:
		if b.Since.Before(&a.Since) {
			return b
		}
		return a
	case a.Restored == nil:
		return a
	case b.Restored == nil:
		return b
	case b.Restored.After(a.Restored.Time):
		return b
	}
	return a
}

// startedAfterGap reports whether the closed run's collection started in
// a later second than the gap g was restored, or no gap is recorded. A
// run that started before or during the gap, or in its restoration
// second, never restores usability.
func startedAfterGap(run *v1alpha1.AssessmentRun, g *v1alpha1.ContinuityGap) bool {
	if g == nil {
		return true
	}
	if g.Restored == nil || run.Status.Window == nil {
		return false
	}
	return run.Status.Window.Started.UTC().Truncate(time.Second).After(g.Restored.UTC().Truncate(time.Second))
}

// gapReason says why the gap g keeps the basis run from being Usable.
func gapReason(run *v1alpha1.AssessmentRun, g *v1alpha1.ContinuityGap) string {
	restored := "now"
	if g.Restored != nil {
		restored = g.Restored.UTC().Format(time.RFC3339)
	}
	return fmt.Sprintf("the present inputs could not be read from %s to %s, and the basis run %s did not start after %s",
		g.Since.UTC().Format(time.RFC3339), restored, run.Name, restored)
}

// unprovenFreshness says why the summary of the closed basis run does not
// prove the source evaluation times of the counts it would show as
// current (design Decision 5), or "" when it does.
//
// The provider contracts define the times a summary records: a
// registered evaluator's evaluated time is the source evaluation time of
// attributable evidence (protocol v1), and in-tree evaluators attribute
// only evidence with a proven evaluation time (Trivy's processedAt is
// never one, so Trivy evidence stays unresolved). The host keeps only
// attributable evidence evaluated no later than the run's evaluation
// time, its closure, and records the oldest such time. A summary is
// therefore usable only when its counts and that time agree: every
// outcome counts one attributable observation, an attributable
// observation has an oldest source evaluation time and nothing else has
// one, that time is not after the closure, and the recorded
// maxEvidenceAge gives it an expiry. Anything else is metadata that
// cannot establish freshness, and the basis is Unknown; nothing is
// reconstructed from present state.
func unprovenFreshness(run *v1alpha1.AssessmentRun, expiry *metav1.Time) string {
	sum, w := run.Status.Summary, run.Status.Window
	e, o := sum.Evidence, sum.Outcomes
	switch {
	case o.Pass+o.Fail+o.Error+o.Skip+o.AcceptedRisk+o.NotApplicable+o.Unknown != e.Attributable:
		return fmt.Sprintf("the basis run %s records outcome counts that do not equal its %d attributable observations", run.Name, e.Attributable)
	case e.Attributable > 0 && sum.OldestEvaluation == nil:
		return fmt.Sprintf("the basis run %s records attributable evidence without a source evaluation time", run.Name)
	case e.Attributable == 0 && sum.OldestEvaluation != nil:
		return fmt.Sprintf("the basis run %s records a source evaluation time without attributable evidence", run.Name)
	case sum.OldestEvaluation != nil && (w == nil || w.Closed == nil || sum.OldestEvaluation.After(w.Closed.Time)):
		return fmt.Sprintf("the basis run %s records a source evaluation time after its closure", run.Name)
	case sum.OldestEvaluation != nil && expiry == nil:
		return fmt.Sprintf("the basis run %s recorded maxEvidenceAge %q, which is not valid", run.Name, run.Status.Applicability.MaxEvidenceAge)
	}
	return ""
}

// basisExpiry is the earliest expiry of the basis: the earlier of the
// expiry kept for it and its oldest recorded source evaluation time plus
// the smaller of the run's recorded and the binding's present
// maxEvidenceAge (design Decision 5). It is nil without a source
// evaluation time, and keeps the kept value when an age is not valid.
func basisExpiry(kept *metav1.Time, rec *v1alpha1.RunApplicability, sum *v1alpha1.AssessmentSummary, in basisInput) *metav1.Time {
	if sum == nil || sum.OldestEvaluation == nil {
		return kept
	}
	age, err := time.ParseDuration(string(rec.MaxEvidenceAge))
	if err != nil || age <= 0 {
		return kept
	}
	if in.ageErr == nil && in.presentAge < age {
		age = in.presentAge
	}
	return earlier(kept, metav1.NewTime(sum.OldestEvaluation.Add(age).UTC().Truncate(time.Second)))
}

// earlier is the earlier of t (nil for none) and u.
func earlier(t *metav1.Time, u metav1.Time) *metav1.Time {
	if t != nil && !u.Before(t) {
		return t
	}
	return &u
}

// failureReason is a failed run's reason, for a basis reason.
func failureReason(run *v1alpha1.AssessmentRun) string {
	for _, c := range run.Status.Conditions {
		if c.Status == metav1.ConditionFalse && c.Reason != "" {
			return " (" + c.Reason + ")"
		}
	}
	return ""
}

// limitationsFor are the current limitations of a basis: first that the
// status is based on the last assessment, or why it is not usable.
func limitationsFor(b *v1alpha1.CurrentBasis) []string {
	if b.State == v1alpha1.BasisUsable {
		closed := "never"
		if b.Closed != nil {
			closed = b.Closed.UTC().Format(time.RFC3339)
		}
		return boundLimitations([]string{fmt.Sprintf("based on the last assessment %s, closed %s; not continuously observed", b.Run.Name, closed)})
	}
	// The counts statement precedes the bounded reason, so truncating a
	// long reason never removes it.
	return boundLimitations([]string{fmt.Sprintf("last assessment %s; evidence and outcome counts are unavailable, not zero: %s", b.State, b.Reason)})
}

// boundReason bounds a basis reason to its API length.
func boundReason(s string) string {
	if len(s) > 256 {
		return s[:253] + "..."
	}
	return s
}

// basisContinuity is this process's record of the full-binding
// reporting-only runs it started: the applicability basis each recorded,
// since when, and when this process first observed present inputs that
// differ from it. It is process-local, as BoundaryTracker is. A restarted
// controller or a new leader starts empty, so a run it did not start has
// no observation continuity and its basis is Unknown (design Decision 7).
// The zero value is ready to use.
type basisContinuity struct {
	mu   sync.Mutex
	runs map[string]continuityEntry // by run UID
	// gaps are the continuity gaps this process derived, by binding UID:
	// a status write that fails never loses one.
	gaps map[string]v1alpha1.ContinuityGap
}

type continuityEntry struct {
	binding   string
	version   int32
	sha       string
	since     time.Time
	changedAt *time.Time
}

// maxContinuityEntries bounds the record. Runs of deleted bindings are
// never pruned by their binding, so the oldest entries go first.
const maxContinuityEntries = 4096

// started records that this process recorded rec at the start of the
// full-binding run runUID of binding at time at.
func (c *basisContinuity) started(runUID, binding string, rec *v1alpha1.RunApplicability, at time.Time) {
	if c == nil || rec == nil || runUID == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.runs == nil {
		c.runs = map[string]continuityEntry{}
	}
	c.runs[runUID] = continuityEntry{binding: binding, version: rec.Version, sha: rec.SHA256, since: at}
	for len(c.runs) > maxContinuityEntries {
		oldest := ""
		for uid, e := range c.runs {
			if oldest == "" || e.since.Before(c.runs[oldest].since) {
				oldest = uid
			}
		}
		delete(c.runs, oldest)
	}
}

// observe compares the binding's present digest (version version, "" when
// not available) with every run of the binding this process started, and
// records the first difference.
func (c *basisContinuity) observe(binding, sha string, version int32, now time.Time) {
	if c == nil || sha == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for uid, e := range c.runs {
		if e.binding == binding && e.changedAt == nil && (e.version != version || e.sha != sha) {
			t := now
			e.changedAt = &t
			c.runs[uid] = e
		}
	}
}

// reset forgets every run and gap, as a new process starts.
func (c *basisContinuity) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.runs, c.gaps = nil, nil
}

// gap is the continuity gap this process derived for binding, or nil.
func (c *basisContinuity) gap(binding string) *v1alpha1.ContinuityGap {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	g, ok := c.gaps[binding]
	if !ok {
		return nil
	}
	return g.DeepCopy()
}

// setGap records the continuity gap g (nil for none) derived for binding.
// Beyond maxContinuityEntries the gaps restored first go first; an open
// gap is never dropped. The binding status keeps every gap in any case.
func (c *basisContinuity) setGap(binding string, g *v1alpha1.ContinuityGap) {
	if c == nil || g == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gaps == nil {
		c.gaps = map[string]v1alpha1.ContinuityGap{}
	}
	c.gaps[binding] = *g.DeepCopy()
	for len(c.gaps) > maxContinuityEntries {
		oldest := ""
		for uid, x := range c.gaps {
			if x.Restored != nil && (oldest == "" || x.Restored.Before(c.gaps[oldest].Restored)) {
				oldest = uid
			}
		}
		if oldest == "" {
			return // every gap is open: none is dropped
		}
		delete(c.gaps, oldest)
	}
}

// lookup is the record of the run runUID.
func (c *basisContinuity) lookup(runUID string) (continuityEntry, bool) {
	if c == nil {
		return continuityEntry{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.runs[runUID]
	return e, ok
}

// prune drops the binding's runs that started before the watermark run
// concluded, except the watermark run: they can never become the basis.
func (c *basisContinuity) prune(binding string, w v1alpha1.BasisWatermark) {
	if c == nil {
		return
	}
	var concluded time.Time
	switch {
	case w.Closed != nil:
		concluded = w.Closed.Time
	case w.Created != nil:
		concluded = w.Created.Time
	default:
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for uid, e := range c.runs {
		if e.binding == binding && uid != w.Run.UID && e.since.Before(concluded) {
			delete(c.runs, uid)
		}
	}
}
