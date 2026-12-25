package controller

// Combined narrow-scan evidence: the writer (add-narrow-scan-combined-
// evidence tasks 3.1 and 3.2, design Decisions 1 to 6, owner decision
// 2026-12-08).
//
// A run whose retrieved scan is narrower than its frozen inventory E (a
// narrower scan selector or fewer checks) partitions E before it collects
// anything more (external.Partitions): the scan's partition S, the
// expectations its frozen input authorized, and the existing evidence's
// partition C = E \ S. Each expectation has exactly one source and E
// stays the denominator:
//
//   - the scan's retrieved result is attributed against E within S only;
//   - within the scan's collection window (the one window after the scan
//     phase, never extended) Collect is sent for C only, through its own
//     durable transfer (combinedTransfer), and its result is attributed
//     against E within C only;
//   - an item of the other source's expectations is withheld
//     (OutsideScanScope in the scan's result, InsideScanScope in the
//     existing evidence) and an item naming expectations of both
//     partitions is withheld whole in either (CrossesSourcePartition):
//     protocol revision 2 defines no split of an item. Nothing falls back
//     from one source to the other: a scanned expectation without
//     accepted, fresh scan evidence stays incomplete;
//   - each captured source is projected to its partition and evaluated
//     separately by the frozen evaluator at the closure, with exactly its
//     record input (external.CombinedRecord.SourceInput), and the two
//     assessments are combined, each expectation from its own source;
//   - the package retains the scan's capture as capture.json and the
//     existing evidence's as existing-capture.json, both version 3
//     envelopes, binds them in provider record version 2, names each
//     OSCAL subject's source, and records the scan Completed with the
//     reason ResultAssessedWithExistingEvidence;
//   - when Collect stops or the window ends first, the scan's
//     expectations are still assessed, C is missing with the stop's
//     reason, and the package names ScanScopeNarrower.
//
// Both results are acknowledged only once the combined package is
// durably published, and only when the package retains a result's bytes.
//
// Everything a combined run stages has a name of its own (combinedDir),
// which no earlier build reads: a build without the writer setting (the
// reading release, 0.6.0, or this build with --combined-scan-evidence
// off) closes the run from the retained scan result with the interim
// ScanScopeNarrower behavior, and the unacknowledged Collect result
// expires at the provider. The first closure staged wins: a run closed
// either way is finished that way.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/projection"
	"github.com/backend-bunny/Konstapel/internal/publication"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
)

const (
	// combinedDir holds what a combined run stages, under names no
	// earlier build reads.
	combinedDir = "combined"
	// combinedClosed is the staged combined closure.
	combinedClosed = combinedDir + "/closed.json"
	// combinedTransfer is the existing evidence's own result transfer.
	combinedTransfer = combinedDir + "/transfer"
	// combinedEvaluated are the staged evaluator answers of both sources.
	combinedEvaluated = combinedDir + "/evaluated.json"
)

// combinedCaptures are the staged capture documents of the sources, in
// the record's order: the scan's result, then the existing evidence's.
var combinedCaptures = map[external.SourceKind]string{
	external.SourceScan:     combinedDir + "/scan-capture.json",
	external.SourceExisting: combinedDir + "/existing-capture.json",
}

// combinedClosure is a closed combined collection.
type combinedClosure struct {
	Closed   time.Time `json:"closed"`
	Expected int       `json:"expected"`
	// Limitations are the host's: the inventory's, then, when the
	// existing evidence was not captured, ScanScopeNarrower and the
	// stop's limitation.
	Limitations []string `json:"limitations,omitempty"`
	// Scan is the scan disposition the package records: Completed, with
	// ResultAssessedWithExistingEvidence, or ScanScopeNarrower when the
	// existing evidence was not captured.
	Scan *publication.ScanDisposition `json:"scan"`
	// ScanLimitation is ScanScopeNarrower when the existing evidence was
	// not captured; the package records it as a stale scope.
	ScanLimitation *scanLimitation `json:"scanLimitation,omitempty"`
	// Sources are the scan, then the existing evidence.
	Sources []combinedSource `json:"sources"`
}

// combinedSource is one source of a combined closure.
type combinedSource struct {
	Source external.SourceKind `json:"source"`
	// Partition is the source's partition of the run's inventory.
	Partition external.Inventory `json:"partition"`
	// Stop is why the existing evidence was not captured; the scan source
	// is always captured.
	Stop *external.Stop `json:"stop,omitempty"`
	// Attribution is the result's attribution against the run's
	// inventory within Partition (external.AttributeSource).
	external.Attribution
	// Limitations are the provider's, for this result.
	Limitations []string `json:"limitations,omitempty"`
	// CaptureSHA256 is the digest of the staged capture document.
	CaptureSHA256 string          `json:"captureSha256,omitempty"`
	Result        *externalResult `json:"result,omitempty"`
}

// missing is the number of the source's expectations without accepted
// evidence: every one when it was not captured.
func (s *combinedSource) missing() int {
	if s.Stop != nil {
		return s.Partition.Expectations()
	}
	in := map[external.Expectation]bool{}
	for _, sub := range s.Partition.Subjects {
		for _, c := range sub.Checks {
			in[external.Expectation{Subject: sub.UID, Check: c}] = true
		}
	}
	n := 0
	for _, m := range s.Missing {
		if in[m.Expectation] {
			n++
		}
	}
	return n
}

// combinedStage are the staged evaluations of a combined closure's
// sources, in its order: nil for a source not evaluated yet, or not
// captured.
type combinedStage struct {
	Sources []*externalStage `json:"sources"`
}

// sourceName names a source in status messages.
func sourceName(k external.SourceKind) string {
	if k == external.SourceScan {
		return "scan result"
	}
	return "existing evidence"
}

// combinedPartitions are the partitions of a combined run: the scan's
// (part, its partition of the inventory, restricted to the expectations
// the inventory has) and the existing evidence's. ok is false when the
// run is not combined: the scan covers every expectation (a single-source
// package as before) or none.
func combinedPartitions(p *externalPlan, part external.Inventory) (scan, existing external.Inventory, ok bool) {
	scan, existing = external.Partitions(p.Inventory, part)
	return scan, existing, scan.Expectations() > 0 && existing.Expectations() > 0
}

// uncollectedScan is the ScanScopeNarrower limitation of a combined run
// whose existing evidence was not captured: the scan's expectations are
// assessed, the others have no evidence in this run.
func uncollectedScan(p *externalPlan, existing external.Inventory, stop *external.Stop) *scanLimitation {
	return &scanLimitation{Reason: v1alpha1.ReasonScanScopeNarrower, Message: fmt.Sprintf(
		"%d of %d expected observations are outside the scan's authorized scope (its namespace selector or checks are narrower than the binding's targets and checks); the existing evidence collected for them within the scan's collection window was not captured (%s), so they have no evidence in this run and the run is incomplete",
		existing.Expectations(), p.expected(), stop.Reason)}
}

func digestHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func resultOf(ref *providerv1.ResultReference) *externalResult {
	return &externalResult{ID: ref.GetResultId(), SizeBytes: ref.GetSizeBytes(), SHA256: ref.GetSha256(), ExpiresAt: ref.GetExpiresAt().AsTime().UTC()}
}

// collectCombined closes a combined run (see the file comment): scan is
// the retrieved scan's collection, scanPart and existingPart the
// partitions, deadline the collection window's end.
func (r *AssessmentRunReconciler) collectCombined(ctx context.Context, run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding, x *ExternalCollection, p *externalPlan,
	scan *external.Collection, scanPart, existingPart external.Inventory, deadline time.Time) (ctrl.Result, error) {
	dir := r.staging(run)
	if err := os.MkdirAll(filepath.Join(dir, combinedDir), 0o700); err != nil {
		return ctrl.Result{}, err
	}
	attr, err := external.SourceAttribution(p.Inventory, scanPart, external.SourceScan, scan.Payload)
	if err != nil {
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, v1alpha1.ReasonCaptureLost, "the retrieved scan result no longer parses: "+truncate(err.Error()))
	}
	if err := writeFileAtomic(filepath.Join(dir, combinedCaptures[external.SourceScan]), scan.Capture); err != nil {
		return ctrl.Result{}, err
	}
	cc := combinedClosure{Expected: p.expected(), Limitations: slices.Clone(p.Limitations), Scan: scanDisposition(run)}
	cc.Sources = []combinedSource{{Source: external.SourceScan, Partition: scanPart, Attribution: attr, Limitations: slices.Clone(scan.Limitations),
		CaptureSHA256: digestHex(scan.Capture), Result: resultOf(scan.Result)}}
	existing := combinedSource{Source: external.SourceExisting, Partition: existingPart}
	var c *external.Collection
	if !r.now().Before(deadline) {
		// The window ended (a reconciliation delay, a restart) before the
		// existing evidence was collected: it is never extended.
		c = &external.Collection{Stop: &external.Stop{Reason: external.StopDeadline,
			Message: "the collection window ended at " + deadline.UTC().Format(time.RFC3339) + " before the existing evidence for the expectations outside the scan was collected; it is never extended"}}
	} else if c, err = external.Collect(ctx, x.dialer(), p.Frozen, existingPart, r.Assess.collectionLimits(b), deadline,
		external.TransferDir(filepath.Join(dir, combinedTransfer))); err != nil {
		// The host context ended: only the transfer is recorded, and a
		// successor with this staging resumes the same result.
		return ctrl.Result{}, err
	}
	if c.Stop != nil {
		existing.Stop = c.Stop
		cc.ScanLimitation = uncollectedScan(p, existingPart, c.Stop)
		cc.Scan.Reason = v1alpha1.ReasonScanScopeNarrower
		cc.Limitations = append(cc.Limitations, cc.ScanLimitation.String(), c.Stop.Limitation(p.Contract))
	} else {
		if existing.Attribution, err = external.SourceAttribution(p.Inventory, existingPart, external.SourceExisting, c.Payload); err != nil {
			return ctrl.Result{}, err
		}
		existing.Limitations, existing.CaptureSHA256, existing.Result = c.Limitations, digestHex(c.Capture), resultOf(c.Result)
		if err := writeFileAtomic(filepath.Join(dir, combinedCaptures[external.SourceExisting]), c.Capture); err != nil {
			return ctrl.Result{}, err
		}
		cc.Scan.Reason = publication.ScanReasonResultAssessedWithExistingEvidence
	}
	cc.Sources = append(cc.Sources, existing)
	// The closure is the evaluation time of both sources, rounded up to
	// the second as for a single-source run.
	cc.Closed = r.now()
	if r.Now == nil && cc.Closed.Before(time.Now()) {
		cc.Closed = cc.Closed.Add(time.Second)
	}
	if err := assessment.Write(filepath.Join(dir, combinedClosed), cc); err != nil {
		return ctrl.Result{}, err
	}
	return r.finishCombined(ctx, run, b, p, &cc)
}

// combinedSummary is the evidence summary of a combined closure: the run's
// inventory is the denominator, each source counts its own partition.
func combinedSummary(cc *combinedClosure) v1alpha1.AssessmentSummary {
	ev := v1alpha1.EvidenceSummary{Expected: int32(cc.Expected)}
	limited := len(cc.Limitations) > 0
	for i := range cc.Sources {
		s := &cc.Sources[i]
		ev.Missing += int32(s.missing())
		ev.Rejected += int32(s.Withheld)
		limited = limited || len(s.Limitations) > 0 || s.Stop != nil
	}
	ev.Attributable = ev.Expected - ev.Missing
	ev.Completeness = v1alpha1.EvidenceCompleteness(publication.Incomplete)
	if ev.Missing == 0 && !limited {
		ev.Completeness = v1alpha1.EvidenceCompleteness(publication.Complete)
	}
	return v1alpha1.AssessmentSummary{Evidence: ev, Outcomes: v1alpha1.OutcomeCounts{Unknown: int32(cc.Expected)}, Export: v1alpha1.ExportState(publication.ExportDiagnostic)}
}

// combinedMessage is a combined closure's bounded evidence message: the
// counts of each source, then their diagnostics and the limitations.
// Diagnostics locate items and never repeat provider-supplied identifiers
// or details.
func combinedMessage(p *externalPlan, cc *combinedClosure) string {
	var b strings.Builder
	missing := 0
	for i := range cc.Sources {
		missing += cc.Sources[i].missing()
	}
	fmt.Fprintf(&b, "%d of %d expected observations attributable from registration %s, each from one source:", cc.Expected-missing, cc.Expected, p.Frozen.Registration)
	for i := range cc.Sources {
		s := &cc.Sources[i]
		n := s.Partition.Expectations()
		if i > 0 {
			b.WriteString(";")
		}
		if s.Stop != nil {
			fmt.Fprintf(&b, " %s 0 of %d (not captured: %s)", sourceName(s.Source), n, s.Stop.Reason)
			continue
		}
		fmt.Fprintf(&b, " %s %d of %d, %d items withheld, capture sha256:%s", sourceName(s.Source), n-s.missing(), n, s.Withheld, s.CaptureSHA256)
	}
	for i := range cc.Sources {
		s := &cc.Sources[i]
		for _, d := range s.Diagnostics {
			fmt.Fprintf(&b, "; %s %s %s: %s", sourceName(s.Source), d.Reason, d.Item, d.Message)
		}
		if s.DiagnosticsOmitted > 0 {
			fmt.Fprintf(&b, "; %d more %s diagnostics", s.DiagnosticsOmitted, sourceName(s.Source))
		}
	}
	for _, l := range cc.Limitations {
		fmt.Fprintf(&b, "; limitation: %s", l)
	}
	for i := range cc.Sources {
		for _, l := range cc.Sources[i].Limitations {
			fmt.Fprintf(&b, "; %s limitation: %s", sourceName(cc.Sources[i].Source), l)
		}
	}
	return truncateMsg(b.String())
}

// finishCombined records a combined closure in the run's status and
// evaluates, packages and publishes it.
func (r *AssessmentRunReconciler) finishCombined(ctx context.Context, run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding, p *externalPlan, cc *combinedClosure) (ctrl.Result, error) {
	sum := combinedSummary(cc)
	closed := metav1.NewTime(cc.Closed)
	if run.Status.Window != nil {
		run.Status.Window.Closed = &closed
	}
	run.Status.Summary = &sum
	evidence := metav1.ConditionFalse
	if sum.Evidence.Completeness == v1alpha1.EvidenceCompleteness(publication.Complete) {
		evidence = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionEvidenceComplete, Status: evidence,
		Reason: string(sum.Evidence.Completeness), Message: combinedMessage(p, cc)})
	log.FromContext(ctx).Info("combined collection closed", "run", run.Name, "registration", p.Frozen.Registration, "expected", cc.Expected,
		"missing", sum.Evidence.Missing, "withheld", sum.Evidence.Rejected, "existingCaptured", cc.Sources[1].Stop == nil)
	return r.evaluateCombined(ctx, run, b, p, cc)
}

// combinedExpires says when the provider releases the closure's results
// unacknowledged.
func combinedExpires(cc *combinedClosure) string {
	var parts []string
	for _, s := range cc.Sources {
		if s.Result != nil {
			parts = append(parts, fmt.Sprintf("the %s at %s", sourceName(s.Source), s.Result.ExpiresAt.Format(time.RFC3339)))
		}
	}
	return "; the provider releases each result when it expires (" + strings.Join(parts, ", ") + ")"
}

// evaluateCombined evaluates each captured source of a combined closure
// with the frozen evaluator at the closure, combines the assessments into
// provider record version 2 and publishes the package (see the file
// comment). Nothing is published or acknowledged when either evaluation
// is unavailable.
func (r *AssessmentRunReconciler) evaluateCombined(ctx context.Context, run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding, p *externalPlan, cc *combinedClosure) (ctrl.Result, error) {
	dir := r.staging(run)
	expires := combinedExpires(cc)
	started := run.Status.Window.Started.Time
	scope := r.externalScope(run, b, p, runNamespaceUID(run), started)
	namespace := scope.Kind == publication.ScopeNamespace
	content := []external.ContentRef{{Bundle: p.Bundle.Name, ManifestDigest: p.Bundle.Digest}}
	rec := external.CombinedRecord{Version: external.RecordVersionCombined, Registration: p.Frozen.Identity(), Inventory: p.Inventory, EvaluatedAt: cc.Closed,
		Content: content, Checks: p.Checks, Limitations: cc.Limitations}
	payloads, captures := make([][]byte, len(cc.Sources)), make([][]byte, len(cc.Sources))
	for i, cs := range cc.Sources {
		s := external.Source{Source: cs.Source, Inventory: cs.Partition}
		if cs.Source == external.SourceScan && !namespace && run.Status.Scan != nil && run.Status.Scan.Operation != nil {
			// A namespace package never names the provider's operation.
			s.OperationID = run.Status.Scan.Operation.ID
		}
		if cs.Stop != nil {
			s.Uncaptured = &external.Uncaptured{Reason: string(cs.Stop.Reason)}
			s.Evaluation = external.Evaluated{Observations: []external.EvaluatorObservation{}}
			rec.Sources = append(rec.Sources, s)
			continue
		}
		envelope, err := os.ReadFile(filepath.Join(dir, combinedCaptures[cs.Source]))
		var doc collector.CaptureDocument
		if err == nil {
			doc, err = collector.ReadCapture(envelope, p.Frozen.CaptureReaders())
		}
		if err == nil && digestHex(envelope) != cs.CaptureSHA256 {
			err = errors.New("it is not the capture the closure recorded")
		}
		if err != nil {
			return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, v1alpha1.ReasonCaptureLost,
				fmt.Sprintf("the staged capture of the %s was lost before evaluation: %s%s", sourceName(cs.Source), truncate(err.Error()), expires))
		}
		// Each source's payload is projected to its partition: what it may
		// not contribute is never packaged or evaluated.
		payload, err := external.ProjectWithin(p.Inventory, cs.Partition, doc.Payload)
		if err != nil {
			return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, "ExportFailed",
				fmt.Sprintf("the %s cannot be projected to its partition: %s%s", sourceName(cs.Source), err.Error(), expires))
		}
		capture := envelope
		if !bytes.Equal(payload, doc.Payload) {
			if capture, err = collector.EncodeEnvelope(doc.Header, payload); err != nil {
				return ctrl.Result{}, err
			}
		}
		if namespace {
			items, err := external.Disclosures(p.Inventory, payload)
			if err == nil {
				err = projection.Check(projection.Scope{Name: scope.Request.Namespace, UID: scope.Request.NamespaceUID}, items)
			}
			if err != nil {
				return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, "ExportFailed",
					fmt.Sprintf("the namespace capture of the %s discloses data outside its namespace: %s%s", sourceName(cs.Source), err.Error(), expires))
			}
		} else {
			// A namespace package never counts or locates withheld items.
			s.Withheld, s.Diagnostics = cs.Withheld, cs.Diagnostics
		}
		s.CaptureFile = collector.CaptureFile
		if cs.Source == external.SourceExisting {
			s.CaptureFile = collector.ExistingCaptureFile
		}
		s.ResultSizeBytes, s.ResultSHA256, s.Projected, s.Limitations = cs.Result.SizeBytes, cs.Result.SHA256, !bytes.Equal(payload, doc.Payload), cs.Limitations
		rec.Sources = append(rec.Sources, s)
		payloads[i], captures[i] = payload, capture
	}

	st, err := r.combinedEvaluations(ctx, run, p, &rec, payloads, expires)
	if err != nil || st == nil {
		return ctrl.Result{}, err
	}
	evs := make([]*external.Evaluated, len(rec.Sources))
	stale := 0
	for i := range rec.Sources {
		if s := st.Sources[i]; s != nil {
			rec.Sources[i].Evaluation = s.Evaluated
			stale += int(s.Evaluated.StaleScopes)
		}
		evs[i] = &rec.Sources[i].Evaluation
	}
	view, err := p.view(run, r.Assess.Cluster, started, cc.Closed, stale, cc.ScanLimitation)
	if err != nil {
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, "ExportFailed", "the frozen scope view is invalid: "+err.Error()+expires)
	}
	rec.View = view
	parts, combined, ev, err := rec.Derive(payloads, evs)
	if err != nil {
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, ReasonEvaluationUnavailable,
			fmt.Sprintf("the evaluation of the %s captures is not usable: %s; nothing is published or acknowledged%s", p.Contract, truncateMsg(err.Error()), expires))
	}
	for i := range rec.Sources {
		rec.Sources[i].Assessed = parts[i]
	}
	rec.Assessed = combined
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return ctrl.Result{}, err
	}
	// Each subject of the OSCAL results names its one source.
	keys := map[external.Expectation]string{}
	for _, e := range view.Expected {
		keys[external.Expectation{Subject: e.Workload.UID, Check: e.Contribution.LogicalPolicy}] = e.Key()
	}
	sources := map[string]collector.EvidenceSource{}
	for _, res := range combined.Results {
		src := rec.Sources[0]
		if res.Source == external.SourceExisting {
			src = rec.Sources[1]
		}
		sources[keys[res.Expectation]] = collector.EvidenceSource{Source: string(src.Source), OperationID: src.OperationID, ResultSHA256: src.ResultSHA256}
	}
	rp := recordPackage{Closed: cc.Closed, Scope: scope, View: view, Evaluation: ev, Scan: cc.Scan, Expires: expires, Sources: sources,
		Registered: &collector.RegisteredCapture{Capture: captures[0], Existing: captures[1], Record: append(raw, '\n')}}
	return r.packageRecord(ctx, run, b, rp, func(d publication.Descriptor) string {
		return combinedPackageMessage(p, cc, &rec, d)
	})
}

// combinedEvaluations evaluates each captured source not evaluated yet
// with the frozen evaluator, exactly with the record's input for it
// (CombinedRecord.SourceInput), and stages each answer before it is used,
// so a restart never evaluates a source again. It returns nil, after
// failing the run, when an evaluation is unavailable.
func (r *AssessmentRunReconciler) combinedEvaluations(ctx context.Context, run *v1alpha1.AssessmentRun, p *externalPlan, rec *external.CombinedRecord,
	payloads [][]byte, expires string) (*combinedStage, error) {
	path := filepath.Join(r.staging(run), combinedEvaluated)
	st := &combinedStage{}
	switch err := assessment.Read(path, st); {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	}
	if len(st.Sources) == 0 {
		st.Sources = make([]*externalStage, len(rec.Sources))
	}
	if len(st.Sources) != len(rec.Sources) {
		return nil, fmt.Errorf("the staged evaluations name %d sources, not %d", len(st.Sources), len(rec.Sources))
	}
	for i, s := range rec.Sources {
		if s.Uncaptured != nil || st.Sources[i] != nil {
			continue
		}
		x := r.Assess.External
		if x == nil {
			return nil, r.fail(ctx, run, v1alpha1.ConditionPublished, ReasonEvaluationUnavailable,
				"registered external providers are no longer enabled on this controller; the captures are not evaluated or published"+expires)
		}
		d := x.dialer()
		// Frozen work continues only on its registration (design section
		// 6): removed or replaced after capture, nothing is sent.
		if cerr, err := frozenContinues(ctx, d, p.Frozen); err != nil {
			return nil, err
		} else if cerr != nil {
			return nil, r.fail(ctx, run, v1alpha1.ConditionPublished, ReasonEvaluationUnavailable,
				fmt.Sprintf("the %s of %s could not be evaluated (%s): %s; nothing is published or acknowledged%s", sourceName(s.Source), p.Contract, external.StopRegistration, cerr.Error(), expires))
		}
		timeout := r.Assess.CollectionLimits.Timeout
		if timeout <= 0 {
			timeout = externalEvaluateTimeout
		}
		ev, stop, err := external.EvaluateCapture(ctx, d, p.Frozen, rec.SourceInput(s, payloads[i]), timeout)
		switch {
		case err != nil:
			return nil, err
		case stop != nil:
			log.FromContext(ctx).Info("registered provider evaluation unavailable", "run", run.Name, "registration", p.Frozen.Registration, "source", s.Source, "reason", stop.Reason)
			return nil, r.fail(ctx, run, v1alpha1.ConditionPublished, ReasonEvaluationUnavailable,
				fmt.Sprintf("the %s of %s could not be evaluated (%s): %s; nothing is published or acknowledged%s", sourceName(s.Source), p.Contract, stop.Reason, stop.Message, expires))
		}
		st.Sources[i] = &externalStage{Evaluated: *ev, Projected: s.Projected}
		if err := assessment.Write(path, st); err != nil {
			return nil, err
		}
	}
	return st, nil
}

// combinedPackageMessage is a combined run's EvidenceComplete message once
// its package is exported: the counts after evaluation, of each source,
// then the closure's.
func combinedPackageMessage(p *externalPlan, cc *combinedClosure, rec *external.CombinedRecord, d publication.Descriptor) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d of %d expected observations attributable after evaluation (", d.Evidence.Attributable, d.Evidence.Expected)
	for i, s := range rec.Sources {
		n := 0
		for _, x := range s.Assessed.Results {
			if x.State == collector.Attributable {
				n++
			}
		}
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %d of %d, %d evaluator stale scopes", sourceName(s.Source), n, len(s.Assessed.Results), s.Assessed.StaleScopes)
	}
	fmt.Fprintf(&b, "); %d stale scopes; ", d.Evidence.StaleScopes)
	b.WriteString(combinedMessage(p, cc))
	b.WriteString(resultReasons(p.Inventory, rec.Assessed.Plain()))
	for _, s := range rec.Sources {
		for _, x := range s.Assessed.Diagnostics {
			fmt.Fprintf(&b, "; %s %s %s: %s", sourceName(s.Source), x.Reason, x.Item, x.Message)
		}
		if s.Assessed.DiagnosticsOmitted > 0 {
			fmt.Fprintf(&b, "; %d more %s evaluation diagnostics", s.Assessed.DiagnosticsOmitted, sourceName(s.Source))
		}
	}
	return b.String()
}

// acknowledgeCombined acknowledges the results of a published combined
// package: the package that retains their captures is durably
// published. A result whose capture is the host's projection, not its
// bytes, is left to expire, as is one whose acknowledgement fails. The
// note never names a provider's result identifier.
func (r *AssessmentRunReconciler) acknowledgeCombined(ctx context.Context, run *v1alpha1.AssessmentRun) string {
	dir := r.staging(run)
	var p externalPlan
	var cc combinedClosure
	var st combinedStage
	if assessment.Read(filepath.Join(dir, externalStaged), &p) != nil || assessment.Read(filepath.Join(dir, combinedClosed), &cc) != nil ||
		assessment.Read(filepath.Join(dir, combinedEvaluated), &st) != nil || len(st.Sources) != len(cc.Sources) {
		return ""
	}
	x := r.Assess.External
	var notes []string
	for i, s := range cc.Sources {
		if s.Result == nil {
			continue
		}
		name := "the " + sourceName(s.Source) + "'s provider result"
		expires := "; it expires at " + s.Result.ExpiresAt.Format(time.RFC3339)
		if st.Sources[i] != nil && st.Sources[i].Projected {
			notes = append(notes, name+" is not acknowledged: the package retains the host's projection of it, not its bytes"+expires)
			continue
		}
		envelope, err := os.ReadFile(filepath.Join(dir, combinedCaptures[s.Source]))
		var doc collector.CaptureDocument
		if err == nil {
			doc, err = collector.ReadCapture(envelope, p.Frozen.CaptureReaders())
		}
		if x == nil || err != nil || st.Sources[i] == nil {
			notes = append(notes, name+" could not be acknowledged"+expires)
			continue
		}
		d := x.dialer()
		if cerr, err := frozenContinues(ctx, d, p.Frozen); err != nil || cerr != nil {
			if err == nil {
				err = cerr
			}
			log.FromContext(ctx).Info("registered provider result not acknowledged", "run", run.Name, "registration", p.Frozen.Registration, "source", s.Source, "reason", err.Error())
			notes = append(notes, name+" is not acknowledged: "+truncateMsg(err.Error())+expires)
			continue
		}
		ref := &providerv1.ResultReference{ResultId: s.Result.ID, SizeBytes: s.Result.SizeBytes, Sha256: s.Result.SHA256, ExpiresAt: timestamppb.New(s.Result.ExpiresAt)}
		if err := external.Acknowledge(ctx, d, p.Frozen, ref, doc.Payload, externalAckTimeout); err != nil {
			log.FromContext(ctx).Error(err, "acknowledging a published combined capture failed", "run", run.Name, "registration", p.Frozen.Registration, "source", s.Source)
			notes = append(notes, "acknowledging "+name+" failed"+expires)
			continue
		}
		log.FromContext(ctx).Info("registered provider result acknowledged", "run", run.Name, "registration", p.Frozen.Registration, "source", s.Source)
		notes = append(notes, name+" is acknowledged")
	}
	if len(notes) == 0 {
		return ""
	}
	return "; " + strings.Join(notes, "; ")
}
