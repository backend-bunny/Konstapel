package controller

import (
	"bytes"
	"context"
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
	"github.com/backend-bunny/Konstapel/internal/targeting"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
)

// Evaluation, export, publication and acknowledgement of registered
// provider captures (add-external-assessment-providers 3.3, design
// Decisions 5, 11 and 13).
//
// A closed collection with a capture is evaluated, packaged and published
// like a built-in run:
//
//  1. The packaged payload is the captured result when attribution
//     withheld nothing, otherwise the host's projection of it to the
//     accepted items (external.Project): withheld data is never packaged
//     or evaluated. A namespace run's payload must also pass the shared
//     namespace check (projection.Check).
//  2. The frozen registration's evaluator endpoint, and only it, evaluates
//     that payload at the closure, with the frozen scope, the run's frozen
//     content reference and its verified check definitions. An evaluator
//     that is not allowed, unavailable or incompatible ends the run
//     Failed (EvaluationUnavailable): nothing is published or
//     acknowledged. The answer is staged before it is used, so a restart
//     never evaluates again.
//  3. The observations are assessed against the frozen inventory and the
//     payload's attribution (external.Assess): they never widen it. The
//     host's frozen scope view (the inventory as a capture's subjects,
//     checks, workloads and expected observations, and its stale scopes)
//     makes them the stored evaluation.
//  4. collector.Export packages the registered capture, the provider
//     record and the evaluation with the run's frozen content selection
//     (applied content is never read as reporting-only content), through
//     the shared C2P bridge, and the run is published as built-in runs are.
//  5. Once the package is durably published the provider's result is
//     acknowledged (external.Acknowledge), unless the package retains a
//     projection: then the result's bytes were not captured and it is left
//     to expire.

const (
	// externalEvaluated is the staged evaluator answer.
	externalEvaluated = "external-evaluated.json"
	// externalAckTimeout bounds an acknowledgement.
	externalAckTimeout = 30 * time.Second
	// externalEvaluateTimeout bounds an evaluation when the controller's
	// collection limits set no timeout of their own.
	externalEvaluateTimeout = 2 * time.Minute
	// reasonResourceNotListed is the stale scope of a host limitation.
	reasonResourceNotListed = "ResourceNotListed"
)

// externalStage is what evaluation stages: the evaluator's answer and
// whether the package retains a projection.
type externalStage struct {
	Evaluated external.Evaluated `json:"evaluated"`
	Projected bool               `json:"projected"`
}

// externalScope is a registered run's frozen package scope. nsUID is the
// namespace of a requested run (see recordScope).
func (r *AssessmentRunReconciler) externalScope(run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding, p *externalPlan, nsUID string, started time.Time) publication.Scope {
	return r.recordScope(run, b, p.Inventory, nsUID, started)
}

// recordScope is the frozen package scope of a reporting-only run whose
// frozen inventory is inv, registered or in-tree (externalScope). nsUID is
// the namespace of a requested run: the resolved namespace at start, and
// runNamespaceUID (the frozen scope) after it.
func (r *AssessmentRunReconciler) recordScope(run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding, inv external.Inventory, nsUID string, started time.Time) publication.Scope {
	nsUIDs := make([]string, 0, len(inv.Scope.Namespaces))
	for _, n := range inv.Scope.Namespaces {
		nsUIDs = append(nsUIDs, n.UID)
	}
	slices.Sort(nsUIDs)
	s := publication.Scope{Kind: publication.ScopeBinding, ClusterID: r.Assess.Cluster, BindingUID: string(b.UID), NamespaceUIDs: nsUIDs,
		Revision: "frozen-" + started.UTC().Format(time.RFC3339)}
	if q := run.Spec.Request; run.Spec.Scope == v1alpha1.RunScopeNamespace && q != nil {
		s.Kind = publication.ScopeNamespace
		s.Request = &publication.RequestRef{Namespace: q.Namespace, Name: q.Name, UID: q.UID, NamespaceUID: nsUID}
	}
	return s
}

// view is the host's frozen scope view of a registered run closed at
// closed: the plan's subjects, one check per contribution (digesting its
// verified definition), the inventory's workloads and the expected
// observations they derive, and as stale scopes the resolution errors, the
// host's limitations and the evaluator's stale scopes. A namespace view
// is a projection with redacted stale messages.
func (p *externalPlan) view(run *v1alpha1.AssessmentRun, cluster string, started, closed time.Time, evaluatorStale int, scan *scanLimitation) (collector.CaptureV2, error) {
	defs := map[string][]byte{}
	for _, d := range p.Checks {
		defs[d.Name] = d.Definition
	}
	return scopeView(run, cluster, frozenScope{Bundle: p.Bundle, Inventory: p.Inventory, Limitations: p.Limitations, Binding: p.Binding,
		Subjects: p.Subjects, Stale: p.Stale, Definitions: defs}, started, closed, evaluatorStale, scan)
}

// frozenScope is what the frozen scope view of a reporting-only run,
// registered or in-tree, is built from (scopeView).
type frozenScope struct {
	Bundle      v1alpha1.BundleReference
	Inventory   external.Inventory
	Limitations []string
	Binding     targeting.ObjectRevision
	Subjects    []targeting.EvidenceSubject
	Stale       []targeting.StaleScope
	// Definitions are the verified check definitions by check name.
	Definitions map[string][]byte
}

// scopeView is the host's frozen scope view of a reporting-only run
// (externalPlan.view): the same view for registered and in-tree runs.
func scopeView(run *v1alpha1.AssessmentRun, cluster string, p frozenScope, started, closed time.Time, evaluatorStale int, scan *scanLimitation) (collector.CaptureV2, error) {
	c := collector.CaptureV2{Version: collector.CaptureV2Version, Cluster: cluster, Window: collector.CaptureWindow{Started: started, Closed: closed},
		MappingSHA256: p.Bundle.Digest, Subjects: slices.Clone(p.Subjects), Stale: slices.Clone(p.Stale), Checks: []collector.Check{},
		Workloads: []collector.Workload{}, Reports: []assessment.Object{}}
	if c.Stale == nil {
		c.Stale = []targeting.StaleScope{}
	}
	defs := p.Definitions
	for _, s := range p.Subjects {
		if !slices.ContainsFunc(c.Checks, func(k collector.Check) bool { return k.EnginePolicy == s.EnginePolicy }) {
			c.Checks = append(c.Checks, collector.Check{EnginePolicy: s.EnginePolicy, Name: s.LogicalPolicy, SHA256: assessment.Digest(string(defs[s.LogicalPolicy]))})
		}
	}
	names := map[string]string{}
	for _, n := range p.Inventory.Scope.Namespaces {
		names[n.UID] = n.Name
	}
	for _, s := range p.Inventory.Subjects {
		c.Workloads = append(c.Workloads, collector.Workload{Resource: s.Resource, Namespace: names[s.NamespaceUID], NamespaceUID: s.NamespaceUID,
			Name: s.Name, UID: s.UID, StateSHA256: s.Revision})
	}
	for _, l := range p.Limitations {
		c.Stale = append(c.Stale, targeting.StaleScope{Binding: p.Binding, Reason: reasonResourceNotListed, Message: l})
	}
	if scan != nil {
		// What the scan leaves incomplete, under its stable reason code.
		c.Stale = append(c.Stale, targeting.StaleScope{Binding: p.Binding, Reason: targeting.Reason(scan.Reason), Message: scan.Message})
	}
	for range evaluatorStale {
		c.Stale = append(c.Stale, targeting.StaleScope{Binding: p.Binding, Reason: external.ReasonEvaluatorStaleScope,
			Message: "the evaluator reported a scope whose expected checks are unknown"})
	}
	if run.Spec.Scope == v1alpha1.RunScopeNamespace {
		ns := runNamespaceUID(run)
		c.Projection = &collector.Projection{Namespace: names[ns], NamespaceUID: ns}
		for i := range c.Stale {
			c.Stale[i].Message = collector.RedactedInNamespace
		}
	}
	var err error
	if c.Expected, err = collector.BuildInventory(c.Subjects, c.Checks, c.Workloads, c.MappingSHA256); err != nil {
		return collector.CaptureV2{}, err
	}
	return c, c.Validate()
}

// evaluateExternal evaluates, packages and publishes a closed registered
// collection with a capture (see the file comment).
func (r *AssessmentRunReconciler) evaluateExternal(ctx context.Context, run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding, p *externalPlan, c *externalClosure) (ctrl.Result, error) {
	dir := r.staging(run)
	expires := ""
	if c.Result != nil {
		expires = "; the provider releases its result when it expires at " + c.Result.ExpiresAt.Format(time.RFC3339)
	}
	envelope, err := os.ReadFile(filepath.Join(dir, externalCaptured))
	if err != nil {
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, v1alpha1.ReasonCaptureLost, "the staged capture was lost before evaluation: "+err.Error()+expires)
	}
	doc, err := collector.ReadCapture(envelope, p.Frozen.CaptureReaders())
	if err != nil {
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, v1alpha1.ReasonCaptureLost, "the staged capture no longer reads back: "+err.Error()+expires)
	}
	// A scan's result is projected to its authorized scope, within which
	// it was attributed; a closure of a scan's result that does not
	// record that scope is never published (add-narrow-scan-combined-
	// evidence task 2.1).
	var payload []byte
	switch {
	case c.ScanPartition != nil:
		payload, err = external.ProjectWithin(p.Inventory, *c.ScanPartition, doc.Payload)
	case c.Scan != nil && c.Scan.Disposition == publication.ScanCompleted:
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, "ExportFailed",
			"the scan's result was closed without its authorized scope, so it cannot be attributed within it; nothing is published or acknowledged"+expires)
	default:
		payload, err = external.Project(p.Inventory, doc.Payload)
	}
	if err != nil {
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, "ExportFailed", "the capture cannot be projected to its accepted items: "+err.Error()+expires)
	}
	projected := !bytes.Equal(payload, doc.Payload)
	capture := envelope
	if projected {
		if capture, err = collector.EncodeEnvelope(doc.Header, payload); err != nil {
			return ctrl.Result{}, err
		}
	}
	started := run.Status.Window.Started.Time
	scope := r.externalScope(run, b, p, runNamespaceUID(run), started)
	if scope.Kind == publication.ScopeNamespace {
		items, err := external.Disclosures(p.Inventory, payload)
		if err == nil {
			err = projection.Check(projection.Scope{Name: scope.Request.Namespace, UID: scope.Request.NamespaceUID}, items)
		}
		if err != nil {
			return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, "ExportFailed", "the namespace capture discloses data outside its namespace: "+err.Error()+expires)
		}
	}
	content := []external.ContentRef{{Bundle: p.Bundle.Name, ManifestDigest: p.Bundle.Digest}}
	in := external.EvaluationInput{PayloadVersion: p.Frozen.PayloadVersion, EvaluatorVersion: p.Frozen.EvaluatorVersion, Payload: payload, At: c.Closed,
		Inventory: p.Inventory, Content: content, Checks: p.Checks}

	var st externalStage
	switch err := assessment.Read(filepath.Join(dir, externalEvaluated), &st); {
	case errors.Is(err, os.ErrNotExist):
		x := r.Assess.External
		if x == nil {
			return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, ReasonEvaluationUnavailable,
				"registered external providers are no longer enabled on this controller; the capture is not evaluated or published"+expires)
		}
		d := *x.Dialer
		if d.Registration == nil {
			d.Registration = x.registration
		}
		// Frozen work continues only on its registration (design section
		// 6): removed or replaced after capture, nothing is sent to the
		// evaluator. Disabled still lets the run hand off.
		if cerr, err := frozenContinues(ctx, &d, p.Frozen); err != nil {
			return ctrl.Result{}, err
		} else if cerr != nil {
			log.FromContext(ctx).Info("registered provider evaluation unavailable", "run", run.Name, "registration", p.Frozen.Registration, "reason", external.StopRegistration)
			return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, ReasonEvaluationUnavailable,
				fmt.Sprintf("the %s capture could not be evaluated (%s): %s; nothing is published or acknowledged%s", p.Contract, external.StopRegistration, cerr.Error(), expires))
		}
		timeout := r.Assess.CollectionLimits.Timeout
		if timeout <= 0 {
			timeout = externalEvaluateTimeout
		}
		ev, stop, err := external.EvaluateCapture(ctx, &d, p.Frozen, in, timeout)
		switch {
		case err != nil:
			return ctrl.Result{}, err
		case stop != nil:
			log.FromContext(ctx).Info("registered provider evaluation unavailable", "run", run.Name, "registration", p.Frozen.Registration, "reason", stop.Reason)
			return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, ReasonEvaluationUnavailable,
				fmt.Sprintf("the %s capture could not be evaluated (%s): %s; nothing is published or acknowledged%s", p.Contract, stop.Reason, stop.Message, expires))
		}
		st = externalStage{Evaluated: *ev, Projected: projected}
		if err := assessment.Write(filepath.Join(dir, externalEvaluated), st); err != nil {
			return ctrl.Result{}, err
		}
	case err != nil:
		return ctrl.Result{}, err
	}

	view, err := p.view(run, r.Assess.Cluster, started, c.Closed, int(st.Evaluated.StaleScopes), c.ScanLimitation)
	if err != nil {
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, "ExportFailed", "the frozen scope view is invalid: "+err.Error()+expires)
	}
	rec := external.Record{Version: external.RecordVersion, Registration: p.Frozen.Identity(), Inventory: p.Inventory, View: view, EvaluatedAt: c.Closed,
		Content: content, Checks: p.Checks, Evaluation: st.Evaluated, Projected: projected, Limitations: c.Limitations}
	if c.Result != nil {
		rec.ResultSizeBytes, rec.ResultSHA256 = c.Result.SizeBytes, c.Result.SHA256
	}
	if scope.Kind == publication.ScopeBinding {
		// A namespace package never counts or locates withheld items.
		rec.Withheld, rec.Diagnostics = c.Withheld, c.Diagnostics
	}
	a, ev, err := rec.Derive(payload, &st.Evaluated)
	if err != nil {
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, ReasonEvaluationUnavailable,
			fmt.Sprintf("the evaluation of the %s capture is not usable: %s; nothing is published or acknowledged%s", p.Contract, truncateMsg(err.Error()), expires))
	}
	rec.Assessed = a
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return ctrl.Result{}, err
	}

	return r.packageExternal(ctx, run, b, p, c, scope, view, ev, a, &collector.RegisteredCapture{Capture: capture, Record: append(raw, '\n')}, nil, expires)
}

// recordPackage is what a reporting-only run packages through the shared
// record path, registered or in-tree (packageRecord).
type recordPackage struct {
	// Closed is the run's closure, which publication starts from.
	Closed     time.Time
	Scope      publication.Scope
	View       collector.CaptureV2
	Evaluation collector.Evaluation
	// Registered is the retained capture (nil when none was captured) and
	// the provider record.
	Registered *collector.RegisteredCapture
	Failure    *collector.ContentFailure
	Scan       *publication.ScanDisposition
	// Sources are a combined package's evidence sources by expected
	// observation (collector.ExportRequest.Sources); nil otherwise.
	Sources map[string]collector.EvidenceSource
	// Coverage asks for the package's control coverage (in-tree runs, which
	// freeze the profile selection at start).
	Coverage bool
	// Expires is appended to an export failure's message.
	Expires string
}

// packageRecord exports a reporting-only run's package through
// collector.Export with its provider record and the run's frozen content
// selection, records the package in the run's status and publishes it as
// built-in runs are. message is the EvidenceComplete condition's message
// for the exported descriptor.
func (r *AssessmentRunReconciler) packageRecord(ctx context.Context, run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding, rp recordPackage,
	message func(d publication.Descriptor) string) (ctrl.Result, error) {
	pkg := filepath.Join(r.staging(run), "package")
	if err := os.RemoveAll(pkg); err != nil {
		return ctrl.Result{}, err
	}
	req := collector.ExportRequest{Root: r.Runtime.ContentRoot, Out: pkg, Run: publication.RunRef{ClusterID: rp.View.Cluster, BindingUID: string(b.UID), RunUID: string(run.UID)},
		Scope: rp.Scope, BindingConfiguration: run.Status.BindingConfiguration, Capture: rp.View, Evaluation: rp.Evaluation, Registered: rp.Registered,
		Failure: rp.Failure, Scan: rp.Scan, Sources: rp.Sources}
	if err := r.exportContent(run, &req); err != nil {
		return ctrl.Result{}, err
	}
	// Control coverage of an in-tree provider's package is the shared
	// model's, built from the package's frozen content, its frozen profile
	// selection and its evaluated capture.
	var packaged func(publication.Descriptor) *publication.CoverageSummary
	if rp.Coverage {
		packaged = r.exportCoverage(ctx, run, b, &req, nil)
	}
	d, err := collector.Export(ctx, req)
	if err != nil {
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, "ExportFailed", err.Error()+rp.Expires)
	}
	ps := publication.Summarize(d, publication.Status{Phase: publication.PhasePending})
	if packaged != nil {
		ps.Coverage = packaged(d)
	}
	sum := publication.SummaryToAPI(ps)
	sum.OldestEvaluation = metaTime(rp.Evaluation.OldestEvaluated())
	run.Status.Summary = &sum
	if _, _, retention, err := bindingDurations(b); err == nil {
		run.Status.Retention = v1alpha1.Duration(retention.String())
	}
	run.Status.DescriptorSHA256 = d.Digest()
	run.Status.Phase = v1alpha1.RunPublishing
	evidence := metav1.ConditionFalse
	if d.Evidence.Completeness == publication.Complete {
		evidence = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionEvidenceComplete, Status: evidence, Reason: string(d.Evidence.Completeness),
		Message: truncateMsg(message(d))})
	if err := r.Client.Status().Update(ctx, run); err != nil {
		return ctrl.Result{}, err
	}
	return r.publish(ctx, run, b, rp.Closed)
}

// resultReasons are the reasons of a's results that are not attributable,
// each located by its subject in inv, for a run's status message.
func resultReasons(inv external.Inventory, a external.Assessed) string {
	subjects := map[string]external.Subject{}
	for _, x := range inv.Subjects {
		subjects[x.UID] = x
	}
	var msg string
	for _, x := range a.Results {
		if x.State != collector.Attributable && len(x.Reasons) > 0 {
			s := subjects[x.Subject]
			msg += fmt.Sprintf("; %s %s %s: %s", s.Resource, s.Name, x.Check, strings.Join(x.Reasons, "; "))
		}
	}
	return msg
}

// packageExternal exports a registered run's package and publishes it as
// built-in runs are. A failure makes it a Diagnostic (a collection that
// closed without a capture, reg.Capture nil).
func (r *AssessmentRunReconciler) packageExternal(ctx context.Context, run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding, p *externalPlan, c *externalClosure,
	scope publication.Scope, view collector.CaptureV2, ev collector.Evaluation, a external.Assessed, reg *collector.RegisteredCapture, failure *collector.ContentFailure, expires string) (ctrl.Result, error) {
	rp := recordPackage{Closed: c.Closed, Scope: scope, View: view, Evaluation: ev, Registered: reg, Failure: failure, Scan: c.Scan, Expires: expires}
	return r.packageRecord(ctx, run, b, rp, func(d publication.Descriptor) string {
		return externalPackageMessage(p, c, d, a, reg, failure)
	})
}

// externalPackageMessage is a registered run's EvidenceComplete message
// once its package is exported.
func externalPackageMessage(p *externalPlan, c *externalClosure, d publication.Descriptor, a external.Assessed, reg *collector.RegisteredCapture, failure *collector.ContentFailure) string {
	msg := fmt.Sprintf("%d of %d expected observations attributable after evaluation; %d stale scopes; ", d.Evidence.Attributable, d.Evidence.Expected, d.Evidence.StaleScopes) + externalMessage(p, c)
	switch {
	case failure != nil:
		msg = fmt.Sprintf("no capture, so nothing was evaluated (%s): 0 of %d expected observations attributable; %d stale scopes; ", failure.Reason, d.Evidence.Expected, d.Evidence.StaleScopes) +
			externalMessage(p, c)
	case reg.Capture == nil:
		// An empty scope: the built-in run's message.
		msg = fmt.Sprintf("%d of %d expected observations attributable; %d stale scopes", d.Evidence.Attributable, d.Evidence.Expected, d.Evidence.StaleScopes)
		for _, l := range c.Limitations {
			msg += "; limitation: " + l
		}
	}
	msg += resultReasons(p.Inventory, a)
	for _, x := range a.Diagnostics {
		msg += fmt.Sprintf("; %s %s: %s", x.Reason, x.Item, x.Message)
	}
	if a.DiagnosticsOmitted > 0 {
		msg += fmt.Sprintf("; %d more evaluation diagnostics", a.DiagnosticsOmitted)
	}
	return msg
}

// publishUncaptured packages and publishes a registered run whose
// collection closed without a capture under the built-in package
// contract (owner decision 2026-12-03): nothing is evaluated and the
// provider record is retained without a capture. An incomplete collection
// is a Diagnostic (collector.ReasonCollectionIncomplete) that records the
// reason and the limitations, every expected observation missing. An
// inventory without subjects had nothing to collect: like a built-in run
// without targets it is an Assessment whose evidence is NoTargets, or
// Incomplete with the host's limitations as stale scopes. Its
// publication may succeed while the assessment stays Incomplete; it is
// never presented as complete or evaluated. There is no result to
// acknowledge.
func (r *AssessmentRunReconciler) publishUncaptured(ctx context.Context, run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding, p *externalPlan, c *externalClosure) (ctrl.Result, error) {
	reason := external.ReasonNoSubjects
	if c.Stop != nil {
		reason = string(c.Stop.Reason)
	}
	started := run.Status.Window.Started.Time
	scope := r.externalScope(run, b, p, runNamespaceUID(run), started)
	view, err := p.view(run, r.Assess.Cluster, started, c.Closed, 0, c.ScanLimitation)
	if err != nil {
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, "ExportFailed", "the frozen scope view is invalid: "+err.Error())
	}
	content := []external.ContentRef{{Bundle: p.Bundle.Name, ManifestDigest: p.Bundle.Digest}}
	rec := external.Record{Version: external.RecordVersion, Registration: p.Frozen.Identity(), Inventory: p.Inventory, View: view, EvaluatedAt: c.Closed,
		Content: content, Checks: p.Checks, Evaluation: external.Evaluated{Observations: []external.EvaluatorObservation{}}, Limitations: c.Limitations,
		Uncaptured: &external.Uncaptured{Reason: reason}}
	if scope.Kind == publication.ScopeBinding {
		rec.Withheld, rec.Diagnostics = c.Withheld, c.Diagnostics
	}
	a, ev, err := rec.Derive(nil, &rec.Evaluation)
	if err != nil {
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, "ExportFailed", "the frozen scope view cannot record the missing capture: "+err.Error())
	}
	rec.Assessed = a
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return ctrl.Result{}, err
	}
	msg := fmt.Sprintf("the %s collection from registration %s closed without a capture (%s): nothing was evaluated and all %d expected observations are missing",
		p.Contract, p.Frozen.Registration, reason, c.Expected)
	for _, l := range c.Limitations {
		msg += "; limitation: " + l
	}
	failure := &collector.ContentFailure{Reason: collector.ReasonCollectionIncomplete, Message: msg}
	if c.Stop == nil {
		// Nothing to collect: an empty scope is packaged exactly as a
		// built-in run without targets is, an Assessment whose evidence
		// is NoTargets (Incomplete with stale scopes), never a pass.
		failure = nil
	}
	log.FromContext(ctx).Info("registered provider collection closed without a capture; publishing its package", "run", run.Name,
		"registration", p.Frozen.Registration, "reason", reason, "diagnostic", failure != nil)
	return r.packageExternal(ctx, run, b, p, c, scope, view, ev, a, &collector.RegisteredCapture{Record: append(raw, '\n')}, failure, "")
}

// acknowledgeExternal acknowledges a published registered run's provider
// result: the package that retains its capture is durably published. It
// returns the note the Published condition records. A package that
// retains a projection did not capture the result's bytes, so its result
// is left to expire; a failed acknowledgement is logged and the result
// expires too. The note never names the provider's result identifier.
func (r *AssessmentRunReconciler) acknowledgeExternal(ctx context.Context, run *v1alpha1.AssessmentRun) string {
	dir := r.staging(run)
	if _, err := os.Stat(filepath.Join(dir, externalClosed)); errors.Is(err, os.ErrNotExist) {
		// No single-source closure: a combined run's results, if any
		// (the first closure staged is the one published).
		if _, err := os.Stat(filepath.Join(dir, combinedClosed)); err == nil {
			return r.acknowledgeCombined(ctx, run)
		}
	}
	var p externalPlan
	var c externalClosure
	var st externalStage
	if assessment.Read(filepath.Join(dir, externalStaged), &p) != nil || assessment.Read(filepath.Join(dir, externalClosed), &c) != nil ||
		assessment.Read(filepath.Join(dir, externalEvaluated), &st) != nil || c.Result == nil {
		return ""
	}
	expires := "; the provider releases its result when it expires at " + c.Result.ExpiresAt.Format(time.RFC3339)
	if st.Projected {
		return "; the package retains the host's projection of the provider's result, not its bytes, so the result is not acknowledged" + expires
	}
	x := r.Assess.External
	envelope, err := os.ReadFile(filepath.Join(dir, externalCaptured))
	var doc collector.CaptureDocument
	if err == nil {
		doc, err = collector.ReadCapture(envelope, p.Frozen.CaptureReaders())
	}
	if x == nil || err != nil {
		return "; the provider's result could not be acknowledged" + expires
	}
	d := *x.Dialer
	if d.Registration == nil {
		d.Registration = x.registration
	}
	// A registration removed or replaced since the run started is not the
	// frozen work's: its result is not acknowledged and expires.
	if cerr, err := frozenContinues(ctx, &d, p.Frozen); err != nil || cerr != nil {
		if err == nil {
			err = cerr
		}
		log.FromContext(ctx).Info("registered provider result not acknowledged", "run", run.Name, "registration", p.Frozen.Registration, "reason", err.Error())
		return "; the provider's result is not acknowledged: " + truncateMsg(err.Error()) + expires
	}
	ref := &providerv1.ResultReference{ResultId: c.Result.ID, SizeBytes: c.Result.SizeBytes, Sha256: c.Result.SHA256, ExpiresAt: timestamppb.New(c.Result.ExpiresAt)}
	if err := external.Acknowledge(ctx, &d, p.Frozen, ref, doc.Payload, externalAckTimeout); err != nil {
		log.FromContext(ctx).Error(err, "acknowledging a published registered capture failed", "run", run.Name, "registration", p.Frozen.Registration)
		return "; acknowledging the provider's result failed" + expires
	}
	log.FromContext(ctx).Info("registered provider result acknowledged", "run", run.Name, "registration", p.Frozen.Registration)
	return "; the provider's result is acknowledged"
}

// frozenContinues reads f's registration as it is now and reports, as
// cerr, why work frozen to it may not continue (Frozen.Continue: removed,
// replaced or changed); err is a failed read.
func frozenContinues(ctx context.Context, d *external.Dialer, f external.Frozen) (cerr, err error) {
	current, err := d.Registration(ctx, f.Registration)
	if err != nil {
		return nil, err
	}
	return f.Continue(current, ""), nil
}
