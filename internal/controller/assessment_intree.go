package controller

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

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/projection"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// In-tree reporting-only runs on the shared record path
// (add-trivy-vulnerability-assessment task 3.9, design Decision 5, seam
// rows 4 and 7).
//
// A run whose binding's content names a contract with an installed
// in-tree reporting implementation (AssessmentReconciler.InTree,
// provider.Registry.ReportingContracts) takes the host side of the
// registered provider's record path. Collection and evaluation are host
// code: no AssessmentProvider registration, endpoint, dialer, release
// digest, protocol or other remote identity exists for it, and none is
// synthesized. The external protocol adapter (assessment_external.go) and
// the Kyverno run are unchanged, and neither calls this path.
//
//  1. At start the host resolves the binding with the installed registry's
//     selector and freezes, before anything is read: the workload
//     inventory (reportingInventory, as the registered path derives it),
//     the container inventory (collector.FreezeContainers through
//     listContainerInventory) when the descriptor declares
//     provider.InventoryContainers, the selection (each check's verified
//     definition, the canonical parameters of its Contribution.Check and
//     its CheckRevision), the effective maxEvidenceAge, the provider
//     identity (contract, payload, evaluator and inventory versions) and
//     the run's content. They are staged (inTreeStaged).
//  2. The collecting phase runs the provider's Collect once, through
//     provider.Collect over provider.ClientSources: only the descriptor's
//     declared reads, within the frozen scope and the host's collection
//     limits, by the run's collection deadline. A host context that ends
//     (leadership loss, shutdown) records nothing, and the next pass
//     collects again from the same frozen plan. A bound that stops the
//     collection, a collection window that ended before it started, and a
//     failed provider collection close the run without a capture. The
//     capture is a version 3 envelope without a registration whose header
//     is the frozen provider identity, staged with the closure.
//  3. At the closure the provider's pure evaluator evaluates the capture's
//     payload (a namespace run's after the provider's namespace extractor
//     projected and the shared check verified it) with the frozen inputs at
//     the closure time, and the host checks the answer against the frozen
//     inventory (external.AssessInTree). The result is staged before it is
//     used, so a restart never evaluates again.
//  4. The package is exported through collector.Export with provider
//     record version 3 (external.InTreeRecord), which must read back
//     (external.ReadInTreeRecord), and is published as every run is
//     (packageRecord). A closure without a capture is packaged under the
//     uncaptured rules every record version shares: a Diagnostic
//     (CollectionIncomplete), or, for an inventory without subjects, an
//     Assessment whose evidence is NoTargets.
//
// Readers before writers (design Decision 5): this is the only writer of
// provider record version 3, and only a registry with an in-tree reporting
// implementation reaches it. Production installs installed.Registry()
// (inTreeProviders), which has none, so no production run takes this path
// or writes such a record; production storage validation reads only the
// packages of the contracts its reader set installs (Kyverno, and Trivy's
// package reader since task 3.14) and refuses every other
// (s3store.ValidatePackage).
// TestProductionRunsWriteNoInTreeRecord pins both.

const (
	inTreeStaged    = "intree.json"
	inTreeClosed    = "intree-closed.json"
	inTreeCaptured  = "intree-capture.json"
	inTreeEvaluated = "intree-evaluated.json"

	// inTreeStopFailed closes a run whose provider collection returned an
	// error: nothing it read is used.
	inTreeStopFailed external.StopReason = "failed"
)

// inTreeProviders is the registry whose in-tree reporting-only providers
// production runs take the shared record path with: the production
// registry, which installs none (TestProductionRunsWriteNoInTreeRecord).
func inTreeProviders() *provider.Registry { return installed.Registry() }

// inTreePlan is what an in-tree run freezes at start, before anything is
// read.
type inTreePlan struct {
	Provider external.InTreeProvider  `json:"provider"`
	Bundle   v1alpha1.BundleReference `json:"bundle"`
	// Inventory is the frozen workload inventory, the denominator.
	Inventory external.Inventory `json:"inventory"`
	// Containers is the frozen container inventory, set exactly when the
	// descriptor declares provider.InventoryContainers.
	Containers json.RawMessage `json:"containers,omitempty"`
	// Limitations are the host's: what the inventory could not include.
	Limitations []string                 `json:"limitations,omitempty"`
	Binding     targeting.ObjectRevision `json:"binding"`
	// Subjects and Stale are, with the inventory, the host's frozen scope
	// view, as for a registered run.
	Subjects []targeting.EvidenceSubject `json:"subjects"`
	Stale    []targeting.StaleScope      `json:"stale,omitempty"`
	// Checks are the frozen selection: definitions, canonical parameters
	// and check revisions.
	Checks []external.InTreeCheck `json:"checks"`
	Inputs external.InTreeInputs  `json:"inputs"`

	// applicability is the canonical applicability inputs of the plan,
	// which the run's start records. It is not staged.
	applicability *applicabilityInputs
}

// inTreeClosure is a closed in-tree collection.
type inTreeClosure struct {
	Closed   time.Time      `json:"closed"`
	Expected int            `json:"expected"`
	Stop     *external.Stop `json:"stop,omitempty"`
	// Limitations are the host's, then the provider's, then the stop's.
	Limitations []string `json:"limitations,omitempty"`
	// CaptureSHA256 is the digest of the staged capture envelope; empty
	// when the collection closed without a capture.
	CaptureSHA256 string `json:"captureSha256,omitempty"`
}

// inTreeStage is the staged evaluation: the host-checked answer of the
// pure evaluator and the digest of the payload it evaluated.
type inTreeStage struct {
	PayloadSHA256 string            `json:"payloadSha256"`
	Results       []external.Result `json:"results"`
	StaleScopes   int               `json:"staleScopes"`
}

// planInTree resolves b with the in-tree registry's selector and, when its
// content names a contract with an installed in-tree reporting
// implementation, freezes the run's plan. It returns nil for every other
// binding, and returns at once, reading nothing, when the registry
// installs no in-tree reporting implementation (production). A selection
// that resolves no usable check is a SelectionError.
func (r *AssessmentReconciler) planInTree(ctx context.Context, b *v1alpha1.ComplianceBinding, namespaceUID string) (*inTreePlan, *v1alpha1.ComplianceProfile, *provider.SelectionError, error) {
	reg := r.InTree
	if reg == nil || len(reg.ReportingContracts()) == 0 {
		return nil, nil, nil, nil
	}
	s, err := (&BindingReconciler{Client: r.Client, Content: r.Content, Cluster: r.Cluster}).resolveInput(ctx, b)
	if err != nil || s.content == nil {
		return nil, nil, nil, err
	}
	contract := s.content.Bundle.Provider
	if !slices.Contains(reg.ReportingContracts(), contract) {
		return nil, nil, nil, nil
	}
	d, serr := reg.Lookup(contract)
	if serr != nil {
		return nil, nil, serr, nil
	}
	s.in.Selector = reg.TargetingSelector()
	res := targeting.Resolve(s.in)
	if len(res.Bindings) != 1 {
		return nil, nil, &provider.SelectionError{Reason: provider.ReasonProviderUnavailable, Message: "the binding does not resolve"}, nil
	}
	br := res.Bindings[0]
	if len(br.Contributions) == 0 || !br.ReportingOnly || br.Registered {
		msg := "the binding resolves no check of " + contract
		if len(br.Errors) > 0 {
			msg += ": " + br.Errors[0].Message
		}
		return nil, nil, &provider.SelectionError{Reason: provider.ReasonProviderUnavailable, Message: msg}, nil
	}
	for _, ct := range br.Contributions {
		if k := ct.Check; k == nil || k.Provider != contract || k.EvaluatorVersion != d.EvaluatorVersion {
			return nil, nil, &provider.SelectionError{Reason: provider.ReasonProviderUnavailable,
				Message: fmt.Sprintf("check %s is not selected as a reporting-only check of %s with evaluator version %d", ct.Policy, contract, d.EvaluatorVersion)}, nil
		}
	}
	age, err := bindingMaxEvidenceAge(b)
	if err != nil {
		return nil, nil, nil, err
	}
	p := &inTreePlan{Provider: external.InTreeProvider{Contract: contract, PayloadVersion: d.Capture.Write, EvaluatorVersion: d.EvaluatorVersion,
		InventoryShape: external.InventoryShapeOf(d.Inventory)}, Bundle: s.content.Bundle.Ref(), Binding: br.Binding,
		Inputs: external.InTreeInputs{MaxEvidenceAge: age.String()}}
	var listed []collector.ListedObject
	if p.Inventory, p.Limitations, listed, err = r.reportingInventory(ctx, br, s.content, namespaceUID); err != nil {
		return nil, nil, nil, err
	}
	if d.Inventory == provider.InventoryContainers {
		ci, err := r.listContainerInventory(ctx, d, p.Inventory.Scope, listed)
		if err != nil {
			return nil, nil, nil, err
		}
		if p.Containers, err = json.Marshal(ci); err != nil {
			return nil, nil, nil, err
		}
		p.Provider.ContainerInventoryVersion = ci.Version
	}
	var defs []external.CheckDefinition
	if p.Subjects, p.Stale, defs, err = freezeSubjects(br, s.content, namespaceUID); err != nil {
		return nil, nil, nil, err
	}
	kinds := map[string]string{}
	for _, bp := range s.content.Bundle.Policies {
		kinds[bp.Name] = bp.Kind
	}
	p.Checks = []external.InTreeCheck{}
	for _, def := range defs {
		i := slices.IndexFunc(br.Contributions, func(ct targeting.Contribution) bool { return ct.Policy == def.Name })
		ct := br.Contributions[i]
		p.Checks = append(p.Checks, external.InTreeCheck{Kind: kinds[def.Name], Name: def.Name, Definition: def.Definition,
			Parameters: ct.Check.Parameters, CheckRevision: ct.Revision})
	}
	in, err := reportingApplicability(b, s.profile, s.in.Namespaces, p.applicabilitySource())
	if err != nil {
		return nil, nil, nil, err
	}
	p.applicability = &in
	return p, s.profile, nil, nil
}

// frozenScope is the plan's frozen scope view input.
func (p *inTreePlan) frozenScope() frozenScope {
	defs := map[string][]byte{}
	for _, c := range p.Checks {
		defs[c.Name] = c.Definition
	}
	return frozenScope{Bundle: p.Bundle, Inventory: p.Inventory, Limitations: p.Limitations, Binding: p.Binding, Subjects: p.Subjects,
		Stale: p.Stale, Definitions: defs}
}

// record is the provider record version 3 of the plan closed at c,
// without its view and results.
func (p *inTreePlan) record(c *inTreeClosure) external.InTreeRecord {
	return external.InTreeRecord{Version: external.RecordVersionInTree, Provider: p.Provider, Inventory: p.Inventory, Containers: p.Containers,
		EvaluatedAt: c.Closed, Content: []external.ContentRef{{Bundle: p.Bundle.Name, ManifestDigest: p.Bundle.Digest}}, Checks: p.Checks,
		Inputs: p.Inputs, Results: []external.Result{}, Limitations: c.Limitations}
}

// collection is the plan's frozen collection input.
func (p *inTreePlan) collection() (provider.ReportingCollection, error) {
	age, err := p.Inputs.Age()
	if err != nil {
		return provider.ReportingCollection{}, err
	}
	in := p.record(&inTreeClosure{}).Input(nil)
	return provider.ReportingCollection{Scope: p.Inventory.Scope, Subjects: in.Subjects, Containers: in.Containers, Checks: in.Checks, MaxEvidenceAge: age}, nil
}

// inTreeProvider is the frozen provider's in-tree implementation and
// descriptor as this controller installs them now. why says why a run
// frozen to p cannot continue: the contract, its payload, evaluator or
// inventory versions or a check kind are no longer installed as frozen
// (external.InTreeRecord.CheckInstalled), or it has no in-tree
// implementation. Nothing falls back to another provider or version.
func (r *AssessmentRunReconciler) inTreeProvider(p *inTreePlan) (impl provider.Reporting, d provider.Descriptor, why string) {
	reg := r.Assess.InTree
	if reg == nil {
		return nil, provider.Descriptor{}, fmt.Sprintf("in-tree reporting-only providers are no longer installed on this controller; the run's frozen provider %s is not used", p.Provider.Contract)
	}
	if err := (external.InTreeRecord{Provider: p.Provider, Checks: p.Checks}).CheckInstalled(reg); err != nil {
		return nil, provider.Descriptor{}, "the run's frozen in-tree provider is no longer installed as frozen: " + err.Error()
	}
	impl, err := reg.Reporting(p.Provider.Contract)
	if err != nil {
		return nil, provider.Descriptor{}, "the run's frozen in-tree provider has no in-tree implementation on this controller: " + err.Error()
	}
	d, _ = reg.Lookup(p.Provider.Contract)
	if d.Capture.Write != p.Provider.PayloadVersion {
		return nil, provider.Descriptor{}, fmt.Sprintf("%s writes payload version %d, not the frozen %d", p.Provider.Contract, d.Capture.Write, p.Provider.PayloadVersion)
	}
	return impl, d, ""
}

// startInTree freezes an in-tree run: destination, plan and content are
// staged before anything is read.
func (r *AssessmentRunReconciler) startInTree(ctx context.Context, run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding, p *inTreePlan, profile *v1alpha1.ComplianceProfile, nsUID string, now time.Time) (ctrl.Result, error) {
	if run.Spec.Scope == v1alpha1.RunScopeNamespace && len(p.Inventory.Scope.Namespaces) == 0 {
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionScoped, v1alpha1.ReasonNamespaceNotInScope, "the binding does not select the request's namespace at execution; no broader assessment is substituted")
	}
	pin, err := r.pinDestination(ctx, run, b, metav1.NewTime(now))
	switch {
	case errors.Is(err, errDestinationLost):
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, ReasonDestinationUnavailable, truncateMsg(err.Error()))
	case err != nil:
		return ctrl.Result{}, err
	case pin == nil && r.Runtime.Publisher == nil:
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, ReasonDestinationUnavailable, "no evidence destination is selected")
	}
	run.Status.Destination = pin
	// An in-tree provider serves no scans: an applicable authorization is
	// refused as on the built-in path, in run status only.
	scan, err := r.builtInScanFreeze(ctx, run, b, profile)
	if err != nil {
		return ctrl.Result{}, err
	}
	if err := os.MkdirAll(r.staging(run), 0o700); err != nil {
		return ctrl.Result{}, err
	}
	// Staged compactly, so that the frozen definitions, canonical
	// parameters and container inventory keep their bytes.
	plan, err := json.Marshal(p)
	if err != nil {
		return ctrl.Result{}, err
	}
	if err := writeFileAtomic(filepath.Join(r.staging(run), inTreeStaged), plan); err != nil {
		return ctrl.Result{}, err
	}
	// The selected reporting-only bundle is the run's content: frozen now,
	// and exported and replayed only from this copy. Nothing is applied.
	if err := r.freezeContent(ctx, run, collector.CaptureV2{}, &p.Bundle); err != nil {
		return ctrl.Result{}, err
	}
	// The profile's policy selection is frozen with it, for coverage.
	if err := r.freezeSelection(run, profile); err != nil {
		return ctrl.Result{}, err
	}
	scope := r.recordScope(run, b, p.Inventory, nsUID, now)
	run.Status.Phase = v1alpha1.RunCollecting
	run.Status.Binding = &v1alpha1.ResolvedBinding{Name: b.Name, UID: string(b.UID)}
	run.Status.BindingConfiguration = bindingConfiguration(b)
	if run.Status.Applicability == nil {
		// Recorded once, from the frozen plan, before anything is read
		// (assessment_applicability.go).
		if run.Status.Applicability, err = p.applicabilityRecord(); err != nil {
			return ctrl.Result{}, err
		}
		if run.Spec.Scope == v1alpha1.RunScopeBinding {
			r.Assess.continuity.started(string(run.UID), string(b.UID), run.Status.Applicability, now)
		}
	}
	run.Status.Scope = &v1alpha1.FrozenScope{ClusterID: r.Assess.Cluster, NamespaceUID: nsUID, NamespaceCount: int32(len(scope.NamespaceUIDs)),
		Revision: scope.Revision, SHA256: scope.Digest()}
	run.Status.Window = &v1alpha1.CaptureWindow{Started: metav1.NewTime(now)}
	msg := fmt.Sprintf("collecting %d expected observations from in-tree provider %s", p.Inventory.Expectations(), p.Provider.Contract)
	if len(p.Limitations) > 0 {
		msg = truncateMsg(p.Limitations[0])
	}
	meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionEvidenceComplete, Status: metav1.ConditionUnknown, Reason: "Collecting", Message: msg})
	if scan != nil {
		recordScanFreeze(run, scan)
	}
	if err := r.Client.Status().Update(ctx, run); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: time.Second}, nil
}

// collectInTree is the collecting phase of an in-tree run: one bounded
// collection against the staged plan, then closure. It returns handled
// false when the run is not one.
func (r *AssessmentRunReconciler) collectInTree(ctx context.Context, run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding) (bool, ctrl.Result, error) {
	dir := r.staging(run)
	var p inTreePlan
	switch err := assessment.Read(filepath.Join(dir, inTreeStaged), &p); {
	case errors.Is(err, os.ErrNotExist):
		return false, ctrl.Result{}, nil
	case err != nil:
		return true, ctrl.Result{}, err
	}
	var closed inTreeClosure
	switch err := assessment.Read(filepath.Join(dir, inTreeClosed), &closed); {
	case err == nil:
		// Closed before a crash: record the same closure.
		res, err := r.finishInTree(ctx, run, b, &p, &closed)
		return true, res, err
	case !errors.Is(err, os.ErrNotExist):
		return true, ctrl.Result{}, err
	}
	impl, d, why := r.inTreeProvider(&p)
	if why != "" {
		return true, ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionScoped, ReasonProviderUnavailable, why)
	}
	_, timeout, _, err := bindingDurations(b)
	if err != nil {
		return true, ctrl.Result{}, err
	}
	deadline := run.Status.Window.Started.Add(timeout)
	closed = inTreeClosure{Expected: p.Inventory.Expectations(), Limitations: slices.Clone(p.Limitations)}
	var closedAt time.Time
	switch now := r.now(); {
	case len(p.Inventory.Subjects) == 0:
		// Nothing to collect: nothing is read.
	case !now.Before(deadline):
		// The run's collection window passed while the controller was
		// away: a reconciliation delay never extends it.
		closed.Stop = &external.Stop{Reason: external.StopDeadline,
			Message: "the collection window ended at " + deadline.UTC().Format(time.RFC3339) + " before the collection started; it is never extended"}
	default:
		in, err := p.collection()
		if err != nil {
			return true, ctrl.Result{}, err
		}
		l := r.Assess.collectionLimits(b)
		l.Timeout = min(l.Timeout, deadline.Sub(now))
		began := time.Now()
		out, limits, err := provider.Collect(ctx, r.Assess.Client, d, p.Inventory.Scope, l,
			func(ctx context.Context, src provider.Sources) (*json.RawMessage, []string, error) {
				payload, limits, err := impl.Collect(ctx, in, src)
				if err != nil {
					return nil, nil, err
				}
				return &payload, limits, nil
			})
		var capture []byte
		if err == nil && out != nil {
			// The closure is fixed once the collection returned, and a
			// provider whose payload freezes the evidence-age reference
			// time receives it before anything is encoded or hashed
			// (provider.ReferenceTimeFreezer): the payload's copy and the
			// record's evaluatedAt are the same instant.
			closedAt = r.closureTime()
			if f, ok := impl.(provider.ReferenceTimeFreezer); ok {
				var frozen json.RawMessage
				if frozen, err = f.FreezeReferenceTime(*out, closedAt); err == nil {
					out = &frozen
				}
			}
		}
		if err == nil && out != nil {
			capture, err = collector.EncodeEnvelope(p.Provider.Header(), *out)
		}
		switch {
		case ctx.Err() != nil:
			// The host context ended (leadership loss, shutdown): nothing
			// is recorded, and the next pass collects again.
			return true, ctrl.Result{}, fmt.Errorf("%s collection: %w", p.Provider.Contract, ctx.Err())
		case err != nil:
			closed.Stop = &external.Stop{Reason: inTreeStopFailed, Message: truncate(err.Error())}
		case out == nil && time.Since(began) >= l.Timeout:
			closed.Stop = &external.Stop{Reason: external.StopDeadline, Message: strings.Join(limits, "; ")}
		case out == nil:
			// A host bound stopped the collection: everything it read is
			// discarded, never used as a partial capture.
			closed.Stop = &external.Stop{Reason: external.StopLimit, Message: strings.Join(limits, "; ")}
		default:
			closed.Limitations = append(closed.Limitations, limits...)
			sum := sha256.Sum256(capture)
			closed.CaptureSHA256 = hex.EncodeToString(sum[:])
			if err := writeFileAtomic(filepath.Join(dir, inTreeCaptured), capture); err != nil {
				return true, ctrl.Result{}, err
			}
		}
	}
	if closed.Stop != nil {
		closed.Limitations = append(closed.Limitations, closed.Stop.Limitation(p.Provider.Contract))
	}
	if closedAt.IsZero() {
		closedAt = r.closureTime()
	}
	closed.Closed = closedAt
	if err := assessment.Write(filepath.Join(dir, inTreeClosed), closed); err != nil {
		return true, ctrl.Result{}, err
	}
	res, err := r.finishInTree(ctx, run, b, &p, &closed)
	return true, res, err
}

// closureTime is an in-tree run's closure, its evaluation time: one
// second after the clock when the real clock is used, so evidence observed
// during the collection is never after it.
func (r *AssessmentRunReconciler) closureTime() time.Time {
	closed := r.now()
	if r.Now == nil && closed.Before(time.Now()) {
		closed = closed.Add(time.Second)
	}
	return closed
}

// inTreeSummary is the evidence summary of a closure: nothing is
// attributed before evaluation, and a closure without a capture has every
// expectation missing.
func inTreeSummary(c *inTreeClosure) v1alpha1.AssessmentSummary {
	ev := v1alpha1.EvidenceSummary{Expected: int32(c.Expected), Completeness: v1alpha1.EvidenceCompleteness(publication.Incomplete)}
	if c.CaptureSHA256 == "" {
		ev.Missing = ev.Expected
	}
	if c.Expected == 0 && c.Stop == nil && len(c.Limitations) == 0 {
		ev.Completeness = v1alpha1.EvidenceCompleteness(publication.NoTargets)
	}
	return v1alpha1.AssessmentSummary{Evidence: ev, Outcomes: v1alpha1.OutcomeCounts{Unknown: int32(c.Expected)}, Export: v1alpha1.ExportState(publication.ExportDiagnostic)}
}

// inTreeMessage is the closure's bounded evidence message.
func inTreeMessage(p *inTreePlan, c *inTreeClosure) string {
	var b strings.Builder
	switch {
	case c.Stop != nil:
		fmt.Fprintf(&b, "collection by in-tree provider %s is incomplete (%s): 0 of %d expected observations attributable", p.Provider.Contract, c.Stop.Reason, c.Expected)
	case c.CaptureSHA256 == "":
		fmt.Fprintf(&b, "in-tree provider %s had nothing to collect: %d expected observations", p.Provider.Contract, c.Expected)
	default:
		fmt.Fprintf(&b, "collected for %d expected observations from in-tree provider %s; capture sha256:%s", c.Expected, p.Provider.Contract, c.CaptureSHA256)
	}
	for _, l := range c.Limitations {
		fmt.Fprintf(&b, "; limitation: %s", l)
	}
	return truncateMsg(b.String())
}

// finishInTree records a closure in the run's status and continues to
// evaluation, or, without a capture, to the uncaptured package.
func (r *AssessmentRunReconciler) finishInTree(ctx context.Context, run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding, p *inTreePlan, c *inTreeClosure) (ctrl.Result, error) {
	sum := inTreeSummary(c)
	closed := metav1.NewTime(c.Closed)
	if run.Status.Window != nil {
		run.Status.Window.Closed = &closed
	}
	run.Status.Summary = &sum
	meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionEvidenceComplete, Status: metav1.ConditionFalse,
		Reason: string(sum.Evidence.Completeness), Message: inTreeMessage(p, c)})
	log.FromContext(ctx).Info("in-tree provider collection closed", "run", run.Name, "provider", p.Provider.Contract, "expected", c.Expected,
		"captured", c.CaptureSHA256 != "", "limitations", len(c.Limitations))
	if c.CaptureSHA256 == "" {
		return r.publishInTreeUncaptured(ctx, run, b, p, c)
	}
	return r.evaluateInTree(ctx, run, b, p, c)
}

// evaluateInTree evaluates a closed in-tree capture with the provider's
// pure evaluator, stages the result before using it, and packages it.
func (r *AssessmentRunReconciler) evaluateInTree(ctx context.Context, run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding, p *inTreePlan, c *inTreeClosure) (ctrl.Result, error) {
	dir := r.staging(run)
	impl, _, why := r.inTreeProvider(p)
	if why != "" {
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, "ExportFailed", why+"; the capture is not evaluated or published")
	}
	envelope, err := os.ReadFile(filepath.Join(dir, inTreeCaptured))
	if err != nil {
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, v1alpha1.ReasonCaptureLost, "the staged capture was lost before evaluation: "+err.Error())
	}
	if sum := sha256.Sum256(envelope); hex.EncodeToString(sum[:]) != c.CaptureSHA256 {
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, v1alpha1.ReasonCaptureLost, "the staged capture is not the capture the collection closed with")
	}
	doc, err := external.ReadInTreeCapture(envelope, p.record(c), r.Assess.InTree)
	if err != nil {
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, v1alpha1.ReasonCaptureLost, "the staged capture no longer reads back: "+err.Error())
	}
	started := run.Status.Window.Started.Time
	scope := r.recordScope(run, b, p.Inventory, runNamespaceUID(run), started)
	payload, capture := doc.Payload, envelope
	if scope.Kind == publication.ScopeNamespace {
		// The namespace package's payload is the provider's extract for
		// the namespace, checked by the shared namespace check before
		// anything evaluates it.
		extractors := collector.NamespaceExtractors{}
		if x := impl.Extractor(doc.Header.PayloadVersion); x != nil {
			extractors[collector.PayloadRef{Provider: doc.Header.Provider, Version: doc.Header.PayloadVersion}] = x
		}
		projected, err := doc.ProjectNamespace(projection.Scope{Name: scope.Request.Namespace, UID: scope.Request.NamespaceUID}, extractors)
		if err != nil {
			return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, "ExportFailed", "the namespace capture cannot be disclosed in its namespace's package: "+err.Error())
		}
		if !bytes.Equal(projected.Payload, doc.Payload) {
			payload = projected.Payload
			if capture, err = collector.EncodeEnvelope(doc.Header, payload); err != nil {
				return ctrl.Result{}, err
			}
		}
	}
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	rec := p.record(c)
	var st inTreeStage
	switch err := assessment.Read(filepath.Join(dir, inTreeEvaluated), &st); {
	case errors.Is(err, os.ErrNotExist):
		ev, err := impl.Evaluate(rec.Input(payload))
		var a external.Assessed
		if err == nil {
			a, err = external.AssessInTree(p.Inventory, c.Closed, ev)
		}
		if err != nil {
			log.FromContext(ctx).Info("in-tree provider evaluation failed", "run", run.Name, "provider", p.Provider.Contract, "error", err.Error())
			return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, "ExportFailed",
				fmt.Sprintf("the %s capture could not be evaluated: %s; nothing is published", p.Provider.Contract, truncateMsg(err.Error())))
		}
		st = inTreeStage{PayloadSHA256: digest, Results: a.Results, StaleScopes: a.StaleScopes}
		if err := assessment.Write(filepath.Join(dir, inTreeEvaluated), st); err != nil {
			return ctrl.Result{}, err
		}
	case err != nil:
		return ctrl.Result{}, err
	case st.PayloadSHA256 != digest:
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, v1alpha1.ReasonCaptureLost, "the staged evaluation is not of the staged capture")
	}
	view, err := scopeView(run, r.Assess.Cluster, p.frozenScope(), started, c.Closed, st.StaleScopes, nil)
	if err != nil {
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, "ExportFailed", "the frozen scope view is invalid: "+err.Error())
	}
	rec.View, rec.Results, rec.StaleScopes = view, st.Results, st.StaleScopes
	return r.packageInTree(ctx, run, b, p, c, scope, rec, capture, nil)
}

// publishInTreeUncaptured packages an in-tree run whose collection closed
// without a capture, under the uncaptured rules every record version
// shares (as publishUncaptured does for a registered run): nothing is
// evaluated and every expectation is missing. An incomplete collection is
// a Diagnostic (collector.ReasonCollectionIncomplete); an inventory without
// subjects is an Assessment whose evidence is NoTargets, or Incomplete
// with the host's limitations as stale scopes, never a pass.
func (r *AssessmentRunReconciler) publishInTreeUncaptured(ctx context.Context, run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding, p *inTreePlan, c *inTreeClosure) (ctrl.Result, error) {
	reason := external.ReasonNoSubjects
	if c.Stop != nil {
		reason = string(c.Stop.Reason)
	}
	started := run.Status.Window.Started.Time
	scope := r.recordScope(run, b, p.Inventory, runNamespaceUID(run), started)
	view, err := scopeView(run, r.Assess.Cluster, p.frozenScope(), started, c.Closed, 0, nil)
	if err != nil {
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, "ExportFailed", "the frozen scope view is invalid: "+err.Error())
	}
	rec := p.record(c)
	rec.View, rec.Uncaptured = view, &external.Uncaptured{Reason: reason}
	rec.Results = external.UncapturedAssessment(p.Inventory, reason).Results
	var failure *collector.ContentFailure
	if c.Stop != nil {
		msg := fmt.Sprintf("the %s collection closed without a capture (%s): nothing was evaluated and all %d expected observations are missing",
			p.Provider.Contract, reason, c.Expected)
		for _, l := range c.Limitations {
			msg += "; limitation: " + l
		}
		failure = &collector.ContentFailure{Reason: collector.ReasonCollectionIncomplete, Message: msg}
	}
	log.FromContext(ctx).Info("in-tree provider collection closed without a capture; publishing its package", "run", run.Name,
		"provider", p.Provider.Contract, "reason", reason, "diagnostic", failure != nil)
	return r.packageInTree(ctx, run, b, p, c, scope, rec, nil, failure)
}

// packageInTree writes rec, the run's provider record version 3, beside
// its capture (none when nil) and publishes the package (packageRecord).
// A record that does not read back is never exported.
func (r *AssessmentRunReconciler) packageInTree(ctx context.Context, run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding, p *inTreePlan, c *inTreeClosure,
	scope publication.Scope, rec external.InTreeRecord, capture []byte, failure *collector.ContentFailure) (ctrl.Result, error) {
	ev, err := rec.Derive()
	if err != nil {
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, "ExportFailed", "the frozen scope view cannot record the evaluation: "+err.Error())
	}
	// Encoded compactly: an indented encoding would re-indent the
	// canonical parameters, which the reader refuses.
	raw, err := json.Marshal(rec)
	if err != nil {
		return ctrl.Result{}, err
	}
	raw = append(raw, '\n')
	if _, err := external.ReadInTreeRecord(raw); err != nil {
		return ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, "ExportFailed", "the in-tree provider record does not read back: "+err.Error())
	}
	a := external.Assessed{Results: rec.Results, StaleScopes: rec.StaleScopes}
	rp := recordPackage{Closed: c.Closed, Scope: scope, View: rec.View, Evaluation: ev, Registered: &collector.RegisteredCapture{Capture: capture, Record: raw}, Failure: failure, Coverage: true}
	return r.packageRecord(ctx, run, b, rp, func(d publication.Descriptor) string {
		msg := fmt.Sprintf("%d of %d expected observations attributable after evaluation; %d stale scopes; ", d.Evidence.Attributable, d.Evidence.Expected, d.Evidence.StaleScopes)
		switch {
		case failure != nil:
			msg = fmt.Sprintf("no capture, so nothing was evaluated (%s): 0 of %d expected observations attributable; %d stale scopes; ", failure.Reason, d.Evidence.Expected, d.Evidence.StaleScopes)
		case capture == nil:
			msg = fmt.Sprintf("%d of %d expected observations attributable; %d stale scopes; ", d.Evidence.Attributable, d.Evidence.Expected, d.Evidence.StaleScopes)
		}
		return msg + inTreeMessage(p, c) + resultReasons(p.Inventory, a)
	})
}
