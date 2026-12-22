package controller

import (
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

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// Remote read-only collection in assessment runs
// (add-external-assessment-providers 3.1, design Decisions 9, 10 and 12).
//
// A run whose binding resolves to a registered reporting-only contract
// does not take the Kyverno path. At start the host freezes the
// registration it selects for Collect and derives the collection's
// inventory from targeting, the workloads it lists and the resources the
// verified check definitions declare: each workload's UID, its namespace
// UID, resource, name, state revision (collector.WorkloadState) and the
// checks expected for it, and nothing else. The frozen identity and the
// inventory are staged before anything is dispatched. The collecting
// phase calls external.Collect once, by the run's collection deadline and
// under the host's collection limits, and closes the run with the
// attributed result: the version 3 capture (with the frozen registration)
// and its attribution are staged, the counts, diagnostics and limitations
// reach the run's status. Withheld items are diagnostics and missing
// expectations are missing, never evidence; an incomplete collection
// (malformed result, deadline, provider gone) has no evidence at all.
//
// The result transfer is durable in the run's staging (task 3.2, design
// Decision 13): the checked result reference is recorded before a byte is
// read and the bytes received whenever a read is interrupted
// (external.TransferDir), so a controller that restarts with its staging
// resumes the same immutable result instead of collecting again. A
// successor without the staging (another Pod after a leader change) has
// no frozen plan and ends the run CaptureLost, as for built-in runs; the
// provider's result then expires unacknowledged.
//
// Acknowledgement means durable capture. Staging is per-Pod working
// storage, not durable capture, so the host acknowledges a result only
// once the package that retains its capture is durably published
// (assessment_external_eval.go). A run that ends without that package,
// or retains only a projection, never acknowledges its result: the
// provider releases it when its handoff window ends (expires_at), the
// closure records when. A closure without a capture publishes a
// Diagnostic package (publishUncaptured).
//
// Without ExternalCollection (no --external-provider-client-cert-dir)
// nothing here runs and every binding takes the Kyverno path unchanged.

// ExternalCollection lets assessment runs collect from registered external
// providers. Nil disables it.
type ExternalCollection struct {
	Catalog *ProviderCatalog
	// Dialer reaches the frozen source endpoint. Its Registration reader
	// defaults to Catalog.Reader.
	Dialer *external.Dialer
	// CombinedEvidence writes combined packages for retrieved scans
	// narrower than their run (ExternalProviders.CombinedEvidence,
	// assessment_combined.go). Off, such runs keep the interim
	// ScanScopeNarrower limitation, exactly as the reading release (0.6.0)
	// closes them.
	CombinedEvidence bool
}

const (
	// ReasonEvaluationUnavailable ends a run whose registered provider
	// capture could not be evaluated: the registration allows no
	// evaluation, or its evaluator endpoint is unavailable, incompatible
	// or failed. Nothing is published or acknowledged.
	ReasonEvaluationUnavailable = "EvaluationUnavailable"
	// ReasonCollectionIncomplete is the Diagnostic package reason of a
	// run whose registered provider collection closed without a capture
	// (incomplete, or no subjects): nothing is evaluated, every expected
	// observation is missing, and the package is published as a
	// Diagnostic under the built-in incomplete/diagnostic contract; the
	// run is never presented as complete or evaluated.
	ReasonCollectionIncomplete = collector.ReasonCollectionIncomplete
	// ReasonProviderUnavailable ends a run before collection: the
	// registered provider its content names cannot be selected for it.
	ReasonProviderUnavailable = "ProviderUnavailable"

	externalStaged   = "external.json"
	externalClosed   = "external-closed.json"
	externalCaptured = "external-capture.json"
	// externalTransfer is the directory of the result transfer.
	externalTransfer = "external-transfer"
)

// externalPlan is what a registered provider run freezes at start, before
// dispatch.
type externalPlan struct {
	Contract  string                   `json:"contract"`
	Frozen    external.Frozen          `json:"frozen"`
	Bundle    v1alpha1.BundleReference `json:"bundle"`
	Inventory external.Inventory       `json:"inventory"`
	// Limitations are the host's: what the inventory could not include.
	Limitations []string `json:"limitations,omitempty"`
	// Binding is the binding revision the plan was resolved for.
	Binding targeting.ObjectRevision `json:"binding"`
	// Subjects are the expected-evidence subjects of the binding's
	// contributions in the scope's namespaces, and Stale its resolution
	// errors: with the inventory they are the host's frozen scope view
	// (3.3).
	Subjects []targeting.EvidenceSubject `json:"subjects"`
	Stale    []targeting.StaleScope      `json:"stale,omitempty"`
	// Checks are the contributions' verified check definitions, which
	// evaluation sends with the payload.
	Checks []external.CheckDefinition `json:"checks"`
	// CheckRevisions are the contributions' revisions by check name, an
	// input of the run's applicability basis (assessment_applicability.go).
	CheckRevisions map[string]string `json:"checkRevisions,omitempty"`

	// applicability is the canonical applicability inputs of the plan,
	// which the run's start records. It is not staged.
	applicability *applicabilityInputs
}

// expected is the number of the inventory's expected observations.
func (p *externalPlan) expected() int { return p.Inventory.Expectations() }

// externalClosure is a closed external collection.
type externalClosure struct {
	Closed   time.Time      `json:"closed"`
	Expected int            `json:"expected"`
	Stop     *external.Stop `json:"stop,omitempty"`
	external.Attribution
	// Limitations are the host's, then the provider's.
	Limitations []string `json:"limitations,omitempty"`
	// CaptureSHA256 is the digest of the staged capture document; empty
	// when the collection is incomplete or had nothing to collect.
	CaptureSHA256 string `json:"captureSha256,omitempty"`
	// Scan is the run's scan disposition at closure, which the package
	// records; nil when the binding has no scan block.
	Scan *publication.ScanDisposition `json:"scan,omitempty"`
	// ScanLimitation is what the scan leaves incomplete: a scan revoked
	// after its reservation, or a retrieved result narrower than the
	// inventory. The package records it as a stale scope.
	ScanLimitation *scanLimitation `json:"scanLimitation,omitempty"`
	// ScanPartition is the part of the inventory a retrieved scan result
	// was attributed within (external.ScanPartition), which its capture
	// is projected to; nil when the capture is not a scan's result.
	ScanPartition *external.Inventory `json:"scanPartition,omitempty"`
	// Result identifies the captured result at the provider, for its
	// acknowledgement once the capture is durable; nil when there is no
	// capture.
	Result *externalResult `json:"result,omitempty"`
}

// externalResult is a captured result's reference: what Acknowledge
// sends, and when the provider may release it unacknowledged.
type externalResult struct {
	ID        string    `json:"id"`
	SizeBytes uint64    `json:"sizeBytes"`
	SHA256    string    `json:"sha256"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// plan resolves b with provider selection and, when it names a registered
// reporting-only contract, freezes the registration and derives the
// inventory. It returns nil for every other binding (the Kyverno path) and
// a SelectionError when the contract cannot be selected for collection.
// It also returns the binding's profile, whose selection the run freezes.
func (x *ExternalCollection) plan(ctx context.Context, r *AssessmentReconciler, b *v1alpha1.ComplianceBinding, namespaceUID string) (*externalPlan, *v1alpha1.ComplianceProfile, *provider.SelectionError, error) {
	return x.resolvePlan(ctx, r, b, namespaceUID, false)
}

// presentPlan is the plan a full-binding run of b starting now would
// freeze, with the registration selected by identity only
// (external.Catalog.ResolveIdentity): readiness, probe age and allowed
// capabilities never decide it. The current derivation of a
// reporting-only binding (assessment_lastassessment.go) compares its
// applicability inputs with the ones a run recorded. It starts nothing
// and contacts no provider. It also returns the binding's profile.
func (x *ExternalCollection) presentPlan(ctx context.Context, r *AssessmentReconciler, b *v1alpha1.ComplianceBinding) (*externalPlan, *v1alpha1.ComplianceProfile, *provider.SelectionError, error) {
	return x.resolvePlan(ctx, r, b, "", true)
}

// resolvePlan is plan, and presentPlan when identityOnly is set.
func (x *ExternalCollection) resolvePlan(ctx context.Context, r *AssessmentReconciler, b *v1alpha1.ComplianceBinding, namespaceUID string, identityOnly bool) (*externalPlan, *v1alpha1.ComplianceProfile, *provider.SelectionError, error) {
	s, err := (&BindingReconciler{Client: r.Client, Content: r.Content, Cluster: r.Cluster, Providers: x.Catalog}).resolveInput(ctx, b)
	if err != nil || s.content == nil {
		return nil, nil, nil, err
	}
	var cat *external.Catalog
	if identityOnly {
		if cat, err = x.Catalog.Catalog(ctx); err != nil {
			return nil, nil, nil, err
		}
		s.in.Selector = cat.IdentitySelector()
	}
	res := targeting.Resolve(s.in)
	if len(res.Bindings) != 1 || !res.Bindings[0].Registered {
		return nil, nil, nil, nil
	}
	br := res.Bindings[0]
	contract := s.content.Bundle.Provider
	var sel external.Selected
	var serr *provider.SelectionError
	if identityOnly {
		sel, serr = cat.ResolveIdentity(contract)
	} else {
		sel, serr, err = x.Catalog.Resolve(ctx, contract, v1alpha1.ProviderCapabilityCollect)
	}
	switch {
	case err != nil:
		return nil, nil, nil, err
	case serr != nil:
		return nil, nil, serr, nil
	case sel.External == nil:
		return nil, nil, nil, nil
	}
	if len(br.Contributions) == 0 {
		msg := "the binding resolves no check of " + contract
		if len(br.Errors) > 0 {
			msg += ": " + br.Errors[0].Message
		}
		return nil, nil, &provider.SelectionError{Reason: provider.ReasonProviderUnavailable, Message: msg}, nil
	}
	p := &externalPlan{Contract: contract, Frozen: *sel.External, Bundle: s.content.Bundle.Ref(), Binding: br.Binding}
	if p.Inventory, p.Limitations, err = r.externalInventory(ctx, br, s.content, namespaceUID); err != nil {
		return nil, nil, nil, err
	}
	if err := p.freezeView(br, s.content, namespaceUID); err != nil {
		return nil, nil, nil, err
	}
	p.CheckRevisions = map[string]string{}
	for _, ct := range br.Contributions {
		p.CheckRevisions[ct.Policy] = ct.Revision
	}
	in, err := reportingApplicability(b, s.profile, s.in.Namespaces, p.applicabilitySource())
	if err != nil {
		return nil, nil, nil, err
	}
	p.applicability = &in
	return p, s.profile, nil, nil
}

// freezeView records the subjects, stale scopes and check definitions of
// br's contributions: one subject per contribution and scope namespace,
// expecting the resources its check definition declares.
func (p *externalPlan) freezeView(br targeting.BindingResult, c *targeting.Content, namespaceUID string) error {
	var err error
	p.Subjects, p.Stale, p.Checks, err = freezeSubjects(br, c, namespaceUID)
	return err
}

// freezeSubjects is the frozen view of br's contributions that every
// reporting-only run records, registered or in-tree: its subjects, its
// resolution errors as stale scopes, and its verified check definitions
// (externalPlan.freezeView).
func freezeSubjects(br targeting.BindingResult, c *targeting.Content, namespaceUID string) ([]targeting.EvidenceSubject, []targeting.StaleScope, []external.CheckDefinition, error) {
	p := struct {
		Subjects []targeting.EvidenceSubject
		Stale    []targeting.StaleScope
		Checks   []external.CheckDefinition
	}{Subjects: []targeting.EvidenceSubject{}, Checks: []external.CheckDefinition{}}
	for _, e := range br.Errors {
		p.Stale = append(p.Stale, targeting.StaleScope{Binding: br.Binding, Policy: e.Policy, Reason: e.Reason, Message: e.Message})
	}
	kinds := map[string]string{}
	for _, bp := range c.Bundle.Policies {
		kinds[bp.Name] = bp.Kind
	}
	for _, ct := range br.Contributions {
		src := c.Policies[ct.Policy]
		def, err := json.Marshal(src.Manifest)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("check %s: %w", ct.Policy, err)
		}
		if !slices.ContainsFunc(p.Checks, func(d external.CheckDefinition) bool { return d.Name == ct.Policy }) {
			p.Checks = append(p.Checks, external.CheckDefinition{Kind: kinds[ct.Policy], Name: ct.Policy, Definition: def})
		}
		var resources []string
		for _, gvr := range src.Resources {
			resources = append(resources, gvr.Group+"/"+gvr.Version+"/"+gvr.Resource)
		}
		slices.Sort(resources)
		for _, ns := range br.Targets {
			if namespaceUID != "" && string(ns.UID) != namespaceUID {
				continue
			}
			p.Subjects = append(p.Subjects, targeting.EvidenceSubject{Cluster: ct.Cluster, Namespace: ns.Name, NamespaceUID: ns.UID,
				BindingName: ct.Binding.Name, BindingUID: ct.Binding.UID, Revision: ct.Revision, EnginePolicy: targeting.PolicyName(ct),
				LogicalPolicy: ct.Policy, Mode: ct.Mode, Checks: []string{}, Resources: resources, ProfileName: ct.Profile.Name,
				ProfileUID: ct.Profile.UID, ProfileGeneration: ct.Profile.Generation, BundleName: ct.BundleName, BundleDigest: ct.BundleDigest,
				ConfigurationDigest: ct.ConfigurationDigest, SourceDigest: src.SourceDigest})
		}
	}
	slices.SortFunc(p.Subjects, func(a, b targeting.EvidenceSubject) int {
		return strings.Compare(string(a.NamespaceUID)+"/"+a.LogicalPolicy, string(b.NamespaceUID)+"/"+b.LogicalPolicy)
	})
	slices.SortFunc(p.Checks, func(a, b external.CheckDefinition) int { return strings.Compare(a.Name, b.Name) })
	return p.Subjects, p.Stale, p.Checks, nil
}

// externalInventory derives the frozen inventory of br's contributions
// (design Decision 9, owner decision 6c): the scope is br's target
// namespaces (only namespaceUID for a namespace run), and each workload of
// a resource a check definition declares is a subject expecting exactly
// the checks that declare it. A resource the controller does not list is
// a limitation; such checks have no expectation, never a pass.
func (r *AssessmentReconciler) externalInventory(ctx context.Context, br targeting.BindingResult, c *targeting.Content, namespaceUID string) (external.Inventory, []string, error) {
	inv, limits, _, err := r.reportingInventory(ctx, br, c, namespaceUID)
	return inv, limits, err
}

// reportingInventory is the host-frozen workload inventory of a
// reporting-only run, registered or in-tree (externalInventory), and the
// listed workloads it was derived from, which the container inventory of
// an in-tree provider that declares it is frozen from (assessment_intree.go).
func (r *AssessmentReconciler) reportingInventory(ctx context.Context, br targeting.BindingResult, c *targeting.Content, namespaceUID string) (external.Inventory, []string, []collector.ListedObject, error) {
	inv := external.Inventory{Scope: provider.Scope{Cluster: r.Cluster, Namespaces: []provider.Namespace{}}, Subjects: []external.Subject{}}
	targets := slices.Clone(br.Targets)
	slices.SortFunc(targets, func(a, b targeting.NamespaceRef) int { return strings.Compare(a.Name, b.Name) })
	for _, ns := range targets {
		if namespaceUID == "" || string(ns.UID) == namespaceUID {
			inv.Scope.Namespaces = append(inv.Scope.Namespaces, provider.Namespace{Name: ns.Name, UID: string(ns.UID)})
		}
	}
	checks := map[string][]string{} // resource -> checks
	kinds := map[string]bool{}
	for _, ct := range br.Contributions {
		src, ok := c.Policies[ct.Policy]
		if !ok {
			return external.Inventory{}, nil, nil, fmt.Errorf("binding %s: bundle %s@%s has no check %q", br.Binding.Name, c.Bundle.Name, c.Bundle.Digest, ct.Policy)
		}
		for _, gvr := range src.Resources {
			res := gvr.Group + "/" + gvr.Version + "/" + gvr.Resource
			if !slices.Contains(checks[res], ct.Policy) {
				checks[res] = append(checks[res], ct.Policy)
			}
		}
		for _, bp := range c.Bundle.Policies {
			if bp.Name == ct.Policy && bp.Kind != "" {
				kinds[bp.Kind] = true
			}
		}
	}
	inv.CheckKinds = sortedKeys(kinds)
	listed, limits, err := r.listWorkloads(ctx, inv.Scope, sortedKeys(checks))
	if err != nil {
		return external.Inventory{}, nil, nil, err
	}
	for _, o := range listed {
		md := assessment.Map(o.Object["metadata"])
		want := slices.Clone(checks[o.Resource])
		slices.Sort(want)
		inv.Subjects = append(inv.Subjects, external.Subject{UID: assessment.Str(md["uid"]), NamespaceUID: o.NamespaceUID, Resource: o.Resource,
			Name: assessment.Str(md["name"]), Revision: collector.WorkloadState(o.Object), Checks: want})
	}
	slices.SortFunc(inv.Subjects, func(a, b external.Subject) int {
		return strings.Compare(a.NamespaceUID+"/"+a.Resource+"/"+a.Name, b.NamespaceUID+"/"+b.Resource+"/"+b.Name)
	})
	return inv, limits, listed, nil
}

// startExternal freezes a registered provider run: destination, frozen
// registration and inventory are staged before anything is dispatched.
func (r *AssessmentRunReconciler) startExternal(ctx context.Context, run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding, p *externalPlan, profile *v1alpha1.ComplianceProfile, now time.Time) (ctrl.Result, error) {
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
	// The scan is frozen in the same step (design 4D); an Authorized scan
	// that will be dispatched stages its input. A scan that is not
	// performed adds no limitation: the package's scan disposition records
	// it (owner decision 2026-12-04).
	scan, err := r.freezeScan(ctx, run, b, p)
	if err != nil {
		return ctrl.Result{}, err
	}
	if err := os.MkdirAll(r.staging(run), 0o700); err != nil {
		return ctrl.Result{}, err
	}
	if err := assessment.Write(filepath.Join(r.staging(run), externalStaged), p); err != nil {
		return ctrl.Result{}, err
	}
	if scan != nil && scan.input != nil {
		if err := r.stageScanInput(run, scan.input); err != nil {
			return ctrl.Result{}, err
		}
	}
	// The selected reporting-only bundle is the run's content: frozen now,
	// and exported and replayed only from this copy. Nothing is applied.
	if err := r.freezeContent(ctx, run, collector.CaptureV2{}, &p.Bundle); err != nil {
		return ctrl.Result{}, err
	}
	// The profile's selection is frozen with it: the package of format v2
	// content is exported for the named baseline that the profile selected
	// when the run started (a registered capture records none).
	if err := r.freezeSelection(run, profile); err != nil {
		return ctrl.Result{}, err
	}
	nsUID := runNamespaceUID(run)
	scope := r.externalScope(run, b, p, now)
	run.Status.Phase = v1alpha1.RunCollecting
	run.Status.Binding = &v1alpha1.ResolvedBinding{Name: b.Name, UID: string(b.UID)}
	run.Status.BindingConfiguration = bindingConfiguration(b)
	if run.Status.Applicability == nil {
		// Recorded once, from the frozen plan, before anything is
		// dispatched (assessment_applicability.go).
		if run.Status.Applicability, err = p.applicabilityRecord(b); err != nil {
			return ctrl.Result{}, err
		}
		if run.Spec.Scope == v1alpha1.RunScopeBinding {
			r.Assess.continuity.started(string(run.UID), string(b.UID), run.Status.Applicability, now)
		}
	}
	run.Status.Scope = &v1alpha1.FrozenScope{ClusterID: r.Assess.Cluster, NamespaceUID: nsUID, NamespaceCount: int32(len(scope.NamespaceUIDs)), Revision: scope.Revision, SHA256: scope.Digest()}
	run.Status.Window = &v1alpha1.CaptureWindow{Started: metav1.NewTime(now)}
	msg := fmt.Sprintf("collecting %d expected observations from registration %s (%s)", p.expected(), p.Frozen.Registration, p.Contract)
	if len(p.Limitations) > 0 {
		msg = truncateMsg(p.Limitations[0])
	}
	meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionEvidenceComplete, Status: metav1.ConditionUnknown, Reason: "Collecting", Message: msg})
	if scan != nil {
		// The phase deadlines are frozen with the scan (design 4K).
		if _, ct, _, err := bindingDurations(b); err == nil {
			freezeScanDeadlines(scan.status, run.Status.Window.Started.Time, ct)
		}
		recordScanFreeze(run, scan)
	}
	if err := r.Client.Status().Update(ctx, run); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: time.Second}, nil
}

// collectExternal is the collecting phase of a registered provider run:
// one bounded collection against the staged inventory, then closure. It
// returns handled false when the run is not one.
func (r *AssessmentRunReconciler) collectExternal(ctx context.Context, run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding) (bool, ctrl.Result, error) {
	dir := r.staging(run)
	var p externalPlan
	switch err := assessment.Read(filepath.Join(dir, externalStaged), &p); {
	case errors.Is(err, os.ErrNotExist):
		return false, ctrl.Result{}, nil
	case err != nil:
		return true, ctrl.Result{}, err
	}
	var closed externalClosure
	switch err := assessment.Read(filepath.Join(dir, externalClosed), &closed); {
	case err == nil:
		// Closed before a crash: record the same closure.
		res, err := r.finishExternal(ctx, run, b, &p, &closed)
		return true, res, err
	case !errors.Is(err, os.ErrNotExist):
		return true, ctrl.Result{}, err
	}
	x := r.Assess.External
	if x == nil {
		// External collection was disabled after the run started.
		return true, ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionScoped, ReasonProviderUnavailable,
			"registered external providers are no longer enabled on this controller; the run's frozen registration is not contacted")
	}
	if x.CombinedEvidence {
		// A combined closure staged before a restart is finished as it
		// was closed (assessment_combined.go). Without the writer setting
		// it is not read, exactly as the reading release ignores it.
		var cc combinedClosure
		switch err := assessment.Read(filepath.Join(dir, combinedClosed), &cc); {
		case err == nil:
			res, err := r.finishCombined(ctx, run, b, &p, &cc)
			return true, res, err
		case !errors.Is(err, os.ErrNotExist):
			return true, ctrl.Result{}, err
		}
	}
	_, timeout, _, err := bindingDurations(b)
	if err != nil {
		return true, ctrl.Result{}, err
	}
	legacy := run.Status.Window.Started.Add(timeout)
	// An authorized scan runs its eligibility and scan phases before
	// collection, never from Collect or Evaluate (assessment_scan.go,
	// assessment_scan_phase.go). The collection window follows the scan.
	if res, wait, err := r.advanceScan(ctx, run, b, x, &p, legacy); wait || err != nil {
		return true, res, err
	}
	st := run.Status.Scan
	deadline := collectionDeadline(st, legacy)
	closed = externalClosure{Expected: p.expected(), Limitations: slices.Clone(p.Limitations), Scan: scanDisposition(run)}
	var c *external.Collection
	switch {
	case scanAuthorized(st) && st.State == v1alpha1.RunScanRetrieved:
		// The retrieved scan result is the run's collection result: no
		// Collect is sent, and it is attributed against the frozen
		// inventory, which stays the denominator, within the scan's
		// authorized scope only: what the provider reports outside it is
		// withheld (design 4K; add-narrow-scan-combined-evidence 2.1).
		ref, payload, err := r.retrievedScan(run)
		var part external.Inventory
		if err == nil {
			part, err = r.scanPartition(run, &p)
		}
		if err == nil {
			c, err = external.ScanCollection(p.Frozen, p.Inventory, part, ref, payload)
		}
		if err != nil {
			return true, ctrl.Result{}, r.fail(ctx, run, v1alpha1.ConditionPublished, v1alpha1.ReasonCaptureLost,
				"the retrieved scan result is no longer staged as it was verified: "+truncate(err.Error()))
		}
		if scanPart, existingPart, ok := combinedPartitions(&p, part); ok && x.CombinedEvidence {
			// A scan narrower than its run, with the writer setting: the
			// run collects existing evidence for its other expectations
			// and publishes a combined package (assessment_combined.go).
			res, err := r.collectCombined(ctx, run, b, x, &p, c, scanPart, existingPart, deadline)
			return true, res, err
		}
		closed.ScanPartition = &part
		if closed.ScanLimitation = narrowerScan(&p, part); closed.ScanLimitation != nil {
			closed.Scan.Reason = v1alpha1.ReasonScanScopeNarrower
		}
	case len(p.Inventory.Subjects) > 0:
		// Existing evidence, assessed under the normal freshness rules and
		// never attributed to a scan that did not complete.
		closed.ScanLimitation = revokedScan(st)
		if st != nil && st.Deadlines != nil && st.Deadlines.Collection != nil && !r.now().Before(deadline) {
			// The scan run's collection window passed while the controller
			// was away: a reconciliation delay never extends it.
			c = &external.Collection{Stop: &external.Stop{Reason: external.StopDeadline,
				Message: "the collection window ended at " + deadline.UTC().Format(time.RFC3339) + " before the collection started; it is never extended"}}
			break
		}
		d := *x.Dialer
		if d.Registration == nil {
			d.Registration = x.registration
		}
		if c, err = external.Collect(ctx, &d, p.Frozen, p.Inventory, r.Assess.collectionLimits(b), deadline,
			external.TransferDir(filepath.Join(dir, externalTransfer))); err != nil {
			// The host context ended (leadership loss, shutdown): only the
			// transfer is recorded, and a successor with this staging
			// resumes it.
			return true, ctrl.Result{}, err
		}
	default:
		closed.ScanLimitation = revokedScan(st)
	}
	if closed.ScanLimitation != nil {
		closed.Limitations = append(closed.Limitations, closed.ScanLimitation.String())
	}
	if c != nil {
		closed.Stop, closed.Attribution = c.Stop, c.Attribution
		if c.Stop != nil {
			closed.Limitations = append(closed.Limitations, c.Stop.Limitation(p.Contract))
		} else {
			closed.Limitations = append(closed.Limitations, c.Limitations...)
			sum := sha256.Sum256(c.Capture)
			closed.CaptureSHA256 = hex.EncodeToString(sum[:])
			closed.Result = &externalResult{ID: c.Result.GetResultId(), SizeBytes: c.Result.GetSizeBytes(), SHA256: c.Result.GetSha256(),
				ExpiresAt: c.Result.GetExpiresAt().AsTime().UTC()}
			if err := writeFileAtomic(filepath.Join(dir, externalCaptured), c.Capture); err != nil {
				return true, ctrl.Result{}, err
			}
		}
	}
	// The closure is the evaluation time: rounded up to the second, so
	// evidence observed during the collection is never after it.
	closed.Closed = r.now()
	if r.Now == nil && closed.Closed.Before(time.Now()) {
		closed.Closed = closed.Closed.Add(time.Second)
	}
	if err := assessment.Write(filepath.Join(dir, externalClosed), closed); err != nil {
		return true, ctrl.Result{}, err
	}
	res, err := r.finishExternal(ctx, run, b, &p, &closed)
	return true, res, err
}

// registration reads a registration as it is now, nil when it is gone.
func (x *ExternalCollection) registration(ctx context.Context, name string) (*v1alpha1.AssessmentProvider, error) {
	ap := &v1alpha1.AssessmentProvider{}
	switch err := x.Catalog.Reader.Get(ctx, client.ObjectKey{Name: name}, ap); {
	case apierrors.IsNotFound(err):
		return nil, nil
	case err != nil:
		return nil, err
	}
	return ap, nil
}

// externalSummary is the evidence summary of a closure. Collection
// computes no outcomes: every expectation's outcome is Unknown until its
// evaluation (3.3).
func externalSummary(c *externalClosure) v1alpha1.AssessmentSummary {
	ev := v1alpha1.EvidenceSummary{Expected: int32(c.Expected), Missing: int32(c.Expected)}
	if c.Stop == nil {
		ev.Missing = int32(len(c.Missing))
		ev.Attributable = ev.Expected - ev.Missing
		ev.Rejected = int32(c.Withheld)
	}
	switch {
	case c.Expected == 0 && c.Stop == nil && len(c.Limitations) == 0:
		ev.Completeness = v1alpha1.EvidenceCompleteness(publication.NoTargets)
	case c.Stop == nil && ev.Missing == 0 && len(c.Limitations) == 0:
		ev.Completeness = v1alpha1.EvidenceCompleteness(publication.Complete)
	default:
		ev.Completeness = v1alpha1.EvidenceCompleteness(publication.Incomplete)
	}
	return v1alpha1.AssessmentSummary{Evidence: ev, Outcomes: v1alpha1.OutcomeCounts{Unknown: int32(c.Expected)}, Export: v1alpha1.ExportState(publication.ExportDiagnostic)}
}

// externalMessage is the closure's bounded evidence message: counts, then
// the diagnostics and limitations. Diagnostics locate items and never
// repeat provider-supplied identifiers or details.
func externalMessage(p *externalPlan, c *externalClosure) string {
	var b strings.Builder
	switch {
	case c.Stop != nil:
		fmt.Fprintf(&b, "collection from registration %s is incomplete (%s): 0 of %d expected observations attributable", p.Frozen.Registration, c.Stop.Reason, c.Expected)
	default:
		fmt.Fprintf(&b, "%d of %d expected observations attributable from registration %s; %d missing, %d items withheld",
			c.Expected-len(c.Missing), c.Expected, p.Frozen.Registration, len(c.Missing), c.Withheld)
		if c.CaptureSHA256 != "" {
			fmt.Fprintf(&b, "; capture sha256:%s", c.CaptureSHA256)
		}
	}
	for _, d := range c.Diagnostics {
		fmt.Fprintf(&b, "; %s %s: %s", d.Reason, d.Item, d.Message)
	}
	if c.DiagnosticsOmitted > 0 {
		fmt.Fprintf(&b, "; %d more diagnostics", c.DiagnosticsOmitted)
	}
	for _, l := range c.Limitations {
		fmt.Fprintf(&b, "; limitation: %s", l)
	}
	return truncateMsg(b.String())
}

// finishExternal records a closure in the run's status and continues to
// evaluation (assessment_external_eval.go). A closure without a capture
// (an incomplete collection, or an inventory without subjects) has nothing
// to evaluate: it publishes a Diagnostic package that records the missing
// capture (publishUncaptured), and no result is acknowledged.
func (r *AssessmentRunReconciler) finishExternal(ctx context.Context, run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding, p *externalPlan, c *externalClosure) (ctrl.Result, error) {
	sum := externalSummary(c)
	closed := metav1.NewTime(c.Closed)
	if run.Status.Window != nil {
		run.Status.Window.Closed = &closed
	}
	run.Status.Summary = &sum
	evidence := metav1.ConditionFalse
	if sum.Evidence.Completeness == v1alpha1.EvidenceCompleteness(publication.Complete) {
		evidence = metav1.ConditionTrue
	}
	msg := externalMessage(p, c)
	meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionEvidenceComplete, Status: evidence, Reason: string(sum.Evidence.Completeness), Message: msg})
	log.FromContext(ctx).Info("registered provider collection closed", "run", run.Name, "registration", p.Frozen.Registration,
		"completeness", sum.Evidence.Completeness, "expected", c.Expected, "missing", sum.Evidence.Missing, "withheld", c.Withheld, "diagnostics", len(c.Diagnostics))
	if c.Result == nil || c.CaptureSHA256 == "" {
		return r.publishUncaptured(ctx, run, b, p, c)
	}
	return r.evaluateExternal(ctx, run, b, p, c)
}

// writeFileAtomic writes data to path through a temporary file.
func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
