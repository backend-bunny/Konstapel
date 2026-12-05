package controller

// Scan freeze and dispatch (add-external-assessment-providers task 4.1.2;
// design 4C-4F and the owner's minInterval decision of 2026-12-04, 4E).
//
// A ComplianceBinding's spec.assessment.scan authorizes scans; a provider
// registration that allows Scan only makes them available. When a
// registered provider run freezes its content, selection and inventory, it
// also freezes its scan (freezeScan): the authorization result, the exact
// registration and contract, the checks, the limits and the effective scope
// (the binding's targets AND the scan selector, only the request's
// namespace for a request run) with its namespace UIDs and workload
// identities, as the canonical scan input version 1 staged with the run
// (scan/input.json) and its digest. NotAuthorized and Refused scans collect
// existing evidence as before, with no limitation: a scan that is not
// performed never makes attributable, fresh evidence incomplete (owner
// decision 2026-12-04). The package records what became of the scan in its
// informational scan disposition (scanDisposition).
//
// Scan dispatch is gated (owner decision 2026-12-04): until polling,
// cancellation and result retrieval exist (task 4.3), a controller sends no
// Start unless it runs with the experimental --experimental-scan-dispatch
// flag (ProviderCatalog.ScanDispatch). With the gate off the freeze is the
// same, so authorization stays distinct from availability, and an
// Authorized scan is recorded NotPerformed (DispatchUnavailable) at once:
// nothing is staged, reserved or sent.
//
// With the gate on, an Authorized scan is dispatched before collection,
// never from Collect or Evaluate (dispatchScan). Every reconcile that may
// send Start re-reads the binding and the registration first: revocation,
// narrowing or a disabled provider ends the scan Revoked and nothing more
// is sent. The binding's minInterval reservation
// (status.assessment.scanReservation) is taken with a resourceVersion
// precondition before the first Start, measured on the
// controller's wall clock between persisted reservations for every trigger;
// a run held back by another run's reservation waits (Pending,
// nextEligibleAt) within its own collection deadline, which waiting never
// extends, and otherwise records the scan NotPerformed and assesses
// existing evidence under the normal freshness rules. A reservation is also
// replaced only once its scan is known to have stopped at the provider, or
// a compliance administrator acknowledged that it is not
// (assessment_scan_termination.go, owner decision 2026-12-05). The run records its
// reservation once (status.scan.dispatch: reservedAt and the scan deadline,
// reservedAt + timeout), then sends Start under its one ScanKey {run UID,
// registration UID, revision, inputDigest} with the staged bytes and that
// deadline, and records the operation ID as soon as Start returns. A lost
// response is retried with the same key, input and deadline; nothing ever
// takes a second reservation or another key. Polling, cancellation and the
// scan's result are task 4.3: until then a dispatched scan's result is not
// read, the run collects existing evidence after Start, and the scan is
// reported started, never completed.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/targeting"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

const (
	// scanInputStaged is the run's staged canonical scan input.
	scanInputStaged = "scan/input.json"
	// Scan limit defaults (design 4B), applied when a block omits them.
	defaultScanTimeout     = 2 * time.Hour
	defaultScanMinInterval = 24 * time.Hour
	defaultScanMaxAttempts = 3
	// scanCallTimeout bounds one Describe or Start exchange.
	scanCallTimeout = 30 * time.Second
	// scanStartRetry is the wait before a Start whose response was lost or
	// whose provider was unreachable is sent again, with the same key.
	scanStartRetry = 5 * time.Second
)

// operationID is the identity status.scan.operation records (the CRD's
// pattern, at most 253 bytes).
var operationID = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._:-]*[A-Za-z0-9])?$`)

// dialer is the dialer of registered endpoints, reading registrations
// through the catalog.
func (x *ExternalCollection) dialer() *external.Dialer {
	d := *x.Dialer
	if d.Registration == nil {
		d.Registration = x.registration
	}
	return &d
}

// scanFreeze is a run's frozen scan: its status.scan settings, the
// canonical input of an Authorized scan that will be dispatched and the
// explanation.
type scanFreeze struct {
	status  *v1alpha1.RunScanStatus
	input   []byte
	message string
}

// dispatchUnavailable is the ScanDispatched message of an Authorized scan
// that this controller does not dispatch.
const dispatchUnavailable = "scan not performed: this controller does not dispatch scans (scan dispatch is off unless the controller runs with the experimental --experimental-scan-dispatch flag, until scan completion is accepted); the authorization is unchanged, nothing was reserved or sent, and existing evidence is assessed under the normal freshness rules"

// scanDispatchEnabled reports whether the controller dispatches scans.
func (x *ExternalCollection) scanDispatchEnabled() bool {
	return x != nil && x.Catalog != nil && x.Catalog.ScanDispatch
}

// runTrigger is the run's trigger type; absent is Manual.
func runTrigger(run *v1alpha1.AssessmentRun) v1alpha1.TriggerType {
	if run.Spec.Trigger == nil {
		return v1alpha1.TriggerManual
	}
	return run.Spec.Trigger.Type
}

func scanBlock(b *v1alpha1.ComplianceBinding) *v1alpha1.ScanAuthorization {
	if b == nil || b.Spec.Assessment == nil {
		return nil
	}
	return b.Spec.Assessment.Scan
}

// scanTriggers are the block's triggers, [Scheduled] when omitted.
func scanTriggers(s *v1alpha1.ScanAuthorization) []v1alpha1.TriggerType {
	if len(s.Triggers) == 0 {
		return []v1alpha1.TriggerType{v1alpha1.TriggerScheduled}
	}
	return s.Triggers
}

// scanLimits are the block's limits with their defaults.
func scanLimits(s *v1alpha1.ScanAuthorization) (v1alpha1.FrozenScanLimits, time.Duration, time.Duration, error) {
	l := v1alpha1.FrozenScanLimits{Timeout: v1alpha1.Duration(defaultScanTimeout.String()), MinInterval: v1alpha1.Duration(defaultScanMinInterval.String()),
		MaxAttempts: defaultScanMaxAttempts}
	if s.Limits != nil {
		if s.Limits.Timeout != "" {
			l.Timeout = s.Limits.Timeout
		}
		if s.Limits.MinInterval != "" {
			l.MinInterval = s.Limits.MinInterval
		}
		if s.Limits.MaxAttempts != nil {
			l.MaxAttempts = *s.Limits.MaxAttempts
		}
	}
	timeout, err1 := time.ParseDuration(string(l.Timeout))
	interval, err2 := time.ParseDuration(string(l.MinInterval))
	switch {
	case err1 != nil || err2 != nil:
		return l, 0, 0, fmt.Errorf("invalid scan limits: %w", errors.Join(err1, err2))
	case timeout <= 0 || timeout > 24*time.Hour || interval < time.Hour || l.MaxAttempts < 1 || l.MaxAttempts > providerkit.MaxScanAttempts:
		return l, 0, 0, fmt.Errorf("scan limits timeout %s, minInterval %s and maxAttempts %d are outside their bounds", timeout, interval, l.MaxAttempts)
	}
	return l, timeout, interval, nil
}

// frozenDurations parses a frozen scan's limits.
func frozenDurations(st *v1alpha1.RunScanStatus) (timeout, interval time.Duration, err error) {
	if st.Limits == nil {
		return 0, 0, errors.New("the scan has no frozen limits")
	}
	if timeout, err = time.ParseDuration(string(st.Limits.Timeout)); err != nil {
		return 0, 0, err
	}
	interval, err = time.ParseDuration(string(st.Limits.MinInterval))
	return timeout, interval, err
}

// scanNamespace is one namespace of a scan's effective scope.
type scanNamespace struct {
	name, uid, revision string
}

// scanNamespaces are the namespaces of scope (the run's frozen target
// namespaces) that the scan selector selects on their live labels, with
// their state revisions, sorted by UID. A namespace that is gone, replaced
// or being deleted is not in the scope.
func (r *AssessmentRunReconciler) scanNamespaces(ctx context.Context, scope []provider.Namespace, sel labels.Selector) ([]scanNamespace, error) {
	var out []scanNamespace
	for _, n := range scope {
		ns := &corev1.Namespace{}
		switch err := r.Client.Get(ctx, client.ObjectKey{Name: n.Name}, ns); {
		case apierrors.IsNotFound(err):
			continue
		case err != nil:
			return nil, err
		}
		if string(ns.UID) != n.UID || !ns.DeletionTimestamp.IsZero() || !sel.Matches(labels.Set(ns.Labels)) {
			continue
		}
		o, err := runtime.DefaultUnstructuredConverter.ToUnstructured(ns)
		if err != nil {
			return nil, err
		}
		out = append(out, scanNamespace{name: ns.Name, uid: string(ns.UID), revision: collector.WorkloadState(o)})
	}
	slices.SortFunc(out, func(a, b scanNamespace) int { return compareUTF16(a.uid, b.uid) })
	return out, nil
}

// freezeScan freezes the scan of a registered provider run from b's scan
// block (design 4C, 4D, 4F). It returns nil when b has no block: the run
// never scans and records nothing. It never contacts the provider except
// to Describe its source endpoint once the authorization otherwise applies
// (scan-capable check kinds and the subject bound).
func (r *AssessmentRunReconciler) freezeScan(ctx context.Context, run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding, p *externalPlan) (*scanFreeze, error) {
	block := scanBlock(b)
	if block == nil {
		return nil, nil
	}
	st := &v1alpha1.RunScanStatus{BindingGeneration: b.Generation, Trigger: runTrigger(run)}
	f := &scanFreeze{status: st}
	notAuthorized := func(reason v1alpha1.RunScanReason, format string, a ...any) (*scanFreeze, error) {
		st.Authorization, st.Reason, f.message = v1alpha1.RunScanNotAuthorized, reason, truncateMsg(fmt.Sprintf(format, a...))
		return f, nil
	}
	refused := func(reason v1alpha1.ScanRefusalReason, format string, a ...any) (*scanFreeze, error) {
		st.Authorization, st.Reason, f.message = v1alpha1.RunScanRefused, v1alpha1.RunScanReason(reason), truncateMsg(fmt.Sprintf(format, a...))
		st.Checks, st.Scope = nil, nil
		return f, nil
	}
	if block.Mode != v1alpha1.ScanModeEnabled {
		return notAuthorized(v1alpha1.ScanNotAuthorizedDisabled, "the binding's scan mode is %s", block.Mode)
	}
	if triggers := scanTriggers(block); !slices.Contains(triggers, st.Trigger) {
		return notAuthorized(v1alpha1.ScanNotAuthorizedTrigger, "the binding authorizes scans of %v runs, not of %s runs", triggers, st.Trigger)
	}
	var sel labels.Selector
	if block.Targets != nil {
		s, err := block.Targets.NamespaceSelector.AsSelector()
		if err != nil {
			return refused(v1alpha1.ScanRefusedNoTargets, "the scan namespace selector is invalid: %s", err)
		}
		sel = s
	}
	var namespaces []scanNamespace
	if sel != nil {
		var err error
		if namespaces, err = r.scanNamespaces(ctx, p.Inventory.Scope.Namespaces, sel); err != nil {
			return nil, err
		}
	}
	if run.Spec.Scope == v1alpha1.RunScopeNamespace && len(namespaces) == 0 {
		return notAuthorized(v1alpha1.ScanNotAuthorizedNamespace, "the binding's scan selector does not select the request's namespace")
	}

	// The authorization applies from here on: it is honored or refused.
	name, version, err := provider.ParseContract(string(block.Contract))
	if err != nil {
		return refused(v1alpha1.ScanRefusedContractMismatch, "the contract pin %q is not <name>/v<version>", block.Contract)
	}
	st.Contract = &v1alpha1.FrozenScanContract{Name: name, Version: int32(version)}
	limits, _, _, err := scanLimits(block)
	if err != nil {
		return refused(v1alpha1.ScanRefusedLimitExceeded, "%s", err)
	}
	st.Limits = &limits
	if p.Contract != string(block.Contract) {
		return refused(v1alpha1.ScanRefusedContractMismatch, "the binding's frozen content selects %s, not the pinned %s; no scan starts on any provider", p.Contract, block.Contract)
	}
	fr := p.Frozen
	st.Registration = &v1alpha1.FrozenScanRegistration{Name: fr.Registration, UID: fr.UID, Revision: fr.Revision, ReleaseDigest: fr.ReleaseDigest, ProtocolRevision: fr.ProtocolRevision}
	x := r.Assess.External
	ap, err := x.registration(ctx, fr.Registration)
	if err != nil {
		return nil, err
	}
	switch {
	case !fr.Allows(v1alpha1.ProviderCapabilityScan):
		return refused(v1alpha1.ScanRefusedNotAvailable, "registration %s (revision %d) does not allow Scan", fr.Registration, fr.Revision)
	case ap == nil || string(ap.UID) != fr.UID || !external.ServesScan(ap):
		return refused(v1alpha1.ScanRefusedNotAvailable, "the endpoint of registration %s was not observed serving Scan", fr.Registration)
	}
	selected := map[string]external.CheckDefinition{}
	for _, c := range p.Checks {
		selected[c.Name] = c
	}
	for _, c := range block.Checks {
		if _, ok := selected[string(c)]; !ok {
			return refused(v1alpha1.ScanRefusedUnknownCheck, "check %s is not a check the binding's content selects for %s; no subset scan is started", c, block.Contract)
		}
	}
	if len(namespaces) == 0 {
		return refused(v1alpha1.ScanRefusedNoTargets, "the scan namespace selector selects none of the binding's target namespaces")
	}

	// The endpoint's description: the check kinds it describes make checks
	// scan-capable, and its limits bound the input.
	dctx, cancel := context.WithTimeout(ctx, scanCallTimeout)
	desc, negotiated, err := external.DescribeScan(dctx, x.dialer(), fr)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return refused(v1alpha1.ScanRefusedProviderUnavailable, "registration %s could not be described for the scan: %s", fr.Registration, truncate(err.Error()))
	}
	kinds := map[string]bool{}
	for _, k := range desc.GetChecks() {
		kinds[k.GetKind()] = true
	}
	var checks []string
	if len(block.Checks) > 0 {
		for _, c := range block.Checks {
			if def := selected[string(c)]; !kinds[def.Kind] {
				return refused(v1alpha1.ScanRefusedUnknownCheck, "check %s has kind %s, which the endpoint does not describe; it is not scan-capable", c, def.Kind)
			}
			checks = append(checks, string(c))
		}
	} else {
		for _, c := range p.Checks {
			if kinds[c.Kind] {
				checks = append(checks, c.Name)
			}
		}
	}
	slices.SortFunc(checks, compareUTF16)
	checks = slices.Compact(checks)
	if len(checks) == 0 {
		return refused(v1alpha1.ScanRefusedNoTargets, "no check the binding's content selects for %s is scan-capable", block.Contract)
	}

	// The scan subjects: every selected namespace, then each inventory
	// subject in one of them with the scan checks it is expected for.
	in := &providerkit.ScanInput{Version: providerkit.ScanInputVersion, Provider: providerkit.ScanContract{Name: name, Version: uint32(version)},
		Content: []string{p.Bundle.Digest}, Checks: checks, Cluster: p.Inventory.Scope.Cluster}
	timeout, _ := time.ParseDuration(string(limits.Timeout))
	in.Limits = providerkit.ScanLimits{MaxAttempts: uint32(limits.MaxAttempts), TimeoutSeconds: uint64(timeout / time.Second)}
	inScope := map[string]bool{}
	nsChecks := map[string][]string{}
	for _, s := range p.Inventory.Subjects {
		if s.Resource == providerkit.NamespaceResource {
			nsChecks[s.UID] = s.Checks
		}
	}
	pairs := 0
	for _, n := range namespaces {
		inScope[n.uid] = true
		want := intersect(nsChecks[n.uid], checks)
		pairs += len(want)
		in.Subjects = append(in.Subjects, providerkit.ScanSubject{UID: n.uid, NamespaceUID: n.uid, Resource: providerkit.NamespaceResource,
			Name: n.name, Revision: n.revision, Checks: want})
	}
	workloads := 0
	for _, s := range p.Inventory.Subjects {
		if s.Resource == providerkit.NamespaceResource || !inScope[s.NamespaceUID] {
			continue
		}
		want := intersect(s.Checks, checks)
		if len(want) == 0 {
			continue
		}
		pairs += len(want)
		workloads++
		in.Subjects = append(in.Subjects, providerkit.ScanSubject{UID: s.UID, NamespaceUID: s.NamespaceUID, Resource: s.Resource, Name: s.Name,
			Revision: s.Revision, Checks: want})
	}
	if pairs == 0 {
		return refused(v1alpha1.ScanRefusedNoTargets, "no listed workload in the %d selected namespaces is expected for a scan check; an empty scope is never scanned", len(namespaces))
	}
	slices.SortFunc(in.Subjects, func(a, b providerkit.ScanSubject) int { return compareUTF16(a.UID, b.UID) })
	bound := uint64(negotiated.GetMaxSubjects())
	if host := uint64(r.Assess.collectionLimits(b).MaxObjects); host > 0 && host < bound {
		bound = host
	}
	if uint64(len(in.Subjects)) > bound {
		return refused(v1alpha1.ScanRefusedLimitExceeded, "the scan has %d subjects, more than the negotiated bound of %d; it is never truncated", len(in.Subjects), bound)
	}
	data, err := in.Marshal()
	if err != nil {
		return refused(v1alpha1.ScanRefusedLimitExceeded, "the scan input is outside the bounds of scan input version %d: %s", providerkit.ScanInputVersion, truncate(err.Error()))
	}
	st.Authorization, st.Checks, st.InputDigest, st.State = v1alpha1.RunScanAuthorized, checks, providerkit.Digest(data), v1alpha1.RunScanPending
	st.Scope = &v1alpha1.FrozenScanScope{Namespaces: int32(len(namespaces)), Workloads: int32(workloads), SHA256: strings.TrimPrefix(in.SubjectsDigest(), "sha256:")}
	f.message = truncateMsg(fmt.Sprintf("scan of %s through registration %s (revision %d) authorized for %d checks of %d namespaces and %d workloads, input %s",
		block.Contract, fr.Registration, fr.Revision, len(checks), len(namespaces), workloads, st.InputDigest))
	if !x.scanDispatchEnabled() {
		// Authorized, but not available on this controller: recorded at
		// once, and nothing is staged, reserved or sent.
		st.State = v1alpha1.RunScanNotPerformed
		return f, nil
	}
	f.input = data
	return f, nil
}

func intersect(have, allowed []string) []string {
	out := []string{}
	for _, c := range have {
		if slices.Contains(allowed, c) && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, compareUTF16)
	return out
}

// compareUTF16 orders strings by their UTF-16 code units, the order scan
// input version 1 sorts by (RFC 8785).
func compareUTF16(a, b string) int {
	return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b)))
}

// recordScanFreeze records a frozen scan in run status and its conditions.
func recordScanFreeze(run *v1alpha1.AssessmentRun, f *scanFreeze) {
	run.Status.Scan = f.status
	c := metav1.Condition{Type: v1alpha1.ConditionScanAuthorized, Status: metav1.ConditionFalse, Reason: string(f.status.Reason), Message: f.message}
	if f.status.Authorization == v1alpha1.RunScanAuthorized {
		c.Status, c.Reason = metav1.ConditionTrue, v1alpha1.ReasonScanAuthorized
		d := metav1.Condition{Type: v1alpha1.ConditionScanDispatched, Status: metav1.ConditionUnknown,
			Reason: v1alpha1.ReasonScanDispatchPending, Message: "the scan is dispatched before collection, after the authorization re-check and the minInterval reservation"}
		if f.status.State == v1alpha1.RunScanNotPerformed {
			d.Status, d.Reason, d.Message = metav1.ConditionFalse, v1alpha1.ReasonScanDispatchUnavailable, dispatchUnavailable
		}
		meta.SetStatusCondition(&run.Status.Conditions, d)
	}
	meta.SetStatusCondition(&run.Status.Conditions, c)
}

// builtInScanFreeze is the scan of a run that takes the built-in path:
// its content names a built-in provider, which serves no scans, or no
// registered provider is enabled on this controller. An applicable
// authorization is Refused; the built-in package format has no member for
// the limitation, so the refusal is recorded in run status only.
func (r *AssessmentRunReconciler) builtInScanFreeze(ctx context.Context, run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding, profile *v1alpha1.ComplianceProfile) (*scanFreeze, error) {
	block := scanBlock(b)
	if block == nil {
		return nil, nil
	}
	st := &v1alpha1.RunScanStatus{BindingGeneration: b.Generation, Trigger: runTrigger(run)}
	f := &scanFreeze{status: st}
	set := func(a v1alpha1.RunScanAuthorization, reason v1alpha1.RunScanReason, format string, args ...any) (*scanFreeze, error) {
		st.Authorization, st.Reason, f.message = a, reason, truncateMsg(fmt.Sprintf(format, args...))
		return f, nil
	}
	if block.Mode != v1alpha1.ScanModeEnabled {
		return set(v1alpha1.RunScanNotAuthorized, v1alpha1.ScanNotAuthorizedDisabled, "the binding's scan mode is %s", block.Mode)
	}
	if triggers := scanTriggers(block); !slices.Contains(triggers, st.Trigger) {
		return set(v1alpha1.RunScanNotAuthorized, v1alpha1.ScanNotAuthorizedTrigger, "the binding authorizes scans of %v runs, not of %s runs", triggers, st.Trigger)
	}
	if q := run.Spec.Request; q != nil && block.Targets != nil {
		ns := &corev1.Namespace{}
		sel, err := block.Targets.NamespaceSelector.AsSelector()
		if err == nil {
			err = r.Client.Get(ctx, client.ObjectKey{Name: q.Namespace}, ns)
		}
		if err != nil && !apierrors.IsNotFound(err) {
			return nil, err
		}
		if err != nil || !sel.Matches(labels.Set(ns.Labels)) {
			return set(v1alpha1.RunScanNotAuthorized, v1alpha1.ScanNotAuthorizedNamespace, "the binding's scan selector does not select the request's namespace")
		}
	}
	if name, version, err := provider.ParseContract(string(block.Contract)); err == nil {
		st.Contract = &v1alpha1.FrozenScanContract{Name: name, Version: int32(version)}
	}
	if l, _, _, err := scanLimits(block); err == nil {
		st.Limits = &l
	}
	contract := ""
	if profile != nil {
		c, err := r.Assess.Content.Content(ctx, profile.Spec.Bundle)
		if err != nil {
			return nil, err
		}
		contract = c.Bundle.Provider
	}
	if contract == "" {
		contract = r.builtInDefault()
	}
	if contract != string(block.Contract) {
		return set(v1alpha1.RunScanRefused, v1alpha1.RunScanReason(v1alpha1.ScanRefusedContractMismatch),
			"the binding's frozen content selects %s, not the pinned %s; no scan starts on any provider", contract, block.Contract)
	}
	return set(v1alpha1.RunScanRefused, v1alpha1.RunScanReason(v1alpha1.ScanRefusedNotAvailable), "provider %s is not a registered provider that allows Scan on this controller", contract)
}

func (r *AssessmentRunReconciler) builtInDefault() string {
	if x := r.Assess.External; x != nil && x.Catalog != nil && x.Catalog.BuiltIn != nil {
		return x.Catalog.BuiltIn.Default()
	}
	return installed.Default
}

// stageScanInput stages an Authorized scan's canonical input with the run.
func (r *AssessmentRunReconciler) stageScanInput(run *v1alpha1.AssessmentRun, data []byte) error {
	path := filepath.Join(r.staging(run), scanInputStaged)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writeFileAtomic(path, data)
}

// stagedScanInput reads the run's staged scan input; nil when it is gone
// or is not the frozen input (its digest differs), which a successor never
// replaces.
func (r *AssessmentRunReconciler) stagedScanInput(run *v1alpha1.AssessmentRun) (*providerkit.ScanInput, []byte, error) {
	data, err := os.ReadFile(filepath.Join(r.staging(run), scanInputStaged))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if providerkit.Digest(data) != run.Status.Scan.InputDigest {
		return nil, nil, nil
	}
	in, err := providerkit.ParseScanInput(data, 0)
	if err != nil {
		return nil, nil, nil
	}
	return in, data, nil
}

// Scan phases (owner decision 2026-12-04, design 4K, task 4.3).
const (
	// scanPollInterval bounds how often Get is sent for a running
	// operation, within the scan deadline.
	scanPollInterval = 15 * time.Second
	// scanCancelAttempts bounds the Cancel and Get exchanges of one
	// cancellation: the documented constant of design 4H.
	scanCancelAttempts = 5
	// scanCancelRetry is the least time between two exchanges of one
	// cancellation.
	scanCancelRetry = 10 * time.Second
	// scanTransferDir holds the durable transfer of a succeeded scan's
	// result (design Decision 13).
	scanTransferDir = "scan/transfer"
	// scanResultStaged is the retrieved, verified scan result.
	scanResultStaged = "scan/result.json"
)

func scanAuthorized(st *v1alpha1.RunScanStatus) bool {
	return st != nil && st.Authorization == v1alpha1.RunScanAuthorized
}

// scanPending reports whether an Authorized scan's dispatch has not ended.
func scanPending(st *v1alpha1.RunScanStatus) bool {
	return scanAuthorized(st) && (st.State == "" || st.State == v1alpha1.RunScanPending)
}

// scanRunning reports whether an Authorized scan's operation runs: Start
// returned it and the scan phase has not ended.
func scanRunning(st *v1alpha1.RunScanStatus) bool {
	return scanAuthorized(st) && st.State == v1alpha1.RunScanDispatched
}

// freezeScanDeadlines records an Authorized scan's frozen deadlines at the
// run's freeze (design 4K): the binding's collectionTimeout, the
// eligibility deadline (start + collectionTimeout, the run's original
// collection deadline) and the maximum (start + collectionTimeout +
// timeout + collectionTimeout). A scan that is not performed at the freeze
// enters its collection phase at once, with the original deadline.
func freezeScanDeadlines(st *v1alpha1.RunScanStatus, start time.Time, collectionTimeout time.Duration) {
	if !scanAuthorized(st) {
		return
	}
	timeout, _, err := frozenDurations(st)
	if err != nil {
		return
	}
	start = start.Truncate(time.Second)
	st.Deadlines = &v1alpha1.ScanDeadlines{CollectionTimeout: v1alpha1.Duration(collectionTimeout.String()),
		Eligibility: metav1.NewTime(start.Add(collectionTimeout)), Maximum: metav1.NewTime(start.Add(collectionTimeout + timeout + collectionTimeout))}
	if st.State == v1alpha1.RunScanNotPerformed {
		c := st.Deadlines.Eligibility
		st.Deadlines.Collection = &c
	}
}

// eligibilityDeadline is the latest time the run's scan may be reserved:
// its frozen eligibility deadline, or legacy (window.started plus the
// binding's collectionTimeout) for a scan frozen without deadlines.
func eligibilityDeadline(st *v1alpha1.RunScanStatus, legacy time.Time) time.Time {
	if st != nil && st.Deadlines != nil {
		return st.Deadlines.Eligibility.Time
	}
	return legacy
}

// collectionDeadline is the deadline of the run's collection phase: the
// one its scan recorded on entering it, or legacy.
func collectionDeadline(st *v1alpha1.RunScanStatus, legacy time.Time) time.Time {
	if st != nil && st.Deadlines != nil && st.Deadlines.Collection != nil {
		return st.Deadlines.Collection.Time
	}
	return legacy
}

// scanDeadline is the deadline of a scan reserved at reservedAt: the frozen
// timeout from then, capped by the run's maximum deadline.
func scanDeadline(st *v1alpha1.RunScanStatus, reservedAt time.Time) (time.Time, error) {
	timeout, _, err := frozenDurations(st)
	if err != nil {
		return time.Time{}, err
	}
	d := reservedAt.Add(timeout)
	if st.Deadlines != nil && d.After(st.Deadlines.Maximum.Time) {
		d = st.Deadlines.Maximum.Time
	}
	return d, nil
}

// enterCollection records, once, the end of the scan phase and the
// collection deadline (design 4K). A scan that was never reserved keeps the
// run's original deadline and gets no second window. Otherwise the phase
// ends at `at`, never after the scan deadline (a timeout ends at its
// deadline however late it is observed), and the collection window is one
// collectionTimeout from then, capped by the maximum deadline.
func enterCollection(st *v1alpha1.RunScanStatus, at time.Time) {
	d := st.Deadlines
	if d == nil || d.Collection != nil {
		return
	}
	if st.Dispatch == nil {
		c := d.Eligibility
		d.Collection = &c
		return
	}
	if dl := st.Dispatch.Deadline.Time; at.After(dl) {
		at = dl
	}
	ct, err := time.ParseDuration(string(d.CollectionTimeout))
	if err != nil {
		ct = 0
	}
	c := at.Add(ct)
	if c.After(d.Maximum.Time) {
		c = d.Maximum.Time
	}
	ended, collect := metav1.NewTime(at), metav1.NewTime(c)
	d.ScanEnded, d.Collection = &ended, &collect
}

// scanEnd is how an Authorized scan's scan phase ends.
type scanEnd struct {
	state  v1alpha1.RunScanState
	reason string
	msg    string
	// at is the end of the phase: when it is recorded, or the scan
	// deadline for a timeout.
	at time.Time
	// cancel is the cancellation cause when the operation may still run;
	// empty when it is known terminal or no Start was sent.
	cancel string
	// notFound: the provider does not know the operation, so its
	// cancellation cannot be confirmed.
	notFound bool
}

// applyScanEnd records the end of the scan phase in run (the caller
// writes it): the state, the condition of the step that ended it
// (ScanDispatched before an operation was recorded, ScanCompleted after),
// the collection deadline and, when the operation may still run, the
// cancellation request.
func applyScanEnd(run *v1alpha1.AssessmentRun, e scanEnd, now time.Time) {
	st := run.Status.Scan
	st.State, st.NextEligibleAt = e.state, nil
	if st.Operation == nil {
		meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionScanDispatched, Status: metav1.ConditionFalse,
			Reason: e.reason, Message: truncateMsg(e.msg)})
	} else {
		if c := meta.FindStatusCondition(run.Status.Conditions, v1alpha1.ConditionScanDispatched); c == nil || c.Status != metav1.ConditionTrue {
			meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionScanDispatched, Status: metav1.ConditionTrue,
				Reason: v1alpha1.ReasonScanDispatched, Message: "Start returned an operation"})
		}
		status := metav1.ConditionFalse
		if e.state == v1alpha1.RunScanRetrieved {
			status = metav1.ConditionTrue
		}
		meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionScanCompleted, Status: status, Reason: e.reason,
			Message: truncateMsg(e.msg)})
	}
	if e.at.IsZero() {
		e.at = now
	}
	enterCollection(st, e.at)
	if e.cancel != "" {
		requestScanCancel(run, e.cancel, now, e.notFound)
	}
}

// endScanPhase records the end of the scan phase and writes the run.
func (r *AssessmentRunReconciler) endScanPhase(ctx context.Context, run *v1alpha1.AssessmentRun, e scanEnd) error {
	applyScanEnd(run, e, r.now())
	log.FromContext(ctx).Info("scan phase ended", "run", run.Name, "state", e.state, "reason", e.reason, "cancel", e.cancel)
	return r.Client.Status().Update(ctx, run)
}

// requestScanCancel records a cancellation request once (design 4H): Cancel
// is sent at the next reconcile. Without a recorded operation identity, or
// when the provider does not know the operation, nothing can be
// cancelled and the cancellation is unconfirmed at once.
func requestScanCancel(run *v1alpha1.AssessmentRun, cause string, now time.Time, notFound bool) {
	st := run.Status.Scan
	if st.Cancellation != nil {
		return
	}
	c := &v1alpha1.ScanCancellation{State: v1alpha1.ScanCancelRequested, Cause: cause, RequestedAt: metav1.NewTime(now)}
	msg := fmt.Sprintf("cancellation requested (%s): Cancel is sent at most %d times, also to a disabled provider; the scan is not reported stopped until the provider confirms it",
		cause, scanCancelAttempts)
	until := ""
	if st.Dispatch != nil {
		until = ", at the latest until its deadline " + st.Dispatch.Deadline.UTC().Format(time.RFC3339)
	}
	switch {
	case st.Operation == nil:
		c.State, c.Reason = v1alpha1.ScanCancelUnconfirmed, "NoOperation"
		msg = fmt.Sprintf("cancellation unconfirmed (%s): Start may have been sent, but no operation identity was recorded, so nothing can be cancelled; the provider may run the scan%s", cause, until)
	case notFound:
		c.State, c.Reason = v1alpha1.ScanCancelUnconfirmed, "NotFound"
		msg = fmt.Sprintf("cancellation unconfirmed (%s): the provider does not know the operation, so it cannot confirm that the scan stopped; it may run%s", cause, until)
	}
	st.Cancellation = c
	setCancelCondition(run, msg)
}

// setCancelCondition reports the cancellation in the ScanCanceled
// condition: True only once the provider confirmed a terminal state.
func setCancelCondition(run *v1alpha1.AssessmentRun, msg string) {
	c := run.Status.Scan.Cancellation
	cond := metav1.Condition{Type: v1alpha1.ConditionScanCanceled, Status: metav1.ConditionUnknown, Reason: v1alpha1.ReasonCancelRequested, Message: truncateMsg(msg)}
	switch c.State {
	case v1alpha1.ScanCancelConfirmed:
		cond.Status, cond.Reason = metav1.ConditionTrue, v1alpha1.ReasonCancelConfirmed
	case v1alpha1.ScanCancelUnconfirmed:
		cond.Status, cond.Reason = metav1.ConditionFalse, c.Reason
	}
	meta.SetStatusCondition(&run.Status.Conditions, cond)
}

// endScanWithRun records the scan of a run that ends (fails) during its
// scan phase; the caller writes run. Before its reservation the scan is
// NotPerformed, or Lost when the run's staging was lost; after it, Start
// may have been sent and the cancellation is unconfirmed without an
// operation identity. A running operation is cancelled: as a revocation
// when the binding is gone (design 4H), otherwise because the run ended.
func endScanWithRun(run *v1alpha1.AssessmentRun, why string, now time.Time) {
	st := run.Status.Scan
	switch {
	case scanPending(st):
		e := scanEnd{state: v1alpha1.RunScanNotPerformed, reason: v1alpha1.ReasonScanRunEnded, msg: "the run ended before its scan was dispatched: " + why}
		switch {
		case why == v1alpha1.ReasonCaptureLost && st.Dispatch == nil:
			e.state, e.reason, e.msg = v1alpha1.RunScanLost, v1alpha1.ReasonScanLost,
				"the run's staging, with its scan input, was lost; a successor never sends Start without it, and no Start was sent"
		case st.Dispatch != nil:
			e.state, e.reason, e.msg, e.cancel = v1alpha1.RunScanLost, v1alpha1.ReasonScanLost,
				"the run ended before Start was answered; an operation the provider may have created is not tracked: "+why, v1alpha1.ReasonScanRunEnded
		}
		applyScanEnd(run, e, now)
	case scanRunning(st):
		e := scanEnd{state: v1alpha1.RunScanLost, reason: v1alpha1.ReasonScanRunEnded, cancel: v1alpha1.ReasonScanRunEnded,
			msg: "the run ended while its operation ran (" + why + "); its result is never read, and the operation is cancelled"}
		if why == v1alpha1.ReasonBindingNotFound {
			e.state, e.reason, e.cancel = v1alpha1.RunScanRevoked, v1alpha1.ReasonScanRevoked, v1alpha1.ReasonScanRevoked
			e.msg = "the binding was deleted or replaced while the operation ran: the scan is revoked, its result is never read, and the operation is cancelled"
		}
		applyScanEnd(run, e, now)
	}
}

// advanceScan runs an Authorized scan's eligibility and scan phases before
// the run collects (design 4E, 4K). It returns wait when the run must be
// reconciled again before it collects (res says when); otherwise the scan
// phase has ended (or there is none) and status.scan records the
// collection deadline.
func (r *AssessmentRunReconciler) advanceScan(ctx context.Context, run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding, x *ExternalCollection, p *externalPlan, legacy time.Time) (ctrl.Result, bool, error) {
	st := run.Status.Scan
	switch {
	case scanPending(st):
		return r.dispatchScan(ctx, run, x, p, legacy)
	case scanRunning(st):
		return r.pollScan(ctx, run, b, x, p)
	}
	return ctrl.Result{}, false, nil
}

// dispatchScan dispatches a registered provider run's Authorized scan
// before its collection (design 4E). It returns wait when the run must be
// reconciled again before it collects (res says when); otherwise the scan
// ended without an operation and collection proceeds. Waiting for
// eligibility ends at the frozen eligibility deadline (legacy for a scan
// frozen without deadlines), which waiting never extends; Start and its
// retries are bounded by the scan deadline alone.
func (r *AssessmentRunReconciler) dispatchScan(ctx context.Context, run *v1alpha1.AssessmentRun, x *ExternalCollection, p *externalPlan, legacy time.Time) (ctrl.Result, bool, error) {
	st := run.Status.Scan
	end := func(e scanEnd) (ctrl.Result, bool, error) {
		if st.Dispatch == nil {
			e.cancel = ""
		}
		return ctrl.Result{}, false, r.endScanPhase(ctx, run, e)
	}
	if !x.scanDispatchEnabled() {
		// A scan frozen by a controller that dispatched scans: this one
		// sends nothing more.
		if st.Dispatch != nil {
			return end(scanEnd{state: v1alpha1.RunScanLost, reason: v1alpha1.ReasonScanDispatchUnavailable, cancel: v1alpha1.ReasonScanDispatchUnavailable,
				msg: "this controller does not dispatch scans (--experimental-scan-dispatch is off); no further Start is sent, and an operation the provider may have created after the recorded reservation is not tracked by this run"})
		}
		return end(scanEnd{state: v1alpha1.RunScanNotPerformed, reason: v1alpha1.ReasonScanDispatchUnavailable, msg: dispatchUnavailable})
	}
	in, input, err := r.stagedScanInput(run)
	switch {
	case err != nil:
		return ctrl.Result{}, true, err
	case in == nil:
		// A successor without the frozen input never sends Start.
		why := "the staged scan input is gone or differs from the frozen input digest; a successor never sends Start without it"
		if st.Dispatch != nil {
			why += "; Start may have been sent, and an operation the provider may have created is not tracked by this run"
		}
		return end(scanEnd{state: v1alpha1.RunScanLost, reason: v1alpha1.ReasonScanLost, msg: why, cancel: v1alpha1.ReasonScanLost})
	}
	// Freezing never bypasses revocation or provider disablement: the
	// binding and the registration are read again before anything is
	// reserved or sent.
	why, err := r.scanRevoked(ctx, run, x, p, in, false)
	switch {
	case err != nil:
		return ctrl.Result{}, true, err
	case why != "":
		msg := "no Start is sent: " + why
		if st.Dispatch != nil {
			msg = "no further Start is sent: " + why
		}
		return end(scanEnd{state: v1alpha1.RunScanRevoked, reason: v1alpha1.ReasonScanRevoked, msg: msg, cancel: v1alpha1.ReasonScanRevoked})
	}
	now := r.now()
	if st.Dispatch == nil {
		deadline := eligibilityDeadline(st, legacy)
		if !now.Before(deadline) {
			if c := meta.FindStatusCondition(run.Status.Conditions, v1alpha1.ConditionScanDispatched); c != nil && c.Reason == v1alpha1.ReasonPreviousScanUnterminated {
				// It waited for the binding's previous scan to stop.
				return end(scanEnd{state: v1alpha1.RunScanNotPerformed, reason: v1alpha1.ReasonPreviousScanUnterminated,
					msg: fmt.Sprintf("scan not performed: the binding's previous scan was not known to have stopped at the provider by the run's eligibility deadline %s; existing evidence is assessed under the normal freshness rules",
						deadline.UTC().Format(time.RFC3339))})
			}
			return end(scanEnd{state: v1alpha1.RunScanNotPerformed, reason: v1alpha1.ReasonScanRunEnded,
				msg: fmt.Sprintf("the run's eligibility deadline %s passed before the scan was reserved; existing evidence is assessed", deadline.UTC().Format(time.RFC3339))})
		}
		res, err := r.reserveScan(ctx, run, now)
		switch {
		case apierrors.IsConflict(err):
			// Another writer changed the binding: read it again.
			return ctrl.Result{RequeueAfter: time.Second}, true, nil
		case err != nil:
			return ctrl.Result{}, true, err
		case res.previous != nil && res.previous.final():
			// The previous scan may still run and nothing will establish
			// otherwise: no overlapping scan starts (owner decision
			// 2026-12-05).
			return end(scanEnd{state: v1alpha1.RunScanNotPerformed, reason: v1alpha1.ReasonPreviousScanUnterminated, msg: previousScanMessage(*res.previous, deadline)})
		case res.reservedAt.IsZero() && !res.next.IsZero() && !res.next.Before(deadline):
			return end(scanEnd{state: v1alpha1.RunScanNotPerformed, reason: v1alpha1.ReasonMinIntervalNotElapsed,
				msg: fmt.Sprintf("scan not performed: the binding's previous scan reservation allows the next scan at %s (minInterval %s), after this run's eligibility deadline %s; existing evidence is assessed under the normal freshness rules",
					res.next.UTC().Format(time.RFC3339), st.Limits.MinInterval, deadline.UTC().Format(time.RFC3339))})
		case res.reservedAt.IsZero() && !res.next.IsZero():
			// Authorized but too early: wait, within the run's deadline.
			// Rate limiting never changes the authorization.
			at := metav1.NewTime(res.next)
			msg := fmt.Sprintf("waiting until %s for the binding's minInterval %s since its previous scan reservation; the run's eligibility deadline %s is not extended",
				res.next.UTC().Format(time.RFC3339), st.Limits.MinInterval, deadline.UTC().Format(time.RFC3339))
			if c := meta.FindStatusCondition(run.Status.Conditions, v1alpha1.ConditionScanDispatched); st.NextEligibleAt == nil || !st.NextEligibleAt.Equal(&at) ||
				c == nil || c.Reason != v1alpha1.ReasonMinIntervalNotElapsed {
				st.NextEligibleAt = &at
				meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionScanDispatched, Status: metav1.ConditionUnknown,
					Reason: v1alpha1.ReasonMinIntervalNotElapsed, Message: msg})
				if err := r.Client.Status().Update(ctx, run); err != nil {
					return ctrl.Result{}, true, err
				}
			}
			return ctrl.Result{RequeueAfter: res.next.Sub(now) + time.Second}, true, nil
		case res.reservedAt.IsZero():
			// The previous scan or its cancellation is still in progress:
			// wait for its termination, within the run's deadline.
			msg := truncateMsg(previousScanMessage(*res.previous, deadline))
			if c := meta.FindStatusCondition(run.Status.Conditions, v1alpha1.ConditionScanDispatched); st.NextEligibleAt != nil || c == nil || c.Message != msg {
				st.NextEligibleAt = nil
				meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionScanDispatched, Status: metav1.ConditionUnknown,
					Reason: v1alpha1.ReasonPreviousScanUnterminated, Message: msg})
				if err := r.Client.Status().Update(ctx, run); err != nil {
					return ctrl.Result{}, true, err
				}
			}
			return ctrl.Result{RequeueAfter: min(scanCancelRetry, max(deadline.Sub(now), time.Second))}, true, nil
		}
		dl, err := scanDeadline(st, res.reservedAt)
		if err != nil {
			return ctrl.Result{}, true, err
		}
		// The reservation is recorded once, before the first Start: a
		// successor that finds the reservation on the binding records the
		// same reservedAt, deadline and acknowledgement, and every Start
		// carries the deadline. It starts the scan phase, whose deadline
		// bounds dispatch, retries, polling and result retrieval.
		st.Dispatch = &v1alpha1.ScanDispatch{ReservedAt: metav1.NewTime(res.reservedAt), Deadline: metav1.NewTime(dl), AcknowledgedUnconfirmedScan: res.acknowledged}
		st.NextEligibleAt = nil
		msg := fmt.Sprintf("reserved at %s; Start is sent with deadline %s", res.reservedAt.UTC().Format(time.RFC3339), st.Dispatch.Deadline.UTC().Format(time.RFC3339))
		if a := res.acknowledged; a != nil {
			msg += fmt.Sprintf("; the binding's previous scan (run UID %s) was not known to have stopped, and binding generation %d acknowledged it", a.RunUID, a.BindingGeneration)
		}
		meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionScanDispatched, Status: metav1.ConditionUnknown,
			Reason: v1alpha1.ReasonScanDispatchPending, Message: msg})
		if err := r.Client.Status().Update(ctx, run); err != nil {
			return ctrl.Result{}, true, err
		}
	}
	return r.startScan(ctx, run, x, p, input)
}

// startScan sends Start for a reserved scan and records the operation.
// Start is retried after a lost response or an unreachable provider, with
// the same key, input and deadline, until the scan deadline.
func (r *AssessmentRunReconciler) startScan(ctx context.Context, run *v1alpha1.AssessmentRun, x *ExternalCollection, p *externalPlan, input []byte) (ctrl.Result, bool, error) {
	st := run.Status.Scan
	now := r.now()
	deadline := st.Dispatch.Deadline.Time
	end := func(e scanEnd) (ctrl.Result, bool, error) {
		return ctrl.Result{}, false, r.endScanPhase(ctx, run, e)
	}
	if !now.Before(deadline) {
		return end(scanEnd{state: v1alpha1.RunScanTimedOut, reason: v1alpha1.ReasonScanTimedOut, at: deadline, cancel: v1alpha1.ReasonScanTimedOut,
			msg: fmt.Sprintf("no Start was answered before the scan deadline %s; no further Start is sent, and an operation the provider may have created is not tracked by this run",
				deadline.UTC().Format(time.RFC3339))})
	}
	key := &providerv1.ScanKey{RunUid: string(run.UID), RegistrationUid: st.Registration.UID, RegistrationRevision: st.Registration.Revision, InputDigest: st.InputDigest}
	cctx, cancel := context.WithTimeout(ctx, min(scanCallTimeout, deadline.Sub(now)))
	op, err := external.StartScan(cctx, x.dialer(), p.Frozen, key, input, deadline)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return ctrl.Result{}, true, ctx.Err()
		}
		if !scanRetryable(err) {
			return end(scanEnd{state: v1alpha1.RunScanFailed, reason: v1alpha1.ReasonScanStartFailed, msg: "the provider refused Start; no further Start is sent: " + truncate(err.Error())})
		}
		msg := "Start was not answered (" + truncate(err.Error()) + "); it is sent again with the same key, input and deadline"
		if c := meta.FindStatusCondition(run.Status.Conditions, v1alpha1.ConditionScanDispatched); c == nil || c.Message != truncateMsg(msg) {
			meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionScanDispatched, Status: metav1.ConditionUnknown,
				Reason: v1alpha1.ReasonScanDispatchPending, Message: truncateMsg(msg)})
			if err := r.Client.Status().Update(ctx, run); err != nil {
				return ctrl.Result{}, true, err
			}
		}
		return ctrl.Result{RequeueAfter: min(scanStartRetry, max(deadline.Sub(now), time.Second))}, true, nil
	}
	id := op.GetOperationId()
	if len(id) > 253 || !operationID.MatchString(id) {
		return end(scanEnd{state: v1alpha1.RunScanFailed, reason: v1alpha1.ReasonScanProtocolViolation, cancel: v1alpha1.ReasonScanProtocolViolation,
			msg: "Start returned an operation identity that cannot be recorded; no further Start is sent"})
	}
	st.Operation = &v1alpha1.ScanOperationReference{ID: id}
	if limit := uint32(st.Limits.MaxAttempts); op.GetMaxAttempts() > limit || op.GetAttempt() > limit {
		// A protocol violation, handled as a cancellation of the recorded
		// operation (design 4E).
		return end(scanEnd{state: v1alpha1.RunScanFailed, reason: v1alpha1.ReasonScanProtocolViolation, cancel: v1alpha1.ReasonScanProtocolViolation,
			msg: fmt.Sprintf("the operation reports attempt %d of %d, above the frozen maxAttempts %d; no further Start is sent and it is cancelled", op.GetAttempt(), op.GetMaxAttempts(), limit)})
	}
	st.State = v1alpha1.RunScanDispatched
	meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionScanDispatched, Status: metav1.ConditionTrue, Reason: v1alpha1.ReasonScanDispatched,
		Message: fmt.Sprintf("Start returned an operation in state %s, attempt %d of %d, with deadline %s",
			strings.TrimPrefix(op.GetState().String(), "OPERATION_STATE_"), op.GetAttempt(), op.GetMaxAttempts(), deadline.UTC().Format(time.RFC3339))})
	meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionScanCompleted, Status: metav1.ConditionUnknown, Reason: v1alpha1.ReasonScanRunning,
		Message: "the operation is polled until it ends or the scan deadline " + deadline.UTC().Format(time.RFC3339) + " passes; the scan is complete only once its result is retrieved and captured"})
	log.FromContext(ctx).Info("scan dispatched", "run", run.Name, "deadline", deadline)
	if err := r.Client.Status().Update(ctx, run); err != nil {
		return ctrl.Result{}, true, err
	}
	return ctrl.Result{RequeueAfter: time.Second}, true, nil
}

// scanRetryable reports whether a failed Start may be sent again with the
// same key: its response was lost or the provider was unreachable. A
// refusal (conflict, invalid request, incompatibility) never is.
func scanRetryable(err error) bool {
	var p *external.Problem
	if errors.As(err, &p) {
		return p.Condition != v1alpha1.ProviderConditionCompatible
	}
	var fe *external.FrozenError
	if errors.As(err, &fe) {
		return false
	}
	switch providerkit.ReasonOf(err) {
	case providerv1.ErrorReason_ERROR_REASON_UNAVAILABLE, providerv1.ErrorReason_ERROR_REASON_UNSPECIFIED:
		return true
	}
	return false
}

// scanIncompatible reports whether a failed call shows that the endpoint
// no longer serves the frozen identity.
func scanIncompatible(err error) bool {
	var p *external.Problem
	if errors.As(err, &p) {
		return p.Condition == v1alpha1.ProviderConditionCompatible
	}
	var fe *external.FrozenError
	return errors.As(err, &fe)
}

// scanReservationResult is what reserveScan found or took.
type scanReservationResult struct {
	// reservedAt is set when the run holds the binding's reservation, and
	// acknowledged when it was taken over a previous scan whose
	// termination was unconfirmed.
	reservedAt   time.Time
	acknowledged *v1alpha1.AcknowledgedScan
	// next is set while minInterval holds the scan back.
	next time.Time
	// previous is set while the previous scan's termination holds it back:
	// final (blocked until acknowledged) or in progress (wait).
	previous *scanTermination
}

// reserveScan takes, or finds, the run's minInterval reservation on its
// binding (design 4E): the binding is read uncached, and the reservation
// is written with its resourceVersion as a precondition, so of two
// replicas only one succeeds and the other reads again. A reservation of
// another run holds the scan back until minInterval after it, and until
// that scan is known to have stopped at the provider (owner decision
// 2026-12-05): its deadline passing does not establish it. A previous scan
// whose termination is Unconfirmed blocks the binding's scans until the
// binding's acknowledgedUnconfirmedScan names it, and the reservation
// records the acknowledgement it relied on. The reservation is never
// released: a failed, revoked or timed-out scan still counts.
func (r *AssessmentRunReconciler) reserveScan(ctx context.Context, run *v1alpha1.AssessmentRun, now time.Time) (scanReservationResult, error) {
	var out scanReservationResult
	_, interval, err := frozenDurations(run.Status.Scan)
	if err != nil {
		return out, err
	}
	b := &v1alpha1.ComplianceBinding{}
	if err := r.reader().Get(ctx, client.ObjectKey{Name: run.Spec.BindingRef.Name}, b); err != nil {
		return out, err
	}
	if run.Status.Binding == nil || string(b.UID) != run.Status.Binding.UID {
		return out, apierrors.NewConflict(v1alpha1.GroupVersion.WithResource("compliancebindings").GroupResource(), b.Name,
			errors.New("the binding was replaced; the scan is re-checked"))
	}
	var held *v1alpha1.ScanReservation
	if b.Status.Assessment != nil {
		held = b.Status.Assessment.ScanReservation
	}
	if held != nil && held.RunUID == string(run.UID) {
		out.reservedAt, out.acknowledged = held.ReservedAt.Time, held.AcknowledgedUnconfirmedScan
		return out, nil
	}
	if held != nil {
		t, err := r.heldScanTermination(ctx, b, held)
		if err != nil {
			return out, err
		}
		if t.state == v1alpha1.ScanTerminationUnconfirmed {
			if out.acknowledged = acknowledgement(b, held, t); out.acknowledged == nil {
				out.previous = &t
				if held.Termination == nil {
					// Recorded on the binding, so its ScanReady reports the
					// block also when the reserving run is gone.
					held.Termination = t.record(now)
					if err := r.Client.Status().Update(ctx, b); err != nil {
						return scanReservationResult{}, err
					}
				}
				return out, nil
			}
		}
		if next := held.ReservedAt.Add(interval); now.Before(next) {
			return scanReservationResult{next: next}, nil
		}
		if !t.final() {
			return scanReservationResult{previous: &t}, nil
		}
	}
	dl, err := scanDeadline(run.Status.Scan, now)
	if err != nil {
		return scanReservationResult{}, err
	}
	if b.Status.Assessment == nil {
		b.Status.Assessment = &v1alpha1.BindingAssessmentStatus{}
	}
	deadline := metav1.NewTime(dl)
	b.Status.Assessment.ScanReservation = &v1alpha1.ScanReservation{RunUID: string(run.UID), RunName: run.Name, ReservedAt: metav1.NewTime(now), Deadline: &deadline,
		AcknowledgedUnconfirmedScan: out.acknowledged}
	if err := r.Client.Status().Update(ctx, b); err != nil {
		return scanReservationResult{}, err
	}
	logger := log.FromContext(ctx)
	if a := out.acknowledged; a != nil {
		logger.Info("scan reserved over a previous scan whose termination is unconfirmed, as the binding acknowledged", "run", run.Name, "binding", b.Name,
			"previousRunUID", a.RunUID, "bindingGeneration", a.BindingGeneration)
	}
	logger.Info("scan reserved", "run", run.Name, "binding", b.Name, "reservedAt", now, "deadline", dl)
	return scanReservationResult{reservedAt: now, acknowledged: out.acknowledged}, nil
}

// scanRevoked re-reads the binding and the registration and explains why
// the frozen scan may no longer be dispatched (inFlight false) or may no
// longer run (inFlight true), or returns "" (design 4E, 4H): the binding
// must still be the frozen one with mode Enabled, the frozen contract pin
// and trigger, and an effective scope (4C) that covers every frozen
// namespace that still exists and every frozen check. Before Start the
// registration must still have the frozen UID and revision, newRequests
// Enabled, Scan allowed and be Ready (Frozen.Dispatchable); a running
// operation is revoked only when the registration is removed, replaced,
// disabled or loses Scan (Frozen.RevokesScan). Comparison uses the
// effective scope, never selector text; expansion and deleted namespaces
// never revoke.
func (r *AssessmentRunReconciler) scanRevoked(ctx context.Context, run *v1alpha1.AssessmentRun, x *ExternalCollection, p *externalPlan, in *providerkit.ScanInput, inFlight bool) (string, error) {
	st := run.Status.Scan
	b := &v1alpha1.ComplianceBinding{}
	switch err := r.reader().Get(ctx, client.ObjectKey{Name: run.Spec.BindingRef.Name}, b); {
	case apierrors.IsNotFound(err):
		return "the binding was deleted", nil
	case err != nil:
		return "", err
	}
	pin := fmt.Sprintf("%s/v%d", st.Contract.Name, st.Contract.Version)
	block := scanBlock(b)
	switch {
	case run.Status.Binding == nil || string(b.UID) != run.Status.Binding.UID:
		return "the binding was replaced", nil
	case !b.DeletionTimestamp.IsZero():
		return "the binding is being deleted", nil
	case block == nil:
		return "the binding's scan authorization was removed", nil
	case block.Mode != v1alpha1.ScanModeEnabled:
		return "the binding's scan mode is " + string(block.Mode), nil
	case string(block.Contract) != pin:
		return fmt.Sprintf("the binding's contract pin changed from %s to %s", pin, block.Contract), nil
	case !slices.Contains(scanTriggers(block), st.Trigger):
		return fmt.Sprintf("the binding no longer authorizes scans of %s runs", st.Trigger), nil
	case block.Targets == nil:
		return "the binding's scan targets were removed", nil
	}
	sel, err := block.Targets.NamespaceSelector.AsSelector()
	if err != nil {
		return "the binding's scan selector is invalid: " + err.Error(), nil
	}
	// The binding's effective targets and checks now. Neither depends on
	// provider selection: the registration is checked on its own below,
	// and another registration of the contract never revokes the scan.
	s, err := (&BindingReconciler{Client: r.Client, Content: r.Assess.Content, Cluster: r.Assess.Cluster}).resolveInput(ctx, b)
	if err != nil {
		return "", err
	}
	var br targeting.BindingResult
	for _, res := range targeting.Resolve(s.in).Bindings {
		if res.Binding.UID == b.UID {
			br = res
		}
	}
	targets := map[string]bool{}
	for _, ns := range br.Targets {
		targets[string(ns.UID)] = true
	}
	for _, sub := range in.Subjects {
		if sub.Resource != providerkit.NamespaceResource {
			continue
		}
		ns := &corev1.Namespace{}
		switch err := r.Client.Get(ctx, client.ObjectKey{Name: sub.Name}, ns); {
		case apierrors.IsNotFound(err):
			continue // deleted subjects end as missing evidence
		case err != nil:
			return "", err
		}
		if string(ns.UID) != sub.UID || !ns.DeletionTimestamp.IsZero() {
			continue
		}
		if !targets[sub.UID] || !sel.Matches(labels.Set(ns.Labels)) {
			return fmt.Sprintf("frozen namespace %s is no longer in the binding's effective scan scope", sub.Name), nil
		}
	}
	// The checks the binding's content selects for the pinned contract,
	// narrowed to the block's explicit list when it has one.
	authorized := map[string]bool{}
	if s.content != nil && s.profile != nil && s.content.Bundle.Provider == pin {
		kinds := map[string]targeting.BundlePolicy{}
		for _, bp := range s.content.Bundle.Policies {
			kinds[bp.Name] = bp
		}
		for _, pol := range s.profile.Spec.Policies {
			if bp, ok := kinds[pol.Name]; ok && bp.Scope == targeting.ScopeNamespaced {
				authorized[pol.Name] = len(block.Checks) == 0 || slices.Contains(block.Checks, v1alpha1.ScanCheckName(pol.Name))
			}
		}
	}
	for _, c := range st.Checks {
		if !authorized[c] {
			return fmt.Sprintf("frozen check %s is no longer authorized by the binding", c), nil
		}
	}
	ap := &v1alpha1.AssessmentProvider{}
	switch err := r.reader().Get(ctx, client.ObjectKey{Name: p.Frozen.Registration}, ap); {
	case apierrors.IsNotFound(err):
		ap = nil
	case err != nil:
		return "", err
	}
	if inFlight {
		if err := p.Frozen.RevokesScan(ap); err != nil {
			return "the provider no longer accepts the scan: " + err.Error(), nil
		}
		return "", nil
	}
	if err := p.Frozen.Dispatchable(ap, x.Catalog.BuiltIn, x.Catalog.now(), x.Catalog.maxStatusAge()); err != nil {
		var de *external.DispatchError
		if errors.As(err, &de) {
			return "the provider no longer accepts the scan: " + de.Error(), nil
		}
		return "", err
	}
	return "", nil
}

// scanDisposition is the informational scan disposition a run's package
// records (owner decision 2026-12-04; publication.ScanDisposition), derived
// from its status.scan when the run closes: nil when the binding has no
// scan block. A scan is Completed only when its result was retrieved and
// the closure captures it (design 4K); a confirmed operation whose result
// is not used is Started with the reason it ended. Built-in and registered
// provider runs map the same way; built-in runs are never Authorized.
func scanDisposition(run *v1alpha1.AssessmentRun) *publication.ScanDisposition {
	st := run.Status.Scan
	if st == nil {
		return nil
	}
	d := &publication.ScanDisposition{Version: publication.ScanDispositionVersion, Disposition: publication.ScanNotPerformed,
		Authorization: string(st.Authorization), Reason: string(st.Reason)}
	if st.Authorization != v1alpha1.RunScanAuthorized {
		return d
	}
	if st.Dispatch != nil {
		at, deadline := st.Dispatch.ReservedAt.UTC(), st.Dispatch.Deadline.UTC()
		d.ReservedAt, d.Deadline = &at, &deadline
	}
	// The reason the scan ended: on ScanDispatched before an operation was
	// recorded, on ScanCompleted after.
	reason := v1alpha1.ReasonScanRunEnded
	if c := meta.FindStatusCondition(run.Status.Conditions, v1alpha1.ConditionScanDispatched); c != nil && c.Status == metav1.ConditionFalse {
		reason = c.Reason
	}
	if c := meta.FindStatusCondition(run.Status.Conditions, v1alpha1.ConditionScanCompleted); st.Operation != nil && c != nil && c.Status == metav1.ConditionFalse {
		reason = c.Reason
	}
	// Start was, or may have been, sent once the reservation is recorded.
	sent := publication.ScanNotPerformed
	if st.Dispatch != nil {
		sent = publication.ScanRequested
	}
	switch {
	case st.State == v1alpha1.RunScanRetrieved || st.State == v1alpha1.RunScanCompleted:
		d.Disposition, d.Reason = publication.ScanCompleted, publication.ScanReasonResultAssessed
	case st.State == v1alpha1.RunScanDispatched:
		// Not reached at closure: the collection phase begins only once
		// the scan phase ended.
		d.Disposition, d.Reason = publication.ScanStarted, publication.ScanReasonResultNotRetrieved
	case st.Operation != nil:
		// The provider confirmed an operation whose result is not used.
		d.Disposition, d.Reason = publication.ScanStarted, reason
	case st.State == v1alpha1.RunScanFailed && reason == v1alpha1.ReasonScanStartFailed:
		// The provider refused Start.
		d.Disposition, d.Reason = publication.ScanNotPerformed, reason
	default:
		// Revoked, Lost, TimedOut, NotPerformed and ProtocolViolation
		// without a usable identity: requested when Start may have been
		// sent, otherwise not performed.
		d.Disposition, d.Reason = sent, reason
	}
	if st.Operation != nil && (d.Disposition == publication.ScanStarted || d.Disposition == publication.ScanCompleted) {
		d.OperationID = st.Operation.ID
	}
	return d
}
