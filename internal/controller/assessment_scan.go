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
// existing evidence under the normal freshness rules. The run records its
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
const dispatchUnavailable = "scan not performed: this controller does not dispatch scans (scan dispatch is unfinished and off unless the controller runs with the experimental --experimental-scan-dispatch flag); the authorization is unchanged, nothing was reserved or sent, and existing evidence is assessed under the normal freshness rules"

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

// scanEnded reports whether an Authorized scan's dispatch has ended: it
// was dispatched, or ended without a Start that will be sent.
func scanEnded(st *v1alpha1.RunScanStatus) bool {
	return st == nil || st.Authorization != v1alpha1.RunScanAuthorized || (st.State != "" && st.State != v1alpha1.RunScanPending)
}

// endScan records an Authorized scan's dispatch outcome.
func (r *AssessmentRunReconciler) endScan(ctx context.Context, run *v1alpha1.AssessmentRun, state v1alpha1.RunScanState, reason, msg string) error {
	st := run.Status.Scan
	st.State, st.NextEligibleAt = state, nil
	status := metav1.ConditionFalse
	if state == v1alpha1.RunScanDispatched {
		status = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionScanDispatched, Status: status, Reason: reason, Message: truncateMsg(msg)})
	log.FromContext(ctx).Info("scan dispatch ended", "run", run.Name, "state", state, "reason", reason)
	return r.Client.Status().Update(ctx, run)
}

// endScanWithRun records the scan of a run that ends before its scan was
// dispatched: NotPerformed when nothing was reserved, Lost when Start may
// have been sent without an answer, so the provider may hold an operation
// this run cannot track. It changes run only; the caller writes it.
func endScanWithRun(run *v1alpha1.AssessmentRun, why string) {
	st := run.Status.Scan
	if scanEnded(st) {
		return
	}
	state, reason, msg := v1alpha1.RunScanNotPerformed, v1alpha1.ReasonScanRunEnded, "the run ended before its scan was dispatched: "+why
	switch {
	case why == v1alpha1.ReasonCaptureLost && st.Dispatch == nil:
		state, reason, msg = v1alpha1.RunScanLost, v1alpha1.ReasonScanLost,
			"the run's staging, with its scan input, was lost; a successor never sends Start without it, and no Start was sent"
	case st.Dispatch != nil:
		state, reason, msg = v1alpha1.RunScanLost, v1alpha1.ReasonScanLost,
			"the run ended before Start was answered; an operation the provider may have created is not tracked: "+why
	}
	st.State, st.NextEligibleAt = state, nil
	meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionScanDispatched, Status: metav1.ConditionFalse, Reason: reason, Message: truncateMsg(msg)})
}

// dispatchScan dispatches a registered provider run's Authorized scan
// before its collection (design 4E). It returns wait when the run must be
// reconciled again before it collects (res says when); otherwise the scan
// is dispatched or ended and collection proceeds. deadline is the run's
// collection deadline, which waiting never extends.
func (r *AssessmentRunReconciler) dispatchScan(ctx context.Context, run *v1alpha1.AssessmentRun, x *ExternalCollection, p *externalPlan, deadline time.Time) (ctrl.Result, bool, error) {
	st := run.Status.Scan
	if scanEnded(st) {
		return ctrl.Result{}, false, nil
	}
	if !x.scanDispatchEnabled() {
		// A scan frozen by a controller that dispatched scans: this one
		// sends nothing more.
		state, msg := v1alpha1.RunScanNotPerformed, dispatchUnavailable
		if st.Dispatch != nil {
			state, msg = v1alpha1.RunScanLost, "this controller does not dispatch scans (--experimental-scan-dispatch is off); no further Start is sent, and an operation the provider may have created after the recorded reservation is not tracked by this run"
		}
		return ctrl.Result{}, false, r.endScan(ctx, run, state, v1alpha1.ReasonScanDispatchUnavailable, msg)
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
		return ctrl.Result{}, false, r.endScan(ctx, run, v1alpha1.RunScanLost, v1alpha1.ReasonScanLost, why)
	}
	// Freezing never bypasses revocation or provider disablement: the
	// binding and the registration are read again before anything is
	// reserved or sent.
	why, err := r.scanRevoked(ctx, run, x, p, in)
	switch {
	case err != nil:
		return ctrl.Result{}, true, err
	case why != "":
		msg := "no Start is sent: " + why
		if st.Dispatch != nil {
			msg = "no further Start is sent: " + why
		}
		return ctrl.Result{}, false, r.endScan(ctx, run, v1alpha1.RunScanRevoked, v1alpha1.ReasonScanRevoked, msg)
	}
	now := r.now()
	if st.Dispatch == nil {
		if !now.Before(deadline) {
			return ctrl.Result{}, false, r.endScan(ctx, run, v1alpha1.RunScanNotPerformed, v1alpha1.ReasonScanRunEnded,
				fmt.Sprintf("the run's collection deadline %s passed before the scan was reserved; existing evidence is assessed", deadline.UTC().Format(time.RFC3339)))
		}
		reservedAt, next, err := r.reserveScan(ctx, run, now)
		switch {
		case apierrors.IsConflict(err):
			// Another writer changed the binding: read it again.
			return ctrl.Result{RequeueAfter: time.Second}, true, nil
		case err != nil:
			return ctrl.Result{}, true, err
		case reservedAt.IsZero() && !next.Before(deadline):
			return ctrl.Result{}, false, r.endScan(ctx, run, v1alpha1.RunScanNotPerformed, v1alpha1.ReasonMinIntervalNotElapsed,
				fmt.Sprintf("scan not performed: the binding's previous scan reservation allows the next scan at %s (minInterval %s), after this run's collection deadline %s; existing evidence is assessed under the normal freshness rules",
					next.UTC().Format(time.RFC3339), st.Limits.MinInterval, deadline.UTC().Format(time.RFC3339)))
		case reservedAt.IsZero():
			// Authorized but too early: wait, within the run's deadline.
			// Rate limiting never changes the authorization.
			at := metav1.NewTime(next)
			msg := fmt.Sprintf("waiting until %s for the binding's minInterval %s since its previous scan reservation; the run's collection deadline %s is not extended",
				next.UTC().Format(time.RFC3339), st.Limits.MinInterval, deadline.UTC().Format(time.RFC3339))
			if c := meta.FindStatusCondition(run.Status.Conditions, v1alpha1.ConditionScanDispatched); st.NextEligibleAt == nil || !st.NextEligibleAt.Equal(&at) ||
				c == nil || c.Reason != v1alpha1.ReasonMinIntervalNotElapsed {
				st.NextEligibleAt = &at
				meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionScanDispatched, Status: metav1.ConditionUnknown,
					Reason: v1alpha1.ReasonMinIntervalNotElapsed, Message: msg})
				if err := r.Client.Status().Update(ctx, run); err != nil {
					return ctrl.Result{}, true, err
				}
			}
			return ctrl.Result{RequeueAfter: next.Sub(now) + time.Second}, true, nil
		}
		timeout, _, err := frozenDurations(st)
		if err != nil {
			return ctrl.Result{}, true, err
		}
		// The reservation is recorded once, before the first Start: a
		// successor that finds the reservation on the binding records the
		// same reservedAt, and every Start carries this deadline.
		st.Dispatch = &v1alpha1.ScanDispatch{ReservedAt: metav1.NewTime(reservedAt), Deadline: metav1.NewTime(reservedAt.Add(timeout))}
		st.NextEligibleAt = nil
		meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionScanDispatched, Status: metav1.ConditionUnknown,
			Reason: v1alpha1.ReasonScanDispatchPending, Message: fmt.Sprintf("reserved at %s; Start is sent with deadline %s",
				reservedAt.UTC().Format(time.RFC3339), st.Dispatch.Deadline.UTC().Format(time.RFC3339))})
		if err := r.Client.Status().Update(ctx, run); err != nil {
			return ctrl.Result{}, true, err
		}
	}
	return r.startScan(ctx, run, x, p, input, deadline)
}

// startScan sends Start for a reserved scan and records the operation.
func (r *AssessmentRunReconciler) startScan(ctx context.Context, run *v1alpha1.AssessmentRun, x *ExternalCollection, p *externalPlan, input []byte, deadline time.Time) (ctrl.Result, bool, error) {
	st := run.Status.Scan
	now := r.now()
	scanDeadline := st.Dispatch.Deadline.Time
	end := deadline
	if scanDeadline.Before(end) {
		end = scanDeadline
	}
	if !now.Before(end) {
		return ctrl.Result{}, false, r.endScan(ctx, run, v1alpha1.RunScanTimedOut, v1alpha1.ReasonScanTimedOut,
			fmt.Sprintf("no Start was answered before %s (the run's collection deadline or the scan deadline); no further Start is sent, and an operation the provider may have created is not tracked by this run",
				end.UTC().Format(time.RFC3339)))
	}
	key := &providerv1.ScanKey{RunUid: string(run.UID), RegistrationUid: st.Registration.UID, RegistrationRevision: st.Registration.Revision, InputDigest: st.InputDigest}
	cctx, cancel := context.WithTimeout(ctx, scanCallTimeout)
	op, err := external.StartScan(cctx, x.dialer(), p.Frozen, key, input, scanDeadline)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return ctrl.Result{}, true, ctx.Err()
		}
		if !scanRetryable(err) {
			return ctrl.Result{}, false, r.endScan(ctx, run, v1alpha1.RunScanFailed, v1alpha1.ReasonScanStartFailed,
				"the provider refused Start; no further Start is sent: "+truncate(err.Error()))
		}
		msg := "Start was not answered (" + truncate(err.Error()) + "); it is sent again with the same key, input and deadline"
		if c := meta.FindStatusCondition(run.Status.Conditions, v1alpha1.ConditionScanDispatched); c == nil || c.Message != truncateMsg(msg) {
			meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionScanDispatched, Status: metav1.ConditionUnknown,
				Reason: v1alpha1.ReasonScanDispatchPending, Message: truncateMsg(msg)})
			if err := r.Client.Status().Update(ctx, run); err != nil {
				return ctrl.Result{}, true, err
			}
		}
		return ctrl.Result{RequeueAfter: min(scanStartRetry, max(end.Sub(now), time.Second))}, true, nil
	}
	id := op.GetOperationId()
	if len(id) > 253 || !operationID.MatchString(id) {
		return ctrl.Result{}, false, r.endScan(ctx, run, v1alpha1.RunScanFailed, v1alpha1.ReasonScanProtocolViolation,
			"Start returned an operation identity that cannot be recorded; no further Start is sent")
	}
	st.Operation = &v1alpha1.ScanOperationReference{ID: id}
	if limit := uint32(st.Limits.MaxAttempts); op.GetMaxAttempts() > limit || op.GetAttempt() > limit {
		// A protocol violation, handled as a cancellation of the recorded
		// operation (task 4.3).
		return ctrl.Result{}, false, r.endScan(ctx, run, v1alpha1.RunScanFailed, v1alpha1.ReasonScanProtocolViolation,
			fmt.Sprintf("the operation reports attempt %d of %d, above the frozen maxAttempts %d; no further Start is sent", op.GetAttempt(), op.GetMaxAttempts(), limit))
	}
	return ctrl.Result{}, false, r.endScan(ctx, run, v1alpha1.RunScanDispatched, v1alpha1.ReasonScanDispatched,
		fmt.Sprintf("scan started, not completed: Start returned an operation in state %s, attempt %d of %d, with deadline %s; this controller does not poll it or read its result, and the run assesses existing evidence",
			strings.TrimPrefix(op.GetState().String(), "OPERATION_STATE_"), op.GetAttempt(), op.GetMaxAttempts(), scanDeadline.UTC().Format(time.RFC3339)))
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

// reserveScan takes, or finds, the run's minInterval reservation on its
// binding (design 4E): the binding is read uncached, and the reservation
// is written with its resourceVersion as a precondition, so of two
// replicas only one succeeds and the other reads again. A reservation of
// another run within the frozen minInterval of now holds the scan back
// until next. The reservation is never released: a failed, revoked or
// timed-out scan still counts.
func (r *AssessmentRunReconciler) reserveScan(ctx context.Context, run *v1alpha1.AssessmentRun, now time.Time) (reservedAt, next time.Time, err error) {
	_, interval, err := frozenDurations(run.Status.Scan)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	b := &v1alpha1.ComplianceBinding{}
	if err := r.reader().Get(ctx, client.ObjectKey{Name: run.Spec.BindingRef.Name}, b); err != nil {
		return time.Time{}, time.Time{}, err
	}
	if run.Status.Binding == nil || string(b.UID) != run.Status.Binding.UID {
		return time.Time{}, time.Time{}, apierrors.NewConflict(v1alpha1.GroupVersion.WithResource("compliancebindings").GroupResource(), b.Name,
			errors.New("the binding was replaced; the scan is re-checked"))
	}
	var held *v1alpha1.ScanReservation
	if b.Status.Assessment != nil {
		held = b.Status.Assessment.ScanReservation
	}
	switch {
	case held != nil && held.RunUID == string(run.UID):
		return held.ReservedAt.Time, time.Time{}, nil
	case held != nil && now.Before(held.ReservedAt.Add(interval)):
		return time.Time{}, held.ReservedAt.Add(interval), nil
	}
	if b.Status.Assessment == nil {
		b.Status.Assessment = &v1alpha1.BindingAssessmentStatus{}
	}
	b.Status.Assessment.ScanReservation = &v1alpha1.ScanReservation{RunUID: string(run.UID), ReservedAt: metav1.NewTime(now)}
	if err := r.Client.Status().Update(ctx, b); err != nil {
		return time.Time{}, time.Time{}, err
	}
	log.FromContext(ctx).Info("scan reserved", "run", run.Name, "binding", b.Name, "reservedAt", now)
	return now, time.Time{}, nil
}

// scanRevoked re-reads the binding and the registration and explains why
// the frozen scan may no longer be dispatched, or returns "" (design 4E,
// 4H): the binding must still be the frozen one with mode Enabled, the
// frozen contract pin and trigger, and an effective scope (4C) that covers
// every frozen namespace that still exists and every frozen check; the
// registration must still have the frozen UID and revision, newRequests
// Enabled, Scan allowed and be Ready. Comparison uses the effective scope,
// never selector text; expansion and deleted namespaces never revoke.
func (r *AssessmentRunReconciler) scanRevoked(ctx context.Context, run *v1alpha1.AssessmentRun, x *ExternalCollection, p *externalPlan, in *providerkit.ScanInput) (string, error) {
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
// scan block. A started scan is never reported completed: this controller
// does not read a scan's result (task 4.3). Built-in and registered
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
	reason := v1alpha1.ReasonScanRunEnded
	if c := meta.FindStatusCondition(run.Status.Conditions, v1alpha1.ConditionScanDispatched); c != nil && c.Reason != v1alpha1.ReasonScanDispatchPending {
		reason = c.Reason
	}
	// Start was, or may have been, sent once the reservation is recorded.
	sent := publication.ScanNotPerformed
	if st.Dispatch != nil {
		sent = publication.ScanRequested
	}
	switch st.State {
	case v1alpha1.RunScanDispatched:
		d.Disposition, d.Reason = publication.ScanStarted, publication.ScanReasonResultNotRetrieved
	case v1alpha1.RunScanFailed:
		switch {
		case st.Operation != nil:
			// The provider started an operation outside the frozen bounds.
			d.Disposition, d.Reason = publication.ScanStarted, reason
		case reason == v1alpha1.ReasonScanProtocolViolation:
			// Start was answered with an operation that cannot be tracked.
			d.Disposition, d.Reason = sent, reason
		default:
			// The provider refused Start.
			d.Disposition, d.Reason = publication.ScanNotPerformed, reason
		}
	default:
		// Revoked, Lost, TimedOut and NotPerformed: requested when Start
		// may have been sent, otherwise not performed. A run that closed
		// before its scan ended is reported the same way (RunEnded).
		d.Disposition, d.Reason = sent, reason
	}
	if st.Operation != nil && d.Disposition == publication.ScanStarted {
		d.OperationID = st.Operation.ID
	}
	return d
}
