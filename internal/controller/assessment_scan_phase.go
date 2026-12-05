package controller

// The scan phase and cancellation of an Authorized scan
// (add-external-assessment-providers task 4.3; design 4H and 4K, owner
// decisions of 2026-12-04).
//
// After Start returned an operation, the controller re-checks the
// authorization and polls the operation with Get at most every
// scanPollInterval, until it ends or the scan deadline
// (status.scan.dispatch.deadline) passes. Dispatch, retries, polling and
// result retrieval share that one budget. A succeeded operation's result
// is read through the durable transfer of Decision 13 and verified; only
// then is the scan Retrieved, and the run's collection uses that result
// instead of sending Collect. Every other end (failed, cancelled by the
// provider, uncertain, revoked, timed out, lost) is not a result: the run
// collects existing evidence in its one collection window, and never
// attributes it to the scan. The scan is Completed once the package that
// captures and assesses its result is published.
//
// A scan that ends while its operation may still run requests
// cancellation (status.scan.cancellation). Cancel, then Get, are sent at
// most scanCancelAttempts times, scanCancelRetry apart, also to a
// registration whose new requests are disabled; the provider's terminal
// answer confirms it, anything else leaves it unconfirmed. The run never
// waits for it: cancellation continues beside the collection phase and
// after the run closed, and changes only run status.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// pollScan advances a running operation within the scan deadline: it
// re-checks the authorization, sends Get and, once the operation
// succeeded, retrieves its result. It returns wait while the scan phase
// continues.
func (r *AssessmentRunReconciler) pollScan(ctx context.Context, run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding, x *ExternalCollection, p *externalPlan) (ctrl.Result, bool, error) {
	st := run.Status.Scan
	now := r.now()
	deadline := st.Dispatch.Deadline.Time
	end := func(e scanEnd) (ctrl.Result, bool, error) {
		return ctrl.Result{}, false, r.endScanPhase(ctx, run, e)
	}
	if !x.scanDispatchEnabled() {
		return end(scanEnd{state: v1alpha1.RunScanLost, reason: v1alpha1.ReasonScanDispatchUnavailable, cancel: v1alpha1.ReasonScanDispatchUnavailable,
			msg: "this controller does not dispatch scans (--experimental-scan-dispatch is off): the operation is not polled or read, and it is cancelled"})
	}
	if !now.Before(deadline) {
		// A timeout ends at its deadline, however late it is observed. An
		// operation whose result reference is recorded reported success:
		// it is terminal, so only its result is given up.
		if t, err := external.TransferDir(filepath.Join(r.staging(run), scanTransferDir)).Load(); err == nil && t != nil {
			return end(scanEnd{state: v1alpha1.RunScanTimedOut, reason: v1alpha1.ReasonScanTimedOut, at: deadline,
				msg: fmt.Sprintf("the provider reported success, but its result was not retrieved and verified by the scan deadline %s; it is neither assessed nor acknowledged", deadline.UTC().Format(time.RFC3339))})
		}
		return end(scanEnd{state: v1alpha1.RunScanTimedOut, reason: v1alpha1.ReasonScanTimedOut, at: deadline, cancel: v1alpha1.ReasonScanTimedOut,
			msg: fmt.Sprintf("the operation did not end with a retrieved result before the scan deadline %s; its result is never read, and it is cancelled", deadline.UTC().Format(time.RFC3339))})
	}
	in, _, err := r.stagedScanInput(run)
	switch {
	case err != nil:
		return ctrl.Result{}, true, err
	case in == nil:
		return end(scanEnd{state: v1alpha1.RunScanLost, reason: v1alpha1.ReasonScanLost, cancel: v1alpha1.ReasonScanLost,
			msg: "the staged scan input is gone or differs from the frozen input digest, so the authorization cannot be re-checked; the operation is not polled and is cancelled"})
	}
	// Revocation stops polling-driven reads at once (design 4H).
	why, err := r.scanRevoked(ctx, run, x, p, in, true)
	switch {
	case err != nil:
		return ctrl.Result{}, true, err
	case why != "":
		return end(scanEnd{state: v1alpha1.RunScanRevoked, reason: v1alpha1.ReasonScanRevoked, cancel: v1alpha1.ReasonScanRevoked,
			msg: "the scan is revoked while its operation ran: " + why + "; its result is never read or acknowledged, the whole operation is cancelled, and the scan's coverage is incomplete"})
	}
	cctx, cancel := context.WithTimeout(ctx, min(scanCallTimeout, deadline.Sub(now)))
	op, err := external.GetScan(cctx, x.dialer(), p.Frozen, st.Operation.ID)
	cancel()
	if err != nil {
		switch {
		case ctx.Err() != nil:
			return ctrl.Result{}, true, ctx.Err()
		case providerkit.ReasonOf(err) == providerv1.ErrorReason_ERROR_REASON_NOT_FOUND:
			return end(scanEnd{state: v1alpha1.RunScanLost, reason: v1alpha1.ReasonScanLost, cancel: v1alpha1.ReasonScanLost, notFound: true,
				msg: "the provider no longer knows the operation; no result exists for this run, and it cannot confirm that the scan stopped"})
		case scanIncompatible(err):
			return end(scanEnd{state: v1alpha1.RunScanLost, reason: v1alpha1.ReasonScanLost, cancel: v1alpha1.ReasonScanLost,
				msg: "the endpoint no longer serves the frozen identity, so the operation cannot be followed: " + truncate(err.Error())})
		case scanRetryable(err):
			return r.scanNote(ctx, run, "Get was not answered ("+truncate(err.Error())+"); it is sent again until the scan deadline "+deadline.UTC().Format(time.RFC3339), now, deadline)
		}
		return end(scanEnd{state: v1alpha1.RunScanFailed, reason: v1alpha1.ReasonScanProtocolViolation, cancel: v1alpha1.ReasonScanProtocolViolation,
			msg: "Get returned an answer outside the protocol: " + truncate(err.Error())})
	}
	key := &providerv1.ScanKey{RunUid: string(run.UID), RegistrationUid: st.Registration.UID, RegistrationRevision: st.Registration.Revision, InputDigest: st.InputDigest}
	if !proto.Equal(op.GetKey(), key) {
		return end(scanEnd{state: v1alpha1.RunScanFailed, reason: v1alpha1.ReasonScanProtocolViolation, cancel: v1alpha1.ReasonScanProtocolViolation,
			msg: "Get returned the operation under another scan key than the run's; it is cancelled and its result is never read"})
	}
	if limit := uint32(st.Limits.MaxAttempts); op.GetMaxAttempts() > limit || op.GetAttempt() > limit {
		return end(scanEnd{state: v1alpha1.RunScanFailed, reason: v1alpha1.ReasonScanProtocolViolation, cancel: v1alpha1.ReasonScanProtocolViolation,
			msg: fmt.Sprintf("the operation reports attempt %d of %d, above the frozen maxAttempts %d; it is cancelled", op.GetAttempt(), op.GetMaxAttempts(), limit)})
	}
	state := strings.TrimPrefix(op.GetState().String(), "OPERATION_STATE_")
	switch op.GetState() {
	case providerv1.OperationState_OPERATION_STATE_SUCCEEDED:
		return r.retrieveScan(ctx, run, b, x, p, op, deadline)
	case providerv1.OperationState_OPERATION_STATE_FAILED:
		return end(scanEnd{state: v1alpha1.RunScanFailed, reason: v1alpha1.ReasonScanFailed,
			msg: fmt.Sprintf("the operation failed at attempt %d of %d: an execution error, never a finding; existing evidence is assessed and not attributed to the scan", op.GetAttempt(), op.GetMaxAttempts())})
	case providerv1.OperationState_OPERATION_STATE_CANCELED:
		return end(scanEnd{state: v1alpha1.RunScanFailed, reason: v1alpha1.ReasonScanCanceledByProvider,
			msg: "the provider cancelled the operation without a request from this run; existing evidence is assessed and not attributed to the scan"})
	case providerv1.OperationState_OPERATION_STATE_UNCERTAIN:
		return end(scanEnd{state: v1alpha1.RunScanFailed, reason: v1alpha1.ReasonOperationUncertain, cancel: v1alpha1.ReasonOperationUncertain,
			msg: "the provider cannot establish whether the operation still runs; no result is used, and it is cancelled"})
	}
	return r.scanNote(ctx, run, fmt.Sprintf("the operation is %s, attempt %d of %d; it is polled until it ends or the scan deadline %s passes",
		state, op.GetAttempt(), op.GetMaxAttempts(), deadline.UTC().Format(time.RFC3339)), now, deadline)
}

// scanNote records progress of the scan phase in its ScanCompleted
// condition (only when it changed) and waits for the next poll.
func (r *AssessmentRunReconciler) scanNote(ctx context.Context, run *v1alpha1.AssessmentRun, msg string, now, deadline time.Time) (ctrl.Result, bool, error) {
	if c := meta.FindStatusCondition(run.Status.Conditions, v1alpha1.ConditionScanCompleted); c == nil || c.Message != truncateMsg(msg) {
		meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionScanCompleted, Status: metav1.ConditionUnknown,
			Reason: v1alpha1.ReasonScanRunning, Message: truncateMsg(msg)})
		if err := r.Client.Status().Update(ctx, run); err != nil {
			return ctrl.Result{}, true, err
		}
	}
	return ctrl.Result{RequeueAfter: min(scanPollInterval, max(deadline.Sub(now), time.Second))}, true, nil
}

// retrieveScan reads a succeeded operation's result within the scan
// deadline and ends the scan phase Retrieved once the verified bytes are
// staged. Provider completion alone is not success: a result that expired,
// is gone or fails verification ends it ResultLost, and one not read by
// the deadline ends it TimedOut at the deadline. The operation is terminal,
// so nothing is cancelled.
func (r *AssessmentRunReconciler) retrieveScan(ctx context.Context, run *v1alpha1.AssessmentRun, b *v1alpha1.ComplianceBinding, x *ExternalCollection, p *externalPlan,
	op *providerv1.Operation, deadline time.Time) (ctrl.Result, bool, error) {
	dir := r.staging(run)
	if err := os.MkdirAll(filepath.Join(dir, scanTransferDir), 0o700); err != nil {
		return ctrl.Result{}, true, err
	}
	payload, stop, err := external.RetrieveScanResult(ctx, x.dialer(), p.Frozen, op.GetResult(), r.Assess.collectionLimits(b), deadline,
		external.TransferDir(filepath.Join(dir, scanTransferDir)))
	if err != nil {
		return ctrl.Result{}, true, err
	}
	now := r.now()
	if stop != nil {
		switch {
		case stop.Reason == external.StopDeadline || !now.Before(deadline):
			return ctrl.Result{}, false, r.endScanPhase(ctx, run, scanEnd{state: v1alpha1.RunScanTimedOut, reason: v1alpha1.ReasonScanTimedOut, at: deadline,
				msg: "the provider reported success, but its result was not retrieved and verified by the scan deadline (" + stop.Message + "); it is neither assessed nor acknowledged"})
		case stop.Reason == external.StopUnavailable:
			return r.scanNote(ctx, run, "the operation succeeded; its result could not be read yet ("+stop.Message+"); the transfer resumes until the scan deadline "+
				deadline.UTC().Format(time.RFC3339), now, deadline)
		}
		return ctrl.Result{}, false, r.endScanPhase(ctx, run, scanEnd{state: v1alpha1.RunScanFailed, reason: v1alpha1.ReasonResultLost,
			msg: fmt.Sprintf("the operation succeeded, but its result is not usable (%s): %s; existing evidence is assessed and not attributed to the scan", stop.Reason, stop.Message)})
	}
	if err := writeFileAtomic(filepath.Join(dir, scanResultStaged), payload); err != nil {
		return ctrl.Result{}, true, err
	}
	return ctrl.Result{}, false, r.endScanPhase(ctx, run, scanEnd{state: v1alpha1.RunScanRetrieved, reason: v1alpha1.ReasonScanResultRetrieved,
		msg: fmt.Sprintf("the operation succeeded and its result (%d bytes, %s) was retrieved and verified; it is the run's collection result, complete once it is captured in the published package",
			op.GetResult().GetSizeBytes(), op.GetResult().GetSha256())})
}

// retrievedScan is the staged result of a Retrieved scan and its
// reference, which the run's collection uses instead of Collect.
func (r *AssessmentRunReconciler) retrievedScan(run *v1alpha1.AssessmentRun) (*providerv1.ResultReference, []byte, error) {
	dir := r.staging(run)
	t, err := external.TransferDir(filepath.Join(dir, scanTransferDir)).Load()
	if err != nil {
		return nil, nil, err
	}
	if t == nil {
		return nil, nil, errors.New("the retrieved scan result's reference is not staged")
	}
	payload, err := os.ReadFile(filepath.Join(dir, scanResultStaged))
	if err != nil {
		return nil, nil, err
	}
	return t.Reference, payload, nil
}

// scanLimitation is a limitation the scan adds to a run's closure: a
// stable reason code and its explanation. The package records it as a
// stale scope, so the run's coverage is incomplete and never a pass.
type scanLimitation struct {
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

func (l *scanLimitation) String() string { return l.Reason + ": " + l.Message }

// scanPartition is the part of the run's inventory its staged scan input
// was authorized for (external.ScanPartition). A scan input that is no
// longer staged as it was frozen is an error: the scope a retrieved
// result may be attributed within is then unknown.
func (r *AssessmentRunReconciler) scanPartition(run *v1alpha1.AssessmentRun, p *externalPlan) (external.Inventory, error) {
	in, _, err := r.stagedScanInput(run)
	switch {
	case err != nil:
		return external.Inventory{}, err
	case in == nil:
		return external.Inventory{}, errors.New("the frozen scan input is no longer staged as it was frozen, so the scan's authorized scope is unknown")
	}
	return external.ScanPartition(p.Inventory, in), nil
}

// narrowerScan explains the expectations of the run's inventory that a
// retrieved scan result cannot cover, because the scan's authorized scope
// (its namespaces and checks, in the staged input; part, its partition of
// the inventory) is narrower than the run's (interim limitation, owner
// decision 2026-12-04): the retrieved result is the run's only capture and
// is attributed within part only, so they stay missing. nil when the scan
// covers every expectation.
func narrowerScan(p *externalPlan, part external.Inventory) *scanLimitation {
	total := p.expected()
	outside := total - part.Expectations()
	if outside == 0 {
		return nil
	}
	return &scanLimitation{Reason: v1alpha1.ReasonScanScopeNarrower, Message: fmt.Sprintf(
		"%d of %d expected observations are outside the scan's authorized scope (its namespace selector or checks are narrower than the binding's targets and checks); the scan's result is this run's only capture and counts only within that scope, so they have no evidence in this run and the run is incomplete (interim limitation: existing evidence is not collected for them)",
		outside, total)}
}

// revokedScan is the limitation of a scan revoked after its reservation:
// Start was or may have been sent, so the scan's coverage is incomplete
// (design 4H) while the existing evidence the run collects is kept. A
// scan revoked before its reservation was not performed and adds none.
func revokedScan(st *v1alpha1.RunScanStatus) *scanLimitation {
	if !scanAuthorized(st) || st.State != v1alpha1.RunScanRevoked || st.Dispatch == nil {
		return nil
	}
	msg := "the scan was revoked after it was reserved, so its coverage"
	if st.Scope != nil {
		msg += fmt.Sprintf(" (%d namespaces, %d workloads)", st.Scope.Namespaces, st.Scope.Workloads)
	}
	return &scanLimitation{Reason: v1alpha1.ReasonScanRevoked, Message: msg + " is incomplete; the existing evidence this run collected is kept and is not attributed to the scan, and revocation cannot undo source access or scanning already done"}
}

// markScanCompleted records that the package capturing a Retrieved scan's
// result was published: the scan is complete (design 4K).
func markScanCompleted(run *v1alpha1.AssessmentRun) {
	st := run.Status.Scan
	if !scanAuthorized(st) || st.State != v1alpha1.RunScanRetrieved {
		return
	}
	st.State = v1alpha1.RunScanCompleted
	c := meta.FindStatusCondition(run.Status.Conditions, v1alpha1.ConditionScanCompleted)
	msg := "the scan's result was retrieved and is captured and assessed in the published package"
	if c != nil {
		msg = c.Message + "; " + msg
	}
	meta.SetStatusCondition(&run.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionScanCompleted, Status: metav1.ConditionTrue,
		Reason: v1alpha1.ReasonScanResultRetrieved, Message: truncateMsg(msg)})
}

// scanFrozen is the frozen identity a cancellation reaches: the run's
// staged plan, or, without its staging (a closed run, a successor), the
// registration as it is now when it still has the frozen UID, release and
// protocol revision. It returns why the operation cannot be reached
// otherwise: the registration is removed, replaced or changed.
func (r *AssessmentRunReconciler) scanFrozen(ctx context.Context, run *v1alpha1.AssessmentRun, x *ExternalCollection) (external.Frozen, string, error) {
	st := run.Status.Scan
	current, err := x.registration(ctx, st.Registration.Name)
	if err != nil {
		return external.Frozen{}, "", err
	}
	var p externalPlan
	if err := assessment.Read(filepath.Join(r.staging(run), externalStaged), &p); err == nil && p.Frozen.UID == st.Registration.UID {
		if err := p.Frozen.Continue(current, ""); err != nil {
			return external.Frozen{}, err.Error(), nil
		}
		return p.Frozen, "", nil
	}
	if current == nil {
		return external.Frozen{}, fmt.Sprintf("registration %s no longer exists", st.Registration.Name), nil
	}
	f := external.Expected(current)
	if f.UID != st.Registration.UID || f.ReleaseDigest != st.Registration.ReleaseDigest || f.ProtocolRevision != st.Registration.ProtocolRevision {
		return external.Frozen{}, fmt.Sprintf("registration %s is no longer the frozen uid %s and release %s", st.Registration.Name, st.Registration.UID, st.Registration.ReleaseDigest), nil
	}
	// The operation was started under Scan: Cancel and Get still reach it
	// when the registration no longer allows new scans (design 4H).
	if !f.Allows(v1alpha1.ProviderCapabilityScan) {
		f.Capabilities = append(f.Capabilities, v1alpha1.ProviderCapabilityScan)
		slices.Sort(f.Capabilities)
	}
	return f, "", nil
}

// advanceCancellation sends the next Cancel or Get of a requested
// cancellation once scanCancelRetry has passed since the previous one,
// records it in run status before sending it, so restarts never add an
// exchange, and records the answer in run status only (design 4H): Confirmed when
// the provider reports a terminal state, Unconfirmed when it reports
// uncertain or does not know the operation, when the registration is
// gone, or when scanCancelAttempts exchanges brought no terminal answer.
// It returns when the next exchange is due, zero when none is.
func (r *AssessmentRunReconciler) advanceCancellation(ctx context.Context, run *v1alpha1.AssessmentRun) (time.Duration, error) {
	st := run.Status.Scan
	if st == nil || st.Cancellation == nil || st.Cancellation.State != v1alpha1.ScanCancelRequested || st.Operation == nil {
		return 0, nil
	}
	c := st.Cancellation
	now := r.now()
	if c.LastAttemptAt != nil {
		if due := c.LastAttemptAt.Add(scanCancelRetry); now.Before(due) {
			return due.Sub(now), nil
		}
	}
	unconfirmed := func(reason, msg string) (time.Duration, error) {
		c.State, c.Reason = v1alpha1.ScanCancelUnconfirmed, reason
		setCancelCondition(run, msg)
		log.FromContext(ctx).Info("scan cancellation unconfirmed", "run", run.Name, "cause", c.Cause, "reason", reason)
		return 0, r.Client.Status().Update(ctx, run)
	}
	until := " The provider may run the scan until its deadline " + st.Dispatch.Deadline.UTC().Format(time.RFC3339) + "."
	x := r.Assess.External
	if x == nil {
		return unconfirmed("Unreachable", "cancellation unconfirmed ("+c.Cause+"): registered providers are no longer enabled on this controller, so Cancel cannot be sent."+until)
	}
	f, why, err := r.scanFrozen(ctx, run, x)
	if err != nil {
		return 0, err
	}
	if why != "" {
		return unconfirmed("Unreachable", "cancellation unconfirmed ("+c.Cause+"): "+why+", so Cancel cannot be sent."+until)
	}
	if c.Attempts >= scanCancelAttempts {
		// Every exchange was recorded before it was sent, and the last
		// one's answer was not: never a sixth.
		return unconfirmed("AttemptsExhausted", fmt.Sprintf("cancellation unconfirmed (%s): %d exchanges were sent and none recorded a terminal answer.%s", c.Cause, c.Attempts, until))
	}
	// The exchange is recorded before it is sent, so a restart or a new
	// leader never resets the bound: at most scanCancelAttempts in all,
	// at least scanCancelRetry apart.
	at := metav1.NewTime(now)
	c.Attempts++
	c.LastAttemptAt = &at
	if err := r.Client.Status().Update(ctx, run); err != nil {
		return 0, err
	}
	// The update decoded the stored run into run: continue on its status.
	st = run.Status.Scan
	c = st.Cancellation
	cctx, cancel := context.WithTimeout(ctx, scanCallTimeout)
	var op *providerv1.Operation
	call := "Cancel"
	if c.OperationState == "" {
		// Cancel until the provider answered one; Get afterwards.
		op, err = external.CancelScan(cctx, x.dialer(), f, st.Operation.ID)
	} else {
		call = "Get"
		op, err = external.GetScan(cctx, x.dialer(), f, st.Operation.ID)
	}
	cancel()
	if err != nil {
		switch {
		case ctx.Err() != nil:
			return 0, ctx.Err()
		case providerkit.ReasonOf(err) == providerv1.ErrorReason_ERROR_REASON_NOT_FOUND:
			return unconfirmed("NotFound", "cancellation unconfirmed ("+c.Cause+"): the provider does not know the operation, so it cannot confirm that the scan stopped."+until)
		case c.Attempts >= scanCancelAttempts:
			return unconfirmed("Unreachable", fmt.Sprintf("cancellation unconfirmed (%s): %s was not answered in %d attempts (%s).%s", c.Cause, call, c.Attempts, truncate(err.Error()), until))
		}
		setCancelCondition(run, fmt.Sprintf("cancellation requested (%s): %s attempt %d of %d was not answered (%s); it is sent again", c.Cause, call, c.Attempts, scanCancelAttempts, truncate(err.Error())))
		return scanCancelRetry, r.Client.Status().Update(ctx, run)
	}
	state := strings.TrimPrefix(op.GetState().String(), "OPERATION_STATE_")
	c.OperationState = operationStateName(op.GetState())
	switch op.GetState() {
	case providerv1.OperationState_OPERATION_STATE_CANCELED, providerv1.OperationState_OPERATION_STATE_FAILED, providerv1.OperationState_OPERATION_STATE_SUCCEEDED:
		c.State = v1alpha1.ScanCancelConfirmed
		msg := fmt.Sprintf("cancellation confirmed (%s): the provider reports the operation %s", c.Cause, state)
		if op.GetState() == providerv1.OperationState_OPERATION_STATE_SUCCEEDED {
			msg += "; a late success: its result is neither read nor acknowledged and expires at the provider"
		}
		setCancelCondition(run, msg)
		log.FromContext(ctx).Info("scan cancellation confirmed", "run", run.Name, "cause", c.Cause, "state", state)
		return 0, r.Client.Status().Update(ctx, run)
	case providerv1.OperationState_OPERATION_STATE_UNCERTAIN:
		return unconfirmed("Uncertain", "cancellation unconfirmed ("+c.Cause+"): the provider cannot establish whether the operation still runs."+until)
	}
	if c.Attempts >= scanCancelAttempts {
		return unconfirmed("AttemptsExhausted", fmt.Sprintf("cancellation unconfirmed (%s): the operation is still %s after %d attempts.%s", c.Cause, state, c.Attempts, until))
	}
	setCancelCondition(run, fmt.Sprintf("cancellation requested (%s): the provider reports the operation %s after attempt %d of %d; it is asked again", c.Cause, state, c.Attempts, scanCancelAttempts))
	return scanCancelRetry, r.Client.Status().Update(ctx, run)
}

// operationStateName is status.scan.cancellation.operationState of a
// protocol operation state.
func operationStateName(s providerv1.OperationState) string {
	switch s {
	case providerv1.OperationState_OPERATION_STATE_PENDING:
		return "Pending"
	case providerv1.OperationState_OPERATION_STATE_RUNNING:
		return "Running"
	case providerv1.OperationState_OPERATION_STATE_SUCCEEDED:
		return "Succeeded"
	case providerv1.OperationState_OPERATION_STATE_FAILED:
		return "Failed"
	case providerv1.OperationState_OPERATION_STATE_CANCELING:
		return "Canceling"
	case providerv1.OperationState_OPERATION_STATE_CANCELED:
		return "Canceled"
	}
	return "Uncertain"
}

// cancelOnDelete sends one best-effort Cancel for the running operation of
// a run deleted during its scan phase, before its finalizer is released:
// no run status remains to record a cancellation in (design 4K). It
// returns the state the provider answered, unspecified when none did; the
// binding's reservation records whether that confirms termination.
func (r *AssessmentRunReconciler) cancelOnDelete(ctx context.Context, run *v1alpha1.AssessmentRun) providerv1.OperationState {
	st := run.Status.Scan
	x := r.Assess.External
	if !scanRunning(st) || st.Operation == nil || x == nil {
		return providerv1.OperationState_OPERATION_STATE_UNSPECIFIED
	}
	f, why, err := r.scanFrozen(ctx, run, x)
	if err != nil || why != "" {
		log.FromContext(ctx).Info("the running scan of a deleted run cannot be cancelled", "run", run.Name, "reason", why, "error", err)
		return providerv1.OperationState_OPERATION_STATE_UNSPECIFIED
	}
	cctx, cancel := context.WithTimeout(ctx, scanCallTimeout)
	defer cancel()
	op, err := external.CancelScan(cctx, x.dialer(), f, st.Operation.ID)
	if err != nil {
		log.FromContext(ctx).Info("Cancel for the running scan of a deleted run failed", "run", run.Name, "error", err.Error())
		return providerv1.OperationState_OPERATION_STATE_UNSPECIFIED
	}
	log.FromContext(ctx).Info("Cancel sent for the running scan of a deleted run", "run", run.Name, "state", op.GetState().String())
	return op.GetState()
}
