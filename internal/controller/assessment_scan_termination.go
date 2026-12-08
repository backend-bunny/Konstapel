package controller

// Whether a binding's previous scan stopped at the provider (owner decision
// 2026-12-05, add-external-assessment-providers task 4.3).
//
// Two scans of a binding never run at once. A previous operation's
// deadline passing does not establish that it stopped: the protocol does
// not require a provider to stop work at the deadline Start carries, and a
// cancellation may stay unconfirmed. So the binding's reservation is
// replaced by a later run only when the reserved scan's termination is
// Confirmed: no Start was sent, the provider reported a terminal state
// while the run followed the operation, or the run's cancellation is
// Confirmed. Otherwise, once nothing can change it any more (Unconfirmed),
// the binding starts no further scan until a compliance administrator
// names that scan in spec.assessment.scan.acknowledgedUnconfirmedScan, an
// explicit, recorded administrative recovery that never claims the scan
// stopped.
//
// The run that holds the reservation records its termination on the
// binding (status.assessment.scanReservation.termination) as soon as its
// status establishes it, so the binding reports the block (ScanReady) and
// later runs read it even after that run is gone. A later run that finds
// no record reads the reserving run's status itself, and a reserving run
// that no longer exists is Unconfirmed (RunDeleted).

import (
	"context"
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
)

// scanTermination is what is established about whether a reserved scan
// stopped at the provider. state is empty while it can still change: the
// scan or its cancellation is in progress.
type scanTermination struct {
	state       v1alpha1.ScanTerminationState
	reason      string
	operationID string
	// run names the run that reserved the scan, for messages.
	run string
}

func (t scanTermination) final() bool { return t.state != "" }

func (t scanTermination) record(now time.Time) *v1alpha1.ScanTermination {
	return &v1alpha1.ScanTermination{State: t.state, Reason: t.reason, OperationID: t.operationID, ObservedAt: metav1.NewTime(now)}
}

// runScanTermination establishes from a run's status whether its scan
// stopped at the provider. Only positive evidence confirms it: no Start was
// sent, the provider reported a terminal state while the run followed the
// operation, or the run's cancellation is Confirmed. A deadline never does.
func runScanTermination(run *v1alpha1.AssessmentRun) scanTermination {
	st := run.Status.Scan
	t := scanTermination{run: run.Name}
	if st != nil && st.Operation != nil {
		t.operationID = st.Operation.ID
	}
	is := func(state v1alpha1.ScanTerminationState, reason string) scanTermination {
		t.state, t.reason = state, reason
		return t
	}
	inPhase := scanPending(st) || scanRunning(st)
	switch {
	case !scanAuthorized(st):
		return is(v1alpha1.ScanTerminationConfirmed, v1alpha1.ScanTerminationNotDispatched)
	case inPhase && !runDone(run):
		// The run may still send Start, or follows its operation.
		return t
	case st.Dispatch == nil:
		// Start is sent only after the dispatch is recorded.
		return is(v1alpha1.ScanTerminationConfirmed, v1alpha1.ScanTerminationNotDispatched)
	case st.Cancellation != nil:
		switch st.Cancellation.State {
		case v1alpha1.ScanCancelConfirmed:
			return is(v1alpha1.ScanTerminationConfirmed, v1alpha1.ScanTerminationCancelConfirmed)
		case v1alpha1.ScanCancelUnconfirmed:
			return is(v1alpha1.ScanTerminationUnconfirmed, st.Cancellation.Reason)
		}
		if !run.DeletionTimestamp.IsZero() {
			// A run being deleted no longer advances its cancellation.
			return is(v1alpha1.ScanTerminationUnconfirmed, v1alpha1.ScanTerminationRunDeleted)
		}
		return t
	case inPhase:
		// The run closed while it dispatched or followed its operation (a
		// controller that did not poll scans): nothing follows it.
		if st.Operation == nil {
			return is(v1alpha1.ScanTerminationUnconfirmed, "NoOperation")
		}
		return is(v1alpha1.ScanTerminationUnconfirmed, v1alpha1.ScanTerminationNotFollowed)
	case st.Operation == nil:
		// The scan phase ended after Start was or may have been sent and
		// without an operation identity or a cancellation: the provider
		// refused Start. An earlier Start whose answer was lost may have
		// created an operation the run cannot name.
		return is(v1alpha1.ScanTerminationUnconfirmed, "NoOperation")
	}
	// The scan phase ended with an operation and without a cancellation:
	// every other end requests one, so the provider reported the operation
	// succeeded, failed or cancelled.
	return is(v1alpha1.ScanTerminationConfirmed, v1alpha1.ScanTerminationProviderTerminal)
}

// deletedScanTermination is the termination of a run deleted during its
// scan phase, after its one best-effort Cancel answered state (unspecified
// when nothing answered): Confirmed only on a terminal answer.
func deletedScanTermination(run *v1alpha1.AssessmentRun, state providerv1.OperationState) scanTermination {
	t := runScanTermination(run)
	if t.final() {
		return t
	}
	switch state {
	case providerv1.OperationState_OPERATION_STATE_CANCELED, providerv1.OperationState_OPERATION_STATE_FAILED, providerv1.OperationState_OPERATION_STATE_SUCCEEDED:
		t.state, t.reason = v1alpha1.ScanTerminationConfirmed, v1alpha1.ScanTerminationCancelConfirmed
	default:
		t.state, t.reason = v1alpha1.ScanTerminationUnconfirmed, v1alpha1.ScanTerminationRunDeleted
	}
	return t
}

// recordScanTermination records t on the binding's reservation, once, when
// the reservation is the run's and t is final. The write carries the
// binding's resourceVersion, so it never overwrites a newer reservation.
func (r *AssessmentRunReconciler) recordScanTermination(ctx context.Context, run *v1alpha1.AssessmentRun, t scanTermination) error {
	st := run.Status.Scan
	if !scanAuthorized(st) || st.Dispatch == nil || !t.final() || run.Status.Binding == nil {
		return nil
	}
	b := &v1alpha1.ComplianceBinding{}
	switch err := r.Client.Get(ctx, client.ObjectKey{Name: run.Spec.BindingRef.Name}, b); {
	case apierrors.IsNotFound(err):
		return nil
	case err != nil:
		return err
	}
	if string(b.UID) != run.Status.Binding.UID || b.Status.Assessment == nil {
		return nil
	}
	held := b.Status.Assessment.ScanReservation
	if held == nil || held.RunUID != string(run.UID) || held.Termination != nil {
		return nil
	}
	held.Termination = t.record(r.now())
	if err := r.Client.Status().Update(ctx, b); err != nil {
		return err
	}
	log.FromContext(ctx).Info("scan termination recorded on the binding's reservation", "run", run.Name, "binding", b.Name,
		"state", t.state, "reason", t.reason)
	return nil
}

// scanTerminationUnrecorded reports whether run holds its binding's scan
// reservation and the binding does not record yet whether the reserved scan
// stopped: Start was or may have been sent, and no termination is on the
// reservation.
func (r *AssessmentRunReconciler) scanTerminationUnrecorded(ctx context.Context, run *v1alpha1.AssessmentRun) (bool, error) {
	st := run.Status.Scan
	if !scanAuthorized(st) || st.Dispatch == nil || run.Status.Binding == nil {
		return false, nil
	}
	b := &v1alpha1.ComplianceBinding{}
	switch err := r.Client.Get(ctx, client.ObjectKey{Name: run.Spec.BindingRef.Name}, b); {
	case apierrors.IsNotFound(err):
		return false, nil
	case err != nil:
		return false, err
	}
	if string(b.UID) != run.Status.Binding.UID || b.Status.Assessment == nil {
		return false, nil
	}
	held := b.Status.Assessment.ScanReservation
	return held != nil && held.RunUID == string(run.UID) && held.Termination == nil, nil
}

// releaseDone releases a terminal run's retention finalizer, but not while
// the run holds its binding's scan reservation without a recorded
// termination (owner decision 2026-12-08). A run that failed after Start
// (for example CaptureLost after a leader change) keeps its operation
// identity and its cancellation in its status: deleting it before the
// termination is recorded would end the cancellation and leave the binding
// to find the run gone, Unconfirmed (RunDeleted) without the operation
// identity that an exact acknowledgement names. Held, a deleted run records
// its termination (RunDeleted, with the operation identity) first, and the
// finalizer is released at the next reconcile.
func (r *AssessmentRunReconciler) releaseDone(ctx context.Context, run *v1alpha1.AssessmentRun) (ctrl.Result, error) {
	switch pending, err := r.scanTerminationUnrecorded(ctx, run); {
	case err != nil:
		return ctrl.Result{}, err
	case pending:
		return ctrl.Result{RequeueAfter: scanCancelRetry}, nil
	}
	return ctrl.Result{}, r.release(ctx, run)
}

// reservedRun reads the run that holds a reservation, uncached; nil when
// it no longer exists.
func (r *AssessmentRunReconciler) reservedRun(ctx context.Context, b *v1alpha1.ComplianceBinding, held *v1alpha1.ScanReservation) (*v1alpha1.AssessmentRun, error) {
	if held.RunName != "" {
		run := &v1alpha1.AssessmentRun{}
		switch err := r.reader().Get(ctx, client.ObjectKey{Name: held.RunName}, run); {
		case apierrors.IsNotFound(err):
			return nil, nil
		case err != nil:
			return nil, err
		}
		if string(run.UID) != held.RunUID {
			return nil, nil
		}
		return run, nil
	}
	// A reservation taken before its run's name was recorded.
	list := &v1alpha1.AssessmentRunList{}
	if err := r.reader().List(ctx, list, client.MatchingLabels{LabelRunBinding: string(b.UID)}); err != nil {
		return nil, err
	}
	for i := range list.Items {
		if string(list.Items[i].UID) == held.RunUID {
			return &list.Items[i], nil
		}
	}
	return nil, nil
}

// heldScanTermination is the termination of the scan a reservation holds:
// recorded on the binding, otherwise established from the reserving run's
// status, and Unconfirmed (RunDeleted) when that run is gone.
func (r *AssessmentRunReconciler) heldScanTermination(ctx context.Context, b *v1alpha1.ComplianceBinding, held *v1alpha1.ScanReservation) (scanTermination, error) {
	if t := held.Termination; t != nil {
		return scanTermination{state: t.State, reason: t.Reason, operationID: t.OperationID, run: held.RunName}, nil
	}
	run, err := r.reservedRun(ctx, b, held)
	switch {
	case err != nil:
		return scanTermination{}, err
	case run == nil:
		return scanTermination{state: v1alpha1.ScanTerminationUnconfirmed, reason: v1alpha1.ScanTerminationRunDeleted, run: held.RunName}, nil
	}
	return runScanTermination(run), nil
}

// acknowledgement is the binding's acknowledgement of the reserved scan's
// unconfirmed termination when it names that scan exactly: the reserving
// run and the operation identity recorded for it (none when none was).
func acknowledgement(b *v1alpha1.ComplianceBinding, held *v1alpha1.ScanReservation, t scanTermination) *v1alpha1.AcknowledgedScan {
	block := scanBlock(b)
	if block == nil || block.AcknowledgedUnconfirmedScan == nil || t.state != v1alpha1.ScanTerminationUnconfirmed {
		return nil
	}
	a := block.AcknowledgedUnconfirmedScan
	if a.RunUID != held.RunUID || a.OperationID != t.operationID {
		return nil
	}
	return &v1alpha1.AcknowledgedScan{RunUID: a.RunUID, OperationID: a.OperationID, BindingGeneration: b.Generation}
}

// previousScanMessage explains a scan held back by the binding's previous
// scan: blocked once its termination is Unconfirmed, waiting while it is in
// progress. It names the reserving run, never the provider's operation
// identity, which the binding's status records for the acknowledgement.
func previousScanMessage(t scanTermination, eligibility time.Time) string {
	run := "the run that reserved it"
	if t.run != "" {
		run = "run " + t.run
	}
	if t.final() {
		return fmt.Sprintf("scan not performed: the binding's previous scan (reserved by %s) is not known to have stopped at the provider (termination Unconfirmed: %s); "+
			"its deadline passing does not establish that it stopped, so the binding starts no further scan until the provider confirms it or a compliance administrator "+
			"names that scan in spec.assessment.scan.acknowledgedUnconfirmedScan (see status.assessment.scanReservation); existing evidence is assessed under the normal freshness rules",
			run, t.reason)
	}
	return fmt.Sprintf("waiting until the binding's previous scan (reserved by %s) is known to have stopped at the provider: its scan or cancellation is still in progress; the run's eligibility deadline %s is not extended",
		run, eligibility.UTC().Format(time.RFC3339))
}

// scanReservationChanged passes binding updates whose scan reservation
// changed, so the binding reconciler reports ScanReady from the recorded
// termination; other status churn is left to the generation predicate.
func scanReservationChanged() predicate.Funcs {
	reservation := func(o client.Object) *v1alpha1.ScanReservation {
		b, ok := o.(*v1alpha1.ComplianceBinding)
		if !ok || b.Status.Assessment == nil {
			return nil
		}
		return b.Status.Assessment.ScanReservation
	}
	return predicate.Funcs{
		CreateFunc:  func(event.CreateEvent) bool { return false },
		DeleteFunc:  func(event.DeleteEvent) bool { return false },
		GenericFunc: func(event.GenericEvent) bool { return false },
		UpdateFunc: func(e event.UpdateEvent) bool {
			return !equality.Semantic.DeepEqual(reservation(e.ObjectOld), reservation(e.ObjectNew))
		},
	}
}
