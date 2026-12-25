package controller

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/publication"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// Two scans of a binding never run at once, and a previous operation's
// deadline passing never establishes that it stopped (owner decision
// 2026-12-05, add-external-assessment-providers task 4.3): a later scan
// starts only once the previous scan's termination is Confirmed (no Start,
// a terminal state the provider reported, a confirmed cancellation). An
// Unconfirmed termination blocks the binding's scans, across controller
// restarts and replicas, until a compliance administrator names exactly
// that scan in spec.assessment.scan.acknowledgedUnconfirmedScan.

// manualRun creates a manual run of the scan env's binding and admits it.
func (e *scanEnv) manualRun(name string) string {
	e.t.Helper()
	m := &v1alpha1.AssessmentRun{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{LabelRunBinding: "uid-rep"}},
		Spec: v1alpha1.AssessmentRunSpec{BindingRef: v1alpha1.BindingReference{Name: "rep"}, Scope: v1alpha1.RunScopeBinding}}
	if err := e.c.Create(context.Background(), m); err != nil {
		e.t.Fatal(err)
	}
	if got := e.next(); got != name {
		e.t.Fatalf("admitted %s, want %s", got, name)
	}
	return name
}

// unreachable makes the provider stop answering Get and Cancel.
func unreachable(*extScanner, *providerv1.Operation, string) error {
	return providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_UNAVAILABLE, "the provider is down")
}

// unconfirmed lets a dispatched scan's provider stop answering: the scan
// times out at its deadline, the run closes, and its cancellation ends
// Unconfirmed after the bounded attempts.
func (e *scanEnv) unconfirmed(name string) *v1alpha1.AssessmentRun {
	e.t.Helper()
	e.sc.setProgress(unreachable)
	e.now = e.run(name).Status.Scan.Dispatch.Deadline.Add(time.Second)
	e.finish(name)
	r := e.cancelSteps(name, scanCancelAttempts)
	if c := r.Status.Scan.Cancellation; c == nil || c.State != v1alpha1.ScanCancelUnconfirmed || c.Reason != "Unreachable" {
		e.t.Fatalf("cancellation %+v", c)
	}
	return r
}

func (e *scanEnv) setAcknowledgement(a *v1alpha1.UnconfirmedScanAcknowledgement) {
	e.t.Helper()
	e.setBinding(func(b *v1alpha1.ComplianceBinding) { b.Spec.Assessment.Scan.AcknowledgedUnconfirmedScan = a })
}

// blocked reports whether a run's scan was not performed because of the
// binding's previous scan, with no Start sent.
func blocked(r *v1alpha1.AssessmentRun) bool {
	dc := condOf(r, v1alpha1.ConditionScanDispatched)
	return r.Status.Scan.State == v1alpha1.RunScanNotPerformed && r.Status.Scan.Dispatch == nil && dc != nil && dc.Status == metav1.ConditionFalse &&
		dc.Reason == v1alpha1.ReasonPreviousScanUnterminated
}

func TestUnconfirmedScanTerminationBlocksTheBinding(t *testing.T) {
	e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) {
		s.Triggers = []v1alpha1.TriggerType{v1alpha1.TriggerScheduled, v1alpha1.TriggerManual}
		s.Limits = &v1alpha1.ScanLimits{Timeout: "30m", MinInterval: "1h"}
	}))
	// No scheduled run comes due while the manual runs below run.
	e.setBinding(func(b *v1alpha1.ComplianceBinding) { b.Spec.Assessment.Interval = "720h" })
	first, r := e.dispatched()
	reservedAt, deadline := r.Status.Scan.Dispatch.ReservedAt.Time, r.Status.Scan.Dispatch.Deadline.Time
	r = e.unconfirmed(first)
	op := r.Status.Scan.Operation.ID

	// The run's reservation records the unconfirmed termination with the
	// operation identity an acknowledgement must name.
	res := e.reservation()
	if res.RunUID != string(r.UID) || res.RunName != first || res.Termination == nil || res.Termination.State != v1alpha1.ScanTerminationUnconfirmed ||
		res.Termination.Reason != "Unreachable" || res.Termination.OperationID != op || res.AcknowledgedUnconfirmedScan != nil {
		t.Fatalf("reservation %+v %+v", res, res.Termination)
	}

	// Long after minInterval and the scan's deadline, later runs start no
	// scan: the deadline passing does not establish that it stopped. They
	// assess existing evidence, and their packages say why.
	n := 0
	step := func(at time.Time) *v1alpha1.AssessmentRun {
		t.Helper()
		n++
		e.now = at
		name := e.manualRun("manual-" + string(rune('a'+n)))
		e.step(name)
		return e.finish(name)
	}
	for _, at := range []time.Time{reservedAt.Add(2 * time.Hour), deadline.Add(48 * time.Hour)} {
		r := step(at)
		switch {
		case !blocked(r) || len(e.sc.sent()) != 1:
			t.Fatalf("at %s: %d starts, scan %+v %+v", at, len(e.sc.sent()), r.Status.Scan, condOf(r, v1alpha1.ConditionScanDispatched))
		case !strings.Contains(condOf(r, v1alpha1.ConditionScanDispatched).Message, "acknowledgedUnconfirmedScan") ||
			!strings.Contains(condOf(r, v1alpha1.ConditionScanDispatched).Message, first):
			t.Fatalf("the block is not explained: %s", condOf(r, v1alpha1.ConditionScanDispatched).Message)
		case strings.Contains(condOf(r, v1alpha1.ConditionScanDispatched).Message, op):
			t.Fatal("the provider's operation identity was copied into another run's condition")
		case r.Status.Phase != v1alpha1.RunCompleted || r.Status.Summary.Evidence.Completeness != "Complete":
			t.Fatalf("existing evidence: %s %+v", r.Status.Phase, r.Status.Summary)
		case e.reservation().RunUID != res.RunUID:
			t.Fatalf("the blocked run took the reservation: %+v", e.reservation())
		}
		if got := e.packagedScan(r); got.Disposition != publication.ScanNotPerformed || got.Reason != v1alpha1.ReasonPreviousScanUnterminated || got.ReservedAt != nil {
			t.Fatalf("packaged scan %+v", got)
		}
	}

	// A restarted controller and a second replica read the same block.
	e.restart()
	if r := step(e.now.Add(time.Hour)); !blocked(r) {
		t.Fatalf("after a restart %+v", r.Status.Scan)
	}
	e.now = e.now.Add(time.Hour)
	name := e.manualRun("replicas")
	other := &AssessmentRunReconciler{Client: e.c, Assess: e.ar, Runtime: e.rr.Runtime, Now: func() time.Time { return e.now }, Instance: "replica-2"}
	var wg sync.WaitGroup
	for _, rr := range []*AssessmentRunReconciler{e.rr, other} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 3 {
				_, _ = rr.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: name}})
			}
		}()
	}
	wg.Wait()
	if r := e.finish(name); !blocked(r) || len(e.sc.sent()) != 1 {
		t.Fatalf("two replicas: %d starts, %+v", len(e.sc.sent()), r.Status.Scan)
	}

	// An acknowledgement that does not name the scan exactly does not
	// unblock it: another run, no operation identity, another operation.
	for _, a := range []*v1alpha1.UnconfirmedScanAcknowledgement{
		{RunUID: "uid-another-run", OperationID: op},
		{RunUID: res.RunUID},
		{RunUID: res.RunUID, OperationID: op + "x"},
	} {
		e.setAcknowledgement(a)
		if r := step(e.now.Add(time.Hour)); !blocked(r) || len(e.sc.sent()) != 1 {
			t.Fatalf("acknowledgement %+v unblocked the binding: %+v", a, r.Status.Scan)
		}
	}

	// The exact acknowledgement lets the next scan start, and the
	// reservation and the run record what they relied on.
	e.sc.setProgress(running)
	e.setAcknowledgement(&v1alpha1.UnconfirmedScanAcknowledgement{RunUID: res.RunUID, OperationID: op})
	gen := e.binding("rep").Generation
	e.now = e.now.Add(time.Hour)
	second := e.manualRun("acknowledged")
	e.step(second)
	r = e.run(second)
	want := v1alpha1.AcknowledgedScan{RunUID: res.RunUID, OperationID: op, BindingGeneration: gen}
	switch got := e.reservation(); {
	case r.Status.Scan.State != v1alpha1.RunScanDispatched || len(e.sc.sent()) != 2:
		t.Fatalf("after the acknowledgement: %d starts, %+v", len(e.sc.sent()), r.Status.Scan)
	case got.RunUID != string(r.UID) || got.AcknowledgedUnconfirmedScan == nil || *got.AcknowledgedUnconfirmedScan != want || got.Termination != nil:
		t.Fatalf("reservation %+v", got)
	case r.Status.Scan.Dispatch.AcknowledgedUnconfirmedScan == nil || *r.Status.Scan.Dispatch.AcknowledgedUnconfirmedScan != want:
		t.Fatalf("dispatch %+v", r.Status.Scan.Dispatch)
	}

	// The acknowledgement released only that scan: when the new scan's
	// termination is unconfirmed too, the binding blocks again although
	// the old acknowledgement is still in its spec.
	r = e.unconfirmed(second)
	if r := step(e.now.Add(2 * time.Hour)); !blocked(r) || len(e.sc.sent()) != 2 {
		t.Fatalf("a stale acknowledgement unblocked a later scan: %+v", r.Status.Scan)
	}
	if got := e.reservation(); got.RunUID != string(e.run(second).UID) || got.Termination == nil || got.Termination.State != v1alpha1.ScanTerminationUnconfirmed {
		t.Fatalf("reservation %+v", got)
	}
}

// A previous scan whose termination is confirmed lets the next scan start
// after minInterval, before the previous scan's deadline: the provider
// reported a terminal state, so no overlap is possible.
func TestConfirmedScanTerminationReleasesTheBinding(t *testing.T) {
	for name, end := range map[string]func(e *scanEnv, run string){
		"completed": func(e *scanEnv, run string) {
			e.sc.setProgress(nil)
			e.now = e.now.Add(time.Minute)
			e.finish(run)
		},
		"failed at the provider": func(e *scanEnv, run string) {
			e.sc.setProgress(func(_ *extScanner, op *providerv1.Operation, _ string) error {
				op.State = providerv1.OperationState_OPERATION_STATE_FAILED
				return nil
			})
			e.now = e.now.Add(time.Minute)
			e.finish(run)
		},
		"cancellation confirmed": func(e *scanEnv, run string) {
			e.setBinding(func(b *v1alpha1.ComplianceBinding) { b.Spec.Assessment.Scan.Mode = v1alpha1.ScanModeDisabled })
			e.now = e.now.Add(time.Minute)
			e.finish(run)
			e.cancelSteps(run, 1)
			e.setBinding(func(b *v1alpha1.ComplianceBinding) { b.Spec.Assessment.Scan.Mode = v1alpha1.ScanModeEnabled })
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) {
				s.Triggers = []v1alpha1.TriggerType{v1alpha1.TriggerScheduled, v1alpha1.TriggerManual}
				s.Limits = &v1alpha1.ScanLimits{Timeout: "6h", MinInterval: "1h"}
			}))
			first, r := e.dispatched()
			deadline := r.Status.Scan.Dispatch.Deadline.Time
			end(e, first)
			res := e.reservation()
			if res.Termination == nil || res.Termination.State != v1alpha1.ScanTerminationConfirmed {
				t.Fatalf("reservation %+v %+v (scan %+v)", res, res.Termination, e.run(first).Status.Scan)
			}
			e.sc.setProgress(running)
			e.now = res.ReservedAt.Add(time.Hour + time.Minute)
			next := e.manualRun("manual-1")
			e.step(next)
			if r := e.run(next); r.Status.Scan.State != v1alpha1.RunScanDispatched || len(e.sc.sent()) != 2 || !e.now.Before(deadline) {
				t.Fatalf("%d starts, %+v", len(e.sc.sent()), r.Status.Scan)
			}
			if got := e.reservation(); got.AcknowledgedUnconfirmedScan != nil || got.RunName != next {
				t.Fatalf("reservation %+v", got)
			}
		})
	}
}

// A previous scan whose cancellation is still in progress holds the next
// scan back, pending, within its eligibility deadline; once the provider
// confirms the cancellation, the next scan starts.
func TestScanWaitsForTheCancellationInProgress(t *testing.T) {
	e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) {
		s.Triggers = []v1alpha1.TriggerType{v1alpha1.TriggerScheduled, v1alpha1.TriggerManual}
		s.Limits = &v1alpha1.ScanLimits{Timeout: "30m", MinInterval: "1h"}
	}))
	first, r := e.dispatched()
	stopping := func(_ *extScanner, op *providerv1.Operation, _ string) error {
		op.State = providerv1.OperationState_OPERATION_STATE_CANCELING
		return nil
	}
	e.sc.setProgress(stopping)
	e.now = r.Status.Scan.Dispatch.ReservedAt.Add(time.Hour + time.Minute)
	r = e.finish(first)
	if c := r.Status.Scan.Cancellation; c == nil || c.State != v1alpha1.ScanCancelRequested || e.reservation().Termination != nil {
		t.Fatalf("cancellation %+v, reservation %+v", c, e.reservation())
	}
	collections := len(e.st.sent())
	next := e.manualRun("manual-1")
	res := e.step(next)
	r = e.run(next)
	dc := condOf(r, v1alpha1.ConditionScanDispatched)
	switch {
	case r.Status.Scan.State != v1alpha1.RunScanPending || dc.Status != metav1.ConditionUnknown || dc.Reason != v1alpha1.ReasonPreviousScanUnterminated:
		t.Fatalf("waiting %+v %+v", r.Status.Scan, dc)
	case len(e.sc.sent()) != 1 || len(e.st.sent()) != collections || r.Status.Phase != v1alpha1.RunCollecting:
		t.Fatalf("the waiting run started a scan or collected: %d starts, %d collections, %s", len(e.sc.sent()), len(e.st.sent()), r.Status.Phase)
	case res.RequeueAfter <= 0 || res.RequeueAfter > scanCancelRetry:
		t.Fatalf("requeue %v", res.RequeueAfter)
	case condOf(r, v1alpha1.ConditionScanAuthorized).Status != metav1.ConditionTrue:
		t.Fatal("waiting changed the authorization")
	}
	// The provider confirms the cancellation.
	e.sc.setProgress(func(_ *extScanner, op *providerv1.Operation, _ string) error {
		op.State = providerv1.OperationState_OPERATION_STATE_CANCELED
		return nil
	})
	e.cancelSteps(first, 1)
	if got := e.reservation().Termination; got == nil || got.State != v1alpha1.ScanTerminationConfirmed || got.Reason != v1alpha1.ScanTerminationCancelConfirmed {
		t.Fatalf("termination %+v", got)
	}
	e.sc.setProgress(running)
	e.step(next)
	if r = e.run(next); r.Status.Scan.State != v1alpha1.RunScanDispatched || len(e.sc.sent()) != 2 {
		t.Fatalf("after the confirmation: %d starts, %+v", len(e.sc.sent()), r.Status.Scan)
	}

	// A run that still waits at its eligibility deadline does not scan.
	t.Run("eligibility deadline", func(t *testing.T) {
		e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) {
			s.Triggers = []v1alpha1.TriggerType{v1alpha1.TriggerScheduled, v1alpha1.TriggerManual}
			s.Limits = &v1alpha1.ScanLimits{Timeout: "30m", MinInterval: "1h"}
		}))
		first, r := e.dispatched()
		e.sc.setProgress(stopping)
		e.now = r.Status.Scan.Dispatch.ReservedAt.Add(time.Hour + time.Minute)
		e.finish(first)
		next := e.manualRun("manual-1")
		e.step(next)
		e.now = e.run(next).Status.Scan.Deadlines.Eligibility.Add(time.Second)
		r = e.finish(next)
		if !blocked(r) || len(e.sc.sent()) != 1 {
			t.Fatalf("%d starts, %+v %+v", len(e.sc.sent()), r.Status.Scan, condOf(r, v1alpha1.ConditionScanDispatched))
		}
	})
}

// A Start the provider refused leaves the termination unconfirmed: an
// earlier Start whose answer was lost may have created an operation the
// run cannot name. The acknowledgement then names the run alone.
func TestRefusedStartLeavesTerminationUnconfirmed(t *testing.T) {
	e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) {
		s.Triggers = []v1alpha1.TriggerType{v1alpha1.TriggerScheduled, v1alpha1.TriggerManual}
		s.Limits = &v1alpha1.ScanLimits{MinInterval: "1h"}
	}))
	e.sc.answer = func(n int) error {
		if n == 1 {
			return providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_UNAVAILABLE, "the response was lost")
		}
		return providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST, "this provider refuses the scan")
	}
	first := e.started()
	e.now = e.now.Add(time.Second)
	e.step(first)
	e.now = e.now.Add(scanStartRetry)
	r := e.finish(first)
	if r.Status.Scan.State != v1alpha1.RunScanFailed || r.Status.Scan.Operation != nil || len(e.sc.sent()) != 2 {
		t.Fatalf("%d starts, %+v", len(e.sc.sent()), r.Status.Scan)
	}
	res := e.reservation()
	if res.Termination == nil || res.Termination.State != v1alpha1.ScanTerminationUnconfirmed || res.Termination.Reason != "NoOperation" || res.Termination.OperationID != "" {
		t.Fatalf("termination %+v", res.Termination)
	}
	e.sc.answer = nil
	e.now = e.now.Add(2 * time.Hour)
	name := e.manualRun("manual-1")
	e.step(name)
	if r := e.finish(name); !blocked(r) {
		t.Fatalf("%+v", r.Status.Scan)
	}
	e.setAcknowledgement(&v1alpha1.UnconfirmedScanAcknowledgement{RunUID: res.RunUID})
	e.now = e.now.Add(time.Hour)
	name = e.manualRun("manual-2")
	e.step(name)
	if r := e.run(name); r.Status.Scan.State != v1alpha1.RunScanDispatched || r.Status.Scan.Dispatch.AcknowledgedUnconfirmedScan == nil {
		t.Fatalf("%+v", r.Status.Scan)
	}
}

// A run deleted during its scan phase records on the binding whether its
// one best-effort Cancel confirmed termination; a reserving run that is
// gone without a record is Unconfirmed (RunDeleted), recorded by the run
// that finds it, and an acknowledgement of the run alone releases it.
func TestDeletedReservingRunsLeaveTheirTermination(t *testing.T) {
	for name, c := range map[string]struct {
		cancel func(*extScanner, *providerv1.Operation, string) error
		state  v1alpha1.ScanTerminationState
		reason string
	}{
		"confirmed by the Cancel": {nil, v1alpha1.ScanTerminationConfirmed, v1alpha1.ScanTerminationCancelConfirmed},
		"no answer":               {unreachable, v1alpha1.ScanTerminationUnconfirmed, v1alpha1.ScanTerminationRunDeleted},
	} {
		t.Run(name, func(t *testing.T) {
			e := newScanEnv(t, scanAuth())
			run, r := e.dispatched()
			e.sc.setProgress(c.cancel)
			if err := e.c.Delete(context.Background(), r); err != nil {
				t.Fatal(err)
			}
			e.step(run)
			if got := e.reservation().Termination; got == nil || got.State != c.state || got.Reason != c.reason || got.OperationID != r.Status.Scan.Operation.ID {
				t.Fatalf("termination %+v", got)
			}
		})
	}
	t.Run("gone without a record", func(t *testing.T) {
		e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) {
			s.Triggers = []v1alpha1.TriggerType{v1alpha1.TriggerScheduled, v1alpha1.TriggerManual}
			s.Limits = &v1alpha1.ScanLimits{MinInterval: "1h"}
		}))
		first, r := e.dispatched()
		r = e.unconfirmed(first)
		// A reservation recorded before its termination was: the run is
		// gone, and nothing says whether its scan stopped.
		b := e.binding("rep")
		b.Status.Assessment.ScanReservation.Termination = nil
		b.Status.Assessment.ScanReservation.RunName = ""
		// The CRD refuses to remove a recorded termination: seed the
		// older stored state without validation.
		e.seedStatus(b)
		r.Finalizers = nil
		if err := e.c.Update(context.Background(), r); err != nil {
			t.Fatal(err)
		}
		if err := e.c.Delete(context.Background(), r); err != nil {
			t.Fatal(err)
		}
		e.now = e.now.Add(3 * time.Hour)
		name := e.manualRun("manual-1")
		e.step(name)
		if r := e.finish(name); !blocked(r) {
			t.Fatalf("%+v", r.Status.Scan)
		}
		got := e.reservation()
		if got.Termination == nil || got.Termination.State != v1alpha1.ScanTerminationUnconfirmed || got.Termination.Reason != v1alpha1.ScanTerminationRunDeleted || got.Termination.OperationID != "" {
			t.Fatalf("termination %+v", got.Termination)
		}
		e.setAcknowledgement(&v1alpha1.UnconfirmedScanAcknowledgement{RunUID: got.RunUID})
		e.sc.setProgress(running)
		e.now = e.now.Add(time.Hour)
		name = e.manualRun("manual-2")
		e.step(name)
		if r := e.run(name); r.Status.Scan.State != v1alpha1.RunScanDispatched {
			t.Fatalf("%+v", r.Status.Scan)
		}
	})
}

// A replica that records a termination its peer recorded first gets a
// conflict and reads it again: neither overwrites the other, and the
// blocked run never takes the reservation.
func TestScanTerminationRecordRaceBetweenReplicas(t *testing.T) {
	e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) {
		s.Triggers = []v1alpha1.TriggerType{v1alpha1.TriggerScheduled, v1alpha1.TriggerManual}
		s.Limits = &v1alpha1.ScanLimits{MinInterval: "1h"}
	}))
	first, _ := e.dispatched()
	r := e.unconfirmed(first)
	recorded := *e.reservation().Termination
	b := e.binding("rep")
	b.Status.Assessment.ScanReservation.Termination = nil
	// The CRD refuses to remove a recorded termination: seed the state
	// before either replica recorded it without validation.
	e.seedStatus(b)
	e.now = e.now.Add(3 * time.Hour)
	name := e.manualRun("manual-1")
	var once sync.Once
	e.rr.Client = interceptor.NewClient(e.c.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			if _, ok := obj.(*v1alpha1.ComplianceBinding); ok {
				// The reserving run's replica records it first.
				once.Do(func() {
					other := &AssessmentRunReconciler{Client: c, Assess: e.ar, Runtime: e.rr.Runtime, Now: func() time.Time { return e.now }}
					if err := other.recordScanTermination(ctx, r, runScanTermination(r)); err != nil {
						t.Errorf("peer: %v", err)
					}
				})
			}
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
	})
	if res := e.step(name); res.RequeueAfter <= 0 {
		t.Fatalf("the losing write: %+v", res)
	}
	got := e.reservation()
	if got.Termination == nil || got.Termination.State != recorded.State || got.Termination.Reason != recorded.Reason || got.RunUID != string(r.UID) {
		t.Fatalf("reservation %+v %+v", got, got.Termination)
	}
	if r := e.finish(name); !blocked(r) || len(e.sc.sent()) != 1 {
		t.Fatalf("%+v", r.Status.Scan)
	}
}

// runScanTermination confirms termination only on positive evidence.
func TestRunScanTerminationOfEachStatus(t *testing.T) {
	at := metav1.NewTime(time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC))
	dispatch := &v1alpha1.ScanDispatch{ReservedAt: at, Deadline: metav1.NewTime(at.Add(time.Hour))}
	op := &v1alpha1.ScanOperationReference{ID: "scan-1"}
	cancel := func(s v1alpha1.ScanCancellationState, reason string) *v1alpha1.ScanCancellation {
		return &v1alpha1.ScanCancellation{State: s, Cause: v1alpha1.ReasonScanTimedOut, RequestedAt: at, Reason: reason}
	}
	authorized := func(state v1alpha1.RunScanState, d *v1alpha1.ScanDispatch, o *v1alpha1.ScanOperationReference, c *v1alpha1.ScanCancellation) *v1alpha1.RunScanStatus {
		return &v1alpha1.RunScanStatus{Authorization: v1alpha1.RunScanAuthorized, State: state, Dispatch: d, Operation: o, Cancellation: c}
	}
	const confirmed, unconfirmed, progress = v1alpha1.ScanTerminationConfirmed, v1alpha1.ScanTerminationUnconfirmed, v1alpha1.ScanTerminationState("")
	for name, c := range map[string]struct {
		scan     *v1alpha1.RunScanStatus
		phase    v1alpha1.RunPhase
		deleting bool
		state    v1alpha1.ScanTerminationState
		reason   string
	}{
		"not authorized":                {&v1alpha1.RunScanStatus{Authorization: v1alpha1.RunScanNotAuthorized}, v1alpha1.RunCompleted, false, confirmed, "NotDispatched"},
		"pending, running run":          {authorized(v1alpha1.RunScanPending, nil, nil, nil), v1alpha1.RunCollecting, false, progress, ""},
		"pending after the dispatch":    {authorized(v1alpha1.RunScanPending, dispatch, nil, nil), v1alpha1.RunCollecting, false, progress, ""},
		"polled":                        {authorized(v1alpha1.RunScanDispatched, dispatch, op, nil), v1alpha1.RunCollecting, false, progress, ""},
		"not performed":                 {authorized(v1alpha1.RunScanNotPerformed, nil, nil, nil), v1alpha1.RunCompleted, false, confirmed, "NotDispatched"},
		"run ended before its dispatch": {authorized(v1alpha1.RunScanPending, nil, nil, nil), v1alpha1.RunFailed, false, confirmed, "NotDispatched"},
		"retrieved":                     {authorized(v1alpha1.RunScanRetrieved, dispatch, op, nil), v1alpha1.RunFailed, false, confirmed, "ProviderTerminal"},
		"completed":                     {authorized(v1alpha1.RunScanCompleted, dispatch, op, nil), v1alpha1.RunCompleted, false, confirmed, "ProviderTerminal"},
		"failed at the provider":        {authorized(v1alpha1.RunScanFailed, dispatch, op, nil), v1alpha1.RunCompleted, false, confirmed, "ProviderTerminal"},
		"refused Start":                 {authorized(v1alpha1.RunScanFailed, dispatch, nil, nil), v1alpha1.RunCompleted, false, unconfirmed, "NoOperation"},
		"cancellation requested":        {authorized(v1alpha1.RunScanTimedOut, dispatch, op, cancel(v1alpha1.ScanCancelRequested, "")), v1alpha1.RunCompleted, false, progress, ""},
		"cancellation requested, run deleted": {authorized(v1alpha1.RunScanTimedOut, dispatch, op, cancel(v1alpha1.ScanCancelRequested, "")), v1alpha1.RunCompleted, true,
			unconfirmed, "RunDeleted"},
		"cancellation confirmed":       {authorized(v1alpha1.RunScanTimedOut, dispatch, op, cancel(v1alpha1.ScanCancelConfirmed, "")), v1alpha1.RunCompleted, false, confirmed, "CancelConfirmed"},
		"cancellation unconfirmed":     {authorized(v1alpha1.RunScanTimedOut, dispatch, op, cancel(v1alpha1.ScanCancelUnconfirmed, "AttemptsExhausted")), v1alpha1.RunCompleted, false, unconfirmed, "AttemptsExhausted"},
		"no operation identity":        {authorized(v1alpha1.RunScanTimedOut, dispatch, nil, cancel(v1alpha1.ScanCancelUnconfirmed, "NoOperation")), v1alpha1.RunCompleted, false, unconfirmed, "NoOperation"},
		"closed without following":     {authorized(v1alpha1.RunScanDispatched, dispatch, op, nil), v1alpha1.RunCompleted, false, unconfirmed, "NotFollowed"},
		"closed before Start answered": {authorized(v1alpha1.RunScanPending, dispatch, nil, nil), v1alpha1.RunCompleted, false, unconfirmed, "NoOperation"},
	} {
		t.Run(name, func(t *testing.T) {
			run := &v1alpha1.AssessmentRun{ObjectMeta: metav1.ObjectMeta{Name: "run"}, Status: v1alpha1.AssessmentRunStatus{Phase: c.phase, Scan: c.scan}}
			if c.deleting {
				run.DeletionTimestamp = &at
			}
			got := runScanTermination(run)
			if got.state != c.state || got.reason != c.reason {
				t.Fatalf("termination %+v, want %s %s", got, c.state, c.reason)
			}
		})
	}
	// A run deleted during its scan phase: Confirmed only on a terminal
	// answer to its Cancel.
	active := &v1alpha1.AssessmentRun{Status: v1alpha1.AssessmentRunStatus{Phase: v1alpha1.RunCollecting, Scan: authorized(v1alpha1.RunScanDispatched, dispatch, op, nil)}}
	for state, want := range map[providerv1.OperationState]v1alpha1.ScanTerminationState{
		providerv1.OperationState_OPERATION_STATE_CANCELED:    confirmed,
		providerv1.OperationState_OPERATION_STATE_SUCCEEDED:   confirmed,
		providerv1.OperationState_OPERATION_STATE_CANCELING:   unconfirmed,
		providerv1.OperationState_OPERATION_STATE_UNCERTAIN:   unconfirmed,
		providerv1.OperationState_OPERATION_STATE_UNSPECIFIED: unconfirmed,
	} {
		if got := deletedScanTermination(active, state); got.state != want || got.operationID != "scan-1" {
			t.Errorf("deleted after %s: %+v", state, got)
		}
	}
}

// The binding's ScanReady reports an unconfirmed previous scan before
// anything else, until an acknowledgement names it exactly; the binding
// reconciler is triggered by a reservation change.
func TestBindingScanReadyReportsAnUnconfirmedPreviousScan(t *testing.T) {
	at := metav1.NewTime(time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC))
	held := func(state v1alpha1.ScanTerminationState, reason, op string) *v1alpha1.ScanReservation {
		r := &v1alpha1.ScanReservation{RunUID: "uid-previous", RunName: "previous", ReservedAt: at}
		if state != "" {
			r.Termination = &v1alpha1.ScanTermination{State: state, Reason: reason, OperationID: op, ObservedAt: at}
		}
		return r
	}
	scanReg := readyRegistration(func(ap *v1alpha1.AssessmentProvider) {
		ap.Spec.Capabilities = []v1alpha1.AssessmentProviderCapability{v1alpha1.ProviderCapabilityCollect, v1alpha1.ProviderCapabilityScan}
	})
	for name, c := range map[string]struct {
		reservation *v1alpha1.ScanReservation
		ack         *v1alpha1.UnconfirmedScanAcknowledgement
		reason      string
	}{
		"in progress": {held("", "", ""), nil, v1alpha1.ReasonScanReady},
		"confirmed":   {held(v1alpha1.ScanTerminationConfirmed, "CancelConfirmed", "scan-1"), nil, v1alpha1.ReasonScanReady},
		"unconfirmed": {held(v1alpha1.ScanTerminationUnconfirmed, "Unreachable", "scan-1"), nil, v1alpha1.ReasonPreviousScanUnterminated},
		"unconfirmed after a leader loss": {held(v1alpha1.ScanTerminationUnconfirmed, "AttemptsExhausted", "scan-1"), nil,
			v1alpha1.ReasonPreviousScanUnterminated},
		"another run acknowledged": {held(v1alpha1.ScanTerminationUnconfirmed, "Unreachable", "scan-1"),
			&v1alpha1.UnconfirmedScanAcknowledgement{RunUID: "uid-other", OperationID: "scan-1"}, v1alpha1.ReasonPreviousScanUnterminated},
		"operation missing": {held(v1alpha1.ScanTerminationUnconfirmed, "Unreachable", "scan-1"),
			&v1alpha1.UnconfirmedScanAcknowledgement{RunUID: "uid-previous"}, v1alpha1.ReasonPreviousScanUnterminated},
		"acknowledged": {held(v1alpha1.ScanTerminationUnconfirmed, "Unreachable", "scan-1"),
			&v1alpha1.UnconfirmedScanAcknowledgement{RunUID: "uid-previous", OperationID: "scan-1"}, v1alpha1.ReasonScanReady},
		"acknowledged without an operation": {held(v1alpha1.ScanTerminationUnconfirmed, "NoOperation", ""),
			&v1alpha1.UnconfirmedScanAcknowledgement{RunUID: "uid-previous"}, v1alpha1.ReasonScanReady},
	} {
		t.Run(name, func(t *testing.T) {
			ref := v1alpha1.BundleReference{Name: "reporting-checks", Digest: "sha256:" + strings.Repeat("3", 64)}
			p := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "rep", UID: "uid-rep", Generation: 1},
				Spec: v1alpha1.ComplianceProfileSpec{Bundle: ref, Baseline: reportingBaseline, Policies: []v1alpha1.ProfilePolicy{{Name: "posture"}}}}
			b := bindingObj("rep", "rep", v1alpha1.ModeAudit, nil)
			b.Spec.Assessment = &v1alpha1.BindingAssessment{Scan: scanAuth(func(s *v1alpha1.ScanAuthorization) { s.AcknowledgedUnconfirmedScan = c.ack })}
			b.Status.Assessment = &v1alpha1.BindingAssessmentStatus{ScanReservation: c.reservation}
			e := newEnv(t, nsObj("team", "t", "x"), p, b, scanReg.DeepCopy())
			e.r.Content = &reportingSource{ref: ref}
			e.r.Providers = &ProviderCatalog{Reader: e.c, BuiltIn: installed.Registry(), External: true, Now: func() time.Time { return providersNow }}
			e.reconcile("rep")
			got := meta.FindStatusCondition(e.binding("rep").Status.Conditions, v1alpha1.ConditionScanReady)
			want, status := c.reason, metav1.ConditionFalse
			if want == v1alpha1.ReasonScanReady {
				status = metav1.ConditionTrue
			}
			if got == nil || got.Reason != want || got.Status != status {
				t.Fatalf("ScanReady %+v, want %s", got, want)
			}
			if want == v1alpha1.ReasonPreviousScanUnterminated && (!strings.Contains(got.Message, "uid-previous") || !strings.Contains(got.Message, "acknowledgedUnconfirmedScan")) {
				t.Fatalf("ScanReady message %q", got.Message)
			}
		})
	}

	// The binding reconciler watches reservation changes, not other status.
	p := scanReservationChanged()
	b := bindingObj("rep", "rep", v1alpha1.ModeAudit, nil)
	b.Status.Assessment = &v1alpha1.BindingAssessmentStatus{ScanReservation: held("", "", "")}
	recorded := b.DeepCopy()
	recorded.Status.Assessment.ScanReservation = held(v1alpha1.ScanTerminationUnconfirmed, "Unreachable", "scan-1")
	churn := b.DeepCopy()
	churn.Status.Assessment.LatestRun = &v1alpha1.RunReference{Name: "x", UID: "y"}
	if !p.Update(event.UpdateEvent{ObjectOld: b, ObjectNew: recorded}) || p.Update(event.UpdateEvent{ObjectOld: b, ObjectNew: churn}) {
		t.Fatal("the reservation predicate does not pass exactly reservation changes")
	}
}

// The polling and cancellation budgets live in run status, so a controller
// restart or a new leader never resets them (owner decision 2026-12-05):
// polling keeps the persisted scan deadline, and its interval (at most
// 15s) never passes it; each cancellation exchange is recorded before it is
// sent, at least 10s apart and at most 5 in all, even when the controller
// stops between sending one and recording its answer. Cancellation never
// keeps the run open.
func TestScanBudgetsSurviveRestarts(t *testing.T) {
	t.Run("polling", func(t *testing.T) {
		e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) { s.Limits.Timeout = "30m" }))
		name, r := e.dispatched()
		deadline := r.Status.Scan.Dispatch.Deadline.Time
		for _, before := range []time.Duration{20 * time.Minute, 40 * time.Second, 5 * time.Second} {
			e.restart()
			e.now = deadline.Add(-before)
			res := e.step(name)
			r = e.run(name)
			switch {
			case r.Status.Scan.State != v1alpha1.RunScanDispatched || !r.Status.Scan.Dispatch.Deadline.Time.Equal(deadline):
				t.Fatalf("%s before the deadline, after a restart: %+v", before, r.Status.Scan)
			case res.RequeueAfter <= 0 || res.RequeueAfter > scanPollInterval || res.RequeueAfter > before:
				t.Fatalf("%s before the deadline: next poll in %s", before, res.RequeueAfter)
			}
		}
		gets, _, _, _ := e.sc.counts()
		e.restart()
		e.now = deadline.Add(time.Hour)
		r = e.finish(name)
		st := r.Status.Scan
		switch {
		case st.State != v1alpha1.RunScanTimedOut || !st.Deadlines.ScanEnded.Time.Equal(deadline) || !st.Deadlines.Collection.Time.Equal(deadline.Add(5*time.Minute)):
			t.Fatalf("after the deadline: %+v %+v", st, st.Deadlines)
		case r.Status.Phase != v1alpha1.RunCompleted:
			t.Fatalf("the run did not close: %s", r.Status.Phase)
		}
		if g, _, _, _ := e.sc.counts(); g != gets {
			t.Fatalf("%d Gets after the scan deadline", g-gets)
		}
	})
	t.Run("cancellation", func(t *testing.T) {
		e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) { s.Limits.Timeout = "30m" }))
		name, r := e.dispatched()
		e.sc.setProgress(unreachable)
		cancels := func() int {
			_, c, _, _ := e.sc.counts()
			return c
		}
		e.now = r.Status.Scan.Dispatch.Deadline.Add(time.Second)
		r = e.finish(name)
		published := r.Status.Publication.DeepCopy()
		for i := 0; i < 3 && cancels() < 2; i++ {
			e.cancelSteps(name, 1)
		}
		if n, c := cancels(), e.run(name).Status.Scan.Cancellation; n != 2 || c.Attempts != 2 {
			t.Fatalf("%d Cancels, %+v", n, c)
		}
		// The controller stops after sending the third Cancel and before
		// recording its answer.
		crashed := false
		e.rr.Client = interceptor.NewClient(e.c.(client.WithWatch), interceptor.Funcs{
			SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				if run, ok := obj.(*v1alpha1.AssessmentRun); ok && !crashed && cancels() == 3 && run.Status.Scan.Cancellation.Attempts == 3 {
					crashed = true
					return errors.New("the controller stopped")
				}
				return c.SubResource(sub).Update(ctx, obj, opts...)
			},
		})
		e.now = e.now.Add(scanCancelRetry)
		if _, err := e.rr.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: name}}); err == nil || !crashed {
			t.Fatalf("no crash: %v", err)
		}
		c := e.run(name).Status.Scan.Cancellation
		if c.Attempts != 3 || !c.LastAttemptAt.Time.Equal(e.now) || c.State != v1alpha1.ScanCancelRequested {
			t.Fatalf("the sent exchange was not recorded first: %+v", c)
		}
		// The restarted controller waits 10s after the recorded exchange
		// and sends only the remaining two.
		e.restart()
		e.now = e.now.Add(scanCancelRetry / 2)
		e.step(name)
		if n := cancels(); n != 3 {
			t.Fatalf("%d Cancels within 10s of the last one", n)
		}
		r = e.cancelSteps(name, 2*scanCancelAttempts)
		c = r.Status.Scan.Cancellation
		switch {
		case cancels() != scanCancelAttempts || c.Attempts != scanCancelAttempts:
			t.Fatalf("%d Cancels, %d recorded attempts: the bound was reset", cancels(), c.Attempts)
		case c.State != v1alpha1.ScanCancelUnconfirmed || c.Reason != "Unreachable":
			t.Fatalf("cancellation %+v", c)
		case r.Status.Phase != v1alpha1.RunCompleted || r.Status.Publication.PublicationID != published.PublicationID:
			t.Fatal("the cancellation changed the closed run")
		}
		if got := e.reservation().Termination; got == nil || got.State != v1alpha1.ScanTerminationUnconfirmed || got.Reason != "Unreachable" {
			t.Fatalf("termination %+v", got)
		}
	})
	t.Run("an exchange recorded but not answered", func(t *testing.T) {
		// The fifth exchange was recorded, and the controller stopped
		// before its answer: no sixth is sent.
		e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) { s.Limits.Timeout = "30m" }))
		name, r := e.dispatched()
		e.sc.setProgress(unreachable)
		e.now = r.Status.Scan.Dispatch.Deadline.Add(time.Second)
		r = e.finish(name)
		r.Status.Scan.Cancellation.Attempts = scanCancelAttempts
		at := metav1.NewTime(e.now)
		r.Status.Scan.Cancellation.LastAttemptAt = &at
		if err := e.c.Status().Update(context.Background(), r); err != nil {
			t.Fatal(err)
		}
		before := 0
		_, before, _, _ = e.sc.counts()
		r = e.cancelSteps(name, 2)
		if _, n, _, _ := e.sc.counts(); n != before || r.Status.Scan.Cancellation.State != v1alpha1.ScanCancelUnconfirmed ||
			r.Status.Scan.Cancellation.Reason != "AttemptsExhausted" {
			t.Fatalf("%d more Cancels, %+v", n-before, r.Status.Scan.Cancellation)
		}
	})
}

// A controller leader change mid-scan whose successor has no staging fails
// the run CaptureLost (an assessment failure of the run, Decision 13). The
// external operation is a separate lifecycle (owner decision 2026-12-08):
// it may still run at the provider, so the run keeps its operation
// identity, reservation and scan deadline in status, requests its
// cancellation, and the binding's reservation stays the run's until the
// provider confirms termination. No replacement scan overlaps it: the next
// run waits while the cancellation is in progress, starts only after a
// confirmed termination, and, when the termination stays unconfirmed, is
// blocked until a compliance administrator names exactly that run and
// operation. Deleting the failed run before its termination is recorded
// keeps the operation identity on the binding.
func TestLeaderLossKeepsTheOperationAndBlocksOverlap(t *testing.T) {
	// canceling acknowledges Cancel without stopping: the cancellation
	// stays requested while the provider still reports the operation.
	canceling := func(_ *extScanner, op *providerv1.Operation, call string) error {
		if !opTerminal(op) {
			op.State = providerv1.OperationState_OPERATION_STATE_CANCELING
		}
		return nil
	}
	leaderLost := func(t *testing.T) (*scanEnv, string, *v1alpha1.AssessmentRun) {
		e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) {
			s.Triggers = []v1alpha1.TriggerType{v1alpha1.TriggerScheduled, v1alpha1.TriggerManual}
			s.Limits = &v1alpha1.ScanLimits{Timeout: "30m", MinInterval: "1h"}
		}))
		e.setBinding(func(b *v1alpha1.ComplianceBinding) { b.Spec.Assessment.Interval = "720h" })
		first, before := e.dispatched()
		// The successor: another Pod, whose staging is empty.
		if err := os.RemoveAll(e.rr.staging(before)); err != nil {
			t.Fatal(err)
		}
		e.restart()
		e.sc.setProgress(canceling)
		e.now = e.now.Add(time.Minute)
		e.step(first)
		r := e.cancelSteps(first, 1)
		st := r.Status.Scan
		switch {
		case r.Status.Phase != v1alpha1.RunFailed || condOf(r, v1alpha1.ConditionPublished).Reason != v1alpha1.ReasonCaptureLost:
			t.Fatalf("the run after the leader change: %s %+v", r.Status.Phase, r.Status.Conditions)
		case st.Operation == nil || st.Operation.ID != before.Status.Scan.Operation.ID || *st.Dispatch != *before.Status.Scan.Dispatch:
			t.Fatalf("the operation identity or the reservation changed: %+v %+v", st.Operation, st.Dispatch)
		case st.State != v1alpha1.RunScanLost || condOf(r, v1alpha1.ConditionScanCompleted).Reason != v1alpha1.ReasonScanRunEnded:
			t.Fatalf("scan %+v", st)
		case st.Cancellation == nil || st.Cancellation.State != v1alpha1.ScanCancelRequested || st.Cancellation.Cause != v1alpha1.ReasonScanRunEnded ||
			st.Cancellation.OperationState != "Canceling":
			t.Fatalf("cancellation %+v", st.Cancellation)
		case len(e.sc.sent()) != 1:
			t.Fatalf("%d Starts: the successor started the scan again", len(e.sc.sent()))
		}
		if res := e.reservation(); res.RunUID != string(r.UID) || res.Termination != nil {
			t.Fatalf("reservation %+v", res)
		}
		return e, first, r
	}
	// next starts a manual run after the first scan's deadline and
	// minInterval, while the first scan's cancellation is in progress: it
	// waits, and sends no Start.
	next := func(t *testing.T, e *scanEnv, first *v1alpha1.AssessmentRun) string {
		e.now = first.Status.Scan.Dispatch.Deadline.Add(time.Hour)
		name := e.manualRun("after-leader-loss")
		e.step(name)
		r := e.run(name)
		dc := condOf(r, v1alpha1.ConditionScanDispatched)
		if r.Status.Scan.State != v1alpha1.RunScanPending || dc.Status != metav1.ConditionUnknown || dc.Reason != v1alpha1.ReasonPreviousScanUnterminated ||
			len(e.sc.sent()) != 1 || e.reservation().RunUID != string(first.UID) {
			t.Fatalf("the next run while the cancellation is in progress: %+v %+v, %d Starts", r.Status.Scan, dc, len(e.sc.sent()))
		}
		return name
	}
	t.Run("termination confirmed", func(t *testing.T) {
		e, first, r := leaderLost(t)
		name := next(t, e, r)
		e.sc.setProgress(func(_ *extScanner, op *providerv1.Operation, call string) error {
			op.State = providerv1.OperationState_OPERATION_STATE_CANCELED
			return nil
		})
		r = e.cancelSteps(first, 1)
		res := e.reservation()
		switch {
		case r.Status.Scan.Cancellation.State != v1alpha1.ScanCancelConfirmed:
			t.Fatalf("cancellation %+v", r.Status.Scan.Cancellation)
		case res.RunUID != string(r.UID) || res.Termination == nil || res.Termination.State != v1alpha1.ScanTerminationConfirmed ||
			res.Termination.OperationID != r.Status.Scan.Operation.ID:
			t.Fatalf("reservation %+v %+v", res, res.Termination)
		}
		e.sc.setProgress(running)
		e.step(name)
		if n := e.run(name); n.Status.Scan.State != v1alpha1.RunScanDispatched || len(e.sc.sent()) != 2 || e.reservation().RunUID != string(n.UID) {
			t.Fatalf("after the confirmed termination: %+v, %d Starts", n.Status.Scan, len(e.sc.sent()))
		}
	})
	t.Run("termination unconfirmed", func(t *testing.T) {
		e, first, r := leaderLost(t)
		name := next(t, e, r)
		e.sc.setProgress(unreachable)
		r = e.cancelSteps(first, scanCancelAttempts)
		op := r.Status.Scan.Operation.ID
		res := e.reservation()
		switch {
		case r.Status.Scan.Cancellation.State != v1alpha1.ScanCancelUnconfirmed:
			t.Fatalf("cancellation %+v", r.Status.Scan.Cancellation)
		case res.RunUID != string(r.UID) || res.Termination == nil || res.Termination.State != v1alpha1.ScanTerminationUnconfirmed || res.Termination.OperationID != op:
			t.Fatalf("reservation %+v %+v", res, res.Termination)
		}
		if b := e.finish(name); !blocked(b) || len(e.sc.sent()) != 1 {
			t.Fatalf("the next run: %+v, %d Starts", b.Status.Scan, len(e.sc.sent()))
		}
		// Only the exact acknowledgement releases the block.
		e.setAcknowledgement(&v1alpha1.UnconfirmedScanAcknowledgement{RunUID: res.RunUID})
		e.now = e.now.Add(time.Hour)
		if b := e.finish(e.manualRun("run-only")); !blocked(b) {
			t.Fatalf("an acknowledgement without the operation released the block: %+v", b.Status.Scan)
		}
		e.setAcknowledgement(&v1alpha1.UnconfirmedScanAcknowledgement{RunUID: res.RunUID, OperationID: op})
		e.sc.setProgress(running)
		e.now = e.now.Add(time.Hour)
		name = e.manualRun("acknowledged")
		e.step(name)
		if n := e.run(name); n.Status.Scan.State != v1alpha1.RunScanDispatched || len(e.sc.sent()) != 2 {
			t.Fatalf("after the exact acknowledgement: %+v, %d Starts", n.Status.Scan, len(e.sc.sent()))
		}
	})
	t.Run("failed run deleted during its cancellation", func(t *testing.T) {
		e, first, r := leaderLost(t)
		if !controllerutil.ContainsFinalizer(r, RetentionFinalizer) {
			t.Fatal("the failed run released its finalizer before its scan's termination was recorded")
		}
		if err := e.c.Delete(context.Background(), r); err != nil {
			t.Fatal(err)
		}
		e.step(first)
		res := e.reservation()
		if res.Termination == nil || res.Termination.State != v1alpha1.ScanTerminationUnconfirmed || res.Termination.Reason != v1alpha1.ScanTerminationRunDeleted ||
			res.Termination.OperationID != r.Status.Scan.Operation.ID {
			t.Fatalf("termination of the deleted run %+v", res.Termination)
		}
		e.step(first)
		if err := e.c.Get(context.Background(), client.ObjectKey{Name: first}, &v1alpha1.AssessmentRun{}); err == nil {
			t.Fatal("the deleted run was kept after its termination was recorded")
		}
		name := e.manualRun("after-deletion")
		e.step(name)
		if b := e.finish(name); !blocked(b) || len(e.sc.sent()) != 1 {
			t.Fatalf("the next run: %+v, %d Starts", b.Status.Scan, len(e.sc.sent()))
		}
	})
}
