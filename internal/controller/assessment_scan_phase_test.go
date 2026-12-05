package controller

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/publication"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// The scan phase and cancellation (add-external-assessment-providers task
// 4.3; design 4H and 4K, the owner's phased deadlines of 2026-12-04): a
// dispatched operation is polled within the scan deadline, its result is
// retrieved and becomes the run's collection result, every other end
// collects existing evidence in one collection window, and an operation
// that may still run is cancelled with bounded, never overstated attempts.

// running keeps an operation running on Get and cancels it on Cancel.
func running(_ *extScanner, op *providerv1.Operation, call string) error {
	switch {
	case call == "get" && !opTerminal(op):
		op.State = providerv1.OperationState_OPERATION_STATE_RUNNING
	case call == "cancel" && !opTerminal(op):
		op.State = providerv1.OperationState_OPERATION_STATE_CANCELED
	}
	return nil
}

// dispatched starts a run of e and dispatches its scan at e.now + 1s; the
// operation keeps running until the test changes the scanner's progress.
func (e *scanEnv) dispatched() (string, *v1alpha1.AssessmentRun) {
	e.t.Helper()
	e.sc.setProgress(running)
	name := e.started()
	e.now = e.now.Add(time.Second)
	e.step(name)
	e.now = e.now.Add(time.Second)
	e.step(name)
	r := e.run(name)
	if st := r.Status.Scan; st.State != v1alpha1.RunScanDispatched || st.Operation == nil {
		e.t.Fatalf("not dispatched: %+v %+v", st, r.Status.Conditions)
	}
	return name, r
}

// staleReasons are the stale scope reasons of a completed run's package
// record, the frozen view the package retains.
func (e *scanEnv) staleReasons(r *v1alpha1.AssessmentRun) []string {
	e.t.Helper()
	rc, _, err := e.pub.Open(context.Background(), e.ref(r))
	if err != nil {
		e.t.Fatal(err)
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		e.t.Fatal(err)
	}
	dir := unpackFake(e.t, data)
	var out []string
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".json") {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var doc struct {
			View struct {
				Stale []struct {
					Reason string `json:"reason"`
				} `json:"stale"`
			} `json:"view"`
		}
		if json.Unmarshal(raw, &doc) == nil {
			for _, s := range doc.View.Stale {
				out = append(out, s.Reason)
			}
		}
		return nil
	})
	return out
}

// The owner's phased deadlines: the freeze records the frozen
// collectionTimeout, the eligibility deadline (start + 5m) and the maximum
// (start + 5m + timeout + 5m); the reservation starts the scan deadline,
// which bounds polling; nothing is collected while the operation runs; the
// scan phase ends when the result is retrieved, and the collection window
// is one collectionTimeout from then. A binding edit after the freeze
// changes none of them.
func TestScanPhaseBoundaries(t *testing.T) {
	e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) { s.Limits.Timeout = "3h" }))
	name, r := e.dispatched()
	start := r.Status.Window.Started.Time
	st := r.Status.Scan
	reservedAt := st.Dispatch.ReservedAt.Time
	switch {
	case st.Deadlines == nil || st.Deadlines.CollectionTimeout != "5m0s":
		t.Fatalf("deadlines %+v", st.Deadlines)
	case !st.Deadlines.Eligibility.Time.Equal(start.Add(5*time.Minute)) || !st.Deadlines.Maximum.Time.Equal(start.Add(3*time.Hour+10*time.Minute)):
		t.Fatalf("frozen deadlines %+v", st.Deadlines)
	case !st.Dispatch.Deadline.Time.Equal(reservedAt.Add(3 * time.Hour)):
		t.Fatalf("scan deadline %v", st.Dispatch.Deadline)
	}
	// Binding edits after the freeze change no deadline.
	e.setBinding(func(b *v1alpha1.ComplianceBinding) {
		b.Spec.Assessment.CollectionTimeout = "1m"
		b.Spec.Assessment.Scan.Limits.Timeout = "1h"
	})
	// The operation runs for two hours, past the eligibility deadline and
	// the binding's new timeout: the run keeps polling and collects nothing.
	for _, at := range []time.Duration{10 * time.Minute, time.Hour, 2 * time.Hour} {
		e.now = reservedAt.Add(at)
		e.step(name)
		if r = e.run(name); r.Status.Scan.State != v1alpha1.RunScanDispatched || len(e.st.sent()) != 0 || r.Status.Phase != v1alpha1.RunCollecting {
			t.Fatalf("at +%s: %+v, %d collections", at, r.Status.Scan, len(e.st.sent()))
		}
	}
	if gets, _, _, _ := e.sc.counts(); gets != 4 {
		t.Fatalf("%d Gets", gets)
	}
	// It succeeds at +2h30m: retrieved, and the collection window runs
	// from then with the frozen collectionTimeout, not the edited one.
	e.sc.setProgress(nil)
	ended := reservedAt.Add(150 * time.Minute)
	e.now = ended
	r = e.finish(name)
	st = r.Status.Scan
	switch {
	case st.State != v1alpha1.RunScanCompleted || r.Status.Phase != v1alpha1.RunCompleted:
		t.Fatalf("closure %s %+v", r.Status.Phase, st)
	case !st.Deadlines.ScanEnded.Time.Equal(ended) || !st.Deadlines.Collection.Time.Equal(ended.Add(5*time.Minute)):
		t.Fatalf("phase deadlines %+v", st.Deadlines)
	case st.Deadlines.Collection.After(st.Deadlines.Maximum.Time) || !st.Deadlines.Eligibility.Time.Equal(start.Add(5*time.Minute)):
		t.Fatalf("deadlines beyond the maximum or rewritten: %+v", st.Deadlines)
	case len(e.st.sent()) != 0:
		t.Fatal("a run with a retrieved scan result sent Collect")
	}
}

// enterCollection caps the collection deadline at the maximum and ends a
// scan phase no later than its scan deadline; a run that never reserved
// keeps its original deadline.
func TestScanCollectionDeadlineIsCapped(t *testing.T) {
	at := func(m int) time.Time { return time.Date(2026, 12, 4, 10, m, 0, 0, time.UTC) }
	base := func() *v1alpha1.RunScanStatus {
		return &v1alpha1.RunScanStatus{Authorization: v1alpha1.RunScanAuthorized, Deadlines: &v1alpha1.ScanDeadlines{CollectionTimeout: "5m0s",
			Eligibility: metav1.NewTime(at(5)), Maximum: metav1.NewTime(at(40))},
			Dispatch: &v1alpha1.ScanDispatch{ReservedAt: metav1.NewTime(at(4)), Deadline: metav1.NewTime(at(34))}}
	}
	st := base()
	enterCollection(st, at(20))
	if !st.Deadlines.ScanEnded.Time.Equal(at(20)) || !st.Deadlines.Collection.Time.Equal(at(25)) {
		t.Fatalf("%+v", st.Deadlines)
	}
	st = base()
	enterCollection(st, at(50)) // observed long after the scan deadline
	if !st.Deadlines.ScanEnded.Time.Equal(at(34)) || !st.Deadlines.Collection.Time.Equal(at(39)) {
		t.Fatalf("late: %+v", st.Deadlines)
	}
	st = base()
	st.Dispatch.Deadline = metav1.NewTime(at(38))
	enterCollection(st, at(37))
	if !st.Deadlines.Collection.Time.Equal(at(40)) {
		t.Fatalf("not capped by the maximum: %+v", st.Deadlines)
	}
	enterCollection(st, at(39))
	if !st.Deadlines.ScanEnded.Time.Equal(at(37)) {
		t.Fatal("a phase deadline was written twice")
	}
	st = base()
	st.Dispatch = nil
	enterCollection(st, at(30))
	if st.Deadlines.ScanEnded != nil || !st.Deadlines.Collection.Time.Equal(at(5)) {
		t.Fatalf("a run that never reserved got a second window: %+v", st.Deadlines)
	}
}

// Reconciliation delays never extend a deadline: a scan first observed
// long after its scan deadline ends at that deadline, its collection
// deadline is the deadline plus collectionTimeout, and a run observed only
// after that collection deadline closes at once with incomplete
// collection. A success first observed after the scan deadline is a
// timeout: its result is never read.
func TestScanDelayedReconciliation(t *testing.T) {
	t.Run("past the collection deadline", func(t *testing.T) {
		e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) { s.Limits.Timeout = "30m" }))
		name, r := e.dispatched()
		deadline := r.Status.Scan.Dispatch.Deadline.Time
		e.now = deadline.Add(time.Hour)
		r = e.finish(name)
		st := r.Status.Scan
		switch {
		case st.State != v1alpha1.RunScanTimedOut || !st.Deadlines.ScanEnded.Time.Equal(deadline) || !st.Deadlines.Collection.Time.Equal(deadline.Add(5*time.Minute)):
			t.Fatalf("scan %+v %+v", st, st.Deadlines)
		case r.Status.Phase != v1alpha1.RunCompleted || r.Status.Summary.Evidence.Completeness != "Incomplete":
			t.Fatalf("closure %s %+v", r.Status.Phase, r.Status.Summary)
		case !strings.Contains(condOf(r, v1alpha1.ConditionEvidenceComplete).Message, "deadline"):
			t.Fatalf("evidence %+v", condOf(r, v1alpha1.ConditionEvidenceComplete))
		case st.Cancellation == nil || st.Cancellation.Cause != v1alpha1.ReasonScanTimedOut:
			t.Fatalf("cancellation %+v", st.Cancellation)
		}
		if got := e.packagedScan(r); got.Disposition != publication.ScanStarted || got.Reason != v1alpha1.ReasonScanTimedOut {
			t.Fatalf("packaged scan %+v", got)
		}
	})
	t.Run("success observed after the deadline", func(t *testing.T) {
		e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) { s.Limits.Timeout = "30m" }))
		name, r := e.dispatched()
		deadline := r.Status.Scan.Dispatch.Deadline.Time
		e.sc.setProgress(nil) // the next Get would report success
		e.now = deadline.Add(time.Minute)
		r = e.finish(name)
		if _, _, reads, released := e.sc.counts(); reads != 0 || released != 0 || r.Status.Scan.State != v1alpha1.RunScanTimedOut {
			t.Fatalf("%d result reads, %d releases, scan %+v", reads, released, r.Status.Scan)
		}
		if len(e.st.sent()) != 1 || r.Status.Summary.Evidence.Completeness != "Complete" {
			t.Fatalf("existing evidence: %d collections, %+v", len(e.st.sent()), r.Status.Summary)
		}
	})
}

// A controller restart or a successor with the run's staging continues
// the recorded operation with the persisted deadlines: no new Start,
// reservation or key. A successor without the staging fails the run
// CaptureLost and cancels the recorded operation through the registration
// as it is now; a late success then confirms the cancellation without
// reading the result.
func TestScanControllerRestart(t *testing.T) {
	t.Run("same staging", func(t *testing.T) {
		e := newScanEnv(t, scanAuth())
		name, r := e.dispatched()
		before := *r.Status.Scan.Dispatch
		e.rr = &AssessmentRunReconciler{Client: e.c, Assess: e.ar, Runtime: e.rr.Runtime, Now: func() time.Time { return e.now }, Instance: "restarted"}
		e.now = e.now.Add(time.Minute)
		e.step(name)
		if r = e.run(name); r.Status.Scan.State != v1alpha1.RunScanDispatched || *r.Status.Scan.Dispatch != before || len(e.sc.sent()) != 1 {
			t.Fatalf("after restart %+v, %d starts", r.Status.Scan, len(e.sc.sent()))
		}
		e.sc.setProgress(nil)
		e.now = e.now.Add(time.Minute)
		if r = e.finish(name); r.Status.Scan.State != v1alpha1.RunScanCompleted || len(e.sc.sent()) != 1 || e.reservation().RunUID != string(r.UID) {
			t.Fatalf("closure %+v", r.Status.Scan)
		}
	})
	t.Run("successor without staging", func(t *testing.T) {
		e := newScanEnv(t, scanAuth())
		name, r := e.dispatched()
		if err := os.RemoveAll(e.rr.staging(r)); err != nil {
			t.Fatal(err)
		}
		e.sc.setProgress(func(s *extScanner, op *providerv1.Operation, call string) error {
			if call == "cancel" {
				s.succeed(op) // a late success
			}
			return nil
		})
		e.now = e.now.Add(time.Minute)
		e.step(name)
		r = e.run(name)
		st := r.Status.Scan
		if r.Status.Phase != v1alpha1.RunFailed || st.State != v1alpha1.RunScanLost || st.Cancellation == nil || st.Cancellation.State != v1alpha1.ScanCancelRequested ||
			st.Cancellation.Cause != v1alpha1.ReasonScanRunEnded {
			t.Fatalf("successor %s %+v %+v", r.Status.Phase, st, st.Cancellation)
		}
		r = e.cancelSteps(name, 1)
		c := r.Status.Scan.Cancellation
		_, cancels, reads, released := e.sc.counts()
		switch {
		case c.State != v1alpha1.ScanCancelConfirmed || c.OperationState != "Succeeded" || cancels != 1:
			t.Fatalf("cancellation %+v, %d Cancels", c, cancels)
		case reads != 0 || released != 0:
			t.Fatal("a late success was read or acknowledged")
		case condOf(r, v1alpha1.ConditionScanCanceled).Status != metav1.ConditionTrue || len(e.sc.sent()) != 1:
			t.Fatalf("ScanCanceled %+v", condOf(r, v1alpha1.ConditionScanCanceled))
		}
	})
}

// A succeeded operation is complete only once its result is retrieved and
// verified within the scan deadline: a result the provider cannot serve
// is read again until the deadline and then times out; an expired result
// or one that fails verification is lost. Either way the run collects
// existing evidence, never attributed to the scan, and its package says
// started.
func TestScanResultRetrieval(t *testing.T) {
	for name, c := range map[string]struct {
		prepare func(e *scanEnv)
		advance time.Duration
		state   v1alpha1.RunScanState
		reason  string
	}{
		"unavailable until the deadline": {func(e *scanEnv) {
			e.sc.readErr = providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_UNAVAILABLE, "the staging store is down")
		}, 0, v1alpha1.RunScanTimedOut, v1alpha1.ReasonScanTimedOut},
		"expired": {func(e *scanEnv) { e.sc.expires = -time.Minute }, 0, v1alpha1.RunScanFailed, v1alpha1.ReasonResultLost},
		"digest mismatch": {func(e *scanEnv) {
			e.sc.setProgress(func(s *extScanner, op *providerv1.Operation, call string) error {
				if call == "get" && !opTerminal(op) {
					s.succeed(op)
					s.results[op.GetResult().GetResultId()] = []byte(strings.Replace(string(s.results[op.GetResult().GetResultId()]), "scanned", "SCANNED", 1))
				}
				return nil
			})
		}, 0, v1alpha1.RunScanFailed, v1alpha1.ReasonResultLost},
	} {
		t.Run(name, func(t *testing.T) {
			e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) { s.Limits.Timeout = "30m" }))
			c.prepare(e)
			name := e.started()
			e.now = e.now.Add(time.Second)
			e.step(name)
			e.now = e.now.Add(time.Second)
			e.step(name)
			r := e.run(name)
			if c.state == v1alpha1.RunScanTimedOut {
				// Read again within the deadline, then given up at it.
				if r.Status.Scan.State != v1alpha1.RunScanDispatched || r.Status.Phase != v1alpha1.RunCollecting {
					t.Fatalf("before the deadline %+v", r.Status.Scan)
				}
				e.now = r.Status.Scan.Dispatch.Deadline.Add(time.Second)
			}
			r = e.finish(name)
			st := r.Status.Scan
			cc := condOf(r, v1alpha1.ConditionScanCompleted)
			switch {
			case st.State != c.state || cc.Status != metav1.ConditionFalse || cc.Reason != c.reason:
				t.Fatalf("scan %+v %+v", st, cc)
			case st.Cancellation != nil:
				t.Fatal("a succeeded operation was cancelled")
			case len(e.st.sent()) != 1 || r.Status.Summary.Evidence.Completeness != "Complete":
				t.Fatalf("%d collections, %+v", len(e.st.sent()), r.Status.Summary)
			}
			if _, _, _, released := e.sc.counts(); released != 0 {
				t.Fatal("an unused scan result was acknowledged")
			}
			if got := e.packagedScan(r); got.Disposition != publication.ScanStarted || got.Reason != c.reason || got.OperationID != st.Operation.ID {
				t.Fatalf("packaged scan %+v", got)
			}
		})
	}
}

// Operations that end without a result at the provider are execution
// errors: a failure or a cancellation the run did not request is not
// cancelled again; an uncertain operation and one the provider no longer
// knows are cancelled and stay unconfirmed. The run assesses existing
// evidence, and the package says started with the reason.
func TestScanProviderOutcomes(t *testing.T) {
	for name, c := range map[string]struct {
		progress   func(s *extScanner, op *providerv1.Operation, call string) error
		state      v1alpha1.RunScanState
		reason     string
		cancel     v1alpha1.ScanCancellationState
		unconfirm  string
		wantCancel int
	}{
		"failed": {func(_ *extScanner, op *providerv1.Operation, _ string) error {
			op.State = providerv1.OperationState_OPERATION_STATE_FAILED
			return nil
		}, v1alpha1.RunScanFailed, v1alpha1.ReasonScanFailed, "", "", 0},
		"cancelled by the provider": {func(_ *extScanner, op *providerv1.Operation, _ string) error {
			op.State = providerv1.OperationState_OPERATION_STATE_CANCELED
			return nil
		}, v1alpha1.RunScanFailed, v1alpha1.ReasonScanCanceledByProvider, "", "", 0},
		"uncertain": {func(_ *extScanner, op *providerv1.Operation, _ string) error {
			op.State = providerv1.OperationState_OPERATION_STATE_UNCERTAIN
			return nil
		}, v1alpha1.RunScanFailed, v1alpha1.ReasonOperationUncertain, v1alpha1.ScanCancelUnconfirmed, "Uncertain", 1},
		"not found": {func(*extScanner, *providerv1.Operation, string) error {
			return providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_NOT_FOUND, "the provider lost its records")
		}, v1alpha1.RunScanLost, v1alpha1.ReasonScanLost, v1alpha1.ScanCancelUnconfirmed, "NotFound", 0},
	} {
		t.Run(name, func(t *testing.T) {
			e := newScanEnv(t, scanAuth())
			_, r := e.dispatched()
			name := r.Name
			e.sc.setProgress(c.progress)
			e.now = e.now.Add(time.Minute)
			e.finish(name)
			r = e.cancelSteps(name, 2)
			st := r.Status.Scan
			cc := condOf(r, v1alpha1.ConditionScanCompleted)
			switch {
			case st.State != c.state || cc.Reason != c.reason || cc.Status != metav1.ConditionFalse:
				t.Fatalf("scan %+v %+v", st, cc)
			case c.cancel == "" && st.Cancellation != nil:
				t.Fatalf("a terminal operation was cancelled: %+v", st.Cancellation)
			case c.cancel != "" && (st.Cancellation == nil || st.Cancellation.State != c.cancel || st.Cancellation.Reason != c.unconfirm):
				t.Fatalf("cancellation %+v", st.Cancellation)
			case c.cancel != "" && condOf(r, v1alpha1.ConditionScanCanceled).Status != metav1.ConditionFalse:
				t.Fatalf("ScanCanceled %+v: never True without confirmation", condOf(r, v1alpha1.ConditionScanCanceled))
			case len(e.st.sent()) != 1 || r.Status.Summary.Evidence.Completeness != "Complete":
				t.Fatalf("%d collections, %+v", len(e.st.sent()), r.Status.Summary)
			}
			if _, cancels, reads, _ := e.sc.counts(); cancels != c.wantCancel || reads != 0 {
				t.Fatalf("%d Cancels, %d result reads", cancels, reads)
			}
			if got := e.packagedScan(r); got.Disposition != publication.ScanStarted || got.Reason != c.reason {
				t.Fatalf("packaged scan %+v", got)
			}
		})
	}
}

// Revocation and narrowing while the operation runs (design 4H): the
// reconcile that observes it sends no Get and reads no result, records
// ScanRevoked, and the next one cancels the whole operation with Cancel,
// also against a disabled provider. The run collects existing evidence
// and keeps it, but the scan's coverage carries the ScanRevoked
// limitation, so the run is incomplete and its package says started. A
// registration that is gone cannot be reached: unconfirmed. Edits that
// keep every frozen pair, expansion, limits, deleted subjects, a
// registration that is only not Ready or revised do not revoke; the scan
// completes. Re-enabling never resumes a revoked operation.
func TestScanRevocationCancelsTheRunningOperation(t *testing.T) {
	scanSel := func(s *v1alpha1.ScanAuthorization) {
		s.Targets.NamespaceSelector = &v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"scan": "yes"}}
	}
	for name, c := range map[string]struct {
		change  func(*scanEnv)
		revoked string
		// cancel is the cancellation state expected after the attempts.
		cancel v1alpha1.ScanCancellationState
	}{
		"mode Disabled": {func(e *scanEnv) {
			e.setBinding(func(b *v1alpha1.ComplianceBinding) { b.Spec.Assessment.Scan.Mode = v1alpha1.ScanModeDisabled })
		}, "scan mode is Disabled", v1alpha1.ScanCancelConfirmed},
		"block removed": {func(e *scanEnv) { e.setBinding(func(b *v1alpha1.ComplianceBinding) { b.Spec.Assessment.Scan = nil }) },
			"authorization was removed", v1alpha1.ScanCancelConfirmed},
		"contract pin": {func(e *scanEnv) {
			e.setBinding(func(b *v1alpha1.ComplianceBinding) { b.Spec.Assessment.Scan.Contract = "other-scan/v1" })
		}, "contract pin changed", v1alpha1.ScanCancelConfirmed},
		"trigger removed": {func(e *scanEnv) {
			e.setBinding(func(b *v1alpha1.ComplianceBinding) {
				b.Spec.Assessment.Scan.Triggers = []v1alpha1.TriggerType{v1alpha1.TriggerManual}
			})
		}, "Scheduled runs", v1alpha1.ScanCancelConfirmed},
		"namespace label narrowed": {func(e *scanEnv) { e.setNamespace("team-b", func(ns *corev1.Namespace) { delete(ns.Labels, "scan") }) },
			"namespace team-b is no longer in the binding's effective scan scope", v1alpha1.ScanCancelConfirmed},
		"check list narrowed": {func(e *scanEnv) {
			e.setBinding(func(b *v1alpha1.ComplianceBinding) {
				b.Spec.Assessment.Scan.Checks = []v1alpha1.ScanCheckName{"another-check"}
			})
		}, "frozen check posture is no longer authorized", v1alpha1.ScanCancelConfirmed},
		"provider newRequests Disabled": {func(e *scanEnv) {
			e.setRegistration(func(ap *v1alpha1.AssessmentProvider) { ap.Spec.NewRequests = v1alpha1.ProviderNewRequestsDisabled })
		}, "ProviderDisabled", v1alpha1.ScanCancelConfirmed},
		"Scan removed": {func(e *scanEnv) {
			e.setRegistration(func(ap *v1alpha1.AssessmentProvider) {
				ap.Spec.Capabilities = []v1alpha1.AssessmentProviderCapability{v1alpha1.ProviderCapabilityCollect, v1alpha1.ProviderCapabilityEvaluate}
			})
		}, "ScanNotAllowed", v1alpha1.ScanCancelConfirmed},
		"registration deleted": {func(e *scanEnv) {
			ap := &v1alpha1.AssessmentProvider{}
			_ = e.c.Get(context.Background(), client.ObjectKey{Name: "reporting"}, ap)
			_ = e.c.Delete(context.Background(), ap)
		}, "RegistrationRemoved", v1alpha1.ScanCancelUnconfirmed},
		// Not revoking:
		"selector rewritten, same namespaces": {func(e *scanEnv) {
			e.setBinding(func(b *v1alpha1.ComplianceBinding) {
				b.Spec.Assessment.Scan.Targets.NamespaceSelector = &v1alpha1.NamespaceSelector{MatchExpressions: []v1alpha1.NamespaceSelectorRequirement{
					{Key: "scan", Operator: metav1.LabelSelectorOpIn, Values: []string{"yes", "maybe"}}}}
			})
		}, "", ""},
		"expanded": {func(e *scanEnv) {
			_ = e.c.Create(context.Background(), nsObj("team-c", "team", "yes", "scan", "yes"))
			e.setBinding(func(b *v1alpha1.ComplianceBinding) {
				b.Spec.Assessment.Scan.Targets.NamespaceSelector = &v1alpha1.NamespaceSelector{}
			})
		}, "", ""},
		"limits and unrelated edits": {func(e *scanEnv) {
			e.setBinding(func(b *v1alpha1.ComplianceBinding) {
				b.Spec.Assessment.Scan.Limits = &v1alpha1.ScanLimits{Timeout: "1h"}
				b.Spec.Assessment.Retention = "720h"
			})
		}, "", ""},
		"namespace deleted": {func(e *scanEnv) {
			ns := &corev1.Namespace{}
			_ = e.c.Get(context.Background(), client.ObjectKey{Name: "team-b"}, ns)
			_ = e.c.Delete(context.Background(), ns)
		}, "", ""},
		"registration not Ready": {func(e *scanEnv) {
			ap := &v1alpha1.AssessmentProvider{}
			_ = e.c.Get(context.Background(), client.ObjectKey{Name: "reporting"}, ap)
			meta.SetStatusCondition(&ap.Status.Conditions, metav1.Condition{Type: v1alpha1.ProviderConditionReady, Status: metav1.ConditionFalse, Reason: "Unavailable", ObservedGeneration: 1})
			_ = e.c.Update(context.Background(), ap)
		}, "", ""},
		"registration revised": {func(e *scanEnv) { e.setRegistration(func(ap *v1alpha1.AssessmentProvider) { ap.Generation = 2 }) }, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			e := newScanEnv(t, scanAuth(scanSel))
			for _, ns := range []string{"team-a", "team-b"} {
				e.setNamespace(ns, func(n *corev1.Namespace) { n.Labels["scan"] = "yes" })
			}
			run, _ := e.dispatched()
			gets, _, _, _ := e.sc.counts()
			c.change(e)
			e.now = e.now.Add(time.Minute)
			if c.revoked == "" {
				e.sc.setProgress(nil)
				r := e.finish(run)
				if st := r.Status.Scan; st.State != v1alpha1.RunScanCompleted || st.Cancellation != nil {
					t.Fatalf("not a revocation, yet %+v %+v", st, condOf(r, v1alpha1.ConditionScanCompleted))
				}
				return
			}
			e.step(run)
			r := e.run(run)
			st := r.Status.Scan
			cc := condOf(r, v1alpha1.ConditionScanCompleted)
			g, cancels, reads, _ := e.sc.counts()
			switch {
			case st.State != v1alpha1.RunScanRevoked || cc.Status != metav1.ConditionFalse || cc.Reason != v1alpha1.ReasonScanRevoked || !strings.Contains(cc.Message, c.revoked):
				t.Fatalf("scan %+v %+v, want %q", st, cc, c.revoked)
			case g != gets || reads != 0 || cancels != 0:
				t.Fatalf("the reconcile that observed the revocation sent %d Gets, %d result reads, %d Cancels", g-gets, reads, cancels)
			case st.Cancellation == nil || st.Cancellation.Cause != v1alpha1.ReasonScanRevoked:
				t.Fatalf("cancellation %+v", st.Cancellation)
			case condOf(r, v1alpha1.ConditionScanAuthorized).Status != metav1.ConditionTrue:
				t.Fatal("the frozen authorization was rewritten")
			}
			e.finish(run)
			r = e.cancelSteps(run, 2)
			st = r.Status.Scan
			_, cancels, reads, _ = e.sc.counts()
			switch {
			case st.Cancellation.State != c.cancel:
				t.Fatalf("cancellation %+v", st.Cancellation)
			case c.cancel == v1alpha1.ScanCancelConfirmed && (cancels != 1 || st.Cancellation.OperationState != "Canceled"):
				t.Fatalf("%d Cancels, %+v", cancels, st.Cancellation)
			case c.cancel == v1alpha1.ScanCancelUnconfirmed && (cancels != 0 || st.Cancellation.Reason != "Unreachable"):
				t.Fatalf("%d Cancels to a removed registration, %+v", cancels, st.Cancellation)
			case reads != 0 || len(e.sc.sent()) != 1:
				t.Fatal("a revoked scan's result was read or a Start sent")
			case r.Status.Phase != v1alpha1.RunCompleted || r.Status.Summary.Evidence.Completeness != "Incomplete":
				t.Fatalf("closure %s %+v", r.Status.Phase, r.Status.Summary)
			}
			if c.cancel == v1alpha1.ScanCancelConfirmed {
				// Existing evidence was collected and kept; the scan's
				// coverage is incomplete under ScanRevoked.
				if len(e.st.sent()) != 1 || r.Status.Summary.Evidence.Attributable != 2 || !strings.Contains(condOf(r, v1alpha1.ConditionEvidenceComplete).Message, "ScanRevoked") {
					t.Fatalf("%d collections, %+v, %+v", len(e.st.sent()), r.Status.Summary.Evidence, condOf(r, v1alpha1.ConditionEvidenceComplete))
				}
				if reasons := e.staleReasons(r); !slices.Contains(reasons, v1alpha1.ReasonScanRevoked) {
					t.Fatalf("package stale scopes %v", reasons)
				}
			}
			if got := e.packagedScan(r); got.Disposition != publication.ScanStarted || got.Reason != v1alpha1.ReasonScanRevoked {
				t.Fatalf("packaged scan %+v", got)
			}
			// Re-enabling never resumes the revoked operation.
			e.setBinding(func(b *v1alpha1.ComplianceBinding) { b.Spec.Assessment.Scan = scanAuth(scanSel) })
			e.step(run)
			if r = e.run(run); r.Status.Scan.State != v1alpha1.RunScanRevoked || len(e.sc.sent()) != 1 {
				t.Fatal("a revoked operation was resumed")
			}
		})
	}
	t.Run("binding deleted", func(t *testing.T) {
		e := newScanEnv(t, scanAuth())
		run, _ := e.dispatched()
		_ = e.c.Delete(context.Background(), e.binding("rep"))
		e.now = e.now.Add(time.Minute)
		e.step(run)
		r := e.run(run)
		if r.Status.Phase != v1alpha1.RunFailed || r.Status.Scan.State != v1alpha1.RunScanRevoked || r.Status.Scan.Cancellation.Cause != v1alpha1.ReasonScanRevoked {
			t.Fatalf("%s %+v", r.Status.Phase, r.Status.Scan)
		}
		r = e.cancelSteps(run, 1)
		if _, cancels, _, _ := e.sc.counts(); cancels != 1 || r.Status.Scan.Cancellation.State != v1alpha1.ScanCancelConfirmed {
			t.Fatalf("%d Cancels, %+v", cancels, r.Status.Scan.Cancellation)
		}
	})
}

// Cancellation is requested, confirmed or unconfirmed and never
// overstated (design 4H): confirmed only on a terminal answer (each one is
// recorded; a late success is never read), unconfirmed after 5 unanswered
// exchanges, an uncertain answer, an unknown operation, or 5 answers that
// are not terminal. The run does not wait for it, and a cancellation that
// completes after the run closed changes only run status: the published
// package is the same.
func TestScanCancellationStates(t *testing.T) {
	type outcome struct {
		state     v1alpha1.ScanCancellationState
		reason    string
		opState   string
		exchanges int
	}
	for name, c := range map[string]struct {
		cancel func(s *extScanner, op *providerv1.Operation, call string) error
		want   outcome
	}{
		"confirmed cancelled": {func(_ *extScanner, op *providerv1.Operation, _ string) error {
			op.State = providerv1.OperationState_OPERATION_STATE_CANCELED
			return nil
		}, outcome{v1alpha1.ScanCancelConfirmed, "", "Canceled", 1}},
		"confirmed failed": {func(_ *extScanner, op *providerv1.Operation, _ string) error {
			op.State = providerv1.OperationState_OPERATION_STATE_FAILED
			return nil
		}, outcome{v1alpha1.ScanCancelConfirmed, "", "Failed", 1}},
		"confirmed late success": {func(s *extScanner, op *providerv1.Operation, _ string) error {
			if !opTerminal(op) {
				s.succeed(op)
			}
			return nil
		}, outcome{v1alpha1.ScanCancelConfirmed, "", "Succeeded", 1}},
		"stopping, then confirmed": {func(_ *extScanner, op *providerv1.Operation, call string) error {
			if call == "cancel" {
				op.State = providerv1.OperationState_OPERATION_STATE_CANCELING
			} else {
				op.State = providerv1.OperationState_OPERATION_STATE_CANCELED
			}
			return nil
		}, outcome{v1alpha1.ScanCancelConfirmed, "", "Canceled", 2}},
		"unreachable": {func(*extScanner, *providerv1.Operation, string) error {
			return providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_UNAVAILABLE, "the provider is down")
		}, outcome{v1alpha1.ScanCancelUnconfirmed, "Unreachable", "", 5}},
		"uncertain": {func(_ *extScanner, op *providerv1.Operation, _ string) error {
			op.State = providerv1.OperationState_OPERATION_STATE_UNCERTAIN
			return nil
		}, outcome{v1alpha1.ScanCancelUnconfirmed, "Uncertain", "Uncertain", 1}},
		"not found": {func(*extScanner, *providerv1.Operation, string) error {
			return providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_NOT_FOUND, "no such operation")
		}, outcome{v1alpha1.ScanCancelUnconfirmed, "NotFound", "", 1}},
		"attempts exhausted": {func(_ *extScanner, op *providerv1.Operation, _ string) error {
			op.State = providerv1.OperationState_OPERATION_STATE_CANCELING
			return nil
		}, outcome{v1alpha1.ScanCancelUnconfirmed, "AttemptsExhausted", "Canceling", 5}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) { s.Limits.Timeout = "30m" }))
			run, r := e.dispatched()
			e.now = r.Status.Scan.Dispatch.Deadline.Add(time.Second)
			r = e.finish(run)
			if r.Status.Phase != v1alpha1.RunCompleted || r.Status.Scan.State != v1alpha1.RunScanTimedOut ||
				r.Status.Scan.Cancellation == nil || r.Status.Scan.Cancellation.State != v1alpha1.ScanCancelRequested {
				t.Fatalf("closure %s %+v: the run does not wait for cancellation", r.Status.Phase, r.Status.Scan)
			}
			descriptor, published := r.Status.DescriptorSHA256, r.Status.Publication.DeepCopy()
			packaged := e.packagedScan(r)
			e.sc.setProgress(func(s *extScanner, op *providerv1.Operation, call string) error {
				if call == "get" && op.GetState() == providerv1.OperationState_OPERATION_STATE_RUNNING {
					return nil
				}
				return c.cancel(s, op, call)
			})
			// Too early for the next exchange: nothing is sent.
			for range 8 {
				r = e.cancelSteps(run, 1)
				if cond := condOf(r, v1alpha1.ConditionScanCanceled); r.Status.Scan.Cancellation.State != v1alpha1.ScanCancelConfirmed && cond.Status == metav1.ConditionTrue {
					t.Fatal("ScanCanceled is True without the provider's confirmation")
				}
			}
			gets, cancels, reads, released := e.sc.counts()
			cs := r.Status.Scan.Cancellation
			switch {
			case cs.State != c.want.state || cs.Reason != c.want.reason || cs.OperationState != c.want.opState:
				t.Fatalf("cancellation %+v, want %+v", cs, c.want)
			case int(cs.Attempts) != c.want.exchanges || cancels+gets-1 != c.want.exchanges: // one Get polled before the deadline
				t.Fatalf("%d attempts, %d Cancels, %d Gets", cs.Attempts, cancels, gets)
			case reads != 0 || released != 0:
				t.Fatal("a result was read or acknowledged during cancellation")
			case (cs.State == v1alpha1.ScanCancelConfirmed) != (condOf(r, v1alpha1.ConditionScanCanceled).Status == metav1.ConditionTrue):
				t.Fatalf("ScanCanceled %+v for %s", condOf(r, v1alpha1.ConditionScanCanceled), cs.State)
			}
			// Only run status changed: the closed package is the same.
			if r.Status.DescriptorSHA256 != descriptor || !reflect.DeepEqual(r.Status.Publication, published) || r.Status.Phase != v1alpha1.RunCompleted {
				t.Fatal("a cancellation after closure changed the closed package")
			}
			if got := e.packagedScan(r); !reflect.DeepEqual(got, packaged) {
				t.Fatalf("packaged scan changed: %+v", got)
			}
		})
	}
}

// The interim limitation for a scan narrower than the run (owner decision
// 2026-12-04): the retrieved result is the run's only capture, the
// inventory stays the denominator, the expectations outside the scan's
// authorized scope have no evidence, and status and package say why with
// the stable ScanScopeNarrower code. Existing evidence is not collected
// for them.
func TestScanNarrowerThanTheRunIsAnExplicitLimitation(t *testing.T) {
	e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) {
		s.Targets.NamespaceSelector = &v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"scan": "yes"}}
	}))
	e.setNamespace("team-a", func(n *corev1.Namespace) { n.Labels["scan"] = "yes" })
	name := e.started()
	e.now = e.now.Add(time.Second)
	r := e.finish(name)
	ev := r.Status.Summary.Evidence
	switch {
	case r.Status.Scan.State != v1alpha1.RunScanCompleted || len(e.st.sent()) != 0:
		t.Fatalf("scan %+v, %d collections", r.Status.Scan, len(e.st.sent()))
	case ev.Expected != 2 || ev.Attributable != 1 || ev.Missing != 1 || ev.Completeness != "Incomplete":
		t.Fatalf("evidence %+v", ev)
	case !strings.Contains(condOf(r, v1alpha1.ConditionEvidenceComplete).Message, v1alpha1.ReasonScanScopeNarrower+": 1 of 2 expected observations"):
		t.Fatalf("status does not explain the narrower scan: %+v", condOf(r, v1alpha1.ConditionEvidenceComplete))
	}
	if got := e.packagedScan(r); got.Disposition != publication.ScanCompleted || got.Reason != v1alpha1.ReasonScanScopeNarrower {
		t.Fatalf("packaged scan %+v", got)
	}
	if reasons := e.staleReasons(r); !slices.Contains(reasons, v1alpha1.ReasonScanScopeNarrower) {
		t.Fatalf("package stale scopes %v", reasons)
	}
}

// Runs that never dispatch keep their original collection deadline with
// no second window: dispatch off, a minInterval wait that would pass the
// eligibility deadline, and a revocation before the reservation. Collect
// carries that deadline. A scan that is not authorized has no deadlines.
func TestScanNoDispatchKeepsTheOriginalDeadline(t *testing.T) {
	check := func(t *testing.T, e *scanEnv, name string, state v1alpha1.RunScanState) {
		t.Helper()
		r := e.finish(name)
		st := r.Status.Scan
		original := r.Status.Window.Started.Add(5 * time.Minute)
		switch {
		case st.State != state || st.Dispatch != nil || st.Cancellation != nil:
			t.Fatalf("scan %+v", st)
		case st.Deadlines == nil || !st.Deadlines.Collection.Time.Equal(original) || st.Deadlines.ScanEnded != nil:
			t.Fatalf("deadlines %+v, want the original %s", st.Deadlines, original)
		}
		// Collect never gets a later deadline: no second window. (The
		// host also bounds it by its own clock plus collectionTimeout,
		// which the test's clock may be ahead of.)
		sent := e.st.sent()
		if got := sent[len(sent)-1].GetDeadline().AsTime(); got.After(original) {
			t.Fatalf("Collect deadline %v, after the original %s", got, original)
		}
		if r.Status.Summary.Evidence.Completeness != "Complete" {
			t.Fatalf("a scan that was not performed made evidence %s", r.Status.Summary.Evidence.Completeness)
		}
	}
	t.Run("dispatch off", func(t *testing.T) {
		e := newScanEnv(t, scanAuth(), dispatchOff)
		check(t, e, e.started(), v1alpha1.RunScanNotPerformed)
	})
	t.Run("revoked before the reservation", func(t *testing.T) {
		e := newScanEnv(t, scanAuth())
		name := e.started()
		e.setBinding(func(b *v1alpha1.ComplianceBinding) { b.Spec.Assessment.Scan.Mode = v1alpha1.ScanModeDisabled })
		e.now = e.now.Add(time.Minute)
		check(t, e, name, v1alpha1.RunScanRevoked)
	})
	t.Run("minimum interval", func(t *testing.T) {
		e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) {
			s.Triggers = []v1alpha1.TriggerType{v1alpha1.TriggerScheduled, v1alpha1.TriggerManual}
		}))
		first := e.started()
		e.now = e.now.Add(time.Second)
		e.finish(first)
		e.now = e.now.Add(time.Second)
		manual := &v1alpha1.AssessmentRun{ObjectMeta: metav1.ObjectMeta{Name: "manual-1", Labels: map[string]string{LabelRunBinding: "uid-rep"}},
			Spec: v1alpha1.AssessmentRunSpec{BindingRef: v1alpha1.BindingReference{Name: "rep"}, Scope: v1alpha1.RunScopeBinding}}
		if err := e.c.Create(context.Background(), manual); err != nil {
			t.Fatal(err)
		}
		name := e.next()
		e.now = e.now.Add(time.Second)
		check(t, e, name, v1alpha1.RunScanNotPerformed)
	})
	t.Run("not authorized", func(t *testing.T) {
		e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) { s.Mode = v1alpha1.ScanModeDisabled }))
		r := e.finish(e.started())
		if r.Status.Scan.Deadlines != nil {
			t.Fatalf("deadlines %+v", r.Status.Scan.Deadlines)
		}
	})
}

// A scan run longer than the binding's interval holds the binding's one
// active-run slot: the scheduled times that pass meanwhile coalesce into
// one later run, so no burst of catch-up scans follows, and that run's
// scan waits for minInterval and for the previous scan's termination, so
// two scans never run at once (owner decision 2026-12-05). A previous scan
// the provider reported finished lets it start after minInterval, before
// the previous scan's deadline; one whose cancellation is unconfirmed
// blocks it, however long after its deadline.
func TestLongScanRunsNeitherOverlapNorBurst(t *testing.T) {
	long := func(t *testing.T, progress func(*extScanner, *providerv1.Operation, string) error) (*scanEnv, string, time.Time, time.Time) {
		e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) {
			s.Limits.Timeout, s.Limits.MinInterval = "4h", "1h"
		}))
		e.setBinding(func(b *v1alpha1.ComplianceBinding) { b.Spec.Assessment.Interval = "1h" })
		t0 := e.now
		first, r := e.dispatched()
		e.sc.setProgress(progress)
		deadline := r.Status.Scan.Dispatch.Deadline.Time
		if res := e.reservation(); res.Deadline == nil || !res.Deadline.Time.Equal(deadline) || res.RunName != first {
			t.Fatalf("reservation %+v", res)
		}
		for _, at := range []time.Duration{time.Hour, 2 * time.Hour, 3 * time.Hour} {
			e.now = t0.Add(at)
			e.assess("rep")
			e.step(first)
			if s := e.schedule("rep"); s.ActiveRun == nil || s.ActiveRun.Name != first || len(e.runs()) != 1 {
				t.Fatalf("at +%s: %d runs, active %+v", at, len(e.runs()), s.ActiveRun)
			}
		}
		return e, first, t0, deadline
	}
	t.Run("previous scan finished", func(t *testing.T) {
		e, first, t0, deadline := long(t, running)
		// The operation ends after three hours and a bit: one coalesced
		// run follows.
		e.sc.setProgress(nil)
		e.now = t0.Add(3*time.Hour + 10*time.Minute)
		e.finish(first)
		if got := e.reservation().Termination; got == nil || got.State != v1alpha1.ScanTerminationConfirmed || got.Reason != v1alpha1.ScanTerminationProviderTerminal {
			t.Fatalf("termination %+v", got)
		}
		e.sc.setProgress(running)
		second := e.next()
		if len(e.runs()) != 2 {
			t.Fatalf("%d runs: a burst of catch-up runs", len(e.runs()))
		}
		// minInterval (1h) has passed and the provider reported the
		// previous operation finished: the scan starts before the previous
		// scan's deadline (+4h), with no overlap.
		e.now = e.now.Add(time.Second)
		e.step(second)
		if r := e.run(second); r.Status.Scan.State != v1alpha1.RunScanDispatched || len(e.sc.sent()) != 2 || !e.now.Before(deadline) {
			t.Fatalf("second scan %+v, %d starts", r.Status.Scan, len(e.sc.sent()))
		}
	})
	t.Run("previous scan unconfirmed", func(t *testing.T) {
		e, first, t0, deadline := long(t, unreachable)
		// The provider stops answering: the scan times out at +4h and its
		// cancellation stays unconfirmed. One coalesced run follows.
		e.now = t0.Add(4*time.Hour + time.Minute)
		e.finish(first)
		e.cancelSteps(first, scanCancelAttempts)
		second := e.next()
		if len(e.runs()) != 2 {
			t.Fatalf("%d runs: a burst of catch-up runs", len(e.runs()))
		}
		e.now = e.now.Add(time.Second)
		e.step(second)
		r := e.finish(second)
		dc := condOf(r, v1alpha1.ConditionScanDispatched)
		if r.Status.Scan.State != v1alpha1.RunScanNotPerformed || dc.Reason != v1alpha1.ReasonPreviousScanUnterminated || len(e.sc.sent()) != 1 || !e.now.After(deadline) {
			t.Fatalf("second scan %+v %+v, %d starts", r.Status.Scan, dc, len(e.sc.sent()))
		}
	})
}

// A run deleted while its operation runs sends one best-effort Cancel
// before its finalizer is released; a controller that turns dispatch off
// while an operation runs stops polling and cancels it.
func TestScanRunEndsWhileTheOperationRuns(t *testing.T) {
	t.Run("run deleted", func(t *testing.T) {
		e := newScanEnv(t, scanAuth())
		name, r := e.dispatched()
		if err := e.c.Delete(context.Background(), r); err != nil {
			t.Fatal(err)
		}
		e.step(name)
		if _, cancels, reads, _ := e.sc.counts(); cancels != 1 || reads != 0 {
			t.Fatalf("%d Cancels, %d reads", cancels, reads)
		}
		if err := e.c.Get(context.Background(), client.ObjectKey{Name: name}, &v1alpha1.AssessmentRun{}); err == nil {
			t.Fatal("the deleted run was kept")
		}
	})
	t.Run("dispatch turned off", func(t *testing.T) {
		// With the gate off, the controller starts no new scan but still
		// follows the existing operation: it cancels it with Cancel and
		// Get, records the confirmed termination on the binding, and a new
		// run of the binding reserves and sends nothing (owner decision
		// 2026-12-05: keep the gate; no new dispatch, existing operations
		// reconciled and cancelled).
		e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) {
			s.Triggers = []v1alpha1.TriggerType{v1alpha1.TriggerScheduled, v1alpha1.TriggerManual}
		}))
		name, _ := e.dispatched()
		e.sc.setProgress(func(_ *extScanner, op *providerv1.Operation, call string) error {
			if call == "cancel" {
				op.State = providerv1.OperationState_OPERATION_STATE_CANCELING
			} else if op.GetState() == providerv1.OperationState_OPERATION_STATE_CANCELING {
				op.State = providerv1.OperationState_OPERATION_STATE_CANCELED
			}
			return nil
		})
		gets, _, _, _ := e.sc.counts()
		e.ar.External.Catalog.ScanDispatch = false
		e.now = e.now.Add(time.Minute)
		e.finish(name)
		r := e.cancelSteps(name, 2)
		st := r.Status.Scan
		if st.State != v1alpha1.RunScanLost || condOf(r, v1alpha1.ConditionScanCompleted).Reason != v1alpha1.ReasonScanDispatchUnavailable ||
			st.Cancellation.State != v1alpha1.ScanCancelConfirmed || st.Cancellation.Cause != v1alpha1.ReasonScanDispatchUnavailable || st.Cancellation.Attempts != 2 {
			t.Fatalf("scan %+v %+v", st, st.Cancellation)
		}
		if g, cancels, reads, _ := e.sc.counts(); g != gets+1 || cancels != 1 || reads != 0 {
			t.Fatalf("%d Gets after the gate turned off (the cancellation's), %d Cancels, %d reads", g-gets, cancels, reads)
		}
		if got := e.packagedScan(r); got.Disposition != publication.ScanStarted || got.Reason != v1alpha1.ReasonScanDispatchUnavailable {
			t.Fatalf("packaged scan %+v", got)
		}
		res := e.reservation()
		if res.RunUID != string(r.UID) || res.Termination == nil || res.Termination.State != v1alpha1.ScanTerminationConfirmed {
			t.Fatalf("reservation %+v", res)
		}
		e.now = e.now.Add(time.Hour)
		m := &v1alpha1.AssessmentRun{ObjectMeta: metav1.ObjectMeta{Name: "manual-1", Labels: map[string]string{LabelRunBinding: "uid-rep"}},
			Spec: v1alpha1.AssessmentRunSpec{BindingRef: v1alpha1.BindingReference{Name: "rep"}, Scope: v1alpha1.RunScopeBinding}}
		if err := e.c.Create(context.Background(), m); err != nil {
			t.Fatal(err)
		}
		if got := e.next(); got != m.Name {
			t.Fatalf("admitted %s", got)
		}
		m = e.finish(m.Name)
		if m.Status.Scan.State != v1alpha1.RunScanNotPerformed || condOf(m, v1alpha1.ConditionScanDispatched).Reason != v1alpha1.ReasonScanDispatchUnavailable ||
			len(e.sc.sent()) != 1 || e.reservation().RunUID != res.RunUID {
			t.Fatalf("a new run with the gate off: %+v, %d starts, reservation %+v", m.Status.Scan, len(e.sc.sent()), e.reservation())
		}
	})
}
