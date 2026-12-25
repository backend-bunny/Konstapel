package controller

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

// A requested run that fails before it freezes its scope must record the
// failure: the API server rejects a status.scope without its frozen digest
// (sha256 pattern), so a partial scope written with the failure left the
// run Pending, retried forever, the request Running and the binding's slot
// held (0.7.0 upgrade rehearsal). The run environment validates status
// writes against the CRDs (crd_status_validation_test.go), as the API
// server does. Each early failure ends the run with its reason and no
// scope, projects the documented reason onto the request, and releases
// the binding's slot so that scheduling resumes.
func TestRequestedRunEarlyFailuresAreRecorded(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name        string
		condition   string
		reason      string
		request     v1alpha1.RequestPhase // empty: no request to project onto
		bindingGone bool
		// The cause also keeps the binding from scheduling (a missing
		// destination): only the slot release is checked.
		blocksSchedule bool
		break_         func(t *testing.T, e *runEnv, req *v1alpha1.AssessmentRequest)
	}{
		{name: "old content after the upgrade", condition: v1alpha1.ConditionPublished, reason: ReasonUnsupportedContent, request: v1alpha1.RequestFailed,
			break_: func(t *testing.T, e *runEnv, _ *v1alpha1.AssessmentRequest) { clearBaseline(t, e.raw, "baseline") }},
		{name: "namespace no longer selected at execution", condition: v1alpha1.ConditionScoped, reason: v1alpha1.ReasonNamespaceNotInScope, request: v1alpha1.RequestRejected,
			break_: func(t *testing.T, e *runEnv, _ *v1alpha1.AssessmentRequest) {
				ns := &corev1.Namespace{}
				if err := e.c.Get(ctx, client.ObjectKey{Name: "dev"}, ns); err != nil {
					t.Fatal(err)
				}
				delete(ns.Labels, "assessed")
				if err := e.c.Update(ctx, ns); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "namespace recreated", condition: v1alpha1.ConditionScoped, reason: v1alpha1.ReasonNamespaceNotInScope, request: v1alpha1.RequestRejected,
			break_: func(t *testing.T, e *runEnv, _ *v1alpha1.AssessmentRequest) {
				ns := &corev1.Namespace{}
				_ = e.c.Get(ctx, client.ObjectKey{Name: "dev"}, ns)
				if err := e.c.Delete(ctx, ns); err != nil {
					t.Fatal(err)
				}
				recreated := nsObj("dev", "assessed", "yes")
				recreated.UID = types.UID("uid-dev-2")
				if err := e.c.Create(ctx, recreated); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "destination not available", condition: v1alpha1.ConditionPublished, reason: ReasonDestinationUnavailable, request: v1alpha1.RequestFailed, blocksSchedule: true,
			break_: func(t *testing.T, e *runEnv, _ *v1alpha1.AssessmentRequest) {
				b := &v1alpha1.ComplianceBinding{}
				if err := e.c.Get(ctx, client.ObjectKey{Name: "audit-all"}, b); err != nil {
					t.Fatal(err)
				}
				b.Spec.Assessment.DestinationRef = &v1alpha1.DestinationReference{Name: "missing", UID: "uid-missing"}
				if err := e.c.Update(ctx, b); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "request deleted", condition: v1alpha1.ConditionScoped, reason: "RequestNotFound",
			break_: func(t *testing.T, e *runEnv, req *v1alpha1.AssessmentRequest) {
				if err := e.c.Delete(ctx, req); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "binding deleted", condition: v1alpha1.ConditionScoped, reason: v1alpha1.ReasonBindingNotFound, request: v1alpha1.RequestFailed, bindingGone: true,
			break_: func(t *testing.T, e *runEnv, _ *v1alpha1.AssessmentRequest) {
				if err := e.c.Delete(ctx, &v1alpha1.ComplianceBinding{ObjectMeta: e.binding("audit-all").ObjectMeta}); err != nil {
					t.Fatal(err)
				}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTeamEnv(t)
			req := e.request("dev", "r")
			e.assess("audit-all")
			st := e.requestStatus("dev", "r")
			if st.Phase != v1alpha1.RequestRunning || st.Run == nil {
				t.Fatalf("request not admitted: %+v", st)
			}
			name := st.Run.Name
			tc.break_(t, e, req)

			e.step(name) // fails here on a status write that the CRD rejects
			r := e.run(name)
			c := meta.FindStatusCondition(r.Status.Conditions, tc.condition)
			if r.Status.Phase != v1alpha1.RunFailed || c == nil || c.Status != "False" || c.Reason != tc.reason {
				t.Fatalf("run phase %s %s %+v, want Failed %s", r.Status.Phase, tc.condition, c, tc.reason)
			}
			if r.Status.Scope != nil {
				t.Fatalf("a run that froze nothing records a scope: %+v", r.Status.Scope)
			}
			// Terminal: a later reconcile does not retry or change the status.
			before := r.Status.DeepCopy()
			e.now = e.now.Add(time.Minute)
			e.step(name)
			if got := e.run(name).Status; !equality.Semantic.DeepEqual(&got, before) {
				t.Fatalf("the failed run changed: %s", statusJSON(got))
			}

			if tc.request != "" {
				rq := e.requestStatus("dev", "r")
				want := v1alpha1.ConditionPublished
				if tc.request == v1alpha1.RequestRejected {
					want = v1alpha1.ConditionScoped
				}
				rc := meta.FindStatusCondition(rq.Conditions, want)
				msg := requestMessages[tc.reason]
				if msg == "" {
					msg = "the assessment failed" // the sanitized default
				}
				if rq.Phase != tc.request || rc == nil || rc.Reason != tc.reason || rc.Message != msg {
					t.Fatalf("request %s %+v, want %s with %s", rq.Phase, rq.Conditions, tc.request, tc.reason)
				}
			}
			if tc.bindingGone {
				return
			}

			// The slot is released, and the next scheduled slot gets a run.
			e.assess("audit-all")
			s := e.schedule("audit-all")
			if s.ActiveRun != nil {
				t.Fatalf("the failed run still holds the slot: %+v", s.ActiveRun)
			}
			if tc.blocksSchedule {
				return
			}
			if s.NextDue == nil {
				t.Fatalf("no next scheduled slot: %+v", s)
			}
			e.now = s.NextDue.Add(time.Second)
			e.assess("audit-all")
			if s = e.schedule("audit-all"); s.ActiveRun == nil || s.ActiveRun.Name == name {
				t.Fatalf("scheduling did not resume: %+v", s.ActiveRun)
			}
		})
	}
}
