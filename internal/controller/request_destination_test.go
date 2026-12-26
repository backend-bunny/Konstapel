package controller

import (
	"context"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

// TestRequestDestinationUnavailable: a requested run that fails because
// its evidence destination is unavailable gives its request the reason
// DestinationUnavailable and the fixed message "the evidence destination
// is unavailable" (owner decision 2026-12-26), not the generic "the
// assessment failed". The request keeps its run reference. The message
// does not name the destination: the requester role reads only
// AssessmentRequests, so the name is outside the requester's scope. It
// also does not copy the run's detail, such as the destination's endpoint
// or a credential in a backend error. The run keeps that detail. All
// writes go through the CRD-validated client.
func TestRequestDestinationUnavailable(t *testing.T) {
	ctx := context.Background()
	const (
		destName = "central-s3-prod"
		endpoint = "https://minio.internal.example:9000"
		secret   = "AKIAEXAMPLESECRET"
	)
	backendErr := "PutObject " + endpoint + "/evidence: InvalidAccessKeyId: access key " + secret + " does not exist"
	for _, tc := range []struct {
		name string
		// break_ makes the destination of the binding unavailable.
		break_ func(t *testing.T, e *runEnv)
		// detail is a part of the run's message that the request must
		// not show.
		detail []string
	}{
		{"destination not found", func(t *testing.T, e *runEnv) {
			setBindingDestination(t, e, destName, "uid-"+destName)
		}, []string{destName}},
		{"destination not ready with a backend error", func(t *testing.T, e *runEnv) {
			ed := readyDestination(destName, "")
			ed.Spec.S3 = v1alpha1.S3Location{Endpoint: endpoint, Bucket: "evidence", Region: "eu-north-1", WorkloadIdentity: true}
			ed.Status = v1alpha1.EvidenceDestinationStatus{}
			if err := e.c.Create(ctx, ed); err != nil {
				t.Fatal(err)
			}
			ed.Status.Conditions = []metav1.Condition{{Type: v1alpha1.ConditionDestinationReady, Status: metav1.ConditionFalse,
				Reason: "StorageUnavailable", Message: backendErr, LastTransitionTime: metav1.Now(), ObservedGeneration: ed.Generation}}
			e.seedStatus(ed)
			setBindingDestination(t, e, destName, string(ed.UID))
		}, []string{destName, endpoint, secret, "InvalidAccessKeyId"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTeamEnv(t)
			e.request("dev", "r")
			e.assess("audit-all")
			st := e.requestStatus("dev", "r")
			if st.Phase != v1alpha1.RequestRunning || st.Run == nil {
				t.Fatalf("request not admitted: %+v", st)
			}
			name := st.Run.Name
			tc.break_(t, e)
			e.step(name)

			run := e.run(name)
			rc := meta.FindStatusCondition(run.Status.Conditions, v1alpha1.ConditionPublished)
			if run.Status.Phase != v1alpha1.RunFailed || rc == nil || rc.Reason != ReasonDestinationUnavailable {
				t.Fatalf("run %s %+v, want Failed %s", run.Status.Phase, rc, ReasonDestinationUnavailable)
			}
			for _, d := range tc.detail {
				if !strings.Contains(rc.Message, d) {
					t.Errorf("the run message %q lacks the operator detail %q", rc.Message, d)
				}
			}

			rq := e.requestStatus("dev", "r")
			c := meta.FindStatusCondition(rq.Conditions, v1alpha1.ConditionPublished)
			if rq.Phase != v1alpha1.RequestFailed || c == nil || c.Status != metav1.ConditionFalse ||
				c.Reason != "DestinationUnavailable" || c.Message != "the evidence destination is unavailable" {
				t.Fatalf("request %s %+v, want Failed with Published=False DestinationUnavailable %q", rq.Phase, c, "the evidence destination is unavailable")
			}
			if rq.Run == nil || rq.Run.Name != run.Name || rq.Run.UID != string(run.UID) {
				t.Errorf("request run reference %+v, want %s/%s", rq.Run, run.Name, run.UID)
			}
			raw := statusJSON(rq)
			for _, d := range append(tc.detail, "EvidenceDestination", "minio", "s3") {
				if strings.Contains(raw, d) {
					t.Errorf("the request status shows %q: %s", d, raw)
				}
			}
		})
	}
}

func setBindingDestination(t *testing.T, e *runEnv, name, uid string) {
	t.Helper()
	b := &v1alpha1.ComplianceBinding{}
	if err := e.c.Get(context.Background(), client.ObjectKey{Name: "audit-all"}, b); err != nil {
		t.Fatal(err)
	}
	b.Spec.Assessment.DestinationRef = &v1alpha1.DestinationReference{Name: name, UID: uid}
	if err := e.c.Update(context.Background(), b); err != nil {
		t.Fatal(err)
	}
}
