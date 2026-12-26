package controller

// Owner decision 2026-12-26 (association freeze, terminating binding): an
// association stays Valid while its binding identity and baseline match.
// Valid does not mean that the binding is active or eligible for a run. A
// binding that is being deleted starts no new assessment and freezes or
// reads no supporting document. This covers a scheduled run admitted
// before the deletion and a requested run whose request was accepted
// before the deletion. Runs that froze before the deletion, and their
// packages, are a separate lifecycle rule and are not changed here.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

// terminateBinding deletes the binding while a finalizer holds it, so it
// stays readable with a deletionTimestamp, as during a real deletion.
func (e *supportEnv) terminateBinding(name string) {
	e.t.Helper()
	ctx := context.Background()
	b := &v1alpha1.ComplianceBinding{}
	if err := e.c.Get(ctx, client.ObjectKey{Name: name}, b); err != nil {
		e.t.Fatal(err)
	}
	b.Finalizers = append(b.Finalizers, "test.konstapel.io/hold")
	if err := e.c.Update(ctx, b); err != nil {
		e.t.Fatal(err)
	}
	if err := e.c.Delete(ctx, b); err != nil {
		e.t.Fatal(err)
	}
	if err := e.c.Get(ctx, client.ObjectKey{Name: name}, b); err != nil || b.DeletionTimestamp.IsZero() {
		e.t.Fatalf("binding %s is not terminating: %v %+v", name, err, b.ObjectMeta)
	}
}

// documentReads returns the document reads made from the test
// destination so far.
func (e *supportEnv) documentReads() []string {
	return slices.DeleteFunc(e.store.Calls(), func(c string) bool { return !strings.HasPrefix(c, "Open ") })
}

// assertNotStarted checks that a run did not start: it failed with the
// binding reason, staged nothing, read no document and published nothing.
func (e *supportEnv) assertNotStarted(name string, opensBefore int) {
	e.t.Helper()
	run := e.run(name)
	c := meta.FindStatusCondition(run.Status.Conditions, v1alpha1.ConditionScoped)
	if run.Status.Phase != v1alpha1.RunFailed || c == nil || c.Reason != v1alpha1.ReasonBindingNotFound || !strings.Contains(c.Message, "being deleted") {
		e.t.Fatalf("run %s: phase %s %+v", name, run.Status.Phase, run.Status.Conditions)
	}
	if run.Status.Scope != nil || run.Status.Window != nil || run.Status.Publication != nil {
		e.t.Fatalf("run %s froze or published: %+v", name, run.Status)
	}
	for _, f := range []string{runSupportingFile, "capture.json"} {
		if _, err := os.Stat(filepath.Join(e.rr.staging(run), f)); !errors.Is(err, os.ErrNotExist) {
			e.t.Fatalf("run %s staged %s: %v", name, f, err)
		}
	}
	if n := len(e.documentReads()); n != opensBefore {
		e.t.Fatalf("run %s read %d supporting documents", name, n-opensBefore)
	}
}

func TestTerminatingBindingStartsNoScheduledRun(t *testing.T) {
	e := newSupportEnv(t, newRunEnv(t, shortTimeout(epochBinding("audit-prod", map[string]v1alpha1.LabelValue{"environment": "production"}))))
	e.deliver("audit-prod")
	e.assess("audit-prod")
	a := e.attach("dc-audit", "audit-prod", []byte("%PDF datacenter audit"))
	name := e.schedule("audit-prod").ActiveRun.Name

	// Deleted after the scheduled run was admitted and before it starts.
	e.terminateBinding("audit-prod")
	e.step(name)
	e.assertNotStarted(name, 0)

	// The terminating binding plans no new run.
	runs := len(e.runs())
	e.now = e.now.Add(48 * time.Hour)
	e.assess("audit-prod")
	if n := len(e.runs()); n != runs {
		t.Fatalf("a terminating binding planned %d new runs", n-runs)
	}
	// The association keeps its Valid resolution: it is not a sign that
	// the binding is active.
	got := &v1alpha1.EvidenceAttachment{}
	if err := e.c.Get(context.Background(), client.ObjectKeyFromObject(a), got); err != nil {
		t.Fatal(err)
	}
	if s := got.Status.Associations[0]; s.State != v1alpha1.AssociationValid {
		t.Fatalf("association %+v", s)
	}
}

func TestTerminatingBindingStartsNoRequestedRun(t *testing.T) {
	e := newSupportEnv(t, newTeamEnv(t))
	e.attach("dc-audit", "audit-all", []byte("%PDF datacenter audit"))
	e.request("dev", "accepted")
	e.assess("audit-all")
	st := e.requestStatus("dev", "accepted")
	if st.Phase != v1alpha1.RequestRunning || st.Run == nil {
		t.Fatalf("request not accepted: %+v", st)
	}
	name := st.Run.Name
	opens := len(e.documentReads())

	// Deleted between request acceptance and run start.
	e.terminateBinding("audit-all")
	e.step(name)
	e.assertNotStarted(name, opens)
	st = e.requestStatus("dev", "accepted")
	if c := meta.FindStatusCondition(st.Conditions, v1alpha1.ConditionPublished); st.Phase != v1alpha1.RequestFailed || c == nil ||
		c.Reason != v1alpha1.ReasonBindingNotFound {
		t.Fatalf("request %+v", st)
	}

	// A request after the deletion never gets a run.
	runs := len(e.runs())
	e.request("dev", "after")
	e.assess("audit-all")
	if st := e.requestStatus("dev", "after"); st.Run != nil || len(e.runs()) != runs {
		t.Fatalf("a terminating binding admitted a request: %+v", st)
	}
	if n := len(e.documentReads()); n != opens {
		t.Fatalf("documents read after the deletion: %v", e.documentReads())
	}
}
