package controller

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
)

// Registered SelfService and assessment runs (owner decision 2026-12-11).
// The rejection applies to new work only: a run selects its checks when it
// starts and never again, so a run frozen before the setting changed keeps
// its frozen checks and contract, and its package and replay are those of
// any run. A run that starts while the binding's only check is rejected
// ends Failed before any provider is contacted, naming the check.

// selfServiceOn sets SelfService eligibility on the extEnv profile's check.
func (e *extEnv) selfServiceOn(t *testing.T) {
	t.Helper()
	p := &v1alpha1.ComplianceProfile{}
	if err := e.c.Get(context.Background(), client.ObjectKey{Name: "rep"}, p); err != nil {
		t.Fatal(err)
	}
	p.Spec.Policies[0].Exceptions = v1alpha1.ExceptionSettings{Eligibility: v1alpha1.ExceptionsSelfService, MaxLifetime: &metav1.Duration{Duration: time.Hour}}
	p.Generation++
	if err := e.c.Update(context.Background(), p); err != nil {
		t.Fatal(err)
	}
}

func TestExternalRunRefusesRegisteredSelfServiceBeforeDispatch(t *testing.T) {
	e := newExtEnv(t, func(*providerv1.CollectRequest) string { return `{"evidence":[]}` })
	e.selfServiceOn(t)
	r := e.run(e.started())
	scoped := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionScoped)
	switch {
	case r.Status.Phase != v1alpha1.RunFailed || scoped == nil || scoped.Reason != ReasonProviderUnavailable:
		t.Fatalf("run %s %+v", r.Status.Phase, r.Status.Conditions)
	case !strings.Contains(scoped.Message, `"posture"`) || !strings.Contains(scoped.Message, "workload exceptions are unsupported"):
		t.Fatalf("Scoped %+v", scoped)
	case len(e.st.sent()) != 0 || len(e.st.starts) != 0 || e.pub.Commits() != 0:
		t.Fatalf("%d collections, %d evaluations, %d commits for a rejected selection", len(e.st.sent()), len(e.st.starts), e.pub.Commits())
	}
	if _, err := os.Stat(filepath.Join(e.rr.staging(r), externalStaged)); !os.IsNotExist(err) {
		t.Fatalf("a rejected selection staged a plan: %v", err)
	}
}

func TestExternalRunFrozenBeforeSelfServiceKeepsItsSelection(t *testing.T) {
	doc := extDoc(t, map[string]any{"evidence": []any{
		extEvidence("a", [2]string{extDepA, "posture"}), extEvidence("b", [2]string{extDepB, "posture"})}})
	e := newExtEnv(t, func(*providerv1.CollectRequest) string { return doc })
	name := e.started()
	plan, err := os.ReadFile(filepath.Join(e.rr.staging(e.run(name)), externalStaged))
	if err != nil {
		t.Fatal(err)
	}
	if p := e.staged(name); len(p.Checks) != 1 || p.Checks[0].Name != "posture" || len(p.Stale) != 0 {
		t.Fatalf("frozen plan %+v", p)
	}

	// The profile now sets SelfService: new work rejects the check, but
	// the frozen run is neither re-resolved nor invalidated.
	e.selfServiceOn(t)
	r, dir := e.published(name)
	if after, err := os.ReadFile(filepath.Join(e.rr.staging(r), externalStaged)); err == nil && !bytes.Equal(after, plan) {
		t.Fatal("the frozen plan was rewritten")
	}
	s := r.Status.Summary
	if r.Status.Phase != v1alpha1.RunCompleted || s == nil || s.Evidence.Expected != 2 || s.Evidence.Attributable != 2 || s.Export != "Assessment" ||
		s.Outcomes.Pass != 2 || e.pub.Commits() != 1 {
		t.Fatalf("frozen run %s %+v", r.Status.Phase, s)
	}
	rp, err := c2p.ReplayPackage(dir)
	if err != nil || rp.Stored.Outcomes.Pass != 2 {
		t.Fatalf("replay %+v: %v", rp, err)
	}
}
