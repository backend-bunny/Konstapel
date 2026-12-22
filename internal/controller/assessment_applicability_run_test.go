package controller

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest/intreetest"
	"github.com/backend-bunny/Konstapel/internal/targeting"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
)

// expectedApplicability is 2.1's record for a staged plan's source, with
// the binding, its profile and the namespaces as they are in the cluster.
func expectedApplicability(t *testing.T, c client.Client, src applicabilitySource, age string) *v1alpha1.RunApplicability {
	t.Helper()
	ctx := context.Background()
	b := &v1alpha1.ComplianceBinding{}
	p := &v1alpha1.ComplianceProfile{}
	nss := &corev1.NamespaceList{}
	if err := c.Get(ctx, client.ObjectKey{Name: "rep"}, b); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, client.ObjectKey{Name: b.Spec.ProfileRef.Name}, p); err != nil {
		t.Fatal(err)
	}
	if err := c.List(ctx, nss); err != nil {
		t.Fatal(err)
	}
	var namespaces []targeting.Namespace
	for _, ns := range nss.Items {
		namespaces = append(namespaces, targeting.Namespace{Name: ns.Name, UID: ns.UID, Labels: ns.Labels})
	}
	in, err := reportingApplicability(b, p, namespaces, src)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := in.record(age)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// moveOut removes namespace team-b from the binding's scope, so that the
// binding's present inputs differ from what a started run froze.
func moveOut(t *testing.T, c client.Client) {
	t.Helper()
	ns := &corev1.Namespace{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: "team-b"}, ns); err != nil {
		t.Fatal(err)
	}
	ns.Labels["team"] = "no"
	if err := c.Update(context.Background(), ns); err != nil {
		t.Fatal(err)
	}
}

// add-reporting-current-status 2.2: a registered provider run records
// status.applicability at start, from its frozen plan and the binding's
// effective maxEvidenceAge, before Collect is dispatched. Resuming the
// staged plan never writes it again, also when the binding's present
// inputs changed meanwhile.
func TestExternalRunRecordsApplicabilityAtStart(t *testing.T) {
	good := `{"evidence":[{"id":"a","attributions":[{"subject":"` + extDepA + `","check":"posture"}],"observed":"2026-11-29T10:00:00Z"}]}`
	e := newExtEnv(t, func(*providerv1.CollectRequest) string { return good })
	var name string
	var atDispatch atomic.Pointer[v1alpha1.RunApplicability]
	e.st.collect = func(context.Context) error {
		r := &v1alpha1.AssessmentRun{}
		if err := e.c.Get(context.Background(), client.ObjectKey{Name: name}, r); err == nil && r.Status.Applicability != nil {
			atDispatch.Store(r.Status.Applicability.DeepCopy())
		}
		return nil
	}
	e.assess("rep")
	name = e.schedule("rep").ActiveRun.Name
	e.step(name)
	r := e.run(name)
	got := r.Status.Applicability
	switch {
	case r.Status.Phase != v1alpha1.RunCollecting || len(e.st.sent()) != 0:
		t.Fatalf("start: %s, %d collections", r.Status.Phase, len(e.st.sent()))
	case got == nil || got.Version != applicabilityVersion || got.MaxEvidenceAge != "2h0m0s":
		t.Fatalf("applicability %+v", got)
	}
	p := e.staged(name)
	if len(p.CheckRevisions) != 1 || p.CheckRevisions["posture"] == "" {
		t.Fatalf("check revisions %v", p.CheckRevisions)
	}
	if want := expectedApplicability(t, e.c, p.applicabilitySource(), "2h0m0s"); *got != *want {
		t.Fatalf("recorded %+v, the frozen plan gives %+v", got, want)
	}

	// The present inputs change; the run resumes its staged plan.
	moveOut(t, e.c)
	b := &v1alpha1.ComplianceBinding{}
	_ = e.c.Get(context.Background(), client.ObjectKey{Name: "rep"}, b)
	present, _, serr, err := e.ar.External.plan(context.Background(), e.ar, b, "")
	if err != nil || serr != nil {
		t.Fatal(err, serr)
	}
	if now, _ := present.applicabilityRecord(b); now == nil || now.SHA256 == got.SHA256 {
		t.Fatal("the fixture did not change the present inputs")
	}
	e.step(name)
	r = e.run(name)
	if r.Status.Phase != v1alpha1.RunCompleted || r.Status.Applicability == nil || *r.Status.Applicability != *got {
		t.Fatalf("after collection: %s %+v", r.Status.Phase, r.Status.Applicability)
	}
	if d := atDispatch.Load(); d == nil || *d != *got {
		t.Fatalf("at Collect dispatch the run recorded %+v", d)
	}
}

// add-reporting-current-status 2.2: an in-tree run records
// status.applicability at start, from its frozen plan and the
// maxEvidenceAge it froze, before the provider reads its source; resuming
// the staged plan never writes it again.
func TestInTreeRunRecordsApplicabilityAtStart(t *testing.T) {
	reg := intreetest.ContainerRegistry(t)
	e := newInTreeEnv(t, reg, inTreeOptions{parameters: `{"maxEvidenceAge":"1h"}`})
	rec := recordCalls(e.assessEnv)
	var name string
	var atRead atomic.Pointer[v1alpha1.RunApplicability]
	rec.fail = func(kind, _ string) error {
		if strings.HasPrefix(kind, postureGVK.Kind) {
			r := &v1alpha1.AssessmentRun{}
			if err := e.c.Get(context.Background(), client.ObjectKey{Name: name}, r); err == nil && r.Status.Applicability != nil {
				atRead.Store(r.Status.Applicability.DeepCopy())
			}
		}
		return nil
	}
	e.assess("rep")
	name = e.schedule("rep").ActiveRun.Name
	e.step(name)
	r := e.run(name)
	got := r.Status.Applicability
	p := e.plan(name)
	switch {
	case r.Status.Phase != v1alpha1.RunCollecting:
		t.Fatalf("start: %s %+v", r.Status.Phase, r.Status.Conditions)
	case got == nil || got.Version != applicabilityVersion || string(got.MaxEvidenceAge) != p.Inputs.MaxEvidenceAge:
		t.Fatalf("applicability %+v, plan inputs %+v", got, p.Inputs)
	case atRead.Load() != nil:
		t.Fatal("the start read the provider's source")
	}
	if want := expectedApplicability(t, e.c, p.applicabilitySource(), p.Inputs.MaxEvidenceAge); *got != *want {
		t.Fatalf("recorded %+v, the frozen plan gives %+v", got, want)
	}

	moveOut(t, e.c)
	b := e.binding()
	present, _, serr, err := e.ar.planInTree(context.Background(), &b, "")
	if err != nil || serr != nil {
		t.Fatal(err, serr)
	}
	if now, _ := present.applicabilityRecord(); now == nil || now.SHA256 == got.SHA256 {
		t.Fatal("the fixture did not change the present inputs")
	}
	r, dir := e.published(name)
	if dir == "" || r.Status.Applicability == nil || *r.Status.Applicability != *got {
		t.Fatalf("after collection: %s %+v", r.Status.Phase, r.Status.Applicability)
	}
	if d := atRead.Load(); d == nil || *d != *got {
		t.Fatalf("when the provider read its source the run recorded %+v", d)
	}
}

// add-reporting-current-status 2.2: a namespace run of a reporting-only
// binding records the basis of its own, narrower frozen plan.
func TestInTreeNamespaceRunRecordsItsOwnApplicability(t *testing.T) {
	e := newInTreeEnv(t, intreetest.ContainerRegistry(t), inTreeOptions{})
	ns := e.namespaceRun("team-a")
	r := e.run(ns)
	p := e.plan(ns)
	if r.Status.Applicability == nil {
		t.Fatalf("namespace run: %+v", r.Status)
	}
	if want := expectedApplicability(t, e.c, p.applicabilitySource(), p.Inputs.MaxEvidenceAge); *r.Status.Applicability != *want {
		t.Fatalf("recorded %+v, the frozen plan gives %+v", r.Status.Applicability, want)
	}
}

// add-reporting-current-status 2.2: policy-engine runs record no
// applicability, with or without external collection enabled.
func TestKyvernoRunsRecordNoApplicability(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		e := newRunEnv(t, shortTimeout(epochBinding("audit-prod", map[string]v1alpha1.LabelValue{"environment": "production"})))
		if enabled {
			e.ar.External = &ExternalCollection{Catalog: &ProviderCatalog{Reader: e.c, BuiltIn: installed.Registry(), External: true}, Dialer: &external.Dialer{}}
		}
		e.deliver("audit-prod")
		e.assess("audit-prod")
		name := e.schedule("audit-prod").ActiveRun.Name
		e.step(name)
		if r := e.run(name); r.Status.Phase != v1alpha1.RunCollecting || r.Status.Applicability != nil {
			t.Fatalf("external=%v: %s %+v", enabled, r.Status.Phase, r.Status.Applicability)
		}
	}
}
