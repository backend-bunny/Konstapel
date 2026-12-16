package controller

import (
	"context"
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/schedule"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
)

// Trivy bindings in the existing assessment reconciliation
// (add-trivy-vulnerability-assessment task 4.3). A Trivy binding is an
// ordinary binding: AssessmentReconciler plans it with internal/schedule,
// requeues it with the same timer, admits its requests through the same
// per-binding slot and queue, and its runs take the shared in-tree run of
// task 3.9 with the binding's collection timeout. Nothing here is a Trivy
// scheduler or run path, and every test installs Trivy in a test registry
// only; the production registry installs none (TestProductionRunsNoTrivy).

// kyvernoBeside is a Kyverno Audit binding of the prod namespace, beside
// the Trivy binding.
func kyvernoBeside() *v1alpha1.ComplianceBinding {
	return shortTimeout(epochBinding("audit-prod", map[string]v1alpha1.LabelValue{"environment": "production"}))
}

// newTrivyBesideKyverno is a Trivy binding "rep" (interval 6h) beside a
// Kyverno binding "audit-prod" (the default interval, 24h). Without
// Trivy, the Trivy binding is removed and no in-tree provider is
// installed: the control for the Kyverno binding's scheduling.
func newTrivyBesideKyverno(t *testing.T, withTrivy bool) *trivyEnv {
	t.Helper()
	e := newTrivyEnv(t, trivyRunRegistry(t, nil), trivyOptions{assessment: &v1alpha1.BindingAssessment{Interval: "6h", CollectionTimeout: "5m"},
		bindings: []*v1alpha1.ComplianceBinding{kyvernoBeside()}})
	if !withTrivy {
		b := e.binding()
		if err := e.c.Delete(context.Background(), &b); err != nil {
			t.Fatal(err)
		}
		e.ar.InTree = nil
	}
	e.deliver("audit-prod")
	return e
}

// bindingRuns are the runs of the binding with uid, by scheduled time
// (requests last, by name).
func (e *trivyEnv) bindingRuns(uid string) []v1alpha1.AssessmentRun {
	e.t.Helper()
	var out []v1alpha1.AssessmentRun
	for _, r := range e.runs() {
		if r.Labels[LabelRunBinding] == uid {
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b v1alpha1.AssessmentRun) int { return strings.Compare(runKey(a), runKey(b)) })
	return out
}

func runKey(r v1alpha1.AssessmentRun) string {
	if t := r.Spec.Trigger; t != nil && t.ScheduledTime != nil {
		return "0 " + t.ScheduledTime.UTC().Format(time.RFC3339)
	}
	return "1 " + r.Name
}

// requeueOf is the reconciler's timer for a binding's status: the
// earliest of the next due time, the current evidence expiry and the
// current coverage expiry, plus a second.
func requeueOf(a *v1alpha1.BindingAssessmentStatus, uid string, now time.Time) time.Duration {
	var after time.Duration
	var due time.Time
	if a.Schedule != nil && a.Schedule.NextDue != nil {
		due = a.Schedule.NextDue.Time
	}
	for _, t := range []time.Time{due, ptrTime(a.Current.NextExpiry), coverageExpiry(a.Current.Coverage)} {
		if !t.IsZero() {
			if d := t.Sub(now) + time.Second; after == 0 || d < after {
				after = d
			}
		}
	}
	if a.Current.Basis != nil {
		// A reporting-only binding is also rechecked (assessment_triggers.go).
		if d := recheckAfter(uid); after == 0 || d < after {
			after = d
		}
	}
	return max(after, 0)
}

// kyvernoTimeline steps the Kyverno binding through two days: its first
// run closes at its timeout, and the next is due 24h after the anchor.
// The Trivy binding, when present, is planned at the same times and runs
// every 6h. It returns what the Kyverno binding's scheduling decided at
// each step: the schedule, the requeue, and its runs.
func kyvernoTimeline(t *testing.T, e *trivyEnv, withTrivy bool) []string {
	t.Helper()
	var out []string
	observe := func(step string, res time.Duration) {
		b := e.bindingNamed("audit-prod")
		var runs []string
		for _, r := range e.bindingRuns("uid-audit-prod") {
			s := ""
			if r.Status.Summary != nil {
				raw, _ := json.Marshal(r.Status.Summary)
				s = string(raw)
			}
			runs = append(runs, r.Name+" "+string(r.Status.Phase)+" "+s)
		}
		sched, _ := json.Marshal(b.Status.Assessment.Schedule)
		out = append(out, step+" requeue="+res.String()+" schedule="+string(sched)+" runs="+strings.Join(runs, "; "))
	}
	trivyAt := func(step string) {
		if !withTrivy {
			return
		}
		res := e.assess("rep")
		a := e.bindingNamed("rep").Status.Assessment
		if res.RequeueAfter != requeueOf(a, string(e.bindingNamed("rep").UID), e.now) || a.Schedule.NextDue == nil || res.RequeueAfter > a.Schedule.NextDue.Sub(e.now)+time.Second {
			t.Fatalf("%s: the Trivy binding requeues after %v, want %v (next due %v)", step, res.RequeueAfter, requeueOf(a, string(e.bindingNamed("rep").UID), e.now), a.Schedule.NextDue)
		}
		if a.Schedule.ActiveRun == nil {
			return
		}
		name := a.Schedule.ActiveRun.Name
		e.step(name)
		if r, dir := e.published(name); dir == "" || r.Status.Summary.Export != "Assessment" || r.Status.Summary.Outcomes.Fail != 0 || r.Status.Summary.Outcomes.Pass != 0 {
			t.Fatalf("%s: Trivy run %s %+v", step, r.Status.Phase, r.Status.Summary)
		}
		if res := e.assess("rep"); res.RequeueAfter != requeueOf(e.bindingNamed("rep").Status.Assessment, string(e.bindingNamed("rep").UID), e.now) {
			t.Fatalf("%s: the Trivy binding requeues after %v once its run completed", step, res.RequeueAfter)
		}
	}

	res := e.assess("audit-prod").RequeueAfter
	k1 := e.schedule("audit-prod").ActiveRun.Name
	e.step(k1)
	observe("start", res)
	// The Trivy binding's first run starts and completes while the Kyverno
	// binding's run collects.
	trivyAt("start")
	e.now = a0.Add(5*time.Minute + time.Second)
	e.step(k1)
	res = e.assess("audit-prod").RequeueAfter
	observe("kyverno closed", res)
	for _, h := range []time.Duration{6, 12, 18, 24} {
		e.now = a0.Add(h*time.Hour + time.Minute)
		step := strconv.Itoa(int(h)) + "h"
		trivyAt(step)
		res = e.assess("audit-prod").RequeueAfter
		observe(step, res)
	}
	return out
}

// A Trivy binding keeps its own cadence through the existing scheduler
// and timer: its interval (6h) decides its scheduled runs, named by
// internal/schedule from its UID and scheduled time, and the reconciler
// requeues it at its own next due time. A Kyverno binding beside it (24h)
// is scheduled exactly as without Trivy: the same schedules, requeues,
// run names and summaries at every step, while each binding's run holds
// only its own slot.
func TestTrivyBindingKeepsItsOwnCadence(t *testing.T) {
	e := newTrivyBesideKyverno(t, true)
	got := kyvernoTimeline(t, e, true)
	want := kyvernoTimeline(t, newTrivyBesideKyverno(t, false), false)
	if !slices.Equal(got, want) {
		t.Fatalf("the Kyverno binding's scheduling changed beside Trivy:\n got %q\nwant %q", got, want)
	}
	if n := len(e.bindingRuns("uid-audit-prod")); n != 2 {
		t.Fatalf("the Kyverno binding has %d runs, want 2 (at the anchor and 24h later)", n)
	}
	runs := e.bindingRuns("uid-rep")
	var at []time.Time
	for _, r := range runs {
		when := r.Spec.Trigger.ScheduledTime.UTC()
		at = append(at, when)
		if want := schedule.RunName("rep", "uid-rep", schedule.Trigger{Kind: schedule.Scheduled, ScheduledTime: when}); r.Name != want ||
			r.Spec.Trigger.Type != v1alpha1.TriggerScheduled || r.Status.Phase != v1alpha1.RunCompleted {
			t.Fatalf("Trivy run %s (want %s) %s %s", r.Name, want, r.Spec.Trigger.Type, r.Status.Phase)
		}
	}
	if want := []time.Time{a0, a0.Add(6 * time.Hour), a0.Add(12 * time.Hour), a0.Add(18 * time.Hour), a0.Add(24 * time.Hour)}; !slices.Equal(at, want) {
		t.Fatalf("Trivy runs at %v, want %v", at, want)
	}
	if s := e.schedule("rep"); s.Interval != "6h0m0s" || !s.NextDue.Equal(&metav1.Time{Time: a0.Add(30 * time.Hour)}) || s.ActiveRun != nil || s.OutstandingSince != nil {
		t.Fatalf("Trivy schedule %+v", s)
	}
	// Every Trivy run took the shared in-tree run and packaged provider
	// record version 3; no Kyverno run did.
	for _, r := range runs {
		_, dir := e.pkg(r.Name)
		if rec := inTreeRecordOf(t, dir); rec.Provider.Contract != "konstapel-trivy/v1" {
			t.Fatalf("Trivy run %s record %+v", r.Name, rec.Provider)
		}
	}
}

// blockingReports blocks every VulnerabilityReport list until the
// collection's context ends.
type blockingReports struct {
	client.Client
	mu    sync.Mutex
	lists int
}

func (c *blockingReports) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if u, ok := list.(*unstructured.UnstructuredList); ok && u.GetKind() == vulnerabilityReportGVKList {
		c.mu.Lock()
		c.lists++
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Minute):
		}
	}
	return c.Client.List(ctx, list, opts...)
}

// A Trivy run is bounded by the binding's collectionTimeout: reports that
// do not arrive in time close the run at its deadline without a capture
// (a Diagnostic that names the deadline), and a collection window that
// ended while the controller was away is never extended: nothing is
// read. The run waits for no scan in either case.
func TestTrivyRunIsBoundedByTheCollectionTimeout(t *testing.T) {
	t.Run("reports do not arrive", func(t *testing.T) {
		e := newTrivyEnv(t, trivyRunRegistry(t, nil), trivyOptions{assessment: &v1alpha1.BindingAssessment{CollectionTimeout: "2s"}})
		name := e.started()
		slow := &blockingReports{Client: e.c}
		e.ar.Client = slow
		began := time.Now()
		r, dir := e.published(name)
		took := time.Since(began)
		if dir == "" {
			t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
		}
		if took < 2*time.Second || took > 30*time.Second || slow.lists == 0 {
			t.Fatalf("the collection took %v with %d report lists; the binding's timeout is 2s", took, slow.lists)
		}
		wantDiagnostic(t, dir, external.StopDeadline)
	})
	t.Run("the window passed", func(t *testing.T) {
		e := newTrivyEnv(t, trivyRunRegistry(t, nil), trivyOptions{})
		rec := recordCalls(e.assessEnv)
		name := e.started()
		e.now = e.now.Add(5*time.Minute + time.Second)
		r, dir := e.published(name)
		if dir == "" {
			t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
		}
		if l := reportLists(rec.lists); len(l) != 0 {
			t.Fatalf("a run whose window passed read reports: %v", l)
		}
		wantDiagnostic(t, dir, external.StopDeadline)
	})
}

func wantDiagnostic(t *testing.T, dir string, reason external.StopReason) {
	t.Helper()
	d, err := publication.LoadDescriptor(dir)
	if err != nil {
		t.Fatal(err)
	}
	rec := inTreeRecordOf(t, dir)
	switch {
	case d.PackageKind != publication.KindDiagnostic || d.Diagnostic == nil || d.Diagnostic.Reason != collector.ReasonCollectionIncomplete:
		t.Fatalf("package %s %+v", d.PackageKind, d.Diagnostic)
	case rec.Uncaptured == nil || rec.Uncaptured.Reason != string(reason) || rec.Provider.Contract != "konstapel-trivy/v1":
		t.Fatalf("record %+v %+v", rec.Provider, rec.Uncaptured)
	}
	if _, err := os.Stat(filepath.Join(dir, collector.CaptureFile)); !os.IsNotExist(err) {
		t.Fatal("a stopped collection retained a capture")
	}
}

// kindWrites records the kind of every object written through it,
// status writes included.
type kindWrites struct {
	client.Client
	mu    sync.Mutex
	kinds map[string]bool
}

func (c *kindWrites) add(prefix string, obj runtime.Object) {
	gvk, err := apiutil.GVKForObject(obj, c.Scheme())
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.kinds[prefix+"unknown"] = true
		return
	}
	c.kinds[prefix+gvk.Kind] = true
}

func (c *kindWrites) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	c.add("", obj)
	return c.Client.Create(ctx, obj, opts...)
}

func (c *kindWrites) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	c.add("", obj)
	return c.Client.Update(ctx, obj, opts...)
}

func (c *kindWrites) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	c.add("", obj)
	return c.Client.Patch(ctx, obj, patch, opts...)
}

func (c *kindWrites) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	c.add("", obj)
	return c.Client.Delete(ctx, obj, opts...)
}

func (c *kindWrites) DeleteAllOf(ctx context.Context, obj client.Object, opts ...client.DeleteAllOfOption) error {
	c.add("", obj)
	return c.Client.DeleteAllOf(ctx, obj, opts...)
}

func (c *kindWrites) Apply(ctx context.Context, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
	c.mu.Lock()
	c.kinds["apply"] = true
	c.mu.Unlock()
	return c.Client.Apply(ctx, obj, opts...)
}

func (c *kindWrites) Status() client.SubResourceWriter {
	return statusWrites{SubResourceWriter: c.Client.Status(), c: c}
}

func (c *kindWrites) SubResource(sub string) client.SubResourceClient {
	c.mu.Lock()
	c.kinds["subresource "+sub] = true
	c.mu.Unlock()
	return c.Client.SubResource(sub)
}

type statusWrites struct {
	client.SubResourceWriter
	c *kindWrites
}

func (s statusWrites) Create(ctx context.Context, obj client.Object, sub client.Object, opts ...client.SubResourceCreateOption) error {
	s.c.add("status ", obj)
	return s.SubResourceWriter.Create(ctx, obj, sub, opts...)
}

func (s statusWrites) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	s.c.add("status ", obj)
	return s.SubResourceWriter.Update(ctx, obj, opts...)
}

func (s statusWrites) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	s.c.add("status ", obj)
	return s.SubResourceWriter.Patch(ctx, obj, patch, opts...)
}

func (s statusWrites) Apply(ctx context.Context, obj runtime.ApplyConfiguration, opts ...client.SubResourceApplyOption) error {
	s.c.mu.Lock()
	s.c.kinds["status apply"] = true
	s.c.mu.Unlock()
	return s.SubResourceWriter.Apply(ctx, obj, opts...)
}

// konstapelWrites are the only writes an assessment makes: its runs, the
// binding's assessment status and the requests' status.
var konstapelWrites = []string{"AssessmentRun", "status AssessmentRun", "status AssessmentRequest", "status ComplianceBinding", "status apply"}

// A scheduled run and a namespace request of a Trivy binding with no
// fresh evidence collect what exists once and close at once: neither
// waits for a scan or requests one. Every write of the reconcilers is to
// Konstapel's own runs, requests and binding status: no report, scan Job,
// scanner configuration or workload is created, changed or deleted. The
// gap is reported as evidence that is not attributable, never as a pass.
// A stale known violation does not fail (owner decision A): it is
// Rejected, and its finding is kept with the label "previously reported;
// current evidence stale".
func TestTrivyRequestDoesNotRescan(t *testing.T) {
	for name, tc := range map[string]struct {
		reports []client.Object
	}{
		"no reports": {reports: []client.Object{}},
		// The test client keeps no managed fields, so no report body is
		// known to be the operator's (ReportWriterUnknown) and no report
		// is provably stale: its known violation is kept beside that
		// reason, is not Rejected and fails nothing (owner decision A,
		// reversing owner choice 15).
		"stale reports": {reports: defaultTrivyReports(a0.Add(-72 * time.Hour))},
	} {
		reports := tc.reports
		t.Run(name, func(t *testing.T) {
			e := newTrivyEnv(t, trivyRunRegistry(t, nil), trivyOptions{reports: reports})
			w := &kindWrites{Client: e.c, kinds: map[string]bool{}}
			e.ar.Client, e.rr.Client = w, w
			before := e.now
			req := e.namespaceRun("team-a")
			r, dir := e.published(req)
			if dir == "" {
				t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
			}
			if !e.now.Equal(before) {
				t.Fatal("the request waited")
			}
			s := r.Status.Summary
			if r.Spec.Scope != v1alpha1.RunScopeNamespace || s.Export != "Assessment" || s.Outcomes.Pass != 0 || s.Outcomes.Fail != 0 ||
				s.Evidence.Attributable != 0 || s.Evidence.Rejected != 0 || s.Evidence.Completeness != "Incomplete" || s.Evidence.Expected != 2 {
				t.Fatalf("request run %s %+v", r.Spec.Scope, s)
			}
			if st := e.requestStatus("team-a", "nightly"); st.Phase != v1alpha1.RequestCompleted {
				t.Fatalf("request %+v", st)
			}
			for k := range w.kinds {
				if !slices.Contains(konstapelWrites, k) {
					t.Errorf("the assessment wrote %s", k)
				}
			}
			var vr unstructured.UnstructuredList
			vr.SetGroupVersionKind(vulnerabilityReportGVK.GroupVersion().WithKind(vulnerabilityReportGVKList))
			var jobs batchv1.JobList
			if err := e.c.List(context.Background(), &vr); err != nil || len(vr.Items) != len(reports) {
				t.Fatalf("%d reports, want %d (%v)", len(vr.Items), len(reports), err)
			}
			if err := e.c.List(context.Background(), &jobs); err != nil || len(jobs.Items) != 0 {
				t.Fatalf("%d scan jobs (%v)", len(jobs.Items), err)
			}
		})
	}
}

func (e *trivyEnv) requestFor(ns, name string) {
	e.t.Helper()
	q := &v1alpha1.AssessmentRequest{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, CreationTimestamp: metav1.NewTime(e.now)},
		Spec: v1alpha1.AssessmentRequestSpec{BindingRef: v1alpha1.BindingReference{Name: "rep"}}}
	if err := e.c.Create(context.Background(), q); err != nil {
		e.t.Fatal(err)
	}
}

// A Trivy binding uses the binding's single slot and the request queue
// as every binding does: its requests wait while its scheduled run
// collects, a request beyond the queue bound is rejected (QueueFull), and
// the oldest request is admitted when the slot frees. The Kyverno
// binding's run holds its own slot meanwhile, and each binding has at
// most one run admitted at any time.
func TestTrivyBindingUsesTheSharedSlotAndQueue(t *testing.T) {
	e := newTrivyEnv(t, trivyRunRegistry(t, nil), trivyOptions{bindings: []*v1alpha1.ComplianceBinding{kyvernoBeside()}})
	e.deliver("audit-prod")
	e.ar.Runtime.MaxQueue = 1
	trivyRun := e.started()
	e.assess("audit-prod")
	kyvernoRun := e.schedule("audit-prod").ActiveRun.Name
	e.step(kyvernoRun)
	if a, b := e.run(trivyRun), e.run(kyvernoRun); a.Status.Phase != v1alpha1.RunCollecting || b.Status.Phase != v1alpha1.RunCollecting {
		t.Fatalf("the bindings' runs do not collect side by side: %s %s", a.Status.Phase, b.Status.Phase)
	}

	e.requestFor("team-a", "first")
	e.now = e.now.Add(time.Second)
	e.requestFor("team-b", "second")
	e.assess("rep")
	if s := e.schedule("rep"); s.ActiveRun == nil || s.ActiveRun.Name != trivyRun {
		t.Fatalf("a request took the active run's slot: %+v", s.ActiveRun)
	}
	if st := e.requestStatus("team-a", "first"); st.Phase != v1alpha1.RequestPending || st.Run != nil {
		t.Fatalf("the oldest request did not wait: %+v", st)
	}
	st := e.requestStatus("team-b", "second")
	if c := meta.FindStatusCondition(st.Conditions, v1alpha1.ConditionScoped); st.Phase != v1alpha1.RequestRejected || c == nil || c.Reason != "QueueFull" {
		t.Fatalf("the request beyond the bound was not rejected: %+v", st)
	}

	if r, dir := e.published(trivyRun); dir == "" {
		t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
	}
	e.assess("rep")
	st = e.requestStatus("team-a", "first")
	if st.Phase != v1alpha1.RequestRunning || st.Run == nil || e.schedule("rep").ActiveRun.Name != st.Run.Name {
		t.Fatalf("the oldest request was not admitted when the slot freed: %+v", st)
	}
	e.step(st.Run.Name)
	if e.run(kyvernoRun).Status.Phase != v1alpha1.RunCollecting || e.schedule("audit-prod").ActiveRun.Name != kyvernoRun {
		t.Fatal("the Trivy binding's runs changed the Kyverno binding's slot")
	}
	for _, uid := range []string{"uid-rep", "uid-audit-prod"} {
		active := 0
		for _, r := range e.bindingRuns(uid) {
			if r.Status.Phase == v1alpha1.RunCollecting || r.Status.Phase == v1alpha1.RunPublishing {
				active++
			}
		}
		if active != 1 {
			t.Fatalf("binding %s has %d runs in progress", uid, active)
		}
	}
	if r, dir := e.published(st.Run.Name); dir == "" || r.Spec.Scope != v1alpha1.RunScopeNamespace {
		t.Fatalf("request run %s %s", r.Status.Phase, r.Spec.Scope)
	}
}

// restart replaces both reconcilers, as a new controller process or a
// new leader does. The persisted schedule, the runs and their staging
// remain.
func (e *trivyEnv) restart() {
	old := e.ar
	e.ar = &AssessmentReconciler{Client: e.c, Content: old.Content, Cluster: old.Cluster, Boundaries: NewBoundaryTracker(), Engine: old.Engine,
		Now: old.Now, Runtime: old.Runtime, CollectionLimits: old.CollectionLimits, InTree: old.InTree}
	e.rr = &AssessmentRunReconciler{Client: e.c, Assess: e.ar, Runtime: e.rr.Runtime, Now: e.rr.Now, Instance: "restarted"}
}

// A Trivy binding's schedule is durable as every binding's is. A restart
// while its run collects plans no second run and continues the admitted
// one from its staging; the next run starts at the persisted next due
// time. A first plan whose status write was lost adopts the run it
// created instead of creating a duplicate.
func TestTrivyScheduleSurvivesARestart(t *testing.T) {
	e := newTrivyEnv(t, trivyRunRegistry(t, nil), trivyOptions{})
	first := e.started()
	before := e.schedule("rep")
	e.restart()
	e.now = e.now.Add(time.Minute)
	e.assess("rep")
	if s := e.schedule("rep"); s.ActiveRun == nil || s.ActiveRun.Name != first || !s.Anchor.Equal(&before.Anchor) || !s.NextDue.Equal(before.NextDue) ||
		len(e.bindingRuns("uid-rep")) != 1 {
		t.Fatalf("after the restart: %+v, %d runs", s, len(e.bindingRuns("uid-rep")))
	}
	if r, dir := e.published(first); dir == "" {
		t.Fatalf("the restarted controller did not continue the run: %s %+v", r.Status.Phase, r.Status.Conditions)
	}
	e.restart()
	e.now = a0.Add(24*time.Hour + time.Second)
	e.assess("rep")
	runs := e.bindingRuns("uid-rep")
	if s := e.schedule("rep"); len(runs) != 2 || s.ActiveRun == nil || s.ActiveRun.Name != runs[1].Name ||
		!runs[1].Spec.Trigger.ScheduledTime.Equal(&metav1.Time{Time: a0.Add(24 * time.Hour)}) {
		t.Fatalf("the next run after the restart: %+v %d runs", s, len(runs))
	}

	// A lost first schedule write.
	e = newTrivyEnv(t, trivyRunRegistry(t, nil), trivyOptions{})
	e.assess("rep")
	created := e.bindingRuns("uid-rep")
	b := e.bindingNamed("rep")
	b.Status.Assessment = nil
	if err := e.c.Status().Update(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	e.restart()
	e.now = e.now.Add(time.Second)
	e.assess("rep")
	if s := e.schedule("rep"); len(created) != 1 || s.ActiveRun == nil || s.ActiveRun.Name != created[0].Name || len(e.bindingRuns("uid-rep")) != 1 {
		t.Fatalf("the lost first write was not adopted: %+v, %d runs", s, len(e.bindingRuns("uid-rep")))
	}
	e.step(created[0].Name)
	if r, dir := e.published(created[0].Name); dir == "" {
		t.Fatalf("the adopted run: %s %+v", r.Status.Phase, r.Status.Conditions)
	}
}

// The Trivy package and the scheduler know nothing of each other: no
// Trivy-specific scheduler, timer or run path exists. In production code
// only the capability metric labels (observability.go) name the Trivy
// package in internal/controller; internal/schedule names no provider;
// and the Trivy package imports neither the scheduler, the controller
// nor controller-runtime, and starts no timer.
func TestNoTrivySchedulerOrRunPath(t *testing.T) {
	const trivyPkg = "github.com/backend-bunny/Konstapel/internal/provider/trivy"
	importers := func(dir string) (map[string][]string, map[string][]byte) {
		t.Helper()
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		imports, src := map[string][]string{}, map[string][]byte{}
		fset := token.NewFileSet()
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			raw, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			af, err := parser.ParseFile(fset, f, raw, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, i := range af.Imports {
				p, _ := strconv.Unquote(i.Path.Value)
				imports[p] = append(imports[p], filepath.Base(f))
			}
			src[filepath.Base(f)] = raw
		}
		return imports, src
	}
	if imp, _ := importers("."); !slices.Equal(imp[trivyPkg], []string{"observability.go"}) {
		t.Fatalf("internal/controller files that import the Trivy package: %v", imp[trivyPkg])
	}
	imp, src := importers(filepath.Join("..", "schedule"))
	if len(imp[trivyPkg]) > 0 {
		t.Fatal("internal/schedule imports the Trivy package")
	}
	for f, raw := range src {
		if strings.Contains(strings.ToLower(string(raw)), "trivy") {
			t.Fatalf("internal/schedule/%s names Trivy", f)
		}
	}
	imp, src = importers(filepath.Join("..", "provider", "trivy"))
	for p, files := range imp {
		if p == "github.com/backend-bunny/Konstapel/internal/schedule" || p == "github.com/backend-bunny/Konstapel/internal/controller" || strings.HasPrefix(p, "sigs.k8s.io/controller-runtime") {
			t.Fatalf("the Trivy package imports %s (%v)", p, files)
		}
	}
	for f, raw := range src {
		for _, timer := range []string{"time.NewTicker", "time.NewTimer", "time.AfterFunc", "time.Tick(", "time.After(", "time.Sleep("} {
			if strings.Contains(string(raw), timer) {
				t.Fatalf("internal/provider/trivy/%s starts a timer (%s)", f, timer)
			}
		}
	}
}

// A registered provider's binding keeps the registered run and its
// scheduling when a controller also installs Trivy's in-tree
// implementation: the same staged plan, closure, summary and schedule as
// without it, and no in-tree plan.
func TestRegisteredBindingIsUnchangedBesideTrivy(t *testing.T) {
	outcome := func(withTrivy bool) string {
		var doc string
		e := newExtEnv(t, func(*providerv1.CollectRequest) string { return doc })
		doc = extDoc(t, map[string]any{"evidence": []any{extEvidence("e-a", [2]string{extDepA, "posture"})}})
		e.now = a0
		if withTrivy {
			e.ar.InTree = trivyRunRegistry(t, nil)
		}
		name := e.started()
		if _, err := os.Stat(filepath.Join(e.rr.staging(e.run(name)), inTreeStaged)); !os.IsNotExist(err) {
			t.Fatal("a registered binding staged an in-tree plan")
		}
		plan, _ := json.Marshal(e.staged(name))
		e.step(name)
		r := e.run(name)
		if r.Status.Phase != v1alpha1.RunCompleted {
			t.Fatalf("registered run %s %+v", r.Status.Phase, r.Status.Conditions)
		}
		e.assess("rep")
		sched, _ := json.Marshal(e.schedule("rep"))
		summary, _ := json.Marshal(r.Status.Summary)
		return name + "\n" + string(plan) + "\n" + string(summary) + "\n" + string(sched)
	}
	if got, want := outcome(true), outcome(false); got != want {
		t.Fatalf("the registered binding changed beside Trivy:\n got %s\nwant %s", got, want)
	}
}
