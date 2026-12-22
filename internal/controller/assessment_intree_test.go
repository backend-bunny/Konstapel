package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/projection"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest/intreetest"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/s3store"
)

// The shared in-tree run (add-trivy-vulnerability-assessment task 3.9,
// design Decision 5, seam rows 4 and 7) with the test-only provider in a
// test registry: the container-shaped variant (intreetest.Containers)
// for the container inventory and the workload-shaped one
// (reporttest.Reporting). Nothing here is Trivy or producer evidence.

var postureGVK = schema.GroupVersionKind{Group: reporttest.Postures().Group, Version: reporttest.Postures().Version, Kind: reporttest.Postures().Kind}

var (
	inTreeDigestA    = "sha256:" + strings.Repeat("a", 64)
	inTreeDigestB    = "sha256:" + strings.Repeat("b", 64)
	inTreeDigestInit = "sha256:" + strings.Repeat("c", 64)
)

// inTreeEnv is a run environment whose binding's content names the
// test-only provider's contract.
type inTreeEnv struct {
	*runEnv
	reg *provider.Registry
}

func posture(name, digest string, evaluated time.Time, verdict string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{"digest": digest, "evaluatedAt": evaluated.UTC().Format(time.RFC3339),
		"verdicts": map[string]any{"posture": verdict}}}
	u.SetGroupVersionKind(postureGVK)
	u.SetName(name)
	return u
}

// inTreeWorkload is a Deployment realized by one ReplicaSet and one
// scheduled, running Pod, whose app container (and an init container,
// when init is set) runs a kubelet-resolved digest.
func inTreeWorkload(ns, uid, digest, init string) []client.Object {
	spec := corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "registry.example/app:1"}}}
	statuses := corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{Name: "app", ImageID: "registry.example/app@" + digest}}}
	if init != "" {
		spec.InitContainers = []corev1.Container{{Name: "setup", Image: "registry.example/setup:1"}}
		statuses.InitContainerStatuses = []corev1.ContainerStatus{{Name: "setup", ImageID: "registry.example/setup@" + init}}
	}
	scheduled := *spec.DeepCopy()
	scheduled.NodeName = "worker-1"
	return []client.Object{
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "web", UID: types.UID(uid)},
			Spec: appsv1.DeploymentSpec{Replicas: ptr(int32(1)), Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "web"}}, Spec: spec}}},
		&appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "web-1", UID: types.UID("rs-" + uid), OwnerReferences: ownedBy("apps/v1", "Deployment", "web", uid)},
			Spec: appsv1.ReplicaSetSpec{Template: corev1.PodTemplateSpec{Spec: spec}}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "web-1-x", UID: types.UID("pod-" + uid), OwnerReferences: ownedBy("apps/v1", "ReplicaSet", "web-1", "rs-"+uid)},
			Spec: scheduled, Status: statuses},
	}
}

type inTreeOptions struct {
	// selector selects the binding's namespaces; team=yes when nil.
	selector map[string]v1alpha1.LabelValue
	// parameters are the profile's parameters for the check.
	parameters string
	// policies are the profile's policies, in order, each a check of the
	// test kind; only "posture" when nil. parameters apply to "posture".
	policies []string
	// postures replace the default postures (a: Passed, b: Violated, the
	// init image: Passed).
	postures []client.Object
}

func newInTreeEnv(t *testing.T, reg *provider.Registry, o inTreeOptions) *inTreeEnv {
	t.Helper()
	names := o.policies
	if names == nil {
		names = []string{"posture"}
	}
	src := newFrozenReportingFor(t, reporttest.Contract, reporttest.CheckKind, names...)
	var pols []v1alpha1.ProfilePolicy
	for _, n := range names {
		pol := v1alpha1.ProfilePolicy{Name: n}
		if o.parameters != "" && n == "posture" {
			pol.Parameters = &apiextensionsv1.JSON{Raw: []byte(o.parameters)}
		}
		pols = append(pols, pol)
	}
	p := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "rep", UID: "uid-rep", Generation: 1},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: src.ref, Baseline: reportingBaseline, Policies: pols}}
	sel := o.selector
	if sel == nil {
		sel = map[string]v1alpha1.LabelValue{"team": "yes"}
	}
	b := bindingObj("rep", "rep", v1alpha1.ModeAudit, sel)
	b.Spec.EnforcementEpoch = 1
	b.Spec.Assessment = &v1alpha1.BindingAssessment{CollectionTimeout: "5m"}
	e := &inTreeEnv{runEnv: newRunEnv(t, b), reg: reg}
	objs := []client.Object{nsObj("team-a", "team", "yes"), nsObj("team-b", "team", "yes"), nsObj("other", "team", "no"), p, linuxNode("worker-1", "n-worker-1")}
	objs = append(objs, inTreeWorkload("team-a", "uid-dep-a", inTreeDigestA, inTreeDigestInit)...)
	objs = append(objs, inTreeWorkload("team-b", "uid-dep-b", inTreeDigestB, "")...)
	objs = append(objs, inTreeWorkload("other", "uid-dep-other", inTreeDigestB, "")...)
	evaluated := e.now.Add(-30 * time.Minute)
	if o.postures == nil {
		o.postures = []client.Object{posture("posture-a", inTreeDigestA, evaluated, "Passed"), posture("posture-b", inTreeDigestB, evaluated, "Violated"),
			posture("posture-init", inTreeDigestInit, evaluated, "Passed")}
	}
	objs = append(objs, o.postures...)
	for _, obj := range objs {
		if err := e.c.Create(context.Background(), obj); err != nil {
			t.Fatal(err)
		}
	}
	e.ar.Content = src
	e.ar.InTree = reg
	return e
}

// started plans the binding and starts its first run.
func (e *inTreeEnv) started() string {
	e.t.Helper()
	e.assess("rep")
	s := e.schedule("rep")
	if s.ActiveRun == nil {
		e.t.Fatalf("no run admitted: %+v", s)
	}
	e.step(s.ActiveRun.Name)
	return s.ActiveRun.Name
}

func (e *inTreeEnv) plan(name string) inTreePlan {
	e.t.Helper()
	var p inTreePlan
	readJSON(e.t, filepath.Join(e.rr.staging(e.run(name)), inTreeStaged), &p)
	return p
}

// published steps a run to its publication and returns its package,
// validated as storage validation validates it with the test registry.
func (e *inTreeEnv) published(name string) (*v1alpha1.AssessmentRun, string) {
	e.t.Helper()
	e.step(name)
	return e.pkg(name)
}

// pkg returns a completed run's package, validated as storage validation
// validates it with the test registry, or "" when the run did not
// complete.
func (e *inTreeEnv) pkg(name string) (*v1alpha1.AssessmentRun, string) {
	e.t.Helper()
	r := e.run(name)
	if r.Status.Phase != v1alpha1.RunCompleted {
		return r, ""
	}
	rc, _, err := e.pub.Open(context.Background(), e.ref(r))
	if err != nil {
		e.t.Fatal(err)
	}
	defer rc.Close()
	archive, err := io.ReadAll(rc)
	if err != nil {
		e.t.Fatal(err)
	}
	dir := unpackFake(e.t, archive)
	if _, err := s3store.ValidatePackageWith(dir, e.reg); err != nil {
		e.t.Fatalf("the published package does not validate: %v", err)
	}
	return r, dir
}

// namespaceRun completes the binding's first scheduled run, then admits a
// request of namespace ns and returns its run.
func (e *inTreeEnv) namespaceRun(ns string) string {
	e.t.Helper()
	first := e.started()
	if r, _ := e.published(first); r.Status.Phase != v1alpha1.RunCompleted {
		e.t.Fatalf("the scheduled run did not complete: %+v", r.Status.Conditions)
	}
	q := &v1alpha1.AssessmentRequest{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "nightly", CreationTimestamp: metav1.NewTime(e.now)},
		Spec: v1alpha1.AssessmentRequestSpec{BindingRef: v1alpha1.BindingReference{Name: "rep"}}}
	if err := e.c.Create(context.Background(), q); err != nil {
		e.t.Fatal(err)
	}
	e.assess("rep")
	st := e.requestStatus(ns, "nightly")
	if st.Run == nil {
		e.t.Fatalf("request not admitted: %+v", st)
	}
	e.step(st.Run.Name)
	return st.Run.Name
}

func inTreeRecordOf(t *testing.T, dir string) external.InTreeRecord {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, collector.RegisteredRecordFile))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := external.ReadInTreeRecord(raw)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// replayed replays a package offline with reg and requires Recomputed.
func replayed(t *testing.T, dir string, reg *provider.Registry) c2p.Replay {
	t.Helper()
	rp, err := c2p.ReplayPackageWith(dir, reg)
	if err != nil {
		t.Fatal(err)
	}
	if rp.Status != c2p.Recomputed || rp.Recomputed == nil || !collector.SameEvaluation(*rp.Recomputed, rp.Stored) {
		t.Fatalf("replay %s: %v", rp.Status, rp.Reason)
	}
	return rp
}

// A scheduled run of the container-shaped test-only provider freezes the
// workload and container inventories, the selection and maxEvidenceAge
// before anything is read, collects once through the host's bounded
// collection, writes a version 3 envelope without a registration,
// evaluates at the closure and packages provider record version 3. The
// package validates, replays offline (Recomputed) after its sources and
// the frozen content are gone, and is refused by the production registry.
// Each workload aggregates its containers: team-a's init and app
// containers both pass; team-b's app fails.
func TestInTreeScheduledRunPackagesRecordVersion3(t *testing.T) {
	reg := intreetest.ContainerRegistry(t)
	e := newInTreeEnv(t, reg, inTreeOptions{parameters: `{"maxEvidenceAge":"1h"}`})
	rec := recordCalls(e.assessEnv)
	name := e.started()
	r := e.run(name)
	if r.Status.Phase != v1alpha1.RunCollecting || r.Status.Scope == nil || r.Status.Scope.NamespaceCount != 2 {
		t.Fatalf("start: %+v", r.Status)
	}
	for _, f := range []string{"capture.json", externalStaged, inTreeClosed, inTreeCaptured} {
		if _, err := os.Stat(filepath.Join(e.rr.staging(r), f)); !os.IsNotExist(err) {
			t.Fatalf("%s is staged at start", f)
		}
	}
	if slices.ContainsFunc(rec.lists, func(l string) bool { return strings.HasPrefix(l, postureGVK.Kind) }) {
		t.Fatal("the start read the provider's source")
	}
	p := e.plan(name)
	want := external.InTreeProvider{Contract: reporttest.Contract, PayloadVersion: reporttest.PayloadVersion, EvaluatorVersion: 1,
		InventoryShape: external.InventoryShapeContainers, ContainerInventoryVersion: collector.ContainerInventoryVersion}
	switch {
	case p.Provider != want:
		t.Fatalf("provider %+v", p.Provider)
	case len(p.Inventory.Subjects) != 2 || p.Inventory.Subjects[0].UID != "uid-dep-a" || p.Inventory.Subjects[1].UID != "uid-dep-b":
		t.Fatalf("inventory %+v", p.Inventory)
	case len(p.Checks) != 1 || string(p.Checks[0].Parameters) != `{"maxEvidenceAge":"1h"}` || !strings.HasPrefix(p.Checks[0].CheckRevision, "sha256:"):
		t.Fatalf("checks %+v", p.Checks)
	case p.Inputs.MaxEvidenceAge != "2h0m0s":
		t.Fatalf("inputs %+v", p.Inputs)
	}
	ci, err := collector.ReadContainerInventory(p.Containers)
	if err != nil || len(ci.Uses) != 3 {
		t.Fatalf("container inventory %d uses: %v", len(ci.Uses), err)
	}
	rec.mu.Lock()
	rec.writes = nil // the scheduler created the run
	rec.mu.Unlock()

	r, dir := e.published(name)
	if dir == "" {
		t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
	}
	s := r.Status.Summary
	if s.Evidence.Expected != 2 || s.Evidence.Attributable != 2 || s.Outcomes.Pass != 1 || s.Outcomes.Fail != 1 || s.Export != "Assessment" {
		t.Fatalf("summary %+v", s)
	}
	if lists := slices.DeleteFunc(slices.Clone(rec.lists), func(l string) bool { return !strings.HasPrefix(l, postureGVK.Kind) }); len(lists) != 1 {
		t.Fatalf("posture lists %v, want one collection", lists)
	}
	if len(rec.writes) != 0 {
		t.Fatalf("the run wrote %v through the collection client", rec.writes)
	}
	got := inTreeRecordOf(t, dir)
	if got.Provider != want || string(got.Containers) == "" || got.Inputs.MaxEvidenceAge != "2h0m0s" || len(got.Results) != 2 ||
		got.Results[0].Outcome != "pass" || got.Results[1].Outcome != "fail" || !slices.Contains(got.Results[0].Reasons, "container pod/pod-uid-dep-a/Init/setup: pass (Passed)") {
		t.Fatalf("record %+v", got)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, collector.CaptureFile))
	if bytes.Contains(raw, []byte(`"registration"`)) {
		t.Fatal("the capture records a registration")
	}
	for _, f := range []string{collector.RegisteredRecordFile, collector.CaptureFile} {
		raw, _ := os.ReadFile(filepath.Join(dir, f))
		for _, member := range []string{`"endpoint"`, `"releaseDigest"`, `"protocol"`, `"uid-dep-other"`} {
			if bytes.Contains(raw, []byte(member)) {
				t.Errorf("%s records %s", f, member)
			}
		}
	}

	// Offline replay needs only the package: the postures, the workloads
	// and the frozen content are gone.
	for _, o := range []client.Object{posture("posture-a", "", time.Time{}, ""), posture("posture-b", "", time.Time{}, "")} {
		_ = e.c.Delete(context.Background(), o)
	}
	_ = os.RemoveAll(e.rr.Runtime.StagingDir)
	rp := replayed(t, dir, reg)
	if rp.MaxEvidenceAge != "2h0m0s" || rp.Stored.Outcomes.Fail != 1 {
		t.Fatalf("replay %+v", rp)
	}
	// Production reads no test-only provider's package.
	if _, err := s3store.ValidatePackage(dir); !errors.Is(err, collector.ErrUnsupportedCapture) {
		t.Fatalf("production validation: %v", err)
	}
	if _, err := c2p.ReplayPackage(dir); !errors.Is(err, collector.ErrUnsupportedCapture) {
		t.Fatalf("production replay: %v", err)
	}
}

// Missing evidence for one container never lets a workload pass, and a
// failing container fails its workload whatever its siblings' evidence.
func TestInTreeRunNeverPassesAnIncompleteWorkload(t *testing.T) {
	reg := intreetest.ContainerRegistry(t)
	evaluated := a0.Add(-30 * time.Minute)
	e := newInTreeEnv(t, reg, inTreeOptions{postures: []client.Object{posture("posture-a", inTreeDigestA, evaluated, "Passed"),
		posture("posture-b", inTreeDigestB, evaluated, "Violated")}})
	name := e.started()
	r, dir := e.published(name)
	if dir == "" {
		t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
	}
	rec := inTreeRecordOf(t, dir)
	if a := rec.Results[0]; a.State != collector.Missing || a.Outcome != "" || !slices.Contains(a.Reasons, "container pod/pod-uid-dep-a/Init/setup: Missing") {
		t.Fatalf("team-a %+v", a)
	}
	if s := r.Status.Summary; s.Outcomes.Pass != 0 || s.Outcomes.Fail != 1 || s.Evidence.Missing != 1 || s.Evidence.Completeness != "Incomplete" {
		t.Fatalf("summary %+v", s)
	}
	replayed(t, dir, reg)
}

// A namespace request's run freezes, collects and packages its namespace
// only: nothing of the sibling namespace's workload, image or posture is
// read into, or disclosed by, its package.
func TestInTreeNamespaceRequestPackagesItsNamespace(t *testing.T) {
	reg := intreetest.ContainerRegistry(t)
	e := newInTreeEnv(t, reg, inTreeOptions{})
	name := e.namespaceRun("team-a")
	if p := e.plan(name); len(p.Inventory.Scope.Namespaces) != 1 || len(p.Inventory.Subjects) != 1 || bytes.Contains(p.Containers, []byte("uid-team-b")) {
		t.Fatalf("plan %+v", p.Inventory)
	}
	r, dir := e.published(name)
	if dir == "" {
		t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
	}
	d, _ := publication.LoadDescriptor(dir)
	if d.Scope.Kind != publication.ScopeNamespace || r.Status.Summary.Evidence.Expected != 1 || r.Status.Summary.Outcomes.Pass != 1 {
		t.Fatalf("scope %+v summary %+v", d.Scope, r.Status.Summary)
	}
	entries, _ := os.ReadDir(dir)
	for _, f := range entries {
		raw, _ := os.ReadFile(filepath.Join(dir, f.Name()))
		for _, leak := range []string{"uid-dep-b", "uid-team-b", "team-b", "posture-b", strings.Repeat("b", 64)} {
			if bytes.Contains(raw, []byte(leak)) {
				t.Errorf("%s discloses %q", f.Name(), leak)
			}
		}
	}
	if rec := inTreeRecordOf(t, dir); rec.View.Projection == nil || rec.Withheld != 0 {
		t.Fatalf("record %+v", rec.View.Projection)
	}
	replayed(t, dir, reg)
	if st := e.requestStatus("team-a", "nightly"); st.Phase != v1alpha1.RequestCompleted || st.Summary == nil || st.Summary.Export != "Assessment" {
		t.Fatalf("request %+v", st)
	}
}

// otherExtractorImpl is the container-shaped implementation with another
// namespace extractor, or none.
type otherExtractorImpl struct {
	intreetest.Containers
	x projection.Extractor
}

func (o otherExtractorImpl) Extractor(int) projection.Extractor { return o.x }

// unattributable reads back no namespace for anything.
type unattributable struct{ reporttest.Extractor }

func (unattributable) Disclosures(json.RawMessage) ([]projection.Disclosure, error) {
	return []projection.Disclosure{{Item: "payload"}}, nil
}

// A namespace capture that the provider's extractor cannot attribute to
// the namespace, or that has no extractor, is never packaged: the run
// fails before anything evaluates it, and nothing is published.
func TestInTreeNamespaceRunRefusesAnUndisclosedCapture(t *testing.T) {
	for name, x := range map[string]projection.Extractor{"no extractor": nil, "unattributable": unattributable{}} {
		t.Run(name, func(t *testing.T) {
			calls := &atomic.Int32{}
			reg := intreetest.RegistryWith(t, func(d *provider.Descriptor) { d.Inventory = provider.InventoryContainers },
				countingImpl{Reporting: otherExtractorImpl{x: x}, calls: calls})
			e := newInTreeEnv(t, reg, inTreeOptions{})
			e.ar.InTree = intreetest.ContainerRegistry(t)
			first := e.started()
			if r, _ := e.published(first); r.Status.Phase != v1alpha1.RunCompleted {
				t.Fatalf("the scheduled run: %+v", r.Status.Conditions)
			}
			e.ar.InTree = reg
			calls.Store(0) // the scheduled package's validation recomputed it
			q := &v1alpha1.AssessmentRequest{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "nightly", CreationTimestamp: metav1.NewTime(e.now)},
				Spec: v1alpha1.AssessmentRequestSpec{BindingRef: v1alpha1.BindingReference{Name: "rep"}}}
			if err := e.c.Create(context.Background(), q); err != nil {
				t.Fatal(err)
			}
			e.assess("rep")
			run := e.requestStatus("team-a", "nightly").Run.Name
			e.step(run)
			r, dir := e.published(run)
			pub := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionPublished)
			if r.Status.Phase != v1alpha1.RunFailed || dir != "" || pub == nil || pub.Reason != "ExportFailed" ||
				!strings.Contains(pub.Message, "cannot be disclosed") || calls.Load() != 0 || e.pub.Commits() != 1 {
				t.Fatalf("%s %+v, %d evaluations, %d commits", r.Status.Phase, pub, calls.Load(), e.pub.Commits())
			}
		})
	}
}

// countingImpl counts evaluations.
type countingImpl struct {
	provider.Reporting
	calls *atomic.Int32
}

func (c countingImpl) Evaluate(in provider.ReportingInput) (provider.ReportingEvaluation, error) {
	c.calls.Add(1)
	return c.Reporting.Evaluate(in)
}

// FreezeReferenceTime forwards to the wrapped implementation's freezing
// of the closure (provider.ReferenceTimeFreezer), and keeps the payload of
// one that freezes none.
func (c countingImpl) FreezeReferenceTime(payload json.RawMessage, at time.Time) (json.RawMessage, error) {
	return freezeWith(c.Reporting, payload, at)
}

// freezeWith freezes at into payload as impl does, if it freezes a
// reference time at all.
func freezeWith(impl provider.Reporting, payload json.RawMessage, at time.Time) (json.RawMessage, error) {
	if f, ok := impl.(provider.ReferenceTimeFreezer); ok {
		return f.FreezeReferenceTime(payload, at)
	}
	return payload, nil
}

// The evaluation is staged before it is used: a controller that crashes
// after staging it, and restarts with its staging, packages the same
// result without evaluating again.
func TestInTreeRestartAfterStagingDoesNotEvaluateAgain(t *testing.T) {
	calls := &atomic.Int32{}
	reg := intreetest.RegistryWith(t, func(d *provider.Descriptor) { d.Inventory = provider.InventoryContainers },
		countingImpl{Reporting: intreetest.Containers{}, calls: calls})
	e := newInTreeEnv(t, reg, inTreeOptions{})
	name := e.started()
	e.rr.Client = crashAtPublishing{e.c}
	if _, err := e.rr.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: name}}); err == nil {
		t.Fatal("the crash was not reached")
	}
	r := e.run(name)
	if r.Status.Phase != v1alpha1.RunCollecting || calls.Load() != 1 {
		t.Fatalf("%s after the crash, %d evaluations", r.Status.Phase, calls.Load())
	}
	var st inTreeStage
	readJSON(t, filepath.Join(e.rr.staging(r), inTreeEvaluated), &st)
	// A new controller process with the same staging.
	e.rr = &AssessmentRunReconciler{Client: e.c, Assess: e.ar, Runtime: e.rr.Runtime, Now: e.rr.Now}
	e.step(name)
	if calls.Load() != 1 {
		t.Fatalf("%d evaluations", calls.Load())
	}
	r, dir := e.pkg(name)
	if dir == "" {
		t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
	}
	if rec := inTreeRecordOf(t, dir); string(must(json.Marshal(rec.Results))) != string(must(json.Marshal(st.Results))) {
		t.Fatal("the package's results are not the staged evaluation")
	}
	replayed(t, dir, reg)
}

// A host bound that stops the collection discards everything it read: the
// run closes without a capture and publishes a Diagnostic that records
// the bound. A collection deadline does the same. Nothing is evaluated.
func TestInTreeCollectionLimitsCloseWithoutACapture(t *testing.T) {
	for name, tc := range map[string]struct {
		setup  func(*inTreeEnv)
		reason external.StopReason
		want   string
	}{
		"object limit": {setup: func(e *inTreeEnv) { e.ar.CollectionLimits = provider.Limits{MaxObjects: 1} }, reason: external.StopLimit, want: "object-limit"},
		"deadline": {setup: func(e *inTreeEnv) {
			e.ar.CollectionLimits = provider.Limits{Timeout: 300 * time.Millisecond}
			rec := recordCalls(e.assessEnv)
			rec.fail = func(kind, _ string) error {
				if kind == postureGVK.Kind+"List" {
					time.Sleep(time.Second)
				}
				return nil
			}
		}, reason: external.StopDeadline, want: "timeout"},
	} {
		t.Run(name, func(t *testing.T) {
			calls := &atomic.Int32{}
			reg := intreetest.RegistryWith(t, func(d *provider.Descriptor) { d.Inventory = provider.InventoryContainers },
				countingImpl{Reporting: intreetest.Containers{}, calls: calls})
			e := newInTreeEnv(t, reg, inTreeOptions{})
			tc.setup(e)
			name := e.started()
			r, dir := e.published(name)
			if dir == "" {
				t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
			}
			d, _ := publication.LoadDescriptor(dir)
			rec := inTreeRecordOf(t, dir)
			switch {
			case d.PackageKind != publication.KindDiagnostic || d.Diagnostic == nil || d.Diagnostic.Reason != collector.ReasonCollectionIncomplete:
				t.Fatalf("package %s %+v", d.PackageKind, d.Diagnostic)
			case rec.Uncaptured == nil || rec.Uncaptured.Reason != string(tc.reason) || !strings.Contains(strings.Join(rec.Limitations, "; "), tc.want):
				t.Fatalf("record %+v %v", rec.Uncaptured, rec.Limitations)
			case r.Status.Summary.Evidence.Attributable != 0 || r.Status.Summary.Evidence.Completeness != "Incomplete" || calls.Load() != 0:
				t.Fatalf("summary %+v, %d evaluations", r.Status.Summary, calls.Load())
			}
			if _, err := os.Stat(filepath.Join(dir, collector.CaptureFile)); !os.IsNotExist(err) {
				t.Fatal("a stopped collection retained a capture")
			}
			rp, err := c2p.ReplayPackageWith(dir, reg)
			if err != nil || rp.Status != c2p.Unavailable || !errors.Is(rp.Reason, collector.ErrReevaluationUnavailable) {
				t.Fatalf("replay %s %v %v", rp.Status, rp.Reason, err)
			}
		})
	}
}

// cancelingClient cancels the reconcile's context at the first posture
// list, as a leadership loss or shutdown would.
type cancelingClient struct {
	client.Client
	cancel context.CancelFunc
	once   sync.Once
}

func (c *cancelingClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if u, ok := list.(*unstructured.UnstructuredList); ok && u.GetKind() == postureGVK.Kind+"List" {
		c.once.Do(c.cancel)
		return ctx.Err()
	}
	return c.Client.List(ctx, list, opts...)
}

// A canceled host context records nothing: no closure, capture or
// evaluation is staged, the run keeps collecting, and the next pass
// collects again from the same frozen plan.
func TestInTreeCanceledCollectionRecordsNothing(t *testing.T) {
	reg := intreetest.ContainerRegistry(t)
	e := newInTreeEnv(t, reg, inTreeOptions{})
	name := e.started()
	ctx, cancel := context.WithCancel(context.Background())
	e.ar.Client = &cancelingClient{Client: e.c, cancel: cancel}
	if _, err := e.rr.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: name}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want the canceled context", err)
	}
	r := e.run(name)
	for _, f := range []string{inTreeClosed, inTreeCaptured, inTreeEvaluated} {
		if _, err := os.Stat(filepath.Join(e.rr.staging(r), f)); !os.IsNotExist(err) {
			t.Fatalf("%s is staged after a canceled collection", f)
		}
	}
	if r.Status.Phase != v1alpha1.RunCollecting {
		t.Fatalf("phase %s", r.Status.Phase)
	}
	e.ar.Client = e.c
	r, dir := e.published(name)
	if dir == "" || r.Status.Summary.Evidence.Attributable != 2 {
		t.Fatalf("%s %+v %+v", r.Status.Phase, r.Status.Summary, r.Status.Conditions)
	}
}

// The run evaluates with the selection and inputs frozen at its start:
// profile parameters, the check revision and the binding's maxEvidenceAge
// changed during the run are not used, and the package records the frozen
// values.
func TestInTreeSelectionChangeDuringTheRun(t *testing.T) {
	reg := intreetest.ContainerRegistry(t)
	e := newInTreeEnv(t, reg, inTreeOptions{parameters: `{"maxEvidenceAge":"1h"}`})
	name := e.started()
	frozen := e.plan(name)

	p := &v1alpha1.ComplianceProfile{}
	if err := e.c.Get(context.Background(), client.ObjectKey{Name: "rep"}, p); err != nil {
		t.Fatal(err)
	}
	p.Spec.Policies[0].Parameters = &apiextensionsv1.JSON{Raw: []byte(`{"maxEvidenceAge":"3h"}`)}
	p.Generation = 2
	if err := e.c.Update(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	b := &v1alpha1.ComplianceBinding{}
	if err := e.c.Get(context.Background(), client.ObjectKey{Name: "rep"}, b); err != nil {
		t.Fatal(err)
	}
	b.Spec.Assessment.MaxEvidenceAge = "10m"
	if err := e.c.Update(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	// The changed selection resolves to another check revision.
	if again, _, _, err := e.ar.planInTree(context.Background(), b, ""); err != nil || again.Checks[0].CheckRevision == frozen.Checks[0].CheckRevision ||
		again.Inputs.MaxEvidenceAge != "10m0s" {
		t.Fatalf("the changed selection: %+v %v", again, err)
	}

	r, dir := e.published(name)
	if dir == "" {
		t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
	}
	rec := inTreeRecordOf(t, dir)
	switch {
	case string(rec.Checks[0].Parameters) != `{"maxEvidenceAge":"1h"}` || rec.Checks[0].CheckRevision != frozen.Checks[0].CheckRevision:
		t.Fatalf("checks %+v", rec.Checks)
	case rec.Inputs.MaxEvidenceAge != "2h0m0s":
		t.Fatalf("inputs %+v", rec.Inputs)
	case r.Status.Summary.Evidence.Attributable != 2:
		// Evidence 30m old is fresh under the frozen 2h, stale under 10m.
		t.Fatalf("summary %+v", r.Status.Summary)
	}
	replayed(t, dir, reg)
}

// A binding whose scope has no workload has nothing to collect: nothing is
// read, and the run packages an Assessment whose evidence is NoTargets,
// never a pass, through the uncaptured rules.
func TestInTreeEmptyScope(t *testing.T) {
	for name, sel := range map[string]map[string]v1alpha1.LabelValue{"no namespace": {"team": "nobody"}, "no workload": {"team": "no"}} {
		t.Run(name, func(t *testing.T) {
			reg := intreetest.ContainerRegistry(t)
			e := newInTreeEnv(t, reg, inTreeOptions{selector: sel})
			if name == "no workload" {
				for _, o := range inTreeWorkload("other", "uid-dep-other", inTreeDigestB, "") {
					if err := e.c.Delete(context.Background(), o); err != nil {
						t.Fatal(err)
					}
				}
			}
			rec := recordCalls(e.assessEnv)
			run := e.started()
			r, dir := e.published(run)
			if dir == "" {
				t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
			}
			d, _ := publication.LoadDescriptor(dir)
			got := inTreeRecordOf(t, dir)
			switch {
			case d.PackageKind != publication.KindAssessment || d.Evidence.Completeness != publication.NoTargets || d.Evidence.Expected != 0:
				t.Fatalf("package %s %+v", d.PackageKind, d.Evidence)
			case got.Uncaptured == nil || got.Uncaptured.Reason != external.ReasonNoSubjects || len(got.Inventory.Subjects) != 0:
				t.Fatalf("record %+v", got.Uncaptured)
			case slices.ContainsFunc(rec.lists, func(l string) bool { return strings.HasPrefix(l, postureGVK.Kind) }):
				t.Fatal("an empty scope read the provider's source")
			}
		})
	}
}

// The workload-shaped test-only provider freezes no container inventory
// and reads no Node; its inventory names no image, so every check is
// unresolved, never passing, and its package validates and replays.
func TestInTreeWorkloadShapeRun(t *testing.T) {
	reg := intreetest.InTreeRegistry(t)
	e := newInTreeEnv(t, reg, inTreeOptions{})
	nodes := &nodeReader{Reader: e.c}
	e.ar.Reader = nodes
	name := e.started()
	if p := e.plan(name); p.Containers != nil || p.Provider.InventoryShape != external.InventoryShapeWorkloads {
		t.Fatalf("plan %+v", p.Provider)
	}
	r, dir := e.published(name)
	if dir == "" {
		t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
	}
	if s := r.Status.Summary; s.Evidence.Unresolved != 2 || s.Outcomes.Pass != 0 {
		t.Fatalf("summary %+v", s)
	}
	if slices.ContainsFunc(nodes.calls, func(c string) bool { return strings.Contains(c, "Node") }) {
		t.Fatalf("a workload-shaped run read Nodes: %v", nodes.calls)
	}
	replayed(t, dir, reg)
}

// A run frozen to an in-tree provider that the controller no longer
// installs as frozen ends explicitly, reading and evaluating nothing.
func TestInTreeRunEndsWhenItsProviderIsNoLongerInstalled(t *testing.T) {
	for name, reg := range map[string]func(t *testing.T) *provider.Registry{
		"no in-tree providers": func(*testing.T) *provider.Registry { return nil },
		"production":           func(*testing.T) *provider.Registry { return inTreeProviders() },
		"another evaluator": func(t *testing.T) *provider.Registry {
			return intreetest.RegistryWith(t, func(d *provider.Descriptor) {
				d.Inventory, d.EvaluatorVersion = provider.InventoryContainers, 2
			}, intreetest.Containers{})
		},
		"another shape": func(t *testing.T) *provider.Registry { return intreetest.InTreeRegistry(t) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newInTreeEnv(t, intreetest.ContainerRegistry(t), inTreeOptions{})
			run := e.started()
			e.ar.InTree = reg(t)
			rec := recordCalls(e.assessEnv)
			e.step(run)
			r := e.run(run)
			sc := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionScoped)
			if r.Status.Phase != v1alpha1.RunFailed || sc == nil || sc.Reason != ReasonProviderUnavailable || e.pub.Commits() != 0 ||
				slices.ContainsFunc(rec.lists, func(l string) bool { return strings.HasPrefix(l, postureGVK.Kind) }) {
				t.Fatalf("%s %+v, %d commits", r.Status.Phase, sc, e.pub.Commits())
			}
		})
	}
}

// Readers before writers (design Decision 5): production installs no
// in-tree reporting implementation (inTreeProviders), so a binding whose
// content names an in-tree reporting-only contract takes the built-in
// path, stages no in-tree plan and publishes no provider record. With a
// registry that installs one, the same binding takes the in-tree path, so
// the registry alone gates the writer.
func TestProductionRunsWriteNoInTreeRecord(t *testing.T) {
	if got := inTreeProviders().ReportingContracts(); len(got) != 0 {
		t.Fatalf("production installs in-tree reporting implementations %v", got)
	}
	e := newInTreeEnv(t, inTreeProviders(), inTreeOptions{})
	name := e.started()
	r := e.run(name)
	if _, err := os.Stat(filepath.Join(e.rr.staging(r), inTreeStaged)); !os.IsNotExist(err) {
		t.Fatal("the production registry staged an in-tree plan")
	}
	b := e.binding()
	if p, _, serr, err := e.ar.planInTree(context.Background(), &b, ""); p != nil || serr != nil || err != nil {
		t.Fatalf("production planned %+v %v %v", p, serr, err)
	}
	for range 3 {
		if r = e.run(name); r.Status.Phase == v1alpha1.RunCollecting {
			e.now = e.now.Add(6 * time.Minute)
			e.step(name)
		}
	}
	if r.Status.Phase == v1alpha1.RunCompleted {
		rc, _, err := e.pub.Open(context.Background(), e.ref(r))
		if err != nil {
			t.Fatal(err)
		}
		defer rc.Close()
		archive, _ := io.ReadAll(rc)
		if _, err := os.Stat(filepath.Join(unpackFake(t, archive), collector.RegisteredRecordFile)); !os.IsNotExist(err) {
			t.Fatal("a production run published a provider record")
		}
	}

	e = newInTreeEnv(t, intreetest.ContainerRegistry(t), inTreeOptions{})
	name = e.started()
	if _, err := os.Stat(filepath.Join(e.rr.staging(e.run(name)), inTreeStaged)); err != nil {
		t.Fatal("a registry with an in-tree implementation did not take the in-tree path:", err)
	}
}

func (e *inTreeEnv) binding() v1alpha1.ComplianceBinding {
	e.t.Helper()
	b := v1alpha1.ComplianceBinding{}
	if err := e.c.Get(context.Background(), client.ObjectKey{Name: "rep"}, &b); err != nil {
		e.t.Fatal(err)
	}
	return b
}
