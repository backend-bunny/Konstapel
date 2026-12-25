package controller

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	bundlecontent "github.com/backend-bunny/Konstapel/internal/bundle/content"
	"github.com/backend-bunny/Konstapel/internal/bundle/vendored"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// content serves the vendored tree as the controller does
// (bundlecontent.Vendored): every vendored policy and the named baseline
// that the shared vendored reader verifies.
var content = bundlecontent.Vendored("../../content", "konstapel-vendored")

// vendoredBaseline is the named baseline of the vendored content, which
// every profile of the vendored content selects.
const vendoredBaseline = vendored.BaselineName

func digest(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../content/SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	c, err := content.Content(context.Background(), v1alpha1.BundleReference{Name: content.Name, Digest: "sha256:" + sha256Bytes(b)})
	if err != nil {
		t.Fatal(err)
	}
	return c.Bundle.Digest
}

func sha256Bytes(b []byte) string { return sha256Hex(string(b)) }

type env struct {
	t *testing.T
	c client.Client
	// raw is the same store as c without CRD validation of writes, for
	// fixtures that seed state the controller never writes.
	raw    client.Client
	ready  map[string]bool
	engine bool
	r      *BindingReconciler
}

func newEnv(t *testing.T, objs ...client.Object) *env {
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(targeting.ValidatingPolicyGVK, meta.RESTScopeRoot)
	for _, k := range []string{"ComplianceBinding", "ComplianceProfile", "AssessmentProvider"} {
		mapper.Add(v1alpha1.GroupVersion.WithKind(k), meta.RESTScopeRoot)
	}
	mapper.Add(schema.GroupVersionKind{Version: "v1", Kind: "Namespace"}, meta.RESTScopeRoot)
	raw := fake.NewClientBuilder().WithScheme(Scheme()).WithRESTMapper(mapper).
		WithObjects(objs...).
		WithStatusSubresource(&v1alpha1.ComplianceBinding{}, &v1alpha1.ComplianceProfile{}).
		WithIndex(&v1alpha1.ComplianceBinding{}, ProfileRefIndex, func(o client.Object) []string {
			return []string{o.(*v1alpha1.ComplianceBinding).Spec.ProfileRef.Name}
		}).Build()
	c := validated(t, raw)
	e := &env{t: t, c: c, raw: raw, ready: map[string]bool{}, engine: true}
	e.r = &BindingReconciler{Client: c, Content: content, Cluster: "kube-system:test",
		Engine: func(context.Context) (bool, error) { return e.engine, nil },
		Ready:  func(o *unstructured.Unstructured) bool { return e.ready[o.GetName()] }}
	return e
}

func nsObj(name string, kv ...string) *corev1.Namespace {
	l := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		l[kv[i]] = kv[i+1]
	}
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID("uid-" + name), Labels: l}}
}

func profileObj(t *testing.T, name string, policies ...string) *v1alpha1.ComplianceProfile {
	p := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID("uid-" + name), Generation: 1},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: v1alpha1.BundleReference{Name: content.Name, Digest: digest(t)}, Baseline: vendoredBaseline}}
	for _, pol := range policies {
		p.Spec.Policies = append(p.Spec.Policies, v1alpha1.ProfilePolicy{Name: pol})
	}
	return p
}

func bindingObj(name, profile string, mode v1alpha1.EnforcementMode, sel map[string]v1alpha1.LabelValue) *v1alpha1.ComplianceBinding {
	return &v1alpha1.ComplianceBinding{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID("uid-" + name), Generation: 1},
		Spec: v1alpha1.ComplianceBindingSpec{ProfileRef: v1alpha1.ProfileReference{Name: profile}, Mode: mode,
			NamespaceSelector: &v1alpha1.NamespaceSelector{MatchLabels: sel}}}
}

func (e *env) reconcile(name string) ctrl.Result {
	e.t.Helper()
	res, err := e.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: name}})
	if err != nil {
		e.t.Fatal(err)
	}
	return res
}

func (e *env) binding(name string) *v1alpha1.ComplianceBinding {
	e.t.Helper()
	b := &v1alpha1.ComplianceBinding{}
	if err := e.c.Get(context.Background(), client.ObjectKey{Name: name}, b); err != nil {
		e.t.Fatal(err)
	}
	return b
}

func (e *env) policies() []unstructured.Unstructured {
	e.t.Helper()
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(targeting.ValidatingPolicyGVK.GroupVersion().WithKind("ValidatingPolicyList"))
	if err := e.c.List(context.Background(), list); err != nil {
		e.t.Fatal(err)
	}
	slices.SortFunc(list.Items, func(a, b unstructured.Unstructured) int { return strings.Compare(a.GetName(), b.GetName()) })
	return list.Items
}

func (e *env) markAllReady() {
	for _, p := range e.policies() {
		e.ready[p.GetName()] = true
	}
}

func cond(b *v1alpha1.ComplianceBinding, typ string) metav1.Condition {
	c := meta.FindStatusCondition(b.Status.Conditions, typ)
	if c == nil {
		return metav1.Condition{}
	}
	return *c
}

// requireNotCurrent asserts a binding cannot be read as current, ready enforcement.
func requireNotCurrent(t *testing.T, b *v1alpha1.ComplianceBinding, reason string) {
	t.Helper()
	if c := cond(b, v1alpha1.ConditionEngineReady); c.Status != metav1.ConditionFalse || c.Reason != reason {
		t.Fatalf("EngineReady = %s/%s (%s), want False/%s", c.Status, c.Reason, c.Message, reason)
	}
}

func requireObserved(t *testing.T, b *v1alpha1.ComplianceBinding) {
	t.Helper()
	if b.Status.ObservedGeneration != b.Generation {
		t.Fatalf("observedGeneration %d, generation %d", b.Status.ObservedGeneration, b.Generation)
	}
	for _, c := range b.Status.Conditions {
		if c.ObservedGeneration != b.Generation {
			t.Fatalf("condition %s observedGeneration %d, generation %d", c.Type, c.ObservedGeneration, b.Generation)
		}
	}
}

const pol = assessment.PolicyName

func TestBindingBecomesReadyOnlyWhenEngineAccepts(t *testing.T) {
	e := newEnv(t, nsObj("prod", "environment", "production"), nsObj("dev"),
		profileObj(t, "baseline", pol), bindingObj("deny-prod", "baseline", v1alpha1.ModeDeny, map[string]v1alpha1.LabelValue{"environment": "production"}))

	if res := e.reconcile("deny-prod"); res.RequeueAfter != TransitionRequeue {
		t.Fatalf("not-ready policy must requeue, got %+v", res)
	}
	b := e.binding("deny-prod")
	requireObserved(t, b)
	if c := cond(b, v1alpha1.ConditionResolved); c.Status != metav1.ConditionTrue {
		t.Fatalf("Resolved %+v", c)
	}
	requireNotCurrent(t, b, v1alpha1.ReasonReplacementPending)

	e.markAllReady()
	if res := e.reconcile("deny-prod"); res.RequeueAfter != 0 {
		t.Fatalf("ready binding requeued: %+v", res)
	}
	b = e.binding("deny-prod")
	requireObserved(t, b)
	ready := cond(b, v1alpha1.ConditionEngineReady)
	if ready.Status != metav1.ConditionTrue || !strings.Contains(ready.Message, "not a compliance result") {
		t.Fatalf("EngineReady %+v", ready)
	}
	if *b.Status.TargetCount != 1 || b.Status.Profile == nil || b.Status.Profile.Generation != 1 || b.Status.Profile.BundleDigest != digest(t) || !strings.HasPrefix(b.Status.ConfigurationRevision, "sha256:") {
		t.Fatalf("status %+v", b.Status)
	}
	if p := e.policies(); len(p) != 1 || p[0].GetAnnotations()[targeting.AnnotationRevision] != b.Status.ConfigurationRevision {
		t.Fatalf("policies %v", p)
	}
}

func TestReconcileIsIdempotent(t *testing.T) {
	e := newEnv(t, nsObj("prod", "environment", "production"),
		profileObj(t, "baseline", pol), bindingObj("deny-prod", "baseline", v1alpha1.ModeDeny, map[string]v1alpha1.LabelValue{"environment": "production"}))
	e.reconcile("deny-prod")
	e.markAllReady()
	e.reconcile("deny-prod")
	bindingRV := e.binding("deny-prod").ResourceVersion
	policyRV := e.policies()[0].GetResourceVersion()
	for range 3 {
		e.reconcile("deny-prod")
	}
	if e.binding("deny-prod").ResourceVersion != bindingRV {
		t.Error("an unchanged reconcile rewrote binding status")
	}
	if e.policies()[0].GetResourceVersion() != policyRV {
		t.Error("an unchanged reconcile rewrote the engine policy")
	}
}

func TestNamespaceChangesUpdateStatusWithoutPolicyWrites(t *testing.T) {
	e := newEnv(t, nsObj("prod", "environment", "production"), nsObj("dev"),
		profileObj(t, "baseline", pol), bindingObj("deny-prod", "baseline", v1alpha1.ModeDeny, map[string]v1alpha1.LabelValue{"environment": "production"}))
	e.reconcile("deny-prod")
	e.markAllReady()
	e.reconcile("deny-prod")
	policyRV := e.policies()[0].GetResourceVersion()

	dev := &corev1.Namespace{}
	_ = e.c.Get(context.Background(), client.ObjectKey{Name: "dev"}, dev)
	dev.Labels = map[string]string{"environment": "production"}
	if err := e.c.Update(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	e.reconcile("deny-prod")
	b := e.binding("deny-prod")
	if *b.Status.TargetCount != 2 || cond(b, v1alpha1.ConditionEngineReady).Status != metav1.ConditionTrue {
		t.Fatalf("status after relabel %+v", b.Status)
	}
	if e.policies()[0].GetResourceVersion() != policyRV {
		t.Fatal("a namespace relabel rewrote the engine policy")
	}
}

func TestZeroTargetsIsReadyButExplicitlyZero(t *testing.T) {
	e := newEnv(t, nsObj("dev"), profileObj(t, "baseline", pol),
		bindingObj("deny-prod", "baseline", v1alpha1.ModeDeny, map[string]v1alpha1.LabelValue{"environment": "production"}))
	e.reconcile("deny-prod")
	e.markAllReady()
	e.reconcile("deny-prod")
	b := e.binding("deny-prod")
	if b.Status.TargetCount == nil || *b.Status.TargetCount != 0 {
		t.Fatalf("targetCount must be an explicit 0: %v", b.Status.TargetCount)
	}
	if m := cond(b, v1alpha1.ConditionEngineReady).Message; !strings.Contains(m, "0 namespaces") || !strings.Contains(m, "not a compliance result") {
		t.Fatalf("message %q", m)
	}
}

func TestMissingProfileKeepsAppliedPoliciesAndIsNotCurrent(t *testing.T) {
	p := profileObj(t, "baseline", pol)
	e := newEnv(t, nsObj("prod", "environment", "production"), p,
		bindingObj("deny-prod", "baseline", v1alpha1.ModeDeny, map[string]v1alpha1.LabelValue{"environment": "production"}))
	e.reconcile("deny-prod")
	e.markAllReady()
	e.reconcile("deny-prod")
	applied := e.policies()[0].GetName()

	if err := e.c.Delete(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	e.reconcile("deny-prod")
	b := e.binding("deny-prod")
	requireObserved(t, b)
	if c := cond(b, v1alpha1.ConditionResolved); c.Status != metav1.ConditionFalse || c.Reason != v1alpha1.ReasonProfileNotFound {
		t.Fatalf("Resolved %+v", c)
	}
	requireNotCurrent(t, b, v1alpha1.ReasonStaleRevision)
	if !strings.Contains(cond(b, v1alpha1.ConditionEngineReady).Message, applied) {
		t.Fatal("status must name the retained last-applied policy")
	}
	if p := e.policies(); len(p) != 1 || p[0].GetName() != applied {
		t.Fatalf("working enforcement withdrawn: %v", p)
	}
}

func TestMissingProfileWithNothingAppliedCreatesNothing(t *testing.T) {
	e := newEnv(t, nsObj("prod"), bindingObj("orphan", "absent", v1alpha1.ModeDeny, nil))
	e.reconcile("orphan")
	b := e.binding("orphan")
	requireNotCurrent(t, b, v1alpha1.ReasonStaleRevision)
	if len(e.policies()) != 0 {
		t.Fatal("policies created without a profile")
	}
}

func TestUnavailableContentKeepsAppliedPolicies(t *testing.T) {
	p := profileObj(t, "baseline", pol)
	e := newEnv(t, nsObj("prod"), p, bindingObj("all", "baseline", v1alpha1.ModeAudit, nil))
	e.reconcile("all")
	e.markAllReady()
	e.reconcile("all")
	_ = e.c.Get(context.Background(), client.ObjectKeyFromObject(p), p)
	p.Spec.Bundle.Digest = "sha256:" + strings.Repeat("0", 64)
	p.Generation = 2
	if err := e.c.Update(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	e.reconcile("all")
	b := e.binding("all")
	if c := cond(b, v1alpha1.ConditionResolved); c.Reason != v1alpha1.ReasonContentUnavailable {
		t.Fatalf("Resolved %+v", c)
	}
	requireNotCurrent(t, b, v1alpha1.ReasonStaleRevision)
	if len(e.policies()) != 1 {
		t.Fatal("unavailable content withdrew applied enforcement")
	}
}

func TestFailedReplacementIsNotCurrent(t *testing.T) {
	p := profileObj(t, "baseline", pol)
	e := newEnv(t, nsObj("prod"), p, bindingObj("all", "baseline", v1alpha1.ModeAudit, nil))
	e.reconcile("all")
	e.markAllReady()
	e.reconcile("all")
	old := e.policies()[0].GetName()

	_ = e.c.Get(context.Background(), client.ObjectKeyFromObject(p), p)
	p.Spec.Policies[0].Exceptions = v1alpha1.ExceptionSettings{Eligibility: v1alpha1.ExceptionsSelfService, MaxLifetime: &metav1.Duration{Duration: time.Hour}}
	p.Generation = 2
	if err := e.c.Update(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	for range 3 { // the engine never accepts the replacement
		if res := e.reconcile("all"); res.RequeueAfter == 0 {
			t.Fatal("pending replacement must requeue")
		}
	}
	b := e.binding("all")
	requireNotCurrent(t, b, v1alpha1.ReasonReplacementPending)
	if b.Status.Profile.Generation != 2 {
		t.Fatal("status must report the profile generation being applied")
	}
	names := []string{}
	for _, p := range e.policies() {
		names = append(names, p.GetName())
	}
	if len(names) != 2 || !slices.Contains(names, old) {
		t.Fatalf("old revision must stay until the replacement is ready: %v", names)
	}
}

func TestEngineUnavailableIsReportedAndNothingIsWritten(t *testing.T) {
	e := newEnv(t, nsObj("prod"), profileObj(t, "baseline", pol), bindingObj("all", "baseline", v1alpha1.ModeAudit, nil))
	e.engine = false
	if res := e.reconcile("all"); res.RequeueAfter == 0 {
		t.Fatal("an unavailable engine must be retried")
	}
	requireNotCurrent(t, e.binding("all"), ReasonEngineUnavailable)
	if len(e.policies()) != 0 {
		t.Fatal("policies written while the engine is unavailable")
	}
	e.engine = true
	e.reconcile("all")
	if len(e.policies()) != 1 {
		t.Fatal("delivery did not resume when the engine returned")
	}
}

func TestOwnershipConflictIsReported(t *testing.T) {
	p := profileObj(t, "baseline", pol)
	b := bindingObj("all", "baseline", v1alpha1.ModeAudit, nil)
	e := newEnv(t, nsObj("prod"), p, b)
	e.reconcile("all")
	name := e.policies()[0].GetName()
	// Replace the owned policy with an unmanaged one of the same name.
	for _, o := range e.policies() {
		_ = e.c.Delete(context.Background(), &o)
	}
	squatter := &unstructured.Unstructured{}
	squatter.SetGroupVersionKind(targeting.ValidatingPolicyGVK)
	squatter.SetName(name)
	if err := e.c.Create(context.Background(), squatter); err != nil {
		t.Fatal(err)
	}
	// Unmanaged policies are not watched, so the conflict must be re-checked.
	if res := e.reconcile("all"); res.RequeueAfter != ConflictRequeue {
		t.Fatalf("conflict not re-checked: %+v", res)
	}
	requireNotCurrent(t, e.binding("all"), v1alpha1.ReasonOwnershipConflict)
	// Once the unmanaged resource is gone, the next check delivers again.
	if err := e.c.Delete(context.Background(), squatter); err != nil {
		t.Fatal(err)
	}
	e.reconcile("all")
	if len(e.policies()) != 1 || e.policies()[0].GetLabels()[targeting.LabelManagedBy] != targeting.ManagedByValue {
		t.Fatal("delivery did not resume after the conflict was removed")
	}
}

func TestStatusIsBounded(t *testing.T) {
	var policies []string
	for i := range 40 {
		policies = append(policies, strings.Repeat("x", 200)+string(rune('a'+i%26))+strings.Repeat("y", i))
	}
	e := newEnv(t, nsObj("prod"), profileObj(t, "big", policies...), bindingObj("all", "big", v1alpha1.ModeAudit, nil))
	e.reconcile("all")
	for _, c := range e.binding("all").Status.Conditions {
		if len(c.Message) > maxMessage {
			t.Fatalf("condition %s message is %d bytes", c.Type, len(c.Message))
		}
	}
}

func TestProfileReconciler(t *testing.T) {
	good := profileObj(t, "good", pol)
	unknown := profileObj(t, "unknown", "does-not-exist")
	missing := profileObj(t, "missing", pol)
	missing.Spec.Bundle.Digest = "sha256:" + strings.Repeat("1", 64)
	e := newEnv(t, good, unknown, missing)
	pr := &ProfileReconciler{Client: e.c, Content: content}
	for name, want := range map[string]string{"good": v1alpha1.ReasonResolutionSucceeded, "unknown": v1alpha1.ReasonUnknownPolicy, "missing": v1alpha1.ReasonContentUnavailable} {
		if _, err := pr.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: name}}); err != nil {
			t.Fatal(err)
		}
		p := &v1alpha1.ComplianceProfile{}
		_ = e.c.Get(context.Background(), client.ObjectKey{Name: name}, p)
		c := meta.FindStatusCondition(p.Status.Conditions, v1alpha1.ConditionResolved)
		if c == nil || c.Reason != want || c.ObservedGeneration != p.Generation || p.Status.ObservedGeneration != p.Generation {
			t.Errorf("%s: %+v", name, p.Status)
		}
	}
}

func TestNamespaceEventsEnqueueOnlyMatchingBindings(t *testing.T) {
	e := newEnv(t, profileObj(t, "baseline", pol),
		bindingObj("prod-only", "baseline", v1alpha1.ModeDeny, map[string]v1alpha1.LabelValue{"environment": "production"}),
		bindingObj("dev-only", "baseline", v1alpha1.ModeDeny, map[string]v1alpha1.LabelValue{"environment": "development"}),
		bindingObj("all", "baseline", v1alpha1.ModeAudit, nil))
	h := namespaceHandler(e.c)
	queued := func(f func(workqueue.TypedRateLimitingInterface[reconcile.Request])) []string {
		q := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[reconcile.Request]())
		defer q.ShutDown()
		f(q)
		var out []string
		for q.Len() > 0 {
			r, _ := q.Get()
			out = append(out, r.Name)
			q.Done(r)
		}
		slices.Sort(out)
		return out
	}
	ctx := context.Background()
	got := queued(func(q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
		h.Create(ctx, event.CreateEvent{Object: nsObj("x", "environment", "production")}, q)
	})
	if !slices.Equal(got, []string{"all", "prod-only"}) {
		t.Errorf("create: %v", got)
	}
	got = queued(func(q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
		h.Update(ctx, event.UpdateEvent{ObjectOld: nsObj("x", "environment", "production"), ObjectNew: nsObj("x", "environment", "development")}, q)
	})
	if !slices.Equal(got, []string{"all", "dev-only", "prod-only"}) {
		t.Errorf("relabel must reach bindings matching old or new labels: %v", got)
	}
	unchanged := nsObj("x", "environment", "production")
	annotated := unchanged.DeepCopy()
	annotated.Annotations = map[string]string{"a": "b"}
	got = queued(func(q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
		h.Update(ctx, event.UpdateEvent{ObjectOld: unchanged, ObjectNew: annotated}, q)
	})
	if len(got) != 0 {
		t.Errorf("non-label updates must not enqueue: %v", got)
	}
}

func TestBindingsForProfileUsesIndex(t *testing.T) {
	e := newEnv(t, profileObj(t, "a", pol), profileObj(t, "b", pol),
		bindingObj("x", "a", v1alpha1.ModeAudit, nil), bindingObj("y", "b", v1alpha1.ModeAudit, nil), bindingObj("z", "a", v1alpha1.ModeDeny, nil))
	reqs := bindingsForProfile(e.c)(context.Background(), profileObj(t, "a", pol))
	var names []string
	for _, r := range reqs {
		names = append(names, r.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"x", "z"}) {
		t.Fatalf("profile a maps to %v", names)
	}
}

// A reporting-only edit (spec.assessment) advances the binding generation but
// not its enforcement epoch. It must not write to engine policies at all.
func TestReportingOnlyEditWritesNoEnginePolicy(t *testing.T) {
	b := bindingObj("deny-prod", "baseline", v1alpha1.ModeDeny, map[string]v1alpha1.LabelValue{"environment": "production"})
	b.Spec.EnforcementEpoch = 1
	e := newEnv(t, nsObj("prod", "environment", "production"), profileObj(t, "baseline", pol), b)
	e.reconcile("deny-prod")
	e.markAllReady()
	e.reconcile("deny-prod")
	before := e.policies()[0]

	live := e.binding("deny-prod")
	live.Spec.Assessment = &v1alpha1.BindingAssessment{Interval: "12h"}
	live.Generation = 2 // the fake client does not advance generation
	if err := e.c.Update(context.Background(), live); err != nil {
		t.Fatal(err)
	}
	e.reconcile("deny-prod")
	after := e.policies()
	if len(after) != 1 || after[0].GetName() != before.GetName() || after[0].GetResourceVersion() != before.GetResourceVersion() {
		t.Fatalf("reporting-only edit wrote engine policies: %s@%s -> %v", before.GetName(), before.GetResourceVersion(), after)
	}
	if got := e.binding("deny-prod"); got.Status.ObservedGeneration != 2 || cond(got, v1alpha1.ConditionEngineReady).Status != metav1.ConditionTrue {
		t.Fatalf("status after reporting-only edit: %+v", got.Status)
	}
}

// statusJSON encodes a value for byte-identical comparison.
func statusJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func assessmentStatus() *v1alpha1.BindingAssessmentStatus {
	at := metav1.NewTime(time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC))
	return &v1alpha1.BindingAssessmentStatus{
		Schedule: &v1alpha1.AssessmentSchedule{Anchor: at, Interval: "24h", LastScheduled: &at, MissedTotal: 2,
			Gaps: []v1alpha1.MissedInterval{{From: at, To: at, Missed: 2}}},
		Current: &v1alpha1.CurrentEvidence{Evidence: v1alpha1.EvidenceSummary{Completeness: "Incomplete", Expected: 1, Missing: 1},
			EvaluatedAt: at, Limitations: []string{"no attributable report yet"}},
		LatestRun: &v1alpha1.RunReference{Name: "run", UID: "run-uid"},
	}
}

// The assessment controller owns status.assessment; this reconciler carries it
// forward byte-identical, including when its own fields change.
func TestReconcileCarriesAssessmentStatusForward(t *testing.T) {
	b := bindingObj("deny-prod", "baseline", v1alpha1.ModeDeny, map[string]v1alpha1.LabelValue{"environment": "production"})
	e := newEnv(t, nsObj("prod", "environment", "production"), profileObj(t, "baseline", pol), b)
	got := e.binding("deny-prod")
	got.Status.Assessment = assessmentStatus()
	if err := e.c.Status().Update(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	want := statusJSON(got.Status.Assessment)

	e.reconcile("deny-prod") // policies not ready yet
	if b := e.binding("deny-prod"); statusJSON(b.Status.Assessment) != want || cond(b, v1alpha1.ConditionEngineReady).Status != metav1.ConditionFalse {
		t.Fatalf("assessment status changed on first reconcile: %s", statusJSON(b.Status.Assessment))
	}
	e.markAllReady()
	e.reconcile("deny-prod") // EngineReady False -> True: this reconciler writes
	b = e.binding("deny-prod")
	if cond(b, v1alpha1.ConditionEngineReady).Status != metav1.ConditionTrue {
		t.Fatal("own status did not change; the carry-forward was not exercised")
	}
	if statusJSON(b.Status.Assessment) != want {
		t.Fatalf("assessment status not carried forward:\nwant %s\ngot  %s", want, statusJSON(b.Status.Assessment))
	}
}

// staleReader returns a binding as it was before a concurrent status write.
type staleReader struct {
	client.Client
	stale *v1alpha1.ComplianceBinding
}

func (s staleReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if b, ok := obj.(*v1alpha1.ComplianceBinding); ok && key.Name == s.stale.Name {
		s.stale.DeepCopyInto(b)
		return nil
	}
	return s.Client.Get(ctx, key, obj, opts...)
}

// A reconcile from a stale read after the assessment controller wrote status
// gets a Conflict and returns it for a retry; it never clobbers the write.
func TestStaleStatusWriteConflictsInsteadOfClobbering(t *testing.T) {
	e := newEnv(t, nsObj("prod", "environment", "production"), profileObj(t, "baseline", pol),
		bindingObj("deny-prod", "baseline", v1alpha1.ModeDeny, map[string]v1alpha1.LabelValue{"environment": "production"}))
	stale := e.binding("deny-prod")
	fresh := stale.DeepCopy()
	fresh.Status.Assessment = assessmentStatus()
	if err := e.c.Status().Update(context.Background(), fresh); err != nil { // the concurrent assessment write
		t.Fatal(err)
	}
	e.r.Client = staleReader{Client: e.c, stale: stale}
	_, err := e.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "deny-prod"}})
	if !apierrors.IsConflict(err) {
		t.Fatalf("stale status write must return a conflict for retry, got %v", err)
	}
	if b := e.binding("deny-prod"); b.Status.Assessment == nil || statusJSON(b.Status.Assessment) != statusJSON(fresh.Status.Assessment) {
		t.Fatal("stale reconcile clobbered status.assessment")
	}
}

// staleReads serves the binding and its profile from a frozen snapshot, as
// a former leader's cache would after a pause; every other read and every
// write reaches the API server.
type staleReads struct {
	client.Client
	snapshot client.Client
}

func (s staleReads) Get(ctx context.Context, key client.ObjectKey, o client.Object, opts ...client.GetOption) error {
	switch o.(type) {
	case *v1alpha1.ComplianceBinding, *v1alpha1.ComplianceProfile:
		return s.snapshot.Get(ctx, key, o, opts...)
	}
	return s.Client.Get(ctx, key, o, opts...)
}

// A former leader resumes with the binding and profile it read before
// another replica delivered a newer profile generation. It neither recreates
// the superseded policy nor withdraws the current one, and it does not
// overwrite the newer status; it resolves again
// (add-controller-high-availability 2.4).
func TestDelayedFormerLeaderResolvesAgain(t *testing.T) {
	p := profileObj(t, "baseline", pol)
	b := bindingObj("all", "baseline", v1alpha1.ModeAudit, nil)
	e := newEnv(t, nsObj("prod"), p, b)
	e.reconcile("all")
	e.markAllReady()
	e.reconcile("all")
	old := e.policies()[0].GetName()

	// The former leader's view: generation 1 of both.
	frozenB, frozenP := e.binding("all"), &v1alpha1.ComplianceProfile{}
	_ = e.c.Get(context.Background(), client.ObjectKeyFromObject(p), frozenP)
	snapshot := fake.NewClientBuilder().WithScheme(Scheme()).WithObjects(frozenB.DeepCopy(), frozenP.DeepCopy()).Build()

	// The new leader delivers profile generation 2 and retires the old revision.
	frozenP.Spec.Policies[0].Exceptions = v1alpha1.ExceptionSettings{Eligibility: v1alpha1.ExceptionsSelfService, MaxLifetime: &metav1.Duration{Duration: time.Hour}}
	frozenP.Generation = 2
	if err := e.c.Update(context.Background(), frozenP); err != nil {
		t.Fatal(err)
	}
	e.reconcile("all")
	e.markAllReady()
	e.reconcile("all")
	current := e.policies()
	if len(current) != 1 || current[0].GetName() == old {
		t.Fatalf("new leader: %v", current)
	}
	statusBefore := e.binding("all").Status

	former := &BindingReconciler{Client: staleReads{Client: e.c, snapshot: snapshot}, Reader: e.c, Content: content, Cluster: "kube-system:test",
		Engine: func(context.Context) (bool, error) { return true, nil },
		Ready:  func(*unstructured.Unstructured) bool { return true }}
	res, err := former.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "all"}})
	if err != nil || res.RequeueAfter == 0 {
		t.Fatalf("former leader: %v %+v", err, res)
	}
	after := e.policies()
	if len(after) != 1 || after[0].GetName() != current[0].GetName() {
		t.Fatalf("former leader changed policies: %v", after)
	}
	if got := e.binding("all").Status; !equality.Semantic.DeepEqual(got, statusBefore) {
		t.Fatalf("former leader overwrote status:\n%s\n%s", statusJSON(got), statusJSON(statusBefore))
	}
}

// A successor whose local content fails verification (a cold or corrupted
// cache after failover) does not resolve: it reports the content
// unavailable, keeps the policies the former leader applied, never claims a
// current revision from remembered status, and selects no other digest
// (add-controller-high-availability 4.3).
func TestSuccessorWithUnverifiableContentKeepsPolicies(t *testing.T) {
	p := profileObj(t, "baseline", pol)
	e := newEnv(t, nsObj("prod"), p, bindingObj("all", "baseline", v1alpha1.ModeAudit, nil))
	e.reconcile("all")
	e.markAllReady()
	e.reconcile("all")
	applied := e.policies()
	if len(applied) != 1 {
		t.Fatalf("former leader applied %d policies", len(applied))
	}
	before := e.binding("all")
	requireObserved(t, before)

	// The successor's copy of the pinned content has one tampered file.
	dir := t.TempDir()
	if err := os.CopyFS(filepath.Join(dir, "content"), os.DirFS("../../content")); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(dir, assessment.ShippedPolicies[pol])
	raw, err := os.ReadFile(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policy, append(raw, []byte("\n# tampered\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	successor := *e.r
	successor.Content = bundlecontent.Vendored(filepath.Join(dir, "content"), content.Name)
	// A new generation forces the successor to resolve rather than rely on
	// the status the former leader wrote.
	b := e.binding("all")
	b.Spec.Mode = v1alpha1.ModeDeny
	b.Generation++
	if err := e.c.Update(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	if _, err := successor.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "all"}}); err != nil {
		t.Fatal(err)
	}
	got := e.binding("all")
	if c := cond(got, v1alpha1.ConditionResolved); c.Status != metav1.ConditionFalse || c.Reason != v1alpha1.ReasonContentUnavailable {
		t.Fatalf("Resolved %+v", c)
	}
	if c := cond(got, v1alpha1.ConditionEngineReady); c.Status == metav1.ConditionTrue {
		t.Fatalf("successor claims current enforcement from remembered status: %+v", c)
	}
	after := e.policies()
	if len(after) != 1 || after[0].GetName() != applied[0].GetName() {
		t.Fatalf("unverifiable content changed applied policies: %v -> %v", applied[0].GetName(), after)
	}
	if got.Status.Profile == nil || got.Status.Profile.BundleDigest != before.Status.Profile.BundleDigest {
		t.Fatalf("successor selected another digest: %+v", got.Status.Profile)
	}
}

// raceAfterFirstCheck is the uncached reader of a reconcile whose binding
// changes immediately after delivery's first snapshot check: the first read
// of the binding returns what that check sees, then race runs (the deletion
// and the garbage collector) before delivery reads any engine policy.
type raceAfterFirstCheck struct {
	client.Reader
	race func()
	done *bool
}

func (r raceAfterFirstCheck) Get(ctx context.Context, key client.ObjectKey, o client.Object, opts ...client.GetOption) error {
	err := r.Reader.Get(ctx, key, o, opts...)
	if _, ok := o.(*v1alpha1.ComplianceBinding); ok && !*r.done {
		*r.done = true
		r.race()
	}
	return err
}

// deliveredAll delivers a ready Audit binding "all" and returns the frozen
// cache view of its binding and profile that a reconcile in flight holds.
func deliveredAll(t *testing.T) (*env, client.Client, []string) {
	t.Helper()
	e := newEnv(t, nsObj("prod"), profileObj(t, "baseline", pol), bindingObj("all", "baseline", v1alpha1.ModeAudit, nil))
	e.reconcile("all")
	e.markAllReady()
	e.reconcile("all")
	p := &v1alpha1.ComplianceProfile{}
	if err := e.c.Get(context.Background(), client.ObjectKey{Name: "baseline"}, p); err != nil {
		t.Fatal(err)
	}
	snapshot := fake.NewClientBuilder().WithScheme(Scheme()).WithObjects(e.binding("all").DeepCopy(), p).Build()
	var names []string
	for _, x := range e.policies() {
		names = append(names, x.GetName())
	}
	if len(names) == 0 {
		t.Fatal("nothing delivered")
	}
	return e, snapshot, names
}

// collect deletes every engine policy, as the garbage collector does for a
// binding that is deleted (or, in foreground deletion, terminating).
func (e *env) collect() {
	e.t.Helper()
	for _, p := range e.policies() {
		if err := e.c.Delete(context.Background(), &p); err != nil {
			e.t.Fatal(err)
		}
	}
}

// inFlight reconciles "all" from the frozen cache view while race runs
// after delivery's first snapshot check. The reconcile must resolve again
// and must not create any engine policy.
func (e *env) inFlight(snapshot client.Client, race func()) {
	e.t.Helper()
	done := false
	r := &BindingReconciler{Client: staleReads{Client: e.c, snapshot: snapshot}, Reader: raceAfterFirstCheck{Reader: e.c, race: race, done: &done},
		Content: content, Cluster: "kube-system:test",
		Engine: func(context.Context) (bool, error) { return true, nil },
		Ready:  func(*unstructured.Unstructured) bool { return true }}
	res, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "all"}})
	if err != nil || res.RequeueAfter == 0 || !done {
		e.t.Fatalf("in-flight reconcile: %v %+v (raced %v)", err, res, done)
	}
	if p := e.policies(); len(p) != 0 {
		var names []string
		for _, x := range p {
			names = append(names, x.GetName()+" (owner "+x.GetLabels()[targeting.LabelBindingUID]+")")
		}
		e.t.Fatalf("an in-flight reconcile created policies after the deletion: %v", names)
	}
}

// A binding that is terminating (a foreign finalizer holds it; foreground
// deletion lets the garbage collector remove its policies first) is not
// current: a reconcile that was in flight when the deletion started does not
// create its policies again.
func TestInFlightReconcileDoesNotRecreatePoliciesOfATerminatingBinding(t *testing.T) {
	e, snapshot, _ := deliveredAll(t)
	e.inFlight(snapshot, func() {
		b := e.binding("all")
		b.Finalizers = append(b.Finalizers, "example.com/foreign")
		if err := e.c.Update(context.Background(), b); err != nil {
			t.Fatal(err)
		}
		if err := e.c.Delete(context.Background(), b); err != nil {
			t.Fatal(err)
		}
		if e.binding("all").DeletionTimestamp.IsZero() {
			t.Fatal("binding is not terminating")
		}
		e.collect()
	})
}

// Engine policies are owned by the binding UID, not its name. A binding
// deleted and created again with the same name is another binding: a
// reconcile in flight for the old UID creates nothing, and the new binding
// gets its own policies that only its UID owns.
func TestInFlightReconcileDoesNotRecreatePoliciesForARecreatedBinding(t *testing.T) {
	e, snapshot, old := deliveredAll(t)
	recreated := bindingObj("all", "baseline", v1alpha1.ModeAudit, nil)
	recreated.UID = "uid-all-recreated"
	e.inFlight(snapshot, func() {
		if err := e.c.Delete(context.Background(), e.binding("all")); err != nil {
			t.Fatal(err)
		}
		e.collect()
		if err := e.c.Create(context.Background(), recreated.DeepCopy()); err != nil {
			t.Fatal(err)
		}
		if got := e.binding("all").UID; got != recreated.UID {
			t.Fatalf("recreated binding UID %q", got)
		}
	})

	e.reconcile("all")
	got := e.policies()
	if len(got) != len(old) {
		t.Fatalf("recreated binding: %v", got)
	}
	for _, p := range got {
		if slices.Contains(old, p.GetName()) || p.GetLabels()[targeting.LabelBindingUID] != string(recreated.UID) ||
			!targeting.OwnedBy(&p, recreated.UID) || targeting.OwnedBy(&p, "uid-all") {
			t.Fatalf("policy %s is not owned by the recreated binding UID only: labels %v owners %v", p.GetName(), p.GetLabels(), p.GetOwnerReferences())
		}
	}
}
