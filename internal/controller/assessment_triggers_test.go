package controller

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
)

// add-reporting-current-status 3.6: the triggers of Decision 6.

// reconcileMapped reconciles the bindings a mapper enqueued, as the
// controller does, and returns their names.
func (e *extEnv) reconcileMapped(names []string) {
	e.t.Helper()
	for _, n := range names {
		e.assess(n)
	}
}

func mappedNames(reqs []reconcile.Request) []string {
	var out []string
	for _, r := range reqs {
		out = append(out, r.Name)
	}
	slices.Sort(out)
	return out
}

func replaceRegistration(t *testing.T, e *extEnv) {
	t.Helper()
	ctx := context.Background()
	ap := &v1alpha1.AssessmentProvider{}
	if err := e.c.Get(ctx, clientKey(e.ap.Name), ap); err != nil {
		t.Fatal(err)
	}
	if err := e.c.Delete(ctx, ap); err != nil {
		t.Fatal(err)
	}
	ap.ResourceVersion, ap.UID = "", "uid-replacement"
	if err := e.c.Create(ctx, ap); err != nil {
		t.Fatal(err)
	}
}

// A registration replacement maps to exactly the binding whose content
// names its provider, and reconciling it alone reaches Changed with no
// further event, no provider call and no new run, request or scan.
func TestRegistrationReplacementReachesChangedFromItsTrigger(t *testing.T) {
	e, first := freshExtEnv(t)
	e.assess("rep")
	cur, _ := e.currentOf("rep")
	wantBasis(t, cur, v1alpha1.BasisUsable, first)
	calls, runs := e.providerCalls(), len(e.runs())

	replaceRegistration(t, e)
	ap := &v1alpha1.AssessmentProvider{}
	if err := e.c.Get(context.Background(), clientKey(e.ap.Name), ap); err != nil {
		t.Fatal(err)
	}
	got := mappedNames(bindingsForProvider(e.c, e.ar.Content)(context.Background(), ap))
	if !slices.Equal(got, []string{"rep"}) {
		t.Fatalf("registration maps to %v", got)
	}
	other := ap.DeepCopy()
	other.Spec.Provider.Name = "unrelated-provider"
	if got := mappedNames(bindingsForProvider(e.c, e.ar.Content)(context.Background(), other)); len(got) != 0 {
		t.Fatalf("an unrelated registration maps to %v", got)
	}
	e.reconcileMapped(got)
	cur, _ = e.currentOf("rep")
	wantBasis(t, cur, v1alpha1.BasisChanged, first)
	if e.providerCalls() != calls || len(e.runs()) != runs {
		t.Fatalf("the trigger reached the provider (%d calls) or created runs (%d)", e.providerCalls(), len(e.runs()))
	}
}

// A bundle revision change reaches the assessment controller through the
// fan-out, maps to the bindings of the profile, and the reconciliation
// reaches Changed without another event. The binding controller's
// channel receives the same event.
func TestBundleRevisionChangeReachesChangedFromTheFanOut(t *testing.T) {
	e, first := freshExtEnv(t)
	e.assess("rep")

	in := make(chan event.GenericEvent)
	binding, assessment := make(chan event.GenericEvent, 8), make(chan event.GenericEvent, 8)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = (&fanOutEvents{in: in, outs: []chan<- event.GenericEvent{binding, assessment}}).Start(ctx)
	}()

	// The profile now resolves to another revision of the bundle.
	next := newFrozenReportingFor(t, e.ar.Content.(*frozenReporting).contract, e.ar.Content.(*frozenReporting).kind, "posture", "extra")
	p := &v1alpha1.ComplianceProfile{}
	if err := e.c.Get(context.Background(), clientKey("rep"), p); err != nil {
		t.Fatal(err)
	}
	p.Spec.Bundle = next.ref
	if err := e.c.Update(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	e.ar.Content = next

	ev := event.GenericEvent{Object: &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "rep"}}}
	in <- ev
	var gotA event.GenericEvent
	for _, ch := range []chan event.GenericEvent{binding, assessment} {
		select {
		case g := <-ch:
			gotA = g
			if g.Object.GetName() != "rep" {
				t.Fatalf("event for %s", g.Object.GetName())
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a consumer did not receive the bundle event")
		}
	}
	names := mappedNames(bindingsForProfile(e.c)(context.Background(), gotA.Object))
	if !slices.Equal(names, []string{"rep"}) {
		t.Fatalf("event maps to %v", names)
	}
	e.reconcileMapped(names)
	cur, _ := e.currentOf("rep")
	wantBasis(t, cur, v1alpha1.BasisChanged, first)
	cancel()
	<-done
}

// The fan-out delivers every event to every consumer, in order.
func TestFanOutDeliversEveryEventToEveryConsumer(t *testing.T) {
	in := make(chan event.GenericEvent)
	outs := []chan event.GenericEvent{make(chan event.GenericEvent), make(chan event.GenericEvent)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = (&fanOutEvents{in: in, outs: []chan<- event.GenericEvent{outs[0], outs[1]}}).Start(ctx)
	}()
	const n = 50
	name := func(i int) string { return "p" + strconv.Itoa(i) }
	go func() {
		for i := range n {
			in <- event.GenericEvent{Object: &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: name(i)}}}
		}
	}()
	var wg sync.WaitGroup
	for c, out := range outs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range n {
				select {
				case ev := <-out:
					if ev.Object.GetName() != name(i) {
						t.Errorf("consumer %d event %d is %s", c, i, ev.Object.GetName())
					}
				case <-time.After(10 * time.Second):
					t.Errorf("consumer %d missed event %d", c, i)
					return
				}
			}
		}()
	}
	wg.Wait()
	if !(&fanOutEvents{}).NeedLeaderElection() {
		t.Fatal("the fan-out runs on the leader, like its source")
	}
}

// Production installs no provider that declares the Containers shape, so
// it adds no Pod watch; a registry that has one does. Pod updates pass
// only when the container inventory changes, and a Pod maps only to the
// reporting-only bindings that select its namespace.
func TestPodWatchOnlyForAContainersProvider(t *testing.T) {
	if needsPodWatch(installed.Registry()) {
		t.Fatal("production declares the Containers shape, so it would add a Pod watch")
	}
	if needsPodWatch(nil) {
		t.Fatal("a nil registry needs a Pod watch")
	}
	reg, err := provider.New(trivy.Contract, trivy.Descriptor())
	if err != nil {
		t.Fatal(err)
	}
	if !needsPodWatch(reg) {
		t.Fatal("a Containers provider does not add the Pod watch")
	}
}

func TestPodMappingAndPredicate(t *testing.T) {
	e, _ := freshExtEnv(t)
	e.assess("rep")
	pod := func(ns, image, imageID string) *corev1.Pod {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "p", UID: "uid-p"},
			Spec:   corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: image}}},
			Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{Name: "c", ImageID: imageID}}}}
	}
	m := bindingsForPod(e.c)
	if got := mappedNames(m(context.Background(), pod("team-a", "i", "d1"))); !slices.Equal(got, []string{"rep"}) {
		t.Fatalf("a Pod in scope maps to %v", got)
	}
	if got := mappedNames(m(context.Background(), pod("other", "i", "d1"))); len(got) != 0 {
		t.Fatalf("a Pod outside the scope maps to %v", got)
	}
	pr := podInventoryChanged()
	upd := func(o, n *corev1.Pod) bool { return pr.Update(event.UpdateEvent{ObjectOld: o, ObjectNew: n}) }
	if upd(pod("team-a", "i", "d1"), pod("team-a", "i", "d1")) {
		t.Fatal("an unchanged inventory passes")
	}
	if !upd(pod("team-a", "i", "d1"), pod("team-a", "i", "d2")) || !upd(pod("team-a", "i", "d1"), pod("team-a", "j", "d1")) {
		t.Fatal("an image change does not pass")
	}
}

// The recheck is bounded by five minutes and never zero, whatever the
// binding; a reporting-only binding is always requeued within it, from
// cached reads, without any provider call, run, request or scan.
func TestReportingRecheckIsBoundedAndReadOnly(t *testing.T) {
	for _, uid := range []string{"", "a", "uid-rep", strings.Repeat("z", 64)} {
		if d := recheckAfter(uid); d > ReportingRecheck || d < ReportingRecheck-reportingRecheckJitter || d <= 0 {
			t.Fatalf("recheck %v for %q", d, uid)
		}
	}
	e, first := freshExtEnv(t)
	calls, runs := e.providerCalls(), len(e.runs())
	res := e.assess("rep")
	if res.RequeueAfter <= 0 || res.RequeueAfter > ReportingRecheck {
		t.Fatalf("requeue %v", res.RequeueAfter)
	}
	_ = first
	if e.providerCalls() != calls || len(e.runs()) != runs {
		t.Fatalf("the recheck reached the provider (%d calls) or created runs (%d)", e.providerCalls(), len(e.runs()))
	}
}

// A dropped event is caught by the recheck: a namespace leaves the scope
// with no event delivered, and the next recheck, within five minutes,
// reaches Changed.
func TestDroppedEventIsCaughtByTheRecheck(t *testing.T) {
	e, first := freshExtEnv(t)
	res := e.assess("rep")
	moveOut(t, e.c)
	e.now = e.now.Add(res.RequeueAfter)
	if res.RequeueAfter > ReportingRecheck {
		t.Fatalf("recheck after %v", res.RequeueAfter)
	}
	e.assess("rep")
	cur, _ := e.currentOf("rep")
	wantBasis(t, cur, v1alpha1.BasisChanged, first)
}

// A passed expiry is not requeued again: the next reconciliation is the
// recheck, not an immediate one, and it calls no provider.
func TestExpiredBasisCausesNoBusyLoopOrProviderCall(t *testing.T) {
	e, first := freshExtEnv(t)
	calls, runs := e.providerCalls(), len(e.runs())
	e.now = e.run(first).Status.Summary.OldestEvaluation.Add(3 * time.Hour)
	for i := range 3 {
		res := e.assess("rep")
		cur, _ := e.currentOf("rep")
		wantBasis(t, cur, v1alpha1.BasisExpired, first)
		if res.RequeueAfter < ReportingRecheck-reportingRecheckJitter || res.RequeueAfter > ReportingRecheck {
			t.Fatalf("round %d: requeue %v for an expired basis", i, res.RequeueAfter)
		}
		e.now = e.now.Add(res.RequeueAfter)
	}
	if e.providerCalls() != calls || len(e.runs()) != runs {
		t.Fatalf("an expired basis reached the provider (%d calls) or created runs (%d)", e.providerCalls(), len(e.runs()))
	}
}

// 3.6: the bundle mapper enqueues the bindings of the profile only.
func TestBundleMapperDoesNotEnqueueUnrelatedBindings(t *testing.T) {
	e, _ := freshExtEnv(t)
	ctx := context.Background()
	for _, o := range []client.Object{
		&v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "unrelated", UID: "uid-unrelated", Generation: 1},
			Spec: v1alpha1.ComplianceProfileSpec{Bundle: e.ar.Content.(*frozenReporting).ref, Baseline: reportingBaseline,
				Policies: []v1alpha1.ProfilePolicy{{Name: "unrelated"}}}},
		bindingObj("unrelated", "unrelated", v1alpha1.ModeAudit, map[string]v1alpha1.LabelValue{"team": "yes"}),
	} {
		if err := e.c.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	got := mappedNames(bindingsForProfile(e.c)(ctx, &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "rep"}}))
	if !slices.Equal(got, []string{"rep"}) {
		t.Fatalf("the profile maps to %v, want only rep", got)
	}
}

// 3.6: the Pod mapper enqueues reporting-only bindings that select the
// Pod's namespace. A binding without a basis in the same namespace is not
// enqueued.
func TestPodMapperDoesNotEnqueueUnrelatedBindings(t *testing.T) {
	e, _ := freshExtEnv(t)
	e.assess("rep")
	ctx := context.Background()
	if err := e.c.Create(ctx, bindingObj("plain", "plain", v1alpha1.ModeAudit, map[string]v1alpha1.LabelValue{"team": "yes"})); err != nil {
		t.Fatal(err)
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "p", UID: "uid-p"}}
	if got := mappedNames(bindingsForPod(e.c)(ctx, pod)); !slices.Equal(got, []string{"rep"}) {
		t.Fatalf("the Pod maps to %v, want only rep", got)
	}
}
