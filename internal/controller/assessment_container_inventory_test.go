package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
)

// Host container inventory (add-trivy-vulnerability-assessment 3.1): the
// controller lists Pods, ReplicaSets and Jobs in the frozen scope only, for
// a provider that declares the container inventory, and never reads a
// report for it.

var vulnerabilityReportGVK = schema.GroupVersionKind{Group: "aquasecurity.github.io", Version: "v1alpha1", Kind: "VulnerabilityReport"}

func ownedBy(apiVersion, kind, name, uid string) []metav1.OwnerReference {
	return []metav1.OwnerReference{{APIVersion: apiVersion, Kind: kind, Name: name, UID: types.UID(uid), Controller: ptr(true)}}
}

func inventoryCluster(t *testing.T) client.Client {
	t.Helper()
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(PolicyReportGVK, meta.RESTScopeNamespace)
	mapper.Add(vulnerabilityReportGVK, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Version: "v1", Kind: "Node"}, meta.RESTScopeRoot)
	for _, gvk := range []schema.GroupVersionKind{{Version: "v1", Kind: "Pod"}, {Group: "apps", Version: "v1", Kind: "Deployment"},
		{Group: "apps", Version: "v1", Kind: "ReplicaSet"}, {Group: "batch", Version: "v1", Kind: "Job"}, {Group: "batch", Version: "v1", Kind: "CronJob"}} {
		mapper.Add(gvk, meta.RESTScopeNamespace)
	}
	tpl := corev1.PodSpec{InitContainers: []corev1.Container{{Name: "init", Image: "busybox:1.36"}}, Containers: []corev1.Container{{Name: "app", Image: "alpine:3.18"}},
		OS: &corev1.PodOS{Name: corev1.Linux}}
	digest := "sha256:" + strings.Repeat("a", 64)
	scheduled := *tpl.DeepCopy()
	scheduled.NodeName = "worker-1"
	objs := []client.Object{
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web", UID: "d-web"},
			Spec: appsv1.DeploymentSpec{Replicas: ptr(int32(1)), Template: corev1.PodTemplateSpec{Spec: tpl}}},
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "idle", UID: "d-idle"},
			Spec: appsv1.DeploymentSpec{Replicas: ptr(int32(0)), Template: corev1.PodTemplateSpec{Spec: tpl}}},
		&appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web-1", UID: "rs-web-1", OwnerReferences: ownedBy("apps/v1", "Deployment", "web", "d-web")},
			Spec: appsv1.ReplicaSetSpec{Template: corev1.PodTemplateSpec{Spec: tpl}}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web-1-a", UID: "p-web", OwnerReferences: ownedBy("apps/v1", "ReplicaSet", "web-1", "rs-web-1")},
			Spec: scheduled, Status: corev1.PodStatus{Phase: corev1.PodRunning,
				InitContainerStatuses: []corev1.ContainerStatus{{Name: "init", ImageID: "docker.io/library/busybox@" + digest}},
				ContainerStatuses:     []corev1.ContainerStatus{{Name: "app", ImageID: "docker.io/library/alpine@" + digest}}}},
		&batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "nightly", UID: "cj-nightly"},
			Spec: batchv1.CronJobSpec{Suspend: ptr(true), JobTemplate: batchv1.JobTemplateSpec{Spec: batchv1.JobSpec{Template: corev1.PodTemplateSpec{Spec: tpl}}}}},
		// Outside the frozen scope: never read, nor is its Node.
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "other", Name: "stranger", UID: "p-stranger"}, Spec: corev1.PodSpec{NodeName: "worker-2", Containers: tpl.Containers}},
		linuxNode("worker-1", "n-worker-1"), linuxNode("worker-2", "n-worker-2"),
	}
	for i, ns := range []string{"shop", "shop", "other"} {
		for _, gvk := range []schema.GroupVersionKind{vulnerabilityReportGVK, PolicyReportGVK} {
			u := &unstructured.Unstructured{}
			u.SetGroupVersionKind(gvk)
			u.SetNamespace(ns)
			u.SetName(gvk.Kind + "-" + string(rune('a'+i)))
			u.SetUID(types.UID(gvk.Kind + "-uid-" + string(rune('a'+i))))
			objs = append(objs, u)
		}
	}
	return fake.NewClientBuilder().WithScheme(Scheme()).WithRESTMapper(mapper).WithObjects(objs...).Build()
}

func linuxNode(name, uid string) *corev1.Node {
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID(uid), Labels: map[string]string{"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"}},
		Status: corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{OperatingSystem: "linux", Architecture: "amd64", KernelVersion: "6.18.0"}}}
}

// nodeReader is the reconciler's uncached Reader in these tests: it
// records every Get and List by kind, and fails a Node Get when fail says.
type nodeReader struct {
	client.Reader
	mu    sync.Mutex
	calls []string
	fail  func(name string) error
}

func (n *nodeReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	n.mu.Lock()
	n.calls = append(n.calls, fmt.Sprintf("get %T %s", obj, key.Name))
	n.mu.Unlock()
	if _, ok := obj.(*corev1.Node); ok && n.fail != nil {
		if err := n.fail(key.Name); err != nil {
			return err
		}
	}
	return n.Reader.Get(ctx, key, obj, opts...)
}

func (n *nodeReader) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	n.mu.Lock()
	n.calls = append(n.calls, fmt.Sprintf("list %T", list))
	n.mu.Unlock()
	return n.Reader.List(ctx, list, opts...)
}

// cachedNodeGuard is the reconciler's (cached) Client: a Node read through
// it would start a cluster-wide Node informer, so it fails the test.
type cachedNodeGuard struct {
	*recordingClient
	t *testing.T
}

func (g cachedNodeGuard) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*corev1.Node); ok {
		g.t.Errorf("Node %s read through the cached client", key.Name)
	}
	return g.recordingClient.Get(ctx, key, obj, opts...)
}

func (g cachedNodeGuard) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if _, ok := list.(*corev1.NodeList); ok {
		g.t.Error("Nodes listed through the cached client")
	}
	return g.recordingClient.List(ctx, list, opts...)
}

func inventoryScope() provider.Scope {
	return provider.Scope{Cluster: "kube-system:test", Namespaces: []provider.Namespace{{Name: "shop", UID: "uid-shop"}}}
}

var inventoryResources = []string{"/v1/pods", "apps/v1/deployments", "batch/v1/cronjobs"}

func TestContainerInventoryIsHostOnlyAndOptIn(t *testing.T) {
	ctx := context.Background()
	c := inventoryCluster(t)
	rec := &recordingClient{Client: c}
	nodes := &nodeReader{Reader: c}
	r := &AssessmentReconciler{Client: cachedNodeGuard{rec, t}, Reader: nodes}
	listed, limits, err := r.listWorkloads(ctx, inventoryScope(), inventoryResources)
	if err != nil || len(limits) != 0 {
		t.Fatal(err, limits)
	}
	workloadLists := slices.Clone(rec.lists)

	// Kyverno (and every production provider) keeps the workload-level
	// inventory: no container inventory and no additional read.
	inv, err := r.listContainerInventory(ctx, kyverno.Descriptor(), inventoryScope(), listed)
	if err != nil || inv != nil || !slices.Equal(rec.lists, workloadLists) || len(nodes.calls) != 0 {
		t.Fatalf("Kyverno: inventory %v, error %v, lists %v -> %v, uncached reads %v", inv, err, workloadLists, rec.lists, nodes.calls)
	}

	inv, err = r.listContainerInventory(ctx, trivy.Descriptor(), inventoryScope(), listed)
	if err != nil || inv == nil {
		t.Fatal(err, inv)
	}
	extra := rec.lists[len(workloadLists):]
	if want := []string{"PodList shop", "ReplicaSetList shop", "JobList shop"}; !slices.Equal(extra, want) {
		t.Errorf("container inventory reads %v, want host Pods, ReplicaSets and Jobs in the scope namespace only: %v", extra, want)
	}
	if len(rec.writes) != 0 {
		t.Errorf("inventory wrote: %v", rec.writes)
	}
	// The one Node an in-scope Pod is assigned to, by name, uncached; the
	// out-of-scope Pod's Node is never read, and nothing lists Nodes.
	if want := []string{"get *v1.Node worker-1"}; !slices.Equal(nodes.calls, want) {
		t.Errorf("Node reads %v, want %v", nodes.calls, want)
	}
	byName := map[string]collector.ContainerUse{}
	for _, u := range inv.Uses {
		pod := ""
		if u.Pod != nil {
			pod = u.Pod.Name
		}
		byName[u.Workload.Resource+" "+u.Workload.Name+" "+pod+" "+u.Container.Name] = u
	}
	if u := byName["apps/v1/deployments web web-1-a init"]; u.Container.Kind != collector.ContainerInit || u.Image.Digest == "" ||
		!slices.Equal(u.Owners, []collector.OwnerRef{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-1", UID: "rs-web-1"}, {APIVersion: "apps/v1", Kind: "Deployment", Name: "web", UID: "d-web"}}) {
		t.Errorf("Deployment init container through its ReplicaSet: %+v", u)
	}
	if u := byName["apps/v1/deployments web web-1-a app"]; u.Platform.Source != collector.PlatformPodSpecAndNode || u.Platform.OS != "linux" ||
		u.Platform.Observed.Node == nil || u.Platform.Observed.Node.UID != "n-worker-1" || len(u.Reasons) != 0 {
		t.Errorf("declared Linux confirmed by the Pod's Node: %+v", u)
	}
	if u := byName["apps/v1/deployments idle  app"]; !u.Has(collector.ReasonScaledToZero) {
		t.Errorf("scaled to zero from typed replicas: %+v", u)
	}
	if u := byName["batch/v1/cronjobs nightly  app"]; !u.Has(collector.ReasonSuspended) {
		t.Errorf("suspended CronJob: %+v", u)
	}
	if len(inv.Uses) != 2*4 { // web via Deployment and via its Pod, idle, nightly: init+app each
		t.Errorf("want 8 uses, got %d: %v", len(inv.Uses), byName)
	}
	before, _ := json.Marshal(inv)
	present := &unstructured.Unstructured{}
	present.SetGroupVersionKind(vulnerabilityReportGVK)
	if err := c.Get(ctx, client.ObjectKey{Namespace: "shop", Name: "VulnerabilityReport-a"}, present); err != nil {
		t.Fatalf("fixture report missing: %v", err)
	}

	// Removing every report (VulnerabilityReports and PolicyReports) leaves
	// the inventory byte-for-byte unchanged.
	for i, ns := range []string{"shop", "shop", "other"} {
		for _, gvk := range []schema.GroupVersionKind{vulnerabilityReportGVK, PolicyReportGVK} {
			u := &unstructured.Unstructured{}
			u.SetGroupVersionKind(gvk)
			u.SetNamespace(ns)
			u.SetName(gvk.Kind + "-" + string(rune('a'+i)))
			if err := c.Delete(ctx, u); err != nil {
				t.Fatal(err)
			}
		}
	}
	gone := &unstructured.Unstructured{}
	gone.SetGroupVersionKind(vulnerabilityReportGVK)
	if err := c.Get(ctx, client.ObjectKey{Namespace: "shop", Name: "VulnerabilityReport-a"}, gone); !apierrors.IsNotFound(err) {
		t.Fatalf("report remains: %v", err)
	}
	listed, _, err = r.listWorkloads(ctx, inventoryScope(), inventoryResources)
	if err != nil {
		t.Fatal(err)
	}
	again, err := r.listContainerInventory(ctx, trivy.Descriptor(), inventoryScope(), listed)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(again)
	if string(before) != string(after) {
		t.Fatalf("inventory changed when reports were removed:\n%s\n%s", before, after)
	}
}

// A failing host read fails the inventory; nothing partial is returned.
func TestContainerInventoryReadFailureIsAnError(t *testing.T) {
	ctx := context.Background()
	c := inventoryCluster(t)
	rec := &recordingClient{Client: c, fail: func(kind, _ string) error {
		if kind == "ReplicaSetList" {
			return context.DeadlineExceeded
		}
		return nil
	}}
	r := &AssessmentReconciler{Client: rec}
	listed, _, err := r.listWorkloads(ctx, inventoryScope(), inventoryResources)
	if err != nil {
		t.Fatal(err)
	}
	if inv, err := r.listContainerInventory(ctx, trivy.Descriptor(), inventoryScope(), listed); err == nil || inv != nil {
		t.Fatalf("inventory %v despite a failed ReplicaSet read", inv)
	}
}

// Node reads: a Pod whose Node is gone keeps an unknown platform; a failed
// Node read fails the inventory; an omitted OS on a Linux Node is derived
// from the Node; and the frozen inventory replays from its bytes after the
// Node is deleted, with no read at all.
func TestContainerInventoryNodeReadsAndReplay(t *testing.T) {
	ctx := context.Background()
	c := inventoryCluster(t)
	// The Pod declares nothing: its platform is the Node's.
	pod := &corev1.Pod{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: "shop", Name: "web-1-a"}, pod); err != nil {
		t.Fatal(err)
	}
	pod.Spec.OS = nil
	if err := c.Update(ctx, pod); err != nil {
		t.Fatal(err)
	}
	nodes := &nodeReader{Reader: c}
	r := &AssessmentReconciler{Client: cachedNodeGuard{&recordingClient{Client: c}, t}, Reader: nodes}
	freeze := func() (*collector.ContainerInventory, error) {
		listed, _, err := r.listWorkloads(ctx, inventoryScope(), inventoryResources)
		if err != nil {
			t.Fatal(err)
		}
		return r.listContainerInventory(ctx, trivy.Descriptor(), inventoryScope(), listed)
	}
	podUse := func(inv *collector.ContainerInventory) collector.ContainerUse {
		for _, u := range inv.Uses {
			if u.Workload.Resource == "/v1/pods" && u.Container.Name == "app" {
				return u
			}
		}
		t.Fatal("no Pod use")
		return collector.ContainerUse{}
	}
	inv, err := freeze()
	if err != nil {
		t.Fatal(err)
	}
	if u := podUse(inv); u.Platform.Source != collector.PlatformNode || u.Platform.OS != "linux" || u.Scope != collector.UseIncluded || len(u.Reasons) != 0 {
		t.Errorf("omitted OS on a Linux Node: %+v", u)
	}
	frozen, _ := json.Marshal(inv)

	// A Forbidden or failed Node read fails the inventory; nothing partial.
	nodes.fail = func(string) error {
		return apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, "worker-1", fmt.Errorf("no RBAC"))
	}
	if got, err := freeze(); err == nil || got != nil {
		t.Fatalf("inventory %v despite a forbidden Node read", got)
	}
	nodes.fail = nil

	// The Node is deleted: a new freeze records it as not found and the
	// platform unknown, never Linux.
	if err := c.Delete(ctx, linuxNode("worker-1", "")); err != nil {
		t.Fatal(err)
	}
	inv, err = freeze()
	if err != nil {
		t.Fatal(err)
	}
	if u := podUse(inv); u.Platform.OS != "" || !u.Has(collector.ReasonPlatformUnknown) || u.Platform.Observed.NodeName != "worker-1" || u.Platform.Observed.Node != nil {
		t.Errorf("Pod on a deleted Node: %+v", u)
	}

	// Offline replay of the earlier freeze: its frozen Node source and
	// identity, from bytes; the reader takes no client.
	calls := len(nodes.calls)
	replayed, err := collector.ReadContainerInventory(frozen)
	if err != nil {
		t.Fatal(err)
	}
	if u := podUse(&replayed); u.Platform.Source != collector.PlatformNode || u.Platform.Observed.Node.UID != "n-worker-1" {
		t.Errorf("replayed platform: %+v", u.Platform)
	}
	if len(nodes.calls) != calls {
		t.Errorf("replay read %v", nodes.calls[calls:])
	}
}
