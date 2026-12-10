package controller

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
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
	for _, gvk := range []schema.GroupVersionKind{{Version: "v1", Kind: "Pod"}, {Group: "apps", Version: "v1", Kind: "Deployment"},
		{Group: "apps", Version: "v1", Kind: "ReplicaSet"}, {Group: "batch", Version: "v1", Kind: "Job"}, {Group: "batch", Version: "v1", Kind: "CronJob"}} {
		mapper.Add(gvk, meta.RESTScopeNamespace)
	}
	tpl := corev1.PodSpec{InitContainers: []corev1.Container{{Name: "init", Image: "busybox:1.36"}}, Containers: []corev1.Container{{Name: "app", Image: "alpine:3.18"}},
		OS: &corev1.PodOS{Name: corev1.Linux}}
	digest := "sha256:" + strings.Repeat("a", 64)
	objs := []client.Object{
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web", UID: "d-web"},
			Spec: appsv1.DeploymentSpec{Replicas: ptr(int32(1)), Template: corev1.PodTemplateSpec{Spec: tpl}}},
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "idle", UID: "d-idle"},
			Spec: appsv1.DeploymentSpec{Replicas: ptr(int32(0)), Template: corev1.PodTemplateSpec{Spec: tpl}}},
		&appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web-1", UID: "rs-web-1", OwnerReferences: ownedBy("apps/v1", "Deployment", "web", "d-web")},
			Spec: appsv1.ReplicaSetSpec{Template: corev1.PodTemplateSpec{Spec: tpl}}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web-1-a", UID: "p-web", OwnerReferences: ownedBy("apps/v1", "ReplicaSet", "web-1", "rs-web-1")},
			Spec: tpl, Status: corev1.PodStatus{Phase: corev1.PodRunning,
				InitContainerStatuses: []corev1.ContainerStatus{{Name: "init", ImageID: "docker.io/library/busybox@" + digest}},
				ContainerStatuses:     []corev1.ContainerStatus{{Name: "app", ImageID: "docker.io/library/alpine@" + digest}}}},
		&batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "nightly", UID: "cj-nightly"},
			Spec: batchv1.CronJobSpec{Suspend: ptr(true), JobTemplate: batchv1.JobTemplateSpec{Spec: batchv1.JobSpec{Template: corev1.PodTemplateSpec{Spec: tpl}}}}},
		// Outside the frozen scope: never read.
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "other", Name: "stranger", UID: "p-stranger"}, Spec: tpl},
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

func inventoryScope() provider.Scope {
	return provider.Scope{Cluster: "kube-system:test", Namespaces: []provider.Namespace{{Name: "shop", UID: "uid-shop"}}}
}

var inventoryResources = []string{"/v1/pods", "apps/v1/deployments", "batch/v1/cronjobs"}

func TestContainerInventoryIsHostOnlyAndOptIn(t *testing.T) {
	ctx := context.Background()
	c := inventoryCluster(t)
	r := &AssessmentReconciler{Client: c}
	rec := &recordingClient{Client: c}
	r.Client = rec
	listed, limits, err := r.listWorkloads(ctx, inventoryScope(), inventoryResources)
	if err != nil || len(limits) != 0 {
		t.Fatal(err, limits)
	}
	workloadLists := slices.Clone(rec.lists)

	// Kyverno (and every production provider) keeps the workload-level
	// inventory: no container inventory and no additional read.
	inv, err := r.listContainerInventory(ctx, kyverno.Descriptor(), inventoryScope(), listed)
	if err != nil || inv != nil || !slices.Equal(rec.lists, workloadLists) {
		t.Fatalf("Kyverno: inventory %v, error %v, lists %v -> %v", inv, err, workloadLists, rec.lists)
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
