//go:build live

package controller

// Live Node-derived platform for the container inventory
// (add-trivy-vulnerability-assessment 3.1, owner decision 2026-12-11), in
// the assessments acceptance group. Under the generated controller
// ClusterRole only:
//   - the API server allows get on Nodes and denies list, watch, writes and
//     the status subresource;
//   - a Pod with no declared OS bound to the cluster's real Node resolves to
//     that Node's reported OS, with its name and UID frozen; a Pod
//     declaring Windows on the same Node is a conflict; an unscheduled Pod
//     stays unknown;
//   - the same role without the Node grant fails the inventory (Forbidden),
//     never a guessed platform;
//   - the frozen inventory replays from its bytes.

import (
	"encoding/json"
	"strings"
	"testing"

	authzv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
)

func TestLiveContainerInventoryNodePlatform(t *testing.T) {
	l := newLive(t)
	const (
		user       = "konstapel-live-inventory"
		noNodeUser = "konstapel-live-inventory-no-nodes"
		role       = "konstapel-controller-inventory-live"
		noNodeRole = "konstapel-controller-inventory-live-no-nodes"
		ns         = "inv-node-platform"
	)
	// The generated ClusterRole under test-owned names; the namespaced Role
	// in the same file is not needed here.
	applyRole := func(name string, dropNodes bool) {
		l.applyManifests("../../config/rbac/controller/role.yaml", func(u *unstructured.Unstructured) {
			if u.GetKind() != "ClusterRole" {
				u.SetKind("ClusterRole")
				u.SetNamespace("")
				u.SetName(name + "-unused")
				u.Object["rules"] = []any{}
				return
			}
			u.SetName(name)
			if dropNodes {
				var kept []any
				for _, r := range u.Object["rules"].([]any) {
					if !strings.Contains(toJSON(r), `"nodes"`) {
						kept = append(kept, r)
					}
				}
				u.Object["rules"] = kept
			}
		})
	}
	applyRole(role, false)
	applyRole(noNodeRole, true)
	l.bind(role, user, rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role}, "")
	l.bind(noNodeRole, noNodeUser, rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: noNodeRole}, "")

	// 1. Exactly get on Nodes.
	access := map[string]bool{}
	for _, q := range []struct {
		verb, sub, name string
		want            bool
	}{
		{"get", "", "any-node", true}, {"list", "", "", false}, {"watch", "", "", false}, {"create", "", "", false},
		{"update", "", "any-node", false}, {"patch", "", "any-node", false}, {"delete", "", "any-node", false},
		{"get", "status", "any-node", false}, {"patch", "status", "any-node", false}, {"get", "proxy", "any-node", false},
	} {
		got := false
		l.eventually("RBAC for "+q.verb+" nodes/"+q.sub, func() (bool, string) {
			got = l.can(user, authzv1.ResourceAttributes{Verb: q.verb, Resource: "nodes", Subresource: q.sub, Name: q.name})
			return got == q.want, toJSON(map[string]any{"allowed": got})
		})
		access[q.verb+" nodes/"+q.sub] = got
	}
	l.record("controller role Node access", map[string]any{"access": access})

	// 2. Pods on the cluster's real Node, and one unscheduled.
	nodes := &corev1.NodeList{}
	if err := l.c.List(l.ctx, nodes); err != nil || len(nodes.Items) == 0 {
		t.Fatalf("nodes: %v %d", err, len(nodes.Items))
	}
	node := nodes.Items[0]
	nsObj := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}
	if err := l.c.Create(l.ctx, nsObj); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.c.Delete(l.ctx, nsObj) })
	ctr := []corev1.Container{{Name: "app", Image: "registry.invalid/x:1"}}
	for _, p := range []*corev1.Pod{
		{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "on-node"}, Spec: corev1.PodSpec{NodeName: node.Name, Containers: ctr}},
		{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "declared-windows"}, Spec: corev1.PodSpec{NodeName: node.Name, Containers: ctr,
			OS: &corev1.PodOS{Name: corev1.Windows}}},
		{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "unscheduled"}, Spec: corev1.PodSpec{Containers: ctr,
			NodeSelector: map[string]string{"konstapel.test/never": "scheduled"}}},
	} {
		if err := l.c.Create(l.ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.c.Get(l.ctx, client.ObjectKey{Name: ns}, nsObj); err != nil {
		t.Fatal(err)
	}
	scope := provider.Scope{Cluster: "kube-system:live", Namespaces: []provider.Namespace{{Name: ns, UID: string(nsObj.UID)}}}
	freeze := func(as string) (*collector.ContainerInventory, error) {
		c := l.as(as, "system:authenticated")
		r := &AssessmentReconciler{Client: c, Reader: c}
		listed, _, err := r.listWorkloads(l.ctx, scope, []string{"/v1/pods"})
		if err != nil {
			t.Fatal(err)
		}
		return r.listContainerInventory(l.ctx, trivy.Descriptor(), scope, listed)
	}

	// 3. Under the generated role.
	inv, err := freeze(user)
	if err != nil {
		t.Fatal(err)
	}
	uses := map[string]collector.ContainerUse{}
	for _, u := range inv.Uses {
		uses[u.Pod.Name] = u
	}
	on := uses["on-node"]
	if on.Platform.Source != collector.PlatformNode || on.Platform.OS != node.Status.NodeInfo.OperatingSystem || on.Platform.OS != "linux" ||
		on.Platform.Observed.Node == nil || on.Platform.Observed.Node.Name != node.Name || on.Platform.Observed.Node.UID != string(node.UID) ||
		on.Platform.Observed.Node.OSLabel != node.Labels["kubernetes.io/os"] || on.Scope != collector.UseIncluded || on.Has(collector.ReasonPlatformUnknown) {
		t.Errorf("Pod on the real Node: %+v", on)
	}
	if w := uses["declared-windows"]; !w.Has(collector.ReasonPlatformConflict) || w.Platform.OS != "" || w.Scope != collector.UseIncluded {
		t.Errorf("Windows declared on a Linux Node: %+v", w)
	}
	if u := uses["unscheduled"]; !u.Has(collector.ReasonPlatformUnknown) || u.Platform.Observed.NodeName != "" || u.Platform.OS != "" {
		t.Errorf("unscheduled Pod: %+v", u)
	}
	l.record("inventory under the generated role", map[string]any{"node": node.Name, "nodeUID": node.UID,
		"platforms": map[string]any{"on-node": on.Platform, "declared-windows": uses["declared-windows"].Platform, "unscheduled": uses["unscheduled"].Platform},
		"reasons":   map[string]any{"on-node": on.Reasons, "declared-windows": uses["declared-windows"].Reasons, "unscheduled": uses["unscheduled"].Reasons}})

	// 4. Without the Node grant the inventory fails; nothing is guessed.
	if got, err := freeze(noNodeUser); err == nil || got != nil || !apierrors.IsForbidden(err) {
		t.Errorf("inventory without Node access: %v, %v", got, err)
	} else {
		l.record("inventory without the Node grant", map[string]any{"error": err.Error()})
	}

	// 5. Offline replay of the frozen bytes.
	b, _ := json.Marshal(inv)
	replayed, err := collector.ReadContainerInventory(b)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := json.Marshal(replayed); string(again) != string(b) {
		t.Error("replay changed the inventory")
	}
}
