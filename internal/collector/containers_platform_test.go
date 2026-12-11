package collector

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/assessment"
)

// Node-derived platform (add-trivy-vulnerability-assessment 3.1, owner
// decision 2026-12-11): each actual Pod's platform comes from its own spec
// and its own assigned Node, is frozen with its source and the observed
// values, and is re-derived from that observation on replay without any
// Node read. Missing, unsupported and conflicting values stay unresolved;
// omission never means Linux.

func nodeObj(name, uid, osLabel, os, archLabel, arch string) assessment.Object {
	labels := assessment.Object{}
	if osLabel != "" {
		labels["kubernetes.io/os"] = osLabel
	}
	if archLabel != "" {
		labels["kubernetes.io/arch"] = archLabel
	}
	info := assessment.Object{}
	if os != "" {
		info["operatingSystem"] = os
	}
	if arch != "" {
		info["architecture"] = arch
	}
	return assessment.Object{"apiVersion": "v1", "kind": "Node", "metadata": assessment.Object{"name": name, "uid": uid, "labels": labels},
		"status": assessment.Object{"nodeInfo": info, "addresses": []any{assessment.Object{"type": "InternalIP", "address": "10.0.0.1"}}}}
}

// platformCluster is one namespace of Pods covering every platform case,
// each a bare Pod listed as a workload, and the Nodes the host found.
func platformCluster() (workloads, host []ListedObject, nodes []assessment.Object) {
	ns := "shop-dev"
	running := func(name, uid string, spec podSpec) ListedObject {
		return ListedObject{"/v1/pods", nsUID, podObj(objMeta(ns, name, uid, nil), spec, "Running", nil, []st{{"app", "docker.io/library/alpine@" + digA}})}
	}
	app := []ctr{{"app", "alpine:3.18"}}
	pods := []ListedObject{
		running("omitted-on-linux", "p-1", podSpec{regular: app, node: "linux-1"}),
		running("declared-on-linux", "p-2", podSpec{regular: app, os: "linux", node: "linux-1"}),
		ListedObject{"/v1/pods", nsUID, podObj(objMeta(ns, "unscheduled", "p-3", nil), podSpec{regular: app}, "Pending", nil, nil)},
		ListedObject{"/v1/pods", nsUID, podObj(objMeta(ns, "unscheduled-declared", "p-4", nil), podSpec{regular: app, os: "linux"}, "Pending", nil, nil)},
		running("omitted-on-windows", "p-5", podSpec{regular: app, node: "win-1"}),
		running("spec-vs-node", "p-6", podSpec{regular: app, os: "linux", node: "win-1"}),
		running("label-vs-nodeinfo", "p-7", podSpec{regular: app, node: "liar-1"}),
		running("declared-on-liar", "p-8", podSpec{regular: app, os: "linux", node: "liar-1"}),
		running("selector-vs-spec", "p-9", podSpec{regular: app, os: "linux", nodeSelector: map[string]any{"kubernetes.io/os": "windows"}, node: "linux-1"}),
		running("node-deleted", "p-10", podSpec{regular: app, node: "gone-1"}),
		running("declared-node-deleted", "p-11", podSpec{regular: app, os: "linux", node: "gone-1"}),
		running("label-only", "p-12", podSpec{regular: app, node: "half-1"}),
		running("unsupported", "p-13", podSpec{regular: app, node: "plan9-1"}),
		running("arch-conflict", "p-14", podSpec{regular: app, node: "mixed-arch-1"}),
	}
	nodes = []assessment.Object{
		nodeObj("linux-1", "n-linux-1", "linux", "linux", "amd64", "amd64"),
		nodeObj("win-1", "n-win-1", "windows", "windows", "amd64", "amd64"),
		nodeObj("liar-1", "n-liar-1", "windows", "linux", "amd64", "amd64"),
		nodeObj("half-1", "n-half-1", "linux", "", "amd64", ""),
		nodeObj("plan9-1", "n-plan9-1", "plan9", "plan9", "", ""),
		nodeObj("mixed-arch-1", "n-mixed-1", "linux", "linux", "arm64", "amd64"),
	}
	return pods, pods, nodes
}

func podUse(t *testing.T, inv ContainerInventory, pod string) ContainerUse {
	t.Helper()
	u, ok := usesOf(inv, "/v1/pods", pod)[pod+"/app"]
	if !ok {
		t.Fatalf("no use for Pod %s", pod)
	}
	return u
}

func TestPodPlatformFromSpecAndAssignedNode(t *testing.T) {
	workloads, host, nodes := platformCluster()
	inv := freezeOnNodes(t, workloads, host, nodes)
	linux := &NodeObservation{Name: "linux-1", UID: "n-linux-1", OSLabel: "linux", ArchLabel: "amd64", OperatingSystem: "linux", Architecture: "amd64"}
	for _, c := range []struct {
		pod     string
		os      string
		source  PlatformSource
		scope   UseScope
		reasons []UseReason
	}{
		// Omitted OS on a Linux Node: derived from the Node, included.
		{"omitted-on-linux", "linux", PlatformNode, UseIncluded, nil},
		// Declared and confirmed by the Node.
		{"declared-on-linux", "linux", PlatformPodSpecAndNode, UseIncluded, nil},
		// Unscheduled without a declaration: unknown, never Linux.
		{"unscheduled", "", "", UseIncluded, reasons(ReasonImageIDUnavailable, ReasonPlatformUnknown)},
		// Unscheduled with a declaration: the declaration alone.
		{"unscheduled-declared", "linux", PlatformPodSpec, UseIncluded, reasons(ReasonImageIDUnavailable)},
		// A Windows Node: confirmed Windows, excluded.
		{"omitted-on-windows", "windows", PlatformNode, UseExcluded, reasons(ReasonWindows)},
		// The declaration contradicts the Node: unresolved, included,
		// neither value preferred.
		{"spec-vs-node", "", "", UseIncluded, reasons(ReasonPlatformConflict)},
		// The Node's label contradicts its nodeInfo.
		{"label-vs-nodeinfo", "", "", UseIncluded, reasons(ReasonPlatformConflict)},
		{"declared-on-liar", "", "", UseIncluded, reasons(ReasonPlatformConflict)},
		// spec.os.name contradicts the node selector.
		{"selector-vs-spec", "", "", UseIncluded, reasons(ReasonPlatformConflict)},
		// The assigned Node no longer exists: unknown without a
		// declaration; the declaration stands, unconfirmed, with one.
		{"node-deleted", "", "", UseIncluded, reasons(ReasonPlatformUnknown)},
		{"declared-node-deleted", "linux", PlatformPodSpec, UseIncluded, nil},
		// The Node reports only one of label and nodeInfo: missing.
		{"label-only", "", "", UseIncluded, reasons(ReasonPlatformUnknown)},
		{"unsupported", "", "", UseIncluded, reasons(ReasonPlatformUnsupported)},
		// Architecture is informational: a disagreement leaves it unset
		// and adds no reason.
		{"arch-conflict", "linux", PlatformNode, UseIncluded, nil},
	} {
		u := podUse(t, inv, c.pod)
		if u.Platform.OS != c.os || u.Platform.Source != c.source || u.Scope != c.scope || !slices.Equal(u.Reasons, c.reasons) {
			t.Errorf("%s: platform %+v scope %s reasons %v; want %q from %q, %s, %v", c.pod, u.Platform, u.Scope, u.Reasons, c.os, c.source, c.scope, c.reasons)
		}
	}
	// The frozen observation names the Pod's own Node by name and UID with
	// only its platform values.
	if u := podUse(t, inv, "omitted-on-linux"); u.Platform.Observed.NodeName != "linux-1" || u.Platform.Observed.Node == nil ||
		*u.Platform.Observed.Node != *linux || u.Platform.Architecture != "amd64" || u.Pod.UID != "p-1" {
		t.Errorf("Node-derived observation: %+v", u.Platform)
	}
	if u := podUse(t, inv, "node-deleted"); u.Platform.Observed.NodeName != "gone-1" || u.Platform.Observed.Node != nil {
		t.Errorf("a deleted Node is recorded as assigned and not found: %+v", u.Platform.Observed)
	}
	if u := podUse(t, inv, "unscheduled"); u.Platform.Observed != (PlatformObservation{}) {
		t.Errorf("an unscheduled Pod observes no Node: %+v", u.Platform.Observed)
	}
	if u := podUse(t, inv, "arch-conflict"); u.Platform.Architecture != "" || u.Platform.Observed.Node.ArchLabel != "arm64" || u.Platform.Observed.Node.Architecture != "amd64" {
		t.Errorf("architecture conflict is recorded, not resolved: %+v", u.Platform)
	}
	b, _ := json.Marshal(inv)
	if strings.Contains(string(b), "10.0.0.1") {
		t.Error("the inventory retains Node data beyond identity and platform")
	}
	// Unknown and conflicting uses stay in the inventory as included
	// (the coverage denominator) and never claim an operating system.
	for _, u := range inv.Uses {
		if (u.Has(ReasonPlatformUnknown) || u.Has(ReasonPlatformConflict) || u.Has(ReasonPlatformUnsupported)) && (u.Scope != UseIncluded || u.Platform.OS != "") {
			t.Errorf("%s: unresolved platform %+v scope %s", u.Pod.Name, u.Platform, u.Scope)
		}
	}
	if got := AssignedNodes(workloads, host); !slices.Equal(got, []string{"gone-1", "half-1", "liar-1", "linux-1", "mixed-arch-1", "plan9-1", "win-1"}) {
		t.Errorf("assigned Nodes %v", got)
	}
	if _, err := FreezeContainers(workloads, host, append(nodes, nodes[0])); err == nil {
		t.Error("a Node listed twice was accepted")
	}
	if _, err := FreezeContainers(workloads, host, []assessment.Object{nodeObj("linux-1", "", "linux", "linux", "", "")}); err == nil {
		t.Error("a Node without a UID was accepted")
	}
}

// One Deployment with Pods on a Linux Node, a Windows Node and none: each
// Pod has its own platform, and no Node's values reach another Pod or the
// template use of a Pod-less workload.
func TestEachPodResolvesItsOwnNode(t *testing.T) {
	ns := "shop-dev"
	tpl := podSpec{regular: []ctr{{"app", "alpine:3.18"}}}
	deploy := ctrlRef("apps/v1", "Deployment", "web", "d-web")
	rs := ctrlRef("apps/v1", "ReplicaSet", "web-1", "rs-web-1")
	pod := func(name, uid, node string) ListedObject {
		spec := tpl
		spec.node = node
		return ListedObject{"/v1/pods", nsUID, podObj(objMeta(ns, name, uid, map[string]any{"pod-template-hash": "1"}, rs), spec, "Running", nil,
			[]st{{"app", "docker.io/library/alpine@" + digA}})}
	}
	workloads := []ListedObject{
		{"apps/v1/deployments", nsUID, controllerObj("apps/v1", "Deployment", objMeta(ns, "web", "d-web", nil), int64(3), tpl)},
		{"apps/v1/deployments", nsUID, controllerObj("apps/v1", "Deployment", objMeta(ns, "idle", "d-idle", nil), int64(0), tpl)},
	}
	host := []ListedObject{
		{"apps/v1/replicasets", nsUID, controllerObj("apps/v1", "ReplicaSet", objMeta(ns, "web-1", "rs-web-1", nil, deploy), int64(3), tpl)},
		pod("web-1-a", "p-a", "linux-1"), pod("web-1-b", "p-b", "win-1"), pod("web-1-c", "p-c", ""),
	}
	nodes := []assessment.Object{nodeObj("linux-1", "n-l", "linux", "linux", "amd64", "amd64"), nodeObj("win-1", "n-w", "windows", "windows", "amd64", "amd64")}
	inv := freezeOnNodes(t, workloads, host, nodes)
	web := usesOf(inv, "apps/v1/deployments", "web")
	if a := web["web-1-a/app"]; a.Platform.OS != "linux" || a.Scope != UseIncluded || a.Platform.Observed.Node.UID != "n-l" {
		t.Errorf("Pod on the Linux Node: %+v", a)
	}
	if b := web["web-1-b/app"]; b.Platform.OS != "windows" || b.Scope != UseExcluded || b.Platform.Observed.Node.UID != "n-w" {
		t.Errorf("Pod on the Windows Node: %+v", b)
	}
	if c := web["web-1-c/app"]; c.Platform.OS != "" || !c.Has(ReasonPlatformUnknown) || c.Platform.Observed.Node != nil {
		t.Errorf("unscheduled Pod of the same Deployment: %+v", c)
	}
	if u := usesOf(inv, "apps/v1/deployments", "idle")["/app"]; u.Platform.Observed != (PlatformObservation{}) || !u.Has(ReasonPlatformUnknown) {
		t.Errorf("a template use observes no Node: %+v", u)
	}
	// A template use never observes a Node.
	forged := clone(inv)
	for i, u := range forged.Uses {
		if u.Pod == nil {
			forged.Uses[i].Platform.Observed.NodeName = "linux-1"
		}
	}
	if forged.Validate() == nil {
		t.Error("a template use observing a Node was accepted")
	}
}

// Replacement: a new revision's Pod on another Node, the old Node deleted.
// The new freeze records the new Pod and Node; the earlier inventory,
// replayed from its bytes, keeps the old identities and reads nothing.
func TestWorkloadReplacementAndOfflineReplay(t *testing.T) {
	ns := "shop-dev"
	deploy := ctrlRef("apps/v1", "Deployment", "web", "d-web")
	freeze := func(rsName, rsUID, hash, podUID, node string, nodes []assessment.Object) ContainerInventory {
		tpl := podSpec{regular: []ctr{{"app", "alpine:" + hash}}}
		rs := ctrlRef("apps/v1", "ReplicaSet", rsName, rsUID)
		spec := tpl
		spec.node = node
		workloads := []ListedObject{{"apps/v1/deployments", nsUID, controllerObj("apps/v1", "Deployment", objMeta(ns, "web", "d-web", nil), int64(1), tpl)}}
		host := []ListedObject{
			{"apps/v1/replicasets", nsUID, controllerObj("apps/v1", "ReplicaSet", objMeta(ns, rsName, rsUID, nil, deploy), int64(1), tpl)},
			{"/v1/pods", nsUID, podObj(objMeta(ns, rsName+"-x", podUID, map[string]any{"pod-template-hash": hash}, rs), spec, "Running", nil,
				[]st{{"app", "docker.io/library/alpine@" + digA}})},
		}
		if got := AssignedNodes(workloads, host); !slices.Equal(got, []string{node}) {
			t.Fatalf("assigned Nodes %v", got)
		}
		return freezeOnNodes(t, workloads, host, nodes)
	}
	n1 := nodeObj("pool-a-1", "n-a1", "linux", "linux", "amd64", "amd64")
	n2 := nodeObj("pool-b-1", "n-b1", "linux", "linux", "arm64", "arm64")
	before := freeze("web-1", "rs-1", "1", "p-old", "pool-a-1", []assessment.Object{n1, n2})
	frozen, err := json.Marshal(before)
	if err != nil {
		t.Fatal(err)
	}
	// Rollout: the new revision's Pod runs on pool-b-1; pool-a-1 is gone.
	after := freeze("web-2", "rs-2", "2", "p-new", "pool-b-1", []assessment.Object{n2})
	u := after.Uses[0]
	if len(after.Uses) != 1 || u.Pod.UID != "p-new" || u.Pod.Revision != "2" || u.Platform.Observed.Node.UID != "n-b1" || u.Platform.Architecture != "arm64" {
		t.Errorf("replacement Pod: %+v", after.Uses)
	}
	// The same Node name recreated with another UID is another Node.
	again := freeze("web-2", "rs-2", "2", "p-new", "pool-b-1", []assessment.Object{nodeObj("pool-b-1", "n-b1-recreated", "linux", "linux", "arm64", "arm64")})
	if again.Uses[0].Platform.Observed.Node.UID != "n-b1-recreated" {
		t.Errorf("recreated Node identity: %+v", again.Uses[0].Platform.Observed)
	}

	// Offline replay of the earlier inventory: the frozen platform and its
	// source, from bytes only (ReadContainerInventory takes no client).
	replayed, err := ReadContainerInventory(frozen)
	if err != nil {
		t.Fatal(err)
	}
	if r := replayed.Uses[0]; r.Pod.UID != "p-old" || r.Platform.Source != PlatformNode || r.Platform.OS != "linux" ||
		*r.Platform.Observed.Node != (NodeObservation{Name: "pool-a-1", UID: "n-a1", OSLabel: "linux", ArchLabel: "amd64", OperatingSystem: "linux", Architecture: "amd64"}) {
		t.Errorf("replayed platform: %+v", r.Platform)
	}
	if b, _ := json.Marshal(replayed); string(b) != string(frozen) {
		t.Errorf("replay changed the inventory:\n%s\n%s", frozen, b)
	}

	// The reader re-derives each platform from its observation: a frozen
	// inventory edited to claim another source, operating system or
	// reason is refused, as are unknown members, trailing data and
	// version 1.
	var doc map[string]any
	_ = json.Unmarshal(frozen, &doc)
	edit := func(f func(use, platform, observed map[string]any)) []byte {
		var d map[string]any
		_ = json.Unmarshal(frozen, &d)
		use := d["uses"].([]any)[0].(map[string]any)
		platform := use["platform"].(map[string]any)
		f(use, platform, platform["observed"].(map[string]any))
		b, _ := json.Marshal(d)
		return b
	}
	for name, b := range map[string][]byte{
		"source":          edit(func(_, p, _ map[string]any) { p["source"] = string(PlatformPodSpecAndNode) }),
		"os":              edit(func(_, p, _ map[string]any) { p["os"] = "windows" }),
		"no source":       edit(func(_, p, _ map[string]any) { delete(p, "source") }),
		"node removed":    edit(func(_, _, o map[string]any) { delete(o, "node") }),
		"node renamed":    edit(func(_, _, o map[string]any) { o["node"].(map[string]any)["name"] = "pool-b-1" }),
		"node without id": edit(func(_, _, o map[string]any) { delete(o["node"].(map[string]any), "uid") }),
		"node os edited":  edit(func(_, _, o map[string]any) { o["node"].(map[string]any)["operatingSystem"] = "windows" }),
		"reason added":    edit(func(u, _, _ map[string]any) { u["reasons"] = []any{string(ReasonPlatformUnknown)} }),
		"unknown member":  edit(func(_, _, o map[string]any) { o["nodeAddress"] = "10.0.0.1" }),
		"trailing data":   append(slices.Clone(frozen), []byte(" {}")...),
		"version 1":       []byte(strings.Replace(string(frozen), `"version":2`, `"version":1`, 1)),
	} {
		if _, err := ReadContainerInventory(b); err == nil {
			t.Errorf("%s: forged inventory accepted", name)
		}
	}
	if doc["version"] != float64(2) {
		t.Errorf("frozen version %v", doc["version"])
	}
}

// Every use of the same Pod carries the same observation.
func TestUsesOfOnePodShareTheirObservation(t *testing.T) {
	ns := "shop-dev"
	spec := podSpec{init: []ctr{{"init", "busybox:1"}}, regular: []ctr{{"app", "alpine:3.18"}}, node: "linux-1"}
	pod := ListedObject{"/v1/pods", nsUID, podObj(objMeta(ns, "p", "p-1", nil), spec, "Running", nil, nil)}
	inv := freezeOnNodes(t, []ListedObject{pod}, []ListedObject{pod}, []assessment.Object{nodeObj("linux-1", "n-1", "linux", "linux", "amd64", "amd64")})
	if len(inv.Uses) != 2 || inv.Uses[0].Platform.Observed.Node.UID != "n-1" || inv.Uses[1].Platform.Observed.Node.UID != "n-1" {
		t.Fatalf("uses %+v", inv.Uses)
	}
	split := clone(inv)
	split.Uses[1].Platform.Observed.Node = &NodeObservation{Name: "linux-1", UID: "n-other", OSLabel: "linux", OperatingSystem: "linux", ArchLabel: "amd64", Architecture: "amd64"}
	if split.Validate() == nil {
		t.Error("two observations for one Pod accepted")
	}
}
