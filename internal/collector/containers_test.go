package collector

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/backend-bunny/Konstapel/internal/assessment"
)

// Container inventory (add-trivy-vulnerability-assessment task 3.1): the
// host-frozen container and image inventory is derived from workload state
// alone, is additive to FreezeScope, and encodes every unresolvable case.

const (
	digA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	digI = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	digP = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

type ctr struct{ name, image string }

type st struct{ name, imageID string }

func ctrList(cs []ctr) []any {
	out := []any{}
	for _, c := range cs {
		out = append(out, assessment.Object{"name": c.name, "image": c.image})
	}
	return out
}

func stList(ss []st) []any {
	out := []any{}
	for _, s := range ss {
		out = append(out, assessment.Object{"name": s.name, "imageID": s.imageID})
	}
	return out
}

func objMeta(ns, name, uid string, labels map[string]any, owners ...assessment.Object) assessment.Object {
	m := assessment.Object{"namespace": ns, "name": name, "uid": uid}
	if labels != nil {
		m["labels"] = assessment.Object(labels)
	}
	if len(owners) > 0 {
		refs := []any{}
		for _, o := range owners {
			refs = append(refs, o)
		}
		m["ownerReferences"] = refs
	}
	return m
}

func ctrlRef(apiVersion, kind, name, uid string) assessment.Object {
	return assessment.Object{"apiVersion": apiVersion, "kind": kind, "name": name, "uid": uid, "controller": true}
}

type podSpec struct {
	init, regular, ephemeral []ctr
	os                       string
	nodeSelector             map[string]any
	// node is spec.nodeName (Pods only).
	node string
}

func (p podSpec) obj() assessment.Object {
	s := assessment.Object{"containers": ctrList(p.regular)}
	if len(p.init) > 0 {
		s["initContainers"] = ctrList(p.init)
	}
	if len(p.ephemeral) > 0 {
		s["ephemeralContainers"] = ctrList(p.ephemeral)
	}
	if p.os != "" {
		s["os"] = assessment.Object{"name": p.os}
	}
	if p.nodeSelector != nil {
		s["nodeSelector"] = assessment.Object(p.nodeSelector)
	}
	if p.node != "" {
		s["nodeName"] = p.node
	}
	return s
}

func podObj(meta assessment.Object, spec podSpec, phase string, init, regular []st) assessment.Object {
	status := assessment.Object{"phase": phase}
	if init != nil {
		status["initContainerStatuses"] = stList(init)
	}
	if regular != nil {
		status["containerStatuses"] = stList(regular)
	}
	return assessment.Object{"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": spec.obj(), "status": status}
}

func controllerObj(apiVersion, kind string, meta assessment.Object, replicas any, spec podSpec) assessment.Object {
	s := assessment.Object{"template": assessment.Object{"spec": spec.obj()}}
	if replicas != nil {
		s["replicas"] = replicas
	}
	return assessment.Object{"apiVersion": apiVersion, "kind": kind, "metadata": meta, "spec": s}
}

func cronObj(meta assessment.Object, suspend bool, spec podSpec) assessment.Object {
	return assessment.Object{"apiVersion": "batch/v1", "kind": "CronJob", "metadata": meta,
		"spec": assessment.Object{"suspend": suspend, "jobTemplate": assessment.Object{"spec": assessment.Object{"template": assessment.Object{"spec": spec.obj()}}}}}
}

const nsUID = "uid-shop-dev"

// containerFixture is a host listing covering every case of task 3.1. It
// returns the listed workloads (as FreezeScope receives them) and the host
// Pods, ReplicaSets and Jobs. reports are deliberately not an input.
func containerFixture() (workloads, host []ListedObject) {
	ns := "shop-dev"
	linux := map[string]any{"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"}
	web := podSpec{init: []ctr{{"init", "busybox@" + digB}}, regular: []ctr{{"app", "registry.example/alpine:3.18"}}, nodeSelector: linux}
	deploy := ctrlRef("apps/v1", "Deployment", "web", "d-web")
	rs := ctrlRef("apps/v1", "ReplicaSet", "web-abc", "rs-web-abc")
	cron := ctrlRef("batch/v1", "CronJob", "hourly", "cj-hourly")
	job := ctrlRef("batch/v1", "Job", "hourly-1", "job-h1")
	sts := ctrlRef("apps/v1", "StatefulSet", "db", "sts-db")
	win := ctrlRef("apps/v1", "Deployment", "win", "d-win")
	winRS := ctrlRef("apps/v1", "ReplicaSet", "win-1", "rs-win-1")
	gone := ctrlRef("apps/v1", "ReplicaSet", "gone-1", "rs-gone")
	winSpec := podSpec{regular: []ctr{{"app", "mcr.example/servercore:ltsc"}}, os: "windows"}
	dbSpec := podSpec{regular: []ctr{{"db", "postgres:17"}}}
	hourly := podSpec{regular: []ctr{{"task", "alpine@" + digA}}, os: "linux"}

	webPod1 := podObj(objMeta(ns, "web-abc-1", "p-web-1", map[string]any{"pod-template-hash": "abc"}, rs), web, "Running",
		[]st{{"init", "docker.io/library/busybox@" + digB}}, []st{{"app", "docker.io/library/alpine@" + digA}})
	webPod2 := podObj(objMeta(ns, "web-abc-2", "p-web-2", map[string]any{"pod-template-hash": "abc"}, rs), web, "Pending", nil, nil)
	bare := podObj(objMeta(ns, "bare", "p-bare", nil), podSpec{regular: []ctr{{"app", "local/app:dev"}}, ephemeral: []ctr{{"debug", "busybox"}}, os: "linux"}, "Running",
		nil, []st{{"app", "sha256:" + strings.Repeat("c", 64)}})
	pinned := podObj(objMeta(ns, "pinned", "p-pinned", nil), podSpec{regular: []ctr{{"by-platform", "alpine@" + digP}, {"by-index", "alpine@" + digI}}, os: "linux"}, "Running",
		nil, []st{{"by-platform", "docker.io/library/alpine@" + digI}, {"by-index", "docker.io/library/alpine@" + digI}})
	orphan := podObj(objMeta(ns, "gone-1-x", "p-orphan", nil, gone), podSpec{regular: []ctr{{"app", "alpine@" + digA}}, os: "linux"}, "Running",
		nil, []st{{"app", "docker.io/library/alpine@" + digA}})
	hourlyPod := podObj(objMeta(ns, "hourly-1-x", "p-hourly", nil, job), hourly, "Succeeded", nil, []st{{"task", "docker.io/library/alpine@" + digA}})
	dbPod := podObj(objMeta(ns, "db-0", "p-db-0", map[string]any{"controller-revision-hash": "db-7f"}, sts), dbSpec, "Running",
		nil, []st{{"db", "docker.io/library/postgres@" + digB}})
	winPod := podObj(objMeta(ns, "win-1-x", "p-win", nil, winRS), winSpec, "Running", nil, []st{{"app", "mcr.example/servercore@" + digA}})

	workloads = []ListedObject{
		{"apps/v1/deployments", nsUID, controllerObj("apps/v1", "Deployment", objMeta(ns, "web", "d-web", nil), int64(2), web)},
		{"apps/v1/deployments", nsUID, controllerObj("apps/v1", "Deployment", objMeta(ns, "idle", "d-idle", nil), int64(0), podSpec{regular: []ctr{{"app", "nginx:1"}}, os: "linux"})},
		{"apps/v1/deployments", nsUID, controllerObj("apps/v1", "Deployment", objMeta(ns, "win", "d-win", nil), nil, winSpec)},
		{"apps/v1/statefulsets", nsUID, controllerObj("apps/v1", "StatefulSet", objMeta(ns, "db", "sts-db", nil), int64(1), dbSpec)},
		{"apps/v1/daemonsets", nsUID, controllerObj("apps/v1", "DaemonSet", objMeta(ns, "agent", "ds-agent", nil), nil, podSpec{regular: []ctr{{"agent", "agent:1"}}, os: "linux"})},
		{"batch/v1/cronjobs", nsUID, cronObj(objMeta(ns, "nightly", "cj-nightly", nil), true, podSpec{regular: []ctr{{"backup", "backup:1"}}, os: "linux"})},
		{"batch/v1/cronjobs", nsUID, cronObj(objMeta(ns, "hourly", "cj-hourly", nil), false, hourly)},
		{"/v1/pods", nsUID, webPod1},
		{"/v1/pods", nsUID, bare},
		{"/v1/pods", nsUID, pinned},
		{"/v1/pods", nsUID, orphan},
	}
	host = []ListedObject{
		{"apps/v1/replicasets", nsUID, controllerObj("apps/v1", "ReplicaSet", objMeta(ns, "web-abc", "rs-web-abc", nil, deploy), int64(2), web)},
		{"apps/v1/replicasets", nsUID, controllerObj("apps/v1", "ReplicaSet", objMeta(ns, "web-old", "rs-web-old", nil, deploy), int64(0), web)},
		{"apps/v1/replicasets", nsUID, controllerObj("apps/v1", "ReplicaSet", objMeta(ns, "win-1", "rs-win-1", nil, win), int64(1), winSpec)},
		{"batch/v1/jobs", nsUID, controllerObj("batch/v1", "Job", objMeta(ns, "hourly-1", "job-h1", nil, cron), nil, hourly)},
		{"/v1/pods", nsUID, webPod1}, {"/v1/pods", nsUID, webPod2}, {"/v1/pods", nsUID, bare}, {"/v1/pods", nsUID, pinned},
		{"/v1/pods", nsUID, orphan}, {"/v1/pods", nsUID, hourlyPod}, {"/v1/pods", nsUID, dbPod}, {"/v1/pods", nsUID, winPod},
	}
	return workloads, host
}

func freezeContainers(t *testing.T, workloads, host []ListedObject) ContainerInventory {
	t.Helper()
	return freezeOnNodes(t, workloads, host, nil)
}

func freezeOnNodes(t *testing.T, workloads, host []ListedObject, nodes []assessment.Object) ContainerInventory {
	t.Helper()
	inv, err := FreezeContainers(workloads, host, nodes)
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

// usesOf returns the uses of a workload by name, keyed "<pod>/<container>".
func usesOf(inv ContainerInventory, resource, workload string) map[string]ContainerUse {
	out := map[string]ContainerUse{}
	for _, u := range inv.Uses {
		if u.Workload.Resource == resource && u.Workload.Name == workload {
			pod := ""
			if u.Pod != nil {
				pod = u.Pod.Name
			}
			out[pod+"/"+u.Container.Name] = u
		}
	}
	return out
}

func reasons(rs ...UseReason) []UseReason { return rs }

func TestContainerInventoryCases(t *testing.T) {
	workloads, host := containerFixture()
	inv := freezeContainers(t, workloads, host)

	web := usesOf(inv, "apps/v1/deployments", "web")
	if len(web) != 4 {
		t.Fatalf("Deployment web: want init+regular for two Pods, got %v", web)
	}
	running := web["web-abc-1/init"]
	if running.Container.Kind != ContainerInit || running.Image.Digest != digB || running.Image.Pinned != digB || len(running.Reasons) != 0 ||
		running.Pod.Revision != "abc" || running.Platform.OS != "linux" || running.Platform.Architecture != "amd64" || running.Platform.Source != PlatformPodSpec {
		t.Errorf("resolved init container: %+v", running)
	}
	if app := web["web-abc-1/app"]; app.Container.Kind != ContainerRegular || app.Image.Digest != digA || app.Image.Requested != "registry.example/alpine:3.18" ||
		!slices.Equal(app.Owners, []OwnerRef{{"apps/v1", "ReplicaSet", "web-abc", "rs-web-abc"}, {"apps/v1", "Deployment", "web", "d-web"}}) {
		t.Errorf("regular container: digest from the kubelet, repository not identity, owner chain ReplicaSet then Deployment: %+v", app)
	}
	// Pending: the Pod exists but the kubelet resolved no image.
	for _, c := range []string{"web-abc-2/init", "web-abc-2/app"} {
		if u := web[c]; u.Image.Digest != "" || !slices.Equal(u.Reasons, reasons(ReasonImageIDUnavailable)) || u.Pod.Phase != "Pending" {
			t.Errorf("pending %s: %+v", c, u)
		}
	}

	// Scaled to zero and suspended: template containers stay expected with
	// unresolved identity, never dropped.
	idle := usesOf(inv, "apps/v1/deployments", "idle")["/app"]
	if idle.Pod != nil || idle.Image.Requested != "nginx:1" || !slices.Equal(idle.Reasons, reasons(ReasonScaledToZero)) {
		t.Errorf("scaled to zero: %+v", idle)
	}
	if u := usesOf(inv, "batch/v1/cronjobs", "nightly")["/backup"]; !slices.Equal(u.Reasons, reasons(ReasonSuspended)) {
		t.Errorf("suspended CronJob: %+v", u)
	}
	if u := usesOf(inv, "apps/v1/daemonsets", "agent")["/agent"]; !slices.Equal(u.Reasons, reasons(ReasonNoPod)) {
		t.Errorf("DaemonSet without Pods: %+v", u)
	}
	// A CronJob is realized through its Job.
	if u := usesOf(inv, "batch/v1/cronjobs", "hourly")["hourly-1-x/task"]; u.Image.Digest != digA ||
		!slices.Equal(u.Owners, []OwnerRef{{"batch/v1", "Job", "hourly-1", "job-h1"}, {"batch/v1", "CronJob", "hourly", "cj-hourly"}}) {
		t.Errorf("CronJob through Job: %+v", u)
	}

	// Unknown platform: undeclared OS is recorded, not assumed Linux.
	if u := usesOf(inv, "apps/v1/statefulsets", "db")["db-0/db"]; u.Image.Digest != digB || u.Pod.Revision != "db-7f" ||
		!slices.Equal(u.Reasons, reasons(ReasonPlatformUnknown)) || u.Scope != UseIncluded {
		t.Errorf("undeclared platform: %+v", u)
	}
	// Windows: excluded with its reason, never included.
	if u := usesOf(inv, "apps/v1/deployments", "win")["win-1-x/app"]; u.Scope != UseExcluded || !u.Has(ReasonWindows) {
		t.Errorf("Windows workload: %+v", u)
	}

	bare := usesOf(inv, "/v1/pods", "bare")
	if u := bare["bare/debug"]; u.Scope != UseUnsupported || u.Container.Kind != ContainerEphemeral || !u.Has(ReasonUnsupportedContainerKind) {
		t.Errorf("ephemeral container: %+v", u)
	}
	if u := bare["bare/app"]; u.Image.Digest != "" || !slices.Equal(u.Reasons, reasons(ReasonImageIDNotDigest)) || len(u.Owners) != 0 {
		t.Errorf("node-local image ID: %+v", u)
	}

	pinned := usesOf(inv, "/v1/pods", "pinned")
	if u := pinned["pinned/by-platform"]; u.Image.Digest != "" || u.Image.Pinned != digP || !slices.Equal(u.Reasons, reasons(ReasonPinnedDigestMismatch)) {
		t.Errorf("platform digest pinned, index digest resolved: %+v", u)
	}
	if u := pinned["pinned/by-index"]; u.Image.Digest != digI || len(u.Reasons) != 0 {
		t.Errorf("index digest pinned and resolved: %+v", u)
	}

	// A Pod whose ReplicaSet is not listed is unattributed and keeps the
	// reason on its own association.
	if !slices.Equal(inv.Unattributed, []UnattributedPod{{"shop-dev", nsUID, "gone-1-x", "p-orphan", ReasonOwnerUnavailable}}) {
		t.Errorf("unattributed: %+v", inv.Unattributed)
	}
	if u := usesOf(inv, "/v1/pods", "gone-1-x")["gone-1-x/app"]; !slices.Equal(u.Reasons, reasons(ReasonOwnerUnavailable)) || u.Image.Digest != digA {
		t.Errorf("orphan Pod: %+v", u)
	}
}

// A Pod listed as a workload and through its Deployment is one runtime
// container with two associations: both are retained, and UseKey ties them.
func TestDuplicateAssociationsAreRetainedAndLinked(t *testing.T) {
	workloads, host := containerFixture()
	inv := freezeContainers(t, workloads, host)
	byUse := map[string][]ContainerUse{}
	for _, u := range inv.Uses {
		byUse[u.UseKey()] = append(byUse[u.UseKey()], u)
	}
	var shared []ContainerUse
	for _, us := range byUse {
		if len(us) > 1 {
			shared = append(shared, us...)
		}
	}
	if len(shared) != 4 {
		t.Fatalf("want init and app of web-abc-1 associated with the Pod and the Deployment, got %+v", shared)
	}
	for _, u := range shared {
		if u.Pod.UID != "p-web-1" || (u.Workload.Resource != "/v1/pods" && u.Workload.Resource != "apps/v1/deployments") {
			t.Errorf("unexpected shared use %+v", u)
		}
	}
	// Listing the same workload or host object twice is an error, never a
	// silent merge.
	if _, err := FreezeContainers(append(workloads, workloads[0]), host, nil); err == nil {
		t.Error("duplicate listed workload accepted")
	}
	if _, err := FreezeContainers(workloads, append(host, host[0]), nil); err == nil {
		t.Error("duplicate host object accepted")
	}
	// Two controllers on a Pod are ambiguous.
	amb := clone(host)
	for i, h := range amb {
		if assessment.Str(assessment.At(h.Object, "metadata", "name")) == "web-abc-2" {
			md := assessment.Map(amb[i].Object["metadata"])
			md["ownerReferences"] = append(md["ownerReferences"].([]any), ctrlRef("apps/v1", "ReplicaSet", "web-old", "rs-web-old"))
		}
	}
	inv = freezeContainers(t, workloads, amb)
	if !slices.ContainsFunc(inv.Unattributed, func(p UnattributedPod) bool { return p.UID == "p-web-2" && p.Reason == ReasonOwnerAmbiguous }) {
		t.Errorf("ambiguous controllers not recorded: %+v", inv.Unattributed)
	}
	if _, ok := usesOf(inv, "apps/v1/deployments", "web")["web-abc-2/app"]; ok {
		t.Error("a Pod with ambiguous controllers was attributed to a Deployment")
	}
	// Duplicate container names: one use, ambiguous, without a digest.
	dup := clone(workloads)
	spec := assessment.Map(dup[8].Object["spec"])
	spec["initContainers"] = ctrList([]ctr{{"app", "other@" + digB}})
	spec["containers"] = append(spec["containers"].([]any), assessment.Object{"name": "app", "image": "x"})
	inv = freezeContainers(t, dup, host)
	bare := usesOf(inv, "/v1/pods", "bare")
	if u := bare["bare/app"]; !u.Has(ReasonDuplicateContainerName) || u.Image.Digest != "" {
		t.Errorf("duplicate container name: %+v", u)
	}
	n := 0
	for _, u := range inv.Uses {
		if u.Workload.Name == "bare" && u.Container.Name == "app" {
			n++
		}
	}
	if n != 2 { // the init and the (collapsed) regular container
		t.Errorf("want one use per container kind for a duplicated name, got %d", n)
	}
}

// Inventory is a host read only: it takes no reports, and the same host
// state in any listing order yields identical bytes.
func TestContainerInventoryIsDeterministicAndIndependentOfReports(t *testing.T) {
	workloads, host := containerFixture()
	a, _ := json.Marshal(freezeContainers(t, workloads, host))
	slices.Reverse(workloads)
	slices.Reverse(host)
	b, _ := json.Marshal(freezeContainers(t, workloads, host))
	if string(a) != string(b) {
		t.Fatal("listing order changed the inventory")
	}
	// Reports are never a host read of the inventory.
	report := ListedObject{"aquasecurity.github.io/v1alpha1/vulnerabilityreports", nsUID, assessment.Object{"metadata": assessment.Object{"name": "r", "uid": "r1", "namespace": "shop-dev"}}}
	if _, err := FreezeContainers(workloads, append(host, report), nil); err == nil {
		t.Fatal("a report was accepted as a host object")
	}
	// Pods that disappear leave their workloads expected, unresolved.
	workloads, host = containerFixture()
	var noPods []ListedObject
	for _, h := range host {
		if h.Resource != "/v1/pods" {
			noPods = append(noPods, h)
		}
	}
	inv := freezeContainers(t, workloads[:7], noPods)
	for _, u := range inv.Uses {
		if u.Pod != nil || u.Image.Digest != "" || !(u.Has(ReasonNoPod) || u.Has(ReasonScaledToZero) || u.Has(ReasonSuspended)) {
			t.Errorf("without Pods %s/%s must stay expected and unresolved: %+v", u.Workload.Name, u.Container.Name, u)
		}
	}
	if len(inv.Uses) != 8 { // web has an init and a regular container
		t.Errorf("want every template container of the 7 controllers, got %d", len(inv.Uses))
	}
}

func TestContainerInventoryValidateRejectsInconsistency(t *testing.T) {
	workloads, host := containerFixture()
	good := freezeContainers(t, workloads, host)
	for name, mutate := range map[string]func(*ContainerInventory){
		"version":       func(i *ContainerInventory) { i.Version = 1 },
		"order":         func(i *ContainerInventory) { slices.Reverse(i.Uses) },
		"duplicate":     func(i *ContainerInventory) { i.Uses = append(i.Uses, i.Uses[len(i.Uses)-1]) },
		"guessed":       func(i *ContainerInventory) { i.Uses[indexOf(i, "idle")].Image.Digest = digA },
		"unexplained":   func(i *ContainerInventory) { i.Uses[indexOf(i, "idle")].Reasons = nil },
		"excluded-in":   func(i *ContainerInventory) { i.Uses[indexOf(i, "win")].Scope = UseIncluded },
		"unknown-scope": func(i *ContainerInventory) { i.Uses[0].Scope = "Maybe" },
		"unknown":       func(i *ContainerInventory) { i.Uses[0].Reasons = []UseReason{"Guess"} },
		"pin-mismatch": func(i *ContainerInventory) {
			u := &i.Uses[indexOf(i, "pinned")]
			u.Image.Digest = digI
			u.Image.Pinned = digP
		},
	} {
		inv := clone(good)
		mutate(&inv)
		if inv.Validate() == nil {
			t.Errorf("%s: inconsistent inventory accepted", name)
		}
	}
}

func indexOf(inv *ContainerInventory, workload string) int {
	for i, u := range inv.Uses {
		if u.Workload.Name == workload {
			return i
		}
	}
	return -1
}

// FreezeScope bytes for host state with containers, statuses and owners are
// pinned: the container inventory is additive and leaves the workload-level
// frozen scope (Kyverno captures, digests, packages) unchanged. The digest
// was recorded on main before task 3.1, and recorded again when targeting
// contract version 2 (enable-independent-bundle-authoring task 3.3) changed
// the revisions and engine policy names of the pinned targeting fixtures
// that this test reads; FreezeScope itself did not change. Since task 6.1
// gave the vendored content a named baseline, the test reads the fixtures
// as rendered for the historical vendored tree (historicalGoldens), so the
// pin still holds.
func TestFreezeScopeBytesUnchangedByContainerInventory(t *testing.T) {
	subjects, stale := contractSubjectsIn(t, historicalGoldens)
	var rendered []assessment.Object
	for _, f := range []string{"audit-all.yaml", "deny-production.yaml"} {
		raw, err := os.ReadFile(filepath.Join(historicalGoldens, "rendered", f))
		if err != nil {
			t.Fatal(err)
		}
		var o assessment.Object
		if err := yaml.Unmarshal(raw, &o); err != nil {
			t.Fatal(err)
		}
		rendered = append(rendered, o)
	}
	workloads, _ := containerFixture()
	c, err := FreezeScope(subjects[0].Cluster, time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC), "mapping-1", subjects, stale, rendered, workloads)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Expected) == 0 || len(c.Workloads) != len(workloads) {
		t.Fatalf("fixture must reach the expected inventory: %d expected, %d workloads", len(c.Expected), len(c.Workloads))
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := assessment.Hash(b), frozenScopeGolden; got != want {
		t.Fatalf("FreezeScope bytes changed: sha256 %s, want %s", got, want)
	}
}

const frozenScopeGolden = "fb0fcd6670c4a03ba5b2715d5ef826e7dc406208e0e8d3b482cf7b891aa25979"

// A Pod runs its own spec, not the controller's current template: mid
// rollout, a Pod of the previous revision keeps its requested image and is
// never presented as the new template's image.
func TestPodUsesRecordThePodSpecNotTheTemplate(t *testing.T) {
	workloads, host := containerFixture()
	tpl := assessment.Map(assessment.At(workloads[0].Object, "spec", "template", "spec"))
	tpl["containers"] = ctrList([]ctr{{"app", "registry.example/alpine:3.19"}})
	inv := freezeContainers(t, workloads, host)
	web := usesOf(inv, "apps/v1/deployments", "web")
	if u := web["web-abc-1/app"]; u.Image.Requested != "registry.example/alpine:3.18" || u.Image.Digest != digA {
		t.Errorf("Pod of the previous revision: %+v", u)
	}
	// Without Pods, the template is the only requested image there is.
	idle := clone(workloads[1])
	assessment.Map(assessment.At(idle.Object, "spec", "template", "spec"))["containers"] = ctrList([]ctr{{"app", "nginx:2"}})
	inv = freezeContainers(t, []ListedObject{idle}, host)
	if u := usesOf(inv, "apps/v1/deployments", "idle")["/app"]; u.Image.Requested != "nginx:2" {
		t.Errorf("template use: %+v", u)
	}
}
