//go:build live

package controller

// Live Grafana Operator acceptance (add-grafana-dashboards 2.4). The pinned
// Grafana Operator release, installed from its checksum-verified
// namespace-scoped manifest, reconciles the GrafanaDashboard resources that
// the runtime chart renders into the Grafana of the 2.3 phase (an external
// instance of a Grafana resource in the release namespace). The phase runs
// inside TestLiveHelmMonitoring (grafanaOperatorDashboards), after the sidecar
// phase, so that it shares that test's release, Prometheus, bindings, Grafana
// and browser and adds no cluster, group or job.
//
// It checks: the documented migration from the sidecar to the operator with
// the same UIDs, reconciliation and the synchronized condition, datasource
// resolution, representative panel data and a browser view, upgrades that keep
// names and UIDs (same values, a content change, a chart version and image
// change), a second release in the same namespace and the same folder, a
// change of only the instance selector (open question 7 of compatibility.md),
// the documented disable-upgrade-enable route, uninstall and disable. The
// operator signs in with a random admin password that exists only in the
// disposable cluster and is never recorded.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// The install script of the pinned operator release. The path is literal
	// so that the PR scope map knows that this live test runs it.
	grafanaOperatorScript = "../../scripts/fetch-grafana-operator.sh"

	grafanaOperatorNS  = "grafana"
	grafanaInstance    = "konstapel-acceptance"
	grafanaInstanceKey = "dashboards"
	grafanaInstanceVal = "konstapel-acceptance"
	// A second label of the same Grafana resource: a selector on it selects
	// the same instance (open question 7).
	grafanaTeamKey = "team"
	grafanaTeamVal = "platform"
	// The second release keeps only the dashboard template of the chart.
	secondRelease = "konstapel-dash"
)

var (
	gdKind   = schema.GroupVersionKind{Group: "grafana.integreatly.org", Version: "v1beta1", Kind: "GrafanaDashboard"}
	gdList   = schema.GroupVersionKind{Group: "grafana.integreatly.org", Version: "v1beta1", Kind: "GrafanaDashboardList"}
	grafKind = schema.GroupVersionKind{Group: "grafana.integreatly.org", Version: "v1beta1", Kind: "Grafana"}
)

func randomPassword(t *testing.T) string {
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// helmRetry runs a Helm command and retries it twice: the API server of the
// disposable cluster can drop connections while the controllers and
// Prometheus load it.
func (l *live) helmRetry(args ...string) {
	l.t.Helper()
	var out string
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if out, err = l.helm(args...); err == nil {
			return
		}
		time.Sleep(10 * time.Second)
	}
	l.t.Fatalf("helm %s: %v\n%s", strings.Join(args[:2], " "), err, out)
}

// operatorDashboards lists the GrafanaDashboard resources of a release.
func (l *live) operatorDashboards(ns, release string) []unstructured.Unstructured {
	l.t.Helper()
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(gdList)
	if err := l.c.List(l.ctx, list, client.InNamespace(ns), client.MatchingLabels{"app.kubernetes.io/instance": release}); err != nil {
		l.t.Fatalf("list GrafanaDashboard: %v", err)
	}
	return list.Items
}

// waitNoOperatorDashboards waits until a release has no GrafanaDashboard
// resources. Helm deletes them at once, but each one keeps the operator's
// finalizer until the operator deletes its dashboard in Grafana, so the
// resource can stay a moment after Grafana stops serving the UID.
func (l *live) waitNoOperatorDashboards(what, ns, release string) {
	l.t.Helper()
	l.waitFor(what, 2*time.Minute, func() (bool, string) {
		items := l.operatorDashboards(ns, release)
		names := make([]string, 0, len(items))
		for _, it := range items {
			names = append(names, it.GetName())
		}
		return len(items) == 0, fmt.Sprintf("%d GrafanaDashboard resources left: %v", len(items), names)
	})
}

type gdState struct {
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Generation int64  `json:"generation"`
	Synced     string `json:"synced"`
	Message    string `json:"message,omitempty"`
}

func gdStates(items []unstructured.Unstructured) map[string]gdState {
	out := map[string]gdState{}
	for _, it := range items {
		uid, _, _ := unstructured.NestedString(it.Object, "spec", "uid")
		s := gdState{Name: it.GetName(), UID: uid, Generation: it.GetGeneration()}
		conds, _, _ := unstructured.NestedSlice(it.Object, "status", "conditions")
		for _, c := range conds {
			cm, _ := c.(map[string]any)
			if cm["type"] == "DashboardSynchronized" {
				if og, _ := cm["observedGeneration"].(int64); og == it.GetGeneration() {
					s.Synced = str(cm["status"])
				}
				s.Message = clip(str(cm["message"]), 200)
			}
		}
		out[uid] = s
	}
	return out
}

// waitSynced waits until the release has exactly the two dashboards, both
// synchronized for their current generation, and Grafana serves both UIDs.
func (g *grafanaAPI) waitSynced(ns, release, prefix string) map[string]gdState {
	l := g.l
	l.t.Helper()
	var states map[string]gdState
	l.waitFor("GrafanaDashboards of "+release+" synchronized", 5*time.Minute, func() (bool, string) {
		states = gdStates(l.operatorDashboards(ns, release))
		if len(states) != 2 {
			return false, toJSON(states)
		}
		for _, name := range dashboardNames {
			s, ok := states[prefix+"-"+name]
			if !ok || s.Synced != "True" {
				return false, toJSON(states)
			}
			if _, _, code := g.dashboard(prefix + "-" + name); code != http.StatusOK {
				return false, fmt.Sprintf("%s: %d; %s", prefix+"-"+name, code, toJSON(states))
			}
		}
		return true, ""
	})
	return states
}

// waitGone waits until Grafana serves none of the UIDs.
func (g *grafanaAPI) waitGone(what string, uids ...string) time.Duration {
	return g.l.waitFor(what, 3*time.Minute, func() (bool, string) {
		for _, uid := range uids {
			if _, _, code := g.dashboard(uid); code != http.StatusNotFound {
				return false, fmt.Sprintf("%s: %d", uid, code)
			}
		}
		return true, ""
	})
}

func (g *grafanaAPI) versions(uids ...string) map[string]float64 {
	out := map[string]float64{}
	for _, uid := range uids {
		d := g.dashboardOrFatal(uid)
		v, _ := d["version"].(float64)
		out[uid] = v
	}
	return out
}

func prefixed(prefix string) []string {
	return []string{prefix + "-" + dashboardNames[0], prefix + "-" + dashboardNames[1]}
}

// installGrafanaOperator applies the pinned release manifest, with the image
// pinned by digest and the watch list extended by the release namespace, and
// gives the operator its own Role rules in that namespace, as the chart guide
// asks of the platform team. Cleanup removes it again.
func (l *live) installGrafanaOperator(chartNS string) string {
	t := l.t
	t.Helper()
	image := os.Getenv("KONSTAPEL_GRAFANA_OPERATOR_IMAGE")
	if !strings.Contains(image, "@sha256:") {
		t.Fatalf("a digest-pinned KONSTAPEL_GRAFANA_OPERATOR_IMAGE is required: %q", image)
	}
	cmd := exec.CommandContext(l.ctx, "bash", filepath.Base(grafanaOperatorScript), "--install")
	cmd.Dir = filepath.Dir(grafanaOperatorScript)
	cmd.Stderr = os.Stderr
	rel, err := cmd.Output()
	if err != nil {
		t.Fatalf("fetch the pinned Grafana Operator manifest: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join("../..", strings.TrimSpace(string(rel))))
	if err != nil {
		t.Fatal(err)
	}
	manifest := string(raw)
	edit := func(old, repl string) {
		if strings.Count(manifest, old) != 1 {
			t.Fatalf("the pinned operator manifest does not contain exactly one %q", old)
		}
		manifest = strings.Replace(manifest, old, repl, 1)
	}
	tag, _, _ := strings.Cut(image, "@")
	edit("image: "+tag+"\n", "image: "+image+"\n")
	edit("        - name: WATCH_NAMESPACE\n          valueFrom:\n            fieldRef:\n              fieldPath: metadata.namespace\n",
		"        - name: WATCH_NAMESPACE\n          value: "+grafanaOperatorNS+","+chartNS+"\n")
	file := filepath.Join(t.TempDir(), "grafana-operator.yaml")
	if err := os.WriteFile(file, []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	// Runs last: the dashboards and the Grafana resource are gone by then, so
	// no finalizer waits for a removed operator.
	t.Cleanup(func() {
		if out, err := l.kubectl("", "delete", "-f", file, "--ignore-not-found", "--wait", "--timeout", "3m"); err != nil {
			t.Errorf("remove the Grafana Operator: %v\n%s", err, out)
		}
	})
	if out, err := l.kubectl("", "apply", "--server-side", "-f", file); err != nil {
		t.Fatalf("install the Grafana Operator: %v\n%s", err, out)
	}
	var own rbacv1.Role
	l.eventually("operator Role", func() (bool, string) {
		err := l.c.Get(l.ctx, client.ObjectKey{Namespace: grafanaOperatorNS, Name: "grafana-operator-permissions"}, &own)
		return err == nil, fmt.Sprint(err)
	})
	role := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Namespace: chartNS, Name: "obs-grafana-operator"}, Rules: own.Rules}
	bind := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: chartNS, Name: "obs-grafana-operator"},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: role.Name},
		Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Namespace: grafanaOperatorNS, Name: "grafana-operator-controller-manager"}}}
	for _, o := range []client.Object{role, bind} {
		if err := l.c.Create(l.ctx, o); err != nil {
			t.Fatal(err)
		}
		o := o
		t.Cleanup(func() { _ = l.c.Delete(l.ctx, o) })
	}
	var running string
	l.waitFor("Grafana Operator ready", 5*time.Minute, func() (bool, string) {
		var d appsv1.Deployment
		if err := l.c.Get(l.ctx, client.ObjectKey{Namespace: grafanaOperatorNS, Name: "grafana-operator-controller-manager"}, &d); err != nil {
			return false, err.Error()
		}
		var pods corev1.PodList
		_ = l.c.List(l.ctx, &pods, client.InNamespace(grafanaOperatorNS), client.MatchingLabels{"app.kubernetes.io/name": "grafana-operator"})
		for _, p := range pods.Items {
			if p.DeletionTimestamp == nil && allReady(p) && p.Spec.Containers[0].Image == image {
				running = p.Status.ContainerStatuses[0].ImageID
				return true, ""
			}
		}
		return false, l.podDiagnostics(grafanaOperatorNS)
	})
	return running
}

// grafanaOperatorDashboards is the Grafana Operator phase of
// TestLiveHelmMonitoring. It starts where grafanaDashboards ends: the release
// delivers ConfigMaps with the UID prefix sidecarPrefix into the folder
// grafanaFolder.
func (l *live) grafanaOperatorDashboards(g *grafanaAPI, chartNS, imageDigest string, bindings []string) {
	t := l.t
	t.Helper()
	start := time.Now()
	operatorImageID := l.installGrafanaOperator(chartNS)

	// 1. A Grafana resource for the Grafana of the 2.3 phase, in the release
	// namespace, with two labels. The operator signs in as the admin user.
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: chartNS, Name: "obs-grafana-admin"},
		StringData: map[string]string{"user": "admin", "password": g.adminPassword}}
	if err := l.c.Create(l.ctx, secret); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.c.Delete(l.ctx, secret) })
	inst := &unstructured.Unstructured{}
	inst.SetGroupVersionKind(grafKind)
	inst.SetNamespace(chartNS)
	inst.SetName(grafanaInstance)
	inst.SetLabels(map[string]string{grafanaInstanceKey: grafanaInstanceVal, grafanaTeamKey: grafanaTeamVal})
	inst.Object["spec"] = map[string]any{"external": map[string]any{"url": "http://grafana." + grafanaNS + ".svc:3000",
		"adminUser":     map[string]any{"name": secret.Name, "key": "user"},
		"adminPassword": map[string]any{"name": secret.Name, "key": "password"}}}
	if err := l.c.Create(l.ctx, inst); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = l.c.Delete(l.ctx, inst)
		l.waitFor("Grafana resource deleted", 2*time.Minute, func() (bool, string) {
			err := l.c.Get(l.ctx, client.ObjectKeyFromObject(inst), inst.DeepCopy())
			return apierrors.IsNotFound(err), fmt.Sprint(err)
		})
	})
	l.waitFor("Grafana resource ready", 3*time.Minute, func() (bool, string) {
		cur := inst.DeepCopy()
		if err := l.c.Get(l.ctx, client.ObjectKeyFromObject(inst), cur); err != nil {
			return false, err.Error()
		}
		stage, _, _ := unstructured.NestedString(cur.Object, "status", "stage")
		st, _, _ := unstructured.NestedString(cur.Object, "status", "stageStatus")
		return stage == "complete" && st == "success", toJSON(cur.Object["status"])
	})
	l.record("grafana-operator", map[string]any{"version": os.Getenv("KONSTAPEL_GRAFANA_OPERATOR_VERSION"), "image": os.Getenv("KONSTAPEL_GRAFANA_OPERATOR_IMAGE"),
		"imageID": operatorImageID, "watchNamespaces": grafanaOperatorNS + "," + chartNS, "instance": "external, " + grafanaNS})

	// Safety net, registered after the operator so that it runs before the
	// operator goes: no GrafanaDashboard of the release may outlive the phase.
	t.Cleanup(func() {
		if len(l.operatorDashboards(chartNS, "konstapel")) > 0 {
			_, _ = l.helm("upgrade", "konstapel", chartArchive(t, "konstapel"), "--namespace", chartNS, "--reuse-values", "--wait", "--timeout", "5m",
				"--set", "dashboards.grafanaOperator.enabled=false")
		}
	})

	main := prefixed(sidecarPrefix)
	upgrade := func(release, chart string, set ...string) {
		args := []string{"upgrade", release, chart, "--namespace", chartNS, "--wait", "--timeout", "5m", "--reuse-values"}
		for _, s := range set {
			args = append(args, "--set", s)
		}
		l.helmRetry(args...)
	}
	mainChart := chartArchive(t, "konstapel")

	// 2. Migration from the sidecar, as docs/charts.md describes it: disable
	// the ConfigMap mode and upgrade, check that Grafana removed the
	// dashboards, then enable the operator mode with the same UID prefix.
	upgrade("konstapel", mainChart, "dashboards.configMap.enabled=false")
	removed := g.waitGone("the sidecar dashboards removed", main...)
	selector := "dashboards.grafanaOperator.instanceSelector.matchLabels." + grafanaInstanceKey + "=" + grafanaInstanceVal
	upgrade("konstapel", mainChart, "dashboards.grafanaOperator.enabled=true", selector, "dashboards.grafanaOperator.folder="+grafanaFolder)
	states := g.waitSynced(chartNS, "konstapel", sidecarPrefix)
	l.record("operator-migration", map[string]any{"from": "configMap", "sidecarRemovedAfterSeconds": removed.Seconds(), "uids": main, "resources": states})

	// 3. Reconciliation: the served dashboards equal the JSON of the
	// resources, are not provisioned, are in the folder, and select the
	// datasource that the chart names; the Grafana resource lists them.
	served := map[string]map[string]any{}
	for _, it := range l.operatorDashboards(chartNS, "konstapel") {
		uid, _, _ := unstructured.NestedString(it.Object, "spec", "uid")
		raw, _, _ := unstructured.NestedString(it.Object, "spec", "json")
		var want map[string]any
		if err := jsonUnmarshal(raw, &want); err != nil {
			t.Fatalf("%s spec.json: %v", it.GetName(), err)
		}
		dash, meta, code := g.dashboard(uid)
		if code != http.StatusOK || meta["provisioned"] == true || meta["folderTitle"] != grafanaFolder {
			t.Fatalf("%s: code %d provisioned=%v folder=%v", uid, code, meta["provisioned"], meta["folderTitle"])
		}
		for _, key := range []string{"panels", "templating", "title"} {
			if !reflect.DeepEqual(dash[key], want[key]) {
				t.Fatalf("%s: field %q differs from the GrafanaDashboard JSON\nserved: %s\nresource: %s", uid, key, clip(toJSON(dash[key]), 400), clip(toJSON(want[key]), 400))
			}
		}
		if dash["uid"] != uid {
			t.Fatalf("served uid %v, want %s", dash["uid"], uid)
		}
		if cur := datasourceCurrent(dash); cur != grafanaDSUID {
			t.Fatalf("%s: datasource variable current value %q, want %q", uid, cur, grafanaDSUID)
		}
		served[strings.TrimPrefix(uid, sidecarPrefix+"-")] = dash
	}
	cur := inst.DeepCopy()
	_ = l.c.Get(l.ctx, client.ObjectKeyFromObject(inst), cur)
	listed, _, _ := unstructured.NestedStringSlice(cur.Object, "status", "dashboards")
	for _, uid := range main {
		if !strings.Contains(strings.Join(listed, " "), uid) {
			t.Fatalf("the Grafana resource does not list %s: %v", uid, listed)
		}
	}
	l.record("operator-reconciliation", map[string]any{"servedEqualToResourceJSON": true, "provisioned": false, "folder": grafanaFolder,
		"datasourceCurrent": grafanaDSUID, "instanceStatusDashboards": listed})

	// 4. Datasource resolution and representative panels: every panel query
	// of the served dashboards through the datasource, data in the panels
	// that a healthy controller fills, and the browser view of the overview.
	all := map[string]string{"job": ".*", "namespace": ".*", "binding": ".*", "cluster": ".*"}
	rows := map[string]map[string]panelResult{}
	for _, name := range dashboardNames {
		rows[name] = g.sweep("operator "+name, served[name], all)
	}
	g.expectData("assessment-overview", rows["assessment-overview"], "Metrics scrape", "Assessment projection", "Current: bindings by status",
		"Current: check instances by state", "Current: status per binding", "Current evidence: time until expiry")
	g.expectData("operational-health", rows["operational-health"], "Metrics scrape", "Domain projection ready", "Binding conditions",
		"Capabilities", "Assessment interval", "Publications pending")
	g.browserSmoke(g.cdp, sidecarPrefix+"-assessment-overview", served["assessment-overview"], all, bindings)
	l.record("operator-panels", map[string]any{"rows": map[string]any{dashboardNames[0]: rowsOf(rows[dashboardNames[0]]), dashboardNames[1]: rowsOf(rows[dashboardNames[1]])}})

	// 5. Upgrades of the release. With the same values nothing changes: the
	// names, generations and Grafana versions stay. A content change
	// (dashboards.cluster) keeps the names and UIDs and updates the
	// dashboards in place.
	before, beforeV := gdStates(l.operatorDashboards(chartNS, "konstapel")), g.versions(main...)
	upgrade("konstapel", mainChart)
	time.Sleep(20 * time.Second)
	after, afterV := gdStates(l.operatorDashboards(chartNS, "konstapel")), g.versions(main...)
	if !reflect.DeepEqual(namesGens(before), namesGens(after)) || !reflect.DeepEqual(beforeV, afterV) {
		t.Fatalf("an upgrade with the same values changed the dashboards: %v %v -> %v %v", before, beforeV, after, afterV)
	}
	upgrade("konstapel", mainChart, "dashboards.cluster="+clusterLabel)
	var changed map[string]gdState
	l.waitFor("dashboards with the cluster form", 3*time.Minute, func() (bool, string) {
		changed = gdStates(l.operatorDashboards(chartNS, "konstapel"))
		for _, uid := range main {
			if changed[uid].Name != before[uid].Name || changed[uid].Generation != before[uid].Generation+1 || changed[uid].Synced != "True" {
				return false, toJSON(changed)
			}
			d, _, code := g.dashboard(uid)
			if code != http.StatusOK || !hasVariable(d, "cluster") {
				return false, uid + " has no cluster variable yet"
			}
		}
		return true, ""
	})
	clusterV := g.versions(main...)
	for _, name := range dashboardNames {
		g.sweep("operator cluster form "+name, g.dashboardOrFatal(sidecarPrefix+"-"+name), all)
	}
	l.record("operator-upgrade", map[string]any{"sameValues": "names, generations and Grafana versions unchanged", "versions": afterV,
		"clusterForm": map[string]any{"names": namesGens(changed), "versions": clusterV}})

	// 6. A second release in the same namespace and the same folder. A second
	// runtime release cannot install in this cluster (the chart's
	// cluster-scoped objects have fixed names), so its chart copy keeps only
	// the dashboard template. Its default UID prefix is its release name.
	second := dashboardOnlyChart(t, "")
	secondSet := []string{"--namespace", chartNS, "--wait", "--timeout", "3m", "--set", "image.digest=" + imageDigest,
		"--set", "dashboards.datasource.uid=" + grafanaDSUID, "--set", "dashboards.grafanaOperator.enabled=true",
		"--set", selector, "--set", "dashboards.grafanaOperator.folder=" + grafanaFolder}
	l.helmRetry(append([]string{"install", secondRelease, second}, secondSet...)...)
	t.Cleanup(func() { _, _ = l.helm("uninstall", secondRelease, "--namespace", chartNS, "--wait") })
	other := prefixed(secondRelease)
	secondStates := g.waitSynced(chartNS, secondRelease, secondRelease)
	var titles []string
	for _, uid := range append(append([]string{}, main...), other...) {
		d, meta, _ := g.dashboard(uid)
		if meta["folderTitle"] != grafanaFolder {
			t.Fatalf("%s: folder %v", uid, meta["folderTitle"])
		}
		titles = append(titles, str(d["title"]))
	}
	if v := g.versions(main...); !reflect.DeepEqual(v, clusterV) {
		t.Fatalf("the second release changed the dashboards of the first: %v -> %v", clusterV, v)
	}
	l.record("operator-two-releases", map[string]any{"releases": []string{"konstapel", secondRelease}, "uids": append(append([]string{}, main...), other...),
		"titles": titles, "folder": grafanaFolder, "resources": secondStates})

	// 7. The upgrade path of a release: a new chart version, app version
	// and image digest change labels only. Names, generations and Grafana
	// versions stay.
	bumped := dashboardOnlyChart(t, "99.0.0")
	bumpDigest := "sha256:" + strings.Repeat("b", 64)
	beforeB, beforeBV := gdStates(l.operatorDashboards(chartNS, secondRelease)), g.versions(other...)
	upgrade(secondRelease, bumped, "image.digest="+bumpDigest)
	time.Sleep(20 * time.Second)
	afterB, afterBV := gdStates(l.operatorDashboards(chartNS, secondRelease)), g.versions(other...)
	if !reflect.DeepEqual(namesGens(beforeB), namesGens(afterB)) || !reflect.DeepEqual(beforeBV, afterBV) {
		t.Fatalf("a chart version and image upgrade changed the dashboards: %v %v -> %v %v", beforeB, beforeBV, afterB, afterBV)
	}
	for _, it := range l.operatorDashboards(chartNS, secondRelease) {
		if v := it.GetLabels()["app.kubernetes.io/version"]; v != "99.0.0" {
			t.Fatalf("%s: version label %q after the upgrade, want 99.0.0", it.GetName(), v)
		}
	}
	l.record("operator-version-upgrade", map[string]any{"chartVersion": "99.0.0", "appVersion": "99.0.0", "imageDigest": bumpDigest, "names": namesGens(afterB), "versions": afterBV})

	// 8. Open question 7: only the instance selector changes (one more label
	// of the same Grafana resource). The UID and the Grafana instance stay.
	// The chart renames the resources, so Helm creates the new ones and
	// deletes the old ones. The old resource's finalizer deletes the UID in
	// Grafana. Whether the new resource's dashboard survives depends on the
	// order in which the operator handles the two, so the phase records what
	// Grafana serves and does not assert it. compatibility.md has the result.
	mainV := g.versions(main...)
	upgrade(secondRelease, bumped, "dashboards.grafanaOperator.instanceSelector.matchLabels."+grafanaTeamKey+"="+grafanaTeamVal)
	timeline := g.observe(60*time.Second, append(append([]string{}, other...), main...)...)
	q7 := gdStates(l.operatorDashboards(chartNS, secondRelease))
	missing := []string{}
	for _, uid := range other {
		if _, _, code := g.dashboard(uid); code != http.StatusOK {
			missing = append(missing, uid)
		}
	}
	l.record("operator-selector-change-in-place", map[string]any{"change": "instanceSelector.matchLabels." + grafanaTeamKey + " added, same Grafana resource, same UIDs",
		"timeline": timeline, "missingAfter60s": missing, "resources": q7, "resyncPeriod": "operator default (10m)"})
	if v := g.versions(main...); !reflect.DeepEqual(v, mainV) {
		t.Fatalf("the second release's selector change touched the first release's dashboards: %v -> %v", mainV, v)
	}

	// 9. The documented route for such a change: disable and upgrade, then
	// enable with the new value and upgrade. The dashboards come back and stay.
	upgrade(secondRelease, bumped, "dashboards.grafanaOperator.enabled=false")
	disabled := g.waitGone("the second release's dashboards removed after disable", other...)
	l.waitNoOperatorDashboards("the second release's GrafanaDashboard resources removed after disable", chartNS, secondRelease)
	upgrade(secondRelease, bumped, "dashboards.grafanaOperator.enabled=true",
		"dashboards.grafanaOperator.instanceSelector.matchExpressions[0].key="+grafanaTeamKey,
		"dashboards.grafanaOperator.instanceSelector.matchExpressions[0].operator=Exists")
	routeStates := g.waitSynced(chartNS, secondRelease, secondRelease)
	steady := g.observe(30*time.Second, other...)
	if len(steady) != 1 || !strings.Contains(steady[0], "200 200") {
		t.Fatalf("the dashboards did not stay after the disable and enable route: %v", steady)
	}
	l.record("operator-selector-change-route", map[string]any{"removedAfterDisableSeconds": disabled.Seconds(), "resources": routeStates, "timeline": steady})

	// 10. Uninstall of a release removes its resources and its dashboards and
	// leaves the other release's dashboards as they are.
	l.helmRetry("uninstall", secondRelease, "--namespace", chartNS, "--wait", "--timeout", "3m")
	uninstalled := g.waitGone("the second release's dashboards removed after uninstall", other...)
	l.waitNoOperatorDashboards("the second release's GrafanaDashboard resources removed after uninstall", chartNS, secondRelease)
	if v := g.versions(main...); !reflect.DeepEqual(v, mainV) {
		t.Fatalf("the uninstall of the second release touched the first release's dashboards: %v -> %v", mainV, v)
	}
	l.record("operator-uninstall", map[string]any{"release": secondRelease, "removedAfterSeconds": uninstalled.Seconds(), "otherReleaseUnchanged": true})

	// 11. Disable on the first release: its resources and dashboards go. The
	// dashboards that the chart does not own (the manual import and the escape
	// probe of the 2.3 phase) stay.
	unrelated := []string{dashboardUID(dashboardNames[0]), dashboardUID(dashboardNames[1]), "konstapel-escape-probe"}
	unrelatedV := g.versions(unrelated...)
	upgrade("konstapel", mainChart, "dashboards.grafanaOperator.enabled=false")
	off := g.waitGone("the first release's dashboards removed after disable", main...)
	l.waitNoOperatorDashboards("the first release's GrafanaDashboard resources removed after disable", chartNS, "konstapel")
	if v := g.versions(unrelated...); !reflect.DeepEqual(v, unrelatedV) {
		t.Fatalf("disable changed dashboards that the chart does not own: %v -> %v", unrelatedV, v)
	}
	// The operator deletes a folder that it named by title when the folder is
	// empty. The record shows what is left.
	code, body, _ := g.do(http.MethodGet, "/api/search?type=dash-folder&query="+grafanaFolder, nil)
	l.record("operator-disable", map[string]any{"removedAfterSeconds": off.Seconds(), "unrelatedUnchanged": unrelated,
		"folderSearch": fmt.Sprint(code, " ", clip(string(body), 300)), "phaseSeconds": time.Since(start).Seconds()})
}

// observe polls the UIDs once a second for d and returns each change of the
// served status codes, with the second at which it was seen.
func (g *grafanaAPI) observe(d time.Duration, uids ...string) []string {
	var out []string
	last := ""
	start := time.Now()
	for time.Since(start) < d {
		var codes []string
		for _, uid := range uids {
			_, _, code := g.dashboard(uid)
			codes = append(codes, fmt.Sprint(code))
		}
		now := strings.Join(codes, " ")
		if now != last {
			out = append(out, fmt.Sprintf("t+%ds %s: %s", int(time.Since(start).Seconds()), strings.Join(uids, ","), now))
			last = now
		}
		time.Sleep(time.Second)
	}
	return out
}

// dashboardOnlyChart copies the runtime chart and keeps only the dashboard
// template and the helpers, optionally with another chart and app version.
func dashboardOnlyChart(t *testing.T, version string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "konstapel")
	if err := os.CopyFS(dir, os.DirFS(chartDir(t, "konstapel"))); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "templates"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "_helpers.tpl" && e.Name() != "dashboards.yaml" {
			if err := os.RemoveAll(filepath.Join(dir, "templates", e.Name())); err != nil {
				t.Fatal(err)
			}
		}
	}
	if version != "" {
		meta := filepath.Join(dir, "Chart.yaml")
		raw, _ := os.ReadFile(meta)
		lines := strings.Split(string(raw), "\n")
		for i, line := range lines {
			switch {
			case strings.HasPrefix(line, "version: "):
				lines[i] = "version: " + version
			case strings.HasPrefix(line, "appVersion: "):
				lines[i] = "appVersion: " + strconvQuote(version)
			}
		}
		if err := os.WriteFile(meta, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func strconvQuote(s string) string { return `"` + s + `"` }

func namesGens(m map[string]gdState) map[string]string {
	out := map[string]string{}
	for uid, s := range m {
		out[uid] = fmt.Sprintf("%s@%d", s.Name, s.Generation)
	}
	return out
}

func datasourceCurrent(dash map[string]any) string {
	tm, _ := dash["templating"].(map[string]any)
	for _, v := range asList(tm["list"]) {
		if vm, _ := v.(map[string]any); vm["name"] == "datasource" {
			cur, _ := vm["current"].(map[string]any)
			return str(cur["value"])
		}
	}
	return ""
}

func hasVariable(dash map[string]any, name string) bool {
	tm, _ := dash["templating"].(map[string]any)
	for _, v := range asList(tm["list"]) {
		if vm, _ := v.(map[string]any); vm["name"] == name {
			return true
		}
	}
	return false
}

func jsonUnmarshal(s string, into any) error { return json.Unmarshal([]byte(s), into) }
