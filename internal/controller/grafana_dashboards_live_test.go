//go:build live

package controller

// Live Grafana acceptance (add-grafana-dashboards 2.3). A real Grafana and the
// k8s-sidecar, both at the pins of scripts/runtime.env, provision the
// dashboards that the runtime chart renders into ConfigMaps. Grafana queries
// the acceptance Prometheus, which scrapes the real controller. The phase runs
// inside TestLiveHelmMonitoring (grafanaDashboards) so that it shares that
// test's release, Prometheus and bindings and adds no cluster, group or job.
//
// It checks: sidecar provisioning (folder annotation, source equivalence,
// deletion), the datasource, every panel query through /api/ds/query (with the
// All selection, a real selection, and a binding that does not exist), the
// manual import steps of docs/charts.md exactly as written, Grafana's escaping
// of regular-expression metacharacters in selected values, and a headless
// Chromium that loads each dashboard and reads units, labels and "No data".
// Grafana runs with anonymous access in a disposable namespace that only a
// port-forward reaches, so no credential or token exists to retain.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// The canonical dashboards and the guide whose manual-import steps this
	// phase runs. The paths are literal so that the PR scope map knows that
	// this live test reads them.
	dashboardSourcesDir = "../../charts/konstapel/dashboards"
	chartGuidePath      = "../../docs/charts.md"

	grafanaNS      = "obs-grafana"
	grafanaDSUID   = "konstapel-prom"
	grafanaFolder  = "Konstapel"
	sidecarPrefix  = "konstapel-sidecar"
	grafanaProbeUI = "konstapel-sidecar-probe"
	clusterLabel   = "kube_cluster"
)

var dashboardNames = []string{"assessment-overview", "operational-health"}

type gPanel struct {
	Type, Title string
	Unit        string
	Mappings    []map[string]any
	Targets     []map[string]any
}

func panelsOf(dash map[string]any) []gPanel {
	var out []gPanel
	var walk func(list any)
	walk = func(list any) {
		items, _ := list.([]any)
		for _, it := range items {
			m, _ := it.(map[string]any)
			p := gPanel{Type: str(m["type"]), Title: str(m["title"])}
			if fc, ok := m["fieldConfig"].(map[string]any); ok {
				if d, ok := fc["defaults"].(map[string]any); ok {
					p.Unit = str(d["unit"])
					for _, mp := range asList(d["mappings"]) {
						if mm, ok := mp.(map[string]any); ok {
							p.Mappings = append(p.Mappings, mm)
						}
					}
				}
			}
			for _, tg := range asList(m["targets"]) {
				if tm, ok := tg.(map[string]any); ok {
					p.Targets = append(p.Targets, tm)
				}
			}
			out = append(out, p)
			walk(m["panels"])
		}
	}
	walk(dash["panels"])
	return out
}

func str(v any) string { s, _ := v.(string); return s }

func asList(v any) []any { l, _ := v.([]any); return l }

// grafanaAPI is the HTTP API of the test Grafana behind a port-forward.
type grafanaAPI struct {
	l    *live
	base string
	c    *http.Client
	// cdp is the DevTools address of the browser pod. adminPassword is the
	// random password of the Grafana admin user, for the Grafana Operator
	// (add-grafana-dashboards 2.4). It exists only in the disposable cluster
	// and is never recorded.
	cdp, adminPassword string
}

func (g *grafanaAPI) do(method, path string, body any) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, g.base+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, nil
}

// dashboard returns the dashboard model and meta that Grafana serves for uid.
func (g *grafanaAPI) dashboard(uid string) (map[string]any, map[string]any, int) {
	code, b, err := g.do(http.MethodGet, "/api/dashboards/uid/"+uid, nil)
	if err != nil || code != http.StatusOK {
		return nil, nil, code
	}
	var r struct {
		Dashboard map[string]any `json:"dashboard"`
		Meta      map[string]any `json:"meta"`
	}
	if json.Unmarshal(b, &r) != nil {
		return nil, nil, 0
	}
	return r.Dashboard, r.Meta, code
}

type panelResult struct {
	Rows   int
	Values []float64
	Err    string
}

// query runs one target through /api/ds/query as Grafana's own frontend does.
func (g *grafanaAPI) query(target map[string]any, expr string) panelResult {
	q := map[string]any{}
	for k, v := range target {
		q[k] = v
	}
	q["datasource"] = map[string]any{"type": "prometheus", "uid": grafanaDSUID}
	q["expr"] = expr
	q["instant"], q["range"] = true, false
	q["intervalMs"], q["maxDataPoints"] = 15000, 1000
	code, b, err := g.do(http.MethodPost, "/api/ds/query", map[string]any{"queries": []any{q}, "from": "now-5m", "to": "now"})
	if err != nil {
		return panelResult{Err: err.Error()}
	}
	var r struct {
		Results map[string]struct {
			Status int    `json:"status"`
			Error  string `json:"error"`
			Frames []struct {
				Data struct {
					Values [][]any `json:"values"`
				} `json:"data"`
			} `json:"frames"`
		} `json:"results"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return panelResult{Err: fmt.Sprintf("%d %s", code, b)}
	}
	res := r.Results[str(q["refId"])]
	out := panelResult{}
	if code != http.StatusOK || res.Status != http.StatusOK || res.Error != "" {
		out.Err = fmt.Sprintf("http %d status %d %s %s", code, res.Status, res.Error, clip(string(b), 300))
	}
	for _, f := range res.Frames {
		if len(f.Data.Values) == 0 {
			continue
		}
		out.Rows += len(f.Data.Values[0])
		if len(f.Data.Values) > 1 {
			for _, v := range f.Data.Values[len(f.Data.Values)-1] {
				if x, ok := v.(float64); ok {
					out.Values = append(out.Values, x)
				}
			}
		}
	}
	return out
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// expand replaces the dashboard variables as Grafana does for a selection of
// All or a single value of a multi-value Prometheus variable. Values are
// already escaped by the caller.
func expand(expr string, vars map[string]string) (string, error) {
	for name, v := range vars {
		expr = strings.ReplaceAll(expr, "${"+name+"}", v)
		expr = regexp.MustCompile(`\$`+regexp.QuoteMeta(name)+`\b`).ReplaceAllLiteralString(expr, v)
	}
	if i := strings.Index(expr, "$"); i >= 0 {
		return "", fmt.Errorf("unreplaced variable in %q", clip(expr[i:], 40))
	}
	return expr, nil
}

// sweep queries every panel target of dash with vars and returns rows per panel.
func (g *grafanaAPI) sweep(label string, dash map[string]any, vars map[string]string) map[string]panelResult {
	t := g.l.t
	t.Helper()
	out := map[string]panelResult{}
	for _, p := range panelsOf(dash) {
		for i, tg := range p.Targets {
			expr, err := expand(str(tg["expr"]), vars)
			if err != nil {
				t.Fatalf("%s panel %q: %v", label, p.Title, err)
			}
			r := g.query(tg, expr)
			if r.Err != "" {
				t.Fatalf("%s panel %q target %d: query error: %s\nexpr: %s", label, p.Title, i, r.Err, expr)
			}
			out[p.Title] = r
		}
	}
	return out
}

func rowsOf(m map[string]panelResult) map[string]int {
	out := map[string]int{}
	for k, v := range m {
		out[k] = v.Rows
	}
	return out
}

// quoteRegexpValue escapes a Prometheus label value for the vars of expand,
// as Grafana's Prometheus datasource does for a selected value of a
// multi-value variable.
func quoteRegexpValue(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\\\`)
	return regexp.MustCompile(`[$^*{}\[\]'+?.()|]`).ReplaceAllStringFunc(v, func(c string) string { return `\\` + c })
}

func grafanaObjects(chartNS, image, sidecarImage, browserImage, adminPassword string) (objs []client.Object) {
	meta := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Namespace: grafanaNS} }
	one := int64(472)
	yes := true
	podSec := &corev1.PodSecurityContext{RunAsUser: &one, RunAsGroup: &one, FSGroup: &one, RunAsNonRoot: &yes}
	env := func(kv ...string) (out []corev1.EnvVar) {
		for i := 0; i < len(kv); i += 2 {
			out = append(out, corev1.EnvVar{Name: kv[i], Value: kv[i+1]})
		}
		return out
	}
	objs = append(objs,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: grafanaNS}},
		&corev1.ServiceAccount{ObjectMeta: meta("grafana")},
		&corev1.Secret{ObjectMeta: meta("grafana-admin"), StringData: map[string]string{"password": adminPassword}},
		// The chart adds no RBAC, so the sidecar's read access is the platform
		// team's job; this Role is what the guide asks for.
		&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "obs-grafana-sidecar", Namespace: chartNS},
			Rules: []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"configmaps"}, Verbs: []string{"get", "list", "watch"}}}},
		&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "obs-grafana-sidecar", Namespace: chartNS},
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "obs-grafana-sidecar"},
			Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Namespace: grafanaNS, Name: "grafana"}}},
		// The file provider must poll. With updateIntervalSeconds of 10 or
		// less, Grafana (13.4.0, pkg/services/provisioning/dashboards
		// FileReader.pollChanges) replaces polling with an fsnotify watch and
		// never rescans on a timer. The sidecar creates the folder directory
		// and writes the files into it at once, and a file written before the
		// watch covers that directory (or between the startup walk and the
		// watch) sends no event that Grafana sees. The dashboard then stays 404
		// for the life of the pod. Above 10, Grafana walks the directory on
		// every tick, so a missed write is loaded at the next tick.
		&corev1.ConfigMap{ObjectMeta: meta("grafana-provisioning"), Data: map[string]string{
			"datasources.yaml": "apiVersion: 1\ndatasources:\n- name: Konstapel Prometheus\n  uid: " + grafanaDSUID + "\n  type: prometheus\n  access: proxy\n  url: http://prometheus-operated.obs-monitoring.svc:9090\n  isDefault: false\n",
			"providers.yaml":   "apiVersion: 1\nproviders:\n- name: sidecar\n  type: file\n  disableDeletion: false\n  updateIntervalSeconds: 15\n  allowUiUpdates: false\n  options:\n    path: /var/lib/grafana-dashboards\n    foldersFromFilesStructure: true\n",
		}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "grafana", Namespace: grafanaNS, Labels: map[string]string{"app": "grafana"}},
			Spec: corev1.PodSpec{ServiceAccountName: "grafana", SecurityContext: podSec,
				Containers: []corev1.Container{{
					Name: "grafana", Image: image, Ports: []corev1.ContainerPort{{ContainerPort: 3000}},
					Env: append(env("GF_AUTH_ANONYMOUS_ENABLED", "true", "GF_AUTH_ANONYMOUS_ORG_ROLE", "Admin",
						"GF_PLUGINS_PREINSTALL_DISABLED", "true", "GF_ANALYTICS_REPORTING_ENABLED", "false",
						"GF_ANALYTICS_CHECK_FOR_UPDATES", "false", "GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES", "false", "GF_NEWS_NEWS_FEED_ENABLED", "false"),
						// The Grafana Operator signs in as the admin user (task 2.4).
						corev1.EnvVar{Name: "GF_SECURITY_ADMIN_PASSWORD", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
							LocalObjectReference: corev1.LocalObjectReference{Name: "grafana-admin"}, Key: "password"}}}),
					ReadinessProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/api/health", Port: intstr.FromInt32(3000)}}},
					VolumeMounts: []corev1.VolumeMount{
						{Name: "dashboards", MountPath: "/var/lib/grafana-dashboards"},
						{Name: "provisioning", MountPath: "/etc/grafana/provisioning/datasources/datasources.yaml", SubPath: "datasources.yaml"},
						{Name: "provisioning", MountPath: "/etc/grafana/provisioning/dashboards/providers.yaml", SubPath: "providers.yaml"}},
				}, {
					Name: "sidecar", Image: sidecarImage,
					Env: env("LABEL", "grafana_dashboard", "LABEL_VALUE", "1", "FOLDER", "/var/lib/grafana-dashboards", "FOLDER_ANNOTATION", "grafana_folder",
						"NAMESPACE", chartNS, "RESOURCE", "configmap"),
					VolumeMounts: []corev1.VolumeMount{{Name: "dashboards", MountPath: "/var/lib/grafana-dashboards"}},
				}},
				Volumes: []corev1.Volume{
					{Name: "dashboards", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
					{Name: "provisioning", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "grafana-provisioning"}}}}}}},
		&corev1.Service{ObjectMeta: meta("grafana"), Spec: corev1.ServiceSpec{Selector: map[string]string{"app": "grafana"},
			Ports: []corev1.ServicePort{{Port: 3000, TargetPort: intstr.FromInt32(3000)}}}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "browser", Namespace: grafanaNS, Labels: map[string]string{"app": "browser"}},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{
				Name: "chromium", Image: browserImage, Args: []string{"--remote-allow-origins=*"}, Ports: []corev1.ContainerPort{{ContainerPort: 9222}},
				Resources:    corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("512Mi")}},
				VolumeMounts: []corev1.VolumeMount{{Name: "shm", MountPath: "/dev/shm"}},
			}}, Volumes: []corev1.Volume{{Name: "shm", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory, SizeLimit: resource.NewQuantity(512<<20, resource.BinarySI)}}}}}},
		&corev1.Service{ObjectMeta: meta("browser"), Spec: corev1.ServiceSpec{Selector: map[string]string{"app": "browser"},
			Ports: []corev1.ServicePort{{Port: 9222, TargetPort: intstr.FromInt32(9222)}}}},
	)
	return objs
}

// guideBlock returns the shell block of docs/charts.md that renders the
// cluster form (the first fenced block that runs helm template and yq).
func guideBlock(t interface {
	Helper()
	Fatalf(string, ...any)
}) string {
	t.Helper()
	b, err := os.ReadFile(chartGuidePath)
	if err != nil {
		t.Fatalf("%v", err)
	}
	for _, blk := range strings.Split(string(b), "```sh\n")[1:] {
		code, _, _ := strings.Cut(blk, "```")
		if strings.Contains(code, "helm template konstapel charts/konstapel") && strings.Contains(code, "yq -r") {
			return code
		}
	}
	t.Fatalf("no manual-import shell block in %s", chartGuidePath)
	return ""
}

// grafanaDashboards is the Grafana phase of TestLiveHelmMonitoring. chartNS is
// the release namespace, imageDigest the digest of the controller image and
// bindings the names of the bindings that exist (baseline state). It returns
// the Grafana and browser that stay up for the Grafana Operator phase.
func (l *live) grafanaDashboards(chartNS, imageDigest string, bindings []string) *grafanaAPI {
	t := l.t
	t.Helper()
	grafanaImage, sidecarImage, browserImage := os.Getenv("KONSTAPEL_GRAFANA_IMAGE"), os.Getenv("KONSTAPEL_GRAFANA_SIDECAR_IMAGE"), os.Getenv("KONSTAPEL_BROWSER_IMAGE")
	for _, img := range []string{grafanaImage, sidecarImage, browserImage} {
		if !strings.Contains(img, "@sha256:") {
			t.Fatalf("pinned Grafana, sidecar and browser images are required: %q %q %q", grafanaImage, sidecarImage, browserImage)
		}
	}
	grafanaRef, _, _ := strings.Cut(grafanaImage, "@")
	grafanaVersion := grafanaRef[strings.LastIndex(grafanaRef, ":")+1:]

	// 1. The chart delivers the dashboards as ConfigMaps for the sidecar. The
	// UID prefix differs from the release's default so that the manual import
	// below can use the canonical UIDs in the same Grafana.
	upgrade := []string{"upgrade", "konstapel", chartArchive(t, "konstapel"), "--namespace", chartNS, "--wait", "--timeout", "5m", "--reuse-values",
		"--set", "dashboards.datasource.uid=" + grafanaDSUID, "--set", "dashboards.uidPrefix=" + sidecarPrefix,
		"--set", "dashboards.configMap.enabled=true", "--set", "dashboards.configMap.folder=" + grafanaFolder}
	// A failed Helm upgrade is retried: the API server of the disposable
	// cluster can drop connections while the controllers and Prometheus load it.
	var out string
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if out, err = l.helm(upgrade...); err == nil {
			break
		}
		time.Sleep(10 * time.Second)
	}
	if err != nil {
		t.Fatalf("upgrade with dashboards: %v\n%s", err, out)
	}
	var cms corev1.ConfigMapList
	if err := l.c.List(l.ctx, &cms, client.InNamespace(chartNS), client.MatchingLabels{"grafana_dashboard": "1"}); err != nil || len(cms.Items) != 2 {
		t.Fatalf("dashboard ConfigMaps: %v %d", err, len(cms.Items))
	}
	rendered := map[string]map[string]any{}
	for _, cm := range cms.Items {
		for k, v := range cm.Data {
			var d map[string]any
			if err := json.Unmarshal([]byte(v), &d); err != nil {
				t.Fatalf("%s: %v", k, err)
			}
			rendered[strings.TrimSuffix(k, ".json")] = d
		}
	}

	// 2. Grafana, the sidecar and the browser, with test-owned RBAC.
	adminPassword := randomPassword(t)
	objs := grafanaObjects(chartNS, grafanaImage, sidecarImage, browserImage, adminPassword)
	for _, o := range objs {
		// A new namespace gets its default ServiceAccount a moment after it exists.
		l.eventually(fmt.Sprintf("create %T", o), func() (bool, string) {
			err := l.c.Create(l.ctx, o)
			return err == nil, fmt.Sprint(err)
		})
		o := o
		t.Cleanup(func() { _ = l.c.Delete(l.ctx, o) })
	}
	l.waitFor("Grafana and browser pods", 20*time.Minute, func() (bool, string) {
		var pods corev1.PodList
		_ = l.c.List(l.ctx, &pods, client.InNamespace(grafanaNS))
		ready := 0
		for _, p := range pods.Items {
			if p.Status.Phase == corev1.PodRunning && allReady(p) {
				ready++
			}
		}
		return ready == 2, l.podDiagnostics(grafanaNS)
	})
	g := &grafanaAPI{l: l, base: "http://" + l.portForward(grafanaNS, "service/grafana", 3000), c: &http.Client{Timeout: 30 * time.Second}, adminPassword: adminPassword}
	var health struct {
		Version  string `json:"version"`
		Database string `json:"database"`
	}
	l.waitFor("Grafana health", 2*time.Minute, func() (bool, string) {
		code, b, err := g.do(http.MethodGet, "/api/health", nil)
		return err == nil && code == 200 && json.Unmarshal(b, &health) == nil && health.Database == "ok", fmt.Sprint(code, err, string(b))
	})
	if health.Version != grafanaVersion {
		t.Fatalf("Grafana runs %q, the pin is %q", health.Version, grafanaVersion)
	}
	var sidecarPod corev1.Pod
	_ = l.c.Get(l.ctx, client.ObjectKey{Namespace: grafanaNS, Name: "grafana"}, &sidecarPod)
	sidecarRunning := ""
	for _, s := range sidecarPod.Status.ContainerStatuses {
		if s.Name == "sidecar" {
			sidecarRunning = s.ImageID
		}
	}
	l.record("grafana", map[string]any{"grafanaVersion": health.Version, "grafanaImage": grafanaImage, "sidecarImage": sidecarImage, "sidecarImageID": sidecarRunning, "browserImage": browserImage})

	// 3. The datasource of the provisioning file reaches the real Prometheus.
	l.waitFor("datasource health", 2*time.Minute, func() (bool, string) {
		code, b, err := g.do(http.MethodGet, "/api/datasources/uid/"+grafanaDSUID+"/health", nil)
		return err == nil && code == 200, fmt.Sprint(code, err, string(b))
	})

	// 4. The sidecar provisions both dashboards into the annotated folder,
	// equal to what the chart rendered, with the datasource UID as the current
	// value of the datasource variable.
	served := map[string]map[string]any{}
	for _, name := range dashboardNames {
		uid := sidecarPrefix + "-" + name
		var dash, meta map[string]any
		l.waitFor("sidecar provisioning of "+uid, 4*time.Minute, func() (bool, string) {
			var code int
			dash, meta, code = g.dashboard(uid)
			return code == 200, fmt.Sprint(code)
		})
		if meta["provisioned"] != true || meta["folderTitle"] != grafanaFolder {
			t.Fatalf("%s: provisioned=%v folder=%v", uid, meta["provisioned"], meta["folderTitle"])
		}
		for _, key := range []string{"panels", "templating", "title", "uid"} {
			if !reflect.DeepEqual(dash[key], rendered[name][key]) {
				t.Fatalf("%s: field %q differs from the chart ConfigMap\nserved: %s\nrendered: %s", uid, key, clip(toJSON(dash[key]), 400), clip(toJSON(rendered[name][key]), 400))
			}
		}
		current := ""
		for _, v := range asList(dash["templating"].(map[string]any)["list"]) {
			if vm := v.(map[string]any); vm["name"] == "datasource" {
				current = str(vm["current"].(map[string]any)["value"])
			}
		}
		if current != grafanaDSUID {
			t.Fatalf("%s: datasource variable current value %q, want the provisioned UID %q", uid, current, grafanaDSUID)
		}
		served[name] = dash
	}
	l.record("sidecar-provisioning", map[string]any{"uids": []string{sidecarPrefix + "-" + dashboardNames[0], sidecarPrefix + "-" + dashboardNames[1]}, "folder": grafanaFolder, "provisioned": true, "panelsAndTemplatingEqualToChart": true})

	// 5. Every panel query, through the datasource, against real controller
	// series: All (the dashboard default), a real selection and a binding that
	// does not exist.
	selected := obsSched
	all := map[string]string{"job": ".*", "namespace": ".*", "binding": ".*", "cluster": ".*"}
	one := map[string]string{"job": "konstapel-controller-metrics", "namespace": chartNS, "binding": quoteRegexpValue(selected), "cluster": ".*"}
	none := map[string]string{"job": ".*", "namespace": ".*", "binding": "no-such-binding", "cluster": ".*"}
	allRows := map[string]map[string]panelResult{}
	for _, name := range dashboardNames {
		allRows[name] = g.sweep(name+" All", served[name], all)
		sel := g.sweep(name+" selection", served[name], one)
		empty := g.sweep(name+" absent binding", served[name], none)
		for _, p := range panelsOf(served[name]) {
			for _, tg := range p.Targets {
				if strings.Contains(str(tg["expr"]), "$binding") && empty[p.Title].Rows != 0 {
					t.Fatalf("%s %q: a binding that does not exist returns %d rows, want none (absent data must stay No data)", name, p.Title, empty[p.Title].Rows)
				}
			}
		}
		l.record("panel-queries-"+name, map[string]any{"rowsAll": rowsOf(allRows[name]), "rowsSelection": rowsOf(sel), "rowsAbsentBinding": rowsOf(empty)})
	}
	g.expectData("assessment-overview", allRows["assessment-overview"], "Metrics scrape", "Assessment projection", "Current: bindings by status",
		"Current: check instances by state", "Current: status per binding", "Current: completeness per binding", "Latest closed: bindings by status (historical)",
		"Current: age of oldest evaluation", "Current evidence: time until expiry")
	g.expectData("operational-health", allRows["operational-health"], "Metrics scrape", "Domain enabled", "Domain projection ready", "Domain projection age",
		"Binding conditions", "Capabilities", "Assessment interval", "Evidence age limit", "Publications pending", "Cleanup pending")

	// 6. The browser: units, labels and "No data" as a person sees them.
	cdp := l.portForward(grafanaNS, "service/browser", 9222)
	g.cdp = cdp
	for _, name := range dashboardNames {
		g.browserSmoke(cdp, sidecarPrefix+"-"+name, served[name], all, bindings)
	}

	// 7. Escaping of selected values.
	g.escapeProbe(cdp)

	// 8. The sidecar removes a dashboard whose ConfigMap is deleted.
	g.sidecarDeletion(chartNS)

	// 9. Manual import, step by step as docs/charts.md describes it.
	g.manualImport(chartNS, imageDigest)
	return g
}

// expectData requires data for panels that must have it with a healthy
// controller and the baseline bindings.
func (g *grafanaAPI) expectData(name string, rows map[string]panelResult, titles ...string) {
	for _, title := range titles {
		r, ok := rows[title]
		if !ok {
			g.l.t.Fatalf("%s: no panel %q", name, title)
		}
		if r.Rows == 0 {
			g.l.t.Fatalf("%s: panel %q has no data with a healthy controller", name, title)
		}
	}
}

var (
	durationText = regexp.MustCompile(`(?i)\d\s*(ns|µs|ms|s|sec|min|hour|day|week|year)s?\b`)
	epochDigits  = regexp.MustCompile(`\d{7,}`)
)

// browserSmoke loads the dashboard in Chromium and compares what it shows with
// the datasource results: "No data" exactly for panels without rows, duration
// formatting for panels with the unit s, value mapping texts and the label
// values of the baseline bindings.
func (g *grafanaAPI) browserSmoke(cdp, uid string, dash map[string]any, all map[string]string, bindings []string) {
	l, t := g.l, g.l.t
	t.Helper()
	page, err := newCDPPage(cdp, 1600, 4200)
	if err != nil {
		t.Fatalf("browser: %v", err)
	}
	defer page.close()
	// The pod reaches Grafana by its service name, not by the port-forward.
	if err := page.navigate("http://grafana." + grafanaNS + ".svc.cluster.local:3000/d/" + uid + "?orgId=1&kiosk"); err != nil {
		t.Fatal(err)
	}
	panels := panelsOf(dash)
	var rows map[string]panelResult
	var texts map[string]string
	problems := ""
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		page.sleep(3 * time.Second)
		v, err := page.eval(`JSON.stringify(Object.fromEntries(Array.from(document.querySelectorAll('[data-testid^="data-testid Panel header"]')).map(e => [e.getAttribute('data-testid').replace('data-testid Panel header ', ''), e.innerText])))`)
		if err != nil {
			problems = err.Error()
			continue
		}
		var s string
		_ = json.Unmarshal(v, &s)
		texts = map[string]string{}
		_ = json.Unmarshal([]byte(s), &texts)
		// The series change while the page loads (a scrape, a replica change), so
		// the page is compared with a query made right now.
		rows = g.sweep(uid, dash, all)
		if problems = g.compare(panels, rows, texts); problems == "" {
			break
		}
	}
	if shot, err := page.screenshot(); err == nil {
		_ = os.WriteFile(filepath.Join(l.out, "grafana-"+uid+".png"), shot, 0o644)
	}
	if problems != "" {
		where, _ := page.eval("location.href + ' ' + document.readyState + ' ' + document.body.innerText.slice(0, 200)")
		t.Fatalf("browser view of %s differs from the datasource (page %s):\n%s", uid, where, problems)
	}
	if strings.HasSuffix(uid, "assessment-overview") {
		status := texts["Current: status per binding"]
		for _, b := range bindings {
			if !strings.Contains(status, b) {
				t.Fatalf("%s: the label value %q is not shown in %q", uid, b, clip(status, 300))
			}
		}
	}
	summary := map[string]string{}
	for k, v := range texts {
		summary[k] = clip(strings.ReplaceAll(v, "\n", " | "), 160)
	}
	l.record("browser-"+uid, map[string]any{"panelTexts": summary})
}

// compare reports every difference between the panels' DOM text and the
// datasource results.
func (g *grafanaAPI) compare(panels []gPanel, rows map[string]panelResult, texts map[string]string) string {
	var out []string
	for _, p := range panels {
		if p.Type == "row" {
			continue
		}
		text, ok := texts[p.Title]
		if !ok {
			out = append(out, "panel not shown: "+p.Title)
			continue
		}
		if p.Type == "text" {
			continue
		}
		r := rows[p.Title]
		noData := strings.Contains(text, "No data")
		switch {
		case r.Rows == 0 && !noData:
			out = append(out, p.Title+": the datasource has no rows but the panel does not say No data: "+clip(text, 120))
		case r.Rows > 0 && noData:
			out = append(out, p.Title+": the datasource has rows but the panel says No data")
		}
		if r.Rows > 0 && p.Unit == "s" && (!durationText.MatchString(text) && !strings.Contains(text, "Expired") || epochDigits.MatchString(text)) {
			out = append(out, p.Title+": a panel with the unit s does not show durations: "+clip(text, 400))
		}
		for _, mp := range p.Mappings {
			if mp["type"] != "value" || len(r.Values) == 0 {
				continue
			}
			opts, _ := mp["options"].(map[string]any)
			if o, ok := opts[strconv.FormatFloat(r.Values[0], 'f', -1, 64)].(map[string]any); ok && str(o["text"]) != "" && len(r.Values) == 1 && !strings.Contains(text, str(o["text"])) {
				out = append(out, p.Title+": value mapping text "+str(o["text"])+" not shown: "+clip(text, 120))
			}
		}
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

// manualImport runs the commands of docs/charts.md and imports the files the
// way the guide's import steps do (the import API is what the user interface
// calls).
func (g *grafanaAPI) manualImport(chartNS, imageDigest string) {
	l, t := g.l, g.l.t
	t.Helper()
	dir := dashboardSourcesDir
	if frozenCharts() != "" {
		dir = filepath.Join(chartDir(t, "konstapel"), "dashboards")
	}
	importFile := func(path, label string) map[string]any {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var d map[string]any
		if err := json.Unmarshal(b, &d); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		delete(d, "id")
		code, body, err := g.do(http.MethodPost, "/api/dashboards/import", map[string]any{"dashboard": d, "overwrite": true, "inputs": []any{}, "folderUid": ""})
		if err != nil || code != http.StatusOK {
			t.Fatalf("import %s: %d %v %s", path, code, err, body)
		}
		got, meta, code := g.dashboard(str(d["uid"]))
		if code != 200 || meta["provisioned"] == true {
			t.Fatalf("import %s: dashboard %v not served as imported (%d, provisioned=%v)", path, d["uid"], code, meta["provisioned"])
		}
		return got
	}
	// Single-cluster datasource: the canonical files with the datasource
	// variable selected, as a user does in the import page.
	all := map[string]string{"job": ".*", "namespace": ".*", "binding": ".*", "cluster": ".*"}
	canonical := map[string]map[string]panelResult{}
	for _, name := range dashboardNames {
		dash := importFile(filepath.Join(dir, name+".json"), "canonical")
		canonical[name] = g.sweep("imported canonical "+name, dash, all)
	}
	l.record("manual-import-canonical", map[string]any{"files": dashboardNames, "rows": map[string]any{dashboardNames[0]: rowsOf(canonical[dashboardNames[0]]), dashboardNames[1]: rowsOf(canonical[dashboardNames[1]])}})

	// Aggregated datasource: the guide's commands, as written, in a scratch
	// directory that sees the chart as charts/konstapel.
	scratch := t.TempDir()
	chartsRoot, err := filepath.Abs(filepath.Dir(chartDir(t, "konstapel")))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(chartsRoot, filepath.Join(scratch, "charts")); err != nil {
		t.Fatal(err)
	}
	script := guideBlock(t)
	script = strings.NewReplacer("<image-digest>", imageDigest, "<datasource-uid>", grafanaDSUID, "<label>", clusterLabel).Replace(script)
	if strings.Contains(script, "<") {
		t.Fatalf("the guide block has a placeholder that the test does not fill: %s", script)
	}
	cmd := exec.CommandContext(l.ctx, "sh", "-ec", script)
	cmd.Dir = scratch
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the guide's commands failed: %v\n%s\n%s", err, out, script)
	}
	cluster := map[string]map[string]panelResult{}
	for _, name := range dashboardNames {
		dash := importFile(filepath.Join(scratch, name+".json"), "cluster form")
		hasCluster := false
		for _, v := range asList(dash["templating"].(map[string]any)["list"]) {
			hasCluster = hasCluster || v.(map[string]any)["name"] == "cluster"
		}
		if !hasCluster {
			t.Fatalf("%s: the rendered file has no cluster variable", name)
		}
		// A cluster label that the datasource does not have still shows data (All
		// matches series without the label), as compatibility.md states. The two
		// forms are queried back to back and compared again if the series moved.
		var diff string
		for attempt := 0; attempt < 6; attempt++ {
			canonical[name] = g.sweep("canonical "+name, g.dashboardOrFatal(dashboardUID(name)), all)
			cluster[name] = g.sweep("imported cluster form "+name, dash, all)
			diff = ""
			for title, r := range canonical[name] {
				if (r.Rows == 0) != (cluster[name][title].Rows == 0) {
					diff += fmt.Sprintf("%q: canonical rows %d, cluster form rows %d; ", title, r.Rows, cluster[name][title].Rows)
				}
			}
			if diff == "" {
				break
			}
			time.Sleep(10 * time.Second)
		}
		if diff != "" {
			t.Fatalf("%s: the cluster form shows different data: %s", name, diff)
		}
	}
	l.record("manual-import-cluster-form", map[string]any{"cluster": clusterLabel, "commands": "docs/charts.md block executed unchanged except for the three placeholders",
		"rows": map[string]any{dashboardNames[0]: rowsOf(cluster[dashboardNames[0]]), dashboardNames[1]: rowsOf(cluster[dashboardNames[1]])}})
}

func dashboardUID(name string) string { return "konstapel-" + name }

func (g *grafanaAPI) dashboardOrFatal(uid string) map[string]any {
	d, _, code := g.dashboard(uid)
	if code != 200 {
		g.l.t.Fatalf("dashboard %s: %d", uid, code)
	}
	return d
}

// escapeProbe checks what Grafana puts into the query for selected values of a
// multi-value variable with regular-expression metacharacters.
func (g *grafanaAPI) escapeProbe(cdp string) {
	l, t := g.l, g.l.t
	t.Helper()
	ds := map[string]any{"type": "prometheus", "uid": grafanaDSUID}
	values := []string{"prod-eu.1", "prod-eux1", "a|b"}
	var opts []any
	for _, v := range values {
		opts = append(opts, map[string]any{"text": v, "value": v, "selected": false})
	}
	dash := map[string]any{"uid": "konstapel-escape-probe", "title": "Escape probe", "schemaVersion": 41, "editable": false,
		"templating": map[string]any{"list": []any{map[string]any{"name": "v", "type": "custom", "query": strings.Join(values, ","), "multi": true, "includeAll": true, "allValue": ".*", "options": opts,
			"current": map[string]any{"text": "prod-eu.1", "value": "prod-eu.1"}}}},
		"panels": []any{map[string]any{"id": 1, "type": "stat", "title": "probe", "datasource": ds, "gridPos": map[string]any{"h": 4, "w": 8, "x": 0, "y": 0},
			"targets": []any{map[string]any{"refId": "A", "datasource": ds, "expr": `up{job=~"$v"}`, "instant": true}}}}}
	if code, b, err := g.do(http.MethodPost, "/api/dashboards/db", map[string]any{"dashboard": dash, "overwrite": true}); err != nil || code != 200 {
		t.Fatalf("escape probe dashboard: %d %v %s", code, err, b)
	}
	exprOf := func(query string) string {
		page, err := newCDPPage(cdp, 1200, 800)
		if err != nil {
			t.Fatalf("browser: %v", err)
		}
		defer page.close()
		if err := page.navigate("http://grafana." + grafanaNS + ".svc.cluster.local:3000/d/konstapel-escape-probe?orgId=1&kiosk" + query); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 20; i++ {
			page.sleep(2 * time.Second)
			for _, r := range page.requests {
				if strings.HasSuffix(r.URL, "/api/ds/query") || strings.Contains(r.URL, "/api/ds/query?") {
					var body struct {
						Queries []struct {
							Expr string `json:"expr"`
						} `json:"queries"`
					}
					if json.Unmarshal([]byte(r.Body), &body) == nil && len(body.Queries) > 0 && strings.Contains(body.Queries[0].Expr, "job=~") {
						return body.Queries[0].Expr
					}
				}
			}
		}
		t.Fatalf("Grafana sent no query for %s", query)
		return ""
	}
	single := exprOf("&var-v=prod-eu.1")
	multi := exprOf("&var-v=prod-eu.1&var-v=a%7Cb")
	allSel := exprOf("&var-v=$__all")
	wantSingle := `up{job=~"` + quoteRegexpValue("prod-eu.1") + `"}`
	wantMulti := `up{job=~"(` + quoteRegexpValue("prod-eu.1") + `|` + quoteRegexpValue("a|b") + `)"}`
	l.record("escaping", map[string]any{"grafana": os.Getenv("KONSTAPEL_GRAFANA_IMAGE"), "single": single, "multi": multi, "all": allSel,
		"expectedSingle": wantSingle, "expectedMulti": wantMulti})
	if single != wantSingle || multi != wantMulti || allSel != `up{job=~".*"}` {
		t.Fatalf("Grafana's interpolation differs from compatibility.md:\nsingle %s (want %s)\nmulti %s (want %s)\nall %s", single, wantSingle, multi, wantMulti, allSel)
	}
}

// sidecarDeletion adds a labelled ConfigMap, sees the dashboard, deletes the
// ConfigMap and sees the dashboard go.
func (g *grafanaAPI) sidecarDeletion(chartNS string) {
	l, t := g.l, g.l.t
	t.Helper()
	probe := map[string]any{"uid": grafanaProbeUI, "title": "Sidecar probe", "schemaVersion": 41, "panels": []any{}}
	b, _ := json.Marshal(probe)
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "grafana-sidecar-probe", Namespace: chartNS, Labels: map[string]string{"grafana_dashboard": "1"}},
		Data: map[string]string{"sidecar-probe.json": string(b)}}
	if err := l.c.Create(l.ctx, cm); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.c.Delete(l.ctx, cm) })
	added := l.waitFor("the sidecar adds a dashboard", 3*time.Minute, func() (bool, string) {
		_, _, code := g.dashboard(grafanaProbeUI)
		return code == 200, fmt.Sprint(code)
	})
	if err := l.c.Delete(l.ctx, cm); err != nil {
		t.Fatal(err)
	}
	removed := l.waitFor("the sidecar removes the dashboard", 3*time.Minute, func() (bool, string) {
		_, _, code := g.dashboard(grafanaProbeUI)
		return code == 404, fmt.Sprint(code)
	})
	l.record("sidecar-lifecycle", map[string]any{"addedAfterSeconds": added.Seconds(), "removedAfterSeconds": removed.Seconds()})
}
