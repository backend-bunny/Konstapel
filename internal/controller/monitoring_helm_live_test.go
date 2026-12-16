//go:build live

package controller

// Live monitoring acceptance (add-prometheus-observability 3.3, 6.1, 6.2,
// 6.3): a real, digest-pinned Prometheus Operator (installed by
// scripts/acceptance.sh from its pinned release bundle) and a Prometheus in
// another namespace scrape the Helm-installed controller through the chart's
// own ServiceMonitor and evaluate its PrometheusRule, while real producer
// failures, replica changes and credential changes are exercised
// (monitoring_alerts_live_test.go). Run through scripts/targeting-live.sh
// (monitoring and monitoring-failover groups).

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	monitoringLabel = "monitoring-acceptance"
	// The pool Prometheus names for endpoint 0 of the chart's ServiceMonitor.
	chartPool = "serviceMonitor/konstapel-system/konstapel-controller/0"
)

type promTarget struct {
	Pool       string            `json:"scrapePool"`
	Health     string            `json:"health"`
	LastError  string            `json:"lastError"`
	LastScrape time.Time         `json:"lastScrape"`
	Labels     map[string]string `json:"labels"`
}

// promGet queries the Prometheus HTTP API behind addr.
func promGet(addr, path string, into any) error {
	c := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{}}}
	resp, err := c.Get("http://" + addr + path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %d %s", path, resp.StatusCode, b)
	}
	var env struct {
		Status string          `json:"status"`
		Data   json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(b, &env); err != nil || env.Status != "success" {
		return fmt.Errorf("%s: %v %s", path, err, b)
	}
	return json.Unmarshal(env.Data, into)
}

func promTargets(addr string) ([]promTarget, error) {
	var d struct {
		Active []promTarget `json:"activeTargets"`
	}
	err := promGet(addr, "/api/v1/targets?state=active", &d)
	return d.Active, err
}

func poolTargets(all []promTarget, pool string) (out []promTarget) {
	for _, t := range all {
		if t.Pool == pool {
			out = append(out, t)
		}
	}
	return out
}

// waitFor polls f until it reports success; the Operator, an image pull and a
// configuration reload make these waits longer than eventually's.
func (l *live) waitFor(what string, limit time.Duration, f func() (bool, string)) time.Duration {
	l.t.Helper()
	start, last := time.Now(), ""
	for time.Since(start) < limit {
		ok, detail := f()
		if ok {
			return time.Since(start)
		}
		last = detail
		time.Sleep(3 * time.Second)
	}
	l.t.Fatalf("timed out after %s waiting for %s: %s\noperator and monitoring pods:\n%s\n%s", limit, what, last, l.podDiagnostics("default"), l.podDiagnostics("obs-monitoring"))
	return 0
}

func monitoringObject(kind, ns, name string, labels map[string]any, spec map[string]any) *unstructured.Unstructured {
	o := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "monitoring.coreos.com/v1", "kind": kind,
		"metadata": map[string]any{"name": name, "namespace": ns}, "spec": spec}}
	if labels != nil {
		_ = unstructured.SetNestedMap(o.Object, labels, "metadata", "labels")
	}
	return o
}

// helmMonitoring is the release, the Prometheus and the reader token that
// setUpHelmMonitoring prepares for each monitoring test.
type helmMonitoring struct {
	obs          *obsRun
	monNS        string
	readerAnchor *corev1.Secret
	readerToken  string
}

// setUpHelmMonitoring installs the runtime chart with the ServiceMonitor
// and PrometheusRule enabled and lets a real Prometheus Operator and a
// Prometheus (in another namespace, running as the listed reader) do the
// scraping: discovery by the chart's ServiceMonitor, a successful verified-TLS
// authenticated scrape queried through the Prometheus API, the starter rules
// loaded, denial for an identity without the reader binding, a wrong server
// name and an undiscovered ServiceMonitor, the Operator's policy against file
// access from ServiceMonitors with the chart's documented Secret fallback,
// and teardown. Both monitoring tests start from this state, each on its own
// cluster in CI (the monitoring and monitoring-failover groups).
func setUpHelmMonitoring(t *testing.T) *helmMonitoring {
	t.Helper()
	image := os.Getenv("KONSTAPEL_LIVE_IMAGE")
	repo, digest, ok := strings.Cut(image, "@")
	if !ok {
		t.Fatalf("KONSTAPEL_LIVE_IMAGE=%q is not repository@digest", image)
	}
	if os.Getenv("KONSTAPEL_LIVE_CERT_MANAGER") != "true" || os.Getenv("KONSTAPEL_LIVE_PROMETHEUS_OPERATOR") != "true" {
		t.Fatal("the monitoring tests need cert-manager and the Prometheus Operator (monitoring groups)")
	}
	promImage, operatorImage, reloaderImage := os.Getenv("KONSTAPEL_PROMETHEUS_IMAGE"), os.Getenv("KONSTAPEL_PROMETHEUS_OPERATOR_IMAGE"), os.Getenv("KONSTAPEL_PROMETHEUS_CONFIG_RELOADER_IMAGE")
	promRef, _, _ := strings.Cut(promImage, "@")
	promTag := promRef[strings.LastIndex(promRef, ":")+1:]
	if promImage == "" || operatorImage == "" || reloaderImage == "" || !strings.Contains(promImage, "@sha256:") {
		t.Fatalf("pinned images are required: %q %q %q", promImage, operatorImage, reloaderImage)
	}
	l := newLive(t)
	// The integrated phases take longer than newLive's default budget; the
	// group's go test timeout still bounds the whole run.
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Minute)
	t.Cleanup(cancel)
	l.ctx = ctx
	const ns, monNS, teamNS = "konstapel-system", "obs-monitoring", "obs-team"
	// GROUP=all runs both monitoring tests on one cluster: the previous one's
	// namespaces must be gone before they are created again.
	l.waitFor("namespaces of a previous monitoring test gone", 5*time.Minute, func() (bool, string) {
		for _, n := range []string{monNS, teamNS, "obs-audit-ns", "obs-sched-ns", "obs-expiry-ns"} {
			if err := l.c.Get(l.ctx, client.ObjectKey{Name: n}, &corev1.Namespace{}); !apierrors.IsNotFound(err) {
				return false, n + ": " + fmt.Sprint(err)
			}
		}
		return true, ""
	})
	for _, n := range []string{monNS, teamNS} {
		_ = l.c.Create(l.ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: n}})
	}
	for _, sa := range []client.ObjectKey{{Namespace: monNS, Name: "prometheus"}, {Namespace: teamNS, Name: "scraper"}} {
		if err := l.c.Create(l.ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: sa.Namespace, Name: sa.Name}}); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, n := range []string{monNS, teamNS} {
			_ = l.c.Delete(l.ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: n}})
		}
	})

	// The Operator is a platform component installed by the harness.
	var running corev1.PodList
	_ = l.c.List(l.ctx, &running, client.InNamespace("default"), client.MatchingLabels{"app.kubernetes.io/name": "prometheus-operator"})
	if len(running.Items) != 1 || running.Items[0].Status.Phase != corev1.PodRunning || running.Items[0].Spec.Containers[0].Image != operatorImage {
		t.Fatalf("the pinned Prometheus Operator %s is not running: %s", operatorImage, l.podDiagnostics("default"))
	}

	if out, err := l.helm("install", "konstapel-crds", chartArchive(t, "konstapel-crds"), "--namespace", ns, "--create-namespace", "--wait"); err != nil {
		t.Fatalf("install CRD chart: %v\n%s", err, out)
	}
	t.Cleanup(func() { _, _ = l.helm("uninstall", "konstapel-crds", "--namespace", ns) })
	values := append([]string{"--namespace", ns, "--set", "download.enabled=false", "--set", "metrics.enabled=true",
		"--set", "metrics.readers[0].namespace=" + monNS, "--set", "metrics.readers[0].name=prometheus",
		"--set", "metrics.serviceMonitor.enabled=true", "--set", "metrics.serviceMonitor.interval=15s",
		"--set", "metrics.serviceMonitor.labels.release=" + monitoringLabel,
		"--set", "metrics.prometheusRule.enabled=true", "--set", "metrics.prometheusRule.labels.release=" + monitoringLabel}, imageValues(repo, digest)...)
	if out, err := l.helm(append([]string{"install", "konstapel", chartArchive(t, "konstapel"), "--wait", "--timeout", "5m"}, values...)...); err != nil {
		t.Fatalf("install runtime chart: %v\n%s\n%s", err, out, l.podDiagnostics(ns))
	}
	t.Cleanup(func() { _, _ = l.helm("uninstall", "konstapel", "--namespace", ns, "--wait") })
	var controllers corev1.PodList
	_ = l.c.List(l.ctx, &controllers, client.InNamespace(ns), client.MatchingLabels{"app.kubernetes.io/component": "controller"})
	replicas := len(controllers.Items)
	if replicas == 0 {
		t.Fatal("no controller pods")
	}

	// A Prometheus in another namespace, running as the ServiceAccount the
	// chart lists in metrics.readers. It discovers only ServiceMonitors and
	// PrometheusRules labelled for this acceptance, in the release namespace.
	discovery := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "obs-prometheus-discovery"}, Rules: []rbacv1.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"services", "endpoints", "pods"}, Verbs: []string{"get", "list", "watch"}},
		{APIGroups: []string{"discovery.k8s.io"}, Resources: []string{"endpointslices"}, Verbs: []string{"get", "list", "watch"}}}}
	bind := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "obs-prometheus-discovery"},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: discovery.Name},
		Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Namespace: monNS, Name: "prometheus"}}}
	for _, o := range []client.Object{discovery, bind} {
		if err := l.c.Create(l.ctx, o); err != nil {
			t.Fatal(err)
		}
		o := o
		t.Cleanup(func() { _ = l.c.Delete(l.ctx, o) })
	}
	onlyRelease := map[string]any{"matchLabels": map[string]any{"release": monitoringLabel}}
	onlyNS := map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": ns}}
	prom := monitoringObject("Prometheus", monNS, "acceptance", nil, map[string]any{
		"image": promImage, "version": promTag, "replicas": int64(1), "serviceAccountName": "prometheus",
		"scrapeInterval": "15s", "evaluationInterval": "15s", "retention": "1h",
		"serviceMonitorSelector": onlyRelease, "serviceMonitorNamespaceSelector": onlyNS,
		"ruleSelector": onlyRelease, "ruleNamespaceSelector": onlyNS,
		"resources": map[string]any{"requests": map[string]any{"cpu": "50m", "memory": "200Mi"}},
	})
	// Teardown is owned by this test: the Prometheus (and so its StatefulSet
	// and Pod) must be gone, and a leftover fails the test.
	t.Cleanup(func() {
		_ = l.c.Delete(l.ctx, prom)
		deadline := time.Now().Add(3 * time.Minute)
		for {
			var pods corev1.PodList
			err := l.c.List(l.ctx, &pods, client.InNamespace(monNS))
			if err == nil && len(pods.Items) == 0 {
				l.record("teardown", map[string]any{"prometheusPodsLeft": 0})
				return
			}
			if time.Now().After(deadline) {
				t.Errorf("Prometheus pods left after teardown: %v %v", err, l.podDiagnostics(monNS))
				return
			}
			time.Sleep(3 * time.Second)
		}
	})
	if err := l.c.Create(l.ctx, prom); err != nil {
		t.Fatal(err)
	}
	// While Prometheus starts: the storage fixtures, workloads and bindings
	// whose failures the integrated phases observe.
	obs := l.prepareObservability(ns)
	var opPod corev1.Pod
	_ = l.c.Get(l.ctx, client.ObjectKeyFromObject(&running.Items[0]), &opPod)
	l.record("versions", map[string]any{"operatorImage": operatorImage, "operatorRunning": opPod.Spec.Containers[0].Image,
		"configReloaderImage": reloaderImage, "prometheusImage": promImage, "controllerImage": image, "controllerReplicas": replicas})
	l.waitFor("Prometheus pod", 8*time.Minute, func() (bool, string) {
		var pods corev1.PodList
		_ = l.c.List(l.ctx, &pods, client.InNamespace(monNS), client.MatchingLabels{"app.kubernetes.io/name": "prometheus"})
		return len(pods.Items) == 1 && pods.Items[0].Status.Phase == corev1.PodRunning && pods.Items[0].Status.ContainerStatuses != nil && allReady(pods.Items[0]), toJSON(len(pods.Items))
	})
	promAddr := l.portForward(monNS, "service/prometheus-operated", 9090)
	var build struct {
		Version string `json:"version"`
	}
	l.waitFor("Prometheus API", time.Minute, func() (bool, string) {
		err := promGet(promAddr, "/api/v1/status/buildinfo", &build)
		return err == nil, fmt.Sprint(err)
	})
	l.record("prometheus", map[string]any{"version": build.Version})
	obs.prom = promAddr
	obs.alerts = startAlertTracker(promAddr)
	obs.start = time.Now()
	t.Cleanup(func() {
		obs.alerts.close()
		l.record("alert-timeline", map[string]any{"changes": obs.alerts.changes(obs.start), "polls": obs.alerts.polls, "failedPolls": obs.alerts.bad})
	})

	// Hand-made negative fixtures the Operator discovers beside the chart's
	// ServiceMonitor. Each uses the Secret mode, which also works where the
	// Operator denies file access.
	scraper := l.apiToken(teamNS, "scraper")
	tokenSecret := func(name, token string) {
		if err := l.c.Create(l.ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, StringData: map[string]string{"token": token}}); err != nil {
			t.Fatal(err)
		}
	}
	tokenSecret("obs-unauthorized-token", scraper)
	// The reader's token is bound to an anchor Secret, so the token rotation
	// phase can revoke it by deleting the anchor.
	readerToken, readerAnchor := l.boundToken(monNS, "prometheus", "obs-reader-anchor-0")
	tokenSecret("obs-reader-token", readerToken)
	endpoint := func(serverName, secret string) map[string]any {
		return map[string]any{"port": "https", "scheme": "https", "path": "/metrics", "interval": "15s", "scrapeTimeout": "10s",
			"tlsConfig":     map[string]any{"serverName": serverName, "ca": map[string]any{"secret": map[string]any{"name": "konstapel-controller-metrics-tls", "key": "ca.crt"}}},
			"authorization": map[string]any{"type": "Bearer", "credentials": map[string]any{"name": secret, "key": "token"}}}
	}
	selector := map[string]any{"matchLabels": map[string]any{"app.kubernetes.io/name": "konstapel", "app.kubernetes.io/instance": "konstapel", "app.kubernetes.io/component": "controller-metrics"}}
	fixture := func(name string, labels map[string]any, ep map[string]any) {
		o := monitoringObject("ServiceMonitor", ns, name, labels, map[string]any{"selector": selector,
			"namespaceSelector": map[string]any{"matchNames": []any{ns}}, "endpoints": []any{ep}})
		if err := l.c.Create(l.ctx, o); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.c.Delete(l.ctx, o) })
	}
	labelled := map[string]any{"release": monitoringLabel}
	fixture("obs-unauthorized", labelled, endpoint(metricsServiceName, "obs-unauthorized-token"))
	fixture("obs-wrong-name", labelled, endpoint("konstapel-download.konstapel-system.svc", "obs-reader-token"))
	fixture("obs-unselected", nil, endpoint(metricsServiceName, "obs-reader-token"))
	unselected := monitoringObject("PrometheusRule", ns, "obs-unselected", nil, map[string]any{"groups": []any{map[string]any{
		"name": "obs-unselected", "rules": []any{map[string]any{"alert": "ObsUnselected", "expr": "vector(1)"}}}}})
	if err := l.c.Create(l.ctx, unselected); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.c.Delete(l.ctx, unselected) })

	// 1. Discovery and a successful verified-TLS authenticated scrape of
	// every replica, using the Prometheus Pod's own ServiceAccount token.
	waited := l.waitFor("chart ServiceMonitor targets up", 8*time.Minute, func() (bool, string) {
		all, err := promTargets(promAddr)
		up := 0
		for _, tg := range poolTargets(all, chartPool) {
			if tg.Health == "up" {
				up++
			}
		}
		return err == nil && up == replicas, toJSON(map[string]any{"err": fmt.Sprint(err), "up": up, "targets": all})
	})
	all, _ := promTargets(promAddr)
	for _, tg := range poolTargets(all, chartPool) {
		if tg.Labels["app_kubernetes_io_instance"] != "konstapel" || tg.Labels["job"] != "konstapel-controller-metrics" {
			t.Fatalf("target labels %v", tg.Labels)
		}
	}
	var queried struct {
		Result []struct {
			Metric map[string]string `json:"metric"`
		} `json:"result"`
	}
	l.waitFor("a Konstapel metric through the Prometheus API", 2*time.Minute, func() (bool, string) {
		err := promGet(promAddr, "/api/v1/query?query="+`konstapel_observation_enabled{job="konstapel-controller-metrics",namespace="konstapel-system"}`, &queried)
		return err == nil && len(queried.Result) > 0, fmt.Sprint(err)
	})
	l.record("scrape", map[string]any{"secondsToUp": waited.Seconds(), "targetsUp": replicas, "series": len(queried.Result)})

	// 2. The PrometheusRule the chart rendered is loaded and evaluating; the
	// unselected rule is not.
	var rules struct {
		Groups []struct {
			Name  string `json:"name"`
			Rules []struct {
				Name   string `json:"name"`
				Health string `json:"health"`
			} `json:"rules"`
		} `json:"groups"`
	}
	l.waitFor("starter rule groups", 4*time.Minute, func() (bool, string) {
		if err := promGet(promAddr, "/api/v1/rules", &rules); err != nil {
			return false, err.Error()
		}
		healthy := 0
		for _, g := range rules.Groups {
			if g.Name == "konstapel-availability" || g.Name == "konstapel-operations" {
				for _, r := range g.Rules {
					if r.Health == "ok" {
						healthy++
					}
				}
			}
		}
		return healthy == 7, toJSON(rules)
	})
	for _, g := range rules.Groups {
		if g.Name == "obs-unselected" {
			t.Fatal("a PrometheusRule outside the rule selector was loaded")
		}
	}
	l.record("rules", map[string]any{"healthyStarterAlerts": 7})

	// 3. Denial: an identity without the reader binding is refused (403), a
	// wrong server name fails verification, and an unlabelled ServiceMonitor
	// is never discovered (the Operator had reconciled the others by now).
	l.waitFor("unauthorized and wrong-name targets down", 5*time.Minute, func() (bool, string) {
		all, _ := promTargets(promAddr)
		u, w := poolTargets(all, "serviceMonitor/konstapel-system/obs-unauthorized/0"), poolTargets(all, "serviceMonitor/konstapel-system/obs-wrong-name/0")
		return len(u) == replicas && len(w) == replicas && u[0].Health == "down" && w[0].Health == "down" &&
			strings.Contains(u[0].LastError, "403") && strings.Contains(w[0].LastError, "x509"), toJSON(all)
	})
	all, _ = promTargets(promAddr)
	if got := poolTargets(all, "serviceMonitor/konstapel-system/obs-unselected/0"); len(got) != 0 {
		t.Fatalf("a ServiceMonitor outside the selector was discovered: %v", got)
	}
	l.record("denial", map[string]any{"unauthorized": poolTargets(all, "serviceMonitor/konstapel-system/obs-unauthorized/0")[0].LastError,
		"wrongServerName": poolTargets(all, "serviceMonitor/konstapel-system/obs-wrong-name/0")[0].LastError, "unselectedTargets": 0})

	// 4. The Operator's policy on credential access: with file access from
	// ServiceMonitors denied, the chart's default (bearerTokenFile) is
	// rejected and its targets disappear; the documented Secret mode scrapes.
	if err := l.c.Patch(l.ctx, prom, client.RawPatch(types.MergePatchType, []byte(`{"spec":{"arbitraryFSAccessThroughSMs":{"deny":true}}}`))); err != nil {
		t.Fatal(err)
	}
	denied := l.waitFor("the chart ServiceMonitor rejected under the file-access policy", 5*time.Minute, func() (bool, string) {
		all, err := promTargets(promAddr)
		return err == nil && len(poolTargets(all, chartPool)) == 0 && len(poolTargets(all, "serviceMonitor/konstapel-system/obs-unauthorized/0")) == replicas, toJSON(all)
	})
	if out, err := l.helm([]string{"upgrade", "konstapel", chartArchive(t, "konstapel"), "--wait", "--timeout", "5m", "--reuse-values",
		"--set", "metrics.serviceMonitor.authorization.mode=secret", "--set", "metrics.serviceMonitor.authorization.secret.name=obs-reader-token", "--namespace", ns}...); err != nil {
		t.Fatalf("upgrade to Secret authorization: %v\n%s", err, out)
	}
	fallback := l.waitFor("Secret-authorized chart targets up under the file-access policy", 5*time.Minute, func() (bool, string) {
		all, err := promTargets(promAddr)
		up := 0
		for _, tg := range poolTargets(all, chartPool) {
			if tg.Health == "up" {
				up++
			}
		}
		return err == nil && up == replicas, toJSON(all)
	})
	l.record("credentialPolicy", map[string]any{"arbitraryFSAccessThroughSMs.deny": true, "fileModeRejectedAfterSeconds": denied.Seconds(), "secretModeUpAfterSeconds": fallback.Seconds()})

	return &helmMonitoring{obs: obs, monNS: monNS, readerAnchor: readerAnchor, readerToken: readerToken}
}

// TestLiveHelmMonitoring runs, on the release and the Prometheus of
// setUpHelmMonitoring, the integrated 6.2 phases of
// monitoring_alerts_live_test.go: rule overrides, producer failures and
// recoveries through the real rule evaluator, and binding recreation.
func TestLiveHelmMonitoring(t *testing.T) {
	m := setUpHelmMonitoring(t)
	m.obs.overrides()
	m.obs.baseline()
	// Grafana and the sidecar at their pins read the dashboards the chart
	// renders and query this Prometheus (add-grafana-dashboards 2.3).
	_, digest, _ := strings.Cut(os.Getenv("KONSTAPEL_LIVE_IMAGE"), "@")
	g := m.obs.l.grafanaDashboards(m.obs.ns, digest, []string{obsAudit, obsSched, obsExpiry})
	// The pinned Grafana Operator reconciles the chart's GrafanaDashboard
	// resources into the same Grafana (add-grafana-dashboards 2.4).
	m.obs.l.grafanaOperatorDashboards(g, m.obs.ns, digest, []string{obsAudit, obsSched, obsExpiry})
	m.obs.failures()
	m.obs.engine()
	m.obs.cleanupRecovered()
}

// TestLiveHelmMonitoringFailover runs, on its own release and Prometheus,
// the 6.3 phases of monitoring_alerts_live_test.go after the same rule
// overrides and baseline: leader loss and restart, certificate and token
// rotation, and revocation seen by the scraper within the pinned cache
// bound. It is separate from TestLiveHelmMonitoring so that the two run in
// parallel on separate clusters.
func TestLiveHelmMonitoringFailover(t *testing.T) {
	m := setUpHelmMonitoring(t)
	obs := m.obs
	obs.overrides()
	obs.baseline()
	// noLeader needs KonstapelBindingUnresolved firing for obs-unresolved;
	// in TestLiveHelmMonitoring, failures() creates that binding.
	obs.createBinding(obsUnresolved, nil)
	// leaderKilled compares every binding's series before and after the
	// handover, so the new binding's settled series must be in the scrape
	// first. The creation time is exposed when the binding is created, but
	// the target count only after the controller records status for the
	// current generation. A scrape between the two has no target count,
	// and the successor's scrape would have one. Wait for that status, then
	// for every compared series with the recorded count.
	settled := obs.wait("obs-unresolved series scraped with its recorded status", 2*time.Minute, func() (bool, string) {
		b := obs.l.binding(obsUnresolved)
		if b.Status.ObservedGeneration != b.Generation || b.Status.TargetCount == nil {
			return false, "status not observed for the current generation: " + toJSON(b.Status)
		}
		for _, metric := range handoverMetrics {
			v, ok, d := obs.one(metric + sel(`,binding="`+obsUnresolved+`"`))
			if !ok {
				return false, d
			}
			if metric == "konstapel_binding_target_namespaces" && v != float64(*b.Status.TargetCount) {
				return false, fmt.Sprintf("%s = %v, status targetCount %d", metric, v, *b.Status.TargetCount)
			}
		}
		return true, ""
	})
	obs.l.record("handover-fixture", map[string]any{"binding": obsUnresolved, "settledSeriesScrapedAfterSeconds": settled.Seconds()})
	obs.leaderKilled()
	obs.noLeader()
	obs.tokenRotation(m.monNS, m.readerAnchor, m.readerToken)
	obs.revocation()
}

func allReady(p corev1.Pod) bool {
	for _, s := range p.Status.ContainerStatuses {
		if !s.Ready {
			return false
		}
	}
	return len(p.Status.ContainerStatuses) > 0
}
