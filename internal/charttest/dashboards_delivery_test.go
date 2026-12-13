package charttest

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// Delivery contract of the rendered dashboards (add-grafana-dashboards task
// 2.2): sizes, selectors, datasource references and source equivalence.

const (
	// A ConfigMap holds 1 MiB and all annotations of an object 256 KiB. kubectl
	// apply copies the whole object into one annotation, so a dashboard must
	// stay well below 256 KiB. The margin is one half of that.
	maxDashboardBytes = 128 << 10
	configMapLimit    = 1 << 20
	annotationLimit   = 256 << 10
)

func canonicalDashboard(t *testing.T, name string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("../../charts/konstapel/dashboards/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDashboardSizeLimits(t *testing.T) {
	longPrefix := "dashboards.uidPrefix=" + strings.Repeat("u", 20)
	longFolder := "dashboards.configMap.folder=" + strings.Repeat("f", 200)
	cases := map[string][]string{
		"configmap":              {},
		"configmap cluster":      {"dashboards.cluster=" + strings.Repeat("c", 100)},
		"configmap longest meta": {longPrefix, longFolder, "dashboards.cluster=kube_cluster"},
	}
	for name, set := range cases {
		docs, out, err := renderRelease(t, "rel", nil, cmOn, set...)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
		objs := dashboardObjects(docs)
		if len(objs) != 2 {
			t.Fatalf("%s: %d dashboards", name, len(objs))
		}
		for _, o := range objs {
			total := 0
			for _, v := range o["data"].(map[string]any) {
				total += len(v.(string))
			}
			if total > maxDashboardBytes || total > configMapLimit/8 {
				t.Errorf("%s: %s data is %d bytes, over the %d margin", name, objName(o), total, maxDashboardBytes)
			}
			ann := 0
			if a, ok := metadata(o)["annotations"].(map[string]any); ok {
				for k, v := range a {
					ann += len(k) + len(v.(string))
				}
			}
			if ann > annotationLimit/64 {
				t.Errorf("%s: %s annotations are %d bytes", name, objName(o), ann)
			}
		}
	}
	docs := mustRender(t, []string{gdAPI}, goOn, "dashboards.cluster=kube_cluster")
	for _, o := range dashboardObjects(docs) {
		if n := len(o["spec"].(map[string]any)["json"].(string)); n > maxDashboardBytes {
			t.Errorf("%s spec.json is %d bytes, over the %d margin", objName(o), n, maxDashboardBytes)
		}
	}
}

func TestDashboardSelectors(t *testing.T) {
	docs := mustRender(t, nil, cmOn, "dashboards.configMap.labels.team=obs", "dashboards.configMap.labels.grafana_dashboard=sidecar", "dashboards.configMap.folder=Konstapel", "dashboards.configMap.folderAnnotation=k8s-sidecar-target-directory")
	for _, o := range dashboardObjects(docs) {
		md := metadata(o)
		labels := md["labels"].(map[string]any)
		if labels["team"] != "obs" || labels["grafana_dashboard"] != "sidecar" {
			t.Errorf("%s labels %v lack the configured sidecar labels", objName(o), labels)
		}
		if labels["app.kubernetes.io/component"] != "dashboard" || labels["app.kubernetes.io/instance"] != "konstapel" {
			t.Errorf("%s labels %v lack the chart labels", objName(o), labels)
		}
		if a := md["annotations"].(map[string]any); !reflect.DeepEqual(a, map[string]any{"k8s-sidecar-target-directory": "Konstapel"}) {
			t.Errorf("%s annotations = %v", objName(o), a)
		}
		if md["namespace"] != controllerNS {
			t.Errorf("%s namespace = %v", objName(o), md["namespace"])
		}
	}
	// Without a folder there is no annotation.
	for _, o := range dashboardObjects(mustRender(t, nil, cmOn)) {
		if _, ok := metadata(o)["annotations"]; ok {
			t.Errorf("%s has annotations without a folder", objName(o))
		}
	}
	values := "dashboards:\n  datasource:\n    uid: prom-main\n  grafanaOperator:\n    enabled: true\n    instanceSelector:\n      matchLabels:\n        dashboards: grafana\n      matchExpressions:\n        - key: tier\n          operator: In\n          values: [a, b]\n        - key: legacy\n          operator: DoesNotExist\n"
	want := map[string]any{
		"matchLabels":      map[string]any{"dashboards": "grafana"},
		"matchExpressions": []any{map[string]any{"key": "tier", "operator": "In", "values": []any{"a", "b"}}, map[string]any{"key": "legacy", "operator": "DoesNotExist"}},
	}
	for _, o := range dashboardObjects(mustRender(t, []string{gdAPI}, values)) {
		if got := o["spec"].(map[string]any)["instanceSelector"]; !reflect.DeepEqual(got, want) {
			t.Errorf("%s instanceSelector = %v", objName(o), got)
		}
	}
}

// walkDatasources calls f for every datasource reference of a dashboard:
// the datasource field of a panel, a target, a variable or an annotation.
func walkDatasources(v any, path string, f func(path string, ds any)) {
	switch x := v.(type) {
	case map[string]any:
		for k, c := range x {
			if k == "datasource" {
				f(path+"."+k, c)
			}
			walkDatasources(c, path+"."+k, f)
		}
	case []any:
		for _, c := range x {
			walkDatasources(c, path+"[]", f)
		}
	}
}

func TestDashboardDatasourceReferences(t *testing.T) {
	for _, mode := range []struct {
		values string
		apis   []string
	}{{cmOn, nil}, {goOn, []string{gdAPI}}} {
		for _, cluster := range []string{"", "cluster"} {
			var set []string
			if cluster != "" {
				set = []string{"dashboards.cluster=" + cluster}
			}
			docs, out, err := renderRelease(t, "konstapel", mode.apis, mode.values, set...)
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			for _, o := range dashboardObjects(docs) {
				d := dashboardJSON(t, o)
				// The one variable the references name exists, is of type
				// datasource for prometheus and holds the explicit UID.
				var found bool
				for _, v := range d["templating"].(map[string]any)["list"].([]any) {
					if v := v.(map[string]any); v["name"] == "datasource" {
						found = true
						if v["type"] != "datasource" || v["query"] != "prometheus" || v["current"].(map[string]any)["value"] != "prom-main" {
							t.Errorf("%s datasource variable = %v", objName(o), v)
						}
					}
				}
				if !found {
					t.Errorf("%s has no datasource variable", objName(o))
				}
				n := 0
				walkDatasources(d, "", func(path string, ds any) {
					n++
					if !reflect.DeepEqual(ds, map[string]any{"type": "prometheus", "uid": "${datasource}"}) {
						t.Errorf("%s %s = %v, want the datasource variable", objName(o), path, ds)
					}
				})
				if n < 30 {
					t.Errorf("%s: only %d datasource references found", objName(o), n)
				}
				// Every panel with a query names the datasource, and so does
				// each target and query variable.
				for i, p := range d["panels"].([]any) {
					pm := p.(map[string]any)
					targets, _ := pm["targets"].([]any)
					if len(targets) > 0 && pm["datasource"] == nil {
						t.Errorf("%s panel %d has queries and no datasource", objName(o), i)
					}
					for _, tg := range targets {
						if tg.(map[string]any)["datasource"] == nil {
							t.Errorf("%s panel %d has a target without a datasource", objName(o), i)
						}
					}
				}
				for _, v := range d["templating"].(map[string]any)["list"].([]any) {
					if vm := v.(map[string]any); vm["type"] == "query" && vm["datasource"] == nil {
						t.Errorf("%s query variable %v has no datasource", objName(o), vm["name"])
					}
				}
				for _, banned := range []string{"__inputs", "__requires", "${DS_"} {
					if raw, _ := json.Marshal(d); strings.Contains(string(raw), banned) {
						t.Errorf("%s contains %s: neither the sidecar nor manual import substitutes it", objName(o), banned)
					}
				}
			}
		}
	}
}

// Without a cluster, the render equals the canonical JSON except uid and the
// current value of the datasource variable, in both delivery modes. The
// cluster form against the reference renderer is tested in
// internal/observability (TestChartRendersReferenceClusterForm).
func TestDashboardSourceEquivalence(t *testing.T) {
	for _, mode := range []struct {
		values string
		apis   []string
	}{{cmOn, nil}, {goOn, []string{gdAPI}}} {
		docs, out, err := renderRelease(t, "rel", mode.apis, mode.values)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		for i, o := range dashboardObjects(docs) {
			got, want := dashboardJSON(t, o), canonicalDashboard(t, dashboardNames[i])
			for _, m := range []map[string]any{got, want} {
				delete(m, "uid")
				for _, v := range m["templating"].(map[string]any)["list"].([]any) {
					if v := v.(map[string]any); v["name"] == "datasource" {
						delete(v, "current")
					}
				}
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s differs from the canonical JSON beyond the documented substitutions", dashboardNames[i])
			}
		}
	}
}

func TestDashboardClusterValue(t *testing.T) {
	for _, bad := range []string{"job", "namespace", "__x", "1a", "a-b", "a.b"} {
		if _, out, err := renderRelease(t, "rel", nil, cmOn, "dashboards.cluster="+bad); err == nil {
			t.Errorf("cluster %q accepted\n%s", bad, out)
		}
	}
	// A cluster label with no delivery renders nothing and the default is off.
	docs := mustRender(t, nil, "", "dashboards.cluster=cluster")
	if len(dashboardObjects(docs)) != 0 {
		t.Error("cluster alone rendered dashboards")
	}
	docs = mustRender(t, nil, cmOn, "dashboards.cluster=cluster")
	for _, o := range dashboardObjects(docs) {
		raw, _ := json.Marshal(dashboardJSON(t, o))
		if !strings.Contains(string(raw), `cluster=~\"$cluster\"`) {
			t.Errorf("%s has no cluster matcher", objName(o))
		}
	}
	for _, o := range dashboardObjects(mustRender(t, nil, cmOn)) {
		if raw, _ := json.Marshal(dashboardJSON(t, o)); strings.Contains(string(raw), "$cluster") {
			t.Errorf("%s has the cluster form by default", objName(o))
		}
	}
}
