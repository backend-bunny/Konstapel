package charttest

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

const gdAPI = "grafana.integreatly.org/v1beta1/GrafanaDashboard"

var (
	dashboardNames = []string{"assessment-overview", "operational-health"}
	uidPattern     = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
	// Kubernetes object names (RFC 1123 subdomain, at most 253 characters).
	dnsSubdomain = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
)

const (
	cmOn = "dashboards:\n  datasource:\n    uid: prom-main\n  configMap:\n    enabled: true\n"
	goOn = "dashboards:\n  datasource:\n    uid: prom-main\n  grafanaOperator:\n    enabled: true\n    instanceSelector:\n      matchLabels:\n        dashboards: grafana\n"
)

func renderRelease(t *testing.T, release string, apis []string, values string, set ...string) ([]map[string]any, string, error) {
	t.Helper()
	args := []string{"template", release, "../../charts/konstapel", "--namespace", controllerNS, "--set", "image.digest=" + digest}
	for _, a := range apis {
		args = append(args, "--api-versions", a)
	}
	if values != "" {
		f := t.TempDir() + "/values.yaml"
		if err := os.WriteFile(f, []byte(values), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "-f", f)
	}
	for _, s := range set {
		args = append(args, "--set", s)
	}
	out, err := exec.Command("helm", args...).CombinedOutput()
	if err != nil {
		return nil, string(out), err
	}
	return documents(t, out), string(out), nil
}

// dashboardObjects returns the dashboard resources of a render: ConfigMaps
// of component dashboard, and GrafanaDashboards.
func dashboardObjects(docs []map[string]any) []map[string]any {
	var out []map[string]any
	for _, d := range docs {
		md, _ := d["metadata"].(map[string]any)
		labels, _ := md["labels"].(map[string]any)
		if d["kind"] == "GrafanaDashboard" || (d["kind"] == "ConfigMap" && labels["app.kubernetes.io/component"] == "dashboard") {
			out = append(out, d)
		}
	}
	return out
}

func objName(d map[string]any) string { return d["metadata"].(map[string]any)["name"].(string) }

// dashboardJSON returns the dashboard JSON a resource carries.
func dashboardJSON(t *testing.T, d map[string]any) map[string]any {
	t.Helper()
	var raw string
	if d["kind"] == "GrafanaDashboard" {
		raw = d["spec"].(map[string]any)["json"].(string)
	} else {
		for _, v := range d["data"].(map[string]any) {
			raw = v.(string)
		}
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func uids(t *testing.T, objs []map[string]any) []string {
	var out []string
	for _, o := range objs {
		out = append(out, dashboardJSON(t, o)["uid"].(string))
	}
	return out
}

func TestDashboardsDefaultOff(t *testing.T) {
	// No APIs, no values: the default render has no dashboard object and
	// needs no Grafana API.
	docs := mustRender(t, nil, "")
	if got := dashboardObjects(docs); len(got) != 0 {
		t.Fatalf("default render has %d dashboard objects", len(got))
	}
	for _, d := range docs {
		if strings.HasPrefix(fmt.Sprint(d["apiVersion"]), "grafana.integreatly.org/") {
			t.Fatalf("default render has %v", d["kind"])
		}
	}
	// A datasource or prefix alone enables nothing.
	docs = mustRender(t, nil, "dashboards:\n  datasource:\n    uid: x\n  uidPrefix: p\n")
	if got := dashboardObjects(docs); len(got) != 0 {
		t.Fatalf("inputs alone rendered %d dashboard objects", len(got))
	}
	// ConfigMap delivery needs no CRD.
	docs = mustRender(t, nil, cmOn)
	if got := dashboardObjects(docs); len(got) != 2 {
		t.Fatalf("ConfigMap delivery renders %d objects, want 2", len(got))
	}
}

func TestDashboardsRefusals(t *testing.T) {
	cases := []struct {
		name   string
		apis   []string
		values string
		want   string
	}{
		{"dual enablement", []string{gdAPI}, cmOn + "  grafanaOperator:\n    enabled: true\n    instanceSelector:\n      matchLabels: {a: b}\n", "mutually exclusive"},
		{"missing GrafanaDashboard API", nil, goOn, "GrafanaDashboard API"},
		{"ConfigMap without datasource", nil, "dashboards:\n  configMap:\n    enabled: true\n", "dashboards.datasource.uid is required"},
		{"operator without datasource", []string{gdAPI}, "dashboards:\n  grafanaOperator:\n    enabled: true\n    instanceSelector:\n      matchLabels: {a: b}\n", "dashboards.datasource.uid is required"},
		{"operator without selector", []string{gdAPI}, "dashboards:\n  datasource: {uid: p}\n  grafanaOperator:\n    enabled: true\n", "instanceSelector is required"},
		{"operator with empty selector lists", []string{gdAPI}, "dashboards:\n  datasource: {uid: p}\n  grafanaOperator:\n    enabled: true\n    instanceSelector:\n      matchLabels: {}\n      matchExpressions: []\n", "instanceSelector is required"},
		{"In without values", []string{gdAPI}, "dashboards:\n  datasource: {uid: p}\n  grafanaOperator:\n    enabled: true\n    instanceSelector:\n      matchExpressions:\n        - {key: a, operator: In}\n", "needs values"},
		{"Exists with values", []string{gdAPI}, "dashboards:\n  datasource: {uid: p}\n  grafanaOperator:\n    enabled: true\n    instanceSelector:\n      matchExpressions:\n        - {key: a, operator: Exists, values: [b]}\n", "takes no values"},
		{"folder and folderUID", []string{gdAPI}, goOn + "    folder: F\n    folderUID: f1\n", "mutually exclusive"},
		{"sidecar labels removed", nil, "dashboards:\n  datasource: {uid: p}\n  configMap:\n    enabled: true\n    labels: null\n", "labels"},
		{"chart-owned label", nil, "dashboards:\n  datasource: {uid: p}\n  configMap:\n    enabled: true\n    labels:\n      app.kubernetes.io/instance: x\n", "must not set app.kubernetes.io/instance"},
		{"folder without annotation key", nil, cmOn + "    folder: F\n    folderAnnotation: ''\n", "folderAnnotation"},
		{"datasource UID too long", nil, "dashboards:\n  datasource: {uid: " + strings.Repeat("a", 41) + "}\n", "uid"},
		{"datasource UID bad character", nil, "dashboards:\n  datasource: {uid: 'a b'}\n", "uid"},
		{"prefix too long", nil, "dashboards:\n  uidPrefix: " + strings.Repeat("a", 21) + "\n", "uidPrefix"},
		{"prefix bad character", nil, "dashboards:\n  uidPrefix: a.b\n", "uidPrefix"},
		{"unknown value", nil, "dashboards:\n  publicSharing: true\n", "publicSharing"},
		{"operator expression operator", []string{gdAPI}, "dashboards:\n  grafanaOperator:\n    instanceSelector:\n      matchExpressions:\n        - {key: a, operator: Maybe}\n", "operator"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, out, err := renderWith(t, c.apis, c.values)
			if err == nil {
				t.Fatal("render succeeded, want refusal")
			}
			if !strings.Contains(out, c.want) {
				t.Errorf("refusal does not mention %q:\n%s", c.want, out)
			}
		})
	}
}

func TestGrafanaDashboardRendersValidObjects(t *testing.T) {
	schema := loadCRDSchema(t, grafanaOperatorCRDDir, "grafana.integreatly.org_grafanadashboards.yaml", "grafana.integreatly.org", "GrafanaDashboard", "v1beta1")
	for _, extra := range []string{"", "    folder: Konstapel\n", "    folderUID: konstapel\n"} {
		docs := mustRender(t, []string{gdAPI}, goOn+extra)
		objs := dashboardObjects(docs)
		if len(objs) != 2 {
			t.Fatalf("got %d dashboards, want 2", len(objs))
		}
		for _, o := range objs {
			schema.check(t, o)
			spec := o["spec"].(map[string]any)
			if uid := spec["uid"].(string); len(uid) > 40 || !uidPattern.MatchString(uid) {
				t.Errorf("spec.uid %q violates the API limits", uid)
			}
			if spec["uid"] != dashboardJSON(t, o)["uid"] {
				t.Errorf("spec.uid and JSON uid differ")
			}
		}
	}
	// Match expressions pass the schema too.
	docs := mustRender(t, []string{gdAPI}, "dashboards:\n  datasource: {uid: p}\n  grafanaOperator:\n    enabled: true\n    instanceSelector:\n      matchExpressions:\n        - {key: team, operator: In, values: [a, b]}\n        - {key: legacy, operator: DoesNotExist}\n")
	for _, o := range dashboardObjects(docs) {
		schema.check(t, o)
	}
}

// Minimal render of task 2.1: the JSON equals the canonical file except for
// the UID and the current value of the datasource variable.
func TestDashboardJSONOnlyDiffersInUIDAndDatasource(t *testing.T) {
	for _, values := range []string{cmOn, goOn} {
		docs := mustRender(t, []string{gdAPI}, values)
		for i, o := range dashboardObjects(docs) {
			got := dashboardJSON(t, o)
			raw, err := os.ReadFile("../../charts/konstapel/dashboards/" + dashboardNames[i] + ".json")
			if err != nil {
				t.Fatal(err)
			}
			var want map[string]any
			if err := json.Unmarshal(raw, &want); err != nil {
				t.Fatal(err)
			}
			current := func(m map[string]any) any {
				for _, v := range m["templating"].(map[string]any)["list"].([]any) {
					if v := v.(map[string]any); v["name"] == "datasource" {
						c := v["current"]
						v["current"] = nil
						return c
					}
				}
				t.Fatal("no datasource variable")
				return nil
			}
			if c, _ := current(got).(map[string]any); c["value"] != "prom-main" {
				t.Errorf("datasource current = %v", c)
			}
			current(want)
			if got["uid"] != "konstapel-"+dashboardNames[i] {
				t.Errorf("uid = %v, want the release-name default", got["uid"])
			}
			delete(got, "uid")
			delete(want, "uid")
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s differs from the canonical JSON beyond uid and datasource", dashboardNames[i])
			}
		}
	}
}

func TestDashboardsTwoReleases(t *testing.T) {
	seenNames := map[string]string{}
	seenUIDs := map[string]string{}
	// The last release name has the Helm maximum of 53 characters.
	releases := []string{"konstapel", "konstapel-b", "prod.eu-west-1", "prod-eu-west-1", "a-release-name-that-is-longer-than-twenty-chars", "a-release-name-that-is-longer-than-twenty-other", strings.Repeat("r", 53)}
	for _, mode := range []struct{ values string }{{cmOn}, {goOn}} {
		clear(seenNames)
		clear(seenUIDs)
		for _, rel := range releases {
			docs, out, err := renderRelease(t, rel, []string{gdAPI}, mode.values)
			if err != nil {
				t.Fatalf("%s: %s", rel, out)
			}
			objs := dashboardObjects(docs)
			if len(objs) != 2 {
				t.Fatalf("%s: %d objects", rel, len(objs))
			}
			for i, o := range objs {
				n := objName(o)
				if want := rel + "-dashboard-" + dashboardNames[i]; n != want {
					t.Errorf("name %q, want %q: only the release and the dashboard name it", n, want)
				}
				if len(n) > 253 || !dnsSubdomain.MatchString(n) {
					t.Errorf("name %q is not a DNS subdomain name", n)
				}
				if prev, dup := seenNames[n]; dup {
					t.Errorf("name %q of %q collides with %q", n, rel, prev)
				}
				seenNames[n] = rel
				uid := uids(t, objs)[i]
				if len(uid) > 40 || !uidPattern.MatchString(uid) {
					t.Errorf("release %q: UID %q violates the limits", rel, uid)
				}
				if prev, dup := seenUIDs[uid]; dup {
					t.Errorf("UID %q of %q collides with %q", uid, rel, prev)
				}
				seenUIDs[uid] = rel
			}
		}
	}
	// A release named like the canonical files keeps the canonical UIDs, so
	// the first install matches a manual import of the shipped JSON.
	docs := mustRender(t, nil, cmOn)
	if got := uids(t, dashboardObjects(docs)); !reflect.DeepEqual(got, []string{"konstapel-assessment-overview", "konstapel-operational-health"}) {
		t.Errorf("default UIDs = %v", got)
	}
	// An explicit prefix is used as it is.
	docs = mustRender(t, nil, cmOn, "dashboards.uidPrefix=prod_eu-1")
	if got := uids(t, dashboardObjects(docs)); !reflect.DeepEqual(got, []string{"prod_eu-1-assessment-overview", "prod_eu-1-operational-health"}) {
		t.Errorf("prefixed UIDs = %v", got)
	}
}

func TestDashboardsUpgradeStability(t *testing.T) {
	names := func(docs []map[string]any) []string {
		var out []string
		for _, o := range dashboardObjects(docs) {
			out = append(out, objName(o))
		}
		return out
	}
	base := names(mustRender(t, []string{gdAPI}, goOn))
	baseUIDs := uids(t, dashboardObjects(mustRender(t, []string{gdAPI}, goOn)))
	if again := names(mustRender(t, []string{gdAPI}, goOn)); !reflect.DeepEqual(base, again) {
		t.Fatalf("names are not deterministic: %v and %v", base, again)
	}
	// Values that the operator accepts as updates keep names and UIDs.
	for name, change := range map[string][]string{
		"datasource":      {"dashboards.datasource.uid=other"},
		"folder":          {"dashboards.grafanaOperator.folder=F"},
		"chart version":   nil,
		"replica count":   {"replicaCount=3"},
		"sidecar labels":  {"dashboards.configMap.labels.x=y"},
		"unrelated block": {"metrics.enabled=true"},
	} {
		docs := mustRender(t, []string{gdAPI}, goOn, change...)
		if got := names(docs); !reflect.DeepEqual(got, base) {
			t.Errorf("%s change renames the resources: %v", name, got)
		}
		if got := uids(t, dashboardObjects(docs)); !reflect.DeepEqual(got, baseUIDs) {
			t.Errorf("%s change changes the UIDs: %v", name, got)
		}
	}
	// The name depends only on the release and the dashboard. A change of
	// an immutable field (instanceSelector, uid) keeps the name, so Helm
	// patches the same object and never replaces it: a replaced object's
	// finalizer deletes the dashboard UID in Grafana (compatibility.md,
	// open question 7). The API server rejects that patch (the CRD's
	// immutability rules), which the live monitoring group asserts.
	for name, change := range map[string][]string{
		"instance selector":     {"dashboards.grafanaOperator.instanceSelector.matchLabels.dashboards=other"},
		"added selector label":  {"dashboards.grafanaOperator.instanceSelector.matchLabels.team=platform"},
		"selector expression":   {"dashboards.grafanaOperator.instanceSelector.matchExpressions[0].key=team", "dashboards.grafanaOperator.instanceSelector.matchExpressions[0].operator=Exists"},
		"UID prefix":            {"dashboards.uidPrefix=new"},
		"UID prefix and select": {"dashboards.uidPrefix=new", "dashboards.grafanaOperator.instanceSelector.matchLabels.dashboards=other"},
	} {
		docs := mustRender(t, []string{gdAPI}, goOn, change...)
		if got := names(docs); !reflect.DeepEqual(got, base) {
			t.Errorf("%s change renames the resources: %v, want %v", name, got, base)
		}
	}
	if got := uids(t, dashboardObjects(mustRender(t, []string{gdAPI}, goOn, "dashboards.uidPrefix=new"))); !reflect.DeepEqual(got, []string{"new-assessment-overview", "new-operational-health"}) {
		t.Errorf("UID prefix change renders UIDs %v", got)
	}
	// A selector that only reorders keys is the same selector.
	reordered := "dashboards:\n  datasource:\n    uid: prom-main\n  grafanaOperator:\n    enabled: true\n    instanceSelector:\n      matchLabels:\n        dashboards: grafana\n"
	if got := names(mustRender(t, []string{gdAPI}, reordered)); !reflect.DeepEqual(got, base) {
		t.Errorf("equal values rename the resources: %v", got)
	}
	// ConfigMap names do not depend on any dashboard input.
	cmBase := names(mustRender(t, nil, cmOn))
	for _, change := range [][]string{{"dashboards.datasource.uid=other"}, {"dashboards.uidPrefix=new"}, {"dashboards.configMap.folder=F"}, {"dashboards.configMap.labels.x=y"}} {
		if got := names(mustRender(t, nil, cmOn, change...)); !reflect.DeepEqual(got, cmBase) {
			t.Errorf("%v renames the ConfigMaps: %v", change, got)
		}
	}
	// The ConfigMap carries the folder annotation only when set.
	for _, o := range dashboardObjects(mustRender(t, nil, cmOn, "dashboards.configMap.folder=Konstapel", "dashboards.configMap.folderAnnotation=my/folder")) {
		if a := o["metadata"].(map[string]any)["annotations"].(map[string]any); a["my/folder"] != "Konstapel" {
			t.Errorf("annotations = %v", a)
		}
	}
	for _, o := range dashboardObjects(mustRender(t, nil, cmOn)) {
		if _, ok := o["metadata"].(map[string]any)["annotations"]; ok {
			t.Errorf("ConfigMap has annotations without a folder")
		}
	}
}
