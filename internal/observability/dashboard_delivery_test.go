package observability

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// Chart delivery of the canonical dashboards (add-grafana-dashboards task
// 2.2). The chart renders the cluster form with a Helm template. These tests
// compare that render with the reference renderer clusterForm, byte for byte
// after the documented substitutions (uid and the current value of the
// datasource variable), for both dashboards, with and without a cluster.

const chartDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

var deliveredDashboards = []string{"assessment-overview", "operational-health"}

func helmTemplate(t *testing.T, set ...string) ([]byte, error) {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm is not on PATH (use devbox run -- task check)")
	}
	args := []string{"template", "rel", "../../charts/konstapel", "--namespace", "konstapel-system", "--set", "image.digest=" + chartDigest}
	for _, s := range set {
		args = append(args, "--set", s)
	}
	out, err := exec.Command("helm", args...).CombinedOutput()
	return out, err
}

// renderedDashboards returns the dashboard JSON of each ConfigMap, by name.
func renderedDashboards(t *testing.T, set ...string) map[string][]byte {
	t.Helper()
	out, err := helmTemplate(t, append([]string{"dashboards.datasource.uid=prom-main", "dashboards.configMap.enabled=true"}, set...)...)
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	got := map[string][]byte{}
	for _, doc := range bytes.Split(out, []byte("\n---")) {
		var cm struct {
			Kind     string                `json:"kind"`
			Metadata struct{ Name string } `json:"metadata"`
			Data     map[string]string     `json:"data"`
		}
		if err := yaml.Unmarshal(doc, &cm); err != nil || cm.Kind != "ConfigMap" || !strings.Contains(cm.Metadata.Name, "-dashboard-") {
			continue
		}
		for k, v := range cm.Data {
			got[strings.TrimSuffix(k, ".json")] = []byte(v)
		}
	}
	for _, n := range deliveredDashboards {
		if got[n] == nil {
			t.Fatalf("no ConfigMap for %s", n)
		}
	}
	return got
}

// substituted applies the documented substitutions to a reference JSON and
// marshals it compactly with sorted keys, as Helm's toJson does.
func substituted(t *testing.T, raw []byte, uid string) []byte {
	t.Helper()
	var d map[string]any
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	d["uid"] = uid
	list := d["templating"].(map[string]any)["list"].([]any)
	for _, v := range list {
		if vm := v.(map[string]any); vm["name"] == "datasource" {
			vm["current"] = map[string]any{"selected": true, "text": "prom-main", "value": "prom-main"}
		}
	}
	out, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestChartRendersReferenceClusterForm(t *testing.T) {
	for _, label := range []string{"", "cluster", "kube_cluster", "_k8s9"} {
		var set []string
		if label != "" {
			set = []string{"dashboards.cluster=" + label}
		}
		rendered := renderedDashboards(t, set...)
		for _, name := range deliveredDashboards {
			canonical, err := os.ReadFile("../../charts/konstapel/dashboards/" + name + ".json")
			if err != nil {
				t.Fatal(err)
			}
			want := canonical
			if label != "" {
				if want, err = clusterForm(canonical, label); err != nil {
					t.Fatal(err)
				}
			}
			wantBytes := substituted(t, want, "rel-"+name)
			if !bytes.Equal(rendered[name], wantBytes) {
				t.Errorf("%s with cluster %q: chart render differs from the reference (rendered %d bytes, reference %d)", name, label, len(rendered[name]), len(wantBytes))
			}
		}
	}
}

// The chart accepts and rejects the same cluster labels as validClusterLabel.
func TestChartClusterLabelValidationMatchesReference(t *testing.T) {
	labels := []string{"cluster", "kube_cluster", "_x", "a1", "1a", "a-b", "a.b", "__name", "", "a b", `a"b`, "é"}
	for l := range reservedLabels {
		labels = append(labels, l)
	}
	slices.Sort(labels)
	for _, l := range labels {
		if l == "" {
			continue
		}
		_, err := helmTemplate(t, "dashboards.cluster="+l)
		refErr := validClusterLabel(l)
		if (err == nil) != (refErr == nil) {
			t.Errorf("label %q: chart error %v, reference error %v", l, err != nil, refErr)
		}
	}
}
