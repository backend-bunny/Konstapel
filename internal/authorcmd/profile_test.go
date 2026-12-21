package authorcmd

import (
	"bytes"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
)

// treeOf records every file below dir with its bytes.
func treeOf(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(p)
		out[p] = string(raw)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestProfileCommand: the command writes the proposal to standard output
// or to a new file, reports what it did not select, refuses a required
// value without a default and writes nothing then. It sends no request to
// the cluster of KUBECONFIG or of the in-cluster environment, and it
// changes no file except the new output file.
func TestProfileCommand(t *testing.T) {
	var requests atomic.Int32
	cluster := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "no", http.StatusForbidden)
	}))
	defer cluster.Close()
	work := t.TempDir()
	t.Chdir(work)
	kubeconfig := filepath.Join(work, "kubeconfig")
	if err := os.WriteFile(kubeconfig, []byte(`apiVersion: v1
kind: Config
clusters: [{name: c, cluster: {server: "`+cluster.URL+`"}}]
users: [{name: u, user: {token: t}}]
contexts: [{name: c, context: {cluster: c, user: u, namespace: default}}]
current-context: c
`), 0o600); err != nil {
		t.Fatal(err)
	}
	host, port, _ := strings.Cut(strings.TrimPrefix(cluster.URL, "http://"), ":")
	t.Setenv("KUBECONFIG", kubeconfig)
	t.Setenv("KUBERNETES_SERVICE_HOST", host)
	t.Setenv("KUBERNETES_SERVICE_PORT", port)
	t.Setenv("HTTPS_PROXY", cluster.URL)
	t.Setenv("HTTP_PROXY", cluster.URL)

	a, err := bundletest.V2(bundletest.V2Options{TeamSchema: true, Mutate: func(files map[string][]byte, _ *bundle.Descriptor) {
		files["content/schemas/team.json"] = []byte(`{"type":"object","additionalProperties":false,"required":["registry"],"properties":{"team":{"type":"string","default":"platform"},"registry":{"type":"string","minLength":1}}}` + "\n")
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := bundle.WriteLayout("layout", a); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("values.yaml", []byte("require-team-label:\n  registry: registry.example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	before := treeOf(t, work)

	// Missing required value: no output and no file.
	code, out, errOut := run("profile", "--digest", a.ManifestDigest, "--baseline", "custom", "--out", "missing.yaml", "layout")
	if code != 1 || out != "" || !strings.Contains(errOut, `policy "require-team-label" parameters: parameters (root): required property "registry" is missing`) ||
		!strings.Contains(errOut, "No profile was generated.") {
		t.Errorf("missing value: exit %d stdout %q stderr %q", code, out, errOut)
	}

	// Standard output: only the proposal; the summary is on standard error.
	code, out, errOut = run("profile", "--digest", a.ManifestDigest, "--baseline", "ccm", "--values", "values.yaml", "layout")
	if code != 0 {
		t.Fatalf("exit %d stderr %q", code, errOut)
	}
	var p v1alpha1.ComplianceProfile
	if err := yaml.UnmarshalStrict([]byte(out), &p); err != nil {
		t.Fatalf("stdout is not a profile: %v\n%s", err, out)
	}
	if p.Spec.Baseline != "ccm" || p.Spec.Bundle.Digest != a.ManifestDigest || len(p.Spec.Policies) != 1 ||
		string(p.Spec.Policies[0].Parameters.Raw) != `{"registry":"registry.example.com","team":"platform"}` {
		t.Errorf("profile %+v\n%s", p.Spec, out)
	}
	for _, want := range []string{"Generated ComplianceProfile acme-labels-ccm for bundle acme-labels 0.1.0, baseline ccm: 1 selected checks.",
		"not mapped by the baseline: require-owner-label", "The profile is not applied."} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr %q lacks %q", errOut, want)
		}
	}
	t.Logf("proposal:\n%s", out)

	// --out: a new file, the summary on standard output; an existing file
	// is not replaced.
	code, out, errOut = run("profile", "--digest", a.ManifestDigest, "--baseline", "custom", "--policy", "require-owner-label", "--out", "owner.yaml", "layout")
	if code != 0 || errOut != "" || !strings.Contains(out, "mapped by the baseline, not selected: require-team-label") || !strings.Contains(out, "Proposal: owner.yaml") {
		t.Fatalf("--out: exit %d stdout %q stderr %q", code, out, errOut)
	}
	written, err := os.ReadFile("owner.yaml")
	if err != nil || !bytes.Contains(written, []byte("- exceptions:\n      eligibility: Forbidden\n    name: require-owner-label\n")) {
		t.Errorf("owner.yaml: %v\n%s", err, written)
	}
	code, _, errOut = run("profile", "--digest", a.ManifestDigest, "--baseline", "custom", "--out", "owner.yaml", "layout")
	if code != 1 || !strings.Contains(errOut, "--out owner.yaml exists") {
		t.Errorf("existing --out: exit %d stderr %q", code, errOut)
	}
	if again, _ := os.ReadFile("owner.yaml"); !bytes.Equal(again, written) {
		t.Error("owner.yaml changed")
	}

	if n := requests.Load(); n != 0 {
		t.Errorf("%d requests reached the configured cluster", n)
	}
	after := treeOf(t, work)
	if _, ok := after[filepath.Join(work, "owner.yaml")]; !ok {
		t.Error("owner.yaml missing")
	}
	delete(after, filepath.Join(work, "owner.yaml"))
	if len(after) != len(before) {
		t.Errorf("files %d before, %d after (only owner.yaml is new)", len(before), len(after))
	}
	for p, b := range before {
		if after[p] != b {
			t.Errorf("%s changed", p)
		}
	}
}

func TestProfileUsage(t *testing.T) {
	d := "sha256:" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		args     []string
		code     int
		out, err string
	}{
		{[]string{"profile", "-h"}, 0, "Usage: konstapel bundle profile", ""},
		{[]string{"profile"}, 1, "", "name exactly one OCI image layout"},
		{[]string{"profile", "--baseline", "b", "l"}, 1, "", "--digest is required"},
		{[]string{"profile", "--digest", d, "l"}, 1, "", "--baseline is required"},
		{[]string{"profile", "--digest", d, "--baseline", "b", "--values", "missing.yaml", "l"}, 1, "", "--values: open missing.yaml"},
		{[]string{"-h"}, 0, "profile   generate a ComplianceProfile proposal", ""},
	} {
		code, out, errOut := run(tc.args...)
		if code != tc.code || !strings.Contains(out, tc.out) || !strings.Contains(errOut, tc.err) || (tc.out == "" && out != "") {
			t.Errorf("%q: exit %d stdout %q stderr %q", tc.args, code, out, errOut)
		}
	}
}
