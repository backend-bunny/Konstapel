package authorcmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/fixtures"
	"github.com/backend-bunny/Konstapel/internal/bundle/oscalresolve"
	"github.com/backend-bunny/Konstapel/internal/bundle/projectbuild"
)

func TestBuildUsage(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, tc := range []struct {
		args     []string
		code     int
		out, err string
	}{
		{[]string{"-h"}, 0, "build     build the bundle from the clean Git commit", ""},
		{[]string{"build", "-h"}, 0, "Usage: konstapel bundle build --out DIR [PROJECT]", ""},
		{[]string{"build"}, 1, "", "--out is required"},
		{[]string{"build", "--out", "x", "a", "b"}, 1, "", "name at most one project directory"},
		{[]string{"build", "--bogus"}, 1, "", "flag provided but not defined: -bogus"},
		{[]string{"build", "--out", "x", "absent"}, 1, "", "No bundle was built."},
	} {
		code, out, errOut := run(tc.args...)
		if code != tc.code || !strings.Contains(out, tc.out) || !strings.Contains(errOut, tc.err) || (tc.out == "" && out != "") {
			t.Errorf("%q: exit %d stdout %q stderr %q", tc.args, code, out, errOut)
		}
	}
	if _, err := os.Stat("x"); !os.IsNotExist(err) {
		t.Errorf("a refused build wrote its output: %v", err)
	}
}

// TestBuild runs the authoring workflow in an empty directory outside the
// Konstapel repository: init, resolve the mapping, add a LICENSE, test,
// commit, build. A directory outside Git, an uncommitted change and an
// existing output directory are refused and write nothing.
func TestBuild(t *testing.T) {
	if _, err := (oscalresolve.Resolver{}).Check(t.Context()); err != nil {
		if os.Getenv("KONSTAPEL_REQUIRE_OSCAL_RESOLVER") != "" {
			t.Fatalf("%s is required: %v", oscalresolve.ToolName, err)
		}
		t.Skipf("no supported OSCAL resolver: %v", err)
	}
	if _, err := (fixtures.Kyverno{}).Check(t.Context()); err != nil {
		if os.Getenv("KONSTAPEL_REQUIRE_KYVERNO") != "" {
			t.Fatalf("the Kyverno CLI is required: %v", err)
		}
		t.Skipf("no supported Kyverno CLI: %v", err)
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skipf("no git: %v", err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	for k, v := range map[string]string{"GIT_AUTHOR_NAME": "A", "GIT_AUTHOR_EMAIL": "a@example.com", "GIT_COMMITTER_NAME": "C", "GIT_COMMITTER_EMAIL": "c@example.com",
		"GIT_AUTHOR_DATE": "2026-01-02T03:04:05Z", "GIT_COMMITTER_DATE": "2026-01-02T03:04:05Z"} {
		t.Setenv(k, v)
	}
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	work := t.TempDir()
	t.Chdir(work)
	if code, _, errOut := run("init", "--repository", repo, "acme"); code != 0 {
		t.Fatal(errOut)
	}
	resolveMapping(t, "acme")
	if err := os.WriteFile(filepath.Join("acme", "LICENSE"), []byte("Example license\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := run("test", "acme"); code != 0 {
		t.Fatal(errOut)
	}

	code, out, errOut := run("build", "--out", "out", "acme")
	if code != 1 || out != "" || !strings.Contains(errOut, "not in a Git work tree") || !strings.Contains(errOut, "No bundle was built.") {
		t.Fatalf("outside Git: exit %d stdout %q stderr %q", code, out, errOut)
	}
	git("init", "-q", "--object-format=sha1", ".")
	git("add", "-A")
	git("commit", "-q", "-m", "acme")

	t.Chdir("acme")
	code, out, errOut = run("build", "--out", filepath.Join(work, "out"))
	if code != 0 || errOut != "" {
		t.Fatalf("build: exit %d stdout %q stderr %q", code, out, errOut)
	}
	v, err := projectbuild.Verify(filepath.Join(work, "out"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Built bundle acme 0.1.0 from " + repo + " at commit " + v.Descriptor.Source.Revision + " (project path acme, commit time 2026-01-02T03:04:05Z).",
		"  baseline custom: content/baseline-custom.catalog.json",
		"OCI image layout: " + filepath.Join(work, "out"),
		"Manifest digest: " + v.ManifestDigest,
		"Provenance predicate: " + filepath.Join(work, "out", projectbuild.ProvenanceFile) + "\n",
		"The bundle is not pushed and not signed. The provenance is not attested.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout %q lacks %q", out, want)
		}
	}
	if v.Record.Tools.Konstapel != "9.9.9" || v.Descriptor.Format != bundle.FormatV2 {
		t.Errorf("record %+v", v.Record)
	}

	// Profile generation from the built layout (task 3.4): the scaffold's
	// "labels" is required and has no default, so it must be supplied.
	layoutDir := filepath.Join(work, "out")
	code, out, errOut = run("profile", "--digest", v.ManifestDigest, "--baseline", "custom", layoutDir)
	if code != 1 || out != "" || !strings.Contains(errOut, `required property "labels" is missing`) {
		t.Errorf("profile without values: exit %d stdout %q stderr %q", code, out, errOut)
	}
	values := filepath.Join(work, "values.yaml")
	if err := os.WriteFile(values, []byte("require-labels:\n  labels:\n    - key: team\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = run("profile", "--digest", v.ManifestDigest, "--baseline", "custom", "--values", values, layoutDir)
	if code != 0 || !strings.Contains(out, "baseline: custom\n") || !strings.Contains(out, "digest: "+v.ManifestDigest+"\n") ||
		!strings.Contains(out, "- allowedValues: []\n        key: team\n") {
		t.Errorf("profile: exit %d stdout %q stderr %q", code, out, errOut)
	}

	code, _, errOut = run("build", "--out", filepath.Join(work, "out"))
	if code != 1 || !strings.Contains(errOut, "exists") {
		t.Errorf("existing output: exit %d stderr %q", code, errOut)
	}
	pol := filepath.Join("policies", "require-labels.yaml")
	raw, _ := os.ReadFile(pol)
	if err := os.WriteFile(pol, append(raw, "# edit\n"...), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = run("build", "--out", filepath.Join(work, "out2"))
	if code != 1 || !strings.Contains(errOut, "uncommitted bundle project") || !strings.Contains(errOut, "M acme/policies/require-labels.yaml") {
		t.Errorf("uncommitted: exit %d stderr %q", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(work, "out2")); !os.IsNotExist(err) {
		t.Errorf("a refused build wrote its output: %v", err)
	}
}
