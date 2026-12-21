package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle"
)

// The bundle authoring commands are only in the standalone program
// (enable-independent-bundle-authoring task 1.3). The plugin does not
// expose them in its command tree and does not contain their packages.

// authoringPackages are the packages that only the standalone program
// links.
var authoringPackages = []string{
	"github.com/backend-bunny/Konstapel/internal/authorcmd",
	"github.com/backend-bunny/Konstapel/internal/bundle/scaffold",
	"github.com/backend-bunny/Konstapel/internal/bundle/importlock",
	"github.com/backend-bunny/Konstapel/internal/bundle/fixtures",
	"github.com/backend-bunny/Konstapel/internal/bundle/baseline",
	"github.com/backend-bunny/Konstapel/internal/bundle/oscalresolve",
	"github.com/backend-bunny/Konstapel/internal/bundle/projectbuild",
	"github.com/backend-bunny/Konstapel/internal/bundle/publish",
	"github.com/backend-bunny/Konstapel/internal/bundle/profilegen",
}

// TestPluginHasNoAuthoringPackages: the dependency closure of the plugin
// has no authoring package; the closure of the standalone program has
// them, so the check finds what it looks for.
func TestPluginHasNoAuthoringPackages(t *testing.T) {
	deps := func(pkg string) map[string]bool {
		out, err := exec.Command("go", "list", "-deps", pkg).Output()
		if err != nil {
			t.Fatalf("go list -deps %s: %v", pkg, err)
		}
		m := map[string]bool{}
		for _, p := range strings.Fields(string(out)) {
			m[p] = true
		}
		return m
	}
	plugin, standalone := deps("."), deps("../konstapel")
	for _, p := range authoringPackages {
		if plugin[p] {
			t.Errorf("kubectl-konstapel links the authoring package %s", p)
		}
		if !standalone[p] {
			t.Errorf("konstapel does not link %s; is the check still real?", p)
		}
	}
}

// TestPluginExposesNoAuthoringCommands runs the built programs in an
// empty directory outside the repository with only PATH and a private
// HOME. The standalone program creates a bundle project there that loads;
// the plugin, also through kubectl, reports "bundle" as an unknown command
// and creates nothing. The plugin executable contains no function of an
// authoring package; the standalone executable does.
func TestPluginExposesNoAuthoringCommands(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the programs")
	}
	e := buildEntryPoints(t)
	work := t.TempDir()
	t.Chdir(work)
	for _, inv := range e.invokers {
		dir := "acme-" + inv.name
		r := e.run(t, inv.argv("bundle", "init", "--repository", "https://git.example.com/acme/policies", dir))
		if inv.name == "standalone" {
			if r.code != 0 || !strings.Contains(r.stdout, "Created bundle project "+dir) {
				t.Fatalf("standalone bundle init: %+v", r)
			}
			p, err := bundle.LoadProject(filepath.Join(work, dir))
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Placeholders) != 1 {
				t.Errorf("placeholders %v", p.Placeholders)
			}
			if l := e.run(t, inv.argv("bundle", "lock", dir)); l.code != 0 || !strings.Contains(l.stdout, "The project needs no bundle.lock.") {
				t.Errorf("standalone bundle lock: %+v", l)
			}
			// validate runs and names the unresolved placeholder; test
			// runs with only the built programs in PATH, so without the
			// Kyverno CLI, and names it.
			if v := e.run(t, inv.argv("bundle", "validate", dir)); v.code != 1 || !strings.Contains(v.stderr, "unresolved mapping placeholder") {
				t.Errorf("standalone bundle validate: %+v", v)
			}
			if v := e.run(t, inv.argv("bundle", "test", dir), "PATH="+built.dir); v.code != 1 || !strings.Contains(v.stderr, "Kyverno CLI toolchain") {
				t.Errorf("standalone bundle test: %+v", v)
			}
			// build runs and refuses a project outside Git (only the built
			// programs are in PATH, so also without git).
			if v := e.run(t, inv.argv("bundle", "build", "--out", "acme-out", dir), "PATH="+built.dir); v.code != 1 || !strings.Contains(v.stderr, "No bundle was built.") {
				t.Errorf("standalone bundle build: %+v", v)
			}
			// push runs and refuses a directory that is not a built
			// layout, before it reads a credential or sends a request.
			if v := e.run(t, inv.argv("bundle", "push", "--repository", "registry.example.com/acme/labels", "acme-out")); v.code != 1 || !strings.Contains(v.stderr, "Nothing was pushed.") {
				t.Errorf("standalone bundle push: %+v", v)
			}
			// profile runs and refuses a missing layout.
			if v := e.run(t, inv.argv("bundle", "profile", "--digest", "sha256:"+strings.Repeat("a", 64), "--baseline", "custom", "acme-out")); v.code != 1 || !strings.Contains(v.stderr, "No profile was generated.") {
				t.Errorf("standalone bundle profile: %+v", v)
			}
			continue
		}
		if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, `kubectl konstapel: unknown command "bundle"`) {
			t.Errorf("%s bundle init: %+v", inv.name, r)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("%s bundle init created %s: %v", inv.name, dir, err)
		}
		// "bundle lock" in the project of the standalone program: unknown,
		// and no lock file.
		for _, args := range [][]string{{"bundle", "lock", "acme-standalone"}, {"bundle", "lock", "--refresh", "acme-standalone"},
			{"bundle", "validate", "acme-standalone"}, {"bundle", "test", "acme-standalone"},
			{"bundle", "build", "--out", "acme-out", "acme-standalone"},
			{"bundle", "push", "--repository", "registry.example.com/acme/labels", "acme-out"},
			{"bundle", "profile", "--digest", "sha256:" + strings.Repeat("a", 64), "--baseline", "custom", "--out", "acme-profile.yaml", "acme-out"}} {
			if l := e.run(t, inv.argv(args...)); l.code != 1 || l.stdout != "" || !strings.Contains(l.stderr, `kubectl konstapel: unknown command "bundle"`) {
				t.Errorf("%s %q: %+v", inv.name, args, l)
			}
		}
		for _, f := range []string{"acme-standalone/bundle.lock", "acme-standalone/test-result.json", "acme-out", "acme-profile.yaml"} {
			if _, err := os.Stat(filepath.FromSlash(f)); !os.IsNotExist(err) {
				t.Errorf("%s bundle commands created %s: %v", inv.name, f, err)
			}
		}
		if h := e.run(t, inv.argv("-h")); h.code != 0 || strings.Contains(h.stdout, "bundle") {
			t.Errorf("%s help: %+v", inv.name, h)
		}
	}
	for name, want := range map[string]bool{"kubectl-konstapel": false, "konstapel": true} {
		raw, err := os.ReadFile(filepath.Join(built.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range authoringPackages {
			if got := bytes.Contains(raw, []byte(p+".")); got != want {
				t.Errorf("%s contains functions of %s: %t, want %t", name, p, got, want)
			}
		}
	}
}
