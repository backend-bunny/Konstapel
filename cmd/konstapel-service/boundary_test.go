package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/oscal-compass/compliance-to-policy-go/v2/policy"

	"github.com/backend-bunny/Konstapel/internal/servicecmd"
	"github.com/backend-bunny/Konstapel/internal/usercmd"
)

// The build boundary of the runtime image (add-kubectl-plugin task 5.1,
// design decision 7 and the owner decision of 2026-12-19): the image ships
// this entry point as konstapel. Its build must not contain a Konstapel
// interactive command tree, completion code or adapter, or the native CLI
// or kubectl plugin. Cobra may enter it only through the reviewed
// Kubernetes library path in testdata/cobra-paths.txt. The native CLI
// (cmd/konstapel) and the kubectl plugin may adopt Cobra for their command
// tree and completion; they are separate builds with their own closures.

const (
	module = "github.com/backend-bunny/Konstapel"
	cobra  = "github.com/spf13/cobra"
)

// imageEnv is the target of the runtime image build (melange.yaml:
// x86_64, CGO_ENABLED=0), so the closure is the one the image links.
func imageEnv() []string {
	return append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
}

func isCobra(path string) bool { return path == cobra || strings.HasPrefix(path, cobra+"/") }

// userCLI reports a Konstapel package of the user command line: the native
// CLI and plugin entry points, the reserved command tree and completion
// package internal/cli (task 5.2), and any package named for completion.
// internal/usercmd is not one: its Cobra-free flag adapters are the user
// commands that the image keeps for compatibility.
func userCLI(path string) bool {
	if path != module && !strings.HasPrefix(path, module+"/") {
		return false
	}
	switch rel := strings.TrimPrefix(path, module); {
	case rel == "/cmd/konstapel", rel == "/cmd/kubectl-konstapel":
		return true
	case rel == "/internal/cli", strings.HasPrefix(rel, "/internal/cli/"):
		return true
	default:
		return strings.Contains(strings.ToLower(rel), "complet")
	}
}

// closure is `go list -deps` of pkg for the image target: every package
// in the build, direct or indirect, with its direct imports.
func closure(t *testing.T, pkg string) map[string][]string {
	t.Helper()
	c := exec.Command("go", "list", "-deps", "-f", `{{.ImportPath}}{{range .Imports}} {{.}}{{end}}`, pkg)
	c.Env = imageEnv()
	out, err := c.Output()
	if err != nil {
		t.Fatalf("go list -deps %s: %v", pkg, err)
	}
	deps := map[string][]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(line)
		deps[f[0]] = f[1:]
	}
	return deps
}

// cobraEdges returns every import edge "importer -> imported" of a closure
// that lies on a path to a Cobra package: the imported package is Cobra or
// reaches Cobra through its own imports.
func cobraEdges(deps map[string][]string) []string {
	reaches := map[string]bool{}
	for p := range deps {
		if isCobra(p) {
			reaches[p] = true
		}
	}
	for changed := true; changed; {
		changed = false
		for p, imports := range deps {
			if !reaches[p] && slices.ContainsFunc(imports, func(i string) bool { return reaches[i] }) {
				reaches[p], changed = true, true
			}
		}
	}
	var edges []string
	for p, imports := range deps {
		for _, i := range imports {
			if reaches[i] {
				edges = append(edges, p+" -> "+i)
			}
		}
	}
	slices.Sort(edges)
	return edges
}

// reviewedCobraEdges reads testdata/cobra-paths.txt.
func reviewedCobraEdges(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile("testdata/cobra-paths.txt")
	if err != nil {
		t.Fatal(err)
	}
	var edges []string
	for _, line := range strings.Split(string(raw), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			edges = append(edges, line)
		}
	}
	slices.Sort(edges)
	return edges
}

// unreviewed returns the edges of got that are not reviewed, and the
// reviewed edges that got does not have.
func unreviewed(got, reviewed []string) (added, gone []string) {
	for _, e := range got {
		if !slices.Contains(reviewed, e) {
			added = append(added, e)
		}
	}
	for _, e := range reviewed {
		if !slices.Contains(got, e) {
			gone = append(gone, e)
		}
	}
	return added, gone
}

// TestServiceBuildCobraPaths: in the closure of the exact image build,
// Cobra enters only through the reviewed edges. A new importer anywhere on
// a path to Cobra (in this module or in a dependency) fails until it is
// reviewed and recorded; a recorded edge that is gone fails too, so the
// record stays exact.
func TestServiceBuildCobraPaths(t *testing.T) {
	added, gone := unreviewed(cobraEdges(closure(t, ".")), reviewedCobraEdges(t))
	for _, e := range added {
		t.Errorf("unreviewed path to Cobra in the runtime image build: %s (review it; see testdata/cobra-paths.txt)", e)
	}
	for _, e := range gone {
		t.Errorf("reviewed edge %s is no longer in the build; remove it from testdata/cobra-paths.txt", e)
	}
}

// TestServiceBuildHasNoUserCLI: the image build links no user command
// tree, completion package or user CLI entry point. It is the service
// build: it links the controller manager and the download server, and the
// user commands that the image keeps for compatibility.
func TestServiceBuildHasNoUserCLI(t *testing.T) {
	deps := closure(t, ".")
	for p := range deps {
		if userCLI(p) {
			t.Errorf("the runtime image build links the user CLI package %s", p)
		}
	}
	for _, want := range []string{
		module + "/internal/servicecmd", module + "/internal/controller", module + "/internal/download",
		module + "/internal/usercmd", "sigs.k8s.io/controller-runtime/pkg/manager",
	} {
		if _, ok := deps[want]; !ok {
			t.Errorf("the runtime image build does not link %s; is this still the service build?", want)
		}
	}
}

// TestBoundaryChecksAreReal: the checks find what they look for. A program
// that links Cobra through a command tree package of its own shows that
// unreviewed edge; the reserved command tree and completion paths and the
// user CLI entry points are user CLI packages; internal/usercmd is not.
func TestBoundaryChecksAreReal(t *testing.T) {
	added, _ := unreviewed(cobraEdges(closure(t, "./testdata/linkscobra")), reviewedCobraEdges(t))
	if !slices.Contains(added, module+"/cmd/konstapel-service/testdata/linkscobra/cli -> "+cobra) {
		t.Errorf("a Cobra command tree shows unreviewed edges %v", added)
	}
	for _, p := range []string{"/cmd/konstapel", "/cmd/kubectl-konstapel", "/internal/cli", "/internal/cli/completion", "/internal/shellcompletion"} {
		if !userCLI(module + p) {
			t.Errorf("%s is not detected as a user CLI package", p)
		}
	}
	for _, p := range []string{module + "/internal/usercmd", module + "/internal/servicecmd", module + "/cmd/konstapel-service", module + "/internal/client", "k8s.io/component-base/cli/flag"} {
		if userCLI(p) {
			t.Errorf("%s is detected as a user CLI package", p)
		}
	}
}

// buildInfo builds pkg as scripts/build.sh image builds it under melange
// (-trimpath, -buildvcs=false, the version ldflag, CGO_ENABLED=0,
// linux/amd64) and returns `go version -m` of the executable.
func buildInfo(t *testing.T, pkg string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "konstapel")
	b := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags", "-X main.version=9.9.9", "-o", bin, pkg)
	b.Env = imageEnv()
	if out, err := b.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", pkg, err, out)
	}
	out, err := exec.Command("go", "version", "-m", bin).Output()
	if err != nil {
		t.Fatalf("go version -m: %v", err)
	}
	return string(out)
}

// metadata is the module information of `go version -m`: the main package
// path and the linked module paths.
func metadata(info string) (path string, deps []string, build []string) {
	for _, line := range strings.Split(info, "\n") {
		f := strings.Split(strings.TrimSpace(line), "\t")
		switch {
		case len(f) >= 2 && f[0] == "path":
			path = f[1]
		case len(f) >= 2 && f[0] == "dep":
			deps = append(deps, f[1])
		case len(f) >= 2 && f[0] == "build":
			build = append(build, f[1])
		}
	}
	return path, deps, build
}

// TestServiceExecutableMetadata: the module metadata of the executable,
// built as the image builds it, names this entry point. It records the
// Cobra module only at the go.mod version and only while the reviewed
// path brings it in (TestServiceBuildCobraPaths checks the path itself).
// The positive control shows that a Cobra-linked build records Cobra.
func TestServiceExecutableMetadata(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the service executable")
	}
	info := buildInfo(t, ".")
	path, deps, build := metadata(info)
	if path != module+"/cmd/konstapel-service" {
		t.Errorf("main package %q, want %s/cmd/konstapel-service", path, module)
	}
	if !slices.Contains(deps, "sigs.k8s.io/controller-runtime") {
		t.Errorf("the service executable records no controller-runtime module: %v", deps)
	}
	for _, want := range []string{"CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64", "-trimpath=true"} {
		if !slices.Contains(build, want) {
			t.Errorf("build settings %v lack %s", build, want)
		}
	}
	reviewed := reviewedCobraEdges(t)
	if slices.ContainsFunc(deps, isCobra) != (len(reviewed) > 0) {
		t.Errorf("the executable records Cobra %v, but %d reviewed edges bring it in", slices.ContainsFunc(deps, isCobra), len(reviewed))
	}
	if slices.ContainsFunc(deps, isCobra) {
		want, err := exec.Command("go", "list", "-m", "-f", "{{.Version}}", cobra).Output()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(info, "\tdep\t"+cobra+"\t"+strings.TrimSpace(string(want))+"\t") {
			t.Errorf("the executable records Cobra at another version than go.mod (%s):\n%s", strings.TrimSpace(string(want)), info)
		}
	}
	_, deps, _ = metadata(buildInfo(t, "./testdata/linkscobra"))
	if !slices.ContainsFunc(deps, isCobra) {
		t.Fatalf("a Cobra-linked executable records %v; the metadata check is not working", deps)
	}
}

// flagsOf returns the flags that `konstapel <command> -h` lists.
func flagsOf(t *testing.T, bin, command string) []string {
	t.Helper()
	c := exec.Command(bin, command, "-h")
	c.Env = append(os.Environ(), "KUBECONFIG="+filepath.Join(t.TempDir(), "absent"))
	var errOut bytes.Buffer
	c.Stderr = &errOut
	err := c.Run()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 1 || !strings.Contains(errOut.String(), "flag: help requested") {
		t.Fatalf("%s -h: %v %q", command, err, errOut.String())
	}
	var flags []string
	for _, m := range regexp.MustCompile(`(?m)^  -([a-z0-9-]+)`).FindAllStringSubmatch(errOut.String(), -1) {
		flags = append(flags, m[1])
	}
	return flags
}

// TestChartInvocationsKeepTheirFlags: the Helm chart starts the image as
// `konstapel controller` and `konstapel download-server` with flags (no
// command override, so the image entrypoint runs). Every flag the chart
// templates pass is a flag of the service build.
func TestChartInvocationsKeepTheirFlags(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the service executable")
	}
	bin := filepath.Join(t.TempDir(), "konstapel")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	for template, command := range map[string]string{"controller.yaml": "controller", "download.yaml": "download-server"} {
		raw, err := os.ReadFile(filepath.Join("../../charts/konstapel/templates", template))
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		if strings.Contains(text, "command:") || !strings.Contains(text, "args:\n            - "+command+"\n") {
			t.Fatalf("%s does not start the image entrypoint with %q", template, command)
		}
		have := flagsOf(t, bin, command)
		chart := regexp.MustCompile(`(?m)^\s+- --([a-z0-9-]+)`).FindAllStringSubmatch(text, -1)
		if len(chart) < 5 {
			t.Fatalf("%s: found %d chart flags", template, len(chart))
		}
		for _, m := range chart {
			if !slices.Contains(have, m[1]) {
				t.Errorf("%s passes --%s, which %s of the service build does not define", template, m[1], command)
			}
		}
	}
}

func invoke(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := dispatch(context.Background(), args, strings.NewReader(""), &out, &errOut)
	return code, out.String(), errOut.String()
}

// TestImageUserCommands: the image keeps the user commands. Each gives the
// same exit status and output as a direct call of the shared Cobra-free
// adapter, with the standalone invocation name.
func TestImageUserCommands(t *testing.T) {
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "absent"))
	for _, args := range [][]string{
		{"preview", "-h"},
		{"preview", "--bogus"},
		{"replay"},
		{"replay", "-h"},
		{"evidence"},
		{"evidence", "help"},
		{"status", "-h"},
		{"status", "run"},
	} {
		code, out, errOut := invoke(args...)
		var dOut, dErr bytes.Buffer
		cmd, ok := usercmd.Lookup(args[0])
		if !ok {
			t.Fatalf("%s is not a user command", args[0])
		}
		want := cmd(context.Background(), usercmd.Env{Stdin: strings.NewReader(""), Stdout: &dOut, Stderr: &dErr, Version: version}, args[1:])
		if code != want || out != dOut.String() || errOut != dErr.String() {
			t.Errorf("%v: image (%d, %q, %q), direct (%d, %q, %q)", args, code, out, errOut, want, dOut.String(), dErr.String())
		}
		if strings.Contains(out+errOut, "kubectl konstapel") {
			t.Errorf("%v: help shows the plugin name", args)
		}
	}
}

// TestServiceCommandsReachTheirStartup: controller and the prototype
// commands reach their startup hooks; the version and usage texts are the
// shared ones.
func TestServiceCommandsReachTheirStartup(t *testing.T) {
	savedC, savedP := servicecmd.StartController, servicecmd.StartProvider
	t.Cleanup(func() { servicecmd.StartController, servicecmd.StartProvider = savedC, savedP })
	var started []string
	servicecmd.StartController = func(args []string, v string) error {
		started = append(started, "controller "+strings.Join(args, " ")+" "+v)
		return errors.New("manager not started in tests")
	}
	servicecmd.StartProvider = func(string, map[string]string) (policy.Provider, error) {
		started = append(started, "provider")
		return nil, errors.New("provider not started in tests")
	}
	t.Chdir(t.TempDir())
	if code, _, errOut := invoke("controller", "--leader-elect=true"); code != 1 || !strings.Contains(errOut, "manager not started in tests") ||
		!slices.Contains(started, "controller --leader-elect=true "+version) {
		t.Errorf("controller: exit %d stderr %q started %v", code, errOut, started)
	}
	if code, _, errOut := invoke(); code != 1 || !strings.Contains(errOut, "usage: konstapel controller|download-server|evidence|preview|replay|status|version|") {
		t.Errorf("no arguments: exit %d stderr %q", code, errOut)
	}
	for _, arg := range []string{"version", "--version"} {
		if code, out, errOut := invoke(arg); code != 0 || out != usercmd.VersionText(usercmd.Env{Version: version}) || errOut != "" {
			t.Errorf("%s: exit %d stdout %q stderr %q", arg, code, out, errOut)
		}
	}
}

// authoringPackages are the bundle authoring packages of the standalone
// program (enable-independent-bundle-authoring task 1.3).
var authoringPackages = []string{module + "/internal/authorcmd", module + "/internal/bundle/scaffold", module + "/internal/bundle/importlock", module + "/internal/bundle/fixtures",
	module + "/internal/bundle/baseline", module + "/internal/bundle/oscalresolve", module + "/internal/bundle/projectbuild",
	module + "/internal/bundle/publish",
	module + "/internal/bundle/profilegen"}

// TestServiceBuildHasNoAuthoring: the image build links no bundle
// authoring package, and the executable built as the image builds it
// contains no function of one; the standalone program has them, so the
// checks find what they look for. "bundle" is not a command of the image:
// like every name that is not a service or user command, it reaches the
// prototype path of servicecmd.Run, which fails here without content, and
// it creates no project. "bundle lock" also fails there and writes no
// lock file.
func TestServiceBuildHasNoAuthoring(t *testing.T) {
	image, standalone := closure(t, "."), closure(t, "../konstapel")
	for _, p := range authoringPackages {
		if _, ok := image[p]; ok {
			t.Errorf("the runtime image build links the authoring package %s", p)
		}
		if _, ok := standalone[p]; !ok {
			t.Errorf("the standalone program does not link %s; is the check still real?", p)
		}
	}

	t.Chdir(t.TempDir())
	code, out, errOut := invoke("bundle", "init", "--repository", "https://git.example.com/acme/policies", "acme")
	if code != 1 || strings.Contains(out+errOut, "Created bundle project") {
		t.Errorf("bundle init: exit %d stdout %q stderr %q", code, out, errOut)
	}
	if _, err := os.Stat("acme"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("bundle init in the image created a project: %v", err)
	}
	if strings.Contains(out+errOut, "create and maintain a policy bundle project") {
		t.Error("the image lists the authoring command")
	}
	for _, args := range [][]string{{"bundle", "lock"}, {"bundle", "lock", "--refresh", "."}, {"bundle", "lock", "-h"},
		{"bundle", "validate"}, {"bundle", "validate", "-h"}, {"bundle", "test"}, {"bundle", "test", "-h"},
		{"bundle", "build", "--out", "out"}, {"bundle", "build", "-h"},
		{"bundle", "push", "--repository", "registry.example.com/acme/labels", "out"}, {"bundle", "push", "-h"},
		{"bundle", "profile", "--digest", "sha256:" + strings.Repeat("a", 64), "--baseline", "custom", "--out", "profile.yaml", "out"}, {"bundle", "profile", "-h"},
		{"bundle", "--help"}} {
		code, out, errOut := invoke(args...)
		if code != 1 || strings.Contains(out+errOut, "konstapel bundle ") || strings.Contains(out+errOut, "bundle.lock") || strings.Contains(out+errOut, "test-result.json") ||
			strings.Contains(out+errOut, "ComplianceProfile") {
			t.Errorf("%q: exit %d stdout %q stderr %q", args, code, out, errOut)
		}
	}
	if entries, err := os.ReadDir("."); err != nil || len(entries) != 0 {
		t.Errorf("bundle commands in the image created files: %v %v", entries, err)
	}
}

// TestServiceExecutableHasNoAuthoring: the service executable, built as
// the image builds it, contains no function of an authoring package; the
// standalone executable does.
func TestServiceExecutableHasNoAuthoring(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the service and standalone executables")
	}
	for pkg, want := range map[string]bool{".": false, "../konstapel": true} {
		bin := filepath.Join(t.TempDir(), "konstapel")
		b := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", bin, pkg)
		b.Env = imageEnv()
		if out, err := b.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", pkg, err, out)
		}
		raw, err := os.ReadFile(bin)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range authoringPackages {
			if got := bytes.Contains(raw, []byte(p+".")); got != want {
				t.Errorf("%s contains functions of %s: %t, want %t", pkg, p, got, want)
			}
		}
	}
}
