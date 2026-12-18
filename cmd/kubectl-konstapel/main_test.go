package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/usercmd"
)

func invoke(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(context.Background(), args, strings.NewReader(""), &out, &errOut)
	return code, out.String(), errOut.String()
}

// TestVersionMatchesTheSharedText: the plugin prints the same version text
// as the standalone binary (both use usercmd.VersionText).
func TestVersionMatchesTheSharedText(t *testing.T) {
	want := usercmd.VersionText(usercmd.Env{Version: version})
	for _, arg := range []string{"version", "--version"} {
		code, out, errOut := invoke(arg)
		if code != 0 || out != want || errOut != "" {
			t.Errorf("%s: exit %d stdout %q stderr %q, want %q", arg, code, out, errOut, want)
		}
	}
}

// TestRootHelp: help goes to stdout with exit 0 and names only the user
// commands and the plugin invocation; no arguments is a usage error.
func TestRootHelp(t *testing.T) {
	for _, arg := range []string{"-h", "--help", "help"} {
		code, out, errOut := invoke(arg)
		if code != 0 || errOut != "" || !strings.Contains(out, "Usage: kubectl konstapel <command>") {
			t.Errorf("%s: exit %d stdout %q stderr %q", arg, code, out, errOut)
		}
		for _, c := range []string{"preview", "evidence", "replay", "status"} {
			if !strings.Contains(out, c) {
				t.Errorf("%s: help lacks %s", arg, c)
			}
		}
		for _, c := range []string{"controller", "download-server", "generate", "deliver", "convert", "acceptance", "validate"} {
			if strings.Contains(out, c) {
				t.Errorf("%s: help lists %s", arg, c)
			}
		}
	}
	code, out, errOut := invoke()
	if code != 1 || out != "" || !strings.Contains(errOut, "Usage: kubectl konstapel") {
		t.Errorf("no arguments: exit %d stdout %q stderr %q", code, out, errOut)
	}
}

// TestUserCommandParity: each user command gives the plugin the same exit
// status and output as a direct call of the shared command with the same
// Env, and its help shows the plugin invocation name.
func TestUserCommandParity(t *testing.T) {
	for _, args := range [][]string{
		{"preview", "-h"},
		{"preview", "--bogus"},
		{"replay"},
		{"replay", "-h"},
		{"evidence"},
		{"evidence", "help"},
		{"evidence", "bogus"},
		{"status", "help"},
		{"status", "-h"},
		{"status", "bogus"},
		{"status", "run"},
	} {
		code, out, errOut := invoke(args...)
		var dOut, dErr bytes.Buffer
		cmd, ok := usercmd.Lookup(args[0])
		if !ok {
			t.Fatalf("%s is not a user command", args[0])
		}
		env := usercmd.Env{Stdin: strings.NewReader(""), Stdout: &dOut, Stderr: &dErr, Version: version, Name: pluginName}
		want := cmd(context.Background(), env, args[1:])
		if code != want || out != dOut.String() || errOut != dErr.String() {
			t.Errorf("%v: plugin (%d, %q, %q), direct (%d, %q, %q)", args, code, out, errOut, want, dOut.String(), dErr.String())
		}
		if text := out + errOut; strings.Contains(text, "konstapel "+args[0]) && !strings.Contains(text, pluginName+" "+args[0]) {
			t.Errorf("%v: help shows the standalone name: %q", args, text)
		}
	}
}

// TestRejectsOtherCommands: service, prototype and unknown commands exit 1
// with an error on stderr, nothing on stdout, and no startup. The entry
// point imports no code that could start them (see TestNoServiceStartup).
func TestRejectsOtherCommands(t *testing.T) {
	for _, name := range []string{"controller", "download-server", "generate", "deliver", "convert", "acceptance", "validate", "bogus"} {
		code, out, errOut := invoke(name)
		if code != 1 || out != "" || !strings.Contains(errOut, "unknown command") || !strings.Contains(errOut, name) {
			t.Errorf("%s: exit %d stdout %q stderr %q", name, code, out, errOut)
		}
	}
}

// TestNoServiceStartup: the plugin does not link the controller, the
// observability startup or the controller manager. The package main of
// cmd/konstapel, which holds the prototype commands, is not importable.
func TestNoServiceStartup(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, dep := range strings.Fields(string(out)) {
		for _, banned := range []string{
			"/internal/controller", "/internal/observability",
			"controller-runtime/pkg/manager", "controller-runtime/pkg/leaderelection", "controller-runtime/pkg/metrics/server",
		} {
			if strings.HasSuffix(dep, banned) || strings.Contains(dep, banned+"/") {
				t.Errorf("kubectl-konstapel depends on %s", dep)
			}
		}
	}
}

// TestKubectlDiscoversThePlugin runs the real kubectl: the binary on PATH
// is listed by "kubectl plugin list" and runs as "kubectl konstapel".
// Devbox provides kubectl; without it the test skips locally and fails in CI.
func TestKubectlDiscoversThePlugin(t *testing.T) {
	kubectl, err := exec.LookPath("kubectl")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("kubectl is not on PATH; the pinned Devbox environment provides it")
		}
		t.Skip("kubectl is not on PATH")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	build := exec.Command("go", "build", "-ldflags", "-X main.version=9.9.9", "-o", filepath.Join(bin, "kubectl-konstapel"), ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	// Only the plugin directory is on PATH, plus the directory of kubectl.
	env := append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+filepath.Dir(kubectl), "KUBECONFIG="+filepath.Join(dir, "absent"))
	c := exec.Command(kubectl, "plugin", "list")
	c.Env = env
	out, err := c.CombinedOutput()
	if err != nil || !strings.Contains(string(out), filepath.Join(bin, "kubectl-konstapel")) {
		t.Fatalf("plugin list: %v\n%s", err, out)
	}
	for args, want := range map[string]string{"version": "konstapel version 9.9.9\n", "--help": "Usage: kubectl konstapel <command>"} {
		c := exec.Command(kubectl, "konstapel", args)
		c.Env = env
		out, err := c.Output()
		if err != nil || !strings.Contains(string(out), want) {
			t.Errorf("kubectl konstapel %s: %v %q", args, err, out)
		}
	}
	// A cluster-free user command through kubectl keeps its own exit status.
	c = exec.Command(kubectl, "konstapel", "replay")
	c.Env = env
	if err := c.Run(); err == nil {
		t.Error("kubectl konstapel replay without a package must fail")
	} else if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != usercmd.ExitReplayFailed {
		t.Errorf("replay exit: %v", err)
	}
}

// TestDocumentedPluginExamples: every flag in a documented plugin or
// standalone example of the plugin section is a flag of the preview command.
func TestDocumentedPluginExamples(t *testing.T) {
	data, err := os.ReadFile("../../docs/policy-preview.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	_, section, ok := strings.Cut(doc, "### Plugin for kubectl")
	if !ok {
		t.Fatal("no plugin section")
	}
	section, _, _ = strings.Cut(section, "\n## ")
	_, _, help := invoke("preview", "-h")
	_, helpOut, _ := invoke("preview", "-h")
	help = helpOut + help
	found := 0
	for _, block := range strings.Split(section, "```bash\n")[1:] {
		block, _, _ = strings.Cut(block, "```")
		for _, f := range strings.Fields(strings.ReplaceAll(block, "\\\n", " ")) {
			if strings.HasPrefix(f, "-") && !strings.Contains(help, "  -"+strings.TrimLeft(f, "-")) {
				t.Errorf("documented flag %s is not a preview flag", f)
			}
			if strings.HasPrefix(f, "-") {
				found++
			}
		}
	}
	if found < 6 {
		t.Fatalf("found %d documented flags", found)
	}
}
