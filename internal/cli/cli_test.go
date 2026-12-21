package cli

import (
	"bytes"
	"context"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/usercmd"
)

// pluginHelp is the root help of the kubectl plugin before the command tree
// (usercmd.PluginHelp of add-kubectl-plugin task 1.2). The tree must render
// the same bytes.
const pluginHelp = `Usage: kubectl konstapel <command> [flags]

Commands:
  preview   preview a change of a compliance configuration against a cluster
  evidence  register, upload, download and show supporting evidence
  replay    re-evaluate a retained package offline
  status    show recorded binding and run status (read-only)
  version   print the version

Run "kubectl konstapel <command> -h" for the flags of a command.
`

// standaloneHelp is the root help of the standalone program. It also
// lists the completion command (task 5.4).
const standaloneHelp = `Usage: konstapel <command> [flags]

Commands:
  preview     preview a change of a compliance configuration against a cluster
  evidence    register, upload, download and show supporting evidence
  replay      re-evaluate a retained package offline
  status      show recorded binding and run status (read-only)
  version     print the version
  completion  print the Bash or Zsh completion script

Service and prototype commands:
  controller  run the controller manager
  generate    prototype: render the policy

Run "konstapel <command> -h" for the flags of a command.
`

// fakeService records the service commands that run.
type fakeService struct{ ran [][]string }

func (f *fakeService) service() *Service {
	return &Service{
		Commands: []Command{{"controller", "run the controller manager"}, {"generate", "prototype: render the policy"}},
		Run: func(_ context.Context, env usercmd.Env, args []string) int {
			f.ran = append(f.ran, append([]string{}, args...))
			if len(args) == 0 {
				env.Stderr.Write([]byte("usage: konstapel controller|generate\n"))
			}
			return 1
		},
	}
}

type result struct {
	code           int
	stdout, stderr string
}

func execute(name string, opts Options, args ...string) result {
	var out, errOut bytes.Buffer
	env := usercmd.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut, Version: "9.9.9", Name: name}
	code := Execute(context.Background(), env, args, opts)
	return result{code, out.String(), errOut.String()}
}

// TestRootInvocations: help, version, no arguments and unknown commands of
// both entry points. Cobra adds no text of its own, a flag before the
// command name is an unknown command, and an unknown command never reaches
// a service command.
func TestRootInvocations(t *testing.T) {
	const version = "konstapel version 9.9.9\n"
	for _, tc := range []struct {
		standalone bool
		args       []string
		want       result
	}{
		{false, nil, result{1, "", pluginHelp}},
		{false, []string{"-h"}, result{0, pluginHelp, ""}},
		{false, []string{"--help"}, result{0, pluginHelp, ""}},
		{false, []string{"help"}, result{0, pluginHelp, ""}},
		{false, []string{"help", "preview", "--bogus"}, result{0, pluginHelp, ""}},
		{false, []string{"version"}, result{0, version, ""}},
		{false, []string{"--version"}, result{0, version, ""}},
		{false, []string{"version", "--bogus", "-h"}, result{0, version, ""}},
		{false, []string{"bogus"}, result{1, "", "kubectl konstapel: unknown command \"bogus\"\n\n" + pluginHelp}},
		{false, []string{"bogus", "--bogus"}, result{1, "", "kubectl konstapel: unknown command \"bogus\"\n\n" + pluginHelp}},
		{false, []string{""}, result{1, "", "kubectl konstapel: unknown command \"\"\n\n" + pluginHelp}},
		{false, []string{"--context", "lab", "preview", "-h"}, result{1, "", "kubectl konstapel: unknown command \"--context\"\n\n" + pluginHelp}},
		{false, []string{"-", "replay"}, result{1, "", "kubectl konstapel: unknown command \"-\"\n\n" + pluginHelp}},
		{false, []string{"completion", "bash"}, result{1, "", "kubectl konstapel: unknown command \"completion\"\n\n" + pluginHelp}},
		{false, []string{"controller"}, result{1, "", "kubectl konstapel: unknown command \"controller\"\n\n" + pluginHelp}},
		{false, []string{"generate", "--bogus"}, result{1, "", "kubectl konstapel: unknown command \"generate\"\n\n" + pluginHelp}},
		{true, nil, result{1, "", "usage: konstapel controller|generate\n"}},
		{true, []string{"-h"}, result{0, standaloneHelp, ""}},
		{true, []string{"help", "controller"}, result{0, standaloneHelp, ""}},
		{true, []string{"--version"}, result{0, version, ""}},
		{true, []string{"bogus"}, result{1, "", "konstapel: unknown command \"bogus\"\n\n" + standaloneHelp}},
		{true, []string{"--leader-elect=false", "controller"}, result{1, "", "konstapel: unknown command \"--leader-elect=false\"\n\n" + standaloneHelp}},
	} {
		f := &fakeService{}
		opts, name := Options{}, "kubectl konstapel"
		if tc.standalone {
			opts, name = Options{Service: f.service()}, ""
		}
		if got := execute(name, opts, tc.args...); got != tc.want {
			t.Errorf("standalone %t %q:\ngot  %+v\nwant %+v", tc.standalone, tc.args, got, tc.want)
		}
		if tc.standalone && tc.args != nil && len(f.ran) != 0 {
			t.Errorf("%q ran service commands %q", tc.args, f.ran)
		}
		if tc.standalone && tc.args == nil && (len(f.ran) != 1 || len(f.ran[0]) != 0) {
			t.Errorf("no arguments ran %q, want the service usage", f.ran)
		}
	}
}

// TestServiceCommandsGetTheirArguments: a standalone service command gets
// its name and every later argument unchanged, Go flag syntax and help
// flags included; the plugin has none of them.
func TestServiceCommandsGetTheirArguments(t *testing.T) {
	for _, args := range [][]string{
		{"controller"},
		{"controller", "-h"},
		{"controller", "--leader-elect=false", "-metrics-bind-address", "0", "extra"},
		{"generate", "--help", "--", "-x"},
	} {
		f := &fakeService{}
		got := execute("", Options{Service: f.service()}, args...)
		if got.code != 1 || got.stdout != "" || got.stderr != "" || len(f.ran) != 1 || !slices.Equal(f.ran[0], args) {
			t.Errorf("%q: %+v ran %q", args, got, f.ran)
		}
	}
}

// TestUserCommandsAreUnparsed: each user command of the tree gives the same
// exit status and the same bytes on both streams as a direct call of the
// usercmd command with the same arguments, under both entry points. The
// arguments include Go flag syntax that a pflag parser would reject or read
// differently, help flags with their pinned exits (replay -h exits 1) and
// flags before positional arguments.
func TestUserCommandsAreUnparsed(t *testing.T) {
	cases := [][]string{
		{"preview", "-h"},
		{"preview", "--help"},
		{"preview", "-help"},
		{"preview", "--bogus"},
		{"preview", "-f", "absent.yaml", "-format=yaml"},
		{"preview", "-f", "absent.yaml", "--timeout", "0"},
		{"preview"},
		{"replay"},
		{"replay", "-h"},
		{"replay", "-package"},
		{"replay", "--package=", "extra"},
		{"evidence"},
		{"evidence", "help"},
		{"evidence", "-h"},
		{"evidence", "bogus"},
		{"evidence", "--kubeconfig", "absent", "status", "x"},
		{"evidence", "status"},
		{"evidence", "status", "-h"},
		{"evidence", "upload", "x"},
		{"status", "help"},
		{"status", "-h"},
		{"status", "-format", "yaml"},
		{"status", "--request-timeout", "0"},
		{"status", "bogus"},
		{"status", "run"},
		{"status", "binding", "a", "b"},
	}
	for _, name := range []string{"", "kubectl konstapel"} {
		for _, args := range cases {
			got := execute(name, Options{}, args...)
			var out, errOut bytes.Buffer
			cmd, ok := usercmd.Lookup(args[0])
			if !ok {
				t.Fatalf("%s is not a user command", args[0])
			}
			env := usercmd.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut, Version: "9.9.9", Name: name}
			want := result{cmd(context.Background(), env, args[1:]), out.String(), errOut.String()}
			if got != want {
				t.Errorf("%q %q:\ntree   %+v\ndirect %+v", name, args, got, want)
			}
		}
	}
}

// TestCommandTree: the leaves are exactly the user commands and version
// (plugin) plus the service commands (standalone), and every leaf passes
// its arguments unparsed. The completion command of Cobra is not added: the
// standalone program has its own completion command, the plugin none.
func TestCommandTree(t *testing.T) {
	f := &fakeService{}
	for _, tc := range []struct {
		opts Options
		want []string
	}{
		{Options{}, []string{"evidence", "help", "preview", "replay", "status", "version"}},
		{Options{Service: f.service()}, []string{"completion", "controller", "evidence", "generate", "help", "preview", "replay", "status", "version"}},
		{Options{Service: f.service(), Authoring: (&fakeService{}).authoring()}, []string{"bundle", "completion", "controller", "evidence", "generate", "help", "preview", "replay", "status", "version"}},
	} {
		r := newRoot(usercmd.Env{}, tc.opts)
		r.cmd.InitDefaultHelpCmd()
		r.cmd.InitDefaultCompletionCmd()
		var got []string
		for _, c := range r.cmd.Commands() {
			got = append(got, c.Name())
			if !c.DisableFlagParsing {
				t.Errorf("%s parses flags", c.Name())
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, tc.want) {
			t.Errorf("commands %q, want %q", got, tc.want)
		}
	}
	for _, c := range userCommands {
		if _, ok := usercmd.Lookup(c.Name); !ok {
			t.Errorf("%s is not a user command", c.Name)
		}
	}
}

// TestPackageLinksNoServiceCode: the tree, which the plugin links, does not
// depend on the service and prototype commands, the bundle authoring
// commands, the controller or the manager startup.
func TestPackageLinksNoServiceCode(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, dep := range strings.Fields(string(out)) {
		for _, banned := range []string{
			"/internal/servicecmd", "/internal/controller", "/internal/observability",
			"/internal/authorcmd", "/internal/bundle/scaffold", "/internal/bundle/importlock", "/internal/bundle/fixtures",
			"/internal/bundle/baseline", "/internal/bundle/oscalresolve", "/internal/bundle/projectbuild", "/internal/bundle/publish",
			"controller-runtime/pkg/manager", "controller-runtime/pkg/leaderelection", "controller-runtime/pkg/metrics/server",
		} {
			if strings.HasSuffix(dep, banned) || strings.Contains(dep, banned+"/") {
				t.Errorf("internal/cli depends on %s", dep)
			}
		}
	}
}

func (f *fakeService) authoring() *Authoring {
	return &Authoring{
		Commands: []Command{{"bundle", "create and maintain a policy bundle project (standalone only)"}},
		Run: func(_ context.Context, env usercmd.Env, args []string) int {
			f.ran = append(f.ran, append([]string{}, args...))
			return 7
		},
	}
}

// authoringHelp is the root help of the standalone program with the
// authoring commands (enable-independent-bundle-authoring task 1.3).
const authoringHelp = `Usage: konstapel <command> [flags]

Commands:
  preview     preview a change of a compliance configuration against a cluster
  evidence    register, upload, download and show supporting evidence
  replay      re-evaluate a retained package offline
  status      show recorded binding and run status (read-only)
  version     print the version
  completion  print the Bash or Zsh completion script

Bundle authoring commands:
  bundle  create and maintain a policy bundle project (standalone only)

Service and prototype commands:
  controller  run the controller manager
  generate    prototype: render the policy

Run "konstapel <command> -h" for the flags of a command.
`

// TestAuthoringCommands: the standalone tree lists the authoring commands
// in their own section and passes their arguments unchanged; without
// Options.Authoring (the kubectl plugin) they are unknown commands and
// never run.
func TestAuthoringCommands(t *testing.T) {
	svc, auth := &fakeService{}, &fakeService{}
	opts := Options{Service: svc.service(), Authoring: auth.authoring()}
	if got := execute("", opts, "-h"); got != (result{0, authoringHelp, ""}) {
		t.Errorf("help %+v", got)
	}
	if got := execute("", opts, "bundle", "init", "--repository=https://x", "-h", "dir"); got.code != 7 || got.stdout != "" || got.stderr != "" {
		t.Errorf("bundle: %+v", got)
	}
	if len(auth.ran) != 1 || !slices.Equal(auth.ran[0], []string{"bundle", "init", "--repository=https://x", "-h", "dir"}) || len(svc.ran) != 0 {
		t.Errorf("ran authoring %q service %q", auth.ran, svc.ran)
	}
	for _, o := range []Options{{}, {Service: svc.service()}} {
		name, help := "kubectl konstapel", pluginHelp
		if o.Service != nil {
			name, help = "", standaloneHelp
		}
		got := execute(name, o, "bundle", "init", "dir")
		invocation := name
		if invocation == "" {
			invocation = "konstapel"
		}
		if got != (result{1, "", invocation + ": unknown command \"bundle\"\n\n" + help}) {
			t.Errorf("without authoring: %+v", got)
		}
		if strings.Contains(help, "bundle") {
			t.Error("the help without authoring lists bundle")
		}
	}
	if len(auth.ran) != 1 || len(svc.ran) != 0 {
		t.Errorf("an unknown bundle command ran %q %q", auth.ran, svc.ran)
	}
}
