package main

// add-kubectl-plugin 5.4: shell completion through the built standalone
// program, the built plugin, the completion adapter kubectl_complete-konstapel
// and, when kubectl is available (required in CI), the real kubectl, which
// runs the adapter from PATH for "kubectl konstapel ...". The cluster is the
// recording RBAC API server of access_test.go with the status world and
// roles of status_access_test.go.

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// adapter is the completion adapter of the plugin.
const adapter = "kubectl_complete-konstapel"

// completionInvokers return the invokers of a completion request for the
// words after "konstapel", the last one the word to complete. They run the
// hidden __complete command of each program, the adapter as kubectl runs it,
// and kubectl's own __complete command, which runs the adapter from PATH.
func completionInvokers(t *testing.T, e *entryPoints) []invoker {
	t.Helper()
	// The adapter is next to the plugin, as in an installation directory.
	src, err := os.ReadFile(adapter)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(built.dir, adapter), src, 0o755); err != nil {
		t.Fatal(err)
	}
	inv := []invoker{
		{"standalone", func(args ...string) []string {
			return append([]string{filepath.Join(built.dir, "konstapel"), "__complete"}, args...)
		}},
		{"plugin", func(args ...string) []string {
			return append([]string{filepath.Join(built.dir, "kubectl-konstapel"), "__complete"}, args...)
		}},
		{"adapter", func(args ...string) []string { return append([]string{filepath.Join(built.dir, adapter)}, args...) }},
	}
	for _, i := range e.invokers {
		if i.name == "kubectl" {
			kubectl := i.argv()[0]
			inv = append(inv, invoker{"kubectl", func(args ...string) []string {
				return append([]string{kubectl, "__complete", "konstapel"}, args...)
			}})
		}
	}
	return inv
}

// candidates returns the candidate names (without descriptions) and the
// directive of a completion response.
func candidates(t *testing.T, stdout string) ([]string, string) {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	directive := lines[len(lines)-1]
	if !strings.HasPrefix(directive, ":") {
		t.Fatalf("no directive: %q", stdout)
	}
	var names []string
	for _, l := range lines[:len(lines)-1] {
		name, _, _ := strings.Cut(l, "\t")
		names = append(names, name)
	}
	return names, directive
}

// TestCompletionCallerAccess: status NAME candidates come from one bounded
// list request as the identity that the status command uses, through every
// entry point. Each failure (unknown context, unreadable kubeconfig, denied
// list, rejected credentials, an invalid --request-timeout, a time-out) gives
// no candidates and no text, and a name that the caller types by hand still
// works with the named get. Commands, flags, values and contexts send no
// request.
func TestCompletionCallerAccess(t *testing.T) {
	if testing.Short() {
		t.Skip("builds both programs")
	}
	e := buildEntryPoints(t)
	invokers := completionInvokers(t, e)
	// The status reader role has no list on runs. The shipped assessment
	// operator role has it: the user reader gets that role here.
	authz := statusAuthorizer(t)
	for name, g := range loadRoles(t, "../../config/rbac/assessment-operator.yaml") {
		authz.roles[name] = g
	}
	authz.bindings["reader"] = []string{"konstapel-assessment-operator"}
	lab := newAPIServer(t, authz, statusWorld(t), nil)
	// The context other-cluster reaches a server that never answers.
	release := make(chan struct{})
	slow := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(slow.Close)
	t.Cleanup(func() { close(release) })
	dir := t.TempDir()
	kc := writeKubeconfig(t, filepath.Join(dir, "kubeconfig"), lab.srv, slow, "status-reader")
	current := writeKubeconfig(t, filepath.Join(dir, "current"), lab.srv, slow, "named-reader")
	contexts := []string{"anonymous", "as-alice", "named-reader", "nobody", "operator", "other-cluster", "partial", "previewer", "reader", "registrar", "revoked", "status-reader", "viewer"}

	for _, tc := range []struct {
		name string
		args []string
		env  []string
		want []string
		// directive of the response
		directive string
		// user of the one list request; "" for no request
		user     string
		resource string
		// named is a status command that must succeed afterwards with the
		// same credentials.
		named []string
		max   time.Duration
	}{
		{name: "binding names", args: []string{"status", "binding", "--kubeconfig", kc, ""}, want: []string{"audit-all", "deny-prod"},
			directive: ":4", user: "status-reader", resource: "compliancebindings"},
		{name: "run names, Go flag syntax", args: []string{"status", "-kubeconfig=" + kc, "-context", "reader", "--verbose", "run", "run-"},
			want: []string{"run-1", "run-2", "run-9"}, directive: ":4", user: "reader", resource: "assessmentruns"},
		{name: "run list outside the status reader role", args: []string{"status", "--kubeconfig", kc, "run", ""}, directive: ":4",
			user: "status-reader", resource: "assessmentruns", named: []string{"status", "run", "run-1", "--kubeconfig", kc}},
		{name: "prefix", args: []string{"status", "--kubeconfig", kc, "binding", "de"}, want: []string{"deny-prod"},
			directive: ":4", user: "status-reader", resource: "compliancebindings"},
		{name: "KUBECONFIG", args: []string{"status", "binding", ""}, env: []string{"KUBECONFIG=" + kc}, want: []string{"audit-all", "deny-prod"},
			directive: ":4", user: "status-reader", resource: "compliancebindings"},
		{name: "kubeconfig impersonation", args: []string{"status", "--kubeconfig", kc, "--context", "as-alice", "binding", ""},
			want: []string{"audit-all", "deny-prod"}, directive: ":4", user: "alice", resource: "compliancebindings"},
		{name: "denied list, manual named get", args: []string{"status", "binding", "--kubeconfig", current, ""}, directive: ":4",
			user: "named-reader", resource: "compliancebindings", named: []string{"status", "binding", "deny-prod", "--kubeconfig", current}},
		{name: "denied run list, manual named get", args: []string{"status", "run", "--kubeconfig", kc, "--context", "named-reader", ""}, directive: ":4",
			user: "named-reader", resource: "assessmentruns", named: []string{"status", "run", "run-1", "--kubeconfig", kc, "--context", "named-reader"}},
		{name: "no roles", args: []string{"status", "--kubeconfig", kc, "--context", "nobody", "binding", ""}, directive: ":4",
			user: "nobody", resource: "compliancebindings"},
		{name: "rejected credentials", args: []string{"status", "--kubeconfig", kc, "--context", "revoked", "binding", ""}, directive: ":4",
			resource: "compliancebindings"},
		{name: "unknown context", args: []string{"status", "--kubeconfig", kc, "--context", "absent", "binding", ""}, directive: ":4"},
		{name: "unreadable kubeconfig", args: []string{"status", "--kubeconfig", filepath.Join(dir, "absent"), "binding", ""}, directive: ":4"},
		{name: "no kubeconfig", args: []string{"status", "binding", ""}, directive: ":4"},
		{name: "invalid request timeout", args: []string{"status", "--kubeconfig", kc, "--request-timeout", "0", "binding", ""}, directive: ":4"},
		{name: "time limit", args: []string{"status", "--kubeconfig", kc, "--context", "other-cluster", "--request-timeout=1s", "binding", ""},
			directive: ":4", max: 4 * time.Second},
		// Local completion only.
		{name: "commands", args: []string{"st"}, want: []string{"status"}, directive: ":4"},
		{name: "status views", args: []string{"status", "--kubeconfig", kc, ""}, want: []string{"binding", "run"}, directive: ":4"},
		{name: "flags", args: []string{"status", "--kubeconfig", kc, "--f"}, want: []string{"--format"}, directive: ":4"},
		{name: "flag values", args: []string{"status", "--format", ""}, want: []string{"text", "json"}, directive: ":4"},
		{name: "contexts", args: []string{"status", "--kubeconfig", kc, "--context", ""}, want: contexts, directive: ":4"},
		{name: "contexts of KUBECONFIG", args: []string{"preview", "-context=s"}, env: []string{"KUBECONFIG=" + kc}, want: []string{"status-reader"}, directive: ":4"},
		{name: "evidence names are not listed", args: []string{"evidence", "status", "--kubeconfig", kc, ""}, directive: ":4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, inv := range invokers {
				start := time.Now()
				res := e.run(t, inv.argv(tc.args...), tc.env...)
				elapsed := time.Since(start)
				reqs := lab.take()
				if res.code != 0 {
					t.Fatalf("%s: exit %d\nstdout: %s\nstderr: %s", inv.name, res.code, res.stdout, res.stderr)
				}
				got, directive := candidates(t, res.stdout)
				if !slices.Equal(got, tc.want) || directive != tc.directive {
					t.Errorf("%s: %q %s, want %q %s", inv.name, got, directive, tc.want, tc.directive)
				}
				if tc.max != 0 && elapsed > tc.max {
					t.Errorf("%s: completion took %s", inv.name, elapsed)
				}
				// The diagnostics of __complete go to standard error, which
				// the shells discard. They do not show the error.
				if strings.Contains(res.stderr, "forbidden") || strings.Contains(res.stderr, "Unauthorized") || strings.Contains(res.stderr, "token") {
					t.Errorf("%s: stderr shows the failure: %q", inv.name, res.stderr)
				}
				if tc.resource == "" {
					if len(reqs) != 0 {
						t.Errorf("%s: requests %v", inv.name, requestSet(reqs))
					}
				} else {
					if len(reqs) != 1 || reqs[0].Verb != "list" || reqs[0].Resource != tc.resource || reqs[0].Namespace != "" {
						t.Fatalf("%s: requests %v, want one list of %s", inv.name, requestSet(reqs), tc.resource)
					}
					q, _ := url.ParseQuery(reqs[0].Query)
					if q.Get("limit") != "500" || q.Get("continue") != "" || q.Has("watch") || q.Has("labelSelector") || q.Has("fieldSelector") {
						t.Errorf("%s: unbounded or unexpected list %s?%s", inv.name, reqs[0].Path, reqs[0].Query)
					}
					checkRequests(t, reqs, tc.user)
					readOnly(t, reqs)
				}
				if tc.named == nil {
					continue
				}
				// Manual named get: the command that the caller completes by
				// hand works with the get permission only.
				prog := "kubectl-konstapel"
				if inv.name == "standalone" {
					prog = "konstapel"
				}
				named := e.run(t, append([]string{filepath.Join(built.dir, prog)}, tc.named...), tc.env...)
				reqs = lab.take()
				if named.code != 0 || len(reqs) == 0 || slices.ContainsFunc(reqs, func(r apiRequest) bool { return r.Verb != "get" || !r.Allowed }) {
					t.Errorf("%s: manual %q: exit %d requests %v\n%s%s", inv.name, tc.named, named.code, requestSet(reqs), named.stdout, named.stderr)
				}
			}
		})
	}
}

// TestCompletionAdapter: the adapter prefers the plugin in its own
// directory, then the plugin in PATH, and never a plugin in the working
// directory.
func TestCompletionAdapter(t *testing.T) {
	if testing.Short() {
		t.Skip("builds both programs")
	}
	buildEntryPoints(t)
	src, err := os.ReadFile(adapter)
	if err != nil {
		t.Fatal(err)
	}
	// fake is a plugin that names itself in its completion response.
	fake := func(dir, label string) {
		t.Helper()
		script := "#!/bin/sh\n[ \"$1\" = __complete ] || exit 9\necho " + label + "\necho :4\n"
		if err := os.WriteFile(filepath.Join(dir, "kubectl-konstapel"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	install, pathDir, work := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(install, adapter), src, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), adapter)
	if err := os.Symlink(filepath.Join(install, adapter), link); err != nil {
		t.Fatal(err)
	}
	fake(pathDir, "path")
	fake(work, "work")
	run := func(argv0 string) string {
		cmd := exec.Command(argv0, "status", "")
		cmd.Dir, cmd.Env = work, []string{"PATH=" + pathDir}
		cmd.Stderr = io.Discard
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v", argv0, err)
		}
		return strings.TrimSpace(string(out))
	}
	if got := run(filepath.Join(install, adapter)); got != "path\n:4" {
		t.Errorf("no plugin next to the adapter: %q, want the plugin in PATH", got)
	}
	fake(install, "installed")
	if got := run(filepath.Join(install, adapter)); got != "installed\n:4" {
		t.Errorf("plugin next to the adapter: %q", got)
	}
	// A symbolic link in another directory uses the plugin in PATH, which
	// is the plugin that kubectl runs.
	if got := run(link); got != "path\n:4" {
		t.Errorf("symbolic link: %q", got)
	}
	// The real plugin answers through the adapter with the words unchanged.
	real := filepath.Join(t.TempDir(), adapter)
	if err := os.WriteFile(real, src, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(real, "status", "--format", "")
	cmd.Env = []string{"PATH=" + built.dir, "HOME=" + t.TempDir()}
	out, err := cmd.Output()
	if err != nil || string(out) != "text\njson\n:4\n" {
		t.Errorf("adapter with the real plugin in PATH: %q %v", out, err)
	}
}

// bashScript completes the words after it in Bash: $1 is the program, the
// other arguments are the words of the command line, the last one the word
// to complete. It loads bash-completion ($BASH_COMPLETION), the completion
// script of the program and calls the completion function as Bash does on
// TAB.
const bashScript = `
source "$BASH_COMPLETION"
prog=$1; shift
COMP_WORDS=("$@"); COMP_CWORD=$(( ${#COMP_WORDS[@]} - 1 ))
COMP_LINE="${COMP_WORDS[*]}"; COMP_POINT=${#COMP_LINE}
source <("$prog" completion bash)
__start_${prog} "$prog" "${COMP_WORDS[COMP_CWORD]}" "${COMP_WORDS[COMP_CWORD-1]}" 2>/dev/null
printf '%s\n' "${COMPREPLY[@]}"
`

// TestBashCompletion: Bash completes the standalone program with the
// script of "konstapel completion bash", and "kubectl konstapel" with the
// script of "kubectl completion bash" and the adapter in PATH. The Cobra
// scripts need the bash-completion package. The test runs when it finds
// it (KONSTAPEL_TEST_BASH_COMPLETION, the PATH or a standard location) and is
// skipped otherwise, unless KONSTAPEL_REQUIRE_SHELL_COMPLETION is set (the
// Devbox environment sets it). TestInstalledCompletion checks the installed
// files in Bash and Zsh.
func TestBashCompletion(t *testing.T) {
	if testing.Short() {
		t.Skip("builds both programs")
	}
	bash, lib := bashWithCompletion(t)
	e := buildEntryPoints(t)
	invokers := completionInvokers(t, e)
	lab := newAPIServer(t, statusAuthorizer(t), statusWorld(t), nil)
	other := newAPIServer(t, &authorizer{}, statusWorld(t), nil)
	kc := writeKubeconfig(t, filepath.Join(t.TempDir(), "kubeconfig"), lab.srv, other.srv, "status-reader")
	hasKubectl := slices.ContainsFunc(invokers, func(i invoker) bool { return i.name == "kubectl" })
	for _, tc := range []struct {
		prog  string
		words []string
		want  []string
		list  bool
	}{
		{"konstapel", []string{"konstapel", "st"}, []string{"status"}, false},
		{"konstapel", []string{"konstapel", "status", "--form"}, []string{"--format"}, false},
		{"konstapel", []string{"konstapel", "status", "--format=j"}, []string{"json"}, false},
		{"konstapel", []string{"konstapel", "status", "--context", "status-r"}, []string{"status-reader"}, false},
		{"konstapel", []string{"konstapel", "status", "binding", ""}, []string{"audit-all", "deny-prod"}, true},
		{"kubectl", []string{"kubectl", "konstapel", "st"}, []string{"status"}, false},
		{"kubectl", []string{"kubectl", "konstapel", "status", "-"}, []string{"--context", "--format", "--kubeconfig", "--limit", "--query-timeout", "--request-timeout", "--verbose"}, false},
		{"kubectl", []string{"kubectl", "konstapel", "status", "binding", "de"}, []string{"deny-prod"}, true},
		{"kubectl", []string{"kubectl", "konstapel", "status", "--context", "named-reader", "binding", ""}, nil, true},
	} {
		if tc.prog == "kubectl" && !hasKubectl {
			continue
		}
		res := e.run(t, append([]string{bash, "-c", bashScript, "bash", tc.prog}, tc.words...), "KUBECONFIG="+kc, "BASH_COMPLETION="+lib)
		got := strings.Fields(res.stdout)
		if res.code != 0 || !slices.Equal(got, tc.want) {
			t.Errorf("%q: exit %d %q, want %q\n%s", tc.words, res.code, got, tc.want, res.stderr)
		}
		if reqs := lab.take(); tc.list != (len(reqs) == 1) || len(reqs) > 1 {
			t.Errorf("%q: requests %v", tc.words, requestSet(reqs))
		}
		if reqs := other.take(); len(reqs) != 0 {
			t.Errorf("%q: requests to another cluster %v", tc.words, requestSet(reqs))
		}
	}
}

// shellMissing stops a shell completion test, or fails it when
// KONSTAPEL_REQUIRE_SHELL_COMPLETION is set. The pinned Devbox environment
// has Bash, bash-completion and Zsh and sets the variable, so that a missing
// tool cannot skip the tests in CI.
func shellMissing(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("KONSTAPEL_REQUIRE_SHELL_COMPLETION") != "" {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

// bashWithCompletion returns bash and the bash_completion file. The file comes
// from KONSTAPEL_TEST_BASH_COMPLETION, from the share directory next to a
// PATH entry (Nix and Devbox profiles) or from a standard location.
func bashWithCompletion(t *testing.T) (string, string) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		shellMissing(t, "bash is not on PATH")
	}
	cands := []string{os.Getenv("KONSTAPEL_TEST_BASH_COMPLETION")}
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		cands = append(cands, filepath.Join(filepath.Dir(d), "share", "bash-completion", "bash_completion"))
	}
	cands = append(cands, "/usr/share/bash-completion/bash_completion", "/run/current-system/sw/share/bash-completion/bash_completion")
	for _, c := range cands {
		if c == "" {
			continue
		}
		if _, err := os.Stat(c); err == nil {
			return bash, c
		}
	}
	shellMissing(t, "bash-completion is not available; set KONSTAPEL_TEST_BASH_COMPLETION")
	return "", ""
}

// installedPrefix assembles the layout of a native archive (design Decision
// 4 and task 5.5) in a directory whose name has a space: the programs and the
// adapter in bin, the completion scripts that "konstapel completion" writes
// in the standard locations. It also returns a profile directory in which
// every file is a symbolic link to the prefix, as a Nix profile or a link in
// /usr/local/bin has it. The profile is what the PATH and the shell see.
func installedPrefix(t *testing.T) (prefix, profile string) {
	t.Helper()
	root := t.TempDir()
	prefix = filepath.Join(root, "relocated prefix")
	profile = filepath.Join(root, "profile")
	files := map[string][]byte{}
	for _, n := range []string{"konstapel", "kubectl-konstapel"} {
		b, err := os.ReadFile(filepath.Join(built.dir, n))
		if err != nil {
			t.Fatal(err)
		}
		files["bin/"+n] = b
	}
	src, err := os.ReadFile(adapter)
	if err != nil {
		t.Fatal(err)
	}
	files["bin/"+adapter] = src
	for shell, file := range map[string]string{"bash": "share/bash-completion/completions/konstapel", "zsh": "share/zsh/site-functions/_konstapel"} {
		out, err := exec.Command(filepath.Join(built.dir, "konstapel"), "completion", shell).Output()
		if err != nil {
			t.Fatal(err)
		}
		files[file] = out
	}
	for rel, b := range files {
		for _, dir := range []string{prefix, profile} {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, rel)), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		mode := os.FileMode(0o644)
		if strings.HasPrefix(rel, "bin/") {
			mode = 0o755
		}
		if err := os.WriteFile(filepath.Join(prefix, rel), b, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(prefix, rel), filepath.Join(profile, rel)); err != nil {
			t.Fatal(err)
		}
	}
	return prefix, profile
}

// installedBash loads the installed script as an installation does: the
// completion loader of bash-completion finds completions/konstapel in
// XDG_DATA_DIRS (the profile). The kubectl script is the one of kubectl.
const installedBash = `
source "$BASH_COMPLETION"
prog=$1; shift
COMP_WORDS=("$@"); COMP_CWORD=$(( ${#COMP_WORDS[@]} - 1 ))
COMP_LINE="${COMP_WORDS[*]}"; COMP_POINT=${#COMP_LINE}
if [ "$prog" = konstapel ]; then
  if declare -F _comp_load >/dev/null; then _comp_load konstapel; else __load_completion konstapel; fi
  fn=$(complete -p konstapel | sed -n 's/.* -F \([^ ]*\) .*/\1/p')
  [ -n "$fn" ] || { echo "the loader did not register konstapel" >&2; exit 3; }
else
  source <(kubectl completion bash)
  fn=__start_kubectl
fi
$fn "$prog" "${COMP_WORDS[COMP_CWORD]}" "${COMP_WORDS[COMP_CWORD-1]}" 2>/dev/null
printf '%s\n' "${COMPREPLY[@]}"
`

// installedZsh loads the installed script as an installation does: the
// profile directory is in fpath and compinit registers _konstapel from its
// "#compdef" line. The completion system primitives that need a terminal
// (_describe, _arguments, compadd) print what the script gives them.
//
// Some systems (NixOS) have an /etc/zshenv that changes PATH even for
// "zsh -f", so the script sets PATH again.
const installedZsh = `
PATH=$TEST_PATH
prog=$1; shift
fpath=("$ZSH_PROFILE/share/zsh/site-functions" $fpath)
autoload -Uz compinit && compinit -u -d "$ZDOTDIR/zcompdump" || exit 3
if [ "$prog" = konstapel ]; then
  [ "$_comps[konstapel]" = _konstapel ] || { echo "compinit did not register _konstapel" >&2; exit 3; }
  fn=_konstapel
else
  source <(kubectl completion zsh)
  fn=_kubectl
fi
_describe() { print -rl -- "${completions[@]%%:*}"; }
_arguments() { print -r -- "FILES"; }
compadd() { :; }
words=("$prog" "$@"); CURRENT=${#words[@]}
$fn
`

// TestInstalledCompletion: the files of an installed archive, reached
// through links, complete in real Bash (with bash-completion) and real Zsh
// (with compinit): the standalone program from its installed script and
// "kubectl konstapel" through the installed adapter, the plugin in a link
// directory and the script of kubectl. The status names come from one list
// request; the other completions send none.
func TestInstalledCompletion(t *testing.T) {
	if testing.Short() {
		t.Skip("builds both programs")
	}
	bash, lib := bashWithCompletion(t)
	zsh, err := exec.LookPath("zsh")
	if err != nil {
		shellMissing(t, "zsh is not on PATH")
	}
	e := buildEntryPoints(t)
	_, profile := installedPrefix(t)
	// PATH has only the link directory (and kubectl): the adapter and the
	// plugin are links to the prefix.
	inst := &entryPoints{bin: filepath.Join(profile, "bin")}
	hasKubectl := false
	if i := strings.Index(e.bin, string(os.PathListSeparator)); i >= 0 {
		inst.bin += e.bin[i:]
		hasKubectl = true
	}
	for _, f := range []string{"bin/konstapel", "bin/" + adapter} {
		if fi, err := os.Lstat(filepath.Join(profile, f)); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("%s is not a link: %v", f, err)
		}
	}
	lab := newAPIServer(t, statusAuthorizer(t), statusWorld(t), nil)
	other := newAPIServer(t, &authorizer{}, statusWorld(t), nil)
	kc := writeKubeconfig(t, filepath.Join(t.TempDir(), "kubeconfig"), lab.srv, other.srv, "status-reader")
	for _, tc := range []struct {
		prog  string
		words []string
		want  []string
		list  bool
	}{
		{"konstapel", []string{"st"}, []string{"status"}, false},
		{"konstapel", []string{"status", "--form"}, []string{"--format"}, false},
		{"konstapel", []string{"status", "--format=j"}, []string{"json"}, false},
		{"konstapel", []string{"status", "binding", "de"}, []string{"deny-prod"}, true},
		{"kubectl", []string{"konstapel", "st"}, []string{"status"}, false},
		{"kubectl", []string{"konstapel", "status", "binding", "de"}, []string{"deny-prod"}, true},
	} {
		if tc.prog == "kubectl" && !hasKubectl {
			continue
		}
		for _, sh := range []struct {
			name string
			argv []string
		}{
			{"bash", []string{bash, "-c", installedBash, "bash", tc.prog}},
			{"zsh", []string{zsh, "-f", "-c", installedZsh, "zsh", tc.prog}},
		} {
			// Bash completes the word before the cursor with the words
			// before it, so the Bash words include the program, as in
			// TestBashCompletion. The Zsh script adds the program itself.
			words := tc.words
			if sh.name == "bash" {
				words = append([]string{tc.prog}, tc.words...)
			}
			if sh.name == "zsh" && tc.prog == "kubectl" {
				words = tc.words
			}
			zdot := t.TempDir()
			res := inst.run(t, append(sh.argv, words...), "KUBECONFIG="+kc, "BASH_COMPLETION="+lib,
				"XDG_DATA_DIRS="+filepath.Join(profile, "share"), "ZSH_PROFILE="+profile, "TEST_PATH="+inst.bin, "ZDOTDIR="+zdot)
			got := strings.Fields(res.stdout)
			if res.code != 0 || !slices.Equal(got, tc.want) {
				t.Errorf("%s %s %q: exit %d %q, want %q\n%s", sh.name, tc.prog, tc.words, res.code, got, tc.want, res.stderr)
			}
			if reqs := lab.take(); tc.list != (len(reqs) == 1) || len(reqs) > 1 {
				t.Errorf("%s %s %q: requests %v", sh.name, tc.prog, tc.words, requestSet(reqs))
			}
			if reqs := other.take(); len(reqs) != 0 {
				t.Errorf("%s %s %q: requests to another cluster %v", sh.name, tc.prog, tc.words, requestSet(reqs))
			}
		}
	}
}
