package cli

import (
	"context"
	"encoding/pem"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"

	"github.com/backend-bunny/Konstapel/internal/usercmd"
)

// add-kubectl-plugin task 5.4: shell completion of the command tree.
// cmd/kubectl-konstapel/completion_test.go runs the built programs, the
// adapter and the real kubectl against the RBAC test API server.

// TestFlagValuesMatchTheCommands: the value completions are exactly the
// flags with a value of each user command, as the command defines them,
// and each fixed value is a value that the usage of the flag names.
func TestFlagValuesMatchTheCommands(t *testing.T) {
	keys := map[string]bool{}
	for _, c := range userCommands {
		subs := []string{""}
		if c.Name == "evidence" {
			subs = nil
			for _, e := range usercmd.EvidenceCommands {
				subs = append(subs, e.Name)
			}
		}
		for _, sub := range subs {
			key := strings.TrimSpace(c.Name + " " + sub)
			keys[key] = true
			fs, ok := usercmd.Flags(c.Name, sub)
			if !ok {
				t.Fatalf("usercmd.Flags(%q, %q) is unknown", c.Name, sub)
			}
			specs, ok := flagValues[key]
			if !ok {
				t.Errorf("%s: no value completions", key)
				continue
			}
			fs.VisitAll(func(f *flag.Flag) {
				spec, ok := specs[f.Name]
				switch {
				case isBool(f) && ok:
					t.Errorf("%s: boolean flag %s has a value completion", key, f.Name)
				case !isBool(f) && !ok:
					t.Errorf("%s: flag %s has no value completion; add it to flagValues", key, f.Name)
				}
				for _, v := range spec.choices {
					if !strings.Contains(f.Usage, v) {
						t.Errorf("%s: the usage of %s does not name the value %q", key, f.Name, v)
					}
				}
			})
			for name := range specs {
				if fs.Lookup(name) == nil {
					t.Errorf("%s: value completion for the unknown flag %s", key, name)
				}
			}
		}
	}
	for key := range flagValues {
		if !keys[key] {
			t.Errorf("value completions for the unknown command %q", key)
		}
	}
	if _, ok := usercmd.Flags("evidence", "bogus"); ok {
		t.Error("an unknown evidence command has flags")
	}
}

// recorder is an API server that counts its requests and answers each
// with 403.
type recorder struct {
	srv      *httptest.Server
	requests atomic.Int32
}

func newRecorder(t *testing.T) *recorder {
	r := &recorder{}
	r.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		r.requests.Add(1)
		http.Error(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":403}`, http.StatusForbidden)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

// kubeconfig writes a kubeconfig with the contexts lab, staging and
// prod-eu on srv; current is the current context.
func kubeconfig(t *testing.T, path string, srv *httptest.Server, current string) string {
	t.Helper()
	cfg := clientcmdapi.NewConfig()
	cfg.Clusters["c"] = &clientcmdapi.Cluster{Server: srv.URL,
		CertificateAuthorityData: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})}
	cfg.AuthInfos["u"] = &clientcmdapi.AuthInfo{Token: "secret-token-value"}
	for _, name := range []string{"lab", "staging", "prod-eu"} {
		cfg.Contexts[name] = &clientcmdapi.Context{Cluster: "c", AuthInfo: "u"}
	}
	cfg.CurrentContext = current
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := clientcmd.WriteToFile(*cfg, path); err != nil {
		t.Fatal(err)
	}
	return path
}

// completeLine runs the hidden __complete command and returns the
// candidates and the directive line.
func completeLine(t *testing.T, standalone bool, args ...string) ([]string, string) {
	t.Helper()
	opts, name := Options{}, "kubectl konstapel"
	if standalone {
		opts, name = Options{Service: (&fakeService{}).service()}, ""
	}
	got := execute(name, opts, append([]string{"__complete"}, args...)...)
	if got.code != 0 {
		t.Fatalf("%q: exit %d: %s", args, got.code, got.stderr)
	}
	lines := strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n")
	return lines[:len(lines)-1], lines[len(lines)-1]
}

// names removes the descriptions.
func names(c []string) []string {
	var n []string
	for _, s := range c {
		name, _, _ := strings.Cut(s, "\t")
		n = append(n, name)
	}
	return n
}

// TestStaticCompletion: commands, flags, flag values and kubeconfig
// contexts of both entry points, with the Go flag syntax of the commands.
// No case sends a request, although the kubeconfig names a reachable API
// server, and no candidate shows a credential.
func TestStaticCompletion(t *testing.T) {
	api := newRecorder(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	kc := kubeconfig(t, filepath.Join(t.TempDir(), "config"), api.srv, "lab")
	env := kubeconfig(t, filepath.Join(t.TempDir(), "env-config"), api.srv, "lab")
	kubeconfig(t, filepath.Join(home, ".kube", "alt"), api.srv, "lab")
	t.Setenv("KUBECONFIG", env)
	contexts := []string{"lab", "prod-eu", "staging"}
	for _, tc := range []struct {
		plugin, standalone bool
		args               []string
		want               []string // names only
		directive          string
	}{
		{true, false, []string{""}, []string{"evidence", "help", "preview", "replay", "status", "version"}, ":4"},
		{false, true, []string{""}, []string{"completion", "controller", "evidence", "generate", "help", "preview", "replay", "status", "version"}, ":4"},
		{true, true, []string{"st"}, []string{"status"}, ":4"},
		{true, true, []string{"bogus", ""}, nil, ":4"},
		{true, true, []string{"version", ""}, nil, ":4"},
		{true, true, []string{"help", ""}, nil, ":4"},
		{false, true, []string{"completion", ""}, []string{"bash", "zsh"}, ":4"},
		{false, true, []string{"completion", "z"}, []string{"zsh"}, ":4"},
		{false, true, []string{"completion", "bash", ""}, nil, ":4"},
		{true, false, []string{"completion", ""}, nil, ":4"},
		// Service commands keep the shell's file names.
		{false, true, []string{"controller", ""}, nil, ":0"},
		{true, true, []string{"status", ""}, []string{"binding", "run"}, ":4"},
		{true, true, []string{"status", "r"}, []string{"run"}, ":4"},
		{true, true, []string{"status", "-"}, []string{"--context", "--format", "--kubeconfig", "--limit", "--query-timeout", "--request-timeout", "--verbose"}, ":4"},
		{true, true, []string{"status", "--f"}, []string{"--format"}, ":4"},
		{true, true, []string{"status", "-f"}, []string{"-format"}, ":4"},
		{true, true, []string{"status", "--verbose", "--format", ""}, []string{"text", "json"}, ":4"},
		{true, true, []string{"status", "-format", "j"}, []string{"json"}, ":4"},
		{true, true, []string{"status", "--format=j"}, []string{"json"}, ":4"},
		{true, true, []string{"status", "-format="}, []string{"text", "json"}, ":4"},
		{true, true, []string{"status", "--verbose=true", ""}, []string{"binding", "run"}, ":4"},
		{true, true, []string{"status", "--verbose=", ""}, []string{"binding", "run"}, ":4"},
		{true, true, []string{"status", "--verbose", "binding", "--format", "json", "x", ""}, nil, ":4"},
		{true, true, []string{"status", "--bogus", ""}, []string{"binding", "run"}, ":4"},
		{true, true, []string{"status", "--", "-"}, nil, ":4"},
		{true, true, []string{"status", "--", ""}, []string{"binding", "run"}, ":4"},
		{true, true, []string{"status", "--request-timeout", ""}, nil, ":4"},
		{true, true, []string{"status", "--kubeconfig", ""}, nil, ":0"},
		{true, true, []string{"status", "--context", ""}, contexts, ":4"},
		{true, true, []string{"status", "-context", "s"}, []string{"staging"}, ":4"},
		{true, true, []string{"status", "--context=p"}, []string{"prod-eu"}, ":4"},
		{true, true, []string{"status", "--kubeconfig", kc, "--context", ""}, contexts, ":4"},
		{true, true, []string{"status", "-kubeconfig=" + kc, "-context", ""}, contexts, ":4"},
		{true, true, []string{"status", "--kubeconfig", "~/.kube/alt", "--context", ""}, contexts, ":4"},
		{true, true, []string{"status", "--kubeconfig", filepath.Join(home, "absent"), "--context", ""}, nil, ":4"},
		{true, true, []string{"preview", "-"}, []string{"--before", "--bundle-cache-dir", "--bundle-sources-configmap", "--content-root", "--context",
			"--controller-namespace", "--controller-version", "-f", "--fail-on-impact", "--file", "--format", "--kubeconfig", "-o", "--output", "--timeout"}, ":4"},
		{true, true, []string{"preview", "-f", ""}, nil, ":0"},
		{true, true, []string{"preview", "-f", "-", "-o", ""}, nil, ":0"},
		{true, true, []string{"preview", "--content-root", ""}, nil, ":16"},
		{true, true, []string{"preview", "--format", ""}, []string{"text", "json"}, ":4"},
		{true, true, []string{"preview", "--context", "l"}, []string{"lab"}, ":4"},
		{true, true, []string{"preview", ""}, nil, ":4"},
		{true, true, []string{"replay", "-"}, []string{"--package"}, ":4"},
		{true, true, []string{"replay", "--package", ""}, nil, ":16"},
		{true, true, []string{"evidence", ""}, []string{"register", "upload", "download", "status"}, ":4"},
		{true, true, []string{"evidence", "s"}, []string{"status"}, ":4"},
		{true, true, []string{"evidence", "bogus", ""}, nil, ":4"},
		{true, true, []string{"evidence", "status", "-"}, []string{"--context", "--kubeconfig", "-o", "--request-timeout", "--uid"}, ":4"},
		{true, true, []string{"evidence", "status", "x", "-o", ""}, []string{"text", "json"}, ":4"},
		{true, true, []string{"evidence", "status", ""}, nil, ":4"},
		{true, true, []string{"evidence", "register", "--dry-run", "-f", ""}, nil, ":0"},
		{true, true, []string{"evidence", "download", "--o"}, []string{"--output"}, ":4"},
		{true, true, []string{"evidence", "upload", "--token-file", ""}, nil, ":0"},
		{true, true, []string{"evidence", "upload", "x", "--context", ""}, contexts, ":4"},
	} {
		for _, standalone := range []bool{false, true} {
			if standalone && !tc.standalone || !standalone && !tc.plugin {
				continue
			}
			got, directive := completeLine(t, standalone, tc.args...)
			if !slices.Equal(names(got), tc.want) || directive != tc.directive {
				t.Errorf("standalone %t %q: %q %s, want %q %s", standalone, tc.args, got, directive, tc.want, tc.directive)
			}
			for _, c := range got {
				if strings.Contains(c, "secret-token-value") || strings.Contains(c, api.srv.URL) {
					t.Errorf("%q: a candidate shows kubeconfig data: %q", tc.args, c)
				}
			}
		}
	}
	if n := api.requests.Load(); n != 0 {
		t.Errorf("static completion sent %d requests", n)
	}
}

// TestFlagDescriptions: a flag candidate has the usage of the flag as its
// description.
func TestFlagDescriptions(t *testing.T) {
	got, _ := completeLine(t, false, "status", "--verb")
	if !slices.Equal(got, []string{"--verbose\ttext only: show identities, generations, times and full diagnostics"}) {
		t.Errorf("%q", got)
	}
}

// TestStatusNamesNeverFallBack: with no kubeconfig, status names send no
// request, also when the environment of a pod names an API server. The
// status command has no in-cluster fallback, and its completion uses the
// same client.
func TestStatusNamesNeverFallBack(t *testing.T) {
	api := newRecorder(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("KUBECONFIG", "")
	host, port, _ := strings.Cut(strings.TrimPrefix(api.srv.URL, "https://"), ":")
	t.Setenv("KUBERNETES_SERVICE_HOST", host)
	t.Setenv("KUBERNETES_SERVICE_PORT", port)
	for _, args := range [][]string{{"status", "binding", ""}, {"status", "run", "--context", "lab", ""}} {
		if got, directive := completeLine(t, false, args...); len(got) != 0 || directive != ":4" {
			t.Errorf("%q: %q %s", args, got, directive)
		}
	}
	if n := api.requests.Load(); n != 0 {
		t.Errorf("%d requests without a kubeconfig", n)
	}
}

// TestStatusNamesTimeLimit: a status name completion stops at nameTimeout
// with no names when the API server does not answer, and a shorter
// --request-timeout applies instead.
func TestStatusNamesTimeLimit(t *testing.T) {
	release := make(chan struct{})
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	kc := kubeconfig(t, filepath.Join(t.TempDir(), "config"), srv, "lab")
	defer func(d time.Duration) { nameTimeout = d }(nameTimeout)
	nameTimeout = 300 * time.Millisecond
	for _, tc := range []struct {
		args []string
		max  time.Duration
	}{
		{[]string{"status", "--kubeconfig", kc, "binding", ""}, 3 * time.Second},
		{[]string{"status", "--kubeconfig", kc, "run", "--request-timeout", "100ms", ""}, 3 * time.Second},
	} {
		start := time.Now()
		got, directive := completeLine(t, false, tc.args...)
		if d := time.Since(start); d > tc.max {
			t.Errorf("%q took %s", tc.args, d)
		}
		if len(got) != 0 || directive != ":4" {
			t.Errorf("%q: %q %s", tc.args, got, directive)
		}
	}
	if requests.Load() != 2 {
		t.Errorf("%d requests, want 2", requests.Load())
	}
	// An invalid --request-timeout, which the command rejects, sends
	// nothing.
	for _, v := range []string{"0", "-1s", "soon"} {
		if got, _ := completeLine(t, false, "status", "--kubeconfig", kc, "--request-timeout", v, "binding", ""); len(got) != 0 {
			t.Errorf("--request-timeout %s: %q", v, got)
		}
	}
	if requests.Load() != 2 {
		t.Errorf("an invalid --request-timeout sent a request")
	}
}

// TestCompletionCommand: the standalone completion command prints the
// Bash and Zsh scripts for the standalone program. The plugin has no
// completion command (TestRootInvocations): kubectl completes it through
// the adapter.
func TestCompletionCommand(t *testing.T) {
	opts := Options{Service: (&fakeService{}).service()}
	for _, tc := range []struct {
		args         []string
		code         int
		stdout       []string
		stderrPrefix string
	}{
		{[]string{"completion", "bash"}, 0, []string{"# bash completion V2 for konstapel", "__start_konstapel", "__complete"}, ""},
		{[]string{"completion", "zsh"}, 0, []string{"#compdef konstapel", "compdef _konstapel konstapel", "__complete"}, ""},
		{[]string{"completion", "-h"}, 0, []string{"Usage: konstapel completion bash|zsh", "source <(konstapel completion bash)"}, ""},
		{[]string{"completion", "--help"}, 0, []string{"Usage: konstapel completion bash|zsh"}, ""},
		{[]string{"completion"}, 1, nil, "konstapel completion: name one shell, bash or zsh\n\nUsage: konstapel completion bash|zsh"},
		{[]string{"completion", "fish"}, 1, nil, "konstapel completion: name one shell"},
		{[]string{"completion", "bash", "zsh"}, 1, nil, "konstapel completion: name one shell"},
	} {
		got := execute("", opts, tc.args...)
		if got.code != tc.code || !strings.HasPrefix(got.stderr, tc.stderrPrefix) || (tc.code == 0) != (got.stderr == "") {
			t.Errorf("%q: %+v", tc.args, got)
		}
		if tc.code != 0 && got.stdout != "" {
			t.Errorf("%q: stdout %q", tc.args, got.stdout)
		}
		for _, s := range tc.stdout {
			if !strings.Contains(got.stdout, s) {
				t.Errorf("%q: stdout lacks %q", tc.args, s)
			}
		}
	}
}

// TestCompletionUsesTheContext: the completion functions get the context
// of the invocation.
func TestCompletionUsesTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	api := newRecorder(t)
	kc := kubeconfig(t, filepath.Join(t.TempDir(), "config"), api.srv, "lab")
	got, _ := complete(ctx, "status", []string{"--kubeconfig", kc, "binding"}, "")
	if len(got) != 0 || api.requests.Load() != 0 {
		t.Errorf("a canceled completion: %q, %d requests", got, api.requests.Load())
	}
}
