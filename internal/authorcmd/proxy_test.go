package authorcmd

import (
	"encoding/base64"
	"encoding/pem"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/fixtures"
	"github.com/backend-bunny/Konstapel/internal/bundle/importlock"
	"github.com/backend-bunny/Konstapel/internal/bundle/importlock/proxytest"
	"github.com/backend-bunny/Konstapel/internal/bundle/oscalresolve"
	"github.com/backend-bunny/Konstapel/internal/bundle/projectbuild"
)

// The environment of a child process of TestLockThroughProxyEnvironment.
const (
	proxyChildEnv  = "KONSTAPEL_TEST_PROXY_CHILD"
	proxyDirEnv    = "KONSTAPEL_TEST_PROXY_DIR"
	proxyOriginEnv = "KONSTAPEL_TEST_PROXY_ORIGIN"
)

// proxySecrets are the forms of the proxy credentials of the test that
// must not occur in an output, a lock file or a built bundle.
var proxySecrets = []string{
	"proxy-user", "proxy-secret", "wrong-secret", "trap-user", "trap-secret",
	base64.StdEncoding.EncodeToString([]byte("proxy-user:proxy-secret")),
	base64.StdEncoding.EncodeToString([]byte("proxy-user:wrong-secret")),
	base64.StdEncoding.EncodeToString([]byte("trap-user:trap-secret")),
}

func secretIn(s string) string {
	for _, x := range proxySecrets {
		if strings.Contains(s, x) {
			return x
		}
	}
	return ""
}

// TestLockThroughProxyEnvironment runs "konstapel bundle lock" with the
// production transport in a child process, so that the proxy environment
// is read as in a real run (net/http reads it one time in each process).
// The origin is https://example.com:<port>: a name that is not a loopback
// address, so the proxy applies, and a name of the test certificate. The
// proxy maps it to the local origin. SSL_CERT_FILE gives the trust.
//
// The proxy gets Proxy-Authorization in CONNECT. The origin gets no
// Authorization and no Proxy-Authorization value. HTTP_PROXY is not used,
// because the command downloads only https URLs. The outputs, bundle.lock,
// the copies and the built bundle with its resolution record contain no
// form of a proxy credential. The short form without a scheme
// ("user:password@host:port") means http. A refused proxy credential, an
// unreachable proxy and an HTTPS_PROXY value that is not valid fail
// without the credential in the message and change no file. For the value
// that is not valid, no request goes to the proxy or to the origin:
// net/http alone ignores such a value and connects directly
// (TestProxyEnvRedirects in importlock covers the other forms, NO_PROXY
// and redirects).
func TestLockThroughProxyEnvironment(t *testing.T) {
	if os.Getenv(proxyChildEnv) != "" {
		proxyChild(t)
		return
	}
	var mu sync.Mutex
	var originAuth []string
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		originAuth = append(originAuth, r.Header.Get("Authorization")+r.Header.Get("Proxy-Authorization"))
		mu.Unlock()
		if r.URL.Path != "/catalog.json" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(catalogJSON("example-1")))
	}))
	t.Cleanup(origin.Close)
	_, port, _ := net.SplitHostPort(origin.Listener.Addr().String())
	originHost := "example.com:" + port
	proxy := proxytest.New(t, "proxy-user", "proxy-secret", map[string]string{originHost: origin.Listener.Addr().String()})
	trap := proxytest.New(t, "trap-user", "trap-secret", nil)
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closed.Addr().String()
	closed.Close()

	certFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: origin.Certificate().Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	withUser := func(addr, user, password string) string {
		return (&url.URL{Scheme: "http", Host: addr, User: url.UserPassword(user, password)}).String()
	}
	proxyAddr := strings.TrimPrefix(proxy.Server.URL, "http://")
	trapURL := withUser(strings.TrimPrefix(trap.Server.URL, "http://"), "trap-user", "trap-secret")

	for _, tc := range []struct {
		name string
		env  []string
		ok   bool
		want string
	}{
		{"uppercase", []string{"HTTPS_PROXY=" + withUser(proxyAddr, "proxy-user", "proxy-secret"), "HTTP_PROXY=" + trapURL}, true, ""},
		{"lowercase refused credential", []string{"https_proxy=" + withUser(proxyAddr, "proxy-user", "wrong-secret"), "http_proxy=" + trapURL}, false, "Proxy Authentication Required"},
		{"unreachable proxy", []string{"HTTPS_PROXY=" + withUser(closedAddr, "proxy-user", "proxy-secret")}, false, "proxyconnect"},
		{"short form", []string{"https_proxy=proxy-user:proxy-secret@" + proxyAddr, "HTTP_PROXY=" + trapURL}, true, ""},
		{"invalid value", []string{"HTTPS_PROXY=http://proxy-user:proxy-secret%zz@" + proxyAddr, "HTTP_PROXY=" + trapURL}, false, "invalid proxy setting: the value of HTTPS_PROXY is not a valid URL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			cmd := exec.Command(os.Args[0], "-test.run=^TestLockThroughProxyEnvironment$", "-test.count=1")
			for _, kv := range os.Environ() {
				k, _, _ := strings.Cut(kv, "=")
				switch strings.ToUpper(k) {
				case "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "ALL_PROXY", "REQUEST_METHOD", "SSL_CERT_FILE", "SSL_CERT_DIR":
					continue
				}
				cmd.Env = append(cmd.Env, kv)
			}
			mode := "fail"
			if tc.ok {
				mode = "ok"
			}
			cmd.Env = append(cmd.Env, tc.env...)
			cmd.Env = append(cmd.Env, "SSL_CERT_FILE="+certFile, proxyChildEnv+"="+mode, proxyDirEnv+"="+work, proxyOriginEnv+"=https://"+originHost)
			proxyBefore, trapBefore := len(proxy.Requests()), len(trap.Requests())
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("child: %v\n%s", err, out)
			}
			if x := secretIn(string(out)); x != "" {
				t.Errorf("the child output shows %q", x)
			}
			// Every file of the child: the outputs, the project and the
			// unpacked bundle payload (written by the child).
			err = filepath.WalkDir(work, func(p string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					if d != nil && d.IsDir() && d.Name() == ".git" {
						return filepath.SkipDir
					}
					return err
				}
				raw, err := os.ReadFile(p)
				if x := secretIn(string(raw)); x != "" {
					t.Errorf("%s shows %q", p, x)
				}
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(work, "payload")); tc.ok && err != nil {
				if !strings.Contains(string(out), "SKIP") {
					t.Fatalf("no built payload: %v\n%s", err, out)
				}
				t.Logf("the child did not build the bundle: %s", out)
			}
			stderr, _ := os.ReadFile(filepath.Join(work, "lock.stderr"))
			if !strings.Contains(string(stderr), tc.want) {
				t.Errorf("lock stderr %q lacks %q", stderr, tc.want)
			}
			if tc.name == "invalid value" && !strings.Contains(string(stderr), "The command does not connect without the proxy.") {
				t.Errorf("lock stderr %q lacks the proxy advice", stderr)
			}
			if got := trap.Requests(); len(got) != trapBefore {
				t.Errorf("HTTP_PROXY was used: %+v", got)
			}
			reqs := proxy.Requests()[proxyBefore:]
			if tc.ok || tc.name == "lowercase refused credential" {
				if len(reqs) == 0 {
					t.Fatal("the proxy got no request")
				}
				for _, q := range reqs {
					if q.Method != http.MethodConnect || q.Target != originHost || q.Authorization != "" || q.ProxyAuthorization == "" {
						t.Errorf("proxy request %+v", q)
					}
				}
			} else if len(reqs) != 0 {
				t.Errorf("proxy requests %+v", reqs)
			}
		})
	}
	mu.Lock()
	defer mu.Unlock()
	if len(originAuth) != 2 || originAuth[0] != "" || originAuth[1] != "" {
		t.Errorf("origin requests with Authorization or Proxy-Authorization values %q, want two requests (the two cases that succeed) without them", originAuth)
	}
}

// proxyChild is the child process: it locks a project through the proxy
// of the environment, and for mode "ok" also builds the bundle and writes
// its payload below the work directory.
func proxyChild(t *testing.T) {
	work, origin, mode := os.Getenv(proxyDirEnv), os.Getenv(proxyOriginEnv), os.Getenv(proxyChildEnv)
	t.Chdir(work)
	if lockTransport != nil {
		t.Fatal("the child must use the production transport")
	}
	if code, _, errOut := run("init", "--repository", repo, "acme"); code != 0 {
		t.Fatal(errOut)
	}
	if err := os.WriteFile(filepath.Join("acme", "oscal", "profile.json"), []byte(remoteProfile(origin+"/catalog.json")), 0o644); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, "acme")
	code, out, errOut := run("lock", "acme")
	for name, s := range map[string]string{"lock.stdout": out, "lock.stderr": errOut} {
		if err := os.WriteFile(name, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if mode != "ok" {
		if code != 1 || !strings.Contains(errOut, "bundle.lock was not changed.") || !sameFiles(before, snapshot(t, "acme")) {
			t.Fatalf("lock: exit %d stderr %q, or the project changed", code, errOut)
		}
		return
	}
	if code != 0 {
		t.Fatalf("lock: exit %d stderr %q", code, errOut)
	}
	l, _, err := importlock.Read("acme")
	if err != nil || len(l.Imports) != 1 || l.Imports[0].URL != origin+"/catalog.json" {
		t.Fatalf("lock %+v, %v", l, err)
	}

	// The build is offline. Its resolution record names the locked URL.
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
	resolveMapping(t, "acme")
	if err := os.WriteFile(filepath.Join("acme", "LICENSE"), []byte("Example license\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := run("test", "acme"); code != 0 {
		t.Fatal(errOut)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	for k, v := range map[string]string{"GIT_AUTHOR_NAME": "A", "GIT_AUTHOR_EMAIL": "a@example.com", "GIT_COMMITTER_NAME": "C", "GIT_COMMITTER_EMAIL": "c@example.com"} {
		t.Setenv(k, v)
	}
	for _, args := range [][]string{{"init", "-q", "--object-format=sha1", "."}, {"add", "-A"}, {"commit", "-q", "-m", "acme"}} {
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	code, out, errOut = run("build", "--out", filepath.Join(work, "out"), "acme")
	if code != 0 {
		t.Fatalf("build: exit %d stdout %q stderr %q", code, out, errOut)
	}
	for name, s := range map[string]string{"build.stdout": out, "build.stderr": errOut} {
		if err := os.WriteFile(name, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := projectbuild.Verify(filepath.Join(work, "out")); err != nil {
		t.Fatal(err)
	}
	_, payload, err := bundle.ReadLayout(filepath.Join(work, "out"), bundle.FormatV2)
	if err != nil {
		t.Fatal(err)
	}
	// Unpack the payload, so that the parent examines the uncompressed
	// files.
	var names []string
	err = fs.WalkDir(payload, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := fs.ReadFile(payload, p)
		if err != nil {
			return err
		}
		names = append(names, p)
		dst := filepath.Join(work, "payload", filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		return os.WriteFile(dst, raw, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := projectbuild.ResolutionPath("custom")
	if !slices.Contains(names, rec) {
		t.Fatalf("the payload %q has no %s", names, rec)
	}
	if raw, _ := fs.ReadFile(payload, rec); !strings.Contains(string(raw), `"`+origin+`/catalog.json"`) {
		t.Fatalf("the resolution record does not name the locked URL: %s", raw)
	}
}
