package importlock

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/net/http/httpproxy"

	"github.com/backend-bunny/Konstapel/internal/bundle/importlock/proxytest"
)

const proxyUser, proxyPassword = "proxy-user", "proxy-secret"

// proxySecretIn reports a form of the proxy credential in s: the user, the
// password or the Basic value.
func proxySecretIn(s string) bool {
	return strings.Contains(s, proxyUser) || strings.Contains(s, "secret") ||
		strings.Contains(s, base64.StdEncoding.EncodeToString([]byte(proxyUser+":"+proxyPassword)))
}

// viaProxy is the transport of r with a fixed proxy.
func viaProxy(r *remote, proxy func(*http.Request) (*url.URL, error)) *http.Transport {
	t := r.srv.Client().Transport.(*http.Transport).Clone()
	t.Proxy = proxy
	return t
}

// TestProxyCredentialBoundaries: a proxy with user information gets the
// proxy credential in the Proxy-Authorization header of CONNECT, and only
// there. The origin gets no Proxy-Authorization value, and an
// Authorization value only from its own source credential. The lock file,
// the copies and the errors do not contain the proxy credential. An error
// of the proxy selection does not show the configured value.
func TestProxyCredentialBoundaries(t *testing.T) {
	r := newRemote(t)
	r.set("/c.json", catalogJSON("c-1"))
	p := proxytest.New(t, proxyUser, proxyPassword, nil)
	good := viaProxy(r, http.ProxyURL(p.URL(proxyUser, proxyPassword)))

	// A source credential (the library seam; the command sets none) goes
	// to the origin through the tunnel. The proxy does not see it.
	f := &Fetcher{Transport: good, Credentials: map[string]Credential{r.srv.URL: BearerToken("origin-token")}}
	if raw, err := f.Fetch(context.Background(), r.url("/c.json")); err != nil || string(raw) != catalogJSON("c-1") {
		t.Fatalf("fetch through the proxy: %q, %v", raw, err)
	}
	// Without a source credential, as in the command.
	dir := project(t, map[string]string{"oscal/p.json": profileJSON(importOf(r.url("/c.json")), "")})
	if _, err := Update(context.Background(), dir, []string{"oscal/p.json"}, Options{Fetcher: &Fetcher{Transport: good}}); err != nil {
		t.Fatal(err)
	}
	hits := r.hits()
	if len(hits) != 2 || hits[0].auth != "Bearer origin-token" || hits[1].auth != "" {
		t.Fatalf("origin requests %+v", hits)
	}
	for _, h := range hits {
		if h.proxyAuth != "" || proxySecretIn(h.auth) {
			t.Fatalf("the origin received the proxy credential: %+v", h)
		}
	}
	reqs := p.Requests()
	if len(reqs) != 2 {
		t.Fatalf("proxy requests %+v", reqs)
	}
	for _, q := range reqs {
		if q.Method != http.MethodConnect || q.ProxyAuthorization != proxytest.Basic(proxyUser, proxyPassword) || q.Authorization != "" {
			t.Fatalf("proxy request %+v", q)
		}
	}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err == nil && proxySecretIn(string(raw)) {
			t.Errorf("%s contains the proxy credential", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	// Failures of the proxy do not show the proxy credential.
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedURL := &url.URL{Scheme: "http", Host: closed.Addr().String(), User: url.UserPassword(proxyUser, proxyPassword)}
	closed.Close()
	for _, tc := range []struct {
		name  string
		proxy func(*http.Request) (*url.URL, error)
		want  string
	}{
		{"wrong password", http.ProxyURL(p.URL(proxyUser, "wrong-secret")), "Proxy Authentication Required"},
		{"unreachable proxy", http.ProxyURL(closedURL), "proxyconnect"},
		{"invalid proxy value", func(*http.Request) (*url.URL, error) {
			return nil, fmt.Errorf("invalid proxy address %q", "http://"+proxyUser+":"+proxyPassword+"@bad host")
		}, "proxy selection failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(r.hits())
			_, err := (&Fetcher{Transport: viaProxy(r, tc.proxy)}).Fetch(context.Background(), r.url("/c.json"))
			wantErr(t, err, tc.want)
			if proxySecretIn(err.Error()) {
				t.Fatalf("the error shows the proxy credential: %v", err)
			}
			dir := project(t, map[string]string{"oscal/p.json": profileJSON(importOf(r.url("/c.json")), "")})
			_, err = Update(context.Background(), dir, []string{"oscal/p.json"}, Options{Fetcher: &Fetcher{Transport: viaProxy(r, tc.proxy)}})
			wantErr(t, err, tc.want)
			if proxySecretIn(err.Error()) {
				t.Fatalf("update: the error shows the proxy credential: %v", err)
			}
			noGeneratedFiles(t, dir, "oscal/p.json")
			if n := len(r.hits()) - before; n != 0 {
				t.Fatalf("%d requests reached the origin", n)
			}
		})
	}
}

// TestProxySecretsRedact: an error that repeats the user information of
// the selected proxy shows [redacted] in its place and keeps its chain.
func TestProxySecretsRedact(t *testing.T) {
	ps := &proxySecrets{}
	proxy := ps.wrap(http.ProxyURL(&url.URL{Scheme: "http", Host: "proxy.example:3128", User: url.UserPassword(proxyUser, "p@ss secret")}))
	if _, err := proxy(&http.Request{URL: &url.URL{Scheme: "https", Host: "origin.example"}}); err != nil {
		t.Fatal(err)
	}
	for _, msg := range []string{
		"dial http://proxy-user:p%40ss%20secret@proxy.example:3128: refused",
		"proxy proxy-user:p@ss secret failed",
	} {
		err := ps.redact(fmt.Errorf("%s: %w", msg, ErrStatus))
		if !errors.Is(err, ErrStatus) || proxySecretIn(err.Error()) || !strings.Contains(err.Error(), "[redacted]") {
			t.Errorf("%q: %v", msg, err)
		}
	}
	if err := ps.redact(ErrLimit); err != ErrLimit {
		t.Errorf("an error without a secret changed: %v", err)
	}
	if (*proxySecrets)(nil).redact(ErrLimit) != ErrLimit {
		t.Error("a nil proxySecrets changed an error")
	}
}

// badProxyValues are proxy values that are not valid. Each contains the
// proxy credential of the test, which an error must not show. For some,
// httpproxy (and thus http.ProxyFromEnvironment) gives no proxy, and the
// request goes directly to the origin: the unescaped "%" and the control
// character. For the others, httpproxy uses a different host or an
// unsupported scheme.
var badProxyValues = map[string]string{
	"unescaped percent":  "http://" + proxyUser + ":" + proxyPassword + "%zz@proxy.example:3128",
	"control character":  "http://" + proxyUser + ":" + proxyPassword + "@proxy.example:3128\n",
	"space in the host":  "http://" + proxyUser + ":" + proxyPassword + "@bad host:3128",
	"port not a number":  "http://" + proxyUser + ":" + proxyPassword + "@proxy.example:port",
	"no host":            "http://" + proxyUser + ":" + proxyPassword + "@",
	"unsupported scheme": "ftp://" + proxyUser + ":" + proxyPassword + "@proxy.example:21",
	"short form, bad":    proxyUser + ":" + proxyPassword + "@proxy.example:port",
	"no scheme, slashes": "//" + proxyUser + ":" + proxyPassword + "@proxy.example:3128",
}

// TestCheckProxyValue: a valid value gives the proxy URL that httpproxy
// gives, also for the short forms without a scheme. A value that is not
// valid gives ErrProxyConfig with the name of the variable and without
// the value.
func TestCheckProxyValue(t *testing.T) {
	origin := &url.URL{Scheme: "https", Host: "origin.example"}
	for _, v := range []string{
		"http://proxy.example:3128",
		"HTTP://proxy.example:3128/",
		"https://" + proxyUser + ":" + proxyPassword + "@proxy.example",
		"socks5://" + proxyUser + ":" + proxyPassword + "@proxy.example:1080",
		"socks5h://proxy.example:1080",
		"http://[::1]:3128",
		"http://user:p%40ss@proxy.example:3128",
		"proxy.example",
		"proxy.example:3128",
		proxyUser + ":" + proxyPassword + "@proxy.example:3128",
		"10.0.0.1:3128",
	} {
		got, err := checkProxyValue(proxyValue{"HTTPS_PROXY", v})
		if err != nil {
			t.Errorf("%q: %v", v, err)
			continue
		}
		want, err := (&httpproxy.Config{HTTPSProxy: v}).ProxyFunc()(origin)
		if err != nil || want == nil {
			t.Fatalf("httpproxy %q: %v, %v", v, want, err)
		}
		if got != want.String() {
			t.Errorf("%q: got %q, httpproxy uses %q", v, got, want)
		}
	}
	if got, err := checkProxyValue(proxyValue{"HTTPS_PROXY", ""}); got != "" || err != nil {
		t.Errorf("empty value: %q, %v", got, err)
	}
	for name, v := range badProxyValues {
		t.Run(name, func(t *testing.T) {
			_, err := checkProxyValue(proxyValue{"https_proxy", v})
			if !errors.Is(err, ErrProxyConfig) || !strings.Contains(err.Error(), "https_proxy") {
				t.Fatalf("error %v", err)
			}
			if proxySecretIn(err.Error()) || strings.Contains(err.Error(), "proxy.example") {
				t.Fatalf("the error shows the value: %v", err)
			}
		})
	}
	// The cases that make net/http connect directly.
	for _, name := range []string{"unescaped percent", "control character"} {
		if u, err := (&httpproxy.Config{HTTPSProxy: badProxyValues[name]}).ProxyFunc()(origin); u != nil || err != nil {
			t.Errorf("%s: httpproxy gives %v, %v; the test expects no proxy", name, u, err)
		}
	}
}

// TestProxyEnvSelection: the variable of the request scheme applies, the
// uppercase name has priority, NO_PROXY and loopback hosts go directly
// when the value is valid, and a value that is not valid stops each
// request that it applies to, also an excluded one.
func TestProxyEnvSelection(t *testing.T) {
	good := "http://" + proxyUser + ":" + proxyPassword + "@proxy.example:3128"
	bad := badProxyValues["unescaped percent"]
	type want struct {
		url   string
		proxy string // "" is no proxy
		err   string // a part of the error, "" is no error
	}
	for _, tc := range []struct {
		name string
		env  map[string]string
		reqs []want
	}{
		{"no variables", nil, []want{{"https://a.example/x", "", ""}, {"http://a.example/x", "", ""}}},
		{"https variable", map[string]string{"HTTPS_PROXY": good, "HTTP_PROXY": "http://other.example:8080"}, []want{
			{"https://a.example/x", good, ""},
			{"http://a.example/x", "http://other.example:8080", ""},
			{"https://localhost:8443/x", "", ""},
			{"https://127.0.0.1/x", "", ""},
		}},
		{"lowercase", map[string]string{"https_proxy": "proxy.example:3128"}, []want{{"https://a.example/x", "http://proxy.example:3128", ""}}},
		{"uppercase has priority over a bad lowercase value", map[string]string{"HTTPS_PROXY": good, "https_proxy": bad}, []want{{"https://a.example/x", good, ""}}},
		{"bad uppercase value", map[string]string{"HTTPS_PROXY": bad, "https_proxy": good}, []want{{"https://a.example/x", "", "HTTPS_PROXY"}}},
		{"bad lowercase value", map[string]string{"https_proxy": bad}, []want{{"https://a.example/x", "", "https_proxy"}}},
		{"NO_PROXY", map[string]string{"HTTPS_PROXY": good, "NO_PROXY": "direct.example,.internal.example", "no_proxy": "a.example"}, []want{
			{"https://direct.example/x", "", ""},
			{"https://sub.direct.example/x", "", ""},
			{"https://b.internal.example/x", "", ""},
			{"https://a.example/x", good, ""},
		}},
		{"no_proxy", map[string]string{"HTTPS_PROXY": good, "no_proxy": "*"}, []want{{"https://a.example/x", "", ""}}},
		{"bad value and NO_PROXY", map[string]string{"HTTPS_PROXY": bad, "NO_PROXY": "direct.example"}, []want{
			{"https://direct.example/x", "", "HTTPS_PROXY"},
			{"https://localhost/x", "", "HTTPS_PROXY"},
			{"https://a.example/x", "", "HTTPS_PROXY"},
		}},
		{"bad HTTP_PROXY does not apply to https", map[string]string{"HTTP_PROXY": bad, "HTTPS_PROXY": good}, []want{
			{"https://a.example/x", good, ""},
			{"http://a.example/x", "", "HTTP_PROXY"},
		}},
		{"bad HTTPS_PROXY does not apply to http", map[string]string{"HTTPS_PROXY": bad}, []want{{"http://a.example/x", "", ""}}},
		{"CGI", map[string]string{"HTTP_PROXY": good, "REQUEST_METHOD": "GET"}, []want{{"http://a.example/x", "", "CGI"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newProxyEnv(func(k string) string { return tc.env[k] })
			for _, w := range tc.reqs {
				u, _ := url.Parse(w.url)
				got, err := p.proxy(&http.Request{URL: u})
				if w.err != "" {
					if err == nil || !strings.Contains(err.Error(), w.err) || got != nil {
						t.Errorf("%s: %v, %v; want an error with %q", w.url, got, err, w.err)
					} else if proxySecretIn(err.Error()) {
						t.Errorf("%s: the error shows the proxy credential: %v", w.url, err)
					}
					continue
				}
				if err != nil {
					t.Errorf("%s: %v", w.url, err)
					continue
				}
				if (got == nil) != (w.proxy == "") || got != nil && got.String() != w.proxy {
					t.Errorf("%s: proxy %v, want %q", w.url, got, w.proxy)
				}
			}
		})
	}
}

// exampleTransport is the transport of r with the proxy function proxy.
// It dials each host *.example.com, which the test certificate names, at
// the address of r, so that the test does not use the internet. A
// proxied request dials the proxy, which maps its CONNECT target.
func exampleTransport(r *remote, proxy func(*http.Request) (*url.URL, error)) *http.Transport {
	t := viaProxy(r, proxy)
	addr := r.srv.Listener.Addr().String()
	var d net.Dialer
	t.DialContext = func(ctx context.Context, network, a string) (net.Conn, error) {
		if host, _, err := net.SplitHostPort(a); err == nil && strings.HasSuffix(host, ".example.com") {
			a = addr
		}
		return d.DialContext(ctx, network, a)
	}
	return t
}

// TestProxyEnvRedirects: the fetcher selects the proxy for each redirect
// target. A target that NO_PROXY excludes goes directly, the other
// targets go through the authenticated proxy. A proxy value that is not
// valid stops the first request, also when NO_PROXY excludes its host,
// and no request reaches the origin.
func TestProxyEnvRedirects(t *testing.T) {
	r := newRemote(t)
	_, port, _ := net.SplitHostPort(r.srv.Listener.Addr().String())
	host := func(name string) string { return name + ".example.com:" + port }
	p := proxytest.New(t, proxyUser, proxyPassword, map[string]string{
		host("a"): r.srv.Listener.Addr().String(),
		host("b"): r.srv.Listener.Addr().String(),
	})
	r.handle("/r1", func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, "https://"+host("direct")+"/r2", http.StatusFound)
	})
	r.handle("/r2", func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, "https://"+host("b")+"/c.json", http.StatusMovedPermanently)
	})
	r.set("/c.json", catalogJSON("c-1"))
	env := map[string]string{
		"HTTPS_PROXY": p.URL(proxyUser, proxyPassword).String(),
		"NO_PROXY":    "direct.example.com",
	}
	f := &Fetcher{Transport: exampleTransport(r, newProxyEnv(func(k string) string { return env[k] }).proxy)}
	raw, err := f.Fetch(context.Background(), "https://"+host("a")+"/r1")
	if err != nil || string(raw) != catalogJSON("c-1") {
		t.Fatalf("fetch: %q, %v", raw, err)
	}
	var targets []string
	for _, q := range p.Requests() {
		if q.Method != http.MethodConnect || q.ProxyAuthorization != proxytest.Basic(proxyUser, proxyPassword) {
			t.Errorf("proxy request %+v", q)
		}
		targets = append(targets, q.Target)
	}
	if strings.Join(targets, " ") != host("a")+" "+host("b") {
		t.Errorf("CONNECT targets %q, want a and b, not the excluded host", targets)
	}
	if got := strings.Join(r.paths(), " "); got != "/r1 /r2 /c.json" {
		t.Errorf("origin paths %q", got)
	}
	for _, h := range r.hits() {
		if h.proxyAuth != "" || h.auth != "" {
			t.Errorf("the origin received a credential: %+v", h)
		}
	}

	for name, v := range badProxyValues {
		t.Run(name, func(t *testing.T) {
			before, proxyBefore := len(r.hits()), len(p.Requests())
			env := map[string]string{"HTTPS_PROXY": v, "NO_PROXY": "a.example.com"}
			tr := exampleTransport(r, newProxyEnv(func(k string) string { return env[k] }).proxy)
			_, err := (&Fetcher{Transport: tr}).Fetch(context.Background(), "https://"+host("a")+"/r1")
			if !errors.Is(err, ErrProxyConfig) || !strings.Contains(err.Error(), "HTTPS_PROXY") || proxySecretIn(err.Error()) {
				t.Fatalf("error %v", err)
			}
			dir := project(t, map[string]string{"oscal/p.json": profileJSON(importOf("https://"+host("b")+"/c.json"), "")})
			_, err = Update(context.Background(), dir, []string{"oscal/p.json"}, Options{Fetcher: &Fetcher{Transport: tr}})
			if !errors.Is(err, ErrProxyConfig) || proxySecretIn(err.Error()) {
				t.Fatalf("update: error %v", err)
			}
			noGeneratedFiles(t, dir, "oscal/p.json")
			if n := len(r.hits()) - before; n != 0 {
				t.Errorf("%d requests reached the origin", n)
			}
			if n := len(p.Requests()) - proxyBefore; n != 0 {
				t.Errorf("%d requests reached the proxy", n)
			}
		})
	}
}

// TestFetcherReplacesProxyFromEnvironment: the fetcher does not use
// http.ProxyFromEnvironment, which ignores a value that is not valid.
func TestFetcherReplacesProxyFromEnvironment(t *testing.T) {
	if !isProxyFromEnvironment(http.ProxyFromEnvironment) || isProxyFromEnvironment(http.ProxyURL(nil)) || isProxyFromEnvironment(nil) {
		t.Fatal("isProxyFromEnvironment")
	}
	if p := http.DefaultTransport.(*http.Transport).Proxy; !isProxyFromEnvironment(p) {
		t.Fatal("http.DefaultTransport does not use http.ProxyFromEnvironment; the default of Fetcher.Transport needs a review")
	}
}
