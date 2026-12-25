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
