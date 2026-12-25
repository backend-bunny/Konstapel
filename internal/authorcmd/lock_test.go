package authorcmd

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/importlock"
	"github.com/backend-bunny/Konstapel/internal/bundle/importref"
)

// source is an in-process https server for the lock tests. The tests never
// use the internet.
type source struct {
	srv  *httptest.Server
	mu   sync.Mutex
	docs map[string]string
	// status, if set for a path, is the response instead of the document.
	status map[string]int
	hits   []string
	auth   []string
}

func newSource(t *testing.T) *source {
	t.Helper()
	s := &source{docs: map[string]string{}, status: map[string]int{}}
	s.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hits = append(s.hits, r.URL.Path)
		if a := r.Header.Get("Authorization"); a != "" {
			s.auth = append(s.auth, a)
		}
		code, body, ok := s.status[r.URL.Path], "", false
		if code == 0 {
			body, ok = s.docs[r.URL.Path]
		}
		s.mu.Unlock()
		switch {
		case code == http.StatusUnauthorized:
			w.Header().Set("WWW-Authenticate", `Basic realm="source"`)
			w.WriteHeader(code)
		case code != 0:
			w.WriteHeader(code)
		case ok:
			_, _ = w.Write([]byte(body))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.srv.Close)
	prev := lockTransport
	lockTransport = s.srv.Client().Transport
	t.Cleanup(func() { lockTransport = prev })
	return s
}

func (s *source) set(p, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.docs[p] = body
}

func (s *source) deny(p string, code int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status[p] = code
}

func (s *source) requests() (hits, auth []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.hits...), append([]string(nil), s.auth...)
}

func catalogJSON(id string) string {
	return `{"catalog":{"uuid":"5f0d6b8e-3c1a-4c55-9a3e-0a1b2c3d4e01","metadata":{"title":"C","last-modified":"2026-05-01T00:00:00Z",` +
		`"version":"1","oscal-version":"1.1.3"},"controls":[{"id":"` + id + `","title":"Control ` + id + `"}]}}`
}

func remoteProfile(href string) string {
	return `{"profile":{"uuid":"5f0d6b8e-3c1a-4c55-9a3e-0a1b2c3d4e02","metadata":{"title":"P","last-modified":"2026-05-01T00:00:00Z",` +
		`"version":"1","oscal-version":"1.1.3"},"imports":[{"href":"` + href + `","include-all":{}}],"merge":{"as-is":true}}}`
}

// lockProject creates a project with init in the working directory and
// makes its baseline profile import href.
func lockProject(t *testing.T, dir, href string) {
	t.Helper()
	if code, _, errOut := run("init", "--repository", repo, dir); code != 0 {
		t.Fatalf("init: exit %d stderr %q", code, errOut)
	}
	if err := os.WriteFile(filepath.Join(dir, "oscal", "profile.json"), []byte(remoteProfile(href)), 0o644); err != nil {
		t.Fatal(err)
	}
}

// snapshot returns the files below dir and their bytes.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(p)
		out[p] = string(raw)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sameFiles(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func TestLockUsage(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, tc := range []struct {
		args     []string
		code     int
		out, err string
	}{
		{[]string{"-h"}, 0, "lock      download the remote OSCAL imports", ""},
		{[]string{"lock", "-h"}, 0, "Usage: konstapel bundle lock [--refresh] [DIR]", ""},
		{[]string{"lock", "--help"}, 0, "-refresh", ""},
		{[]string{"lock", "--bogus"}, 1, "", "flag provided but not defined: -bogus"},
		{[]string{"lock", "a", "b"}, 1, "", "name at most one project directory"},
		{[]string{"lock"}, 1, "", "bundle.yaml"},
		{[]string{"lock", "absent"}, 1, "", "The lock was not updated."},
	} {
		code, out, errOut := run(tc.args...)
		if code != tc.code || !strings.Contains(out, tc.out) || !strings.Contains(errOut, tc.err) || (tc.out == "" && out != "") {
			t.Errorf("%q: exit %d stdout %q stderr %q", tc.args, code, out, errOut)
		}
	}
	if entries, _ := os.ReadDir("."); len(entries) != 0 {
		t.Errorf("usage errors created files: %v", entries)
	}
}

// TestLockLocalProject: a project without remote imports needs no lock,
// and the command writes nothing.
func TestLockLocalProject(t *testing.T) {
	t.Chdir(t.TempDir())
	if code, _, errOut := run("init", "--repository", repo, "acme"); code != 0 {
		t.Fatalf("init: %q", errOut)
	}
	before := snapshot(t, "acme")
	code, out, errOut := run("lock", "acme")
	if code != 0 || errOut != "" || !strings.Contains(out, "import no remote document. The project needs no bundle.lock.") {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errOut)
	}
	if !sameFiles(before, snapshot(t, "acme")) {
		t.Error("lock changed a project without remote imports")
	}
}

// TestLock: the command locks a new remote import, keeps the pin on a
// second run and after an upstream change, and adopts the change only with
// --refresh. Without a directory it uses the working directory.
func TestLock(t *testing.T) {
	s := newSource(t)
	s.set("/rev1/catalog.json", catalogJSON("ac-1"))
	ref := s.srv.URL + "/rev1/catalog.json"
	t.Chdir(t.TempDir())
	lockProject(t, "acme", ref)

	code, out, errOut := run("lock", "acme")
	if code != 0 || errOut != "" {
		t.Fatalf("lock: exit %d stdout %q stderr %q", code, out, errOut)
	}
	l, exists, err := importlock.Read("acme")
	if err != nil || !exists || len(l.Imports) != 1 {
		t.Fatalf("lock %+v %t %v", l, exists, err)
	}
	e := l.Imports[0]
	for _, want := range []string{
		"Imports of bundle project acme 0.1.0 in acme:",
		"  added     " + ref + "\n",
		"            " + e.Path + "\n",
		"            SHA-256 " + e.SHA256 + "\n",
		"Wrote bundle.lock. Examine the changes, then commit bundle.lock and oscal/imports/ together.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout %q lacks %q", out, want)
		}
	}
	if raw, _ := os.ReadFile(filepath.Join("acme", filepath.FromSlash(e.Path))); string(raw) != catalogJSON("ac-1") {
		t.Fatalf("copy %q", raw)
	}
	if _, _, err := importlock.Verify("acme", []string{"oscal/profile.json"}); err != nil {
		t.Fatalf("offline verify: %v", err)
	}

	// The upstream document changes. Without --refresh the pin stays and
	// the command downloads nothing.
	s.set("/rev1/catalog.json", catalogJSON("ac-2"))
	locked := snapshot(t, "acme")
	t.Chdir("acme")
	code, out, errOut = run("lock")
	if code != 0 || errOut != "" || !strings.Contains(out, "  unchanged "+ref) || !strings.Contains(out, "bundle.lock is up to date.") {
		t.Fatalf("second lock: exit %d stdout %q stderr %q", code, out, errOut)
	}
	if hits, _ := s.requests(); len(hits) != 1 {
		t.Errorf("requests %v, want one download", hits)
	}
	t.Chdir("..")
	if !sameFiles(locked, snapshot(t, "acme")) {
		t.Error("a lock without --refresh changed the project")
	}

	code, out, errOut = run("lock", "--refresh", "acme")
	if code != 0 || errOut != "" {
		t.Fatalf("refresh: exit %d stdout %q stderr %q", code, out, errOut)
	}
	l, _, _ = importlock.Read("acme")
	if n := l.Imports[0]; n.SHA256 == e.SHA256 || !strings.Contains(out, "  updated   "+ref) ||
		!strings.Contains(out, "SHA-256 "+e.SHA256+" -> "+n.SHA256) || !strings.Contains(out, "Wrote bundle.lock.") {
		t.Fatalf("refresh: stdout %q lock %+v", out, l)
	}
	if raw, _ := os.ReadFile(filepath.Join("acme", filepath.FromSlash(e.Path))); string(raw) != catalogJSON("ac-2") {
		t.Fatalf("refreshed copy %q", raw)
	}
	if _, auth := s.requests(); len(auth) != 0 {
		t.Errorf("the command sent credentials: %d", len(auth))
	}
}

// TestLockPrivateSource: a source that needs authorization fails with the
// local-import route, the command sends no credential and writes nothing. Other HTTP errors do not get the message.
func TestLockPrivateSource(t *testing.T) {
	s := newSource(t)
	s.set("/public.json", catalogJSON("ac-1"))
	s.deny("/private-401.json", http.StatusUnauthorized)
	s.deny("/private-403.json", http.StatusForbidden)
	t.Chdir(t.TempDir())
	for _, tc := range []struct {
		path, want string
		private    bool
	}{
		{"/private-401.json", "HTTP 401", true},
		{"/private-403.json", "HTTP 403", true},
		{"/missing.json", "HTTP 404", false},
	} {
		dir := "p" + strings.NewReplacer("/", "", ".json", "").Replace(tc.path)
		lockProject(t, dir, s.srv.URL+tc.path)
		before := snapshot(t, dir)
		code, out, errOut := run("lock", dir)
		if code != 1 || out != "" || !strings.Contains(errOut, tc.want) || !strings.Contains(errOut, "bundle.lock was not changed.") {
			t.Errorf("%s: exit %d stdout %q stderr %q", tc.path, code, out, errOut)
		}
		if got := strings.Contains(errOut, "To use a document from an authenticated source"); got != tc.private {
			t.Errorf("%s: private source message %t, want %t: %q", tc.path, got, tc.private, errOut)
		}
		if !sameFiles(before, snapshot(t, dir)) {
			t.Errorf("%s: a failed lock changed the project", tc.path)
		}
	}
	if _, auth := s.requests(); len(auth) != 0 {
		t.Errorf("the command sent credentials: %d", len(auth))
	}

	// A refresh that fails keeps the lock and the copies.
	lockProject(t, "pub", s.srv.URL+"/public.json")
	if code, _, errOut := run("lock", "pub"); code != 0 {
		t.Fatalf("lock: %q", errOut)
	}
	before := snapshot(t, "pub")
	s.deny("/public.json", http.StatusUnauthorized)
	code, out, errOut := run("lock", "--refresh", "pub")
	if code != 1 || out != "" || !strings.Contains(errOut, "To use a document from an authenticated source") {
		t.Errorf("refresh: exit %d stdout %q stderr %q", code, out, errOut)
	}
	if after := snapshot(t, "pub"); !sameFiles(before, after) {
		t.Error("a failed refresh changed the project")
	}
	if raw, _ := os.ReadFile(filepath.Join("pub", importlock.File)); !bytes.Contains(raw, []byte("/public.json")) {
		t.Errorf("bundle.lock %s", raw)
	}
}

// TestLockRefusesURLCredentials: an import URL with user information fails
// before a request. The message gives the local-import route and does not
// show the user information, the query or the fragment.
func TestLockRefusesURLCredentials(t *testing.T) {
	s := newSource(t)
	s.set("/c.json", catalogJSON("ac-1"))
	host := strings.TrimPrefix(s.srv.URL, "https://")
	t.Chdir(t.TempDir())
	for i, href := range []string{
		"https://user-secret:pass-secret@" + host + "/c.json",
		"https://token-secret@" + host + "/c.json?sig=query-secret#frag-secret",
	} {
		dir := fmt.Sprintf("p%d", i)
		lockProject(t, dir, href)
		before := snapshot(t, dir)
		code, out, errOut := run("lock", dir)
		if code != 1 || out != "" || !strings.Contains(errOut, "refuses credentials in URLs") ||
			!strings.Contains(errOut, "To use a document from an authenticated source") ||
			!strings.Contains(errOut, "Download the document with your own tools") ||
			!strings.Contains(errOut, "bundle.lock was not changed.") {
			t.Errorf("%s: exit %d stdout %q stderr %q", dir, code, out, errOut)
		}
		if strings.Contains(errOut, "secret") {
			t.Errorf("%s: the message shows a secret part of the URL: %q", dir, errOut)
		}
		if !sameFiles(before, snapshot(t, dir)) {
			t.Errorf("%s: a failed lock changed the project", dir)
		}
	}
	if hits, auth := s.requests(); len(hits) != 0 || len(auth) != 0 {
		t.Errorf("requests %q, credentials %d", hits, len(auth))
	}
}

// TestLockRefusesURLQueries: the command refuses an import URL with a
// query, also an empty one, and a lock file with such a URL. It sends no
// request, changes no file, gives the local-import route and does not show
// the query.
func TestLockRefusesURLQueries(t *testing.T) {
	s := newSource(t)
	s.set("/c.json", catalogJSON("ac-1"))
	t.Chdir(t.TempDir())
	query := s.srv.URL + "/c.json?token=query-secret"
	var dirs []string
	for i, href := range []string{query, s.srv.URL + "/c.json?", s.srv.URL + "/c.json?sig=query-secret#frag-secret"} {
		dir := fmt.Sprintf("p%d", i)
		lockProject(t, dir, href)
		dirs = append(dirs, dir)
	}
	// A lock file with a query, for example from an earlier build.
	lockProject(t, "old", query)
	u, err := url.Parse(query)
	if err != nil {
		t.Fatal(err)
	}
	body := catalogJSON("ac-1")
	sum := sha256.Sum256([]byte(body))
	lock := `{"format":"` + bundle.LockFormatV1 + `","imports":[{"url":"` + query + `","path":"` + importref.LocalPath(u) +
		`","model":"catalog","size":` + fmt.Sprint(len(body)) + `,"sha256":"` + hex.EncodeToString(sum[:]) + `"}]}`
	for p, data := range map[string]string{"old/bundle.lock": lock, "old/" + importref.LocalPath(u): body} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dirs = append(dirs, "old")
	for _, dir := range dirs {
		for _, args := range [][]string{{"lock", dir}, {"lock", "--refresh", dir}} {
			before := snapshot(t, dir)
			code, out, errOut := run(args...)
			if code != 1 || out != "" || !strings.Contains(errOut, "contains a query") ||
				!strings.Contains(errOut, "does not remove them") ||
				!strings.Contains(errOut, "from a URL with a query") ||
				!strings.Contains(errOut, "Download the document with your own tools") ||
				!strings.Contains(errOut, "not changed") && !strings.Contains(errOut, "not updated") {
				t.Errorf("%q: exit %d stdout %q stderr %q", args, code, out, errOut)
			}
			if strings.Contains(errOut, "secret") {
				t.Errorf("%q: the message shows the query: %q", args, errOut)
			}
			if got := strings.Contains(errOut, "revoke or rotate the credential"); got != (dir == "old") {
				t.Errorf("%q: advice for an existing lock file %t: %q", args, got, errOut)
			}
			if !sameFiles(before, snapshot(t, dir)) {
				t.Errorf("%q: a failed lock changed the project", args)
			}
		}
	}
	if hits, auth := s.requests(); len(hits) != 0 || len(auth) != 0 {
		t.Errorf("requests %q, credentials %d", hits, len(auth))
	}
}

// TestLockUsesNoAmbientCredentials: registry credentials, a netrc file and
// a Docker configuration for the source host are present. The command does
// not use them: no request carries an Authorization value, also not after
// HTTP 401 with a challenge. The message of the refusal does not show them.
func TestLockUsesNoAmbientCredentials(t *testing.T) {
	s := newSource(t)
	s.set("/public.json", catalogJSON("ac-1"))
	s.deny("/private.json", http.StatusUnauthorized)
	host := strings.TrimPrefix(s.srv.URL, "https://")
	hostname := strings.Split(host, ":")[0]
	home := t.TempDir()
	netrc := "machine " + hostname + " login netrc-user password netrc-secret\ndefault login netrc-user password netrc-secret\n"
	docker := `{"auths":{"` + host + `":{"auth":"ZG9ja2VyOmRvY2tlci1zZWNyZXQ="},"https://` + host + `":{"auth":"ZG9ja2VyOmRvY2tlci1zZWNyZXQ="}}}`
	for name, body := range map[string]string{".netrc": netrc, "netrc": netrc, ".docker/config.json": docker} {
		p := filepath.Join(home, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("NETRC", filepath.Join(home, "netrc"))
	t.Setenv("DOCKER_CONFIG", filepath.Join(home, ".docker"))
	t.Setenv("BUNDLE_REGISTRY_USERNAME", "registry-user")
	t.Setenv("BUNDLE_REGISTRY_PASSWORD", "registry-secret")
	t.Chdir(t.TempDir())

	lockProject(t, "pub", s.srv.URL+"/public.json")
	if code, _, errOut := run("lock", "pub"); code != 0 {
		t.Fatalf("lock: %q", errOut)
	}
	lockProject(t, "priv", s.srv.URL+"/private.json")
	code, _, errOut := run("lock", "priv")
	if code != 1 || !strings.Contains(errOut, "HTTP 401") || !strings.Contains(errOut, "To use a document from an authenticated source") {
		t.Errorf("exit %d stderr %q", code, errOut)
	}
	if strings.Contains(errOut, "secret") {
		t.Errorf("the message shows a credential: %q", errOut)
	}
	hits, auth := s.requests()
	if len(auth) != 0 {
		t.Errorf("the command sent %d Authorization values", len(auth))
	}
	if !slices.Equal(hits, []string{"/public.json", "/private.json"}) {
		t.Errorf("requests %q", hits)
	}
	if os.Getenv("BUNDLE_REGISTRY_PASSWORD") != "registry-secret" {
		t.Error("the command changed the registry credential environment")
	}
}
