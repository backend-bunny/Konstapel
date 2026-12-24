package importlock

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/oscalresolve"
)

// remote is an in-process https server. Tests never use the internet.
type remote struct {
	srv      *httptest.Server
	mu       sync.Mutex
	docs     map[string]string
	handlers map[string]http.HandlerFunc
	log      []hit
}

type hit struct{ path, query, auth, proxyAuth string }

func newRemote(t *testing.T) *remote {
	t.Helper()
	r := &remote{docs: map[string]string{}, handlers: map[string]http.HandlerFunc{}}
	r.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.log = append(r.log, hit{path: req.URL.Path, query: req.URL.RawQuery, auth: req.Header.Get("Authorization"), proxyAuth: req.Header.Get("Proxy-Authorization")})
		h, body, ok := r.handlers[req.URL.Path], "", false
		if h == nil {
			body, ok = r.docs[req.URL.Path]
		}
		r.mu.Unlock()
		switch {
		case h != nil:
			h(w, req)
		case ok:
			_, _ = w.Write([]byte(body))
		default:
			http.NotFound(w, req)
		}
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *remote) url(p string) string { return r.srv.URL + p }

func (r *remote) set(p, body string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.docs[p] = body
}

func (r *remote) handle(p string, h http.HandlerFunc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.handlers[p] = h
}

func (r *remote) hits() []hit {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.log)
}

func (r *remote) paths() []string {
	var out []string
	for _, h := range r.hits() {
		out = append(out, h.path)
	}
	return out
}

// fetcher trusts the in-process servers (they share one certificate).
func fetcher(r *remote) *Fetcher {
	return &Fetcher{Transport: r.srv.Client().Transport}
}

const (
	uuidBM  = "5f0d6b8e-3c1a-4c55-9a3e-0a1b2c3d4e97"
	modTime = "2026-05-01T00:00:00Z"
)

func catalogJSON(id string) string {
	return `{"catalog":{"uuid":"5f0d6b8e-3c1a-4c55-9a3e-0a1b2c3d4e01","metadata":{"title":"C","last-modified":"` + modTime +
		`","version":"1","oscal-version":"1.1.3"},"controls":[{"id":"` + id + `","title":"Control ` + id + `"}]}}`
}

func profileJSON(imports, extra string) string {
	return `{"profile":{"uuid":"5f0d6b8e-3c1a-4c55-9a3e-0a1b2c3d4e02","metadata":{"title":"P","last-modified":"` + modTime +
		`","version":"1","oscal-version":"1.1.3"},"imports":` + imports + `,"merge":{"as-is":true}` + extra + `}}`
}

func importOf(href string) string { return `[{"href":"` + href + `","include-all":{}}]` }

// backMatter imports the back-matter resource uuidBM with the given rlinks
// (JSON array members).
func backMatter(rlinks string) string {
	return profileJSON(importOf("#"+uuidBM), `,"back-matter":{"resources":[{"uuid":"`+uuidBM+`","rlinks":[`+rlinks+`]}]}`)
}

func project(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for p, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func readFile(t *testing.T, dir, p string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p)))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func mustLocal(t *testing.T, ref string) string {
	t.Helper()
	u, err := CheckURL(ref)
	if err != nil {
		t.Fatal(err)
	}
	return LocalPath(u)
}

func actions(r Report) map[string]Action {
	out := map[string]Action{}
	for _, c := range r.Changes {
		out[c.URL] = c.Action
	}
	return out
}

func wantErr(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("error %v, want it to contain %q", err, want)
	}
}

// nistLike serves an upstream layout like usnistgov/oscal-content: a
// profile whose back-matter names the catalog as XML, JSON and YAML,
// relative to the profile URL.
func nistLike(r *remote) (profileURL, catalogURL string) {
	r.set("/content/main/rev5/json/profile.json", backMatter(
		`{"href":"../../rev5/xml/catalog.xml","media-type":"application/oscal.catalog+xml"},`+
			`{"href":"../../rev5/json/catalog.json","media-type":"application/oscal.catalog+json"},`+
			`{"href":"../../rev5/yaml/catalog.yaml","media-type":"application/oscal.catalog+yaml"}`))
	r.set("/content/main/rev5/json/catalog.json", catalogJSON("ac-1"))
	return r.url("/content/main/rev5/json/profile.json"), r.url("/content/main/rev5/json/catalog.json")
}

func TestLockThenOfflineVerify(t *testing.T) {
	r := newRemote(t)
	profileURL, catalogURL := nistLike(r)
	dir := project(t, map[string]string{"oscal/baseline.json": profileJSON(importOf(profileURL), "")})
	profiles := []string{"oscal/baseline.json"}

	rep, err := Update(context.Background(), dir, profiles, Options{Fetcher: fetcher(r)})
	if err != nil {
		t.Fatal(err)
	}
	if got := actions(rep); got[profileURL] != Added || got[catalogURL] != Added || len(got) != 2 || !rep.Written {
		t.Fatalf("report %+v", rep)
	}
	// Only JSON documents are fetched: never the XML or YAML rlinks.
	if got := r.paths(); !slices.Equal(got, []string{"/content/main/rev5/json/profile.json", "/content/main/rev5/json/catalog.json"}) {
		t.Fatalf("requests %v", got)
	}
	l, _, err := Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Imports) != 2 || l.Imports[0].URL != catalogURL || l.Imports[0].Model != "catalog" || l.Imports[1].Model != "profile" {
		t.Fatalf("lock %+v", l)
	}
	// The copies keep the source bytes.
	if got := readFile(t, dir, mustLocal(t, catalogURL)); got != catalogJSON("ac-1") {
		t.Fatalf("copy %q", got)
	}
	if l.Imports[0].SHA256 != digest([]byte(catalogJSON("ac-1"))) || l.Imports[0].Size != int64(len(catalogJSON("ac-1"))) {
		t.Fatalf("entry %+v", l.Imports[0])
	}
	lockBytes := readFile(t, dir, File)

	// A second lock operation fetches nothing and writes nothing.
	before := len(r.hits())
	rep, err = Update(context.Background(), dir, profiles, Options{Fetcher: fetcher(r)})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Written || len(r.hits()) != before || actions(rep)[catalogURL] != Unchanged {
		t.Fatalf("report %+v, requests %d -> %d", rep, before, len(r.hits()))
	}
	if readFile(t, dir, File) != lockBytes {
		t.Fatal("the lock changed")
	}

	// Offline: the server is gone, and the closure loads from the lock.
	r.srv.Close()
	_, closures, err := Verify(dir, profiles)
	if err != nil {
		t.Fatal(err)
	}
	if len(closures) != 1 || len(closures[0].Documents) != 3 || len(closures[0].Links) != 2 {
		t.Fatalf("closure %+v", closures)
	}
	// An Update without a fetcher also works offline when nothing is new.
	if _, err := Update(context.Background(), dir, profiles, Options{}); err != nil {
		t.Fatal(err)
	}
}

func TestChangedRemoteBytes(t *testing.T) {
	r := newRemote(t)
	catURL := r.url("/c/catalog.json")
	r.set("/c/catalog.json", catalogJSON("ac-1"))
	dir := project(t, map[string]string{"oscal/baseline.json": profileJSON(importOf(catURL), "")})
	profiles := []string{"oscal/baseline.json"}
	if _, err := Update(context.Background(), dir, profiles, Options{Fetcher: fetcher(r)}); err != nil {
		t.Fatal(err)
	}
	pinned := digest([]byte(catalogJSON("ac-1")))
	local := mustLocal(t, catURL)
	lockBytes := readFile(t, dir, File)

	// Upstream changes. An ordinary lock operation and the offline load
	// keep the pinned bytes and do not ask the server.
	r.set("/c/catalog.json", catalogJSON("ac-2"))
	before := len(r.hits())
	if _, err := Update(context.Background(), dir, profiles, Options{Fetcher: fetcher(r)}); err != nil {
		t.Fatal(err)
	}
	l, closures, err := Verify(dir, profiles)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.hits()) != before || l.Imports[0].SHA256 != pinned || closures[0].Documents[1].SHA256 != pinned {
		t.Fatalf("pin moved: %+v", l)
	}

	// Without the local copy, the build fails, and the lock operation
	// refuses the changed upstream bytes and writes nothing.
	if err := os.Remove(filepath.Join(dir, filepath.FromSlash(local))); err != nil {
		t.Fatal(err)
	}
	_, _, err = Verify(dir, profiles)
	wantErr(t, err, "restore it, or lock the imports again")
	_, err = Update(context.Background(), dir, profiles, Options{Fetcher: fetcher(r)})
	wantErr(t, err, "the upstream bytes changed")
	wantErr(t, err, "refresh the lock explicitly")
	if readFile(t, dir, File) != lockBytes {
		t.Fatal("a refused update changed the lock")
	}
	if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(local))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused update wrote the copy: %v", err)
	}

	// With the upstream bytes back, the copy is restored with its pin.
	r.set("/c/catalog.json", catalogJSON("ac-1"))
	rep, err := Update(context.Background(), dir, profiles, Options{Fetcher: fetcher(r)})
	if err != nil {
		t.Fatal(err)
	}
	if actions(rep)[catURL] != Restored || rep.Written {
		t.Fatalf("report %+v", rep)
	}

	// Only an explicit refresh adopts a change.
	r.set("/c/catalog.json", catalogJSON("ac-2"))
	rep, err = Update(context.Background(), dir, profiles, Options{Refresh: true, Fetcher: fetcher(r)})
	if err != nil {
		t.Fatal(err)
	}
	newSum := digest([]byte(catalogJSON("ac-2")))
	if c := rep.Changes[0]; c.Action != Updated || c.Old != pinned || c.New != newSum || !rep.Written {
		t.Fatalf("report %+v", rep)
	}
	if readFile(t, dir, local) != catalogJSON("ac-2") {
		t.Fatal("refresh did not replace the copy")
	}
	if _, _, err := Verify(dir, profiles); err != nil {
		t.Fatal(err)
	}
	// A refresh without changes keeps the bytes of the lock.
	lockBytes = readFile(t, dir, File)
	rep, err = Update(context.Background(), dir, profiles, Options{Refresh: true, Fetcher: fetcher(r)})
	if err != nil || rep.Written || rep.Changes[0].Action != Unchanged || readFile(t, dir, File) != lockBytes {
		t.Fatalf("report %+v, %v", rep, err)
	}
}

func TestTamperedCopyFails(t *testing.T) {
	r := newRemote(t)
	catURL := r.url("/c/catalog.json")
	r.set("/c/catalog.json", catalogJSON("ac-1"))
	dir := project(t, map[string]string{"oscal/baseline.json": profileJSON(importOf(catURL), "")})
	profiles := []string{"oscal/baseline.json"}
	if _, err := Update(context.Background(), dir, profiles, Options{Fetcher: fetcher(r)}); err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(dir, filepath.FromSlash(mustLocal(t, catURL)))
	if err := os.WriteFile(local, []byte(catalogJSON("ac-9")), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := Verify(dir, profiles)
	wantErr(t, err, "but the import lock pins")
	_, err = Update(context.Background(), dir, profiles, Options{Fetcher: fetcher(r)})
	wantErr(t, err, "restore the locked copy, or refresh the lock explicitly")
	if _, err := Update(context.Background(), dir, profiles, Options{Refresh: true, Fetcher: fetcher(r)}); err != nil {
		t.Fatal(err)
	}
	if readFile(t, dir, mustLocal(t, catURL)) != catalogJSON("ac-1") {
		t.Fatal("refresh did not restore the upstream bytes")
	}
}

func TestLockFollowsTheImports(t *testing.T) {
	r := newRemote(t)
	a, b := r.url("/a.json"), r.url("/b.json")
	r.set("/a.json", catalogJSON("a-1"))
	r.set("/b.json", catalogJSON("b-1"))
	dir := project(t, map[string]string{
		"oscal/one.json": profileJSON(importOf(a), ""),
		"oscal/two.json": profileJSON(importOf(a), ""),
	})
	profiles := []string{"oscal/one.json", "oscal/two.json"}
	if _, err := Update(context.Background(), dir, profiles, Options{Fetcher: fetcher(r)}); err != nil {
		t.Fatal(err)
	}
	if got := r.paths(); !slices.Equal(got, []string{"/a.json"}) {
		t.Fatalf("two profiles fetched a shared import more than once: %v", got)
	}

	// The author adds an import: the build refuses the stale lock.
	if err := os.WriteFile(filepath.Join(dir, "oscal", "two.json"), []byte(profileJSON(`[{"href":"`+a+`","include-all":{}},{"href":"`+b+`","include-all":{}}]`, "")), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := Verify(dir, profiles)
	wantErr(t, err, "lock the import")
	rep, err := Update(context.Background(), dir, profiles, Options{Fetcher: fetcher(r)})
	if err != nil || actions(rep)[b] != Added || actions(rep)[a] != Unchanged {
		t.Fatalf("report %+v, %v", rep, err)
	}

	// The author removes it: the build refuses the unused entry, and the
	// lock operation removes the entry and its copy.
	if err := os.WriteFile(filepath.Join(dir, "oscal", "two.json"), []byte(profileJSON(importOf(a), "")), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err = Verify(dir, profiles)
	wantErr(t, err, "no profile imports "+b)
	rep, err = Update(context.Background(), dir, profiles, Options{})
	if err != nil || actions(rep)[b] != Removed {
		t.Fatalf("report %+v, %v", rep, err)
	}
	if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(mustLocal(t, b)))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the removed copy stays: %v", err)
	}
	if _, _, err := Verify(dir, profiles); err != nil {
		t.Fatal(err)
	}
}

func TestLocalProjectNeedsNoLock(t *testing.T) {
	dir := project(t, map[string]string{
		"oscal/baseline.json":   profileJSON(importOf("catalogs/c.json"), ""),
		"oscal/catalogs/c.json": catalogJSON("c-1"),
	})
	rep, err := Update(context.Background(), dir, []string{"oscal/baseline.json"}, Options{})
	if err != nil || rep.Written || len(rep.Changes) != 0 {
		t.Fatalf("report %+v, %v", rep, err)
	}
	if _, err := os.Stat(filepath.Join(dir, File)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a project without remote imports got a lock file")
	}
	if _, _, err := Verify(dir, []string{"oscal/baseline.json"}); err != nil {
		t.Fatal(err)
	}
}

func TestClosureRefusals(t *testing.T) {
	r := newRemote(t)
	r.set("/cycle/a.json", profileJSON(importOf("b.json"), ""))
	r.set("/cycle/b.json", profileJSON(importOf("a.json"), ""))
	r.set("/xml-only.json", backMatter(`{"href":"c.xml","media-type":"application/oscal.catalog+xml"}`))
	r.set("/nested/p.json", profileJSON(importOf("http://"+r.srv.Listener.Addr().String()+"/c.json"), ""))
	r.set("/not-oscal.json", `{"component-definition":{}}`)
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "c.json"), []byte(catalogJSON("x-1")), 0o644); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		files   map[string]string
		profile string
		symlink [2]string
		want    string
	}{
		{name: "remote cycle", want: "import cycle",
			files: map[string]string{"oscal/p.json": profileJSON(importOf(r.url("/cycle/a.json")), "")}},
		{name: "missing local file", want: "is not in the closure",
			files: map[string]string{"oscal/p.json": profileJSON(importOf("missing.json"), "")}},
		{name: "missing remote file", want: "HTTP 404",
			files: map[string]string{"oscal/p.json": profileJSON(importOf(r.url("/missing.json")), "")}},
		{name: "path escape", want: "outside the closure root",
			files: map[string]string{"oscal/p.json": profileJSON(importOf("../../x.json"), "")}},
		{name: "document outside oscal", want: "is outside oscal/",
			files: map[string]string{"oscal/p.json": profileJSON(importOf("../policies/c.json"), ""), "policies/c.json": catalogJSON("c-1")}},
		{name: "symlink escape", want: "is not in the closure", symlink: [2]string{"oscal/c.json", filepath.Join(outside, "c.json")},
			files: map[string]string{"oscal/p.json": profileJSON(importOf("c.json"), "")}},
		{name: "authored file in imports", want: "no import reaches it through a locked URL",
			files: map[string]string{"oscal/p.json": profileJSON(importOf("imports/c.json"), ""), "oscal/imports/c.json": catalogJSON("c-1")}},
		{name: "profile in imports", profile: "oscal/imports/p.json", want: "must be an authored document",
			files: map[string]string{"oscal/imports/p.json": profileJSON(importOf("c.json"), "")}},
		{name: "plain http", want: "only https imports can be locked",
			files: map[string]string{"oscal/p.json": profileJSON(importOf("http://"+r.srv.Listener.Addr().String()+"/c.json"), "")}},
		{name: "plain http in a remote document", want: "only https imports can be locked",
			files: map[string]string{"oscal/p.json": profileJSON(importOf(r.url("/nested/p.json")), "")}},
		{name: "file URL", want: "only https imports can be locked",
			files: map[string]string{"oscal/p.json": profileJSON(importOf("file:///etc/c.json"), "")}},
		{name: "absolute path", want: "only https imports can be locked",
			files: map[string]string{"oscal/p.json": profileJSON(importOf("/etc/c.json"), "")}},
		{name: "user information", want: "user information",
			files: map[string]string{"oscal/p.json": profileJSON(importOf("https://user:secret@"+r.srv.Listener.Addr().String()+"/c.json"), "")}},
		{name: "no JSON rlink", want: "no rlink has a local copy",
			files: map[string]string{"oscal/p.json": profileJSON(importOf(r.url("/xml-only.json")), "")}},
		{name: "not OSCAL", want: `unexpected top-level member "component-definition"`,
			files: map[string]string{"oscal/p.json": profileJSON(importOf(r.url("/not-oscal.json")), "")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := project(t, tc.files)
			if tc.symlink[0] != "" {
				if err := os.Symlink(tc.symlink[1], filepath.Join(dir, filepath.FromSlash(tc.symlink[0]))); err != nil {
					t.Fatal(err)
				}
			}
			profile := tc.profile
			if profile == "" {
				profile = "oscal/p.json"
			}
			_, err := Update(context.Background(), dir, []string{profile}, Options{Fetcher: fetcher(r)})
			wantErr(t, err, tc.want)
			if strings.Contains(fmt.Sprint(err), "secret") {
				t.Fatalf("the error shows user information: %v", err)
			}
			if _, err := os.Stat(filepath.Join(dir, File)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("a refused lock operation wrote the lock")
			}
			if _, err := os.Stat(filepath.Join(dir, "oscal", "imports", strings.ReplaceAll(r.srv.Listener.Addr().String(), ":", "_"))); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("a refused lock operation wrote a copy")
			}
		})
	}
}

func TestImportsDirSymlinkCannotEscape(t *testing.T) {
	r := newRemote(t)
	r.set("/c.json", catalogJSON("c-1"))
	outside := t.TempDir()
	dir := project(t, map[string]string{"oscal/p.json": profileJSON(importOf(r.url("/c.json")), "")})
	if err := os.Symlink(outside, filepath.Join(dir, "oscal", "imports")); err != nil {
		t.Fatal(err)
	}
	_, err := Update(context.Background(), dir, []string{"oscal/p.json"}, Options{Fetcher: fetcher(r)})
	wantErr(t, err, "write oscal/imports/")
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("the lock operation wrote outside the project: %v", entries)
	}
}

func TestFetchBounds(t *testing.T) {
	r := newRemote(t)
	big := strings.Repeat(" ", 2048) + catalogJSON("c-1")
	r.handle("/big.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(len(big)))
		_, _ = w.Write([]byte(big))
	})
	r.handle("/chunked.json", func(w http.ResponseWriter, _ *http.Request) {
		for range 4 {
			_, _ = w.Write([]byte(strings.Repeat(" ", 1024)))
			w.(http.Flusher).Flush()
		}
	})
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	r.handle("/slow.json", func(w http.ResponseWriter, req *http.Request) {
		select {
		case <-release:
		case <-req.Context().Done():
		}
	})
	r.handle("/loop.json", func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, "/loop.json", http.StatusFound)
	})
	limits := Limits{DocumentBytes: 1024, RequestTimeout: 200 * time.Millisecond, Redirects: 3}
	f := &Fetcher{Transport: r.srv.Client().Transport, Limits: limits}
	for _, tc := range []struct{ path, want string }{
		{"/big.json", "declares 2"},
		{"/chunked.json", "is larger than 1024 bytes"},
		{"/slow.json", "did not finish within 200ms"},
		{"/loop.json", "more than 3 redirects"},
	} {
		_, err := f.Fetch(context.Background(), r.url(tc.path))
		wantErr(t, err, tc.want)
		if !errors.Is(err, ErrLimit) {
			t.Fatalf("%s: %v is not ErrLimit", tc.path, err)
		}
	}
	if n := strings.Count(strings.Join(r.paths(), " "), "/loop.json"); n != 4 {
		t.Fatalf("loop requests %d, want 4", n)
	}

	// Count and total limits of one Update.
	for i := range 3 {
		r.set(fmt.Sprintf("/n%d.json", i), catalogJSON(fmt.Sprintf("n-%d", i)))
	}
	imports := fmt.Sprintf(`[{"href":"%s","include-all":{}},{"href":"%s","include-all":{}},{"href":"%s","include-all":{}}]`,
		r.url("/n0.json"), r.url("/n1.json"), r.url("/n2.json"))
	dir := project(t, map[string]string{"oscal/p.json": profileJSON(imports, "")})
	_, err := Update(context.Background(), dir, []string{"oscal/p.json"}, Options{Fetcher: &Fetcher{Transport: r.srv.Client().Transport, Limits: Limits{Documents: 2}}})
	wantErr(t, err, "more than 2 remote documents")
	size := int64(len(catalogJSON("n-0")))
	_, err = Update(context.Background(), dir, []string{"oscal/p.json"}, Options{Fetcher: &Fetcher{Transport: r.srv.Client().Transport, Limits: Limits{TotalBytes: 2*size + 1}}})
	wantErr(t, err, "in total")
	// An Update has an overall deadline.
	r.set("/p-slow.json", profileJSON(importOf("slow.json"), ""))
	dir = project(t, map[string]string{"oscal/p.json": profileJSON(importOf(r.url("/p-slow.json")), "")})
	_, err = Update(context.Background(), dir, []string{"oscal/p.json"}, Options{Fetcher: &Fetcher{Transport: r.srv.Client().Transport, Limits: Limits{Timeout: 300 * time.Millisecond}}})
	if err == nil {
		t.Fatal("the overall deadline did not stop the update")
	}
}

func TestRedirectsAndCredentials(t *testing.T) {
	a, b := newRemote(t), newRemote(t)
	b.set("/c.json", catalogJSON("b-1"))
	a.set("/same-target.json", catalogJSON("a-1"))
	a.handle("/same.json", func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, "/same-target.json", http.StatusMovedPermanently)
	})
	a.handle("/cross.json", func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, b.url("/c.json"), http.StatusFound)
	})
	b.handle("/back.json", func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, a.url("/same-target.json"), http.StatusTemporaryRedirect)
	})
	a.handle("/round-trip.json", func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, b.url("/back.json"), http.StatusSeeOther)
	})
	a.handle("/downgrade.json", func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, "http://"+a.srv.Listener.Addr().String()+"/same-target.json", http.StatusFound)
	})
	a.handle("/userinfo.json", func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, "https://u:p@"+b.srv.Listener.Addr().String()+"/c.json", http.StatusFound)
	})
	a.handle("/denied.json", func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="x"`)
		http.Error(w, "denied for "+req.Header.Get("Authorization"), http.StatusUnauthorized)
	})

	const tokenA, tokenB = "token-for-a", "token-for-b"
	f := &Fetcher{
		Transport: a.srv.Client().Transport,
		Credentials: map[string]Credential{
			a.srv.URL: BearerToken(tokenA),
			b.srv.URL: BearerToken(tokenB),
		},
	}
	authOn := func(r *remote, p string) []string {
		var out []string
		for _, h := range r.hits() {
			if h.path == p {
				out = append(out, h.auth)
			}
		}
		return out
	}

	// Same origin: the credential follows the redirect.
	if raw, err := f.Fetch(context.Background(), a.url("/same.json")); err != nil || string(raw) != catalogJSON("a-1") {
		t.Fatalf("%q, %v", raw, err)
	}
	if got := authOn(a, "/same-target.json"); !slices.Equal(got, []string{"Bearer " + tokenA}) {
		t.Fatalf("same-origin redirect auth %q", got)
	}
	// Another origin: no credential, also not the credential of that origin.
	if raw, err := f.Fetch(context.Background(), a.url("/cross.json")); err != nil || string(raw) != catalogJSON("b-1") {
		t.Fatalf("%q, %v", raw, err)
	}
	if got := authOn(b, "/c.json"); !slices.Equal(got, []string{""}) {
		t.Fatalf("cross-origin redirect auth %q", got)
	}
	// After the chain leaves the origin, a return gets no credential.
	if _, err := f.Fetch(context.Background(), a.url("/round-trip.json")); err != nil {
		t.Fatal(err)
	}
	if got := authOn(a, "/same-target.json"); len(got) != 2 || got[1] != "" {
		t.Fatalf("return redirect auth %q", got)
	}
	if got := authOn(b, "/back.json"); !slices.Equal(got, []string{""}) {
		t.Fatalf("redirect hop auth %q", got)
	}
	// A direct import of another origin gets only its own credential.
	if _, err := f.Fetch(context.Background(), b.url("/c.json")); err != nil {
		t.Fatal(err)
	}
	if got := authOn(b, "/c.json"); got[len(got)-1] != "Bearer "+tokenB {
		t.Fatalf("direct auth %q", got)
	}

	_, err := f.Fetch(context.Background(), a.url("/downgrade.json"))
	wantErr(t, err, "only https redirects")
	if !errors.Is(err, ErrInsecure) {
		t.Fatalf("%v is not ErrInsecure", err)
	}
	_, err = f.Fetch(context.Background(), a.url("/userinfo.json"))
	wantErr(t, err, "user information")
	if !errors.Is(err, ErrURLCredential) || !errors.Is(err, ErrInsecure) {
		t.Fatalf("%v is not ErrURLCredential and ErrInsecure", err)
	}
	if strings.Contains(err.Error(), "u:p") {
		t.Fatalf("the error shows user information: %v", err)
	}
	_, err = f.Fetch(context.Background(), a.url("/denied.json"))
	wantErr(t, err, "HTTP 401")
	if !errors.Is(err, ErrAccessDenied) || !errors.Is(err, ErrStatus) {
		t.Fatalf("%v is not ErrAccessDenied and ErrStatus", err)
	}
	for _, h := range b.hits() {
		if h.auth == "Bearer "+tokenA {
			t.Fatalf("origin b received the credential of a: %+v", h)
		}
	}

	// The lock records the reference, not the redirect target, and no
	// credential.
	dir := project(t, map[string]string{"oscal/p.json": profileJSON(importOf(a.url("/cross.json")), "")})
	if _, err := Update(context.Background(), dir, []string{"oscal/p.json"}, Options{Fetcher: f}); err != nil {
		t.Fatal(err)
	}
	lock := readFile(t, dir, File)
	if !strings.Contains(lock, `"url": "`+a.url("/cross.json")+`"`) || strings.Contains(lock, b.srv.URL) || strings.Contains(lock, "token") {
		t.Fatalf("lock %s", lock)
	}

	if s := fmt.Sprintf("%v %+v %#v %s", f.Credentials[a.srv.URL], f.Credentials, f.Credentials[a.srv.URL], f.Credentials[a.srv.URL]); strings.Contains(s, "token") {
		t.Fatalf("a credential formats its value: %s", s)
	}
	bad := &Fetcher{Transport: a.srv.Client().Transport, Credentials: map[string]Credential{"http://" + a.srv.Listener.Addr().String(): BearerToken("x")}}
	_, err = bad.Fetch(context.Background(), a.url("/same.json"))
	wantErr(t, err, "must be https://host")
	insecure := &Fetcher{Transport: &http.Transport{TLSClientConfig: a.srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}}
	insecure.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
	_, err = insecure.Fetch(context.Background(), a.url("/same.json"))
	wantErr(t, err, "skips TLS verification")
	// The default transport does not trust the test certificate.
	_, err = (&Fetcher{}).Fetch(context.Background(), a.url("/same.json"))
	wantErr(t, err, "certificate")
}

func TestParseLock(t *testing.T) {
	u := "https://oscal.example/c/catalog.json"
	path := mustLocal(t, u)
	if path != "oscal/imports/oscal.example/catalog-"+digest([]byte(u))[:16]+".json" {
		t.Fatalf("local path %s", path)
	}
	sum := strings.Repeat("a", 64)
	entry := func(url, p string) string {
		return `{"url":"` + url + `","path":"` + p + `","model":"catalog","size":10,"sha256":"` + sum + `"}`
	}
	good := `{"format":"` + bundle.LockFormatV1 + `","imports":[` + entry(u, path) + `]}`
	l, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := l.Encode()
	if err != nil {
		t.Fatal(err)
	}
	again, err := Parse(enc)
	if err != nil {
		t.Fatal(err)
	}
	if enc2, _ := again.Encode(); string(enc2) != string(enc) || !strings.HasSuffix(string(enc), "}\n") {
		t.Fatalf("encoding is not stable:\n%s\n%s", enc, enc2)
	}
	req := l.Request("/p", "oscal/x.json")
	if req.Links[u] != path || req.Digests[path] != sum {
		t.Fatalf("request %+v", req)
	}

	u2 := "https://oscal.example/a.json"
	for name, tc := range map[string]struct{ doc, want string }{
		"other version":  {`{"format":"konstapel.policy.bundle.lock/v2","imports":[]}`, `unsupported format "konstapel.policy.bundle.lock/v2"`},
		"no format":      {`{"imports":[]}`, "format member is missing"},
		"duplicate key":  {`{"format":"` + bundle.LockFormatV1 + `","format":"x","imports":[]}`, "duplicate"},
		"unknown member": {`{"format":"` + bundle.LockFormatV1 + `","imports":[],"extra":1}`, "unknown field"},
		"trailing data":  {`{"format":"` + bundle.LockFormatV1 + `","imports":[]} {}`, "after top-level value"},
		"no imports":     {`{"format":"` + bundle.LockFormatV1 + `"}`, "imports is missing"},
		"wrong path":     {`{"format":"` + bundle.LockFormatV1 + `","imports":[` + entry(u, "oscal/c.json") + `]}`, "must be"},
		"escaping path":  {`{"format":"` + bundle.LockFormatV1 + `","imports":[` + entry(u, "../c.json") + `]}`, "must be"},
		"http":           {`{"format":"` + bundle.LockFormatV1 + `","imports":[` + entry("http://oscal.example/c.json", path) + `]}`, "only https"},
		"user info":      {`{"format":"` + bundle.LockFormatV1 + `","imports":[` + entry("https://u:p@oscal.example/c.json", path) + `]}`, "user information"},
		"query":          {`{"format":"` + bundle.LockFormatV1 + `","imports":[` + entry(u+"?v=1", path) + `]}`, "contains a query"},
		"empty query":    {`{"format":"` + bundle.LockFormatV1 + `","imports":[` + entry(u+"?", path) + `]}`, "contains a query"},
		"unsorted":       {`{"format":"` + bundle.LockFormatV1 + `","imports":[` + entry(u, path) + `,` + entry(u2, mustLocal(t, u2)) + `]}`, "sorted"},
		"repeated url":   {`{"format":"` + bundle.LockFormatV1 + `","imports":[` + entry(u, path) + `,` + entry(u, path) + `]}`, "each url once"},
		"bad digest":     {strings.Replace(good, sum, "ABC", 1), "64 lowercase hex"},
		"bad model":      {strings.Replace(good, `"catalog"`, `"component-definition"`, 1), "profile or catalog"},
		"bad size":       {strings.Replace(good, `"size":10`, `"size":0`, 1), "size"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(tc.doc))
			wantErr(t, err, tc.want)
		})
	}
	if _, err := Parse(make([]byte, MaxLockBytes+1)); err == nil {
		t.Fatal("an oversized lock was accepted")
	}
	_, err = Parse([]byte(`{"format":"konstapel.policy.bundle.lock/v2","imports":[]}`))
	if !errors.Is(err, bundle.ErrUnsupportedFormat) {
		t.Fatalf("%v is not ErrUnsupportedFormat", err)
	}

	// An invalid lock file stops every operation.
	dir := project(t, map[string]string{File: `{"format":"x"}`, "oscal/p.json": profileJSON(importOf("c.json"), ""), "oscal/c.json": catalogJSON("c-1")})
	_, _, err = Verify(dir, []string{"oscal/p.json"})
	wantErr(t, err, "unsupported format")
	_, err = Update(context.Background(), dir, []string{"oscal/p.json"}, Options{Refresh: true})
	wantErr(t, err, "unsupported format")
}

// TestOfflineRebuild resolves a locked closure twice with the network
// server gone: the pinned NIST SP 800-53 Moderate profile and catalog,
// served in the layout of usnistgov/oscal-content. It needs the pinned
// resolver (see package oscalresolve).
func TestOfflineRebuild(t *testing.T) {
	resolver := requireResolver(t)
	const nist = "../../../content/upstream/nist/"
	r := &remote{}
	r.srv = httptest.NewTLSServer(logged(r, http.StripPrefix("/usnistgov/oscal-content/main", http.FileServer(http.Dir(nist)))))
	t.Cleanup(r.srv.Close)
	profileURL := r.url("/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline_profile.json")
	dir := project(t, map[string]string{"oscal/baseline.json": profileJSON(
		`[{"href":"`+profileURL+`","include-controls":[{"with-ids":["ac-1","ac-2"]}]}]`, "")})
	profiles := []string{"oscal/baseline.json"}
	if _, err := Update(context.Background(), dir, profiles, Options{Fetcher: fetcher(r)}); err != nil {
		t.Fatal(err)
	}
	for _, p := range r.paths() {
		if !strings.HasSuffix(p, ".json") {
			t.Fatalf("fetched a document that is not JSON: %s", p)
		}
	}
	r.srv.Close()

	var catalogs [][]byte
	for range 2 {
		l, _, err := Verify(dir, profiles)
		if err != nil {
			t.Fatal(err)
		}
		res, err := resolver.Resolve(context.Background(), l.Request(dir, profiles[0]))
		if err != nil {
			t.Fatal(err)
		}
		catalogs = append(catalogs, res.Catalog)
		if len(res.Documents) != 3 {
			t.Fatalf("documents %+v", res.Documents)
		}
	}
	if string(catalogs[0]) != string(catalogs[1]) {
		t.Fatal("two offline resolutions differ")
	}
	for _, id := range []string{`"id": "ac-1"`, `"id": "ac-2"`} {
		if !strings.Contains(string(catalogs[0]), id) {
			t.Fatalf("resolved catalog has no %s", id)
		}
	}
	if strings.Contains(string(catalogs[0]), `"id": "ac-3"`) {
		t.Fatal("resolved catalog has an unselected control")
	}
}

func logged(r *remote, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.log = append(r.log, hit{path: req.URL.Path})
		r.mu.Unlock()
		h.ServeHTTP(w, req)
	})
}

func requireResolver(t *testing.T) oscalresolve.Resolver {
	t.Helper()
	r := oscalresolve.Resolver{}
	if _, err := r.Check(context.Background()); err != nil {
		if os.Getenv("KONSTAPEL_REQUIRE_OSCAL_RESOLVER") != "" {
			t.Fatalf("%s is required (KONSTAPEL_REQUIRE_OSCAL_RESOLVER is set): %v", oscalresolve.ToolName, err)
		}
		t.Skipf("%s is not installed; run the tests in the Devbox environment", oscalresolve.ToolName)
	}
	return r
}

// TestUpdateAccessDenied: a lock operation that a server refuses with HTTP
// 401 or 403 fails with ErrAccessDenied, also through the closure error,
// and writes nothing. Other HTTP errors are not ErrAccessDenied.
func TestUpdateAccessDenied(t *testing.T) {
	r := newRemote(t)
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		r.handle(fmt.Sprintf("/denied-%d.json", code), func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) })
	}
	for _, tc := range []struct {
		path   string
		denied bool
	}{{"/denied-401.json", true}, {"/denied-403.json", true}, {"/missing.json", false}} {
		dir := project(t, map[string]string{"oscal/p.json": profileJSON(importOf(r.url(tc.path)), "")})
		_, err := Update(context.Background(), dir, []string{"oscal/p.json"}, Options{Fetcher: fetcher(r)})
		if err == nil || errors.Is(err, ErrAccessDenied) != tc.denied || (tc.denied && !errors.Is(err, ErrStatus)) {
			t.Errorf("%s: error %v, ErrAccessDenied %t", tc.path, err, errors.Is(err, ErrAccessDenied))
		}
		if _, exists, _ := Read(dir); exists {
			t.Errorf("%s: wrote %s", tc.path, File)
		}
		if _, err := os.Stat(filepath.Join(dir, "oscal", "imports")); !os.IsNotExist(err) {
			t.Errorf("%s: wrote oscal/imports: %v", tc.path, err)
		}
	}
}

// TestURLCredentialsRefused: Konstapel refuses user information in an
// import URL before any request to that URL: in a direct import, in an
// import of a remote document (relative or absolute) and in a redirect
// target. The error wraps ErrURLCredential and ErrInsecure and does not
// show the user information, the query or the fragment. The operation
// writes nothing.
func TestURLCredentialsRefused(t *testing.T) {
	r := newRemote(t)
	host := r.srv.Listener.Addr().String()
	r.set("/c.json", catalogJSON("c-1"))
	// A network-path reference: relative to the scheme of the remote
	// profile, with user information.
	r.set("/relative/p.json", profileJSON(importOf("//user-secret:pass-secret@"+host+"/c.json"), ""))
	r.set("/absolute/p.json", profileJSON(importOf("https://token-secret@"+host+"/c.json"), ""))
	r.handle("/redirect.json", func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, "https://user-secret:pass-secret@"+host+"/c.json?sig=query-secret#frag-secret", http.StatusFound)
	})
	for _, tc := range []struct{ name, href string }{
		{"direct user and password", "https://user-secret:pass-secret@" + host + "/c.json"},
		{"direct user only", "https://token-secret@" + host + "/c.json?sig=query-secret"},
		{"direct http with user information", "http://user-secret:pass-secret@" + host + "/c.json"},
		{"relative import of a remote document", r.url("/relative/p.json")},
		{"absolute import of a remote document", r.url("/absolute/p.json")},
		{"redirect target", r.url("/redirect.json")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(r.hits())
			dir := project(t, map[string]string{"oscal/p.json": profileJSON(importOf(tc.href), "")})
			_, err := Update(context.Background(), dir, []string{"oscal/p.json"}, Options{Fetcher: fetcher(r)})
			if !errors.Is(err, ErrURLCredential) || !errors.Is(err, ErrInsecure) {
				t.Fatalf("error %v is not ErrURLCredential and ErrInsecure", err)
			}
			if strings.Contains(err.Error(), "secret") {
				t.Fatalf("the error shows a part of the URL that can be secret: %v", err)
			}
			for _, h := range r.hits()[before:] {
				if h.path == "/c.json" || h.auth != "" {
					t.Fatalf("request %+v to a URL with user information, or with a credential", h)
				}
			}
			if _, exists, _ := Read(dir); exists {
				t.Fatalf("wrote %s", File)
			}
			if _, err := os.Stat(filepath.Join(dir, "oscal", "imports")); !os.IsNotExist(err) {
				t.Fatalf("wrote oscal/imports: %v", err)
			}
		})
	}
}

// noGeneratedFiles fails when a refused lock operation wrote the lock file
// or a copy, or when a file other than the authored ones shows "secret".
func noGeneratedFiles(t *testing.T, dir string, authored ...string) {
	t.Helper()
	if _, exists, _ := Read(dir); exists {
		t.Fatalf("wrote %s", File)
	}
	if _, err := os.Stat(filepath.Join(dir, "oscal", "imports")); !os.IsNotExist(err) {
		t.Fatalf("wrote oscal/imports: %v", err)
	}
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if slices.Contains(authored, filepath.ToSlash(rel)) {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if strings.Contains(string(raw), "secret") {
			t.Errorf("%s shows a query: %s", rel, raw)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestURLQueriesRefused: Konstapel refuses a query in an import URL, also
// an empty query, before any request to that URL: in a direct import, in
// an import of a remote document (relative or absolute) and in a redirect
// target (absolute or relative). It does not remove the query and fetch
// the URL without it. The error wraps ErrURLQuery and ErrInsecure and does
// not show the query. The operation writes nothing. A lock file with a
// query, from an earlier build, stops the operations without a request,
// and the operations do not change it.
func TestURLQueriesRefused(t *testing.T) {
	r := newRemote(t)
	host := r.srv.Listener.Addr().String()
	r.set("/c.json", catalogJSON("c-1"))
	r.set("/relative/c.json", catalogJSON("c-2"))
	r.set("/relative/p.json", profileJSON(importOf("c.json?sig=query-secret"), ""))
	r.set("/relative-empty/p.json", profileJSON(importOf("../c.json?"), ""))
	r.set("/root-relative/p.json", profileJSON(importOf("/c.json?token=query-secret"), ""))
	r.set("/absolute/p.json", profileJSON(importOf("https://"+host+"/c.json?token=query-secret"), ""))
	r.handle("/redirect.json", func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, "https://"+host+"/c.json?sig=query-secret", http.StatusFound)
	})
	r.handle("/redirect-relative.json", func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, "/c.json?sig=query-secret", http.StatusMovedPermanently)
	})
	r.handle("/redirect-empty.json", func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Location", "/c.json?")
		w.WriteHeader(http.StatusFound)
	})
	for _, tc := range []struct{ name, href string }{
		{"direct", r.url("/c.json?sig=query-secret")},
		{"direct with a fragment", r.url("/c.json?sig=query-secret#frag-secret")},
		{"direct empty query", r.url("/c.json?")},
		{"direct query without a value", r.url("/c.json?query-secret")},
		{"relative import of a remote document", r.url("/relative/p.json")},
		{"relative import with an empty query", r.url("/relative-empty/p.json")},
		{"root-relative import of a remote document", r.url("/root-relative/p.json")},
		{"absolute import of a remote document", r.url("/absolute/p.json")},
		{"redirect target", r.url("/redirect.json")},
		{"relative redirect target", r.url("/redirect-relative.json")},
		{"redirect target with an empty query", r.url("/redirect-empty.json")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(r.hits())
			dir := project(t, map[string]string{"oscal/p.json": profileJSON(importOf(tc.href), "")})
			_, err := Update(context.Background(), dir, []string{"oscal/p.json"}, Options{Fetcher: fetcher(r)})
			if !errors.Is(err, ErrURLQuery) || !errors.Is(err, ErrInsecure) {
				t.Fatalf("error %v is not ErrURLQuery and ErrInsecure", err)
			}
			if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "?") {
				t.Fatalf("the error shows the query: %v", err)
			}
			for _, h := range r.hits()[before:] {
				if h.query != "" || strings.HasSuffix(h.path, "c.json") || h.auth != "" {
					t.Fatalf("request %+v to a URL with a query or without its query", h)
				}
			}
			noGeneratedFiles(t, dir, "oscal/p.json")
		})
	}

	// A lock file with a query, for example from an earlier build. Read,
	// Verify and Update refuse it, send no request and change no file.
	queryURL := r.url("/c.json?token=query-secret")
	u, err := url.Parse(queryURL)
	if err != nil {
		t.Fatal(err)
	}
	copyPath := LocalPath(u)
	body := catalogJSON("c-1")
	lock := `{"format":"` + bundle.LockFormatV1 + `","imports":[{"url":"` + queryURL + `","path":"` + copyPath +
		`","model":"catalog","size":` + fmt.Sprint(len(body)) + `,"sha256":"` + digest([]byte(body)) + `"}]}`
	files := map[string]string{"oscal/p.json": profileJSON(importOf(queryURL), ""), File: lock, copyPath: body}
	dir := project(t, files)
	before := len(r.hits())
	_, _, err = Read(dir)
	checkQueryErr := func(op string, err error) {
		t.Helper()
		if !errors.Is(err, ErrURLQuery) {
			t.Errorf("%s: %v is not ErrURLQuery", op, err)
		} else if strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: the error shows the query: %v", op, err)
		}
	}
	checkQueryErr("read", err)
	_, _, err = Verify(dir, []string{"oscal/p.json"})
	checkQueryErr("verify", err)
	for _, refresh := range []bool{false, true} {
		_, err = Update(context.Background(), dir, []string{"oscal/p.json"}, Options{Fetcher: fetcher(r), Refresh: refresh})
		checkQueryErr(fmt.Sprintf("update (refresh %t)", refresh), err)
	}
	if n := len(r.hits()) - before; n != 0 {
		t.Errorf("%d requests for a lock with a query", n)
	}
	for p, want := range files {
		if got := readFile(t, dir, p); got != want {
			t.Errorf("a refused operation changed %s", p)
		}
	}
	// An encoder never writes a query.
	l := &Lock{Format: bundle.LockFormatV1, Imports: []Import{{URL: queryURL, Path: copyPath, Model: "catalog", Size: int64(len(body)), SHA256: digest([]byte(body))}}}
	if raw, err := l.Encode(); !errors.Is(err, ErrURLQuery) || raw != nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("encode: %q, %v", raw, err)
	}
}

// TestErrorsRedactURLs: an error of a fetch shows the scheme, the host and
// the path of the URL, not its query or fragment. A URL with a query is
// refused before a request (TestURLQueriesRefused), so the query part of
// the check uses refused URLs.
func TestErrorsRedactURLs(t *testing.T) {
	r := newRemote(t)
	r.handle("/denied.json", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
	r.handle("/loop.json", func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, "/loop.json", http.StatusFound)
	})
	r.handle("/query-loop.json", func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, "/query-loop.json?sig=query-secret", http.StatusFound)
	})
	for _, tc := range []struct{ path, query, want string }{
		{"/denied.json", "", "HTTP 403"},
		{"/missing.json", "", "HTTP 404"},
		{"/loop.json", "", "redirects"},
		{"/query-loop.json", "", "redirects to"},
		{"/denied.json", "?sig=query-secret", "contains a query"},
		{"/missing.json", "?sig=query-secret", "contains a query"},
	} {
		ref := r.url(tc.path) + tc.query
		_, err := fetcher(r).Fetch(context.Background(), ref)
		wantErr(t, err, tc.want)
		wantErr(t, err, r.url(tc.path))
		if strings.Contains(err.Error(), "secret") {
			t.Fatalf("fetch: the error shows the query: %v", err)
		}
		dir := project(t, map[string]string{"oscal/p.json": profileJSON(importOf(ref), "")})
		_, err = Update(context.Background(), dir, []string{"oscal/p.json"}, Options{Fetcher: fetcher(r)})
		wantErr(t, err, tc.want)
		if strings.Contains(err.Error(), "secret") {
			t.Fatalf("update: the error shows the query: %v", err)
		}
	}
}

// TestLocalImportRoute: the route for a document from an authenticated
// source. The author puts the downloaded file in oscal/ and imports it
// with a relative path. Its relative imports resolve locally, its https
// imports are locked, and the closure records the SHA-256 of each
// document. The operation sends no request for the local files.
func TestLocalImportRoute(t *testing.T) {
	r := newRemote(t)
	r.set("/public.json", catalogJSON("pub-1"))
	dir := project(t, map[string]string{
		"oscal/p.json":                  profileJSON(importOf("downloaded/profile.json"), ""),
		"oscal/downloaded/profile.json": profileJSON(`[{"href":"catalog.json","include-all":{}},{"href":"`+r.url("/public.json")+`","include-all":{}}]`, ""),
		"oscal/downloaded/catalog.json": catalogJSON("priv-1"),
	})
	rep, err := Update(context.Background(), dir, []string{"oscal/p.json"}, Options{Fetcher: fetcher(r)})
	if err != nil {
		t.Fatal(err)
	}
	if got := actions(rep); len(got) != 1 || got[r.url("/public.json")] != Added {
		t.Fatalf("report %+v", rep)
	}
	if got := r.paths(); !slices.Equal(got, []string{"/public.json"}) {
		t.Fatalf("requests %q", got)
	}
	_, closures, err := Verify(dir, []string{"oscal/p.json"})
	if err != nil {
		t.Fatal(err)
	}
	digests := map[string]string{}
	for _, d := range closures[0].Documents {
		digests[d.Path] = d.SHA256
	}
	for _, p := range []string{"oscal/downloaded/profile.json", "oscal/downloaded/catalog.json", mustLocal(t, r.url("/public.json"))} {
		if len(digests[p]) != 64 {
			t.Errorf("the closure has no SHA-256 for %s: %v", p, digests)
		}
	}
}
