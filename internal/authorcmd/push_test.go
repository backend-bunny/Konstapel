package authorcmd

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	ggcr "github.com/google/go-containerregistry/pkg/registry"

	"github.com/backend-bunny/Konstapel/internal/bundle/fixtures"
	"github.com/backend-bunny/Konstapel/internal/bundle/oscalresolve"
	"github.com/backend-bunny/Konstapel/internal/bundle/projectbuild"
)

func TestPushUsage(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir("empty", 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args     []string
		code     int
		out, err string
	}{
		{[]string{"-h"}, 0, "push      push a built bundle to a registry (no signature)", ""},
		{[]string{"push", "-h"}, 0, "Usage: konstapel bundle push --repository HOST/PATH LAYOUT", ""},
		{[]string{"push", "--repository", "registry.example.com/acme/labels"}, 1, "", "name exactly one OCI image layout directory"},
		{[]string{"push", "--repository", "registry.example.com/acme/labels", "a", "b"}, 1, "", "name exactly one OCI image layout directory"},
		{[]string{"push", "empty"}, 1, "", "--repository is required"},
		{[]string{"push", "--bogus"}, 1, "", "flag provided but not defined: -bogus"},
		{[]string{"push", "--repository", "registry.example.com/acme/labels", "empty"}, 1, "", "Nothing was pushed."},
		{[]string{"push", "--repository", "registry.example.com/acme/labels", "absent"}, 1, "", "does not verify"},
	} {
		code, out, errOut := run(tc.args...)
		if code != tc.code || !strings.Contains(out, tc.out) || !strings.Contains(errOut, tc.err) || (tc.out == "" && out != "") {
			t.Errorf("%q: exit %d stdout %q stderr %q", tc.args, code, out, errOut)
		}
	}
}

// buildLayout runs the authoring workflow in an empty directory outside
// the Konstapel repository (init, mapping, LICENSE, test, commit, build)
// and returns the built OCI image layout. It skips without the pinned
// tools, as TestBuild does.
func buildLayout(t *testing.T) string {
	t.Helper()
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
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	for k, v := range map[string]string{"GIT_AUTHOR_NAME": "A", "GIT_AUTHOR_EMAIL": "a@example.com", "GIT_COMMITTER_NAME": "C", "GIT_COMMITTER_EMAIL": "c@example.com",
		"GIT_AUTHOR_DATE": "2026-01-02T03:04:05Z", "GIT_COMMITTER_DATE": "2026-01-02T03:04:05Z"} {
		t.Setenv(k, v)
	}
	work := t.TempDir()
	t.Chdir(work)
	if code, _, errOut := run("init", "--repository", repo, "acme"); code != 0 {
		t.Fatal(errOut)
	}
	resolveMapping(t, "acme")
	if err := os.WriteFile(filepath.Join("acme", "LICENSE"), []byte("Example license\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := run("test", "acme"); code != 0 {
		t.Fatal(errOut)
	}
	for _, args := range [][]string{{"init", "-q", "--object-format=sha1", "."}, {"add", "-A"}, {"commit", "-q", "-m", "acme"}} {
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	out := filepath.Join(work, "layout")
	if code, _, errOut := run("build", "--out", out, "acme"); code != 0 {
		t.Fatal(errOut)
	}
	return out
}

// testRegistry is a disposable in-process OCI registry over TLS
// (go-containerregistry's registry). Writes need Basic credentials; reads
// are anonymous. It records every request and whether it carried
// credentials.
type testRegistry struct {
	srv        *httptest.Server
	user, pass string
	mu         sync.Mutex
	requests   []string
}

func newTestRegistry(t *testing.T) *testRegistry {
	t.Helper()
	r := &testRegistry{user: "pusher", pass: "push-" + strings.Repeat("s3cr3t", 4)}
	inner := ggcr.New(ggcr.Logger(log.New(io.Discard, "", 0)))
	r.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.requests = append(r.requests, req.Method+" "+req.URL.Path)
		r.mu.Unlock()
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			if u, p, ok := req.BasicAuth(); !ok || u != r.user || p != r.pass {
				w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				// A hostile registry echoes the credential it received.
				io.WriteString(w, `{"errors":[{"code":"UNAUTHORIZED","message":"refused `+req.Header.Get("Authorization")+`"}]}`)
				return
			}
		}
		inner.ServeHTTP(w, req)
	}))
	t.Cleanup(r.srv.Close)
	old := pushTransport
	pushTransport = r.srv.Client().Transport
	oldDelay := pushDelay
	pushDelay = time.Millisecond
	t.Cleanup(func() { pushTransport, pushDelay = old, oldDelay })
	return r
}

func (r *testRegistry) host() string { return strings.TrimPrefix(r.srv.URL, "https://") }

func (r *testRegistry) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.requests)
}

// get reads a registry path anonymously, independent of the code under test.
func (r *testRegistry) get(t *testing.T, path string, accept string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, r.srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := r.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (r *testRegistry) put(t *testing.T, path, contentType string, body []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, r.srv.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	req.SetBasicAuth(r.user, r.pass)
	resp, err := r.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.Fatalf("PUT %s: %s", path, resp.Status)
	}
}

func treeDigest(t *testing.T, dir string) string {
	t.Helper()
	h := sha256.New()
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		io.WriteString(h, p+"\x00"+info.Mode().String()+"\x00")
		if d.Type().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			h.Write(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

const manifestType = "application/vnd.oci.image.manifest.v1+json"

// TestPush pushes a built layout to a disposable registry and reads it back
// independently: the exact digest, the tag, the unchanged layout, no
// signature or other referrer, an idempotent second push, a refused
// conflicting version, a refused credential, a missing credential, a
// tampered layout, no Kubernetes request and no credential in the output.
func TestPush(t *testing.T) {
	layout := buildLayout(t)
	v, err := projectbuild.Verify(layout)
	if err != nil {
		t.Fatal(err)
	}
	reg := newTestRegistry(t)
	repository := reg.host() + "/acme/labels"

	// A Kubernetes API server that must receive nothing.
	var kubeRequests sync.Map
	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kubeRequests.Store(r.Method+" "+r.URL.Path, true)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer kube.Close()
	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(kubeconfig, []byte("apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster:\n    server: "+kube.URL+
		"\n    insecure-skip-tls-verify: true\ncontexts:\n- name: c\n  context:\n    cluster: c\n    user: u\ncurrent-context: c\nusers:\n- name: u\n  user:\n    token: kube-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", kubeconfig)
	before := treeDigest(t, layout)
	push := func(repo, dir string) (int, string, string) {
		t.Setenv("BUNDLE_REGISTRY_USERNAME", reg.user)
		t.Setenv("BUNDLE_REGISTRY_PASSWORD", reg.pass)
		code, out, errOut := run("push", "--repository", repo, dir)
		if strings.Contains(out+errOut, reg.pass) {
			t.Errorf("the output shows the credential: %q %q", out, errOut)
		}
		// The command reads the credential only after the layout verified.
		if !strings.Contains(errOut, "does not verify") && (os.Getenv("BUNDLE_REGISTRY_PASSWORD") != "" || os.Getenv("BUNDLE_REGISTRY_USERNAME") != "") {
			t.Error("the credential stayed in the environment")
		}
		return code, out, errOut
	}

	t.Run("missing credential", func(t *testing.T) {
		os.Unsetenv("BUNDLE_REGISTRY_USERNAME")
		t.Setenv("BUNDLE_REGISTRY_PASSWORD", reg.pass)
		n := reg.count()
		code, out, errOut := run("push", "--repository", repository, layout)
		if code != 1 || out != "" || !strings.Contains(errOut, "BUNDLE_REGISTRY_USERNAME and BUNDLE_REGISTRY_PASSWORD must be set") ||
			!strings.Contains(errOut, "Nothing was pushed.") || strings.Contains(errOut, reg.pass) || reg.count() != n {
			t.Fatalf("exit %d stdout %q stderr %q requests %d", code, out, errOut, reg.count()-n)
		}
	})

	code, out, errOut := push(repository, layout)
	if code != 0 || errOut != "" {
		t.Fatalf("push: exit %d stdout %q stderr %q", code, out, errOut)
	}
	for _, want := range []string{
		"Pushed bundle acme 0.1.0 to " + repository + ":0.1.0.",
		"Manifest digest: " + v.ManifestDigest + "\n",
		"Reference: " + repository + "@" + v.ManifestDigest + "\n",
		"Read back: the registry returned the same manifest and layer.",
		"The bundle is not signed.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout %q lacks %q", out, want)
		}
	}
	// Independent read back: the tag serves the layout's manifest bytes,
	// whose SHA-256 is the printed digest; the blob is the layout's layer.
	status, body := reg.get(t, "/v2/acme/labels/manifests/0.1.0", manifestType)
	if sum := sha256.Sum256(body); status != http.StatusOK || "sha256:"+hex.EncodeToString(sum[:]) != v.ManifestDigest || !bytes.Equal(body, v.Archive.Manifest) {
		t.Fatalf("tag 0.1.0: %d %s", status, body)
	}
	if status, body := reg.get(t, "/v2/acme/labels/blobs/"+v.Archive.LayerDigest, ""); status != http.StatusOK || !bytes.Equal(body, v.Archive.Layer) {
		t.Fatalf("layer: %d", status)
	}
	// No signature, attestation or other referrer, and no other tag.
	status, body = reg.get(t, "/v2/acme/labels/tags/list", "")
	var tags struct {
		Tags []string `json:"tags"`
	}
	if err := json.Unmarshal(body, &tags); status != http.StatusOK || err != nil || len(tags.Tags) != 1 || tags.Tags[0] != "0.1.0" {
		t.Fatalf("tags: %d %s", status, body)
	}
	if status, body := reg.get(t, "/v2/acme/labels/referrers/"+v.ManifestDigest, ""); status == http.StatusOK {
		var idx struct {
			Manifests []json.RawMessage `json:"manifests"`
		}
		if err := json.Unmarshal(body, &idx); err != nil || len(idx.Manifests) != 0 {
			t.Fatalf("referrers: %s", body)
		}
	}
	if treeDigest(t, layout) != before {
		t.Fatal("the push changed the layout")
	}

	t.Run("again", func(t *testing.T) {
		code, out, errOut := push(repository, layout)
		if code != 0 || errOut != "" || !strings.Contains(out, "Bundle acme 0.1.0 was already pushed to "+repository+":0.1.0. Nothing was written.") ||
			!strings.Contains(out, "Manifest digest: "+v.ManifestDigest) {
			t.Fatalf("exit %d stdout %q stderr %q", code, out, errOut)
		}
	})

	t.Run("conflicting version", func(t *testing.T) {
		// Another client tagged other bytes as 0.1.0 in another repository.
		other := []byte(`{"schemaVersion":2,"mediaType":"` + manifestType + `","config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","size":2},"layers":[]}`)
		reg.put(t, "/v2/acme/other/manifests/0.1.0", manifestType, other)
		sum := sha256.Sum256(other)
		otherDigest := "sha256:" + hex.EncodeToString(sum[:])
		code, out, errOut := push(reg.host()+"/acme/other", layout)
		if code != 1 || out != "" || !strings.Contains(errOut, "a pushed version is never replaced") || !strings.Contains(errOut, otherDigest) ||
			!strings.Contains(errOut, "The existing version was not changed. Build the change as a new version.") {
			t.Fatalf("exit %d stdout %q stderr %q", code, out, errOut)
		}
		if _, body := reg.get(t, "/v2/acme/other/manifests/0.1.0", manifestType); !bytes.Equal(body, other) {
			t.Fatalf("the existing version changed: %s", body)
		}
	})

	t.Run("refused credential", func(t *testing.T) {
		t.Setenv("BUNDLE_REGISTRY_USERNAME", reg.user)
		t.Setenv("BUNDLE_REGISTRY_PASSWORD", "wrong-"+reg.pass)
		code, out, errOut := run("push", "--repository", reg.host()+"/acme/denied", layout)
		basic := base64.StdEncoding.EncodeToString([]byte(reg.user + ":wrong-" + reg.pass))
		if code != 1 || out != "" || !strings.Contains(errOut, "registry denied access") || strings.Contains(errOut, "wrong-"+reg.pass) || strings.Contains(errOut, basic) ||
			!strings.Contains(errOut, "after 1 attempt(s)") {
			t.Fatalf("exit %d stdout %q stderr %q", code, out, errOut)
		}
	})

	t.Run("tampered layout", func(t *testing.T) {
		bad := filepath.Join(t.TempDir(), "layout")
		if err := os.CopyFS(bad, os.DirFS(layout)); err != nil {
			t.Fatal(err)
		}
		blob := filepath.Join(bad, "blobs", "sha256", strings.TrimPrefix(v.Archive.LayerDigest, "sha256:"))
		raw, err := os.ReadFile(blob)
		if err != nil {
			t.Fatal(err)
		}
		raw[len(raw)/2] ^= 1
		if err := os.WriteFile(blob, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		n := reg.count()
		code, out, errOut := push(reg.host()+"/acme/tampered", bad)
		if code != 1 || out != "" || !strings.Contains(errOut, "does not verify") || !strings.Contains(errOut, "Nothing was pushed.") || reg.count() != n {
			t.Fatalf("exit %d stdout %q stderr %q requests %d", code, out, errOut, reg.count()-n)
		}
	})

	kubeRequests.Range(func(k, _ any) bool {
		t.Errorf("the push sent a Kubernetes request: %v", k)
		return true
	})
}
