package publish

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/registry"
)

// Tests of Push (konstapel bundle push, enable-independent-bundle-authoring
// task 5.3) against the in-process fault registry. The archive is a frozen
// test bundle; Push needs only its manifest and layer bytes. The format v2
// layouts of konstapel bundle build are pushed end to end in
// internal/authorcmd.

func builtArchive(t *testing.T, revision string) *bundle.Archive {
	t.Helper()
	f := frozenAt(t, revision, testTime)
	return &bundle.Archive{Descriptor: f.Descriptor, Manifest: f.Manifest, ManifestDigest: f.ManifestDigest, Layer: f.Layer, LayerDigest: f.LayerDigest}
}

func pushTarget(t *testing.T, f *faultRegistry, cred registry.Credential) PushTarget {
	t.Helper()
	c, err := registry.NewClient(registry.Options{
		TestOnlyPlainHTTP: true, Limits: registry.Limits{RequestTimeout: 2 * time.Second},
		Credentials: HostCredential(f.host(), cred),
	})
	if err != nil {
		t.Fatal(err)
	}
	return PushTarget{Repository: f.repo(), Client: c, Delay: time.Millisecond}
}

func (f *faultRegistry) cred() registry.Credential {
	return registry.Credential{Username: f.user, Password: f.pass}
}

func pushStates(res *PushResult) map[string]string {
	out := map[string]string{}
	for _, a := range res.Actions {
		out[a.Piece] = a.State
	}
	return out
}

// checkOnlySubjectWrites: every write is a blob upload, the manifest by
// digest or the version tag. Push writes no record, signature, attestation
// or other referrer, and it writes no referrers tag schema index.
func checkOnlySubjectWrites(t *testing.T, f *faultRegistry, a *bundle.Archive, from int) {
	t.Helper()
	prefix := "/v2/" + testRepoPath + "/"
	for _, r := range f.writes(from) {
		switch {
		case r.Method == http.MethodPost && r.Path == prefix+"blobs/uploads/":
		case r.Method == http.MethodPut && strings.HasPrefix(r.Path, prefix+"blobs/uploads/"):
		case r.Method == http.MethodPut && (r.Path == prefix+"manifests/"+a.ManifestDigest || r.Path == prefix+"manifests/"+a.Descriptor.Version):
		default:
			t.Errorf("push wrote %s", r)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for d, m := range f.manifests {
		if d != a.ManifestDigest {
			t.Errorf("the registry holds another manifest %s: %s", d, m.body)
		}
	}
	for tag := range f.tags {
		if tag != a.Descriptor.Version {
			t.Errorf("the registry holds another tag %s", tag)
		}
	}
}

// A first push writes config, layer, manifest by digest and the version tag
// last, reads the subject back and returns the exact manifest digest.
func TestPushCreatesTagLastAndReadsBack(t *testing.T) {
	forBothListings(t, func(t *testing.T, tagSchema bool) {
		f := newFaultRegistry(t, tagSchema)
		a := builtArchive(t, revA)
		res, err := Push(context.Background(), a, pushTarget(t, f, f.cred()))
		if err != nil {
			t.Fatal(err)
		}
		if res.Outcome != Created || !res.ReadBack || res.Attempts != 1 || res.Tag != "0.1.0" || res.Repository != f.repo() {
			t.Fatalf("result %+v", res)
		}
		if res.Digest != a.ManifestDigest || res.Digest != digestOf(a.Manifest) || f.tag("0.1.0") != res.Digest || string(f.manifest(res.Digest)) != string(a.Manifest) {
			t.Fatalf("digest %s, built %s, tag %s", res.Digest, a.ManifestDigest, f.tag("0.1.0"))
		}
		var pieces []string
		for _, x := range res.Actions {
			pieces = append(pieces, x.Piece+"="+x.State)
		}
		if got := strings.Join(pieces, " "); got != "config=pushed layer=pushed manifest=pushed tag=pushed" {
			t.Fatalf("actions %s", got)
		}
		// The tag is the last write.
		w := f.writes(0)
		if last := w[len(w)-1]; !strings.HasSuffix(last.Path, "/manifests/0.1.0") {
			t.Fatalf("last write %s", last)
		}
		checkOnlySubjectWrites(t, f, a, 0)
	})
}

// A repeated push of the same bytes writes nothing; a push after a partial
// earlier push writes only the missing pieces.
func TestPushIsIdempotent(t *testing.T) {
	a := builtArchive(t, revA)
	t.Run("complete", func(t *testing.T) {
		f := newFaultRegistry(t, false)
		tgt := pushTarget(t, f, f.cred())
		if _, err := Push(context.Background(), a, tgt); err != nil {
			t.Fatal(err)
		}
		before, from := f.snapshot(), len(f.log())
		res, err := Push(context.Background(), a, tgt)
		if err != nil {
			t.Fatal(err)
		}
		if res.Outcome != AlreadyPublished || res.Digest != a.ManifestDigest || !res.ReadBack {
			t.Fatalf("result %+v", res)
		}
		if w := f.writes(from); len(w) != 0 || f.snapshot() != before {
			t.Fatalf("an identical push wrote %v", w)
		}
	})
	t.Run("no tag yet", func(t *testing.T) {
		f := newFaultRegistry(t, false)
		f.seedBlob([]byte("{}"))
		f.seedBlob(a.Layer)
		f.seedManifest(a.Manifest, "")
		res, err := Push(context.Background(), a, pushTarget(t, f, f.cred()))
		if err != nil {
			t.Fatal(err)
		}
		if s := pushStates(res); res.Outcome != Created || s["config"] != StateExisting || s["layer"] != StateExisting || s["manifest"] != StateExisting || s["tag"] != StatePushed {
			t.Fatalf("result %+v", res)
		}
	})
	t.Run("tag without layer", func(t *testing.T) {
		f := newFaultRegistry(t, false)
		f.seedBlob([]byte("{}"))
		f.seedManifest(a.Manifest, "0.1.0")
		res, err := Push(context.Background(), a, pushTarget(t, f, f.cred()))
		if err != nil {
			t.Fatal(err)
		}
		if s := pushStates(res); res.Outcome != Completed || s["layer"] != StatePushed || s["tag"] != StateExisting || !res.ReadBack {
			t.Fatalf("result %+v", res)
		}
		checkOnlySubjectWrites(t, f, a, 0)
	})
}

// A version tag that names other bytes is refused before any write; the
// existing version is never replaced.
func TestPushConflictingVersionIsRefused(t *testing.T) {
	forBothListings(t, func(t *testing.T, tagSchema bool) {
		f := newFaultRegistry(t, tagSchema)
		first := builtArchive(t, revA)
		if _, err := Push(context.Background(), first, pushTarget(t, f, f.cred())); err != nil {
			t.Fatal(err)
		}
		before, from := f.snapshot(), len(f.log())
		other := builtArchive(t, revB)
		res, err := Push(context.Background(), other, pushTarget(t, f, f.cred()))
		if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), first.ManifestDigest) || !strings.Contains(err.Error(), other.ManifestDigest) {
			t.Fatalf("got %v", err)
		}
		if res.Attempts != 1 || len(res.Actions) != 0 {
			t.Fatalf("a conflict was retried or wrote: %+v", res)
		}
		if w := f.writes(from); len(w) != 0 || f.snapshot() != before || f.tag("0.1.0") != first.ManifestDigest {
			t.Fatalf("a refused push wrote %v", w)
		}
	})
}

// A tag created by another client between the first check and the tag push
// is never pushed over; a tag moved after the push is reported.
func TestPushConcurrentTag(t *testing.T) {
	a, other := builtArchive(t, revA), builtArchive(t, revB)
	t.Run("created before the tag push", func(t *testing.T) {
		f := newFaultRegistry(t, false)
		otherDigest := f.seedManifest(other.Manifest, "")
		var mu sync.Mutex
		gets := 0
		f.setHook(func(w http.ResponseWriter, r *http.Request, _ int) bool {
			if isTagGet(r, "0.1.0") {
				mu.Lock()
				gets++
				if gets == 2 {
					f.setTag("0.1.0", otherDigest)
				}
				mu.Unlock()
			}
			return false
		})
		_, err := Push(context.Background(), a, pushTarget(t, f, f.cred()))
		if !errors.Is(err, ErrConflict) {
			t.Fatalf("got %v", err)
		}
		for _, r := range f.log() {
			if isTagPutReq(r) {
				t.Fatal("the tag was pushed over a concurrently created tag")
			}
		}
		if f.tag("0.1.0") != otherDigest {
			t.Fatal("the other tag was changed")
		}
	})
	t.Run("moved after the tag push", func(t *testing.T) {
		f := newFaultRegistry(t, false)
		otherDigest := f.seedManifest(other.Manifest, "")
		pushed := false
		f.setHook(func(w http.ResponseWriter, r *http.Request, _ int) bool {
			if isTagGet(r, "0.1.0") && pushed {
				f.setTag("0.1.0", otherDigest)
			}
			if isTagPut(r, "0.1.0") {
				pushed = true
			}
			return false
		})
		res, err := Push(context.Background(), a, pushTarget(t, f, f.cred()))
		if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "concurrently") || res.Attempts != 1 {
			t.Fatalf("got %v %+v", err, res)
		}
	})
}

// Temporary failures are retried a bounded number of times; the retry
// writes only what is missing. Refusals and mismatches are not retried.
func TestPushRetries(t *testing.T) {
	a := builtArchive(t, revA)
	failLayerPuts := func(f *faultRegistry, n int) *int {
		count := 0
		var mu sync.Mutex
		f.setHook(func(w http.ResponseWriter, r *http.Request, _ int) bool {
			if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/blobs/uploads/") && r.URL.Query().Get("digest") == a.LayerDigest {
				mu.Lock()
				defer mu.Unlock()
				if count < n {
					count++
					writeErr(w, http.StatusServiceUnavailable, "UNAVAILABLE", "try later")
					return true
				}
			}
			return false
		})
		return &count
	}
	t.Run("temporary failure", func(t *testing.T) {
		f := newFaultRegistry(t, false)
		failLayerPuts(f, 1)
		res, err := Push(context.Background(), a, pushTarget(t, f, f.cred()))
		if err != nil {
			t.Fatal(err)
		}
		if res.Attempts != 2 || res.Outcome != Created || res.Digest != a.ManifestDigest || f.tag("0.1.0") != a.ManifestDigest {
			t.Fatalf("result %+v", res)
		}
		// The second attempt found the config blob of the first.
		var config []string
		for _, x := range res.Actions {
			if x.Piece == "config" {
				config = append(config, x.State)
			}
		}
		if strings.Join(config, ",") != "pushed,existing" {
			t.Fatalf("config actions %v", config)
		}
	})
	t.Run("bounded", func(t *testing.T) {
		f := newFaultRegistry(t, false)
		count := failLayerPuts(f, 100)
		tgt := pushTarget(t, f, f.cred())
		tgt.Attempts = 3
		res, err := Push(context.Background(), a, tgt)
		if !errors.Is(err, ErrIncompleteRemote) || !errors.Is(err, registry.ErrUnavailable) || res.Attempts != 3 || *count != 3 {
			t.Fatalf("got %v %+v count %d", err, res, *count)
		}
		if f.tag("0.1.0") != "" {
			t.Fatal("a tag names an incomplete subject")
		}
	})
	t.Run("not visible yet", func(t *testing.T) {
		f := newFaultRegistry(t, false)
		hidden := 0
		f.setHook(func(w http.ResponseWriter, r *http.Request, _ int) bool {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/manifests/"+a.ManifestDigest) && f.tag("0.1.0") != "" && hidden == 0 {
				hidden++
				writeErr(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "not yet")
				return true
			}
			return false
		})
		res, err := Push(context.Background(), a, pushTarget(t, f, f.cred()))
		if err != nil || res.Attempts != 2 || !res.ReadBack || res.Outcome != Created {
			t.Fatalf("got %v %+v", err, res)
		}
		puts := 0
		for _, r := range f.log() {
			if isTagPutReq(r) {
				puts++
			}
		}
		if puts != 1 {
			t.Fatalf("%d tag pushes", puts)
		}
	})
	t.Run("refused credential", func(t *testing.T) {
		f := newFaultRegistry(t, false)
		res, err := Push(context.Background(), a, pushTarget(t, f, registry.Credential{Username: f.user, Password: "wrong-password"}))
		if !errors.Is(err, registry.ErrUnauthorized) || res.Attempts != 1 {
			t.Fatalf("got %v %+v", err, res)
		}
	})
	t.Run("read-back mismatch", func(t *testing.T) {
		f := newFaultRegistry(t, false)
		f.setHook(func(w http.ResponseWriter, r *http.Request, _ int) bool {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/blobs/"+a.LayerDigest) {
				bad := append([]byte(nil), a.Layer...)
				bad[len(bad)-1] ^= 1
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Write(bad)
				return true
			}
			return false
		})
		res, err := Push(context.Background(), a, pushTarget(t, f, f.cred()))
		if !errors.Is(err, ErrReadBack) || res.Attempts != 1 || res.ReadBack {
			t.Fatalf("got %v %+v", err, res)
		}
	})
}

// Push never writes anonymously, never shows a credential that a registry
// echoes, and refuses bytes that do not match their digests before any
// request.
func TestPushCredentialsAndInputs(t *testing.T) {
	a := builtArchive(t, revA)
	t.Run("no credential", func(t *testing.T) {
		f := newFaultRegistry(t, false)
		res, err := Push(context.Background(), a, pushTarget(t, f, registry.Credential{}))
		if !errors.Is(err, registry.ErrCredentials) || len(f.log()) != 0 || res.Attempts != 1 {
			t.Fatalf("got %v, requests %v", err, f.log())
		}
		c, _ := registry.NewClient(registry.Options{TestOnlyPlainHTTP: true})
		if _, err := Push(context.Background(), a, PushTarget{Repository: f.repo(), Client: c}); !errors.Is(err, registry.ErrCredentials) || len(f.log()) != 0 {
			t.Fatalf("no provider: got %v", err)
		}
	})
	t.Run("echoed credential", func(t *testing.T) {
		f := newFaultRegistry(t, false)
		f.setHook(func(w http.ResponseWriter, r *http.Request, _ int) bool {
			if r.Method == http.MethodPut {
				writeErr(w, http.StatusForbidden, "DENIED", "denied for "+r.Header.Get("Authorization")+" password "+f.pass)
				return true
			}
			return false
		})
		_, err := Push(context.Background(), a, pushTarget(t, f, f.cred()))
		if !errors.Is(err, registry.ErrUnauthorized) {
			t.Fatalf("got %v", err)
		}
		basic := base64.StdEncoding.EncodeToString([]byte(f.user + ":" + f.pass))
		if msg := err.Error(); strings.Contains(msg, f.pass) || strings.Contains(msg, basic) || !strings.Contains(msg, "[REDACTED]") {
			t.Fatalf("the error shows the credential: %v", err)
		}
	})
	t.Run("tampered bytes", func(t *testing.T) {
		f := newFaultRegistry(t, false)
		for name, mut := range map[string]func(b *bundle.Archive){
			"layer":           func(b *bundle.Archive) { b.Layer = append(append([]byte(nil), b.Layer...), 0) },
			"manifest digest": func(b *bundle.Archive) { b.ManifestDigest = "sha256:" + strings.Repeat("0", 64) },
			"version":         func(b *bundle.Archive) { d := *b.Descriptor; d.Version = "bad/tag"; b.Descriptor = &d },
		} {
			b := *a
			mut(&b)
			if _, err := Push(context.Background(), &b, pushTarget(t, f, f.cred())); !errors.Is(err, ErrFrozenInputs) {
				t.Errorf("%s: got %v", name, err)
			}
		}
		if len(f.log()) != 0 {
			t.Fatalf("requests %v", f.log())
		}
	})
}
