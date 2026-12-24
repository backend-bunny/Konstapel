package baselinecheck

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/bundle/internal/verifiedcache"
)

// checkedOrg returns the record of the org baseline of the fixture, its
// resolved catalog and the reader of its sources, with an empty cache of
// verified documents.
func checkedOrg(t *testing.T) (*Record, []byte, ReadFunc, fixture) {
	t.Helper()
	f := newFixture(t)
	verifiedDocuments.Purge()
	t.Cleanup(verifiedDocuments.Purge)
	return f.org.Record, expectedResult(t, "profile-org.json", f.files).Catalog, readMap(f.files), f
}

// Record.Check caches the verification of the resolved catalog and of
// each source document by its bytes, and returns the same index as the
// uncached verification.
func TestRecordCheckCachesDocuments(t *testing.T) {
	r, catalog, read, f := checkedOrg(t)
	want, err := parseCatalog(catalog)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, err := r.Check(catalog, read)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatal("the cached index is not the index of the catalog")
		}
	}
	docs := map[string][]byte{"resolved catalog": catalog}
	for _, s := range r.Sources {
		docs[s.Path] = f.files[s.Path]
	}
	for name, raw := range docs {
		key := verifiedcache.Key{Verifier: documentVerifier, SHA256: digest(raw), Size: int64(len(raw))}
		if !verifiedDocuments.Contains(key) {
			t.Errorf("%s is not cached under its verifier, digest and size", name)
		}
	}
	if verifiedDocuments.Len() != len(docs) {
		t.Fatalf("%d cached documents, want %d", verifiedDocuments.Len(), len(docs))
	}
}

// Changed bytes never get the cached result of the bytes they replace:
// the record check refuses them, the cache refuses them under the old
// digest, and bytes with a consistent forged record are verified as they
// are.
func TestRecordCheckChangedBytes(t *testing.T) {
	r, catalog, read, f := checkedOrg(t)
	if _, err := r.Check(catalog, read); err != nil {
		t.Fatal(err)
	}
	// Same length, one changed byte.
	tampered := bytes.Replace(catalog, []byte("Exceptions are recorded."), []byte("Exceptions are recordeD."), 1)
	if len(tampered) != len(catalog) || bytes.Equal(tampered, catalog) {
		t.Fatal("the fixture changed: no same-length change")
	}
	if _, err := r.Check(tampered, read); err == nil || !strings.Contains(err.Error(), "is not the catalog of its resolution record") {
		t.Fatalf("tampered catalog: %v", err)
	}
	if _, err := verifiedCatalog(tampered, r.Catalog.SHA256); !errors.Is(err, verifiedcache.ErrDigestMismatch) {
		t.Fatalf("tampered catalog under the cached digest: %v", err)
	}
	changed := map[string][]byte{}
	for k, v := range f.files {
		changed[k] = v
	}
	p := "oscal/catalog-b.json"
	changed[p] = bytes.Clone(changed[p])
	changed[p][len(changed[p])-1] = ' ' // same length
	if _, err := r.Check(catalog, readMap(changed)); err == nil || !strings.Contains(err.Error(), "source oscal/catalog-b.json") {
		t.Fatalf("changed source: %v", err)
	}
	// A consistent forgery of the record: the new bytes are indexed, not
	// served from the cache of the old ones.
	moved := bytes.Replace(catalog, []byte(`"href": "oscal/profile-org.json"`), []byte(`"href": "oscal/profile-flat.json"`), 1)
	forged := *r
	forged.Catalog.SHA256, forged.Catalog.Size = digest(moved), int64(len(moved))
	if _, err := forged.Check(moved, read); err == nil || !strings.Contains(err.Error(), `names source profile "oscal/profile-flat.json"`) {
		t.Fatalf("other source profile: %v", err)
	}
}

// A caller cannot change a cached index through the index it receives.
func TestRecordCheckIndexIsACopy(t *testing.T) {
	r, catalog, read, _ := checkedOrg(t)
	want, err := parseCatalog(catalog)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Check(catalog, read)
	if err != nil {
		t.Fatal(err)
	}
	got.uuid = "changed"
	got.order[0] = "changed"
	for id, s := range got.statements {
		clear(s)
		delete(got.statements, id)
	}
	got.links[0]["href"] = "oscal/changed.json"
	got.links = nil
	again, err := r.Check(catalog, read)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(again, want) {
		t.Fatal("a change of a returned index changed the cached index")
	}
	if again.sourceProfile() != "oscal/profile-org.json" {
		t.Fatalf("source profile %q", again.sourceProfile())
	}
}

// A document that does not verify is not cached: it is verified, and
// refused, again on the next read.
func TestFailedVerificationIsNotCached(t *testing.T) {
	verifiedDocuments.Purge()
	t.Cleanup(verifiedDocuments.Purge)
	dup := []byte(`{"catalog": {"uuid": "u", "controls": [{"id": "c-1"}, {"id": "c-1"}]}}`)
	for range 2 {
		if _, err := verifiedCatalog(dup, digest(dup)); err == nil || !strings.Contains(err.Error(), `identifier "c-1" appears more than once`) {
			t.Fatalf("got %v", err)
		}
	}
	profile := []byte(`{"profile": {"uuid": "u"}}`)
	if _, err := verifiedCatalog(profile, digest(profile)); err == nil || !strings.Contains(err.Error(), "is a profile, not a catalog") {
		t.Fatalf("profile: %v", err)
	}
	if verifiedDocuments.Contains(verifiedDocuments.KeyOf(dup)) {
		t.Fatal("a failed verification is cached")
	}
}

// The cache of verified documents keeps at most maxVerifiedDocuments
// results and evicts the least recently used first.
func TestVerifiedDocumentsAreBounded(t *testing.T) {
	verifiedDocuments.Purge()
	t.Cleanup(verifiedDocuments.Purge)
	var docs [][]byte
	for i := range maxVerifiedDocuments + 8 {
		raw := fmt.Appendf(nil, `{"catalog": {"uuid": "u-%d", "controls": [{"id": "c-%d"}]}}`, i, i)
		docs = append(docs, raw)
		ix, err := verifiedCatalog(raw, digest(raw))
		if err != nil {
			t.Fatal(err)
		}
		if ix.uuid != fmt.Sprintf("u-%d", i) || !reflect.DeepEqual(ix.order, []string{fmt.Sprintf("c-%d", i)}) {
			t.Fatalf("document %d: index %+v", i, ix)
		}
	}
	if n := verifiedDocuments.Len(); n != maxVerifiedDocuments {
		t.Fatalf("%d cached documents, want the limit %d", n, maxVerifiedDocuments)
	}
	if verifiedDocuments.Contains(verifiedDocuments.KeyOf(docs[0])) || !verifiedDocuments.Contains(verifiedDocuments.KeyOf(docs[len(docs)-1])) {
		t.Fatal("the oldest document is not the one evicted")
	}
}

// Record.Check runs in parallel with misses, hits, purges and changes of
// the returned indexes. Run it with -race.
func TestRecordCheckConcurrent(t *testing.T) {
	r, catalog, read, f := checkedOrg(t)
	want, err := parseCatalog(catalog)
	if err != nil {
		t.Fatal(err)
	}
	flat := f.flat.Record
	flatCatalog := expectedResult(t, "profile-flat.json", f.files).Catalog
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for g := range 16 {
		wg.Go(func() {
			for i := range 20 {
				if g == 0 && i%5 == 0 {
					verifiedDocuments.Purge()
				}
				got, err := r.Check(catalog, read)
				if err != nil {
					errs <- err
					return
				}
				if !reflect.DeepEqual(got, want) {
					errs <- errors.New("a concurrent check returned another index")
					return
				}
				got.order[0] = "changed"
				clear(got.statements)
				if _, err := flat.Check(flatCatalog, read); err != nil {
					errs <- err
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// bundle.ValidateContent (whose entry check caches catalogs) and this
// verifier check the catalog bytes they read, also when the results of
// the inventoried bytes are cached: content changed after its inventory
// is not accepted from a cache.
func TestValidateContentChecksChangedCatalogBytes(t *testing.T) {
	a, err := bundletest.V2(bundletest.V2Options{})
	if err != nil {
		t.Fatal(err)
	}
	d, payload, err := bundle.Unpack(a.Layer)
	if err != nil {
		t.Fatal(err)
	}
	if err := bundle.ValidateContent(d, payload); err != nil {
		t.Fatal(err)
	}
	p := "content/oscal/custom/catalog.json"
	raw := payload[p].Data
	var version string
	for _, o := range d.OSCAL {
		if o.Path == p {
			version = o.Version
		}
	}
	if version == "" || !bytes.Contains(raw, []byte(`"oscal-version": "`+version+`"`)) {
		t.Fatalf("the fixture changed: %s does not state oscal-version %q", p, version)
	}
	payload[p].Data = bytes.Replace(raw, []byte(`"oscal-version": "`+version+`"`), []byte(`"oscal-version": "9.9.9"`), 1)
	if err := bundle.ValidateContent(d, payload); err == nil || !strings.Contains(err.Error(), `document says oscal-version "9.9.9"`) {
		t.Fatalf("changed catalog: %v", err)
	}
	if _, err := Verify(d, payload); err == nil || !strings.Contains(err.Error(), "does not match its resolution record") {
		t.Fatalf("changed catalog, baseline verifier: %v", err)
	}
	payload[p].Data = raw
	if err := bundle.ValidateContent(d, payload); err != nil {
		t.Fatalf("restored catalog: %v", err)
	}
}
