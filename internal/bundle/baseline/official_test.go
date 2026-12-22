package baseline

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle/baselinecheck"
	"github.com/backend-bunny/Konstapel/internal/bundle/oscalresolve"
)

// The named baseline of the official content
// (enable-independent-bundle-authoring task 6.1): the pinned NIST SP
// 800-53 Rev. 5 Moderate profile, resolved with the pinned resolver.
//
// A format v2 official bundle keeps each OSCAL document of the repository
// file content/X at the archive path content/oscal/X, so the closure path
// (below baselinecheck.ClosureRoot) of the vendored NIST documents is
// oscal/upstream/nist/..., and the relative sources of the component
// definitions resolve in the archive as they do in the repository. The
// resolved catalog and the record are checked-in files that the bundle
// definitions include: a bundle build and the controller never run the
// resolver. This test resolves the profile again, over a closure with the
// archive layout, and requires the same bytes; KONSTAPEL_UPDATE_GOLDEN=1
// writes them.
const (
	officialContent  = "../../../content"
	officialBaseline = "nist-800-53-rev5-moderate"
	officialNIST     = "upstream/nist/nist.gov/SP800-53/rev5/json/"
	officialProfile  = "oscal/" + officialNIST + "NIST_SP-800-53_rev5_MODERATE-baseline_profile.json"
	officialCatalog  = "baseline-" + officialBaseline + ".catalog.json"
	officialRecord   = "baseline-" + officialBaseline + ".resolution.json"
)

// officialClosure copies the NIST documents into a new closure root with
// the archive layout (oscal/upstream/nist/...).
func officialClosure(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"NIST_SP-800-53_rev5_MODERATE-baseline_profile.json", "NIST_SP-800-53_rev5_catalog.json"} {
		raw, err := os.ReadFile(filepath.Join(officialContent, filepath.FromSlash(officialNIST), name))
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(dir, "oscal", filepath.FromSlash(officialNIST), name)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestOfficialBaselineIsTheResolverOutput(t *testing.T) {
	resolver := requireResolver(t)
	closure := officialClosure(t)
	res, err := resolver.Resolve(context.Background(), oscalresolve.Request{Root: closure, Profile: officialProfile})
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(closure)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	read := func(p string) ([]byte, error) { return readFile(root, p) }
	record, err := newRecord(officialBaseline, officialProfile, res, nil, read)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := record.Encode()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		path string
		want []byte
	}{{officialCatalog, res.Catalog}, {officialRecord, enc}} {
		file := filepath.Join(officialContent, filepath.FromSlash(f.path))
		if os.Getenv("KONSTAPEL_UPDATE_GOLDEN") == "1" {
			if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, f.want, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("%v; run KONSTAPEL_UPDATE_GOLDEN=1 go test ./internal/bundle/baseline -run TestOfficialBaselineIsTheResolverOutput", err)
		}
		if !bytes.Equal(got, f.want) {
			t.Errorf("content/%s is not the output of the pinned resolver; run KONSTAPEL_UPDATE_GOLDEN=1 go test ./internal/bundle/baseline -run TestOfficialBaselineIsTheResolverOutput", f.path)
		}
	}
	// The checked-in record is what the runtime reader checks without the
	// resolver.
	parsed, err := baselinecheck.ParseRecord(enc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsed.Check(res.Catalog, read); err != nil {
		t.Fatal(err)
	}
}
