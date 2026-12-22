package baselinecheck

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
)

// frozenV2 writes a frozen copy of the synthetic v2 bundle built with o.
func frozenV2(t *testing.T, o bundletest.V2Options) (string, *bundle.Archive, bundle.FrozenIdentity) {
	t.Helper()
	a, err := bundletest.V2(o)
	if err != nil {
		t.Fatal(err)
	}
	id := bundletest.Identity(a, "rule", "trust-1", time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC))
	dir := filepath.Join(t.TempDir(), "frozen")
	if _, err := bundle.WriteFrozen(dir, a.Manifest, a.Layer, id); err != nil {
		t.Fatal(err)
	}
	return dir, a, id
}

// A frozen copy of format v2 content is frozenVersion 2 (task 4.3 of
// enable-independent-bundle-authoring): it holds the baseline closure and
// the parameter schemas, and reads back verified. The identity has the
// fields of frozenVersion 1.
func TestFrozenVersion2RoundTrip(t *testing.T) {
	dir, a, id := frozenV2(t, bundletest.V2Options{TeamSchema: true})
	if id.FrozenVersion != bundle.FrozenVersionV2 {
		t.Fatalf("bundletest.Identity of v2 content: frozenVersion %d", id.FrozenVersion)
	}
	f, err := bundle.ReadFrozen(dir)
	if err != nil {
		t.Fatal(err)
	}
	if f.Identity.FrozenVersion != bundle.FrozenVersionV2 || f.Descriptor.Format != bundle.FormatV2 || f.Identity.Digests != id.Digests {
		t.Fatalf("read %+v", f.Identity)
	}
	raw, err := os.ReadFile(filepath.Join(dir, bundle.FrozenIdentityFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"frozenVersion": 2`) {
		t.Fatalf("identity.json: %s", raw)
	}
	// The closure of every baseline is in the frozen content/ tree and
	// verifies from it.
	if _, err := Verify(f.Descriptor, f.Payload); err != nil {
		t.Fatal(err)
	}
	for _, b := range a.Descriptor.Baselines {
		for _, p := range append([]string{b.Profile, b.Catalog, b.Resolution}, b.Mappings...) {
			if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(p))); err != nil {
				t.Errorf("baseline %s: %v", b.Name, err)
			}
		}
	}
}

// frozenVersion 2 holds only format v2 content and frozenVersion 1 only
// format v1 content; a version this build does not read is refused by its
// number. Nothing is written for a refused copy.
func TestFrozenVersionsHoldOneFormat(t *testing.T) {
	v2, err := bundletest.V2(bundletest.V2Options{})
	if err != nil {
		t.Fatal(err)
	}
	v1, err := bundletest.Differing("../../..", bundletest.Options{})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		a       *bundle.Archive
		version int
		want    string
	}{
		{"v2 content as frozenVersion 1", v2, bundle.FrozenVersion, "frozenVersion 1 holds only format konstapel.policy.bundle/v1 content, not konstapel.policy.bundle/v2"},
		{"v1 content as frozenVersion 2", v1, bundle.FrozenVersionV2, "frozenVersion 2 holds only format konstapel.policy.bundle/v2 content, not konstapel.policy.bundle/v1"},
		{"frozenVersion 3", v2, 3, "frozenVersion 3 is not supported: this build reads frozenVersion 1 and 2"},
		{"frozenVersion 0", v2, 0, "frozenVersion 0 is not supported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := bundletest.Identity(tc.a, "rule", "trust-1", at)
			id.FrozenVersion = tc.version
			dir := filepath.Join(t.TempDir(), "frozen")
			if _, err := bundle.WriteFrozen(dir, tc.a.Manifest, tc.a.Layer, id); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("WriteFrozen left %s", dir)
			}
		})
	}
	// A retained frozenVersion 2 copy whose identity is edited to another
	// version is refused on read.
	dir, _, _ := frozenV2(t, bundletest.V2Options{})
	p := filepath.Join(dir, bundle.FrozenIdentityFile)
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	for version, want := range map[string]string{
		`"frozenVersion": 1`: "frozenVersion 1 holds only format",
		`"frozenVersion": 3`: "frozenVersion 3 is not supported",
	} {
		if err := os.WriteFile(p, []byte(strings.Replace(string(raw), `"frozenVersion": 2`, version, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := bundle.ReadFrozen(dir); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: got %v, want %q", version, err, want)
		}
	}
}

// A frozenVersion 2 copy is read only when its baseline closure verifies
// from the frozen bytes: a resolved catalog that is not the one of its
// resolution record is refused (even inside a consistent archive), and a
// frozen file that differs from the layer is refused.
func TestFrozenVersion2RefusesContradictoryCopies(t *testing.T) {
	a, err := bundletest.V2(bundletest.V2Options{Mutate: func(files map[string][]byte, d *bundle.Descriptor) {
		p := "content/baselines/custom/resolved-catalog.json"
		files[p] = []byte(strings.Replace(string(files[p]), "Control lab-2", "Control lab-2 (edited)", 1))
	}})
	if err != nil {
		t.Fatal(err)
	}
	id := bundletest.Identity(a, "rule", "trust-1", time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC))
	dir := filepath.Join(t.TempDir(), "frozen")
	if _, err := bundle.WriteFrozen(dir, a.Manifest, a.Layer, id); err == nil || !strings.Contains(err.Error(), "is not the catalog of its resolution record") {
		t.Fatalf("edited resolved catalog: %v", err)
	}
	for name, path := range map[string]string{
		"resolved catalog":  "content/baselines/ccm/resolved-catalog.json",
		"resolution record": "content/baselines/custom/resolution.json",
		"mapping":           "content/oscal/component-definition.json",
		"source profile":    "content/oscal/custom/profile.json",
		"parameter schema":  "content/schemas/team.json",
	} {
		t.Run(name, func(t *testing.T) {
			dir, _, _ := frozenV2(t, bundletest.V2Options{TeamSchema: true})
			if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(path)), []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := bundle.ReadFrozen(dir); err == nil || !strings.Contains(err.Error(), "differs from the bundle") {
				t.Fatalf("got %v", err)
			}
		})
	}
}
