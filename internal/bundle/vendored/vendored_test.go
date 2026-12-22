package vendored_test

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle/baselinecheck"
	"github.com/backend-bunny/Konstapel/internal/bundle/vendored"
	"github.com/backend-bunny/Konstapel/internal/bundle/vendored/vendoredtest"
)

const repoRoot = "../../.."

func sha(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func read(t *testing.T, root, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(p)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The repository's vendored tree declares exactly the baseline
// nist-800-53-rev5-moderate, which maps every vendored policy, and the
// verified result names the tree's own files.
func TestReadVendoredContent(t *testing.T) {
	tr, err := vendored.Read(os.DirFS(repoRoot))
	if err != nil {
		t.Fatal(err)
	}
	if want := "sha256:" + sha(read(t, repoRoot, vendored.SumsPath)); tr.Digest != want {
		t.Fatalf("digest %s, want %s", tr.Digest, want)
	}
	if !tr.Named() || len(tr.Baselines) != 1 || tr.Baselines[0].Name != vendored.BaselineName {
		t.Fatalf("baselines %+v", tr.Baselines)
	}
	shipped := slices.Sorted(maps.Keys(assessment.ShippedPolicies))
	if got := tr.Mapped(); len(got) != 1 || !slices.Equal(got[vendored.BaselineName], shipped) {
		t.Fatalf("mapped policies %v, want every vendored policy %v", got, shipped)
	}
	b, ok := tr.Baseline(vendored.BaselineName)
	if !ok {
		t.Fatal("no baseline")
	}
	if _, ok := tr.Baseline("other"); ok {
		t.Fatal("an undeclared baseline was found")
	}
	if b.Record.Catalog.SHA256 != sha(read(t, repoRoot, vendored.CatalogPath)) {
		t.Fatal("the record does not name the resolved catalog")
	}
	if b.Catalog != vendored.CatalogPath || b.Profile != vendored.ProfilePath || !slices.Equal(b.Definitions, vendored.MappingPaths) {
		t.Fatalf("tree paths %s %s %v", b.Catalog, b.Profile, b.Definitions)
	}
	// The synthetic descriptor names the closure at its archive paths.
	d := tr.Descriptor
	if d == nil || d.Name != "" || len(d.Baselines) != 1 || d.Baselines[0].Profile != "content/oscal/upstream/nist/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline_profile.json" {
		t.Fatalf("descriptor %+v", d)
	}
	if named := tr.DescriptorFor("konstapel-vendored"); named.Name != "konstapel-vendored" || tr.Descriptor.Name != "" {
		t.Fatal("DescriptorFor must name a copy")
	}
	for _, p := range []string{d.Baselines[0].Profile, d.Baselines[0].Catalog, d.Baselines[0].Resolution, d.Baselines[0].Mappings[0], d.Baselines[0].Mappings[1]} {
		raw, err := fs.ReadFile(tr.Payload, p)
		if err != nil {
			t.Fatalf("payload %s: %v", p, err)
		}
		if sha(raw) != sha(read(t, repoRoot, vendored.TreePath(p))) {
			t.Fatalf("payload %s is not the tree file %s", p, vendored.TreePath(p))
		}
	}
	if _, err := fs.ReadFile(tr.Payload, "content/component-definition.json"); err == nil {
		t.Fatal("the payload serves a file that SHA256SUMS does not list")
	}

	// The content set has tree paths and the verified mappings.
	set, err := b.ContentSet()
	if err != nil {
		t.Fatal(err)
	}
	if set.Catalog != vendored.CatalogPath || set.Profile != vendored.ProfilePath || !slices.Equal(set.Definitions, vendored.MappingPaths) ||
		!maps.Equal(set.Policies, assessment.ShippedPolicies) || set.Named == nil || set.Named.Name != vendored.BaselineName {
		t.Fatalf("content set %+v", set)
	}
	if set.Named.CatalogSHA256 != b.Record.Catalog.SHA256 || set.Named.ProfileSHA256 != sha(read(t, repoRoot, vendored.ProfilePath)) {
		t.Fatal("the content set does not identify the baseline by its digests")
	}
	rules := map[string]bool{}
	for _, m := range set.Named.Mappings {
		if !slices.Contains(set.Definitions, m.Definition) {
			t.Fatalf("mapping %+v names a document outside the set", m)
		}
		rules[m.Rule] = true
	}
	if !slices.Equal(slices.Sorted(maps.Keys(rules)), shipped) {
		t.Fatalf("mapped rules %v", rules)
	}
	for _, def := range set.Definitions {
		ok, err := set.Named.Applies(def, "../"+strings.Repeat("../", strings.Count(strings.TrimPrefix(def, "content/"), "/")-1)+"upstream/nist/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json")
		if err != nil || !ok {
			t.Fatalf("%s: the NIST catalog source does not apply: %v %v", def, ok, err)
		}
	}
	if _, err := set.Named.Applies("elsewhere/definition.json", "catalog.json"); err == nil {
		t.Fatal("a definition outside content/ applies")
	}
}

// The historical tree (SHA256SUMS without the baseline's files) declares
// no named baselines: it reads as before, without an error.
func TestReadHistoricalTreeHasNoBaselines(t *testing.T) {
	root := vendoredtest.HistoricalRoot(t, repoRoot)
	tr, err := vendored.Read(os.DirFS(root))
	if err != nil {
		t.Fatal(err)
	}
	if tr.Digest != vendoredtest.HistoricalDigest || tr.Named() || tr.Descriptor != nil || tr.Mapped() != nil || tr.DescriptorFor("x") != nil {
		t.Fatalf("historical tree %+v", tr)
	}
}

// copyTree copies the repository's tree, applies edit to its files (tree
// path to bytes; nil removes a file) and rewrites SHA256SUMS through
// sums (the listed lines; nil keeps them, with the digests of edited
// files updated).
func copyTree(t *testing.T, edit map[string][]byte, sums func([]string) []string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.CopyFS(filepath.Join(root, "content"), os.DirFS(filepath.Join(repoRoot, "content"))); err != nil {
		t.Fatal(err)
	}
	for p, b := range edit {
		path := filepath.Join(root, filepath.FromSlash(p))
		if b == nil {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	lines := strings.Split(strings.TrimSuffix(string(read(t, repoRoot, vendored.SumsPath)), "\n"), "\n")
	for i, l := range lines {
		_, p, _ := strings.Cut(l, "  ")
		if b := edit[p]; b != nil {
			lines[i] = sha(b) + "  " + p
		}
	}
	if sums != nil {
		lines = sums(lines)
	}
	if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(vendored.SumsPath)), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func without(paths ...string) func([]string) []string {
	return func(lines []string) []string {
		return slices.DeleteFunc(lines, func(l string) bool {
			_, p, _ := strings.Cut(l, "  ")
			return slices.Contains(paths, p)
		})
	}
}

// A tree that lists only some of the baseline's files, or whose baseline
// does not verify, is an error: never a tree without baselines.
func TestReadFailsClosed(t *testing.T) {
	record := read(t, repoRoot, vendored.ResolutionPath)
	catalog := read(t, repoRoot, vendored.CatalogPath)
	mapping := read(t, repoRoot, vendored.MappingPaths[1])
	for name, tc := range map[string]struct {
		edit map[string][]byte
		sums func([]string) []string
		want string
	}{
		"record not listed":   {sums: without(vendored.ResolutionPath), want: "lists only some files"},
		"catalog not listed":  {sums: without(vendored.CatalogPath), want: "lists only some files"},
		"mapping not listed":  {sums: without(vendored.MappingPaths[1]), want: "lists only some files"},
		"profile not listed":  {sums: without(vendored.ProfilePath), want: "does not list"},
		"policy not listed":   {sums: without(assessment.SourcePolicy), want: "is not listed"},
		"listed file missing": {edit: map[string][]byte{vendored.MappingPaths[0]: nil}, want: "no such file"},
		"file differs from its sum": {sums: func(l []string) []string {
			return append(l[:len(l)-1], strings.Repeat("0", 64)+"  "+vendored.MappingPaths[1])
		}, want: "does not match"},
		"record of another baseline": {edit: map[string][]byte{vendored.ResolutionPath: []byte(strings.Replace(string(record), `"baseline": "nist-800-53-rev5-moderate"`, `"baseline": "other"`, 1))},
			want: "record of baseline"},
		"resolved catalog changed": {edit: map[string][]byte{vendored.CatalogPath: append([]byte(" "), catalog...)}, want: "catalog"},
		"unmapped check": {edit: map[string][]byte{vendored.MappingPaths[1]: []byte(strings.ReplaceAll(string(mapping), "restrict-seccomp-strict", "restrict-seccomp-other"))},
			want: "mapping validation"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := vendored.Read(os.DirFS(copyTree(t, tc.edit, tc.sums)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error with %q", err, tc.want)
			}
		})
	}
	if _, err := vendored.Read(os.DirFS(t.TempDir())); err == nil {
		t.Fatal("a tree without SHA256SUMS was read")
	}
}

// The payload checks every read again: a file changed after Read is
// refused even when the digest was verified before.
func TestPayloadRechecksReads(t *testing.T) {
	root := copyTree(t, nil, nil)
	tr, err := vendored.Read(os.DirFS(root))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(vendored.CatalogPath)), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.ReadFile(tr.Payload, vendored.CatalogPath); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("changed catalog read: %v", err)
	}
	if _, err := tr.Payload.Open(vendored.CatalogPath); err == nil {
		t.Fatal("Open is not supported")
	}
}

func TestPaths(t *testing.T) {
	for in, want := range map[string]string{"content/upstream/x.json": "content/oscal/upstream/x.json", "content/a": "content/oscal/a"} {
		got, err := vendored.ArchivePath(in)
		if err != nil || got != want || vendored.TreePath(got) != in {
			t.Errorf("%s: %s %v", in, got, err)
		}
		if c, err := vendored.ClosurePath(in); err != nil || baselinecheck.ClosureRoot+c != want {
			t.Errorf("%s: closure %s %v", in, c, err)
		}
	}
	for _, bad := range []string{"other/x", "content/"} {
		if _, err := vendored.ArchivePath(bad); err == nil {
			t.Errorf("%s has an archive path", bad)
		}
	}
	if vendored.TreePath(vendored.CatalogPath) != vendored.CatalogPath {
		t.Error("a path outside the closure directory changed")
	}
}
