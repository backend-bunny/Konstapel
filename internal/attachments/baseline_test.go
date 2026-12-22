package attachments

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/bundle/vendored"
	"github.com/backend-bunny/Konstapel/internal/bundle/vendored/vendoredtest"
	"github.com/backend-bunny/Konstapel/internal/coverage"
)

// vendoredBaseline is the named baseline of the repository's vendored
// content, as a binding that selects it resolves it.
func vendoredBaseline(t *testing.T) *Baseline {
	t.Helper()
	b, err := ReadVendoredBaseline(os.DirFS("../.."), vendored.BaselineName)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The vendored content's named baseline is the build-resolved Moderate
// catalog (enable-independent-bundle-authoring 6.1): its digest qualifies
// the controls, and a historical tree without named baselines still
// resolves the Moderate profile against the NIST catalog. Both select the
// same physical controls and statements.
func TestVendoredBaselineSelectsPhysicalControls(t *testing.T) {
	historical, err := ReadVendoredBaseline(os.DirFS(vendoredtest.HistoricalRoot(t, "../..")), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadVendoredBaseline(os.DirFS("../.."), ""); !errors.Is(err, ErrBaseline) {
		t.Fatalf("vendored content with named baselines and no selection: %v", err)
	}
	if _, err := ReadVendoredBaseline(os.DirFS(vendoredtest.HistoricalRoot(t, "../..")), vendored.BaselineName); !errors.Is(err, ErrBaseline) {
		t.Fatalf("historical content with a selected baseline: %v", err)
	}
	for name, tc := range map[string]struct {
		b       *Baseline
		catalog string
	}{
		"named baseline":  {vendoredBaseline(t), vendored.CatalogPath},
		"historical tree": {historical, CatalogPath},
	} {
		t.Run(name, func(t *testing.T) {
			b := tc.b
			raw, err := os.ReadFile("../../" + tc.catalog)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(raw)
			if want := "sha256:" + hex.EncodeToString(sum[:]); b.CatalogDigest != want {
				t.Fatalf("catalog digest %s, want %s", b.CatalogDigest, want)
			}
			// Moderate selects PE-3 (no technical mapping) and its statements, not
			// PE-3(1) or AC-2(6).
			if !b.Controls["pe-3"]["pe-3_smt.a"] || !b.Controls["pe-3"]["pe-3_smt"] {
				t.Fatalf("pe-3 statements missing: %v", b.Controls["pe-3"])
			}
			if b.Controls["pe-3"]["pe-3_gdn"] || b.Controls["pe-3"]["pe-3_obj.a"] {
				t.Fatal("guidance or assessment-objective parts counted as statements")
			}
			if !b.Controls["ac-2"]["ac-2_smt.d.1"] {
				t.Fatal("nested statement items missing")
			}
			for _, id := range []string{"pe-3.1", "ac-2.6"} {
				if _, ok := b.Controls[id]; ok {
					t.Fatalf("%s is not in the Moderate baseline", id)
				}
			}
		})
	}
	if named := vendoredBaseline(t); named.Name != vendored.BaselineName || historical.Name != "" || len(named.Controls) != len(historical.Controls) {
		t.Fatalf("named %q (%d controls), historical %q (%d controls)", named.Name, len(named.Controls), historical.Name, len(historical.Controls))
	}
}

func assoc(digest string, controls ...v1alpha1.AttachmentControl) v1alpha1.AttachmentAssociation {
	return v1alpha1.AttachmentAssociation{Binding: v1alpha1.ExactBindingReference{Name: "b", UID: "u"}, CatalogDigest: digest, Controls: controls}
}

func TestCheckAssociations(t *testing.T) {
	b := vendoredBaseline(t)
	other := "sha256:" + strings.Repeat("0", 64)
	cases := []struct {
		name   string
		a      v1alpha1.AttachmentAssociation
		reason string
	}{
		{"physical control with statements", assoc(b.CatalogDigest, v1alpha1.AttachmentControl{ID: "pe-3", Statements: []string{"pe-3_smt.a", "pe-3_smt.b"}}, v1alpha1.AttachmentControl{ID: "pe-6"}), ""},
		{"enhancement in baseline", assoc(b.CatalogDigest, v1alpha1.AttachmentControl{ID: "pe-6.1"}), ""},
		{"wrong catalog", assoc(other, v1alpha1.AttachmentControl{ID: "pe-3"}), v1alpha1.ReasonCatalogMismatch},
		{"control outside baseline", assoc(b.CatalogDigest, v1alpha1.AttachmentControl{ID: "pe-3.1"}), v1alpha1.ReasonControlNotInBaseline},
		{"unknown control", assoc(b.CatalogDigest, v1alpha1.AttachmentControl{ID: "zz-1"}), v1alpha1.ReasonControlNotInBaseline},
		{"statement of another control", assoc(b.CatalogDigest, v1alpha1.AttachmentControl{ID: "pe-3", Statements: []string{"pe-2_smt.a"}}), v1alpha1.ReasonStatementNotInControl},
		{"guidance is not a statement", assoc(b.CatalogDigest, v1alpha1.AttachmentControl{ID: "pe-3", Statements: []string{"pe-3_gdn"}}), v1alpha1.ReasonStatementNotInControl},
		{"enhancement statement under base control", assoc(b.CatalogDigest, v1alpha1.AttachmentControl{ID: "ac-2", Statements: []string{"ac-2.1_smt"}}), v1alpha1.ReasonStatementNotInControl},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := b.Check(c.a)
			switch {
			case c.reason == "" && m != nil:
				t.Fatalf("rejected: %v", m)
			case c.reason != "" && (m == nil || m.Reason != c.reason):
				t.Fatalf("got %v, want %s", m, c.reason)
			}
		})
	}
}

func TestMismatchMessagesAreBounded(t *testing.T) {
	b := vendoredBaseline(t)
	var cs []v1alpha1.AttachmentControl
	for i := range 64 {
		cs = append(cs, v1alpha1.AttachmentControl{ID: "zz-" + strings.Repeat("x", 100) + string(rune('a'+i%26)) + strings.Repeat("y", i)})
	}
	m := b.Check(assoc(b.CatalogDigest, cs...))
	if m == nil || !strings.Contains(m.Message, "and 56 more") {
		t.Fatalf("got %v", m)
	}
}

// The coverage owner's reader resolves the baseline; whatever it cannot
// resolve is a resolution failure (pending), never a mismatch, and never a
// guessed inventory. The digest of other content is never substituted.
// This is the historical tree without named baselines, which resolves the
// Moderate profile (TestUnresolvedNamedBaselinesFailClosed checks the
// named baseline).
func TestUnresolvedBaselinesFailClosed(t *testing.T) {
	src := os.DirFS(vendoredtest.HistoricalRoot(t, "../.."))
	tree := func(edit func(m fstest.MapFS)) fstest.MapFS {
		m := fstest.MapFS{}
		for _, p := range []string{"content/SHA256SUMS", CatalogPath, BaselinePath} {
			b, err := fs.ReadFile(src, p)
			if err != nil {
				t.Fatal(err)
			}
			m[p] = &fstest.MapFile{Data: b}
		}
		for _, v := range coverage.SupportedOSCAL {
			b, err := fs.ReadFile(src, "content/schemas/oscal-"+v+".json")
			if err != nil {
				t.Fatal(err)
			}
			m["content/schemas/oscal-"+v+".json"] = &fstest.MapFile{Data: b}
		}
		edit(m)
		return m
	}
	if _, err := ReadVendoredBaseline(tree(func(fstest.MapFS) {}), ""); err != nil {
		t.Fatalf("intact copy: %v", err)
	}
	for name, edit := range map[string]func(fstest.MapFS){
		"profile changed after its checksum": func(m fstest.MapFS) { m[BaselinePath].Data = append([]byte(" "), m[BaselinePath].Data...) },
		"catalog missing":                    func(m fstest.MapFS) { delete(m, CatalogPath) },
		"profile not json":                   func(m fstest.MapFS) { m[BaselinePath].Data = []byte("{") },
		"no checksums":                       func(m fstest.MapFS) { delete(m, "content/SHA256SUMS") },
		"no trusted schema":                  func(m fstest.MapFS) { delete(m, "content/schemas/oscal-1.2.3.json") },
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ReadVendoredBaseline(tree(edit), "")
			if !errors.Is(err, ErrBaseline) {
				t.Fatalf("got %v, want ErrBaseline", err)
			}
		})
	}
	// An unresolved coverage inventory is both ErrBaseline and
	// coverage.ErrUnresolved: callers treat it as resolution, not mismatch.
	_, err := ReadVendoredBaseline(tree(func(m fstest.MapFS) { delete(m, CatalogPath) }), "")
	if !errors.Is(err, coverage.ErrUnresolved) {
		t.Fatalf("got %v, want coverage.ErrUnresolved", err)
	}
	if _, err := ReadBaseline(coverage.Content{}, coverage.Options{}); !errors.Is(err, ErrBaseline) {
		t.Fatalf("zero handle: %v", err)
	}
}

// The vendored content's named baseline is read with the shared vendored
// reader and the coverage owner's named-baseline reader: a changed,
// missing or unverifiable document, a missing selection or an unknown
// baseline is a resolution failure, never a mismatch or a guessed
// inventory.
func TestUnresolvedNamedBaselinesFailClosed(t *testing.T) {
	src := os.DirFS("../..")
	sums, err := fs.ReadFile(src, "content/SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	tree := func(edit func(m fstest.MapFS)) fstest.MapFS {
		m := fstest.MapFS{"content/SHA256SUMS": &fstest.MapFile{Data: sums}}
		for _, line := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
			_, p, _ := strings.Cut(line, "  ")
			b, err := fs.ReadFile(src, p)
			if err != nil {
				t.Fatal(err)
			}
			m[p] = &fstest.MapFile{Data: b}
		}
		edit(m)
		return m
	}
	b, err := ReadVendoredBaseline(tree(func(fstest.MapFS) {}), vendored.BaselineName)
	if err != nil {
		t.Fatalf("intact copy: %v", err)
	}
	if want := vendoredBaseline(t); b.CatalogDigest != want.CatalogDigest || len(b.Controls) != len(want.Controls) {
		t.Fatal("the copy resolves another baseline")
	}
	for name, tc := range map[string]struct {
		edit     func(fstest.MapFS)
		baseline string
	}{
		"resolved catalog changed after its checksum": {func(m fstest.MapFS) {
			m[vendored.CatalogPath].Data = append([]byte(" "), m[vendored.CatalogPath].Data...)
		}, vendored.BaselineName},
		"resolved catalog missing":  {func(m fstest.MapFS) { delete(m, vendored.CatalogPath) }, vendored.BaselineName},
		"resolution record missing": {func(m fstest.MapFS) { delete(m, vendored.ResolutionPath) }, vendored.BaselineName},
		"mapping missing":           {func(m fstest.MapFS) { delete(m, vendored.MappingPaths[0]) }, vendored.BaselineName},
		"no checksums":              {func(m fstest.MapFS) { delete(m, "content/SHA256SUMS") }, vendored.BaselineName},
		"no trusted schema":         {func(m fstest.MapFS) { delete(m, "content/schemas/oscal-1.2.3.json") }, vendored.BaselineName},
		"no baseline selected":      {func(fstest.MapFS) {}, ""},
		"unknown baseline":          {func(fstest.MapFS) {}, "other"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ReadVendoredBaseline(tree(tc.edit), tc.baseline)
			if !errors.Is(err, ErrBaseline) {
				t.Fatalf("got %v, want ErrBaseline", err)
			}
		})
	}
}

// v2Content is the verified coverage handle of the synthetic format v2
// bundle with two named baselines.
func v2Content(t *testing.T, o bundletest.V2Options) (coverage.Content, fstest.MapFS) {
	t.Helper()
	a, err := bundletest.V2(o)
	if err != nil {
		t.Fatal(err)
	}
	d, payload, err := bundle.Unpack(a.Layer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := coverage.FromDescriptor(v1alpha1.BundleReference{Name: d.Name, Digest: a.ManifestDigest}, d, payload)
	if err != nil {
		t.Fatal(err)
	}
	return c, payload
}

func schemaOptions(t *testing.T, baseline string) coverage.Options {
	t.Helper()
	o := coverage.Options{Baseline: baseline, Schemas: map[string][]byte{}}
	for _, v := range coverage.SupportedOSCAL {
		b, err := os.ReadFile("../../content/schemas/oscal-" + v + ".json")
		if err != nil {
			t.Fatal(err)
		}
		o.Schemas[v] = b
	}
	return o
}

// For format v2 content an association is validated against the selected
// named baseline's resolved catalog. Both catalogs define lab-1; an
// association of one baseline never applies to the other by control ID,
// and content whose baseline is missing or unknown stays unresolved.
func TestNamedBaselineAssociations(t *testing.T) {
	c, payload := v2Content(t, bundletest.V2Options{SharedIDs: true})
	read := func(name string) *Baseline {
		t.Helper()
		b, err := ReadBaseline(c, schemaOptions(t, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	custom, ccm := read(bundletest.V2Custom), read(bundletest.V2CCM)
	sum := sha256.Sum256(payload["content/baselines/custom/resolved-catalog.json"].Data)
	if want := "sha256:" + hex.EncodeToString(sum[:]); custom.CatalogDigest != want || custom.Name != bundletest.V2Custom {
		t.Fatalf("custom baseline %s %s, want the resolved catalog %s", custom.Name, custom.CatalogDigest, want)
	}
	if custom.CatalogDigest == ccm.CatalogDigest {
		t.Fatal("two baselines share a catalog identity")
	}
	lab1 := v1alpha1.AttachmentControl{ID: bundletest.V2SharedControl}
	if m := custom.Check(assoc(custom.CatalogDigest, lab1)); m != nil {
		t.Fatalf("own baseline: %v", m)
	}
	m := ccm.Check(assoc(custom.CatalogDigest, lab1))
	if m == nil || m.Reason != v1alpha1.ReasonCatalogMismatch || !strings.Contains(m.Message, "baseline "+bundletest.V2CCM) {
		t.Fatalf("other baseline: %v", m)
	}
	// The source catalog is not the baseline's identity either.
	src := sha256.Sum256(payload["content/oscal/custom/catalog.json"].Data)
	if m := custom.Check(assoc("sha256:"+hex.EncodeToString(src[:]), lab1)); m == nil || m.Reason != v1alpha1.ReasonCatalogMismatch {
		t.Fatalf("source catalog: %v", m)
	}
	for _, name := range []string{"", "nist"} {
		if _, err := ReadBaseline(c, schemaOptions(t, name)); !errors.Is(err, ErrBaseline) || !errors.Is(err, coverage.ErrUnresolved) {
			t.Fatalf("baseline %q: %v", name, err)
		}
	}
	// A vendored (v1) tree refuses a baseline name.
	vc, vo, err := VendoredContent(os.DirFS("../.."), "vendored")
	if err != nil {
		t.Fatal(err)
	}
	vo.Baseline = bundletest.V2Custom
	if _, err := ReadBaseline(vc, vo); !errors.Is(err, ErrBaseline) {
		t.Fatalf("vendored with a baseline: %v", err)
	}
}
