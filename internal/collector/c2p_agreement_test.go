package collector

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/baselinecheck"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
)

// The C2P check of component definitions (OSCAL 1.1.3 and a lossless
// decode, assessment.DecodeComponentDefinition) runs in the mapping
// validation of format v2 content and in the export (owner decision
// 2026-12-24, enable-independent-bundle-authoring task 4.1). One table of
// component definitions goes through both. They must accept the same
// documents and refuse the same documents with the same JSON pointer, for
// each baseline of the synthetic bundle: a custom catalog and a CCM-shaped
// catalog. The checks are the C2P decode (OSCAL 1.1.3, lossless), the
// OSCAL 1.1.3 schema (validation: the pinned copy in the program; export:
// the trusted root's copy) and the Framework_Short_Name of a named
// baseline.

const agreementDefinition = "content/oscal/component-definition.json"

// c2pCases edit the component definition of the synthetic v2 bundle.
// pointer is "" for a document that both must accept. only names the one
// baseline whose export refuses the document, when the refusal concerns a
// control implementation of that baseline (Framework_Short_Name): the
// export of the other baseline does not convert it and accepts. The
// validation examines every baseline of the bundle, so it refuses.
var c2pCases = []struct {
	name    string
	edit    func(doc map[string]any)
	pointer string
	only    string
}{
	{"unchanged", func(map[string]any) {}, "", ""},
	{"time stamp with an offset", func(doc map[string]any) {
		cdMeta(doc)["last-modified"] = "2026-01-01T01:00:00+01:00"
	}, "", ""},
	{"optional members that the model keeps", func(doc map[string]any) {
		cdMeta(doc)["remarks"] = "Reviewed by the platform team."
		cdMeta(doc)["published"] = "2026-01-01T00:00:00Z"
		comp := cdComponent(doc, 0)
		comp["purpose"] = "Label checks."
		cdRequirement(doc, 1, 0)["remarks"] = "Applies to the CCM-shaped baseline."
	}, "", ""},
	{"OSCAL 1.2.3", func(doc map[string]any) { cdMeta(doc)["oscal-version"] = "1.2.3" },
		"/component-definition/metadata/oscal-version", ""},
	{"OSCAL 1.1.2", func(doc map[string]any) { cdMeta(doc)["oscal-version"] = "1.1.2" },
		"/component-definition/metadata/oscal-version", ""},
	{"unknown metadata member", func(doc map[string]any) { cdMeta(doc)["x-review"] = "kept?" },
		"/component-definition/metadata/x-review", ""},
	{"unknown member of a requirement of the CCM-shaped baseline", func(doc map[string]any) {
		cdRequirement(doc, 1, 0)["x-extension"] = map[string]any{"a": 1}
	}, "/component-definition/components/0/control-implementations/1/implemented-requirements/0/x-extension", ""},
	{"unknown member of a property", func(doc map[string]any) {
		props := cdComponent(doc, 0)["props"].([]any)
		props[0].(map[string]any)["x-class"] = "kept?"
	}, "/component-definition/components/0/props/0/x-class", ""},
	{"empty remarks that the model omits", func(doc map[string]any) {
		cdRequirement(doc, 0, 0)["remarks"] = ""
	}, "/component-definition/components/0/control-implementations/0/implemented-requirements/0/remarks", ""},
	{"two lost members: the first in name order", func(doc map[string]any) {
		cdMeta(doc)["x-b"] = "b"
		cdMeta(doc)["x-a"] = "a"
	}, "/component-definition/metadata/x-a", ""},
	{"member name with a slash", func(doc map[string]any) { cdMeta(doc)["x/y"] = "z" },
		"/component-definition/metadata/x~1y", ""},
	{"top-level $schema", func(doc map[string]any) {
		doc["$schema"] = "https://example.com/oscal_complete_schema.json"
	}, "/$schema", ""},
	// The OSCAL 1.1.3 schema: content that the C2P model keeps without
	// loss, but that the schema refuses.
	{"malformed uuid", func(doc map[string]any) {
		doc["component-definition"].(map[string]any)["uuid"] = "not-a-uuid"
	}, "/component-definition/uuid", ""},
	{"malformed uuid of a requirement of the CCM-shaped baseline", func(doc map[string]any) {
		cdRequirement(doc, 1, 0)["uuid"] = "6b0c7c55-6c62-1f62-9d53-000000000007"
	}, "/component-definition/components/0/control-implementations/1/implemented-requirements/0/uuid", ""},
	{"property name that is not a token", func(doc map[string]any) {
		cdComponent(doc, 0)["props"].([]any)[0].(map[string]any)["name"] = "Rule Id"
	}, "/component-definition/components/0/props/0/name", ""},
	// The Framework_Short_Name of a named baseline is its name. The
	// baseline names are the bundle's own (custom, ccm): nothing names a
	// known framework, and no name is equivalent to another.
	{"each implementation states its own baseline name", func(doc map[string]any) {
		setFramework(doc, 0, bundletest.V2Custom)
		setFramework(doc, 1, bundletest.V2CCM)
	}, "", ""},
	{"the custom implementation states the CCM-shaped baseline name", func(doc map[string]any) {
		setFramework(doc, 0, bundletest.V2CCM)
	}, "/component-definition/components/0/control-implementations/0/props/0/value", bundletest.V2Custom},
	{"the CCM-shaped implementation states the custom baseline name", func(doc map[string]any) {
		setFramework(doc, 1, bundletest.V2Custom)
	}, "/component-definition/components/0/control-implementations/1/props/1/value", bundletest.V2CCM},
	{"the custom implementation states another framework", func(doc map[string]any) {
		setFramework(doc, 0, "nist_800_53")
	}, "/component-definition/components/0/control-implementations/0/props/0/value", bundletest.V2Custom},
}

// setFramework adds a Framework_Short_Name property to control
// implementation impl. The CCM-shaped implementation (1) gets another
// property first, so the pointer shows the property index.
func setFramework(doc map[string]any, impl int, value string) {
	ci := cdComponent(doc, 0)["control-implementations"].([]any)[impl].(map[string]any)
	var props []any
	if impl == 1 {
		props = append(props, map[string]any{"name": "review", "value": "annual"})
	}
	ci["props"] = append(props, map[string]any{"name": "Framework_Short_Name", "ns": "https://konstapel.dev/ns", "value": value})
}

func cdMeta(doc map[string]any) map[string]any {
	return doc["component-definition"].(map[string]any)["metadata"].(map[string]any)
}

func cdComponent(doc map[string]any, i int) map[string]any {
	return doc["component-definition"].(map[string]any)["components"].([]any)[i].(map[string]any)
}

func cdRequirement(doc map[string]any, impl, req int) map[string]any {
	ci := cdComponent(doc, 0)["control-implementations"].([]any)[impl].(map[string]any)
	return ci["implemented-requirements"].([]any)[req].(map[string]any)
}

// editDefinition applies edit to the JSON document raw.
func editDefinition(t *testing.T, raw []byte, edit func(map[string]any)) []byte {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	edit(doc)
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(out, '\n')
}

// c2pPointer returns the JSON pointer of the *assessment.C2PError in err,
// or "" when err is nil. Another error fails the test.
func c2pPointer(t *testing.T, what string, err error) (string, string) {
	t.Helper()
	if err == nil {
		return "", ""
	}
	var c *assessment.C2PError
	if !errors.As(err, &c) {
		t.Fatalf("%s: the error is not the C2P check's: %v", what, err)
	}
	return c.Pointer, c.Error()
}

func TestValidationAndExportAgreeOnC2PCompatibility(t *testing.T) {
	for _, tc := range c2pCases {
		t.Run(tc.name, func(t *testing.T) {
			// Validation: the baseline verifier of format v2 content, which
			// bundle validate, bundle build and the runtime reader run.
			a, err := bundletest.V2(bundletest.V2Options{Mutate: func(files map[string][]byte, d *bundle.Descriptor) {
				files[agreementDefinition] = editDefinition(t, files[agreementDefinition], tc.edit)
				// The descriptor declares the version the document states,
				// so only the C2P check can refuse it.
				for i := range d.OSCAL {
					if d.OSCAL[i].Path == agreementDefinition {
						var doc map[string]any
						if err := json.Unmarshal(files[agreementDefinition], &doc); err != nil {
							t.Fatal(err)
						}
						d.OSCAL[i].Version = cdMeta(doc)["oscal-version"].(string)
					}
				}
			}})
			if err != nil {
				t.Fatal(err)
			}
			d, payload, err := bundle.Unpack(a.Layer)
			if err != nil {
				t.Fatal(err)
			}
			if err := d.VerifyPayload(payload); err != nil {
				t.Fatal(err)
			}
			_, verr := baselinecheck.Verify(d, payload)
			vp, vmsg := c2pPointer(t, "validation", verr)
			if vp != tc.pointer {
				t.Fatalf("validation: pointer %q, want %q (%v)", vp, tc.pointer, verr)
			}
			if cerr := bundle.ValidateContent(d, payload); (cerr == nil) != (tc.pointer == "") {
				t.Fatalf("bundle.ValidateContent: %v", cerr)
			}
			if tc.pointer != "" && !strings.Contains(verr.Error(), "oscal/component-definition.json: "+vmsg) {
				t.Errorf("validation error %q does not name the document", verr)
			}

			// Export: the same bytes in a frozen copy of the bundle, for
			// each baseline. The frozen copy is made from the unedited
			// bundle (a frozen copy is validated again), and then the
			// component definition gets the edited bytes, as if older
			// validation had let them through.
			for _, name := range []string{bundletest.V2Custom, bundletest.V2CCM} {
				f, root := frozenNamed(t, bundletest.V2Options{})
				set := namedSet(t, f, name)
				p := filepath.Join(root, filepath.FromSlash(agreementDefinition))
				raw, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, editDefinition(t, raw, tc.edit), 0o644); err != nil {
					t.Fatal(err)
				}
				_, _, eerr := assessment.InputFromSet(root, set, nil)
				ep, emsg := c2pPointer(t, "export of "+name, eerr)
				if tc.only != "" && name != tc.only {
					// The refused control implementation belongs to the
					// other baseline: this export does not convert it.
					if eerr != nil {
						t.Errorf("baseline %s: export of a document whose refused implementation is of baseline %s: %v", name, tc.only, eerr)
					}
					continue
				}
				if ep != vp || emsg != vmsg {
					t.Errorf("baseline %s: export pointer %q (%v), validation pointer %q (%v)", name, ep, eerr, vp, verr)
				}
			}
		})
	}
}

// The C2P checks apply to component definitions only. Catalogs, profiles
// and resolved catalogs of another OSCAL version, which the C2P
// component-definition model does not accept, still validate and export:
// C2P does not read them, and the validation does not apply the C2P
// schema check to them.
func TestC2PCheckIgnoresCatalogsAndProfiles(t *testing.T) {
	o := bundletest.V2Options{ClosureOSCALVersion: "1.2.3"}
	a, err := bundletest.V2(o)
	if err != nil {
		t.Fatal(err)
	}
	d, payload, err := bundle.Unpack(a.Layer)
	if err != nil {
		t.Fatal(err)
	}
	for _, doc := range d.OSCAL {
		raw, err := fs.ReadFile(payload, doc.Path)
		if err != nil {
			t.Fatal(err)
		}
		if doc.Path != agreementDefinition && !strings.Contains(string(raw), `"oscal-version": "1.2.3"`) {
			t.Fatalf("%s is not an OSCAL 1.2.3 document", doc.Path)
		}
		if doc.Path != agreementDefinition {
			// What the C2P check would say about this document.
			if _, err := assessment.DecodeComponentDefinition(raw); err == nil {
				t.Fatalf("%s passes the C2P check, so the test shows nothing", doc.Path)
			}
		}
	}
	if err := bundle.ValidateContent(d, payload); err != nil {
		t.Fatalf("ValidateContent: %v", err)
	}
	f, root := frozenNamed(t, o)
	for _, name := range []string{bundletest.V2Custom, bundletest.V2CCM} {
		if _, _, err := assessment.InputFromSet(root, namedSet(t, f, name), nil); err != nil {
			t.Errorf("export of %s: %v", name, err)
		}
	}
}
