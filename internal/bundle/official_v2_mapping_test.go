package bundle

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"testing"
)

// The format v2 bundles name the baseline as the C2P framework, so they ship
// content/privileged-containers/component-definition.json, a copy of the
// vendored content/component-definition.json without the
// Framework_Short_Name property (enable-independent-bundle-authoring 6.1).
// The copy keeps every rule, control and statement of the vendored mapping:
// with the property removed, the catalog source made relative to the copy's
// directory, and the document identity (uuid, version, last-modified and
// the remarks that explain the copy) set aside, the two documents are equal.
// The vendored file stays byte-unchanged (content/SHA256SUMS).
func TestPrivilegedV2MappingIsTheVendoredMapping(t *testing.T) {
	assertFrameworkFreeCopy(t, "content/component-definition.json", "content/privileged-containers/component-definition.json")
}

// The named baseline of the built-in vendored content (6.1) maps the Linux
// hardening checks with content/linux-hardening/named/component-definition.json,
// a copy of content/linux-hardening/component-definition.json without the
// Framework_Short_Name property, under the same rules: apart from that
// property, the catalog source made relative to the copy's directory and
// the document identity, the two documents are equal. The original stays
// byte-unchanged because the released hardening 0.1.0 ships it.
func TestHardeningNamedMappingIsTheVendoredMapping(t *testing.T) {
	assertFrameworkFreeCopy(t, "content/linux-hardening/component-definition.json", "content/linux-hardening/named/component-definition.json")
}

// The unreleased Trivy bundle is format v2 content too
// (enable-independent-bundle-authoring 6.1). Its mapping
// bundles/konstapel-trivy-image-checks/content/trivy-image-checks/component-definition.json
// is the reviewed format v1 mapping beside it without the
// Framework_Short_Name property: the ra-5 mapping does not change in
// substance.
func TestTrivyV2MappingIsTheV1Mapping(t *testing.T) {
	const dir = "bundles/konstapel-trivy-image-checks/content/"
	assertFrameworkFreeCopy(t, dir+"component-definition.json", dir+"trivy-image-checks/component-definition.json")
}

// assertFrameworkFreeCopy checks that the component definition at copyPath
// is the one at origPath without its Framework_Short_Name properties.
func assertFrameworkFreeCopy(t *testing.T, origPath, copyPath string) {
	t.Helper()
	read := func(p string) map[string]any {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("../..", p))
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		cd := doc["component-definition"].(map[string]any)
		delete(cd, "uuid")
		md := cd["metadata"].(map[string]any)
		for _, k := range []string{"version", "last-modified", "remarks"} {
			delete(md, k)
		}
		return doc
	}
	vendored, copied := read(origPath), read(copyPath)
	removed := 0
	doc := ""
	var normalize func(v any) any
	normalize = func(v any) any {
		switch x := v.(type) {
		case map[string]any:
			if props, ok := x["props"].([]any); ok {
				var keep []any
				for _, p := range props {
					if m, ok := p.(map[string]any); ok && m["name"] == "Framework_Short_Name" {
						removed++
						continue
					}
					keep = append(keep, p)
				}
				if len(keep) == 0 {
					delete(x, "props")
				} else {
					x["props"] = keep
				}
			}
			if s, ok := x["source"].(string); ok {
				// The source, resolved against the document's directory.
				x["source"] = path.Join(path.Dir(doc), s)
			}
			for k, e := range x {
				x[k] = normalize(e)
			}
		case []any:
			for i, e := range x {
				x[i] = normalize(e)
			}
		}
		return v
	}
	doc = origPath
	normalize(vendored)
	if removed == 0 {
		t.Fatalf("%s has no Framework_Short_Name property to remove", origPath)
	}
	before := removed
	doc = copyPath
	normalize(copied)
	if removed != before {
		t.Errorf("%s still carries a Framework_Short_Name property", copyPath)
	}
	if !reflect.DeepEqual(vendored, copied) {
		a, _ := json.MarshalIndent(vendored, "", " ")
		b, _ := json.MarshalIndent(copied, "", " ")
		t.Fatalf("%s changes the mapping of %s\nvendored %s\ncopy     %s", copyPath, origPath, a, b)
	}
}
