package bundle

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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
	vendored, copied := read("content/component-definition.json"), read("content/privileged-containers/component-definition.json")
	removed := 0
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
				x["source"] = strings.TrimPrefix(s, "../")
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
	normalize(vendored)
	if removed == 0 {
		t.Fatal("the vendored component definition has no Framework_Short_Name property to remove")
	}
	before := removed
	normalize(copied)
	if removed != before {
		t.Error("the format v2 copy still carries a Framework_Short_Name property")
	}
	if !reflect.DeepEqual(vendored, copied) {
		a, _ := json.MarshalIndent(vendored, "", " ")
		b, _ := json.MarshalIndent(copied, "", " ")
		t.Fatalf("the format v2 copy changes the vendored mapping\nvendored %s\ncopy     %s", a, b)
	}
}
