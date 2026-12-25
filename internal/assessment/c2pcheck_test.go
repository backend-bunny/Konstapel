package assessment

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The pinned schema of the mapping validation is the schema of the
// controller's trusted root, byte for byte.
func TestPinnedC2PSchemaIsTheContentSchema(t *testing.T) {
	want, err := os.ReadFile(filepath.Join(repo(t), "content/schemas/oscal-"+C2POSCALVersion+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pinnedC2PSchema, want) {
		t.Fatal("internal/assessment/c2pschema/oscal-1.1.3.json differs from content/schemas/oscal-1.1.3.json: copy the content schema")
	}
	if _, err := PinnedC2PSchema(); err != nil {
		t.Fatal(err)
	}
}

// A C2P schema is compiled from bytes without a loader: an external
// reference is refused, never fetched.
func TestC2PSchemaLoadsNoReference(t *testing.T) {
	for _, ref := range []string{"https://example.com/other.json", "file:///etc/passwd"} {
		raw := []byte(`{"$schema":"http://json-schema.org/draft-07/schema#","$ref":"` + ref + `"}`)
		if _, err := CompileC2PSchema(raw); err == nil || !strings.Contains(err.Error(), "does not load external schema references") {
			t.Errorf("%s: %v", ref, err)
		}
	}
}

// frameworkDefinition reads the component definition of a synthetic
// framework fixture.
func frameworkDefinition(t *testing.T, name string) []byte {
	t.Helper()
	dir := map[string]string{"custom": "org", "ccm": "ccm"}[name]
	raw, err := os.ReadFile(filepath.Join("testdata/frameworks", name, "content", dir, "component-definition.json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Content that the C2P model keeps without loss can still violate the
// OSCAL 1.1.3 schema. The schema check refuses it with the pointer of the
// most specific violation, the same on each run. Valid content of custom
// and CCM-shaped frameworks passes both checks.
func TestComponentDefinitionSchema(t *testing.T) {
	schema, err := PinnedC2PSchema()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"custom", "ccm"} {
		raw := frameworkDefinition(t, name)
		if _, err := DecodeComponentDefinition(raw); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := CheckComponentDefinitionSchema(raw, schema); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	raw := frameworkDefinition(t, "custom")
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["component-definition"].(map[string]any)["uuid"] = "not-a-uuid"
	bad, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeComponentDefinition(bad); err != nil {
		t.Fatalf("the malformed uuid does not convert without loss: %v", err)
	}
	var first string
	for i := 0; i < 20; i++ {
		err := CheckComponentDefinitionSchema(bad, schema)
		var c *C2PError
		if !errors.As(err, &c) || c.Pointer != "/component-definition/uuid" || !strings.Contains(c.Error(), "does not conform to the OSCAL 1.1.3 schema at /component-definition/uuid") {
			t.Fatalf("malformed uuid: %v", err)
		}
		if i == 0 {
			first = c.Error()
		} else if c.Error() != first {
			t.Fatalf("the diagnostic changed between runs:\n%s\n%s", first, c.Error())
		}
	}
}

// The Framework_Short_Name check compares the value with the baseline
// name exactly, for the control implementations that apply to the
// baseline only. The names come from the fixtures; no framework name is
// built in.
func TestCheckNamedFramework(t *testing.T) {
	for _, name := range []string{"custom", "ccm"} {
		def, err := DecodeComponentDefinition(frameworkDefinition(t, name))
		if err != nil {
			t.Fatal(err)
		}
		ci := (*(*def.Components)[0].ControlImplementations)[0]
		var framework string
		for _, p := range *ci.Props {
			if p.Name == "Framework_Short_Name" {
				framework = p.Value
			}
		}
		all := func(string) (bool, error) { return true, nil }
		if err := CheckNamedFramework(def, framework, all); err != nil {
			t.Errorf("%s: its own name %q: %v", name, framework, err)
		}
		err = CheckNamedFramework(def, framework+"-other", all)
		var c *C2PError
		if !errors.As(err, &c) || c.Pointer != "/component-definition/components/0/control-implementations/0/props/0/value" ||
			!strings.Contains(err.Error(), `a control implementation of baseline `+framework+`-other states the Framework_Short_Name "`+framework+`"`) {
			t.Errorf("%s: another name: %v", name, err)
		}
		if err := CheckNamedFramework(def, framework+"-other", func(string) (bool, error) { return false, nil }); err != nil {
			t.Errorf("%s: an implementation of another baseline: %v", name, err)
		}
		if err := CheckNamedFramework(def, strings.ToUpper(framework), all); err == nil {
			t.Errorf("%s: the comparison ignores case", name)
		}
	}
}
