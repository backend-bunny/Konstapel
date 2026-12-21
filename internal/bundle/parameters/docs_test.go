package parameters

import (
	"os"
	"strings"
	"testing"
)

// docSection returns the "Parameter contract v1" section of the bundle guide.
func docSection(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../../docs/policy-bundles.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	start := strings.Index(doc, "\n## Parameter contract v1\n")
	if start < 0 {
		t.Fatal("docs/policy-bundles.md has no Parameter contract v1 section")
	}
	sec := doc[start+1:]
	if end := strings.Index(sec, "\n## "); end >= 0 {
		sec = sec[:end]
	}
	return sec
}

// fenced returns the bodies of the fenced blocks of a language.
func fenced(sec, lang string) []string {
	var out []string
	for _, part := range strings.Split(sec, "```"+lang+"\n")[1:] {
		body, _, _ := strings.Cut(part, "```")
		out = append(out, body)
	}
	return out
}

// TestDocumentedContract keeps the published example schema, limits and
// error examples equal to the implementation.
func TestDocumentedContract(t *testing.T) {
	sec := docSection(t)

	blocks := fenced(sec, "json")
	if len(blocks) != 1 {
		t.Fatalf("want one json block, got %d", len(blocks))
	}
	fixture, err := os.ReadFile("testdata/structured-labels.json")
	if err != nil {
		t.Fatal(err)
	}
	a, err := decode([]byte(blocks[0]), SourceSchema, MaxSchemaBytes, maxSchemaDocumentDepth)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := decode(fixture, SourceSchema, MaxSchemaBytes, maxSchemaDocumentDepth)
	if !equal(a, b) {
		t.Fatal("the documented example schema differs from testdata/structured-labels.json")
	}
	example := mustCompile(t, blocks[0])

	for _, row := range []string{
		"| Schema document | 65536 bytes |",
		"| Parameter document of one policy | 65536 bytes |",
		"| Nesting of objects and arrays in a value | 8 levels (the root object is level 1) |",
		"| Members of an object | 128 ",
		"| Items of an array | 256 ",
		"| String | 4096 UTF-8 bytes",
		"| Expanded schema | 4096 schema nodes",
		"| Pattern | 512 bytes and 1024 compiled RE2 instructions |",
		"| JSON nesting of a schema document | 32 levels |",
		"| Problems in one error | 16 |",
	} {
		if !strings.Contains(sec, row) {
			t.Errorf("limits table lacks %q", row)
		}
	}
	if MaxSchemaBytes != 65536 || MaxParameterBytes != 65536 || MaxDepth != 8 || MaxProperties != 128 ||
		MaxItems != 256 || MaxStringBytes != 4096 || MaxSchemaNodes != 4096 || MaxPatternBytes != 512 ||
		MaxPatternInstructions != 1024 || maxSchemaDocumentDepth != 32 || MaxIssues != 16 || MaxDefinitionName != 64 {
		t.Fatal("a limit changed: update the documentation and the contract version")
	}

	schemaErr := func(s string) string {
		_, err := CompileSchema([]byte(s))
		if err == nil {
			t.Fatalf("%s compiled", s)
		}
		return err.Error()
	}
	paramErr := func(p string) string {
		_, err := example.ValidateJSON([]byte(p))
		if err == nil {
			t.Fatalf("%s validated", p)
		}
		return err.Error()
	}
	produced := []string{
		schemaErr(obj(`"mode":{"type":"string","oneOf":[{"const":"a"},{"const":"b"}]}`)),
		schemaErr(obj(`"settings":{"type":"object","properties":{}}`)),
		schemaErr(obj(`"ratio":{"type":"number"}`)),
		schemaErr(obj(`"labels":{"type":"array","items":{"$ref":"https://example.com/label.json"}}`)),
		schemaErr(`{"type":"object","additionalProperties":false,"properties":{"tree":{"$ref":"#/$defs/node"}},
			"$defs":{"node":{"type":"object","additionalProperties":false,"properties":{"children":{"type":"array","items":{"$ref":"#/$defs/node"}}}}}}`),
		schemaErr(obj(`"labels":{"type":"array","items":{"type":"string"},"maxItems":1000}`)),
		schemaErr(obj(`"key":{"type":"string","pattern":"^(?!kube-).*$"}`)),
		paramErr(`{"labels":[{"key":"team","allowedValues":["a"],"values":["b"]}]}`),
		paramErr(`{"labels":[{"key":"team","allowedValues":["a"]},{"key":"Bad Key","allowedValues":["a"]}]}`),
		paramErr(`{"labels":[{"key":"team","allowedValues":["a"]}],"settings":{"minimumReplicas":null}}`),
		paramErr(`{"labels":[{"key":"team","allowedValues":["a"]}],"settings":{"minimumReplicas":1.5}}`),
		paramErr(`{"labels":[{"key":"team","allowedValues":["a"]}],"settings":{"enforce":true,"enforce":false}}`),
		paramErr(`{"settings":{}}`),
	}
	var documented []string
	for _, b := range fenced(sec, "text") {
		documented = append(documented, strings.Split(strings.TrimSuffix(b, "\n"), "\n")...)
	}
	for _, p := range produced {
		if !strings.Contains(sec, p) {
			t.Errorf("the documentation lacks the error\n%s", p)
		}
	}
	for _, d := range documented {
		found := false
		for _, p := range produced {
			found = found || p == d
		}
		if !found {
			t.Errorf("no test produces the documented error\n%s", d)
		}
	}
}
