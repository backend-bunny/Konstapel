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
		schemaErr(obj(`"replicas":{"type":"integer","minimum":1,"default":0}`)),
		schemaErr(obj(`"names":{"type":"array","items":{"type":"string","default":"x"}}`)),
		tooLargeErr(t),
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

// tooLargeErr returns the error of parameters whose defaults make them
// larger than the limit.
func tooLargeErr(t *testing.T) string {
	t.Helper()
	s := mustCompile(t, obj(`"l":{"type":"array","items":{"type":"object","additionalProperties":false,
		"properties":{"s":{"type":"string","default":"`+strings.Repeat("x", 4000)+`"}}}}`))
	_, _, err := s.EffectiveJSON([]byte(`{"l":[` + strings.TrimSuffix(strings.Repeat("{},", 20), ",") + `]}`))
	if err == nil {
		t.Fatal("the effective parameters are not too large")
	}
	return err.Error()
}

// TestDocumentedDefaults keeps the default examples of the bundle guide equal
// to the implementation: each table row gives supplied parameters for the
// example schema and their canonical effective parameters.
func TestDocumentedDefaults(t *testing.T) {
	sec := docSection(t)
	start := strings.Index(sec, "\n### Defaults\n")
	if start < 0 {
		t.Fatal("the guide has no Defaults section")
	}
	sec = sec[start+1:]
	sec = sec[:strings.Index(sec, "\n### ")]
	example := mustCompile(t, fenced(docSection(t), "json")[0])
	rows := 0
	for _, line := range strings.Split(sec, "\n") {
		cells := strings.Split(line, " | ")
		if len(cells) != 2 || !strings.HasPrefix(cells[0], "| `") {
			continue
		}
		supplied := strings.Trim(cells[0], "| `")
		want := strings.Trim(cells[1], "| `")
		eff, enc, err := example.EffectiveJSON([]byte(supplied))
		if err != nil {
			t.Fatalf("%s: %v", supplied, err)
		}
		if string(enc) != want {
			t.Errorf("%s:\ngot  %s\nwant %s", supplied, enc, want)
		}
		if _, again, err := example.Effective(eff); err != nil || string(again) != want {
			t.Errorf("%s: not idempotent: %s (%v)", supplied, again, err)
		}
		rows++
	}
	if rows != 3 {
		t.Fatalf("want 3 default examples, got %d", rows)
	}
}
