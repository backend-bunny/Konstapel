package parameters

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func mustCompile(t *testing.T, schema string) *Schema {
	t.Helper()
	s, err := CompileSchema([]byte(schema))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return s
}

func wantErr(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("got no error, want one containing %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("got %q, want an error containing %q", err, want)
	}
}

// obj wraps property schemas in a closed root object.
func obj(props string) string {
	return `{"type":"object","additionalProperties":false,"properties":{` + props + `}}`
}

func TestStructuredLabelSchema(t *testing.T) {
	raw, err := os.ReadFile("testdata/structured-labels.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := CompileSchema(raw)
	if err != nil {
		t.Fatal(err)
	}
	ok := `{"labels":[{"key":"team","allowedValues":["platform","payments"]},{"key":"app.kubernetes.io/name","allowedValues":["web"]}],
		"settings":{"allowedTeams":[],"enforce":false,"minimumReplicas":0}}`
	// minimumReplicas 0 is below the minimum: explicit zero is validated as supplied.
	_, err = s.ValidateJSON([]byte(ok))
	wantErr(t, err, "parameters /settings/minimumReplicas: 0 is less than the minimum 1")

	good := `{"labels":[{"key":"team","allowedValues":["platform","payments"]}],"settings":{"allowedTeams":[],"enforce":false}}`
	if _, err := s.ValidateJSON([]byte(good)); err != nil {
		t.Fatal(err)
	}

	cases := map[string]struct{ params, want string }{
		"invalid nested key": {`{"labels":[{"key":"team","allowedValues":["a"]},{"key":"Bad Key","allowedValues":["a"]}]}`,
			`parameters /labels/1/key: "Bad Key" does not match the pattern "^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$"`},
		"unknown nested property": {`{"labels":[{"key":"team","allowedValues":["a"],"values":["b"]}]}`,
			`parameters /labels/0: property "values" is not declared; declared properties: "allowedValues", "key"`},
		"missing nested required": {`{"labels":[{"key":"team"}]}`,
			`parameters /labels/0: required property "allowedValues" is missing`},
		"empty nested array": {`{"labels":[{"key":"team","allowedValues":[]}]}`,
			`parameters /labels/0/allowedValues: the array has 0 items, fewer than minItems 1`},
		"duplicate items": {`{"labels":[{"key":"team","allowedValues":["a","b","a"]}]}`,
			`parameters /labels/0/allowedValues: items 0 and 2 are equal; uniqueItems refuses duplicates`},
		"duplicate objects": {`{"labels":[{"key":"t","allowedValues":["a"]},{"allowedValues":["a"],"key":"t"}]}`,
			`parameters /labels: items 0 and 1 are equal`},
		"enum": {`{"labels":[{"key":"t","allowedValues":["a"]}],"settings":{"allowedTeams":["platform","finance"]}}`,
			`parameters /settings/allowedTeams/1: "finance" is not one of the allowed values "platform", "payments", "search"`},
		"wrong type": {`{"labels":[{"key":"t","allowedValues":["a"]}],"settings":{"enforce":"yes"}}`,
			`parameters /settings/enforce: expected a boolean, got string "yes"`},
		"object expected":       {`{"labels":{"key":"t"}}`, `parameters /labels: expected an array, got an object`},
		"missing root required": {`{}`, `parameters (root): required property "labels" is missing`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := s.ValidateJSON([]byte(tc.params))
			wantErr(t, err, tc.want)
		})
	}
}

func TestSchemaSubset(t *testing.T) {
	cases := map[string]struct{ schema, want string }{
		// Unknown and unsupported keywords are refused, not ignored.
		"oneOf": {obj(`"a":{"type":"string","oneOf":[{"const":"x"}]}`),
			`parameter schema /properties/a/oneOf: keyword "oneOf" is not supported by konstapel.policy.parameters/v1; keywords for type string are const, default, description, enum, examples, maxLength, minLength, pattern, title, type`},
		"allOf":              {obj(`"a":{"type":"string","allOf":[]}`), `keyword "allOf" is not supported`},
		"anyOf":              {obj(`"a":{"type":"string","anyOf":[]}`), `keyword "anyOf" is not supported`},
		"not":                {obj(`"a":{"type":"string","not":{}}`), `keyword "not" is not supported`},
		"if":                 {obj(`"a":{"type":"string","if":{},"then":{}}`), `keyword "if" is not supported`},
		"format":             {obj(`"a":{"type":"string","format":"email"}`), `keyword "format" is not supported`},
		"exclusiveMinimum":   {obj(`"a":{"type":"integer","exclusiveMinimum":1}`), `keyword "exclusiveMinimum" is not supported`},
		"multipleOf":         {obj(`"a":{"type":"integer","multipleOf":2}`), `keyword "multipleOf" is not supported`},
		"patternProperties":  {`{"type":"object","additionalProperties":false,"properties":{},"patternProperties":{}}`, `keyword "patternProperties" is not supported`},
		"propertyNames":      {`{"type":"object","additionalProperties":false,"properties":{},"propertyNames":{}}`, `keyword "propertyNames" is not supported`},
		"dependentRequired":  {`{"type":"object","additionalProperties":false,"properties":{},"dependentRequired":{}}`, `keyword "dependentRequired" is not supported`},
		"prefixItems":        {obj(`"a":{"type":"array","items":{"type":"string"},"prefixItems":[]}`), `keyword "prefixItems" is not supported`},
		"contains":           {obj(`"a":{"type":"array","items":{"type":"string"},"contains":{}}`), `keyword "contains" is not supported`},
		"$id":                {`{"$id":"https://example.com/s","type":"object","additionalProperties":false,"properties":{}}`, `keyword "$id" is not supported`},
		"$anchor":            {obj(`"a":{"type":"string","$anchor":"x"}`), `keyword "$anchor" is not supported`},
		"$comment":           {obj(`"a":{"type":"string","$comment":"x"}`), `keyword "$comment" is not supported`},
		"misspelled keyword": {obj(`"a":{"type":"string","maxlength":3}`), `keyword "maxlength" is not supported`},
		"keyword of wrong type": {obj(`"a":{"type":"integer","pattern":"^x$"}`),
			`parameter schema /properties/a/pattern: keyword "pattern" does not apply to type integer; keywords for type integer are const, default, description, enum, examples, maximum, minimum, title, type`},
		"enum on object":      {obj(`"a":{"type":"object","additionalProperties":false,"properties":{},"enum":[{}]}`), `keyword "enum" does not apply to type object`},
		"nested $defs":        {obj(`"a":{"type":"string","$defs":{}}`), `parameter schema /properties/a/$defs: $defs is allowed only at the root of the schema`},
		"nested $schema":      {obj(`"a":{"type":"string","$schema":"https://json-schema.org/draft/2020-12/schema"}`), `$schema is allowed only at the root`},
		"other dialect":       {`{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","additionalProperties":false,"properties":{}}`, `parameter schema /$schema: $schema must be "https://json-schema.org/draft/2020-12/schema"`},
		"boolean schema":      {obj(`"a":true`), `parameter schema /properties/a: a property must be a schema object; boolean schemas are not supported`},
		"empty property name": {obj(`"":{"type":"string"}`), `a property name must not be empty`},

		// Types.
		"no type":     {obj(`"a":{"minLength":1}`), `parameter schema /properties/a: type is required; use one of object, array, string, integer, boolean, or a $ref`},
		"number":      {obj(`"a":{"type":"number"}`), `parameter schema /properties/a/type: type "number" is not supported; use "integer": konstapel.policy.parameters/v1 has no floating-point numbers`},
		"null":        {obj(`"a":{"type":"null"}`), `type "null" is not supported`},
		"type list":   {obj(`"a":{"type":["string","null"]}`), `type must be one type name, not a list`},
		"root string": {`{"type":"string"}`, `parameter schema (root): the root schema must declare type object, not string`},
		"root array":  {`[]`, `a parameter schema must be a JSON object, not an array`},
		"root ref":    {`{"$ref":"#/$defs/a","$defs":{"a":{"type":"string"}}}`, `the root schema must declare type object; it cannot be a $ref`},

		// Closed objects and homogeneous arrays.
		"open object": {`{"type":"object","properties":{}}`,
			`parameter schema (root): an object schema must declare "additionalProperties": false; objects are closed in konstapel.policy.parameters/v1`},
		"additionalProperties true":   {`{"type":"object","additionalProperties":true,"properties":{}}`, `additionalProperties must be false`},
		"additionalProperties schema": {`{"type":"object","additionalProperties":{"type":"string"},"properties":{}}`, `additionalProperties must be false`},
		"no properties":               {`{"type":"object","additionalProperties":false}`, `an object schema must declare properties`},
		"required undeclared": {`{"type":"object","additionalProperties":false,"properties":{"a":{"type":"string"}},"required":["b"]}`,
			`parameter schema /required/0: required names "b", which properties does not declare`},
		"required twice":   {`{"type":"object","additionalProperties":false,"properties":{"a":{"type":"string"}},"required":["a","a"]}`, `required lists "a" more than once`},
		"no items":         {obj(`"a":{"type":"array"}`), `parameter schema /properties/a: an array schema must declare items`},
		"tuple items":      {obj(`"a":{"type":"array","items":[{"type":"string"}]}`), `items must be one schema object; tuple and boolean schemas are not supported`},
		"boolean items":    {obj(`"a":{"type":"array","items":true}`), `items must be one schema object`},
		"uniqueItems type": {obj(`"a":{"type":"array","items":{"type":"string"},"uniqueItems":1}`), `uniqueItems must be a boolean`},

		// Bounds narrow the hard limits and must be satisfiable.
		"maxItems widens":    {obj(`"a":{"type":"array","items":{"type":"string"},"maxItems":257}`), `parameter schema /properties/a/maxItems: maxItems 257 is more than the limit of 256 in konstapel.policy.parameters/v1; a schema can only narrow a limit`},
		"maxLength widens":   {obj(`"a":{"type":"string","maxLength":4097}`), `maxLength 4097 is more than the limit of 4096`},
		"negative minLength": {obj(`"a":{"type":"string","minLength":-1}`), `minLength must not be negative`},
		"minItems > maxItems": {obj(`"a":{"type":"array","items":{"type":"string"},"minItems":3,"maxItems":2}`),
			`minItems 3 is more than maxItems 2; no array can match`},
		"minLength > maxLength": {obj(`"a":{"type":"string","minLength":3,"maxLength":2}`), `minLength 3 is more than maxLength 2`},
		"minimum > maximum":     {obj(`"a":{"type":"integer","minimum":3,"maximum":2}`), `minimum 3 is more than maximum 2; no integer can match`},
		"fractional minimum":    {obj(`"a":{"type":"integer","minimum":1.5}`), `parameter schema /properties/a/minimum: number 1.5 is not an integer`},
		"string maximum":        {obj(`"a":{"type":"integer","maximum":"3"}`), `maximum must be an integer`},

		// enum and const.
		"empty enum":         {obj(`"a":{"type":"string","enum":[]}`), `enum must be an array with at least one value`},
		"enum wrong type":    {obj(`"a":{"type":"string","enum":["x",3]}`), `parameter schema /properties/a/enum/1: expected a string, got integer 3`},
		"enum twice":         {obj(`"a":{"type":"integer","enum":[1,2,1]}`), `parameter schema /properties/a/enum/2: enum lists 1 more than once`},
		"enum out of bounds": {obj(`"a":{"type":"integer","maximum":5,"enum":[1,9]}`), `parameter schema /properties/a/enum/1: 9 is more than the maximum 5`},
		"enum vs pattern":    {obj(`"a":{"type":"string","pattern":"^a","enum":["ab","b"]}`), `/properties/a/enum/1: "b" does not match the pattern "^a"`},
		"enum and const":     {obj(`"a":{"type":"string","enum":["x"],"const":"x"}`), `declare either enum or const, not both`},
		"const wrong type":   {obj(`"a":{"type":"boolean","const":"true"}`), `parameter schema /properties/a/const: expected a boolean, got string "true"`},
		"null in enum":       {obj(`"a":{"type":"string","enum":["x",null]}`), `parameter schema /properties/a/enum/1: null is not allowed`},
		"null default":       {obj(`"a":{"type":"string","default":null}`), `parameter schema /properties/a/default: null is not allowed`},
		"title type":         {obj(`"a":{"type":"string","title":3}`), `title must be a string`},
		"examples type":      {obj(`"a":{"type":"string","examples":"x"}`), `examples must be an array of values`},

		// Duplicate members.
		"duplicate keyword":  {`{"type":"object","type":"object","additionalProperties":false,"properties":{}}`, `parameter schema (root): duplicate member "type"`},
		"duplicate property": {obj(`"a":{"type":"string"},"a":{"type":"integer"}`), `parameter schema /properties: duplicate member "a"`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := CompileSchema([]byte(tc.schema))
			wantErr(t, err, tc.want)
			var pe *Error
			if !errors.As(err, &pe) || pe.Source != SourceSchema {
				t.Fatalf("got %T %v, want a schema *Error", err, err)
			}
		})
	}
}

func TestSupportedSchemaCompiles(t *testing.T) {
	s := mustCompile(t, `{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"title": "t", "description": "d", "examples": [{"a": "x"}],
		"type": "object", "additionalProperties": false, "required": ["a"],
		"properties": {
			"a": {"type": "string", "minLength": 0, "maxLength": 4096, "pattern": "x", "default": "x"},
			"b": {"type": "integer", "minimum": -9223372036854775808, "maximum": 9223372036854775807, "enum": [-9223372036854775808, 0, 9223372036854775807]},
			"c": {"type": "boolean", "const": true},
			"d": {"type": "array", "items": {"type": "string"}, "minItems": 0, "maxItems": 256, "uniqueItems": false},
			"e": {"type": "object", "additionalProperties": false, "properties": {}}
		}
	}`)
	if s.Nodes() != 7 {
		t.Fatalf("nodes = %d, want 7", s.Nodes())
	}
}

func TestIntegers(t *testing.T) {
	s := mustCompile(t, obj(`"i":{"type":"integer"},"r":{"type":"integer","minimum":-5,"maximum":5}`))
	for _, tc := range []struct{ params, want string }{
		{`{"i":9223372036854775807}`, ""},
		{`{"i":-9223372036854775808}`, ""},
		{`{"i":0}`, ""},
		{`{"i":-0}`, ""},
		{`{"r":-5}`, ""},
		{`{"r":5}`, ""},
		{`{"r":-6}`, `parameters /r: -6 is less than the minimum -5`},
		{`{"r":6}`, `parameters /r: 6 is more than the maximum 5`},
		{`{"i":9223372036854775808}`, `parameters /i: integer 9223372036854775808 is outside the signed 64-bit range`},
		{`{"i":-9223372036854775809}`, `integer -9223372036854775809 is outside the signed 64-bit range`},
		{`{"i":1.0}`, `parameters /i: number 1.0 is not an integer; konstapel.policy.parameters/v1 supports only integers`},
		{`{"i":1e3}`, `number 1e3 is not an integer`},
		{`{"i":1E0}`, `number 1E0 is not an integer`},
		{`{"i":0.5}`, `number 0.5 is not an integer`},
		{`{"i":"1"}`, `parameters /i: expected an integer, got string "1"`},
		{`{"i":true}`, `expected an integer, got boolean true`},
		{`{"i":01}`, `invalid JSON`},
	} {
		_, err := s.ValidateJSON([]byte(tc.params))
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.params, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", tc.params, err, tc.want)
		}
	}
	// Validate refuses values outside the value model, such as float64.
	wantErr(t, s.Validate(map[string]any{"i": float64(1)}), "expected an integer, got an unsupported Go type float64")
	wantErr(t, s.Validate(map[string]any{"i": nil}), "expected an integer, got a null")
	wantErr(t, s.Validate(map[string]any{"i": int(1)}), "unsupported Go type int")
}

func TestPatterns(t *testing.T) {
	s := mustCompile(t, obj(`"p":{"type":"string","pattern":"[0-9]+"},"a":{"type":"string","pattern":"^[a-z]{2,4}$"}`))
	for params, want := range map[string]string{
		`{"p":"abc123def"}`: "", // unanchored, as in JSON Schema
		`{"p":"abc"}`:       `parameters /p: "abc" does not match the pattern "[0-9]+"`,
		`{"a":"abcd"}`:      "",
		`{"a":"abcde"}`:     `does not match the pattern "^[a-z]{2,4}$"`,
		`{"a":"ab\ncd"}`:    `does not match`,
	} {
		_, err := s.ValidateJSON([]byte(params))
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: got %v, want %q", params, err, want)
		}
	}
	for name, tc := range map[string]struct{ pattern, want string }{
		"lookahead":     {`^(?=a)`, `the pattern is not valid Go RE2 syntax (lookaround and backreferences are not supported)`},
		"lookbehind":    {`(?<!a)b`, `not valid Go RE2 syntax`},
		"backreference": {`(a)\\1`, `not valid Go RE2 syntax`},
		"unbalanced":    {`(a`, `not valid Go RE2 syntax`},
		"too long":      {strings.Repeat("a", MaxPatternBytes+1), `the pattern is 513 bytes, more than the limit of 512`},
		"too large":     {`a{1000}b{100}`, `the pattern compiles to 1102 RE2 instructions, more than the limit of 1024`},
		"nested repeat": {`((a{100}){100}){100}`, `invalid repeat count`},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := CompileSchema([]byte(obj(`"p":{"type":"string","pattern":"` + tc.pattern + `"}`)))
			wantErr(t, err, tc.want)
		})
	}
	// The limits themselves are accepted.
	mustCompile(t, obj(`"p":{"type":"string","pattern":"`+strings.Repeat("a", MaxPatternBytes)+`"}`))
	mustCompile(t, obj(`"p":{"type":"string","pattern":"[a-z]{1000}"}`)) // 1002 instructions
}

func TestReferences(t *testing.T) {
	// A definition used at several places is expanded at each.
	s := mustCompile(t, `{"type":"object","additionalProperties":false,
		"properties":{"a":{"$ref":"#/$defs/pair"},"b":{"$ref":"#/$defs/pair","description":"b","default":{"x":"1"}},
			"c":{"type":"array","items":{"$ref":"#/$defs/name"}}},
		"$defs":{"name":{"type":"string","minLength":1},
			"pair":{"type":"object","additionalProperties":false,"properties":{"x":{"$ref":"#/$defs/name"},"y":{"$ref":"#/$defs/name"}}},
			"unused":{"type":"boolean"}}}`)
	if s.Nodes() != 9 { // root, a, a.x, a.y, b, b.x, b.y, c, c.items
		t.Fatalf("nodes = %d, want 9", s.Nodes())
	}
	b := s.root.properties["b"]
	if !b.hasDefault || b.description != "b" || s.root.properties["a"].hasDefault {
		t.Fatal("reference-site annotations must apply only to their site")
	}
	_, err := s.ValidateJSON([]byte(`{"a":{"x":""},"c":["ok",""]}`))
	wantErr(t, err, `parameters /a/x: "" has 0 characters, fewer than minLength 1`)
	wantErr(t, err, `parameters /c/1: "" has 0 characters`)

	for name, tc := range map[string]struct{ schema, want string }{
		"remote": {obj(`"a":{"$ref":"https://example.com/schema.json"}`),
			`parameter schema /properties/a/$ref: remote reference "https://example.com/schema.json" is not allowed; copy the schema into $defs and use "#/$defs/<name>"`},
		"relative file": {obj(`"a":{"$ref":"defs.json#/$defs/a"}`), `remote reference "defs.json#/$defs/a" is not allowed`},
		"other pointer": {obj(`"a":{"$ref":"#/properties/b"},"b":{"type":"string"}`), `reference "#/properties/b" is not supported; use "#/$defs/<name>"`},
		"root pointer":  {obj(`"a":{"$ref":"#"}`), `reference "#" is not supported`},
		"anchor":        {obj(`"a":{"$ref":"#name"}`), `reference "#name" is not supported`},
		"missing":       {obj(`"a":{"$ref":"#/$defs/none"}`), `parameter schema /properties/a/$ref: reference "#/$defs/none" names no definition in $defs`},
		"sibling constraint": {`{"type":"object","additionalProperties":false,"properties":{"a":{"$ref":"#/$defs/s","maxLength":3}},"$defs":{"s":{"type":"string"}}}`,
			`parameter schema /properties/a/maxLength: keyword "maxLength" is not allowed beside $ref; only default, description, examples, title are, so put constraints in the definition`},
		"two defaults": {`{"type":"object","additionalProperties":false,"properties":{"a":{"$ref":"#/$defs/s","default":"y"}},"$defs":{"s":{"type":"string","default":"x"}}}`,
			`default is declared both here and in the definition "#/$defs/s"`},
		"self": {`{"type":"object","additionalProperties":false,"properties":{"a":{"$ref":"#/$defs/node"}},
			"$defs":{"node":{"type":"object","additionalProperties":false,"properties":{"child":{"$ref":"#/$defs/node"}}}}}`,
			`parameter schema /$defs/node: recursive reference #/$defs/node -> #/$defs/node; konstapel.policy.parameters/v1 refuses recursive schemas`},
		"indirect": {`{"type":"object","additionalProperties":false,"properties":{},
			"$defs":{"a":{"type":"array","items":{"$ref":"#/$defs/b"}},"b":{"type":"array","items":{"$ref":"#/$defs/c"}},"c":{"type":"array","items":{"$ref":"#/$defs/a"}}}}`,
			`recursive reference #/$defs/a -> #/$defs/b -> #/$defs/c -> #/$defs/a`},
		"bad name":        {`{"type":"object","additionalProperties":false,"properties":{},"$defs":{"a/b":{"type":"string"}}}`, `parameter schema /$defs/a~1b: definition name "a/b" must match`},
		"long name":       {`{"type":"object","additionalProperties":false,"properties":{},"$defs":{"` + strings.Repeat("a", 65) + `":{"type":"string"}}}`, `have at most 64 bytes`},
		"unused invalid":  {`{"type":"object","additionalProperties":false,"properties":{},"$defs":{"x":{"type":"string","oneOf":[]}}}`, `parameter schema /$defs/x/oneOf: keyword "oneOf" is not supported`},
		"defs not object": {`{"type":"object","additionalProperties":false,"properties":{},"$defs":[]}`, `$defs must be an object of named schemas`},
		"boolean def":     {`{"type":"object","additionalProperties":false,"properties":{},"$defs":{"x":true}}`, `a definition must be a schema object`},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := CompileSchema([]byte(tc.schema))
			wantErr(t, err, tc.want)
		})
	}
}

// chain returns a schema whose root property x is levels nested arrays,
// each level a separate definition.
func chain(levels int) string {
	var b strings.Builder
	b.WriteString(`{"type":"object","additionalProperties":false,"properties":{"x":{"$ref":"#/$defs/d0"}},"$defs":{`)
	for i := 0; i < levels; i++ {
		fmt.Fprintf(&b, `"d%d":{"type":"array","items":{"$ref":"#/$defs/d%d"}},`, i, i+1)
	}
	fmt.Fprintf(&b, `"d%d":{"type":"string"}}}`, levels)
	return b.String()
}

func TestExpansionBudget(t *testing.T) {
	// Nested fan-out: two small definitions of 128 properties each expand
	// to 1 + 128*(1+128) nodes. The walk stops at the budget; it never
	// builds the expanded tree.
	var w strings.Builder
	for i := 0; i < 128; i++ {
		if i > 0 {
			w.WriteByte(',')
		}
		fmt.Fprintf(&w, `"p%d":{"$ref":"#/$defs/NEXT"}`, i)
	}
	fan := `{"type":"object","additionalProperties":false,"properties":` +
		`{"x":{"$ref":"#/$defs/w0"}},"$defs":{` +
		`"w0":{"type":"object","additionalProperties":false,"properties":{` + strings.ReplaceAll(w.String(), "NEXT", "w1") + `}},` +
		`"w1":{"type":"object","additionalProperties":false,"properties":{` + strings.ReplaceAll(w.String(), "NEXT", "s") + `}},` +
		`"s":{"type":"string"}}}`
	_, err := CompileSchema([]byte(fan))
	wantErr(t, err, `the schema has more than 4096 nodes after $ref expansion`)

	// Flat fan-out: 8 references to a definition with 128 properties each
	// referencing a 4-property object is 8*(1+128*5) > 4096.
	var p strings.Builder
	for i := 0; i < 128; i++ {
		if i > 0 {
			p.WriteByte(',')
		}
		fmt.Fprintf(&p, `"p%d":{"$ref":"#/$defs/leaf"}`, i)
	}
	big := `{"type":"object","additionalProperties":false,"properties":{"a":{"$ref":"#/$defs/wide"},"b":{"$ref":"#/$defs/wide"},"c":{"$ref":"#/$defs/wide"},"d":{"$ref":"#/$defs/wide"},"e":{"$ref":"#/$defs/wide"},"f":{"$ref":"#/$defs/wide"},"g":{"$ref":"#/$defs/wide"},"h":{"$ref":"#/$defs/wide"}},
		"$defs":{"wide":{"type":"object","additionalProperties":false,"properties":{` + p.String() + `}},
		"leaf":{"type":"object","additionalProperties":false,"properties":{"w":{"type":"string"},"x":{"type":"string"},"y":{"type":"string"},"z":{"type":"string"}}}}}`
	_, err = CompileSchema([]byte(big))
	wantErr(t, err, `parameter schema (root): the schema has more than 4096 nodes after $ref expansion; use fewer or smaller references`)

	// Six references expand to 1 + 6*(1+128*5) = 3847 nodes: accepted.
	small := strings.Replace(big, `,"g":{"$ref":"#/$defs/wide"},"h":{"$ref":"#/$defs/wide"}`, "", 1)
	if s := mustCompile(t, small); s.Nodes() != 3847 {
		t.Fatalf("nodes = %d, want 3847", s.Nodes())
	}
}

func TestDepth(t *testing.T) {
	// nest returns a schema with depth nested arrays below the root object.
	nest := func(depth int) string {
		inner := `{"type":"string"}`
		for i := 0; i < depth; i++ {
			inner = `{"type":"array","items":` + inner + `}`
		}
		return obj(`"a":` + inner)
	}
	mustCompile(t, nest(MaxDepth-1)) // root object + 7 arrays = 8
	_, err := CompileSchema([]byte(nest(MaxDepth)))
	wantErr(t, err, `parameter schema /properties/a/items/items/items/items/items/items/items: a value here has nesting depth 9, more than the limit of 8`)

	// Depth through references is counted after expansion.
	_, err = CompileSchema([]byte(chain(MaxDepth)))
	wantErr(t, err, `nesting depth 9, more than the limit of 8 ($ref expansion included)`)
	mustCompile(t, chain(MaxDepth-1))

	// Parameter documents are refused at depth 9 while they are decoded.
	_, err = DecodeParameters([]byte(`{"a":[[[[[[[["x"]]]]]]]]}`))
	wantErr(t, err, `parameters /a/0/0/0/0/0/0/0: nesting depth 9 is more than the limit of 8`)
	if _, err := DecodeParameters([]byte(`{"a":[[[[[[["x"]]]]]]]}`)); err != nil {
		t.Fatal(err)
	}
	// A schema document deeper than the document bound is refused while it
	// is decoded, before any recursion over it.
	_, err = CompileSchema([]byte(strings.Repeat(`{"a":`, 40) + `1` + strings.Repeat(`}`, 40)))
	wantErr(t, err, `nesting depth 33 is more than the limit of 32`)
}

func TestSizeLimits(t *testing.T) {
	str := obj(`"s":{"type":"string"},"l":{"type":"array","items":{"type":"integer"}}`)
	s := mustCompile(t, str)

	// Strings: 4096 bytes accepted, 4097 refused; multi-byte characters count as bytes.
	if _, err := s.ValidateJSON([]byte(`{"s":"` + strings.Repeat("a", MaxStringBytes) + `"}`)); err != nil {
		t.Fatal(err)
	}
	_, err := s.ValidateJSON([]byte(`{"s":"` + strings.Repeat("a", MaxStringBytes+1) + `"}`))
	wantErr(t, err, `parameters /s: the string is 4097 bytes, more than the limit of 4096`)
	_, err = s.ValidateJSON([]byte(`{"s":"` + strings.Repeat("é", MaxStringBytes/2+1) + `"}`))
	wantErr(t, err, `the string is 4098 bytes`)
	_, err = s.ValidateJSON([]byte(`{"` + strings.Repeat("k", MaxStringBytes+1) + `":1}`))
	wantErr(t, err, `a member name is 4097 bytes, more than the limit of 4096`)

	// Arrays: 256 items accepted, 257 refused while decoding.
	items := func(n int) string { return `{"l":[` + strings.TrimSuffix(strings.Repeat("1,", n), ",") + `]}` }
	if _, err := s.ValidateJSON([]byte(items(MaxItems))); err != nil {
		t.Fatal(err)
	}
	_, err = s.ValidateJSON([]byte(items(MaxItems + 1)))
	wantErr(t, err, `parameters /l: the array has more than 256 items`)
	// Validate checks the limit too, for values that were not decoded here.
	wantErr(t, s.Validate(map[string]any{"l": make([]any, MaxItems+1)}), `the array has 257 items, more than the limit of 256`)
	wantErr(t, s.Validate(map[string]any{"s": strings.Repeat("a", MaxStringBytes+1)}), `is 4097 bytes, more than the limit of 4096`)
	wantErr(t, s.Validate(map[string]any{"s": "\xff"}), `parameters /s: the string is not valid UTF-8 at byte offset 0 (the value is not shown)`)

	// Objects: 128 members accepted, 129 refused.
	members := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `"p%d":{"type":"boolean"}`, i)
		}
		return b.String()
	}
	mustCompile(t, obj(members(MaxProperties)))
	_, err = CompileSchema([]byte(obj(members(MaxProperties + 1))))
	wantErr(t, err, `parameter schema /properties: the object has more than 128 members`)

	// Documents: 64 KiB, whitespace included.
	pad := func(n int) []byte { return []byte(`{}` + strings.Repeat(" ", n-2)) }
	if _, err := DecodeParameters(pad(MaxParameterBytes)); err != nil {
		t.Fatal(err)
	}
	_, err = DecodeParameters(pad(MaxParameterBytes + 1))
	wantErr(t, err, `parameters (root): the document is 65537 bytes, more than the limit of 65536`)
	ws := []byte(obj(`"s":{"type":"string"}`))
	ws = append(ws, []byte(strings.Repeat(" ", MaxSchemaBytes-len(ws)))...)
	mustCompile(t, string(ws))
	_, err = CompileSchema(append(ws, ' '))
	wantErr(t, err, `parameter schema (root): the document is 65537 bytes, more than the limit of 65536`)
}

func TestDecodeParameters(t *testing.T) {
	for raw, want := range map[string]string{
		`{"a":1,"a":2}`:           `parameters (root): duplicate member "a"`,
		`{"a":{"b":1,"b":1}}`:     `parameters /a: duplicate member "b"`,
		`{"a":[{"b":1},{"b":1}]}`: ``,
		`{"a":null}`:              `parameters /a: null is not allowed; omit an optional property instead`,
		`{"a":[1,null]}`:          `parameters /a/1: null is not allowed`,
		`null`:                    `null is not allowed`,
		`[]`:                      `parameters (root): the parameters must be a JSON object, not an array`,
		`"x"`:                     `the parameters must be a JSON object, not a string`,
		`{} {}`:                   `unexpected data after the JSON value`,
		`{}x`:                     `unexpected data after the JSON value`,
		`{"a":1`:                  `invalid JSON`,
		`{"a":tru}`:               `invalid JSON`,
		``:                        `invalid JSON: unexpected end of the document`,
		"{\"a\":\"\xff\"}":        `the document is not valid UTF-8`,
		`{"a":"\ud800"}`:          `escaped UTF-16 surrogate \uD800 has no pair`,
		`{"a":"\udc00"}`:          `escaped UTF-16 surrogate \uDC00 has no pair`,
		`{"a":"\ud800A"}`:         `has no pair`,
		`{"a":"😀"}`:               ``,
		`{"a":"\\ud800"}`:         ``, // an escaped backslash, not an escape
		`{"a/b~c":1}`:             ``,
	} {
		m, err := DecodeParameters([]byte(raw))
		if want == "" {
			if err != nil {
				t.Errorf("%s: %v", raw, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v %v, want %q", raw, m, err, want)
		}
	}
	m, err := DecodeParameters([]byte(`{"a":"😀","n":-3,"b":false,"l":[]}`))
	if err != nil || m["a"] != "😀" || m["n"] != int64(-3) || m["b"] != false || len(m["l"].([]any)) != 0 {
		t.Fatalf("got %#v, %v", m, err)
	}
	// Pointers escape "~" and "/".
	s := mustCompile(t, obj(`"a/b~c":{"type":"integer"}`))
	_, err = s.ValidateJSON([]byte(`{"a/b~c":"x"}`))
	wantErr(t, err, `parameters /a~1b~0c: expected an integer`)
}

func TestUnknownProperties(t *testing.T) {
	s := mustCompile(t, obj(`"a":{"type":"string"},"b":{"type":"object","additionalProperties":false,"properties":{}}`))
	_, err := s.ValidateJSON([]byte(`{"c":1,"a":"x","b":{"z":true}}`))
	wantErr(t, err, "parameters (root): property \"c\" is not declared; declared properties: \"a\", \"b\"\nparameters /b: property \"z\" is not declared; declared properties: none")
}

func TestDeterministicErrors(t *testing.T) {
	// Many problems in many maps: the message must not depend on map order.
	schema := obj(`"z":{"type":"string","oneOf":[]},"y":{"type":"number"},"x":{"type":"integer","pattern":"a"},"w":{"$ref":"#/elsewhere"},"v":{"type":"array"}`)
	params := `{"q":1,"p":2,"o":3,"a":{"z":1}}`
	ps := mustCompile(t, obj(`"a":{"type":"object","additionalProperties":false,"properties":{"m":{"type":"string"},"n":{"type":"string"}},"required":["n","m"]}`))
	var firstS, firstP string
	for i := 0; i < 50; i++ {
		_, err := CompileSchema([]byte(schema))
		_, perr := ps.ValidateJSON([]byte(params))
		if i == 0 {
			firstS, firstP = err.Error(), perr.Error()
			continue
		}
		if err.Error() != firstS || perr.Error() != firstP {
			t.Fatalf("errors differ between runs:\n%s\n%s", firstS, err)
		}
	}
	want := `parameter schema /properties/v: an array schema must declare items: arrays are homogeneous in konstapel.policy.parameters/v1
parameter schema /properties/w/$ref: reference "#/elsewhere" is not supported; use "#/$defs/<name>"
parameter schema /properties/x/pattern: keyword "pattern" does not apply to type integer`
	if !strings.HasPrefix(firstS, want) {
		t.Fatalf("got\n%s\nwant prefix\n%s", firstS, want)
	}
	wantP := `parameters (root): property "o" is not declared; declared properties: "a"
parameters (root): property "p" is not declared; declared properties: "a"
parameters (root): property "q" is not declared; declared properties: "a"
parameters /a: property "z" is not declared; declared properties: "m", "n"
parameters /a: required property "m" is missing
parameters /a: required property "n" is missing`
	if firstP != wantP {
		t.Fatalf("got\n%s\nwant\n%s", firstP, wantP)
	}
}

func TestIssueLimit(t *testing.T) {
	s := mustCompile(t, obj(`"l":{"type":"array","items":{"type":"integer","maximum":0}}`))
	_, err := s.ValidateJSON([]byte(`{"l":[` + strings.TrimSuffix(strings.Repeat("1,", 100), ",") + `]}`))
	var pe *Error
	if !errors.As(err, &pe) || len(pe.Issues) != MaxIssues || !pe.Omitted {
		t.Fatalf("got %v", err)
	}
	wantErr(t, err, "parameters: more than 16 problems; fix these and check again")
	if pe.Issues[15].Path != "/l/15" {
		t.Fatalf("last issue at %s", pe.Issues[15].Path)
	}
}

// FuzzCompileSchema checks that no schema panics, that compilation is
// deterministic, and that a compiled schema validates any decoded value
// without panic.
func FuzzCompileSchema(f *testing.F) {
	raw, _ := os.ReadFile("testdata/structured-labels.json")
	f.Add(raw, []byte(`{"labels":[{"key":"a","allowedValues":["b"]}]}`))
	f.Add([]byte(chain(3)), []byte(`{"x":[[["s"]]]}`))
	f.Add([]byte(obj(`"a":{"$ref":"#/$defs/x"}`)), []byte(`{}`))
	f.Add([]byte(obj(`"o":{"type":"object","additionalProperties":false,"default":{},"properties":{"l":{"type":"array","default":[{}],
		"items":{"type":"object","additionalProperties":false,"properties":{"b":{"type":"boolean","default":true}}}}}}`)), []byte(`{"o":{"l":[{},{"b":false}]}}`))
	f.Add([]byte(`{"type":"object","additionalProperties":false,"properties":{"p":{"type":"string","pattern":"(a|b)*c"}}}`), []byte(`{"p":"ababc"}`))
	f.Fuzz(func(t *testing.T, schema, params []byte) {
		s, err := CompileSchema(schema)
		_, err2 := CompileSchema(schema)
		if (err == nil) != (err2 == nil) || err != nil && err.Error() != err2.Error() {
			t.Fatalf("nondeterministic: %v / %v", err, err2)
		}
		if err != nil {
			return
		}
		if s.Nodes() > MaxSchemaNodes {
			t.Fatalf("nodes %d", s.Nodes())
		}
		_, _ = s.ValidateJSON(params)
		in, err := DecodeParameters(params)
		if err != nil {
			return
		}
		before := clone(in)
		eff, enc, err := s.Effective(in)
		if !equal(in, before) {
			t.Fatal("Effective changed its input")
		}
		if err != nil {
			return
		}
		if len(enc) > MaxParameterBytes || s.Validate(eff) != nil {
			t.Fatalf("invalid effective value %s", enc)
		}
		_, enc2, err := s.Effective(eff)
		if err != nil || string(enc2) != string(enc) {
			t.Fatalf("not idempotent: %s / %s (%v)", enc, enc2, err)
		}
		if back, err := DecodeParameters(enc); err != nil || !equal(back, eff) {
			t.Fatalf("canonical round trip: %v", err)
		}
	})
}
