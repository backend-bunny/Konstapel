package parameters

import (
	"os"
	"strings"
	"testing"
)

func mustEffective(t *testing.T, s *Schema, params string) string {
	t.Helper()
	_, enc, err := s.EffectiveJSON([]byte(params))
	if err != nil {
		t.Fatalf("effective %s: %v", params, err)
	}
	return string(enc)
}

func structuredLabels(t *testing.T) *Schema {
	t.Helper()
	raw, err := os.ReadFile("testdata/structured-labels.json")
	if err != nil {
		t.Fatal(err)
	}
	return mustCompile(t, string(raw))
}

const oneLabel = `"labels":[{"allowedValues":["web"],"key":"app"}]`

func TestNestedDefaults(t *testing.T) {
	s := structuredLabels(t)
	for name, tc := range map[string]struct{ params, want string }{
		// The spec scenario: allowedTeams keeps only the supplied entries.
		"nested default": {`{` + oneLabel + `,"settings":{"allowedTeams":["search"]}}`,
			`{` + oneLabel + `,"settings":{"allowedTeams":["search"],"enforce":true,"minimumReplicas":2}}`},
		// settings has its own default {}; its properties then get theirs.
		"absent object with default": {`{` + oneLabel + `}`,
			`{` + oneLabel + `,"settings":{"allowedTeams":["platform"],"enforce":true,"minimumReplicas":2}}`},
		"explicit false zero empty": {`{` + oneLabel + `,"settings":{"allowedTeams":[],"enforce":false}}`,
			`{` + oneLabel + `,"settings":{"allowedTeams":[],"enforce":false,"minimumReplicas":2}}`},
	} {
		t.Run(name, func(t *testing.T) {
			if got := mustEffective(t, s, tc.params); got != tc.want {
				t.Fatalf("got  %s\nwant %s", got, tc.want)
			}
		})
	}
	// An explicit value is validated as supplied, never replaced by the default.
	_, _, err := s.EffectiveJSON([]byte(`{` + oneLabel + `,"settings":{"minimumReplicas":0}}`))
	wantErr(t, err, `parameters /settings/minimumReplicas: 0 is less than the minimum 1`)
	// A required property without a default still fails.
	_, _, err = s.EffectiveJSON([]byte(`{}`))
	wantErr(t, err, `parameters (root): required property "labels" is missing`)
}

func TestMissingParentObjects(t *testing.T) {
	s := mustCompile(t, obj(`
		"plain":{"type":"object","additionalProperties":false,"properties":{"n":{"type":"integer","default":1}}},
		"withDefault":{"type":"object","additionalProperties":false,"default":{"m":5},
			"properties":{"n":{"type":"integer","default":1},"m":{"type":"integer","default":3},
				"inner":{"type":"object","additionalProperties":false,"properties":{"x":{"type":"boolean","default":false}}}}}`))
	for params, want := range map[string]string{
		// An absent object without a default is not created from the defaults of its properties.
		`{}`: `{"withDefault":{"m":5,"n":1}}`,
		// A present empty object takes the defaults of its properties, not the default of the object.
		`{"plain":{},"withDefault":{}}`: `{"plain":{"n":1},"withDefault":{"m":3,"n":1}}`,
		`{"withDefault":{"inner":{}}}`:  `{"withDefault":{"inner":{"x":false},"m":3,"n":1}}`,
		`{"plain":{"n":0}}`:             `{"plain":{"n":0},"withDefault":{"m":5,"n":1}}`,
	} {
		if got := mustEffective(t, s, params); got != want {
			t.Errorf("%s: got %s, want %s", params, got, want)
		}
	}
}

func TestArrayElementDefaults(t *testing.T) {
	s := mustCompile(t, obj(`
		"rules":{"type":"array","items":{"type":"object","additionalProperties":false,"required":["key"],
			"properties":{"key":{"type":"string"},"mode":{"type":"string","enum":["audit","deny"],"default":"audit"}}}},
		"unique":{"type":"array","uniqueItems":true,"items":{"type":"object","additionalProperties":false,
			"properties":{"p":{"type":"string","default":"d"}}}},
		"names":{"type":"array","items":{"type":"string"},"default":["a","b"]},
		"matrix":{"type":"array","items":{"type":"array","items":{"type":"object","additionalProperties":false,
			"properties":{"v":{"type":"integer","default":7}}}}}`))
	for params, want := range map[string]string{
		// Each present element gets its missing defaults; an explicit value stays.
		`{"rules":[{"key":"a"},{"key":"b","mode":"deny"}]}`: `{"names":["a","b"],"rules":[{"key":"a","mode":"audit"},{"key":"b","mode":"deny"}]}`,
		// Explicit arrays replace the default: no merge, no append.
		`{"names":[]}`:                 `{"names":[]}`,
		`{"names":["b"]}`:              `{"names":["b"]}`,
		`{"names":["b","a","b"]}`:      `{"names":["b","a","b"]}`,
		`{"matrix":[[{},{"v":0}],[]]}`: `{"matrix":[[{"v":7},{"v":0}],[]],"names":["a","b"]}`,
	} {
		if got := mustEffective(t, s, params); got != want {
			t.Errorf("%s: got %s, want %s", params, got, want)
		}
	}
	// A missing required element property still fails; the error has the element path.
	_, _, err := s.EffectiveJSON([]byte(`{"rules":[{"key":"a"},{"mode":"deny"}]}`))
	wantErr(t, err, `parameters /rules/1: required property "key" is missing`)
	// uniqueItems applies to the effective elements: {} becomes {"p":"d"}.
	_, _, err = s.EffectiveJSON([]byte(`{"unique":[{},{"p":"d"}]}`))
	wantErr(t, err, `parameters /unique: items 0 and 1 are equal; uniqueItems refuses duplicates`)
}

func TestNullRejected(t *testing.T) {
	s := mustCompile(t, obj(`"a":{"type":"integer","default":1},"o":{"type":"object","additionalProperties":false,"properties":{}}`))
	_, _, err := s.EffectiveJSON([]byte(`{"a":null}`))
	wantErr(t, err, `parameters /a: null is not allowed; omit an optional property instead`)
	// A null in a value that was not decoded here is not replaced by the default.
	_, _, err = s.Effective(map[string]any{"a": nil})
	wantErr(t, err, `parameters /a: expected an integer, got a null`)
	_, _, err = s.Effective(map[string]any{"o": nil})
	wantErr(t, err, `parameters /o: expected an object, got a null`)
	_, err = CompileSchema([]byte(obj(`"a":{"type":"integer","default":null}`)))
	wantErr(t, err, `parameter schema /properties/a/default: null is not allowed`)
}

func TestInvalidDefaults(t *testing.T) {
	big := strings.Repeat("x", 300)
	for name, tc := range map[string]struct{ schema, want string }{
		"type": {obj(`"a":{"type":"integer","default":"1"}`),
			`parameter schema /properties/a/default: expected an integer, got string "1"`},
		"minimum": {obj(`"a":{"type":"integer","minimum":1,"default":0}`),
			`parameter schema /properties/a/default: 0 is less than the minimum 1`},
		"enum": {obj(`"a":{"type":"string","enum":["x"],"default":"y"}`),
			`parameter schema /properties/a/default: "y" is not one of the allowed values "x"`},
		"const": {obj(`"a":{"type":"boolean","const":true,"default":false}`),
			`parameter schema /properties/a/default: false is not the required value true`},
		"pattern": {obj(`"a":{"type":"string","pattern":"^a","default":"b"}`),
			`parameter schema /properties/a/default: "b" does not match the pattern "^a"`},
		"undeclared member": {obj(`"o":{"type":"object","additionalProperties":false,"properties":{},"default":{"x":1}}`),
			`parameter schema /properties/o/default: property "x" is not declared; declared properties: none`},
		"missing required": {obj(`"o":{"type":"object","additionalProperties":false,"required":["x"],"properties":{"x":{"type":"string"}},"default":{}}`),
			`parameter schema /properties/o/default: required property "x" is missing`},
		"nested element": {obj(`"l":{"type":"array","items":{"type":"integer","maximum":3},"default":[1,4]}`),
			`parameter schema /properties/l/default/1: 4 is more than the maximum 3`},
		"minItems": {obj(`"l":{"type":"array","minItems":1,"items":{"type":"integer"},"default":[]}`),
			`parameter schema /properties/l/default: the array has 0 items, fewer than minItems 1`},
		"duplicates": {obj(`"l":{"type":"array","uniqueItems":true,"items":{"type":"string"},"default":["a","a"]}`),
			`parameter schema /properties/l/default: items 0 and 1 are equal; uniqueItems refuses duplicates`},
		// Duplicates that the inner defaults make.
		"duplicates after defaults": {obj(`"l":{"type":"array","uniqueItems":true,"default":[{},{"p":"d"}],
			"items":{"type":"object","additionalProperties":false,"properties":{"p":{"type":"string","default":"d"}}}}`),
			`parameter schema /properties/l/default: items 0 and 1 are equal`},
		"in definition": {`{"type":"object","additionalProperties":false,"properties":{"a":{"$ref":"#/$defs/n"},"b":{"$ref":"#/$defs/n"}},
			"$defs":{"n":{"type":"integer","maximum":1,"default":2}}}`,
			`parameter schema /$defs/n/default: 2 is more than the maximum 1`},
		"unreferenced definition": {`{"type":"object","additionalProperties":false,"properties":{},"$defs":{"n":{"type":"integer","maximum":1,"default":2}}}`,
			`parameter schema /$defs/n/default: 2 is more than the maximum 1`},
		"at reference site": {`{"type":"object","additionalProperties":false,"properties":{"a":{"$ref":"#/$defs/n","default":5}},
			"$defs":{"n":{"type":"integer","maximum":1}}}`,
			`parameter schema /properties/a/default: 5 is more than the maximum 1`},
		"root": {`{"type":"object","additionalProperties":false,"properties":{},"default":{}}`,
			`parameter schema /default: the root schema cannot declare a default: a default applies only to a missing property`},
		"items": {obj(`"l":{"type":"array","items":{"type":"string","default":"x"}}`),
			`parameter schema /properties/l/items: an items schema cannot declare a default (declared at /properties/l/items/default): a default applies only to a missing property, and an array item is never missing`},
		"items reference": {`{"type":"object","additionalProperties":false,"properties":{"l":{"type":"array","items":{"$ref":"#/$defs/s"}}},
			"$defs":{"s":{"type":"string","default":"x"}}}`,
			`parameter schema /properties/l/items: an items schema cannot declare a default (declared at /$defs/s/default)`},
		// 256 elements each take a 300-byte default: the budget stops it.
		"effective budget": {obj(`"l":{"type":"array","default":[` + strings.TrimSuffix(strings.Repeat("{},", 256), ",") + `],
			"items":{"type":"object","additionalProperties":false,"properties":{"s":{"type":"string","default":"` + big + `"}}}}`),
			`parameter schema /properties/l/default: with the defaults inside it, the default is more than 65536 bytes in canonical JSON; effective parameters have the same limit`},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := CompileSchema([]byte(tc.schema))
			wantErr(t, err, tc.want)
		})
	}

	// An invalid inner default is reported once, at its own location, also
	// when an outer default inserts it or a reference copies it.
	_, err := CompileSchema([]byte(`{"type":"object","additionalProperties":false,
		"properties":{"o":{"$ref":"#/$defs/o","default":{}},"p":{"$ref":"#/$defs/o","description":"p"}},
		"$defs":{"o":{"type":"object","additionalProperties":false,"properties":{"n":{"type":"integer","minimum":1,"default":0}}}}}`))
	want := `parameter schema /$defs/o/properties/n/default: 0 is less than the minimum 1`
	if err == nil || err.Error() != want {
		t.Fatalf("got %v, want exactly %q", err, want)
	}

	// A required property may have a default; it fills the property.
	s := mustCompile(t, obj(`"o":{"type":"object","additionalProperties":false,"required":["x"],
		"properties":{"x":{"type":"string","default":"v"}},"default":{}}`))
	if got := mustEffective(t, s, `{}`); got != `{"o":{"x":"v"}}` {
		t.Fatal(got)
	}
}

func TestArrayOrderAndDuplicates(t *testing.T) {
	s := mustCompile(t, obj(`"l":{"type":"array","items":{"type":"string"}},"o":{"type":"object","additionalProperties":false,
		"properties":{"b":{"type":"integer"},"a":{"type":"integer"}}}`))
	a := mustEffective(t, s, `{"l":["b","a","a"],"o":{"b":1,"a":2}}`)
	b := mustEffective(t, s, `{"o":{"a":2,"b":1},"l":["b","a","a"]}`)
	c := mustEffective(t, s, `{"l":["a","b","a"],"o":{"a":2,"b":1}}`)
	if a != `{"l":["b","a","a"],"o":{"a":2,"b":1}}` || a != b {
		t.Fatalf("member order must not matter: %s / %s", a, b)
	}
	if a == c {
		t.Fatal("array order must change the encoding")
	}
}

func TestEffectiveSizeLimit(t *testing.T) {
	// The default and the supplied strings make the encoding exactly the limit.
	elems := make([]any, 16)
	for i := range elems {
		elems[i] = strings.Repeat("a", 4000)
	}
	base, _ := Canonical(map[string]any{"d": "", "l": elems})
	k := MaxParameterBytes - len(base)
	schema := func(k int) *Schema {
		return mustCompile(t, obj(`"d":{"type":"string","default":"`+strings.Repeat("d", k)+`"},"l":{"type":"array","items":{"type":"string"}}`))
	}
	params := map[string]any{"l": elems}
	_, enc, err := schema(k).Effective(params)
	if err != nil || len(enc) != MaxParameterBytes {
		t.Fatalf("at the limit: %d bytes, %v", len(enc), err)
	}
	_, _, err = schema(k + 1).Effective(params)
	wantErr(t, err, `parameters (root): with their defaults, the effective parameters are more than 65536 bytes in canonical JSON`)

	// Many elements that each take a default: the budget stops before the
	// whole value is built.
	s := mustCompile(t, obj(`"l":{"type":"array","items":{"type":"object","additionalProperties":false,
		"properties":{"s":{"type":"string","default":"`+strings.Repeat("x", 4000)+`"}}}}`))
	_, _, err = s.EffectiveJSON([]byte(`{"l":[` + strings.TrimSuffix(strings.Repeat("{},", 256), ",") + `]}`))
	wantErr(t, err, `with their defaults, the effective parameters are more than 65536 bytes`)
	if _, _, err := s.EffectiveJSON([]byte(`{"l":[{},{}]}`)); err != nil {
		t.Fatal(err)
	}
}

func TestEffectiveIdempotentAndPure(t *testing.T) {
	s := structuredLabels(t)
	in := map[string]any{
		"labels":   []any{map[string]any{"key": "app", "allowedValues": []any{"web", "api"}}},
		"settings": map[string]any{"allowedTeams": []any{"search", "platform"}},
	}
	before := clone(in)
	eff, enc, err := s.Effective(in)
	if err != nil {
		t.Fatal(err)
	}
	if !equal(in, before) {
		t.Fatal("Effective changed its input")
	}
	again, enc2, err := s.Effective(eff)
	if err != nil || string(enc2) != string(enc) || !equal(again, eff) {
		t.Fatalf("not idempotent: %s / %s (%v)", enc, enc2, err)
	}
	if c, _ := Canonical(eff); string(c) != string(enc) {
		t.Fatal("the returned encoding differs from Canonical")
	}
	// The result shares nothing with the input or the schema defaults.
	eff["labels"].([]any)[0].(map[string]any)["key"] = "changed"
	eff["settings"].(map[string]any)["allowedTeams"].([]any)[0] = "changed"
	if !equal(in, before) {
		t.Fatal("the result shares a value with the input")
	}
	d1, _, _ := s.EffectiveJSON([]byte(`{` + oneLabel + `}`))
	d1["settings"].(map[string]any)["allowedTeams"].([]any)[0] = "changed"
	d1["settings"].(map[string]any)["minimumReplicas"] = int64(99)
	if got := mustEffective(t, s, `{`+oneLabel+`}`); got != `{`+oneLabel+`,"settings":{"allowedTeams":["platform"],"enforce":true,"minimumReplicas":2}}` {
		t.Fatalf("a result shares a value with the schema default: %s", got)
	}
	// A nil map is an empty object.
	_, _, err = s.Effective(nil)
	wantErr(t, err, `required property "labels" is missing`)
}

func TestCanonical(t *testing.T) {
	v := map[string]any{
		"z": int64(-9223372036854775808), "é": int64(9223372036854775807), "\U0001F600": true, "￿": false,
		"a": []any{"\"\\\b\t\n\f\r\x00\x01\x1f\x7f<>& é\U0001F600", int64(0), int64(-1), []any{}, map[string]any{}},
	}
	got, err := Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":["\"\\\b\t\n\f\r\u0000\u0001\u001f` + "\x7f<>& é\U0001F600" + `",0,-1,[],{}],"z":-9223372036854775808,"é":9223372036854775807,"` + "￿" + `":false,"` + "\U0001F600" + `":true}`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	// The canonical encoding decodes to the same value.
	back, err := decode(got, SourceParameters, 1<<20, MaxDepth)
	if err != nil || !equal(back, v) {
		t.Fatalf("round trip: %v", err)
	}
	for _, tc := range []struct {
		v    any
		want string
	}{
		{map[string]any{"a": nil}, `parameters /a: cannot encode a null: konstapel.policy.parameters/v1 has no such value`},
		{[]any{1.5}, `parameters /0: cannot encode an unsupported Go type float64`},
		{map[string]any{"a": 1}, `parameters /a: cannot encode an unsupported Go type int`},
		{map[string]any{"\xff": true}, `parameters (root): cannot encode a member name of the object: the name is not valid UTF-8 at byte offset 0 (the name is not shown)`},
		{"\xff", `parameters (root): cannot encode the string: it is not valid UTF-8 at byte offset 0 (the value is not shown)`},
	} {
		_, err := Canonical(tc.v)
		wantErr(t, err, tc.want)
	}
}

func TestEffectiveDeterministicErrors(t *testing.T) {
	s := structuredLabels(t)
	raw := []byte(`{"labels":[{"key":"Bad"},{"x":1}],"settings":{"enforce":"no","minimumReplicas":0,"y":2}}`)
	_, _, first := s.EffectiveJSON(raw)
	for i := 0; i < 20; i++ {
		if _, _, err := s.EffectiveJSON(raw); err == nil || err.Error() != first.Error() {
			t.Fatalf("nondeterministic: %v / %v", first, err)
		}
	}
	for i := 0; i < 20; i++ {
		_, err := CompileSchema([]byte(obj(`"a":{"type":"integer","maximum":1,"default":2},"b":{"type":"string","default":0}`)))
		wantErr(t, err, "parameter schema /properties/a/default: 2 is more than the maximum 1\nparameter schema /properties/b/default: expected a string, got integer 0")
	}
}
