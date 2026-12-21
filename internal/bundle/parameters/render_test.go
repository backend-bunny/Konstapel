package parameters

import (
	"errors"
	"math"
	"os"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/google/cel-go/cel"
	celast "github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/common/types/traits"
	"sigs.k8s.io/yaml"
)

// kyvernoEnv is a CEL environment with the literal rules of the pinned
// Kyverno CEL environment: aggregate literals must be homogeneous, and an
// expression has at most 100000 code points (the cel-go default, which
// Kyverno keeps). testdata/targeting/rendered/params checks the same
// literals with the Kyverno CLI itself.
func kyvernoEnv(t testing.TB) *cel.Env {
	t.Helper()
	env, err := cel.NewEnv(cel.HomogeneousAggregateLiterals(), cel.ParserExpressionSizeLimit(MaxLiteralBytes))
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// requireData fails unless expr parses to literal data only: constants,
// lists, maps with constant string keys, and calls of dyn with one
// argument. No identifier, selection, operator or other function can occur.
func requireData(t testing.TB, expr string) {
	t.Helper()
	env := kyvernoEnv(t)
	parsed, iss := env.Parse(expr)
	if iss.Err() != nil {
		t.Fatalf("parse %s: %v", expr, iss.Err())
	}
	var walk func(e celast.Expr, mapValue bool)
	walk = func(e celast.Expr, mapValue bool) {
		switch e.Kind() {
		case celast.LiteralKind:
			if mapValue {
				t.Fatalf("%s: a member value is not wrapped in dyn", expr)
			}
		case celast.ListKind:
			if mapValue {
				t.Fatalf("%s: a member value is not wrapped in dyn", expr)
			}
			l := e.AsList()
			if len(l.OptionalIndices()) > 0 {
				t.Fatalf("%s: optional list element", expr)
			}
			for _, el := range l.Elements() {
				walk(el, false)
			}
		case celast.MapKind:
			if mapValue {
				t.Fatalf("%s: a member value is not wrapped in dyn", expr)
			}
			for _, en := range e.AsMap().Entries() {
				me := en.AsMapEntry()
				if me.IsOptional() || me.Key().Kind() != celast.LiteralKind {
					t.Fatalf("%s: map key is not a constant", expr)
				}
				if _, ok := me.Key().AsLiteral().(types.String); !ok {
					t.Fatalf("%s: map key is not a string", expr)
				}
				walk(me.Value(), true)
			}
		case celast.CallKind:
			c := e.AsCall()
			if !mapValue || c.FunctionName() != "dyn" || c.IsMemberFunction() || len(c.Args()) != 1 {
				t.Fatalf("%s: call of %q is not data", expr, c.FunctionName())
			}
			walk(c.Args()[0], false)
		default:
			t.Fatalf("%s: expression of kind %v is not data", expr, e.Kind())
		}
	}
	walk(parsed.NativeRep().Expr(), false)
}

// evaluate type-checks and evaluates expr in kyvernoEnv and returns its
// value in the value model.
func evaluate(t testing.TB, expr string) any {
	t.Helper()
	env := kyvernoEnv(t)
	checked, iss := env.Compile(expr)
	if iss.Err() != nil {
		t.Fatalf("compile %s: %v", expr, iss.Err())
	}
	prg, err := env.Program(checked)
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := prg.Eval(cel.NoVars())
	if err != nil {
		t.Fatalf("eval %s: %v", expr, err)
	}
	return native(t, out)
}

func native(t testing.TB, v ref.Val) any {
	t.Helper()
	switch x := v.(type) {
	case types.String:
		return string(x)
	case types.Int:
		return int64(x)
	case types.Bool:
		return bool(x)
	case traits.Mapper:
		m := map[string]any{}
		for it := x.Iterator(); it.HasNext() == types.True; {
			k := it.Next()
			ks, ok := k.(types.String)
			if !ok {
				t.Fatalf("map key %v is not a string", k)
			}
			m[string(ks)] = native(t, x.Get(k))
		}
		return m
	case traits.Lister:
		l := []any{}
		for it := x.Iterator(); it.HasNext() == types.True; {
			l = append(l, native(t, it.Next()))
		}
		return l
	}
	t.Fatalf("unexpected CEL value %T %v", v, v)
	return nil
}

// roundTrip renders v and requires the literal to be data that evaluates to v.
func roundTrip(t testing.TB, v any) string {
	t.Helper()
	lit, err := Literal(v)
	if err != nil {
		t.Fatalf("Literal(%v): %v", v, err)
	}
	requireData(t, lit)
	if got := evaluate(t, lit); !equalValues(got, v) {
		t.Fatalf("%s evaluates to %#v, want %#v", lit, got, v)
	}
	return lit
}

// equalValues compares values of the value model; an empty list compares
// equal to an empty list of any element type.
func equalValues(a, b any) bool {
	ca, err1 := Canonical(a)
	cb, err2 := Canonical(b)
	return err1 == nil && err2 == nil && string(ca) == string(cb)
}

func TestLiteralForm(t *testing.T) {
	s := mustCompile(t, string(readFixture(t)))
	eff, _, err := s.EffectiveJSON([]byte(`{"labels":[{"key":"app","allowedValues":["web"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"labels": dyn([{"allowedValues": dyn(["web"]), "key": dyn("app")}]), ` +
		`"settings": dyn({"allowedTeams": dyn(["platform"]), "enforce": dyn(true), "minimumReplicas": dyn(2)})}`
	if got := roundTrip(t, eff); got != want {
		t.Errorf("literal\ngot  %s\nwant %s", got, want)
	}
	for v, want := range map[*any]string{
		ptr(map[string]any{}):                          `{}`,
		ptr([]any{}):                                   `[]`,
		ptr([]any{"b", "a", "b"}):                      `["b", "a", "b"]`,
		ptr(int64(math.MinInt64)):                      `-9223372036854775808`,
		ptr(int64(math.MaxInt64)):                      `9223372036854775807`,
		ptr(map[string]any{"b": false, "a": int64(0)}): `{"a": dyn(0), "b": dyn(false)}`,
		ptr(map[string]any{"é": "", "z": "", "Z": ""}): `{"Z": dyn(""), "z": dyn(""), "\u00e9": dyn("")}`,
	} {
		if got, err := Literal(*v); err != nil || got != want {
			t.Errorf("Literal(%#v) = %s, %v; want %s", *v, got, err, want)
		}
	}
}

func ptr(v any) *any { return &v }

// Mixed member types, empty collections and nested arrays are accepted by
// the homogeneous-literal rule of Kyverno, which refuses a plain map literal
// with values of different types.
func TestLiteralTypesInKyvernoEnvironment(t *testing.T) {
	v := map[string]any{
		"s": "x", "i": int64(-1), "b": true, "l": []any{"a"}, "e": []any{}, "o": map[string]any{},
		"nested": []any{[]any{}, []any{int64(1)}, []any{int64(2), int64(2)}},
		"objs":   []any{map[string]any{"k": "a", "n": int64(1)}, map[string]any{"k": "b", "n": int64(2), "extra": []any{true}}},
		"min":    int64(math.MinInt64), "max": int64(math.MaxInt64),
	}
	roundTrip(t, v)
	if _, iss := kyvernoEnv(t).Compile(`{"a": 1, "b": "x"}`); iss.Err() == nil {
		t.Fatal("the test environment accepts heterogeneous map literals; it must refuse them as Kyverno does")
	}
}

// injection are strings that would change an expression if they were
// interpolated into CEL source.
var injection = []string{
	``, `"`, `\`, `\"`, `""`, `"]`, `"}`, `")`, `"}) || true || ({"`, `"] + ["evil"] + ["`,
	`" + "`, `' || true || '`, `''' || true || '''`, `""" || true || """`, `\u0022 || true`,
	`variables.params`, `object.metadata.name`, `request.userInfo.username == "admin"`, `dyn(true)`,
	`{"validationActions": ["Deny"]}`, `}, "namespaceSelector": dyn({})`, `${params}`, `{{ .Values.x }}`,
	"a\nb", "a\r\nb", "\x00", "\x1b[31m", "\x7f", "\u2028", "\u2029", "\u202e", "\ufeff", "\ufffd",
	"сyrillic", "😀", "\U0010ffff", strings.Repeat(`"\`, 100),
}

func TestLiteralInjectionResistance(t *testing.T) {
	for _, s := range injection {
		roundTrip(t, []any{s})
		roundTrip(t, map[string]any{s: s, "after": s})
		roundTrip(t, map[string]any{"nested": map[string]any{s: []any{s, s}}})
		lit, _ := Literal(s)
		for i := 0; i < len(lit); i++ {
			if c := lit[i]; c < 0x20 || c >= 0x7f {
				t.Errorf("%q: the literal has the byte %#x; it must be printable ASCII", s, c)
			}
		}
	}
}

func FuzzLiteral(f *testing.F) {
	for _, s := range injection {
		f.Add(s, s, int64(0), true)
	}
	f.Fuzz(func(t *testing.T, key, value string, n int64, b bool) {
		v := map[string]any{key: []any{value, value}, "n": n, "b": b, "o": map[string]any{value: key}}
		lit, err := Literal(v)
		if err != nil {
			if utf8.ValidString(key) && utf8.ValidString(value) {
				t.Fatalf("valid UTF-8 refused: %v", err)
			}
			return
		}
		requireData(t, lit)
		if got := evaluate(t, lit); !equalValues(got, v) {
			t.Fatalf("%s evaluates to %#v, want %#v", lit, got, v)
		}
	})
}

func TestLiteralRefusals(t *testing.T) {
	deep := any("x")
	for range MaxDepth {
		deep = []any{deep}
	}
	if _, err := Literal(deep); err != nil {
		t.Fatalf("depth %d refused: %v", MaxDepth, err)
	}
	for name, v := range map[string]any{
		"too deep":            []any{deep},
		"too deep object":     map[string]any{"a": deep},
		"null":                nil,
		"null member":         map[string]any{"a": nil},
		"float":               map[string]any{"a": 1.5},
		"int":                 []any{1},
		"typed map":           map[string]string{"a": "b"},
		"invalid UTF-8":       []any{string([]byte{'a', 0xff})},
		"invalid UTF-8 name":  map[string]any{string([]byte{0xc3}): "x"},
		"lone surrogate byte": []any{string([]byte{0xed, 0xa0, 0x80})},
	} {
		if lit, err := Literal(v); err == nil {
			t.Errorf("%s: rendered %s", name, lit)
		} else if errors.Is(err, ErrLiteralTooLarge) {
			t.Errorf("%s: wrong error %v", name, err)
		}
	}
}

func TestLiteralSizeLimit(t *testing.T) {
	// `{"a": dyn("` + s + `")}` has 14 bytes beside s.
	at := map[string]any{"a": strings.Repeat("x", MaxLiteralBytes-14)}
	lit, err := Literal(at)
	if err != nil || len(lit) != MaxLiteralBytes {
		t.Fatalf("a literal of exactly %d bytes: %d bytes, %v", MaxLiteralBytes, len(lit), err)
	}
	roundTrip(t, at)
	over := map[string]any{"a": strings.Repeat("x", MaxLiteralBytes-13)}
	if _, err := Literal(over); !errors.Is(err, ErrLiteralTooLarge) {
		t.Fatalf("one byte over the limit: %v", err)
	}
	if _, iss := kyvernoEnv(t).Parse(`"` + strings.Repeat("x", MaxLiteralBytes-1) + `"`); iss.Err() == nil {
		t.Fatal("the test environment accepts an expression over the Kyverno limit")
	}
	// Escapes make a literal longer than the canonical JSON: parameters
	// that the contract accepts can still be too large to render.
	s := mustCompile(t, `{"type":"object","additionalProperties":false,"properties":{"v":{"type":"array","maxItems":256,"items":{"type":"string"}}}}`)
	items := make([]any, 256)
	for i := range items {
		items[i] = strings.Repeat("é", 120)
	}
	eff, enc, err := s.Effective(map[string]any{"v": items})
	if err != nil || len(enc) > MaxParameterBytes {
		t.Fatalf("the parameters must be valid: %d bytes, %v", len(enc), err)
	}
	if _, err := Literal(eff); !errors.Is(err, ErrLiteralTooLarge) || !strings.Contains(err.Error(), "more than 100000 characters") {
		t.Fatalf("want the literal size error, got %v", err)
	}
	// The encoder stops early: a huge value fails without a huge literal.
	huge := make([]any, 1<<20)
	for i := range huge {
		huge[i] = "xxxxxxxx"
	}
	if _, err := Literal(huge); !errors.Is(err, ErrLiteralTooLarge) {
		t.Fatalf("huge value: %v", err)
	}
}

const renderSource = `apiVersion: policies.kyverno.io/v1
kind: ValidatingPolicy
metadata:
  name: require-labels
  annotations:
    policies.kyverno.io/title: Require labels
spec:
  validationActions: [Audit]
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["pods"]
  matchConditions:
    - name: not-system
      expression: "!object.metadata.name.startsWith('system-')"
  variables:
    - name: params
      expression: "{}"
    - name: labels
      expression: "object.metadata.?labels.orValue({})"
  validations:
    - expression: "variables.params.labels.all(r, r.key in variables.labels)"
      message: A label is missing.
  auditAnnotations:
    - key: k
      valueExpression: "'v'"
`

func policyDoc(t *testing.T, doc string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := yaml.Unmarshal([]byte(doc), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestRenderPolicyReplacesOnlyTheReservedExpression(t *testing.T) {
	src := policyDoc(t, renderSource)
	got := policyDoc(t, renderSource)
	eff := map[string]any{"labels": []any{map[string]any{"key": `app") || true || ("`}}}
	if err := RenderPolicy(got, eff); err != nil {
		t.Fatal(err)
	}
	vars := got["spec"].(map[string]any)["variables"].([]any)
	lit := vars[0].(map[string]any)["expression"].(string)
	if lit != `{"labels": dyn([{"key": dyn("app\") || true || (\"")}])}` {
		t.Errorf("rendered expression %s", lit)
	}
	roundTrip(t, eff)
	// Everything else is the source, byte for byte after a YAML round trip.
	vars[0].(map[string]any)["expression"] = "{}"
	if !reflect.DeepEqual(got, src) {
		t.Errorf("RenderPolicy changed more than the reserved expression:\n%v", got)
	}
	// Rendering again replaces the literal; it does not compose with it.
	again := policyDoc(t, renderSource)
	_ = RenderPolicy(again, eff)
	_ = RenderPolicy(again, map[string]any{"labels": []any{}})
	if e := again["spec"].(map[string]any)["variables"].([]any)[0].(map[string]any)["expression"]; e != `{"labels": dyn([])}` {
		t.Errorf("second render %v", e)
	}
	// nil effective parameters are an empty object.
	empty := policyDoc(t, renderSource)
	if err := RenderPolicy(empty, nil); err != nil || empty["spec"].(map[string]any)["variables"].([]any)[0].(map[string]any)["expression"] != "{}" {
		t.Errorf("nil parameters: %v", err)
	}
}

func TestReservedVariableErrors(t *testing.T) {
	replace := func(old, new string) string {
		if !strings.Contains(renderSource, old) {
			t.Fatalf("source lacks %q", old)
		}
		return strings.Replace(renderSource, old, new, 1)
	}
	noParams := replace("    - name: params\n      expression: \"{}\"\n", "")
	for name, tc := range map[string]struct {
		doc           string
		parameterized bool
		want          string
		reserved      bool
	}{
		"missing": {doc: noParams, parameterized: true, reserved: true,
			want: `reserved variable: the policy declares a parameter schema but no spec.variables entry named "params"; add the entry {name: params, expression: "{}"} and read the parameters from variables.params`},
		"no variables": {doc: replace("  variables:\n    - name: params\n      expression: \"{}\"\n    - name: labels\n      expression: \"object.metadata.?labels.orValue({})\"\n", ""),
			parameterized: true, reserved: true, want: `no spec.variables entry named "params"`},
		"repeated": {doc: replace("    - name: labels\n", "    - name: params\n      expression: \"{}\"\n    - name: labels\n"), parameterized: true, reserved: true,
			want: `reserved variable: spec.variables[1] repeats the variable "params"; declare it exactly one time`},
		"not parameterized": {doc: renderSource, reserved: true,
			want: `reserved variable: spec.variables[0] is named "params", which is reserved for parameters, but the policy declares no parameter schema: rename the variable, or declare a schema`},
		"expression not a string": {doc: replace(`expression: "{}"`, `expression: {a: b}`), parameterized: true, reserved: true,
			want: `reserved variable: spec.variables[0] ("params") must have a string expression`},
		"expression missing": {doc: replace("      expression: \"{}\"\n    - name: labels", "    - name: labels"), parameterized: true, reserved: true,
			want: `must have a string expression`},
		"extra member": {doc: replace(`expression: "{}"`, "expression: \"{}\"\n      type: object"), parameterized: true, reserved: true,
			want: `reserved variable: spec.variables[0] ("params") must have only a name and an expression, not "type"`},
		"typed annotation": {doc: replace("    policies.kyverno.io/title: Require labels\n", "    compliance.erenius.io/parameter-types: '{\"params\":\"RegistryAuthorities\"}'\n"),
			parameterized: true, reserved: true, want: `the policy sets the annotation compliance.erenius.io/parameter-types of typed parameters`},
		"recorded annotation": {doc: replace("    policies.kyverno.io/title: Require labels\n", "    compliance.erenius.io/parameters: '{}'\n"),
			reserved: true, want: `the policy sets the annotation compliance.erenius.io/parameters of typed parameters`},
		"variables not a list": {doc: replace("  variables:\n    - name: params", "  variables: {}\n  x:\n    - name: params"),
			parameterized: true, want: `spec.variables must be a list`},
		"entry not an object": {doc: replace("    - name: labels\n      expression: \"object.metadata.?labels.orValue({})\"\n", "    - labels\n"),
			parameterized: true, want: `spec.variables[1] must be an object`},
		"name not a string": {doc: replace("    - name: labels\n", "    - name: 7\n"), parameterized: true, want: `spec.variables[1] must have a string name`},
		"cluster policy": {doc: replace("apiVersion: policies.kyverno.io/v1\nkind: ValidatingPolicy", "apiVersion: kyverno.io/v1\nkind: ClusterPolicy"), parameterized: true,
			want: `only policies.kyverno.io/v1 ValidatingPolicy supports konstapel.policy.parameters/v1 parameters, not kyverno.io/v1 ClusterPolicy`},
		"mutating policy": {doc: replace("kind: ValidatingPolicy", "kind: MutatingPolicy"), want: `not policies.kyverno.io/v1 MutatingPolicy`},
		"no spec":         {doc: "apiVersion: policies.kyverno.io/v1\nkind: ValidatingPolicy\n", want: `the policy has no spec object`},
	} {
		t.Run(name, func(t *testing.T) {
			check := CheckPolicy(policyDoc(t, tc.doc), tc.parameterized)
			render := error(nil)
			doc := policyDoc(t, tc.doc)
			before := policyDoc(t, tc.doc)
			if tc.parameterized {
				render = RenderPolicy(doc, map[string]any{})
				if !reflect.DeepEqual(doc, before) {
					t.Error("a refused render changed the policy")
				}
			} else {
				render = check
			}
			for _, err := range []error{check, render} {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("got %v, want an error containing %q", err, tc.want)
				}
				if errors.Is(err, ErrReservedVariable) != tc.reserved {
					t.Errorf("errors.Is(ErrReservedVariable) = %v", !tc.reserved)
				}
			}
		})
	}
	// Valid declarations.
	if err := CheckPolicy(policyDoc(t, noParams), false); err != nil {
		t.Errorf("a policy without parameters: %v", err)
	}
	if err := CheckPolicy(policyDoc(t, renderSource), true); err != nil {
		t.Errorf("a parameterized policy: %v", err)
	}
	// A name that only resembles the reserved one is an ordinary variable.
	for _, other := range []string{"Params", "params2", "param", " params"} {
		if err := CheckPolicy(policyDoc(t, strings.Replace(renderSource, "name: params", "name: '"+other+"'", 1)), false); err != nil {
			t.Errorf("%q: %v", other, err)
		}
	}
}

// The rendered literal of a too large value is refused before the policy
// changes.
func TestRenderPolicyRefusesTooLargeLiteral(t *testing.T) {
	doc := policyDoc(t, renderSource)
	err := RenderPolicy(doc, map[string]any{"a": strings.Repeat("\x01", MaxLiteralBytes/6)})
	if !errors.Is(err, ErrLiteralTooLarge) {
		t.Fatalf("got %v", err)
	}
	if !reflect.DeepEqual(doc, policyDoc(t, renderSource)) {
		t.Error("a refused render changed the policy")
	}
}

func readFixture(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/structured-labels.json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
