package parameters

import (
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/google/cel-go/cel"
)

// The Kyverno CEL expression limit (owner decision 2026-12-24): the shared
// renderer measures the final expression of variables.params, with every
// escape and every dyn conversion, and refuses one of more than
// MaxExpressionSize characters with the location, the size and the limit.
// It never reports a value and never truncates.

// marker is a unique value that no error may contain.
const marker = "CANARY-5f0b2c91-param-value"

// reference is an independent encoder without a limit: the literal that
// Literal must give, so its length is the rendered size.
func reference(v any) string {
	switch x := v.(type) {
	case map[string]any:
		parts := make([]string, 0, len(x))
		for _, k := range sortedKeys(x) {
			parts = append(parts, reference(k)+": dyn("+reference(x[k])+")")
		}
		return "{" + strings.Join(parts, ", ") + "}"
	case []any:
		parts := make([]string, 0, len(x))
		for _, e := range x {
			parts = append(parts, reference(e))
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case string:
		var b strings.Builder
		b.WriteByte('"')
		for _, r := range x {
			switch {
			case r == '"' || r == '\\':
				b.WriteString(`\` + string(r))
			case r >= 0x20 && r < 0x7f:
				b.WriteRune(r)
			case r <= 0xffff:
				fmt.Fprintf(&b, `\u%04x`, r)
			default:
				fmt.Fprintf(&b, `\U%08x`, r)
			}
		}
		b.WriteByte('"')
		return b.String()
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		return strconv.FormatBool(x)
	}
	panic(fmt.Sprintf("no reference for %T", v))
}

// requireSize checks Literal and CheckExpression for v against the
// reference: the same literal at most at the limit, else the same
// ExpressionTooLargeError with the complete size, and no value in it.
func requireSize(t *testing.T, name string, v any) (size int) {
	t.Helper()
	want := reference(v)
	size = len(want)
	if n := utf8.RuneCountInString(want); n != size {
		t.Fatalf("%s: the literal is not ASCII (%d code points, %d bytes)", name, n, size)
	}
	lit, err := Literal(v)
	check := CheckExpression(v)
	if size <= MaxExpressionSize {
		if err != nil || check != nil || lit != want {
			t.Fatalf("%s: %d characters refused or changed: %v, %v", name, size, err, check)
		}
		return size
	}
	for _, e := range []error{err, check} {
		var tooLarge *ExpressionTooLargeError
		if !errors.As(e, &tooLarge) || !errors.Is(e, ErrExpressionTooLarge) {
			t.Fatalf("%s: %d characters: got %v", name, size, e)
		}
		if *tooLarge != (ExpressionTooLargeError{Size: size, Limit: MaxExpressionSize}) {
			t.Fatalf("%s: error %+v, want the size %d and the limit %d", name, *tooLarge, size, MaxExpressionSize)
		}
		requireNoValue(t, e.Error())
	}
	if lit != "" {
		t.Fatalf("%s: a refused literal returned %d characters", name, len(lit))
	}
	return size
}

// requireNoValue fails when msg contains a parameter value or a part of a
// rendered literal.
func requireNoValue(t *testing.T, msg string) {
	t.Helper()
	for _, part := range []string{marker[:8], "dyn(", `\u`, `\U`, "é", "xxxx"} {
		if strings.Contains(msg, part) {
			t.Fatalf("the error contains %q: %s", part, msg)
		}
	}
}

// padded returns {"a": s + x...} with exactly size rendered characters:
// `{"a": dyn("` and `")}` are 14 characters beside the string literal body.
func padded(t *testing.T, unit string, size int) map[string]any {
	t.Helper()
	w := len(reference(unit)) - 2
	body := size - 14
	k := (body - 16) / w
	s := strings.Repeat(unit, k) + marker[:8] + strings.Repeat("x", body-k*w-8)
	v := map[string]any{"a": s}
	if got := len(reference(v)); got != size {
		t.Fatalf("padded %q: %d characters, want %d", unit, got, size)
	}
	return v
}

// TestExpressionSizeBoundary: limit-1 and limit render, limit+1 is
// refused with the size limit+1, for ASCII and for each character that an
// escape makes longer: control characters, quotes, backslashes, non-ASCII
// in the basic plane and above it.
func TestExpressionSizeBoundary(t *testing.T) {
	for name, unit := range map[string]string{
		"ASCII":     "x",
		"control":   "\x01",
		"newline":   "\n",
		"quote":     `"`,
		"backslash": `\`,
		"latin":     "é",
		"cjk":       "語",
		"emoji":     "\U0001F600",
		"mixed":     "a\"\\\x7fé\U0001F600\t",
	} {
		t.Run(name, func(t *testing.T) {
			for _, d := range []int{-1, 0, 1} {
				v := padded(t, unit, MaxExpressionSize+d)
				if got := requireSize(t, name, v); got != MaxExpressionSize+d {
					t.Fatalf("size %d", got)
				}
				if d <= 0 {
					roundTrip(t, v)
				}
			}
		})
	}
}

// TestKyvernoParserLimits: the parser defaults of cel-go, which Kyverno
// keeps, accept an expression of MaxExpressionSize code points and refuse
// one more, with the same size as ExpressionTooLargeError. The densest
// literals of the value model at the limit stay inside the default node
// limit, so the code point limit is the one that applies.
func TestKyvernoParserLimits(t *testing.T) {
	env, err := cel.NewEnv()
	if err != nil {
		t.Fatal(err)
	}
	at := reference(padded(t, "é", MaxExpressionSize))
	if _, iss := env.Parse(at); iss.Err() != nil {
		t.Fatalf("the limit: %v", iss.Err())
	}
	over := padded(t, "é", MaxExpressionSize+1)
	_, iss := env.Parse(reference(over))
	if iss.Err() == nil || !strings.Contains(iss.Err().Error(), fmt.Sprintf("expression code point size exceeds limit: size: %d, limit %d", MaxExpressionSize+1, MaxExpressionSize)) {
		t.Fatalf("one over the limit: %v", iss.Err())
	}
	for name, item := range map[string]any{"ints": int64(0), "lists": []any{}, "objects": map[string]any{}} {
		// n items of width w take n*(w+2) characters.
		items := make([]any, MaxExpressionSize/(len(reference(item))+2))
		for i := range items {
			items[i] = item
		}
		lit := reference(items)
		if len(lit) > MaxExpressionSize || len(lit) < MaxExpressionSize-6 {
			t.Fatalf("%s: %d characters", name, len(lit))
		}
		if _, iss := env.Parse(lit); iss.Err() != nil {
			t.Fatalf("%s: %d characters: %v", name, len(lit), iss.Err())
		}
	}
	members, size := map[string]any{}, 2
	for i := 0; ; i++ {
		k := strconv.Itoa(i)
		add := len(reference(k)) + len(": dyn(0), ")
		if size+add > MaxExpressionSize {
			break
		}
		members[k], size = int64(0), size+add
	}
	if lit := reference(members); len(lit) > MaxExpressionSize || len(lit) < MaxExpressionSize-20 {
		t.Fatalf("members: %d characters", len(lit))
	} else if _, iss := env.Parse(lit); iss.Err() != nil {
		t.Fatalf("members: %v", iss.Err())
	}
}

// wideSchema declares 64 objects of 60 string members each (3905 schema
// nodes after expansion).
func wideSchema() string {
	var inner, outer []string
	for i := range 60 {
		inner = append(inner, fmt.Sprintf(`"q%02d":{"type":"string"}`, i))
	}
	for i := range 64 {
		outer = append(outer, fmt.Sprintf(`"p%02d":{"$ref":"#/$defs/inner"}`, i))
	}
	return `{"type":"object","additionalProperties":false,"properties":{` + strings.Join(outer, ",") +
		`},"$defs":{"inner":{"type":"object","additionalProperties":false,"properties":{` + strings.Join(inner, ",") + `}}}}`
}

func wideValue(value string) map[string]any {
	root := map[string]any{}
	for i := range 64 {
		inner := map[string]any{}
		for j := range 60 {
			inner[fmt.Sprintf("q%02d", j)] = value
		}
		root[fmt.Sprintf("p%02d", i)] = inner
	}
	return root
}

// TestExpressionSizeOfValidParameters: the two limits are independent.
// Effective parameters inside the 64 KiB budget can render more than
// MaxExpressionSize characters (escapes, and a dyn conversion for each of
// 3840 members), and parameters over the budget can render less.
func TestExpressionSizeOfValidParameters(t *testing.T) {
	wide := mustCompile(t, wideSchema())
	for _, tc := range []struct {
		name, value string
		render      bool
	}{
		{"wide ASCII", "abc", true},
		{"wide escapes", "éé", false},
		{"wide empty", "", true},
	} {
		eff, canonical, err := wide.Effective(wideValue(tc.value))
		if err != nil || len(canonical) > MaxParameterBytes {
			t.Fatalf("%s: the parameters must be valid: %d bytes, %v", tc.name, len(canonical), err)
		}
		if size := requireSize(t, tc.name, eff); (size <= MaxExpressionSize) != tc.render {
			t.Fatalf("%s: %d characters, %d canonical bytes", tc.name, size, len(canonical))
		}
	}

	strs := mustCompile(t, `{"type":"object","additionalProperties":false,"properties":{"v":{"type":"array","maxItems":256,"items":{"type":"string"}}}}`)
	items := func(s string, n int) map[string]any {
		v := make([]any, n)
		for i := range v {
			v[i] = s
		}
		return map[string]any{"v": v}
	}
	// 256 strings of 120 "é": 61 KiB canonical, 185356 characters.
	eff, canonical, err := strs.Effective(items(strings.Repeat("é", 120), 256))
	if err != nil || len(canonical) > MaxParameterBytes {
		t.Fatalf("the parameters must be valid: %d bytes, %v", len(canonical), err)
	}
	if size := requireSize(t, "escaped strings", eff); size != 12+256*(6*120+4) {
		t.Fatalf("size %d", size)
	}
	// 256 ASCII strings of 260 characters: over the budget, but the
	// expression is shorter than the limit.
	over := items(strings.Repeat("x", 260), 256)
	if _, _, err := strs.Effective(over); err == nil || !strings.Contains(err.Error(), "65536") {
		t.Fatalf("over the budget: %v", err)
	}
	if size := requireSize(t, "over the budget", over); size > MaxExpressionSize {
		t.Fatalf("size %d", size)
	}
}

// TestExpressionSizeDeep: nested objects and arrays to MaxDepth, each
// member in dyn(...), render as the reference below the limit and are
// measured completely above it.
func TestExpressionSizeDeep(t *testing.T) {
	var level func(depth int, value string) any
	level = func(depth int, value string) any {
		if depth == MaxDepth {
			return []any{value, marker}
		}
		if depth%2 == 1 {
			m := map[string]any{}
			for i := range 3 {
				m["k"+strconv.Itoa(i)] = level(depth+1, value)
			}
			return m
		}
		return []any{level(depth+1, value), level(depth+1, value)}
	}
	small := level(1, "x")
	if size := requireSize(t, "deep", small); size > MaxExpressionSize {
		t.Fatalf("size %d", size)
	}
	if _, iss := kyvernoEnv(t).Parse(reference(small)); iss.Err() != nil {
		t.Fatalf("deep: %v", iss.Err())
	}
	if size := requireSize(t, "deep and long", level(1, strings.Repeat("é", 40))); size <= MaxExpressionSize {
		t.Fatalf("size %d", size)
	}
}

// TestExpressionTooLargeError: the error text gives the policy when it is
// known, the reserved variable, the size and the limit, and nothing of
// the value.
func TestExpressionTooLargeError(t *testing.T) {
	v := map[string]any{"v": []any{strings.Repeat(marker, 4000)}}
	err := CheckExpression(v)
	size := len(reference(v))
	want := fmt.Sprintf(`CEL expression too large: the rendered expression of the spec.variables entry "params" has %d characters, more than the limit of 100000 characters of the Kyverno CEL parser; Konstapel does not truncate parameters: supply smaller parameters`, size)
	if err == nil || err.Error() != want {
		t.Fatalf("got %v\nwant %s", err, want)
	}
	located := AtPolicy(err, "require-labels")
	if located.Error() != `policy "require-labels": `+want || !errors.Is(located, ErrExpressionTooLarge) {
		t.Fatalf("located: %v", located)
	}
	var e *ExpressionTooLargeError
	if errors.As(err, &e); e.Policy != "" {
		t.Error("AtPolicy changed the original error")
	}
	if AtPolicy(errors.New("other"), "p") != nil || AtPolicy(nil, "p") != nil {
		t.Error("AtPolicy located another error")
	}
	if AtPolicy(fmt.Errorf("wrapped: %w", err), "p") == nil {
		t.Error("AtPolicy does not find a wrapped error")
	}
	requireNoValue(t, located.Error())
}

// TestRenderPolicyRefusesTooLargeExpression: RenderPolicy measures the
// expression that it would write and leaves the policy unchanged.
func TestRenderPolicyRefusesTooLargeExpression(t *testing.T) {
	doc := policyDoc(t, renderSource)
	v := map[string]any{"a": strings.Repeat("\x01", MaxExpressionSize/6) + marker}
	err := RenderPolicy(doc, v)
	var e *ExpressionTooLargeError
	if !errors.As(err, &e) || e.Size != len(reference(v)) || e.Limit != MaxExpressionSize {
		t.Fatalf("got %v", err)
	}
	requireNoValue(t, err.Error())
	if !reflect.DeepEqual(doc, policyDoc(t, renderSource)) {
		t.Error("a refused render changed the policy")
	}
	at := padded(t, "\x01", MaxExpressionSize)
	if err := RenderPolicy(doc, at); err != nil {
		t.Fatal(err)
	}
	expr := doc["spec"].(map[string]any)["variables"].([]any)[0].(map[string]any)["expression"].(string)
	if utf8.RuneCountInString(expr) != MaxExpressionSize || expr != reference(at) {
		t.Fatalf("the rendered expression has %d code points", utf8.RuneCountInString(expr))
	}
}

// TestExpressionSizeMemory: a value with a very long literal is measured
// completely, but the writer keeps at most MaxExpressionSize characters,
// and none when it only measures. 1<<20 strings give 12 MiB of literal.
func TestExpressionSizeMemory(t *testing.T) {
	huge := make([]any, 1<<20)
	for i := range huge {
		huge[i] = "xxxxxxxx"
	}
	for _, measure := range []bool{false, true} {
		w := literalWriter{measure: measure}
		err := w.render(huge)
		var e *ExpressionTooLargeError
		if !errors.As(err, &e) || e.Size != 12<<20 || w.n != e.Size {
			t.Fatalf("measure %v: %v", measure, err)
		}
		if kept := w.b.Len(); kept > MaxExpressionSize || (measure && kept != 0) {
			t.Errorf("measure %v: the writer kept %d characters", measure, kept)
		}
	}
	if _, err := Literal(huge); !errors.Is(err, ErrExpressionTooLarge) {
		t.Fatal(err)
	}
}
