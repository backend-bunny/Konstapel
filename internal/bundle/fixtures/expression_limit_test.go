package fixtures

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
)

// The Kyverno CEL expression limit (owner decision 2026-12-24) in the
// authoring tools: a configuration whose rendered params expression is
// longer than MaxExpressionSize characters makes Prepare (and so bundle
// validate, test and build) fail with the location of the configuration
// and the renderer's error; an invalid-parameter fixture records the same
// text. The pinned Kyverno CLI accepts an expression at the limit and
// refuses one more character.

const limitMarker = "CANARY-5f0b2c91-param-value"

// padSchema adds the property pad (up to 256 strings) to the scaffold
// schema, so a test can make the expression as long as it needs.
func padSchema(t *testing.T, dir string) {
	t.Helper()
	edit(t, dir, schemaFile, `"properties": {`, `"properties": {"pad": {"type": "array", "maxItems": 256, "items": {"type": "string"}},`)
}

// withPad writes the scaffold parameters with the given pad strings.
func withPad(t *testing.T, dir, rel string, pad []string) {
	t.Helper()
	doc := map[string]any{"labels": []any{
		map[string]any{"key": "team", "allowedValues": []any{"platform", "payments"}},
		map[string]any{"key": "owner"},
	}, "pad": pad}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	write(t, dir, rel, string(raw))
}

// paramsExpression returns the rendered params expression of the first
// configuration.
func paramsExpression(t *testing.T, p *Plan) string {
	t.Helper()
	var rendered struct {
		Spec struct {
			Variables []struct {
				Name       string `json:"name"`
				Expression string `json:"expression"`
			} `json:"variables"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(p.Policies[0].Configurations[0].Rendered, &rendered); err != nil {
		t.Fatal(err)
	}
	if rendered.Spec.Variables[0].Name != parameters.ParamsVariable {
		t.Fatalf("variables %+v", rendered.Spec.Variables)
	}
	return rendered.Spec.Variables[0].Expression
}

// sizedPad returns pad strings that make the expression exactly size
// characters long, from base, the length with an empty pad: m strings of
// 600 "é" (3602 characters and a separator each) and one ASCII string.
func sizedPad(t *testing.T, base, size int) []string {
	t.Helper()
	m := (size - base - 2 - 100) / 3604
	x := size - base - 2 - 3604*m
	if x < 0 || x > 4096 {
		t.Fatalf("no pad for %d characters", size)
	}
	pad := make([]string, 0, m+1)
	for range m {
		pad = append(pad, strings.Repeat("é", 600))
	}
	return append(pad, strings.Repeat("x", x))
}

func tooLarge(size int) string {
	return (&parameters.ExpressionTooLargeError{Policy: "require-labels", Size: size, Limit: parameters.MaxExpressionSize}).Error()
}

// limitProject returns a scaffold project with the pad property and the
// length of the params expression with an empty pad.
func limitProject(t *testing.T) (string, int) {
	t.Helper()
	dir := newProject(t)
	padSchema(t, dir)
	withPad(t, dir, paramsFile, []string{})
	p, err := Prepare(dir)
	if err != nil {
		t.Fatal(err)
	}
	return dir, len(paramsExpression(t, p))
}

func TestPrepareExpressionLimit(t *testing.T) {
	dir, base := limitProject(t)
	for _, d := range []int{-1, 0, 1} {
		size := parameters.MaxExpressionSize + d
		withPad(t, dir, paramsFile, sizedPad(t, base, size))
		p, err := Prepare(dir)
		if d <= 0 {
			if err != nil {
				t.Fatalf("%d characters: %v", size, err)
			}
			if got := len(paramsExpression(t, p)); got != size {
				t.Fatalf("expression of %d characters, want %d", got, size)
			}
			continue
		}
		want := manifestFile + ": configuration team-and-owner: render: " + tooLarge(size)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%d characters: got %v\nwant %s", size, err, want)
		}
	}

	// An escape-heavy invalid-parameter fixture: valid under the schema
	// and the 64 KiB budget, refused by the renderer with the same text.
	withPad(t, dir, paramsFile, []string{})
	pad := make([]string, 200)
	for i := range pad {
		pad[i] = limitMarker + strings.Repeat("ééé\x01\"", 20)
	}
	withPad(t, dir, "tests/require-labels/too-long.json", pad)
	edit(t, dir, manifestFile, "invalidParameters:\n", "invalidParameters:\n  - name: too-long-expression\n    parameters: too-long.json\n    error: CEL expression too large\n")
	p, err := Prepare(dir)
	if err != nil {
		t.Fatal(err)
	}
	empty := len(paramsExpression(t, p))
	// Each string: quotes, the marker and 20 times three \u00e9, \u0001
	// and \" (26 characters); 200 strings and 199 separators.
	size := empty + 200*(2+len(limitMarker)+20*26) + 2*199
	var rejection string
	for _, inv := range p.Policies[0].Invalid {
		if inv.Name == "too-long-expression" {
			rejection = inv.Rejection
		}
	}
	if rejection != tooLarge(size) {
		t.Fatalf("rejection %q\nwant %q", rejection, tooLarge(size))
	}
	if strings.Contains(rejection, limitMarker[:8]) || strings.Contains(rejection, "dyn(") {
		t.Fatalf("the rejection shows a value: %s", rejection)
	}
}

// TestRunExpressionLimit: the pinned Kyverno CLI compiles a rendered
// expression of exactly MaxExpressionSize characters, and refuses the same
// policy with one more character in the params expression, with the size
// that the renderer reports.
func TestRunExpressionLimit(t *testing.T) {
	requireKyverno(t)
	ctx := context.Background()
	dir, base := limitProject(t)
	withPad(t, dir, paramsFile, sizedPad(t, base, parameters.MaxExpressionSize))
	p, err := Prepare(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(paramsExpression(t, p)); got != parameters.MaxExpressionSize {
		t.Fatalf("expression of %d characters", got)
	}
	r, err := Run(ctx, p, Kyverno{}, nil)
	if err != nil || !r.Passed {
		t.Fatalf("at the limit: %v %+v", err, r)
	}

	// One character more, only in the params expression: the renderer
	// never writes this policy, so the test changes the rendered bytes.
	cp := &p.Policies[0].Configurations[0]
	expr := paramsExpression(t, p)
	longer := strings.Replace(expr, `"xx`, `"xxx`, 1)
	if len(longer) != parameters.MaxExpressionSize+1 {
		t.Fatalf("%d characters", len(longer))
	}
	oldJSON, _ := json.Marshal(expr)
	newJSON, _ := json.Marshal(longer)
	cp.Rendered = []byte(strings.Replace(string(cp.Rendered), string(oldJSON), string(newJSON), 1))
	if len(paramsExpression(t, p)) != parameters.MaxExpressionSize+1 {
		t.Fatal("the rendered policy did not change")
	}
	_, err = Run(ctx, p, Kyverno{}, nil)
	want := fmt.Sprintf("expression code point size exceeds limit: size: %d, limit %d", parameters.MaxExpressionSize+1, parameters.MaxExpressionSize)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("one over the limit: %v", err)
	}
}
