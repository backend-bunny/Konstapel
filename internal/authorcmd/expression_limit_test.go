package authorcmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/bundle/fixtures"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
)

// The Kyverno CEL expression limit (owner decision 2026-12-24) in the
// authoring commands: bundle profile and bundle test refuse parameters
// whose rendered expression is too long with the renderer's error (the
// policy, the reserved variable, the rendered size and the limit), print
// no parameter value and write nothing.

const limitMarker = "CANARY-5f0b2c91-param-value"

// tooLongValues are 200 strings of the marker and 120 "é": 54007 bytes of
// canonical JSON and an expression of tooLongSize characters.
func tooLongValues() string {
	items := make([]string, 200)
	for i := range items {
		items[i] = `"` + limitMarker + strings.Repeat("é", 120) + `"`
	}
	return `{"v":[` + strings.Join(items, ",") + `]}`
}

const tooLongSize = 11 + 200*(2+len(limitMarker)+6*120) + 2*199 + 3

func requireNoValue(t *testing.T, out ...string) {
	t.Helper()
	for _, o := range out {
		if strings.Contains(o, limitMarker[:8]) || strings.Contains(o, "dyn(") || strings.Contains(o, "é") {
			t.Fatalf("the output shows a parameter value: %s", o)
		}
	}
}

func TestProfileExpressionLimit(t *testing.T) {
	t.Chdir(t.TempDir())
	a, err := bundletest.V2(bundletest.V2Options{TeamSchema: true, Mutate: func(files map[string][]byte, _ *bundle.Descriptor) {
		files["content/schemas/team.json"] = []byte(`{"type":"object","additionalProperties":false,"properties":{"v":{"type":"array","maxItems":256,"items":{"type":"string"}}}}` + "\n")
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := bundle.WriteLayout("layout", a); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("values.yaml", []byte("require-team-label: "+tooLongValues()+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	want := (&parameters.ExpressionTooLargeError{Policy: "require-team-label", Size: tooLongSize, Limit: parameters.MaxExpressionSize}).Error()
	code, out, errOut := run("profile", "--digest", a.ManifestDigest, "--baseline", "custom", "--values", "values.yaml", "--out", "p.yaml", "layout")
	if code != 1 || out != "" || !strings.Contains(errOut, want) || !strings.Contains(errOut, "No profile was generated.") {
		t.Fatalf("exit %d stdout %q stderr %q\nwant %s", code, out, errOut, want)
	}
	requireNoValue(t, out, errOut)
	if _, err := os.Stat("p.yaml"); !os.IsNotExist(err) {
		t.Fatalf("a profile was written: %v", err)
	}
}

func TestTestExpressionLimit(t *testing.T) {
	t.Chdir(t.TempDir())
	if code, _, errOut := run("init", "--repository", repo, "acme"); code != 0 {
		t.Fatal(errOut)
	}
	schema := filepath.Join("acme", "schemas", "require-labels.json")
	raw, err := os.ReadFile(schema)
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(raw), `"properties": {`, `"properties": {"v": {"type": "array", "maxItems": 256, "items": {"type": "string"}},`, 1)
	if err := os.WriteFile(schema, []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	values := strings.Replace(tooLongValues(), `{"v":`, `{"labels":[{"key":"team"}],"v":`, 1)
	if err := os.WriteFile(filepath.Join("acme", "tests", "require-labels", "parameters.json"), []byte(values), 0o644); err != nil {
		t.Fatal(err)
	}
	// `{"labels": dyn([{"allowedValues": dyn([]), "key": dyn("team")}]), ` comes before the strings.
	size := tooLongSize + len(`"labels": dyn([{"allowedValues": dyn([]), "key": dyn("team")}]), `)
	want := "tests/require-labels/tests.yaml: configuration team-and-owner: render: " +
		(&parameters.ExpressionTooLargeError{Policy: "require-labels", Size: size, Limit: parameters.MaxExpressionSize}).Error()
	code, out, errOut := run("test", "acme")
	if code != 1 || out != "" || !strings.Contains(errOut, want) || !strings.Contains(errOut, "No test ran.") {
		t.Fatalf("exit %d stdout %q stderr %q\nwant %s", code, out, errOut, want)
	}
	requireNoValue(t, out, errOut)
	if _, err := os.Stat(filepath.Join("acme", fixtures.ResultFile)); !os.IsNotExist(err) {
		t.Errorf("a result was written: %v", err)
	}
}
