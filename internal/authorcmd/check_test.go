package authorcmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle/fixtures"
	"github.com/backend-bunny/Konstapel/internal/bundle/oscalresolve"
)

// resolveMapping replaces the unresolved mapping placeholder of a new
// project with a mapping to the example control of the generated catalog.
func resolveMapping(t *testing.T, dir string) {
	t.Helper()
	p := filepath.Join(dir, "oscal", "component-definition.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	cd := doc["component-definition"].(map[string]any)
	for _, c := range cd["components"].([]any) {
		cis, _ := c.(map[string]any)["control-implementations"].([]any)
		for _, ci := range cis {
			for _, ir := range ci.(map[string]any)["implemented-requirements"].([]any) {
				req := ir.(map[string]any)
				req["control-id"] = "example-1"
				req["description"] = "The check covers the labels of the example control completely."
				var keep []any
				for _, prop := range req["props"].([]any) {
					if prop.(map[string]any)["name"] != "mapping-placeholder" {
						keep = append(keep, prop)
					}
				}
				req["props"] = keep
			}
		}
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, out, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestValidateTestUsage(t *testing.T) {
	for _, tc := range []struct {
		args     []string
		code     int
		out, err string
	}{
		{[]string{"-h"}, 0, "validate  validate the project", ""},
		{[]string{"validate", "-h"}, 0, "Usage: konstapel bundle validate [DIR]", ""},
		{[]string{"test", "-h"}, 0, "exactly Kyverno CLI " + fixtures.KyvernoVersion, ""},
		{[]string{"validate", "a", "b"}, 1, "", "name at most one project directory"},
		{[]string{"test", "--bogus"}, 1, "", "flag provided but not defined: -bogus"},
		{[]string{"validate", "absent"}, 1, "", "The project is not valid."},
		{[]string{"test", "absent"}, 1, "", "No test ran. test-result.json was not changed."},
	} {
		code, out, errOut := run(tc.args...)
		if code != tc.code || !strings.Contains(out, tc.out) || !strings.Contains(errOut, tc.err) || (tc.out == "" && out != "") {
			t.Errorf("%q: exit %d stdout %q stderr %q", tc.args, code, out, errOut)
		}
	}
}

// TestValidate: a new project is not valid until its mapping placeholder
// is resolved; then validate passes and reports the fixture result. A
// policy with sibling validations is refused with the instruction to
// split it.
func TestValidate(t *testing.T) {
	if _, err := (oscalresolve.Resolver{}).Check(t.Context()); err != nil {
		if os.Getenv("KONSTAPEL_REQUIRE_OSCAL_RESOLVER") != "" {
			t.Fatalf("%s is required (KONSTAPEL_REQUIRE_OSCAL_RESOLVER is set): %v", oscalresolve.ToolName, err)
		}
		t.Skipf("no supported OSCAL resolver: %v", err)
	}
	t.Chdir(t.TempDir())
	if code, _, errOut := run("init", "--repository", repo, "acme"); code != 0 {
		t.Fatal(errOut)
	}
	code, out, errOut := run("validate", "acme")
	if code != 1 || out != "" || !strings.Contains(errOut, "unresolved mapping placeholder: 1") || !strings.Contains(errOut, "The project is not valid.") {
		t.Fatalf("placeholder: exit %d stdout %q stderr %q", code, out, errOut)
	}
	resolveMapping(t, "acme")
	code, out, errOut = run("validate", "acme")
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d stderr %q", code, errOut)
	}
	for _, want := range []string{
		"Bundle project acme 0.1.0 in acme:",
		"policy require-labels: check require-labels, 1 configurations, 2 resources, 1 invalid-parameter fixtures",
		"baseline custom: profile oscal/profile.json resolved, 1 mappings in oscal/component-definition.json",
		"Fixture result: test-result.json does not exist. Run konstapel bundle test.",
		"The project is valid.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout %q lacks %q", out, want)
		}
	}
	// Without the resolver, validate names it and does not pass.
	t.Run("no resolver", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		code, _, errOut := run("validate", "acme")
		if code != 1 || !strings.Contains(errOut, "oscal-cli not found") || !strings.Contains(errOut, "Konstapel does not download it") {
			t.Errorf("exit %d stderr %q", code, errOut)
		}
	})
	// The working directory is the default project.
	t.Chdir("acme")
	if code, _, errOut := run("validate"); code != 0 {
		t.Fatalf("validate in the project: %s", errOut)
	}
	// A component definition that the C2P conversion of the export would
	// refuse does not validate: the same check, with the JSON pointer.
	cdPath := filepath.Join("oscal", "component-definition.json")
	cdRaw, err := os.ReadFile(cdPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ from, to, want string }{
		{`"oscal-version": "1.1.3"`, `"oscal-version": "1.2.3"`, `states OSCAL "1.2.3" at /component-definition/metadata/oscal-version: the C2P conversion reads only OSCAL 1.1.3 component definitions`},
		{`"oscal-version": "1.1.3"`, `"oscal-version": "1.1.3", "x-review": "kept?"`, `the C2P OSCAL 1.1.3 model does not keep /component-definition/metadata/x-review`},
	} {
		edited := strings.Replace(string(cdRaw), c.from, c.to, 1)
		if edited == string(cdRaw) {
			t.Fatalf("%q not in the component definition", c.from)
		}
		if err := os.WriteFile(cdPath, []byte(edited), 0o644); err != nil {
			t.Fatal(err)
		}
		if code, _, errOut := run("validate"); code != 1 || !strings.Contains(errOut, c.want) || !strings.Contains(errOut, "The project is not valid.") {
			t.Errorf("%s: exit %d stderr %q", c.to, code, errOut)
		}
	}
	// The OSCAL 1.1.3 schema (the pinned copy in the program) and the
	// Framework_Short_Name of the baseline: also checks of the export.
	for _, c := range []struct {
		edit func(cd map[string]any)
		want string
	}{
		{func(cd map[string]any) { cd["uuid"] = "not-a-uuid" },
			`oscal/component-definition.json: the component definition does not conform to the OSCAL 1.1.3 schema at /component-definition/uuid`},
		{func(cd map[string]any) {
			comp := cd["components"].([]any)[0].(map[string]any)
			ci := comp["control-implementations"].([]any)[0].(map[string]any)
			ci["props"] = []any{map[string]any{"name": "Framework_Short_Name", "value": "other-framework"}}
		}, `a control implementation of baseline custom states the Framework_Short_Name "other-framework" at /component-definition/components/0/control-implementations/0/props/0/value`},
	} {
		var doc map[string]any
		if err := json.Unmarshal(cdRaw, &doc); err != nil {
			t.Fatal(err)
		}
		c.edit(doc["component-definition"].(map[string]any))
		edited, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cdPath, edited, 0o644); err != nil {
			t.Fatal(err)
		}
		if code, _, errOut := run("validate"); code != 1 || !strings.Contains(errOut, c.want) || !strings.Contains(errOut, "The project is not valid.") {
			t.Errorf("%s: exit %d stderr %q", c.want, code, errOut)
		}
	}
	if err := os.WriteFile(cdPath, cdRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	pol := filepath.Join("policies", "require-labels.yaml")
	raw, _ := os.ReadFile(pol)
	if err := os.WriteFile(pol, []byte(strings.Replace(string(raw), "  validations:\n", "  validations:\n    - expression: \"true\"\n", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = run("validate")
	if code != 1 || !strings.Contains(errOut, "spec.validations has 2 entries") || !strings.Contains(errOut, "Write one policy with one validation for each") {
		t.Errorf("sibling validations: exit %d stderr %q", code, errOut)
	}
	// An invalid project writes no result.
	if code, _, errOut := run("test"); code != 1 || !strings.Contains(errOut, "No test ran") {
		t.Errorf("test of an invalid project: exit %d stderr %q", code, errOut)
	}
	if _, err := os.Stat(fixtures.ResultFile); !os.IsNotExist(err) {
		t.Errorf("a result was written: %v", err)
	}
}

// TestTestMissingKyverno: without the Kyverno CLI, test names the tool,
// the version and the instructions, and writes no result.
func TestTestMissingKyverno(t *testing.T) {
	t.Chdir(t.TempDir())
	if code, _, errOut := run("init", "--repository", repo, "acme"); code != 0 {
		t.Fatal(errOut)
	}
	t.Setenv("PATH", t.TempDir())
	code, out, errOut := run("test", "acme")
	if code != 1 || out != "" || !strings.Contains(errOut, "kyverno not found: install exactly the Kyverno CLI "+fixtures.KyvernoVersion) ||
		!strings.Contains(errOut, "Konstapel does not download it") || !strings.Contains(errOut, "No test ran. test-result.json was not changed.") {
		t.Errorf("exit %d stdout %q stderr %q", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join("acme", fixtures.ResultFile)); !os.IsNotExist(err) {
		t.Errorf("a result was written: %v", err)
	}
}

// TestTest runs the fixtures of a new project with the pinned Kyverno CLI:
// they pass and the result is current; a changed fixture makes it stale,
// and a fixture without its expected result fails the test and the
// result.
func TestTest(t *testing.T) {
	if _, err := (fixtures.Kyverno{}).Check(t.Context()); err != nil {
		if os.Getenv("KONSTAPEL_REQUIRE_KYVERNO") != "" {
			t.Fatalf("the Kyverno CLI is required (KONSTAPEL_REQUIRE_KYVERNO is set): %v", err)
		}
		t.Skipf("no supported Kyverno CLI: %v", err)
	}
	t.Chdir(t.TempDir())
	if code, _, errOut := run("init", "--repository", repo, "acme"); code != 0 {
		t.Fatal(errOut)
	}
	resolveMapping(t, "acme")
	code, out, errOut := run("test", "acme")
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errOut)
	}
	for _, want := range []string{
		"Testing bundle project acme 0.1.0 in acme with Kyverno CLI " + fixtures.KyvernoVersion + ":",
		"ok   pass v1/Pod/default/labelled (tests/require-labels/pass.yaml#0)",
		"ok   fail v1/Pod/default/unlabelled (tests/require-labels/fail.yaml#0)",
		"invalid parameters undeclared-member: refused",
		"Wrote test-result.json: passed.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout %q lacks %q", out, want)
		}
	}
	if _, out, _ := run("validate", "acme"); !strings.Contains(out, "Fixture result: test-result.json is current and passed.") {
		t.Errorf("validate after test: %q", out)
	}
	params := filepath.Join("acme", "tests", "require-labels", "parameters.json")
	raw, _ := os.ReadFile(params)
	if err := os.WriteFile(params, []byte(strings.Replace(string(raw), `{ "key": "owner" }`, `{ "key": "owner", "allowedValues": ["bob"] }`, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, out, _ := run("validate", "acme"); !strings.Contains(out, "stale fixture result") || !strings.Contains(out, "tests/require-labels/parameters.json changed") {
		t.Errorf("validate after a change: %q", out)
	}
	code, out, _ = run("test", "acme")
	if code != 1 || !strings.Contains(out, "FAIL pass v1/Pod/default/labelled") || !strings.Contains(out, "expected pass, got fail") ||
		!strings.Contains(out, "Wrote test-result.json: failed.") {
		t.Errorf("failing fixture: exit %d stdout %q", code, out)
	}
	if _, out, _ := run("validate", "acme"); !strings.Contains(out, "failed fixture result") {
		t.Errorf("validate after a failed test: %q", out)
	}
}
