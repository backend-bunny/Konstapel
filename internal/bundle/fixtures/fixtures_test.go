package fixtures

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
	"github.com/backend-bunny/Konstapel/internal/bundle/scaffold"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

const repo = "https://git.example.com/acme/policies"

// newProject writes a new scaffold project into a temporary directory.
func newProject(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "acme")
	plan, err := scaffold.Plan(scaffold.Options{Name: "acme", Repository: repo, Now: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if err := scaffold.Write(dir, plan); err != nil {
		t.Fatal(err)
	}
	return dir
}

func write(t *testing.T, dir, rel, data string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, dir, rel string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// edit replaces old with new in a project file; old must occur.
func edit(t *testing.T, dir, rel, old, new string) {
	t.Helper()
	s := read(t, dir, rel)
	if !strings.Contains(s, old) {
		t.Fatalf("%s does not contain %q", rel, old)
	}
	write(t, dir, rel, strings.Replace(s, old, new, 1))
}

const (
	policyFile   = "policies/require-labels.yaml"
	schemaFile   = "schemas/require-labels.json"
	manifestFile = "tests/require-labels/tests.yaml"
	paramsFile   = "tests/require-labels/parameters.json"
)

// TestPrepareScaffold: the generated project prepares. The configuration
// renders with targeting.Render, the renderer of the controller: the
// policy has the effective parameters as a CEL literal, the owned fields
// and the name of the contribution.
func TestPrepareScaffold(t *testing.T) {
	dir := newProject(t)
	p, err := Prepare(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Policies) != 1 || len(p.Policies[0].Configurations) != 1 || len(p.Policies[0].Invalid) != 1 {
		t.Fatalf("plan %+v", p.Policies)
	}
	pp := p.Policies[0]
	cp := pp.Configurations[0]
	if cp.Name != "team-and-owner" || len(cp.Cases) != 2 || cp.Cases[0].Expected != Pass || cp.Cases[1].Expected != Fail {
		t.Fatalf("configuration %+v", cp)
	}
	if got := cp.Cases[0].Resource(); got != "v1/Pod/default/labelled" {
		t.Errorf("resource %s", got)
	}
	if want := `{"labels":[{"allowedValues":["platform","payments"],"key":"team"},{"allowedValues":[],"key":"owner"}]}`; string(cp.Effective) != want {
		t.Errorf("effective %s", cp.Effective)
	}

	// The same rendering as a direct call of the shared renderer.
	raw := []byte(read(t, dir, policyFile))
	m, err := targeting.ParsePolicyManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	c := contribution(p.Definition, p.Definition.Policies[0], cp.Effective)
	obj, err := targeting.Render(c, targeting.PolicySource{
		Manifest: m, SourceDigest: "sha256:" + hexSum(raw), ParametersValidated: true,
		ParameterSchema: []byte(read(t, dir, schemaFile)), ParameterContract: parameters.ContractV1,
	})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(obj.Object)
	if string(want) != string(cp.Rendered) || cp.PolicyName != targeting.PolicyName(c) {
		t.Errorf("the plan does not render as targeting.Render")
	}
	var rendered struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
		Spec struct {
			ValidationActions []string `json:"validationActions"`
			MatchConstraints  struct {
				NamespaceSelector map[string]any `json:"namespaceSelector"`
			} `json:"matchConstraints"`
			Variables []struct {
				Name       string `json:"name"`
				Expression string `json:"expression"`
			} `json:"variables"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(cp.Rendered, &rendered); err != nil {
		t.Fatal(err)
	}
	if rendered.Spec.Variables[0].Name != "params" || !strings.Contains(rendered.Spec.Variables[0].Expression, `"key": dyn("owner")`) {
		t.Errorf("params %+v", rendered.Spec.Variables[0])
	}
	if rendered.Metadata.Annotations[targeting.AnnotationParameters] != string(cp.Effective) ||
		rendered.Spec.MatchConstraints.NamespaceSelector == nil || len(rendered.Spec.ValidationActions) != 1 {
		t.Errorf("owned fields %+v", rendered)
	}
	if !strings.Contains(pp.Invalid[0].Rejection, `property "values" is not declared`) {
		t.Errorf("rejection %q", pp.Invalid[0].Rejection)
	}
	// Inputs: bundle.yaml and the files of policies/, schemas/, tests/
	// only, in path order.
	var paths []string
	for _, in := range p.Inputs {
		paths = append(paths, in.Path)
	}
	if got := strings.Join(paths, " "); got != "bundle.yaml policies/require-labels.yaml schemas/require-labels.json "+
		"tests/require-labels/fail.yaml tests/require-labels/invalid-undeclared-member.json tests/require-labels/parameters.json "+
		"tests/require-labels/pass.yaml tests/require-labels/tests.yaml" {
		t.Errorf("inputs %s", got)
	}
}

// TestPrepareRefusals: each problem is reported with its file and an
// instruction.
func TestPrepareRefusals(t *testing.T) {
	cases := []struct {
		name   string
		change func(t *testing.T, dir string)
		want   string
	}{
		{"two validations", func(t *testing.T, dir string) {
			edit(t, dir, policyFile, "  validations:\n", "  validations:\n    - expression: \"true\"\n      message: second\n")
		}, "spec.validations has 2 entries"},
		{"no validation", func(t *testing.T, dir string) {
			s := read(t, dir, policyFile)
			write(t, dir, policyFile, s[:strings.Index(s, "  validations:")])
		}, "spec.validations is missing"},
		{"own namespace selector", func(t *testing.T, dir string) {
			edit(t, dir, policyFile, "  matchConstraints:\n", "  matchConstraints:\n    namespaceSelector: {}\n")
		}, "Konstapel owns the namespace scope"},
		{"cluster-scoped", func(t *testing.T, dir string) {
			edit(t, dir, policyFile, `resources: ["pods", "replicationcontrollers"]`, `resources: ["pods", "namespaces"]`)
		}, "only namespaced workload resources"},
		{"metadata name", func(t *testing.T, dir string) {
			edit(t, dir, policyFile, "  name: require-labels\n", "  name: other\n")
		}, `bundle.yaml names the policy "require-labels" but metadata.name is other`},
		{"two documents", func(t *testing.T, dir string) {
			write(t, dir, policyFile, read(t, dir, policyFile)+"---\nkind: X\n")
		}, "exactly one YAML document"},
		{"repeated key", func(t *testing.T, dir string) {
			edit(t, dir, policyFile, "kind: ValidatingPolicy\n", "kind: ValidatingPolicy\nkind: ValidatingPolicy\n")
		}, "already defined"},
		{"no params variable", func(t *testing.T, dir string) {
			edit(t, dir, policyFile, "    - name: params\n      expression: \"{}\"\n", "")
		}, "no spec.variables entry named \"params\""},
		{"checkID differs", func(t *testing.T, dir string) {
			edit(t, dir, "bundle.yaml", "checkID: require-labels", "checkID: other")
		}, `checkID "other" must equal ruleID "require-labels"`},
		{"other provider", func(t *testing.T, dir string) {
			edit(t, dir, "bundle.yaml", "provider: konstapel-kyverno/v1", "provider: other/v1")
		}, "bundle projects support only konstapel-kyverno/v1"},
		{"missing manifest", func(t *testing.T, dir string) {
			os.Remove(filepath.Join(dir, manifestFile))
		}, "the fixture manifest tests/require-labels/tests.yaml does not exist"},
		{"manifest format", func(t *testing.T, dir string) {
			edit(t, dir, manifestFile, "format: konstapel.policy.bundle.tests/v1", "format: konstapel.policy.bundle.tests/v2")
		}, `unsupported format "konstapel.policy.bundle.tests/v2"`},
		{"manifest unknown member", func(t *testing.T, dir string) {
			edit(t, dir, manifestFile, "    pass: [pass.yaml]\n", "    pass: [pass.yaml]\n    expect: [x]\n")
		}, "field expect not found"},
		{"manifest anchor", func(t *testing.T, dir string) {
			edit(t, dir, manifestFile, "    pass: [pass.yaml]\n", "    pass: &p [pass.yaml]\n")
		}, "anchors are not allowed"},
		{"path escape", func(t *testing.T, dir string) {
			edit(t, dir, manifestFile, "pass: [pass.yaml]", "pass: [../other/pass.yaml]")
		}, "must be a clean relative path"},
		{"no fail resource", func(t *testing.T, dir string) {
			edit(t, dir, manifestFile, "    fail: [fail.yaml]\n", "")
			os.Remove(filepath.Join(dir, "tests/require-labels/fail.yaml"))
		}, "at least one resource that must pass and one that must fail (now 1 pass, 0 fail)"},
		{"no pass resource", func(t *testing.T, dir string) {
			edit(t, dir, manifestFile, "    pass: [pass.yaml]\n", "")
			os.Remove(filepath.Join(dir, "tests/require-labels/pass.yaml"))
		}, "(now 0 pass, 1 fail)"},
		{"missing resource file", func(t *testing.T, dir string) {
			os.Remove(filepath.Join(dir, "tests/require-labels/pass.yaml"))
		}, "tests/require-labels/pass.yaml does not exist"},
		{"configuration without parameters", func(t *testing.T, dir string) {
			edit(t, dir, manifestFile, "    parameters: parameters.json\n", "")
			os.Remove(filepath.Join(dir, paramsFile))
		}, "name the parameters file of the configuration"},
		{"invalid configuration parameters", func(t *testing.T, dir string) {
			write(t, dir, paramsFile, `{"labels":[{"key":"Bad Key"}]}`)
		}, `parameters /labels/0/key: "Bad Key" does not match the pattern`},
		{"no invalid fixture", func(t *testing.T, dir string) {
			s := read(t, dir, manifestFile)
			write(t, dir, manifestFile, s[:strings.Index(s, "invalidParameters:")])
			os.Remove(filepath.Join(dir, "tests/require-labels/invalid-undeclared-member.json"))
		}, "name at least one invalidParameters fixture"},
		{"accepted invalid fixture", func(t *testing.T, dir string) {
			write(t, dir, "tests/require-labels/invalid-undeclared-member.json", `{"labels":[{"key":"team"}]}`)
		}, "the contract accepts tests/require-labels/invalid-undeclared-member.json"},
		{"other rejection", func(t *testing.T, dir string) {
			write(t, dir, "tests/require-labels/invalid-undeclared-member.json", `{"labels":[]}`)
		}, `the error does not contain "property \"values\" is not declared"`},
		{"unreferenced fixture file", func(t *testing.T, dir string) {
			write(t, dir, "tests/require-labels/notes.txt", "x")
		}, "tests/require-labels/notes.txt: the file is not a fixture of a policy"},
		{"fixtures of an unknown policy", func(t *testing.T, dir string) {
			write(t, dir, "tests/other/tests.yaml", "x")
		}, "tests/other/tests.yaml: the file is not a fixture of a policy"},
		{"symbolic link", func(t *testing.T, dir string) {
			if err := os.Symlink("pass.yaml", filepath.Join(dir, "tests/require-labels/link.yaml")); err != nil {
				t.Fatal(err)
			}
		}, "is a symbolic link"},
		{"duplicate resource", func(t *testing.T, dir string) {
			edit(t, dir, "tests/require-labels/fail.yaml", "name: unlabelled", "name: labelled")
		}, "Pod default/labelled is in tests/require-labels/fail.yaml#0 and Pod default/labelled is in tests/require-labels/pass.yaml#0"},
		// kyverno test matches a result by namespace and name and ignores
		// the kind: two kinds with one name double the results.
		{"same name of another kind", func(t *testing.T, dir string) {
			edit(t, dir, "tests/require-labels/fail.yaml", "kind: Pod\nmetadata:\n  name: unlabelled", "kind: ReplicationController\nmetadata:\n  name: labelled")
		}, "ReplicationController default/labelled is in tests/require-labels/fail.yaml#0 and Pod default/labelled is in tests/require-labels/pass.yaml#0"},
		{"resource without name", func(t *testing.T, dir string) {
			edit(t, dir, "tests/require-labels/pass.yaml", "  name: labelled\n", "")
		}, "a resource needs apiVersion, kind and metadata.name"},
		{"list resource", func(t *testing.T, dir string) {
			edit(t, dir, "tests/require-labels/pass.yaml", "kind: Pod", "kind: PodList")
		}, "write each resource as its own document"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := newProject(t)
			tc.change(t, dir)
			_, err := Prepare(dir)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v\nwant an error containing %q", err, tc.want)
			}
			if strings.HasPrefix(tc.name, "manifest") && strings.Contains(err.Error(), "is not a fixture of a policy") {
				t.Errorf("an invalid manifest also reports its files: %v", err)
			}
		})
	}
}

// TestPrepareWithoutSchema: a policy without a parameter schema has
// configurations without parameters and no invalid-parameter fixture;
// parameters for it are refused.
func TestPrepareWithoutSchema(t *testing.T) {
	dir := newProject(t)
	edit(t, dir, "bundle.yaml", "    parameterSchema: schemas/require-labels.json\n", "")
	edit(t, dir, "bundle.yaml", "parameterContract: konstapel.policy.parameters/v1\n", "")
	edit(t, dir, policyFile, "    - name: params\n      expression: \"{}\"\n", "")
	edit(t, dir, policyFile, "variables.params.labels.all(", "[{\"key\": \"team\", \"allowedValues\": [\"platform\"]}, {\"key\": \"owner\", \"allowedValues\": []}].all(")
	os.Remove(filepath.Join(dir, schemaFile))
	os.Remove(filepath.Join(dir, "tests/require-labels/invalid-undeclared-member.json"))
	s := read(t, dir, manifestFile)
	write(t, dir, manifestFile, s[:strings.Index(s, "invalidParameters:")])

	if _, err := Prepare(dir); err == nil || !strings.Contains(err.Error(), "the configuration must not name parameters") {
		t.Fatalf("parameters for a policy without a schema: %v", err)
	}
	edit(t, dir, manifestFile, "    parameters: parameters.json\n", "")
	os.Remove(filepath.Join(dir, paramsFile))
	p, err := Prepare(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cp := p.Policies[0].Configurations[0]; cp.Effective != nil || cp.Parameters != "" || len(cp.Rendered) == 0 {
		t.Errorf("configuration %+v", cp)
	}
	write(t, dir, manifestFile, read(t, dir, manifestFile)+"invalidParameters:\n  - name: x\n    parameters: x.json\n")
	write(t, dir, "tests/require-labels/x.json", "{}")
	if _, err := Prepare(dir); err == nil || !strings.Contains(err.Error(), "the policy has no parameter schema, so it accepts no parameters") {
		t.Fatalf("invalid fixture without a schema: %v", err)
	}
}

// passedResult is the result of a run in which every case has its
// expected result, without Kyverno.
func passedResult(t *testing.T, p *Plan) *Result {
	t.Helper()
	outcomes := make([][][]Outcome, len(p.Policies))
	for i, pp := range p.Policies {
		outcomes[i] = make([][]Outcome, len(pp.Configurations))
		for j, cp := range pp.Configurations {
			for _, c := range cp.Cases {
				outcomes[i][j] = append(outcomes[i][j], Outcome{Result: c.Expected, Reason: "Ok"})
			}
		}
	}
	return newResult(p, KyvernoVersion, outcomes)
}

// TestCheckResultStale: the gate accepts a passed result for the current
// inputs and refuses a missing, failed or stale one: each changed input,
// configuration, render or tool version makes the result stale.
func TestCheckResultStale(t *testing.T) {
	ctx := context.Background()
	fresh := func(t *testing.T) (string, *Result) {
		dir := newProject(t)
		p, err := Prepare(dir)
		if err != nil {
			t.Fatal(err)
		}
		r := passedResult(t, p)
		if err := WriteResult(dir, r); err != nil {
			t.Fatal(err)
		}
		return dir, r
	}
	dir, _ := fresh(t)
	if _, err := CheckResult(ctx, dir); err != nil {
		t.Fatalf("current result: %v", err)
	}
	// The result file itself and the OSCAL documents are no inputs.
	edit(t, dir, "oscal/catalog.json", "Example", "Changed example")
	if _, err := CheckResult(ctx, dir); err != nil {
		t.Fatalf("an OSCAL edit made the result stale: %v", err)
	}

	empty := newProject(t)
	if _, err := CheckResult(ctx, empty); !errors.Is(err, ErrNoResult) {
		t.Errorf("missing result: %v", err)
	}

	stale := []struct {
		name   string
		change func(t *testing.T, dir string, r *Result)
		want   string
	}{
		{"policy", func(t *testing.T, dir string, _ *Result) {
			edit(t, dir, policyFile, "message: >-", "message: >")
		}, "policies/require-labels.yaml changed"},
		{"schema", func(t *testing.T, dir string, _ *Result) {
			edit(t, dir, schemaFile, `"maxItems": 32`, `"maxItems": 31`)
		}, "schemas/require-labels.json changed"},
		{"fixture resource", func(t *testing.T, dir string, _ *Result) {
			edit(t, dir, "tests/require-labels/pass.yaml", "owner: alice", "owner: bob")
		}, "tests/require-labels/pass.yaml changed"},
		{"effective configuration", func(t *testing.T, dir string, _ *Result) {
			edit(t, dir, paramsFile, `"payments"`, `"billing"`)
		}, "tests/require-labels/parameters.json changed"},
		{"new fixture", func(t *testing.T, dir string, _ *Result) {
			edit(t, dir, manifestFile, "fail: [fail.yaml]", "fail: [fail.yaml, fail2.yaml]")
			write(t, dir, "tests/require-labels/fail2.yaml", strings.Replace(read(t, dir, "tests/require-labels/fail.yaml"), "unlabelled", "other", 1))
		}, "tests/require-labels/fail2.yaml is new"},
		{"definition", func(t *testing.T, dir string, _ *Result) {
			edit(t, dir, "bundle.yaml", "version: 0.1.0", "version: 0.1.1")
		}, "bundle.yaml changed"},
		{"kyverno version", func(t *testing.T, dir string, r *Result) {
			r.Kyverno = "1.18.0"
			if err := WriteResult(dir, r); err != nil {
				t.Fatal(err)
			}
		}, "supports Kyverno CLI " + KyvernoVersion + ", the result is from 1.18.0"},
		{"renderer", func(t *testing.T, dir string, r *Result) {
			// Another renderer gives other bytes for the same inputs.
			r.Policies[0].Configurations[0].Rendered = strings.Repeat("0", 64)
			if err := WriteResult(dir, r); err != nil {
				t.Fatal(err)
			}
		}, "the rendered policy changed"},
		{"parameter contract", func(t *testing.T, dir string, r *Result) {
			r.ParameterContract = "konstapel.policy.parameters/v0"
			if err := WriteResult(dir, r); err != nil {
				t.Fatal(err)
			}
		}, "the parameter contract is konstapel.policy.parameters/v1"},
	}
	for _, tc := range stale {
		t.Run(tc.name, func(t *testing.T) {
			dir, r := fresh(t)
			tc.change(t, dir, r)
			_, err := CheckResult(ctx, dir)
			if !errors.Is(err, ErrStaleResult) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v\nwant ErrStaleResult with %q", err, tc.want)
			}
		})
	}

	t.Run("failed", func(t *testing.T) {
		dir, r := fresh(t)
		c := &r.Policies[0].Configurations[0].Cases[0]
		c.Result, c.Reason, r.Passed = Fail, "Want pass, got fail", false
		if err := WriteResult(dir, r); err != nil {
			t.Fatal(err)
		}
		if _, err := CheckResult(ctx, dir); !errors.Is(err, ErrFailedResult) || !strings.Contains(err.Error(), "expected pass, got fail") {
			t.Fatalf("failed result: %v", err)
		}
		r.Passed = true
		if err := WriteResult(dir, r); err != nil {
			t.Fatal(err)
		}
		if _, err := CheckResult(ctx, dir); !errors.Is(err, ErrStaleResult) || !strings.Contains(err.Error(), "records passed true") {
			t.Fatalf("contradictory result: %v", err)
		}
	})
	t.Run("invalid project", func(t *testing.T) {
		dir, _ := fresh(t)
		edit(t, dir, "tests/require-labels/invalid-undeclared-member.json", `"values"`, `"allowedValues"`)
		if _, err := CheckResult(ctx, dir); err == nil || !strings.Contains(err.Error(), "the contract accepts") {
			t.Fatalf("invalid project: %v", err)
		}
	})
}

// TestResultFormat: a result is canonical, strictly decoded and refused
// by version name.
func TestResultFormat(t *testing.T) {
	dir := newProject(t)
	p, err := Prepare(dir)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := passedResult(t, p).Encode()
	if err != nil {
		t.Fatal(err)
	}
	again, err := passedResult(t, p).Encode()
	if err != nil || string(enc) != string(again) {
		t.Fatal("two encodings differ")
	}
	if _, err := ParseResult(enc); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ raw, want string }{
		"format":        {strings.Replace(string(enc), "test-result/v1", "test-result/v2", 1), `unsupported format "konstapel.policy.bundle.test-result/v2"`},
		"unknown":       {strings.Replace(string(enc), `"passed": true`, `"passed": true, "time": "now"`, 1), "unknown field"},
		"repeated":      {strings.Replace(string(enc), `"passed": true`, `"passed": true, "passed": true`, 1), "duplicate JSON key"},
		"not canonical": {strings.Replace(string(enc), "\n  ", "\n ", 1), "not in the canonical form"},
		"trailing":      {string(enc) + "{}", "trailing data"},
	} {
		if _, err := ParseResult([]byte(tc.raw)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
	for _, s := range []string{"time", "duration", dir} {
		if strings.Contains(string(enc), s) {
			t.Errorf("the result contains %q", s)
		}
	}
	// A symbolic link at the result path is refused, not followed.
	target := filepath.Join(t.TempDir(), "elsewhere.json")
	if err := os.Symlink(target, filepath.Join(dir, ResultFile)); err != nil {
		t.Fatal(err)
	}
	if err := WriteResult(dir, passedResult(t, p)); err == nil {
		t.Error("WriteResult followed a symbolic link")
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Error("WriteResult wrote through the link")
	}
}

// TestParseManifest covers the limits and names of the manifest.
func TestParseManifest(t *testing.T) {
	head := "format: " + bundle.TestsFormatV1 + "\n"
	for name, tc := range map[string]struct{ raw, want string }{
		"no configuration": {head + "configurations: []\n", "at least one configuration"},
		"name":             {head + "configurations:\n  - name: Bad\n    pass: [a.yaml]\n", `name "Bad" must be a DNS label`},
		"duplicate name":   {head + "configurations:\n  - name: a\n    pass: [a.yaml]\n  - name: a\n    fail: [b.yaml]\n", `duplicate configuration name "a"`},
		"no resources":     {head + "configurations:\n  - name: a\n", "at least one pass or fail resource file"},
		"same file twice":  {head + "configurations:\n  - name: a\n    pass: [a.yaml]\n    fail: [a.yaml]\n", "named more than one time"},
		"manifest as file": {head + "configurations:\n  - name: a\n    pass: [tests.yaml]\n", "is the manifest"},
		"absolute":         {head + "configurations:\n  - name: a\n    pass: [/a.yaml]\n", "clean relative path"},
		"two documents":    {head + "configurations:\n  - name: a\n    pass: [a.yaml]\n---\n", "exactly one YAML document"},
		"no format":        {"configurations: []\n", `unsupported format ""`},
		"too large":        {head + "#" + strings.Repeat("x", MaxManifestBytes), "more than the limit"},
		"error text":       {head + "configurations:\n  - name: a\n    pass: [a.yaml]\ninvalidParameters:\n  - name: x\n    parameters: x.json\n    error: " + strings.Repeat("x", MaxErrorText+1) + "\n", "more than 512 bytes"},
	} {
		if _, err := ParseManifest([]byte(tc.raw)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
}

// TestKyvernoPinEqualsDevbox: the supported Kyverno CLI is the version
// that Devbox installs for the repository.
func TestKyvernoPinEqualsDevbox(t *testing.T) {
	raw, err := os.ReadFile("../../../devbox.json")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Packages []string          `json:"packages"`
		Env      map[string]string `json:"env"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range cfg.Packages {
		if v, ok := strings.CutPrefix(p, "kyverno@"); ok {
			found = true
			if v != KyvernoVersion {
				t.Errorf("devbox.json installs kyverno %s, KyvernoVersion is %s", v, KyvernoVersion)
			}
		}
	}
	if !found {
		t.Error("devbox.json installs no kyverno")
	}
	if cfg.Env["KONSTAPEL_REQUIRE_KYVERNO"] == "" {
		t.Error("devbox.json does not set KONSTAPEL_REQUIRE_KYVERNO")
	}
}

// TestKyvernoPinEqualsSmokeAndDocs: the native smoke check installs the
// supported Kyverno CLI, and each release archive SHA-256 that it checks is
// the one that docs/policy-bundles.md tells a user to check (task 5.4).
func TestKyvernoPinEqualsSmokeAndDocs(t *testing.T) {
	script, err := os.ReadFile("../../../scripts/native-smoke.sh")
	if err != nil {
		t.Fatal(err)
	}
	docs, err := os.ReadFile("../../../docs/policy-bundles.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), "\nkyverno_version="+KyvernoVersion+"\n") {
		t.Errorf("scripts/native-smoke.sh does not install kyverno %s", KyvernoVersion)
	}
	archives := map[string]string{}
	for _, line := range strings.Split(string(script), "\n") {
		f := strings.Fields(line)
		if len(f) == 4 && f[1] == "echo" && f[3] == ";;" && strings.HasSuffix(f[0], ")") {
			archives["kyverno-cli_v"+KyvernoVersion+"_"+strings.TrimSuffix(f[0], ")")+".tar.gz"] = f[2]
		}
	}
	if len(archives) != 4 {
		t.Fatalf("scripts/native-smoke.sh has %d Kyverno archives, want 4: %v", len(archives), archives)
	}
	for name, sum := range archives {
		if !strings.Contains(string(docs), "| `"+name+"` | `"+sum+"` |") {
			t.Errorf("docs/policy-bundles.md does not give %s with SHA-256 %s", name, sum)
		}
	}
}

// fakeKyverno writes an executable named kyverno into a new directory
// and returns the directory. The script prints out for "version".
func fakeKyverno(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kyverno"), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestKyvernoToolchain: a missing, broken or other Kyverno CLI fails with
// the tool name, the supported version and the installation guidance,
// before a fixture runs; nothing is downloaded.
func TestKyvernoToolchain(t *testing.T) {
	ctx := context.Background()
	dir := newProject(t)
	p, err := Prepare(dir)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		path string
		want string
	}{
		"missing":       {t.TempDir(), "kyverno not found"},
		"other version": {fakeKyverno(t, "echo 'Version: v1.18.0'\n"), "is Kyverno CLI 1.18.0, which is not supported"},
		"no version":    {fakeKyverno(t, "echo hello\n"), "the output names no version"},
		"fails":         {fakeKyverno(t, "echo broken >&2; exit 3\n"), "version failed"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("PATH", tc.path)
			_, err := Run(ctx, p, Kyverno{}, nil)
			if !errors.Is(err, ErrToolchain) || !strings.Contains(err.Error(), tc.want) ||
				!strings.Contains(err.Error(), "install exactly the Kyverno CLI "+KyvernoVersion) ||
				!strings.Contains(err.Error(), "Konstapel does not download it") {
				t.Fatalf("got %v", err)
			}
		})
	}
	// A tool with the supported version whose test output is not
	// understood gives no result.
	t.Setenv("PATH", fakeKyverno(t, "if [ \"$1\" = version ]; then echo 'Version: v"+KyvernoVersion+"'; else echo 'Test Summary: 2 tests passed and 0 tests failed'; fi\n"))
	if _, err := Run(ctx, p, Kyverno{}, nil); err == nil || !strings.Contains(err.Error(), "no JSON results") {
		t.Fatalf("unknown output: %v", err)
	}
	// A JSON report that does not cover every resource gives no result.
	t.Setenv("PATH", fakeKyverno(t, "if [ \"$1\" = version ]; then echo 'Version: v"+KyvernoVersion+"'; else printf 'x\\n[\\n{\"ID\":1,\"POLICY\":\"p\",\"REASON\":\"Ok\",\"RESOURCE\":\"v1/Pod/default/labelled\",\"RESULT\":\"Pass\",\"RULE\":\"\",\"Message\":\"\"}\\n]\\nTest Summary: 1 tests passed and 0 tests failed\\n'; fi\n"))
	if _, err := Run(ctx, p, Kyverno{}, nil); err == nil || !strings.Contains(err.Error(), "1 results (1 passed, 0 failed) for 2 resources") {
		t.Fatalf("incomplete output: %v", err)
	}
}

// requireKyverno skips without the pinned Kyverno CLI, unless the Devbox
// environment requires it (KONSTAPEL_REQUIRE_KYVERNO).
func requireKyverno(t *testing.T) {
	t.Helper()
	if _, err := (Kyverno{}).Check(context.Background()); err != nil {
		if os.Getenv("KONSTAPEL_REQUIRE_KYVERNO") != "" {
			t.Fatalf("the Kyverno CLI is required (KONSTAPEL_REQUIRE_KYVERNO is set): %v", err)
		}
		t.Skipf("no supported Kyverno CLI: %v", err)
	}
}

// TestRunScaffold runs the generated fixtures with the pinned Kyverno CLI:
// they pass, the result passes the gate, and a second run gives the same
// bytes.
func TestRunScaffold(t *testing.T) {
	requireKyverno(t)
	ctx := context.Background()
	dir := newProject(t)
	p, err := Prepare(dir)
	if err != nil {
		t.Fatal(err)
	}
	var seen int
	r, err := Run(ctx, p, Kyverno{}, func(PolicyPlan, ConfigurationPlan, []Outcome) { seen++ })
	if err != nil {
		t.Fatal(err)
	}
	if !r.Passed || seen != 1 || r.Kyverno != KyvernoVersion {
		t.Fatalf("result %+v", r)
	}
	if err := WriteResult(dir, r); err != nil {
		t.Fatal(err)
	}
	first := read(t, dir, ResultFile)
	if _, err := CheckResult(ctx, dir); err != nil {
		t.Fatal(err)
	}
	r2, err := Run(ctx, p, Kyverno{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := r2.Encode()
	if string(enc) != first {
		t.Error("two runs give different results")
	}
}

// TestRunOutcomes: a resource without its expected result, a resource
// that the policy does not apply to, and an evaluation error each fail
// the result with their Kyverno reason; a passing configuration of the
// same plan keeps its result.
func TestRunOutcomes(t *testing.T) {
	requireKyverno(t)
	ctx := context.Background()
	dir := newProject(t)
	// pass.yaml must now fail: owner is no longer an allowed label value.
	edit(t, dir, paramsFile, `{ "key": "owner" }`, `{ "key": "owner", "allowedValues": ["bob"] }`)
	// A ConfigMap is not matched by the policy: Kyverno reports it as
	// excluded, which is not a fail.
	write(t, dir, "tests/require-labels/excluded.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: settings, namespace: shop}\n")
	edit(t, dir, manifestFile, "fail: [fail.yaml]", "fail: [fail.yaml, excluded.yaml]")
	p, err := Prepare(dir)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Run(ctx, p, Kyverno{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.Passed {
		t.Fatal("the result passed")
	}
	got := map[string]CaseResult{}
	for _, c := range r.Policies[0].Configurations[0].Cases {
		got[c.Resource] = c
	}
	if c := got["v1/Pod/default/labelled"]; c.Result != Fail || !strings.Contains(c.Reason, "Want pass, got fail") {
		t.Errorf("labelled %+v", c)
	}
	if c := got["v1/ConfigMap/shop/settings"]; c.Result != "excluded" {
		t.Errorf("settings %+v", c)
	}
	if c := got["v1/Pod/default/unlabelled"]; c.Result != Fail || c.Reason != "" {
		t.Errorf("unlabelled %+v", c)
	}
	if err := WriteResult(dir, r); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckResult(ctx, dir); !errors.Is(err, ErrFailedResult) {
		t.Fatalf("gate: %v", err)
	}

	// A CEL evaluation error is an error outcome.
	edit(t, dir, policyFile, "variables.params.labels.all(", "object.metadata.labels[\"zz-missing\"] == \"x\" || variables.params.labels.all(")
	p, err = Prepare(dir)
	if err != nil {
		t.Fatal(err)
	}
	r, err = Run(ctx, p, Kyverno{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range r.Policies[0].Configurations[0].Cases {
		if c.Resource != "v1/ConfigMap/shop/settings" && c.Result != "error" {
			t.Errorf("CEL error: %+v", c)
		}
	}

	// A policy that does not compile gives no result.
	edit(t, dir, policyFile, "object.metadata.labels[\"zz-missing\"] == \"x\"", "int(\"x\") == 1")
	if p, err = Prepare(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(ctx, p, Kyverno{}, nil); err == nil || !strings.Contains(err.Error(), "failed to compile policy") {
		t.Fatalf("compile error: %v", err)
	}
}

// TestRunOffline: a policy that makes an HTTP request fails the run with
// ErrNetwork. The proxy of the Kyverno CLI is the loopback sentinel, so a
// request to an address does not leave the host; a request to a host name
// that does not resolve is refused too. The test does not need a network.
func TestRunOffline(t *testing.T) {
	requireKyverno(t)
	for _, url := range []string{"http://192.0.2.1/x", "https://192.0.2.1/x", "http://konstapel.invalid/x"} {
		t.Run(url, func(t *testing.T) { runOffline(t, url) })
	}
}

func runOffline(t *testing.T, url string) {
	dir := newProject(t)
	edit(t, dir, policyFile, "  validations:\n", "    - name: remote\n      expression: 'http.Get(\""+url+"\")'\n  validations:\n")
	edit(t, dir, policyFile, "variables.params.labels.all(", "variables.remote != null && variables.params.labels.all(")
	p, err := Prepare(dir)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := Run(context.Background(), p, Kyverno{}, nil); !errors.Is(err, ErrNetwork) {
		t.Fatalf("got %v %+v, want ErrNetwork", err, r)
	}
}

// TestToolEnv: the Kyverno CLI gets no kubeconfig, registry credentials or
// proxy of the caller, and a private HOME.
func TestToolEnv(t *testing.T) {
	t.Setenv("KUBECONFIG", "/secret/kubeconfig")
	t.Setenv("DOCKER_CONFIG", "/secret/docker")
	t.Setenv("https_proxy", "http://proxy.example:3128")
	env := strings.Join(toolEnv("/tmp/h", "http://127.0.0.1:1"), "\n")
	for _, s := range []string{"/secret/", "proxy.example"} {
		if strings.Contains(env, s) {
			t.Errorf("the environment contains %s", s)
		}
	}
	for _, s := range []string{"HOME=/tmp/h", "HTTPS_PROXY=http://127.0.0.1:1", "https_proxy=http://127.0.0.1:1"} {
		if !strings.Contains(env, s) {
			t.Errorf("the environment lacks %s", s)
		}
	}
}
