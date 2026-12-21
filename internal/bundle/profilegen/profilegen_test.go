package profilegen

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/bundle/content"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// registrySchema is a schema with a required value without a default,
// nested defaults and an array default.
const registrySchema = `{"type":"object","additionalProperties":false,"required":["registry"],
"properties":{"team":{"type":"string","default":"platform"},
"registry":{"type":"object","additionalProperties":false,"required":["host"],"properties":{"host":{"type":"string","minLength":1},"insecure":{"type":"boolean","default":false}}},
"labels":{"type":"array","items":{"type":"string"},"default":["team"]}}}
`

// layout writes the synthetic v2 bundle as an OCI image layout and
// returns the directory and the manifest digest.
func layout(t *testing.T, o bundletest.V2Options) (string, string) {
	t.Helper()
	a, err := bundletest.V2(o)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "layout")
	if err := bundle.WriteLayout(dir, a); err != nil {
		t.Fatal(err)
	}
	return dir, a.ManifestDigest
}

// withRegistrySchema gives V2TeamPolicy registrySchema.
func withRegistrySchema(o bundletest.V2Options) bundletest.V2Options {
	o.TeamSchema = true
	prev := o.Mutate
	o.Mutate = func(files map[string][]byte, d *bundle.Descriptor) {
		files["content/schemas/team.json"] = []byte(registrySchema)
		if prev != nil {
			prev(files, d)
		}
	}
	return o
}

func problems(t *testing.T, err error) []string {
	t.Helper()
	var p *Problems
	if !errors.As(err, &p) {
		t.Fatalf("error %v (%T), want *Problems", err, err)
	}
	return p.List
}

func containsAll(t *testing.T, list []string, want ...string) {
	t.Helper()
	all := strings.Join(list, "\n")
	for _, w := range want {
		if !strings.Contains(all, w) {
			t.Errorf("problems %q lack %q", all, w)
		}
	}
}

// resolve resolves the generated profile with one Audit binding against
// the content that the controller would read, and fails on any error.
func resolve(t *testing.T, dir string, p v1alpha1.ComplianceProfile) targeting.BindingResult {
	t.Helper()
	d, payload, digest, err := bundle.OpenLayout(dir, bundle.FormatV2)
	if err != nil {
		t.Fatal(err)
	}
	c, err := content.ReadPayload(v1alpha1.BundleReference{Name: d.Name, Digest: digest}, d, payload)
	if err != nil {
		t.Fatal(err)
	}
	p.UID, p.Generation = "profile-uid", 1
	b := v1alpha1.ComplianceBinding{Spec: v1alpha1.ComplianceBindingSpec{ProfileRef: v1alpha1.ProfileReference{Name: p.Name}, Mode: v1alpha1.ModeAudit,
		NamespaceSelector: &v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"team": "a"}}}}
	b.Name, b.UID, b.Generation = "binding", "binding-uid", 1
	r := targeting.Resolve(targeting.Input{Cluster: "c", Bundles: []targeting.Bundle{c.Bundle}, Profiles: []v1alpha1.ComplianceProfile{p},
		Bindings: []v1alpha1.ComplianceBinding{b}, Namespaces: []targeting.Namespace{{Name: "n", UID: "uid-n", Labels: map[string]string{"team": "a"}}}})
	if len(r.Bindings) != 1 {
		t.Fatalf("bindings %+v", r.Bindings)
	}
	if errs := r.Bindings[0].Errors; len(errs) != 0 {
		t.Fatalf("the controller resolver refuses the generated profile: %+v", errs)
	}
	return r.Bindings[0]
}

// parse reads the generated YAML back as a ComplianceProfile.
func parse(t *testing.T, doc []byte) v1alpha1.ComplianceProfile {
	t.Helper()
	var p v1alpha1.ComplianceProfile
	if err := yaml.UnmarshalStrict(doc, &p); err != nil {
		t.Fatalf("generated YAML: %v\n%s", err, doc)
	}
	return p
}

func policyNames(p v1alpha1.ComplianceProfile) []string {
	var out []string
	for _, pol := range p.Spec.Policies {
		out = append(out, pol.Name)
	}
	return out
}

// The default selection lists each check that the baseline maps, with the
// effective values, the explicit baseline and the pinned digest. The
// controller resolver accepts the proposal and delivers the same values.
func TestGenerateDefaultSelection(t *testing.T) {
	dir, digest := layout(t, withRegistrySchema(bundletest.V2Options{}))
	r, err := Generate(Options{Layout: dir, Digest: digest, Baseline: bundletest.V2Custom,
		Values: map[string]json.RawMessage{bundletest.V2TeamPolicy: json.RawMessage(`{"registry":{"host":"registry.example.com"}}`)}})
	if err != nil {
		t.Fatal(err)
	}
	p := parse(t, r.YAML)
	if p.APIVersion != "compliance.erenius.io/v1alpha1" || p.Kind != "ComplianceProfile" || p.Name != "acme-labels-custom" {
		t.Errorf("header %s %s %s", p.APIVersion, p.Kind, p.Name)
	}
	if p.Spec.Bundle != (v1alpha1.BundleReference{Name: bundletest.V2Name, Digest: digest}) || p.Spec.Baseline != bundletest.V2Custom {
		t.Errorf("bundle %+v baseline %q", p.Spec.Bundle, p.Spec.Baseline)
	}
	if got := policyNames(p); !slices.Equal(got, []string{bundletest.V2OwnerPolicy, bundletest.V2TeamPolicy}) {
		t.Errorf("policies %v", got)
	}
	const effective = `{"labels":["team"],"registry":{"host":"registry.example.com","insecure":false},"team":"platform"}`
	for _, pol := range p.Spec.Policies {
		if pol.Exceptions.Eligibility != v1alpha1.ExceptionsForbidden || pol.Exceptions.MaxLifetime != nil {
			t.Errorf("%s exceptions %+v", pol.Name, pol.Exceptions)
		}
		switch pol.Name {
		case bundletest.V2TeamPolicy:
			var got, want any
			_ = json.Unmarshal(pol.Parameters.Raw, &got)
			_ = json.Unmarshal([]byte(effective), &want)
			if !jsonEqual(got, want) {
				t.Errorf("team parameters %s, want %s", pol.Parameters.Raw, effective)
			}
		default:
			if pol.Parameters != nil {
				t.Errorf("%s parameters %s", pol.Name, pol.Parameters.Raw)
			}
		}
	}
	if len(r.NotSelected) != 0 || len(r.Unmapped) != 0 {
		t.Errorf("not selected %v unmapped %v", r.NotSelected, r.Unmapped)
	}
	for _, want := range []string{"# The command did not apply this profile.", "A ComplianceBinding sets the mode (Audit or Deny) and the namespaces.", "manifest digest " + digest} {
		if !bytes.Contains(r.YAML, []byte(want)) {
			t.Errorf("YAML lacks %q:\n%s", want, r.YAML)
		}
	}
	// The spec has only the bundle, the baseline and the explicit list:
	// no selector that a later bundle could expand.
	var raw struct {
		Spec map[string]any `json:"spec"`
	}
	if err := yaml.Unmarshal(r.YAML, &raw); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for k := range raw.Spec {
		keys = append(keys, k)
	}
	if slices.Sort(keys); !slices.Equal(keys, []string{"baseline", "bundle", "policies"}) {
		t.Errorf("spec keys %v", keys)
	}

	br := resolve(t, dir, p)
	if len(br.Contributions) != 2 {
		t.Fatalf("contributions %+v", br.Contributions)
	}
	for _, c := range br.Contributions {
		if c.Baseline != bundletest.V2Custom {
			t.Errorf("%s baseline %q", c.Policy, c.Baseline)
		}
		if c.Policy == bundletest.V2TeamPolicy && string(c.Parameters) != effective {
			t.Errorf("delivered parameters %s, want %s", c.Parameters, effective)
		}
	}
	// The written-out values are the same configuration as the supplied
	// values alone (targeting.EffectiveParameters).
	supplied := p
	supplied.Spec.Policies = slices.Clone(p.Spec.Policies)
	for i := range supplied.Spec.Policies {
		if supplied.Spec.Policies[i].Name == bundletest.V2TeamPolicy {
			supplied.Spec.Policies[i].Parameters.Raw = []byte(`{"registry":{"host":"registry.example.com"}}`)
		}
	}
	for i, c := range resolve(t, dir, supplied).Contributions {
		if c.Revision != br.Contributions[i].Revision {
			t.Errorf("%s: revision %s with supplied values, %s with effective values", c.Policy, c.Revision, br.Contributions[i].Revision)
		}
	}

	// The same inputs give the same bytes.
	again, err := Generate(Options{Layout: dir, Digest: digest, Baseline: bundletest.V2Custom,
		Values: map[string]json.RawMessage{bundletest.V2TeamPolicy: json.RawMessage(`{"registry":{"host":"registry.example.com"}}`)}})
	if err != nil || !bytes.Equal(again.YAML, r.YAML) {
		t.Errorf("second generation differs: %v", err)
	}
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

// A required value without a default stops the generation with the check
// and the path. No proposal is returned, so no fabricated value exists.
func TestGenerateRequiredValues(t *testing.T) {
	dir, digest := layout(t, withRegistrySchema(bundletest.V2Options{}))
	for name, values := range map[string]map[string]json.RawMessage{
		"no values":   nil,
		"empty":       {bundletest.V2TeamPolicy: json.RawMessage(`{}`)},
		"nested host": {bundletest.V2TeamPolicy: json.RawMessage(`{"registry":{}}`)},
	} {
		t.Run(name, func(t *testing.T) {
			r, err := Generate(Options{Layout: dir, Digest: digest, Baseline: bundletest.V2Custom, Values: values})
			if r != nil {
				t.Fatalf("proposal generated:\n%s", r.YAML)
			}
			want := `required property "registry" is missing`
			if name == "nested host" {
				want = `parameters /registry: required property "host" is missing`
			}
			containsAll(t, problems(t, err), `policy "`+bundletest.V2TeamPolicy+`" parameters`, want)
		})
	}
	// Invalid values name their paths too, and all problems come together.
	_, err := Generate(Options{Layout: dir, Digest: digest, Baseline: bundletest.V2Custom,
		Policies: []string{bundletest.V2TeamPolicy, "no-such-check"},
		Values:   map[string]json.RawMessage{bundletest.V2TeamPolicy: json.RawMessage(`{"registry":{"host":""},"labels":[1]}`)}})
	containsAll(t, problems(t, err), "/registry/host", "/labels/0", `has no check "no-such-check"`)
}

// A subset selection lists only the named checks. A check that the
// baseline does not map, an unknown check, a repeated check and values of
// a check that is not selected or has no schema are refused.
func TestGenerateSubsetSelection(t *testing.T) {
	dir, digest := layout(t, bundletest.V2Options{TeamSchema: true})
	r, err := Generate(Options{Layout: dir, Digest: digest, Baseline: bundletest.V2Custom, Policies: []string{bundletest.V2OwnerPolicy}, Name: "owner-only"})
	if err != nil {
		t.Fatal(err)
	}
	p := parse(t, r.YAML)
	if got := policyNames(p); !slices.Equal(got, []string{bundletest.V2OwnerPolicy}) || p.Name != "owner-only" {
		t.Errorf("policies %v name %s", got, p.Name)
	}
	if !slices.Equal(r.NotSelected, []string{bundletest.V2TeamPolicy}) || len(r.Unmapped) != 0 {
		t.Errorf("not selected %v unmapped %v", r.NotSelected, r.Unmapped)
	}
	if br := resolve(t, dir, p); len(br.Contributions) != 1 || br.Contributions[0].Policy != bundletest.V2OwnerPolicy {
		t.Errorf("contributions %+v", br.Contributions)
	}

	// The CCM-shaped baseline maps only the team check: the default
	// selection omits the owner check and reports it.
	r, err = Generate(Options{Layout: dir, Digest: digest, Baseline: bundletest.V2CCM})
	if err != nil {
		t.Fatal(err)
	}
	if got := policyNames(r.Profile); !slices.Equal(got, []string{bundletest.V2TeamPolicy}) || !slices.Equal(r.Unmapped, []string{bundletest.V2OwnerPolicy}) {
		t.Errorf("ccm policies %v unmapped %v", got, r.Unmapped)
	}
	resolve(t, dir, parse(t, r.YAML))

	for _, tc := range []struct {
		name string
		o    Options
		want []string
	}{
		{"unmapped", Options{Baseline: bundletest.V2CCM, Policies: []string{bundletest.V2OwnerPolicy}},
			[]string{`policy "require-owner-label" has no mapping in baseline "ccm"`}},
		{"unknown and repeated", Options{Baseline: bundletest.V2Custom, Policies: []string{bundletest.V2OwnerPolicy, bundletest.V2OwnerPolicy, "x"}},
			[]string{`check "require-owner-label" is selected more than one time`, `bundle acme-labels 0.1.0 has no check "x"`}},
		{"values of an unselected check", Options{Baseline: bundletest.V2Custom, Policies: []string{bundletest.V2OwnerPolicy},
			Values: map[string]json.RawMessage{bundletest.V2TeamPolicy: json.RawMessage(`{}`)}},
			[]string{`values are supplied for check "require-team-label", which is not selected`}},
		{"values without a schema", Options{Baseline: bundletest.V2Custom,
			Values: map[string]json.RawMessage{bundletest.V2OwnerPolicy: json.RawMessage(`{"a":1}`)}},
			[]string{`check "require-owner-label" has no parameter schema, so it accepts no parameters`}},
		{"invalid name", Options{Baseline: bundletest.V2Custom, Name: "Not_A_Name"}, []string{`profile name "Not_A_Name"`}},
		{"unknown baseline", Options{Baseline: "nist"}, []string{`baseline "nist" is not declared by bundle acme-labels@` + digest + "; it declares ccm, custom"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.o.Layout, tc.o.Digest = dir, digest
			r, err := Generate(tc.o)
			if r != nil {
				t.Fatalf("proposal generated:\n%s", r.YAML)
			}
			containsAll(t, problems(t, err), tc.want...)
		})
	}
}

// withCostPolicy adds a third check that the custom baseline maps.
func withCostPolicy(o bundletest.V2Options) bundletest.V2Options {
	const cost = "require-cost-label"
	o.Roles = map[string]string{"content/policies/cost.yaml": bundle.RolePolicy}
	o.Mutate = func(files map[string][]byte, d *bundle.Descriptor) {
		owner := files["content/policies/owner.yaml"]
		files["content/policies/cost.yaml"] = bytes.ReplaceAll(bytes.ReplaceAll(owner, []byte(bundletest.V2OwnerPolicy), []byte(cost)), []byte("owner"), []byte("cost"))
		d.Policies = append(d.Policies, bundle.Policy{Name: cost, Path: "content/policies/cost.yaml", Checks: []bundle.Check{{RuleID: cost, CheckID: cost}}})
		slices.SortFunc(d.Policies, func(a, b bundle.Policy) int { return strings.Compare(a.Name, b.Name) })
		var cd map[string]any
		if err := json.Unmarshal(files["content/oscal/component-definition.json"], &cd); err != nil {
			panic(err)
		}
		comps := cd["component-definition"].(map[string]any)["components"].([]any)
		sw, val := comps[0].(map[string]any), comps[1].(map[string]any)
		sw["props"] = append(sw["props"].([]any),
			map[string]any{"name": "Rule_Id", "ns": "https://konstapel.dev/ns", "value": cost, "remarks": "rule_set_9"},
			map[string]any{"name": "Rule_Description", "ns": "https://konstapel.dev/ns", "value": "Partial evidence: cost.", "remarks": "rule_set_9"})
		val["props"] = append(val["props"].([]any),
			map[string]any{"name": "Rule_Id", "value": cost, "remarks": "rule_set_9"},
			map[string]any{"name": "Check_Id", "value": cost, "remarks": "rule_set_9"})
		ci := sw["control-implementations"].([]any)[0].(map[string]any)
		ci["implemented-requirements"] = append(ci["implemented-requirements"].([]any), map[string]any{
			"uuid": "6b0c7c55-6c62-4f62-9d53-000000000099", "control-id": "lab-2", "description": "Partial: the cost label only.",
			"props": []any{map[string]any{"name": "Rule_Id", "ns": "https://konstapel.dev/ns", "value": cost}}})
		raw, err := json.MarshalIndent(cd, "", "  ")
		if err != nil {
			panic(err)
		}
		files["content/oscal/component-definition.json"] = append(raw, '\n')
	}
	return o
}

// No implicit all-checks expansion: a profile generated for one bundle
// version lists its checks by name. After an upgrade of the digest to a
// version whose baseline maps a new check, the profile still delivers only
// the listed checks; a new generation lists the new check by name.
func TestGenerateNoImplicitExpansion(t *testing.T) {
	oldDir, oldDigest := layout(t, bundletest.V2Options{})
	newDir, newDigest := layout(t, withCostPolicy(bundletest.V2Options{Version: "0.2.0"}))
	r, err := Generate(Options{Layout: oldDir, Digest: oldDigest, Baseline: bundletest.V2Custom})
	if err != nil {
		t.Fatal(err)
	}
	p := parse(t, r.YAML)
	p.Spec.Bundle.Digest = newDigest
	br := resolve(t, newDir, p)
	var delivered []string
	for _, c := range br.Contributions {
		delivered = append(delivered, c.Policy)
	}
	slices.Sort(delivered)
	if !slices.Equal(delivered, []string{bundletest.V2OwnerPolicy, bundletest.V2TeamPolicy}) {
		t.Errorf("upgraded profile delivers %v", delivered)
	}
	r, err = Generate(Options{Layout: newDir, Digest: newDigest, Baseline: bundletest.V2Custom})
	if err != nil {
		t.Fatal(err)
	}
	if got := policyNames(r.Profile); !slices.Equal(got, []string{"require-cost-label", bundletest.V2OwnerPolicy, bundletest.V2TeamPolicy}) {
		t.Errorf("new generation %v", got)
	}
}

// The layout must verify and have the supplied digest; the digest and the
// baseline are required.
func TestGenerateContentRefusals(t *testing.T) {
	dir, digest := layout(t, bundletest.V2Options{})
	other := "sha256:" + strings.Repeat("0", 64)
	for _, tc := range []struct {
		name string
		o    Options
		want string
	}{
		{"no layout", Options{Digest: digest, Baseline: "custom"}, "the OCI image layout is required"},
		{"no digest", Options{Layout: dir, Baseline: "custom"}, "the manifest digest is required"},
		{"bad digest", Options{Layout: dir, Digest: "sha256:ABC", Baseline: "custom"}, "is not a sha256: digest"},
		{"no baseline", Options{Layout: dir, Digest: digest}, "Konstapel does not select a baseline"},
		{"other digest", Options{Layout: dir, Digest: other, Baseline: "custom"}, "has the manifest digest " + digest + ", not " + other},
		{"missing layout", Options{Layout: filepath.Join(dir, "missing"), Digest: digest, Baseline: "custom"}, "oci-layout is missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if r, err := Generate(tc.o); r != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("result %v error %v, want %q", r, err, tc.want)
			}
		})
	}

	// A changed blob of the layout is refused.
	blobs, err := filepath.Glob(filepath.Join(dir, "blobs", "sha256", "*"))
	if err != nil || len(blobs) == 0 {
		t.Fatal(blobs, err)
	}
	for _, b := range blobs {
		raw, _ := os.ReadFile(b)
		if len(raw) > 1000 { // the layer
			raw[len(raw)/2] ^= 1
			if err := os.WriteFile(b, raw, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if r, err := Generate(Options{Layout: dir, Digest: digest, Baseline: "custom"}); r != nil || err == nil || !strings.Contains(err.Error(), "does not match its digest") {
		t.Errorf("changed layer: %v %v", r, err)
	}
}

func TestParseValues(t *testing.T) {
	m, err := ParseValues([]byte("require-team-label:\n  team: payments\n  labels: [a, b]\n"))
	if err != nil || string(m["require-team-label"]) != `{"labels":["a","b"],"team":"payments"}` {
		t.Errorf("%s %v", m["require-team-label"], err)
	}
	if m, err := ParseValues([]byte("")); err != nil || len(m) != 0 {
		t.Errorf("empty: %v %v", m, err)
	}
	for in, want := range map[string]string{
		"a: {x: 1}\na: {x: 2}\n": "not valid YAML or JSON",
		"[1]\n":                  "must be an object",
		"a: 1\n":                 `the values of check "a" must be an object`,
		"a: null\n":              `the values of check "a" must be an object`,
		"a: [1]\n":               `the values of check "a" must be an object`,
	} {
		if _, err := ParseValues([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", in, err, want)
		}
	}
	if _, err := ParseValues(bytes.Repeat([]byte(" "), MaxValuesBytes+1)); err == nil {
		t.Error("oversized document accepted")
	}
}

// The generator has no cluster or network client: its own files import no
// Kubernetes client, controller-runtime client or network package. The
// command test (internal/authorcmd) also shows that no request reaches a
// configured cluster.
func TestNoClientImports(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range parsed.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if strings.HasPrefix(path, "k8s.io/client-go") || strings.HasPrefix(path, "sigs.k8s.io/controller-runtime") ||
				strings.HasPrefix(path, "net") || strings.Contains(path, "/internal/bundle/registry") || strings.Contains(path, "/internal/bundle/resolve") {
				t.Errorf("%s imports %s", f, path)
			}
		}
	}
}
