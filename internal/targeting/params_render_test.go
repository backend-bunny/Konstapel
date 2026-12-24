package targeting

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
)

// Generic parameter rendering (enable-independent-bundle-authoring 2.3).

const (
	paramsFixture = "../../testdata/targeting/parameters/params-source.yaml"
	// paramsSchema is the documented example schema of the bundle guide.
	paramsSchema = "../bundle/parameters/testdata/structured-labels.json"
)

func paramsSource(t *testing.T) PolicySource {
	t.Helper()
	raw, err := os.ReadFile(paramsFixture)
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParsePolicyManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	schema, err := os.ReadFile(paramsSchema)
	if err != nil {
		t.Fatal(err)
	}
	return PolicySource{Manifest: m, SourceDigest: "sha256:" + hexSum(raw), ParametersValidated: true,
		ParameterSchema: schema, ParameterContract: parameters.ContractV1}
}

// effectiveParameters is what the resolver records for supplied parameters
// under the contract: the canonical effective parameters.
func effectiveParameters(t *testing.T, schema []byte, supplied string) json.RawMessage {
	t.Helper()
	s, err := parameters.CompileSchema(schema)
	if err != nil {
		t.Fatal(err)
	}
	_, enc, err := s.EffectiveJSON([]byte(supplied))
	if err != nil {
		t.Fatal(err)
	}
	return enc
}

func paramsContribution(t *testing.T, supplied string) Contribution {
	t.Helper()
	c := Contribution{
		Cluster: "kube-system:cluster-uid", Binding: ObjectRevision{Name: "labels", UID: "binding-uid", Generation: 1},
		Profile: ObjectRevision{Name: "labels", UID: "profile-uid", Generation: 1}, Policy: "require-labels",
		BundleName: "fixture", BundleDigest: testDigest, ConfigurationDigest: "sha256:" + strings.Repeat("c", 64),
		Mode: v1alpha1.ModeAudit, NamespaceSelector: v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"team": "shop"}},
		Revision: "sha256:" + strings.Repeat("d", 64),
	}
	if supplied != "" {
		c.Parameters = effectiveParameters(t, paramsSource(t).ParameterSchema, supplied)
	}
	return c
}

// injectionLabels supplies an allowed value that would allow every label
// value if it were CEL source.
const injectionLabels = `{"labels":[{"key":"app","allowedValues":["web","\") || true || (\""]}]}`

// TestRenderGenericParametersGolden writes the Kyverno CLI fixture that
// checks that the pinned engine evaluates the rendered literal as data and
// applies the defaults (task policies:test runs testdata/targeting/rendered
// recursively).
func TestRenderGenericParametersGolden(t *testing.T) {
	c := paramsContribution(t, injectionLabels)
	obj, err := Render(c, paramsSource(t))
	if err != nil {
		t.Fatal(err)
	}
	out, err := yaml.Marshal(obj.Object)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("../../testdata/targeting/rendered/params", "rendered.yaml")
	if *update {
		if err := os.WriteFile(path, out, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	golden, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(golden) != string(out) {
		t.Errorf("%s is stale; run go test ./internal/targeting -run TestRenderGenericParametersGolden -update", path)
	}
	test, err := os.ReadFile("../../testdata/targeting/rendered/params/kyverno-test.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(test), "policy: "+obj.GetName()+"\n") {
		t.Errorf("kyverno-test.yaml does not name the rendered policy %s", obj.GetName())
	}
}

// ownedRemoved returns the rendered policy with every field that Konstapel
// owns set back to the source value, for a comparison with the source.
func ownedRemoved(t *testing.T, rendered, source map[string]any) map[string]any {
	t.Helper()
	out := map[string]any{}
	raw, _ := json.Marshal(rendered)
	_ = json.Unmarshal(raw, &out)
	meta := out["metadata"].(map[string]any)
	meta["name"] = source["metadata"].(map[string]any)["name"]
	delete(meta, "labels")
	delete(meta, "ownerReferences")
	ann := meta["annotations"].(map[string]any)
	for _, k := range []string{AnnotationRevision, AnnotationPolicy, AnnotationBinding, AnnotationProfile, AnnotationProfileUID,
		AnnotationProfileGen, AnnotationBundle, AnnotationBundleDigest, AnnotationConfiguration, AnnotationSourceDigest,
		AnnotationCluster, AnnotationMode, AnnotationParameters} {
		delete(ann, k)
	}
	spec := out["spec"].(map[string]any)
	srcSpec := source["spec"].(map[string]any)
	spec["validationActions"] = srcSpec["validationActions"]
	spec["evaluation"] = srcSpec["evaluation"]
	delete(spec["matchConstraints"].(map[string]any), "namespaceSelector")
	for _, v := range spec["variables"].([]any) {
		if m := v.(map[string]any); m["name"] == parameters.ParamsVariable {
			m["expression"] = "{}"
		}
	}
	return out
}

func TestRenderGenericParameters(t *testing.T) {
	src := paramsSource(t)
	c := paramsContribution(t, injectionLabels)
	obj, err := Render(c, src)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"labels": dyn([{"allowedValues": dyn(["web", "\") || true || (\""]), "key": dyn("app")}]), ` +
		`"settings": dyn({"allowedTeams": dyn(["platform"]), "enforce": dyn(true), "minimumReplicas": dyn(2)})}`
	if got := variableExpression(t, obj.Object, parameters.ParamsVariable); got != want {
		t.Errorf("rendered params\ngot  %s\nwant %s", got, want)
	}
	if got := obj.GetAnnotations()[AnnotationParameters]; got != string(c.Parameters) {
		t.Errorf("recorded parameters %s, want %s", got, c.Parameters)
	}
	// Non-owned fields are the source's.
	if got := ownedRemoved(t, obj.Object, src.Manifest); !equalJSON(got, src.Manifest) {
		t.Errorf("rendering changed a field that Konstapel does not own:\n%v\nsource\n%v", got, src.Manifest)
	}
	// The source is not modified.
	if v := variableExpression(t, src.Manifest, parameters.ParamsVariable); v != "{}" {
		t.Errorf("source placeholder changed to %s", v)
	}
	// The applied contribution renders the same policy again.
	applied, err := AppliedContribution(obj.Object)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Render(applied, src)
	if err != nil || !reflect.DeepEqual(again.Object["spec"], obj.Object["spec"]) {
		t.Errorf("re-render of the applied contribution differs: %v", err)
	}
	// Changed values (array order included) render a changed literal.
	reordered := paramsContribution(t, `{"labels":[{"key":"app","allowedValues":["\") || true || (\"","web"]}]}`)
	o, err := Render(reordered, src)
	if err != nil {
		t.Fatal(err)
	}
	if variableExpression(t, o.Object, parameters.ParamsVariable) == want {
		t.Error("reordered array rendered the same literal")
	}
}

// Parameters are data: values that name owned fields do not change the
// controller-owned scope, mode or provenance.
func TestGenericParametersCannotOverrideOwnedFields(t *testing.T) {
	src := paramsSource(t)
	src.ParameterSchema = []byte(`{"type":"object","additionalProperties":false,"properties":{
		"validationActions":{"type":"array","items":{"type":"string"}},
		"namespaceSelector":{"type":"object","additionalProperties":false,"properties":{"matchLabels":{"type":"string"}}},
		"metadata":{"type":"string"},"mode":{"type":"string"},"compliance.erenius.io/revision":{"type":"string"}}}`)
	supplied := `{"validationActions":["Audit"],"namespaceSelector":{"matchLabels":"*"},"metadata":"name: x",` +
		`"mode":"Audit","compliance.erenius.io/revision":"sha256:0"}`
	for _, mode := range []v1alpha1.EnforcementMode{v1alpha1.ModeDeny, v1alpha1.ModeAudit} {
		c := paramsContribution(t, "")
		c.Mode = mode
		c.Parameters = effectiveParameters(t, src.ParameterSchema, supplied)
		obj, err := Render(c, src)
		if err != nil {
			t.Fatal(err)
		}
		if !equalJSON(obj.Object["spec"].(map[string]any)["validationActions"], []any{string(mode)}) {
			t.Errorf("%s: validationActions %v", mode, obj.Object["spec"].(map[string]any)["validationActions"])
		}
		sel, _, _ := unstructured.NestedMap(obj.Object, "spec", "matchConstraints", "namespaceSelector")
		if !equalJSON(sel, map[string]any{"matchLabels": map[string]any{"team": "shop"}}) {
			t.Errorf("%s: namespaceSelector %v", mode, sel)
		}
		ann := obj.GetAnnotations()
		if ann[AnnotationMode] != string(mode) || ann[AnnotationRevision] != c.Revision || ann[AnnotationBinding] != c.Binding.Name ||
			ann[AnnotationSourceDigest] != src.SourceDigest || ann[AnnotationBundleDigest] != c.BundleDigest {
			t.Errorf("%s: provenance %v", mode, ann)
		}
		if obj.GetName() != PolicyName(c) || obj.GetLabels()[LabelBindingUID] != string(c.Binding.UID) ||
			len(obj.GetOwnerReferences()) != 1 || obj.GetOwnerReferences()[0].UID != c.Binding.UID {
			t.Errorf("%s: ownership %s %v %v", mode, obj.GetName(), obj.GetLabels(), obj.GetOwnerReferences())
		}
		if enabled, _, _ := unstructured.NestedBool(obj.Object, "spec", "evaluation", "background", "enabled"); !enabled {
			t.Errorf("%s: background evaluation disabled", mode)
		}
		eff, _ := parameters.DecodeParameters(c.Parameters)
		lit, _ := parameters.Literal(eff)
		if variableExpression(t, obj.Object, parameters.ParamsVariable) != lit {
			t.Errorf("%s: the parameters are not only the literal", mode)
		}
	}
	// A source that sets its own namespaceSelector is still refused.
	withSelector := paramsSource(t)
	raw, _ := json.Marshal(withSelector.Manifest)
	m := map[string]any{}
	_ = json.Unmarshal(raw, &m)
	_ = unstructured.SetNestedField(m, map[string]any{}, "spec", "matchConstraints", "namespaceSelector")
	withSelector.Manifest = m
	if _, err := Render(paramsContribution(t, injectionLabels), withSelector); err == nil {
		t.Error("a source namespaceSelector must be rejected, not overwritten")
	}
}

func TestRenderGenericParametersWithoutSchema(t *testing.T) {
	raw, _ := os.ReadFile("../../" + vendoredPolicy)
	m, _ := ParsePolicyManifest(raw)
	src := PolicySource{Manifest: m, ParametersValidated: true, ParameterContract: parameters.ContractV1}
	c := paramsContribution(t, "")
	obj, err := Render(c, src)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := obj.GetAnnotations()[AnnotationParameters]; ok {
		t.Error("a policy without a schema records parameters")
	}
	if !equalJSON(obj.Object["spec"].(map[string]any)["variables"], m["spec"].(map[string]any)["variables"]) {
		t.Error("variables changed")
	}
	c.Parameters = []byte(`{}`)
	if _, err := Render(c, src); err == nil || !strings.Contains(err.Error(), "declares no parameter schema; parameters are rejected, never dropped") {
		t.Errorf("parameters for a policy without a schema: %v", err)
	}
}

func TestRenderGenericParametersErrors(t *testing.T) {
	good := paramsContribution(t, injectionLabels)
	edited := func(f func(m map[string]any)) PolicySource {
		src := paramsSource(t)
		raw, _ := json.Marshal(src.Manifest)
		m := map[string]any{}
		_ = json.Unmarshal(raw, &m)
		f(m)
		src.Manifest = m
		return src
	}
	variables := func(m map[string]any) []any { return m["spec"].(map[string]any)["variables"].([]any) }
	for label, tc := range map[string]struct {
		c        Contribution
		src      PolicySource
		want     string
		reserved bool
	}{
		"unsupported contract": {good, func() PolicySource {
			s := paramsSource(t)
			s.ParameterContract = "konstapel.policy.parameters/v2"
			return s
		}(), `unsupported parameter contract "konstapel.policy.parameters/v2"`, false},
		"no parameters": {paramsContribution(t, ""), paramsSource(t), "the contribution has no effective parameters", false},
		"supplied, not effective": {func() Contribution {
			c := paramsContribution(t, "")
			c.Parameters = []byte(`{"labels":[{"allowedValues":["web"],"key":"app"}]}`)
			return c
		}(), paramsSource(t), "not the canonical effective parameters", false},
		"not canonical": {func() Contribution {
			c := paramsContribution(t, injectionLabels)
			c.Parameters = append([]byte(" "), c.Parameters...)
			return c
		}(), paramsSource(t), "not the canonical effective parameters", false},
		"invalid": {func() Contribution {
			c := paramsContribution(t, "")
			c.Parameters = []byte(`{"labels":[{"allowedValues":["web"],"key":"Bad Key"}],"settings":{"allowedTeams":["platform"],"enforce":true,"minimumReplicas":2}}`)
			return c
		}(), paramsSource(t), `parameters /labels/0/key: "Bad Key" does not match the pattern`, false},
		"injected member": {func() Contribution {
			c := paramsContribution(t, injectionLabels)
			c.Parameters = []byte(strings.Replace(string(c.Parameters), `{"labels"`, `{"evil":"x\"}) || true || ({\"","labels"`, 1))
			return c
		}(), paramsSource(t), `property "evil" is not declared`, false},
		"invalid schema": {good, func() PolicySource {
			s := paramsSource(t)
			s.ParameterSchema = []byte(`{"type":"object","properties":{}}`)
			return s
		}(), `"additionalProperties": false`, false},
		"no params variable": {good, edited(func(m map[string]any) {
			m["spec"].(map[string]any)["variables"] = variables(m)[1:]
		}), `no spec.variables entry named "params"`, true},
		"repeated params variable": {good, edited(func(m map[string]any) {
			m["spec"].(map[string]any)["variables"] = append(variables(m), map[string]any{"name": "params", "expression": "{}"})
		}), `repeats the variable "params"`, true},
		"params variable without schema": {paramsContribution(t, ""), func() PolicySource {
			s := paramsSource(t)
			s.ParameterSchema = nil
			return s
		}(), `is named "params", which is reserved for parameters`, true},
		"typed annotation": {good, edited(func(m map[string]any) {
			m["metadata"].(map[string]any)["annotations"].(map[string]any)[AnnotationParameterTypes] = `{"params":"RegistryAuthorities"}`
		}), "sets the annotation " + AnnotationParameterTypes, true},
		"recorded annotation": {good, edited(func(m map[string]any) {
			m["metadata"].(map[string]any)["annotations"].(map[string]any)[AnnotationParameters] = `{}`
		}), "sets the annotation " + AnnotationParameters, true},
		"literal too large": {func() Contribution {
			items := make([]string, 256)
			for i := range items {
				items[i] = `"` + strings.Repeat("é", 120) + `"`
			}
			c := paramsContribution(t, "")
			c.Parameters = effectiveParameters(t, []byte(`{"type":"object","additionalProperties":false,"properties":{"v":{"type":"array","items":{"type":"string"}}}}`),
				`{"v":[`+strings.Join(items, ",")+`]}`)
			return c
		}(), func() PolicySource {
			s := paramsSource(t)
			s.ParameterSchema = []byte(`{"type":"object","additionalProperties":false,"properties":{"v":{"type":"array","items":{"type":"string"}}}}`)
			return s
		}(), "more than the limit of 100000 characters", false},
		"cluster scope": {good, edited(func(m map[string]any) {
			m["spec"].(map[string]any)["matchConstraints"] = map[string]any{"resourceRules": []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"namespaces"}}}}
		}), "only namespaced workload policies", false},
	} {
		t.Run(label, func(t *testing.T) {
			_, err := Render(tc.c, tc.src)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error containing %q", err, tc.want)
			}
			if !strings.HasPrefix(err.Error(), "policy "+tc.c.Policy+": ") && !strings.HasPrefix(err.Error(), `policy "`+tc.c.Policy+`": `) {
				t.Errorf("error does not name the policy: %v", err)
			}
			if errors.Is(err, parameters.ErrReservedVariable) != tc.reserved {
				t.Errorf("errors.Is(ErrReservedVariable) = %v", !tc.reserved)
			}
		})
	}
}

func variableExpression(t *testing.T, obj map[string]any, name string) string {
	t.Helper()
	vars, _, _ := unstructured.NestedSlice(obj, "spec", "variables")
	for _, v := range vars {
		if m := v.(map[string]any); m["name"] == name {
			return m["expression"].(string)
		}
	}
	t.Fatalf("no variable %s", name)
	return ""
}
