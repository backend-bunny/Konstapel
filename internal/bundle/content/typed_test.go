package content

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// --- typed parameters -------------------------------------------------------

const typedName = "restrict-image-registries"

var typedRegistries = []targeting.TypedParameter{{Name: "allowedRegistries", Type: targeting.ParameterRegistryAuthorities}}

// typedPolicyYAML is the targeting typed-parameter fixture, named typedName.
func typedPolicyYAML(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, "testdata/targeting/parameters/source.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Replace(string(raw), "name: typed-registry-parameter-fixture", "name: "+typedName, 1)
}

func typedBundle(t *testing.T, version, policyYAML, schema string) *bundle.Archive {
	t.Helper()
	p := bundle.Policy{Name: typedName, Path: "content/policies/" + typedName + ".yaml", Checks: []bundle.Check{{RuleID: typedName, CheckID: typedName}}}
	files := map[string]string{p.Path: policyYAML}
	roles := map[string]string{p.Path: bundle.RolePolicy}
	if schema != "" {
		p.ParameterSchema = "content/schemas/" + typedName + ".json"
		files[p.ParameterSchema] = schema
		roles[p.ParameterSchema] = bundle.RoleSchema
	}
	return build(t, crafted{version: version, policies: []bundle.Policy{p}, files: files, roles: roles})
}

func TestTypedParameters(t *testing.T) {
	t.Parallel()
	schema := string(targeting.TypedParameterSchema(typedRegistries))
	a := typedBundle(t, "0.4.0", typedPolicyYAML(t), schema)
	cw := newCraftedWorld(t, nil, a)
	c, err := cw.oci.Content(context.Background(), refOf(a))
	if err != nil {
		t.Fatal(err)
	}
	var bp targeting.BundlePolicy
	for _, p := range c.Bundle.Policies {
		if p.Name == typedName {
			bp = p
		} else if p.Parameters || p.ParameterTypes != nil {
			t.Errorf("untyped policy %s renders parameters: %+v", p.Name, p)
		}
	}
	if !bp.Parameters || !reflect.DeepEqual(bp.ParameterTypes, typedRegistries) {
		t.Fatalf("typed policy metadata %+v", bp)
	}

	t.Run("resolves, renders and records canonical parameters", func(t *testing.T) {
		br, rendered := run(t, c, v1alpha1.ProfilePolicy{Name: typedName, Parameters: &apiextensionsv1.JSON{Raw: []byte(`{"allowedRegistries":["quay.io","docker.io"]}`)}})
		if len(br.Errors) != 0 || len(br.Contributions) != 1 || len(rendered) != 1 {
			t.Fatalf("%+v", br)
		}
		const want = `{"allowedRegistries":["index.docker.io","quay.io"]}`
		if string(br.Contributions[0].Parameters) != want {
			t.Errorf("contribution parameters %s", br.Contributions[0].Parameters)
		}
		ann, _ := rendered[0]["metadata"].(map[string]any)["annotations"].(map[string]any)
		if ann[targeting.AnnotationParameters] != want {
			t.Errorf("recorded parameters %v", ann[targeting.AnnotationParameters])
		}
	})
	t.Run("missing or invalid parameters are invalid configuration", func(t *testing.T) {
		for _, raw := range []string{"", `{}`, `{"allowedRegistries":[]}`, `{"allowedRegistries":["https://quay.io"]}`, `{"allowedRegistries":["quay.io"],"extra":1}`} {
			pol := v1alpha1.ProfilePolicy{Name: typedName}
			if raw != "" {
				pol.Parameters = &apiextensionsv1.JSON{Raw: []byte(raw)}
			}
			br, _ := run(t, c, pol)
			if len(br.Contributions) != 0 || len(br.Errors) != 1 || br.Errors[0].Reason != v1alpha1.ReasonInvalidConfiguration {
				t.Errorf("%q: %+v", raw, br)
			}
		}
	})
	t.Run("the content schema never accepts what the typed validation rejects", func(t *testing.T) {
		src := c.Policies[typedName]
		corpus := []string{"", "null", "{}", `[]`, `{"allowedRegistries":null}`, `{"allowedRegistries":[]}`, `{"allowedRegistries":"quay.io"}`,
			`{"allowedRegistries":[1]}`, `{"allowedRegistries":["quay.io"],"x":1}`, `{"allowedRegistries":["a.b"],"allowedRegistries":["c.d"]}`,
			`{"allowedRegistries":["quay.io","quay.io","docker.io"]}`}
		for _, entry := range []string{"quay.io", "localhost", "localhost:5000", "registry:5000", "10.0.0.1", "docker.io", "registry", "Quay.io",
			"quay.io:", "quay.io:0", "quay.io:65535", "quay.io:65536", "quay.io:05000", "quay.io.", "quay.io/team", "https://quay.io", "*.quay.io",
			"[::1]:5000", "q_y.io", "quay.io\"", `quay.io"] + ["x.y`, strings.Repeat("a", 63) + ".io", strings.Repeat("a", 64) + ".io",
			strings.Repeat("a.", 127) + "io", strings.Repeat("a", 300), ""} {
			raw, _ := json.Marshal(map[string]any{"allowedRegistries": []string{entry}})
			corpus = append(corpus, string(raw))
		}
		many := make([]string, targeting.MaxRegistryAuthorities+1)
		for i := range many {
			many[i] = "r" + strings.Repeat("x", i%60) + ".io" + strings.Repeat("o", i/60)
		}
		raw, _ := json.Marshal(map[string]any{"allowedRegistries": many})
		corpus = append(corpus, string(raw))
		raw, _ = json.Marshal(map[string]any{"allowedRegistries": many[:targeting.MaxRegistryAuthorities]})
		corpus = append(corpus, string(raw))
		for _, p := range corpus {
			schemaErr := ValidateParameters(src, typedName, []byte(p))
			_, typedErr := targeting.CanonicalTypedParameters(typedName, typedRegistries, []byte(p))
			// Typed validation is authoritative and at least as strict as
			// the schema: profile status and bindings never disagree on
			// a value the schema rejects.
			if schemaErr != nil && typedErr == nil {
				t.Errorf("%s: schema rejects (%v) but typed validation accepts", p, schemaErr)
			}
		}
	})

	for label, archive := range map[string]*bundle.Archive{
		"no schema":        typedBundle(t, "0.4.1", typedPolicyYAML(t), ""),
		"another schema":   typedBundle(t, "0.4.2", typedPolicyYAML(t), strings.Replace(schema, `"maxItems":64`, `"maxItems":65`, 1)),
		"looser schema":    typedBundle(t, "0.4.3", typedPolicyYAML(t), `{"type":"object"}`),
		"unknown type":     typedBundle(t, "0.4.4", strings.Replace(typedPolicyYAML(t), `"RegistryAuthorities"`, `"CELExpression"`, 1), schema),
		"no variable":      typedBundle(t, "0.4.5", strings.Replace(typedPolicyYAML(t), "- name: allowedRegistries", "- name: otherVariable", 1), schema),
		"owned annotation": typedBundle(t, "0.4.6", strings.Replace(typedPolicyYAML(t), "  annotations:\n", "  annotations:\n    compliance.erenius.io/parameters: '{}'\n", 1), schema),
	} {
		if !strings.Contains(schema, `"maxItems":64`) {
			t.Fatal("schema fixture does not contain the replaced bound")
		}
		w := newCraftedWorld(t, nil, archive)
		_, err := w.oci.Content(context.Background(), refOf(archive))
		wantClass(t, err, targeting.ContentErrorMalformed)
		if err == nil {
			t.Errorf("%s: content served", label)
		}
	}
}
