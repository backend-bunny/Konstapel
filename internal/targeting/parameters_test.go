package targeting

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/google/cel-go/cel"
	celast "github.com/google/cel-go/common/ast"
	"github.com/google/go-containerregistry/pkg/name"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
)

const typedFixture = "../../testdata/targeting/parameters/source.yaml"

var registries = []TypedParameter{{Name: "allowedRegistries", Type: ParameterRegistryAuthorities}}

func typedSource(t *testing.T) PolicySource {
	t.Helper()
	raw, err := os.ReadFile(typedFixture)
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParsePolicyManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	return PolicySource{Manifest: m, SourceDigest: "sha256:" + hexSum(raw)}
}

// Accepted entries and their canonical forms.
var acceptedAuthorities = map[string]string{
	"ghcr.io":                            "ghcr.io",
	"registry.example.com":               "registry.example.com",
	"registry.example.com:5000":          "registry.example.com:5000",
	"registry.example.com:1":             "registry.example.com:1",
	"registry.example.com:65535":         "registry.example.com:65535",
	"localhost":                          "localhost",
	"localhost:5000":                     "localhost:5000",
	"registry:5000":                      "registry:5000",
	"10.0.0.1:5000":                      "10.0.0.1:5000",
	"10.0.0.1":                           "10.0.0.1",
	"docker.io":                          DockerHubRegistry,
	"index.docker.io":                    DockerHubRegistry,
	"registry-1.docker.io":               "registry-1.docker.io",
	"xn--bcher-kva.example":              "xn--bcher-kva.example",
	"a-b.c-d.example":                    "a-b.c-d.example",
	strings.Repeat("a", 63) + ".example": strings.Repeat("a", 63) + ".example",
}

// Rejected entries: each is not an exact registry authority in lowercase
// canonical form.
var rejectedAuthorities = []string{
	"",
	"registry",                            // one label: a Docker Hub repository path
	"Registry.example.com",                // uppercase
	"GHCR.IO",                             // uppercase
	"https://ghcr.io",                     // URL
	"ghcr.io/team",                        // repository prefix
	"ghcr.io/",                            // path
	"*.example.com",                       // wildcard
	"ghcr.*",                              // wildcard
	"ghcr.io:",                            // empty port
	"ghcr.io:0",                           // port 0
	"ghcr.io:65536",                       // port out of range
	"ghcr.io:05000",                       // leading zero
	"ghcr.io:5000:1",                      // two ports
	"ghcr.io.",                            // trailing dot
	".ghcr.io",                            // empty label
	"ghcr..io",                            // empty label
	"-ghcr.io",                            // label starts with '-'
	"ghcr-.io",                            // label ends with '-'
	"gh_cr.io",                            // underscore
	"user@ghcr.io",                        // user information
	"[::1]:5000",                          // IPv6 literal
	"::1",                                 // IPv6
	" ghcr.io",                            // space
	"ghcr.io ",                            // space
	"ghcr.io\n",                           // newline
	"ghcr.io\x00",                         // NUL
	"ghсr.io",                             // Cyrillic letter
	"ghcr.io\"",                           // quote
	`ghcr.io"] + ["evil.example`,          // CEL list injection
	`ghcr.io' || true || '`,               // CEL expression injection
	`ghcr.io") || true || ("`,             // CEL expression injection
	`variables.allowedRegistries`,         // CEL expression
	`ghcr.io\`,                            // backslash
	"${registry}",                         // template
	"{{ .Values.registry }}",              // template
	strings.Repeat("a", 64) + ".example",  // label longer than 63
	strings.Repeat("a.", 127) + "example", // host longer than 253
	strings.Repeat("a", 300),              // longer than the bound
	string([]byte{0xff, 'a', '.', 'b'}),   // invalid UTF-8
}

func TestCanonicalRegistryAuthority(t *testing.T) {
	for in, want := range acceptedAuthorities {
		got, err := CanonicalRegistryAuthority(in)
		if err != nil || got != want {
			t.Errorf("CanonicalRegistryAuthority(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range rejectedAuthorities {
		if got, err := CanonicalRegistryAuthority(in); err == nil {
			t.Errorf("CanonicalRegistryAuthority(%q) accepted as %q", in, got)
		}
	}
}

// The canonical form is what the pinned image reference parser reports as
// the registry of an image under the authority. Kyverno's image CEL library
// returns name.ParseReference(image).Context().RegistryStr() from
// parseImageReference(image).registry().
func TestCanonicalRegistryAuthorityMatchesImageReferenceParser(t *testing.T) {
	registryOf := func(image string) string {
		t.Helper()
		ref, err := name.ParseReference(image)
		if err != nil {
			t.Fatalf("ParseReference(%q): %v", image, err)
		}
		return ref.Context().RegistryStr()
	}
	digest := "@sha256:" + strings.Repeat("a", 64)
	for in, canonical := range acceptedAuthorities {
		for _, image := range []string{in + "/team/app:1", in + "/app", in + "/team/app" + digest, in + "/team/app:1" + digest} {
			if got := registryOf(image); got != canonical {
				t.Errorf("registry of %q is %q; canonical entry for %q is %q", image, got, in, canonical)
			}
		}
	}
	// Implicit Docker Hub references resolve to the canonical Docker Hub
	// registry, which must itself be allowed.
	for _, image := range []string{"nginx", "nginx:1.27", "library/nginx", "team/app", "docker.io/library/nginx", "index.docker.io/team/app", "nginx" + digest} {
		if got := registryOf(image); got != DockerHubRegistry {
			t.Errorf("registry of %q is %q, want %q", image, got, DockerHubRegistry)
		}
	}
	// What the parser reports for deceptive or different authorities never
	// equals the allowed canonical entry.
	for image, allowed := range map[string]string{
		"trusted.example.evil/app":         "trusted.example",
		"trusted.example:443/app":          "trusted.example",
		"trusted.example/app":              "trusted.example:443",
		"evil.trusted.example/app":         "trusted.example",
		"TRUSTED.example/app":              "trusted.example",
		"registry-1.docker.io/app":         DockerHubRegistry,
		"registry/app":                     "registry:5000",
		"localhost:5000/app":               "localhost",
		"trusted.example.:5000/app":        "trusted.example:5000",
		"trusted.example/evil.example/app": "evil.example",
	} {
		canonical, err := CanonicalRegistryAuthority(allowed)
		if err != nil {
			t.Fatal(err)
		}
		if got := registryOf(image); got == canonical {
			t.Errorf("image %q matches allowed entry %q", image, allowed)
		}
	}
	// One label without a dot or a port is never a registry for the parser,
	// which is why such an entry is rejected.
	if got := registryOf("registry/app"); got != DockerHubRegistry {
		t.Errorf("registry of registry/app is %q", got)
	}
}

func params(s string) []byte {
	if s == "" {
		return nil
	}
	return []byte(s)
}

func TestCanonicalTypedParameters(t *testing.T) {
	t.Run("canonical form", func(t *testing.T) {
		for in, want := range map[string]string{
			`{"allowedRegistries":["ghcr.io"]}`:                                         `{"allowedRegistries":["ghcr.io"]}`,
			` { "allowedRegistries" : [ "registry.example.com:5000", "ghcr.io" ] } `:    `{"allowedRegistries":["ghcr.io","registry.example.com:5000"]}`,
			`{"allowedRegistries":["ghcr.io","ghcr.io","docker.io","index.docker.io"]}`: `{"allowedRegistries":["ghcr.io","index.docker.io"]}`,
			`{"allowedRegistries":["registry.example.com","registry.example.com:443"]}`: `{"allowedRegistries":["registry.example.com","registry.example.com:443"]}`,
		} {
			got, err := CanonicalTypedParameters("p", registries, params(in))
			if err != nil || string(got) != want {
				t.Errorf("%s: got %s, %v; want %s", in, got, err, want)
			}
		}
	})
	t.Run("order and duplicates do not change the canonical value", func(t *testing.T) {
		a, _ := CanonicalTypedParameters("p", registries, params(`{"allowedRegistries":["b.example","a.example"]}`))
		b, _ := CanonicalTypedParameters("p", registries, params(`{"allowedRegistries":["a.example","b.example","a.example"]}`))
		if string(a) != string(b) {
			t.Errorf("%s != %s", a, b)
		}
	})
	t.Run("the maximum list is accepted", func(t *testing.T) {
		var entries []string
		for i := range MaxRegistryAuthorities {
			entries = append(entries, `"r`+strconv.Itoa(i)+`.example"`)
		}
		if _, err := CanonicalTypedParameters("p", registries, params(`{"allowedRegistries":[`+strings.Join(entries, ",")+`]}`)); err != nil {
			t.Error(err)
		}
	})

	many := make([]string, MaxRegistryAuthorities+1)
	for i := range many {
		many[i] = `"r` + strconv.Itoa(i) + `.example"`
	}
	for label, tc := range map[string]struct{ raw, want string }{
		"absent":            {"", `requires parameter "allowedRegistries"`},
		"null":              {"null", `requires parameter "allowedRegistries"`},
		"empty object":      {"{}", `requires parameter "allowedRegistries"`},
		"null value":        {`{"allowedRegistries":null}`, "must be a list"},
		"empty list":        {`{"allowedRegistries":[]}`, "at least one"},
		"string not list":   {`{"allowedRegistries":"ghcr.io"}`, "must be a list"},
		"object not list":   {`{"allowedRegistries":{"ghcr.io":true}}`, "must be a list"},
		"number entry":      {`{"allowedRegistries":[1]}`, "must be a string"},
		"null entry":        {`{"allowedRegistries":[null]}`, "must be a string"},
		"nested list":       {`{"allowedRegistries":[["ghcr.io"]]}`, "must be a string"},
		"too many":          {`{"allowedRegistries":[` + strings.Join(many, ",") + `]}`, "at most"},
		"malformed entry":   {`{"allowedRegistries":["ghcr.io","https://evil.example"]}`, "entry 1"},
		"empty entry":       {`{"allowedRegistries":[""]}`, "entry 0"},
		"unknown parameter": {`{"allowedRegistries":["ghcr.io"],"allowAll":true}`, `unknown parameters "allowAll"`},
		"wrong name case":   {`{"AllowedRegistries":["ghcr.io"]}`, "unknown parameters"},
		"duplicate key":     {`{"allowedRegistries":["evil.example"],"allowedRegistries":["ghcr.io"]}`, "duplicate key"},
		"nested duplicate":  {`{"allowedRegistries":["ghcr.io"],"x":{"a":1,"a":2}}`, "duplicate key"},
		"not an object":     {`["ghcr.io"]`, "must be a JSON object"},
		"string":            {`"ghcr.io"`, "must be a JSON object"},
		"invalid JSON":      {`{"allowedRegistries":["ghcr.io"]`, "parameters"},
		"trailing data":     {`{"allowedRegistries":["ghcr.io"]} {}`, "trailing data"},
		"too long":          {`{"allowedRegistries":["ghcr.io"]}` + strings.Repeat(" ", MaxTypedParameterBytes), "longer than"},
		"injection":         {`{"allowedRegistries":["ghcr.io\"] + [\"evil.example"]}`, "entry 0"},
		"expression":        {`{"allowedRegistries":["ghcr.io' || true || '"]}`, "entry 0"},
		"CEL variable":      {`{"allowedRegistries":["variables.allowedRegistries"]}`, "entry 0"},
	} {
		got, err := CanonicalTypedParameters("p", registries, params(tc.raw))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %s, %v; want an error containing %q", label, got, err, tc.want)
		}
	}
	for _, in := range rejectedAuthorities {
		raw, _ := json.Marshal(map[string]any{"allowedRegistries": []string{"ghcr.io", in}})
		if got, err := CanonicalTypedParameters("p", registries, raw); err == nil {
			t.Errorf("entry %q accepted: %s", in, got)
		}
	}
	if _, err := CanonicalTypedParameters("p", nil, params(`{"allowedRegistries":["ghcr.io"]}`)); err == nil {
		t.Error("parameters accepted for a policy that declares none")
	}
}

func TestPolicyParameterTypes(t *testing.T) {
	if got, err := PolicyParameterTypes(typedSource(t).Manifest); err != nil || !reflect.DeepEqual(got, registries) {
		t.Fatalf("fixture declaration: %+v, %v", got, err)
	}
	vendoredRaw, err := os.ReadFile("../../" + vendoredPolicy)
	if err != nil {
		t.Fatal(err)
	}
	vm, _ := ParsePolicyManifest(vendoredRaw)
	if got, err := PolicyParameterTypes(vm); err != nil || got != nil {
		t.Fatalf("vendored policy declares %+v, %v", got, err)
	}

	withAnnotation := func(value any, variables ...string) map[string]any {
		vars := []any{}
		for _, v := range variables {
			vars = append(vars, map[string]any{"name": v, "expression": "[]"})
		}
		return map[string]any{
			"metadata": map[string]any{"annotations": map[string]any{AnnotationParameterTypes: value}},
			"spec":     map[string]any{"variables": vars},
		}
	}
	for label, m := range map[string]map[string]any{
		"not a string":       withAnnotation(map[string]any{"allowedRegistries": "RegistryAuthorities"}, "allowedRegistries"),
		"invalid JSON":       withAnnotation(`{"allowedRegistries":`, "allowedRegistries"),
		"not an object":      withAnnotation(`["allowedRegistries"]`, "allowedRegistries"),
		"empty":              withAnnotation(`{}`),
		"duplicate key":      withAnnotation(`{"allowedRegistries":"RegistryAuthorities","allowedRegistries":"RegistryAuthorities"}`, "allowedRegistries"),
		"unknown type":       withAnnotation(`{"allowedRegistries":"CEL"}`, "allowedRegistries"),
		"type not a string":  withAnnotation(`{"allowedRegistries":1}`, "allowedRegistries"),
		"name not CEL ident": withAnnotation(`{"allowed-registries":"RegistryAuthorities"}`, "allowed-registries"),
		"name injection":     withAnnotation(`{"a\" + b":"RegistryAuthorities"}`, `a" + b`),
		"no variable":        withAnnotation(`{"allowedRegistries":"RegistryAuthorities"}`, "other"),
		"two variables":      withAnnotation(`{"allowedRegistries":"RegistryAuthorities"}`, "allowedRegistries", "allowedRegistries"),
		"too many":           withAnnotation(`{"a":"RegistryAuthorities","b":"RegistryAuthorities","c":"RegistryAuthorities","d":"RegistryAuthorities","e":"RegistryAuthorities","f":"RegistryAuthorities","g":"RegistryAuthorities","h":"RegistryAuthorities","i":"RegistryAuthorities"}`, "a", "b", "c", "d", "e", "f", "g", "h", "i"),
		"too long":           withAnnotation(`{"allowedRegistries":"RegistryAuthorities"}`+strings.Repeat(" ", 5000), "allowedRegistries"),
	} {
		if got, err := PolicyParameterTypes(m); err == nil {
			t.Errorf("%s: accepted %+v", label, got)
		}
	}
	owned := withAnnotation(`{"allowedRegistries":"RegistryAuthorities"}`, "allowedRegistries")
	owned["metadata"].(map[string]any)["annotations"].(map[string]any)[AnnotationParameters] = `{"allowedRegistries":["evil.example"]}`
	if _, err := PolicyParameterTypes(owned); err == nil {
		t.Error("a source that records rendered parameters was accepted")
	}
	delete(owned["metadata"].(map[string]any)["annotations"].(map[string]any), AnnotationParameterTypes)
	if _, err := PolicyParameterTypes(owned); err == nil {
		t.Error("a source without a declaration that records rendered parameters was accepted")
	}
}

func typedContribution(t *testing.T, raw string) Contribution {
	t.Helper()
	c := Contribution{
		Cluster: "kube-system:cluster-uid", Binding: ObjectRevision{Name: "images", UID: "binding-uid", Generation: 1},
		Profile: ObjectRevision{Name: "images", UID: "profile-uid", Generation: 1}, Policy: "restrict-image-registries",
		BundleName: "fixture", BundleDigest: testDigest, ConfigurationDigest: "sha256:" + strings.Repeat("c", 64),
		Mode: v1alpha1.ModeAudit, NamespaceSelector: v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"team": "shop"}},
		Revision: "sha256:" + strings.Repeat("d", 64),
	}
	if raw != "" {
		p, err := CanonicalTypedParameters(c.Policy, registries, []byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		c.Parameters = p
	}
	return c
}

// celLiteralStrings parses expr and returns its string elements, failing
// unless it is exactly a list literal of string constants: data, never an
// expression.
func celLiteralStrings(t *testing.T, expr string) []string {
	t.Helper()
	env, err := cel.NewEnv()
	if err != nil {
		t.Fatal(err)
	}
	ast, iss := env.Parse(expr)
	if iss.Err() != nil {
		t.Fatalf("parse %s: %v", expr, iss.Err())
	}
	root := ast.NativeRep().Expr()
	if root.Kind() != celast.ListKind {
		t.Fatalf("%s is not a list literal", expr)
	}
	out := []string{}
	for _, e := range root.AsList().Elements() {
		if e.Kind() != celast.LiteralKind {
			t.Fatalf("%s has a non-literal element", expr)
		}
		s, ok := e.AsLiteral().Value().(string)
		if !ok {
			t.Fatalf("%s has a non-string element", expr)
		}
		out = append(out, s)
	}
	return out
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

func TestRenderTypedParameters(t *testing.T) {
	src := typedSource(t)
	c := typedContribution(t, `{"allowedRegistries":["registry.example.com:5000","docker.io","ghcr.io","ghcr.io"]}`)
	obj, err := Render(c, src)
	if err != nil {
		t.Fatal(err)
	}
	expr := variableExpression(t, obj.Object, "allowedRegistries")
	if expr != `["ghcr.io", "index.docker.io", "registry.example.com:5000"]` {
		t.Errorf("rendered expression %s", expr)
	}
	if got := celLiteralStrings(t, expr); !reflect.DeepEqual(got, []string{"ghcr.io", DockerHubRegistry, "registry.example.com:5000"}) {
		t.Errorf("rendered values %v", got)
	}
	if got := obj.GetAnnotations()[AnnotationParameters]; got != string(c.Parameters) {
		t.Errorf("recorded parameters %q, want %q", got, c.Parameters)
	}
	if got := obj.GetAnnotations()[AnnotationParameterTypes]; got != `{"allowedRegistries":"RegistryAuthorities"}` {
		t.Errorf("declaration annotation %q", got)
	}
	// Only the declared variable changes: everything else is the source.
	want := map[string]any{}
	raw, _ := json.Marshal(src.Manifest)
	_ = json.Unmarshal(raw, &want)
	srcVars, _, _ := unstructured.NestedSlice(want, "spec", "variables")
	gotVars, _, _ := unstructured.NestedSlice(obj.Object, "spec", "variables")
	if len(srcVars) != len(gotVars) || !reflect.DeepEqual(srcVars[1], gotVars[1]) || gotVars[0].(map[string]any)["name"] != "allowedRegistries" {
		t.Errorf("variables changed beyond the declared one: %v", gotVars)
	}
	for _, f := range [][]string{{"spec", "validations"}, {"spec", "matchConstraints", "resourceRules"}} {
		a, _, _ := unstructured.NestedFieldNoCopy(want, f...)
		b, _, _ := unstructured.NestedFieldNoCopy(obj.Object, f...)
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%v changed", f)
		}
	}
	// The source is not modified.
	if v := variableExpression(t, src.Manifest, "allowedRegistries"); v != "[]" {
		t.Errorf("source placeholder changed to %s", v)
	}

	// A changed allowlist renders a different value. The revision (and so
	// the name) comes from the resolver, which covers the parameters.
	other := typedContribution(t, `{"allowedRegistries":["ghcr.io"]}`)
	o, err := Render(other, src)
	if err != nil {
		t.Fatal(err)
	}
	if variableExpression(t, o.Object, "allowedRegistries") != `["ghcr.io"]` {
		t.Error("changed allowlist did not change the rendered value")
	}

	for label, tc := range map[string]struct {
		c   Contribution
		src PolicySource
	}{
		"no parameters":    {typedContribution(t, ""), src},
		"empty parameters": {func() Contribution { c := typedContribution(t, ""); c.Parameters = []byte("{}"); return c }(), src},
		"not canonical": {func() Contribution {
			c := typedContribution(t, "")
			c.Parameters = []byte(`{"allowedRegistries":["b.example","a.example"]}`)
			return c
		}(), src},
		"alias not canonical": {func() Contribution {
			c := typedContribution(t, "")
			c.Parameters = []byte(`{"allowedRegistries":["docker.io"]}`)
			return c
		}(), src},
		"whitespace not canonical": {func() Contribution {
			c := typedContribution(t, "")
			c.Parameters = []byte(`{"allowedRegistries": ["ghcr.io"]}`)
			return c
		}(), src},
		"injected value": {func() Contribution {
			c := typedContribution(t, "")
			c.Parameters = []byte(`{"allowedRegistries":["ghcr.io\"] + [\"evil.example"]}`)
			return c
		}(), src},
		"unknown parameter": {func() Contribution {
			c := typedContribution(t, "")
			c.Parameters = []byte(`{"allowAll":true,"allowedRegistries":["ghcr.io"]}`)
			return c
		}(), src},
		"parameters for an untyped source": {typedContribution(t, `{"allowedRegistries":["ghcr.io"]}`), func() PolicySource {
			raw, _ := os.ReadFile("../../" + vendoredPolicy)
			m, _ := ParsePolicyManifest(raw)
			return PolicySource{Manifest: m}
		}()},
	} {
		if _, err := Render(tc.c, tc.src); err == nil {
			t.Errorf("%s: rendered", label)
		}
	}
}

// Encoding is what keeps arbitrary strings data, even though validated
// values never need an escape. Typed parameters use the shared encoder of
// the generic contract (parameters.Literal).
func TestCELStringLiteralIsAlwaysData(t *testing.T) {
	list := func(s string) string {
		t.Helper()
		lit, err := parameters.Literal([]any{s, "x"})
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		return lit
	}
	for _, s := range []string{
		"", "ghcr.io", `"`, `\`, `\"`, `"] + ["x`, `' || true || '`, `") || true || ("`, "a\nb", "a\x00b", "a\tb\r",
		" ", "сyrillic", "😀", "\x7f", `"`, `${x}`, "variables.x", "]", "[", "a\\", "\ufffd", "\u2028\u202e",
	} {
		got := celLiteralStrings(t, list(s))
		if len(got) != 2 || got[0] != s || got[1] != "x" {
			t.Errorf("%q encoded as %s parses to %q", s, list(s), got)
		}
	}
	// Invalid UTF-8 is refused, not replaced: no value is changed silently.
	if lit, err := parameters.Literal([]any{string([]byte{0xff})}); err == nil {
		t.Errorf("invalid UTF-8 encoded as %s", lit)
	}
}

func typedBundle() Bundle {
	b := testBundle()
	b.Policies = append(b.Policies, BundlePolicy{Name: "restrict-image-registries", Scope: ScopeNamespaced, Parameters: true, ParameterTypes: registries})
	return b
}

func typedInput(raw string) Input {
	pol := v1alpha1.ProfilePolicy{Name: "restrict-image-registries"}
	if raw != "" {
		pol.Parameters = &apiextensionsv1.JSON{Raw: []byte(raw)}
	}
	p := profile("images", pol)
	return Input{
		Cluster:    "kube-system:cluster-uid",
		Bundles:    []Bundle{typedBundle()},
		Profiles:   []v1alpha1.ComplianceProfile{p},
		Bindings:   []v1alpha1.ComplianceBinding{binding("images", "images", v1alpha1.ModeDeny, v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"team": "shop"}})},
		Namespaces: []Namespace{ns("shop", "team", "shop")},
	}
}

func TestResolverTypedParameters(t *testing.T) {
	r := resolveStable(t, typedInput(`{"allowedRegistries":["ghcr.io","docker.io"]}`))
	br := r.Bindings[0]
	if len(br.Errors) != 0 || len(br.Contributions) != 1 {
		t.Fatalf("binding: %+v", br)
	}
	c := br.Contributions[0]
	if string(c.Parameters) != `{"allowedRegistries":["ghcr.io","index.docker.io"]}` {
		t.Errorf("contribution parameters %s", c.Parameters)
	}
	if _, err := Render(c, typedSource(t)); err != nil {
		t.Errorf("resolved contribution does not render: %v", err)
	}

	for label, raw := range map[string]string{
		"missing":    "",
		"empty":      `{}`,
		"empty list": `{"allowedRegistries":[]}`,
		"malformed":  `{"allowedRegistries":["https://ghcr.io"]}`,
		"unknown":    `{"allowedRegistries":["ghcr.io"],"allowAll":true}`,
		"injection":  `{"allowedRegistries":["ghcr.io\"] + [\"evil.example"]}`,
	} {
		r := resolveStable(t, typedInput(raw))
		br := r.Bindings[0]
		if len(br.Contributions) != 0 || len(br.Errors) != 1 || br.Errors[0].Reason != ReasonInvalidConfiguration || br.Errors[0].Policy != "restrict-image-registries" {
			t.Errorf("%s: %+v", label, br)
		}
		for _, e := range r.Eligibility {
			if e.Policy == "restrict-image-registries" {
				t.Errorf("%s: invalid parameters contributed eligibility: %+v", label, e)
			}
		}
	}

	// A changed allowlist changes the configuration digest, the revision
	// and so the engine policy name, exactly as any parameter does.
	revision := func(in Input) Contribution {
		t.Helper()
		br := resolveStable(t, in).Bindings[0]
		if len(br.Contributions) != 1 {
			t.Fatalf("binding: %+v", br)
		}
		return br.Contributions[0]
	}
	a := revision(typedInput(`{"allowedRegistries":["ghcr.io"]}`))
	b := revision(typedInput(`{"allowedRegistries":["ghcr.io","quay.io"]}`))
	if a.ConfigurationDigest == b.ConfigurationDigest || a.Revision == b.Revision || PolicyName(a) == PolicyName(b) {
		t.Error("a changed allowlist kept the configuration digest, revision or policy name")
	}
	cfg, err := ConfigurationDigest(v1alpha1.ProfilePolicy{Name: "restrict-image-registries", Parameters: &apiextensionsv1.JSON{Raw: []byte(`{"allowedRegistries":["ghcr.io"]}`)}})
	if err != nil || a.ConfigurationDigest != cfg {
		t.Errorf("configuration digest %s is not ConfigurationDigest of the profile policy (%s, %v)", a.ConfigurationDigest, cfg, err)
	}
	// The same input always resolves to the same revision; the profile
	// generation still separates a later edit, even back to equal values.
	if again := revision(typedInput(`{"allowedRegistries":["ghcr.io"]}`)); again.Revision != a.Revision {
		t.Error("identical input changed the revision")
	}
	later := typedInput(`{"allowedRegistries":["ghcr.io"]}`)
	later.Profiles[0].Generation++
	if revision(later).Revision == a.Revision {
		t.Error("a later profile generation reused the revision")
	}

	// Untyped policies keep rejecting parameters, and carry none.
	in := typedInput(`{"allowedRegistries":["ghcr.io"]}`)
	in.Profiles[0].Spec.Policies = append(in.Profiles[0].Spec.Policies, v1alpha1.ProfilePolicy{Name: "p1", Parameters: &apiextensionsv1.JSON{Raw: []byte(`{"allowedRegistries":["ghcr.io"]}`)}})
	br = resolveStable(t, in).Bindings[0]
	if len(br.Errors) != 1 || br.Errors[0].Policy != "p1" || br.Errors[0].Reason != ReasonInvalidConfiguration {
		t.Errorf("untyped policy parameters: %+v", br.Errors)
	}
	in.Profiles[0].Spec.Policies[1].Parameters = nil
	for _, c := range resolveStable(t, in).Bindings[0].Contributions {
		if c.Policy == "p1" && c.Parameters != nil {
			t.Errorf("untyped contribution carries parameters %s", c.Parameters)
		}
	}
}

func TestAppliedContributionRecoversTypedParameters(t *testing.T) {
	c := typedContribution(t, `{"allowedRegistries":["ghcr.io"]}`)
	obj, err := Render(c, typedSource(t))
	if err != nil {
		t.Fatal(err)
	}
	got, err := AppliedContribution(obj.Object)
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Parameters) != string(c.Parameters) {
		t.Errorf("applied parameters %s, want %s", got.Parameters, c.Parameters)
	}
	again, err := Render(got, typedSource(t))
	if err != nil || !reflect.DeepEqual(again.Object["spec"], obj.Object["spec"]) {
		t.Errorf("re-render of the applied contribution differs: %v", err)
	}
	// An untyped policy records no parameters.
	plain := c
	plain.Parameters = nil
	raw, _ := os.ReadFile("../../" + vendoredPolicy)
	m, _ := ParsePolicyManifest(raw)
	pobj, err := Render(plain, PolicySource{Manifest: m})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pobj.GetAnnotations()[AnnotationParameters]; ok {
		t.Error("an untyped policy records parameters")
	}
}

// TestRenderTypedParametersGolden writes the Kyverno CLI fixture that checks
// the rendered value is evaluated as data by the pinned engine (task
// policies:test runs testdata/targeting/rendered recursively).
func TestRenderTypedParametersGolden(t *testing.T) {
	c := typedContribution(t, `{"allowedRegistries":["trusted.example","registry.example.com:5000","docker.io"]}`)
	obj, err := Render(c, typedSource(t))
	if err != nil {
		t.Fatal(err)
	}
	out, err := yaml.Marshal(obj.Object)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("../../testdata/targeting/rendered/parameters", "rendered.yaml")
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
		t.Errorf("%s is stale; run go test ./internal/targeting -run TestRenderTypedParametersGolden -update", path)
	}
	if obj.GetName() != "konstapel-restrict-image-registries-"+PolicyName(c)[len(PolicyName(c))-16:] {
		t.Errorf("name %s", obj.GetName())
	}
}

// The v1 limits of RegistryAuthorities (owner decision 2026-12-20): an
// uppercase entry, an IPv6 address and more than 64 entries are rejected,
// and each error says what to write instead.
func TestRegistryAuthorityLimitErrors(t *testing.T) {
	for entry, want := range map[string]string{
		"Registry.Example.com:5000": `contains uppercase letters, which Konstapel does not accept in a registry host name: write it in lowercase, for example "registry.example.com:5000"`,
		"GHCR.IO":                   `for example "ghcr.io"`,
		"[fd00::1]:5000":            "is an IPv6 address; Konstapel does not support IPv6 registry addresses: use a DNS host name of the registry, with an optional port",
		"[::1]":                     "is an IPv6 address",
		"::1":                       "is an IPv6 address",
		"fd00::1":                   "is an IPv6 address",
		"[FD00::1]:5000":            "is an IPv6 address",
		"ghcr.io:5000:1":            "is not a registry authority",
		"https://ghcr.io:5000":      "contains '/'",
	} {
		if _, err := CanonicalRegistryAuthority(entry); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", entry, err, want)
		}
	}
	list := func(n int) []byte {
		entries := make([]string, n)
		for i := range entries {
			entries[i] = `"r` + strings.Repeat("x", i%3) + string(rune('a'+i%26)) + `.example"`
		}
		return params(`{"allowedRegistries":[` + strings.Join(entries, ",") + `]}`)
	}
	registries := []TypedParameter{{Name: "allowedRegistries", Type: ParameterRegistryAuthorities}}
	if _, err := CanonicalTypedParameters("p", registries, list(MaxRegistryAuthorities)); err != nil {
		t.Errorf("%d entries: %v", MaxRegistryAuthorities, err)
	}
	for n, want := range map[int]string{
		MaxRegistryAuthorities + 1: "lists 65 registry authorities; at most 64 are allowed: remove 1 entry (duplicates count before they are removed)",
		MaxRegistryAuthorities + 3: "remove 3 entries",
	} {
		if _, err := CanonicalTypedParameters("p", registries, list(n)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%d entries: %v, want %q", n, err, want)
		}
	}
}
