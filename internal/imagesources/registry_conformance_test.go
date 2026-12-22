package imagesources

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/go-containerregistry/pkg/name"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// Registry conformance of the generic parameter contract (task 6.1 of
// enable-independent-bundle-authoring, design section 4). The removed typed
// RegistryAuthorities parameters canonicalized each entry in Go. Now the
// parameter schema accepts or refuses each entry, and the policy's own CEL
// compares the alias docker.io with the registry index.docker.io that the
// image reference parser reports. These tables keep the alias, case and port
// behavior of the removed canonicalization; one difference is documented:
// the schema bounds an entry at 259 characters, not a host at 253.

// acceptedAuthorities are entries the schema accepts, with the registry
// that the allowlist variable compares them as.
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
	"docker.io":                          dockerHub,
	"index.docker.io":                    dockerHub,
	"registry-1.docker.io":               "registry-1.docker.io",
	"xn--bcher-kva.example":              "xn--bcher-kva.example",
	"a-b.c-d.example":                    "a-b.c-d.example",
	strings.Repeat("a", 63) + ".example": strings.Repeat("a", 63) + ".example",
}

// rejectedAuthorities are entries the schema refuses: each is not an exact
// registry authority in lowercase, or tries to inject CEL.
var rejectedAuthorities = []string{
	"",
	"registry",                            // one label: a Docker Hub repository path
	"Registry.example.com",                // uppercase
	"GHCR.IO",                             // uppercase
	"Docker.io",                           // uppercase alias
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
	"[fd00::1]:5000",                      // IPv6 literal
	"::1",                                 // IPv6
	"fd00::1",                             // IPv6
	" ghcr.io",                            // space
	"ghcr.io ",                            // space
	"ghcr.io\n",                           // newline
	"ghcr.io\x00",                         // NUL
	"ghсr.io",                             // Cyrillic letter
	"ghcr.io\"",                           // quote
	`ghcr.io"] + ["evil.example`,          // CEL list injection
	`ghcr.io' || true || '`,               // CEL expression injection
	`ghcr.io") || true || ("`,             // CEL expression injection
	`docker.io' ? 'evil.example' : '`,     // injection into the alias comparison
	`variables.allowedRegistries`,         // CEL expression
	`ghcr.io\`,                            // backslash
	"${registry}",                         // template
	"{{ .Values.registry }}",              // template
	strings.Repeat("a", 64) + ".example",  // label longer than 63
	strings.Repeat("a.", 127) + "example", // longer than the bound
	strings.Repeat("a", 300),              // longer than the bound
}

func registryPolicy() targeting.BundlePolicy {
	return targeting.BundlePolicy{Name: registryCheck, Scope: targeting.ScopeNamespaced, GenericParameters: true,
		ParameterContract: parameters.ContractV1}
}

func effectiveAllowlist(t *testing.T, entries []string) (json.RawMessage, error) {
	t.Helper()
	bp := registryPolicy()
	bp.ParameterSchema = readFile(t, registrySchema)
	raw, err := json.Marshal(map[string]any{"allowedRegistries": entries})
	if err != nil {
		t.Fatal(err)
	}
	return targeting.EffectiveParameters(bp, v1alpha1.ProfilePolicy{Name: registryCheck, Parameters: &apiextensionsv1.JSON{Raw: raw}})
}

func TestSchemaAcceptsExactlyRegistryAuthorities(t *testing.T) {
	for in := range acceptedAuthorities {
		if _, err := effectiveAllowlist(t, []string{in}); err != nil {
			t.Errorf("%q refused: %v", in, err)
		}
	}
	for _, in := range rejectedAuthorities {
		if got, err := effectiveAllowlist(t, []string{in}); err == nil {
			t.Errorf("%q accepted as %s", in, got)
		}
	}
	// The bounds of the list: one to 64 entries.
	many := make([]string, 65)
	for i := range many {
		many[i] = "r" + strings.Repeat("x", i%60) + ".example" + strings.Repeat("o", i/60)
	}
	if _, err := effectiveAllowlist(t, many[:64]); err != nil {
		t.Errorf("64 entries refused: %v", err)
	}
	if _, err := effectiveAllowlist(t, many); err == nil {
		t.Error("65 entries accepted")
	}
	if _, err := effectiveAllowlist(t, []string{}); err == nil {
		t.Error("an empty allowlist accepted")
	}
}

// allowlistVariable evaluates the shipped registry check's params and
// allowedRegistries variables, after Konstapel rendered the contribution c
// (or, for a nil c, the unrendered source), in a CEL environment with the
// Kyverno options that matter here: homogeneous aggregate literals and
// optional types.
func allowlistVariable(t *testing.T, c *targeting.Contribution) []string {
	t.Helper()
	src := source(t, registryCheck)
	obj := src.Manifest
	if c != nil {
		u, err := targeting.Render(*c, src)
		if err != nil {
			t.Fatal(err)
		}
		obj = u.Object
	}
	vars := variables(obj)
	env, err := cel.NewEnv(cel.HomogeneousAggregateLiterals(), cel.OptionalTypes(), cel.Variable("variables", cel.MapType(cel.StringType, cel.DynType)))
	if err != nil {
		t.Fatal(err)
	}
	eval := func(expr string, in map[string]any) ref.Val {
		t.Helper()
		ast, iss := env.Compile(expr)
		if iss.Err() != nil {
			t.Fatalf("compile %s: %v", expr, iss.Err())
		}
		prg, err := env.Program(ast)
		if err != nil {
			t.Fatal(err)
		}
		out, _, err := prg.Eval(map[string]any{"variables": in})
		if err != nil {
			t.Fatalf("evaluate %s: %v", expr, err)
		}
		return out
	}
	params := eval(vars[parameters.ParamsVariable], map[string]any{})
	list, err := eval(vars["allowedRegistries"], map[string]any{parameters.ParamsVariable: params}).ConvertToNative(reflectStrings)
	if err != nil {
		t.Fatal(err)
	}
	return list.([]string)
}

// TestAllowlistVariableMatchesItsModel evaluates the policy's own CEL: the
// rendered allowlist is the profile list in its order, with docker.io
// compared as index.docker.io and nothing else changed. allowedInCEL, the
// model of the CLI fixtures, is this behavior. Unrendered, the list is
// empty, so no registry is allowed.
func TestAllowlistVariableMatchesItsModel(t *testing.T) {
	if got := allowlistVariable(t, nil); len(got) != 0 {
		t.Errorf("the unrendered allowlist is %v", got)
	}
	for _, entries := range [][]string{
		allowlistWithHub, allowlistWithoutHub,
		{"docker.io", "index.docker.io", "docker.io"},
		{"localhost:5000", "registry-1.docker.io", "10.0.0.1"},
	} {
		br := resolve(t, v1alpha1.ModeAudit, imageProfile("conformance", 1, v1alpha1.ProfilePolicy{Name: registryCheck, Parameters: allowlist(entries...)}))
		if len(br.Errors) != 0 || len(br.Contributions) != 1 {
			t.Fatalf("%v: %+v", entries, br)
		}
		got := allowlistVariable(t, &br.Contributions[0])
		if want := allowedInCEL(entries); !slices.Equal(got, want) {
			t.Errorf("%v evaluates to %v, model %v", entries, got, want)
		}
	}
	for in, want := range acceptedAuthorities {
		if got := allowedInCEL([]string{in}); !slices.Equal(got, []string{want}) {
			t.Errorf("model of %q is %v, want %s", in, got, want)
		}
	}
}

// What the allowlist variable compares an accepted entry as is what the
// pinned image reference parser reports as the registry of an image under
// that entry. Kyverno's image CEL library returns
// name.ParseReference(image).Context().RegistryStr() from
// parseImageReference(image).registry(). Deceptive or different authorities
// never equal it.
func TestAllowlistMatchesTheImageReferenceParser(t *testing.T) {
	registryOf := func(image string) string {
		t.Helper()
		ref, err := name.ParseReference(image)
		if err != nil {
			t.Fatalf("ParseReference(%q): %v", image, err)
		}
		return ref.Context().RegistryStr()
	}
	for in, compared := range acceptedAuthorities {
		for _, image := range []string{in + "/team/app:1", in + "/app", in + "/team/app" + digest, in + "/team/app:1" + digest} {
			if got := registryOf(image); got != compared {
				t.Errorf("registry of %q is %q; the allowlist compares entry %q as %q", image, got, in, compared)
			}
		}
	}
	for _, image := range []string{"nginx", "nginx:1.27", "library/nginx", "team/app", "docker.io/library/nginx", "index.docker.io/team/app", "nginx" + digest} {
		if got := registryOf(image); got != dockerHub {
			t.Errorf("registry of %q is %q, want %q", image, got, dockerHub)
		}
	}
	for image, allowed := range map[string]string{
		"trusted.example.evil/app":         "trusted.example",
		"trusted.example:443/app":          "trusted.example",
		"trusted.example/app":              "trusted.example:443",
		"evil.trusted.example/app":         "trusted.example",
		"TRUSTED.example/app":              "trusted.example",
		"registry-1.docker.io/app":         "docker.io",
		"registry/app":                     "registry:5000",
		"localhost:5000/app":               "localhost",
		"trusted.example.:5000/app":        "trusted.example:5000",
		"trusted.example/evil.example/app": "evil.example",
	} {
		if _, err := effectiveAllowlist(t, []string{allowed}); err != nil {
			t.Fatalf("%q: %v", allowed, err)
		}
		if got := registryOf(image); slices.Contains(allowedInCEL([]string{allowed}), got) {
			t.Errorf("image %q matches allowed entry %q", image, allowed)
		}
	}
}

var reflectStrings = reflect.TypeOf([]string{})
