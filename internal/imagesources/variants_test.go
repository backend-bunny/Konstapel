package imagesources

import (
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

type variantsManifest struct {
	Change    string `json:"change"`
	Purpose   string `json:"purpose"`
	Sources   string `json:"sources"`
	Checksums struct {
		File   string `json:"file"`
		Detail string `json:"detail"`
	} `json:"checksums"`
	Convention struct {
		OS              string `json:"os"`
		Templates       string `json:"templates"`
		Operations      string `json:"operations"`
		Namespaces      string `json:"namespaces"`
		ExceptionHooks  string `json:"exceptionHooks"`
		ImageReferences string `json:"imageReferences"`
		Parameters      string `json:"parameters"`
	} `json:"convention"`
	StrictDefaults        map[string]string `json:"strictDefaults"`
	ProvenanceAnnotations []string          `json:"provenanceAnnotations"`
	Variants              []struct {
		Check            string `json:"check"`
		File             string `json:"file"`
		SHA256           string `json:"sha256"`
		Source           string `json:"source"`
		SourceSHA256     string `json:"sourceSha256"`
		Setting          string `json:"setting"`
		SourceValidation struct {
			Index       int    `json:"index"`
			Replaced    string `json:"replaced"`
			Replacement string `json:"replacement"`
		} `json:"sourceValidation"`
		Changes []struct {
			ID     string   `json:"id"`
			Paths  []string `json:"paths"`
			Detail string   `json:"detail"`
		} `json:"changes"`
	} `json:"variants"`
}

func loadVariants(t *testing.T) variantsManifest {
	t.Helper()
	var m variantsManifest
	decodeStrict(t, variantsFile, &m)
	return m
}

func yamlMap(t *testing.T, rel string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := yaml.Unmarshal(readFile(t, rel), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// diffPaths lists the leaf paths where a and b differ, in the dotted/indexed
// form used by variants.json. Annotation keys are kept whole, and so are
// lists of different lengths and list elements that have a name.
func diffPaths(prefix string, a, b any) []string {
	if reflect.DeepEqual(a, b) {
		return nil
	}
	am, aok := a.(map[string]any)
	bm, bok := b.(map[string]any)
	if aok && bok {
		keys := map[string]bool{}
		for k := range am {
			keys[k] = true
		}
		for k := range bm {
			keys[k] = true
		}
		var out []string
		for k := range keys {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			if strings.HasSuffix(prefix, "annotations") {
				if !reflect.DeepEqual(am[k], bm[k]) {
					out = append(out, p)
				}
				continue
			}
			out = append(out, diffPaths(p, am[k], bm[k])...)
		}
		return out
	}
	al, alok := a.([]any)
	bl, blok := b.([]any)
	if alok && blok && len(al) == len(bl) {
		var out []string
		for i := range al {
			p := fmt.Sprintf("%s[%d]", prefix, i)
			if m, ok := al[i].(map[string]any); ok && m["name"] != nil {
				if !reflect.DeepEqual(al[i], bl[i]) {
					out = append(out, p)
				}
				continue
			}
			out = append(out, diffPaths(p, al[i], bl[i])...)
		}
		return out
	}
	return []string{prefix}
}

var space = regexp.MustCompile(`\s+`)

// norm removes the YAML folding differences between two CEL texts.
func norm(s string) string { return strings.TrimSpace(space.ReplaceAllString(s, " ")) }

func spec(doc map[string]any) map[string]any { return doc["spec"].(map[string]any) }

func validations(doc map[string]any) []any {
	v, _ := spec(doc)["validations"].([]any)
	return v
}

func expression(doc map[string]any, i int) string {
	return norm(fmt.Sprint(validations(doc)[i].(map[string]any)["expression"]))
}

func variables(doc map[string]any) map[string]string {
	out := map[string]string{}
	for _, x := range spec(doc)["variables"].([]any) {
		v := x.(map[string]any)
		out[fmt.Sprint(v["name"])] = norm(fmt.Sprint(v["expression"]))
	}
	return out
}

func variableNames(doc map[string]any) []string {
	var out []string
	for _, x := range spec(doc)["variables"].([]any) {
		out = append(out, fmt.Sprint(x.(map[string]any)["name"]))
	}
	return out
}

const (
	// allowlistExpression is the registry check's allowedRegistries
	// variable: the schema-validated profile list from the reserved params
	// variable, with the alias docker.io compared as index.docker.io, the
	// registry that the parser reports for Docker Hub.
	allowlistExpression = "variables.params.?allowedRegistries.orValue([]).map(registry, registry == 'docker.io' ? 'index.docker.io' : registry)"
	// The source exception reference, kept verbatim in both checks.
	exceptionHook = "(has(exceptions.allowedImages) && container.image in exceptions.allowedImages)"
	parseGuard    = "isImage(container.image) && parseImageReference(container.image)."
)

// Each variant differs from its vendored source only where variants.json
// says so, plus the provenance annotations; the source stays untouched.
func TestVariantsDifferOnlyAsDeclared(t *testing.T) {
	m := loadVariants(t)
	sums := sumsFile(t, checksumsFile)
	if m.Change != "expand-workload-policy-bundles" || m.Sources != sourcesFile || m.Checksums.File != checksumsFile || m.Purpose == "" {
		t.Errorf("manifest header %q %q %q", m.Change, m.Sources, m.Checksums.File)
	}
	var got []string
	for _, v := range m.Variants {
		got = append(got, v.Check)
		t.Run(v.Check, func(t *testing.T) {
			if v.File != "content/image-sources/variants/"+v.Check+".yaml" {
				t.Errorf("file %s", v.File)
			}
			if fileSum(t, v.File) != v.SHA256 || sums[v.File] != v.SHA256 {
				t.Errorf("variant %s: file %s, recorded %s, SHA256SUMS %s", v.File, fileSum(t, v.File), v.SHA256, sums[v.File])
			}
			if fileSum(t, v.Source) != v.SourceSHA256 || sums[v.Source] != v.SourceSHA256 {
				t.Errorf("source %s checksum mismatch", v.Source)
			}
			src, variant := yamlMap(t, v.Source), yamlMap(t, v.File)
			ann := variant["metadata"].(map[string]any)["annotations"].(map[string]any)
			if ann["compliance.erenius.io/source-sha256"] != v.SourceSHA256 ||
				ann["compliance.erenius.io/variant-of"] != "kyverno/policies@"+revision+" best-practices-vpol/restrict-image-registries" {
				t.Errorf("provenance annotations = %v", ann)
			}
			for _, a := range m.ProvenanceAnnotations {
				delete(ann, a)
			}
			declared := map[string]bool{}
			for _, c := range v.Changes {
				if c.ID == "" || c.Detail == "" || len(c.Paths) == 0 {
					t.Errorf("change %q is undocumented", c.ID)
				}
				for _, p := range c.Paths {
					declared[p] = true
				}
			}
			var want []string
			for p := range declared {
				want = append(want, p)
			}
			diff := diffPaths("", src, variant)
			sort.Strings(diff)
			sort.Strings(want)
			if !slices.Equal(diff, want) {
				t.Errorf("variant differs at %v, declared %v", diff, want)
			}
			if variant["metadata"].(map[string]any)["name"] != v.Check {
				t.Errorf("variant name %v", variant["metadata"].(map[string]any)["name"])
			}
			if m.StrictDefaults[v.Check] == "" || v.Setting == "" {
				t.Errorf("no strict default or setting recorded")
			}
			// Neither check keeps the upstream example registries.
			raw := string(readFile(t, v.File))
			for _, example := range []string{"eu.foo.io", "bar.io"} {
				if strings.Contains(raw, example) {
					t.Errorf("variant mentions the upstream example registry %s", example)
				}
			}
		})
	}
	sort.Strings(got)
	if !slices.Equal(got, checks) || len(m.StrictDefaults) != len(checks) {
		t.Errorf("variants for %v, strict defaults for %d checks", got, len(m.StrictDefaults))
	}
	c := m.Convention
	if c.OS == "" || c.Templates == "" || c.Operations == "" || c.Namespaces == "" || c.ExceptionHooks == "" || c.ImageReferences == "" || c.Parameters == "" {
		t.Errorf("convention incomplete: %+v", c)
	}
}

// Design decision 2: one logical check is one ValidatingPolicy with exactly
// one validation. Each check's expression is the source validation with only
// the example prefix tests replaced by the declared parsed-reference test;
// the exception reference stays verbatim. No expression tests the operating
// system (task 6.1 of enable-independent-bundle-authoring): the checks apply
// to Windows Pods as to other Pods.
func TestOneCheckOneValidationTracedToTheSource(t *testing.T) {
	for _, v := range loadVariants(t).Variants {
		t.Run(v.Check, func(t *testing.T) {
			doc, src := yamlMap(t, v.File), yamlMap(t, v.Source)
			if doc["apiVersion"] != "policies.kyverno.io/v1" || doc["kind"] != "ValidatingPolicy" {
				t.Errorf("%v %v", doc["apiVersion"], doc["kind"])
			}
			if n := len(validations(doc)); n != 1 || v.SourceValidation.Index != 0 || len(validations(src)) != 1 {
				t.Fatalf("%d validations", n)
			}
			vars, srcVars := variables(doc), variables(src)
			for name, e := range vars {
				if strings.Contains(strings.ToLower(e), "windows") || strings.Contains(e, ".os") {
					t.Errorf("variable %s tests the operating system: %q", name, e)
				}
			}
			for _, name := range []string{"podSpec", "allContainers"} {
				if vars[name] == "" || vars[name] != srcVars[name] {
					t.Errorf("variable %s changed: %q", name, vars[name])
				}
			}
			if !strings.Contains(vars["podSpec"], "jobTemplate") || !strings.Contains(vars["allContainers"], "initContainers") || !strings.Contains(vars["allContainers"], "ephemeralContainers") {
				t.Errorf("podSpec %q, allContainers %q", vars["podSpec"], vars["allContainers"])
			}
			expr, srcExpr := expression(doc, 0), expression(src, 0)
			body := expr
			if strings.Contains(strings.ToLower(body), "windows") || strings.Contains(body, "isWindowsPod") {
				t.Errorf("the expression tests the operating system: %s", body)
			}
			sv := v.SourceValidation
			if strings.Count(srcExpr, norm(sv.Replaced)) != 1 {
				t.Fatalf("the replaced text %q is not one part of the source %q", sv.Replaced, srcExpr)
			}
			if want := strings.Replace(srcExpr, norm(sv.Replaced), norm(sv.Replacement), 1); body != want {
				t.Errorf("expression body\n%s\nwant\n%s", body, want)
			}
			if !strings.Contains(body, "all(container, "+exceptionHook+" || ") || !strings.Contains(srcExpr, exceptionHook) {
				t.Errorf("the source exception reference is not kept: %s", body)
			}
			// The image is parsed with the engine library behind the isImage
			// guard; no string search on the image text decides the result.
			if !strings.Contains(sv.Replacement, parseGuard) {
				t.Errorf("replacement %q does not guard the parse", sv.Replacement)
			}
			for _, bad := range []string{"container.image.", "@sha256", "contains(", "startsWith(", "endsWith(", "split(", "indexOf("} {
				if strings.Contains(sv.Replacement, bad) {
					t.Errorf("replacement %q uses %s", sv.Replacement, bad)
				}
			}
			switch v.Check {
			case registryCheck:
				if !slices.Equal(variableNames(doc), []string{parameters.ParamsVariable, "podSpec", "allContainers", "allowedRegistries"}) ||
					vars[parameters.ParamsVariable] != "{}" || norm(vars["allowedRegistries"]) != allowlistExpression {
					t.Errorf("variables %v; params %q; allowedRegistries %q", variableNames(doc), vars[parameters.ParamsVariable], vars["allowedRegistries"])
				}
				if !strings.Contains(sv.Replacement, ".registry() in variables.allowedRegistries") || strings.Contains(body, "digest()") {
					t.Errorf("registry check reads %s", sv.Replacement)
				}
			case digestCheck:
				if !slices.Equal(variableNames(doc), []string{"podSpec", "allContainers"}) {
					t.Errorf("variables %v", variableNames(doc))
				}
				if !strings.HasSuffix(sv.Replacement, ".digest().matches('^sha256:[0-9a-f]{64}$'))") || strings.Contains(body, "registry") {
					t.Errorf("digest check reads %s", sv.Replacement)
				}
			default:
				t.Fatalf("unknown check %s", v.Check)
			}
		})
	}
}

// Strict scope: the source match and background behaviour are unchanged,
// and no content-level namespace, object or condition filter can hide a
// workload from a binding's target selection.
func TestScopeHasNoHiddenExclusions(t *testing.T) {
	wantRules := []string{
		"/v1/CREATE,UPDATE/pods",
		"apps/v1/CREATE,UPDATE/deployments,statefulsets,daemonsets,replicasets",
		"batch/v1/CREATE,UPDATE/jobs,cronjobs",
		"/v1/CREATE,UPDATE/replicationcontrollers",
		"/v1/UPDATE/pods/ephemeralcontainers",
	}
	join := func(v any) string {
		var out []string
		for _, x := range v.([]any) {
			out = append(out, fmt.Sprint(x))
		}
		return strings.Join(out, ",")
	}
	for _, v := range loadVariants(t).Variants {
		t.Run(v.Check, func(t *testing.T) {
			doc, src := yamlMap(t, v.File), yamlMap(t, v.Source)
			s := spec(doc)
			if !reflect.DeepEqual(s["matchConstraints"], spec(src)["matchConstraints"]) || !reflect.DeepEqual(s["evaluation"], spec(src)["evaluation"]) {
				t.Error("match constraints or evaluation differ from the source")
			}
			if !reflect.DeepEqual(s["validationActions"], []any{"Audit"}) || !reflect.DeepEqual(s["evaluation"], map[string]any{"background": map[string]any{"enabled": true}}) {
				t.Errorf("actions %v, evaluation %v", s["validationActions"], s["evaluation"])
			}
			mc := s["matchConstraints"].(map[string]any)
			if len(mc) != 1 {
				t.Errorf("matchConstraints has more than resourceRules: %v", mc)
			}
			var rules []string
			for _, x := range mc["resourceRules"].([]any) {
				r := x.(map[string]any)
				if len(r) != 4 {
					t.Errorf("rule has extra fields: %v", r)
				}
				rules = append(rules, join(r["apiGroups"])+"/"+join(r["apiVersions"])+"/"+join(r["operations"])+"/"+join(r["resources"]))
			}
			if !slices.Equal(rules, wantRules) {
				t.Errorf("rules %v", rules)
			}
			for k := range s {
				if !slices.Contains([]string{"validationActions", "evaluation", "matchConstraints", "variables", "validations"}, k) {
					t.Errorf("spec sets %s", k)
				}
			}
			all := expression(doc, 0)
			for _, e := range variables(doc) {
				all += " " + e
			}
			for _, w := range []string{"namespace", "request.", "kube-system", "labels", "name ==", "metadata"} {
				if strings.Contains(strings.ToLower(all), w) {
					t.Errorf("expressions consult %q", w)
				}
			}
		})
	}
}

// Only the registry check declares parameters, under the generic parameter
// contract: the reserved params variable and a parameter schema that the
// contract accepts. Neither check declares the removed typed parameters, and
// both are namespaced workload policies that targeting can render.
func TestParameterDeclarations(t *testing.T) {
	schema, err := parameters.CompileSchema(readFile(t, "content/image-sources/schemas/"+registryCheck+".json"))
	if err != nil {
		t.Fatalf("the registry schema is not a contract schema: %v", err)
	}
	if _, _, err := schema.EffectiveJSON([]byte(`{"allowedRegistries":["ghcr.io"]}`)); err != nil {
		t.Errorf("the registry schema refuses a valid allowlist: %v", err)
	}
	for _, v := range loadVariants(t).Variants {
		doc := yamlMap(t, v.File)
		if err := targeting.CheckSourceAnnotations(doc); err != nil {
			t.Errorf("%s: %v", v.Check, err)
		}
		_, declares := variables(doc)[parameters.ParamsVariable]
		if declares != (v.Check == registryCheck) {
			t.Errorf("%s declares params %v", v.Check, declares)
		}
		if scope, err := targeting.PolicyScopeOf(doc, targeting.StandardWorkloadScopes); err != nil || scope != targeting.ScopeNamespaced {
			t.Errorf("%s scope %s, %v", v.Check, scope, err)
		}
		if _, ok := doc["metadata"].(map[string]any)["annotations"].(map[string]any)[targeting.AnnotationParameters]; ok {
			t.Errorf("%s records rendered parameters", v.Check)
		}
	}
	src := yamlMap(t, "content/upstream/kyverno/restrict-image-registries/restrict-image-registries.yaml")
	if err := targeting.CheckSourceAnnotations(src); err != nil {
		t.Errorf("the vendored source: %v", err)
	}
}
