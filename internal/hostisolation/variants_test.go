package hostisolation

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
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
		Windows        string `json:"windows"`
		OmittedOS      string `json:"omittedOs"`
		Templates      string `json:"templates"`
		Operations     string `json:"operations"`
		Namespaces     string `json:"namespaces"`
		ExceptionHooks string `json:"exceptionHooks"`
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
			Index int    `json:"index"`
			Part  string `json:"part"`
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
	raw, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := yaml.Unmarshal(raw, &m); err != nil {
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

const windowsGuard = "variables.podSpec.?os.?name.orValue('') == 'windows'"

// Each variant differs from its vendored source only where variants.json
// says so, plus the provenance annotations; the source stays untouched.
func TestVariantsDifferOnlyAsDeclared(t *testing.T) {
	m := loadVariants(t)
	sums := sumsFile(t, checksumsFile)
	if m.Change != "expand-workload-policy-bundles" || m.Sources != sourcesFile || m.Checksums.File != checksumsFile {
		t.Errorf("manifest header %q %q %q", m.Change, m.Sources, m.Checksums.File)
	}
	var got []string
	for _, v := range m.Variants {
		got = append(got, v.Check)
		t.Run(v.Check, func(t *testing.T) {
			if v.File != "content/host-isolation/variants/"+v.Check+".yaml" {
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
			sourceDir := strings.TrimSuffix(filepath.Base(v.Source), ".yaml")
			if ann["compliance.erenius.io/source-sha256"] != v.SourceSHA256 ||
				ann["compliance.erenius.io/variant-of"] != "kyverno/policies@"+revision+" pod-security-vpol/baseline/"+sourceDir {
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
		})
	}
	sort.Strings(got)
	if !slices.Equal(got, checks) || len(m.StrictDefaults) != len(checks) {
		t.Errorf("variants for %v, strict defaults for %d checks", got, len(m.StrictDefaults))
	}
	c := m.Convention
	if c.Windows == "" || c.OmittedOS == "" || c.Templates == "" || c.Operations == "" || c.Namespaces == "" || c.ExceptionHooks == "" {
		t.Errorf("convention incomplete: %+v", c)
	}
}

// Design decision 2: one logical check is one ValidatingPolicy with exactly
// one validation. The expression of a check is its source validation, or for
// the split host namespaces exactly one conjunct of it, after the Windows
// guard, and it reads no other host setting.
func TestOneCheckOneValidationTracedToTheSource(t *testing.T) {
	settings := map[string]string{
		"disallow-host-network": "hostNetwork", "disallow-host-pid": "hostPID", "disallow-host-ipc": "hostIPC",
		"disallow-host-path": "hostPath", "disallow-host-ports": "hostPort",
	}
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
			if vars["isWindowsPod"] != windowsGuard {
				t.Errorf("isWindowsPod = %q", vars["isWindowsPod"])
			}
			if vars["podSpec"] != srcVars["podSpec"] || !strings.Contains(vars["podSpec"], "jobTemplate") {
				t.Errorf("podSpec = %q", vars["podSpec"])
			}
			expr, srcExpr := expression(doc, 0), expression(src, 0)
			body, ok := strings.CutPrefix(expr, "variables.isWindowsPod || ")
			if !ok {
				t.Fatalf("expression does not start with the Windows guard: %s", expr)
			}
			own := settings[v.Check]
			switch v.SourceValidation.Part {
			case "whole":
				if body != srcExpr {
					t.Errorf("expression body %q, source %q", body, srcExpr)
				}
				for name, e := range srcVars {
					if vars[name] != e {
						t.Errorf("variable %s changed", name)
					}
				}
				if len(vars) != len(srcVars)+1 {
					t.Errorf("variables %v", vars)
				}
			default:
				if norm(v.SourceValidation.Part) != body || !slices.Contains(strings.Split(srcExpr, " && "), body) {
					t.Errorf("expression body %q is not one conjunct of %q", body, srcExpr)
				}
				if vars[own] == "" || vars[own] != srcVars[own] || len(vars) != 3 {
					t.Errorf("variables %v; source %s = %q", vars, own, srcVars[own])
				}
			}
			// The check reads only its own host setting.
			all := expr
			for name, e := range vars {
				all += " " + name + " " + e
			}
			for check, setting := range settings {
				if strings.Contains(all, setting) != (check == v.Check) {
					t.Errorf("%s reads %s: %v", v.Check, setting, strings.Contains(all, setting))
				}
			}
		})
	}
}

// Strict scope: the source match and background behaviour are unchanged,
// and no content-level namespace, object or condition filter can hide a
// workload from a binding's target selection.
func TestScopeHasNoHiddenExclusions(t *testing.T) {
	wantRules := []string{
		"/v1/CREATE,UPDATE/pods,replicationcontrollers",
		"apps/v1/CREATE,UPDATE/deployments,daemonsets,statefulsets,replicasets",
		"batch/v1/CREATE,UPDATE/jobs,cronjobs",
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
			for _, k := range []string{"matchConditions", "auditAnnotations", "webhookConfiguration", "failurePolicy"} {
				if _, ok := s[k]; ok {
					t.Errorf("spec sets %s", k)
				}
			}
			all := expression(doc, 0)
			for _, e := range variables(doc) {
				all += " " + e
			}
			for _, w := range []string{"namespace", "request.", "kube-system", "labels", "name =="} {
				if strings.Contains(strings.ToLower(all), w) {
					t.Errorf("expressions consult %q", w)
				}
			}
		})
	}
}
