package hardening

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// split-hardening-policy-validations 2.2: exception expressions on the split
// revision. Each replacement keeps exactly the exceptions.* hooks of the
// validation it carries, so the hand-written CLI suites under
// testdata/linux-hardening/split/exceptions show that:
//   - an exception rewritten for the replacements (only policyRefs change, to
//     every replacement of the original check) gives each original result as
//     the conjunction of its pair: allowedValues and images waive only the
//     half whose expression uses them, and the sibling still fails;
//   - an exception written for the original, unchanged, names a policy the
//     split revision does not have and waives nothing: it is never widened
//     to, or silently transferred onto, either replacement.
//
// Konstapel itself renders only whole-policy native exceptions, and native
// exception enablement is blocked upstream (docs/integration/policy-exceptions.md).
// These suites check engine semantics of the retained hooks only.

var exceptionHook = regexp.MustCompile(`\bexceptions\.([A-Za-z]+)`)

func hooks(expr string) []string {
	var out []string
	for _, m := range exceptionHook.FindAllStringSubmatch(expr, -1) {
		out = append(out, m[1])
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func TestSplitChecksKeepTheirExceptionHooks(t *testing.T) {
	want := map[string][]string{
		"require-drop-all-capabilities":     nil,
		"restrict-added-capabilities":       {"allowedImages", "allowedValues"},
		"restrict-pod-seccomp-profile":      {"allowedValues"},
		"require-container-seccomp-profile": {"allowedImages", "allowedValues"},
	}
	m := loadSplit(t)
	original := map[string][]string{}
	for _, id := range m.Identities {
		halves, split := splitChecks[id.From.Check]
		if !split {
			continue
		}
		from := specValidations(t, yamlMap(t, id.From.File))
		to := specValidations(t, yamlMap(t, id.To.File))
		if len(to) != 1 {
			t.Fatalf("%s has %d validations", id.To.Check, len(to))
		}
		old := hooks(from[id.From.Validation].(map[string]any)["expression"].(string))
		got := hooks(to[0].(map[string]any)["expression"].(string))
		if !slices.Equal(got, old) || !slices.Equal(got, want[id.To.Check]) {
			t.Errorf("%s: hooks %v, original validation %d has %v, want %v", id.To.Check, got, id.From.Validation, old, want[id.To.Check])
		}
		if !slices.Contains(halves[:], id.To.Check) {
			t.Errorf("%s is not a replacement of %s", id.To.Check, id.From.Check)
		}
		original[id.From.Check] = append(original[id.From.Check], got...)
	}
	// No hook is added: the halves together use exactly the original's.
	for check, got := range original {
		var all []string
		for _, v := range specValidations(t, yamlMap(t, "content/linux-hardening/variants/"+check+".yaml")) {
			all = append(all, hooks(v.(map[string]any)["expression"].(string))...)
		}
		slices.Sort(all)
		slices.Sort(got)
		if !slices.Equal(slices.Compact(got), slices.Compact(all)) {
			t.Errorf("%s: replacements use %v, original uses %v", check, got, all)
		}
	}
}

func yamlDocs(t *testing.T, rel string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, d := range bytes.Split(raw, []byte("\n---\n")) {
		var m map[string]any
		if err := yaml.Unmarshal(d, &m); err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		if m != nil {
			out = append(out, m)
		}
	}
	return out
}

// cliResults reads a CLI test's expected results by policy and resource.
func cliResults(t *testing.T, rel string) (policies []string, results map[string]map[string]string) {
	t.Helper()
	var test struct {
		Policies []string `json:"policies"`
		Results  []struct {
			Policy    string   `json:"policy"`
			Resources []string `json:"resources"`
			Result    string   `json:"result"`
		} `json:"results"`
	}
	raw, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(raw, &test); err != nil {
		t.Fatal(err)
	}
	results = map[string]map[string]string{}
	for _, r := range test.Results {
		if results[r.Policy] == nil {
			results[r.Policy] = map[string]string{}
		}
		for _, res := range r.Resources {
			if prev, dup := results[r.Policy][res]; dup {
				t.Errorf("%s: %s/%s listed twice (%s, %s)", rel, r.Policy, res, prev, r.Result)
			}
			results[r.Policy][res] = r.Result
		}
	}
	for _, p := range test.Policies {
		policies = append(policies, strings.TrimSuffix(filepath.Base(p), ".yaml"))
	}
	return policies, results
}

// permissiveness orders results: a waiver can only move a result to the right.
var permissiveness = map[string]int{"fail": 0, "pass": 1, "skip": 2}

func TestSplitExceptionSuites(t *testing.T) {
	for dir, original := range map[string]string{"capabilities": "disallow-capabilities-strict", "seccomp": "restrict-seccomp-strict"} {
		t.Run(dir, func(t *testing.T) {
			halves := splitChecks[original]
			base := "testdata/linux-hardening/split/exceptions/"

			// The rewritten exceptions differ from the originals only in name
			// and policyRefs, which name every replacement and nothing else.
			orig, split := yamlDocs(t, base+dir+"/exceptions-original.yaml"), yamlDocs(t, base+dir+"/exceptions-split.yaml")
			if len(orig) != 3 || len(split) != len(orig) {
				t.Fatalf("%d original and %d rewritten exceptions", len(orig), len(split))
			}
			kinds := map[string]bool{}
			for i := range orig {
				o, s := orig[i], split[i]
				om, sm := o["metadata"].(map[string]any), s["metadata"].(map[string]any)
				if sm["name"] != om["name"].(string)+"-split" || sm["namespace"] != om["namespace"] || o["kind"] != "PolicyException" || s["kind"] != o["kind"] || s["apiVersion"] != o["apiVersion"] {
					t.Errorf("exception %d: %v / %v", i, om, sm)
				}
				ospec, sspec := o["spec"].(map[string]any), s["spec"].(map[string]any)
				wantOld := []any{map[string]any{"name": original, "kind": "ValidatingPolicy"}}
				wantNew := []any{map[string]any{"name": halves[0], "kind": "ValidatingPolicy"}, map[string]any{"name": halves[1], "kind": "ValidatingPolicy"}}
				if !reflect.DeepEqual(ospec["policyRefs"], wantOld) || !reflect.DeepEqual(sspec["policyRefs"], wantNew) {
					t.Errorf("exception %d policyRefs: %v -> %v", i, ospec["policyRefs"], sspec["policyRefs"])
				}
				or, sr := map[string]any{}, map[string]any{}
				for k, v := range ospec {
					if k != "policyRefs" {
						or[k] = v
					}
				}
				for k, v := range sspec {
					if k != "policyRefs" {
						sr[k] = v
					}
				}
				if !reflect.DeepEqual(or, sr) {
					t.Errorf("exception %d: rewritten spec %v differs from %v beyond policyRefs", i, sr, or)
				}
				switch {
				case ospec["allowedValues"] != nil:
					kinds["allowedValues"] = true
				case ospec["images"] != nil:
					kinds["images"] = true
				default:
					kinds["whole"] = true
				}
			}
			if len(kinds) != 3 {
				t.Errorf("exception kinds %v, want allowedValues, images and whole", kinds)
			}

			var resources []string
			for _, d := range yamlDocs(t, base+dir+"/resources.yaml") {
				resources = append(resources, d["metadata"].(map[string]any)["name"].(string))
			}

			// Original and rewritten: the original is the conjunction of its pair.
			pols, got := cliResults(t, base+dir+"/kyverno-test.yaml")
			if !slices.Equal(pols, []string{original, halves[0], halves[1]}) {
				t.Fatalf("policies %v", pols)
			}
			siblings := 0
			for _, r := range resources {
				o, a, b := got[original][r], got[halves[0]][r], got[halves[1]][r]
				if o == "" || a == "" || b == "" {
					t.Errorf("%s: missing result (%q, %q, %q)", r, o, a, b)
					continue
				}
				var conj string
				switch {
				case a == "skip" && b == "skip":
					conj = "skip"
				case a == "skip" || b == "skip":
					t.Errorf("%s: a whole-policy exception skips only one half (%s, %s)", r, a, b)
				case a == "fail" || b == "fail":
					conj = "fail"
				default:
					conj = "pass"
				}
				if conj != o {
					t.Errorf("%s: original %s, replacements %s && %s", r, o, a, b)
				}
				if a != b {
					siblings++
				}
			}
			if siblings == 0 {
				t.Error("no case where a waiver applies to one half only")
			}

			// Old references, unchanged: they waive nothing on the split checks.
			pols, old := cliResults(t, base+dir+"-old-refs/kyverno-test.yaml")
			if !slices.Equal(pols, halves[:]) {
				t.Fatalf("old-refs policies %v", pols)
			}
			stricter := 0
			for _, h := range halves {
				for _, r := range resources {
					o, s := old[h][r], got[h][r]
					switch {
					case o == "":
						t.Errorf("old-refs: %s/%s missing", h, r)
					case o == "skip":
						t.Errorf("old-refs: an exception for %s skips %s on %s", original, h, r)
					case permissiveness[o] > permissiveness[s]:
						t.Errorf("old-refs: %s/%s is %s, more permissive than the rewritten exception's %s", h, r, o, s)
					case o != s:
						stricter++
					}
				}
				if u := dir[:3] + "-unexcepted"; old[h][u] != got[h][u] {
					t.Errorf("%s: an unexcepted subject changes with the exceptions", h)
				}
			}
			if stricter == 0 {
				t.Error("old references never differ from the rewritten exceptions: the suite does not exercise them")
			}
		})
	}
}
