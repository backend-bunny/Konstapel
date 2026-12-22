package imagesources

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

var update = flag.Bool("update", false, "rewrite generated CLI fixtures")

const fixtureDir = "testdata/image-sources"

// The supported workload forms of design decision 4, as the Linux hardening
// and host-isolation checks use them.
var forms = []struct {
	kind, apiVersion, label string
	wrap                    func(spec map[string]any) map[string]any
}{
	{"Pod", "v1", "pod", func(s map[string]any) map[string]any { return s }},
	{"Deployment", "apps/v1", "deployment", template},
	{"DaemonSet", "apps/v1", "daemonset", template},
	{"StatefulSet", "apps/v1", "statefulset", func(s map[string]any) map[string]any {
		t := template(s)
		t["serviceName"] = "svc"
		return t
	}},
	{"ReplicaSet", "apps/v1", "replicaset", template},
	{"ReplicationController", "v1", "rc", func(s map[string]any) map[string]any {
		return map[string]any{"selector": map[string]any{"app": "w"}, "template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "w"}}, "spec": s}}
	}},
	{"Job", "batch/v1", "job", func(s map[string]any) map[string]any {
		return map[string]any{"template": map[string]any{"spec": withRestart(s)}}
	}},
	{"CronJob", "batch/v1", "cronjob", func(s map[string]any) map[string]any {
		return map[string]any{"schedule": "0 * * * *", "jobTemplate": map[string]any{"spec": map[string]any{"template": map[string]any{"spec": withRestart(s)}}}}
	}},
}

func template(s map[string]any) map[string]any {
	return map[string]any{"selector": map[string]any{"matchLabels": map[string]any{"app": "w"}},
		"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "w"}}, "spec": s}}
}

func withRestart(s map[string]any) map[string]any {
	s["restartPolicy"] = "Never"
	return s
}

func ctr(name, image string) map[string]any { return map[string]any{"name": name, "image": image} }

// --- Rendered policies: what the controller delivers for three bindings,
// through the real resolver and renderer.

type rendered struct {
	binding, check string
	allowed        []string // the allowlist a registry check evaluates (allowedInCEL)
	obj            map[string]any
}

func renderedPolicies(t *testing.T) []rendered {
	t.Helper()
	var out []rendered
	add := func(mode v1alpha1.EnforcementMode, p v1alpha1.ComplianceProfile) {
		br := resolve(t, mode, p)
		if len(br.Errors) != 0 || len(br.Contributions) != len(p.Spec.Policies) {
			t.Fatalf("binding %s: %+v", p.Name, br)
		}
		for _, c := range br.Contributions {
			obj, err := targeting.Render(c, source(t, c.Policy))
			if err != nil {
				t.Fatal(err)
			}
			r := rendered{binding: p.Name, check: c.Policy, obj: obj.Object}
			for _, pol := range p.Spec.Policies {
				if pol.Name == registryCheck {
					var entries struct{ AllowedRegistries []string }
					if err := yaml.Unmarshal(pol.Parameters.Raw, &entries); err != nil {
						t.Fatal(err)
					}
					r.allowed = allowedInCEL(entries.AllowedRegistries)
				}
			}
			out = append(out, r)
		}
	}
	add(v1alpha1.ModeAudit, imageProfile("images", 1,
		v1alpha1.ProfilePolicy{Name: registryCheck, Parameters: allowlist(allowlistWithHub...)}, v1alpha1.ProfilePolicy{Name: digestCheck}))
	add(v1alpha1.ModeDeny, imageProfile("no-docker-hub", 1, v1alpha1.ProfilePolicy{Name: registryCheck, Parameters: allowlist(allowlistWithoutHub...)}))
	add(v1alpha1.ModeAudit, imageProfile("digest-only", 1, v1alpha1.ProfilePolicy{Name: digestCheck}))
	return out
}

func (r rendered) name() string { return r.obj["metadata"].(map[string]any)["name"].(string) }

// --- Go models: the expected outcome of each check on a Pod spec, from the
// hand-written image table, independent of the CEL. The checks have no
// operating-system guard (task 6.1 of enable-independent-bundle-authoring):
// a Windows, Linux or unset spec.os gets the same rules, because an image
// reference does not depend on the operating system. These are manifest
// tests; they do not validate a Windows node at runtime.

func imagesOf(spec map[string]any) []string {
	var out []string
	for _, k := range []string{"containers", "initContainers", "ephemeralContainers"} {
		l, _ := spec[k].([]any)
		for _, c := range l {
			out = append(out, c.(map[string]any)["image"].(string))
		}
	}
	return out
}

func imageByReference(image string) imageCase {
	for _, c := range images {
		if c.image == image {
			return c
		}
	}
	panic("image not in the table: " + image)
}

// model is one policy under test: a check with, for the registry check, the
// allowlist it evaluates (nil: the unrendered source, which allows nothing).
type model struct {
	policy, check string
	allowed       []string
}

func (m model) passes(spec map[string]any) bool {
	for _, image := range imagesOf(spec) {
		c := imageByReference(image)
		switch m.check {
		case registryCheck:
			if !registryPasses(c, m.allowed) {
				return false
			}
		case digestCheck:
			if !c.digest {
				return false
			}
		default:
			panic(m.check)
		}
	}
	return true
}

// --- Suites.

type subject struct {
	name, form, namespace string
	spec                  map[string]any // the Pod spec, before wrapping
	fails                 []string       // the checks the case is built to fail, on every OS
}

type suite struct {
	dir, title string
	models     []model
	policies   []string // paths relative to the suite directory
	subjects   []subject
}

func (s suite) object(sub subject) map[string]any {
	for _, f := range forms {
		if f.kind == sub.form {
			ns := sub.namespace
			if ns == "" {
				ns = "shop"
			}
			// wrap mutates (restartPolicy), so keep the model spec separate.
			raw, _ := yaml.Marshal(sub.spec)
			var spec map[string]any
			_ = yaml.Unmarshal(raw, &spec)
			return map[string]any{"apiVersion": f.apiVersion, "kind": f.kind,
				"metadata": map[string]any{"name": sub.name, "namespace": ns}, "spec": f.wrap(spec)}
		}
	}
	panic("unknown form " + sub.form)
}

type result struct{ kind, policy, result, resource string }

func (s suite) expectations() []result {
	var out []result
	verdict := map[bool]string{true: "pass", false: "fail"}
	for _, sub := range s.subjects {
		for _, m := range s.models {
			out = append(out, result{sub.form, m.policy, verdict[m.passes(sub.spec)], sub.name})
		}
	}
	return out
}

func header(title string) []byte {
	return []byte(fmt.Sprintf("# Generated by internal/imagesources (go test ./internal/imagesources -run TestCLIFixtures -update). Do not edit.\n# %s Expected results come from the image table and Go models in internal/imagesources.\n", title))
}

func (s suite) generate() (resources, test, values []byte) {
	var docs [][]byte
	for _, sub := range s.subjects {
		b, _ := yaml.Marshal(s.object(sub))
		docs = append(docs, b)
	}
	type key struct{ kind, policy, result string }
	grouped := map[key][]any{}
	var keys []key
	for _, e := range s.expectations() {
		k := key{e.kind, e.policy, e.result}
		if _, ok := grouped[k]; !ok {
			keys = append(keys, k)
		}
		grouped[k] = append(grouped[k], e.resource)
	}
	var results []any
	for _, k := range keys {
		results = append(results, map[string]any{"isValidatingPolicy": true, "kind": k.kind, "policy": k.policy, "result": k.result, "resources": grouped[k]})
	}
	var policies []any
	for _, p := range s.policies {
		policies = append(policies, p)
	}
	t, _ := yaml.Marshal(map[string]any{"apiVersion": "cli.kyverno.io/v1alpha1", "kind": "Test", "metadata": map[string]any{"name": "image-sources-" + s.dir},
		"policies": policies, "resources": []any{"resources.yaml"}, "variables": "values.yaml", "results": results})
	// The rendered policies select namespaces labelled team=shop, as their
	// binding does. kube-system carries the label to show that the content
	// excludes no namespace.
	v, _ := yaml.Marshal(map[string]any{"apiVersion": "cli.kyverno.io/v1alpha1", "kind": "Value",
		"namespaceSelector": []any{
			map[string]any{"name": "shop", "labels": map[string]any{"team": "shop"}},
			map[string]any{"name": "kube-system", "labels": map[string]any{"team": "shop"}},
		}})
	h := header(s.title)
	return append(h, bytes.Join(docs, []byte("---\n"))...), append(h, t...), append(h, v...)
}

func renderedModels(rs []rendered, bindings ...string) (models []model, paths []string) {
	for _, r := range rs {
		if slices.Contains(bindings, r.binding) {
			models = append(models, model{policy: r.name(), check: r.check, allowed: r.allowed})
		}
	}
	if len(models) > 0 {
		paths = append(paths, "../policies.yaml")
	}
	return models, paths
}

// referencesSuite: one Pod per image in the table, against both rendered
// allowlists, the rendered digest check of two bindings and the unrendered
// sources, whose empty allowlist allows no registry.
func referencesSuite(rs []rendered) suite {
	models, paths := renderedModels(rs, "images", "no-docker-hub", "digest-only")
	models = append(models, model{policy: registryCheck, check: registryCheck}, model{policy: digestCheck, check: digestCheck})
	for _, c := range []string{registryCheck, digestCheck} {
		paths = append(paths, "../../../content/image-sources/variants/"+c+".yaml")
	}
	s := suite{dir: "references", title: "Image references: deceptive hosts, ports, Docker Hub, tags, digests and malformed references, per rendered allowlist.", models: models, policies: paths}
	for _, c := range images {
		s.subjects = append(s.subjects, subject{name: "ref-" + c.label, form: "Pod", spec: map[string]any{"containers": []any{ctr("app", c.image)}}})
	}
	return s
}

var (
	goodImage     = imageByLabel("trusted-digest").image
	registryOnly  = imageByLabel("lookalike-suffix").image // registry fails, digest passes
	digestOnly    = imageByLabel("trusted-tag").image      // registry passes, digest fails
	bothFail      = imageByLabel("untrusted-tag").image
	allowedTagged = imageByLabel("trusted-tag-digest").image
)

// formsSuite: every workload form with an omitted, Linux and Windows OS, the
// outcomes of design decision 2 (both pass, each check failing alone, both
// fail, and both failing on different containers) and each applicable
// container class. Windows Pod manifests pass and fail exactly as the
// others do.
func formsSuite(rs []rendered) suite {
	models, paths := renderedModels(rs, "images")
	s := suite{dir: "forms", title: "Workload forms x OS x container class x outcome combinations of the two image-source checks of one binding.", models: models, policies: paths}
	cases := []struct {
		name   string
		images []string
		fails  []string
	}{
		{"pass", []string{allowedTagged}, nil},
		{"registry", []string{registryOnly}, []string{registryCheck}},
		{"digest", []string{digestOnly}, []string{digestCheck}},
		{"both", []string{bothFail}, []string{digestCheck, registryCheck}},
		{"split", []string{registryOnly, digestOnly}, []string{digestCheck, registryCheck}},
	}
	for _, f := range forms {
		classes := []string{"regular", "init"}
		if f.kind == "Pod" {
			classes = append(classes, "ephemeral") // templates cannot carry ephemeral containers
		}
		for _, osName := range []string{"unset", "linux", "windows"} {
			for _, class := range classes {
				for _, c := range cases {
					spec := map[string]any{"containers": []any{ctr("app", goodImage)}}
					var subjects []any
					for i, image := range c.images {
						subjects = append(subjects, ctr(fmt.Sprintf("subject-%d", i), image))
					}
					switch class {
					case "regular":
						spec["containers"] = append(spec["containers"].([]any), subjects...)
					case "init":
						spec["initContainers"] = subjects
					case "ephemeral":
						spec["ephemeralContainers"] = subjects
					}
					if osName != "unset" {
						spec["os"] = map[string]any{"name": osName}
					}
					s.subjects = append(s.subjects, subject{name: f.label + "-" + c.name + "-" + class + "-os-" + osName, form: f.kind, spec: spec, fails: c.fails})
				}
			}
		}
	}
	// Platform namespaces get no content-level exclusion.
	for _, f := range []string{"Pod", "DaemonSet"} {
		label := strings.ToLower(f)
		s.subjects = append(s.subjects,
			subject{name: label + "-kube-system-pass", form: f, namespace: "kube-system", spec: map[string]any{"containers": []any{ctr("app", goodImage)}}},
			subject{name: label + "-kube-system-both", form: f, namespace: "kube-system", spec: map[string]any{"containers": []any{ctr("app", bothFail)}}, fails: []string{digestCheck, registryCheck}})
	}
	return s
}

func suites(t *testing.T) (rs []rendered, out []suite) {
	rs = renderedPolicies(t)
	return rs, []suite{referencesSuite(rs), formsSuite(rs)}
}

func renderedFile(rs []rendered) []byte {
	var docs [][]byte
	for _, r := range rs {
		b, _ := yaml.Marshal(r.obj)
		docs = append(docs, b)
	}
	return append(header("Engine policies rendered by internal/targeting from content/image-sources/variants for the bindings images (both checks, allowlist with Docker Hub), no-docker-hub (registry check without Docker Hub) and digest-only."), bytes.Join(docs, []byte("---\n"))...)
}

func writeOrCompare(t *testing.T, path string, want []byte) {
	t.Helper()
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("%s is stale; run go test ./internal/imagesources -run TestCLIFixtures -update", path)
	}
}

func TestCLIFixtures(t *testing.T) {
	rs, ss := suites(t)
	writeOrCompare(t, filepath.Join(root, fixtureDir, "policies.yaml"), renderedFile(rs))
	for _, s := range ss {
		t.Run(s.dir, func(t *testing.T) {
			dir := filepath.Join(root, fixtureDir, s.dir)
			resources, test, values := s.generate()
			for name, want := range map[string][]byte{"resources.yaml": resources, "kyverno-test.yaml": test, "values.yaml": values} {
				writeOrCompare(t, filepath.Join(dir, name), want)
			}
		})
	}
}

// The models agree with what each case is built to break, every subject has
// exactly one expected result for every policy (no sibling is left out of
// the inventory), and a Windows manifest fails exactly as a Linux one.
func TestFixtureExpectations(t *testing.T) {
	rs, ss := suites(t)
	if len(rs) != 4 {
		t.Fatalf("%d rendered policies", len(rs))
	}
	for _, s := range ss {
		t.Run(s.dir, func(t *testing.T) {
			names := map[string]bool{}
			for _, sub := range s.subjects {
				if names[sub.name] || len(sub.name) > 63 {
					t.Errorf("subject name %q is duplicate or too long", sub.name)
				}
				names[sub.name] = true
				if s.dir != "forms" {
					continue
				}
				var failed []string
				for _, m := range s.models {
					if !m.passes(sub.spec) {
						failed = append(failed, m.check)
					}
				}
				slices.Sort(failed)
				want := slices.Clone(sub.fails)
				slices.Sort(want)
				if !slices.Equal(failed, want) {
					t.Errorf("%s: model fails %v, case is built to fail %v", sub.name, failed, want)
				}
			}
			perSubject := map[string]map[string]int{}
			for _, e := range s.expectations() {
				if perSubject[e.resource] == nil {
					perSubject[e.resource] = map[string]int{}
				}
				perSubject[e.resource][e.policy]++
			}
			for name := range names {
				if len(perSubject[name]) != len(s.models) {
					t.Errorf("%s: results for %v", name, perSubject[name])
				}
				for p, n := range perSubject[name] {
					if n != 1 {
						t.Errorf("%s: %d results for %s", name, n, p)
					}
				}
			}
		})
	}
	// Coverage of the forms suite: each check is the sole failure on every
	// form, OS (unset, Linux and Windows) and container class, and Windows
	// manifests have passing and failing cases for both checks.
	sole := map[string]int{}
	windows := map[string]int{}
	_, ss = suites(t)
	classes := 0
	for _, sub := range ss[1].subjects {
		if len(sub.fails) == 1 {
			sole[sub.fails[0]]++
		}
		if strings.HasSuffix(sub.name, "-os-windows") {
			if len(sub.fails) == 0 {
				windows["pass"]++
			}
			for _, c := range sub.fails {
				windows[c]++
			}
		}
	}
	for _, f := range forms {
		n := 2
		if f.kind == "Pod" {
			n = 3
		}
		classes += 3 * n // unset, linux and windows
	}
	for _, c := range checks {
		if sole[c] != classes {
			t.Errorf("%s is the sole failure on %d subjects, want %d", c, sole[c], classes)
		}
		if windows[c] == 0 {
			t.Errorf("no Windows manifest fails %s", c)
		}
	}
	if windows["pass"] == 0 {
		t.Error("no Windows manifest passes both checks")
	}
}
