package hostisolation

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
)

var update = flag.Bool("update", false, "rewrite generated CLI fixtures")

// The supported workload forms of design decision 4, as the Linux hardening
// checks use them.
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

func ctr(name string, ports ...map[string]any) map[string]any {
	c := map[string]any{"name": name, "image": "busybox:1.38.0"}
	if ports != nil {
		var l []any
		for _, p := range ports {
			l = append(l, p)
		}
		c["ports"] = l
	}
	return c
}

func port(container int, host ...int) map[string]any {
	p := map[string]any{"containerPort": container}
	if len(host) == 1 {
		p["hostPort"] = host[0]
	}
	return p
}

func hostPathVolume(name, path, typ string) map[string]any {
	hp := map[string]any{"path": path}
	if typ != "" {
		hp["type"] = typ
	}
	return map[string]any{"name": name, "hostPath": hp}
}

// --- Go models: the expected outcome of each check on a Pod spec, written
// independently of the CEL. Explicit Windows is outside the Linux scope and
// raw-passes every check; an omitted OS gets the Linux rules.

func containersOf(spec map[string]any) []any {
	var all []any
	for _, k := range []string{"containers", "initContainers", "ephemeralContainers"} {
		l, _ := spec[k].([]any)
		all = append(all, l...)
	}
	return all
}

func violates(check string, spec map[string]any) bool {
	switch check {
	case "disallow-host-network":
		return spec["hostNetwork"] == true
	case "disallow-host-pid":
		return spec["hostPID"] == true
	case "disallow-host-ipc":
		return spec["hostIPC"] == true
	case "disallow-host-path":
		vols, _ := spec["volumes"].([]any)
		return slices.ContainsFunc(vols, func(v any) bool { _, ok := v.(map[string]any)["hostPath"]; return ok })
	case "disallow-host-ports":
		for _, c := range containersOf(spec) {
			ports, _ := c.(map[string]any)["ports"].([]any)
			for _, p := range ports {
				if h, ok := p.(map[string]any)["hostPort"]; ok && h != 0 {
					return true
				}
			}
		}
		return false
	}
	panic(check)
}

func passes(check string, spec map[string]any) bool {
	if declared, _ := spec["os"].(map[string]any); declared != nil && declared["name"] == "windows" {
		return true
	}
	return !violates(check, spec)
}

// The unchanged upstream host-namespaces policy combines three settings and
// has no Windows guard: it fails when any flag is true, on any OS.
func upstreamNamespacesPasses(spec map[string]any) bool {
	return spec["hostNetwork"] != true && spec["hostPID"] != true && spec["hostIPC"] != true
}

// --- Suites.

type subject struct {
	name, form, namespace string
	spec                  map[string]any // the Pod spec, before wrapping
	fails                 []string       // the checks the case is built to fail on Linux
}

type suite struct {
	dir, title string
	upstream   bool // also run the unchanged upstream host-namespaces policy
	subjects   []subject
}

func (s suite) object(sub subject) map[string]any {
	for _, f := range forms {
		if f.kind == sub.form {
			ns := sub.namespace
			if ns == "" {
				ns = "default"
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
		for _, c := range checks {
			out = append(out, result{sub.form, c, verdict[passes(c, sub.spec)], sub.name})
		}
		if s.upstream {
			out = append(out, result{sub.form, "disallow-host-namespaces", verdict[upstreamNamespacesPasses(sub.spec)], sub.name})
		}
	}
	return out
}

func (s suite) generate() (resources, test []byte) {
	header := []byte(fmt.Sprintf("# Generated by internal/hostisolation (go test ./internal/hostisolation -run TestCLIFixtures -update). Do not edit.\n# %s Expected results come from the Go models in fixtures_test.go.\n", s.title))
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
	for _, c := range checks {
		policies = append(policies, "../../../content/host-isolation/variants/"+c+".yaml")
	}
	if s.upstream {
		policies = append(policies, "../../../content/upstream/kyverno/disallow-host-namespaces/disallow-host-namespaces.yaml")
	}
	t, _ := yaml.Marshal(map[string]any{"apiVersion": "cli.kyverno.io/v1alpha1", "kind": "Test", "metadata": map[string]any{"name": "host-isolation-" + s.dir},
		"policies": policies, "resources": []any{"resources.yaml"}, "results": results})
	return append(header, bytes.Join(docs, []byte("---\n"))...), append(header, t...)
}

// formsSuite: every workload form with an omitted, Linux and Windows OS, and
// the outcome combinations of design decision 2: all-pass (omitted and
// explicit false/zero values), each check as the sole failure, representative
// mixed failures and all-fail.
func formsSuite() suite {
	type kase struct {
		name  string
		fails []string
		build func(spec map[string]any)
	}
	set := func(k string, v any) func(map[string]any) { return func(s map[string]any) { s[k] = v } }
	hostPort := func(s map[string]any) {
		s["containers"] = []any{ctr("app", port(8080, 8080))}
	}
	hostPath := set("volumes", []any{hostPathVolume("host", "/var/log", "")})
	all := func(fs ...func(map[string]any)) func(map[string]any) {
		return func(s map[string]any) {
			for _, f := range fs {
				f(s)
			}
		}
	}
	cases := []kase{
		{"omitted", nil, func(map[string]any) {}},
		{"zero", nil, func(s map[string]any) {
			s["hostNetwork"], s["hostPID"], s["hostIPC"] = false, false, false
			s["volumes"] = []any{map[string]any{"name": "scratch", "emptyDir": map[string]any{}}}
			s["containers"] = []any{ctr("app", port(8080, 0))}
		}},
		{"network", []string{"disallow-host-network"}, set("hostNetwork", true)},
		{"pid", []string{"disallow-host-pid"}, all(set("hostPID", true), set("hostNetwork", false), set("hostIPC", false))},
		{"ipc", []string{"disallow-host-ipc"}, set("hostIPC", true)},
		{"path", []string{"disallow-host-path"}, hostPath},
		{"ports", []string{"disallow-host-ports"}, hostPort},
		{"network-ipc", []string{"disallow-host-ipc", "disallow-host-network"}, all(set("hostNetwork", true), set("hostIPC", true), set("hostPID", false))},
		{"path-ports", []string{"disallow-host-path", "disallow-host-ports"}, all(hostPath, hostPort)},
		{"all", checks, all(set("hostNetwork", true), set("hostPID", true), set("hostIPC", true), hostPath, hostPort)},
	}
	s := suite{dir: "forms", title: "Workload forms x OS x outcome combinations of the five host-isolation checks and the unchanged upstream host-namespaces policy.", upstream: true}
	for _, f := range forms {
		for _, osName := range []string{"unset", "linux", "windows"} {
			for _, c := range cases {
				if osName == "linux" && (c.name == "omitted" || c.name == "zero") {
					continue // unset already applies the Linux rules to compliant specs
				}
				spec := map[string]any{"containers": []any{ctr("app")}}
				c.build(spec)
				if osName != "unset" {
					spec["os"] = map[string]any{"name": osName}
				}
				s.subjects = append(s.subjects, subject{name: f.label + "-" + c.name + "-os-" + osName, form: f.kind, spec: spec, fails: c.fails})
			}
		}
	}
	return s
}

// valuesSuite: the hostPath and hostPort value matrices on every applicable
// container class and workload form, ephemeral-container Pods, and selected
// platform-namespace subjects that get no exclusion.
func valuesSuite() suite {
	s := suite{dir: "values", title: "hostPath volumes, hostPort values per container class, ephemeral containers and platform namespaces."}
	add := func(form, label, name, ns string, spec map[string]any, fails ...string) {
		s.subjects = append(s.subjects, subject{name: label + "-" + name, form: form, namespace: ns, spec: spec, fails: fails})
	}
	for _, f := range forms {
		// hostPath: any hostPath volume fails, whatever its path, type or position.
		volumes := []struct {
			name  string
			vols  any
			fails bool
		}{
			{"vol-omitted", nil, false},
			{"vol-empty", []any{}, false},
			{"vol-other", []any{map[string]any{"name": "scratch", "emptyDir": map[string]any{}}, map[string]any{"name": "cfg", "configMap": map[string]any{"name": "cfg"}}}, false},
			{"hp-root-dir", []any{hostPathVolume("root", "/", "Directory")}, true},
			{"hp-socket", []any{hostPathVolume("sock", "/var/run/containerd/containerd.sock", "Socket")}, true},
			{"hp-second", []any{map[string]any{"name": "scratch", "emptyDir": map[string]any{}}, hostPathVolume("tmp", "/tmp", "")}, true},
		}
		for _, v := range volumes {
			spec := map[string]any{"containers": []any{ctr("app")}}
			if v.vols != nil {
				spec["volumes"] = v.vols
			}
			var fails []string
			if v.fails {
				fails = []string{"disallow-host-path"}
			}
			add(f.kind, f.label, v.name, "", spec, fails...)
		}
		// hostPort: omitted or 0 passes; every nonzero value fails, in any
		// port of any applicable container.
		classes := []string{"regular", "init"}
		if f.kind == "Pod" {
			classes = append(classes, "ephemeral") // templates cannot carry ephemeral containers
		}
		values := []struct {
			name  string
			ports []map[string]any // nil: no ports field
			fails bool
		}{
			{"noports", nil, false},
			{"nohost", []map[string]any{port(8080)}, false},
			{"h0", []map[string]any{port(8080, 0)}, false},
			{"h1", []map[string]any{port(8080, 1)}, true},
			{"h80", []map[string]any{port(80, 80)}, true},
			{"h65535", []map[string]any{port(8080, 65535)}, true},
			{"multi", []map[string]any{port(8080, 0), port(8443), port(9000, 9000)}, true},
		}
		for _, class := range classes {
			for _, v := range values {
				subject := ctr("subject", v.ports...)
				spec := map[string]any{}
				switch class {
				case "regular":
					spec["containers"] = []any{ctr("app", port(8080, 0)), subject}
				case "init":
					spec["containers"] = []any{ctr("app", port(8080, 0))}
					spec["initContainers"] = []any{subject}
				case "ephemeral":
					spec["containers"] = []any{ctr("app", port(8080, 0))}
					spec["ephemeralContainers"] = []any{subject}
				}
				var fails []string
				if v.fails {
					fails = []string{"disallow-host-ports"}
				}
				add(f.kind, f.label, class+"-"+v.name, "", spec, fails...)
			}
		}
	}
	// A Pod with an ephemeral container is evaluated as a whole Pod: its
	// Pod-level host settings decide the namespace and path checks.
	ephemeral := func() map[string]any {
		return map[string]any{"containers": []any{ctr("app")}, "ephemeralContainers": []any{ctr("debug")}}
	}
	add("Pod", "pod", "ephemeral-compliant", "", ephemeral())
	e := ephemeral()
	e["hostPID"] = true
	add("Pod", "pod", "ephemeral-hostpid", "", e, "disallow-host-pid")
	e = ephemeral()
	e["volumes"] = []any{hostPathVolume("host", "/var/log", "")}
	add("Pod", "pod", "ephemeral-hostpath", "", e, "disallow-host-path")
	// Platform namespaces get no content-level exclusion.
	for _, f := range []string{"Pod", "DaemonSet"} {
		label := strings.ToLower(f)
		add(f, label, "kube-system-compliant", "kube-system", map[string]any{"containers": []any{ctr("app")}})
		add(f, label, "kube-system-all", "kube-system", map[string]any{
			"hostNetwork": true, "hostPID": true, "hostIPC": true,
			"volumes":    []any{hostPathVolume("root", "/", "")},
			"containers": []any{ctr("app", port(10250, 10250))},
		}, checks...)
	}
	return s
}

func suites() []suite { return []suite{formsSuite(), valuesSuite()} }

func TestCLIFixtures(t *testing.T) {
	for _, s := range suites() {
		t.Run(s.dir, func(t *testing.T) {
			dir := filepath.Join(root, "testdata/host-isolation", s.dir)
			resources, test := s.generate()
			for name, want := range map[string][]byte{"resources.yaml": resources, "kyverno-test.yaml": test} {
				path := filepath.Join(dir, name)
				if *update {
					if err := os.MkdirAll(dir, 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, want, 0o644); err != nil {
						t.Fatal(err)
					}
					continue
				}
				got, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(got, want) {
					t.Errorf("%s is stale; run go test ./internal/hostisolation -run TestCLIFixtures -update", path)
				}
			}
		})
	}
}

// The models agree with what each case is built to break, every subject has
// exactly one expected result for every check (no sibling is left out of the
// inventory), and explicit Windows never fails.
func TestFixtureExpectations(t *testing.T) {
	for _, s := range suites() {
		t.Run(s.dir, func(t *testing.T) {
			names := map[string]bool{}
			for _, sub := range s.subjects {
				if names[sub.name] || len(sub.name) > 63 {
					t.Errorf("subject name %q is duplicate or too long", sub.name)
				}
				names[sub.name] = true
				windows := strings.HasSuffix(sub.name, "-os-windows")
				var failed []string
				for _, c := range checks {
					if !passes(c, sub.spec) {
						failed = append(failed, c)
					}
				}
				want := slices.Clone(sub.fails)
				slices.Sort(want)
				if windows {
					want = nil
				}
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
			policies := len(checks)
			if s.upstream {
				policies++
			}
			for name := range names {
				if len(perSubject[name]) != policies {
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
	// Coverage of the forms suite: every check fails as the sole failure on
	// every form with an omitted and a Linux OS, and the all-fail case fails
	// all five.
	sole := map[string]int{}
	for _, sub := range formsSuite().subjects {
		if len(sub.fails) == 1 && !strings.HasSuffix(sub.name, "-os-windows") {
			sole[sub.fails[0]]++
		}
	}
	for _, c := range checks {
		if sole[c] != 2*len(forms) {
			t.Errorf("%s is the sole failure on %d subjects, want %d", c, sole[c], 2*len(forms))
		}
	}
}
