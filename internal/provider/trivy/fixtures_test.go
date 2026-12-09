package trivy_test

// These tests validate the retained Trivy Operator evidence under
// testdata/trivy-operator (captured by scripts/capture-trivy-fixtures.sh): that it
// still belongs to the versions and digests pinned in scripts/runtime.env, that
// the owner chain and image digests are internally consistent, and that nothing
// secret was retained. They read the fixtures only; they never touch a cluster.

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const fixtureDir = "../../../testdata/trivy-operator"

type object = map[string]any

func readJSON(t *testing.T, name string, into any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(fixtureDir, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, into); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func runtimeEnv(t *testing.T) map[string]string {
	t.Helper()
	file, err := os.Open("../../../scripts/runtime.env")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	env := map[string]string{}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if key, value, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(line, "#") {
			env[key] = value
		}
	}
	return env
}

func str(t *testing.T, o object, path ...string) string {
	t.Helper()
	var current any = o
	for _, key := range path {
		m, ok := current.(object)
		if !ok {
			t.Fatalf("%v: %q is not an object", path, key)
		}
		current = m[key]
	}
	s, ok := current.(string)
	if !ok || s == "" {
		t.Fatalf("%v is missing or not a string", path)
	}
	return s
}

func tag(image string) string {
	return image[strings.LastIndex(image[:strings.Index(image, "@")], ":")+1 : strings.Index(image, "@")]
}
func digest(image string) string { return image[strings.Index(image, "@")+1:] }

var sha256Pattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

func TestProvenanceMatchesPins(t *testing.T) {
	env := runtimeEnv(t)
	var p object
	readJSON(t, "provenance.json", &p)

	if got := str(t, p, "schema"); got != "konstapel.trivy-operator-fixtures/v1" {
		t.Fatalf("schema = %q", got)
	}
	if got, want := str(t, p, "chart", "version"), env["KONSTAPEL_TRIVY_OPERATOR_CHART_VERSION"]; got != want {
		t.Errorf("fixtures were captured with chart %s, runtime.env pins %s: recapture them", got, want)
	}
	if got, want := str(t, p, "chart", "archiveSHA256"), env["KONSTAPEL_TRIVY_OPERATOR_CHART_SHA256"]; got != want {
		t.Errorf("chart archive digest %s != pinned %s", got, want)
	}
	for _, c := range []struct{ name, pin string }{{"operator", "KONSTAPEL_TRIVY_OPERATOR_IMAGE"}, {"scanner", "KONSTAPEL_TRIVY_IMAGE"}} {
		image := env[c.pin]
		if got := str(t, p, c.name, "image"); got != image {
			t.Errorf("%s image %s != pinned %s: recapture the fixtures", c.name, got, image)
		}
		if got := str(t, p, c.name, "version"); got != tag(image) {
			t.Errorf("%s version %s != pinned tag %s", c.name, got, tag(image))
		}
		if !sha256Pattern.MatchString(digest(image)) {
			t.Errorf("%s pin has no sha256 digest: %s", c.name, image)
		}
		// The node must have pulled exactly the pinned digest.
		if got := str(t, p, c.name, "pulledRepoDigest"); !strings.HasSuffix(got, "@"+digest(image)) {
			t.Errorf("%s node pulled %s, pin is %s", c.name, got, digest(image))
		}
	}
	for _, path := range [][]string{{"chart", "sourceCommit"}, {"operator", "sourceCommit"}} {
		if !regexp.MustCompile(`^[a-f0-9]{40}$`).MatchString(str(t, p, path...)) {
			t.Errorf("%v is not a full commit SHA", path)
		}
	}
	str(t, p, "vulnerabilityDatabase", "manifestDigestAtCapture")
	str(t, p, "cluster", "kubernetesServerVersion")

	w := p["workloads"].(object)
	for key, name := range map[string]string{"KONSTAPEL_TRIVY_FIXTURE_REGULAR_FROM_IMAGE": "fromRegularImage", "KONSTAPEL_TRIVY_FIXTURE_REGULAR_TO_IMAGE": "toRegularImage"} {
		if got := str(t, w, "rollout", name); got != env[key] {
			t.Errorf("rollout %s %s != runtime.env %s", name, got, env[key])
		}
	}
	for name, key := range map[string]string{"init-wait": "KONSTAPEL_TRIVY_FIXTURE_INIT_IMAGE", "init-os": "KONSTAPEL_TRIVY_FIXTURE_INIT_OS_IMAGE"} {
		if got := str(t, w, "initContainers", name); got != env[key] {
			t.Errorf("init container %s image %s != runtime.env %s", name, got, env[key])
		}
	}
}

func TestScannerConfigurationMatchesPins(t *testing.T) {
	env := runtimeEnv(t)
	var maps []object
	readJSON(t, "configmaps.json", &maps)
	byName := map[string]object{}
	for _, m := range maps {
		byName[m["name"].(string)] = m["data"].(object)
	}
	trivy := byName["trivy-operator-trivy-config"]
	if trivy == nil || byName["trivy-operator"] == nil || byName["trivy-operator-config"] == nil {
		t.Fatalf("expected the operator, operator-config and trivy-config ConfigMaps, got %v", maps)
	}
	if got, want := trivy["trivy.tag"], tag(env["KONSTAPEL_TRIVY_IMAGE"]); got != want {
		t.Errorf("trivy.tag %v != pinned scanner %s", got, want)
	}
	if trivy["trivy.mode"] != "Standalone" {
		t.Errorf("trivy.mode = %v", trivy["trivy.mode"])
	}
	// The retained scanner settings that decide what a report can prove.
	for key, want := range map[string]string{"trivy.severity": "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL"} {
		if trivy[key] != want {
			t.Errorf("%s = %v, want %s", key, trivy[key], want)
		}
	}
	if _, set := trivy["trivy.ignoreUnfixed"]; set {
		t.Error("trivy.ignoreUnfixed is set: unfixed findings would be hidden from the fixtures")
	}
	secret := regexp.MustCompile(`(?i)password|token|credential|apikey`)
	for name, data := range byName {
		for key, value := range data {
			if secret.MatchString(key) && value != "" {
				t.Errorf("ConfigMap %s retains a credential-looking key %s", name, key)
			}
		}
	}
}

type reports []object

func (r *reports) load(t *testing.T, name string) {
	readJSON(t, name, r)
	if len(*r) == 0 {
		t.Fatalf("%s has no reports", name)
	}
}

func TestVulnerabilityReportsAreConsistentWithWorkloads(t *testing.T) {
	var p object
	readJSON(t, "provenance.json", &p)
	scannerVersion := str(t, p, "scanner", "version")
	var workloads []object
	readJSON(t, "workloads.json", &workloads)

	var current, before reports
	current.load(t, "vulnerabilityreports.json")
	before.load(t, "vulnerabilityreports-before-rollout.json")

	replicaSets := map[string]object{}
	var pod object
	for _, w := range workloads {
		switch w["kind"] {
		case "ReplicaSet":
			replicaSets[w["name"].(string)] = w
			owners := w["ownerReferences"].([]any)
			if len(owners) != 1 || owners[0].(object)["kind"] != "Deployment" || owners[0].(object)["name"] != "web" {
				t.Errorf("ReplicaSet %v is not owned by Deployment web: %v", w["name"], owners)
			}
		case "Pod":
			pod = w
			owners := w["ownerReferences"].([]any)
			if len(owners) != 1 || owners[0].(object)["kind"] != "ReplicaSet" {
				t.Errorf("pod owner chain broken: %v", owners)
			}
		}
	}
	if len(replicaSets) != 2 || pod == nil {
		t.Fatalf("want two ReplicaSets (before and after the rollout) and one Pod, got %d and %v", len(replicaSets), pod != nil)
	}

	// Image digest the kubelet resolved for each container of the current Pod.
	resolved := map[string]string{}
	for _, field := range []string{"containerStatuses", "initContainerStatuses"} {
		for _, s := range pod[field].([]any) {
			status := s.(object)
			id := status["imageID"].(string)
			resolved[status["name"].(string)] = id[strings.Index(id, "@")+1:]
		}
	}

	check := func(set string, items reports, wantContainers map[string]string, ownerRS string) {
		seen := map[string]bool{}
		for _, report := range items {
			name := str(t, report, "metadata", "name")
			if report["apiVersion"] != "aquasecurity.github.io/v1alpha1" || report["kind"] != "VulnerabilityReport" {
				t.Errorf("%s/%s: unexpected type %v %v", set, name, report["apiVersion"], report["kind"])
			}
			labels := report["metadata"].(object)["labels"].(object)
			container := labels["trivy-operator.container.name"].(string)
			seen[container] = true
			if labels["trivy-operator.resource.kind"] != "ReplicaSet" || labels["trivy-operator.resource.name"] != ownerRS {
				t.Errorf("%s/%s: not attributed to ReplicaSet %s: %v", set, name, ownerRS, labels)
			}
			owners := report["metadata"].(object)["ownerReferences"].([]any)
			if len(owners) != 1 || owners[0].(object)["name"] != ownerRS || owners[0].(object)["uid"] != replicaSets[ownerRS]["uid"] {
				t.Errorf("%s/%s: owner reference does not match ReplicaSet %s uid", set, name, ownerRS)
			}
			if got := str(t, report, "report", "scanner", "version"); got != scannerVersion {
				t.Errorf("%s/%s: scanner version %s != %s", set, name, got, scannerVersion)
			}
			if got := str(t, report, "report", "scanner", "name"); got != "Trivy" {
				t.Errorf("%s/%s: scanner %s", set, name, got)
			}
			digestValue := str(t, report, "report", "artifact", "digest")
			if want := digest(wantContainers[container]); digestValue != want {
				t.Errorf("%s/%s: artifact digest %s != pinned image digest %s", set, name, digestValue, want)
			}
			str(t, report, "report", "updateTimestamp")
			// Retained findings are complete: the summary must equal the list.
			counts := map[string]int{}
			vulnerabilities, _ := report["report"].(object)["vulnerabilities"].([]any)
			for _, v := range vulnerabilities {
				counts[v.(object)["severity"].(string)]++
			}
			summary := report["report"].(object)["summary"].(object)
			for severity, key := range map[string]string{"CRITICAL": "criticalCount", "HIGH": "highCount", "MEDIUM": "mediumCount", "LOW": "lowCount", "UNKNOWN": "unknownCount"} {
				if got := int(summary[key].(float64)); got != counts[severity] {
					t.Errorf("%s/%s: summary %s=%d but %d findings listed", set, name, key, got, counts[severity])
				}
			}
		}
		for container := range wantContainers {
			if !seen[container] {
				t.Errorf("%s has no report for container %s", set, container)
			}
		}
	}

	env := runtimeEnv(t)
	currentRS, previousRS := "", ""
	for name, rs := range replicaSets {
		if rs["annotations"].(object)["deployment.kubernetes.io/revision"] == "2" {
			currentRS = name
		} else {
			previousRS = name
		}
	}
	check("current", current, map[string]string{
		"app": env["KONSTAPEL_TRIVY_FIXTURE_REGULAR_TO_IMAGE"], "init-wait": env["KONSTAPEL_TRIVY_FIXTURE_INIT_IMAGE"], "init-os": env["KONSTAPEL_TRIVY_FIXTURE_INIT_OS_IMAGE"],
	}, currentRS)
	check("before-rollout", before, map[string]string{
		"app": env["KONSTAPEL_TRIVY_FIXTURE_REGULAR_FROM_IMAGE"], "init-wait": env["KONSTAPEL_TRIVY_FIXTURE_INIT_IMAGE"], "init-os": env["KONSTAPEL_TRIVY_FIXTURE_INIT_OS_IMAGE"],
	}, previousRS)

	// The kubelet-resolved image digest of the running Pod must be what the report scanned.
	for _, report := range current {
		container := report["metadata"].(object)["labels"].(object)["trivy-operator.container.name"].(string)
		if got := str(t, report, "report", "artifact", "digest"); got != resolved[container] {
			t.Errorf("report for %s scanned %s but the pod runs %s", container, got, resolved[container])
		}
	}
}

func TestFixturesRetainNoSecretsOrClusterIdentity(t *testing.T) {
	forbidden := regexp.MustCompile(`(?i)"kind":\s*"Secret"|BEGIN [A-Z ]*PRIVATE KEY|eyJ[A-Za-z0-9_-]{20,}\.|kubeconfig|konstapel-assessment-trivy|dockerconfigjson|bearer `)
	// Scenario fixtures live in subdirectories; every file is checked.
	err := filepath.WalkDir(fixtureDir, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if match := forbidden.Find(data); match != nil {
			t.Errorf("%s contains %q", path, match)
		}
		if len(data) > 400<<10 {
			t.Errorf("%s is %d bytes; fixtures must stay minimal", path, len(data))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
