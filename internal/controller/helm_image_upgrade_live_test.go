//go:build live

package controller

// Live upgrade between two runtime-chart archives that pin different image
// digests, with the upgrade command documented in docs/charts.md
// ("**Upgrade.**", parsed by documentedUpgrade). A doc command that keeps the
// old chart's pinned image.digest (--reuse-values with Helm 4) left every pod
// on the old image while Helm reported the new chart; this test fails on it:
//   - archive A pins image X, archive B pins image Y (B is the frozen release
//     archive in release acceptance, otherwise the source chart packaged
//     with the image under test). X is Y with one extra config label, built
//     from Y's manifest and config on the kind nodes, so both run the same
//     binary and the case needs no registry or network;
//   - A is installed as an operator would (operator TLS, no image values);
//   - the documented command upgrades to B: every controller and download
//     Pod runs Y (spec and kubelet image ID), at least two of each stay ready
//     throughout the rollout, and Helm reports B's chart and appVersion;
//   - regression case: after a rollback to A, the documented command with
//     --reuse-values instead reports B but leaves every Pod on X.
// The CRD chart is installed once (A and B carry the same CRDs); CRD chart
// upgrades are TestLiveCRDChartLifecycle's. Run through
// scripts/targeting-live.sh (charts acceptance group).

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestLiveHelmImageUpgrade(t *testing.T) {
	_, repo, digestY := liveImage(t)
	// A literal path, so the PR scope map records this live read.
	raw, err := os.ReadFile("../../docs/charts.md")
	if err != nil {
		t.Fatal(err)
	}
	documented, err := documentedUpgrade(string(raw))
	if err != nil {
		t.Fatalf("docs/charts.md: %v", err)
	}
	l := newLive(t)
	const ns = "konstapel-system"
	var nodes corev1.NodeList
	if err := l.c.List(l.ctx, &nodes); err != nil || len(nodes.Items) == 0 {
		t.Fatalf("list nodes: %v", err)
	}

	// Images: X is Y with one more config label, on every node.
	digestX := l.derivedImage(nodes.Items, repo, digestY)
	if digestX == digestY {
		t.Fatalf("derived image has the digest of %s", digestY)
	}
	l.record("images", map[string]any{"from": repo + "@" + digestX, "to": repo + "@" + digestY})

	// Archives: B pins Y, A pins X with an earlier version.
	work := t.TempDir()
	archiveB := chartArchive(t, "konstapel")
	if frozenCharts() == "" {
		archiveB = packageRuntimeChart(t, work, "b", "", digestY)
	}
	versionB, appVersionB, pinnedB, repoB := chartPins(t, archiveB)
	if pinnedB != digestY || repoB != repo {
		t.Fatalf("archive %s pins %s@%s, want the image under test %s@%s", archiveB, repoB, pinnedB, repo, digestY)
	}
	archiveA := packageRuntimeChart(t, work, "a", versionB+"-upgrade-from", digestX)
	versionA, appVersionA, pinnedA, _ := chartPins(t, archiveA)
	if pinnedA != digestX || versionA == versionB || appVersionA == appVersionB {
		t.Fatalf("archive A: version %s appVersion %s pins %s", versionA, appVersionA, pinnedA)
	}
	l.record("archives", map[string]any{"a": map[string]string{"version": versionA, "appVersion": appVersionA, "digest": digestX},
		"b": map[string]string{"version": versionB, "appVersion": appVersionB, "digest": digestY, "archive": filepath.Base(archiveB)}})

	// Install A as an operator would: operator TLS and no image values.
	// pullPolicy Never keeps the node from contacting the registry for
	// either image (both exist only on the nodes in local runs).
	l.awaitNoInstallation(ns)
	if out, err := l.helm("install", "konstapel-crds", chartArchive(t, "konstapel-crds"), "--namespace", ns, "--create-namespace", "--wait"); err != nil {
		t.Fatalf("install CRD chart: %v\n%s", err, out)
	}
	l.waitChartCRDs()
	tlsSecret, _ := downloadTLSSecret(t, ns)
	if err := l.c.Create(l.ctx, tlsSecret); err != nil {
		t.Fatal(err)
	}
	if out, err := l.helm("install", "konstapel", archiveA, "--namespace", ns, "--wait", "--timeout", "5m",
		"-f", "../../docs/examples/charts/operator-tls.yaml", "--set", "image.pullPolicy=Never"); err != nil {
		t.Fatalf("install archive A: %v\n%s\n%s", err, out, l.podDiagnostics(ns))
	}
	t.Cleanup(func() {
		_, _ = l.helm("uninstall", "konstapel", "--namespace", ns, "--wait", "--cascade", "foreground")
		_, _ = l.helm("uninstall", "konstapel-crds", "--namespace", ns)
		_ = l.c.Delete(l.ctx, tlsSecret)
	})
	l.rolledOutTo("archive A installed", ns, repo+"@"+digestX)
	l.deployedChart(versionA, appVersionA)

	// The documented upgrade to B, without --wait as documented: the
	// rollout replaces every Pod with one running Y while at least two of
	// each component stay ready (maxUnavailable 0).
	upgrade := append([]string{"upgrade", upgradeRelease, archiveB}, documented...)
	sample := l.sampleReady(ns)
	if out, err := l.helm(upgrade...); err != nil {
		t.Fatalf("documented upgrade helm %s: %v\n%s", strings.Join(upgrade, " "), err, out)
	}
	images := l.rolledOutTo("the documented upgrade to archive B (docs/charts.md)", ns, repo+"@"+digestY)
	minReady := sample()
	if minReady["controller"] < 2 || minReady["download"] < 2 {
		t.Fatalf("ready pods dropped to %v during the documented upgrade", minReady)
	}
	chart := l.deployedChart(versionB, appVersionB)
	l.record("documented-upgrade", map[string]any{"command": "helm " + strings.Join(upgrade, " "), "pods": images,
		"minReadyDuringRollout": minReady, "release": chart})

	// Regression case: the same upgrade with --reuse-values reports B but
	// keeps A's image.digest, so every Pod stays on X. Should Helm change
	// that, revisit the warning in docs/charts.md.
	if out, err := l.helm("rollback", upgradeRelease, "1", "--namespace", ns); err != nil {
		t.Fatalf("rollback to archive A: %v\n%s", err, out)
	}
	l.rolledOutTo("the rollback to archive A", ns, repo+"@"+digestX)
	regression := append([]string{"upgrade", upgradeRelease, archiveB}, withValuesFlag(documented, "--reuse-values")...)
	if out, err := l.helm(regression...); err != nil {
		t.Fatalf("regression upgrade helm %s: %v\n%s", strings.Join(regression, " "), err, out)
	}
	images = l.rolledOutTo("the --reuse-values regression case", ns, repo+"@"+digestX)
	chart = l.deployedChart(versionB, appVersionB)
	l.record("regression-reuse-values", map[string]any{"command": "helm " + strings.Join(regression, " "), "pods": images,
		"release": chart, "result": "Helm reports archive B while every Pod keeps archive A's image"})
}

// derivedImage creates repo@<X> on every node: Y's platform manifest with a
// config that has one more label. X shares Y's layers, whose snapshots the
// nodes already hold, so only the new config and manifest are imported.
func (l *live) derivedImage(nodes []corev1.Node, repo, digestY string) string {
	t := l.t
	t.Helper()
	node := nodes[0].Name
	blob := func(digest string) []byte {
		out, err := exec.CommandContext(l.ctx, "docker", "exec", node, "ctr", "-n", "k8s.io", "content", "get", digest).Output()
		if err != nil {
			t.Fatalf("read %s on %s: %v", digest, node, err)
		}
		if got := fmt.Sprintf("sha256:%x", sha256.Sum256(out)); got != digest {
			t.Fatalf("content %s on %s has digest %s", digest, node, got)
		}
		return out
	}
	type descriptor struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Size      int64  `json:"size"`
		Platform  *struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
		} `json:"platform,omitempty"`
	}
	var top struct {
		MediaType string       `json:"mediaType"`
		Manifests []descriptor `json:"manifests"`
		Config    *descriptor  `json:"config"`
	}
	manifest := blob(digestY)
	if err := json.Unmarshal(manifest, &top); err != nil {
		t.Fatal(err)
	}
	if top.Config == nil {
		// An index: the node runs its own platform's manifest.
		var match []descriptor
		for _, d := range top.Manifests {
			if d.Platform != nil && d.Platform.OS == "linux" && d.Platform.Architecture == runtime.GOARCH {
				match = append(match, d)
			}
		}
		if len(match) != 1 {
			t.Fatalf("index %s: want one linux/%s manifest, got %v", digestY, runtime.GOARCH, match)
		}
		manifest = blob(match[0].Digest)
		top.Config = nil
		if err := json.Unmarshal(manifest, &top); err != nil || top.Config == nil {
			t.Fatalf("manifest %s: %v", match[0].Digest, err)
		}
	}
	manifestType := top.MediaType
	var cfg map[string]any
	if err := json.Unmarshal(blob(top.Config.Digest), &cfg); err != nil {
		t.Fatal(err)
	}
	inner, _ := cfg["config"].(map[string]any)
	if inner == nil {
		inner = map[string]any{}
		cfg["config"] = inner
	}
	labels, _ := inner["Labels"].(map[string]any)
	if labels == nil {
		labels = map[string]any{}
		inner["Labels"] = labels
	}
	labels["dev.konstapel.acceptance.upgrade-from"] = "true"
	newConfig, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(manifest, &m); err != nil {
		t.Fatal(err)
	}
	configDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(newConfig))
	m["config"].(map[string]any)["digest"] = configDigest
	m["config"].(map[string]any)["size"] = len(newConfig)
	newManifest, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	digestX := fmt.Sprintf("sha256:%x", sha256.Sum256(newManifest))
	tagged := repo + ":konstapel-upgrade-from"
	index, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
		"manifests": []map[string]any{{"mediaType": manifestType, "digest": digestX, "size": len(newManifest),
			"annotations": map[string]string{"io.containerd.image.name": tagged, "org.opencontainers.image.ref.name": "konstapel-upgrade-from"}}}})
	var layout bytes.Buffer
	tw := tar.NewWriter(&layout)
	for _, f := range []struct {
		name string
		body []byte
	}{
		{"oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`)},
		{"index.json", index},
		{"blobs/sha256/" + strings.TrimPrefix(configDigest, "sha256:"), newConfig},
		{"blobs/sha256/" + strings.TrimPrefix(digestX, "sha256:"), newManifest},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write(f.body)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		run := func(stdin []byte, args ...string) {
			cmd := exec.CommandContext(l.ctx, "docker", append([]string{"exec", "-i", n.Name, "ctr", "-n", "k8s.io"}, args...)...)
			cmd.Stdin = bytes.NewReader(stdin)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("ctr %v on %s: %v\n%s", args, n.Name, err, out)
			}
		}
		run(layout.Bytes(), "images", "import", "-")
		// Named by its digest, as scripts/acceptance.sh names Y, so the
		// chart's repository@digest reference resolves locally.
		run(nil, "images", "tag", "--force", tagged, repo+"@"+digestX)
	}
	return digestX
}

// packageRuntimeChart packages a copy of the runtime chart (the frozen
// archive's or the source chart) under work/name pinning digest, with
// version and appVersion set to version unless it is empty.
func packageRuntimeChart(t *testing.T, work, name, version, digest string) string {
	t.Helper()
	dir := filepath.Join(work, name, "konstapel")
	if err := os.CopyFS(dir, os.DirFS(chartDir(t, "konstapel"))); err != nil {
		t.Fatal(err)
	}
	edit := func(file string, re *regexp.Regexp, line string) {
		path := filepath.Join(dir, file)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(re.FindAllIndex(raw, -1)); n != 1 {
			t.Fatalf("%s: want one line matching %s, found %d", path, re, n)
		}
		if err := os.WriteFile(path, re.ReplaceAll(raw, []byte(line)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	edit("values.yaml", regexp.MustCompile(`(?m)^  digest: ".*"$`), `  digest: "`+digest+`"`)
	if version != "" {
		edit("Chart.yaml", regexp.MustCompile(`(?m)^version: .*$`), "version: "+version)
		edit("Chart.yaml", regexp.MustCompile(`(?m)^appVersion: .*$`), `appVersion: "`+version+`"`)
	}
	out, err := exec.Command("helm", "package", dir, "--destination", filepath.Join(work, name)).CombinedOutput()
	if err != nil {
		t.Fatalf("helm package %s: %v\n%s", dir, err, out)
	}
	matches, _ := filepath.Glob(filepath.Join(work, name, "konstapel-*.tgz"))
	if len(matches) != 1 {
		t.Fatalf("packaged %s: %v", name, matches)
	}
	return matches[0]
}

// chartPins reads an archive's version, appVersion and default image.
func chartPins(t *testing.T, archive string) (version, appVersion, digest, repository string) {
	t.Helper()
	show := func(what string) string {
		out, err := exec.Command("helm", "show", what, archive).Output()
		if err != nil {
			t.Fatalf("helm show %s %s: %v", what, archive, err)
		}
		return string(out)
	}
	field := func(text, re string) string {
		m := regexp.MustCompile(`(?m)` + re).FindStringSubmatch(text)
		if m == nil {
			t.Fatalf("%s: no %s in\n%s", archive, re, text)
		}
		return strings.Trim(m[1], `"`)
	}
	chart, values := show("chart"), show("values")
	return field(chart, `^version: (.+)$`), field(chart, `^appVersion: (.+)$`),
		field(values, `^  digest: (.*)$`), field(values, `^  repository: (.+)$`)
}

// rolledOutTo waits until both Deployments have rolled out and every Pod of
// the release (terminating ones included) runs image, by its spec and the
// kubelet's image ID, and returns each Pod's image ID.
func (l *live) rolledOutTo(after, ns, image string) map[string]string {
	l.t.Helper()
	_, digest, _ := strings.Cut(image, "@")
	var images map[string]string
	l.eventually("every konstapel Pod running "+image+" after "+after, func() (bool, string) {
		images = map[string]string{}
		for _, name := range []string{"konstapel-controller", "konstapel-download"} {
			var d appsv1.Deployment
			if err := l.c.Get(l.ctx, client.ObjectKey{Namespace: ns, Name: name}, &d); err != nil {
				return false, err.Error()
			}
			want := *d.Spec.Replicas
			if s := d.Status; s.ObservedGeneration < d.Generation || s.Replicas != want || s.UpdatedReplicas != want || s.ReadyReplicas != want || s.AvailableReplicas != want {
				return false, fmt.Sprintf("%s rolling out: %s", name, toJSON(d.Status))
			}
		}
		var pods corev1.PodList
		if err := l.c.List(l.ctx, &pods, client.InNamespace(ns), client.MatchingLabels{"app.kubernetes.io/name": "konstapel"}); err != nil {
			return false, err.Error()
		}
		ready := map[string]int{}
		for _, p := range pods.Items {
			for _, c := range p.Spec.Containers {
				if c.Image != image {
					return false, fmt.Sprintf("%s container %s is %s", p.Name, c.Name, c.Image)
				}
			}
			for _, s := range p.Status.ContainerStatuses {
				// containerd reports the image's repository digest.
				if !strings.HasSuffix(s.ImageID, "@"+digest) {
					return false, fmt.Sprintf("%s container %s runs image ID %s", p.Name, s.Name, s.ImageID)
				}
			}
			if p.DeletionTimestamp == nil && podReady(p) {
				ready[p.Labels["app.kubernetes.io/component"]]++
			}
			for _, s := range p.Status.ContainerStatuses {
				images[p.Name] = s.ImageID
			}
		}
		return ready["controller"] == 2 && ready["download"] == 2 && len(pods.Items) == 4, fmt.Sprintf("ready %v of %d pods\n%s", ready, len(pods.Items), l.podDiagnostics(ns))
	})
	return images
}

func podReady(p corev1.Pod) bool {
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

// sampleReady samples the ready controller and download Pods every 500ms
// until the returned function stops it and reports each minimum.
func (l *live) sampleReady(ns string) func() map[string]int {
	minReady := map[string]int{"controller": 2, "download": 2}
	var mu sync.Mutex
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			for component := range minReady {
				n := len(l.podsReady(ns, component))
				mu.Lock()
				minReady[component] = min(minReady[component], n)
				mu.Unlock()
			}
			select {
			case <-stop:
				return
			case <-time.After(500 * time.Millisecond):
			}
		}
	}()
	return func() map[string]int {
		close(stop)
		<-done
		mu.Lock()
		defer mu.Unlock()
		return minReady
	}
}

// deployedChart checks that Helm reports the release deployed from the chart
// version and appVersion, and returns its metadata.
func (l *live) deployedChart(version, appVersion string) map[string]any {
	l.t.Helper()
	out, err := l.helm("get", "metadata", upgradeRelease, "--namespace", "konstapel-system", "-o", "json")
	if err != nil {
		l.t.Fatalf("helm get metadata: %v\n%s", err, out)
	}
	var meta map[string]any
	if err := json.Unmarshal([]byte(out), &meta); err != nil {
		l.t.Fatalf("helm get metadata: %v\n%s", err, out)
	}
	if meta["version"] != version || meta["appVersion"] != appVersion || meta["status"] != "deployed" {
		l.t.Fatalf("Helm reports %s, want chart %s appVersion %s deployed", out, version, appVersion)
	}
	return meta
}
