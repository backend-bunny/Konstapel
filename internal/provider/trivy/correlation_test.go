package trivy_test

// These tests encode the digest and container/owner correlation rules of task 1.2
// against the real evidence in testdata/trivy-operator/correlation (captured by
// `scripts/capture-trivy-fixtures.sh KUBECONFIG WORKDIR correlation`). correlate is
// a test-only statement of the attribution rules the adapter (tasks 3.x) must
// implement: a report is usable for an expected container only when its owner UID,
// container name and digest all match the frozen workload state; anything weaker
// stays unresolved with a traceable reason and is never guessed.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const correlationDir = fixtureDir + "/correlation"

type ownerRef struct {
	Kind, Name, UID string
	Controller      bool
}

type containerSpec struct{ Name, Image, ImagePullPolicy string }

type containerStatus struct{ Name, Image, ImageID string }

type workload struct {
	Kind, Name, Namespace, UID string
	Annotations                map[string]string
	OwnerReferences            []ownerRef
	Containers, InitContainers []containerSpec
	ContainerStatuses          []containerStatus
	InitContainerStatuses      []containerStatus
}

type vulnReport struct {
	Metadata struct {
		Name, Namespace, CreationTimestamp string
		Labels                             map[string]string
		OwnerReferences                    []ownerRef
	}
	Report struct {
		Registry struct{ Server string }
		Artifact struct{ Repository, Tag, Digest string }
		Summary  map[string]int
	}
}

type phase struct {
	Name      string
	Namespace struct{ Name, UID string }
	Workloads []workload
	Reports   []vulnReport
}

type scenario struct {
	Scenario string
	Phases   []phase
}

func loadScenario(t *testing.T, name string) map[string]phase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(correlationDir, name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var s scenario
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	phases := map[string]phase{}
	for _, p := range s.Phases {
		if len(p.Reports) == 0 || len(p.Workloads) == 0 || p.Namespace.UID == "" {
			t.Fatalf("%s/%s: incomplete phase", name, p.Name)
		}
		phases[p.Name] = p
	}
	return phases
}

// expected is one container of the frozen inventory: what the adapter knows from
// workload state alone, independently of any report.
type expected struct {
	Namespace, NamespaceUID string
	Pod                     string   // empty when no Pod exists (e.g. a suspended CronJob)
	Subject                 ownerRef // the object Trivy Operator reports on
	Container               string
	Init                    bool
	Requested               string // image as requested in the pod template
	Runtime                 string // kubelet imageID; empty when unknown
}

func (e expected) String() string {
	return e.Namespace + "/" + e.Pod + "/" + e.Container
}

func controllerOf(refs []ownerRef) *ownerRef {
	for i := range refs {
		if refs[i].Controller {
			return &refs[i]
		}
	}
	return nil
}

// inventory derives the expected containers of a phase from its workloads.
func inventory(p phase) []expected {
	byUID := map[string]workload{}
	for _, w := range p.Workloads {
		byUID[w.UID] = w
	}
	// Trivy Operator's report subject: the ReplicaSet for Deployment Pods, the
	// CronJob for its Jobs' Pods, the controlling StatefulSet/DaemonSet/Job, or
	// the Pod itself when it has no controller.
	subject := func(w workload) ownerRef {
		c := controllerOf(w.OwnerReferences)
		if c == nil {
			return ownerRef{Kind: w.Kind, Name: w.Name, UID: w.UID}
		}
		if c.Kind == "Job" {
			if job, ok := byUID[c.UID]; ok {
				if cron := controllerOf(job.OwnerReferences); cron != nil && cron.Kind == "CronJob" {
					return ownerRef{Kind: cron.Kind, Name: cron.Name, UID: cron.UID}
				}
			}
		}
		return ownerRef{Kind: c.Kind, Name: c.Name, UID: c.UID}
	}
	var out []expected
	add := func(w workload, pod string, subj ownerRef, specs []containerSpec, statuses []containerStatus, init bool) {
		for _, c := range specs {
			e := expected{Namespace: p.Namespace.Name, NamespaceUID: p.Namespace.UID, Pod: pod, Subject: subj,
				Container: c.Name, Init: init, Requested: c.Image}
			for _, s := range statuses {
				if s.Name == c.Name {
					e.Runtime = s.ImageID
				}
			}
			out = append(out, e)
		}
	}
	for _, w := range p.Workloads {
		switch w.Kind {
		case "Pod":
			s := subject(w)
			add(w, w.Name, s, w.InitContainers, w.InitContainerStatuses, true)
			add(w, w.Name, s, w.Containers, w.ContainerStatuses, false)
		case "CronJob":
			// A CronJob with no Job is still expected inventory, without runtime identity.
			hasJob := false
			for _, o := range p.Workloads {
				if c := controllerOf(o.OwnerReferences); c != nil && c.UID == w.UID {
					hasJob = true
				}
			}
			if !hasJob {
				s := ownerRef{Kind: w.Kind, Name: w.Name, UID: w.UID}
				add(w, "", s, w.InitContainers, nil, true)
				add(w, "", s, w.Containers, nil, false)
			}
		}
	}
	return out
}

// Unresolved reasons; the empty reason means the report correlates exactly.
const (
	resolved                = ""
	noReport                = "no report for owner and container"
	ownerUIDMismatch        = "report names the owner but not its UID"
	ambiguousReports        = "several reports for one owner UID and container"
	noRuntimeDigest         = "no kubelet-resolved digest"
	requestedDigestMismatch = "pinned digest differs from the resolved digest"
	reportDigestMismatch    = "report digest differs from the resolved digest"
)

type verdict struct {
	Report string // the correlated or rejected report, when one was considered
	Reason string
}

func digestOf(ref string) string {
	if i := strings.LastIndex(ref, "@"); i >= 0 {
		return ref[i+1:]
	}
	return ""
}

// correlate applies the attribution rules: owner by UID (never by name or label),
// container by its pod-unique name, and the report digest equal to the digest the
// kubelet resolved for that container (and to the pinned digest, if any). Report
// labels and names, the requested tag and the namespace name never establish
// identity on their own. The repository is not compared: the digest is the
// content identity, and the kubelet's imageID can name another repository that
// holds the same image (TestImageIDRepositoryIsAliased).
func correlate(e expected, reports []vulnReport) verdict {
	var byOwner, byName []vulnReport
	for _, r := range reports {
		labels := r.Metadata.Labels
		if r.Metadata.Namespace != e.Namespace || labels["trivy-operator.container.name"] != e.Container {
			continue
		}
		if c := controllerOf(r.Metadata.OwnerReferences); c != nil && c.Kind == e.Subject.Kind && c.UID == e.Subject.UID {
			byOwner = append(byOwner, r)
		} else if labels["trivy-operator.resource.kind"] == e.Subject.Kind && labels["trivy-operator.resource.name"] == e.Subject.Name {
			byName = append(byName, r)
		}
	}
	switch {
	case len(byOwner) == 0 && len(byName) > 0:
		return verdict{byName[0].Metadata.Name, ownerUIDMismatch}
	case len(byOwner) == 0:
		return verdict{"", noReport}
	case len(byOwner) > 1:
		return verdict{"", ambiguousReports}
	}
	r := byOwner[0]
	runtime := digestOf(e.Runtime)
	switch {
	case !sha256Pattern.MatchString(runtime):
		return verdict{r.Metadata.Name, noRuntimeDigest}
	case digestOf(e.Requested) != "" && digestOf(e.Requested) != runtime:
		return verdict{r.Metadata.Name, requestedDigestMismatch}
	case r.Report.Artifact.Digest != runtime:
		return verdict{r.Metadata.Name, reportDigestMismatch}
	}
	return verdict{r.Metadata.Name, resolved}
}

func find(t *testing.T, inv []expected, podPrefix, container string) expected {
	t.Helper()
	var match []expected
	for _, e := range inv {
		if strings.HasPrefix(e.Pod, podPrefix) && e.Container == container {
			match = append(match, e)
		}
	}
	if len(match) != 1 {
		t.Fatalf("want one expected container %s/%s, got %v", podPrefix, container, match)
	}
	return match[0]
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestCorrelationProvenanceMatchesPins(t *testing.T) {
	env := runtimeEnv(t)
	var p object
	readJSON(t, "correlation/provenance.json", &p)
	if got := str(t, p, "schema"); got != "konstapel.trivy-operator-correlation-fixtures/v1" {
		t.Fatalf("schema = %q", got)
	}
	if got, want := str(t, p, "chart", "version"), env["KONSTAPEL_TRIVY_OPERATOR_CHART_VERSION"]; got != want {
		t.Errorf("correlation fixtures were captured with chart %s, runtime.env pins %s: recapture them", got, want)
	}
	for _, c := range []struct{ name, pin string }{{"operator", "KONSTAPEL_TRIVY_OPERATOR_IMAGE"}, {"scanner", "KONSTAPEL_TRIVY_IMAGE"}} {
		if got := str(t, p, c.name, "image"); got != env[c.pin] {
			t.Errorf("%s image %s != pinned %s: recapture the correlation fixtures", c.name, got, env[c.pin])
		}
	}
	images := p["scenario"].(object)["images"].(object)
	for key, pin := range map[string]string{"busybox": "KONSTAPEL_TRIVY_FIXTURE_INIT_IMAGE", "alpineIndex": "KONSTAPEL_TRIVY_FIXTURE_REGULAR_FROM_IMAGE", "onlyPlatformIndex": "KONSTAPEL_TRIVY_FIXTURE_INIT_OS_IMAGE"} {
		if images[key] != env[pin] {
			t.Errorf("scenario image %s = %v, runtime.env %s = %s", key, images[key], pin, env[pin])
		}
	}
	retag := p["scenario"].(object)["retag"].(object)
	if retag["fromIndexDigest"] != digest(env["KONSTAPEL_TRIVY_FIXTURE_REGULAR_FROM_IMAGE"]) || retag["toIndexDigest"] != digest(env["KONSTAPEL_TRIVY_FIXTURE_REGULAR_TO_IMAGE"]) {
		t.Errorf("retag moved %v -> %v, want the pinned alpine 3.17.0 -> 3.18.0 indexes", retag["fromIndexDigest"], retag["toIndexDigest"])
	}
}

// Each built-in owner kind is reported on its own scan subject and correlates by
// owner UID, container name and digest; a CronJob without a Pod has a report but
// no runtime identity, so it stays unresolved.
func TestOwnerKindsCorrelateByUID(t *testing.T) {
	p := loadScenario(t, "owners")["scanned"]
	inv := inventory(p)
	subjects := map[string]string{"same-image": "ReplicaSet", "sts": "StatefulSet", "ds": "DaemonSet", "job": "Job", "bare": "Pod", "": "CronJob"}
	for _, e := range inv {
		prefix := ""
		for name := range subjects {
			if name != "" && strings.HasPrefix(e.Pod, name) {
				prefix = name
			}
		}
		if e.Subject.Kind != subjects[prefix] {
			t.Errorf("%s: scan subject %s, want %s", e, e.Subject.Kind, subjects[prefix])
		}
		v := correlate(e, p.Reports)
		switch {
		case e.Subject.Kind == "CronJob":
			if v.Reason != noRuntimeDigest || v.Report == "" {
				t.Errorf("suspended CronJob: %+v, want its report rejected for missing runtime identity", v)
			}
		case v.Reason != resolved:
			t.Errorf("%s: %+v, want resolved", e, v)
		}
	}
	if len(inv) != 7 {
		t.Errorf("want 7 expected containers (init+regular, sts, ds, job, bare, cron), got %d", len(inv))
	}
}

// Init and regular containers running the same image get separate reports that
// differ only in the container label; the label (pod-unique container name) is
// the only discriminator and the container kind comes from the workload spec.
func TestSameImageInitAndRegularContainers(t *testing.T) {
	p := loadScenario(t, "owners")["scanned"]
	inv := inventory(p)
	initC, app := find(t, inv, "same-image", "init"), find(t, inv, "same-image", "app")
	if !initC.Init || app.Init || initC.Runtime != app.Runtime || initC.Subject != app.Subject {
		t.Fatalf("fixture should run one image in an init and a regular container of one Pod: %+v %+v", initC, app)
	}
	vi, va := correlate(initC, p.Reports), correlate(app, p.Reports)
	if vi.Reason != resolved || va.Reason != resolved || vi.Report == va.Report {
		t.Fatalf("init %+v and regular %+v must resolve to distinct reports", vi, va)
	}
	byName := map[string]vulnReport{}
	for _, r := range p.Reports {
		byName[r.Metadata.Name] = r
	}
	ri, ra := byName[vi.Report], byName[va.Report]
	if ri.Report.Artifact != ra.Report.Artifact {
		t.Errorf("same image, different artifacts: %+v %+v", ri.Report.Artifact, ra.Report.Artifact)
	}
	for key, value := range ri.Metadata.Labels {
		if key != "trivy-operator.container.name" && ra.Metadata.Labels[key] != value {
			t.Errorf("reports differ in label %s; only the container name was expected to differ", key)
		}
	}

	// Without its own report the init container stays unresolved, although a
	// report with the same owner UID and digest exists for its sibling.
	var withoutInit []vulnReport
	for _, r := range p.Reports {
		if r.Metadata.Name != vi.Report {
			withoutInit = append(withoutInit, r)
		}
	}
	if v := correlate(initC, withoutInit); v.Reason != noReport {
		t.Errorf("init container without its report: %+v, want %q", v, noReport)
	}
	// A report without a container label cannot be attributed by digest alone.
	unlabelled := append([]vulnReport(nil), withoutInit...)
	for i := range unlabelled {
		if unlabelled[i].Metadata.Name == va.Report {
			labels := map[string]string{}
			for k, v := range unlabelled[i].Metadata.Labels {
				if k != "trivy-operator.container.name" {
					labels[k] = v
				}
			}
			unlabelled[i].Metadata.Labels = labels
		}
	}
	if v := correlate(app, unlabelled); v.Reason != noReport {
		t.Errorf("report without container label: %+v, want %q", v, noReport)
	}
	// Two reports for one owner UID and container are ambiguous, not "first wins".
	if v := correlate(app, append(p.Reports, ra)); v.Reason != ambiguousReports {
		t.Errorf("duplicate reports: %+v, want %q", v, ambiguousReports)
	}
}

// Deleting and recreating a namespace with identical names yields identical
// report names and labels but new owner UIDs: reports never correlate across them.
func TestNamespaceRecreationDoesNotCorrelateAcrossUIDs(t *testing.T) {
	phases := loadScenario(t, "recreate")
	gen1, gen2 := phases["generation-1"], phases["generation-2"]
	if gen1.Namespace.Name != gen2.Namespace.Name || gen1.Namespace.UID == gen2.Namespace.UID {
		t.Fatalf("want the same namespace name with a new UID: %+v %+v", gen1.Namespace, gen2.Namespace)
	}
	names := func(p phase) map[string]vulnReport {
		m := map[string]vulnReport{}
		for _, r := range p.Reports {
			m[r.Metadata.Name] = r
		}
		return m
	}
	old, current := names(gen1), names(gen2)
	for name, r := range current {
		o, ok := old[name]
		if !ok {
			t.Fatalf("report %s has no same-named predecessor; the fixture should reuse names", name)
		}
		if o.Report.Artifact != r.Report.Artifact || o.Metadata.Labels["trivy-operator.resource.name"] != r.Metadata.Labels["trivy-operator.resource.name"] {
			t.Errorf("%s: generations differ beyond UIDs", name)
		}
		if controllerOf(o.Metadata.OwnerReferences).UID == controllerOf(r.Metadata.OwnerReferences).UID {
			t.Errorf("%s: owner UID unchanged across namespace recreation", name)
		}
	}
	for _, e := range inventory(gen2) {
		if v := correlate(e, gen2.Reports); v.Reason != resolved {
			t.Errorf("generation 2 %s with its own reports: %+v", e, v)
		}
		if v := correlate(e, gen1.Reports); v.Reason != ownerUIDMismatch || v.Report == "" {
			t.Errorf("generation 2 %s with generation 1 reports: %+v, want a traceable %q", e, v, ownerUIDMismatch)
		}
	}
	for _, e := range inventory(gen1) {
		if v := correlate(e, gen2.Reports); v.Reason != ownerUIDMismatch {
			t.Errorf("generation 1 %s with generation 2 reports: %+v, want %q", e, v, ownerUIDMismatch)
		}
	}
}

func readIndex(t *testing.T, indexDigest string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(correlationDir, "index-"+strings.TrimPrefix(indexDigest, "sha256:")+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if got := sha256Hex(data); got != indexDigest {
		t.Fatalf("retained index hashes to %s, not %s", got, indexDigest)
	}
	var index struct {
		Manifests []struct {
			Digest   string
			Platform struct{ OS, Architecture, Variant string }
		}
	}
	if err := json.Unmarshal(data, &index); err != nil {
		t.Fatal(err)
	}
	platforms := map[string]string{}
	for _, m := range index.Manifests {
		key := m.Platform.OS + "/" + m.Platform.Architecture
		if m.Platform.Variant != "" {
			key += "/" + m.Platform.Variant
		}
		platforms[key] = m.Digest
	}
	return platforms
}

// One multi-platform image requested by index digest, by platform manifest digest
// and by tag in one Pod, and another image requested only by platform digest.
func TestPlatformAndIndexDigests(t *testing.T) {
	var prov object
	readJSON(t, "correlation/provenance.json", &prov)
	sc := prov["scenario"].(object)
	images, arch := sc["images"].(object), sc["nodeArchitecture"].(string)
	index, platform := digest(images["alpineIndex"].(string)), digest(images["alpinePlatform"].(string))
	onlyIndex, onlyPlatform := digest(images["onlyPlatformIndex"].(string)), digest(images["onlyPlatform"].(string))
	// The relationship is real: the retained index bytes hash to the pinned
	// index digest and list the platform digest for the node's platform. The
	// adapter has neither the index nor registry access, so it cannot prove it.
	if got := readIndex(t, index)["linux/"+arch]; got != platform {
		t.Fatalf("index %s lists %s for linux/%s, capture used %s", index, got, arch, platform)
	}
	if got := readIndex(t, onlyIndex)["linux/"+arch]; got != onlyPlatform {
		t.Fatalf("index %s lists %s for linux/%s, capture used %s", onlyIndex, got, arch, onlyPlatform)
	}

	p := loadScenario(t, "platform")["scanned"]
	inv := inventory(p)
	reportDigest := func(v verdict) string {
		for _, r := range p.Reports {
			if r.Metadata.Name == v.Report {
				return r.Report.Artifact.Digest
			}
		}
		t.Fatalf("no report %q", v.Report)
		return ""
	}
	for _, c := range []struct {
		pod, container          string
		runtime, report, reason string
	}{
		// Pinned by index digest: report and kubelet both carry the index digest.
		{"index-and-platform", "by-index", index, index, resolved},
		// Pinned by platform digest: the report copies the pinned platform digest,
		// but the kubelet reports the index digest because the node's single image
		// record holds both repo digests. The relationship is unproven to the
		// adapter, so the evidence stays unresolved.
		{"index-and-platform", "by-platform", index, platform, requestedDigestMismatch},
		// By tag: the report carries the digest the scanner resolved (the index),
		// which equals the kubelet's.
		{"index-and-platform", "by-tag", index, index, resolved},
		// Pinned by platform digest with no other reference to the image: report
		// and kubelet agree on the platform digest.
		{"platform-only", "app", onlyPlatform, onlyPlatform, resolved},
	} {
		e := find(t, inv, c.pod, c.container)
		if digestOf(e.Runtime) != c.runtime {
			t.Errorf("%s: kubelet imageID %s, want digest %s", e, e.Runtime, c.runtime)
		}
		v := correlate(e, p.Reports)
		if got := reportDigest(v); got != c.report {
			t.Errorf("%s: report digest %s, want %s", e, got, c.report)
		}
		if v.Reason != c.reason {
			t.Errorf("%s: %+v, want %q", e, v, c.reason)
		}
	}

	// The same mismatch with no pin to compare against (as if the report alone
	// carried the platform digest) is still rejected on the report digest.
	e := find(t, inv, "index-and-platform", "by-platform")
	e.Requested = images["alpineTag"].(string)
	if v := correlate(e, p.Reports); v.Reason != reportDigestMismatch {
		t.Errorf("platform-digest report for an index-digest runtime: %+v, want %q", v, reportDigestMismatch)
	}
}

// A mutable tag moved to another image after the scan. The operator does not
// rescan (the pod template hash is unchanged), so the report keeps the old digest
// while Pods of the same ReplicaSet and a new Deployment run different images.
func TestMutableTagRetag(t *testing.T) {
	var prov object
	readJSON(t, "correlation/provenance.json", &prov)
	retag := prov["scenario"].(object)["retag"].(object)
	from, to := retag["fromIndexDigest"].(string), retag["toIndexDigest"].(string)
	phases := loadScenario(t, "retag")
	before, after := phases["before-retag"], phases["after-retag"]

	for _, e := range inventory(before) {
		if v := correlate(e, before.Reports); v.Reason != resolved || digestOf(e.Runtime) != from {
			t.Errorf("before the retag %s: %+v (runtime %s)", e, v, e.Runtime)
		}
	}
	reports := map[string]vulnReport{}
	for _, r := range before.Reports {
		reports[r.Metadata.Name] = r
	}
	for _, r := range after.Reports {
		if r.Report.Artifact.Tag != "stable" {
			t.Errorf("%s: artifact tag %q, want the mutable tag", r.Metadata.Name, r.Report.Artifact.Tag)
		}
		if old, ok := reports[r.Metadata.Name]; ok && (old.Metadata.CreationTimestamp != r.Metadata.CreationTimestamp || old.Report.Artifact != r.Report.Artifact) {
			t.Errorf("%s was rescanned after the retag; the fixture expected the stale report to remain", r.Metadata.Name)
		}
	}

	inv := inventory(after)
	var resolvedOld, staleNew, cached int
	for _, e := range inv {
		v := correlate(e, after.Reports)
		switch {
		case strings.HasPrefix(e.Pod, "retag-always") && digestOf(e.Runtime) == from:
			// The surviving Pod still runs the scanned image.
			resolvedOld++
			if v.Reason != resolved {
				t.Errorf("%s still runs the scanned image: %+v", e, v)
			}
		case strings.HasPrefix(e.Pod, "retag-always") && digestOf(e.Runtime) == to:
			// The replaced Pod pulled the moved tag; the same ReplicaSet's report
			// describes the old image.
			staleNew++
			if v.Reason != reportDigestMismatch || v.Report == "" {
				t.Errorf("%s runs the moved tag: %+v, want a traceable %q", e, v, reportDigestMismatch)
			}
		case strings.HasPrefix(e.Pod, "retag-cached"):
			// Started from the node's cached image, scanned after the retag: the
			// report describes the registry's new image, which no Pod runs.
			cached++
			if digestOf(e.Runtime) != from {
				t.Errorf("%s: runtime %s, want the cached %s", e, e.Runtime, from)
			}
			if v.Reason != reportDigestMismatch {
				t.Errorf("%s: %+v, want %q", e, v, reportDigestMismatch)
			}
		default:
			t.Errorf("unexpected container %s (runtime %s)", e, e.Runtime)
		}
	}
	if resolvedOld != 1 || staleNew != 1 || cached != 1 {
		t.Errorf("want one surviving, one replaced and one cached container, got %d/%d/%d", resolvedOld, staleNew, cached)
	}
	for _, r := range after.Reports {
		if strings.HasPrefix(r.Metadata.Name, "replicaset-retag-cached") && r.Report.Artifact.Digest != to {
			t.Errorf("%s: digest %s, want the moved tag's %s", r.Metadata.Name, r.Report.Artifact.Digest, to)
		}
	}
}

// The kubelet's imageID names whichever repository the node's image record lists
// first: Pods that pulled the test registry's tag report the Docker Hub
// repository of the same index, and Pod status image fields name another
// reference. Only the digest is identity; the requested image comes from the spec.
func TestImageIDRepositoryIsAliased(t *testing.T) {
	var prov object
	readJSON(t, "correlation/provenance.json", &prov)
	registry := prov["scenario"].(object)["registry"].(string)
	p := loadScenario(t, "retag")["before-retag"]
	aliased := 0
	for _, e := range inventory(p) {
		if !strings.HasPrefix(e.Requested, registry+"/") {
			t.Fatalf("%s requested %s", e, e.Requested)
		}
		if strings.HasPrefix(e.Runtime, "docker.io/library/alpine@") {
			aliased++
		}
		if v := correlate(e, p.Reports); v.Reason != resolved {
			t.Errorf("%s: %+v; equal digests must resolve whatever repository the imageID names", e, v)
		}
	}
	if aliased == 0 {
		t.Error("expected the recorded imageID to name the aliased Docker Hub repository")
	}
}
