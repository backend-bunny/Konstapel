package controller

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/projection"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest/intreetest"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/s3store"
)

// Trivy on the shared in-tree run path (add-trivy-vulnerability-assessment
// task 3.4). The run, staging, collection, evaluation, packaging,
// validation and replay are task 3.9's, unchanged; Trivy contributes only
// its in-tree implementation (trivy.Reporting). Every test installs it
// in a test registry beside Kyverno; the production registry installs
// the descriptor as a package reader only (task 3.14) and never the
// implementation, so nothing here runs in production. The evaluator is task 4.1's trivy.Evaluate with task 4.2's
// freshness rule (owner decision A): under payload version 1 no report is
// usable evidence (design open point O1), so nothing passes and nothing
// fails. A correlated finding at or above the threshold is kept in the
// exposure reasons (trivy.UnverifiedFindingLabel), and coverage is never attributable.

const (
	trivyCoverage = "trivy-image-scan-coverage"
	trivyExposure = "trivy-image-vulnerability-exposure"
)

var vulnerabilityReportGVKList = vulnerabilityReportGVK.Kind + "List"

// trivyRegistry is a test registry with Kyverno and Trivy, and Trivy's
// in-tree implementation (impl, trivy.Reporting when nil).
func trivyRunRegistry(t *testing.T, impl provider.Reporting) *provider.Registry {
	t.Helper()
	if impl == nil {
		impl = trivy.Reporting{}
	}
	r, err := provider.New(kyverno.Contract, kyverno.Descriptor(), trivy.Descriptor())
	if err != nil {
		t.Fatal(err)
	}
	if r, err = r.WithReporting(map[string]provider.Reporting{trivy.Contract: impl}); err != nil {
		t.Fatal(err)
	}
	return r
}

// trivyCheckFile is a real Trivy check definition (task 5.3).
func trivyCheckFile(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "bundles", "konstapel-trivy-image-checks", "content", "checks", name+".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

type trivyVuln struct{ ID, Severity string }

// vulnReport is a VulnerabilityReport as the operator writes it for a
// container of the ReplicaSet owner (name, UID) in namespace ns.
func vulnReport(ns, name, owner, ownerUID, container, digest string, updated time.Time, vs ...trivyVuln) *unstructured.Unstructured {
	vulns := []any{}
	high := 0
	for _, v := range vs {
		vulns = append(vulns, map[string]any{"vulnerabilityID": v.ID, "resource": "openssl", "installedVersion": "1", "severity": v.Severity})
		if v.Severity == "HIGH" {
			high++
		}
	}
	u := &unstructured.Unstructured{Object: map[string]any{
		"report": map[string]any{
			"updateTimestamp": updated.UTC().Format(time.RFC3339),
			"scanner":         map[string]any{"name": "Trivy", "vendor": "Aqua Security", "version": "0.76.1"},
			"registry":        map[string]any{"server": "registry.example"},
			"artifact":        map[string]any{"repository": container, "tag": "1", "digest": digest},
			"os":              map[string]any{"family": "alpine", "name": "3.18.0"},
			"summary":         map[string]any{"criticalCount": int64(0), "highCount": int64(high), "mediumCount": int64(0), "lowCount": int64(0), "unknownCount": int64(0), "noneCount": int64(0)},
			"vulnerabilities": vulns,
		},
	}}
	u.SetGroupVersionKind(vulnerabilityReportGVK)
	u.SetNamespace(ns)
	u.SetName(name)
	u.SetLabels(map[string]string{"app.kubernetes.io/managed-by": "trivy-operator", "trivy-operator.container.name": container,
		"trivy-operator.resource.kind": "ReplicaSet", "trivy-operator.resource.name": owner, "trivy-operator.resource.namespace": ns})
	u.SetOwnerReferences(ownedBy("apps/v1", "ReplicaSet", owner, ownerUID))
	return u
}

// trivyEnv is a run environment whose binding selects Trivy content: the
// coverage check and the exposure check with minimumSeverity Medium.
// team-a and team-b run the same app image (inTreeDigestA); team-a also
// runs an init container; "other" runs that image too but is not
// selected.
type trivyEnv struct{ *inTreeEnv }

type trivyOptions struct {
	// reports replace the default reports: a correct report for every
	// container of team-a, team-b and other.
	reports []client.Object
	// workloads replace team-b's default workload.
	teamB []client.Object
	// assessment replaces the Trivy binding's assessment settings
	// (collectionTimeout 5m).
	assessment *v1alpha1.BindingAssessment
	// bindings are other bindings created beside the Trivy binding.
	bindings []*v1alpha1.ComplianceBinding
	// shipped freezes the repository's Trivy check bundle (with its RA-5
	// mappings) instead of the synthetic reporting bundle.
	shipped bool
}

func (e *trivyEnv) updated() time.Time { return e.now.Add(-30 * time.Minute) }

func defaultTrivyReports(at time.Time) []client.Object {
	return []client.Object{
		vulnReport("team-a", "replicaset-web-1-app", "web-1", "rs-uid-dep-a", "app", inTreeDigestA, at, trivyVuln{"CVE-1", "HIGH"}),
		vulnReport("team-a", "replicaset-web-1-setup", "web-1", "rs-uid-dep-a", "setup", inTreeDigestInit, at),
		vulnReport("team-b", "replicaset-web-1-app", "web-1", "rs-uid-dep-b", "app", inTreeDigestA, at, trivyVuln{"CVE-1", "HIGH"}),
		vulnReport("other", "replicaset-web-1-app", "web-1", "rs-uid-dep-other", "app", inTreeDigestA, at, trivyVuln{"CVE-1", "HIGH"}),
	}
}

// newTrivySource freezes the Trivy checks: the repository's check bundle
// when shipped, else the synthetic reporting bundle with the real
// definitions.
func newTrivySource(t *testing.T, shipped bool) *frozenReporting {
	t.Helper()
	kinds := map[string]string{trivyCoverage: trivy.CoverageKind, trivyExposure: trivy.ExposureKind}
	if !shipped {
		return newFrozenReportingChecks(t, trivy.Contract, []bundletest.ReportingCheck{
			{Name: trivyCoverage, Definition: trivyCheckFile(t, trivyCoverage)}, {Name: trivyExposure, Definition: trivyCheckFile(t, trivyExposure)}}, kinds)
	}
	root := filepath.Join("..", "..")
	raw, err := os.ReadFile(filepath.Join(root, "bundles", "konstapel-trivy-image-checks", "definition.unreleased.json"))
	if err != nil {
		t.Fatal(err)
	}
	def, err := bundle.LoadDefinition(raw)
	if err != nil {
		t.Fatal(err)
	}
	// The repository's Trivy bundle is format v2 content with one named
	// baseline. A Trivy capture records no baseline: the run's package is
	// exported for the baseline that the run's profile selected when the
	// run started.
	if def.Format != bundle.FormatV2 || len(def.Baselines) != 1 || def.Baselines[0].Name != reportingBaseline {
		t.Fatalf("the Trivy definition is format %q with baselines %+v, want %s with the one baseline %s", def.Format, def.Baselines, bundle.FormatV2, reportingBaseline)
	}
	// Test-only values: the unreleased definition states no controller
	// minimum and no revision.
	def.Compatibility.Konstapel = "1.2.3"
	def.Source = bundle.Source{Repository: "https://github.com/backend-bunny/Konstapel", Revision: strings.Repeat("f", 40)}
	a, err := bundle.Build(def, os.DirFS(root), time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	return freezeReportingArchive(t, a, trivy.Contract, trivy.CoverageKind, kinds, []string{trivyCoverage, trivyExposure})
}

func newTrivyEnv(t *testing.T, reg *provider.Registry, o trivyOptions) *trivyEnv {
	t.Helper()
	src := newTrivySource(t, o.shipped)
	p := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "rep", UID: "uid-rep", Generation: 1},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: src.ref, Baseline: reportingBaseline, Policies: []v1alpha1.ProfilePolicy{{Name: trivyCoverage},
			{Name: trivyExposure, Parameters: &apiextensionsv1.JSON{Raw: []byte(`{"minimumSeverity":"Medium"}`)}}}}}
	b := bindingObj("rep", "rep", v1alpha1.ModeAudit, map[string]v1alpha1.LabelValue{"team": "yes"})
	b.Spec.EnforcementEpoch = 1
	b.Spec.Assessment = &v1alpha1.BindingAssessment{CollectionTimeout: "5m"}
	if o.assessment != nil {
		b.Spec.Assessment = o.assessment
	}
	e := &trivyEnv{&inTreeEnv{runEnv: newRunEnv(t, append([]*v1alpha1.ComplianceBinding{b}, o.bindings...)...), reg: reg}}
	objs := []client.Object{nsObj("team-a", "team", "yes"), nsObj("team-b", "team", "yes"), nsObj("other", "team", "no"), p, linuxNode("worker-1", "n-worker-1")}
	objs = append(objs, inTreeWorkload("team-a", "uid-dep-a", inTreeDigestA, inTreeDigestInit)...)
	if o.teamB == nil {
		o.teamB = inTreeWorkload("team-b", "uid-dep-b", inTreeDigestA, "")
	}
	objs = append(objs, o.teamB...)
	objs = append(objs, inTreeWorkload("other", "uid-dep-other", inTreeDigestA, "")...)
	if o.reports == nil {
		o.reports = defaultTrivyReports(e.updated())
	}
	objs = append(objs, o.reports...)
	for _, obj := range objs {
		if err := e.c.Create(context.Background(), obj); err != nil {
			t.Fatal(err)
		}
	}
	e.ar.Content = src
	e.ar.InTree = reg
	return e
}

// capture reads a package's Trivy capture through the Trivy reader with
// the test registry.
func (e *trivyEnv) capture(dir string) trivy.Payload {
	e.t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, collector.CaptureFile))
	if err != nil {
		e.t.Fatal(err)
	}
	h, p, err := trivy.ReadCapture(raw, e.reg)
	if err != nil {
		e.t.Fatal(err)
	}
	if h.Registration != nil || bytes.Contains(raw, []byte(`"registration"`)) {
		e.t.Fatal("the Trivy capture records a registration")
	}
	return p
}

// uses are the payload's attributions by namespace and container.
func trivyUses(p trivy.Payload) map[string]trivy.UseAttribution {
	out := map[string]trivy.UseAttribution{}
	for _, u := range p.Uses {
		out[u.Namespace+"/"+u.Container.Name] = u
	}
	return out
}

func reportLists(lists []string) []string {
	return slices.DeleteFunc(slices.Clone(lists), func(l string) bool { return !strings.HasPrefix(l, vulnerabilityReportGVKList) })
}

// A scheduled Trivy run takes the shared in-tree path: it freezes the
// workload and container inventories and the selection before anything
// is read, lists VulnerabilityReports once in each scope namespace with
// an included use and writes nothing, captures a version 3 envelope
// without a registration, and packages provider record version 3. Its
// content is the run's frozen selection (the Selected content role):
// the packaged copy of the selected bundle, resolved from the package
// alone. The package validates and replays offline after the reports,
// the staging and the frozen content are gone; the production registry
// reads it with the Trivy package reader alone. Exposure keeps the HIGH finding of both workloads (threshold
// Medium) and stays unresolved, as coverage does: nothing passes and
// nothing fails.
func TestTrivyScheduledRunOnTheSharedPath(t *testing.T) {
	reg := trivyRunRegistry(t, nil)
	e := newTrivyEnv(t, reg, trivyOptions{})
	rec := recordCalls(e.assessEnv)
	name := e.started()
	if l := reportLists(rec.lists); len(l) != 0 {
		t.Fatalf("the start read reports: %v", l)
	}
	p := e.plan(name)
	want := external.InTreeProvider{Contract: trivy.Contract, PayloadVersion: trivy.CaptureVersion, EvaluatorVersion: trivy.EvaluatorVersion,
		InventoryShape: external.InventoryShapeContainers, ContainerInventoryVersion: collector.ContainerInventoryVersion}
	switch {
	case p.Provider != want:
		t.Fatalf("provider %+v", p.Provider)
	case len(p.Inventory.Subjects) != 2 || len(p.Checks) != 2:
		t.Fatalf("plan %+v %+v", p.Inventory.Subjects, p.Checks)
	case p.Checks[0].Kind != trivy.CoverageKind || p.Checks[1].Kind != trivy.ExposureKind || string(p.Checks[1].Parameters) != `{"minimumSeverity":"Medium"}` ||
		p.Checks[0].Parameters != nil:
		t.Fatalf("checks %+v", p.Checks)
	}
	rec.mu.Lock()
	rec.writes = nil
	rec.mu.Unlock()

	r, dir := e.published(name)
	if dir == "" {
		t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
	}
	if l := reportLists(rec.lists); !slices.Equal(l, []string{vulnerabilityReportGVKList + " team-a", vulnerabilityReportGVKList + " team-b"}) {
		t.Fatalf("report lists %v", l)
	}
	if len(rec.writes) != 0 {
		t.Fatalf("the run wrote %v", rec.writes)
	}
	if s := r.Status.Summary; s.Evidence.Expected != 4 || s.Evidence.Attributable != 0 || s.Outcomes.Pass != 0 || s.Outcomes.Fail != 0 || s.Export != "Assessment" {
		t.Fatalf("summary %+v", s)
	}
	got := inTreeRecordOf(t, dir)
	if got.Provider != want || len(got.Results) != 4 {
		t.Fatalf("record %+v", got.Provider)
	}
	for _, res := range got.Results {
		switch res.Check {
		case trivyCoverage:
			if res.State != collector.Unresolved || res.Outcome != "" {
				t.Fatalf("coverage %+v", res)
			}
		case trivyExposure:
			if res.State != collector.Unresolved || res.Outcome != "" ||
				!slices.ContainsFunc(res.Reasons, func(s string) bool {
					return strings.Contains(s, "regular container app of Pod") && strings.Contains(s, "reported; freshness unverified: 1 findings at or above Medium (CVE-1)")
				}) {
				t.Fatalf("exposure %+v", res)
			}
		}
	}
	uses := trivyUses(e.capture(dir))
	if len(uses) != 3 || uses["team-a/app"].Status != trivy.Correlated || uses["team-a/setup"].Status != trivy.Correlated || uses["team-b/app"].Status != trivy.Correlated {
		t.Fatalf("attribution %+v", uses)
	}
	for _, f := range []string{collector.RegisteredRecordFile, collector.CaptureFile} {
		raw, _ := os.ReadFile(filepath.Join(dir, f))
		for _, member := range []string{`"endpoint"`, `"releaseDigest"`, `"protocol"`, `"uid-dep-other"`, `"other"`} {
			if bytes.Contains(raw, []byte(member)) {
				t.Errorf("%s records %s", f, member)
			}
		}
	}

	// The Selected content role: the package's content is exactly the
	// packaged copy of the frozen selection.
	d, err := publication.LoadDescriptor(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, collector.CaptureFile))
	doc, err := collector.ReadCapture(raw, reg)
	if err != nil {
		t.Fatal(err)
	}
	use, err := doc.ContentUse(reg)
	if err != nil || use.Role != collector.ContentSelected || len(use.References) != 0 {
		t.Fatalf("content use %+v %v", use, err)
	}
	if _, err := doc.ContentUse(installed.Registry()); !errors.Is(err, collector.ErrUnsupportedCapture) {
		t.Fatalf("production content role: %v", err)
	}
	rc, err := collector.PackageContent(dir, d)
	if err != nil {
		t.Fatal(err)
	}
	members, err := rc.Resolve(use)
	if err != nil || len(members) != 1 || members[0].Ref != p.Bundle || members[0].Applied ||
		!strings.HasPrefix(members[0].Root, dir) || members[0].Frozen == nil {
		t.Fatalf("content %+v %v", members, err)
	}

	// Offline replay needs only the package.
	for _, o := range defaultTrivyReports(e.updated()) {
		_ = e.c.Delete(context.Background(), o)
	}
	_ = os.RemoveAll(e.rr.Runtime.StagingDir)
	rp := replayed(t, dir, reg)
	if rp.Stored.Outcomes.Pass != 0 || rp.Stored.Outcomes.Fail != 0 {
		t.Fatalf("replay %+v", rp.Stored)
	}
	// The production registry reads the package with the Trivy package
	// reader alone (task 3.14), after the sources are gone.
	readByProduction(t, dir, reg)
}

// planControlSources returns the titles of the assessment plan's
// back-matter resources: the named baseline of each exported content set
// is the title of its control source.
func planControlSources(t *testing.T, dir string) []string {
	t.Helper()
	var doc struct {
		Plan struct {
			BackMatter struct {
				Resources []struct {
					Title string `json:"title"`
				} `json:"resources"`
			} `json:"back-matter"`
		} `json:"assessment-plan"`
	}
	readJSON(t, filepath.Join(dir, "assessment-plan.json"), &doc)
	var out []string
	for _, r := range doc.Plan.BackMatter.Resources {
		out = append(out, r.Title)
	}
	return out
}

// A Trivy capture records no named baseline. The package of a Trivy run
// over format v2 content is exported for the baseline that the run's
// profile selected when the run started (the frozen selection), also
// after the profile is gone. Without that selection the content is
// refused (ContentIncompatible), never exported for a guessed baseline
// (enable-independent-bundle-authoring task 6.1).
func TestTrivyExportUsesTheFrozenBaselineSelection(t *testing.T) {
	for _, shipped := range []bool{false, true} {
		t.Run(map[bool]string{false: "synthetic", true: "shipped"}[shipped], func(t *testing.T) {
			e := newTrivyEnv(t, trivyRunRegistry(t, nil), trivyOptions{shipped: shipped})
			name := e.started()
			if err := e.c.Delete(context.Background(), &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "rep"}}); err != nil {
				t.Fatal(err)
			}
			r, dir := e.published(name)
			if dir == "" {
				t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
			}
			d, err := publication.LoadDescriptor(dir)
			if err != nil {
				t.Fatal(err)
			}
			if d.PackageKind != publication.KindAssessment || r.Status.Summary.Export != "Assessment" {
				t.Fatalf("package %s %+v, summary %+v", d.PackageKind, d.Diagnostic, r.Status.Summary)
			}
			if got := planControlSources(t, dir); !slices.Contains(got, reportingBaseline) {
				t.Fatalf("plan control sources %v, want the selected baseline %s", got, reportingBaseline)
			}
		})
	}
	t.Run("no selection", func(t *testing.T) {
		e := newTrivyEnv(t, trivyRunRegistry(t, nil), trivyOptions{})
		name := e.started()
		if err := os.Remove(filepath.Join(e.rr.staging(e.run(name)), runSelectionFile)); err != nil {
			t.Fatal(err)
		}
		r, dir := e.published(name)
		if dir == "" {
			t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
		}
		d, err := publication.LoadDescriptor(dir)
		if err != nil {
			t.Fatal(err)
		}
		if d.PackageKind != publication.KindDiagnostic || d.Diagnostic == nil || d.Diagnostic.Reason != collector.ReasonContentIncompatible ||
			r.Status.Summary.Export != "Diagnostic" {
			t.Fatalf("package %s %+v, summary %+v", d.PackageKind, d.Diagnostic, r.Status.Summary)
		}
	})
}

// A report for another container, an old image or an old workload UID
// never fills a gap: the use stays missing or rejected, the report is
// retained only when the use names it as rejected, and the workload's
// observations are not attributable.
func TestTrivyRunNeverFillsAGap(t *testing.T) {
	for name, tc := range map[string]struct {
		report   client.Object
		status   trivy.AttributionStatus
		reason   string
		retained bool
	}{
		"another container": {vulnReport("team-b", "replicaset-web-1-sidecar", "web-1", "rs-uid-dep-b", "sidecar", inTreeDigestA, a0), trivy.Missing, trivy.ReasonReportMissing, false},
		"an old image":      {vulnReport("team-b", "replicaset-web-1-app", "web-1", "rs-uid-dep-b", "app", inTreeDigestB, a0), trivy.Rejected, trivy.ReasonReportDigestMismatch, true},
		"an old workload UID": {vulnReport("team-b", "replicaset-web-1-app", "web-1", "rs-uid-dep-b-old", "app", inTreeDigestA, a0), trivy.Rejected,
			trivy.ReasonOwnerUIDMismatch, true},
	} {
		t.Run(name, func(t *testing.T) {
			reg := trivyRunRegistry(t, nil)
			reports := append(defaultTrivyReports(a0.Add(-30 * time.Minute))[:2], tc.report)
			e := newTrivyEnv(t, reg, trivyOptions{reports: reports})
			r, dir := e.published(e.started())
			if dir == "" {
				t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
			}
			p := e.capture(dir)
			u := trivyUses(p)["team-b/app"]
			if u.Status != tc.status || !slices.Equal(u.Reasons, []string{tc.reason}) || len(u.Reports) != 0 {
				t.Fatalf("team-b/app %+v", u)
			}
			retained := slices.ContainsFunc(p.Reports, func(r trivy.Report) bool { return r.Namespace == "team-b" })
			if retained != tc.retained || len(u.Rejected) > 0 != tc.retained {
				t.Fatalf("report retained %v, rejected %+v", retained, u.Rejected)
			}
			for _, res := range inTreeRecordOf(t, dir).Results {
				if res.Subject == "uid-dep-b" && (res.State == collector.Attributable || !slices.ContainsFunc(res.Reasons, func(s string) bool {
					return strings.Contains(s, "regular container app of Pod team-b/web-1-x ("+string(tc.status)+")")
				})) {
					t.Fatalf("team-b result %+v", res)
				}
			}
			replayed(t, dir, reg)
		})
	}
}

// The container inventory is frozen at the start and never derived from
// reports: a container whose image the kubelet has not resolved stays in
// the inventory, unresolved; a rollout to another image and ReplicaSet,
// and a deleted Pod, after the start never change the frozen uses, and
// the new ReplicaSet's report never fills the frozen use's gap.
func TestTrivyInventoryKeepsMissingAndChangingImages(t *testing.T) {
	reg := trivyRunRegistry(t, nil)
	pending := inTreeWorkload("team-b", "uid-dep-b", inTreeDigestA, "")
	pending[2].(*corev1.Pod).Status.ContainerStatuses[0].ImageID = ""
	e := newTrivyEnv(t, reg, trivyOptions{teamB: pending})
	name := e.started()
	frozen := e.plan(name).Containers

	// After the start team-a rolls out: a new ReplicaSet and Pod run
	// another image, the old Pod is gone, and the operator replaces the
	// old ReplicaSet's report with the new one's.
	ctx := context.Background()
	for _, o := range inTreeWorkload("team-a", "uid-dep-a", inTreeDigestA, inTreeDigestInit)[2:] {
		if err := e.c.Delete(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.c.Delete(ctx, vulnReport("team-a", "replicaset-web-1-app", "web-1", "", "app", "", a0)); err != nil {
		t.Fatal(err)
	}
	rolled := inTreeWorkload("team-a", "uid-dep-a2", inTreeDigestB, "")
	rs := rolled[1].(client.Object)
	rs.SetName("web-2")
	rs.SetOwnerReferences(ownedBy("apps/v1", "Deployment", "web", "uid-dep-a"))
	pod := rolled[2].(*corev1.Pod)
	pod.Name, pod.OwnerReferences = "web-2-x", ownedBy("apps/v1", "ReplicaSet", "web-2", "rs-uid-dep-a2")
	for _, o := range []client.Object{rs, pod, vulnReport("team-a", "replicaset-web-2-app", "web-2", "rs-uid-dep-a2", "app", inTreeDigestB, e.now)} {
		if err := e.c.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}

	r, dir := e.published(name)
	if dir == "" {
		t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
	}
	got := inTreeRecordOf(t, dir)
	if !bytes.Equal(got.Containers, frozen) {
		t.Fatal("the packaged container inventory is not the one frozen at the start")
	}
	ci, err := collector.ReadContainerInventory(got.Containers)
	if err != nil {
		t.Fatal(err)
	}
	var pendingUse *collector.ContainerUse
	for i, u := range ci.Uses {
		if u.Workload.UID == "uid-dep-b" && u.Pod != nil {
			pendingUse = &ci.Uses[i]
		}
	}
	if pendingUse == nil || pendingUse.Scope != collector.UseIncluded || pendingUse.Image.Digest != "" || !pendingUse.Has(collector.ReasonImageIDUnavailable) {
		t.Fatalf("the pending container left the inventory: %+v", pendingUse)
	}
	uses := trivyUses(e.capture(dir))
	switch a, b := uses["team-a/app"], uses["team-b/app"]; {
	case a.Status != trivy.Missing || a.Digest != inTreeDigestA || a.Subject == nil || a.Subject.UID != "rs-uid-dep-a":
		t.Fatalf("team-a/app %+v", a)
	case b.Status != trivy.Unresolved || !slices.Contains(b.Reasons, trivy.ReasonImageIdentityUnresolved) || len(b.Reports) != 0:
		t.Fatalf("team-b/app %+v", b)
	case uses["team-a/setup"].Status != trivy.Correlated:
		t.Fatalf("team-a/setup %+v", uses["team-a/setup"])
	}
	raw, _ := os.ReadFile(filepath.Join(dir, collector.CaptureFile))
	if bytes.Contains(raw, []byte("replicaset-web-2-app")) || bytes.Contains(raw, []byte(inTreeDigestB)) {
		t.Fatal("the new ReplicaSet's report is in the capture")
	}
	for _, res := range got.Results {
		if res.State == collector.Attributable {
			t.Fatalf("result %+v", res)
		}
	}
	replayed(t, dir, reg)
}

// Namespace isolation with shared image evidence: team-a and team-b run
// the same image digest, and each has its own report of it. A namespace
// request's package for team-a holds nothing of team-b (or of the
// unselected namespace that runs the image too): no workload, Pod,
// namespace, report or finding location of theirs. Its capture is the
// Trivy extractor's extract, checked by the shared projection check, and
// it validates and replays.
func TestTrivyNamespaceRequestDisclosesOnlyItsNamespace(t *testing.T) {
	reg := trivyRunRegistry(t, nil)
	e := newTrivyEnv(t, reg, trivyOptions{})
	name := e.namespaceRun("team-a")
	r, dir := e.published(name)
	if dir == "" {
		t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
	}
	d, _ := publication.LoadDescriptor(dir)
	if d.Scope.Kind != publication.ScopeNamespace || r.Status.Summary.Evidence.Expected != 2 {
		t.Fatalf("scope %+v summary %+v", d.Scope, r.Status.Summary)
	}
	entries, _ := os.ReadDir(dir)
	for _, f := range entries {
		raw, _ := os.ReadFile(filepath.Join(dir, f.Name()))
		for _, leak := range []string{"uid-dep-b", "rs-uid-dep-b", "pod-uid-dep-b", "uid-team-b", "team-b", "uid-dep-other", "uid-other"} {
			if bytes.Contains(raw, []byte(leak)) {
				t.Errorf("%s discloses %q", f.Name(), leak)
			}
		}
	}
	p := e.capture(dir)
	if len(p.Namespaces) != 1 || p.Namespaces[0].Name != "team-a" || len(p.Uses) != 2 || len(p.Reports) != 2 {
		t.Fatalf("namespace capture %+v", p)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, collector.CaptureFile))
	doc, err := collector.ReadCapture(raw, reg)
	if err != nil {
		t.Fatal(err)
	}
	x := collector.NamespaceExtractors{{Provider: trivy.Contract, Version: trivy.CaptureVersion}: trivy.Reporting{}.Extractor(trivy.CaptureVersion)}
	if err := doc.ValidateNamespace(projection.Scope{Name: "team-a", UID: "uid-team-a"}, x); err != nil {
		t.Fatal(err)
	}
	replayed(t, dir, reg)
	if st := e.requestStatus("team-a", "nightly"); st.Phase != v1alpha1.RequestCompleted || st.Summary == nil || st.Summary.Export != "Assessment" {
		t.Fatalf("request %+v", st)
	}
}

// A namespace package that holds sibling-namespace evidence is refused by
// record validation and replay through the Trivy extractor before
// anything evaluates it: the binding's capture, which holds team-b's
// read, report and use, put in team-a's namespace package.
func TestTrivyNamespacePackageWithSiblingEvidenceIsRefused(t *testing.T) {
	reg := trivyRunRegistry(t, nil)
	e := newTrivyEnv(t, reg, trivyOptions{})
	first := e.started()
	_, bindingDir := e.published(first)
	if bindingDir == "" {
		t.Fatal("the scheduled run did not publish")
	}
	raw, _ := os.ReadFile(filepath.Join(bindingDir, collector.CaptureFile))
	full, err := collector.ReadCapture(raw, reg)
	if err != nil {
		t.Fatal(err)
	}
	q := &v1alpha1.AssessmentRequest{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "nightly", CreationTimestamp: metav1.NewTime(e.now)},
		Spec: v1alpha1.AssessmentRequestSpec{BindingRef: v1alpha1.BindingReference{Name: "rep"}}}
	if err := e.c.Create(context.Background(), q); err != nil {
		t.Fatal(err)
	}
	e.assess("rep")
	run := e.requestStatus("team-a", "nightly").Run.Name
	e.step(run)
	_, dir := e.published(run)
	if dir == "" {
		t.Fatal("the namespace run did not publish")
	}
	intreetest.RewriteCapture(t, dir, full.Header, full.Payload)
	if _, err := s3store.ValidatePackageWith(dir, reg); !errors.Is(err, projection.ErrDisclosure) {
		t.Fatalf("storage validation: %v", err)
	}
	if _, err := c2p.ReplayPackageWith(dir, reg); !errors.Is(err, projection.ErrDisclosure) {
		t.Fatalf("replay: %v", err)
	}
}

// Restart continuity: a controller that crashes after the collection
// closed and the evaluation was staged, and restarts with its staging,
// neither lists reports nor evaluates again, and packages the staged
// result.
func TestTrivyRestartContinuesFromTheStaging(t *testing.T) {
	calls := &atomic.Int32{}
	reg := trivyRunRegistry(t, countingImpl{Reporting: trivy.Reporting{}, calls: calls})
	e := newTrivyEnv(t, reg, trivyOptions{})
	rec := recordCalls(e.assessEnv)
	name := e.started()
	e.rr.Client = crashAtPublishing{e.c}
	if _, err := e.rr.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: name}}); err == nil {
		t.Fatal("the crash was not reached")
	}
	lists := len(reportLists(rec.lists))
	if calls.Load() != 1 || lists != 2 {
		t.Fatalf("%d evaluations, %d report lists before the restart", calls.Load(), lists)
	}
	e.rr = &AssessmentRunReconciler{Client: e.c, Assess: e.ar, Runtime: e.rr.Runtime, Now: e.rr.Now}
	e.step(name)
	if calls.Load() != 1 || len(reportLists(rec.lists)) != lists {
		t.Fatalf("the restart evaluated (%d) or collected (%d lists) again", calls.Load(), len(reportLists(rec.lists)))
	}
	// Storage validation of the package recomputes it once more.
	r, dir := e.pkg(name)
	if dir == "" {
		t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
	}
	replayed(t, dir, reg)
}

// Production installs the Trivy package reader only (owner decision B,
// task 3.14): no runtime registration of the descriptor and no in-tree
// implementation. A Trivy binding stages no in-tree plan and lists no
// report under the production wiring, so no capture or record is written.
func TestProductionRunsNoTrivy(t *testing.T) {
	if _, err := inTreeProviders().Reporting(trivy.Contract); err == nil {
		t.Fatal("production installs Trivy's in-tree implementation")
	}
	if _, err := inTreeProviders().Lookup(trivy.Contract); err == nil {
		t.Fatal("production registers the Trivy descriptor")
	}
	if _, err := inTreeProviders().Readers().ReportingReader(trivy.Contract); err != nil {
		t.Fatalf("production does not install the Trivy package reader, so this test does not show that a reader stays inert: %v", err)
	}
	e := newTrivyEnv(t, inTreeProviders(), trivyOptions{})
	rec := recordCalls(e.assessEnv)
	b := e.binding()
	if p, _, serr, err := e.ar.planInTree(context.Background(), &b, ""); p != nil || serr != nil || err != nil {
		t.Fatalf("production planned %+v %v %v", p, serr, err)
	}
	e.assess("rep")
	if s := e.schedule("rep"); s.ActiveRun != nil {
		e.step(s.ActiveRun.Name)
		if _, err := os.Stat(filepath.Join(e.rr.staging(e.run(s.ActiveRun.Name)), inTreeStaged)); !os.IsNotExist(err) {
			t.Fatal("the production registry staged a Trivy plan")
		}
	}
	if l := reportLists(rec.lists); len(l) != 0 {
		t.Fatalf("production listed reports: %v", l)
	}
}
