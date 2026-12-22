package stack_test

// Assessment runs of format v2 content (enable-independent-bundle-authoring
// task 4.3): the full path of a named baseline with a parameter schema. The
// real binding, assessment and run reconcilers deliver the synthetic v2
// bundle's policy with effective parameters for the selected baseline,
// freeze the bundle as a frozenVersion 2 copy when the run starts, capture
// Kyverno payload 4, export the baseline's OSCAL with its name as the C2P
// framework, and publish a package that verifies and replays offline.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/coverage"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/s3store"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// newNamedWorld is a craftedWorld that serves the synthetic format v2
// bundle with the team policy's parameter schema.
func newNamedWorld(t *testing.T) *craftedWorld {
	t.Helper()
	a, err := bundletest.V2(bundletest.V2Options{TeamSchema: true})
	if err != nil {
		t.Fatal(err)
	}
	w := &craftedWorld{t: t, archive: a}
	w.open(true)
	return w
}

// selectNamed points the cluster's profile at baseline with the team
// policy and its parameters ("" for none).
func (rc *runCluster) selectNamed(baseline, params string) {
	rc.t.Helper()
	p := &v1alpha1.ComplianceProfile{}
	rc.must(rc.c.Get(context.Background(), client.ObjectKey{Name: "org"}, p))
	pol := v1alpha1.ProfilePolicy{Name: bundletest.V2TeamPolicy}
	if params != "" {
		pol.Parameters = &apiextensionsv1.JSON{Raw: []byte(params)}
	}
	p.Spec.Baseline, p.Spec.Policies = baseline, []v1alpha1.ProfilePolicy{pol}
	p.Generation++
	rc.must(rc.c.Update(context.Background(), p))
}

// namedRun runs the binding once over the v2 bundle for the custom
// baseline and returns the cluster, the world, the run and the opened
// package.
func namedRun(t *testing.T) (*runCluster, *craftedWorld, *v1alpha1.AssessmentRun, string, publication.Descriptor) {
	t.Helper()
	w := newNamedWorld(t)
	rc := newRunCluster(t, w.router(), w.ref())
	rc.selectNamed(bundletest.V2Custom, `{"team":"payments"}`)
	rc.deliver()
	run := rc.start()
	rc.report(runT0.Add(time.Minute))
	run = rc.finish(run.Name)
	dir, d := rc.pkg(run)
	return rc, w, run, dir, d
}

// published returns the run's stored package archive as the publisher
// holds it.
func (rc *runCluster) published(run *v1alpha1.AssessmentRun) []byte {
	rc.t.Helper()
	ref := publication.RunRef{ClusterID: run.Status.Scope.ClusterID, BindingUID: run.Status.Binding.UID, RunUID: string(run.UID)}
	r, _, err := rc.pub.Open(context.Background(), ref)
	rc.must(err)
	raw, err := io.ReadAll(r)
	rc.must(err)
	return raw
}

func TestNamedBaselineRunPackagesFormatV2(t *testing.T) {
	t.Parallel()
	rc, w, run, dir, d := namedRun(t)
	ref := w.ref()
	stored := rc.published(run)
	f := requireBundleExport(t, dir, d, ref)
	if f.Identity.FrozenVersion != bundle.FrozenVersionV2 || f.Descriptor.Format != bundle.FormatV2 {
		t.Fatalf("packaged frozen copy: frozenVersion %d, format %s", f.Identity.FrozenVersion, f.Descriptor.Format)
	}
	if d.Evidence.Expected != 1 || d.Evidence.Attributable != 1 || d.Outcomes.Fail != 1 {
		t.Fatalf("evidence %+v outcomes %+v", d.Evidence, d.Outcomes)
	}

	// The capture is Kyverno payload 4: the contribution and its subject
	// record the baseline, and the contribution its effective parameters.
	raw, err := os.ReadFile(filepath.Join(dir, collector.CaptureFile))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := collector.ReadCapture(raw, installed.Registry())
	if err != nil || doc.Header.PayloadVersion != collector.CaptureV4Version {
		t.Fatalf("capture %s: %v", doc.Header, err)
	}
	c := packagedCapture(t, dir)
	if len(c.Contributions) != 1 || len(c.Subjects) != 1 {
		t.Fatalf("contributions %d subjects %d", len(c.Contributions), len(c.Subjects))
	}
	x := c.Contributions[0]
	if x.Baseline != bundletest.V2Custom || c.Subjects[0].Baseline != bundletest.V2Custom || string(x.Parameters) != `{"team":"payments"}` {
		t.Fatalf("contribution baseline %q parameters %s, subject baseline %q", x.Baseline, x.Parameters, c.Subjects[0].Baseline)
	}
	if a := assessment.Map(assessment.At(c.EnginePolicies[0], "metadata", "annotations")); assessment.Str(a[targeting.AnnotationBaseline]) != bundletest.V2Custom {
		t.Fatalf("engine policy annotations %v", a)
	}

	// The OSCAL is the custom baseline's: its name is the C2P framework,
	// the control source is its resolved catalog, the context imports its
	// source profile, and the finding targets the control's statement.
	prefix := publication.ContentPath(ref.Digest) + "/"
	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join(dir, p))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	plan, ar, ssp := read("assessment-plan.json"), read("assessment-results.json"), read("system-security-plan.json")
	for _, want := range []string{`"title": "custom"`, `"href": "` + prefix + `content/baselines/custom/resolved-catalog.json"`, `"control-id": "lab-1"`} {
		if !strings.Contains(plan, want) {
			t.Errorf("the plan does not contain %s", want)
		}
	}
	if strings.Contains(plan, "ccm-1") || strings.Contains(plan, "lab-2") {
		t.Error("the plan names controls that the assessed check does not map in the custom baseline")
	}
	if !strings.Contains(ssp, `"href": "`+prefix+`content/oscal/custom/profile.json"`) || strings.Contains(ssp, `"statements"`) {
		t.Errorf("context SSP:\n%s", ssp)
	}
	if !strings.Contains(ar, `"target-id": "lab-1_smt"`) || !strings.Contains(ar, "Partial: the team label only.") {
		t.Error("the results do not target the mapped control's statement with its rationale")
	}

	// The coverage report reads the same baseline.
	var rep coverage.Report
	if err := json.Unmarshal([]byte(read(publication.CoverageFile)), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Inputs.Selection.Baseline != bundletest.V2Custom || !rep.Inventory.Resolved || rep.Inventory.Baseline == nil || rep.Inventory.Baseline.Name != bundletest.V2Custom {
		t.Fatalf("coverage inputs %+v inventory %+v", rep.Inputs, rep.Inventory)
	}

	// The package replays offline from its own frozen inputs.
	r, err := c2p.ReplayPackage(dir)
	if err != nil || r.Status != c2p.Recomputed || r.Recomputed == nil || !sameJSON(*r.Recomputed, r.Stored) {
		t.Fatalf("replay %+v: %v", r, err)
	}

	// Current-status applicability: the report stands for the binding only
	// while its baseline and parameters are the ones it was built from.
	current := func() v1alpha1.CurrentCoverageState {
		t.Helper()
		rc.must(rc.reconcile(rc.assess, "org"))
		b := &v1alpha1.ComplianceBinding{}
		rc.must(rc.c.Get(context.Background(), client.ObjectKey{Name: "org"}, b))
		if b.Status.Assessment == nil || b.Status.Assessment.Current == nil || b.Status.Assessment.Current.Coverage == nil {
			t.Fatalf("no current coverage: %+v", b.Status.Assessment)
		}
		return b.Status.Assessment.Current.Coverage.State
	}
	if s := current(); s != v1alpha1.CoverageCurrent {
		t.Fatalf("after the run: %s", s)
	}
	rc.selectNamed(bundletest.V2Custom, `{"team":"checkout"}`)
	if s := current(); s != v1alpha1.CoverageScopeChanged {
		t.Fatalf("after a parameter edit: %s", s)
	}
	rc.selectNamed(bundletest.V2CCM, `{"team":"payments"}`)
	if s := current(); s != v1alpha1.CoverageScopeChanged {
		t.Fatalf("after a baseline switch: %s", s)
	}
	rc.selectNamed(bundletest.V2Custom, `{"team":"payments"}`)
	if s := current(); s != v1alpha1.CoverageCurrent {
		t.Fatalf("back to the assessed selection: %s", s)
	}

	// Immutable history: the selection changes did not rewrite the stored
	// package, and it still verifies and replays offline under the
	// baseline and parameters it recorded.
	if !bytes.Equal(rc.published(run), stored) {
		t.Fatal("a later selection change rewrote the stored package")
	}
	again, _ := rc.pkg(run)
	if err := collector.VerifyPackage(again); err != nil {
		t.Fatal(err)
	}
	if r, err := c2p.ReplayPackage(again); err != nil || r.Status != c2p.Recomputed || !sameJSON(*r.Recomputed, r.Stored) {
		t.Fatalf("replay after the selection changes %+v: %v", r, err)
	}
	if c := packagedCapture(t, again); c.Contributions[0].Baseline != bundletest.V2Custom || string(c.Contributions[0].Parameters) != `{"team":"payments"}` {
		t.Fatalf("stored contribution baseline %q parameters %s", c.Contributions[0].Baseline, c.Contributions[0].Parameters)
	}
}

func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

// Package verification joins the capture to the frozen copy: a recorded
// baseline must be declared by the packaged content and map the
// contribution's policy, the rendered policy must carry the recorded
// baseline, the recorded parameters must be the effective parameters of
// the frozen schema, and the frozen copy must still be the bundle.
func TestNamedBaselinePackageRefusesMismatchedCopies(t *testing.T) {
	t.Parallel()
	_, w, _, dir, _ := namedRun(t)
	c := packagedCapture(t, dir)
	edit := func(f func(x *targeting.Contribution)) collector.CaptureV2 {
		out := c
		out.Contributions = slices.Clone(c.Contributions)
		f(&out.Contributions[0])
		return out
	}
	var failure *collector.ContentFailure
	for name, tc := range map[string]struct {
		edit func(x *targeting.Contribution)
		want string
	}{
		"undeclared baseline": {func(x *targeting.Contribution) { x.Baseline = "pci" }, `records baseline "pci", which`},
		"unmapped policy":     {func(x *targeting.Contribution) { x.Policy, x.Baseline = bundletest.V2OwnerPolicy, bundletest.V2CCM }, "does not map policy " + bundletest.V2OwnerPolicy},
		"no baseline":         {func(x *targeting.Contribution) { x.Baseline = "" }, "records no baseline"},
	} {
		if _, err := collector.PackageSources(dir, edit(tc.edit)); !errors.As(err, &failure) || failure.Reason != collector.ReasonContentMismatch || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	sources, err := collector.PackageSources(dir, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := collector.VerifyEnginePolicies(c, sources); err != nil {
		t.Fatalf("the packaged capture: %v", err)
	}
	for name, tc := range map[string]struct {
		edit func(x *targeting.Contribution)
		want string
	}{
		// ccm also maps the team policy: the join passes, the re-render
		// of the captured policy does not.
		"other baseline":           {func(x *targeting.Contribution) { x.Baseline = bundletest.V2CCM }, "engine policy"},
		"not effective parameters": {func(x *targeting.Contribution) { x.Parameters = json.RawMessage(`{}`) }, "parameters"},
		"other parameters":         {func(x *targeting.Contribution) { x.Parameters = json.RawMessage(`{"team":"checkout"}`) }, "engine policy"},
	} {
		bad := edit(tc.edit)
		srcs, err := collector.PackageSources(dir, bad)
		if err == nil {
			err = collector.VerifyEnginePolicies(bad, srcs)
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// A packaged frozen copy whose baseline closure differs from the
	// bundle does not verify.
	member := filepath.Join(dir, publication.ContentPath(w.ref().Digest))
	p := filepath.Join(member, "content/baselines/custom/resolved-catalog.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, bytes.Replace(raw, []byte("Control lab-2"), []byte("Control LAB-2"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := collector.VerifyPackage(dir); err == nil || !strings.Contains(err.Error(), "differs from the bundle") {
		t.Fatalf("edited baseline closure: %v", err)
	}
	if _, err := s3store.ValidatePackage(dir); err == nil {
		t.Fatal("storage validation accepted an edited baseline closure")
	}
}
