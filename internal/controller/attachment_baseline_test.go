package controller

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/attachments"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/coverage"
)

// Supporting-evidence associations of format v2 content
// (enable-independent-bundle-authoring task 4.2): the selected named
// baseline's resolved catalog is the identity an association names.

// v2Freezer serves the synthetic format v2 bundle as a frozen copy with the
// descriptor and payload that OCIContent freezes (frozenVersion 2, task
// 4.3), without a cache.
type v2Freezer struct {
	calls   int
	d       *bundle.Descriptor
	payload fstest.MapFS
}

func (s *v2Freezer) Freeze(_ context.Context, ref v1alpha1.BundleReference, dir string) (*bundle.Frozen, bool, error) {
	s.calls++
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, err
	}
	f := &bundle.Frozen{Descriptor: s.d, Payload: s.payload}
	f.Identity.Name, f.Identity.Digests.OCI = ref.Name, ref.Digest
	return f, false, nil
}

func newV2Freezer(t *testing.T) (*v2Freezer, v1alpha1.BundleReference) {
	t.Helper()
	a, err := bundletest.V2(bundletest.V2Options{SharedIDs: true})
	if err != nil {
		t.Fatal(err)
	}
	d, payload, err := bundle.Unpack(a.Layer)
	if err != nil {
		t.Fatal(err)
	}
	return &v2Freezer{d: d, payload: payload}, v1alpha1.BundleReference{Name: d.Name, Digest: a.ManifestDigest}
}

// Each named baseline of the same content is its own catalog identity,
// read and cached by digest and baseline; content whose baseline is not
// named or not declared resolves nothing.
func TestContentBaselinesNamedBaselines(t *testing.T) {
	fr, ref := newV2Freezer(t)
	root, _ := filepath.Abs("../..")
	c := &ContentBaselines{Freezer: fr, Scratch: t.TempDir(), ContentRoot: root}
	got := map[string]*attachments.Baseline{}
	for range 2 {
		for _, name := range []string{bundletest.V2Custom, bundletest.V2CCM} {
			b, err := c.Baseline(context.Background(), ref, name)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if b.Name != name || !b.Controls[bundletest.V2SharedControl]["lab-1_smt"] {
				t.Fatalf("%s: baseline %+v", name, b)
			}
			got[name] = b
		}
	}
	if fr.calls != 2 {
		t.Fatalf("froze %d times, want 2 (one per baseline, then cached)", fr.calls)
	}
	if got[bundletest.V2Custom].CatalogDigest == got[bundletest.V2CCM].CatalogDigest {
		t.Fatal("two baselines share a catalog identity")
	}
	for _, name := range []string{"", "nist"} {
		if _, err := c.Baseline(context.Background(), ref, name); err == nil {
			t.Fatalf("baseline %q resolved", name)
		}
	}
}

// Switching the profile's baseline never carries an association over by
// control ID: it is pending while the binding still enforces the earlier
// baseline, mismatched against the new baseline's resolved catalog, and
// valid again only when the binding resolves its own baseline again.
func TestAttachmentAssociationsAcrossBaselineSwitch(t *testing.T) {
	digest := vendoredDigest(t)
	b := resolvedBinding("a", "uid-a", 1, digest)
	b.Status.Profile.Baseline = bundletest.V2Custom
	f := newAttachmentFixture(t, b)
	ctx := context.Background()
	p := &v1alpha1.ComplianceProfile{}
	if err := f.c.Get(ctx, client.ObjectKey{Name: "baseline"}, p); err != nil {
		t.Fatal(err)
	}
	p.Spec.Baseline = bundletest.V2Custom
	if err := f.c.Update(ctx, p); err != nil {
		t.Fatal(err)
	}
	customCatalog := "sha256:" + strings.Repeat("1", 64)
	ccmCatalog := "sha256:" + strings.Repeat("2", 64)
	lab1 := map[string]map[string]bool{bundletest.V2SharedControl: {"lab-1_smt": true}}
	f.r.Baselines = digestBaselines{
		digest + "#" + bundletest.V2Custom: {Name: bundletest.V2Custom, CatalogDigest: customCatalog, Controls: lab1},
		digest + "#" + bundletest.V2CCM:    {Name: bundletest.V2CCM, CatalogDigest: ccmCatalog, Controls: lab1},
	}
	f.catalog = customCatalog
	f.create("dc", f.association("a", "uid-a", v1alpha1.AttachmentControl{ID: bundletest.V2SharedControl}))
	_, a := f.reconcile("dc")
	wantAssociations(t, a, metav1.ConditionTrue, "Valid", "Valid")
	if s := a.Status.Associations[0]; s.ObservedCatalogDigest != customCatalog || !strings.Contains(s.Message, "baseline "+bundletest.V2Custom) {
		t.Fatalf("association %+v", s)
	}

	switchTo := func(name string, gen int64) {
		t.Helper()
		p := &v1alpha1.ComplianceProfile{}
		if err := f.c.Get(ctx, client.ObjectKey{Name: "baseline"}, p); err != nil {
			t.Fatal(err)
		}
		p.Spec.Baseline, p.Generation = name, gen
		if err := f.c.Update(ctx, p); err != nil {
			t.Fatal(err)
		}
		_, a = f.reconcile("dc")
		wantAssociations(t, a, metav1.ConditionUnknown, "Pending", v1alpha1.ReasonBindingUnresolved)
		bb := &v1alpha1.ComplianceBinding{}
		if err := f.c.Get(ctx, client.ObjectKey{Name: "a"}, bb); err != nil {
			t.Fatal(err)
		}
		bb.Status.Profile.Generation, bb.Status.Profile.Baseline = gen, name
		if err := f.c.Status().Update(ctx, bb); err != nil {
			t.Fatal(err)
		}
		_, a = f.reconcile("dc")
	}
	switchTo(bundletest.V2CCM, 2)
	wantAssociations(t, a, metav1.ConditionFalse, "Mismatched", v1alpha1.ReasonCatalogMismatch)
	switchTo(bundletest.V2Custom, 3)
	wantAssociations(t, a, metav1.ConditionTrue, "Valid", "Valid")
}

// A baseline switch changes a binding's coverage inputs, so the report of
// the earlier baseline is no longer current (ScopeChanged); a profile
// without a baseline keeps its earlier inputs digest.
func TestCoverageInputsFollowTheBaseline(t *testing.T) {
	b := resolvedBinding("a", "uid-a", 1, vendoredDigest(t))
	p := baselineProfile(vendoredDigest(t))
	p.Spec.Baseline = "" // a profile without a baseline
	var c collector.CaptureV2
	plain := currentCoverageInputs(b, c, p)
	sel := coverage.Selection{Bundle: p.Spec.Bundle, Policies: []coverage.SelectedPolicy{{Name: "p"}}}
	if plain != coverage.InputsDigest(string(b.UID), nil, &sel) {
		t.Fatal("the inputs digest of a profile without a baseline changed")
	}
	p.Spec.Baseline = bundletest.V2Custom
	custom := currentCoverageInputs(b, c, p)
	p.Spec.Baseline = bundletest.V2CCM
	if ccm := currentCoverageInputs(b, c, p); custom == plain || ccm == custom {
		t.Fatal("the coverage inputs ignore the baseline")
	}
}

// status.profile.baseline is controller-observed state (owner decision
// 2026-12-24): only the binding's current resolution authorizes an
// association, against the resolved baseline's qualified identity (bundle
// digest, baseline name and resolved catalog digest), never its name or
// control IDs alone. A missing or stale status keeps it Pending; once the
// binding resolves a switch, it is Valid or Mismatched.
func TestAttachmentBaselineStatusAuthorizesOnlyCurrentResolution(t *testing.T) {
	digest := vendoredDigest(t)
	newDigest := "sha256:" + strings.Repeat("3", 64)
	b := resolvedBinding("a", "uid-a", 1, digest)
	b.Status.Profile.Baseline = bundletest.V2Custom
	ccmProfile := baselineProfile(digest)
	ccmProfile.Name, ccmProfile.UID, ccmProfile.Spec.Baseline = "ccm", "ccm-uid", bundletest.V2CCM
	f := newAttachmentFixture(t, b, ccmProfile)
	ctx := context.Background()
	profile := func(name string) *v1alpha1.ComplianceProfile {
		t.Helper()
		p := &v1alpha1.ComplianceProfile{}
		if err := f.c.Get(ctx, client.ObjectKey{Name: name}, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	binding := func() *v1alpha1.ComplianceBinding {
		t.Helper()
		bb := &v1alpha1.ComplianceBinding{}
		if err := f.c.Get(ctx, client.ObjectKey{Name: "a"}, bb); err != nil {
			t.Fatal(err)
		}
		return bb
	}
	setStatus := func(mutate func(*v1alpha1.ComplianceBinding)) {
		t.Helper()
		bb := binding()
		mutate(bb)
		if err := f.c.Status().Update(ctx, bb); err != nil {
			t.Fatal(err)
		}
	}
	// resolve records what the binding controller writes once it resolves
	// its profile reference.
	resolve := func() {
		t.Helper()
		setStatus(func(bb *v1alpha1.ComplianceBinding) {
			p := profile(bb.Spec.ProfileRef.Name)
			bb.Status.Profile = &v1alpha1.ResolvedProfile{Name: p.Name, UID: p.UID, Generation: p.Generation, BundleDigest: p.Spec.Bundle.Digest, Baseline: p.Spec.Baseline}
		})
	}
	editProfile := func(mutate func(*v1alpha1.ComplianceProfile)) {
		t.Helper()
		p := profile("baseline")
		mutate(p)
		p.Generation++
		if err := f.c.Update(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	want := func(step string, cond metav1.ConditionStatus, state, reason string) {
		t.Helper()
		_, a := f.reconcile("dc")
		t.Run(step, func(t *testing.T) { wantAssociations(t, a, cond, state, reason) })
	}
	editProfile(func(p *v1alpha1.ComplianceProfile) { p.Spec.Baseline = bundletest.V2Custom })
	resolve()

	customCatalog := "sha256:" + strings.Repeat("1", 64)
	ccmCatalog := "sha256:" + strings.Repeat("2", 64)
	changedCatalog := "sha256:" + strings.Repeat("4", 64)
	lab1 := map[string]map[string]bool{bundletest.V2SharedControl: {"lab-1_smt": true}}
	f.r.Baselines = digestBaselines{
		digest + "#" + bundletest.V2Custom: {Name: bundletest.V2Custom, CatalogDigest: customCatalog, Controls: lab1},
		// Overlapping control IDs in another baseline of the same content.
		digest + "#" + bundletest.V2CCM: {Name: bundletest.V2CCM, CatalogDigest: ccmCatalog, Controls: lab1},
		// The same baseline name and control IDs in other content, whose
		// resolved catalog digest changed.
		newDigest + "#" + bundletest.V2Custom: {Name: bundletest.V2Custom, CatalogDigest: changedCatalog, Controls: lab1},
	}
	f.catalog = customCatalog
	f.create("dc", f.association("a", "uid-a", v1alpha1.AttachmentControl{ID: bundletest.V2SharedControl, Statements: []string{"lab-1_smt"}}))
	want("resolved", metav1.ConditionTrue, "Valid", "Valid")

	// Missing status: a binding status without the baseline its profile
	// selects (for example written before the field existed), or without a
	// resolved profile, authorizes nothing.
	setStatus(func(bb *v1alpha1.ComplianceBinding) { bb.Status.Profile.Baseline = "" })
	want("missing status baseline", metav1.ConditionUnknown, "Pending", v1alpha1.ReasonBindingUnresolved)
	setStatus(func(bb *v1alpha1.ComplianceBinding) { bb.Status.Profile = nil })
	want("missing status profile", metav1.ConditionUnknown, "Pending", v1alpha1.ReasonBindingUnresolved)
	resolve()
	want("resolved again", metav1.ConditionTrue, "Valid", "Valid")

	// Same-name baseline whose catalog digest changes: Pending while the
	// binding still records the earlier content, then Mismatched although
	// the name and the control IDs are the same.
	editProfile(func(p *v1alpha1.ComplianceProfile) { p.Spec.Bundle.Digest = newDigest })
	want("same name, unresolved new content", metav1.ConditionUnknown, "Pending", v1alpha1.ReasonBindingUnresolved)
	resolve()
	want("same name, changed catalog", metav1.ConditionFalse, "Mismatched", v1alpha1.ReasonCatalogMismatch)
	editProfile(func(p *v1alpha1.ComplianceProfile) { p.Spec.Bundle.Digest = digest })
	want("back to the earlier content, unresolved", metav1.ConditionUnknown, "Pending", v1alpha1.ReasonBindingUnresolved)
	resolve()
	want("back to the earlier content", metav1.ConditionTrue, "Valid", "Valid")

	// Stale status: the binding switches to a profile of another baseline
	// with overlapping control IDs. Its status still names the earlier
	// profile, which authorizes nothing; once the binding resolves the
	// switch, the association is validated against the new baseline.
	bb := binding()
	bb.Spec.ProfileRef.Name = "ccm"
	if err := f.c.Update(ctx, bb); err != nil {
		t.Fatal(err)
	}
	want("profile switch, unresolved", metav1.ConditionUnknown, "Pending", v1alpha1.ReasonBindingUnresolved)
	resolve()
	want("profile switch, overlapping IDs", metav1.ConditionFalse, "Mismatched", v1alpha1.ReasonCatalogMismatch)
	bb = binding()
	bb.Spec.ProfileRef.Name = "baseline"
	if err := f.c.Update(ctx, bb); err != nil {
		t.Fatal(err)
	}
	want("profile switch back, unresolved", metav1.ConditionUnknown, "Pending", v1alpha1.ReasonBindingUnresolved)
	resolve()
	want("profile switch back", metav1.ConditionTrue, "Valid", "Valid")

	// A content source answer for another baseline, or without a catalog
	// identity, is not the qualified baseline: nothing is authorized.
	f.r.Baselines = digestBaselines{digest + "#" + bundletest.V2Custom: {Name: bundletest.V2CCM, CatalogDigest: customCatalog, Controls: lab1}}
	want("source answers another baseline", metav1.ConditionUnknown, "Pending", v1alpha1.ReasonBaselineUnavailable)
	f.r.Baselines = digestBaselines{digest + "#" + bundletest.V2Custom: {Name: bundletest.V2Custom, Controls: lab1}}
	want("source answers no catalog identity", metav1.ConditionUnknown, "Pending", v1alpha1.ReasonBaselineUnavailable)
}
