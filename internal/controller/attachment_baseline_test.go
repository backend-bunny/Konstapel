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
