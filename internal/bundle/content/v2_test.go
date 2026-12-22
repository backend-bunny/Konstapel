package content

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/bundle/cache"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// v2World stores archives in a real cache with the default content check
// (bundle.ValidateContentDir with the registered baseline verifier).
func v2World(t *testing.T) *craftedWorld {
	t.Helper()
	c, err := cache.Open(t.TempDir(), cache.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	w := &craftedWorld{cache: c, r: &fakeResolver{c: c}}
	if w.oci, err = New(Config{Resolver: w.r, Entries: c}); err != nil {
		t.Fatal(err)
	}
	return w
}

func v2Archive(t *testing.T, o bundletest.V2Options) *bundle.Archive {
	t.Helper()
	a, err := bundletest.V2(o)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// The runtime reads format v2 content with its verified baselines: each
// named baseline with the policies it maps, and the parameter contract.
func TestFormatV2Content(t *testing.T) {
	t.Parallel()
	w := v2World(t)
	a := v2Archive(t, bundletest.V2Options{TeamSchema: true})
	if _, err := w.cache.Put(context.Background(), a.Manifest, a.Layer); err != nil {
		t.Fatalf("cache refused valid v2 content: %v", err)
	}
	c, err := w.oci.Content(context.Background(), refOf(a))
	if err != nil {
		t.Fatal(err)
	}
	noLeases(t, w.cache)
	want := []targeting.BundleBaseline{
		{Name: bundletest.V2Custom, Policies: []string{bundletest.V2OwnerPolicy, bundletest.V2TeamPolicy}},
		{Name: bundletest.V2CCM, Policies: []string{bundletest.V2TeamPolicy}},
	}
	if !equalBaselines(c.Bundle.Baselines, want) {
		t.Fatalf("baselines %+v, want %+v", c.Bundle.Baselines, want)
	}
	for _, bp := range c.Bundle.Policies {
		src := c.Policies[bp.Name]
		if src.ParameterContract != bundle.ParameterContractV1 || bp.Parameters || len(bp.ParameterTypes) > 0 {
			t.Errorf("%s: contract %q, typed %t %v", bp.Name, src.ParameterContract, bp.Parameters, bp.ParameterTypes)
		}
		if bp.GenericParameters != (bp.Name == bundletest.V2TeamPolicy) {
			t.Errorf("%s: GenericParameters %t", bp.Name, bp.GenericParameters)
		}
	}

	// The memo serves copies: a caller cannot change the next result.
	c.Bundle.Baselines[0].Policies[0] = "changed"
	again, err := w.oci.Content(context.Background(), refOf(a))
	if err != nil {
		t.Fatal(err)
	}
	if !equalBaselines(again.Bundle.Baselines, want) {
		t.Fatalf("second read %+v", again.Bundle.Baselines)
	}

	// Through the resolver: ccm does not map the owner policy.
	p := profile("p", refOf(a), v1alpha1.ProfilePolicy{Name: bundletest.V2OwnerPolicy})
	p.Spec.Baseline = bundletest.V2CCM
	r := targeting.Resolve(targeting.Input{Cluster: "c", Bundles: []targeting.Bundle{again.Bundle}, Profiles: []v1alpha1.ComplianceProfile{p},
		Bindings: []v1alpha1.ComplianceBinding{binding("b", "p")}, Namespaces: []targeting.Namespace{{Name: "n", UID: "uid-n"}}})
	if errs := r.Bindings[0].Errors; len(errs) != 1 || !strings.Contains(errs[0].Message, `no mapping in baseline "ccm"`) {
		t.Fatalf("errors %+v", errs)
	}
	p.Spec.Baseline = bundletest.V2Custom
	r = targeting.Resolve(targeting.Input{Cluster: "c", Bundles: []targeting.Bundle{again.Bundle}, Profiles: []v1alpha1.ComplianceProfile{p},
		Bindings: []v1alpha1.ComplianceBinding{binding("b", "p")}, Namespaces: []targeting.Namespace{{Name: "n", UID: "uid-n"}}})
	if br := r.Bindings[0]; len(br.Errors) != 0 || len(br.Contributions) != 1 {
		t.Fatalf("custom: errors %+v contributions %d", br.Errors, len(br.Contributions))
	}
}

func equalBaselines(a, b []targeting.BundleBaseline) bool {
	return slices.EqualFunc(a, b, func(x, y targeting.BundleBaseline) bool {
		return x.Name == y.Name && slices.Equal(x.Policies, y.Policies)
	})
}

// The cache refuses v2 content whose baselines do not verify, and a
// manifest whose artifact type is not that of its descriptor format.
func TestFormatV2Refusals(t *testing.T) {
	t.Parallel()
	w := v2World(t)
	tampered := v2Archive(t, bundletest.V2Options{Version: "0.1.1", Mutate: func(files map[string][]byte, _ *bundle.Descriptor) {
		p := "content/baselines/custom/resolved-catalog.json"
		files[p] = bytes.Replace(files[p], []byte("Control lab-2"), []byte("Control LAB-2"), 1)
	}})
	if _, err := w.cache.Put(context.Background(), tampered.Manifest, tampered.Layer); !errors.Is(err, cache.ErrContent) ||
		!strings.Contains(err.Error(), "is not the catalog of its resolution record") {
		t.Fatalf("tampered baseline: %v", err)
	}

	a := v2Archive(t, bundletest.V2Options{Version: "0.1.2"})
	v1Type := bytes.Replace(a.Manifest, []byte(bundle.ArtifactTypeV2), []byte(bundle.ArtifactType), 1)
	if _, err := w.cache.Put(context.Background(), v1Type, a.Layer); !errors.Is(err, cache.ErrMalformed) ||
		!strings.Contains(err.Error(), "does not match descriptor format") {
		t.Fatalf("v1 manifest with a v2 descriptor: %v", err)
	}

	// A v1 bundle under a v2 manifest is refused the same way.
	v1 := build(t, crafted{version: "0.3.0"})
	v2Type := bytes.Replace(v1.Manifest, []byte(bundle.ArtifactType), []byte(bundle.ArtifactTypeV2), 1)
	cw := newCraftedWorld(t, nil)
	if _, err := cw.cache.Put(context.Background(), v2Type, v1.Layer); !errors.Is(err, cache.ErrMalformed) {
		t.Fatalf("v2 manifest with a v1 descriptor: %v", err)
	}
}

// Assessments freeze format v2 content as frozenVersion 2 (task 4.3 of
// enable-independent-bundle-authoring): the copy holds the named baselines
// with their closure and the parameter schemas, and reads back verified.
// Format v1 content stays frozenVersion 1.
func TestFreezeFormatV2(t *testing.T) {
	t.Parallel()
	w := v2World(t)
	a := v2Archive(t, bundletest.V2Options{TeamSchema: true})
	if _, err := w.cache.Put(context.Background(), a.Manifest, a.Layer); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "frozen")
	f, err := w.oci.Freeze(context.Background(), refOf(a), dir)
	if err != nil {
		t.Fatal(err)
	}
	noLeases(t, w.cache)
	if f.Identity.FrozenVersion != bundle.FrozenVersionV2 || f.Descriptor.Format != bundle.FormatV2 {
		t.Fatalf("frozen v2 content: frozenVersion %d, format %s", f.Identity.FrozenVersion, f.Descriptor.Format)
	}
	again, err := bundle.ReadFrozen(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(again.Identity, f.Identity) {
		t.Fatalf("read back %+v, froze %+v", again.Identity, f.Identity)
	}
	for _, b := range f.Descriptor.Baselines {
		for _, p := range append([]string{b.Profile, b.Catalog, b.Resolution}, b.Mappings...) {
			if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(p))); err != nil {
				t.Errorf("baseline %s: the frozen copy lacks %s: %v", b.Name, p, err)
			}
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "content/schemas/team.json")); err != nil {
		t.Errorf("the frozen copy lacks the parameter schema: %v", err)
	}
	// A second freeze into the same directory is refused, never replaced.
	if _, err := w.oci.Freeze(context.Background(), refOf(a), dir); err == nil {
		t.Fatal("an existing frozen copy was replaced")
	}
	noLeases(t, w.cache)
}

// Effective parameters (task 3.3) through the real content source, the
// installed provider selection and the resolver: the policy with a schema
// under the generic contract is delivered with the profile values and the
// schema defaults, and renders them; invalid values reject that policy only.
func TestFormatV2EffectiveParameters(t *testing.T) {
	t.Parallel()
	w := v2World(t)
	a := v2Archive(t, bundletest.V2Options{TeamSchema: true})
	if _, err := w.cache.Put(context.Background(), a.Manifest, a.Layer); err != nil {
		t.Fatal(err)
	}
	c, err := w.oci.Content(context.Background(), refOf(a))
	if err != nil {
		t.Fatal(err)
	}
	for _, bp := range c.Bundle.Policies {
		src := c.Policies[bp.Name]
		if bp.Name != bundletest.V2TeamPolicy {
			if bp.ParameterContract != "" || bp.ParameterSchema != nil {
				t.Errorf("%s: contract %q schema %s", bp.Name, bp.ParameterContract, bp.ParameterSchema)
			}
			continue
		}
		if bp.ParameterContract != bundle.ParameterContractV1 || !bytes.Equal(bp.ParameterSchema, src.ParameterSchema) {
			t.Fatalf("%s: the resolver does not get the verified schema: %q %s", bp.Name, bp.ParameterContract, bp.ParameterSchema)
		}
	}
	resolve := func(params string) targeting.BindingResult {
		pol := v1alpha1.ProfilePolicy{Name: bundletest.V2TeamPolicy}
		if params != "" {
			pol.Parameters = &apiextensionsv1.JSON{Raw: []byte(params)}
		}
		p := profile("p", refOf(a), pol, v1alpha1.ProfilePolicy{Name: bundletest.V2OwnerPolicy})
		p.Spec.Baseline = bundletest.V2Custom
		return targeting.Resolve(targeting.Input{Cluster: "c", Bundles: []targeting.Bundle{c.Bundle}, Profiles: []v1alpha1.ComplianceProfile{p},
			Bindings: []v1alpha1.ComplianceBinding{binding("b", "p")}, Namespaces: []targeting.Namespace{{Name: "n", UID: "uid-n"}},
			Selector: installed.Registry().TargetingSelector()}).Bindings[0]
	}
	for params, want := range map[string]string{"": `{"team":"platform"}`, `{"team":"payments"}`: `{"team":"payments"}`} {
		br := resolve(params)
		if len(br.Errors) != 0 || len(br.Contributions) != 2 {
			t.Fatalf("%q: errors %+v contributions %d", params, br.Errors, len(br.Contributions))
		}
		for _, ct := range br.Contributions {
			if ct.Baseline != bundletest.V2Custom {
				t.Errorf("%s: baseline %q", ct.Policy, ct.Baseline)
			}
			obj, err := targeting.Render(ct, c.Policies[ct.Policy])
			if err != nil {
				t.Fatalf("%s: %v", ct.Policy, err)
			}
			if ct.Policy != bundletest.V2TeamPolicy {
				if len(ct.Parameters) != 0 {
					t.Errorf("%s: parameters %s", ct.Policy, ct.Parameters)
				}
				continue
			}
			if string(ct.Parameters) != want || obj.GetAnnotations()[targeting.AnnotationParameters] != want {
				t.Errorf("%q: effective %s, want %s", params, ct.Parameters, want)
			}
		}
	}
	br := resolve(`{"team":1}`)
	if len(br.Contributions) != 1 || len(br.Errors) != 1 || br.Errors[0].Policy != bundletest.V2TeamPolicy || !strings.Contains(br.Errors[0].Message, "/team") {
		t.Fatalf("invalid value: contributions %d errors %+v", len(br.Contributions), br.Errors)
	}
}
