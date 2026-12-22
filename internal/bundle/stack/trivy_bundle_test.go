package stack_test

// The unreleased Trivy check bundle (add-trivy-vulnerability-assessment task
// 5.4) through the same consumer stack as every other signed bundle, with a
// disposable test key (no real key, no registry, nothing published): it is
// refused under the production providers, which do not register
// konstapel-trivy/v1, and served as verified reporting-only content where a
// registry holds trivy.Descriptor(). No Trivy-specific path exists in the stack.

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/bundle/internal/provfixture"
	"github.com/backend-bunny/Konstapel/internal/bundle/registry"
	"github.com/backend-bunny/Konstapel/internal/bundle/resolve"
	"github.com/backend-bunny/Konstapel/internal/bundle/stack"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// testOnlyMinimum is never a real release number.
const testOnlyMinimum = "1.2.3"

func trivyArchive(t *testing.T) *bundle.Archive {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(stack.RepoRoot, "bundles", "konstapel-trivy-image-checks", "definition.unreleased.json"))
	if err != nil {
		t.Fatal(err)
	}
	def, err := bundle.LoadDefinition(raw)
	if err != nil {
		t.Fatal(err)
	}
	// Test-only minimum: the real definition states none until a controller
	// release supports konstapel-trivy/v1.
	def.Compatibility.Konstapel = testOnlyMinimum
	def.Source = bundle.Source{Repository: provfixture.SourceRepository, Revision: strings.Repeat("f", 40)}
	// The publication record the shared verifier reads must name test
	// files, and the real bundle carries none until the release workflow can
	// run reporting-only fixtures (docs/policy-bundles.md, Trivy check
	// bundle). This test-only overlay adds the declarative placeholder the
	// shared reporting test helper uses; it is not part of the source bundle.
	overlay := overlayFS{fstest.MapFS{}, os.DirFS(stack.RepoRoot)}
	for _, p := range def.Policies {
		f := "tests/" + p.Name + "/fixture.yaml"
		overlay.over[f] = &fstest.MapFile{Data: []byte("check: " + p.Name + "\nexpect: pass\n")}
		def.Include = append(def.Include, bundle.Include{From: f, To: f, Role: bundle.RoleTest})
	}
	a, err := bundle.Build(def, overlay, time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// overlayFS serves over's files first, then base's.
type overlayFS struct {
	over fstest.MapFS
	base fs.FS
}

func (o overlayFS) Open(name string) (fs.File, error) {
	if f, err := o.over.Open(name); err == nil {
		return f, nil
	}
	return o.base.Open(name)
}

func newTrivyWorld(t *testing.T, key *bundletest.Signer, controller string, providers []string, res ...*registry.Result) *reportingWorld {
	t.Helper()
	c := fake.NewClientBuilder().WithScheme(stack.SchemeForTests()).WithObjects(pubKeySecret("publisher", key.PublicKey)).Build()
	f := &multiFetcher{}
	f.serve(reportingRepo, res...)
	w := &stack.World{T: t, Client: c, Opts: stack.Options{SourcesConfigMap: stack.TestConfigMap, Namespace: stack.TestNamespace,
		CacheDir: t.TempDir() + "/cache", ControllerVersion: controller}}
	deps := stack.WithTestClock(stack.WithTestFetcher(stack.Deps{APIReader: c, Config: c}, f), func() time.Time { return stack.TestT0 })
	if providers != nil {
		deps = stack.WithTestProviders(deps, providers...)
	}
	w.Deps = deps
	w.SetSources(bundle.BundleSource{Name: "konstapel-trivy-image-checks", Repository: reportingRepo,
		Publisher: bundle.Publisher{Type: bundle.SignerPublicKey, PublicKey: &bundle.ObjectRef{Kind: bundle.KindSecret, Name: "publisher"},
			KeyFingerprint: key.Fingerprint, Provenance: bundle.ProvenanceRule{SourceRepository: provfixture.SourceRepository, Builder: provfixture.Builder}}})
	w.Open()
	return &reportingWorld{World: w, key: key, fetch: f}
}

func TestTrivyBundleThroughTheStack(t *testing.T) {
	key, err := bundletest.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	other, err := bundletest.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	a := trivyArchive(t)
	ctx := context.Background()

	t.Run("refused under the production providers despite a valid signature", func(t *testing.T) {
		w := newTrivyWorld(t, key, testOnlyMinimum, nil, signed(t, key, a))
		_, err := w.Stack.Content.Content(ctx, ref(a))
		if targeting.ContentErrorClassOf(err) != targeting.ContentErrorIncompatible || !errors.Is(err, resolve.ErrIncompatible) ||
			!strings.Contains(err.Error(), trivy.Contract) {
			t.Fatalf("error %v", err)
		}
		if w.Stack.Acceptances.Len() != 0 {
			t.Fatal("refused content was accepted")
		}
	})

	t.Run("served as verified reporting-only content where Trivy is installed", func(t *testing.T) {
		w := newTrivyWorld(t, key, testOnlyMinimum, []string{kyverno.Contract, trivy.Contract}, signed(t, key, a))
		c, err := w.Stack.Content.Content(ctx, ref(a))
		if err != nil {
			t.Fatal(err)
		}
		if c.Bundle.Provider != trivy.Contract || len(c.Bundle.Policies) != 2 {
			t.Fatalf("bundle %+v", c.Bundle)
		}
		// The bundle is format v2 content: its one named baseline maps both
		// checks.
		if len(c.Bundle.Baselines) != 1 || c.Bundle.Baselines[0].Name != provfixture.Baseline ||
			!slices.Equal(c.Bundle.Baselines[0].Policies, []string{"trivy-image-scan-coverage", "trivy-image-vulnerability-exposure"}) {
			t.Fatalf("baselines %+v", c.Bundle.Baselines)
		}
		want := map[string]string{"trivy-image-scan-coverage": trivy.CoverageKind, "trivy-image-vulnerability-exposure": trivy.ExposureKind}
		for _, p := range c.Bundle.Policies {
			if p.Kind != want[p.Name] || p.Scope != targeting.ScopeNamespaced || len(c.Policies[p.Name].Resources) != 6 {
				t.Errorf("policy %+v resources %v", p, c.Policies[p.Name].Resources)
			}
			if _, err := targeting.Render(targeting.Contribution{Policy: p.Name}, c.Policies[p.Name]); err == nil {
				t.Errorf("%s rendered as an engine policy", p.Name)
			}
		}
	})

	t.Run("signature is required", func(t *testing.T) {
		w := newTrivyWorld(t, key, testOnlyMinimum, []string{kyverno.Contract, trivy.Contract}, signed(t, other, a))
		if _, err := w.Stack.Content.Content(ctx, ref(a)); targeting.ContentErrorClassOf(err) != targeting.ContentErrorUntrusted {
			t.Fatalf("content signed by an untrusted key: %v", err)
		}
	})

	t.Run("a controller older than the minimum refuses it", func(t *testing.T) {
		w := newTrivyWorld(t, key, "1.2.2", []string{kyverno.Contract, trivy.Contract}, signed(t, key, a))
		if _, err := w.Stack.Content.Content(ctx, ref(a)); targeting.ContentErrorClassOf(err) != targeting.ContentErrorIncompatible {
			t.Fatalf("error %v", err)
		}
	})
}
