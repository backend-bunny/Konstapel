package stack_test

// Owner decision 2026-11-28 (add-assessment-provider-contract Decision 8,
// option a), counted through the real stack: registered contracts are
// judged during selection and never in the acceptance key, so registration
// changes verify, fetch and accept nothing again, while the binding on the
// registered contract becomes unavailable and recovers.

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/bundle/internal/provfixture"
	"github.com/backend-bunny/Konstapel/internal/bundle/stack"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/external/externaltest"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

func TestRegistrationChangesDoNotReverifyBundles(t *testing.T) {
	key, err := bundletest.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	kyv, err := bundletest.Official(stack.RepoRoot, bundletest.OfficialOptions{V2: true, Version: "0.1.0"})
	if err != nil {
		t.Fatal(err)
	}
	i := strings.LastIndex(externaltest.CheckKindName, "/")
	rep, err := bundletest.Reporting(stack.RepoRoot, bundletest.ReportingOptions{V2: true, Contract: externaltest.Provider + "/v1",
		APIVersion: externaltest.CheckKindName[:i], Kind: externaltest.CheckKindName[i+1:],
		Source: bundle.Source{Repository: provfixture.SourceRepository, Revision: strings.Repeat("f", 40)}})
	if err != nil {
		t.Fatal(err)
	}
	kyvRes, err := key.Result(kyv, upgradeRepo, provfixture.Builder, builderRevision)
	if err != nil {
		t.Fatal(err)
	}
	repRes, err := key.Result(rep, reportingRepo, provfixture.Builder, builderRevision)
	if err != nil {
		t.Fatal(err)
	}

	c := fake.NewClientBuilder().WithScheme(stack.SchemeForTests()).WithObjects(pubKeySecret("publisher", key.PublicKey)).Build()
	f := &multiFetcher{}
	f.serve(upgradeRepo, kyvRes)
	f.serve(reportingRepo, repRes)
	var attempts atomic.Int64
	w := &stack.World{T: t, Client: c, Opts: stack.Options{SourcesConfigMap: stack.TestConfigMap, Namespace: stack.TestNamespace,
		CacheDir: t.TempDir() + "/cache", ControllerVersion: stack.ControllerVersion}}
	w.Deps = stack.WithTestClock(stack.WithTestFetcher(stack.Deps{APIReader: c, Config: c, Providers: installed.Registry().Contracts(),
		RegisteredProviders: true, ObserveResolution: func(error, time.Duration) { attempts.Add(1) }}, f), func() time.Time { return stack.TestT0 })
	rule := func(name, repo string) bundle.BundleSource {
		return bundle.BundleSource{Name: name, Repository: repo,
			Publisher: bundle.Publisher{Type: bundle.SignerPublicKey, PublicKey: &bundle.ObjectRef{Kind: bundle.KindSecret, Name: "publisher"},
				KeyFingerprint: key.Fingerprint, Provenance: bundle.ProvenanceRule{SourceRepository: provfixture.SourceRepository, Builder: provfixture.Builder}}}
	}
	w.SetSources(rule(kyv.Descriptor.Name, upgradeRepo), rule(rep.Descriptor.Name, reportingRepo))
	w.Open()
	ctx := context.Background()
	compat, err := w.Stack.Compatibility.Revision()
	if err != nil {
		t.Fatal(err)
	}

	// content reads both bundles as every binding resolution does.
	content := func() []targeting.Bundle {
		t.Helper()
		var out []targeting.Bundle
		for _, a := range []*bundle.Archive{kyv, rep} {
			got, err := w.Stack.Content.Content(ctx, ref(a))
			if err != nil {
				t.Fatalf("%s: %v", a.Descriptor.Name, err)
			}
			out = append(out, got.Bundle)
		}
		return out
	}
	bundles := content()
	if attempts.Load() != 2 || len(f.take()) != 2 || w.Stack.Acceptances.Len() != 2 {
		t.Fatalf("first resolution: %d attempts, %d acceptances", attempts.Load(), w.Stack.Acceptances.Len())
	}
	if bundles[1].Provider != externaltest.Provider+"/v1" || bundles[1].Policies[0].Kind != externaltest.CheckKindName ||
		bundles[1].Policies[0].Scope != targeting.ScopeNamespaced {
		t.Fatalf("reporting content %+v", bundles[1])
	}

	in := targeting.Input{Cluster: "kube-system:c", Bundles: bundles, Namespaces: []targeting.Namespace{{Name: "ns", UID: "ns-uid"}}}
	for i, a := range []*bundle.Archive{kyv, rep} {
		name := []string{"kyverno", "reporting"}[i]
		p := v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID("p-" + name), Generation: 1},
			Spec: v1alpha1.ComplianceProfileSpec{Bundle: ref(a), Baseline: stack.BaselineFor(ref(a)), Policies: []v1alpha1.ProfilePolicy{{Name: a.Descriptor.Policies[0].Name}}}}
		in.Profiles = append(in.Profiles, p)
		in.Bindings = append(in.Bindings, v1alpha1.ComplianceBinding{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID("b-" + name), Generation: 1},
			Spec: v1alpha1.ComplianceBindingSpec{ProfileRef: v1alpha1.ProfileReference{Name: name}, NamespaceSelector: &v1alpha1.NamespaceSelector{}, Mode: v1alpha1.ModeAudit}})
	}

	now := stack.TestT0
	ready := func(mutate ...func(*v1alpha1.AssessmentProvider)) []v1alpha1.AssessmentProvider {
		ap := externaltest.Registration("reporting", mutate...)
		ap.Status = external.Status(ap, external.Observation{Generation: ap.Generation, At: now.Add(-time.Minute)}, nil)
		return []v1alpha1.AssessmentProvider{*ap}
	}
	disabled := func(ap *v1alpha1.AssessmentProvider) { ap.Spec.NewRequests = v1alpha1.ProviderNewRequestsDisabled }
	for _, step := range []struct {
		name      string
		regs      []v1alpha1.AssessmentProvider
		available bool
	}{
		{"registered and ready", ready(), true},
		{"disabled", ready(disabled), false},
		{"removed", nil, false},
		{"re-registered, not yet probed", []v1alpha1.AssessmentProvider{*externaltest.Registration("reporting")}, false},
		{"ready again", ready(), true},
	} {
		t.Run(step.name, func(t *testing.T) {
			cat, err := external.NewCatalog(external.CatalogOptions{BuiltIn: installed.Registry(), External: true, Registrations: step.regs, Now: now})
			if err != nil {
				t.Fatal(err)
			}
			in.Bundles = content() // every resolution reads content again
			in.Selector = cat.TargetingSelector()
			res := targeting.Resolve(in)
			kb, rb := res.Bindings[0], res.Bindings[1]
			if len(kb.Errors) > 0 || len(kb.Contributions) != 1 || kb.ReportingOnly || kb.Registered {
				t.Fatalf("the Kyverno binding changed: %+v", kb)
			}
			switch {
			case step.available && (len(rb.Errors) > 0 || len(rb.Contributions) != 1 || !rb.ReportingOnly || !rb.Registered):
				t.Fatalf("reporting binding not resolved: %+v", rb)
			case !step.available && (len(rb.Contributions) > 0 || len(rb.Errors) == 0 || rb.Errors[0].Reason != targeting.ReasonContentUnavailable):
				t.Fatalf("reporting binding not unavailable: %+v", rb)
			}
			// Nothing was verified, fetched or accepted again, and the
			// acceptance key's compatibility component did not move.
			if attempts.Load() != 2 || len(f.take()) != 0 || w.Stack.Acceptances.Len() != 2 {
				t.Fatalf("a registration change re-verified: %d attempts, %d acceptances", attempts.Load(), w.Stack.Acceptances.Len())
			}
			if r, err := w.Stack.Compatibility.Revision(); err != nil || r != compat {
				t.Fatalf("compatibility revision moved: %s %v", r, err)
			}
		})
	}

	// A trust change still invalidates: re-reading after the rule's key
	// changes is a new resolution attempt.
	w.SetSources(rule(kyv.Descriptor.Name, upgradeRepo), func() bundle.BundleSource {
		s := rule(rep.Descriptor.Name, reportingRepo)
		s.Publisher.KeyFingerprint = "sha256:" + strings.Repeat("0", 64)
		return s
	}())
	w.Sync()
	if _, err := w.Stack.Content.Content(ctx, ref(rep)); err == nil {
		t.Fatal("content was served under a changed trust rule")
	}
	if attempts.Load() == 2 {
		t.Fatal("a trust change did not cause a new resolution attempt")
	}
}
