package installed_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// stated is in as verified OCI content states it: the Kyverno contract and
// each policy's kind (a ValidatingPolicy, or another kind for a policy the
// content reports Unsupported).
func stated(in targeting.Input) targeting.Input {
	out := in
	out.Bundles = nil
	for _, b := range in.Bundles {
		b.Provider = kyverno.Contract
		b.Policies = append([]targeting.BundlePolicy(nil), b.Policies...)
		for i := range b.Policies {
			b.Policies[i].Kind = kyverno.CheckKind
			if b.Policies[i].Scope == targeting.ScopeUnsupported {
				b.Policies[i].Kind = provider.KindOf("kyverno.io/v1", "ClusterPolicy")
			}
		}
		out.Bundles = append(out.Bundles, b)
	}
	return out
}

// Connecting Registry.Select to the resolver (6.3) changes no Kyverno
// result: over the resolver fixtures and the provider-owned matrix, the
// resolution with the production registry's selection and content that
// states its provider and kinds equals today's resolution exactly,
// messages included, and never reports reporting-only delivery. A registry
// that also installs the Trivy descriptor (add-trivy-vulnerability-assessment
// 2.1, not yet in installed.Registry()) gives the same Kyverno results.
func TestSelectionKeepsKyvernoResolverResults(t *testing.T) {
	withTrivy, err := provider.New(installed.Default, kyverno.Descriptor(), trivy.Descriptor())
	if err != nil {
		t.Fatal(err)
	}
	selectors := map[string]targeting.ProviderSelector{
		"production":           installed.Registry().TargetingSelector(),
		"production and Trivy": withTrivy.TargetingSelector(),
	}
	same := func(name string, in targeting.Input) {
		t.Helper()
		want := targeting.Resolve(in)
		for registry, sel := range selectors {
			with := stated(in)
			with.Selector = sel
			got := targeting.Resolve(with)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s (%s): with selection\n%+v\nwithout\n%+v", name, registry, got, want)
			}
			for _, b := range got.Bindings {
				if b.ReportingOnly || b.Registered {
					t.Errorf("%s (%s): %s is reporting-only or registered", name, registry, b.Binding.Name)
				}
			}
		}
	}
	files, err := filepath.Glob(filepath.Join(repoRoot(t), "testdata/targeting/resolver/*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no resolver fixtures: %v", err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var fx struct {
			Input struct {
				Cluster    string                       `json:"cluster"`
				Bundles    []targeting.Bundle           `json:"bundles"`
				Profiles   []v1alpha1.ComplianceProfile `json:"profiles"`
				Bindings   []v1alpha1.ComplianceBinding `json:"bindings"`
				Namespaces []targeting.Namespace        `json:"namespaces"`
			} `json:"input"`
		}
		if err := yaml.Unmarshal(raw, &fx); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		same(filepath.Base(f), targeting.Input{Cluster: fx.Input.Cluster, Bundles: fx.Input.Bundles, Profiles: fx.Input.Profiles, Bindings: fx.Input.Bindings, Namespaces: fx.Input.Namespaces})
	}
	n := 0
	for _, mode := range []v1alpha1.EnforcementMode{v1alpha1.ModeAudit, v1alpha1.ModeDeny, "Enforce"} {
		for _, scope := range []targeting.PolicyScope{targeting.ScopeNamespaced, targeting.ScopeCluster, targeting.ScopeUnsupported} {
			for _, rendered := range []bool{false, true} {
				for _, p := range []string{"", "{}", "null", `{"allowed":["NET_RAW"]}`} {
					same(strings.Join([]string{string(mode), string(scope), p}, "/"), matrixInput(mode, scope, rendered, p))
					n++
				}
			}
		}
	}
	if n != 72 {
		t.Fatalf("compared %d", n)
	}
}

// Content naming a contract the registry does not install never resolves:
// the selection rejects the binding with the existing reason for an
// unavailable provider contract (ContentUnavailable).
func TestSelectionRejectsUnknownContracts(t *testing.T) {
	in := stated(matrixInput(v1alpha1.ModeAudit, targeting.ScopeNamespaced, false, ""))
	for _, contract := range []string{"konstapel-kyverno/v2", "trivy/v1"} {
		in.Bundles[0].Provider = contract
		in.Selector = installed.Registry().TargetingSelector()
		br := targeting.Resolve(in).Bindings[0]
		if len(br.Contributions) != 0 || len(br.Errors) == 0 || br.Errors[0].Reason != targeting.ReasonContentUnavailable || br.Errors[0].Policy != "" {
			t.Errorf("%s: %+v", contract, br)
		}
	}
}
