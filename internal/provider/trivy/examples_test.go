package trivy_test

// Task 2.4: the dedicated Trivy Audit example and the overlapping Kyverno
// Deny plus Trivy Audit example (docs/examples/trivy) are valid against the
// generated CRDs under strict field validation, and resolve as documented
// through the shared resolver with the Trivy descriptor installed in a test
// registry. Trivy is not registered in production, so these are API-shape
// examples only; no support is claimed.

import (
	"os"
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/yaml"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/crdtest"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// loadExample validates every document against its CRD and returns the typed
// profiles and bindings.
func loadExample(t *testing.T, file string) ([]v1alpha1.ComplianceProfile, []v1alpha1.ComplianceBinding) {
	t.Helper()
	crds := crdtest.Load(t, "../../../config/crd/bases")
	raw, err := os.ReadFile("../../../docs/examples/trivy/" + file)
	if err != nil {
		t.Fatal(err)
	}
	var profiles []v1alpha1.ComplianceProfile
	var bindings []v1alpha1.ComplianceBinding
	for _, doc := range strings.Split(string(raw), "\n---\n") {
		var o map[string]any
		if err := yaml.Unmarshal([]byte(doc), &o); err != nil {
			t.Fatal(err)
		}
		kind, _ := o["kind"].(string)
		v := crds[kind]
		if v == nil {
			t.Fatalf("%s: no CRD for kind %q", file, kind)
		}
		if unknown := v.UnknownFields(o); len(unknown) > 0 {
			t.Fatalf("%s: strict field validation would reject %v", file, unknown)
		}
		if errs := v.Validate(o); len(errs) > 0 {
			t.Fatalf("%s: %s rejected: %v", file, kind, errs.ToAggregate())
		}
		switch kind {
		case "ComplianceProfile":
			var p v1alpha1.ComplianceProfile
			if err := yaml.UnmarshalStrict([]byte(doc), &p); err != nil {
				t.Fatal(err)
			}
			p.UID = types.UID("uid-p-" + p.Name)
			profiles = append(profiles, p)
		case "ComplianceBinding":
			var b v1alpha1.ComplianceBinding
			if err := yaml.UnmarshalStrict([]byte(doc), &b); err != nil {
				t.Fatal(err)
			}
			b.UID = types.UID("uid-b-" + b.Name)
			bindings = append(bindings, b)
		default:
			t.Fatalf("%s: unexpected kind %s", file, kind)
		}
	}
	return profiles, bindings
}

// exampleInput resolves the example profiles over the synthetic content the
// published bundles would carry, selected through a registry with Trivy.
func exampleInput(t *testing.T, profiles []v1alpha1.ComplianceProfile, bindings []v1alpha1.ComplianceBinding, labels map[string]string) targeting.Input {
	t.Helper()
	var bundles []targeting.Bundle
	for _, p := range profiles {
		b := targeting.Bundle{Name: p.Spec.Bundle.Name, Digest: p.Spec.Bundle.Digest}
		if strings.HasPrefix(b.Name, "trivy-") {
			b.Provider = trivy.Contract
			b.Policies = []targeting.BundlePolicy{
				{Name: coverageCheck, Scope: targeting.ScopeNamespaced, Kind: trivy.CoverageKind},
				{Name: exposureCheck, Scope: targeting.ScopeNamespaced, Kind: trivy.ExposureKind},
			}
		} else {
			b.Provider = kyverno.Contract
			b.Policies = []targeting.BundlePolicy{{Name: "disallow-privileged-containers", Scope: targeting.ScopeNamespaced, Kind: kyverno.CheckKind}}
		}
		// The published bundles are format v2 content with the one named
		// baseline that the example profiles select.
		b.Baselines = namedBaseline(b.Policies)
		bundles = append(bundles, b)
	}
	for i := range profiles {
		profiles[i].ObjectMeta = metav1.ObjectMeta{Name: profiles[i].Name, UID: profiles[i].UID, Generation: 1}
		for j, pol := range profiles[i].Spec.Policies {
			// Example policy names are the shared test check names.
			if pol.Name == "trivy-image-scan-coverage" {
				profiles[i].Spec.Policies[j].Name = coverageCheck
			}
			if pol.Name == "trivy-image-vulnerability-exposure" {
				profiles[i].Spec.Policies[j].Name = exposureCheck
			}
		}
	}
	for i := range bindings {
		bindings[i].ObjectMeta = metav1.ObjectMeta{Name: bindings[i].Name, UID: bindings[i].UID, Generation: 1}
	}
	return targeting.Input{
		Cluster: "kube-system:c", Bundles: bundles, Profiles: profiles, Bindings: bindings,
		Namespaces: []targeting.Namespace{{Name: "ns", UID: "ns-uid", Labels: labels}},
		Selector:   registryWith(t, trivy.Descriptor()).TargetingSelector(),
	}
}

func TestTrivyAuditExample(t *testing.T) {
	profiles, bindings := loadExample(t, "audit.yaml")
	if len(profiles) != 1 || len(bindings) != 1 || bindings[0].Spec.Mode != v1alpha1.ModeAudit {
		t.Fatalf("example is not one profile and one Audit binding: %d, %d", len(profiles), len(bindings))
	}
	if got := string(profiles[0].Spec.Policies[1].Parameters.Raw); got != `{"minimumSeverity":"High"}` {
		t.Fatalf("exposure parameters %s", got)
	}
	res := targeting.Resolve(exampleInput(t, profiles, bindings, map[string]string{"trivy-audit": "selected"}))
	br := bindingNamed(t, res, "trivy-image-audit")
	if len(br.Errors) > 0 || !br.ReportingOnly || br.Registered || len(br.Contributions) != 2 {
		t.Fatalf("Trivy Audit binding: %+v", br)
	}
	for _, c := range br.Contributions {
		if c.Mode != v1alpha1.ModeAudit || c.Check == nil {
			t.Errorf("contribution %+v", c)
		}
	}
	for _, el := range res.Eligibility {
		if el.Effective != v1alpha1.ExceptionsForbidden {
			t.Errorf("Trivy example grants exceptions: %+v", el)
		}
	}
	// Production registers no Trivy: the same binding resolves nothing.
	in := exampleInput(t, profiles, bindings, map[string]string{"trivy-audit": "selected"})
	in.Selector = nil
	if br := bindingNamed(t, targeting.Resolve(in), "trivy-image-audit"); len(br.Contributions) != 0 || len(br.Errors) == 0 {
		t.Fatalf("without a Trivy-aware selector the binding resolved: %+v", br)
	}
}

func TestOverlappingKyvernoDenyAndTrivyAuditExample(t *testing.T) {
	profiles, bindings := loadExample(t, "overlapping-kyverno-deny.yaml")
	if len(profiles) != 2 || len(bindings) != 2 {
		t.Fatalf("example has %d profiles and %d bindings", len(profiles), len(bindings))
	}
	res := targeting.Resolve(exampleInput(t, profiles, bindings, map[string]string{"environment": "production"}))
	deny, audit := bindingNamed(t, res, "pod-baseline-deny"), bindingNamed(t, res, "trivy-image-audit")
	if len(deny.Errors) > 0 || deny.ReportingOnly || len(deny.Contributions) != 1 || deny.Contributions[0].Mode != v1alpha1.ModeDeny {
		t.Fatalf("Kyverno Deny binding: %+v", deny)
	}
	if len(audit.Errors) > 0 || !audit.ReportingOnly || len(audit.Contributions) != 2 {
		t.Fatalf("Trivy Audit binding: %+v", audit)
	}
	var policies []string
	for _, b := range []targeting.BindingResult{deny, audit} {
		for _, c := range b.Contributions {
			policies = append(policies, c.Policy)
		}
	}
	if !slices.Contains(policies, "disallow-privileged-containers") || !slices.Contains(policies, exposureCheck) {
		t.Fatalf("contributions %v", policies)
	}
	// Both bindings target the same namespace; the Deny binding is unchanged
	// by the Trivy binding's presence.
	if deny.TargetCount != 1 || audit.TargetCount != 1 {
		t.Fatalf("targets %d and %d", deny.TargetCount, audit.TargetCount)
	}
	alone := targeting.Resolve(exampleInput(t, profiles[:1], bindings[:1], map[string]string{"environment": "production"}))
	if a := bindingNamed(t, alone, "pod-baseline-deny"); len(a.Contributions) != 1 || a.Contributions[0].Check == nil && deny.Contributions[0].Check != nil ||
		a.Contributions[0].Revision != deny.Contributions[0].Revision {
		t.Fatalf("Kyverno Deny contribution changed beside Trivy: %+v vs %+v", a.Contributions, deny.Contributions)
	}
}
