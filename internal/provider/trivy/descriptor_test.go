package trivy_test

// Task 2.1: trivy.Descriptor() is the konstapel-trivy/v1 capability contract,
// judged by the shared registry rules and the shared resolver gating
// (add-assessment-provider-contract 6.3). It is not in installed.Registry():
// registration waits for the live group of task 6.2, so these tests build a
// registry with it beside Kyverno.

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// The descriptor is exactly the 2.1 contract: two reporting-only Audit kinds,
// coverage without parameters and exposure with the descriptor-sourced
// minimumSeverity enum, one namespaced VulnerabilityReport get/list/watch
// read, the host container inventory (task 3.1) and nothing else. Delivery, an extra mode or another read would each
// pass the shared validation, so they are pinned here.
func TestDescriptorDeclaresTheTrivyContract(t *testing.T) {
	d := trivy.Descriptor()
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	audit := []v1alpha1.EnforcementMode{v1alpha1.ModeAudit}
	want := provider.Descriptor{
		Name: "konstapel-trivy", Version: 1, EvaluatorVersion: 1,
		Checks: []provider.CheckKind{
			{Kind: "trivy.konstapel.io/v1/ImageScanCoverage", Delivery: false, Modes: audit,
				Parameters: provider.ParameterContract{Source: provider.ParametersNone}},
			{Kind: "trivy.konstapel.io/v1/ImageVulnerabilityExposure", Delivery: false, Modes: audit,
				Parameters: provider.ParameterContract{Source: provider.ParametersFromDescriptor, Schema: d.Checks[1].Parameters.Schema}},
		},
		Capture: provider.CaptureCompatibility{Write: 1, Read: []int{1}},
		Reads: []provider.Read{{Group: "aquasecurity.github.io", Version: "v1alpha1", Resource: "vulnerabilityreports", Kind: "VulnerabilityReport",
			Namespaced: true, Verbs: []string{"get", "list", "watch"}}},
		// Task 3.1: the host freezes the container inventory for Trivy.
		Inventory: provider.InventoryContainers,
	}
	if !reflect.DeepEqual(d, want) {
		t.Fatalf("descriptor\n%+v\nwant\n%+v", d, want)
	}
	if d.Contract() != "konstapel-trivy/v1" || d.Contract() != trivy.Contract || d.TestOnly {
		t.Fatalf("contract %s (constant %s), test-only %v", d.Contract(), trivy.Contract, d.TestOnly)
	}

	var schema map[string]any
	if err := json.Unmarshal(d.Checks[1].Parameters.Schema, &schema); err != nil {
		t.Fatal(err)
	}
	wantSchema := map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{
		"minimumSeverity": map[string]any{"type": "string", "enum": []any{"Low", "Medium", "High", "Critical"}}}}
	if !reflect.DeepEqual(schema, wantSchema) {
		t.Fatalf("exposure schema %v, want %v", schema, wantSchema)
	}
	if got := trivy.Severities(); !slices.Equal(got, []string{"Low", "Medium", "High", "Critical"}) {
		t.Fatalf("severities %v", got)
	}

	// Each call is a fresh value: a caller mutating one cannot change the
	// contract another registry is built from.
	d.Checks[0].Modes[0] = v1alpha1.ModeDeny
	d.Checks[1].Parameters.Schema[0] = '['
	d.Reads[0].Verbs[0] = "create"
	trivy.Severities()[0] = "None"
	if again := trivy.Descriptor(); again.Checks[0].Modes[0] != v1alpha1.ModeAudit || again.Validate() != nil ||
		again.Reads[0].Verbs[0] != "get" || trivy.Severities()[0] != "Low" {
		t.Fatalf("Descriptor() shares state between calls: %+v", again)
	}
}

// Registered beside Kyverno, the shared registry accepts the descriptor,
// both kinds belong to it, it is reporting-only, and its capture and
// evaluator versions are the declared ones with no fallback.
func TestDescriptorRegistersBesideKyverno(t *testing.T) {
	r := registryWith(t, trivy.Descriptor())
	if got := r.Contracts(); !slices.Equal(got, []string{kyverno.Contract, trivy.Contract}) {
		t.Fatalf("contracts %v", got)
	}
	if r.Default() != kyverno.Contract {
		t.Fatalf("default %s", r.Default())
	}
	for _, k := range []string{trivy.CoverageKind, trivy.ExposureKind} {
		if owner, ok := r.KindOwner(k); !ok || owner != trivy.Name {
			t.Errorf("%s owned by %q (%v)", k, owner, ok)
		}
	}
	if owner, _ := r.KindOwner(kyverno.CheckKind); owner != kyverno.Name {
		t.Errorf("ValidatingPolicy owned by %q", owner)
	}
	if reporting, err := r.ReportingOnly(trivy.Contract); err != nil || !reporting {
		t.Errorf("reporting-only %v, %v", reporting, err)
	}
	if err := r.CheckCapture(trivy.Contract, trivy.CaptureVersion); err != nil {
		t.Error(err)
	}
	if err := r.CheckEvaluator(trivy.Contract, trivy.EvaluatorVersion); err != nil {
		t.Error(err)
	}
	for name, err := range map[string]error{
		"capture 2":   r.CheckCapture(trivy.Contract, 2),
		"evaluator 2": r.CheckEvaluator(trivy.Contract, 2),
	} {
		var serr *provider.SelectionError
		if !errors.As(err, &serr) || serr.Reason != provider.ReasonIncompatibleVersion {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The shared descriptor and registry rules reject every broken variant of
// the descriptor: each would otherwise widen Trivy's modes, access or
// parameters, or collide with Kyverno.
func TestDescriptorRulesRejectBrokenVariants(t *testing.T) {
	for name, c := range map[string]struct {
		mutate func(*provider.Descriptor)
		want   string
	}{
		"Deny on a reporting-only kind": {func(d *provider.Descriptor) {
			d.Checks[1].Modes = append(d.Checks[1].Modes, v1alpha1.ModeDeny)
		}, "cannot accept Deny"},
		"a write verb on the report read": {func(d *provider.Descriptor) {
			d.Reads[0].Verbs = append(d.Reads[0].Verbs, "patch")
		}, "is not read-only"},
		"the report read declared twice": {func(d *provider.Descriptor) {
			d.Reads = append(d.Reads, d.Reads[0])
		}, "declared twice"},
		"a schema on the coverage kind": {func(d *provider.Descriptor) {
			d.Checks[0].Parameters.Schema = trivy.MinimumSeveritySchema()
		}, "only for source Descriptor"},
		"an exposure schema that is not an object": {func(d *provider.Descriptor) {
			d.Checks[1].Parameters.Schema = json.RawMessage(`{"type":"string","enum":["High"]}`)
		}, "must describe an object"},
		"an exposure schema with a remote reference": {func(d *provider.Descriptor) {
			d.Checks[1].Parameters.Schema = json.RawMessage(`{"type":"object","$ref":"https://example.test/severity.json"}`)
		}, "parameters.schema"},
		"one kind for both checks": {func(d *provider.Descriptor) {
			d.Checks[0].Kind = d.Checks[1].Kind
		}, "declared twice"},
		"a capture write it cannot read": {func(d *provider.Descriptor) {
			d.Capture.Read = nil
		}, "readers ship before writers"},
		"the Kyverno check kind": {func(d *provider.Descriptor) {
			d.Checks[1].Kind = kyverno.CheckKind
		}, "is claimed by"},
		"an unknown inventory shape": {func(d *provider.Descriptor) {
			d.Inventory = "Images"
		}, "inventory"},
		"the Kyverno provider name": {func(d *provider.Descriptor) {
			d.Name = kyverno.Name
		}, "registered twice"},
	} {
		t.Run(name, func(t *testing.T) {
			d := trivy.Descriptor()
			c.mutate(&d)
			_, err := provider.New(kyverno.Contract, kyverno.Descriptor(), d)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
		})
	}
}

// The declared read is the shape the pinned Trivy Operator actually served
// (task 1.1 fixtures): the reports' apiVersion and kind, each in a namespace.
func TestDescriptorReadMatchesRetainedReports(t *testing.T) {
	read := trivy.VulnerabilityReports()
	for _, name := range []string{"vulnerabilityreports.json", "vulnerabilityreports-before-rollout.json"} {
		var items []object
		readJSON(t, name, &items)
		if len(items) == 0 {
			t.Fatalf("%s: no reports", name)
		}
		for _, r := range items {
			if r["apiVersion"] != read.Group+"/"+read.Version || r["kind"] != read.Kind {
				t.Errorf("%s: report %v/%v, declared %s/%s %s", name, r["apiVersion"], r["kind"], read.Group, read.Version, read.Kind)
			}
			if ns := str(t, r, "metadata", "namespace"); ns == "" || !read.Namespaced {
				t.Errorf("%s: report namespace %q, declared namespaced %v", name, ns, read.Namespaced)
			}
		}
	}
}

// testBaseline is the named baseline of the synthetic content of these
// tests. Each bundle maps every policy it carries to it, and each profile
// selects it, as for format v2 content.
const testBaseline = "nist-800-53-rev5-moderate"

// namedBaseline is the one named baseline of synthetic content that maps
// every policy in ps.
func namedBaseline(ps []targeting.BundlePolicy) []targeting.BundleBaseline {
	names := make([]string, 0, len(ps))
	for _, p := range ps {
		names = append(names, p.Name)
	}
	slices.Sort(names)
	return []targeting.BundleBaseline{{Name: testBaseline, Policies: names}}
}

// trivyInput is one binding over verified Trivy content, as OCIContent
// states it: the contract and each check's kind.
func trivyInput(provider string, mode v1alpha1.EnforcementMode, coverage, exposure string, extra ...targeting.BundlePolicy) targeting.Input {
	ref := v1alpha1.BundleReference{Name: "trivy-image-checks", Digest: "sha256:" + strings.Repeat("3", 64)}
	policy := func(name, raw string) v1alpha1.ProfilePolicy {
		p := v1alpha1.ProfilePolicy{Name: name}
		if raw != "" {
			p.Parameters = &apiextensionsv1.JSON{Raw: []byte(raw)}
		}
		return p
	}
	policies := []v1alpha1.ProfilePolicy{policy(coverageCheck, coverage), policy(exposureCheck, exposure)}
	bp := []targeting.BundlePolicy{
		{Name: coverageCheck, Scope: targeting.ScopeNamespaced, Kind: trivy.CoverageKind},
		{Name: exposureCheck, Scope: targeting.ScopeNamespaced, Kind: trivy.ExposureKind},
	}
	for _, e := range extra {
		bp = append(bp, e)
		policies = append(policies, v1alpha1.ProfilePolicy{Name: e.Name})
	}
	return targeting.Input{
		Cluster: "kube-system:c",
		Bundles: []targeting.Bundle{{Name: ref.Name, Digest: ref.Digest, Provider: provider, Policies: bp, Baselines: namedBaseline(bp)}},
		Profiles: []v1alpha1.ComplianceProfile{{ObjectMeta: metav1.ObjectMeta{Name: "p", UID: "p-uid", Generation: 1},
			Spec: v1alpha1.ComplianceProfileSpec{Bundle: ref, Baseline: testBaseline, Policies: policies}}},
		Bindings: []v1alpha1.ComplianceBinding{{ObjectMeta: metav1.ObjectMeta{Name: "b", UID: "b-uid", Generation: 1},
			Spec: v1alpha1.ComplianceBindingSpec{ProfileRef: v1alpha1.ProfileReference{Name: "p"}, NamespaceSelector: &v1alpha1.NamespaceSelector{}, Mode: mode}}},
		Namespaces: []targeting.Namespace{{Name: "ns", UID: "ns-uid"}},
	}
}

// Binding resolution selects Trivy content only through the shared resolver
// gating: with the descriptor installed, an Audit binding resolves
// reporting-only with its threshold validated; Deny (UnsupportedMode),
// mixed Trivy/Kyverno content (MixedProviders) and another contract
// version (IncompatibleVersion) reject the whole binding, and a bad or
// misplaced threshold (InvalidParameters) rejects that check alone, all
// with existing binding reasons; and under the production registry, which
// does not install Trivy, the contract is unknown (UnknownProvider) and
// nothing resolves.
func TestTrivyBindingsResolveThroughSelection(t *testing.T) {
	r := registryWith(t, trivy.Descriptor())
	with := r.TargetingSelector()
	production := installed.Registry().TargetingSelector()
	privileged := targeting.BundlePolicy{Name: "disallow-privileged-containers", Scope: targeting.ScopeNamespaced, Kind: kyverno.CheckKind}
	both := []string{coverageCheck, exposureCheck}
	for _, c := range []struct {
		name string
		in   targeting.Input
		sel  targeting.ProviderSelector
		// contributes are the checks that resolve; a rejected check is
		// withdrawn alone, a rejected binding entirely.
		contributes []string
		reasons     []targeting.Reason
		policy      string
	}{
		{"Audit", trivyInput(trivy.Contract, v1alpha1.ModeAudit, "", ""), with, both, nil, ""},
		{"threshold", trivyInput(trivy.Contract, v1alpha1.ModeAudit, "", `{"minimumSeverity":"Critical"}`), with, both, nil, ""},
		{"threshold outside the enum", trivyInput(trivy.Contract, v1alpha1.ModeAudit, "", `{"minimumSeverity":"HIGH"}`), with, []string{coverageCheck},
			[]targeting.Reason{targeting.ReasonInvalidConfiguration}, exposureCheck},
		{"threshold on coverage", trivyInput(trivy.Contract, v1alpha1.ModeAudit, `{"minimumSeverity":"High"}`, ""), with, []string{exposureCheck},
			[]targeting.Reason{targeting.ReasonInvalidConfiguration}, coverageCheck},
		{"Deny (UnsupportedMode)", trivyInput(trivy.Contract, v1alpha1.ModeDeny, "", ""), with, nil,
			[]targeting.Reason{targeting.ReasonInvalidConfiguration}, coverageCheck},
		{"mixed providers", trivyInput(trivy.Contract, v1alpha1.ModeAudit, "", "", privileged), with, nil,
			[]targeting.Reason{targeting.ReasonInvalidConfiguration}, ""},
		{"another contract version", trivyInput("konstapel-trivy/v2", v1alpha1.ModeAudit, "", ""), with, nil,
			[]targeting.Reason{targeting.ReasonContentUnavailable}, ""},
		{"unknown contract under production", trivyInput(trivy.Contract, v1alpha1.ModeAudit, "", ""), production, nil,
			[]targeting.Reason{targeting.ReasonContentUnavailable, targeting.ReasonUnsupportedScope}, ""},
		{"no selection", trivyInput(trivy.Contract, v1alpha1.ModeAudit, "", ""), nil, nil,
			[]targeting.Reason{targeting.ReasonUnsupportedScope}, coverageCheck},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.in.Selector = c.sel
			res := targeting.Resolve(c.in)
			br := res.Bindings[0]
			var contributed []string
			for _, k := range br.Contributions {
				contributed = append(contributed, k.Policy)
				if k.Mode != v1alpha1.ModeAudit {
					t.Errorf("contribution %s in mode %s", k.Policy, k.Mode)
				}
			}
			if !slices.Equal(contributed, c.contributes) {
				t.Fatalf("contributions %v, want %v; errors %+v", contributed, c.contributes, br.Errors)
			}
			if len(contributed) > 0 && (!br.ReportingOnly || br.Registered) {
				t.Fatalf("Trivy binding is not reporting-only: %+v", br)
			}
			if c.reasons == nil {
				if len(br.Errors) > 0 {
					t.Fatalf("errors %+v", br.Errors)
				}
				return
			}
			var got []targeting.Reason
			for _, e := range br.Errors {
				got = append(got, e.Reason)
				if e.Message == "" {
					t.Errorf("error without message %+v", e)
				}
			}
			if !slices.Equal(slices.Compact(got), c.reasons) || br.Errors[0].Policy != c.policy {
				t.Fatalf("errors %+v, want %v on %q", br.Errors, c.reasons, c.policy)
			}
			for _, el := range res.Eligibility {
				if el.Effective != v1alpha1.ExceptionsForbidden {
					t.Fatalf("a Trivy selection grants exceptions: %+v", el)
				}
			}
		})
	}

	// The provider reasons behind those binding reasons are the shared ones.
	for contract, want := range map[string]provider.SelectionReason{"konstapel-trivy/v2": provider.ReasonIncompatibleVersion} {
		if _, err := r.Lookup(contract); err == nil || err.Reason != want {
			t.Errorf("%s: %v, want %s", contract, err, want)
		}
	}
	if _, err := installed.Registry().Lookup(trivy.Contract); err == nil || err.Reason != provider.ReasonUnknownProvider {
		t.Errorf("production lookup of %s: %v, want %s", trivy.Contract, err, provider.ReasonUnknownProvider)
	}
}
