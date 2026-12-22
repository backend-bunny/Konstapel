package reporttest_test

import (
	"slices"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// reportingInput is one binding over verified reporting-only content of
// the test-only provider, as OCIContent states it.
func reportingInput(mode v1alpha1.EnforcementMode, params string, extra ...targeting.BundlePolicy) targeting.Input {
	ref := v1alpha1.BundleReference{Name: "reporting-checks", Digest: "sha256:" + string(slices.Repeat([]byte("2"), 64))}
	pol := v1alpha1.ProfilePolicy{Name: "image-posture-current"}
	if params != "" {
		pol.Parameters = &apiextensionsv1.JSON{Raw: []byte(params)}
	}
	policies := []v1alpha1.ProfilePolicy{pol}
	bp := []targeting.BundlePolicy{{Name: "image-posture-current", Scope: targeting.ScopeNamespaced, Kind: reporttest.CheckKind}}
	for _, e := range extra {
		bp = append(bp, e)
		policies = append(policies, v1alpha1.ProfilePolicy{Name: e.Name})
	}
	// The content's one named baseline maps every check, and the profile
	// selects it (enable-independent-bundle-authoring 6.1).
	const baseline = "nist-800-53-rev5-moderate"
	var mapped []string
	for _, p := range bp {
		mapped = append(mapped, p.Name)
	}
	slices.Sort(mapped)
	return targeting.Input{
		Cluster: "kube-system:c",
		Bundles: []targeting.Bundle{{Name: ref.Name, Digest: ref.Digest, Provider: reporttest.Contract, Policies: bp,
			Baselines: []targeting.BundleBaseline{{Name: baseline, Policies: mapped}}}},
		Profiles: []v1alpha1.ComplianceProfile{{ObjectMeta: metav1.ObjectMeta{Name: "p", UID: "p-uid", Generation: 1},
			Spec: v1alpha1.ComplianceProfileSpec{Bundle: ref, Baseline: baseline, Policies: policies}}},
		Bindings: []v1alpha1.ComplianceBinding{{ObjectMeta: metav1.ObjectMeta{Name: "b", UID: "b-uid", Generation: 1},
			Spec: v1alpha1.ComplianceBindingSpec{ProfileRef: v1alpha1.ProfileReference{Name: "p"}, NamespaceSelector: &v1alpha1.NamespaceSelector{}, Mode: mode}}},
		Namespaces: []targeting.Namespace{{Name: "ns", UID: "ns-uid"}},
	}
}

// Binding resolution selects reporting-only content through Registry.Select
// (6.3): the test-only provider in a test registry resolves in Audit,
// without delivery, with parameters validated against its descriptor
// schema; every rejection maps to an existing binding reason; and a
// resolution without selection, or under the production registry, never
// resolves it.
func TestReportingBindingsResolveThroughSelection(t *testing.T) {
	test := testRegistry().TargetingSelector()
	for _, c := range []struct {
		name     string
		in       targeting.Input
		sel      targeting.ProviderSelector
		accepted bool
		reasons  []targeting.Reason
		policy   string
	}{
		{"Audit", reportingInput(v1alpha1.ModeAudit, ""), test, true, nil, ""},
		{"descriptor parameters", reportingInput(v1alpha1.ModeAudit, `{"maxEvidenceAge":"24h"}`), test, true, nil, ""},
		{"parameters outside the descriptor schema", reportingInput(v1alpha1.ModeAudit, `{"severity":"HIGH"}`), test, false,
			[]targeting.Reason{targeting.ReasonInvalidConfiguration}, "image-posture-current"},
		{"Deny (UnsupportedMode)", reportingInput(v1alpha1.ModeDeny, ""), test, false, []targeting.Reason{targeting.ReasonInvalidConfiguration}, "image-posture-current"},
		{"mixed providers", reportingInput(v1alpha1.ModeAudit, "", targeting.BundlePolicy{Name: "privileged", Scope: targeting.ScopeNamespaced, Kind: kyverno.CheckKind}), test, false,
			[]targeting.Reason{targeting.ReasonInvalidConfiguration}, ""},
		{"unknown contract under production", reportingInput(v1alpha1.ModeAudit, ""), installed.Registry().TargetingSelector(), false,
			[]targeting.Reason{targeting.ReasonContentUnavailable, targeting.ReasonUnsupportedScope}, ""},
		{"no selection", reportingInput(v1alpha1.ModeAudit, ""), nil, false, []targeting.Reason{targeting.ReasonUnsupportedScope}, "image-posture-current"},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.in.Selector = c.sel
			br := targeting.Resolve(c.in).Bindings[0]
			if accepted := len(br.Contributions) > 0; accepted != c.accepted {
				t.Fatalf("contributions %+v errors %+v", br.Contributions, br.Errors)
			}
			if c.accepted {
				if !br.ReportingOnly || len(br.Errors) > 0 {
					t.Fatalf("accepted reporting-only binding %+v", br)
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
			if el := targeting.Resolve(c.in).Eligibility; len(el) > 0 && el[0].Effective != v1alpha1.ExceptionsForbidden {
				t.Fatalf("a rejected selection grants exceptions: %+v", el)
			}
		})
	}
}
