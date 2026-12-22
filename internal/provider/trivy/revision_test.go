package trivy_test

// Task 2.2: Trivy checks are identified by provider-neutral reporting-only
// check revisions (targeting.CheckRevision), computed at resolution from the
// installed descriptor's evaluation identity and never from engine
// resources. Semantic changes (threshold, check set, evaluator version,
// bundle) yield a new revision, restoring an earlier threshold yields a new
// epoch rather than the old revision, timing-only binding edits keep it, and
// an overlapping Kyverno Deny binding's revisions are unchanged throughout.
// The descriptor stays out of installed.Registry(): these tests use a
// registry with it beside Kyverno.

import (
	"reflect"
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

const kyvernoPolicy = "disallow-privileged-containers"

// overlapInput is a Trivy Audit binding (with exposure threshold
// threshold, "" for the default) and, when deny is set, a Kyverno Deny
// binding with its own profile and content, both selecting namespace ns.
func overlapInput(sel targeting.ProviderSelector, threshold string, deny bool) targeting.Input {
	exposure := ""
	if threshold != "" {
		exposure = `{"minimumSeverity":"` + threshold + `"}`
	}
	in := trivyInput(trivy.Contract, v1alpha1.ModeAudit, "", exposure)
	in.Selector = sel
	in.Bindings[0].Spec.EnforcementEpoch = 1
	if !deny {
		return in
	}
	ref := v1alpha1.BundleReference{Name: "kyverno-baseline", Digest: "sha256:" + strings.Repeat("4", 64)}
	bp := []targeting.BundlePolicy{{Name: kyvernoPolicy, Scope: targeting.ScopeNamespaced, Kind: kyverno.CheckKind}}
	in.Bundles = append(in.Bundles, targeting.Bundle{Name: ref.Name, Digest: ref.Digest, Provider: kyverno.Contract,
		Policies: bp, Baselines: namedBaseline(bp)})
	in.Profiles = append(in.Profiles, v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "kp", UID: "kp-uid", Generation: 4},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: ref, Baseline: testBaseline, Policies: []v1alpha1.ProfilePolicy{{Name: kyvernoPolicy}}}})
	in.Bindings = append(in.Bindings, v1alpha1.ComplianceBinding{ObjectMeta: metav1.ObjectMeta{Name: "deny", UID: "deny-uid", Generation: 3},
		Spec: v1alpha1.ComplianceBindingSpec{ProfileRef: v1alpha1.ProfileReference{Name: "kp"}, NamespaceSelector: &v1alpha1.NamespaceSelector{},
			Mode: v1alpha1.ModeDeny, EnforcementEpoch: 2}})
	return in
}

func bindingResult(t *testing.T, r targeting.Result, name string) targeting.BindingResult {
	t.Helper()
	for _, b := range r.Bindings {
		if b.Binding.Name == name {
			return b
		}
	}
	t.Fatalf("no binding %s in %+v", name, r)
	return targeting.BindingResult{}
}

// trivyRevisions resolves in and returns the Trivy binding's revision per
// check, checking that each is the CheckRevision of the installed
// descriptor's evaluation identity and carries no engine identity.
func trivyRevisions(t *testing.T, in targeting.Input, evaluatorVersion int) map[string]string {
	t.Helper()
	br := bindingResult(t, targeting.Resolve(in), "b")
	if !br.ReportingOnly || len(br.Errors) > 0 {
		t.Fatalf("Trivy binding %+v", br)
	}
	b, p := in.Bindings[0], in.Profiles[0]
	out := map[string]string{}
	for _, c := range br.Contributions {
		kind := map[string]string{coverageCheck: trivy.CoverageKind, exposureCheck: trivy.ExposureKind}[c.Policy]
		if c.Check == nil || c.Check.Provider != trivy.Contract || c.Check.EvaluatorVersion != evaluatorVersion || c.Check.Kind != kind {
			t.Fatalf("%s: check identity %+v", c.Policy, c.Check)
		}
		want := targeting.CheckRevision(targeting.CheckInput{Cluster: in.Cluster, BindingUID: b.UID, BindingEpoch: targeting.BindingEpoch(&b),
			ProfileUID: p.UID, ProfileGeneration: p.Generation, Provider: trivy.Contract, EvaluatorVersion: evaluatorVersion, Kind: kind,
			Policy: c.Policy, BundleName: c.BundleName, BundleDigest: c.BundleDigest, Baseline: testBaseline, ConfigurationDigest: c.ConfigurationDigest})
		if c.Revision != want {
			t.Fatalf("%s: revision %s, want check revision %s", c.Policy, c.Revision, want)
		}
		out[c.Policy] = c.Revision
	}
	return out
}

// Each semantic change identifies new check revisions; the unchanged
// check keeps its own unless the profile itself changed.
func TestTrivyCheckRevisionsFollowSemanticChanges(t *testing.T) {
	sel := registryWith(t, trivy.Descriptor()).TargetingSelector()
	base := trivyRevisions(t, overlapInput(sel, "", false), trivy.EvaluatorVersion)
	if len(base) != 2 || base[coverageCheck] == base[exposureCheck] {
		t.Fatalf("revisions %v", base)
	}

	// The threshold is an exposure parameter: High→Medium is a profile edit
	// (generation 2), so both checks of that profile get new revisions.
	medium := overlapInput(sel, "Medium", false)
	medium.Profiles[0].Generation = 2
	got := trivyRevisions(t, medium, trivy.EvaluatorVersion)
	if got[exposureCheck] == base[exposureCheck] || got[coverageCheck] == base[coverageCheck] {
		t.Errorf("threshold change kept revisions: %v -> %v", base, got)
	}
	exposed := bindingResult(t, targeting.Resolve(medium), "b").Contributions[1]
	if exposed.Policy != exposureCheck || string(exposed.Check.Parameters) != `{"minimumSeverity":"Medium"}` {
		t.Errorf("exposure parameters %+v", exposed.Check)
	}

	// The threshold alone, at the same profile generation, is semantic too:
	// it is in the exposure check's configuration digest, never in coverage.
	sameGen := trivyRevisions(t, overlapInput(sel, "Critical", false), trivy.EvaluatorVersion)
	if sameGen[exposureCheck] == base[exposureCheck] || sameGen[coverageCheck] != base[coverageCheck] {
		t.Errorf("threshold at one generation: %v -> %v", base, sameGen)
	}

	// The check set: dropping coverage from the profile (generation 2)
	// re-identifies exposure; a bundle adding a check (another digest)
	// re-identifies both.
	dropped := overlapInput(sel, "", false)
	dropped.Profiles[0].Generation = 2
	dropped.Profiles[0].Spec.Policies = dropped.Profiles[0].Spec.Policies[1:]
	if got := trivyRevisions(t, dropped, trivy.EvaluatorVersion); len(got) != 1 || got[exposureCheck] == base[exposureCheck] {
		t.Errorf("check set change: %v -> %v", base, got)
	}
	rebundled := overlapInput(sel, "", false)
	rebundled.Bundles[0].Digest = "sha256:" + strings.Repeat("5", 64)
	rebundled.Bundles[0].Policies = append(rebundled.Bundles[0].Policies, targeting.BundlePolicy{Name: "extra", Scope: targeting.ScopeNamespaced, Kind: trivy.CoverageKind})
	rebundled.Profiles[0].Spec.Bundle.Digest = rebundled.Bundles[0].Digest
	for check, rev := range trivyRevisions(t, rebundled, trivy.EvaluatorVersion) {
		if rev == base[check] {
			t.Errorf("bundle change kept %s's revision", check)
		}
	}

	// The provider evaluation semantics: an installed evaluator version 2
	// re-identifies both checks with nothing else changed.
	d := trivy.Descriptor()
	d.EvaluatorVersion = 2
	for check, rev := range trivyRevisions(t, overlapInput(registryWith(t, d).TargetingSelector(), "", false), 2) {
		if rev == base[check] {
			t.Errorf("evaluator version change kept %s's revision", check)
		}
	}

	// A rejected sibling (a coverage threshold) leaves exposure resolved
	// with the same check revision kind and value.
	sibling := overlapInput(sel, "", false)
	sibling.Profiles[0].Spec.Policies[0].Parameters = &apiextensionsv1.JSON{Raw: []byte(`{"minimumSeverity":"High"}`)}
	br := bindingResult(t, targeting.Resolve(sibling), "b")
	if len(br.Contributions) != 1 || br.Contributions[0].Policy != exposureCheck || br.Contributions[0].Check == nil ||
		br.Contributions[0].Revision != base[exposureCheck] {
		t.Errorf("exposure beside a rejected coverage check: %+v", br.Contributions)
	}
}

// Restore-after-change: High→Medium→High is three profile generations,
// so the restored threshold gets a third revision, never the first; the
// binding epoch rotates them as for engine policies, and a timing-only
// binding edit (generation advances, epoch does not) keeps them.
func TestTrivyCheckRevisionEpochs(t *testing.T) {
	sel := registryWith(t, trivy.Descriptor()).TargetingSelector()
	seq := []map[string]string{}
	for gen, threshold := range []string{"High", "Medium", "High"} {
		in := overlapInput(sel, threshold, false)
		in.Profiles[0].Generation = int64(gen + 1)
		seq = append(seq, trivyRevisions(t, in, trivy.EvaluatorVersion))
	}
	for _, check := range []string{coverageCheck, exposureCheck} {
		if seq[2][check] == seq[0][check] || seq[2][check] == seq[1][check] || seq[1][check] == seq[0][check] {
			t.Errorf("%s: A→B→A revisions %s %s %s are not distinct", check, seq[0][check], seq[1][check], seq[2][check])
		}
	}

	base := seq[0]
	timing := overlapInput(sel, "High", false)
	timing.Bindings[0].Generation = 5
	timing.Bindings[0].Spec.Assessment = &v1alpha1.BindingAssessment{Interval: "6h", MaxEvidenceAge: "48h", CollectionTimeout: "10m", Retention: "720h"}
	if got := trivyRevisions(t, timing, trivy.EvaluatorVersion); !reflect.DeepEqual(got, base) {
		t.Errorf("timing-only edit: %v -> %v", base, got)
	}
	reselected := overlapInput(sel, "High", false)
	reselected.Bindings[0].Generation, reselected.Bindings[0].Spec.EnforcementEpoch = 2, 2
	reselected.Bindings[0].Spec.NamespaceSelector = &v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"team": "a"}}
	reselected.Namespaces[0].Labels = map[string]string{"team": "a"}
	for check, rev := range trivyRevisions(t, reselected, trivy.EvaluatorVersion) {
		if rev == base[check] {
			t.Errorf("epoch change kept %s's revision", check)
		}
	}
}

// An overlapping Kyverno Deny binding keeps exactly its resolution,
// enforcement revision included, whether or not the Trivy binding exists
// and across every Trivy edit above; it is identical to the production
// registry's (which does not install Trivy) resolution of it alone.
func TestOverlappingKyvernoRevisionsUnchanged(t *testing.T) {
	sel := registryWith(t, trivy.Descriptor()).TargetingSelector()
	alone := overlapInput(installed.Registry().TargetingSelector(), "", true)
	alone.Bindings = alone.Bindings[1:]
	want := bindingResult(t, targeting.Resolve(alone), "deny")
	if len(want.Contributions) != 1 || want.ReportingOnly || want.Contributions[0].Check != nil || len(want.Errors) > 0 {
		t.Fatalf("Kyverno binding alone %+v", want)
	}
	k := want.Contributions[0]
	if k.Revision != targeting.EnforcementRevision(targeting.EnforcementInput{Cluster: k.Cluster, BindingUID: "deny-uid", BindingEpoch: 2,
		ProfileUID: "kp-uid", ProfileGeneration: 4, Policy: kyvernoPolicy, BundleDigest: k.BundleDigest, Baseline: testBaseline, ConfigurationDigest: k.ConfigurationDigest,
		Mode: v1alpha1.ModeDeny, NamespaceSelector: v1alpha1.NamespaceSelector{}}) {
		t.Fatalf("Kyverno revision is not its enforcement revision: %+v", k)
	}

	edits := map[string]func(*targeting.Input){
		"unchanged": func(*targeting.Input) {},
		"threshold": func(in *targeting.Input) {
			in.Profiles[0].Generation = 2
			in.Profiles[0].Spec.Policies[1].Parameters = &apiextensionsv1.JSON{Raw: []byte(`{"minimumSeverity":"Low"}`)}
		},
		"restored": func(in *targeting.Input) { in.Profiles[0].Generation = 3 },
		"timing": func(in *targeting.Input) {
			in.Bindings[0].Generation = 9
			in.Bindings[0].Spec.Assessment = &v1alpha1.BindingAssessment{MaxEvidenceAge: "1h"}
		},
		"check set": func(in *targeting.Input) {
			in.Profiles[0].Generation = 4
			in.Profiles[0].Spec.Policies = in.Profiles[0].Spec.Policies[:1]
		},
	}
	for name, edit := range edits {
		in := overlapInput(sel, "", true)
		edit(&in)
		res := targeting.Resolve(in)
		if got := bindingResult(t, res, "deny"); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: Kyverno binding\n%+v\nwant\n%+v", name, got, want)
		}
		if tb := bindingResult(t, res, "b"); !tb.ReportingOnly || len(tb.Contributions) == 0 {
			t.Errorf("%s: Trivy binding %+v", name, tb)
		}
		// Each overlapping contribution keeps its own revision kind in the
		// namespace's eligibility: the Kyverno contributor's is its
		// enforcement revision.
		for _, el := range res.Eligibility {
			for _, c := range el.Contributors {
				if c.Binding.Name == "deny" && c.Revision != k.Revision {
					t.Errorf("%s: Kyverno eligibility contributor revision %s", name, c.Revision)
				}
			}
		}
	}
}

// The evaluation identity comes from the installed descriptor, so the
// production registry, which does not install Trivy, never produces a
// Trivy check revision.
func TestProductionRegistryProducesNoTrivyRevision(t *testing.T) {
	br := bindingResult(t, targeting.Resolve(overlapInput(installed.Registry().TargetingSelector(), "", false)), "b")
	if len(br.Contributions) != 0 {
		t.Fatalf("production resolved Trivy content: %+v", br.Contributions)
	}
	if _, err := installed.Registry().Lookup(trivy.Contract); err == nil || err.Reason != provider.ReasonUnknownProvider {
		t.Fatalf("production lookup of %s: %v", trivy.Contract, err)
	}
}
