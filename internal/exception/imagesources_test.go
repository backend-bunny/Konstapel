package exception

// expand-workload-policy-bundles 3.5: exception acceptances across changes
// of the image-source allowlist (docs/integration/image-sources-walkthrough.md
// and docs/integration/targeting-api.md, "Revisions and replay").
//
// The digest fixture is konstapel-image-sources built from this checkout
// (definition.json), served only under its exact name and digest, with its
// named baseline and the parameter schema of the registry check as content
// declares them. The
// acceptance rules are the owner's lifecycle fixtures
// (testdata/exceptions/lifecycle-matrix.yaml): new-revision-needs-renewal,
// forbidden-overlap-blocks, lifetime-limits, unresolved-mapping-blocks and
// other-policy-still-denies.
// Native grants are not exercised: Konstapel creates none for these checks,
// and grant withdrawal stays blocked upstream (see the policy-exceptions
// documentation).

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

const (
	isBundle   = "konstapel-image-sources"
	isRegistry = "restrict-image-registries"
	isDigest   = "require-image-digest"
	// isBaseline is the named baseline of the official content.
	isBaseline = "nist-800-53-rev5-moderate"
)

// isContent builds the bundle and returns its pin and content.
func isContent(t *testing.T) (v1alpha1.BundleReference, shSource) {
	t.Helper()
	raw, err := os.ReadFile("../../bundles/" + isBundle + "/definition.json")
	if err != nil {
		t.Fatal(err)
	}
	def, err := bundle.LoadDefinition(raw)
	if err != nil {
		t.Fatal(err)
	}
	def.Source.Revision = strings.Repeat("c", 40)
	a, err := bundle.Build(def, os.DirFS("../.."), time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	ref := v1alpha1.BundleReference{Name: isBundle, Digest: a.ManifestDigest}
	c := &targeting.Content{Bundle: targeting.Bundle{Name: isBundle, Digest: a.ManifestDigest}}
	// The official baseline maps both checks (baselinecheck verifies it in
	// internal/bundle, TestOfficialDefinitionsAreFormatV2).
	var all []string
	for _, p := range a.Descriptor.Policies {
		all = append(all, p.Name)
	}
	slices.Sort(all)
	for _, b := range a.Descriptor.Baselines {
		c.Bundle.Baselines = append(c.Bundle.Baselines, targeting.BundleBaseline{Name: b.Name, Policies: all})
	}
	for _, p := range a.Descriptor.Policies {
		src, err := os.ReadFile("../../" + p.Path)
		if err != nil {
			t.Fatal(err)
		}
		m, err := targeting.ParsePolicyManifest(src)
		if err != nil {
			t.Fatal(err)
		}
		scope, err := targeting.PolicyScopeOf(m, targeting.StandardWorkloadScopes)
		if err != nil {
			t.Fatal(err)
		}
		bp := targeting.BundlePolicy{Name: p.Name, Scope: scope}
		if p.ParameterSchema != "" {
			schema, err := os.ReadFile("../../" + p.ParameterSchema)
			if err != nil {
				t.Fatal(err)
			}
			bp.GenericParameters, bp.ParameterContract, bp.ParameterSchema = true, a.Descriptor.ParameterContract, schema
		}
		c.Bundle.Policies = append(c.Bundle.Policies, bp)
	}
	if !slices.EqualFunc(c.Bundle.Policies, []string{isRegistry, isDigest}, func(p targeting.BundlePolicy, n string) bool { return p.Name == n }) ||
		!c.Bundle.Policies[0].GenericParameters || c.Bundle.Policies[1].GenericParameters ||
		len(c.Bundle.Baselines) != 1 || c.Bundle.Baselines[0].Name != isBaseline {
		t.Fatalf("content policies %+v, baselines %+v", c.Bundle.Policies, c.Bundle.Baselines)
	}
	return ref, shSource{ref: c}
}

func isAllowlist(entries string) *apiextensionsv1.JSON {
	return &apiextensionsv1.JSON{Raw: []byte(`{"allowedRegistries":` + entries + `}`)}
}

// isProfile selects both checks; exceptions sets each check's settings.
func isProfile(name string, pin v1alpha1.BundleReference, generation int64, allowlist string, exceptions func(string) v1alpha1.ExceptionSettings) *v1alpha1.ComplianceProfile {
	p := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID("p-" + name), Generation: generation}}
	p.Spec.Bundle, p.Spec.Baseline = pin, isBaseline
	p.Spec.Policies = []v1alpha1.ProfilePolicy{
		{Name: isRegistry, Parameters: isAllowlist(allowlist), Exceptions: exceptions(isRegistry)},
		{Name: isDigest, Exceptions: exceptions(isDigest)},
	}
	return p
}

// isLimits are the self-service lifetimes of the "images" profile.
var isLimits = map[string]time.Duration{isRegistry: 168 * time.Hour, isDigest: 72 * time.Hour}

func isSelfService(check string) v1alpha1.ExceptionSettings { return shSettings(isLimits[check]) }

func isException(ns, policy string, expiry time.Duration) *v1alpha1.ComplianceException {
	ex := shException(ns, policy, expiry)
	ex.Spec.WorkloadSelector = &metav1.LabelSelector{MatchLabels: map[string]string{"app": "cache"}}
	return ex
}

// isWorld is a Deny "images" binding on every namespace with self-service
// checks, and a Forbidden Audit "pci" binding on env=prod (the default
// eligibility: the profile sets no exceptions).
func isWorld(t *testing.T, pin v1alpha1.BundleReference) client.Client {
	t.Helper()
	pci := isProfile("pci", pin, 1, `["registry.example"]`, func(string) v1alpha1.ExceptionSettings { return v1alpha1.ExceptionSettings{} })
	p := binding("pci", pci.Name, map[string]v1alpha1.LabelValue{"env": "prod"})
	p.Spec.Mode = v1alpha1.ModeAudit
	return fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-a", UID: "ns-a-1", Labels: map[string]string{"env": "dev"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-prod", UID: "ns-p-1", Labels: map[string]string{"env": "prod"}}},
		isProfile("images", pin, 1, `["registry.example"]`, isSelfService), binding("images", "images", nil), pci, p,
	).Build()
}

// isEdit replaces the allowlist of the "images" profile, as a profile edit
// does: the generation advances.
func isEdit(t *testing.T, c client.Client, allowlist string) {
	t.Helper()
	p := &v1alpha1.ComplianceProfile{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: "images"}, p); err != nil {
		t.Fatal(err)
	}
	p.Spec.Policies[0].Parameters = isAllowlist(allowlist)
	p.Generation++
	if err := c.Update(context.Background(), p); err != nil {
		t.Fatal(err)
	}
}

// isContribution is the single "images" contribution of check in team-a.
func isContribution(t *testing.T, c client.Client, src shSource, check string) targeting.ContributionRef {
	t.Helper()
	el := shResolve(t, c, src, targeting.NamespaceRef{Name: "team-a", UID: "ns-a-1"}, check).Eligibility
	if el == nil || len(el.Errors) > 0 || len(el.Contributors) != 1 || el.Contributors[0].Binding.Name != "images" {
		t.Fatalf("%s in team-a: %+v", check, el)
	}
	return el.Contributors[0]
}

// An allowlist change, and its rollback to the earlier value, are profile
// edits: each gives both checks new revisions, so an acceptance never
// covers a later revision and each needs an explicit renewal
// (new-revision-needs-renewal). The rollback restores the registry check's
// configuration digest, not its revision or acceptance. Forbidden
// precedence and the lifetime limits hold per check, and an acceptance of
// one check never covers the other (other-policy-still-denies).
func TestImageSourcesAllowlistChangesNeedNewAcceptance(t *testing.T) {
	pin, src := isContent(t)
	c := isWorld(t, pin)
	m, v := NewHandlers(scheme(t), c, src, cluster, historyNamespace, nil)
	m.Now = func() time.Time { return t0 }
	v.Now = m.Now

	// Forbidden: the pci contribution forbids both checks in team-prod.
	for _, check := range []string{isRegistry, isDigest} {
		_, err := admit(t, m, v, request(t, admissionv1.Create, alice, isException("team-prod", check, time.Hour), nil))
		wantDenied(t, err, ReasonForbidden, `"pci"`, "team-prod")
	}

	// Accept both checks in team-a under the first allowlist; each within
	// its own lifetime limit.
	type step struct {
		name string
		refs map[string]targeting.ContributionRef
		// configuration is the configuration digest of each check.
		configuration map[string]string
	}
	resolve := func(name string) step {
		s := step{name: name, refs: map[string]targeting.ContributionRef{}, configuration: map[string]string{}}
		p := &v1alpha1.ComplianceProfile{}
		if err := c.Get(context.Background(), client.ObjectKey{Name: "images"}, p); err != nil {
			t.Fatal(err)
		}
		for i, check := range []string{isRegistry, isDigest} {
			s.refs[check] = isContribution(t, c, src, check)
			cfg, err := targeting.ConfigurationDigest(p.Spec.Policies[i])
			if err != nil {
				t.Fatal(err)
			}
			s.configuration[check] = cfg
		}
		return s
	}
	first := resolve("first")
	accepted := map[string]*v1alpha1.ComplianceException{}
	for _, check := range []string{isRegistry, isDigest} {
		_, err := admit(t, m, v, request(t, admissionv1.Create, alice, isException("team-a", check, isLimits[check]+time.Second), nil))
		wantDenied(t, err, ReasonLifetimeExceeded)
		ex, err := admit(t, m, v, request(t, admissionv1.Create, alice, isException("team-a", check, 48*time.Hour), nil))
		if err != nil {
			t.Fatalf("%s: %v", check, err)
		}
		a := acceptanceOf(t, ex)
		if a.Policy != check || !slices.Equal(revisions(a), []string{"images@" + first.refs[check].Revision}) {
			t.Fatalf("%s: accepted %s %v", check, a.Policy, revisions(a))
		}
		accepted[check] = ex
	}

	// covers reports whether the acceptance of check records the revision
	// of ref, in the acceptance and in its snapshot labels.
	covers := func(check string, ex *v1alpha1.ComplianceException, ref targeting.ContributionRef) bool {
		a := acceptanceOf(t, ex)
		snap, err := NewSnapshot(ex, a)
		if err != nil {
			t.Fatal(err)
		}
		cm, _, err := snap.ConfigMap(historyNamespace)
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(revisions(a), "images@"+ref.Revision) || cm.Labels[RevisionLabel(ref.Revision)] != ""
	}
	// renew renews the acceptance of check explicitly and checks that it
	// records exactly the current revision.
	later := t0
	renew := func(check string, cur targeting.ContributionRef) {
		t.Helper()
		later = later.Add(time.Hour)
		m.Now = func() time.Time { return later }
		v.Now = m.Now
		old := accepted[check]
		r := old.DeepCopy()
		r.Spec.AcceptanceRevision++
		r.Spec.Reason = "reaccepted for the new revision"
		r.Spec.ExpiresAt = metav1.NewTime(later.Add(24 * time.Hour))
		got, err := admit(t, m, v, request(t, admissionv1.Update, alice, r, old))
		if err != nil {
			t.Fatalf("renew %s: %v", check, err)
		}
		if rs := revisions(acceptanceOf(t, got)); !slices.Equal(rs, []string{"images@" + cur.Revision}) {
			t.Errorf("renewal of %s accepted %v, want only %s", check, rs, cur.Revision)
		}
		accepted[check] = got
	}

	steps := []step{first}
	for _, edit := range []struct{ name, allowlist string }{
		{"approved", `["registry.example","mirror.example"]`},
		{"rolled-back", `["registry.example"]`},
	} {
		isEdit(t, c, edit.allowlist)
		cur := resolve(edit.name)
		for _, check := range []string{isRegistry, isDigest} {
			for _, earlier := range steps {
				if cur.refs[check].Revision == earlier.refs[check].Revision {
					t.Errorf("%s: %s reuses the revision of %s", edit.name, check, earlier.name)
				}
			}
			if covers(check, accepted[check], cur.refs[check]) {
				t.Errorf("%s: the acceptance of %s covers the new revision", edit.name, check)
			}
		}
		// The digest check's configuration never changes; the registry
		// check's follows the allowlist, so the rollback restores the first.
		if cur.configuration[isDigest] != first.configuration[isDigest] {
			t.Errorf("%s: the digest check's configuration changed", edit.name)
		}
		wantSame := edit.name == "rolled-back"
		if (cur.configuration[isRegistry] == first.configuration[isRegistry]) != wantSame {
			t.Errorf("%s: registry configuration %s, first %s (equal want %v)", edit.name, cur.configuration[isRegistry], first.configuration[isRegistry], wantSame)
		}
		for _, check := range []string{isRegistry, isDigest} {
			renew(check, cur.refs[check])
		}
		steps = append(steps, cur)
	}

	// An acceptance names one check: it never covers the other check's
	// revision.
	last := steps[len(steps)-1]
	if covers(isRegistry, accepted[isRegistry], last.refs[isDigest]) || covers(isDigest, accepted[isDigest], last.refs[isRegistry]) {
		t.Error("an acceptance covers the other check")
	}
}

// An invalid allowlist leaves the registry check without a contribution:
// no acceptance can name it, while the digest check, which has no
// parameter, stays acceptable under its own new revision
// (unresolved-mapping-blocks).
func TestImageSourcesInvalidAllowlistBlocksOnlyTheRegistryAcceptance(t *testing.T) {
	pin, src := isContent(t)
	c := isWorld(t, pin)
	isEdit(t, c, `[]`)
	m, v := NewHandlers(scheme(t), c, src, cluster, historyNamespace, nil)
	m.Now = func() time.Time { return t0 }
	v.Now = m.Now
	_, err := admit(t, m, v, request(t, admissionv1.Create, alice, isException("team-a", isRegistry, time.Hour), nil))
	wantDenied(t, err, ReasonUnresolved, isRegistry, "InvalidConfiguration", `"images"`)
	ex, err := admit(t, m, v, request(t, admissionv1.Create, alice, isException("team-a", isDigest, time.Hour), nil))
	if err != nil {
		t.Fatalf("the digest check: %v", err)
	}
	if a := acceptanceOf(t, ex); a.Policy != isDigest || len(revisions(a)) != 1 {
		t.Errorf("digest acceptance %s %v", a.Policy, revisions(a))
	}
}
