package exception

// split-hardening-policy-validations 2.2: exception eligibility, lifetime and
// acceptance across the hardening split (docs/integration/linux-hardening.md,
// "Exceptions across the split").
//
// The digest fixtures are the two konstapel-linux-hardening definitions built
// from this checkout (released/0.1.0.json and definition.json, 0.2.0) plus the
// vendored tree, served only under their exact name and digest. Central
// exception settings are per logical check, so the 0.2.0 profiles copy each
// original check's settings to every replacement the identity map in
// content/linux-hardening/split/variants.json lists for it.
//
// The acceptance rules are the owner's lifecycle fixtures
// (testdata/exceptions/lifecycle-matrix.yaml): forbidden-overlap-blocks,
// lifetime-limits, renewal-rechecks-eligibility, unresolved-mapping-blocks,
// other-policy-still-denies and extra-contribution-not-inherited. Grant
// withdrawal and every native-grant case stay blocked upstream (see the
// policy-exceptions documentation) and are not exercised here.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	vendoredpkg "github.com/backend-bunny/Konstapel/internal/bundle/vendored"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

const shBundle = "konstapel-linux-hardening"

// shPins are the content the split migrates between.
type shPins struct {
	vendored, v010, v020 v1alpha1.BundleReference
	oldChecks, newChecks []string
	// from maps each 0.2.0 check to the original check it replaces.
	from   map[string]string
	source shSource
}

type shSource map[v1alpha1.BundleReference]*targeting.Content

func (s shSource) Content(_ context.Context, ref v1alpha1.BundleReference) (*targeting.Content, error) {
	if c, ok := s[ref]; ok {
		return c, nil
	}
	return nil, targeting.ErrContentUnavailable
}

// shBaseline is the named baseline that a profile of each pin selects. The
// released 0.1.0 declares none. The vendored content declares its named
// baseline (task 6.1).
var shBaseline = map[v1alpha1.BundleReference]string{}

var (
	shOnce sync.Once
	shVal  *shPins
	shErr  error
)

func shBuilt(t *testing.T) *shPins {
	t.Helper()
	shOnce.Do(func() { shVal, shErr = buildPins() })
	if shErr != nil {
		t.Fatal(shErr)
	}
	return shVal
}

func buildPins() (*shPins, error) {
	p := &shPins{from: map[string]string{}, source: shSource{}}
	for _, path := range []string{"released/0.1.0.json", "definition.json"} {
		raw, err := os.ReadFile("../../bundles/" + shBundle + "/" + path)
		if err != nil {
			return nil, err
		}
		def, err := bundle.LoadDefinition(raw)
		if err != nil {
			return nil, err
		}
		def.Source.Revision = strings.Repeat("c", 40)
		a, err := bundle.Build(def, os.DirFS("../.."), time.Date(2026, 11, 13, 8, 0, 0, 0, time.UTC))
		if err != nil {
			return nil, err
		}
		ref := v1alpha1.BundleReference{Name: shBundle, Digest: a.ManifestDigest}
		c := &targeting.Content{Bundle: targeting.Bundle{Name: shBundle, Digest: a.ManifestDigest}}
		var names []string
		for _, pol := range a.Descriptor.Policies {
			names = append(names, pol.Name)
			c.Bundle.Policies = append(c.Bundle.Policies, targeting.BundlePolicy{Name: pol.Name, Scope: targeting.ScopeNamespaced})
		}
		// The format v2 definition (0.2.0) has one named baseline that maps
		// every check (baselinecheck verifies it in internal/bundle,
		// TestOfficialDefinitionsAreFormatV2); profiles of it select it.
		for _, b := range a.Descriptor.Baselines {
			c.Bundle.Baselines = append(c.Bundle.Baselines, targeting.BundleBaseline{Name: b.Name, Policies: slices.Sorted(slices.Values(names))})
			shBaseline[ref] = b.Name
		}
		p.source[ref] = c
		if a.Descriptor.Version == "0.1.0" {
			p.v010, p.oldChecks = ref, names
		} else {
			p.v020, p.newChecks = ref, names
		}
	}
	sums, err := os.ReadFile("../../content/SHA256SUMS")
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(sums)
	vendored := targeting.LocalContent{Root: "../../content", Name: "konstapel-vendored", Policies: assessment.ShippedPolicies, Baselines: vendoredBaselines}
	p.vendored = v1alpha1.BundleReference{Name: vendored.Name, Digest: "sha256:" + hex.EncodeToString(sum[:])}
	shBaseline[p.vendored] = vendoredpkg.BaselineName
	vc, err := vendored.Content(context.Background(), p.vendored)
	if err != nil {
		return nil, err
	}
	p.source[p.vendored] = vc

	raw, err := os.ReadFile("../../content/linux-hardening/split/variants.json")
	if err != nil {
		return nil, err
	}
	var m struct {
		Identities []struct {
			From, To struct {
				Check string `json:"check"`
			}
		} `json:"identities"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	for _, id := range m.Identities {
		p.from[id.To.Check] = id.From.Check
	}
	return p, nil
}

// shOriginal is the central setting of each original check in the baseline
// profile: one Forbidden check and distinct lifetimes for the others.
var shOriginal = map[string]time.Duration{
	"disallow-privileged-containers": 0,
	"disallow-privilege-escalation":  168 * time.Hour,
	"disallow-capabilities-strict":   720 * time.Hour,
	"require-run-as-nonroot":         72 * time.Hour,
	"restrict-seccomp-strict":        336 * time.Hour,
}

func shSettings(d time.Duration) v1alpha1.ExceptionSettings {
	if d == 0 {
		return v1alpha1.ExceptionSettings{} // Forbidden by default
	}
	return v1alpha1.ExceptionSettings{Eligibility: v1alpha1.ExceptionsSelfService, MaxLifetime: &metav1.Duration{Duration: d}}
}

func settingString(d time.Duration) string {
	if d == 0 {
		return string(v1alpha1.ExceptionsForbidden)
	}
	return string(v1alpha1.ExceptionsSelfService) + "/" + d.String()
}

// vendoredBaselines serves the named baselines of the vendored tree through
// the shared vendored reader, as bundle/content.Vendored does for the
// controller. This test does not import bundle/content: its tests reach the
// storage packages, so the CI test scope (scripts/ci/classify.py) would
// select this package for each storage change.
func vendoredBaselines(digest string) ([]targeting.BundleBaseline, error) {
	t, err := vendoredpkg.Read(os.DirFS("../.."))
	if err != nil {
		return nil, err
	}
	if t.Digest != digest {
		return nil, fmt.Errorf("the vendored content changed from %s to %s while it was read", digest, t.Digest)
	}
	var out []targeting.BundleBaseline
	for _, b := range t.Baselines {
		out = append(out, targeting.BundleBaseline{Name: b.Name, Policies: append([]string{}, b.Policies...)})
	}
	return out, nil
}

func shProfile(name string, pin v1alpha1.BundleReference, checks []string, setting func(string) v1alpha1.ExceptionSettings) *v1alpha1.ComplianceProfile {
	p := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID("p-" + name), Generation: 1}}
	p.Spec.Bundle, p.Spec.Baseline = pin, shBaseline[pin]
	for _, c := range checks {
		p.Spec.Policies = append(p.Spec.Policies, v1alpha1.ProfilePolicy{Name: c, Exceptions: setting(c)})
	}
	return p
}

// shWorld is one side of the migration, every name prefixed: a Deny baseline
// on every namespace with shOriginal, a 48h Audit "short" binding on
// env=dev and a Forbidden Audit "pci" binding on env=prod. original maps
// each check to the original check whose settings it carries.
func shWorld(prefix string, pin v1alpha1.BundleReference, checks []string, original func(string) string) []client.Object {
	baseline := shProfile(prefix+"-baseline", pin, checks, func(c string) v1alpha1.ExceptionSettings { return shSettings(shOriginal[original(c)]) })
	short := shProfile(prefix+"-short", pin, checks, func(string) v1alpha1.ExceptionSettings { return shSettings(48 * time.Hour) })
	pci := shProfile(prefix+"-pci", pin, checks, func(string) v1alpha1.ExceptionSettings {
		return v1alpha1.ExceptionSettings{Eligibility: v1alpha1.ExceptionsForbidden}
	})
	b := binding(prefix+"-baseline", baseline.Name, nil)
	s := binding(prefix+"-short", short.Name, map[string]v1alpha1.LabelValue{"env": "dev"})
	s.Spec.Mode = v1alpha1.ModeAudit
	f := binding(prefix+"-pci", pci.Name, map[string]v1alpha1.LabelValue{"env": "prod"})
	f.Spec.Mode = v1alpha1.ModeAudit
	return []client.Object{baseline, short, pci, b, s, f}
}

func shNamespaces() []client.Object {
	return []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-a", UID: "ns-a-1", Labels: map[string]string{"env": "dev"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-b", UID: "ns-b-1", Labels: map[string]string{"env": "test"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-prod", UID: "ns-p-1", Labels: map[string]string{"env": "prod"}}},
	}
}

func shClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	return fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(append(shNamespaces(), objs...)...).Build()
}

func (p *shPins) oldWorld(pin v1alpha1.BundleReference) []client.Object {
	return shWorld("old", pin, p.oldChecks, func(c string) string { return c })
}

// newWorld copies each original check's settings to its replacements.
func (p *shPins) newWorld() []client.Object {
	return shWorld("new", p.v020, p.newChecks, func(c string) string { return p.from[c] })
}

func shResolve(t *testing.T, c client.Client, src targeting.ContentSource, ns targeting.NamespaceRef, policy string) Resolution {
	t.Helper()
	r := &ClusterResolver{Reader: c, Content: src, Cluster: cluster}
	res, err := r.Resolve(context.Background(), ns, policy)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

var shRefs = []targeting.NamespaceRef{{Name: "team-a", UID: "ns-a-1"}, {Name: "team-b", UID: "ns-b-1"}, {Name: "team-prod", UID: "ns-p-1"}}

func contributorBindings(el *targeting.Eligibility, prefix string) []string {
	var out []string
	for _, c := range el.Contributors {
		out = append(out, strings.TrimPrefix(c.Binding.Name, prefix))
	}
	return out
}

func contributorRevisions(el *targeting.Eligibility) []string {
	var out []string
	for _, c := range el.Contributors {
		out = append(out, c.Revision)
	}
	return out
}

func trimAll(ss []string, prefix string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = strings.TrimPrefix(s, prefix)
	}
	return out
}

// (a) With settings copied through the identity map, every 0.2.0 check has
// exactly the effective eligibility, shortest lifetime, contributing
// bindings and restricting bindings of the original check it replaces, in
// every namespace, from the original checks of the vendored content. Only
// the revisions differ. The released 0.1.0 declares no named baseline and
// no longer resolves (TestSplitHardeningReleased010DoesNotResolve).
func TestSplitHardeningEligibilityMatchesTheOriginal(t *testing.T) {
	p := shBuilt(t)
	if len(p.oldChecks) != 5 || len(p.newChecks) != 7 || len(p.from) != 7 {
		t.Fatalf("fixtures: %d old, %d new checks, %d identities", len(p.oldChecks), len(p.newChecks), len(p.from))
	}
	want := map[string]map[string]string{ // namespace -> original check -> effective/lifetime
		"team-a":    {},
		"team-b":    {},
		"team-prod": {},
	}
	for check, d := range shOriginal {
		want["team-b"][check] = settingString(d)
		want["team-prod"][check] = "Forbidden"
		if d == 0 {
			want["team-a"][check] = "Forbidden"
		} else {
			want["team-a"][check] = settingString(min(d, 48*time.Hour))
		}
	}
	for name, pin := range map[string]v1alpha1.BundleReference{"vendored": p.vendored} {
		t.Run(name, func(t *testing.T) {
			old := shClient(t, p.oldWorld(pin)...)
			split := shClient(t, p.newWorld()...)
			for _, ns := range shRefs {
				for _, to := range p.newChecks {
					from := p.from[to]
					o, n := shResolve(t, old, p.source, ns, from), shResolve(t, split, p.source, ns, to)
					if o.Eligibility == nil || n.Eligibility == nil || len(o.Eligibility.Errors)+len(n.Eligibility.Errors) > 0 {
						t.Fatalf("%s %s->%s: unresolved %+v / %+v", ns.Name, from, to, o.Eligibility, n.Eligibility)
					}
					oe, ne := o.Eligibility, n.Eligibility
					if got := effective(ne); got != effective(oe) || got != want[ns.Name][from] {
						t.Errorf("%s %s->%s: eligibility %s, original %s, want %s", ns.Name, from, to, got, effective(oe), want[ns.Name][from])
					}
					if !slices.Equal(contributorBindings(ne, "new-"), contributorBindings(oe, "old-")) {
						t.Errorf("%s %s->%s: contributors %v, original %v", ns.Name, from, to, contributorBindings(ne, "new-"), contributorBindings(oe, "old-"))
					}
					if !slices.Equal(trimAll(n.Restrictive, "new-"), trimAll(o.Restrictive, "old-")) {
						t.Errorf("%s %s->%s: restricted by %v, original by %v", ns.Name, from, to, n.Restrictive, o.Restrictive)
					}
					for _, r := range contributorRevisions(ne) {
						if slices.Contains(contributorRevisions(oe), r) {
							t.Errorf("%s %s->%s: revision %s is shared with the original", ns.Name, from, to, r)
						}
					}
				}
			}
		})
	}
}

// Task 6.1 removed v1 targeting: the released 0.1.0 declares no named
// baseline, so a profile of it resolves no check. Every original check is
// then Forbidden in every namespace, with no contributor and the binding's
// InvalidConfiguration problem, so nothing of the split's migration
// starts from that pin: it starts from the vendored content or the 0.2.0
// candidate.
func TestSplitHardeningReleased010DoesNotResolve(t *testing.T) {
	p := shBuilt(t)
	if _, ok := shBaseline[p.v010]; ok {
		t.Fatalf("the released 0.1.0 declares the baseline %q", shBaseline[p.v010])
	}
	old := shClient(t, p.oldWorld(p.v010)...)
	for _, ns := range shRefs {
		for _, check := range p.oldChecks {
			r := shResolve(t, old, p.source, ns, check)
			el := r.Eligibility
			if el == nil || el.Effective != v1alpha1.ExceptionsForbidden || len(el.Contributors) != 0 || len(el.Errors) == 0 || len(r.Restrictive) != 0 {
				t.Fatalf("%s/%s: %+v restricted by %v, want Forbidden without contributors", ns.Name, check, el, r.Restrictive)
			}
			for _, e := range el.Errors {
				if e.Reason != targeting.ReasonInvalidConfiguration || e.Policy != "" || !strings.Contains(e.Message, p.v010.Name+"@"+p.v010.Digest) ||
					!strings.Contains(e.Message, "declares no named baselines") || !strings.Contains(e.Message, "no longer resolves") {
					t.Fatalf("%s/%s: problem %+v", ns.Name, check, e)
				}
			}
		}
	}
}

func effective(el *targeting.Eligibility) string {
	if el.Effective != v1alpha1.ExceptionsSelfService {
		return string(el.Effective)
	}
	return settingString(el.MaxLifetime.Duration)
}

func shException(ns, policy string, expiry time.Duration) *v1alpha1.ComplianceException {
	ex := exceptionObj(ns, 1, nil)
	ex.Name = policy
	ex.Spec.Policy = policy
	ex.Spec.ExpiresAt = metav1.NewTime(t0.Add(expiry))
	return ex
}

// (b), (c) An acceptance recorded against an original check never covers a
// 0.2.0 contribution. Its policy and revision set are frozen at acceptance;
// the split checks are other logical policies with new revisions, and an
// unchanged check's 0.2.0 contribution is an extra revision the acceptance
// never accepted (extra-contribution-not-inherited). After the old binding
// is retired an original check cannot be accepted or renewed at all, and
// each replacement needs its own acceptance under the copied limits.
func TestSplitHardeningAcceptancesDoNotTransfer(t *testing.T) {
	p := shBuilt(t)
	c := shClient(t, p.oldWorld(p.vendored)...)
	m, v := NewHandlers(scheme(t), c, p.source, cluster, historyNamespace, nil)
	m.Now = func() time.Time { return t0 }
	v.Now = m.Now
	teamB := shRefs[1]

	// Before the migration: accept every eligible original check in team-b.
	accepted := map[string]*v1alpha1.ComplianceException{}
	for _, check := range p.oldChecks {
		ex, err := admit(t, m, v, request(t, admissionv1.Create, alice, shException("team-b", check, 48*time.Hour), nil))
		if shOriginal[check] == 0 {
			wantDenied(t, err, ReasonForbidden, `"old-baseline"`)
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", check, err)
		}
		accepted[check] = ex
	}

	// Stage the 0.2.0 bindings beside the old ones.
	for _, o := range p.newWorld() {
		if err := c.Create(context.Background(), o); err != nil {
			t.Fatal(err)
		}
	}
	for _, to := range p.newChecks {
		from := p.from[to]
		ex := accepted[from]
		if ex == nil {
			continue
		}
		a := acceptanceOf(t, ex)
		snap, err := NewSnapshot(ex, a)
		if err != nil {
			t.Fatal(err)
		}
		cm, _, err := snap.ConfigMap(historyNamespace)
		if err != nil {
			t.Fatal(err)
		}
		cur := shResolve(t, c, p.source, teamB, to).Eligibility
		var fresh []string
		for _, ref := range cur.Contributors {
			if strings.HasPrefix(ref.Binding.Name, "new-") {
				fresh = append(fresh, ref.Revision)
			}
		}
		if len(fresh) != 1 {
			t.Fatalf("%s: %d 0.2.0 contributions in team-b", to, len(fresh))
		}
		if slices.Contains(revisions(a), "new-baseline@"+fresh[0]) || cm.Labels[RevisionLabel(fresh[0])] != "" {
			t.Errorf("%s: the acceptance of %s covers the 0.2.0 revision", to, from)
		}
		if to != from && (a.Policy == to || cm.Labels[targeting.LabelPolicyHash] == targeting.PolicyHash(to)) {
			t.Errorf("%s: the acceptance of %s names the replacement", to, from)
		}
		if to == from && len(cur.Contributors) != 2 {
			t.Errorf("%s: unchanged check has contributors %v during the overlap", to, cur.Contributors)
		}
	}

	// Retire the old bindings: an original split check no longer applies, so
	// neither a renewal nor a new acceptance can name it, and nothing
	// resolves it to a replacement.
	for _, name := range []string{"old-baseline", "old-short", "old-pci"} {
		b := &v1alpha1.ComplianceBinding{}
		if err := c.Get(context.Background(), client.ObjectKey{Name: name}, b); err != nil {
			t.Fatal(err)
		}
		if err := c.Delete(context.Background(), b); err != nil {
			t.Fatal(err)
		}
	}
	later := t0.Add(24 * time.Hour)
	m.Now = func() time.Time { return later }
	v.Now = m.Now
	for _, from := range []string{"disallow-capabilities-strict", "restrict-seccomp-strict"} {
		ex := accepted[from]
		renew := ex.DeepCopy()
		renew.Spec.AcceptanceRevision = 2
		renew.Spec.Reason = "renewed after the split"
		renew.Spec.ExpiresAt = metav1.NewTime(later.Add(time.Hour))
		_, err := admit(t, m, v, request(t, admissionv1.Update, alice, renew, ex))
		wantDenied(t, err, ReasonNotApplicable, from)
		fresh := shException("team-b", from, 24*time.Hour+time.Hour)
		fresh.Name = from + "-again"
		_, err = admit(t, m, v, request(t, admissionv1.Create, alice, fresh, nil))
		wantDenied(t, err, ReasonNotApplicable, from)
	}
	// An unchanged check is renewed explicitly; the renewal records only the
	// 0.2.0 contribution.
	{
		ex := accepted["disallow-privilege-escalation"]
		renew := ex.DeepCopy()
		renew.Spec.AcceptanceRevision = 2
		renew.Spec.Reason = "reaccepted on 0.2.0"
		renew.Spec.ExpiresAt = metav1.NewTime(later.Add(time.Hour))
		got, err := admit(t, m, v, request(t, admissionv1.Update, alice, renew, ex))
		if err != nil {
			t.Fatal(err)
		}
		if r := revisions(acceptanceOf(t, got)); len(r) != 1 || !strings.HasPrefix(r[0], "new-baseline@") {
			t.Errorf("renewal accepted %v", r)
		}
	}

	// Explicit reacceptance of each replacement, under its copied lifetime.
	for _, to := range p.newChecks {
		limit := shOriginal[p.from[to]]
		if limit == 0 {
			_, err := admit(t, m, v, request(t, admissionv1.Create, alice, shException("team-b", to, 25*time.Hour), nil))
			wantDenied(t, err, ReasonForbidden, `"new-baseline"`)
			continue
		}
		over := shException("team-b", to, 24*time.Hour+limit+time.Second)
		_, err := admit(t, m, v, request(t, admissionv1.Create, alice, over, nil))
		wantDenied(t, err, ReasonLifetimeExceeded)
		if to == "disallow-privilege-escalation" {
			continue // renewed above
		}
		got, err := admit(t, m, v, request(t, admissionv1.Create, alice, shException("team-b", to, 24*time.Hour+limit), nil))
		if err != nil {
			t.Fatalf("%s: %v", to, err)
		}
		if a := acceptanceOf(t, got); a.Policy != to || len(revisions(a)) != 1 || !strings.HasPrefix(revisions(a)[0], "new-baseline@") {
			t.Errorf("%s: accepted %s %v", to, a.Policy, revisions(a))
		}
	}
}

// (d) Forbidden precedence holds for each replacement: a Forbidden Audit
// contribution forbids beside a permissive one, and an omitted setting is
// Forbidden, so copying a setting to only one half never widens the other.
// Precedence is per logical check: a Forbidden contribution on an original
// check does not constrain its replacements, so the migration must carry it.
func TestSplitHardeningForbiddenPrecedence(t *testing.T) {
	p := shBuilt(t)
	c := shClient(t, p.newWorld()...)
	m, v := NewHandlers(scheme(t), c, p.source, cluster, historyNamespace, nil)
	m.Now = func() time.Time { return t0 }
	v.Now = m.Now
	for _, to := range p.newChecks {
		_, err := admit(t, m, v, request(t, admissionv1.Create, alice, shException("team-prod", to, time.Hour), nil))
		wantDenied(t, err, ReasonForbidden, `"new-pci"`, "team-prod")
		if err != nil && strings.Contains(err.Error(), `"new-baseline"`) && shOriginal[p.from[to]] != 0 {
			t.Errorf("%s: the permissive contribution is named as restrictive: %v", to, err)
		}
	}

	// Copying the setting to only one half leaves the other Forbidden.
	partial := shProfile("partial", p.v020, []string{"require-drop-all-capabilities", "restrict-added-capabilities"}, func(c string) v1alpha1.ExceptionSettings {
		if c == "require-drop-all-capabilities" {
			return shSettings(720 * time.Hour)
		}
		return v1alpha1.ExceptionSettings{}
	})
	pc := shClient(t, partial, binding("partial", partial.Name, nil))
	pm, pv := NewHandlers(scheme(t), pc, p.source, cluster, historyNamespace, nil)
	pm.Now = func() time.Time { return t0 }
	pv.Now = pm.Now
	if _, err := admit(t, pm, pv, request(t, admissionv1.Create, alice, shException("team-b", "require-drop-all-capabilities", time.Hour), nil)); err != nil {
		t.Fatal(err)
	}
	_, err := admit(t, pm, pv, request(t, admissionv1.Create, alice, shException("team-b", "restrict-added-capabilities", time.Hour), nil))
	wantDenied(t, err, ReasonForbidden, `"partial"`)

	// An original pci binding left on the old pin does not forbid the
	// replacements: only a 0.2.0 Forbidden contribution does.
	oc := shClient(t, append(p.oldWorld(p.vendored), p.newWorld()...)...)
	f := &v1alpha1.ComplianceBinding{}
	if err := oc.Get(context.Background(), client.ObjectKey{Name: "new-pci"}, f); err != nil {
		t.Fatal(err)
	}
	if err := oc.Delete(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	prod := shRefs[2]
	if el := shResolve(t, oc, p.source, prod, "disallow-capabilities-strict").Eligibility; el == nil || el.Effective != v1alpha1.ExceptionsForbidden {
		t.Fatalf("original check in team-prod: %+v", el)
	}
	for _, to := range []string{"require-drop-all-capabilities", "restrict-added-capabilities"} {
		el := shResolve(t, oc, p.source, prod, to).Eligibility
		if el == nil || el.Effective != v1alpha1.ExceptionsSelfService || slices.Contains(contributorBindings(el, ""), "old-pci") {
			t.Errorf("%s in team-prod without new-pci: %+v", to, el)
		}
	}
}

// shPick returns the profiles and bindings with the given names.
func shPick(objs []client.Object, names ...string) []client.Object {
	var out []client.Object
	for _, o := range objs {
		if slices.Contains(names, o.GetName()) {
			out = append(out, o)
		}
	}
	return out
}

// shMigration drives one staged migration through the real acceptance
// webhooks. prior records, per namespace and check identity, whether a
// self-service acceptance was rejected before the migration started; a
// replacement inherits its original check's state.
type shMigration struct {
	t     *testing.T
	p     *shPins
	c     client.Client
	m     *Mutator
	v     *Validator
	prior map[string]map[string]bool
	n     int
}

func (p *shPins) migration(t *testing.T, pin v1alpha1.BundleReference) *shMigration {
	c := shClient(t, p.oldWorld(pin)...)
	m, v := NewHandlers(scheme(t), c, p.source, cluster, historyNamespace, nil)
	m.Now = func() time.Time { return t0 }
	v.Now = m.Now
	s := &shMigration{t: t, p: p, c: c, m: m, v: v, prior: map[string]map[string]bool{}}
	for _, ns := range shRefs {
		s.prior[ns.Name] = map[string]bool{}
		for _, check := range p.oldChecks {
			s.prior[ns.Name][check] = !s.open(ns.Name, check)
		}
		for _, to := range p.newChecks {
			s.prior[ns.Name][to] = s.prior[ns.Name][p.from[to]]
		}
	}
	return s
}

// open reports whether a self-service acceptance of check in ns is admitted.
func (s *shMigration) open(ns, check string) bool {
	s.n++
	ex := shException(ns, check, time.Hour)
	ex.Name = check + "-" + strconv.Itoa(s.n)
	_, err := admit(s.t, s.m, s.v, request(s.t, admissionv1.Create, alice, ex, nil))
	return err == nil
}

// windows lists every check identity, old or new, that is self-service in a
// namespace where it (or the original it replaces) was Forbidden before.
func (s *shMigration) windows() []string {
	var out []string
	for _, ns := range shRefs {
		for _, check := range append(slices.Clone(s.p.oldChecks), s.p.newChecks...) {
			if s.prior[ns.Name][check] && s.open(ns.Name, check) && !slices.Contains(out, ns.Name+"/"+check) {
				out = append(out, ns.Name+"/"+check)
			}
		}
	}
	slices.Sort(out)
	return out
}

func (s *shMigration) stage(names ...string) {
	for _, o := range shPick(s.p.newWorld(), names...) {
		if err := s.c.Create(context.Background(), o); err != nil {
			s.t.Fatal(err)
		}
	}
}

func (s *shMigration) retire(names ...string) {
	for _, name := range names {
		b := &v1alpha1.ComplianceBinding{}
		if err := s.c.Get(context.Background(), client.ObjectKey{Name: name}, b); err != nil {
			s.t.Fatal(err)
		}
		if err := s.c.Delete(context.Background(), b); err != nil {
			s.t.Fatal(err)
		}
	}
}

// shRenamed are the four 0.2.0 checks whose IDs differ from their originals.
var shRenamed = []string{"require-drop-all-capabilities", "restrict-added-capabilities", "restrict-pod-seccomp-profile", "require-container-seccomp-profile"}

// Owner decision 2026-12-03: a Forbidden setting on an old check ID is not
// inherited by its renamed replacements, so the migration must put the
// replacement restriction in place before the old one goes. The staged order
// (restricting 0.2.0 binding first, then the permissive ones, then retire the
// permissive old bindings, and the restricting old binding last) never opens
// a window: no check identity, old or new, becomes self-service where it or
// its original was Forbidden. Both sides overlap throughout. The original
// checks are the vendored content's: the released 0.1.0 no longer resolves
// (TestSplitHardeningReleased010DoesNotResolve).
func TestSplitHardeningStagedRestrictionOrder(t *testing.T) {
	p := shBuilt(t)
	for name, pin := range map[string]v1alpha1.BundleReference{"vendored": p.vendored} {
		t.Run(name, func(t *testing.T) {
			s := p.migration(t, pin)
			for _, ns := range shRefs {
				for _, check := range p.oldChecks {
					want := ns.Name == "team-prod" || check == "disallow-privileged-containers"
					if s.prior[ns.Name][check] != want {
						t.Fatalf("%s/%s before the migration: Forbidden=%v", ns.Name, check, s.prior[ns.Name][check])
					}
				}
			}
			step := func(what string) {
				t.Helper()
				if w := s.windows(); len(w) > 0 {
					t.Errorf("after %s: self-service where Forbidden before: %v", what, w)
				}
			}
			step("nothing")

			// 1. The replacement restriction first.
			s.stage("new-pci")
			for _, to := range shRenamed {
				el := shResolve(t, s.c, p.source, shRefs[2], to)
				if el.Eligibility == nil || el.Eligibility.Effective != v1alpha1.ExceptionsForbidden || !slices.Equal(el.Restrictive, []string{"new-pci"}) {
					t.Errorf("%s in team-prod after staging new-pci: %+v restricted by %v", to, el.Eligibility, el.Restrictive)
				}
				ex := shException("team-prod", to, time.Hour)
				ex.Name = to + "-verify"
				_, err := admit(t, s.m, s.v, request(t, admissionv1.Create, alice, ex, nil))
				wantDenied(t, err, ReasonForbidden, `"new-pci"`, "team-prod")
			}
			step("staging the restricting 0.2.0 binding")

			// 2. Then the permissive replacements, overlapping the old pin.
			s.stage("new-baseline", "new-short")
			step("staging the permissive 0.2.0 bindings")

			// 3. Retire the old permissive bindings, then the old restriction.
			s.retire("old-baseline", "old-short")
			step("retiring the old permissive bindings")
			s.retire("old-pci")
			step("retiring the old restricting binding")
			for _, to := range p.newChecks {
				if el := shResolve(t, s.c, p.source, shRefs[2], to); !slices.Equal(el.Restrictive, []string{"new-pci"}) &&
					!slices.Equal(el.Restrictive, []string{"new-baseline", "new-pci"}) {
					t.Errorf("%s in team-prod after the cutover: restricted by %v", to, el.Restrictive)
				}
			}
		})
	}
}

// The negative case: without the replacement restriction the order matters.
// A permissive 0.2.0 binding staged while only the old pin restricts opens
// the renamed checks at once (the old Forbidden does not carry over), and
// retiring the old restriction before its replacement exists opens the old
// checks too. Staging the replacement restriction closes the new identities
// again.
func TestSplitHardeningRestrictionRemovedTooEarly(t *testing.T) {
	p := shBuilt(t)
	// The original checks of the vendored content: the released 0.1.0 has
	// no named baseline, and the migration order does not depend on the
	// pin of the original checks (TestSplitHardeningStagedRestrictionOrder).
	s := p.migration(t, p.vendored)
	prod := func(checks ...string) []string {
		var out []string
		for _, c := range checks {
			out = append(out, "team-prod/"+c)
		}
		slices.Sort(out)
		return out
	}

	s.stage("new-baseline", "new-short")
	if w, want := s.windows(), prod(shRenamed...); !slices.Equal(w, want) {
		t.Errorf("permissive 0.2.0 before new-pci: windows %v, want %v", w, want)
	}
	// An unchanged ID keeps the old pin's Forbidden: same logical check.
	ex := shException("team-prod", "disallow-privilege-escalation", time.Hour)
	ex.Name = "unchanged-verify"
	_, err := admit(t, s.m, s.v, request(t, admissionv1.Create, alice, ex, nil))
	wantDenied(t, err, ReasonForbidden, `"old-pci"`)

	s.retire("old-pci")
	want := prod(append(slices.Clone(shRenamed), "disallow-capabilities-strict", "restrict-seccomp-strict",
		"disallow-privilege-escalation", "require-run-as-nonroot")...)
	if w := s.windows(); !slices.Equal(w, want) {
		t.Errorf("old restriction retired before its replacement: windows %v, want %v", w, want)
	}

	s.stage("new-pci")
	if w, want := s.windows(), prod("disallow-capabilities-strict", "restrict-seccomp-strict"); !slices.Equal(w, want) {
		t.Errorf("after staging new-pci late: windows %v, want %v (old IDs stay open until old-baseline goes)", w, want)
	}
}
