package controller

// Staged migration from the original hardening checks of the vendored
// bundle to the independently reported OCI konstapel-linux-hardening 0.2.0
// revision (split-hardening-policy-validations task 2.1,
// docs/integration/linux-hardening.md, "Migrating to 0.2.0").
//
// The digest fixtures are the two bundle definitions built from this
// checkout: bundles/konstapel-linux-hardening/released/0.1.0.json and the
// current definition.json (0.2.0). The reconciler reads them through a
// content source keyed by exact name and digest, beside the real vendored
// tree. The released 0.1.0 is bundle format v1 without named baselines: a
// profile that pins it no longer resolves
// (enable-independent-bundle-authoring task 6.1,
// TestHardeningReleased010DoesNotResolve), so the migration starts from the
// vendored content, which ships the same original checks. TestLiveBundlesHardeningMigration runs the same procedure against
// the signed OCI pipeline and real Kyverno admission.
//
// Enforcement is judged per original validation, from the identity map in
// content/linux-hardening/split/variants.json: a validation is enforced in a
// namespace while a ready Deny engine policy selecting it implements either
// its original check or its replacement.

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/baselinecheck"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

const (
	hmBundle = "konstapel-linux-hardening"
	hmOld    = "../../bundles/" + hmBundle + "/released/0.1.0.json"
	hmNew    = "../../bundles/" + hmBundle + "/definition.json"
	// hmPending is the replacement the engine does not accept in the
	// not-ready cases: one half of the disallow-capabilities-strict pair.
	hmPending = "restrict-added-capabilities"
)

var (
	hmOnce     sync.Once
	hmArchives map[string]*bundle.Archive
	hmErr      error
)

// hmBuilt builds both definitions from this checkout once, at a fixed
// source revision and time, so their digests are stable fixtures.
func hmBuilt(t *testing.T) map[string]*bundle.Archive {
	t.Helper()
	hmOnce.Do(func() {
		hmArchives = map[string]*bundle.Archive{}
		for _, p := range []string{hmOld, hmNew} {
			raw, err := os.ReadFile(p)
			if err != nil {
				hmErr = err
				return
			}
			def, err := bundle.LoadDefinition(raw)
			if err != nil {
				hmErr = err
				return
			}
			def.Source.Revision = strings.Repeat("c", 40)
			a, err := bundle.Build(def, os.DirFS("../.."), time.Date(2026, 11, 13, 8, 0, 0, 0, time.UTC))
			if err != nil {
				hmErr = err
				return
			}
			hmArchives[a.Descriptor.Version] = a
		}
	})
	if hmErr != nil {
		t.Fatal(hmErr)
	}
	return hmArchives
}

// hmContent serves the vendored tree and the two built OCI revisions, each
// only under its exact name and digest.
type hmContent struct {
	oci map[string]*targeting.Content // by digest
}

func (h hmContent) Content(ctx context.Context, ref v1alpha1.BundleReference) (*targeting.Content, error) {
	if ref.Name == content.Name {
		return content.Content(ctx, ref)
	}
	if c, ok := h.oci[ref.Digest]; ok && c.Bundle.Name == ref.Name {
		return c, nil
	}
	return nil, &targeting.ContentError{Class: targeting.ContentErrorContentUnavailable, Detail: ref.Name + "@" + ref.Digest}
}

// hmTargetingContent is the targeting view of a built archive: each
// policy's unmodified source manifest and scope, and the named baselines
// with the policies each maps, as OCIContent reads it.
func hmTargetingContent(t *testing.T, a *bundle.Archive) *targeting.Content {
	t.Helper()
	d, files, err := bundle.Unpack(a.Layer)
	if err != nil {
		t.Fatal(err)
	}
	sums := map[string]string{}
	for _, f := range d.Files {
		sums[f.Path] = f.SHA256
	}
	c := &targeting.Content{Bundle: targeting.Bundle{Name: d.Name, Digest: a.ManifestDigest, Provider: d.Compatibility.Provider},
		Policies: map[string]targeting.PolicySource{}}
	if len(d.Baselines) > 0 {
		mapped, err := baselinecheck.CheckContent(d, files)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range d.Baselines {
			c.Bundle.Baselines = append(c.Bundle.Baselines, targeting.BundleBaseline{Name: b.Name, Policies: mapped[b.Name]})
		}
	}
	for _, p := range d.Policies {
		m, err := targeting.ParsePolicyManifest(files[p.Path].Data)
		if err != nil {
			t.Fatal(err)
		}
		scope, err := targeting.PolicyScopeOf(m, targeting.StandardWorkloadScopes)
		if err != nil {
			t.Fatal(err)
		}
		kind, _ := m["apiVersion"].(string)
		k, _ := m["kind"].(string)
		c.Bundle.Policies = append(c.Bundle.Policies, targeting.BundlePolicy{Name: p.Name, Scope: scope, Kind: kind + "/" + k})
		c.Policies[p.Name] = targeting.PolicySource{Manifest: m, SourceDigest: "sha256:" + sums[p.Path], ParametersValidated: true}
	}
	return c
}

// hmIdentity is one original validation and its 0.2.0 check.
type hmIdentity struct{ from, to string }

func hmIdentities(t *testing.T) []hmIdentity {
	t.Helper()
	raw, err := os.ReadFile("../../content/linux-hardening/split/variants.json")
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Identities []struct {
			From, To struct {
				Check string `json:"check"`
			}
		} `json:"identities"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	var out []hmIdentity
	for _, i := range m.Identities {
		out = append(out, hmIdentity{i.From.Check, i.To.Check})
	}
	if len(out) != 7 {
		t.Fatalf("identity map has %d validations, want 7", len(out))
	}
	return out
}

type hmEnv struct {
	*env
	ids              []hmIdentity
	oldChecks        []string
	newChecks        []string
	oldPin, newPin   v1alpha1.BundleReference
	unrelatedBefore  map[string]string
	unrelatedProfile string
}

// newHMEnv starts from an enforcing Deny binding old-deny on namespace prod
// pinned to the vendored content with the original checks (those of the
// released 0.1.0), plus an unrelated Audit binding on dev that shares the
// old profile. Both are engine-ready.
func newHMEnv(t *testing.T) *hmEnv {
	t.Helper()
	built := hmBuilt(t)
	oldA, newA := built["0.1.0"], built["0.2.0"]
	if oldA == nil || newA == nil || oldA.ManifestDigest == newA.ManifestDigest {
		t.Fatalf("digest fixtures: %v", built)
	}
	h := &hmEnv{ids: hmIdentities(t)}
	for _, p := range oldA.Descriptor.Policies {
		h.oldChecks = append(h.oldChecks, p.Name)
	}
	for _, p := range newA.Descriptor.Policies {
		h.newChecks = append(h.newChecks, p.Name)
	}
	h.newPin = v1alpha1.BundleReference{Name: hmBundle, Digest: newA.ManifestDigest}
	h.oldPin = v1alpha1.BundleReference{Name: content.Name, Digest: digest(t)}
	oldProfile := hmProfile("hardening-old", h.oldPin, h.oldChecks)
	newProfile := hmProfile("hardening-new", h.newPin, h.newChecks)
	h.env = newEnv(t, nsObj("prod", "environment", "production"), nsObj("dev", "environment", "development"), oldProfile, newProfile,
		bindingObj("old-deny", oldProfile.Name, v1alpha1.ModeDeny, map[string]v1alpha1.LabelValue{"environment": "production"}),
		bindingObj("unrelated", oldProfile.Name, v1alpha1.ModeAudit, map[string]v1alpha1.LabelValue{"environment": "development"}))
	h.r.Content = hmContent{oci: map[string]*targeting.Content{
		oldA.ManifestDigest: hmTargetingContent(t, oldA), newA.ManifestDigest: hmTargetingContent(t, newA)}}
	h.unrelatedProfile = oldProfile.Name
	h.settle("old-deny", "unrelated")
	h.requireReady("old-deny", len(h.oldChecks))
	h.requireReady("unrelated", len(h.oldChecks))
	h.unrelatedBefore = h.owned("uid-unrelated")
	h.requireEnforced("initial")
	return h
}

func hmProfile(name string, pin v1alpha1.BundleReference, checks []string) *v1alpha1.ComplianceProfile {
	// The vendored content and 0.2.0 declare the same named baseline.
	p := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID("uid-" + name), Generation: 1},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: pin, Baseline: vendoredBaseline}}
	for _, c := range checks {
		p.Spec.Policies = append(p.Spec.Policies, v1alpha1.ProfilePolicy{Name: c})
	}
	return p
}

// settle reconciles the bindings, lets the engine accept every policy
// except the hmPending replacements held in pending, and reconciles again.
func (h *hmEnv) settle(bindings ...string) { h.settleExcept(nil, bindings...) }

func (h *hmEnv) settleExcept(pending map[string]bool, bindings ...string) {
	h.t.Helper()
	for _, b := range bindings {
		h.reconcile(b)
	}
	for _, p := range h.policies() {
		h.ready[p.GetName()] = !pending[p.GetName()]
	}
	for _, b := range bindings {
		h.reconcile(b)
	}
}

// stage adds new-deny: the 0.2.0 profile with the same mode and selector as
// old-deny. The engine accepts every replacement except hmPending.
func (h *hmEnv) stage() (pending string) {
	h.t.Helper()
	b := bindingObj("new-deny", "hardening-new", v1alpha1.ModeDeny, map[string]v1alpha1.LabelValue{"environment": "production"})
	if err := h.c.Create(context.Background(), b); err != nil {
		h.t.Fatal(err)
	}
	h.reconcile("new-deny")
	pending = h.policyOf("uid-new-deny", hmPending)
	h.settleExcept(map[string]bool{pending: true}, "new-deny")
	return pending
}

// retire deletes a binding. Its engine policies carry the binding's
// controller owner reference, so the API server's garbage collector removes
// them; the fake client has none, so this does what it would.
func (h *hmEnv) retire(name string) {
	h.t.Helper()
	b := h.binding(name)
	if err := h.c.Delete(context.Background(), b); err != nil {
		h.t.Fatal(err)
	}
	h.reconcile(name)
	for _, p := range h.policies() {
		if p.GetLabels()[targeting.LabelBindingUID] == string(b.UID) {
			if err := h.c.Delete(context.Background(), &p); err != nil {
				h.t.Fatal(err)
			}
		}
	}
}

// owned maps a binding's engine policies to their resource version and spec.
func (h *hmEnv) owned(uid string) map[string]string {
	out := map[string]string{}
	for _, p := range h.policies() {
		if p.GetLabels()[targeting.LabelBindingUID] == uid {
			out[p.GetName()] = p.GetResourceVersion() + "/" + statusJSON(p.Object["spec"])
		}
	}
	return out
}

func (h *hmEnv) policyOf(uid, check string) string {
	h.t.Helper()
	for _, p := range h.policies() {
		if p.GetLabels()[targeting.LabelBindingUID] == uid && p.GetAnnotations()[targeting.AnnotationPolicy] == check {
			return p.GetName()
		}
	}
	h.t.Fatalf("binding %s has no engine policy for %s", uid, check)
	return ""
}

func (h *hmEnv) requireReady(name string, policies int) {
	h.t.Helper()
	b := h.binding(name)
	if c := cond(b, v1alpha1.ConditionEngineReady); c.Status != metav1.ConditionTrue {
		h.t.Fatalf("%s EngineReady %s/%s: %s", name, c.Status, c.Reason, c.Message)
	}
	if got := len(h.owned(string(b.UID))); got != policies {
		h.t.Fatalf("%s owns %d engine policies, want %d", name, got, policies)
	}
}

// requireEnforced checks that every original validation is enforced in
// prod (by its old check or its replacement, ready and Deny), and that the
// unrelated binding and its shared profile are untouched.
func (h *hmEnv) requireEnforced(step string) {
	h.t.Helper()
	if g := h.gap(); g != "" {
		h.t.Fatalf("%s: %s", step, g)
	}
	if h.unrelatedBefore != nil {
		if got := h.owned("uid-unrelated"); statusJSON(got) != statusJSON(h.unrelatedBefore) {
			h.t.Fatalf("%s: the unrelated binding's engine policies changed:\n%v\n%v", step, h.unrelatedBefore, got)
		}
		h.requireReady("unrelated", len(h.oldChecks))
		p := &v1alpha1.ComplianceProfile{}
		if err := h.c.Get(context.Background(), client.ObjectKey{Name: h.unrelatedProfile}, p); err != nil || p.Spec.Bundle != h.oldPin || p.Generation != 1 {
			h.t.Fatalf("%s: the shared old profile changed: %v %+v", step, err, p.Spec.Bundle)
		}
	}
}

// gap names the first original validation that no ready Deny engine policy
// for prod enforces, through its old check or its replacement.
func (h *hmEnv) gap() string {
	h.t.Helper()
	deny := map[string]bool{}
	list := &v1alpha1.ComplianceBindingList{}
	if err := h.c.List(context.Background(), list); err != nil {
		h.t.Fatal(err)
	}
	selectsProd := map[string]bool{}
	for _, b := range list.Items {
		if b.Spec.Mode == v1alpha1.ModeDeny && b.Spec.NamespaceSelector.MatchLabels["environment"] == "production" && b.DeletionTimestamp.IsZero() {
			selectsProd[string(b.UID)] = true
		}
	}
	for _, p := range h.policies() {
		if selectsProd[p.GetLabels()[targeting.LabelBindingUID]] && h.ready[p.GetName()] {
			deny[p.GetAnnotations()[targeting.AnnotationPolicy]] = true
		}
	}
	for _, id := range h.ids {
		if !deny[id.from] && !deny[id.to] {
			return "enforcement gap: neither " + id.from + " nor its replacement " + id.to + " is ready in Deny for prod"
		}
	}
	return ""
}

// TestHardeningStagedMigration runs the documented procedure from the
// vendored pin: stage new-deny beside old-deny, keep the old binding while
// one replacement is not ready, cut over, then roll back by reinstating the
// old binding before removing the replacement. Enforcement never has a gap,
// the unrelated binding never changes, and the test writes only
// ComplianceBindings (no engine policy is edited).
func TestHardeningStagedMigration(t *testing.T) {
	for _, from := range []string{"vendored"} {
		t.Run(from, func(t *testing.T) {
			h := newHMEnv(t)
			oldPolicies := h.owned("uid-old-deny")

			// 1. One replacement is not ready: the new binding says so and
			// names it; the old binding and its policies are untouched.
			pending := h.stage()
			b := h.binding("new-deny")
			requireNotCurrent(t, b, v1alpha1.ReasonReplacementPending)
			if c := cond(b, v1alpha1.ConditionEngineReady); !strings.Contains(c.Message, pending) {
				t.Fatalf("EngineReady does not name the pending replacement %s: %s", pending, c.Message)
			}
			if b.Status.Profile == nil || b.Status.Profile.BundleDigest != h.newPin.Digest || len(h.owned("uid-new-deny")) != len(h.newChecks) {
				t.Fatalf("new-deny status %s owns %v", statusJSON(b.Status), h.owned("uid-new-deny"))
			}
			h.reconcile("old-deny")
			if got := h.owned("uid-old-deny"); statusJSON(got) != statusJSON(oldPolicies) {
				t.Fatalf("staging changed the old binding's policies:\n%v\n%v", oldPolicies, got)
			}
			h.requireReady("old-deny", len(h.oldChecks))
			h.requireEnforced("one replacement not ready")
			for range 3 { // the engine still does not accept it
				if res := h.reconcile("new-deny"); res.RequeueAfter != TransitionRequeue {
					t.Fatalf("pending replacement must requeue: %+v", res)
				}
			}

			// 2. Complete cutover: every replacement ready, then retire.
			h.settle("new-deny")
			h.requireReady("new-deny", len(h.newChecks))
			h.requireEnforced("replacements ready")
			h.retire("old-deny")
			h.reconcile("new-deny")
			h.requireReady("new-deny", len(h.newChecks))
			if left := h.owned("uid-old-deny"); len(left) != 0 {
				t.Fatalf("retired binding left %v", left)
			}
			h.requireEnforced("cut over")

			// 3. Rollback: reinstate the old pin beside the replacement,
			// wait until it is ready, then remove the replacement.
			back := bindingObj("old-deny", "hardening-old", v1alpha1.ModeDeny, map[string]v1alpha1.LabelValue{"environment": "production"})
			back.UID = "uid-old-deny-rollback"
			if err := h.c.Create(context.Background(), back); err != nil {
				t.Fatal(err)
			}
			h.reconcile("old-deny")
			requireNotCurrent(t, h.binding("old-deny"), v1alpha1.ReasonReplacementPending)
			h.requireEnforced("rollback staged")
			h.settle("old-deny")
			h.requireReady("old-deny", len(h.oldChecks))
			h.retire("new-deny")
			h.reconcile("old-deny")
			h.requireReady("old-deny", len(h.oldChecks))
			h.requireEnforced("rolled back")
		})
	}
}

// TestHardeningMigrationAbandonedBeforeCutover: when a replacement never
// becomes ready, removing the staged binding is the rollback; the old
// binding was never touched.
func TestHardeningMigrationAbandonedBeforeCutover(t *testing.T) {
	h := newHMEnv(t)
	oldPolicies := h.owned("uid-old-deny")
	h.stage()
	h.retire("new-deny")
	h.reconcile("old-deny")
	if got := h.owned("uid-old-deny"); statusJSON(got) != statusJSON(oldPolicies) {
		t.Fatalf("abandoning the migration changed the old binding's policies:\n%v\n%v", oldPolicies, got)
	}
	h.requireReady("old-deny", len(h.oldChecks))
	h.requireEnforced("abandoned")
}

// TestHardeningPinEditInPlace documents why the migration stages a separate
// binding. Repinning the enforcing profile to 0.2.0 while it still names
// the old IDs fails resolution and keeps the applied policies (no silent
// partial replacement). Naming the new IDs in the same edit removes the two
// combined checks at once, because new logical IDs are not replacements of
// old ones: until both halves of each pair are ready, a validation would
// be unenforced. The documented migration never edits the enforcing
// profile in place.
func TestHardeningPinEditInPlace(t *testing.T) {
	h := newHMEnv(t)
	h.unrelatedBefore = nil // this test edits the shared profile on purpose
	before := h.owned("uid-old-deny")
	p := &v1alpha1.ComplianceProfile{}
	if err := h.c.Get(context.Background(), client.ObjectKey{Name: "hardening-old"}, p); err != nil {
		t.Fatal(err)
	}

	// Old IDs on the new pin: UnknownPolicy, nothing withdrawn.
	p.Spec.Bundle, p.Generation = h.newPin, 2
	if err := h.c.Update(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	h.reconcile("old-deny")
	b := h.binding("old-deny")
	if c := cond(b, v1alpha1.ConditionResolved); c.Status != metav1.ConditionFalse || c.Reason != v1alpha1.ReasonUnknownPolicy ||
		!strings.Contains(c.Message, "disallow-capabilities-strict") || !strings.Contains(c.Message, "restrict-seccomp-strict") {
		t.Fatalf("old IDs on the 0.2.0 pin: Resolved %s/%s %s", c.Status, c.Reason, c.Message)
	}
	for name := range before {
		if _, ok := h.owned("uid-old-deny")[name]; !ok {
			t.Fatalf("an unresolved repin withdrew %s", name)
		}
	}
	h.requireEnforced("old IDs on the new pin")

	// New IDs in place: the combined checks are withdrawn before their
	// replacements are ready.
	if err := h.c.Get(context.Background(), client.ObjectKey{Name: "hardening-old"}, p); err != nil {
		t.Fatal(err)
	}
	p.Spec.Policies, p.Generation = nil, 3
	for _, c := range h.newChecks {
		p.Spec.Policies = append(p.Spec.Policies, v1alpha1.ProfilePolicy{Name: c})
	}
	if err := h.c.Update(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	h.reconcile("old-deny")
	checks := map[string]bool{}
	for _, o := range h.policies() {
		if o.GetLabels()[targeting.LabelBindingUID] == "uid-old-deny" {
			checks[o.GetAnnotations()[targeting.AnnotationPolicy]] = true
		}
	}
	if checks["disallow-capabilities-strict"] || checks["restrict-seccomp-strict"] || !checks["disallow-privileged-containers"] {
		t.Fatalf("in-place repin: delivery retired by logical ID differently than documented: %v", checks)
	}
	if g := h.gap(); !strings.Contains(g, "enforcement gap") {
		t.Fatalf("an in-place repin with unready replacements must leave a gap (why the migration stages a binding); got %q", g)
	}
}

// TestHardeningReleased010DoesNotResolve: the released 0.1.0 is bundle
// format v1 without named baselines. A Deny binding whose profile pins it
// reports InvalidConfiguration that names the pin, and no engine policy is
// delivered (enable-independent-bundle-authoring task 6.1).
func TestHardeningReleased010DoesNotResolve(t *testing.T) {
	oldA := hmBuilt(t)["0.1.0"]
	pin := v1alpha1.BundleReference{Name: hmBundle, Digest: oldA.ManifestDigest}
	var checks []string
	for _, p := range oldA.Descriptor.Policies {
		checks = append(checks, p.Name)
	}
	profile := hmProfile("hardening-010", pin, checks)
	e := newEnv(t, nsObj("prod", "environment", "production"), profile,
		bindingObj("deny-010", profile.Name, v1alpha1.ModeDeny, map[string]v1alpha1.LabelValue{"environment": "production"}))
	e.r.Content = hmContent{oci: map[string]*targeting.Content{oldA.ManifestDigest: hmTargetingContent(t, oldA)}}
	e.reconcile("deny-010")
	b := e.binding("deny-010")
	c := cond(b, v1alpha1.ConditionResolved)
	if c.Status != metav1.ConditionFalse || c.Reason != v1alpha1.ReasonInvalidConfiguration ||
		!strings.Contains(c.Message, hmBundle+"@"+pin.Digest) || !strings.Contains(c.Message, "declares no named baselines") {
		t.Fatalf("a 0.1.0 pin: Resolved %s/%s %s", c.Status, c.Reason, c.Message)
	}
	if got := e.policies(); len(got) != 0 {
		t.Fatalf("a 0.1.0 pin delivered %d engine policies", len(got))
	}
}

// TestHardeningRepinTo010HoldsAppliedPolicies: an enforcing profile that
// is repinned to the released 0.1.0 does not resolve. The binding reports
// InvalidConfiguration and keeps the engine policies it applied before,
// unchanged, so enforcement has no gap (docs/policy-bundles.md, "Profile
// migration for 0.7.0").
func TestHardeningRepinTo010HoldsAppliedPolicies(t *testing.T) {
	h := newHMEnv(t)
	h.unrelatedBefore = nil // this test edits the shared profile on purpose
	before := h.owned("uid-old-deny")
	old := v1alpha1.BundleReference{Name: hmBundle, Digest: hmBuilt(t)["0.1.0"].ManifestDigest}
	p := &v1alpha1.ComplianceProfile{}
	if err := h.c.Get(context.Background(), client.ObjectKey{Name: "hardening-old"}, p); err != nil {
		t.Fatal(err)
	}
	p.Spec.Bundle, p.Generation = old, 2
	if err := h.c.Update(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	h.reconcile("old-deny")
	c := cond(h.binding("old-deny"), v1alpha1.ConditionResolved)
	if c.Status != metav1.ConditionFalse || c.Reason != v1alpha1.ReasonInvalidConfiguration ||
		!strings.Contains(c.Message, hmBundle+"@"+old.Digest) || !strings.Contains(c.Message, "declares no named baselines") {
		t.Fatalf("a repin to 0.1.0: Resolved %s/%s %s", c.Status, c.Reason, c.Message)
	}
	if got := h.owned("uid-old-deny"); statusJSON(got) != statusJSON(before) {
		t.Fatalf("an unresolved repin changed the applied policies:\n%v\n%v", before, got)
	}
	h.requireEnforced("repinned to 0.1.0")
}
