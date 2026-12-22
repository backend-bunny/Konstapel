//go:build live

package controller

// TestLiveBundlesHardeningMigration (bundles acceptance group) runs the
// staged migration from the original hardening checks to the independently
// reported konstapel-linux-hardening 0.2.0
// (split-hardening-policy-validations task 2.1;
// docs/integration/linux-hardening.md, "Migrating to 0.2.0").
//
// Both OCI revisions are built from this checkout (released/0.1.0.json and
// definition.json), signed with one per-run in-memory key and served from a
// disposable TLS registry through the production verifier; the vendored pin
// is the image's own content tree. 0.1.0 is format v1 (no named baselines),
// 0.2.0 is format v2 with the baseline nist-800-53-rev5-moderate, and the
// controller runs at the higher minimum version of the two (0.2.0 declares
// 0.7.0), which satisfies both. Admission is real Kyverno.
//
// Since enable-independent-bundle-authoring 6.1, content without named
// baselines no longer resolves. A profile that pins the released 0.1.0
// (with the baseline that spec.baseline now requires) is InvalidConfiguration
// with the missing named baseline, and its binding delivers nothing. The
// original checks therefore come from the vendored content, which declares
// the baseline: two Deny bindings pin it (hm-old-a, hm-old-b), and an
// unrelated Audit binding shares that profile (hm-unrelated).
//
//  1. The replacement is staged as separate Deny bindings on the same
//     namespaces before 0.2.0 is in the registry: they are ContentUnavailable
//     and deliver nothing, and the old bindings keep enforcing.
//  2. Once 0.2.0 is published to the registry, each replacement delivers all
//     seven policies in Deny for the 0.2.0 digest.
//  3. Cutover: hm-b retires its old binding.
//  4. Cutover and rollback: hm-a retires its old binding, then reinstates
//     it and removes the replacement once it is ready again.
//
// Throughout, a probe dry-runs one Pod per original validation (seven) and
// a compliant Pod in both namespaces; any admitted violation is an
// enforcement gap and fails the test. The unrelated binding's policies keep
// their UIDs, generation and spec. The test writes only bundle source
// configuration, ComplianceProfiles and ComplianceBindings, never an engine
// policy.

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/mod/semver"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// hmLiveDefinition is the 0.2.0 definition (the next version).
const hmLiveDefinition = "../../bundles/" + bhBundle + "/definition.json"

// hmCases are one Pod per original validation, each violating exactly that
// validation, and a compliant Pod. The split policies keep the original
// expressions, so each is denied by the combined check and by its
// replacement alike.
func hmCases(ns string) map[string]client.Object {
	pod := func(name string, mut func(*corev1.PodSpec, *corev1.SecurityContext)) client.Object {
		sc := hzSecurityContext()
		spec := hzPodSpec(sc, nil)
		mut(&spec, sc)
		return hzWorkload("Pod", ns, "hm-"+name, spec)
	}
	t, f := true, false
	return map[string]client.Object{
		"compliant":                      pod("compliant", func(*corev1.PodSpec, *corev1.SecurityContext) {}),
		"disallow-privileged-containers": bhPrivileged(ns),
		"disallow-privilege-escalation":  pod("escalation", func(_ *corev1.PodSpec, sc *corev1.SecurityContext) { sc.AllowPrivilegeEscalation = &t }),
		"require-drop-all-capabilities":  pod("no-drop", func(_ *corev1.PodSpec, sc *corev1.SecurityContext) { sc.Capabilities = &corev1.Capabilities{} }),
		"restrict-added-capabilities": pod("add-cap", func(_ *corev1.PodSpec, sc *corev1.SecurityContext) {
			sc.Capabilities.Add = []corev1.Capability{"SYS_ADMIN"}
		}),
		"require-run-as-nonroot": pod("root", func(_ *corev1.PodSpec, sc *corev1.SecurityContext) { sc.RunAsNonRoot = &f }),
		"restrict-pod-seccomp-profile": pod("pod-seccomp", func(s *corev1.PodSpec, _ *corev1.SecurityContext) {
			s.SecurityContext = &corev1.PodSecurityContext{SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeUnconfined}}
		}),
		"require-container-seccomp-profile": pod("container-seccomp", func(_ *corev1.PodSpec, sc *corev1.SecurityContext) { sc.SeccompProfile = nil }),
	}
}

// hmProbe repeatedly dry-runs hmCases in each namespace until stopped.
type hmProbe struct {
	mu     sync.Mutex
	gaps   []string // admitted violations
	over   []string // compliant Pods denied by a Konstapel policy
	other  int      // rejections that name no Konstapel policy
	sweeps int
	cancel context.CancelFunc
	done   chan struct{}
}

// sweep dry-runs every case once in each namespace and reports problems.
func (l *live) hmSweep(ctx context.Context, nss []string) (gaps, over []string, other int) {
	for _, ns := range nss {
		for c, o := range hmCases(ns) {
			err := l.c.Create(ctx, o, client.DryRunAll)
			if ctx.Err() != nil {
				return
			}
			switch {
			case c == "compliant" && err != nil && strings.Contains(err.Error(), "konstapel-"):
				over = append(over, ns+"/"+c+": "+err.Error())
			case c == "compliant":
			case err == nil:
				gaps = append(gaps, time.Now().UTC().Format(time.RFC3339Nano)+" "+ns+"/"+c)
			case !strings.Contains(err.Error(), "konstapel-"):
				other++
			}
		}
	}
	return
}

func (l *live) startHMProbe(nss []string) *hmProbe {
	l.t.Helper()
	l.eventually("every validation denied in "+strings.Join(nss, ", "), func() (bool, string) {
		gaps, over, _ := l.hmSweep(l.ctx, nss)
		return len(gaps) == 0 && len(over) == 0, fmt.Sprint(gaps, over)
	})
	ctx, cancel := context.WithCancel(l.ctx)
	p := &hmProbe{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(p.done)
		for ctx.Err() == nil {
			gaps, over, other := l.hmSweep(ctx, nss)
			if ctx.Err() != nil {
				return
			}
			p.mu.Lock()
			p.gaps, p.over, p.other, p.sweeps = append(p.gaps, gaps...), append(p.over, over...), p.other+other, p.sweeps+1
			p.mu.Unlock()
			time.Sleep(200 * time.Millisecond)
		}
	}()
	return p
}

func (p *hmProbe) stop() {
	p.cancel()
	<-p.done
}

// hmProfile creates a profile that pins bundleName@digest, selects
// baseline (spec.baseline is required) and checks.
func (s *baScenario) hmProfile(name, bundleName, digest, baseline string, checks []string) {
	p := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: v1alpha1.BundleReference{Name: bundleName, Digest: digest}, Baseline: baseline}}
	for _, c := range checks {
		p.Spec.Policies = append(p.Spec.Policies, v1alpha1.ProfilePolicy{Name: c})
	}
	if err := s.l.c.Create(s.l.ctx, p); err != nil {
		s.l.t.Fatal(err)
	}
	s.profiles = append(s.profiles, name)
}

// hmBind binds profile to namespace ns (by its test label).
func (s *baScenario) hmBind(name, ns, profile string, mode v1alpha1.EnforcementMode) {
	b := bindingObj(name, profile, mode, map[string]v1alpha1.LabelValue{envLabel: v1alpha1.LabelValue(ns)})
	b.SetUID("")
	if err := s.l.c.Create(s.l.ctx, b); err != nil {
		s.l.t.Fatal(err)
	}
	if !slices.Contains(s.bindings, name) {
		s.bindings = append(s.bindings, name)
	}
}

// hmDelivered waits until binding is ready on one namespace with exactly
// checks, each the mode's rendering of bundleName@digest, owned by the
// binding; it returns the policies by check.
func (l *live) hmDelivered(binding, bundleName, digest string, mode v1alpha1.EnforcementMode, checks []string) map[string]string {
	l.t.Helper()
	b := l.waitReady(binding, 1)
	if b.Status.Profile == nil || b.Status.Profile.BundleDigest != digest {
		l.t.Fatalf("%s status does not name %s: %s", binding, digest, toJSON(b.Status))
	}
	pols := l.hzPolicyNames(binding)
	if len(pols) != len(checks) {
		l.t.Fatalf("%s delivered %v, want %v", binding, pols, checks)
	}
	for _, c := range checks {
		if pols[c] == "" {
			l.t.Fatalf("%s: %s not delivered: %v", binding, c, pols)
		}
		pol := l.policy(pols[c])
		actions, _, _ := unstructured.NestedStringSlice(pol.Object, "spec", "validationActions")
		a, owners := pol.GetAnnotations(), pol.GetOwnerReferences()
		if a[targeting.AnnotationBundleDigest] != digest || a[targeting.AnnotationBundle] != bundleName ||
			len(actions) != 1 || actions[0] != string(mode) || len(owners) != 1 || owners[0].UID != b.UID {
			l.t.Fatalf("%s: %s is not the %s rendering of %s@%s owned by the binding: %v %v %v", binding, c, mode, bundleName, digest, a, actions, owners)
		}
	}
	return pols
}

// hmPolicyState is a binding's policies by name with their UID, generation and
// spec: what an edit or re-creation would change.
func (l *live) hmPolicyState(binding string) map[string]string {
	out := map[string]string{}
	for _, n := range l.policiesFor(binding) {
		p := l.policy(n)
		out[n] = fmt.Sprintf("%s/%d/%s", p.GetUID(), p.GetGeneration(), toJSON(p.Object["spec"]))
	}
	return out
}

func TestLiveBundlesHardeningMigration(t *testing.T) {
	l := newLive(t)
	l.installCRDs()
	s := newBAScenario(l)
	reg := startOBRegistry(t, l)
	s.containers = append(s.containers, reg.name)

	oldA, revision := bhBuildFrom(t, bhDefinition)
	newA, _ := bhBuildFrom(t, hmLiveDefinition)
	oldDigest, newDigest := oldA.ManifestDigest, newA.ManifestDigest
	if oldA.Descriptor.Version != "0.1.0" || newA.Descriptor.Version != "0.2.0" || oldDigest == newDigest ||
		oldA.Descriptor.Compatibility.Provider != newA.Descriptor.Compatibility.Provider {
		t.Fatalf("digest fixtures: %s@%s, %s@%s", oldA.Descriptor.Version, oldDigest, newA.Descriptor.Version, newDigest)
	}
	// One controller serves both revisions: the higher declared minimum.
	controllerVersion := newA.Descriptor.Compatibility.Konstapel
	if semver.Compare("v"+oldA.Descriptor.Compatibility.Konstapel, "v"+controllerVersion) > 0 {
		controllerVersion = oldA.Descriptor.Compatibility.Konstapel
	}
	oldBaseline, newBaseline := liveProfileBaseline(t, oldA), liveProfileBaseline(t, newA)
	if oldBaseline != "" || newBaseline != liveBaseline {
		t.Fatalf("baselines: 0.1.0 %q, 0.2.0 %q; want none and %s", oldBaseline, newBaseline, liveBaseline)
	}
	var oldChecks, newChecks []string
	for _, p := range oldA.Descriptor.Policies {
		oldChecks = append(oldChecks, p.Name)
	}
	for _, p := range newA.Descriptor.Policies {
		newChecks = append(newChecks, p.Name)
	}
	signer, err := bundletest.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	const repoPath = "org/hardening/" + bhBundle
	src := bhSource(reg.host+"/"+repoPath, signer.Fingerprint, oldA.Descriptor.Source.Repository)
	oldRes, err := signer.Result(oldA, src.Repository, bhBuilder, revision)
	if err != nil {
		t.Fatal(err)
	}
	newRes, err := signer.Result(newA, src.Repository, bhBuilder, revision)
	if err != nil {
		t.Fatal(err)
	}
	bhPush(t, l, reg, src, oldRes)
	vendored := digest(t)
	l.record("fixtures", map[string]any{"bundle": bhBundle, "old": map[string]any{"version": "0.1.0", "digest": oldDigest, "content": oldA.Descriptor.ContentDigest()},
		"new":      map[string]any{"version": "0.2.0", "digest": newDigest, "content": newA.Descriptor.ContentDigest(), "publishedAt": "step 2"},
		"vendored": vendored, "sourceRevision": revision, "proofsPerRevision": len(oldRes.Proofs),
		"controllerVersion": controllerVersion, "oldBaseline": oldBaseline, "newBaseline": newBaseline})

	const ns = "konstapel-bundles-migration"
	s.namespace(ns)
	for _, o := range []client.Object{
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: obCAConfig}, Data: map[string]string{"ca.crt": string(reg.caPEM)}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: obCredSecret}, Type: corev1.SecretTypeDockerConfigJson,
			Data: map[string][]byte{corev1.DockerConfigJsonKey: obDockerConfig(reg.host, "reader-a", reg.users["reader-a"])}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: obKeySecret}, Data: map[string][]byte{"cosign.pub": signer.PublicKey}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: obSourcesCM}, Data: map[string]string{"sources.yaml": obSourcesYAML(t, src)}},
	} {
		l.obApply(o)
	}
	stop := l.startBundleManagerAt(ns, t.TempDir(), controllerVersion)
	t.Cleanup(func() { s.teardown(); stop() })

	for _, n := range []string{"hm-a", "hm-b", "hm-unrelated"} {
		s.namespace(n)
	}
	// 0a. The released 0.1.0 declares no named baseline: a profile of it
	// (with the required baseline) does not resolve, and its binding
	// delivers nothing, though the verified content is available.
	s.hmProfile("hm-released", bhBundle, oldDigest, liveBaseline, oldChecks)
	s.hmBind("hm-released", "hm-a", "hm-released", v1alpha1.ModeDeny)
	refused := l.waitProfile("hm-released", v1alpha1.ReasonInvalidConfiguration, "declares no named baselines")
	l.eventually("hm-released unresolved", func() (bool, string) {
		st := l.binding("hm-released").Status
		c := meta.FindStatusCondition(st.Conditions, v1alpha1.ConditionResolved)
		return c != nil && c.Status == metav1.ConditionFalse && c.Reason == v1alpha1.ReasonInvalidConfiguration &&
			strings.Contains(c.Message, "declares no named baselines"), toJSON(st)
	})
	time.Sleep(6 * time.Second) // several reconciles while unresolved
	if got := l.policiesFor("hm-released"); len(got) != 0 {
		t.Fatalf("a binding of the released 0.1.0 delivered %v", got)
	}
	s.remove([]string{"hm-released"}, []string{"hm-released"})
	l.record("released-0.1.0-refused", map[string]any{"profile": refused, "delivered": "nothing"})

	// 0b. The original checks enforce from the vendored content: Deny on
	// hm-a and hm-b, and an unrelated Audit binding sharing the profile.
	s.hmProfile("hm-old", content.Name, vendored, vendoredBaseline, oldChecks)
	s.hmBind("hm-old-a", "hm-a", "hm-old", v1alpha1.ModeDeny)
	s.hmBind("hm-old-b", "hm-b", "hm-old", v1alpha1.ModeDeny)
	s.hmBind("hm-unrelated", "hm-unrelated", "hm-old", v1alpha1.ModeAudit)
	l.hmDelivered("hm-old-a", content.Name, vendored, v1alpha1.ModeDeny, oldChecks)
	l.hmDelivered("hm-old-b", content.Name, vendored, v1alpha1.ModeDeny, oldChecks)
	l.hmDelivered("hm-unrelated", content.Name, vendored, v1alpha1.ModeAudit, oldChecks)
	unrelated, unrelatedGen := l.hmPolicyState("hm-unrelated"), l.binding("hm-unrelated").Generation
	oldA1, oldB1 := l.hmPolicyState("hm-old-a"), l.hmPolicyState("hm-old-b")
	probe := l.startHMProbe([]string{"hm-a", "hm-b"})
	t.Cleanup(probe.stop)
	l.record("original", map[string]any{"hm-old-a": names(oldA1), "hm-old-b": names(oldB1), "hm-unrelated": names(unrelated)})

	// 1. Staged before the replacement content is available: nothing is
	// delivered for it, and the old bindings keep enforcing unchanged.
	s.hmProfile("hm-new", bhBundle, newDigest, newBaseline, newChecks)
	s.hmBind("hm-new-a", "hm-a", "hm-new", v1alpha1.ModeDeny)
	s.hmBind("hm-new-b", "hm-b", "hm-new", v1alpha1.ModeDeny)
	unavailable := l.waitProfile("hm-new", v1alpha1.ReasonContentUnavailable, "")
	for _, b := range []string{"hm-new-a", "hm-new-b"} {
		l.eventually(b+" unresolved", func() (bool, string) {
			st := l.binding(b).Status
			c := meta.FindStatusCondition(st.Conditions, v1alpha1.ConditionResolved)
			return c != nil && c.Status == metav1.ConditionFalse && c.Reason == v1alpha1.ReasonContentUnavailable, toJSON(st)
		})
		if got := l.policiesFor(b); len(got) != 0 {
			t.Fatalf("%s delivered %v before its content was available", b, got)
		}
	}
	time.Sleep(10 * time.Second) // several probe sweeps and refreshes while unavailable
	for b, want := range map[string]map[string]string{"hm-old-a": oldA1, "hm-old-b": oldB1} {
		l.waitReady(b, 1)
		if got := l.hmPolicyState(b); toJSON(got) != toJSON(want) {
			t.Fatalf("staging changed %s's policies:\n%v\n%v", b, want, got)
		}
	}
	l.record("replacement-unavailable", map[string]any{"profile": unavailable, "delivered": "nothing", "oldBindings": "ready, policies unchanged"})

	// 2. The replacement content becomes available: each staged binding
	// delivers the seven 0.2.0 policies in Deny beside the old ones.
	bhPush(t, l, reg, src, newRes)
	resolved := l.waitProfile("hm-new", "Resolved", "")
	newA1 := l.hmDelivered("hm-new-a", bhBundle, newDigest, v1alpha1.ModeDeny, newChecks)
	newB1 := l.hmDelivered("hm-new-b", bhBundle, newDigest, v1alpha1.ModeDeny, newChecks)
	for b, want := range map[string]map[string]string{"hm-old-a": oldA1, "hm-old-b": oldB1} {
		if got := l.hmPolicyState(b); toJSON(got) != toJSON(want) {
			t.Fatalf("the ready replacement changed %s's policies:\n%v\n%v", b, want, got)
		}
	}
	l.record("replacement-ready", map[string]any{"profile": resolved, "hm-new-a": newA1, "hm-new-b": newB1})

	// 3. Cutover on hm-b.
	s.remove([]string{"hm-old-b"}, nil)
	l.hmDelivered("hm-new-b", bhBundle, newDigest, v1alpha1.ModeDeny, newChecks)
	l.record("cutover-b", map[string]any{"retired": "hm-old-b", "enforcing": "hm-new-b"})

	// 4. Cutover on hm-a, then rollback: reinstate the old pin (the
	// vendored content; the released 0.1.0 no longer resolves), wait until
	// it is ready, then remove the replacement.
	s.remove([]string{"hm-old-a"}, nil)
	l.hmDelivered("hm-new-a", bhBundle, newDigest, v1alpha1.ModeDeny, newChecks)
	time.Sleep(6 * time.Second)
	s.hmBind("hm-old-a", "hm-a", "hm-old", v1alpha1.ModeDeny)
	back := l.hmDelivered("hm-old-a", content.Name, vendored, v1alpha1.ModeDeny, oldChecks)
	s.remove([]string{"hm-new-a"}, nil)
	l.hmDelivered("hm-old-a", content.Name, vendored, v1alpha1.ModeDeny, oldChecks)
	time.Sleep(6 * time.Second)
	l.record("cutover-rollback-a", map[string]any{"retired": "hm-old-a", "reinstated": back, "removed": "hm-new-a"})

	probe.stop()
	probe.mu.Lock()
	gaps, over, other, sweeps := probe.gaps, probe.over, probe.other, probe.sweeps
	probe.mu.Unlock()
	l.record("probe", map[string]any{"namespaces": []string{"hm-a", "hm-b"}, "cases": len(hmCases("")), "sweeps": sweeps,
		"admittedViolations": gaps, "compliantDenied": over, "otherRejections": other})
	if len(gaps) > 0 || len(over) > 0 {
		t.Fatalf("enforcement changed during the migration: admitted violations %v, compliant Pods denied %v", gaps, over)
	}
	if sweeps < 10 {
		t.Fatalf("the probe ran only %d sweeps", sweeps)
	}
	if got := l.hmPolicyState("hm-unrelated"); toJSON(got) != toJSON(unrelated) || l.binding("hm-unrelated").Generation != unrelatedGen {
		t.Fatalf("the unrelated binding changed:\n%v\n%v", unrelated, got)
	}
	l.hmDelivered("hm-unrelated", content.Name, vendored, v1alpha1.ModeAudit, oldChecks)
	l.record("unrelated", map[string]any{"binding": "hm-unrelated", "policies": names(unrelated), "unchanged": "UID, generation and spec"})
}
