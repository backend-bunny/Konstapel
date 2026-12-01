//go:build live

package controller

// TestLiveBundlesHardeningSplitMatrix (bundles acceptance group) is the live
// Kyverno outcome matrix of the split hardening checks
// (split-hardening-policy-validations task 3.1).
//
// konstapel-linux-hardening 0.2.0 is built from this checkout
// (definition.json), signed with a per-run in-memory key and served from a
// disposable TLS registry through the production verifier, as in
// TestLiveBundlesHardening. One profile selects all seven shipped policies;
// it is bound in Deny to sm-deny and in Audit, with assessments, to sm-audit.
//
// Each split pair (require-drop-all-capabilities + restrict-added-capabilities
// from disallow-capabilities-strict, restrict-pod-seccomp-profile +
// require-container-seccomp-profile from restrict-seccomp-strict) is
// exercised in its four combinations: both pass (the compliant case, which
// also passes the other pair), first fails, second fails, both fail. Every
// other check passes in every case, so a denial or a fail can only come from
// the pair under test.
//
//   - Deny: a Pod, a Deployment and a CronJob of each case are dry-run
//     created in sm-deny. Admission rejects exactly the cases in which either
//     half fails, and the rejection names exactly the failing policies.
//   - Audit: every case is admitted in sm-audit. A Pod and a zero-replica
//     Deployment (with the ReplicaSet it owns) of each case exist before any
//     policy is installed, so they are reported only by background scanning.
//     The scheduled run's published package attributes every one of the
//     seven checks on every subject independently: one Attributable
//     observation per check and subject with its own engine policy, binding
//     UID, enforcement revision, check index 0 and its own report result,
//     failing exactly the failing halves. Nothing is Missing, so the
//     original Kyverno first-failure gap (docs/release-readiness.md) does
//     not apply to the split revision; TestLiveHardeningBackground keeps
//     asserting it for the vendored two-validation policies.

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/s3store"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// smPairs are the split pairs by original policy: validation 0, then 1.
var smPairs = map[string][2]string{
	"disallow-capabilities-strict": {"require-drop-all-capabilities", "restrict-added-capabilities"},
	"restrict-seccomp-strict":      {"restrict-pod-seccomp-profile", "require-container-seccomp-profile"},
}

// smCase is one outcome combination: the checks it fails (none for the
// compliant case) and how it changes the compliant Pod spec.
type smCase struct {
	name  string
	fails []string
	mut   func(*corev1.PodSpec, *corev1.SecurityContext)
}

func smCases() []smCase {
	caps, sec := smPairs["disallow-capabilities-strict"], smPairs["restrict-seccomp-strict"]
	unconfined := func(s *corev1.PodSpec) {
		s.SecurityContext = &corev1.PodSecurityContext{SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeUnconfined}}
	}
	return []smCase{
		{"both-pass", nil, func(*corev1.PodSpec, *corev1.SecurityContext) {}},
		// Capabilities: no drop of ALL; an added capability other than
		// NET_BIND_SERVICE (NET_ADMIN, which the API allows together with
		// allowPrivilegeEscalation: false); both.
		{"caps-first-fail", []string{caps[0]}, func(_ *corev1.PodSpec, sc *corev1.SecurityContext) { sc.Capabilities = &corev1.Capabilities{} }},
		{"caps-second-fail", []string{caps[1]}, func(_ *corev1.PodSpec, sc *corev1.SecurityContext) {
			sc.Capabilities.Add = []corev1.Capability{"NET_ADMIN"}
		}},
		{"caps-both-fail", []string{caps[0], caps[1]}, func(_ *corev1.PodSpec, sc *corev1.SecurityContext) {
			sc.Capabilities = &corev1.Capabilities{Add: []corev1.Capability{"NET_ADMIN"}}
		}},
		// Seccomp: an Unconfined Pod profile overridden by the container's
		// RuntimeDefault (only the Pod-level check fails); no profile at
		// either level (only the effective-container check fails); an
		// Unconfined Pod profile the container inherits (both fail).
		{"seccomp-first-fail", []string{sec[0]}, func(s *corev1.PodSpec, _ *corev1.SecurityContext) { unconfined(s) }},
		{"seccomp-second-fail", []string{sec[1]}, func(_ *corev1.PodSpec, sc *corev1.SecurityContext) { sc.SeccompProfile = nil }},
		{"seccomp-both-fail", []string{sec[0], sec[1]}, func(s *corev1.PodSpec, sc *corev1.SecurityContext) {
			unconfined(s)
			sc.SeccompProfile = nil
		}},
	}
}

// smWorkload is case c as a Pod, a zero-replica Deployment or a CronJob
// named prefix+case.
func smWorkload(form, ns, prefix string, c smCase) client.Object {
	sc := hzSecurityContext()
	spec := hzPodSpec(sc, nil)
	c.mut(&spec, sc)
	o := hzWorkload(form, ns, prefix+c.name, spec)
	if d, ok := o.(*appsv1.Deployment); ok {
		zero := int32(0)
		d.Spec.Replicas = &zero
	}
	return o
}

// smDenial checks one admission result against the failing checks: admitted
// when none fails, otherwise denied naming exactly the failing policies.
func smDenial(err error, policies map[string]string, fails []string) string {
	if len(fails) == 0 {
		if err != nil {
			return "denied: " + err.Error()
		}
		return ""
	}
	if err == nil {
		return "admitted"
	}
	msg := err.Error()
	for c, name := range policies {
		if named := strings.Contains(msg, name); named != slices.Contains(fails, c) {
			return fmt.Sprintf("names %s (%s) %v: %s", c, name, named, msg)
		}
	}
	return ""
}

func TestLiveBundlesHardeningSplitMatrix(t *testing.T) {
	l := newLive(t)
	l.installCRDs()
	s := newBAScenario(l)
	reg := startOBRegistry(t, l)
	s.containers = append(s.containers, reg.name)
	root, _ := filepath.Abs("../..")
	pub := startS3(t, l)
	ConfigureAssessments(AssessmentRuntime{Publisher: pub, StagingDir: t.TempDir(), ContentRoot: root, Poll: 3 * time.Second, PublishTimeout: time.Minute, Workers: 2,
		Ready: func(ctx context.Context) error { _, err := pub.Ready(ctx); return err }})
	t.Cleanup(func() { ConfigureAssessments(AssessmentRuntime{}) })

	a, revision := bhBuildFrom(t, hmLiveDefinition)
	bundleDigest := a.ManifestDigest
	var checks []string
	for _, p := range a.Descriptor.Policies {
		checks = append(checks, p.Name)
	}
	for _, pair := range smPairs {
		for _, c := range pair {
			if !slices.Contains(checks, c) {
				t.Fatalf("%s@%s does not ship %s: %v", a.Descriptor.Version, bundleDigest, c, checks)
			}
		}
	}
	signer, err := bundletest.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	const repoPath = "org/hardening/" + bhBundle
	src := bhSource(reg.host+"/"+repoPath, signer.Fingerprint, a.Descriptor.Source.Repository)
	res, err := signer.Result(a, src.Repository, bhBuilder, revision)
	if err != nil {
		t.Fatal(err)
	}
	bhPush(t, l, reg, src, res)
	l.record("published", map[string]any{"bundle": bhBundle, "version": a.Descriptor.Version, "digest": bundleDigest,
		"contentDigest": a.Descriptor.ContentDigest(), "sourceRevision": revision, "checks": checks, "pairs": smPairs})

	const ns = "konstapel-bundles-split"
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

	// Pre-existing Audit subjects: created before any policy exists, so only
	// background scanning reports them.
	s.namespace("sm-deny")
	s.namespace("sm-audit")
	cases := smCases()
	caseOf := map[string]smCase{} // subject UID -> case
	for _, c := range cases {
		for _, form := range []string{"Pod", "Deployment"} {
			o := smWorkload(form, "sm-audit", "sm-", c)
			if err := l.c.Create(l.ctx, o); err != nil {
				t.Fatalf("seed %s %s: %v", form, o.GetName(), err)
			}
			caseOf[string(o.GetUID())] = c
		}
	}
	l.eventually("every seeded Deployment owns its ReplicaSet", func() (bool, string) {
		var sets appsv1.ReplicaSetList
		_ = l.c.List(l.ctx, &sets, client.InNamespace("sm-audit"))
		n := 0
		for _, rs := range sets.Items {
			if owner := metav1.GetControllerOf(&rs); owner != nil {
				if c, ok := caseOf[string(owner.UID)]; ok {
					caseOf[string(rs.UID)] = c
					n++
				}
			}
		}
		return n == len(cases), fmt.Sprintf("%d of %d", n, len(cases))
	})
	seededAt := time.Now()

	stop := l.startBundleManagerAt(ns, t.TempDir(), a.Descriptor.Compatibility.Konstapel)
	t.Cleanup(func() { s.teardown(); stop() })
	s.hmProfile("sm-split", bhBundle, bundleDigest, checks)
	s.hmBind("sm-deny", "sm-deny", "sm-split", v1alpha1.ModeDeny)
	ab := bindingObj("sm-audit", "sm-split", v1alpha1.ModeAudit, map[string]v1alpha1.LabelValue{envLabel: "sm-audit"})
	ab.SetUID("")
	ab.Spec.Assessment = &v1alpha1.BindingAssessment{Interval: "24h", CollectionTimeout: "90s"}
	if err := l.c.Create(l.ctx, ab); err != nil {
		t.Fatal(err)
	}
	s.bindings = append(s.bindings, ab.Name)
	deny := l.hmDelivered("sm-deny", bhBundle, bundleDigest, v1alpha1.ModeDeny, checks)
	audit := l.hmDelivered("sm-audit", bhBundle, bundleDigest, v1alpha1.ModeAudit, checks)
	l.record("delivered", map[string]any{"deny": deny, "audit": audit})

	// Deny: wait until Kyverno enforces every failing case, then check the
	// whole matrix on Pods and pod-template controllers once.
	forms := []string{"Pod", "Deployment", "CronJob"}
	l.eventually("Kyverno enforces the split checks in sm-deny", func() (bool, string) {
		for _, c := range cases {
			if got := smDenial(l.c.Create(l.ctx, smWorkload("Pod", "sm-deny", "sm-", c), client.DryRunAll), deny, c.fails); got != "" &&
				(got == "admitted" || strings.HasPrefix(got, "denied")) {
				return false, c.name + ": " + got
			}
		}
		return true, ""
	})
	denials := map[string]string{}
	for _, c := range cases {
		for _, form := range forms {
			err := l.c.Create(l.ctx, smWorkload(form, "sm-deny", "sm-", c), client.DryRunAll)
			if got := smDenial(err, deny, c.fails); got != "" {
				t.Errorf("Deny %s/%s (fails %v): %s", form, c.name, c.fails, got)
			}
			if err != nil {
				denials[form+"/"+c.name] = err.Error()
			}
		}
	}
	l.record("deny-matrix", map[string]any{"forms": forms, "denials": denials})

	// Audit: every case is admitted on every form, repeatedly.
	for i := 0; i < 3; i++ {
		for _, c := range cases {
			for _, form := range forms {
				if err := l.c.Create(l.ctx, smWorkload(form, "sm-audit", "sm-dry-", c), client.DryRunAll); err != nil {
					t.Fatalf("Audit denied %s/%s: %v", form, c.name, err)
				}
			}
		}
		time.Sleep(2 * time.Second)
	}
	l.record("audit-admitted", map[string]any{"forms": forms, "cases": len(cases)})

	// Background: the scheduled run's published package.
	var run *v1alpha1.AssessmentRun
	l.eventually("scheduled background run published", func() (bool, string) {
		var runs v1alpha1.AssessmentRunList
		_ = l.c.List(l.ctx, &runs)
		for i := range runs.Items {
			r := &runs.Items[i]
			if r.Spec.BindingRef.Name == ab.Name && r.Status.Phase == v1alpha1.RunCompleted && r.Status.Publication != nil && r.Status.Publication.Phase == "Committed" {
				run = r
				return true, ""
			}
		}
		return false, toJSON(l.binding(ab.Name).Status.Assessment)
	})
	rc, _, err := pub.Open(l.ctx, publication.RunRef{ClusterID: run.Status.Scope.ClusterID, BindingUID: run.Status.Binding.UID, RunUID: string(run.UID)})
	if err != nil {
		t.Fatal(err)
	}
	archive, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	untar(t, archive, dir)
	if _, err := s3store.ValidatePackage(dir); err != nil {
		t.Fatalf("package does not validate: %v", err)
	}
	var capture collector.CaptureV2
	if err := assessment.Read(filepath.Join(dir, "capture.json"), &capture); err != nil {
		t.Fatal(err)
	}
	var evaluation collector.Evaluation
	if err := assessment.Read(filepath.Join(dir, "evaluation.json"), &evaluation); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"capture.json", "evaluation.json"} {
		if b, err := os.ReadFile(filepath.Join(dir, f)); err == nil {
			_ = os.WriteFile(filepath.Join(l.out, "TestLiveBundlesHardeningSplitMatrix-"+f), b, 0o644)
		}
	}

	// 7 checks x 21 subjects (7 cases as a Pod, a Deployment and its
	// ReplicaSet); each failing case fails one or two checks on each of its
	// three subjects: 3 x (1+1+2+1+1+2) = 24 fails, 123 passes, nothing
	// missing or not applicable.
	subjects := len(caseOf)
	expectedCount, fails := int32(len(checks)*subjects), int32(0)
	for _, c := range cases {
		fails += int32(3 * len(c.fails))
	}
	sum := run.Status.Summary
	if sum == nil || sum.Export != "Assessment" || sum.Evidence.Completeness != "Complete" || sum.Evidence.Expected != expectedCount ||
		sum.Evidence.Missing != 0 || sum.Outcomes.Fail != fails || sum.Outcomes.Pass != expectedCount-fails || sum.Outcomes.NotApplicable != 0 {
		t.Fatalf("background run summary (want %d expected, %d fail, %d pass, none missing): %s", expectedCount, fails, expectedCount-fails, toJSON(run.Status))
	}

	inventory := map[string]bool{}
	for _, w := range capture.Workloads {
		if w.Namespace != "sm-audit" {
			continue
		}
		if _, ok := caseOf[w.UID]; !ok {
			t.Errorf("unexpected subject %s/%s %s in the inventory", w.Namespace, w.Name, w.Resource)
		}
		inventory[w.UID] = true
	}
	if len(inventory) != subjects {
		t.Errorf("inventory has %d seeded subjects, want %d", len(inventory), subjects)
	}
	bindingUID := string(l.binding(ab.Name).UID)
	revisions := map[string]string{} // engine policy -> enforcement revision
	for _, c := range checks {
		revisions[audit[c]] = l.policy(audit[c]).GetAnnotations()[targeting.AnnotationRevision]
	}
	expected := map[string]collector.Expected{}
	for _, e := range capture.Expected {
		expected[e.Key()] = e
	}
	results := map[string]int{}             // subject UID / report / result index -> observations
	seen := map[string]int{}                // subject UID / check -> observations
	failed := map[string][]string{}         // case -> failing checks (one subject's worth per form)
	outcomes := map[string]map[string]int{} // check -> outcome -> count
	for _, o := range evaluation.Observations {
		e, ok := expected[o.Key]
		if !ok {
			t.Errorf("observation %s has no expected entry", o.Key)
			continue
		}
		check, c := e.Contribution.LogicalPolicy, caseOf[e.Workload.UID]
		seen[e.Workload.UID+"/"+check]++
		// resultIndex is the result's position in its report: each check
		// of a subject must come from its own result.
		results[fmt.Sprintf("%s/%s/%d", e.Workload.UID, o.Report, o.Index)]++
		if o.State != collector.Attributable || o.Evaluated == nil || o.Report == "" || o.Applicability != "" {
			t.Errorf("%s %s: state %s evaluated %v report %q applicability %q reasons %v", e.Workload.Name, check, o.State, o.Evaluated, o.Report, o.Applicability, o.Reasons)
			continue
		}
		if o.Evaluated.Before(seededAt.Add(-5 * time.Second)) {
			t.Errorf("%s %s: evaluated %s, before the subjects existed (%s)", e.Workload.Name, check, o.Evaluated, seededAt)
		}
		if e.Check.EnginePolicy != audit[check] || e.Contribution.EnginePolicy != audit[check] || e.Check.Index != 0 ||
			e.Contribution.BindingUID != bindingUID || e.Contribution.Revision == "" || e.Contribution.Revision != revisions[audit[check]] ||
			e.Contribution.Mode != string(v1alpha1.ModeAudit) || e.Cluster != capture.Cluster {
			t.Errorf("%s %s: not attributed to its own policy, check 0, binding %s and revision %s: %+v", e.Workload.Name, check, bindingUID, revisions[audit[check]], e)
		}
		want := "pass"
		if slices.Contains(c.fails, check) {
			want = "fail"
		}
		if o.Outcome != want {
			t.Errorf("%s (%s) %s: outcome %q, want %q", e.Workload.Name, c.name, check, o.Outcome, want)
		}
		if outcomes[check] == nil {
			outcomes[check] = map[string]int{}
		}
		outcomes[check][o.Outcome]++
		if o.Outcome == "fail" && strings.HasSuffix(e.Workload.Resource, "/pods") {
			failed[c.name] = append(failed[c.name], check)
		}
	}
	for r, n := range results {
		if n != 1 {
			t.Errorf("report result %s backs %d observations, want 1", r, n)
		}
	}
	for uid, c := range caseOf {
		for _, check := range checks {
			if seen[uid+"/"+check] != 1 {
				t.Errorf("%s subject %s: %d observations of %s, want 1", c.name, uid, seen[uid+"/"+check], check)
			}
		}
	}
	l.record("background", map[string]any{"run": run.Name, "expected": sum.Evidence.Expected, "missing": sum.Evidence.Missing, "completeness": sum.Evidence.Completeness,
		"fail": sum.Outcomes.Fail, "pass": sum.Outcomes.Pass, "subjects": subjects, "outcomesByCheck": outcomes, "podFailsByCase": failed, "revisions": revisions})
}
