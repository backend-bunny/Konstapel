//go:build live

package controller

// TestLiveBundlesHostIsolationMatrix (bundles acceptance group) is the live
// Kyverno outcome matrix of the five host-isolation checks
// (expand-workload-policy-bundles task 2.3, the #362 release gate).
//
// konstapel-host-isolation is built from this checkout (definition.json),
// signed with a per-run in-memory key and served from a disposable TLS
// registry through the production verifier, as in
// TestLiveBundlesHardeningSplitMatrix. One profile selects all five
// checks and the bundle's one named baseline (format v2); it is bound in
// Deny to hi-deny and in Audit, with assessments, to hi-audit.
//
// The cases are all pass, each check as the sole failure (the host port
// also on an init container), two mixed failures, all fail, and an
// explicitly Windows workload with host settings, which every Linux-only
// check leaves out of scope. Workload Pods carry a node selector that no
// node matches, so no host setting reaches a node.
//
//   - Deny: a Pod, a Deployment and a CronJob of each case are dry-run
//     created in hi-deny. Admission rejects exactly the failing cases and
//     the rejection names exactly the failing checks' engine policies. A Pod
//     of each case that exists before the policies are installed gets a
//     dry-run ephemeral container update (the pods/ephemeralcontainers
//     subresource): it is rejected by exactly the checks that the Pod fails.
//   - Audit: every case and form is admitted in hi-audit, and so is the
//     ephemeral container update of every pre-existing Pod. A Pod and a
//     zero-replica Deployment (with the ReplicaSet it owns) of each case
//     exist before any policy is installed, so they are reported only by
//     background scanning, and they are not deleted or rewritten. The
//     scheduled run's published package attributes every check on every
//     subject independently: one Attributable observation per check and
//     subject with its own engine policy, binding UID, enforcement revision,
//     check index 0 and its own report result. Nothing is Missing: a missing
//     sibling report would fail the run, never count as a pass.
//   - Export and replay: the package validates offline, replays to exactly
//     its stored evaluation from its frozen inputs, and its OSCAL attributes
//     every subject of every check to its own report result, with findings
//     against the mapped statements only, each once.
//   - Negative cases: the run's own frozen capture, re-evaluated with a
//     passing sibling result, a failing sibling result or a whole report
//     removed, or with a subject's results older than the evidence-age
//     limit, makes exactly the affected observations Missing or Rejected and
//     the run Incomplete; the siblings keep their own outcomes.

import (
	"context"
	"encoding/json"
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
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/s3store"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

const (
	hiBundle     = "konstapel-host-isolation"
	hiDefinition = "../../bundles/" + hiBundle + "/definition.json"
	hiNetwork    = "disallow-host-network"
	hiPID        = "disallow-host-pid"
	hiIPC        = "disallow-host-ipc"
	hiPath       = "disallow-host-path"
	hiPorts      = "disallow-host-ports"
)

// hiChecks are the bundle's five checks, in definition order.
var hiChecks = []string{hiNetwork, hiPID, hiIPC, hiPath, hiPorts}

// hiStatements are the catalog statements the bundle maps (component
// definition): every check maps cm-6_smt.b.
var hiStatements = []string{"ac-6_smt", "cm-6_smt.b", "cm-7_smt.b"}

// hiCase is one outcome combination: the host settings the workload enables
// and the checks expected to fail (the same, except for Windows).
type hiCase struct {
	name    string
	set     []string
	initPod bool // the host port is on an init container
	windows bool
}

func (c hiCase) fails() []string {
	if c.windows {
		return nil
	}
	return c.set
}

func hiCases() []hiCase {
	cases := []hiCase{{name: "all-pass"}}
	for _, c := range hiChecks {
		cases = append(cases, hiCase{name: "sole-" + strings.TrimPrefix(c, "disallow-"), set: []string{c}})
	}
	return append(cases,
		hiCase{name: "sole-host-ports-init", set: []string{hiPorts}, initPod: true},
		hiCase{name: "mixed-network-ipc", set: []string{hiNetwork, hiIPC}},
		hiCase{name: "mixed-pid-path-ports", set: []string{hiPID, hiPath, hiPorts}},
		hiCase{name: "all-fail", set: slices.Clone(hiChecks)},
		// The API does not accept hostPID or hostIPC on a Windows Pod; the
		// host path and port still reach every Linux-only check.
		hiCase{name: "windows", set: []string{hiPath, hiPorts}, windows: true},
	)
}

// hiPodSpec is case c's Pod spec. The compliant spec declares a container
// port with hostPort 0 (omitted), which passes. With hostNetwork the API
// defaults every hostPort to its containerPort, so a case that enables the
// host network but not host ports declares no port.
func hiPodSpec(c hiCase) corev1.PodSpec {
	s := corev1.PodSpec{RestartPolicy: corev1.RestartPolicyNever,
		NodeSelector: map[string]string{"konstapel.test/unschedulable": "true"},
		Containers:   []corev1.Container{{Name: "app", Image: "registry.invalid/hi:1"}}}
	has := func(check string) bool { return slices.Contains(c.set, check) }
	s.HostNetwork, s.HostPID, s.HostIPC = has(hiNetwork), has(hiPID), has(hiIPC)
	if has(hiPath) {
		s.Volumes = []corev1.Volume{{Name: "host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/lib/konstapel-host-isolation"}}}}
	}
	switch {
	case has(hiPorts) && c.initPod:
		s.InitContainers = []corev1.Container{{Name: "init", Image: "registry.invalid/hi:1",
			Ports: []corev1.ContainerPort{{ContainerPort: 8081, HostPort: 8081}}}}
		if !s.HostNetwork {
			s.Containers[0].Ports = []corev1.ContainerPort{{ContainerPort: 8080}}
		}
	case has(hiPorts):
		s.Containers[0].Ports = []corev1.ContainerPort{{ContainerPort: 8080, HostPort: 8080}}
	case !s.HostNetwork:
		s.Containers[0].Ports = []corev1.ContainerPort{{ContainerPort: 8080}}
	}
	if c.windows {
		s.OS = &corev1.PodOS{Name: corev1.Windows}
	}
	return s
}

// hiWorkload is case c as a Pod, a zero-replica Deployment or a CronJob
// named prefix+case.
func hiWorkload(form, ns, prefix string, c hiCase) client.Object {
	o := hzWorkload(form, ns, prefix+c.name, hiPodSpec(c))
	if d, ok := o.(*appsv1.Deployment); ok {
		zero := int32(0)
		d.Spec.Replicas = &zero
	}
	return o
}

// hiEphemeral dry-runs adding a compliant ephemeral container to the
// existing Pod key.
func (l *live) hiEphemeral(key client.Object) error {
	return l.updateRetry(&corev1.Pod{}, key, func(o client.Object) error {
		p := o.(*corev1.Pod)
		p.Spec.EphemeralContainers = append(p.Spec.EphemeralContainers, corev1.EphemeralContainer{
			EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debug", Image: "registry.invalid/hi:1"}})
		return l.c.SubResource("ephemeralcontainers").Update(l.ctx, p, client.DryRunAll)
	})
}

// hiSource is the publisher rule for the host-isolation bundle at
// repository, as bhSource is for the hardening bundle.
func hiSource(repository, fingerprint, sourceRepo string) bundle.BundleSource {
	src := bhSource(repository, fingerprint, sourceRepo)
	src.Name = hiBundle
	return src
}

// hiCopyReports deep-copies reports, so a negative case edits only its own.
func hiCopyReports(t *testing.T, reports []assessment.Object) []assessment.Object {
	t.Helper()
	raw, err := json.Marshal(reports)
	if err != nil {
		t.Fatal(err)
	}
	var out []assessment.Object
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// hiProp is an OSCAL subject's property value.
func hiProp(s assessment.Object, name string) (string, bool) {
	ps, _ := s["props"].([]any)
	for _, p := range ps {
		if m := assessment.Map(p); m["name"] == name {
			return assessment.Str(m["value"]), true
		}
	}
	return "", false
}

// hiPublished is the host-isolation bundle as a disposable registry serves
// it: built from this checkout, signed with a per-run key, with the bundle
// source configuration (CA, credential, key and sources rule) in namespace.
type hiPublished struct {
	digest, version, content, revision string
	// konstapel is the minimum controller version the bundle declares.
	konstapel string
	// baseline is the spec.baseline that a profile of the bundle selects
	// (liveProfileBaseline).
	baseline  string
	checks    []string
	namespace string
}

// hiPublish builds, signs and serves konstapel-host-isolation and writes the
// source configuration in ns, which the scenario owns.
func hiPublish(t *testing.T, l *live, s *baScenario, ns string) hiPublished {
	t.Helper()
	reg := startOBRegistry(t, l)
	s.containers = append(s.containers, reg.name)
	a, revision := bhBuildFrom(t, hiDefinition)
	bundleDigest := a.ManifestDigest
	var checks []string
	for _, p := range a.Descriptor.Policies {
		if len(p.Checks) != 1 || p.Checks[0].RuleID != p.Name {
			t.Fatalf("%s declares checks %+v, want exactly itself", p.Name, p.Checks)
		}
		checks = append(checks, p.Name)
	}
	if a.Descriptor.Name != hiBundle || !slices.Equal(checks, hiChecks) {
		t.Fatalf("%s@%s ships %v, want %v", a.Descriptor.Name, bundleDigest, checks, hiChecks)
	}
	signer, err := bundletest.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	const repoPath = "org/host/" + hiBundle
	src := hiSource(reg.host+"/"+repoPath, signer.Fingerprint, a.Descriptor.Source.Repository)
	res, err := signer.Result(a, src.Repository, bhBuilder, revision)
	if err != nil {
		t.Fatal(err)
	}
	bhPush(t, l, reg, src, res)
	l.record("published", map[string]any{"bundle": hiBundle, "version": a.Descriptor.Version, "digest": bundleDigest,
		"contentDigest": a.Descriptor.ContentDigest(), "sourceRevision": revision, "checks": checks})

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
	return hiPublished{digest: bundleDigest, version: a.Descriptor.Version, content: a.Descriptor.ContentDigest(), revision: revision,
		konstapel: a.Descriptor.Compatibility.Konstapel, baseline: liveProfileBaseline(t, a), checks: checks, namespace: ns}
}

func TestLiveBundlesHostIsolationMatrix(t *testing.T) {
	l := newLive(t)
	l.installCRDs()
	s := newBAScenario(l)
	root, _ := filepath.Abs("../..")
	pub := startS3(t, l)
	ConfigureAssessments(AssessmentRuntime{Publisher: pub, StagingDir: t.TempDir(), ContentRoot: root, Poll: 3 * time.Second, PublishTimeout: time.Minute, Workers: 2,
		Ready: func(ctx context.Context) error { _, err := pub.Ready(ctx); return err }})
	t.Cleanup(func() { ConfigureAssessments(AssessmentRuntime{}) })

	hi := hiPublish(t, l, s, "konstapel-bundles-hostiso")
	bundleDigest, checks := hi.digest, hi.checks

	// Pre-existing subjects: created before any policy exists. In hi-audit
	// only background scanning reports them; in hi-deny they receive the
	// ephemeral container updates.
	s.namespace("hi-deny")
	s.namespace("hi-audit")
	cases := hiCases()
	caseOf := map[string]hiCase{} // hi-audit subject UID -> case
	var seeded []client.Object    // hi-audit Pods and Deployments
	denyPods := map[string]client.Object{}
	for _, c := range cases {
		for _, form := range []string{"Pod", "Deployment"} {
			o := hiWorkload(form, "hi-audit", "hi-", c)
			if err := l.c.Create(l.ctx, o); err != nil {
				t.Fatalf("seed %s %s: %v", form, o.GetName(), err)
			}
			caseOf[string(o.GetUID())] = c
			seeded = append(seeded, o)
		}
		p := hiWorkload("Pod", "hi-deny", "hi-", c)
		if err := l.c.Create(l.ctx, p); err != nil {
			t.Fatalf("seed Deny Pod %s: %v", p.GetName(), err)
		}
		denyPods[c.name] = p
	}
	l.eventually("every seeded Deployment owns its ReplicaSet", func() (bool, string) {
		var sets appsv1.ReplicaSetList
		_ = l.c.List(l.ctx, &sets, client.InNamespace("hi-audit"))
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

	stop := l.startBundleManagerAt(hi.namespace, t.TempDir(), hi.konstapel)
	t.Cleanup(func() { s.teardown(); stop() })
	s.hmProfile("hi-host", hiBundle, bundleDigest, hi.baseline, checks)
	s.hmBind("hi-deny", "hi-deny", "hi-host", v1alpha1.ModeDeny)
	ab := bindingObj("hi-audit", "hi-host", v1alpha1.ModeAudit, map[string]v1alpha1.LabelValue{envLabel: "hi-audit"})
	ab.SetUID("")
	ab.Spec.Assessment = &v1alpha1.BindingAssessment{Interval: "24h", CollectionTimeout: "90s"}
	if err := l.c.Create(l.ctx, ab); err != nil {
		t.Fatal(err)
	}
	s.bindings = append(s.bindings, ab.Name)
	deny := l.hmDelivered("hi-deny", hiBundle, bundleDigest, v1alpha1.ModeDeny, checks)
	audit := l.hmDelivered("hi-audit", hiBundle, bundleDigest, v1alpha1.ModeAudit, checks)
	l.record("delivered", map[string]any{"deny": deny, "audit": audit})

	// Deny: wait until Kyverno enforces every case, then check the whole
	// matrix on Pods and pod-template controllers once.
	forms := []string{"Pod", "Deployment", "CronJob"}
	l.eventually("Kyverno enforces the host-isolation checks in hi-deny", func() (bool, string) {
		for _, c := range cases {
			if got := smDenial(l.c.Create(l.ctx, hiWorkload("Pod", "hi-deny", "hi-dry-", c), client.DryRunAll), deny, c.fails()); got != "" {
				return false, c.name + ": " + got
			}
		}
		return true, ""
	})
	denials := map[string]string{}
	for _, c := range cases {
		for _, form := range forms {
			err := l.c.Create(l.ctx, hiWorkload(form, "hi-deny", "hi-dry-", c), client.DryRunAll)
			if got := smDenial(err, deny, c.fails()); got != "" {
				t.Errorf("Deny %s/%s (fails %v): %s", form, c.name, c.fails(), got)
			}
			if err != nil {
				denials[form+"/"+c.name] = err.Error()
			}
		}
		// The ephemeral container update is evaluated against the full Pod.
		err := l.hiEphemeral(denyPods[c.name])
		if got := smDenial(err, deny, c.fails()); got != "" {
			t.Errorf("Deny ephemeral update of %s (fails %v): %s", c.name, c.fails(), got)
		}
		if err != nil {
			denials["ephemeral/"+c.name] = err.Error()
		}
	}
	l.record("deny-matrix", map[string]any{"forms": append(slices.Clone(forms), "pods/ephemeralcontainers"), "denials": denials})

	// Audit: every case is admitted on every form and ephemeral update.
	for _, c := range cases {
		for _, form := range forms {
			if err := l.c.Create(l.ctx, hiWorkload(form, "hi-audit", "hi-dry-", c), client.DryRunAll); err != nil {
				t.Errorf("Audit denied %s/%s: %v", form, c.name, err)
			}
		}
	}
	for _, o := range seeded {
		if _, ok := o.(*corev1.Pod); ok {
			if err := l.hiEphemeral(o); err != nil {
				t.Errorf("Audit denied the ephemeral update of %s: %v", o.GetName(), err)
			}
		}
	}
	l.record("audit-admitted", map[string]any{"forms": forms, "cases": len(cases), "ephemeral": len(cases)})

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
	for _, f := range []string{"capture.json", "evaluation.json", "assessment-results.json"} {
		if b, err := os.ReadFile(filepath.Join(dir, f)); err == nil {
			_ = os.WriteFile(filepath.Join(l.out, "TestLiveBundlesHostIsolationMatrix-"+f), b, 0o644)
		}
	}
	if _, err := s3store.ValidatePackage(dir); err != nil {
		t.Fatalf("package does not validate: %v", err)
	}
	rawCapture, err := os.ReadFile(filepath.Join(dir, collector.CaptureFile))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := collector.ReadCapture(rawCapture, installed.Registry())
	if err != nil {
		t.Fatal(err)
	}
	frozen, err := doc.Frozen()
	if err != nil {
		t.Fatalf("the package records no frozen evaluation inputs: %v", err)
	}
	capture := frozen.Capture
	if got := liveFrozenBaseline(capture.Contributions, string(l.binding(ab.Name).UID), hi.baseline); got != "" {
		t.Errorf("frozen contributions: %s", got)
	}
	var evaluation collector.Evaluation
	if err := assessment.Read(filepath.Join(dir, collector.EvaluationFile), &evaluation); err != nil {
		t.Fatal(err)
	}

	// Every case is one Pod, one Deployment and its ReplicaSet. Each check
	// is Linux only, so the three Windows subjects are not applicable to
	// all five; each other case fails exactly its settings on each subject.
	subjects := len(caseOf)
	expectedCount, fails, notApplicable := int32(len(checks)*subjects), int32(0), int32(0)
	for _, c := range cases {
		fails += int32(3 * len(c.fails()))
		if c.windows {
			notApplicable += int32(3 * len(checks))
		}
	}
	sum := run.Status.Summary
	if sum == nil || sum.Export != "Assessment" || sum.Evidence.Completeness != "Complete" || sum.Evidence.Expected != expectedCount ||
		sum.Evidence.Missing != 0 || sum.Outcomes.Fail != fails || sum.Outcomes.NotApplicable != notApplicable ||
		sum.Outcomes.Pass != expectedCount-fails-notApplicable {
		t.Fatalf("background run summary (want %d expected, %d fail, %d not applicable, %d pass, none missing): %s",
			expectedCount, fails, notApplicable, expectedCount-fails-notApplicable, toJSON(run.Status))
	}
	if int32(len(capture.Expected)) != expectedCount || int32(len(evaluation.Observations)) != expectedCount {
		t.Fatalf("package: %d expected, %d observations, want %d", len(capture.Expected), len(evaluation.Observations), expectedCount)
	}

	inventory := map[string]bool{}
	for _, w := range capture.Workloads {
		if w.Namespace != "hi-audit" {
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
	outcomes := map[string]map[string]int{} // check -> outcome -> count
	for _, o := range evaluation.Observations {
		e, ok := expected[o.Key]
		if !ok {
			t.Errorf("observation %s has no expected entry", o.Key)
			continue
		}
		check, c := e.Contribution.LogicalPolicy, caseOf[e.Workload.UID]
		seen[e.Workload.UID+"/"+check]++
		results[fmt.Sprintf("%s/%s/%d", e.Workload.UID, o.Report, o.Index)]++
		wantApplicability := map[bool]string{true: collector.NotApplicable}[c.windows]
		if o.State != collector.Attributable || o.Evaluated == nil || o.Report == "" || o.Applicability != wantApplicability {
			t.Errorf("%s %s: state %s evaluated %v report %q applicability %q (want %q) reasons %v",
				e.Workload.Name, check, o.State, o.Evaluated, o.Report, o.Applicability, wantApplicability, o.Reasons)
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
		want := "pass" // the raw outcome of a Windows subject, never counted
		if slices.Contains(c.fails(), check) {
			want = "fail"
		}
		if o.Outcome != want {
			t.Errorf("%s (%s) %s: outcome %q, want %q", e.Workload.Name, c.name, check, o.Outcome, want)
		}
		if outcomes[check] == nil {
			outcomes[check] = map[string]int{}
		}
		outcomes[check][o.Outcome+o.Applicability]++
	}
	for r, n := range results {
		if n != 1 {
			t.Errorf("report result %s backs %d observations, want 1", r, n)
		}
	}
	for uid, c := range caseOf {
		for _, check := range checks {
			if seen[uid+"/"+check] != 1 {
				t.Errorf("%s subject %s: %d observations of %s, want 1 (a missing sibling is never a pass)", c.name, uid, seen[uid+"/"+check], check)
			}
		}
	}
	l.record("background", map[string]any{"run": run.Name, "expected": sum.Evidence.Expected, "missing": sum.Evidence.Missing, "completeness": sum.Evidence.Completeness,
		"fail": sum.Outcomes.Fail, "pass": sum.Outcomes.Pass, "notApplicable": sum.Outcomes.NotApplicable, "subjects": subjects, "outcomesByCheck": outcomes, "revisions": revisions})

	// Audit does not delete or rewrite the existing workloads.
	for _, o := range seeded {
		cur := o.DeepCopyObject().(client.Object)
		if err := l.c.Get(l.ctx, client.ObjectKeyFromObject(o), cur); err != nil || cur.GetUID() != o.GetUID() || cur.GetGeneration() != o.GetGeneration() {
			t.Errorf("Audit changed %s/%s: uid %s generation %d (was %s, %d): %v", o.GetNamespace(), o.GetName(), cur.GetUID(), cur.GetGeneration(), o.GetUID(), o.GetGeneration(), err)
		}
	}

	hiReplay(t, l, dir, evaluation, bundleDigest)
	hiOSCAL(t, l, dir, checks, caseOf, audit, revisions, bindingUID)
	hiNegative(t, l, frozen, caseOf, audit)
}

// hiReplay replays the package offline: its frozen inputs re-evaluate to
// exactly the stored evaluation, which is the run's evaluation, and the
// applied content is the frozen bundle digest.
func hiReplay(t *testing.T, l *live, dir string, evaluation collector.Evaluation, bundleDigest string) {
	t.Helper()
	rp, err := c2p.ReplayPackage(dir)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if rp.Status != c2p.Recomputed || rp.Recomputed == nil || !collector.SameEvaluation(*rp.Recomputed, rp.Stored) || !collector.SameEvaluation(rp.Stored, evaluation) {
		t.Fatalf("replay status %s (%v): the frozen inputs do not reproduce the stored evaluation", rp.Status, rp.Reason)
	}
	d, err := publication.LoadDescriptor(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rc := d.Revisions.Content; rc == nil || len(rc.Applied) != 1 || !rc.Applied[0].Frozen || rc.Applied[0].ManifestDigest != bundleDigest {
		t.Fatalf("package content %s, want the frozen %s", toJSON(d.Revisions.Content), bundleDigest)
	}
	l.record("replay", map[string]any{"status": rp.Status, "evidence": rp.Stored.Evidence, "outcomes": rp.Stored.Outcomes, "content": bundleDigest})
}

// hiOSCAL checks the package's assessment results: per check, one OSCAL
// subject per Linux subject, attributed to its own engine policy, binding,
// revision, index 0 and report result, with its own outcome; Windows
// subjects are out of scope; findings target the mapped statements only,
// each once.
func hiOSCAL(t *testing.T, l *live, dir string, checks []string, caseOf map[string]hiCase, audit, revisions map[string]string, bindingUID string) {
	t.Helper()
	var ar assessment.Object
	if err := assessment.Read(filepath.Join(dir, "assessment-results.json"), &ar); err != nil {
		t.Fatal(err)
	}
	rs, _ := assessment.Map(ar["assessment-results"])["results"].([]any)
	if len(rs) != 1 {
		t.Fatalf("%d OSCAL results, want 1", len(rs))
	}
	r := assessment.Map(rs[0])
	by, desc := map[string][]assessment.Object{}, map[string]string{}
	obs, _ := r["observations"].([]any)
	for _, o := range obs {
		om := assessment.Map(o)
		check := assessment.Str(om["title"])
		desc[check] = assessment.Str(om["description"])
		ss, _ := om["subjects"].([]any)
		for _, s := range ss {
			by[check] = append(by[check], assessment.Map(s))
		}
	}
	linux := 0
	for _, c := range caseOf {
		if !c.windows {
			linux++
		}
	}
	results := map[string]int{} // report / result index -> subjects
	for _, check := range checks {
		ss := by[check]
		if len(ss) != linux {
			t.Errorf("OSCAL %s: %d subjects, want %d", check, len(ss), linux)
		}
		if !strings.Contains(desc[check], "out of scope (declares Windows)") {
			t.Errorf("OSCAL %s does not state that the Windows subjects are out of scope: %s", check, desc[check])
		}
		seen := map[string]bool{}
		for _, s := range ss {
			p := func(name string) string { v, _ := hiProp(s, name); return v }
			uid := p("resource-uid")
			c, ok := caseOf[uid]
			if !ok || seen[uid] || c.windows {
				t.Errorf("OSCAL %s: unexpected, repeated or Windows subject %s", check, uid)
				continue
			}
			seen[uid] = true
			if p("evidence-state") != string(collector.Attributable) || p("binding-uid") != bindingUID || p("enforcement-revision") != revisions[audit[check]] ||
				p("engine-policy") != audit[check] || p("validation-index") != "0" || p("mode") != string(v1alpha1.ModeAudit) {
				t.Errorf("OSCAL %s %s: not attributed to its own policy, revision, binding and index 0: %v", check, uid, s["props"])
			}
			results[p("source-report-uid")+"/"+p("source-result-index")]++
			want := "pass"
			if slices.Contains(c.fails(), check) {
				want = "fail"
			}
			if p("source-outcome") != want {
				t.Errorf("OSCAL %s %s (%s): outcome %q, want %q", check, uid, c.name, p("source-outcome"), want)
			}
		}
	}
	for k, n := range results {
		if n != 1 {
			t.Errorf("OSCAL: report result %s backs %d subjects, want 1", k, n)
		}
	}
	if len(results) != len(checks)*linux {
		t.Errorf("OSCAL: %d distinct report results, want %d", len(results), len(checks)*linux)
	}
	findings, _ := r["findings"].([]any)
	targets := map[string][]string{}
	for _, f := range findings {
		fm := assessment.Map(f)
		id := assessment.Str(assessment.At(fm, "target", "target-id"))
		targets[id] = append(targets[id], assessment.Str(assessment.At(fm, "target", "status", "state")))
	}
	for _, st := range hiStatements {
		if !slices.Equal(targets[st], []string{"not-satisfied"}) {
			t.Errorf("OSCAL findings for %s: %v, want one not-satisfied", st, targets[st])
		}
	}
	for id := range targets {
		if !slices.Contains(hiStatements, id) {
			t.Errorf("OSCAL finding targets unmapped %s", id)
		}
	}
	l.record("oscal", map[string]any{"subjectsPerCheck": linux, "results": len(results), "findings": targets})
}

// hiNegative re-evaluates the run's own frozen capture with evidence
// removed or aged: exactly the affected observations become Missing or
// Rejected, never a pass, the run becomes Incomplete, and every sibling
// keeps its own attributable outcome.
func hiNegative(t *testing.T, l *live, frozen collector.CaptureV3, caseOf map[string]hiCase, audit map[string]string) {
	t.Helper()
	base, err := frozen.Reevaluate()
	if err != nil {
		t.Fatal(err)
	}
	age, err := frozen.EvaluationInputs.Age()
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string]collector.Expected{}
	for _, e := range frozen.Capture.Expected {
		expected[e.Key()] = e
	}
	podOf := func(name string) string {
		for uid, c := range caseOf {
			for _, w := range frozen.Capture.Workloads {
				if w.UID == uid && c.name == name && strings.HasSuffix(w.Resource, "/pods") {
					return uid
				}
			}
		}
		t.Fatalf("no %s Pod in the capture", name)
		return ""
	}
	mixed, pass := podOf("mixed-network-ipc"), podOf("all-pass")
	reportOf := func(r assessment.Object) string { return assessment.Str(assessment.At(r, "scope", "uid")) }
	// edit keeps the results of subject uid that keep(policy) accepts.
	drop := func(uid string, keep func(policy string) bool) func([]assessment.Object) []assessment.Object {
		return func(reports []assessment.Object) []assessment.Object {
			var out []assessment.Object
			for _, r := range reports {
				if reportOf(r) == uid {
					var kept []any
					for _, res := range r["results"].([]any) {
						if keep(assessment.Str(assessment.Map(res)["policy"])) {
							kept = append(kept, res)
						}
					}
					if len(kept) == 0 {
						continue
					}
					r["results"] = kept
				}
				out = append(out, r)
			}
			return out
		}
	}
	not := func(check string) func(string) bool { return func(p string) bool { return p != audit[check] } }
	for _, tc := range []struct {
		name     string
		uid      string
		affected []string
		state    collector.ObservationState
		edit     func([]assessment.Object) []assessment.Object
	}{
		{"missing passing sibling", mixed, []string{hiPID}, collector.Missing, drop(mixed, not(hiPID))},
		{"missing failing sibling", mixed, []string{hiNetwork}, collector.Missing, drop(mixed, not(hiNetwork))},
		{"missing report", pass, hiChecks, collector.Missing, drop(pass, func(string) bool { return false })},
		{"stale evidence", mixed, hiChecks, collector.Rejected, func(reports []assessment.Object) []assessment.Object {
			old := frozen.Capture.Window.Closed.Add(-age - time.Hour)
			for _, r := range reports {
				if reportOf(r) != mixed {
					continue
				}
				for _, res := range r["results"].([]any) {
					assessment.Map(res)["timestamp"] = map[string]any{"seconds": float64(old.Unix()), "nanos": float64(0)}
				}
			}
			return reports
		}},
	} {
		v := frozen
		v.Capture.Reports = tc.edit(hiCopyReports(t, frozen.Capture.Reports))
		ev, err := v.Reevaluate()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		before := map[string]collector.Observation{}
		for _, o := range base.Observations {
			before[o.Key] = o
		}
		lost := map[string]int{}
		for _, o := range ev.Observations {
			e := expected[o.Key]
			check := e.Contribution.LogicalPolicy
			if e.Workload.UID == tc.uid && slices.Contains(tc.affected, check) {
				if o.State != tc.state || o.Outcome != "" || o.Evaluated != nil {
					t.Errorf("%s: %s %s is %s %q, want %s without an outcome", tc.name, e.Workload.Name, check, o.State, o.Outcome, tc.state)
				}
				lost[before[o.Key].Outcome]++
				continue
			}
			if b := before[o.Key]; o.State != collector.Attributable || o.Outcome != b.Outcome || o.Applicability != b.Applicability {
				t.Errorf("%s: sibling %s %s is %s %q, was %s %q", tc.name, e.Workload.Name, check, o.State, o.Outcome, b.State, b.Outcome)
			}
		}
		unattributed := len(tc.affected)
		want := base.Outcomes
		want.Pass -= lost["pass"]
		want.Fail -= lost["fail"]
		if ev.Evidence.Completeness != publication.Incomplete || ev.Evidence.Expected != base.Evidence.Expected ||
			ev.Evidence.Attributable != base.Evidence.Attributable-unattributed || ev.Outcomes != want {
			t.Errorf("%s: evidence %+v outcomes %+v, want incomplete with %d unattributed and outcomes %+v", tc.name, ev.Evidence, ev.Outcomes, unattributed, want)
		}
		l.record("negative", map[string]any{"case": tc.name, "evidence": ev.Evidence, "outcomes": ev.Outcomes})
	}
}
