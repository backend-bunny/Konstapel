//go:build live

package controller

// TestLiveBundlesMixedBindings (bundles acceptance group) binds the three
// workload bundles together on the same namespaces
// (expand-workload-policy-bundles task 4.1): konstapel-linux-hardening 0.2.0,
// konstapel-host-isolation and konstapel-image-sources, each built from this
// checkout, signed with one per-run in-memory key and served from one
// disposable TLS registry through the production verifier. A profile pins
// one bundle, so each bundle has its own profile that selects all of its
// checks (the registry check with an allowlist under the generic parameter
// contract) and the bundle's one named baseline (all three are format v2);
// each profile is bound
// in Deny to mx-deny and in Audit, with assessments, to mx-audit. mx-free is
// selected by no binding.
//
// The cases are all pass, one failing check of each bundle alone
// (require-run-as-nonroot, disallow-host-pid, require-image-digest) and all
// three together. Workload Pods carry a node selector that no node matches.
//
//   - Targeting: every delivered policy matches only by its resource rules
//     and the namespace selector of its own binding: no objectSelector, no
//     matchConditions and no other match constraint, and the selector selects
//     exactly its binding's namespace. The installed Kyverno resourceFilters
//     are recorded as an engine limit; the content adds no exclusion.
//   - Deny: a Pod and a Deployment of each case are dry-run created in
//     mx-deny. Admission rejects exactly the failing cases, and the rejection
//     names exactly the failing checks' engine policies, whichever bundle
//     owns them. mx-free admits every case, and mx-audit admits every case.
//   - Audit: a Pod of each case exists in mx-audit before any policy. Each
//     binding's scheduled run publishes its own package: complete, nothing
//     missing, exact pass/fail counts for its own checks only, every
//     observation attributed to its own binding, engine policy and revision,
//     and only its own bundle digest applied. No bundle's outcome depends on
//     another bundle's checks.
//   - Unbind: removing the host-isolation Deny binding withdraws exactly its
//     policies; the policies of the other bundles keep their UID, generation
//     and spec, the host-only case is then admitted and the other cases keep
//     their exact denials.
//   - Cleanup: the scenario removes every binding, profile, namespace and the
//     registry container, and checks that no managed policy remains.

import (
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/semver"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/s3store"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// mxBundle is one bundle of the mixed scenario.
type mxBundle struct {
	key        string // short name: hardening, host, images
	name       string
	definition string
	repoPath   string
	// failing is the one check of this bundle that a case can fail.
	failing string

	digest, konstapel string
	// baseline is the spec.baseline that the bundle's profile selects
	// (liveProfileBaseline).
	baseline string
	checks   []string
}

// mxProfile is the ComplianceProfile name for bundle b: it pins b's digest,
// selects b's baseline and every check, the registry check with imgParameters.
func mxProfile(name string, b *mxBundle) *v1alpha1.ComplianceProfile {
	p := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: v1alpha1.BundleReference{Name: b.name, Digest: b.digest}, Baseline: b.baseline}}
	for _, c := range b.checks {
		pp := v1alpha1.ProfilePolicy{Name: c}
		if c == imgRegistry {
			pp.Parameters = &apiextensionsv1.JSON{Raw: []byte(imgParameters)}
		}
		p.Spec.Policies = append(p.Spec.Policies, pp)
	}
	return p
}

func mxBundles() []*mxBundle {
	return []*mxBundle{
		{key: "hardening", name: bhBundle, definition: hmLiveDefinition, repoPath: "org/mixed/" + bhBundle, failing: "require-run-as-nonroot"},
		{key: "host", name: hiBundle, definition: hiDefinition, repoPath: "org/mixed/" + hiBundle, failing: hiPID},
		{key: "images", name: imgBundle, definition: imgDefinition, repoPath: "org/mixed/" + imgBundle, failing: imgDigest},
	}
}

// mxCase fails the failing check of each bundle it names.
type mxCase struct {
	name  string
	fails []string // bundle keys
}

func mxCases() []mxCase {
	return []mxCase{
		{name: "all-pass"},
		{name: "hardening-only", fails: []string{"hardening"}},
		{name: "host-only", fails: []string{"host"}},
		{name: "images-only", fails: []string{"images"}},
		{name: "all-three", fails: []string{"hardening", "host", "images"}},
	}
}

// failing is the checks case c fails among the bundles still bound.
func (c mxCase) failing(bundles []*mxBundle) []string {
	var out []string
	for _, b := range bundles {
		if slices.Contains(c.fails, b.key) {
			out = append(out, b.failing)
		}
	}
	return out
}

// mxPodSpec is case c's Pod spec: compliant with all three bundles except
// the one failing check of each bundle that c names.
func mxPodSpec(c mxCase) corev1.PodSpec {
	sc := hzSecurityContext()
	image := imgGood.ref
	s := corev1.PodSpec{RestartPolicy: corev1.RestartPolicyNever,
		NodeSelector: map[string]string{"konstapel.test/unschedulable": "true"}}
	if slices.Contains(c.fails, "hardening") {
		f := false
		sc.RunAsNonRoot = &f
	}
	if slices.Contains(c.fails, "host") {
		s.HostPID = true
	}
	if slices.Contains(c.fails, "images") {
		image = imgTagOnly.ref
	}
	s.Containers = []corev1.Container{{Name: "app", Image: image, SecurityContext: sc}}
	return s
}

// mxWorkload is case c as a Pod or a zero-replica Deployment named
// prefix+case.
func mxWorkload(form, ns, prefix string, c mxCase) client.Object {
	o := hzWorkload(form, ns, prefix+c.name, mxPodSpec(c))
	if d, ok := o.(*appsv1.Deployment); ok {
		zero := int32(0)
		d.Spec.Replicas = &zero
	}
	return o
}

// mxPublish builds and signs the three bundles with one per-run key, pushes
// them to one disposable registry and writes one sources configuration with
// a rule per bundle in ns.
func mxPublish(t *testing.T, l *live, s *baScenario, ns string, bundles []*mxBundle) {
	t.Helper()
	reg := startOBRegistry(t, l)
	s.containers = append(s.containers, reg.name)
	signer, err := bundletest.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	var srcs []bundle.BundleSource
	for _, b := range bundles {
		a, revision := bhBuildFrom(t, b.definition)
		if a.Descriptor.Name != b.name {
			t.Fatalf("%s builds %s", b.definition, a.Descriptor.Name)
		}
		b.digest, b.konstapel, b.baseline = a.ManifestDigest, a.Descriptor.Compatibility.Konstapel, liveProfileBaseline(t, a)
		b.checks = nil
		for _, p := range a.Descriptor.Policies {
			if len(p.Checks) != 1 || p.Checks[0].RuleID != p.Name {
				t.Fatalf("%s: %s declares checks %+v, want exactly itself", b.name, p.Name, p.Checks)
			}
			b.checks = append(b.checks, p.Name)
		}
		if !slices.Contains(b.checks, b.failing) {
			t.Fatalf("%s does not ship %s: %v", b.name, b.failing, b.checks)
		}
		src := bhSource(reg.host+"/"+b.repoPath, signer.Fingerprint, a.Descriptor.Source.Repository)
		src.Name = b.name
		res, err := signer.Result(a, src.Repository, bhBuilder, revision)
		if err != nil {
			t.Fatal(err)
		}
		bhPush(t, l, reg, src, res)
		srcs = append(srcs, src)
		l.record("published", map[string]any{"bundle": b.name, "version": a.Descriptor.Version, "digest": b.digest,
			"contentDigest": a.Descriptor.ContentDigest(), "sourceRevision": revision, "checks": b.checks, "konstapel": b.konstapel, "baseline": b.baseline})
	}
	// Check names are unique across the three bundles, so a denial or an
	// observation names its bundle without doubt.
	seen := map[string]string{}
	for _, b := range bundles {
		for _, c := range b.checks {
			if other, dup := seen[c]; dup {
				t.Fatalf("check %s is in %s and %s", c, other, b.name)
			}
			seen[c] = b.name
		}
	}

	s.namespace(ns)
	for _, o := range []client.Object{
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: obCAConfig}, Data: map[string]string{"ca.crt": string(reg.caPEM)}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: obCredSecret}, Type: corev1.SecretTypeDockerConfigJson,
			Data: map[string][]byte{corev1.DockerConfigJsonKey: obDockerConfig(reg.host, "reader-a", reg.users["reader-a"])}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: obKeySecret}, Data: map[string][]byte{"cosign.pub": signer.PublicKey}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: obSourcesCM}, Data: map[string]string{"sources.yaml": obSourcesYAML(t, srcs...)}},
	} {
		l.obApply(o)
	}
}

// mxTargeting checks that a delivered policy matches only by its resource
// rules and the selector of its binding, which selects exactly ns among
// the scenario's namespaces; it returns a mismatch or "".
func mxTargeting(p *unstructured.Unstructured, ns string, namespaces map[string]map[string]string) string {
	spec, _, _ := unstructured.NestedMap(p.Object, "spec")
	if _, ok := spec["matchConditions"]; ok {
		return "has matchConditions"
	}
	mc, _, _ := unstructured.NestedMap(p.Object, "spec", "matchConstraints")
	for k := range mc {
		if k != "resourceRules" && k != "namespaceSelector" {
			return "has matchConstraints." + k
		}
	}
	raw, _, _ := unstructured.NestedMap(p.Object, "spec", "matchConstraints", "namespaceSelector")
	ls := &metav1.LabelSelector{}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, ls); err != nil {
		return err.Error()
	}
	// The binding selects by the test label only; the policy must carry
	// that selector unchanged, with no added requirement.
	if len(ls.MatchExpressions) != 0 || !maps.Equal(ls.MatchLabels, map[string]string{envLabel: ns}) {
		return fmt.Sprintf("namespace selector %v is not the binding's selector {%s: %s}", raw, envLabel, ns)
	}
	sel, err := metav1.LabelSelectorAsSelector(ls)
	if err != nil {
		return err.Error()
	}
	var got []string
	for name, l := range namespaces {
		if sel.Matches(labels.Set(l)) {
			got = append(got, name)
		}
	}
	if !slices.Equal(got, []string{ns}) {
		return fmt.Sprintf("namespace selector %v selects %v, want only %s", raw, got, ns)
	}
	return ""
}

func TestLiveBundlesMixedBindings(t *testing.T) {
	l := newLive(t)
	l.installCRDs()
	s := newBAScenario(l)
	root, _ := filepath.Abs("../..")
	pub := startS3(t, l)
	ConfigureAssessments(AssessmentRuntime{Publisher: pub, StagingDir: t.TempDir(), ContentRoot: root, Poll: 3 * time.Second, PublishTimeout: time.Minute, Workers: 2,
		Ready: func(ctx context.Context) error { _, err := pub.Ready(ctx); return err }})
	t.Cleanup(func() { ConfigureAssessments(AssessmentRuntime{}) })

	bundles := mxBundles()
	const sources = "konstapel-bundles-mixed"
	mxPublish(t, l, s, sources, bundles)
	// The controller version is the highest minimum that a bundle declares,
	// so every bundle is compatible.
	version := ""
	for _, b := range bundles {
		if version == "" || semver.Compare("v"+b.konstapel, "v"+version) > 0 {
			version = b.konstapel
		}
	}

	s.namespace("mx-deny")
	s.namespace("mx-audit")
	s.namespace("mx-free")
	cases := mxCases()
	caseOf := map[string]mxCase{} // mx-audit Pod UID -> case
	var seeded []client.Object
	for _, c := range cases {
		p := mxWorkload("Pod", "mx-audit", "mx-", c)
		if err := l.c.Create(l.ctx, p); err != nil {
			t.Fatalf("seed Pod %s: %v", p.GetName(), err)
		}
		caseOf[string(p.GetUID())] = c
		seeded = append(seeded, p)
	}
	seededAt := time.Now()

	stop := l.startBundleManagerAt(sources, t.TempDir(), version)
	t.Cleanup(func() { s.teardown(); stop() })
	for _, b := range bundles {
		p := mxProfile("mx-"+b.key, b)
		if err := l.c.Create(l.ctx, p); err != nil {
			t.Fatal(err)
		}
		s.profiles = append(s.profiles, p.Name)
		s.hmBind("mx-deny-"+b.key, "mx-deny", p.Name, v1alpha1.ModeDeny)
		ab := bindingObj("mx-audit-"+b.key, p.Name, v1alpha1.ModeAudit, map[string]v1alpha1.LabelValue{envLabel: "mx-audit"})
		ab.SetUID("")
		ab.Spec.Assessment = &v1alpha1.BindingAssessment{Interval: "24h", CollectionTimeout: "120s"}
		if err := l.c.Create(l.ctx, ab); err != nil {
			t.Fatal(err)
		}
		s.bindings = append(s.bindings, ab.Name)
	}
	deny, audit := map[string]string{}, map[string]string{} // check -> engine policy
	byBinding := map[string]map[string]string{}
	for _, b := range bundles {
		d := l.hmDelivered("mx-deny-"+b.key, b.name, b.digest, v1alpha1.ModeDeny, b.checks)
		a := l.hmDelivered("mx-audit-"+b.key, b.name, b.digest, v1alpha1.ModeAudit, b.checks)
		byBinding["mx-deny-"+b.key], byBinding["mx-audit-"+b.key] = d, a
		for c, p := range d {
			deny[c] = p
		}
		for c, p := range a {
			audit[c] = p
		}
	}
	l.record("delivered", map[string]any{"deny": deny, "audit": audit})

	// Targeting: no hidden exclusion in any delivered policy.
	namespaces := map[string]map[string]string{}
	for _, n := range []string{"mx-deny", "mx-audit", "mx-free", sources, "kube-system", "kyverno", "default"} {
		ns := &corev1.Namespace{}
		if err := l.c.Get(l.ctx, client.ObjectKey{Name: n}, ns); err != nil {
			t.Fatalf("read namespace %s: %v", n, err)
		}
		namespaces[n] = ns.Labels
	}
	for binding, pols := range byBinding {
		ns := "mx-deny"
		if strings.HasPrefix(binding, "mx-audit-") {
			ns = "mx-audit"
		}
		for c, name := range pols {
			if got := mxTargeting(l.policy(name), ns, namespaces); got != "" {
				t.Errorf("%s %s (%s): %s", binding, c, name, got)
			}
		}
	}
	var kyvernoCM corev1.ConfigMap
	if err := l.c.Get(l.ctx, client.ObjectKey{Namespace: "kyverno", Name: "kyverno"}, &kyvernoCM); err != nil {
		t.Fatalf("read the Kyverno configuration: %v", err)
	}
	l.record("targeting", map[string]any{"policies": len(deny) + len(audit), "constraints": "resourceRules + binding namespaceSelector only",
		"engineResourceFilters": kyvernoCM.Data["resourceFilters"], "engineFilteredForms": l.imgEngineFiltered()})

	// Deny: wait until Kyverno enforces every bundle, then check each case
	// once on a Pod and a Deployment.
	forms := []string{"Pod", "Deployment"}
	l.eventually("Kyverno enforces the three bundles in mx-deny", func() (bool, string) {
		for _, c := range cases {
			if got := smDenial(l.c.Create(l.ctx, mxWorkload("Pod", "mx-deny", "mx-dry-", c), client.DryRunAll), deny, c.failing(bundles)); got != "" {
				return false, c.name + ": " + got
			}
		}
		return true, ""
	})
	denials := map[string]string{}
	for _, c := range cases {
		for _, form := range forms {
			err := l.c.Create(l.ctx, mxWorkload(form, "mx-deny", "mx-dry-", c), client.DryRunAll)
			if got := smDenial(err, deny, c.failing(bundles)); got != "" {
				t.Errorf("Deny %s/%s (fails %v): %s", form, c.name, c.failing(bundles), got)
			}
			if err != nil {
				denials[form+"/"+c.name] = err.Error()
			}
			for _, ns := range []string{"mx-free", "mx-audit"} {
				if err := l.c.Create(l.ctx, mxWorkload(form, ns, "mx-dry-", c), client.DryRunAll); err != nil {
					t.Errorf("%s denied %s/%s: %v", ns, form, c.name, err)
				}
			}
		}
	}
	l.record("deny-matrix", map[string]any{"forms": forms, "cases": len(cases), "denials": denials, "admitted": []string{"mx-free", "mx-audit"}})

	// Audit: each binding's scheduled run, independently.
	for _, b := range bundles {
		mxAuditRun(t, l, pub, "mx-audit-"+b.key, b, caseOf, byBinding["mx-audit-"+b.key], seededAt)
	}
	for _, o := range seeded {
		cur := &corev1.Pod{}
		if err := l.c.Get(l.ctx, client.ObjectKeyFromObject(o), cur); err != nil || cur.UID != o.GetUID() || cur.Generation != o.GetGeneration() {
			t.Errorf("Audit changed %s: %v", o.GetName(), err)
		}
	}

	// Unbind one bundle: only its policies go; the others stay as they are
	// and keep enforcing exactly their own checks.
	kept := map[string]map[string]string{}
	for _, b := range bundles {
		if b.key != "host" {
			kept[b.key] = l.hmPolicyState("mx-deny-" + b.key)
		}
	}
	s.remove([]string{"mx-deny-host"}, nil)
	remaining := slices.DeleteFunc(slices.Clone(bundles), func(b *mxBundle) bool { return b.key == "host" })
	for _, b := range bundles {
		if b.key == "host" {
			for _, c := range b.checks {
				delete(deny, c)
			}
		}
	}
	l.eventually("mx-deny admits the host-only case after the unbind", func() (bool, string) {
		for _, c := range cases {
			if got := smDenial(l.c.Create(l.ctx, mxWorkload("Pod", "mx-deny", "mx-dry-", c), client.DryRunAll), deny, c.failing(remaining)); got != "" {
				return false, c.name + ": " + got
			}
		}
		return true, ""
	})
	for _, b := range remaining {
		if got := l.hmPolicyState("mx-deny-" + b.key); !maps.Equal(got, kept[b.key]) {
			t.Errorf("unbinding host isolation changed the %s policies: %v, was %v", b.key, got, kept[b.key])
		}
	}
	if left := l.policiesFor("mx-deny-host"); len(left) != 0 {
		t.Errorf("policies of the removed binding remain: %v", left)
	}
	l.record("unbind", map[string]any{"removed": "mx-deny-host", "kept": []string{"mx-deny-hardening", "mx-deny-images"}})
}

// mxAuditRun checks one Audit binding's scheduled run (mxCheckRun).
func mxAuditRun(t *testing.T, l *live, pub *s3store.Publisher, binding string, b *mxBundle, caseOf map[string]mxCase, pols map[string]string, seededAt time.Time) {
	t.Helper()
	var run *v1alpha1.AssessmentRun
	l.eventually(binding+" scheduled run published", func() (bool, string) {
		var runs v1alpha1.AssessmentRunList
		_ = l.c.List(l.ctx, &runs)
		for i := range runs.Items {
			r := &runs.Items[i]
			if r.Spec.BindingRef.Name == binding && r.Status.Phase == v1alpha1.RunCompleted && r.Status.Publication != nil && r.Status.Publication.Phase == "Committed" {
				run = r
				return true, ""
			}
		}
		return false, toJSON(l.binding(binding).Status.Assessment)
	})
	mxCheckRun(t, l, pub, run, binding, b, caseOf, pols, seededAt, v1alpha1.ModeAudit)
}

// mxCheckRun checks one published run of binding (mode): its package
// validates, applies only its own bundle and attributes exactly its own
// checks on every subject of caseOf, with the exact outcomes of that bundle.
func mxCheckRun(t *testing.T, l *live, pub *s3store.Publisher, run *v1alpha1.AssessmentRun, binding string, b *mxBundle, caseOf map[string]mxCase, pols map[string]string, seededAt time.Time, mode v1alpha1.EnforcementMode) {
	t.Helper()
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
	for _, f := range []string{"evaluation.json", "assessment-results.json"} {
		if raw, err := os.ReadFile(filepath.Join(dir, f)); err == nil {
			_ = os.WriteFile(filepath.Join(l.out, t.Name()+"-"+b.key+"-"+f), raw, 0o644)
		}
	}
	if _, err := s3store.ValidatePackage(dir); err != nil {
		t.Fatalf("%s package does not validate: %v", binding, err)
	}
	d, err := publication.LoadDescriptor(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rcon := d.Revisions.Content; rcon == nil || len(rcon.Applied) != 1 || rcon.Applied[0].ManifestDigest != b.digest {
		t.Errorf("%s package applies %s, want only %s", binding, toJSON(d.Revisions.Content), b.digest)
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
		t.Fatalf("%s package records no frozen evaluation inputs: %v", binding, err)
	}
	capture := frozen.Capture
	if got := liveFrozenBaseline(capture.Contributions, string(l.binding(binding).UID), b.baseline); got != "" {
		t.Errorf("%s frozen contributions: %s", binding, got)
	}
	var evaluation collector.Evaluation
	if err := assessment.Read(filepath.Join(dir, collector.EvaluationFile), &evaluation); err != nil {
		t.Fatal(err)
	}

	subjects := len(caseOf)
	expectedCount, fails := int32(len(b.checks)*subjects), int32(0)
	for _, c := range caseOf {
		if slices.Contains(c.fails, b.key) {
			fails++
		}
	}
	sum := run.Status.Summary
	if sum == nil || sum.Export != "Assessment" || sum.Evidence.Completeness != "Complete" || sum.Evidence.Expected != expectedCount ||
		sum.Evidence.Missing != 0 || sum.Outcomes.Fail != fails || sum.Outcomes.NotApplicable != 0 || sum.Outcomes.Pass != expectedCount-fails {
		t.Fatalf("%s run summary (want %d expected, %d fail, %d pass, none missing): %s", binding, expectedCount, fails, expectedCount-fails, toJSON(run.Status))
	}
	if int32(len(capture.Expected)) != expectedCount || int32(len(evaluation.Observations)) != expectedCount {
		t.Fatalf("%s package: %d expected, %d observations, want %d", binding, len(capture.Expected), len(evaluation.Observations), expectedCount)
	}
	bindingUID := string(l.binding(binding).UID)
	revisions := map[string]string{}
	for _, c := range b.checks {
		revisions[c] = l.policy(pols[c]).GetAnnotations()[targeting.AnnotationRevision]
	}
	expected := map[string]collector.Expected{}
	for _, e := range capture.Expected {
		expected[e.Key()] = e
	}
	seen := map[string]int{}
	for _, o := range evaluation.Observations {
		e, ok := expected[o.Key]
		if !ok {
			t.Errorf("%s: observation %s has no expected entry", binding, o.Key)
			continue
		}
		check := e.Contribution.LogicalPolicy
		c, known := caseOf[e.Workload.UID]
		if !known || !slices.Contains(b.checks, check) {
			t.Errorf("%s: observation of %s on %s/%s is not a %s check on a seeded subject", binding, check, e.Workload.Namespace, e.Workload.Name, b.name)
			continue
		}
		seen[e.Workload.UID+"/"+check]++
		if o.State != collector.Attributable || o.Evaluated == nil || o.Report == "" || o.Applicability != "" {
			t.Errorf("%s %s %s: state %s evaluated %v report %q applicability %q reasons %v", binding, e.Workload.Name, check, o.State, o.Evaluated, o.Report, o.Applicability, o.Reasons)
			continue
		}
		if o.Evaluated.Before(seededAt.Add(-5 * time.Second)) {
			t.Errorf("%s %s %s: evaluated %s, before the subjects existed (%s)", binding, e.Workload.Name, check, o.Evaluated, seededAt)
		}
		if e.Check.EnginePolicy != pols[check] || e.Contribution.EnginePolicy != pols[check] || e.Check.Index != 0 ||
			e.Contribution.BindingUID != bindingUID || e.Contribution.Revision == "" || e.Contribution.Revision != revisions[check] ||
			e.Contribution.Mode != string(mode) {
			t.Errorf("%s %s %s: not attributed to its own policy, check 0, binding and revision: %+v", binding, e.Workload.Name, check, e)
		}
		want := "pass"
		if check == b.failing && slices.Contains(c.fails, b.key) {
			want = "fail"
		}
		if o.Outcome != want {
			t.Errorf("%s %s (%s) %s: outcome %q, want %q", binding, e.Workload.Name, c.name, check, o.Outcome, want)
		}
	}
	for uid, c := range caseOf {
		for _, check := range b.checks {
			if seen[uid+"/"+check] != 1 {
				t.Errorf("%s %s: %d observations of %s, want 1", binding, c.name, seen[uid+"/"+check], check)
			}
		}
	}
	checks := slices.Clone(b.checks)
	sort.Strings(checks)
	l.record("background", map[string]any{"binding": binding, "bundle": b.name, "digest": b.digest, "run": run.Name,
		"expected": sum.Evidence.Expected, "missing": sum.Evidence.Missing, "completeness": sum.Evidence.Completeness,
		"pass": sum.Outcomes.Pass, "fail": sum.Outcomes.Fail, "checks": checks, "revisions": revisions})
}
