//go:build live

package controller

// TestLiveBundlesImageSourcesWalkthrough (bundles acceptance group) runs the
// image-source walkthrough (docs/integration/image-sources-walkthrough.md;
// expand-workload-policy-bundles task 3.5) as written: Audit with a
// one-registry allowlist, the first assessment, remediation, an allowlist
// change, Deny, a rollback of the allowlist in Deny, and removal.
//
// konstapel-image-sources is built from this checkout, signed with a
// per-run in-memory key and served from a disposable TLS registry through
// the production verifier (imgPublish, as in
// TestLiveBundlesImageSourcesMatrix). The controller runs in process at the
// bundle's minimum controller version, with assessments that publish to the
// test S3 store. Every marked command block of the page runs once, in page
// order, with bash from the repository root, after the page's variables
// block and with DIGEST set to the disposable build; each documented output
// must equal the real standard output. The page's kubectl reaches the
// disposable cluster only.
//
// Between the blocks the test checks what the page cannot print:
//
//   - Revisions: every profile edit, including the rollback to the earlier
//     allowlist, gives both checks new revisions and engine policy names.
//     The registry check's configuration digest follows the allowlist (the
//     rollback restores the first one); the digest check's never changes.
//   - Replacement readiness: during the rollback in Deny, a watch on the
//     engine policies proves that every old policy is deleted only after
//     the new policy of its check is ready, and a request that fails both
//     checks, sent again and again, is denied by both checks every time.
//   - Revision isolation: after the rollback the packages of the first,
//     approved and rolled-back runs are read from the store. Each validates
//     and re-renders from its packaged content, freezes its own effective
//     allowlist (in the page's order), the selected baseline and its own
//     revisions, and the first run's package is unchanged by the later
//     edits.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/watch"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/s3store"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

const (
	iwBinding = "image-sources"
	iwTeam    = "imgsrc-team"
	iwPin     = "@sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
	// iwRunLabel labels the page's manual runs.
	iwRunLabel = "walkthrough.konstapel.dev/run"
	// The effective allowlists that the page writes, as the engine policies
	// record them: in the order of the profile, not sorted.
	iwFirst    = `{"allowedRegistries":["registry.example"]}`
	iwApproved = `{"allowedRegistries":["registry.example","mirror.example"]}`
)

// iwPod is a Pod with image in the team namespace, as the page's pod helper
// prints it.
func iwPod(image string) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: iwTeam, Name: "probe"},
		Spec: corev1.PodSpec{NodeSelector: map[string]string{"walkthrough.konstapel.dev/no-node": "true"},
			Containers: []corev1.Container{{Name: "app", Image: image}}}}
}

// iwPolicy is one delivered engine policy of the binding.
type iwPolicy struct {
	name, revision, configuration, parameters string
}

// iwPolicies reads the binding's engine policies by check.
func (l *live) iwPolicies(pols map[string]string) map[string]iwPolicy {
	l.t.Helper()
	out := map[string]iwPolicy{}
	for check, name := range pols {
		a := l.policy(name).GetAnnotations()
		out[check] = iwPolicy{name: name, revision: a[targeting.AnnotationRevision], configuration: a[targeting.AnnotationConfiguration],
			parameters: a[targeting.AnnotationParameters]}
	}
	return out
}

// iwRecord is pols in the evidence log.
func iwRecord(pols map[string]iwPolicy) map[string]map[string]string {
	out := map[string]map[string]string{}
	for check, p := range pols {
		out[check] = map[string]string{"policy": p.name, "revision": p.revision, "configuration": p.configuration, "parameters": p.parameters}
	}
	return out
}

// iwRun returns the binding's run of step, as the page's run_name selects
// it: "first" is the first scheduled run, another step the manual run with
// that label.
func (l *live) iwRun(bindingUID, step string) *v1alpha1.AssessmentRun {
	l.t.Helper()
	var runs v1alpha1.AssessmentRunList
	if err := l.c.List(l.ctx, &runs); err != nil {
		l.t.Fatal(err)
	}
	var out *v1alpha1.AssessmentRun
	for i := range runs.Items {
		r := &runs.Items[i]
		if r.Status.Binding == nil || r.Status.Binding.UID != bindingUID {
			continue
		}
		if step == "first" && (r.Spec.Trigger == nil || r.Spec.Trigger.Type != v1alpha1.TriggerScheduled) || step != "first" && r.Labels[iwRunLabel] != step {
			continue
		}
		if out == nil || r.CreationTimestamp.Before(&out.CreationTimestamp) {
			out = r
		}
	}
	if out == nil {
		l.t.Fatalf("no %s run of binding %s", step, bindingUID)
	}
	return out
}

// iwPackage reads, validates and verifies the published package of run,
// checks that every contribution of the walkthrough binding that its capture
// freezes records baseline, and returns the registry and digest
// contributions.
func (l *live) iwPackage(pub *s3store.Publisher, run *v1alpha1.AssessmentRun, baseline string) map[string]targeting.Contribution {
	l.t.Helper()
	rc, _, err := pub.Open(l.ctx, publication.RunRef{ClusterID: run.Status.Scope.ClusterID, BindingUID: run.Status.Binding.UID, RunUID: string(run.UID)})
	if err != nil {
		l.t.Fatalf("open the package of %s: %v", run.Name, err)
	}
	archive, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		l.t.Fatal(err)
	}
	dir := l.t.TempDir()
	untar(l.t, archive, dir)
	if _, err := s3store.ValidatePackage(dir); err != nil {
		l.t.Fatalf("the package of %s does not validate: %v", run.Name, err)
	}
	if err := collector.VerifyPackage(dir); err != nil {
		l.t.Fatalf("the engine policies of %s do not re-render from the packaged content: %v", run.Name, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, collector.CaptureFile))
	if err != nil {
		l.t.Fatal(err)
	}
	doc, err := collector.ReadCapture(raw, installed.Registry())
	if err != nil {
		l.t.Fatal(err)
	}
	frozen, err := doc.Frozen()
	if err != nil {
		l.t.Fatalf("the package of %s records no frozen evaluation inputs: %v", run.Name, err)
	}
	out := map[string]targeting.Contribution{}
	for _, c := range frozen.Capture.Contributions {
		if c.Binding.Name != iwBinding {
			continue
		}
		if _, dup := out[c.Policy]; dup {
			l.t.Fatalf("the package of %s freezes two %s contributions", run.Name, c.Policy)
		}
		if c.Baseline != baseline {
			l.t.Errorf("the package of %s freezes the %s contribution with baseline %q, want %q", run.Name, c.Policy, c.Baseline, baseline)
		}
		out[c.Policy] = c
	}
	return out
}

// iwReplacement records the binding's engine policy changes while op runs:
// every deletion of a policy of the binding must come after the new policy
// of the same check is ready (targeting.KyvernoReady), in the order the
// single etcd of the disposable cluster committed them; and a Pod with
// image, dry-run created again and again, must be denied by both checks
// every time. It returns what it observed.
func (l *live) iwReplacement(bindingUID, image string, op func()) map[string]any {
	l.t.Helper()
	wc, err := client.NewWithWatch(l.cfg, client.Options{Scheme: l.c.Scheme()})
	if err != nil {
		l.t.Fatal(err)
	}
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(targeting.ValidatingPolicyGVK.GroupVersion().WithKind("ValidatingPolicyList"))
	if err := l.c.List(l.ctx, list, client.MatchingLabels{targeting.LabelBindingUID: bindingUID}); err != nil {
		l.t.Fatal(err)
	}
	state := map[string]*unstructured.Unstructured{} // current policies of the binding
	before := map[string]string{}                    // policy -> check, before op
	for i := range list.Items {
		p := &list.Items[i]
		state[p.GetName()] = p
		before[p.GetName()] = p.GetAnnotations()[targeting.AnnotationPolicy]
	}
	ctx, cancel := context.WithCancel(l.ctx)
	defer cancel()
	w, err := wc.Watch(ctx, list, client.MatchingLabels{targeting.LabelBindingUID: bindingUID},
		&client.ListOptions{Raw: &metav1.ListOptions{ResourceVersion: list.GetResourceVersion()}})
	if err != nil {
		l.t.Fatal(err)
	}
	var mu sync.Mutex
	var violations, deleted, added []string
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		defer w.Stop()
		for e := range w.ResultChan() {
			p, ok := e.Object.(*unstructured.Unstructured)
			if !ok {
				continue
			}
			check := p.GetAnnotations()[targeting.AnnotationPolicy]
			mu.Lock()
			switch e.Type {
			case watch.Added, watch.Modified:
				if _, seen := state[p.GetName()]; !seen {
					added = append(added, check+"/"+p.GetName())
				}
				state[p.GetName()] = p
			case watch.Deleted:
				delete(state, p.GetName())
				deleted = append(deleted, check+"/"+p.GetName())
				ready := false
				for _, q := range state {
					if q.GetAnnotations()[targeting.AnnotationPolicy] == check && targeting.KyvernoReady(q) {
						ready = true
					}
				}
				if !ready {
					violations = append(violations, fmt.Sprintf("%s (%s) was deleted while no ready policy of the check remained", p.GetName(), check))
				}
			}
			mu.Unlock()
		}
	}()

	stop := make(chan struct{})
	probed := make(chan struct{})
	samples, admitted := 0, []string{}
	go func() {
		defer close(probed)
		for {
			select {
			case <-stop:
				return
			default:
			}
			err := l.c.Create(l.ctx, iwPod(image), client.DryRunAll)
			samples++
			if err == nil || !strings.Contains(err.Error(), "konstapel-restrict-image-registries-") || !strings.Contains(err.Error(), "konstapel-require-image-digest-") {
				admitted = append(admitted, fmt.Sprintf("%s: %s", time.Now().UTC().Format(time.RFC3339Nano), errString(err)))
			}
			time.Sleep(200 * time.Millisecond)
		}
	}()

	op()
	// The page's policies helper returns once the old policies are gone;
	// allow the watch to deliver the last events.
	time.Sleep(5 * time.Second)
	close(stop)
	<-probed
	cancel()
	<-watched

	mu.Lock()
	defer mu.Unlock()
	for _, v := range violations {
		l.t.Errorf("replacement: %s", v)
	}
	if len(admitted) > 0 {
		l.t.Errorf("replacement: %d of %d requests with %s were not denied by both checks: %v", len(admitted), samples, image, admitted)
	}
	var gone []string
	for name, check := range before {
		if _, ok := state[name]; ok {
			l.t.Errorf("replacement: the previous %s policy %s remains", check, name)
		}
		gone = append(gone, check+"/"+name)
	}
	slices.Sort(gone)
	slices.Sort(deleted)
	if !slices.Equal(gone, deleted) {
		l.t.Errorf("replacement: watched deletions %v, want the previous policies %v", deleted, gone)
	}
	if len(added) != len(imgChecks) {
		l.t.Errorf("replacement: watched new policies %v, want one for each check", added)
	}
	return map[string]any{"previous": gone, "added": added, "deleted": deleted, "samples": samples, "image": image}
}

func TestLiveBundlesImageSourcesWalkthrough(t *testing.T) {
	l := newLive(t)
	l.installCRDs()
	s := newBAScenario(l)
	root, _ := filepath.Abs("../..")
	pub := startS3(t, l)
	ConfigureAssessments(AssessmentRuntime{Publisher: pub, StagingDir: t.TempDir(), ContentRoot: root, Poll: 3 * time.Second, PublishTimeout: time.Minute, Workers: 2,
		Ready: func(ctx context.Context) error { _, err := pub.Ready(ctx); return err }})
	t.Cleanup(func() { ConfigureAssessments(AssessmentRuntime{}) })

	img := imgPublish(t, l, s, "konstapel-bundles-images-walk")
	if img.konstapel != "0.7.0" || img.baseline != liveBaseline {
		t.Fatalf("the bundle declares the minimum controller %s and the profile baseline %q, want 0.7.0 and %s (the page's)", img.konstapel, img.baseline, liveBaseline)
	}
	stop := l.startBundleManagerAt(img.namespace, t.TempDir(), img.konstapel)
	// The page's own resources: its cleanup block removes them; on a
	// failure, the teardown does.
	s.namespaces = append(s.namespaces, iwTeam)
	s.bindings = append(s.bindings, iwBinding)
	s.profiles = append(s.profiles, iwBinding)
	t.Cleanup(func() { s.teardown(); stop() })

	blocks, _ := readMarkedBlocks(t, imageWalkthroughDoc, imageWalkthroughMarker)
	byName := map[string]walkthroughBlock{}
	for _, b := range blocks {
		byName[b.name] = b
	}
	vars := byName["variables"].script
	env := append(os.Environ(), "DIGEST="+img.digest)
	var ran []string
	run := func(name string) {
		t.Helper()
		b, ok := byName[name]
		if !ok {
			t.Fatalf("the walkthrough has no block %q", name)
		}
		ran = append(ran, name)
		script := walkthroughShell + vars
		if name != "variables" {
			script += "\n" + b.script
		}
		ctx, cancel := context.WithTimeout(l.ctx, 6*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "bash", "-c", script)
		cmd.Dir, cmd.Env = root, env
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		start := time.Now()
		if err := cmd.Run(); err != nil {
			t.Fatalf("walkthrough block %s: %v\nstdout:\n%s\nstderr:\n%s", name, err, stdout.String(), stderr.String())
		}
		if b.output != "" && strings.TrimSpace(stdout.String()) != strings.TrimSpace(b.output) {
			t.Fatalf("walkthrough block %s printed\n%s\nthe page shows\n%s\nstderr:\n%s", name, stdout.String(), b.output, stderr.String())
		}
		l.record("walkthrough "+name, map[string]any{"stdout": stdout.String(), "stderr": stderr.String(), "seconds": time.Since(start).Seconds()})
	}
	// denies waits until Kyverno's decision on a Pod with image in the team
	// namespace names exactly the checks fails (none: admitted).
	denies := func(image string, fails ...string) {
		t.Helper()
		l.eventually(fmt.Sprintf("Kyverno decides %s in %s by %v", image, iwTeam, fails), func() (bool, string) {
			err := l.c.Create(l.ctx, iwPod(image), client.DryRunAll)
			if len(fails) == 0 {
				return err == nil, errString(err)
			}
			for _, c := range imgChecks {
				if strings.Contains(errString(err), "konstapel-"+c+"-") != slices.Contains(fails, c) {
					return false, errString(err)
				}
			}
			return true, ""
		})
	}
	// delivered waits until the binding delivers the mode's rendering of the
	// disposable build and returns its policies; the registry policy renders
	// and records params, the digest policy no parameter.
	delivered := func(mode v1alpha1.EnforcementMode, params string) map[string]iwPolicy {
		t.Helper()
		pols := l.iwPolicies(l.hmDelivered(iwBinding, imgBundle, img.digest, mode, img.checks))
		if pols[imgRegistry].parameters != params || pols[imgDigest].parameters != "" {
			t.Fatalf("delivered parameters: registry %q, digest %q; want %s and none", pols[imgRegistry].parameters, pols[imgDigest].parameters, params)
		}
		return pols
	}
	// changed checks that every check has a new revision and policy name
	// compared with each earlier delivery.
	changed := func(what string, now map[string]iwPolicy, earlier ...map[string]iwPolicy) {
		t.Helper()
		for _, check := range imgChecks {
			for _, e := range earlier {
				if now[check].revision == "" || now[check].revision == e[check].revision || now[check].name == e[check].name {
					t.Errorf("%s: %s kept revision %s (%s)", what, check, e[check].revision, e[check].name)
				}
			}
		}
	}

	run("variables")
	run("namespaces")
	run("audit")
	first := delivered(v1alpha1.ModeAudit, iwFirst)
	run("audit-run")
	run("remediate")
	run("allowlist")
	approved := delivered(v1alpha1.ModeAudit, iwApproved)
	changed("allowlist change", approved, first)
	if approved[imgRegistry].configuration == first[imgRegistry].configuration || approved[imgDigest].configuration != first[imgDigest].configuration {
		t.Errorf("allowlist change: configuration digests registry %s -> %s, digest %s -> %s; only the registry check's configuration changes",
			first[imgRegistry].configuration, approved[imgRegistry].configuration, first[imgDigest].configuration, approved[imgDigest].configuration)
	}
	run("deny")
	deny := delivered(v1alpha1.ModeDeny, iwApproved)
	changed("mode change", deny, approved)
	denies("untrusted.example/team/app"+iwPin, imgRegistry)
	run("deny-check")

	// The rollback in Deny: replacement readiness and continuous denial.
	b := l.binding(iwBinding)
	replacement := l.iwReplacement(string(b.UID), "untrusted.example/team/app:1.0", func() { run("rollback") })
	rolled := delivered(v1alpha1.ModeDeny, iwFirst)
	changed("allowlist rollback", rolled, first, approved, deny)
	if rolled[imgRegistry].configuration != first[imgRegistry].configuration || rolled[imgDigest].configuration != first[imgDigest].configuration {
		t.Errorf("allowlist rollback: configuration digests %s, %s; want the first ones %s, %s",
			rolled[imgRegistry].configuration, rolled[imgDigest].configuration, first[imgRegistry].configuration, first[imgDigest].configuration)
	}
	l.record("replacement", replacement)
	denies("mirror.example/team/app"+iwPin, imgRegistry)
	run("rollback-check")
	run("rollback-run")

	// Revision isolation: each run's package freezes its own allowlist and
	// revisions; reading the first package after both edits shows that
	// they did not change it.
	packages := map[string]any{}
	for _, want := range []struct {
		step, params string
		pols         map[string]iwPolicy
	}{{"first", iwFirst, first}, {"approved", iwApproved, approved}, {"rolled-back", iwFirst, rolled}} {
		r := l.iwRun(string(b.UID), want.step)
		got := l.iwPackage(pub, r, img.baseline)
		revs := map[string]string{}
		for _, check := range imgChecks {
			c, ok := got[check]
			if !ok {
				t.Errorf("%s run %s: no frozen %s contribution", want.step, r.Name, check)
				continue
			}
			params := map[string]string{imgRegistry: want.params}[check]
			if string(c.Parameters) != params || c.Revision != want.pols[check].revision || targeting.PolicyName(c) != want.pols[check].name ||
				c.ConfigurationDigest != want.pols[check].configuration {
				t.Errorf("%s run %s: frozen %s has parameters %s revision %s policy %s; want %q, %s, %s",
					want.step, r.Name, check, c.Parameters, c.Revision, targeting.PolicyName(c), params, want.pols[check].revision, want.pols[check].name)
			}
			revs[check] = c.Revision
		}
		if len(got) != len(imgChecks) {
			t.Errorf("%s run %s freezes %d contributions, want %d", want.step, r.Name, len(got), len(imgChecks))
		}
		var frozenRevs []string
		for _, v := range revs {
			frozenRevs = append(frozenRevs, v)
		}
		slices.Sort(frozenRevs)
		if status := slices.Sorted(slices.Values(r.Status.EnforcementRevisions)); !slices.Equal(status, frozenRevs) {
			t.Errorf("%s run %s: status revisions %v, package %v", want.step, r.Name, r.Status.EnforcementRevisions, revs)
		}
		packages[want.step] = map[string]any{"run": r.Name, "revisions": revs, "parameters": want.params, "summary": r.Status.Summary}
	}
	l.record("packages", packages)

	run("remove")
	if left := l.policiesFor(iwBinding); len(left) != 0 {
		t.Fatalf("policies of the removed binding remain: %v", left)
	}
	run("cleanup")
	if strings.Join(ran, ",") != strings.Join(imageWalkthroughSteps, ",") {
		t.Fatalf("ran %v, want every documented block once, in order: %v", ran, imageWalkthroughSteps)
	}
	l.record("walkthrough", map[string]any{"bundle": imgBundle, "digest": img.digest, "content": img.content, "konstapel": img.konstapel,
		"first": iwRecord(first), "approved": iwRecord(approved), "deny": iwRecord(deny), "rolledBack": iwRecord(rolled)})
}
