//go:build live

package controller

// TestLiveBundlesKyvernoResourceFilters (bundles acceptance group) shows what
// Deny enforces on a directly created ReplicaSet with the Kyverno chart's
// default resourceFilters, and with the optional, administrator-applied
// values example docs/examples/kyverno/replicaset-admission-values.yaml.
// Konstapel itself never changes the Kyverno configuration; only this test
// does, on its disposable cluster, and it restores the release values.
//
// The three workload bundles (as in TestLiveBundlesMixedBindings) are bound
// in Deny, with assessments, to rf-deny; rf-free is selected by no binding.
// The violating case fails one check of each bundle.
//
//   - Installed configuration: the resourceFilters contain [ReplicaSet,*,*]
//     and the kube-system, kube-public, kube-node-lease and kyverno namespace
//     filters, and the webhook namespace selector excludes kube-system and
//     kyverno. The test does not change or examine these namespaces.
//   - Default filters: a violating Pod and Deployment are rejected. A
//     violating ReplicaSet created directly is admitted (an engine limit,
//     never a pass). Its Pods are rejected at Pod admission: the ReplicaSet
//     reports ReplicaFailure/FailedCreate and a FailedCreate event naming
//     exactly the failing policies, and owns no Pod.
//   - Background: Kyverno's background reports and a run of each Deny
//     binding report the admitted ReplicaSet as failing exactly the failing
//     checks; a compliant ReplicaSet passes. Background results are not
//     admission enforcement.
//   - Example configuration: the documented values, applied with helm
//     upgrade --reuse-values, remove exactly the [ReplicaSet,*,*] entry and
//     change no other configuration key. Deny then rejects the violating
//     ReplicaSet object itself, naming exactly the failing policies, and the
//     rejected object is not stored. A compliant ReplicaSet and the violating
//     one in rf-free are admitted.
//   - Restore: the release values are applied again; the configuration
//     equals the original and the violating ReplicaSet is admitted again.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/semver"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

const (
	// rfReplicaSetFilter is the chart's default filter that excludes
	// ReplicaSet admission requests in every namespace.
	rfReplicaSetFilter = "[ReplicaSet,*,*]"
	// rfExample is the documented, optional administrator configuration.
	rfExample = "../../docs/examples/kyverno/replicaset-admission-values.yaml"
)

// rfFilters is the entries of a Kyverno resourceFilters value, in order.
func rfFilters(v string) []string {
	return regexp.MustCompile(`\[[^\]]*\]`).FindAllString(v, -1)
}

// rfReplicaSet is case c as a ReplicaSet named name with replicas Pods.
func rfReplicaSet(ns, name string, c mxCase, replicas int32) *appsv1.ReplicaSet {
	spec := mxPodSpec(c)
	spec.RestartPolicy = corev1.RestartPolicyAlways
	match := map[string]string{"app": name}
	return &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}, Spec: appsv1.ReplicaSetSpec{Replicas: &replicas,
		Selector: &metav1.LabelSelector{MatchLabels: match},
		Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: match}, Spec: spec}}}
}

// rfKyvernoConfig is the data of the installed Kyverno ConfigMap.
func (l *live) rfKyvernoConfig() map[string]string {
	l.t.Helper()
	var cm corev1.ConfigMap
	if err := l.c.Get(l.ctx, client.ObjectKey{Namespace: "kyverno", Name: "kyverno"}, &cm); err != nil {
		l.t.Fatalf("read the Kyverno configuration: %v", err)
	}
	return cm.Data
}

// rfReportResults is Kyverno's background results (policy -> result) for the
// subject with uid in ns.
func (l *live) rfReportResults(ns, uid string) map[string]string {
	list := &unstructured.UnstructuredList{}
	list.SetAPIVersion("wgpolicyk8s.io/v1alpha2")
	list.SetKind("PolicyReportList")
	out := map[string]string{}
	if err := l.c.List(l.ctx, list, client.InNamespace(ns)); err != nil {
		return out
	}
	for _, r := range list.Items {
		if u, _, _ := unstructured.NestedString(r.Object, "scope", "uid"); u != uid {
			continue
		}
		results, _, _ := unstructured.NestedSlice(r.Object, "results")
		for _, res := range results {
			m, _ := res.(map[string]any)
			p, _ := m["policy"].(string)
			v, _ := m["result"].(string)
			out[p] = v
		}
	}
	return out
}

func TestLiveBundlesKyvernoResourceFilters(t *testing.T) {
	l := newLive(t)
	l.installCRDs()

	// Installed configuration: the chart defaults this test expects.
	original := l.rfKyvernoConfig()
	filters := rfFilters(original["resourceFilters"])
	for _, want := range []string{rfReplicaSetFilter, "[*/*,kube-system,*]", "[*/*,kube-public,*]", "[*/*,kube-node-lease,*]", "[*/*,kyverno,*]"} {
		if !slices.Contains(filters, want) {
			t.Fatalf("the installed Kyverno resourceFilters lack the chart default %s: %v", want, filters)
		}
	}
	var webhooks struct {
		NamespaceSelector *metav1.LabelSelector `json:"namespaceSelector"`
	}
	if err := json.Unmarshal([]byte(original["webhooks"]), &webhooks); err != nil || webhooks.NamespaceSelector == nil {
		t.Fatalf("the Kyverno webhooks configuration has no namespace selector: %q (%v)", original["webhooks"], err)
	}
	webhookSel, err := metav1.LabelSelectorAsSelector(webhooks.NamespaceSelector)
	if err != nil {
		t.Fatal(err)
	}
	webhookNS := map[string]bool{}
	for _, n := range []string{"kube-system", "kyverno", "rf-deny"} {
		webhookNS[n] = webhookSel.Matches(labels.Set{"kubernetes.io/metadata.name": n})
	}
	if webhookNS["kube-system"] || webhookNS["kyverno"] || !webhookNS["rf-deny"] {
		t.Fatalf("the Kyverno webhook namespace selector %s does not exclude exactly kube-system and kyverno here: %v", webhookSel, webhookNS)
	}
	l.record("installed-configuration", map[string]any{"resourceFilters": filters, "webhooks": original["webhooks"], "webhookSelectsNamespace": webhookNS,
		"limit": "admission of the filtered kinds and namespaces is not evaluated; the test changes and examines no system namespace"})

	s := newBAScenario(l)
	root, _ := filepath.Abs("../..")
	pub := startS3(t, l)
	ConfigureAssessments(AssessmentRuntime{Publisher: pub, StagingDir: t.TempDir(), ContentRoot: root, Poll: 3 * time.Second, PublishTimeout: time.Minute, Workers: 2,
		Ready: func(ctx context.Context) error { _, err := pub.Ready(ctx); return err }})
	t.Cleanup(func() { ConfigureAssessments(AssessmentRuntime{}) })

	bundles := mxBundles()
	const sources = "konstapel-bundles-rfilters"
	mxPublish(t, l, s, sources, bundles)
	version := ""
	for _, b := range bundles {
		if version == "" || semver.Compare("v"+b.konstapel, "v"+version) > 0 {
			version = b.konstapel
		}
	}
	s.namespace("rf-deny")
	s.namespace("rf-free")
	stop := l.startBundleManagerAt(sources, t.TempDir(), version)
	t.Cleanup(func() { s.teardown(); stop() })
	for _, b := range bundles {
		p := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "rf-" + b.key},
			Spec: v1alpha1.ComplianceProfileSpec{Bundle: v1alpha1.BundleReference{Name: b.name, Digest: b.digest}}}
		for _, c := range b.checks {
			pp := v1alpha1.ProfilePolicy{Name: c}
			if c == imgRegistry {
				pp.Parameters = &apiextensionsv1.JSON{Raw: []byte(imgParameters)}
			}
			p.Spec.Policies = append(p.Spec.Policies, pp)
		}
		if err := l.c.Create(l.ctx, p); err != nil {
			t.Fatal(err)
		}
		s.profiles = append(s.profiles, p.Name)
		db := bindingObj("rf-deny-"+b.key, p.Name, v1alpha1.ModeDeny, map[string]v1alpha1.LabelValue{envLabel: "rf-deny"})
		db.SetUID("")
		db.Spec.Assessment = &v1alpha1.BindingAssessment{Interval: "24h", CollectionTimeout: "120s"}
		if err := l.c.Create(l.ctx, db); err != nil {
			t.Fatal(err)
		}
		s.bindings = append(s.bindings, db.Name)
	}
	deny := map[string]string{} // check -> engine policy
	byBinding := map[string]map[string]string{}
	for _, b := range bundles {
		d := l.hmDelivered("rf-deny-"+b.key, b.name, b.digest, v1alpha1.ModeDeny, b.checks)
		byBinding["rf-deny-"+b.key] = d
		maps.Copy(deny, d)
	}
	var bad, good mxCase
	for _, c := range mxCases() {
		switch c.name {
		case "all-three":
			bad = c
		case "all-pass":
			good = c
		}
	}
	failing := bad.failing(bundles)
	failingPolicies := map[string]bool{}
	for _, c := range failing {
		failingPolicies[deny[c]] = true
	}

	// Workload objects that no filter excludes are rejected.
	l.eventually("Kyverno enforces the three bundles in rf-deny", func() (bool, string) {
		got := smDenial(l.c.Create(l.ctx, mxWorkload("Pod", "rf-deny", "rf-dry-", bad), client.DryRunAll), deny, failing)
		return got == "", got
	})
	if got := smDenial(l.c.Create(l.ctx, mxWorkload("Deployment", "rf-deny", "rf-dry-", bad), client.DryRunAll), deny, failing); got != "" {
		t.Errorf("Deny Deployment: %s", got)
	}

	// Default filters: the ReplicaSet object is admitted, its Pods are not.
	rsBad := rfReplicaSet("rf-deny", "rf-fail", bad, 1)
	if err := l.c.Create(l.ctx, rsBad); err != nil {
		t.Fatalf("with the default filters Deny rejected the directly created ReplicaSet; the installed filters %v say Kyverno does not evaluate it: %v", filters, err)
	}
	rsGood := rfReplicaSet("rf-deny", "rf-pass", good, 0)
	if err := l.c.Create(l.ctx, rsGood); err != nil {
		t.Fatalf("compliant ReplicaSet: %v", err)
	}
	seededAt := time.Now()
	var failure appsv1.ReplicaSetCondition
	l.eventually("the admitted ReplicaSet reports that Pod admission rejects its Pods", func() (bool, string) {
		cur := &appsv1.ReplicaSet{}
		if err := l.c.Get(l.ctx, client.ObjectKeyFromObject(rsBad), cur); err != nil {
			return false, err.Error()
		}
		for _, c := range cur.Status.Conditions {
			if c.Type == appsv1.ReplicaSetReplicaFailure && c.Status == corev1.ConditionTrue && c.Reason == "FailedCreate" {
				failure = c
				return true, ""
			}
		}
		return false, toJSON(cur.Status)
	})
	if got := smDenial(errors.New(failure.Message), deny, failing); got != "" {
		t.Errorf("ReplicaFailure condition: %s", got)
	}
	var event corev1.Event
	l.eventually("a FailedCreate event for the admitted ReplicaSet", func() (bool, string) {
		var events corev1.EventList
		if err := l.c.List(l.ctx, &events, client.InNamespace("rf-deny")); err != nil {
			return false, err.Error()
		}
		for _, e := range events.Items {
			if e.InvolvedObject.UID == rsBad.UID && e.Reason == "FailedCreate" && e.Type == corev1.EventTypeWarning {
				event = e
				return true, ""
			}
		}
		return false, fmt.Sprintf("%d events", len(events.Items))
	})
	if got := smDenial(errors.New(event.Message), deny, failing); got != "" {
		t.Errorf("FailedCreate event: %s", got)
	}
	var pods corev1.PodList
	if err := l.c.List(l.ctx, &pods, client.InNamespace("rf-deny")); err != nil {
		t.Fatal(err)
	}
	for _, p := range pods.Items {
		if owner := metav1.GetControllerOf(&p); owner != nil && owner.UID == rsBad.UID {
			t.Errorf("Pod admission admitted %s of the violating ReplicaSet", p.Name)
		}
	}
	cur := &appsv1.ReplicaSet{}
	if err := l.c.Get(l.ctx, client.ObjectKeyFromObject(rsBad), cur); err != nil || cur.Status.Replicas != 0 {
		t.Errorf("the violating ReplicaSet has %d Pods (%v), want 0", cur.Status.Replicas, err)
	}
	l.record("default-filters", map[string]any{"replicaSet": "admitted (engine-filtered admission: a limit, not a pass)",
		"pods": "rejected at Pod admission", "condition": failure, "event": event.Message, "denyPod": "rejected", "denyDeployment": "rejected"})

	// Background: Kyverno's reports, then a run of each Deny binding.
	var badResults map[string]string
	l.eventually("Kyverno background reports for both ReplicaSets", func() (bool, string) {
		badResults = l.rfReportResults("rf-deny", string(rsBad.UID))
		goodResults := l.rfReportResults("rf-deny", string(rsGood.UID))
		for _, p := range deny {
			if badResults[p] == "" || goodResults[p] == "" {
				return false, fmt.Sprintf("no result of %s yet: %v / %v", p, badResults, goodResults)
			}
		}
		return true, ""
	})
	for _, p := range deny {
		want := "pass"
		if failingPolicies[p] {
			want = "fail"
		}
		if badResults[p] != want {
			t.Errorf("Kyverno background result of %s on the admitted ReplicaSet: %q, want %q", p, badResults[p], want)
		}
	}
	l.record("kyverno-background", map[string]any{"replicaSet": rsBad.Name, "results": badResults})
	caseOf := map[string]mxCase{string(rsBad.UID): bad, string(rsGood.UID): good}
	for _, b := range bundles {
		binding := "rf-deny-" + b.key
		l.eventually(binding+" initial scheduled run settled", func() (bool, string) {
			a := l.binding(binding).Status.Assessment
			return a != nil && a.Schedule != nil && a.Schedule.LastScheduled != nil && a.Schedule.ActiveRun == nil, toJSON(a)
		})
		run := &v1alpha1.AssessmentRun{ObjectMeta: metav1.ObjectMeta{Name: binding + "-manual"},
			Spec: v1alpha1.AssessmentRunSpec{BindingRef: v1alpha1.BindingReference{Name: binding}, Scope: v1alpha1.RunScopeBinding}}
		if err := l.c.Create(l.ctx, run); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.c.Delete(context.Background(), run) })
		l.eventually(binding+" manual run published", func() (bool, string) {
			if err := l.c.Get(l.ctx, client.ObjectKeyFromObject(run), run); err != nil {
				return false, err.Error()
			}
			return run.Status.Phase == v1alpha1.RunCompleted && run.Status.Publication != nil && run.Status.Publication.Phase == "Committed", toJSON(run.Status)
		})
		mxCheckRun(t, l, pub, run, binding, b, caseOf, byBinding[binding], seededAt, v1alpha1.ModeDeny)
	}

	// The optional example configuration, applied as documented.
	path, err := exec.Command("bash", "../../scripts/fetch-chart.sh", "kyverno").Output()
	if err != nil {
		t.Fatalf("the pinned Kyverno chart: %v", err)
	}
	chart := filepath.Join("../..", strings.TrimSpace(string(path)))
	values, err := l.helmStdout(l.ctx, "get", "values", "kyverno", "--namespace", "kyverno", "--output", "yaml")
	if err != nil {
		t.Fatalf("Kyverno release values: %v", err)
	}
	saved := filepath.Join(t.TempDir(), "kyverno-values.yaml")
	if err := os.WriteFile(saved, []byte(values), 0o600); err != nil {
		t.Fatal(err)
	}
	restore := func(ctx context.Context) error {
		out, err := l.helmStdout(ctx, "upgrade", "kyverno", chart, "--namespace", "kyverno", "--values", saved, "--wait", "--timeout", "10m")
		if err != nil {
			return fmt.Errorf("%w\n%s", err, out)
		}
		return nil
	}
	restored := false
	t.Cleanup(func() {
		if restored {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
		defer cancel()
		if err := restore(ctx); err != nil {
			t.Errorf("restoring the Kyverno release values: %v", err)
		}
	})
	if out, err := l.helmStdout(l.ctx, "upgrade", "kyverno", chart, "--namespace", "kyverno", "--reuse-values", "--values", rfExample, "--wait", "--timeout", "10m"); err != nil {
		t.Fatalf("apply %s: %v\n%s", rfExample, err, out)
	}
	changed := l.rfKyvernoConfig()
	want := slices.DeleteFunc(slices.Clone(filters), func(f string) bool { return f == rfReplicaSetFilter })
	if len(want) != len(filters)-1 {
		t.Fatalf("the installed filters contain %s %d times, want once: %v", rfReplicaSetFilter, len(filters)-len(want), filters)
	}
	if got := rfFilters(changed["resourceFilters"]); !slices.Equal(got, want) {
		t.Fatalf("the example did not remove exactly %s and keep every other filter in order:\n got %v\nwant %v", rfReplicaSetFilter, got, want)
	}
	for k := range mergedKeys(original, changed) {
		if k != "resourceFilters" && original[k] != changed[k] {
			t.Errorf("the example changed the Kyverno configuration key %s: %q, was %q", k, changed[k], original[k])
		}
	}
	l.eventually("Deny rejects the violating ReplicaSet with the example configuration", func() (bool, string) {
		got := smDenial(l.c.Create(l.ctx, rfReplicaSet("rf-deny", "rf-dry-fail", bad, 1), client.DryRunAll), deny, failing)
		return got == "", got
	})
	stored := rfReplicaSet("rf-deny", "rf-example-fail", bad, 1)
	if got := smDenial(l.c.Create(l.ctx, stored), deny, failing); got != "" {
		t.Errorf("Deny ReplicaSet with the example configuration: %s", got)
	}
	if err := l.c.Get(l.ctx, client.ObjectKeyFromObject(stored), &appsv1.ReplicaSet{}); !apierrors.IsNotFound(err) {
		t.Errorf("the rejected ReplicaSet is stored: %v", err)
	}
	if err := l.c.Create(l.ctx, rfReplicaSet("rf-deny", "rf-dry-pass", good, 1), client.DryRunAll); err != nil {
		t.Errorf("the example configuration denied a compliant ReplicaSet: %v", err)
	}
	if err := l.c.Create(l.ctx, rfReplicaSet("rf-free", "rf-dry-fail", bad, 1), client.DryRunAll); err != nil {
		t.Errorf("the example configuration denied the violating ReplicaSet in the unselected rf-free: %v", err)
	}
	l.record("example-filters", map[string]any{"values": "docs/examples/kyverno/replicaset-admission-values.yaml", "removed": rfReplicaSetFilter,
		"kept": len(want), "replicaSet": "rejected, not stored", "compliantReplicaSet": "admitted", "unselectedNamespace": "admitted"})

	// Restore the release values: the defaults and their limit return.
	if err := restore(l.ctx); err != nil {
		t.Fatalf("restoring the Kyverno release values: %v", err)
	}
	restored = true
	if got := l.rfKyvernoConfig(); !maps.Equal(got, original) {
		t.Errorf("the restored Kyverno configuration differs from the original:\n got %v\nwant %v", got, original)
	}
	l.eventually("the restored default filters admit the violating ReplicaSet again", func() (bool, string) {
		err := l.c.Create(l.ctx, rfReplicaSet("rf-deny", "rf-dry-fail", bad, 1), client.DryRunAll)
		return err == nil, fmt.Sprint(err)
	})
	l.record("restored", map[string]any{"resourceFilters": "original", "replicaSet": "admitted again (engine-filtered: a limit, not a pass)"})
}

// mergedKeys is the union of the keys of a and b.
func mergedKeys(a, b map[string]string) map[string]bool {
	out := map[string]bool{}
	for k := range a {
		out[k] = true
	}
	for k := range b {
		out[k] = true
	}
	return out
}
