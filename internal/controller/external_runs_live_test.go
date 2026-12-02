//go:build live

package controller

// Live registered provider runs (add-external-assessment-providers 3.1),
// after TestLiveReferenceProviderChart's rotations: the host's assessment
// and run reconcilers, in process against the disposable cluster with
// external collection enabled, select a probed AssessmentProvider
// registration and collect through it:
//   - the reference chart's worker: a run freezes the inventory of the
//     bound namespaces' Deployments from the check definition's resources,
//     reaches its capture (recorded with the frozen registration) and both
//     Deployments are attributable: the worker reads them with its chart's
//     scoped RBAC;
//   - an in-test provider of the same contract (the reference provider
//     never misattributes, so the faults are its): a mixed-scope payload
//     (diagnostics, never evidence), a malformed result, deadline closure
//     and the provider disappearing mid-collect, each explicitly
//     incomplete;
//   - the reference worker scaled away: the provider is gone and the run
//     is explicitly incomplete (unavailable or, when the forwarded
//     connection hangs, deadline).
// Nothing is published or acknowledged: until evaluation and export (3.3)
// a closed run ends Failed with EvaluationUnavailable (owner decision
// 2026-12-02).

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/external/externaltest"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/publication/fake"
	"github.com/backend-bunny/Konstapel/internal/targeting"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// refRunsContent serves the one reporting-only bundle of the runs: the
// reference provider's check kind, expecting evidence for Deployments.
type refRunsContent struct{ ref v1alpha1.BundleReference }

func (s refRunsContent) Content(ctx context.Context, ref v1alpha1.BundleReference) (*targeting.Content, error) {
	if ref != s.ref {
		return content.Content(ctx, ref)
	}
	return &targeting.Content{
		Bundle: targeting.Bundle{Name: ref.Name, Digest: ref.Digest, Provider: "example-reporting/v1",
			Policies: []targeting.BundlePolicy{{Name: "workload-owner", Scope: targeting.ScopeNamespaced, Kind: refCheckKind}}},
		Policies: map[string]targeting.PolicySource{"workload-owner": {Manifest: map[string]any{"apiVersion": "reporting.example.test/v1", "kind": "RequiredLabel"},
			ParametersValidated: true, Resources: []schema.GroupVersionResource{{Group: "apps", Version: "v1", Resource: "deployments"}}}},
	}, nil
}

// refRuns runs registered provider runs against the installed reference
// chart. host is a host identity the worker trusts, issued by hostCA;
// serverCA issued the worker's serving certificate.
func (l *live) refRuns(release, workerDNS string, host refLeaf, hostCA, serverCA *refCA, uids map[string]string) {
	t := l.t
	t.Helper()
	workload := os.Getenv("KONSTAPEL_WORKLOAD_IMAGE")
	teams := []string{"erl-team-a", "erl-team-b"}
	deployments := map[string]string{}
	for _, ns := range teams {
		if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			n := &corev1.Namespace{}
			if err := l.c.Get(l.ctx, client.ObjectKey{Name: ns}, n); err != nil {
				return err
			}
			if n.Labels == nil {
				n.Labels = map[string]string{}
			}
			n.Labels["erl-runs"] = "bound"
			return l.c.Update(l.ctx, n)
		}); err != nil {
			t.Fatal(err)
		}
		zero := int32(0)
		d := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "web"}, Spec: appsv1.DeploymentSpec{Replicas: &zero,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "web"}},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: workload}}}}}}
		if err := l.c.Create(l.ctx, d); err != nil {
			t.Fatal(err)
		}
		deployments[ns] = string(d.UID)
	}

	// The host: client credentials, trust per registration and addresses
	// (a fresh port-forward to the worker per connection).
	dir := t.TempDir()
	externaltest.WriteFile(t, filepath.Join(dir, "tls.crt"), host.cert)
	externaltest.WriteFile(t, filepath.Join(dir, "tls.key"), host.key)
	faultCA := externaltest.NewCA(t)
	trust := map[string][]byte{"ref-runs-ca": serverCA.pem, "fault-ca": faultCA.PEM}
	addrs := map[string]string{}
	var forwards []func()
	t.Cleanup(func() {
		for _, stop := range forwards {
			stop()
		}
	})
	dialer := &external.Dialer{Credentials: external.CredentialsDir(dir),
		Trust: func(_ context.Context, name, _ string) ([]byte, error) {
			if p, ok := trust[name]; ok {
				return p, nil
			}
			return nil, fmt.Errorf("no trust %s", name)
		},
		Address: func(e external.Endpoint) string {
			if a, ok := addrs[e.Service]; ok {
				return a
			}
			addr, stop, err := l.refForward("svc/" + e.Service)
			if err != nil {
				return "127.0.0.1:1" // gone: nothing listens
			}
			forwards = append(forwards, stop)
			return addr
		}}
	catalog := &ProviderCatalog{Reader: l.c, BuiltIn: installed.Registry(), External: true}
	probe := &AssessmentProviderReconciler{Client: l.c, Catalog: catalog, Dialer: dialer, Interval: time.Minute, Timeout: 20 * time.Second}
	registration := func(name, service, serverName, trustName, digest string) *v1alpha1.AssessmentProvider {
		ap := &v1alpha1.AssessmentProvider{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: v1alpha1.AssessmentProviderSpec{
			Provider: v1alpha1.ExpectedProvider{Name: "example-reporting", ReleaseDigest: digest},
			Endpoint: &v1alpha1.ProviderEndpoint{Service: v1alpha1.ProviderServiceReference{Namespace: refNS, Name: service, Port: 8443}, ServerName: serverName,
				ServerTrust: v1alpha1.CATrust{ControllerNamespaceReference: v1alpha1.ControllerNamespaceReference{Name: trustName}, Key: "ca.crt"}},
			Compatibility: v1alpha1.ProviderCompatibility{Protocol: v1alpha1.ProviderProtocolV1, ContractVersion: 1, EvaluatorVersion: 1, PayloadVersion: 1},
			Capabilities:  []v1alpha1.AssessmentProviderCapability{v1alpha1.ProviderCapabilityCollect},
			NewRequests:   v1alpha1.ProviderNewRequestsEnabled,
		}}
		if err := l.c.Create(l.ctx, ap); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.c.Delete(context.Background(), ap) })
		return ap
	}
	ready := func(name string) {
		l.eventually("registration "+name+" Ready", func() (bool, string) {
			if _, err := probe.Reconcile(l.ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: name}}); err != nil {
				return false, err.Error()
			}
			ap := &v1alpha1.AssessmentProvider{}
			_ = l.c.Get(l.ctx, client.ObjectKey{Name: name}, ap)
			c := meta.FindStatusCondition(ap.Status.Conditions, v1alpha1.ProviderConditionReady)
			return c != nil && c.Status == metav1.ConditionTrue, toJSON(ap.Status)
		})
	}
	enable := func(name string, on bool) {
		if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			ap := &v1alpha1.AssessmentProvider{}
			if err := l.c.Get(l.ctx, client.ObjectKey{Name: name}, ap); err != nil {
				return err
			}
			ap.Spec.NewRequests = v1alpha1.ProviderNewRequestsDisabled
			if on {
				ap.Spec.NewRequests = v1alpha1.ProviderNewRequestsEnabled
			}
			return l.c.Update(l.ctx, ap)
		}); err != nil {
			t.Fatal(err)
		}
		if on {
			ready(name)
		}
	}

	// The host's assessment and run reconcilers with external collection.
	bundle := v1alpha1.BundleReference{Name: "erl-reporting-checks", Digest: "sha256:" + strings.Repeat("7", 64)}
	pub := fake.New(time.Now)
	rt := AssessmentRuntime{Publisher: pub, StagingDir: t.TempDir(), ContentRoot: "../..", Poll: time.Second, PublishTimeout: time.Minute, Workers: 1}
	assess := &AssessmentReconciler{Client: l.c, Reader: l.c, Content: refRunsContent{ref: bundle}, Cluster: "live", Boundaries: NewBoundaryTracker(), Runtime: rt,
		External: &ExternalCollection{Catalog: catalog, Dialer: dialer}}
	runs := &AssessmentRunReconciler{Client: l.c, Assess: assess, Runtime: rt, Instance: "live-ref-runs"}
	profile := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "erl-reporting"},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: bundle, Policies: []v1alpha1.ProfilePolicy{{Name: "workload-owner"}}}}
	if err := l.c.Create(l.ctx, profile); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.c.Delete(context.Background(), profile) })

	// run binds the teams under a new binding, admits its first run and
	// drives it to its end.
	n := 0
	run := func(step string) *v1alpha1.AssessmentRun {
		t.Helper()
		n++
		b := &v1alpha1.ComplianceBinding{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("erl-runs-%d", n)}, Spec: v1alpha1.ComplianceBindingSpec{
			ProfileRef: v1alpha1.ProfileReference{Name: profile.Name}, Mode: v1alpha1.ModeAudit, EnforcementEpoch: 1,
			NamespaceSelector: &v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"erl-runs": "bound"}},
			Assessment:        &v1alpha1.BindingAssessment{CollectionTimeout: "1m"}}}
		if err := l.c.Create(l.ctx, b); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.c.Delete(context.Background(), b) })
		var name string
		l.eventually(step+": run admitted", func() (bool, string) {
			if _, err := assess.Reconcile(l.ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: b.Name}}); err != nil {
				return false, err.Error()
			}
			got := &v1alpha1.ComplianceBinding{}
			_ = l.c.Get(l.ctx, client.ObjectKeyFromObject(b), got)
			if a := got.Status.Assessment; a != nil && a.Schedule != nil && a.Schedule.ActiveRun != nil {
				name = a.Schedule.ActiveRun.Name
				return true, ""
			}
			return false, toJSON(got.Status)
		})
		r := &v1alpha1.AssessmentRun{}
		for i := 0; i < 10; i++ {
			if _, err := runs.Reconcile(l.ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: name}}); err != nil {
				t.Fatalf("%s: %v", step, err)
			}
			if err := l.c.Get(l.ctx, client.ObjectKey{Name: name}, r); err != nil {
				t.Fatal(err)
			}
			if r.Status.Phase == v1alpha1.RunFailed || r.Status.Phase == v1alpha1.RunCompleted {
				break
			}
		}
		t.Cleanup(func() {
			got := &v1alpha1.AssessmentRun{}
			if l.c.Get(context.Background(), client.ObjectKey{Name: name}, got) == nil {
				got.Finalizers = nil
				_ = l.c.Update(context.Background(), got)
				_ = l.c.Delete(context.Background(), got)
			}
		})
		ev := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionEvidenceComplete)
		pubc := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionPublished)
		if r.Status.Phase != v1alpha1.RunFailed || pubc == nil || pubc.Reason != ReasonEvaluationUnavailable || ev == nil || r.Status.Summary == nil {
			t.Fatalf("%s: run %s %+v", step, r.Status.Phase, r.Status.Conditions)
		}
		if pub.Commits() != 0 {
			t.Fatalf("%s: a registered run was published", step)
		}
		l.record("registered run "+step, map[string]any{"run": name, "evidence": r.Status.Summary.Evidence, "message": ev.Message})
		return r
	}
	want := func(step string, r *v1alpha1.AssessmentRun, attributable, missing, rejected int32, contains ...string) {
		t.Helper()
		s := r.Status.Summary.Evidence
		ev := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionEvidenceComplete)
		completeness := v1alpha1.EvidenceCompleteness("Incomplete")
		if attributable == 2 {
			completeness = "Complete"
		}
		if s.Expected != 2 || s.Attributable != attributable || s.Missing != missing || s.Rejected != rejected || s.Completeness != completeness {
			t.Errorf("%s: evidence %+v", step, s)
		}
		for _, c := range contains {
			// Alternatives are separated by "|".
			if !slices.ContainsFunc(strings.Split(c, "|"), func(alt string) bool { return strings.Contains(ev.Message, alt) }) {
				t.Errorf("%s: %q lacks %q", step, ev.Message, c)
			}
		}
	}

	// 1. The reference worker: the run reaches its capture, and the worker
	// attests both Deployments.
	registration("ref-runs", refWorker, workerDNS, "ref-runs-ca", release)
	ready("ref-runs")
	r := run("through the reference chart")
	want("reference chart", r, 2, 0, 0, "2 of 2 expected observations attributable from registration ref-runs", "capture sha256:")

	// 2. An in-test provider of the same contract, selected instead.
	st := &extStager{}
	srv := externaltest.Serve(t, externaltest.ServerOptions{CA: faultCA, ClientTrust: hostCA.pem, AuthorizedClients: []string{refHost},
		Description: func() *providerv1.DescribeResponse {
			d := externaltest.Description()
			d.Capabilities = []providerv1.Capability{providerv1.Capability_CAPABILITY_COLLECT}
			d.Checks = []*providerv1.CheckKind{{Kind: refCheckKind}}
			return d
		}(),
		Handlers: &providerkit.Handlers{Collector: st, Results: st, Evaluator: st}})
	addrs["fault-provider"] = srv.Addr
	registration("fault", "fault-provider", externaltest.ServerName, "fault-ca", externaltest.Release)
	enable("ref-runs", false)
	ready("fault")
	a, b := deployments["erl-team-a"], deployments["erl-team-b"]
	evidence := func(id, subject string) string {
		return `{"id":"` + id + `","attributions":[{"subject":"` + subject + `","check":"workload-owner"}],"observed":"2026-11-30T10:00:00Z","details":{"note":"` + uids["erl-team-b"] + `"}}`
	}
	st.doc = func(*providerv1.CollectRequest) string {
		return `{"evidence":[` + evidence("in-scope", a) + `,{"id":"mixed","attributions":[{"subject":"` + b + `","check":"workload-owner"},` +
			`{"subject":"sibling-workload","check":"workload-owner"}],"observed":"2026-11-30T10:00:00Z"}]}`
	}
	r = run("mixed-scope payload")
	want("mixed-scope payload", r, 1, 1, 1, "OutOfScope evidence[1]", "capture sha256:")
	if msg := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionEvidenceComplete).Message; strings.Contains(msg, "sibling-workload") {
		t.Errorf("a provider-supplied identifier reached status: %s", msg)
	}

	st.doc = func(*providerv1.CollectRequest) string {
		return `{"evidence":[` + evidence("a", a) + `,` + evidence("a", b) + `]}`
	}
	want("malformed result", run("malformed result"), 0, 2, 0, "incomplete (malformed)")

	st.doc = func(*providerv1.CollectRequest) string { return `{"evidence":[` + evidence("a", a) + `]}` }
	assess.CollectionLimits.Timeout = 3 * time.Second
	st.collect = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	want("deadline closure", run("deadline closure"), 0, 2, 0, "incomplete (deadline)")
	assess.CollectionLimits.Timeout = 0
	st.collect = nil

	started := make(chan struct{})
	st.result = func(ctx context.Context) error { close(started); <-ctx.Done(); return ctx.Err() }
	go func() { <-started; srv.Stop() }()
	want("provider gone mid-collect", run("provider gone mid-collect"), 0, 2, 0, "incomplete (unavailable)")

	// 3. The reference worker again, then gone.
	enable("fault", false)
	enable("ref-runs", true)
	l.scaleDeployment(refNS, refWorker, 0)
	// A port-forward to a terminating Pod can hang instead of refusing, so
	// a short collection timeout bounds the step either way.
	assess.CollectionLimits.Timeout = 15 * time.Second
	want("reference worker gone", run("reference worker gone"), 0, 2, 0, "incomplete (unavailable)|incomplete (deadline)")
	assess.CollectionLimits.Timeout = 0
}
