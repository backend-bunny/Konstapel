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
//   - lifecycle (5.3): a reference chart run in flight across the upgrade
//     recipe (the in-test provider registered Disabled, probed Compatible,
//     then flipped) completes under its frozen registration; a run in
//     flight across `helm uninstall` is a Diagnostic; the retained package
//     replays its stored evaluation and recomputing it with the removed
//     evaluator fails explicitly.
// The reference chart's run is evaluated by its evaluator endpoint at the
// closure, published as an Assessment of the frozen reporting-only bundle,
// downloaded and validated, and its result acknowledged: the worker no
// longer serves it (3.3). The in-test provider allows no evaluation, so
// its mixed-scope capture ends Failed with EvaluationUnavailable. Runs
// without a capture follow the built-in incomplete/diagnostic package
// contract (owner decision 2026-12-03): Completed with a published,
// validated Diagnostic package (CollectionIncomplete), evidence
// Incomplete, nothing evaluated or acknowledged.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/external/externaltest"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/publication/fake"
	"github.com/backend-bunny/Konstapel/internal/s3store"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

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
		// The reference RequiredLabel check requires the label its
		// definition names (workload-owner): team-a's Deployment has it.
		var labels map[string]string
		if ns == "erl-team-a" {
			labels = map[string]string{"workload-owner": "team-a"}
		}
		d := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "web", Labels: labels}, Spec: appsv1.DeploymentSpec{Replicas: &zero,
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
	registration := func(name, service, serverName, trustName, digest string, evaluate bool, requests ...v1alpha1.ProviderNewRequests) *v1alpha1.AssessmentProvider {
		ap := &v1alpha1.AssessmentProvider{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: v1alpha1.AssessmentProviderSpec{
			Provider: v1alpha1.ExpectedProvider{Name: "example-reporting", ReleaseDigest: digest},
			Endpoint: &v1alpha1.ProviderEndpoint{Service: v1alpha1.ProviderServiceReference{Namespace: refNS, Name: service, Port: 8443}, ServerName: serverName,
				ServerTrust: v1alpha1.CATrust{ControllerNamespaceReference: v1alpha1.ControllerNamespaceReference{Name: trustName}, Key: "ca.crt"}},
			Compatibility: v1alpha1.ProviderCompatibility{Protocol: v1alpha1.ProviderProtocolV1, ContractVersion: 1, EvaluatorVersion: 1, PayloadVersion: 1},
			Capabilities:  []v1alpha1.AssessmentProviderCapability{v1alpha1.ProviderCapabilityCollect},
			NewRequests:   v1alpha1.ProviderNewRequestsEnabled,
		}}
		if len(requests) > 0 {
			ap.Spec.NewRequests = requests[0]
		}
		if evaluate {
			// The reference chart's evaluator: its own Service, identity
			// and the same serving CA.
			evaluatorDNS := refEvaluator + "." + refNS + ".svc"
			ap.Spec.EvaluatorEndpoint = &v1alpha1.ProviderEndpoint{Service: v1alpha1.ProviderServiceReference{Namespace: refNS, Name: refEvaluator, Port: 8443},
				ServerName: evaluatorDNS, ServerTrust: v1alpha1.CATrust{ControllerNamespaceReference: v1alpha1.ControllerNamespaceReference{Name: trustName}, Key: "ca.crt"}}
			ap.Spec.Capabilities = append(ap.Spec.Capabilities, v1alpha1.ProviderCapabilityEvaluate)
		}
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
	// compatible waits until a registration, possibly Disabled, is probed
	// Available and Compatible for its revision.
	compatible := func(name string) {
		l.eventually("registration "+name+" Available and Compatible", func() (bool, string) {
			if _, err := probe.Reconcile(l.ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: name}}); err != nil {
				return false, err.Error()
			}
			ap := &v1alpha1.AssessmentProvider{}
			_ = l.c.Get(l.ctx, client.ObjectKey{Name: name}, ap)
			ok := ap.Status.ObservedGeneration == ap.Generation
			for _, typ := range []string{v1alpha1.ProviderConditionAvailable, v1alpha1.ProviderConditionCompatible} {
				c := meta.FindStatusCondition(ap.Status.Conditions, typ)
				ok = ok && c != nil && c.Status == metav1.ConditionTrue
			}
			return ok, toJSON(ap.Status)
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

	var lastPlan externalPlan
	var lastClosure externalClosure

	// The host's assessment and run reconcilers with external collection.
	src := newFrozenReportingFor(t, "example-reporting/v1", refCheckKind, "workload-owner")
	bundle := src.ref
	pub := fake.New(time.Now)
	rt := AssessmentRuntime{Publisher: pub, StagingDir: t.TempDir(), ContentRoot: "../..", Poll: time.Second, PublishTimeout: time.Minute, Workers: 1}
	assess := &AssessmentReconciler{Client: l.c, Reader: l.c, Content: src, Cluster: "live", Boundaries: NewBoundaryTracker(), Runtime: rt,
		External: &ExternalCollection{Catalog: catalog, Dialer: dialer}}
	runs := &AssessmentRunReconciler{Client: l.c, Assess: assess, Runtime: rt, Instance: "live-ref-runs"}
	profile := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "erl-reporting"},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: bundle, Baseline: reportingBaseline, Policies: []v1alpha1.ProfilePolicy{{Name: "workload-owner"}}}}
	if err := l.c.Create(l.ctx, profile); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.c.Delete(context.Background(), profile) })

	// run binds the teams under a new binding, admits its first run and
	// drives it to its end.
	n := 0
	admit := func(step string) string {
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
		return name
	}
	drive := func(step, name string) *v1alpha1.AssessmentRun {
		t.Helper()
		r := &v1alpha1.AssessmentRun{}
		lastPlan, lastClosure = externalPlan{}, externalClosure{}
		for i := 0; i < 10; i++ {
			if _, err := runs.Reconcile(l.ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: name}}); err != nil {
				t.Fatalf("%s: %v", step, err)
			}
			if err := l.c.Get(l.ctx, client.ObjectKey{Name: name}, r); err != nil {
				t.Fatal(err)
			}
			// What acknowledgement needs is read while the staging lasts.
			_ = assessment.Read(filepath.Join(runs.staging(r), externalStaged), &lastPlan)
			_ = assessment.Read(filepath.Join(runs.staging(r), externalClosed), &lastClosure)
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
		if pubc == nil || ev == nil || r.Status.Summary == nil {
			t.Fatalf("%s: run %s %+v", step, r.Status.Phase, r.Status.Conditions)
		}
		l.record("registered run "+step, map[string]any{"run": name, "phase": r.Status.Phase, "published": pubc.Message,
			"evidence": r.Status.Summary.Evidence, "outcomes": r.Status.Summary.Outcomes, "message": ev.Message})
		return r
	}
	run := func(step string) *v1alpha1.AssessmentRun {
		t.Helper()
		return drive(step, admit(step))
	}
	// start admits a run and starts it: its registration is frozen and
	// staged, nothing is dispatched yet.
	start := func(step string) string {
		t.Helper()
		name := admit(step)
		if _, err := runs.Reconcile(l.ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: name}}); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		r := &v1alpha1.AssessmentRun{}
		if err := l.c.Get(l.ctx, client.ObjectKey{Name: name}, r); err != nil || r.Status.Phase != v1alpha1.RunCollecting {
			t.Fatalf("%s: run %s not collecting: %v", step, r.Status.Phase, err)
		}
		return name
	}
	// failed checks a run ended unpublished with reason.
	failed := func(step string, r *v1alpha1.AssessmentRun, reason string) {
		t.Helper()
		pubc := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionPublished)
		if r.Status.Phase != v1alpha1.RunFailed || pubc.Reason != reason {
			t.Errorf("%s: run %s %+v, want Failed %s", step, r.Status.Phase, pubc, reason)
		}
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
	registration("ref-runs", refWorker, workerDNS, "ref-runs-ca", release, true)
	ready("ref-runs")
	// One failed stage keeps the run Publishing for a reconcile, so the
	// test reads the recorded result from staging; acknowledgement then
	// follows the retried, durable publish.
	pub.Fail(fake.OpStage, publication.ErrUnavailable)
	r := run("through the reference chart")
	want("reference chart", r, 2, 0, 0, "2 of 2 expected observations attributable from registration ref-runs", "capture sha256:")
	retained := l.refPublished(r, pub, dialer, lastPlan, lastClosure)
	refFrozen := lastPlan.Frozen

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
	// It is installed as a release upgrade is (5.3): a separate
	// registration created Disabled and probed Compatible, then the flip,
	// with a reference chart run in flight. That run keeps its frozen
	// registration and release and completes at the reference chart; the
	// next runs are frozen to the new registration.
	registration("fault", "fault-provider", externaltest.ServerName, "fault-ca", externaltest.Release, false, v1alpha1.ProviderNewRequestsDisabled)
	compatible("fault")
	inFlight := start("in flight across the upgrade")
	enable("ref-runs", false)
	enable("fault", true)
	// As in step 1: one failed stage keeps the run Publishing for a
	// reconcile, so its frozen plan and closure are read from staging.
	pub.Fail(fake.OpStage, publication.ErrUnavailable)
	r = drive("in flight across the upgrade", inFlight)
	want("in flight across the upgrade", r, 2, 0, 0, "from registration ref-runs", "capture sha256:")
	if lastPlan.Frozen.UID != refFrozen.UID || lastPlan.Frozen.ReleaseDigest != release || len(st.sent()) != 0 {
		t.Errorf("in-flight run frozen to %+v; %d collections reached the new registration", lastPlan.Frozen, len(st.sent()))
	}
	l.refPublished(r, pub, dialer, lastPlan, lastClosure)
	l.record("in-flight run kept its frozen registration across the upgrade", map[string]any{"run": r.Name, "registration": lastPlan.Frozen.Registration,
		"uid": lastPlan.Frozen.UID, "revision": lastPlan.Frozen.Revision, "release": lastPlan.Frozen.ReleaseDigest})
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
	if lastPlan.Frozen.Registration != "fault" {
		t.Errorf("a run after the upgrade was frozen to %s", lastPlan.Frozen.Registration)
	}
	failed("mixed-scope payload", r, ReasonEvaluationUnavailable)
	if msg := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionEvidenceComplete).Message; strings.Contains(msg, "sibling-workload") {
		t.Errorf("a provider-supplied identifier reached status: %s", msg)
	}

	st.doc = func(*providerv1.CollectRequest) string {
		return `{"evidence":[` + evidence("a", a) + `,` + evidence("a", b) + `]}`
	}
	r = run("malformed result")
	want("malformed result", r, 0, 2, 0, "incomplete (malformed)")
	l.refDiagnostic("malformed result", r, pub)

	st.doc = func(*providerv1.CollectRequest) string { return `{"evidence":[` + evidence("a", a) + `]}` }
	assess.CollectionLimits.Timeout = 3 * time.Second
	st.collect = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	r = run("deadline closure")
	want("deadline closure", r, 0, 2, 0, "incomplete (deadline)")
	l.refDiagnostic("deadline closure", r, pub)
	assess.CollectionLimits.Timeout = 0
	st.collect = nil

	started := make(chan struct{})
	st.result = func(ctx context.Context) error { close(started); <-ctx.Done(); return ctx.Err() }
	go func() { <-started; srv.Stop() }()
	r = run("provider gone mid-collect")
	want("provider gone mid-collect", r, 0, 2, 0, "incomplete (unavailable)")
	l.refDiagnostic("provider gone mid-collect", r, pub)

	// 3. The reference worker again, then gone.
	enable("fault", false)
	enable("ref-runs", true)
	l.scaleDeployment(refNS, refWorker, 0)
	// A port-forward to a terminating Pod can hang instead of refusing, so
	// a short collection timeout bounds the step either way.
	assess.CollectionLimits.Timeout = 15 * time.Second
	r = run("reference worker gone")
	want("reference worker gone", r, 0, 2, 0, "incomplete (unavailable)|incomplete (deadline)")
	l.refDiagnostic("reference worker gone", r, pub)

	// 4. Uninstall (5.3): a run frozen to the reference chart is in flight
	// when the chart is removed. It ends an explicit Diagnostic, never a
	// pass; Konstapel recreates nothing. The retained package of step 1
	// still validates and replays its stored evaluation; recomputing it
	// with the removed evaluator fails explicitly.
	l.scaleDeployment(refNS, refWorker, 1)
	enable("ref-runs", true)
	inFlight = start("in flight across the uninstall")
	if out, err := l.helm("uninstall", refRelease, "--namespace", refNS, "--wait", "--timeout", "2m"); err != nil {
		t.Fatalf("helm uninstall: %v\n%s", err, out)
	}
	r = drive("in flight across the uninstall", inFlight)
	want("in flight across the uninstall", r, 0, 2, 0, "incomplete (unavailable)|incomplete (deadline)")
	l.refDiagnostic("in flight across the uninstall", r, pub)
	assess.CollectionLimits.Timeout = 0
	stored, err := c2p.ReplayPackage(retained)
	if err != nil || stored.Status != c2p.Unavailable || stored.Stored.Outcomes.Pass != 1 || stored.Stored.Outcomes.Fail != 1 {
		t.Fatalf("retained package after uninstall %+v: %v", stored, err)
	}
	rp := &external.Replayer{Dialer: dialer, Frozen: refFrozen, Timeout: 15 * time.Second}
	_, rerr := c2p.ReplayRegistered(l.ctx, retained, rp)
	if rerr == nil || !strings.Contains(rerr.Error(), "replay unavailable") {
		t.Fatalf("recomputation with the uninstalled evaluator: %v", rerr)
	}
	l.record("uninstall: in-flight run diagnostic, retained package replays stored", map[string]any{"run": r.Name, "evidence": r.Status.Summary.Evidence,
		"retainedReplay": stored.Status, "recompute": rerr.Error()})
}

// refDiagnostic checks a run whose collection closed without a capture:
// Completed and published, its downloaded package a valid Diagnostic
// (CollectionIncomplete) that retains no capture, its evidence Incomplete
// and its stored evaluation never recomputed.
func (l *live) refDiagnostic(step string, r *v1alpha1.AssessmentRun, pub *fake.Publisher) {
	t := l.t
	t.Helper()
	pubc := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionPublished)
	if r.Status.Phase != v1alpha1.RunCompleted || pubc.Status != metav1.ConditionTrue || r.Status.Summary.Export != "Diagnostic" ||
		r.Status.Summary.Evidence.Completeness != "Incomplete" || r.Status.Summary.Outcomes.Pass != 0 {
		t.Errorf("%s: run %s %+v summary %+v, want a published Diagnostic", step, r.Status.Phase, pubc, r.Status.Summary)
		return
	}
	rc, _, err := pub.Open(l.ctx, publication.RunRef{ClusterID: r.Status.Scope.ClusterID, BindingUID: r.Status.Binding.UID, RunUID: string(r.UID)})
	if err != nil {
		t.Fatalf("%s: download: %v", step, err)
	}
	archive, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := publication.Extract(bytes.NewReader(archive), dir); err != nil {
		t.Fatal(err)
	}
	d, err := s3store.ValidatePackage(dir)
	if err != nil || d.PackageKind != publication.KindDiagnostic || d.Diagnostic == nil || d.Diagnostic.Reason != ReasonCollectionIncomplete {
		t.Fatalf("%s: downloaded package %s %+v: %v", step, d.PackageKind, d.Diagnostic, err)
	}
	if _, err := os.Stat(filepath.Join(dir, collector.CaptureFile)); err == nil {
		t.Errorf("%s: a package without a capture retains one", step)
	}
	rp, err := c2p.ReplayPackage(dir)
	if err != nil || rp.Status != c2p.Unavailable || rp.Recomputed != nil {
		t.Fatalf("%s: replay %+v: %v", step, rp, err)
	}
	l.record("registered run without a capture published as a diagnostic", map[string]any{"step": step, "run": r.Name, "descriptor": d.Digest(),
		"diagnostic": d.Diagnostic.Reason, "evidence": r.Status.Summary.Evidence})
}

// refPublished checks the reference chart's run end to end: Completed, its
// package downloaded from the publisher and validated, the stored
// evaluation the reference evaluator's (team-a's Deployment carries the
// required label, team-b's does not), replay without source access
// returning the stored evaluation, and the result acknowledged: the
// worker no longer serves it.
func (l *live) refPublished(r *v1alpha1.AssessmentRun, pub *fake.Publisher, dialer *external.Dialer, p externalPlan, c externalClosure) string {
	t := l.t
	t.Helper()
	pubc := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionPublished)
	if r.Status.Phase != v1alpha1.RunCompleted || !strings.Contains(pubc.Message, "the provider's result is acknowledged") {
		t.Fatalf("reference chart run %s %+v", r.Status.Phase, r.Status.Conditions)
	}
	if o := r.Status.Summary.Outcomes; o.Pass != 1 || o.Fail != 1 || r.Status.Summary.Export != "Assessment" {
		t.Errorf("reference chart outcomes %+v export %s", o, r.Status.Summary.Export)
	}
	rc, _, err := pub.Open(l.ctx, publication.RunRef{ClusterID: r.Status.Scope.ClusterID, BindingUID: r.Status.Binding.UID, RunUID: string(r.UID)})
	if err != nil {
		t.Fatal("download:", err)
	}
	archive, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := publication.Extract(bytes.NewReader(archive), dir); err != nil {
		t.Fatal(err)
	}
	d, err := s3store.ValidatePackage(dir)
	if err != nil || d.PackageKind != publication.KindAssessment {
		t.Fatalf("downloaded package %s: %v", d.PackageKind, err)
	}
	rp, err := c2p.ReplayPackage(dir)
	if err != nil || rp.Status != c2p.Unavailable || rp.Stored.Outcomes.Pass != 1 || rp.Stored.Outcomes.Fail != 1 {
		t.Fatalf("replay %+v: %v", rp, err)
	}
	if c.Result == nil {
		t.Fatal("no recorded result")
	}
	ctx, cancel := context.WithTimeout(l.ctx, 30*time.Second)
	defer cancel()
	conn, err := dialer.Connect(ctx, p.Frozen)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, err = conn.Client.ReadResult(ctx, &providerv1.ResultReference{ResultId: c.Result.ID, Provider: &providerv1.ProviderContract{Name: "example-reporting", Version: 1},
		PayloadVersion: 1, SizeBytes: c.Result.SizeBytes, Sha256: c.Result.SHA256, ExpiresAt: timestamppb.New(c.Result.ExpiresAt)})
	if reason := providerkit.ReasonOf(err); reason != providerv1.ErrorReason_ERROR_REASON_NOT_FOUND && reason != providerv1.ErrorReason_ERROR_REASON_RESULT_EXPIRED {
		t.Fatalf("the acknowledged result is still served: %v", err)
	}
	l.record("registered run published and acknowledged", map[string]any{"run": r.Name, "descriptor": d.Digest(), "outcomes": r.Status.Summary.Outcomes,
		"replay": rp.Status, "readAfterAck": providerkit.ReasonOf(err).String()})
	return dir
}
