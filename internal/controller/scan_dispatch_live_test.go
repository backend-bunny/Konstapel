//go:build live

package controller

// Live scan dispatch and completion (add-external-assessment-providers
// tasks 4.1.2 and 4.3), at the end of TestLiveReferenceProviderScans,
// against its Helm-installed reference chart with scan.enabled: the host's
// assessment and run reconcilers, in process against the disposable
// cluster, select a probed registration of the scan worker that allows
// Scan, and a binding whose spec.assessment.scan authorizes scheduled scans
// of the source namespace:
//   - the run freezes status.scan (Authorized, the exact registration, the
//     check, the default limits, one namespace and one workload, the phase
//     deadlines) and stages the canonical input;
//   - before collecting it takes the binding's reservation on the real API
//     server (resourceVersion precondition), records its dispatch and sends
//     one Start, which the worker's kit server accepts as scan input
//     version 1: the worker records the operation under the run's key with
//     exactly the frozen input, and the run records the operation ID;
//   - it polls the operation while the worker's Job runs, retrieves the
//     result when it succeeds, uses it as the run's collection result and
//     publishes it: the scan is Completed and its result acknowledged (the
//     worker deletes the result and the Job);
//   - the planner's server-side status apply keeps the reservation, and a
//     manual run within minInterval does not scan;
//   - the published packages record the scans informationally: completed
//     with the operation and its timing, and not performed
//     (MinIntervalNotElapsed);
//   - with no dispatch gate (task 4.3.a, owner decision 2026-12-08), only
//     the binding authorizes: a run of the binding with its scan mode
//     Disabled records the scan NotAuthorized (ScanDisabled), and a run of
//     the binding without the block records no scan; neither reserves nor
//     sends Start to the worker, and both collect existing evidence;
//   - a second binding's scan revoked right after Start (mode Disabled) is
//     never read: the run records ScanRevoked, cancels the operation and
//     confirms it from the worker's answer, and its package is incomplete;
//   - a third binding's scan whose operation the worker no longer knows
//     (its record is deleted while the Job runs) ends Lost with an
//     Unconfirmed cancellation (NotFound), which the binding's reservation
//     records (owner decision 2026-12-05): a later run sends no Start and
//     records PreviousScanUnterminated, until the binding's
//     acknowledgedUnconfirmedScan names exactly that scan; the next run,
//     past minInterval, then starts its scan and records the
//     acknowledgement;
//   - the synthetic scan walkthrough (docs/integration/scan-walkthrough.md,
//     task 4.4) runs as written (scan_walkthrough_live_test.go).
// The in-process reconcilers run with the controller's default
// configuration; the Helm-installed controller is exercised by
// helm_external_scans_live_test.go.

import (
	"bufio"
	"context"
	"fmt"
	"io"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/external/externaltest"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/publication/fake"
	"github.com/backend-bunny/Konstapel/internal/s3store"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// scanServiceForward forwards a fresh local port to a Service of the scan
// chart's namespace.
func (l *live) scanServiceForward(service string) (string, func(), error) {
	cmd := exec.CommandContext(l.ctx, "kubectl", "--kubeconfig", os.Getenv("KONSTAPEL_LIVE_KUBECONFIG"), "--context", os.Getenv("KONSTAPEL_LIVE_CONTEXT"),
		"-n", scanNS, "port-forward", "svc/"+service, "0:8443")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", nil, err
	}
	if err := cmd.Start(); err != nil {
		return "", nil, err
	}
	stop := func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }
	r := bufio.NewReader(stdout)
	line, err := r.ReadString('\n')
	i, j := strings.Index(line, "127.0.0.1:"), strings.Index(line, " ->")
	if err != nil || i < 0 || j < i {
		stop()
		return "", nil, fmt.Errorf("port-forward: %q %v", line, err)
	}
	go func() { _, _ = io.Copy(io.Discard, r) }()
	return line[i:j], stop, nil
}

func (l *live) scanDispatch(release, workerDNS string, hostLeaf refLeaf, ca *refCA, host refMaterial) {
	t := l.t
	t.Helper()
	const evaluator = "ref-example-reporting-evaluator"
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		n := &corev1.Namespace{}
		if err := l.c.Get(l.ctx, client.ObjectKey{Name: scanSource}, n); err != nil {
			return err
		}
		if n.Labels == nil {
			n.Labels = map[string]string{}
		}
		n.Labels["scan-dispatch"] = "bound"
		return l.c.Update(l.ctx, n)
	}); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	externaltest.WriteFile(t, filepath.Join(dir, "tls.crt"), hostLeaf.cert)
	externaltest.WriteFile(t, filepath.Join(dir, "tls.key"), hostLeaf.key)
	var forwards []func()
	t.Cleanup(func() {
		for _, stop := range forwards {
			stop()
		}
	})
	dialer := &external.Dialer{Credentials: external.CredentialsDir(dir),
		Trust: func(context.Context, string, string) ([]byte, error) { return ca.pem, nil },
		Address: func(e external.Endpoint) string {
			addr, stop, err := l.scanServiceForward(e.Service)
			if err != nil {
				return "127.0.0.1:1"
			}
			forwards = append(forwards, stop)
			return addr
		}}
	trust := v1alpha1.CATrust{ControllerNamespaceReference: v1alpha1.ControllerNamespaceReference{Name: "scan-dispatch-ca"}, Key: "ca.crt"}
	ap := &v1alpha1.AssessmentProvider{ObjectMeta: metav1.ObjectMeta{Name: "scan-dispatch"}, Spec: v1alpha1.AssessmentProviderSpec{
		Provider: v1alpha1.ExpectedProvider{Name: "example-reporting", ReleaseDigest: release},
		Endpoint: &v1alpha1.ProviderEndpoint{Service: v1alpha1.ProviderServiceReference{Namespace: scanNS, Name: scanWorker, Port: 8443},
			ServerName: workerDNS, ServerTrust: trust},
		EvaluatorEndpoint: &v1alpha1.ProviderEndpoint{Service: v1alpha1.ProviderServiceReference{Namespace: scanNS, Name: evaluator, Port: 8443},
			ServerName: evaluator + "." + scanNS + ".svc", ServerTrust: trust},
		Compatibility: v1alpha1.ProviderCompatibility{Protocol: v1alpha1.ProviderProtocolV1, ContractVersion: 1, EvaluatorVersion: 1, PayloadVersion: 1},
		Capabilities: []v1alpha1.AssessmentProviderCapability{v1alpha1.ProviderCapabilityCollect, v1alpha1.ProviderCapabilityScan,
			v1alpha1.ProviderCapabilityEvaluate},
		NewRequests: v1alpha1.ProviderNewRequestsEnabled}}
	if err := l.c.Create(l.ctx, ap); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.c.Delete(context.Background(), ap) })
	catalog := &ProviderCatalog{Reader: l.c, BuiltIn: installed.Registry(), External: true}
	probe := &AssessmentProviderReconciler{Client: l.c, Catalog: catalog, Dialer: dialer, Interval: time.Minute, Timeout: 20 * time.Second}
	reprobe := func() {
		t.Helper()
		l.eventually("registration scan-dispatch Ready with Scan", func() (bool, string) {
			if _, err := probe.Reconcile(l.ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: ap.Name}}); err != nil {
				return false, err.Error()
			}
			got := &v1alpha1.AssessmentProvider{}
			_ = l.c.Get(l.ctx, client.ObjectKey{Name: ap.Name}, got)
			c := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ProviderConditionReady)
			return c != nil && c.Status == metav1.ConditionTrue && external.ServesScan(got), toJSON(got.Status)
		})
	}
	reprobe()

	src := newFrozenReportingFor(t, "example-reporting/v1", refCheckKind, "workload-owner")
	pub := fake.New(time.Now)
	rt := AssessmentRuntime{Publisher: pub, StagingDir: t.TempDir(), ContentRoot: "../..", Poll: time.Second, PublishTimeout: time.Minute, Workers: 1}
	assess := &AssessmentReconciler{Client: l.c, Reader: l.c, Content: src, Cluster: "live", Boundaries: NewBoundaryTracker(), Runtime: rt,
		External: &ExternalCollection{Catalog: catalog, Dialer: dialer}}
	runs := &AssessmentRunReconciler{Client: l.c, Assess: assess, Runtime: rt, Instance: "live-scan-dispatch"}
	profile := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "scan-dispatch"},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: src.ref, Baseline: reportingBaseline, Policies: []v1alpha1.ProfilePolicy{{Name: "workload-owner"}}}}
	if err := l.c.Create(l.ctx, profile); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.c.Delete(context.Background(), profile) })
	b := &v1alpha1.ComplianceBinding{ObjectMeta: metav1.ObjectMeta{Name: "scan-dispatch"}, Spec: v1alpha1.ComplianceBindingSpec{
		ProfileRef: v1alpha1.ProfileReference{Name: profile.Name}, Mode: v1alpha1.ModeAudit, EnforcementEpoch: 1,
		NamespaceSelector: &v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"scan-dispatch": "bound"}},
		Assessment: &v1alpha1.BindingAssessment{CollectionTimeout: "2m", Scan: &v1alpha1.ScanAuthorization{Mode: v1alpha1.ScanModeEnabled,
			Contract: "example-reporting/v1", Targets: &v1alpha1.ScanTargets{NamespaceSelector: &v1alpha1.NamespaceSelector{}},
			Triggers: []v1alpha1.TriggerType{v1alpha1.TriggerScheduled, v1alpha1.TriggerManual}, Limits: &v1alpha1.ScanLimits{}}}}}
	if err := l.c.Create(l.ctx, b); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.c.Delete(context.Background(), b) })
	binding := func() *v1alpha1.ComplianceBinding {
		got := &v1alpha1.ComplianceBinding{}
		if err := l.c.Get(l.ctx, client.ObjectKeyFromObject(b), got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	admit := func(step string) string {
		var name string
		l.eventually(step+": run admitted", func() (bool, string) {
			if _, err := assess.Reconcile(l.ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: b.Name}}); err != nil {
				return false, err.Error()
			}
			if a := binding().Status.Assessment; a != nil && a.Schedule != nil && a.Schedule.ActiveRun != nil {
				name = a.Schedule.ActiveRun.Name
				return true, ""
			}
			return false, toJSON(binding().Status)
		})
		t.Cleanup(func() {
			got := &v1alpha1.AssessmentRun{}
			if l.c.Get(context.Background(), client.ObjectKey{Name: name}, got) == nil {
				got.Finalizers = nil
				_ = l.c.Update(context.Background(), got)
				_ = l.c.Delete(context.Background(), got)
			}
		})
		return name
	}
	step := func(what, name string) *v1alpha1.AssessmentRun {
		t.Helper()
		if _, err := runs.Reconcile(l.ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: name}}); err != nil {
			t.Fatalf("%s: %v\n%s", what, err, l.podDiagnostics(scanNS))
		}
		r := &v1alpha1.AssessmentRun{}
		if err := l.c.Get(l.ctx, client.ObjectKey{Name: name}, r); err != nil {
			t.Fatal(err)
		}
		return r
	}

	// Freeze.
	name := admit("scheduled")
	r := step("freeze", name)
	st := r.Status.Scan
	if st == nil || st.Authorization != v1alpha1.RunScanAuthorized || st.State != v1alpha1.RunScanPending || st.Registration == nil ||
		st.Registration.Name != ap.Name || st.Registration.UID != string(ap.UID) || st.Registration.ReleaseDigest != release ||
		st.Scope == nil || st.Scope.Namespaces != 1 || st.Scope.Workloads != 1 {
		t.Fatalf("freeze: %s", toJSON(r.Status))
	}
	staged, err := os.ReadFile(filepath.Join(runs.staging(r), scanInputStaged))
	if err != nil || providerkit.Digest(staged) != st.InputDigest {
		t.Fatalf("staged input: %v", err)
	}
	if st.Deadlines == nil || !st.Deadlines.Eligibility.Time.Equal(r.Status.Window.Started.Add(2*time.Minute)) {
		t.Fatalf("frozen deadlines: %s", toJSON(st))
	}
	// Dispatch before collection, poll while the worker's Job runs, then
	// the run collects the retrieved result and closes.
	l.eventually("the scan completes and the run closes", func() (bool, string) {
		r = step("dispatch, poll and collect", name)
		return runDone(r), toJSON(r.Status.Scan) + "\n" + toJSON(r.Status.Conditions)
	})
	st = r.Status.Scan
	if st.State != v1alpha1.RunScanCompleted || st.Operation == nil || st.Dispatch == nil || st.Deadlines.Collection == nil || r.Status.Phase != v1alpha1.RunCompleted {
		t.Fatalf("scan: %s\n%s", toJSON(r.Status), l.podDiagnostics(scanNS))
	}
	res := binding().Status.Assessment.ScanReservation
	if res == nil || res.RunUID != string(r.UID) || !res.ReservedAt.Equal(&st.Dispatch.ReservedAt) {
		t.Fatalf("reservation %s", toJSON(binding().Status.Assessment))
	}
	// The worker recorded the operation under the run's key with exactly
	// the frozen input.
	record := &corev1.ConfigMap{}
	if err := l.c.Get(l.ctx, client.ObjectKey{Namespace: scanNS, Name: st.Operation.ID}, record); err != nil {
		t.Fatalf("the worker has no record of operation %s: %v", st.Operation.ID, err)
	}
	if got := record.Data["input.json"]; providerkit.Digest([]byte(got)) != st.InputDigest || !strings.Contains(toJSON(record.Data), string(r.UID)) {
		t.Fatalf("worker record %s", toJSON(record.Data))
	}
	// The planner's server-side apply never removes the reservation.
	for range 2 {
		if _, err := assess.Reconcile(l.ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: b.Name}}); err != nil {
			t.Fatal(err)
		}
	}
	if got := binding().Status.Assessment.ScanReservation; got == nil || got.RunUID != string(r.UID) {
		t.Fatalf("the planner removed the reservation: %s", toJSON(binding().Status.Assessment))
	}
	packaged := func(r *v1alpha1.AssessmentRun) *publication.ScanDisposition {
		t.Helper()
		if r.Status.Phase != v1alpha1.RunCompleted {
			t.Fatalf("run %s is %s, not published: %s", r.Name, r.Status.Phase, toJSON(r.Status))
		}
		rc, _, err := pub.Open(l.ctx, publication.RunRef{ClusterID: r.Status.Scope.ClusterID, BindingUID: r.Status.Binding.UID, RunUID: string(r.UID)})
		if err != nil {
			t.Fatal(err)
		}
		defer rc.Close()
		archive, err := io.ReadAll(rc)
		if err != nil {
			t.Fatal(err)
		}
		dir := unpackFake(t, archive)
		d, err := s3store.ValidatePackage(dir)
		if err != nil {
			t.Fatalf("package of %s: %v", r.Name, err)
		}
		sc, err := publication.ReadScanDisposition(dir, d)
		if err != nil || sc == nil {
			t.Fatalf("package of %s has no scan disposition: %v", r.Name, err)
		}
		return sc
	}
	// Completed: the result was retrieved, captured and assessed in the
	// published package, and then acknowledged, which releases it.
	if sc := packaged(r); sc.Disposition != publication.ScanCompleted || sc.Reason != publication.ScanReasonResultAssessed ||
		sc.OperationID != st.Operation.ID || sc.ReservedAt == nil || !sc.ReservedAt.Equal(st.Dispatch.ReservedAt.Time) {
		t.Fatalf("packaged scan %s", toJSON(sc))
	}
	l.eventually("the acknowledged scan result is released", func() (bool, string) {
		list := &corev1.ConfigMapList{}
		if err := l.c.List(l.ctx, list, client.InNamespace(scanNS), client.MatchingLabels{"scan.reporting.example.test/operation": st.Operation.ID,
			"scan.reporting.example.test/kind": "result"}); err != nil {
			return false, err.Error()
		}
		return len(list.Items) == 0, fmt.Sprintf("%d staged results", len(list.Items))
	})
	l.record("scan completed", map[string]any{"run": name, "scan": st, "reservation": res, "phase": r.Status.Phase,
		"evidence": r.Status.Summary.Evidence})

	// A manual run within minInterval does not scan.
	manual := &v1alpha1.AssessmentRun{ObjectMeta: metav1.ObjectMeta{Name: "scan-dispatch-manual"},
		Spec: v1alpha1.AssessmentRunSpec{BindingRef: v1alpha1.BindingReference{Name: b.Name}, Scope: v1alpha1.RunScopeBinding}}
	if err := l.c.Create(l.ctx, manual); err != nil {
		t.Fatal(err)
	}
	if got := admit("manual"); got != manual.Name {
		t.Fatalf("admitted %s", got)
	}
	m := step("manual freeze", manual.Name)
	for i := 0; i < 10 && !runDone(m); i++ {
		m = step("manual", manual.Name)
	}
	if ms := m.Status.Scan; ms == nil || ms.State != v1alpha1.RunScanNotPerformed || ms.Operation != nil {
		t.Fatalf("manual run within minInterval: %s", toJSON(m.Status))
	}
	if got := binding().Status.Assessment.ScanReservation; got.RunUID != string(r.UID) {
		t.Fatal("a run within minInterval took the reservation")
	}
	if sc := packaged(m); sc.Disposition != publication.ScanNotPerformed || sc.Reason != v1alpha1.ReasonMinIntervalNotElapsed || sc.Authorization != "Authorized" {
		t.Fatalf("packaged scan %s", toJSON(sc))
	}
	l.record("manual within minInterval", map[string]any{"run": manual.Name, "scan": m.Status.Scan})

	// Only the binding authorizes a scan (no dispatch gate): with its scan
	// mode Disabled, and then without the block, a run of the same binding
	// against the same Ready, Scan-serving registration reserves nothing
	// and sends no Start to the worker, and collects existing evidence.
	operations := func() int {
		list := &corev1.ConfigMapList{}
		if err := l.c.List(l.ctx, list, client.InNamespace(scanNS)); err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, cm := range list.Items {
			if _, ok := cm.Data["input.json"]; ok {
				n++
			}
		}
		return n
	}
	before := operations()
	for _, c := range []struct {
		run   string
		block func(*v1alpha1.ScanAuthorization) *v1alpha1.ScanAuthorization
	}{
		{"scan-dispatch-disabled", func(s *v1alpha1.ScanAuthorization) *v1alpha1.ScanAuthorization {
			s.Mode = v1alpha1.ScanModeDisabled
			return s
		}},
		{"scan-dispatch-no-block", func(*v1alpha1.ScanAuthorization) *v1alpha1.ScanAuthorization { return nil }},
	} {
		if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			got := binding()
			got.Spec.Assessment.Scan = c.block(got.Spec.Assessment.Scan)
			return l.c.Update(l.ctx, got)
		}); err != nil {
			t.Fatal(err)
		}
		off := &v1alpha1.AssessmentRun{ObjectMeta: metav1.ObjectMeta{Name: c.run},
			Spec: v1alpha1.AssessmentRunSpec{BindingRef: v1alpha1.BindingReference{Name: b.Name}, Scope: v1alpha1.RunScopeBinding}}
		if err := l.c.Create(l.ctx, off); err != nil {
			t.Fatal(err)
		}
		if got := admit(c.run); got != off.Name {
			t.Fatalf("admitted %s", got)
		}
		o := step(c.run+" freeze", off.Name)
		for i := 0; i < 10 && !runDone(o); i++ {
			o = step(c.run, off.Name)
		}
		ost := o.Status.Scan
		switch {
		case o.Status.Phase != v1alpha1.RunCompleted:
			t.Fatalf("%s: %s", c.run, toJSON(o.Status))
		case c.run == "scan-dispatch-disabled" && (ost == nil || ost.Authorization != v1alpha1.RunScanNotAuthorized || ost.Reason != v1alpha1.ScanNotAuthorizedDisabled || ost.Dispatch != nil):
			t.Fatalf("%s: %s", c.run, toJSON(o.Status))
		case c.run == "scan-dispatch-no-block" && ost != nil:
			t.Fatalf("%s: a run of a binding without a scan block records a scan: %s", c.run, toJSON(ost))
		}
		if got := binding().Status.Assessment.ScanReservation; got.RunUID != string(r.UID) || operations() != before {
			t.Fatalf("%s reserved or started a scan: %s, %d operations (was %d)", c.run, toJSON(got), operations(), before)
		}
		if c.run == "scan-dispatch-disabled" {
			if sc := packaged(o); sc.Disposition != publication.ScanNotPerformed || sc.Reason != string(v1alpha1.ScanNotAuthorizedDisabled) {
				t.Fatalf("packaged scan %s", toJSON(sc))
			}
		}
		l.record(c.run, map[string]any{"run": off.Name, "scan": o.Status.Scan})
	}

	// Revocation after Start (design 4H): a second binding of the same
	// namespace, with its own reservation, dispatches; its authorization is
	// disabled before the next poll. The run never reads the result,
	// records ScanRevoked, cancels the operation and confirms it from the
	// worker's terminal answer, and its coverage is incomplete.
	assess.External = &ExternalCollection{Catalog: catalog, Dialer: dialer}
	rb := b.DeepCopy()
	rb.ObjectMeta = metav1.ObjectMeta{Name: "scan-revoke"}
	rb.Status = v1alpha1.ComplianceBindingStatus{}
	if err := l.c.Create(l.ctx, rb); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.c.Delete(context.Background(), rb) })
	b = rb
	rev := admit("revocation")
	v := step("revocation freeze", rev)
	for i := 0; i < 5 && v.Status.Scan.State != v1alpha1.RunScanDispatched && !runDone(v); i++ {
		v = step("revocation dispatch", rev)
	}
	if v.Status.Scan.State != v1alpha1.RunScanDispatched {
		t.Fatalf("revocation run not dispatched: %s", toJSON(v.Status))
	}
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		got := binding()
		got.Spec.Assessment.Scan.Mode = v1alpha1.ScanModeDisabled
		return l.c.Update(l.ctx, got)
	}); err != nil {
		t.Fatal(err)
	}
	v = step("revocation observed", rev)
	if vs := v.Status.Scan; vs.State != v1alpha1.RunScanRevoked || vs.Cancellation == nil || vs.Cancellation.Cause != v1alpha1.ReasonScanRevoked {
		t.Fatalf("revocation: %s", toJSON(v.Status))
	}
	l.eventually("the revoked scan's cancellation is confirmed and the run closes", func() (bool, string) {
		v = step("cancellation", rev)
		c := v.Status.Scan.Cancellation
		return runDone(v) && c.State != v1alpha1.ScanCancelRequested, toJSON(c)
	})
	vc := v.Status.Scan.Cancellation
	if vc.State != v1alpha1.ScanCancelConfirmed || (vc.OperationState != "Canceled" && vc.OperationState != "Succeeded") {
		t.Fatalf("cancellation: %s", toJSON(vc))
	}
	if v.Status.Phase != v1alpha1.RunCompleted || v.Status.Summary.Evidence.Completeness != "Incomplete" {
		t.Fatalf("revoked run: %s", toJSON(v.Status))
	}
	if sc := packaged(v); sc.Disposition != publication.ScanStarted || sc.Reason != v1alpha1.ReasonScanRevoked {
		t.Fatalf("packaged scan %s", toJSON(sc))
	}
	l.record("scan revoked", map[string]any{"run": rev, "scan": v.Status.Scan, "evidence": v.Status.Summary.Evidence})
	// Clean up a result a late success left behind.
	_ = l.scanHost(workerDNS, host, func(c *providerkit.Client) error {
		ctx, cancel := context.WithTimeout(l.ctx, 30*time.Second)
		defer cancel()
		_, err := c.Cancel(ctx, v.Status.Scan.Operation.ID)
		return err
	})

	// Unconfirmed termination (owner decision 2026-12-05). A third binding
	// dispatches; the worker then loses the operation's record, so it can
	// no longer say whether the scan stopped: the run's scan ends Lost and
	// its cancellation Unconfirmed (NotFound). The reconciler's clock is
	// moved forward for the run after the acknowledgement, past minInterval
	// (24h), instead of waiting.
	var skew atomic.Int64
	clocked := &AssessmentRunReconciler{Client: l.c, Assess: assess, Runtime: rt, Instance: "live-scan-unconfirmed",
		Now: func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }}
	stepAt := func(what, name string) *v1alpha1.AssessmentRun {
		t.Helper()
		// A conflict means another writer changed the object first; the
		// pass persisted nothing, so run it again as a requeue would.
		var err error
		for i := 0; i < 5; i++ {
			if _, err = clocked.Reconcile(l.ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: name}}); !apierrors.IsConflict(err) {
				break
			}
		}
		if err != nil {
			t.Fatalf("%s: %v\n%s", what, err, l.podDiagnostics(scanNS))
		}
		r := &v1alpha1.AssessmentRun{}
		if err := l.c.Get(l.ctx, client.ObjectKey{Name: name}, r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	reprobe()
	ub := b.DeepCopy()
	ub.ObjectMeta = metav1.ObjectMeta{Name: "scan-unconfirmed"}
	ub.Status = v1alpha1.ComplianceBindingStatus{}
	ub.Spec.Assessment.Scan.Mode = v1alpha1.ScanModeEnabled
	if err := l.c.Create(l.ctx, ub); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.c.Delete(context.Background(), ub) })
	b = ub
	un := admit("unconfirmed")
	u := stepAt("unconfirmed freeze", un)
	for i := 0; i < 5 && u.Status.Scan.State != v1alpha1.RunScanDispatched && !runDone(u); i++ {
		u = stepAt("unconfirmed dispatch", un)
	}
	if u.Status.Scan.State != v1alpha1.RunScanDispatched {
		t.Fatalf("unconfirmed run not dispatched: %s", toJSON(u.Status))
	}
	op := u.Status.Scan.Operation.ID
	if err := l.c.DeleteAllOf(l.ctx, &batchv1.Job{}, client.InNamespace(scanNS), client.MatchingLabels{"scan.reporting.example.test/operation": op},
		client.PropagationPolicy(metav1.DeletePropagationBackground)); err != nil {
		t.Fatal(err)
	}
	if err := l.c.Delete(l.ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: scanNS, Name: op}}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10 && (!runDone(u) || u.Status.Scan.Cancellation == nil || u.Status.Scan.Cancellation.State == v1alpha1.ScanCancelRequested); i++ {
		u = stepAt("unconfirmed cancellation", un)
	}
	uc := u.Status.Scan.Cancellation
	if u.Status.Scan.State != v1alpha1.RunScanLost || uc == nil || uc.State != v1alpha1.ScanCancelUnconfirmed || uc.Reason != "NotFound" || !runDone(u) {
		t.Fatalf("unconfirmed cancellation: %s", toJSON(u.Status))
	}
	held := binding().Status.Assessment.ScanReservation
	if held == nil || held.RunUID != string(u.UID) || held.RunName != un || held.Termination == nil ||
		held.Termination.State != v1alpha1.ScanTerminationUnconfirmed || held.Termination.OperationID != op {
		t.Fatalf("reservation %s", toJSON(held))
	}
	l.record("scan termination unconfirmed", map[string]any{"run": un, "cancellation": uc, "reservation": held})
	// A later manual run of the binding starts no scan.
	before = operations()
	manualOf := func(name string) string {
		m := &v1alpha1.AssessmentRun{ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: v1alpha1.AssessmentRunSpec{BindingRef: v1alpha1.BindingReference{Name: b.Name}, Scope: v1alpha1.RunScopeBinding}}
		if err := l.c.Create(l.ctx, m); err != nil {
			t.Fatal(err)
		}
		if got := admit(name); got != name {
			t.Fatalf("admitted %s", got)
		}
		return name
	}
	blocked := stepAt("blocked freeze", manualOf("scan-unconfirmed-blocked"))
	for i := 0; i < 10 && !runDone(blocked); i++ {
		blocked = stepAt("blocked", blocked.Name)
	}
	if bs := blocked.Status.Scan; bs == nil || bs.State != v1alpha1.RunScanNotPerformed || bs.Dispatch != nil ||
		meta.FindStatusCondition(blocked.Status.Conditions, v1alpha1.ConditionScanDispatched).Reason != v1alpha1.ReasonPreviousScanUnterminated {
		t.Fatalf("blocked run: %s", toJSON(blocked.Status))
	}
	if got := binding().Status.Assessment.ScanReservation; got.RunUID != string(u.UID) || operations() != before {
		t.Fatalf("a blocked run reserved or started a scan: %s, %d operations (was %d)", toJSON(got), operations(), before)
	}
	if sc := packaged(blocked); sc.Disposition != publication.ScanNotPerformed || sc.Reason != v1alpha1.ReasonPreviousScanUnterminated {
		t.Fatalf("packaged scan %s", toJSON(sc))
	}
	l.record("scan blocked", map[string]any{"run": blocked.Name, "scan": blocked.Status.Scan})
	// The compliance administrator's acknowledgement names exactly that
	// scan: the next run starts its scan and records what it relied on.
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		got := binding()
		got.Spec.Assessment.Scan.AcknowledgedUnconfirmedScan = &v1alpha1.UnconfirmedScanAcknowledgement{RunUID: held.RunUID, OperationID: op}
		return l.c.Update(l.ctx, got)
	}); err != nil {
		t.Fatal(err)
	}
	generation := binding().Generation
	skew.Add(int64(25 * time.Hour))
	reprobe()
	ack := manualOf("scan-unconfirmed-acknowledged")
	a := stepAt("acknowledged freeze", ack)
	for i := 0; i < 5 && a.Status.Scan.State != v1alpha1.RunScanDispatched && !runDone(a); i++ {
		a = stepAt("acknowledged dispatch", ack)
	}
	want := v1alpha1.AcknowledgedScan{RunUID: held.RunUID, OperationID: op, BindingGeneration: generation}
	switch got := binding().Status.Assessment.ScanReservation; {
	case a.Status.Scan.State != v1alpha1.RunScanDispatched || operations() != before+1:
		t.Fatalf("acknowledged run: %s, %d operations (was %d)", toJSON(a.Status), operations(), before)
	case got.RunUID != string(a.UID) || got.AcknowledgedUnconfirmedScan == nil || *got.AcknowledgedUnconfirmedScan != want:
		t.Fatalf("reservation %s", toJSON(got))
	case a.Status.Scan.Dispatch.AcknowledgedUnconfirmedScan == nil || *a.Status.Scan.Dispatch.AcknowledgedUnconfirmedScan != want:
		t.Fatalf("dispatch %s", toJSON(a.Status.Scan.Dispatch))
	}
	l.eventually("the acknowledged run's scan completes and the run closes", func() (bool, string) {
		a = stepAt("acknowledged scan", ack)
		return runDone(a), toJSON(a.Status.Scan)
	})
	if a.Status.Scan.State != v1alpha1.RunScanCompleted {
		t.Fatalf("acknowledged scan: %s", toJSON(a.Status.Scan))
	}
	l.record("scan acknowledged", map[string]any{"run": ack, "scan": a.Status.Scan, "reservation": binding().Status.Assessment.ScanReservation})

	// The documented walkthrough (task 4.4), run as written on its own
	// binding (scan_walkthrough_live_test.go).
	l.scanWalkthrough(scanWalkthroughEnv{catalog: catalog, dialer: dialer, runtime: rt, content: src, packaged: packaged,
		reprobe: reprobe, operations: operations})
}
