//go:build live

package controller

// Live scan dispatch (add-external-assessment-providers task 4.1.2), at the
// end of TestLiveReferenceProviderScans, against its Helm-installed
// reference chart with scan.enabled: the host's assessment and run
// reconcilers, in process against the disposable cluster, select a probed
// registration of the scan worker that allows Scan, and a binding whose
// spec.assessment.scan authorizes scheduled scans of the source namespace:
//   - the run freezes status.scan (Authorized, the exact registration, the
//     check, the default limits, one namespace and one workload) and stages
//     the canonical input;
//   - before collecting it takes the binding's reservation on the real API
//     server (resourceVersion precondition), records its dispatch and sends
//     one Start, which the worker's kit server accepts as scan input
//     version 1: the worker records the operation under the run's key with
//     exactly the frozen input, and the run records the operation ID;
//   - the planner's server-side status apply keeps the reservation, and a
//     manual run within minInterval does not scan;
//   - the published packages record the scans informationally: started
//     (never completed) with the operation and its timing, and not
//     performed (MinIntervalNotElapsed);
//   - a run of a controller without the experimental dispatch gate (the
//     default) records its authorized scan NotPerformed
//     (DispatchUnavailable): no reservation, no Start at the worker.
// The in-process reconcilers run with the gate on, as no installed chart
// can turn it on. The dispatched operation is cancelled through the kit at
// the end, as the controller does not poll or cancel yet (task 4.3).

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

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
	// The experimental dispatch gate (--experimental-scan-dispatch) is on
	// for these in-process reconcilers.
	catalog := &ProviderCatalog{Reader: l.c, BuiltIn: installed.Registry(), External: true, ScanDispatch: true}
	probe := &AssessmentProviderReconciler{Client: l.c, Catalog: catalog, Dialer: dialer, Interval: time.Minute, Timeout: 20 * time.Second}
	l.eventually("registration scan-dispatch Ready with Scan", func() (bool, string) {
		if _, err := probe.Reconcile(l.ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: ap.Name}}); err != nil {
			return false, err.Error()
		}
		got := &v1alpha1.AssessmentProvider{}
		_ = l.c.Get(l.ctx, client.ObjectKey{Name: ap.Name}, got)
		c := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ProviderConditionReady)
		return c != nil && c.Status == metav1.ConditionTrue && external.ServesScan(got), toJSON(got.Status)
	})

	src := newFrozenReportingFor(t, "example-reporting/v1", refCheckKind, "workload-owner")
	pub := fake.New(time.Now)
	rt := AssessmentRuntime{Publisher: pub, StagingDir: t.TempDir(), ContentRoot: "../..", Poll: time.Second, PublishTimeout: time.Minute, Workers: 1}
	assess := &AssessmentReconciler{Client: l.c, Reader: l.c, Content: src, Cluster: "live", Boundaries: NewBoundaryTracker(), Runtime: rt,
		External: &ExternalCollection{Catalog: catalog, Dialer: dialer}}
	runs := &AssessmentRunReconciler{Client: l.c, Assess: assess, Runtime: rt, Instance: "live-scan-dispatch"}
	profile := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "scan-dispatch"},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: src.ref, Policies: []v1alpha1.ProfilePolicy{{Name: "workload-owner"}}}}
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
	// Dispatch before collection, then the run closes.
	for i := 0; i < 10 && !runDone(r); i++ {
		r = step("dispatch and collect", name)
	}
	st = r.Status.Scan
	if st.State != v1alpha1.RunScanDispatched || st.Operation == nil || st.Dispatch == nil || !runDone(r) {
		t.Fatalf("dispatch: %s\n%s", toJSON(r.Status), l.podDiagnostics(scanNS))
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
	// Started, never completed: the result is not read (task 4.3).
	if sc := packaged(r); sc.Disposition != publication.ScanStarted || sc.Reason != publication.ScanReasonResultNotRetrieved ||
		sc.OperationID != st.Operation.ID || sc.ReservedAt == nil || !sc.ReservedAt.Equal(st.Dispatch.ReservedAt.Time) {
		t.Fatalf("packaged scan %s", toJSON(sc))
	}
	l.record("scan dispatched", map[string]any{"run": name, "scan": st, "reservation": res, "phase": r.Status.Phase})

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

	// A controller with scan dispatch off, the default: the authorized scan
	// is NotPerformed (DispatchUnavailable) at once, and nothing is
	// reserved or sent to the worker.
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
	offCatalog := *catalog
	offCatalog.ScanDispatch = false
	assess.External = &ExternalCollection{Catalog: &offCatalog, Dialer: dialer}
	off := &v1alpha1.AssessmentRun{ObjectMeta: metav1.ObjectMeta{Name: "scan-dispatch-off"},
		Spec: v1alpha1.AssessmentRunSpec{BindingRef: v1alpha1.BindingReference{Name: b.Name}, Scope: v1alpha1.RunScopeBinding}}
	if err := l.c.Create(l.ctx, off); err != nil {
		t.Fatal(err)
	}
	if got := admit("dispatch off"); got != off.Name {
		t.Fatalf("admitted %s", got)
	}
	o := step("dispatch off freeze", off.Name)
	dc := meta.FindStatusCondition(o.Status.Conditions, v1alpha1.ConditionScanDispatched)
	if ost := o.Status.Scan; ost == nil || ost.Authorization != v1alpha1.RunScanAuthorized || ost.State != v1alpha1.RunScanNotPerformed || ost.Dispatch != nil ||
		dc == nil || dc.Reason != v1alpha1.ReasonScanDispatchUnavailable {
		t.Fatalf("dispatch off: %s", toJSON(o.Status))
	}
	for i := 0; i < 10 && !runDone(o); i++ {
		o = step("dispatch off", off.Name)
	}
	if got := binding().Status.Assessment.ScanReservation; got.RunUID != string(r.UID) || operations() != before {
		t.Fatalf("a run without scan dispatch reserved or started a scan: %s, %d operations (was %d)", toJSON(got), operations(), before)
	}
	if sc := packaged(o); sc.Disposition != publication.ScanNotPerformed || sc.Reason != v1alpha1.ReasonScanDispatchUnavailable {
		t.Fatalf("packaged scan %s", toJSON(sc))
	}
	l.record("dispatch off", map[string]any{"run": off.Name, "scan": o.Status.Scan})

	// Cancel the dispatched operation (the controller polls and cancels
	// only from task 4.3).
	if err := l.scanHost(workerDNS, host, func(c *providerkit.Client) error {
		ctx, cancel := context.WithTimeout(l.ctx, 30*time.Second)
		defer cancel()
		_, err := c.Cancel(ctx, st.Operation.ID)
		return err
	}); err != nil {
		t.Fatalf("cancel %s: %v", st.Operation.ID, err)
	}
}
