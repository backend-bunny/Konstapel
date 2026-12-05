//go:build live

package controller

// Live synthetic scan walkthrough (add-external-assessment-providers task
// 4.4), the last step of TestLiveReferenceProviderScans, against its
// Helm-installed reference chart with scan.enabled and its registration:
// every marked command block of docs/integration/scan-walkthrough.md runs
// as written, with bash, from the repository root, against the disposable
// cluster, and each documented output is compared with the real output.
// The page's binding (docs/examples/scan-walkthrough/binding.yaml) is
// applied with kubectl as written. Between the blocks, the assessment and
// run reconcilers run in process, as a controller would: with the
// experimental dispatch gate off (the default) for the first scheduled
// run, and on from the page's step 3. The test checks:
//   - with the gate off, the authorized scan is NotPerformed
//     (DispatchUnavailable), reserves nothing and starts no operation;
//   - an AssessmentRequest with spec.scan is rejected by strict field
//     validation, and a request run of a binding without the Request
//     trigger does not scan (NotAuthorized, TriggerNotAuthorized);
//   - a manual run scans: Completed, a Confirmed termination on the
//     binding's reservation, and a Completed (ResultAssessed) package;
//   - a later run, past minInterval (the run reconciler's clock is moved
//     forward instead of waiting), is revoked after Start: Revoked with a
//     Confirmed cancellation, incomplete evidence and a Started
//     (ScanRevoked) package.

import (
	"bytes"
	"context"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/publication"
)

// scanWalkthroughEnv is what the walkthrough shares with scanDispatch: the
// probed registration's catalog (gate on), the dialer, the run runtime, the
// frozen content and the package reader of its publisher.
type scanWalkthroughEnv struct {
	catalog  *ProviderCatalog
	dialer   *external.Dialer
	runtime  AssessmentRuntime
	content  *frozenReporting
	packaged func(*v1alpha1.AssessmentRun) *publication.ScanDisposition
	reprobe  func()
	// operations counts the scan worker's operation records.
	operations func() int
}

const (
	walkthroughBinding   = "scan-walkthrough"
	walkthroughNamespace = "team-a"
)

// walkthroughShell is prepended to every block: the documented kubectl
// commands reach the disposable cluster only.
const walkthroughShell = `set -euo pipefail
kubectl() { command kubectl --kubeconfig "$KONSTAPEL_LIVE_KUBECONFIG" --context "$KONSTAPEL_LIVE_CONTEXT" "$@"; }
`

func (l *live) scanWalkthrough(env scanWalkthroughEnv) {
	t := l.t
	t.Helper()
	blocks, _ := readScanWalkthrough(t)
	byName := map[string]walkthroughBlock{}
	for _, b := range blocks {
		byName[b.name] = b
	}
	var ran []string
	// run runs the named block as written and returns its standard output,
	// which must equal the page's output block when it shows one.
	run := func(name string) (string, string) {
		t.Helper()
		b, ok := byName[name]
		if !ok {
			t.Fatalf("the walkthrough has no block %q", name)
		}
		ran = append(ran, name)
		ctx, cancel := context.WithTimeout(l.ctx, 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "bash", "-c", walkthroughShell+b.script)
		cmd.Dir = "../.."
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		switch {
		case b.fails && err == nil:
			t.Fatalf("walkthrough block %s succeeded, but the page says it fails:\n%s", name, stdout.String())
		case !b.fails && err != nil:
			t.Fatalf("walkthrough block %s: %v\n%s\n%s", name, err, stdout.String(), stderr.String())
		}
		if b.output != "" && strings.TrimSpace(stdout.String()) != strings.TrimSpace(b.output) {
			t.Fatalf("walkthrough block %s printed\n%s\nthe page shows\n%s", name, stdout.String(), b.output)
		}
		l.record("walkthrough "+name, map[string]any{"stdout": stdout.String(), "stderr": stderr.String()})
		return stdout.String(), stderr.String()
	}
	t.Cleanup(func() {
		ctx := context.Background()
		_ = l.c.Delete(ctx, &v1alpha1.AssessmentRequest{ObjectMeta: metav1.ObjectMeta{Namespace: walkthroughNamespace, Name: walkthroughBinding}})
		_ = l.c.Delete(ctx, &v1alpha1.ComplianceBinding{ObjectMeta: metav1.ObjectMeta{Name: walkthroughBinding}})
		_ = l.c.Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: walkthroughNamespace}})
	})

	// The page's prerequisite: a profile whose bundle has the reporting
	// check workload-owner for example-reporting/v1.
	profile := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: walkthroughBinding},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: env.content.ref, Policies: []v1alpha1.ProfilePolicy{{Name: "workload-owner"}}}}
	if err := l.c.Create(l.ctx, profile); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.c.Delete(context.Background(), profile) })
	env.reprobe()

	offCatalog := *env.catalog
	offCatalog.ScanDispatch = false
	assess := &AssessmentReconciler{Client: l.c, Reader: l.c, Content: env.content, Cluster: "live", Boundaries: NewBoundaryTracker(), Runtime: env.runtime,
		External: &ExternalCollection{Catalog: &offCatalog, Dialer: env.dialer}}
	var skew atomic.Int64
	runs := &AssessmentRunReconciler{Client: l.c, Assess: assess, Runtime: env.runtime, Instance: "live-scan-walkthrough",
		Now: func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }}
	binding := func() *v1alpha1.ComplianceBinding {
		got := &v1alpha1.ComplianceBinding{}
		if err := l.c.Get(l.ctx, client.ObjectKey{Name: walkthroughBinding}, got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	admit := func(step string) string {
		t.Helper()
		var name string
		l.eventually("walkthrough "+step+": run admitted", func() (bool, string) {
			if _, err := assess.Reconcile(l.ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: walkthroughBinding}}); err != nil {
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
	reconcile := func(what, name string) *v1alpha1.AssessmentRun {
		t.Helper()
		if _, err := runs.Reconcile(l.ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: name}}); err != nil {
			t.Fatalf("walkthrough %s: %v\n%s", what, err, l.podDiagnostics(scanNS))
		}
		r := &v1alpha1.AssessmentRun{}
		if err := l.c.Get(l.ctx, client.ObjectKey{Name: name}, r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	until := func(what, name string, done func(*v1alpha1.AssessmentRun) bool) *v1alpha1.AssessmentRun {
		t.Helper()
		var r *v1alpha1.AssessmentRun
		l.eventually("walkthrough "+what, func() (bool, string) {
			r = reconcile(what, name)
			return done(r), toJSON(r.Status.Scan) + "\n" + toJSON(r.Status.Conditions)
		})
		return r
	}
	disposition := func(r *v1alpha1.AssessmentRun, want, reason string) {
		t.Helper()
		if sc := env.packaged(r); string(sc.Disposition) != want || string(sc.Reason) != reason {
			t.Fatalf("walkthrough run %s: packaged scan %s, want %s (%s)", r.Name, toJSON(sc), want, reason)
		}
	}

	run("namespace")
	run("apply")

	// Step 2: the default controller (gate off).
	before := env.operations()
	scheduled := admit("scheduled")
	r := until("scheduled run closes", scheduled, runDone)
	if got := binding().Status.Assessment.ScanReservation; got != nil || env.operations() != before {
		t.Fatalf("with the gate off the run reserved or started a scan: %s, %d operations (was %d)", toJSON(got), env.operations(), before)
	}
	run("dispatch-off")
	disposition(r, string(publication.ScanNotPerformed), v1alpha1.ReasonScanDispatchUnavailable)

	// Step 3: the experimental gate on.
	assess.External = &ExternalCollection{Catalog: env.catalog, Dialer: env.dialer}

	// Step 4: a request cannot enable a scan.
	if _, stderr := run("request-scan-field"); !strings.Contains(stderr, `unknown field "spec.scan"`) {
		t.Fatalf("the request with spec.scan was not refused by strict field validation: %s", stderr)
	}
	run("request")
	requested := admit("request")
	r = until("request run closes", requested, runDone)
	if r.Spec.Request == nil || r.Spec.Request.Name != walkthroughBinding || r.Status.Scan == nil || r.Status.Scan.Dispatch != nil {
		t.Fatalf("request run %s", toJSON(r))
	}
	run("request-run")
	disposition(r, string(publication.ScanNotPerformed), string(v1alpha1.ScanNotAuthorizedTrigger))

	// Step 5: a manual run scans.
	run("scan-run")
	if got := admit("manual"); got != "scan-walkthrough-1" {
		t.Fatalf("admitted %s, want the documented scan-walkthrough-1", got)
	}
	r = until("the scan completes and the run closes", "scan-walkthrough-1", runDone)
	run("scan-status")
	run("reservation")
	disposition(r, string(publication.ScanCompleted), string(publication.ScanReasonResultAssessed))
	l.record("walkthrough scan completed", map[string]any{"scan": r.Status.Scan, "reservation": binding().Status.Assessment.ScanReservation})

	// Step 6: past minInterval (1h), a second scan is revoked after Start.
	skew.Add(int64(2 * time.Hour))
	env.reprobe()
	run("second-run")
	if got := admit("second"); got != "scan-walkthrough-2" {
		t.Fatalf("admitted %s, want the documented scan-walkthrough-2", got)
	}
	r = until("the second scan is dispatched", "scan-walkthrough-2", func(r *v1alpha1.AssessmentRun) bool {
		if runDone(r) {
			t.Fatalf("the second run closed before its scan was dispatched: %s", toJSON(r.Status))
		}
		return r.Status.Scan != nil && r.Status.Scan.State == v1alpha1.RunScanDispatched
	})
	run("second-run-state")
	run("revoke")
	r = until("the revoked scan's cancellation ends and the run closes", "scan-walkthrough-2", func(r *v1alpha1.AssessmentRun) bool {
		c := r.Status.Scan.Cancellation
		return runDone(r) && c != nil && c.State != v1alpha1.ScanCancelRequested
	})
	run("revoked-status")
	disposition(r, string(publication.ScanStarted), v1alpha1.ReasonScanRevoked)
	l.record("walkthrough scan revoked", map[string]any{"scan": r.Status.Scan, "evidence": r.Status.Summary.Evidence})

	run("cleanup")
	if strings.Join(ran, ",") != strings.Join(scanWalkthroughSteps, ",") {
		t.Fatalf("ran %v, want every documented block once, in order: %v", ran, scanWalkthroughSteps)
	}
}
