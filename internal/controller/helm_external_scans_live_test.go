//go:build live

package controller

// Installed scan acceptance (add-external-assessment-providers 6.2.2), the
// second half of TestLiveHelmExternalProviders: the Helm-installed
// controller dispatches scans to the Helm-installed reference chart
// (scan.enabled=true), whose worker runs each logical scan as one
// disposable Job. Nothing runs in process.
//   - authorization: only a user bound to konstapel-compliance-admin sets a
//     binding's spec.assessment.scan (a provider administrator is
//     Forbidden); the controller has no dispatch gate (task 4.3.a, owner
//     decision 2026-12-08) and the chart passes no scan flag, so the
//     binding alone decides: its block authorizes manual scans only, and
//     its scheduled run records the scan NotAuthorized
//     (TriggerNotAuthorized) with no reservation, no operation and no Job,
//     as no earlier run of a binding without a block started one, while
//     the binding reports ScanReady True with the chart's defaults;
//   - request -> Job -> capture -> evaluation -> OSCAL export -> S3 ->
//     authorized download: a manual run reserves the scan, Starts it, and
//     the worker creates the operation's Job (image, ServiceAccount and
//     fixed arguments checked); the worker Pod is replaced while the Job
//     runs; the run retrieves the result, captures, evaluates and publishes
//     it, the download server serves it to the operator and refuses a
//     ServiceAccount without the role, and the package records the scan
//     Completed (ResultAssessed); one operation record, attempt 1, and the
//     Job is deleted once the result is acknowledged;
//   - controller leader loss mid-scan: controller staging is per Pod
//     (emptyDir), so the successor has no frozen plan and, as design
//     Decision 13 and 4K specify, fails the run CaptureLost, never sends a
//     second Start and cancels the recorded operation (RunEnded) until the
//     worker confirms it Canceled: one logical scan, one Job, now gone;
//   - the scan Job deleted outside the provider: the worker reports the
//     operation Uncertain, so the scan ends Failed (OperationUncertain) and
//     its cancellation and the binding's reservation are Unconfirmed; the
//     next run starts no scan (PreviousScanUnterminated, ScanReady False),
//     an acknowledgement naming another operation leaves it blocked, and
//     the exact acknowledgedUnconfirmedScan lifts the block (ScanReady
//     True; the next run is then held only by minInterval, which the test
//     cannot wait out);
//   - upgrade with the removed flag: --experimental-scan-dispatch added to
//     the installed controller Deployment (as a build from before the
//     removal may still pass it) rolls out to two Ready replicas, which log
//     the deprecation warning and elect a leader: no crash loop.
// While a scan must still be running when a fault is injected, a
// ValidatingAdmissionPolicy owned by the test admits no Pod of the
// scanner in the provider namespace: the Job exists and is resumed, but
// runs nothing until the policy is removed.

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/s3store"
)

const (
	hxComplianceAdmin = "hx-compliance-admin"
	hxProviderAdmin   = "hx-provider-admin"
	// hxScanFlag is the removed scan dispatch gate, accepted and ignored
	// for one release.
	hxScanFlag = "--experimental-scan-dispatch"
	// hxHold names the test's admission policy that holds scan Pods.
	hxHold = "hx-hold-scan-pods"
	// hxScanAccount is the reference chart's scan ServiceAccount.
	hxScanAccount = refRelease + "-example-reporting-scan"
	// Labels the reference scanner puts on its records, Jobs and Pods.
	hxScanManaged   = "scan.reporting.example.test/managed"
	hxScanOperation = "scan.reporting.example.test/operation"
	hxScanKind      = "scan.reporting.example.test/kind"
)

// hxScanEnv is what the scan steps reuse from the reporting steps.
type hxScanEnv struct {
	refImage, release, profile string
	dest                       *v1alpha1.EvidenceDestination
	dl                         hxDownloader
}

// hxScanRecord is the part of the reference scanner's durable operation
// record (a ConfigMap named by the operation ID) the test reads.
type hxScanRecord struct {
	Key struct {
		RunUID string `json:"runUID"`
	} `json:"key"`
	State   string `json:"state"`
	Attempt uint32 `json:"attempt"`
}

func (l *live) hxScans(e hxScanEnv) {
	t := l.t
	t.Helper()
	clusterRole := func(name string) rbacv1.RoleRef {
		return rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: name}
	}
	l.bind(hxComplianceAdmin, hxComplianceAdmin, clusterRole("konstapel-compliance-admin"), "")
	l.bind(hxProviderAdmin, hxProviderAdmin, clusterRole("konstapel-assessment-provider-admin"), "")
	admin, providerAdmin := l.as(hxComplianceAdmin, "system:authenticated"), l.as(hxProviderAdmin, "system:authenticated")

	// 9. The chart's defaults, which pass no scan flag: only the binding
	// authorizes a scan.
	for _, p := range l.podsReady(hxNS, "controller") {
		if slices.ContainsFunc(p.Spec.Containers[0].Args, func(a string) bool { return strings.HasPrefix(a, hxScanFlag) }) {
			t.Fatalf("the runtime chart passes %s to %s: %v", hxScanFlag, p.Name, p.Spec.Containers[0].Args)
		}
	}
	// No run so far had a scan block, and none started a scan.
	if js, rs := l.hxScanJobs(), l.hxScanRecords(); len(js) != 0 || len(rs) != 0 {
		t.Fatalf("runs of bindings without a scan block: %d scan Jobs and %d operations at the provider", len(js), len(rs))
	}
	const scanned = "hx-scan"
	l.hxScanBinding(admin, providerAdmin, scanned, e, v1alpha1.TriggerManual)
	off := l.hxFinished(scanned, "")
	offDir := e.dl.assessment("scheduled run, scan not authorized", off)
	if st := off.Status.Scan; st == nil || st.Authorization != v1alpha1.RunScanNotAuthorized || st.Reason != v1alpha1.ScanNotAuthorizedTrigger ||
		st.Dispatch != nil || st.Operation != nil || meta.FindStatusCondition(off.Status.Conditions, v1alpha1.ConditionScanDispatched) != nil {
		t.Fatalf("scheduled run %s of a binding that authorizes manual scans: %s", off.Name, toJSON(off.Status))
	}
	if desc, err := s3store.ValidatePackage(offDir); err != nil {
		t.Fatal(err)
	} else if sc, err := publication.ReadScanDisposition(offDir, desc); err != nil || sc == nil || sc.Disposition != publication.ScanNotPerformed ||
		sc.Authorization != string(v1alpha1.RunScanNotAuthorized) || sc.Reason != string(v1alpha1.ScanNotAuthorizedTrigger) || sc.ReservedAt != nil {
		t.Fatalf("packaged scan %s (%v)", toJSON(sc), err)
	}
	l.hxScanReady(scanned, metav1.ConditionTrue, v1alpha1.ReasonScanReady, 0)
	if b := l.binding(scanned); b.Status.Assessment != nil && b.Status.Assessment.ScanReservation != nil {
		t.Fatalf("a scan the binding does not authorize was reserved: %s", toJSON(b.Status.Assessment))
	}
	if js, rs := l.hxScanJobs(), l.hxScanRecords(); len(js) != 0 || len(rs) != 0 {
		t.Fatalf("a scan the binding does not authorize: %d scan Jobs and %d operations at the provider", len(js), len(rs))
	}
	l.record("scheduled scan not authorized by the binding (chart defaults)", map[string]any{"run": off.Name, "scan": off.Status.Scan})

	// 10. The binding authorizes manual scans: the chart's defaults
	// dispatch them.
	l.hxRegistrationReady("registration Ready with Scan", e.release)

	// 11. A scan through a disposable Job; the provider's worker Pod is
	// replaced while the Job runs.
	release := l.hxHoldScanPods(e.refImage)
	name := l.manualRun(scanned, "hx-scan-completed")
	r, job := l.hxScanHeld(name)
	op := r.Status.Scan.Operation.ID
	if st := r.Status.Scan; st.Registration == nil || st.Registration.Name != hxRegistration || st.Registration.ReleaseDigest != e.release ||
		st.Scope == nil || st.Scope.Namespaces != 2 || st.Scope.Workloads != 2 || st.Dispatch == nil {
		t.Fatalf("frozen scan of %s: %s", name, toJSON(st))
	}
	pod := job.Spec.Template.Spec
	if pod.ServiceAccountName != hxScanAccount || len(pod.Containers) != 1 || pod.Containers[0].Image != e.refImage || len(pod.Containers[0].Command) != 0 ||
		strings.Join(pod.Containers[0].Args, " ") != "-role=scan-job -scan-input=/etc/example-reporting/scan/input.json" {
		t.Fatalf("scan Job %s: %s", job.Name, toJSON(job.Spec))
	}
	l.record("scan dispatched by the installed controller", map[string]any{"run": name, "operation": op, "job": job.Name, "jobUID": job.UID,
		"reservation": r.Status.Scan.Dispatch, "scope": r.Status.Scan.Scope})
	workers := l.podsReady(hxRefNS, "worker")
	for _, w := range workers {
		if err := l.c.Delete(l.ctx, &w); err != nil {
			t.Fatal(err)
		}
	}
	l.eventually("the replacement worker ready mid-scan", func() (bool, string) {
		now := l.podsReady(hxRefNS, "worker")
		return len(now) == 1 && now[0].UID != workers[0].UID, l.podDiagnostics(hxRefNS)
	})
	if got := l.run(name); got == nil || got.Status.Scan.State != v1alpha1.RunScanDispatched || got.Status.Scan.Operation.ID != op {
		t.Fatalf("after the worker replacement: %s", toJSON(got))
	}
	if j := l.hxScanJob(op); j == nil || j.UID != job.UID {
		t.Fatalf("the worker replacement replaced the scan Job: %s", toJSON(j))
	}
	l.record("provider worker replaced mid-scan", map[string]any{"run": name, "deleted": string(workers[0].UID)})
	release()
	r = l.hxFinished(scanned, name)
	dir := e.dl.assessment("scan completed", r)
	st := r.Status.Scan
	if cc := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionScanCompleted); st.State != v1alpha1.RunScanCompleted || st.Operation.ID != op ||
		st.Deadlines == nil || st.Deadlines.Collection == nil || cc == nil || cc.Status != metav1.ConditionTrue || cc.Reason != v1alpha1.ReasonScanResultRetrieved {
		t.Fatalf("completed scan: %s", toJSON(r.Status))
	}
	l.hxPackagedScan("scan completed", dir, publication.ScanCompleted, publication.ScanReasonResultAssessed, op)
	l.hxOneOperation(r, "Succeeded")
	if rec := l.hxScanRecords()[op]; rec.Attempt != 1 {
		t.Fatalf("the completed scan ran attempt %d: the worker replacement repeated it", rec.Attempt)
	}
	l.eventually("the acknowledged scan's Job is deleted", func() (bool, string) {
		j := l.hxScanJob(op)
		return j == nil, toJSON(j)
	})
	l.hxTermination(scanned, r, v1alpha1.ScanTerminationConfirmed, v1alpha1.ScanTerminationProviderTerminal)
	l.record("scan completed through a disposable Job", map[string]any{"run": name, "scan": st})

	// 12. The controller leader lost mid-scan.
	const leaderLost = "hx-scan-leader-loss"
	release = l.hxHoldScanPods(e.refImage)
	l.hxScanBinding(admin, nil, leaderLost, e)
	r, job = l.hxScanHeld(l.hxFirstRun(leaderLost))
	name, op, reserved := r.Name, r.Status.Scan.Operation.ID, r.Status.Scan.Dispatch.ReservedAt
	leader := l.leaderPod(hxNS, "")
	l.forceDelete(hxNS, leader)
	successor := l.leaderPod(hxNS, leader)
	r = l.hxFinished(leaderLost, name)
	l.hxFailed("controller leader lost mid-scan", r, map[string]string{v1alpha1.ConditionPublished: v1alpha1.ReasonCaptureLost})
	if st := r.Status.Scan; st.State != v1alpha1.RunScanLost || hxScanEnded(r) != v1alpha1.ReasonScanRunEnded || st.Operation.ID != op ||
		!st.Dispatch.ReservedAt.Equal(&reserved) {
		t.Fatalf("scan after the leader loss: %s", toJSON(st))
	}
	r = l.hxCancellation(name)
	if c := r.Status.Scan.Cancellation; c.State != v1alpha1.ScanCancelConfirmed || c.Cause != v1alpha1.ReasonScanRunEnded || c.OperationState != "Canceled" {
		t.Fatalf("cancellation after the leader loss: %s", toJSON(c))
	}
	l.hxOneOperation(r, "Canceled")
	if j := l.hxScanJob(op); j != nil {
		t.Fatalf("the canceled scan's Job %s remains", j.Name)
	}
	l.hxTermination(leaderLost, r, v1alpha1.ScanTerminationConfirmed, v1alpha1.ScanTerminationCancelConfirmed)
	l.record("controller leader lost mid-scan", map[string]any{"run": name, "lost": leader, "successor": successor, "job": job.UID,
		"scan": r.Status.Scan})

	// 13. The scan's Job deleted outside the provider.
	const unconfirmed = "hx-scan-unconfirmed"
	l.hxScanBinding(admin, nil, unconfirmed, e)
	r, job = l.hxScanHeld(l.hxFirstRun(unconfirmed))
	name, op = r.Name, r.Status.Scan.Operation.ID
	if err := l.c.Delete(l.ctx, &job, client.PropagationPolicy(metav1.DeletePropagationBackground)); err != nil {
		t.Fatal(err)
	}
	r = l.hxFinished(unconfirmed, name)
	dir = e.dl.assessment("scan Job deleted outside the provider", r)
	if st := r.Status.Scan; st.State != v1alpha1.RunScanFailed || hxScanEnded(r) != v1alpha1.ReasonOperationUncertain || st.Operation.ID != op {
		t.Fatalf("scan after its Job was deleted: %s", toJSON(st))
	}
	l.hxPackagedScan("scan Job deleted", dir, publication.ScanStarted, v1alpha1.ReasonOperationUncertain, op)
	r = l.hxCancellation(name)
	if c := r.Status.Scan.Cancellation; c.State != v1alpha1.ScanCancelUnconfirmed || c.Reason != "Uncertain" || c.Cause != v1alpha1.ReasonOperationUncertain {
		t.Fatalf("cancellation of the uncertain operation: %s", toJSON(c))
	}
	l.hxOneOperation(r, "Uncertain")
	if j := l.hxScanJob(op); j != nil {
		t.Fatalf("the provider recreated the deleted scan Job: %s", toJSON(j))
	}
	held := l.hxTermination(unconfirmed, r, v1alpha1.ScanTerminationUnconfirmed, "Uncertain")
	l.hxScanReady(unconfirmed, metav1.ConditionFalse, v1alpha1.ReasonPreviousScanUnterminated, 0)
	l.record("scan termination unconfirmed after its Job was deleted", map[string]any{"run": name, "cancellation": r.Status.Scan.Cancellation, "reservation": held})
	release()

	// The next run starts no scan until the exact acknowledgement.
	operations := len(l.hxScanRecords())
	blocked := l.hxNoScan(unconfirmed, "hx-scan-blocked", v1alpha1.ReasonPreviousScanUnterminated, operations, held, e)
	l.record("scan blocked by the unconfirmed previous scan", map[string]any{"run": blocked.Name, "scan": blocked.Status.Scan})
	acknowledge := func(c client.Client, a *v1alpha1.UnconfirmedScanAcknowledgement) (int64, error) {
		var generation int64
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			got := l.binding(unconfirmed)
			got.Spec.Assessment.Scan.AcknowledgedUnconfirmedScan = a
			err := c.Update(l.ctx, got)
			generation = got.Generation
			return err
		})
		return generation, err
	}
	exact := &v1alpha1.UnconfirmedScanAcknowledgement{RunUID: held.RunUID, OperationID: op}
	if _, err := acknowledge(providerAdmin, exact); !apierrors.IsForbidden(err) {
		t.Fatalf("a provider administrator acknowledged the unconfirmed scan: %v", err)
	}
	generation, err := acknowledge(admin, &v1alpha1.UnconfirmedScanAcknowledgement{RunUID: held.RunUID, OperationID: op + "-other"})
	if err != nil {
		t.Fatal(err)
	}
	l.hxScanReady(unconfirmed, metav1.ConditionFalse, v1alpha1.ReasonPreviousScanUnterminated, generation)
	l.record("an acknowledgement of another operation keeps the binding blocked", map[string]any{"binding": unconfirmed, "generation": generation})
	if generation, err = acknowledge(admin, exact); err != nil {
		t.Fatal(err)
	}
	l.hxScanReady(unconfirmed, metav1.ConditionTrue, v1alpha1.ReasonScanReady, generation)
	after := l.hxNoScan(unconfirmed, "hx-scan-acknowledged", v1alpha1.ReasonMinIntervalNotElapsed, operations, held, e)
	l.record("the exact acknowledgement lifts the block; minInterval still holds", map[string]any{"run": after.Name, "scan": after.Status.Scan,
		"acknowledgement": exact, "generation": generation})

	// 14. Upgrade with the removed flag still on the Deployment.
	l.hxRemovedScanFlag()
}

// hxScanBinding creates, as the compliance administrator, a binding of the
// reporting profile over both namespaces and, once it resolved them,
// configures its assessment with an authorized scan (the triggers, Scheduled
// and Manual when none are given; every target; the default limits): its
// first scheduled run starts. With denied set, that identity's attempt to
// authorize the scan is checked to be Forbidden first.
func (l *live) hxScanBinding(admin, denied client.Client, name string, e hxScanEnv, triggers ...v1alpha1.TriggerType) {
	if len(triggers) == 0 {
		triggers = []v1alpha1.TriggerType{v1alpha1.TriggerScheduled, v1alpha1.TriggerManual}
	}
	t := l.t
	t.Helper()
	b := &v1alpha1.ComplianceBinding{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: v1alpha1.ComplianceBindingSpec{
		ProfileRef: v1alpha1.ProfileReference{Name: e.profile}, Mode: v1alpha1.ModeAudit,
		NamespaceSelector: &v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"hx-runs": "bound"}}}}
	if err := admin.Create(l.ctx, b); err != nil {
		t.Fatalf("the compliance administrator creates binding %s: %v", name, err)
	}
	t.Cleanup(func() {
		l.dropRuns(name)
		_ = l.c.Delete(context.Background(), b)
	})
	l.eventually("binding "+name+" resolved over both namespaces", func() (bool, string) {
		got := l.binding(name)
		c := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionResolved)
		return got.Status.ObservedGeneration == got.Generation && c != nil && c.Status == metav1.ConditionTrue && c.ObservedGeneration == got.Generation &&
			got.Status.TargetCount != nil && *got.Status.TargetCount == 2, toJSON(got.Status)
	})
	authorize := func(c client.Client) error {
		got := l.binding(name)
		got.Spec.Assessment = &v1alpha1.BindingAssessment{Interval: "24h", CollectionTimeout: "1m",
			DestinationRef: &v1alpha1.DestinationReference{Name: e.dest.Name, UID: string(e.dest.UID)},
			Scan: &v1alpha1.ScanAuthorization{Mode: v1alpha1.ScanModeEnabled, Contract: "example-reporting/v1",
				Targets:  &v1alpha1.ScanTargets{NamespaceSelector: &v1alpha1.NamespaceSelector{}},
				Triggers: triggers, Limits: &v1alpha1.ScanLimits{}}}
		return c.Update(l.ctx, got)
	}
	if denied != nil {
		if err := authorize(denied); !apierrors.IsForbidden(err) {
			t.Fatalf("a provider administrator authorized a scan on %s: %v", name, err)
		}
		l.record("scan authorization refused to a provider administrator", map[string]any{"binding": name})
	}
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error { return authorize(admin) }); err != nil {
		t.Fatalf("the compliance administrator authorizes the scan on %s: %v", name, err)
	}
	l.record("scan authorized by the compliance administrator", map[string]any{"binding": name, "scan": l.binding(name).Spec.Assessment.Scan})
}

// hxRemovedScanFlag adds the removed scan dispatch flag to the installed
// controller Deployment, as a Deployment written for a build from before
// its removal may still pass it, and waits until both replicas run with it
// and are Ready, each has logged the deprecation warning, and one of them
// leads: the flag is accepted and ignored, never a crash loop.
func (l *live) hxRemovedScanFlag() {
	t := l.t
	t.Helper()
	d := &appsv1.Deployment{}
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if err := l.c.Get(l.ctx, client.ObjectKey{Namespace: hxNS, Name: "konstapel-controller"}, d); err != nil {
			return err
		}
		c := &d.Spec.Template.Spec.Containers[0]
		if slices.Contains(c.Args, hxScanFlag) {
			t.Fatalf("the installed controller already has %s", hxScanFlag)
		}
		c.Args = append(c.Args, hxScanFlag)
		return l.c.Update(l.ctx, d)
	}); err != nil {
		t.Fatal(err)
	}
	generation := d.Generation
	var pods corev1.PodList
	l.eventually("both controller replicas Ready with "+hxScanFlag, func() (bool, string) {
		got := &appsv1.Deployment{}
		if err := l.c.Get(l.ctx, client.ObjectKeyFromObject(d), got); err != nil {
			return false, err.Error()
		}
		s := got.Status
		if s.ObservedGeneration < generation || s.Replicas != 2 || s.UpdatedReplicas != 2 || s.ReadyReplicas != 2 || s.AvailableReplicas != 2 {
			return false, toJSON(s) + "\n" + l.podDiagnostics(hxNS)
		}
		if err := l.c.List(l.ctx, &pods, client.InNamespace(hxNS), client.MatchingLabels{"app.kubernetes.io/component": "controller"}); err != nil {
			return false, err.Error()
		}
		for _, p := range pods.Items {
			if !slices.Contains(p.Spec.Containers[0].Args, hxScanFlag) {
				return false, "pod " + p.Name + " runs without the flag"
			}
			for _, cs := range p.Status.ContainerStatuses {
				if cs.RestartCount > 0 {
					t.Fatalf("controller pod %s restarted %d times with %s: %s", p.Name, cs.RestartCount, hxScanFlag, l.podDiagnostics(hxNS))
				}
			}
		}
		return len(pods.Items) == 2, fmt.Sprintf("%d controller pods", len(pods.Items))
	})
	logged := map[string]bool{}
	for _, p := range pods.Items {
		out, err := l.podLogs(hxNS, p.Name)
		if err != nil || !strings.Contains(out, hxScanFlag+" is deprecated and ignored") {
			t.Fatalf("controller pod %s did not log the deprecation warning (%v):\n%s", p.Name, err, out)
		}
		logged[p.Name] = true
	}
	var leader string
	l.eventually("a replica with "+hxScanFlag+" leads", func() (bool, string) {
		lease := &coordinationv1.Lease{}
		if err := l.c.Get(l.ctx, client.ObjectKey{Namespace: hxNS, Name: LeaderElectionID}, lease); err != nil || lease.Spec.HolderIdentity == nil {
			return false, fmt.Sprint(err)
		}
		leader, _, _ = strings.Cut(*lease.Spec.HolderIdentity, "_")
		return logged[leader], leader
	})
	l.record("removed scan dispatch flag accepted and ignored on upgrade", map[string]any{"flag": hxScanFlag, "leader": leader, "pods": logged})
}

// hxHoldScanPods admits no Pod of the reference scanner in the provider
// namespace until the returned release is called (also at cleanup): the
// operation's Job exists and is resumed but runs nothing, so a fault can be
// injected while the scan certainly runs.
func (l *live) hxHoldScanPods(image string) (release func()) {
	t := l.t
	t.Helper()
	fail := admissionregistrationv1.Fail
	policy := &admissionregistrationv1.ValidatingAdmissionPolicy{ObjectMeta: metav1.ObjectMeta{Name: hxHold},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicySpec{FailurePolicy: &fail,
			MatchConstraints: &admissionregistrationv1.MatchResources{
				NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": hxRefNS}},
				ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{{RuleWithOperations: admissionregistrationv1.RuleWithOperations{
					Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.Create},
					Rule:       admissionregistrationv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"}}}}}},
			Validations: []admissionregistrationv1.Validation{{
				Expression: fmt.Sprintf("!has(object.metadata.labels) || !(%q in object.metadata.labels)", hxScanManaged),
				Message:    "acceptance holds the reference scanner's Pods"}}}}
	binding := &admissionregistrationv1.ValidatingAdmissionPolicyBinding{ObjectMeta: metav1.ObjectMeta{Name: hxHold},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec{PolicyName: hxHold,
			ValidationActions: []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny}}}
	for _, o := range []client.Object{policy, binding} {
		if err := l.c.Create(l.ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	probe := func() error {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: hxRefNS, Name: "hx-hold-probe", Labels: map[string]string{hxScanManaged: "true"}},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "probe", Image: image}}}}
		return l.c.Create(l.ctx, p, client.DryRunAll)
	}
	l.eventually("scan Pods held", func() (bool, string) {
		err := probe()
		return err != nil && strings.Contains(err.Error(), hxHold), fmt.Sprint(err)
	})
	released := false
	release = func() {
		if released {
			return
		}
		released = true
		_ = l.c.Delete(context.Background(), binding)
		_ = l.c.Delete(context.Background(), policy)
		l.eventually("scan Pods admitted again", func() (bool, string) {
			err := probe()
			return err == nil, fmt.Sprint(err)
		})
	}
	t.Cleanup(func() {
		_ = l.c.Delete(context.Background(), binding)
		_ = l.c.Delete(context.Background(), policy)
	})
	return release
}

// hxFirstRun waits for the binding's first run and returns its name.
func (l *live) hxFirstRun(binding string) string {
	l.t.Helper()
	var name string
	l.eventually("the first run of "+binding, func() (bool, string) {
		var runs v1alpha1.AssessmentRunList
		if err := l.c.List(l.ctx, &runs); err != nil {
			return false, err.Error()
		}
		for _, r := range runs.Items {
			if r.Spec.BindingRef.Name == binding {
				name = r.Name
				return true, ""
			}
		}
		return false, toJSON(l.binding(binding).Status.Assessment)
	})
	return name
}

// hxScanHeld waits until run name has dispatched its scan and the
// operation's Job exists, resumed and without a Pod (scan Pods are held).
func (l *live) hxScanHeld(name string) (*v1alpha1.AssessmentRun, batchv1.Job) {
	t := l.t
	t.Helper()
	var r *v1alpha1.AssessmentRun
	var job batchv1.Job
	l.eventually("run "+name+" dispatched its scan and the Job is held", func() (bool, string) {
		if r = l.run(name); r == nil {
			return false, "no run"
		}
		st := r.Status.Scan
		if st == nil || st.Authorization != v1alpha1.RunScanAuthorized || st.State != v1alpha1.RunScanDispatched || st.Operation == nil {
			return false, toJSON(r.Status)
		}
		j := l.hxScanJob(st.Operation.ID)
		if j == nil || j.Spec.Suspend != nil && *j.Spec.Suspend {
			return false, "operation " + st.Operation.ID + " Job: " + toJSON(j)
		}
		if pods := l.hxScanPods(st.Operation.ID); len(pods) != 0 {
			t.Fatalf("the hold admitted scan Pod %s", pods[0].Name)
		}
		job = *j
		return true, ""
	})
	return r, job
}

// hxScanJob is the Job of operation op, or nil.
func (l *live) hxScanJob(op string) *batchv1.Job {
	for _, j := range l.hxScanJobs() {
		if j.Name == op {
			return &j
		}
	}
	return nil
}

// hxScanJobs lists the reference scanner's Jobs.
func (l *live) hxScanJobs() []batchv1.Job {
	var list batchv1.JobList
	if err := l.c.List(l.ctx, &list, client.InNamespace(hxRefNS), client.MatchingLabels{hxScanManaged: "true"}); err != nil {
		l.t.Fatal(err)
	}
	return list.Items
}

// hxScanPods lists the Pods of operation op.
func (l *live) hxScanPods(op string) []corev1.Pod {
	var list corev1.PodList
	if err := l.c.List(l.ctx, &list, client.InNamespace(hxRefNS), client.MatchingLabels{hxScanOperation: op}); err != nil {
		l.t.Fatal(err)
	}
	return list.Items
}

// hxScanRecords reads the reference scanner's durable operation records,
// by operation ID: one per logical scan.
func (l *live) hxScanRecords() map[string]hxScanRecord {
	var list corev1.ConfigMapList
	if err := l.c.List(l.ctx, &list, client.InNamespace(hxRefNS), client.MatchingLabels{hxScanManaged: "true", hxScanKind: "record"}); err != nil {
		l.t.Fatal(err)
	}
	out := map[string]hxScanRecord{}
	for _, cm := range list.Items {
		var rec hxScanRecord
		if err := json.Unmarshal([]byte(cm.Data["operation.json"]), &rec); err != nil {
			l.t.Fatalf("operation record %s: %v", cm.Name, err)
		}
		out[cm.Name] = rec
	}
	return out
}

// hxOneOperation checks that the provider holds exactly one logical scan
// for run r, the run's recorded operation, in state.
func (l *live) hxOneOperation(r *v1alpha1.AssessmentRun, state string) {
	l.t.Helper()
	var ops []string
	for id, rec := range l.hxScanRecords() {
		if rec.Key.RunUID == string(r.UID) {
			ops = append(ops, id+"="+rec.State)
		}
	}
	if want := r.Status.Scan.Operation.ID + "=" + state; len(ops) != 1 || ops[0] != want {
		l.t.Fatalf("run %s: the provider's operations %v, want only %s", r.Name, ops, want)
	}
}

// hxCancellation waits until run name's scan cancellation is no longer
// requested and returns the run.
func (l *live) hxCancellation(name string) *v1alpha1.AssessmentRun {
	l.t.Helper()
	var r *v1alpha1.AssessmentRun
	l.eventually("the scan cancellation of "+name+" answered", func() (bool, string) {
		r = l.run(name)
		if r == nil || r.Status.Scan == nil || r.Status.Scan.Cancellation == nil {
			return false, toJSON(r)
		}
		return r.Status.Scan.Cancellation.State != v1alpha1.ScanCancelRequested, toJSON(r.Status.Scan.Cancellation)
	})
	return r
}

// hxTermination waits until the binding's reservation, held by run r,
// records the scan's termination as state and reason, and returns it.
func (l *live) hxTermination(binding string, r *v1alpha1.AssessmentRun, state v1alpha1.ScanTerminationState, reason string) *v1alpha1.ScanReservation {
	l.t.Helper()
	var held *v1alpha1.ScanReservation
	l.eventually(fmt.Sprintf("the reservation of %s records the termination %s (%s)", binding, state, reason), func() (bool, string) {
		a := l.binding(binding).Status.Assessment
		if a == nil || a.ScanReservation == nil {
			return false, toJSON(a)
		}
		held = a.ScanReservation
		t := held.Termination
		return held.RunUID == string(r.UID) && t != nil && t.State == state && t.Reason == reason && t.OperationID == r.Status.Scan.Operation.ID, toJSON(held)
	})
	return held
}

// hxScanReady waits until the binding reports ScanReady with status and
// reason, for generation when it is set.
func (l *live) hxScanReady(binding string, status metav1.ConditionStatus, reason string, generation int64) {
	l.t.Helper()
	l.eventually(fmt.Sprintf("ScanReady %s (%s) on %s", status, reason, binding), func() (bool, string) {
		b := l.binding(binding)
		c := meta.FindStatusCondition(b.Status.Conditions, v1alpha1.ConditionScanReady)
		return c != nil && c.Status == status && c.Reason == reason && (generation == 0 || c.ObservedGeneration == generation), toJSON(c)
	})
	l.record("binding ScanReady", map[string]any{"binding": binding, "status": status, "reason": reason})
}

// hxNoScan runs a manual run of binding and checks it starts no scan
// (NotPerformed for reason) and completes with existing evidence: the
// provider still holds operations operations, no scan Job runs, and the
// binding's reservation is still held.
func (l *live) hxNoScan(binding, name, reason string, operations int, held *v1alpha1.ScanReservation, e hxScanEnv) *v1alpha1.AssessmentRun {
	t := l.t
	t.Helper()
	r := l.hxFinished(binding, l.manualRun(binding, name))
	dir := e.dl.assessment("no scan: "+reason, r)
	dc := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionScanDispatched)
	if st := r.Status.Scan; st == nil || st.Authorization != v1alpha1.RunScanAuthorized || st.State != v1alpha1.RunScanNotPerformed || st.Dispatch != nil ||
		st.Operation != nil || dc == nil || dc.Reason != reason {
		t.Fatalf("run %s: %s, want its scan NotPerformed (%s)", name, toJSON(r.Status), reason)
	}
	l.hxPackagedScan(name, dir, publication.ScanNotPerformed, reason, "")
	if n, js := len(l.hxScanRecords()), l.hxScanJobs(); n != operations || len(js) != 0 {
		t.Fatalf("run %s: %d operations at the provider (was %d), %d scan Jobs", name, n, operations, len(js))
	}
	if got := l.binding(binding).Status.Assessment.ScanReservation; got == nil || got.RunUID != held.RunUID || !got.ReservedAt.Equal(&held.ReservedAt) {
		t.Fatalf("run %s changed the reservation: %s", name, toJSON(got))
	}
	return r
}

// hxScanEnded is why a scan whose operation was recorded ended without a
// retrieved result: the reason of its False ScanCompleted condition.
func hxScanEnded(r *v1alpha1.AssessmentRun) string {
	if c := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionScanCompleted); c != nil && c.Status == metav1.ConditionFalse {
		return c.Reason
	}
	return ""
}

// hxPackagedScan checks the scan disposition of a downloaded package.
func (l *live) hxPackagedScan(step, dir string, disposition publication.ScanOutcome, reason, operation string) {
	t := l.t
	t.Helper()
	desc, err := s3store.ValidatePackage(dir)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := publication.ReadScanDisposition(dir, desc)
	if err != nil || sc == nil || sc.Disposition != disposition || sc.Reason != reason || sc.Authorization != string(v1alpha1.RunScanAuthorized) ||
		sc.OperationID != operation {
		t.Fatalf("%s: packaged scan %s (%v), want %s (%s) operation %q", step, toJSON(sc), err, disposition, reason, operation)
	}
	l.record("packaged scan disposition: "+step, map[string]any{"disposition": sc})
}
