//go:build live

package controller

// Live synthetic scan worker (add-external-assessment-providers task 4.2),
// on a disposable cluster with the example provider's image built from this
// checkout and its reference chart Helm-installed with scan.enabled:
//   - the host Starts a scan of one live Deployment; a repeated Start (a
//     lost response) returns the same operation, a conflicting input under
//     the same run is OPERATION_CONFLICT, and exactly one Job exists, running
//     the release image with fixed arguments under the scan ServiceAccount;
//   - the worker Pod is deleted mid-scan (a provider replica change): its
//     successor serves the same operation from the durable record, a fresh
//     host client (a controller leader change) Gets it, and the scan
//     completes once, attempt 1, with the Deployment's labels as evidence;
//   - acknowledgement releases the result and deletes the Job;
//   - Cancel of a running scan is idempotent, Canceled only once the Job
//     and its Pod are gone, and a retried Start never restarts it.
//   - the controller's own dispatch (task 4.1.2): an in-process run of a
//     binding that authorizes the scan reserves and sends Start to this
//     worker (scan_dispatch_live_test.go).
// Steps 1-4 call the worker directly through a port-forward. Run through
// scripts/targeting-live.sh (acceptance group "providers").

import (
	"bufio"
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

const (
	scanNS      = "reference-provider-scan"
	scanWorker  = "ref-example-reporting-worker"
	scanAccount = "ref-example-reporting-scan"
	scanSource  = "ers-team-a"
)

// scanForward forwards a fresh local port to the scan worker Service.
func (l *live) scanForward() (string, func(), error) {
	cmd := exec.CommandContext(l.ctx, "kubectl", "--kubeconfig", os.Getenv("KONSTAPEL_LIVE_KUBECONFIG"), "--context", os.Getenv("KONSTAPEL_LIVE_CONTEXT"),
		"-n", scanNS, "port-forward", "svc/"+scanWorker, "0:8443")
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

// scanHost runs f as a fresh host client of the scan worker, on its own
// forward and connection.
func (l *live) scanHost(serverName string, m refMaterial, f func(*providerkit.Client) error) error {
	addr, stop, err := l.scanForward()
	if err != nil {
		return err
	}
	defer stop()
	conn, err := refDial(addr, serverName, m)
	if err != nil {
		return err
	}
	defer conn.Close()
	c, err := providerkit.NewClient(conn, refCompat(providerv1.Capability_CAPABILITY_COLLECT, providerv1.Capability_CAPABILITY_SCAN), nil)
	if err != nil {
		return err
	}
	return f(c)
}

func TestLiveReferenceProviderScans(t *testing.T) {
	l := newLive(t)
	image := os.Getenv("KONSTAPEL_LIVE_REFERENCE_PROVIDER_IMAGE")
	m := refImagePattern.FindStringSubmatch(image)
	if m == nil {
		t.Fatalf("KONSTAPEL_LIVE_REFERENCE_PROVIDER_IMAGE=%q must be <repository>@sha256:<digest>", image)
	}
	repository, release := m[1], m[2]
	workload := os.Getenv("KONSTAPEL_WORKLOAD_IMAGE")
	if workload == "" {
		t.Fatal("KONSTAPEL_WORKLOAD_IMAGE is required")
	}

	// The source: a namespace with one labeled Deployment (never scheduled).
	uids := map[string]string{}
	for _, n := range []string{scanNS, scanSource} {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: n}}
		if err := l.c.Create(l.ctx, ns); err != nil {
			t.Fatal(err)
		}
		uids[n] = string(ns.UID)
		t.Cleanup(func() {
			_ = l.c.Delete(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: n}})
		})
	}
	labels := map[string]string{"app": "web"}
	dep := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: scanSource, Name: "web", Labels: map[string]string{"owner": "alice"}},
		Spec: appsv1.DeploymentSpec{Replicas: ptr(int32(0)), Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: workload}}}}}}
	if err := l.c.Create(l.ctx, dep); err != nil {
		t.Fatal(err)
	}

	workerDNS := scanWorker + "." + scanNS + ".svc"
	ca := newRefCA(t, "reference provider scan live CA")
	hostLeaf := ca.issue(t, refHost, x509.ExtKeyUsageClientAuth)
	host := refMaterial{cert: hostLeaf.cert, key: hostLeaf.key, trust: ca.pem}
	for name, dns := range map[string]string{scanWorker + "-tls": workerDNS, "ref-example-reporting-evaluator-tls": "ref-example-reporting-evaluator." + scanNS + ".svc"} {
		leaf := ca.issue(t, dns, x509.ExtKeyUsageServerAuth)
		s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: scanNS, Name: name}, Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.crt": leaf.cert, "tls.key": leaf.key, "ca.crt": ca.pem}}
		if err := l.c.Create(l.ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	out, err := l.helm("install", "ref", "../../examples/external-provider/reporting/chart", "--namespace", scanNS,
		"--set", "image.repository="+repository, "--set", "image.digest="+release, "--set", "image.pullPolicy=Never",
		"--set", "worker.authorizedHosts[0]="+refHost, "--set", "evaluator.authorizedHosts[0]="+refHost, "--set", "scan.enabled=true",
		"--wait", "--timeout", "5m")
	t.Cleanup(func() { _, _ = l.helm("uninstall", "ref", "--namespace", scanNS, "--wait", "--timeout", "2m") })
	if err != nil {
		t.Fatalf("helm install: %v\n%s\n%s", err, out, l.podDiagnostics(scanNS))
	}
	l.record("installed with scans", map[string]any{"image": image})

	in := &providerkit.ScanInput{Version: 1, Provider: providerkit.ScanContract{Name: "example-reporting", Version: 1},
		Content: []string{providerkit.Digest([]byte("live-bundle"))}, Checks: []string{"owner"}, Cluster: "live",
		Subjects: []providerkit.ScanSubject{
			{UID: uids[scanSource], NamespaceUID: uids[scanSource], Resource: providerkit.NamespaceResource, Name: scanSource, Revision: "r1", Checks: []string{}},
			{UID: string(dep.UID), NamespaceUID: uids[scanSource], Resource: "apps/v1/deployments", Name: "web", Revision: "s1", Checks: []string{"owner"}},
		},
		Limits: providerkit.ScanLimits{MaxAttempts: 2, TimeoutSeconds: 900}}
	if string(dep.UID) < uids[scanSource] {
		in.Subjects[0], in.Subjects[1] = in.Subjects[1], in.Subjects[0]
	}
	input, err := in.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Minute).Truncate(time.Second)
	key := func(run string, b []byte) *providerv1.ScanKey {
		return &providerv1.ScanKey{RunUid: run, RegistrationUid: "live-registration", RegistrationRevision: 1, InputDigest: providerkit.Digest(b)}
	}
	call := func(what string, f func(*providerkit.Client) error) {
		t.Helper()
		if err := l.scanHost(workerDNS, host, f); err != nil {
			t.Fatalf("%s: %v\n%s", what, err, l.podDiagnostics(scanNS))
		}
	}
	jobs := func() []batchv1.Job {
		var list batchv1.JobList
		if err := l.c.List(l.ctx, &list, client.InNamespace(scanNS)); err != nil {
			t.Fatal(err)
		}
		return list.Items
	}
	opCtx := func() (context.Context, context.CancelFunc) { return context.WithTimeout(l.ctx, 30*time.Second) }

	// 1. Start, a lost-response retry, a conflicting input.
	var opID string
	call("start", func(c *providerkit.Client) error {
		ctx, cancel := opCtx()
		defer cancel()
		d, err := c.Describe(ctx)
		if err != nil {
			return err
		}
		if !slices.Contains(d.GetCapabilities(), providerv1.Capability_CAPABILITY_SCAN) {
			return fmt.Errorf("the scan worker describes %v", d.GetCapabilities())
		}
		op, err := c.Start(ctx, key("run-1", input), in.Scope(), input, deadline)
		if err != nil {
			return err
		}
		opID = op.GetOperationId()
		again, err := c.Start(ctx, key("run-1", input), in.Scope(), input, deadline)
		if err != nil || again.GetOperationId() != opID {
			return fmt.Errorf("the retried start returned %v %v, not %s", again, err, opID)
		}
		other := *in
		other.Subjects = slices.Clone(in.Subjects)
		for i := range other.Subjects {
			if other.Subjects[i].Name == "web" {
				other.Subjects[i].Revision = "s2"
			}
		}
		b, err := other.Marshal()
		if err != nil {
			return err
		}
		_, err = c.Start(ctx, key("run-1", b), in.Scope(), b, deadline)
		if providerkit.ReasonOf(err) != providerv1.ErrorReason_ERROR_REASON_OPERATION_CONFLICT {
			return fmt.Errorf("a conflicting input: %v, want OPERATION_CONFLICT", err)
		}
		l.record("start, retry and conflict", map[string]any{"operation": opID, "conflict": err.Error()})
		return nil
	})
	js := jobs()
	if len(js) != 1 || js[0].Name != opID {
		t.Fatalf("jobs %v, want only %s", len(js), opID)
	}
	pod := js[0].Spec.Template.Spec
	if pod.ServiceAccountName != scanAccount || len(pod.Containers) != 1 || pod.Containers[0].Image != image || len(pod.Containers[0].Command) != 0 ||
		strings.Join(pod.Containers[0].Args, " ") != "-role=scan-job -scan-input=/etc/example-reporting/scan/input.json" || *js[0].Spec.BackoffLimit != 1 {
		t.Fatalf("scan Job %s: %+v", js[0].Name, pod)
	}

	// 2. A provider replica change mid-scan, and a fresh host client.
	var workers corev1.PodList
	if err := l.c.List(l.ctx, &workers, client.InNamespace(scanNS), client.MatchingLabels{"app.kubernetes.io/component": "worker"}); err != nil || len(workers.Items) != 1 {
		t.Fatalf("worker pods %v %v", len(workers.Items), err)
	}
	if err := l.c.Delete(l.ctx, &workers.Items[0]); err != nil {
		t.Fatal(err)
	}
	// Only the successor serves: the deleted Pod is gone and the new one
	// is Ready before the host calls again.
	l.eventually("the successor worker is the only one and Ready", func() (bool, string) {
		var list corev1.PodList
		if err := l.c.List(l.ctx, &list, client.InNamespace(scanNS), client.MatchingLabels{"app.kubernetes.io/component": "worker"}); err != nil {
			return false, err.Error()
		}
		if len(list.Items) != 1 || list.Items[0].UID == workers.Items[0].UID {
			return false, fmt.Sprintf("%d worker pods", len(list.Items))
		}
		for _, c := range list.Items[0].Status.Conditions {
			if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
				return true, ""
			}
		}
		return false, "not ready"
	})
	l.record("provider replica replaced", map[string]any{"deleted": string(workers.Items[0].UID)})
	var done *providerv1.Operation
	l.eventually("the scan completes on the successor worker", func() (bool, string) {
		var op *providerv1.Operation
		err := l.scanHost(workerDNS, host, func(c *providerkit.Client) error {
			ctx, cancel := opCtx()
			defer cancel()
			var err error
			op, err = c.Get(ctx, opID)
			return err
		})
		if err == nil && op.GetState() == providerv1.OperationState_OPERATION_STATE_SUCCEEDED {
			done = op
			return true, ""
		}
		return false, fmt.Sprintf("%v %v", op, err)
	})
	if js := jobs(); len(js) != 1 || done.GetAttempt() != 1 {
		t.Fatalf("%d Jobs, attempt %d: the replica change duplicated the scan", len(js), done.GetAttempt())
	}

	// 3. The result: the Deployment's labels, then acknowledgement.
	call("read and acknowledge", func(c *providerkit.Client) error {
		ctx, cancel := opCtx()
		defer cancel()
		_, res, err := c.ReadCollection(ctx, done.GetResult())
		if err != nil {
			return err
		}
		ev := res.GetEvidence()
		if len(ev) != 1 || ev[0].GetAttributions()[0].GetSubject() != string(dep.UID) || ev[0].GetDetails().GetFields()["labels"].GetStructValue().GetFields()["owner"].GetStringValue() != "alice" {
			return fmt.Errorf("result %v", res)
		}
		if err := c.Acknowledge(ctx, done.GetResult()); err != nil {
			return err
		}
		l.record("scan result", map[string]any{"operation": opID, "sha256": done.GetResult().GetSha256(), "bytes": done.GetResult().GetSizeBytes()})
		return nil
	})
	l.eventually("the acknowledged scan's Job is deleted", func() (bool, string) {
		n := len(jobs())
		return n == 0, fmt.Sprintf("%d Jobs", n)
	})

	// 4. Cancel a running scan.
	var cancelID string
	call("start and cancel", func(c *providerkit.Client) error {
		ctx, cancel := opCtx()
		defer cancel()
		op, err := c.Start(ctx, key("run-2", input), in.Scope(), input, deadline)
		if err != nil {
			return err
		}
		cancelID = op.GetOperationId()
		op, err = c.Cancel(ctx, cancelID)
		if err != nil {
			return err
		}
		if s := op.GetState(); s != providerv1.OperationState_OPERATION_STATE_CANCELING && s != providerv1.OperationState_OPERATION_STATE_CANCELED &&
			s != providerv1.OperationState_OPERATION_STATE_SUCCEEDED {
			return fmt.Errorf("cancel returned %v", op)
		}
		return nil
	})
	var final *providerv1.Operation
	l.eventually("the cancellation is confirmed", func() (bool, string) {
		var op *providerv1.Operation
		err := l.scanHost(workerDNS, host, func(c *providerkit.Client) error {
			ctx, cancel := opCtx()
			defer cancel()
			var err error
			op, err = c.Cancel(ctx, cancelID)
			return err
		})
		if err != nil {
			return false, err.Error()
		}
		switch op.GetState() {
		case providerv1.OperationState_OPERATION_STATE_CANCELED:
			// Confirmed only once the Job and its Pod are gone.
			var pods corev1.PodList
			_ = l.c.List(l.ctx, &pods, client.InNamespace(scanNS), client.MatchingLabels{"scan.reporting.example.test/operation": cancelID})
			for _, j := range jobs() {
				if j.Name == cancelID {
					t.Fatalf("canceled while Job %s exists", j.Name)
				}
			}
			if len(pods.Items) != 0 {
				t.Fatalf("canceled while %d scan Pods exist", len(pods.Items))
			}
			final = op
			return true, ""
		case providerv1.OperationState_OPERATION_STATE_SUCCEEDED:
			// The Pod finished before the cancel: a terminal state, kept.
			final = op
			return true, ""
		}
		return false, op.GetState().String()
	})
	call("start after cancel", func(c *providerkit.Client) error {
		ctx, cancel := opCtx()
		defer cancel()
		op, err := c.Start(ctx, key("run-2", input), in.Scope(), input, deadline)
		if err != nil || op.GetState() != final.GetState() {
			return fmt.Errorf("start after %s: %v %v", final.GetState(), op, err)
		}
		return nil
	})
	if final.GetState() == providerv1.OperationState_OPERATION_STATE_CANCELED && len(jobs()) != 0 {
		t.Fatal("a retried start restarted a canceled scan")
	}
	l.record("cancel", map[string]any{"operation": cancelID, "state": final.GetState().String()})

	// 5. The controller's own dispatch (task 4.1.2).
	l.scanDispatch(release, workerDNS, hostLeaf, ca, host)
}
