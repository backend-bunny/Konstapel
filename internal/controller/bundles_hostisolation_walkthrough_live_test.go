//go:build live

package controller

// TestLiveBundlesHostIsolationWalkthrough (bundles acceptance group) runs
// the host-isolation Audit-to-Deny walkthrough
// (docs/integration/host-isolation-walkthrough.md;
// expand-workload-policy-bundles task 2.4) as written.
//
// konstapel-host-isolation is built from this checkout, signed with a
// per-run in-memory key and served from a disposable TLS registry through
// the production verifier (hiPublish, as in
// TestLiveBundlesHostIsolationMatrix). The controller runs in process at
// the bundle's minimum controller version, with assessments that publish to
// the test S3 store. Every marked command block
// of the page runs once, in page order, with bash from the repository root,
// after the page's variables block and with DIGEST set to the disposable
// build; each documented output must equal the real standard output. The
// page's kubectl reaches the disposable cluster only.
//
// Between the blocks the test checks what the page cannot print: the
// delivered policies are the mode's rendering of the pinned digest and are
// owned by the binding; before the Deny and the rollback checks it waits
// until Kyverno enforces the new mode, as the page tells the reader to do;
// after the removal no policy of the binding remains. The page itself
// proves the explicit targeting (a platform namespace is reported only
// while it is selected, and admits host access in Deny when it is not),
// the reviewed evidence before Deny, the denial of exactly the failing
// check, the rollback and that no exception is enabled.

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

const (
	hwBinding  = "host-isolation"
	hwTeam     = "hostiso-team"
	hwPlatform = "hostiso-platform"
)

// hwHostPortPod is a Pod with the host port 8080 in the team namespace, as
// the page's host_port_pod prints it.
func hwHostPortPod() *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: hwTeam, Name: "debug"},
		Spec: corev1.PodSpec{NodeSelector: map[string]string{"walkthrough.konstapel.dev/no-node": "true"},
			Containers: []corev1.Container{{Name: "debug", Image: "registry.k8s.io/pause:3.10",
				Ports: []corev1.ContainerPort{{ContainerPort: 8080, HostPort: 8080}}}}}}
}

func TestLiveBundlesHostIsolationWalkthrough(t *testing.T) {
	l := newLive(t)
	l.installCRDs()
	s := newBAScenario(l)
	root, _ := filepath.Abs("../..")
	pub := startS3(t, l)
	ConfigureAssessments(AssessmentRuntime{Publisher: pub, StagingDir: t.TempDir(), ContentRoot: root, Poll: 3 * time.Second, PublishTimeout: time.Minute, Workers: 2,
		Ready: func(ctx context.Context) error { _, err := pub.Ready(ctx); return err }})
	t.Cleanup(func() { ConfigureAssessments(AssessmentRuntime{}) })

	hi := hiPublish(t, l, s, "konstapel-bundles-hostiso-walk")
	// The page's profile selects liveBaseline, and the page requires the
	// controller 0.7.0 or later.
	if hi.konstapel != "0.7.0" || hi.baseline != liveBaseline {
		t.Fatalf("the bundle declares the minimum controller %s and the profile baseline %q, want 0.7.0 and %s (the page's)", hi.konstapel, hi.baseline, liveBaseline)
	}
	stop := l.startBundleManagerAt(hi.namespace, t.TempDir(), hi.konstapel)
	// The page's own resources: its cleanup block removes them; on a
	// failure, the teardown does, and verifyClean checks they are gone.
	s.namespaces = append(s.namespaces, hwTeam, hwPlatform)
	s.bindings = append(s.bindings, hwBinding)
	s.profiles = append(s.profiles, hwBinding)
	t.Cleanup(func() { s.teardown(); stop() })

	blocks, _ := readMarkedBlocks(t, hostWalkthroughDoc, hostWalkthroughMarker)
	byName := map[string]walkthroughBlock{}
	for _, b := range blocks {
		byName[b.name] = b
	}
	vars := byName["variables"].script
	env := append(os.Environ(), "DIGEST="+hi.digest)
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
			t.Fatalf("walkthrough block %s: %v\n%s\n%s", name, err, stdout.String(), stderr.String())
		}
		if b.output != "" && strings.TrimSpace(stdout.String()) != strings.TrimSpace(b.output) {
			t.Fatalf("walkthrough block %s printed\n%s\nthe page shows\n%s\nstderr:\n%s", name, stdout.String(), b.output, stderr.String())
		}
		l.record("walkthrough "+name, map[string]any{"stdout": stdout.String(), "stderr": stderr.String(), "seconds": time.Since(start).Seconds()})
	}
	// enforced waits until Kyverno's decision on the host-port Pod in the
	// team namespace matches the mode, as the page tells the reader to wait.
	enforced := func(deny bool) {
		t.Helper()
		l.eventually("Kyverno applies the binding's mode in "+hwTeam, func() (bool, string) {
			err := l.c.Create(l.ctx, hwHostPortPod(), client.DryRunAll)
			if deny {
				return err != nil && strings.Contains(err.Error(), "konstapel-disallow-host-ports-"), "admitted or other error: " + errString(err)
			}
			return err == nil, errString(err)
		})
	}

	run("variables")
	run("namespaces")
	run("audit")
	audit := l.hmDelivered(hwBinding, hiBundle, hi.digest, v1alpha1.ModeAudit, hi.checks)
	run("audit-admits")
	run("audit-run")
	run("platform")
	run("platform-remove")
	run("remediate")
	run("deny")
	deny := l.hmDelivered(hwBinding, hiBundle, hi.digest, v1alpha1.ModeDeny, hi.checks)
	enforced(true)
	run("deny-check")
	run("rollback")
	l.hmDelivered(hwBinding, hiBundle, hi.digest, v1alpha1.ModeAudit, hi.checks)
	enforced(false)
	run("rollback-check")
	run("remove")
	if left := l.policiesFor(hwBinding); len(left) != 0 {
		t.Fatalf("policies of the removed binding remain: %v", left)
	}
	run("cleanup")
	if strings.Join(ran, ",") != strings.Join(hostWalkthroughSteps, ",") {
		t.Fatalf("ran %v, want every documented block once, in order: %v", ran, hostWalkthroughSteps)
	}
	l.record("walkthrough", map[string]any{"bundle": hiBundle, "digest": hi.digest, "content": hi.content, "audit": audit, "deny": deny})
}
