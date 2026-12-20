package usercmd

import (
	"context"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestProcessSignals: preview and evidence ignore SIGPIPE (a closed stdout is
// a write error, exit 1). Only preview is canceled by SIGINT or SIGTERM;
// every other command gets its parent context and the
// default signal dispositions.
func TestProcessSignals(t *testing.T) {
	t.Cleanup(func() { signal.Reset(syscall.SIGPIPE) })
	parent := context.Background()
	for _, name := range []string{"replay", "controller", ""} {
		ctx, stop := ProcessSignals(parent, name)
		if ctx != parent {
			t.Errorf("%q: the context is not the parent", name)
		}
		stop()
		if signal.Ignored(syscall.SIGPIPE) {
			t.Fatalf("%q ignores SIGPIPE", name)
		}
	}
	ctx, stop := ProcessSignals(parent, "evidence")
	if ctx != parent || !signal.Ignored(syscall.SIGPIPE) {
		t.Error("evidence must keep its parent context and ignore SIGPIPE")
	}
	stop()
	signal.Reset(syscall.SIGPIPE)
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		ctx, stop := ProcessSignals(parent, "preview")
		if !signal.Ignored(syscall.SIGPIPE) {
			t.Fatal("preview does not ignore SIGPIPE")
		}
		if err := syscall.Kill(syscall.Getpid(), sig); err != nil {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
			t.Fatalf("%v did not cancel the preview", sig)
		}
		stop()
	}
}

// TestNoServiceStartup: the shared package cannot reach the controller
// manager, leader election, the metrics server or the observability
// startup, so an entry point that dispatches only user commands does not
// link them through this package.
func TestNoServiceStartup(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, dep := range strings.Fields(string(out)) {
		for _, banned := range []string{"/internal/controller", "/internal/observability", "controller-runtime/pkg/manager", "controller-runtime/pkg/leaderelection", "controller-runtime/pkg/metrics/server"} {
			if strings.HasSuffix(dep, banned) || strings.Contains(dep, banned+"/") {
				t.Errorf("internal/usercmd depends on %s", dep)
			}
		}
	}
}
