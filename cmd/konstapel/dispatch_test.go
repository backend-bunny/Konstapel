package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/usercmd"
)

// Regression tests of the user-command extraction (add-kubectl-plugin task
// 1.1): the standalone CLI runs preview, evidence and replay through the
// shared internal/usercmd package with unchanged exit statuses, output and
// signal handling.

// TestUserCommandsDelegateToTheSharedPackage: for each user command, the
// standalone dispatch and a direct call of the shared command with the same
// Env give the same exit status, stdout and stderr; the exit statuses are
// the documented ones, including output (write) errors.
func TestUserCommandsDelegateToTheSharedPackage(t *testing.T) {
	f := newFakeCluster(t)
	kc := f.kubeconfig(t)
	frozen, earlier := replayPackage(t, true), replayPackage(t, false)
	absent := filepath.Join(t.TempDir(), "absent")
	previewArgs := func(extra ...string) []string {
		return append(append([]string{"preview"}, base(kc)...), extra...)
	}
	for _, tc := range []struct {
		name      string
		args      []string
		setup     func()
		badStdout bool
		code      int
		stdout    string
		stderr    string
	}{
		{name: "preview complete", args: previewArgs("-f", fixture("proposed.yaml")), code: usercmd.ExitPreviewOK, stdout: "Result: complete"},
		{name: "preview impact gate", args: previewArgs("-f", fixture("proposed.yaml"), "--fail-on-impact"), code: usercmd.ExitPreviewImpact, stderr: "--fail-on-impact"},
		{name: "preview incomplete", args: previewArgs("-f", fixture("proposed.yaml"), "--fail-on-impact", "--format", "json"),
			setup: func() { f.deny[pathBindings] = true }, code: usercmd.ExitPreviewFailed, stdout: "access-denied", stderr: "incomplete"},
		{name: "preview help", args: []string{"preview", "-h"}, code: usercmd.ExitPreviewOK, stdout: "Usage: konstapel preview"},
		{name: "preview flag error", args: []string{"preview", "--bogus"}, code: usercmd.ExitPreviewFailed, stderr: "flag provided but not defined"},
		{name: "preview write error", args: previewArgs("-f", fixture("proposed.yaml"), "--fail-on-impact"), badStdout: true,
			code: usercmd.ExitPreviewFailed, stderr: "writing the report"},
		{name: "replay recomputed", args: []string{"replay", "--package", frozen}, code: usercmd.ExitReplayRecomputed, stdout: `"Recomputed"`},
		{name: "replay unavailable", args: []string{"replay", "--package", earlier}, code: usercmd.ExitReplayUnavailable, stdout: `"Unavailable"`},
		{name: "replay unreadable", args: []string{"replay", "--package", t.TempDir()}, code: usercmd.ExitReplayFailed},
		{name: "replay without package", args: []string{"replay"}, code: usercmd.ExitReplayFailed, stderr: "Usage: konstapel replay"},
		{name: "replay help", args: []string{"replay", "-h"}, code: usercmd.ExitReplayFailed, stderr: "Usage: konstapel replay"},
		{name: "replay positional", args: []string{"replay", "--package", frozen, "extra"}, code: usercmd.ExitReplayFailed, stderr: "Usage: konstapel replay"},
		{name: "replay write error, recomputed", args: []string{"replay", "--package", frozen}, badStdout: true, code: usercmd.ExitReplayFailed, stderr: "broken pipe"},
		{name: "replay write error, unavailable", args: []string{"replay", "--package", earlier}, badStdout: true, code: usercmd.ExitReplayFailed, stderr: "broken pipe"},
		{name: "evidence without command", args: []string{"evidence"}, code: 1, stderr: "a command is required"},
		{name: "evidence help", args: []string{"evidence", "help"}, code: 0, stderr: "usage: konstapel evidence"},
		{name: "evidence unknown", args: []string{"evidence", "bogus"}, code: 1, stderr: `unknown evidence command "bogus"`},
		{name: "evidence kubeconfig", args: []string{"evidence", "status", "dc-north", "--kubeconfig", absent}, code: 1, stderr: "kubeconfig"},
		{name: "status help", args: []string{"status", "help"}, code: 0, stderr: "usage: konstapel status"},
		{name: "status without name", args: []string{"status", "binding"}, code: 1, stderr: "status binding needs a NAME"},
		{name: "status kubeconfig", args: []string{"status", "run", "run-1", "--kubeconfig", absent}, code: 1, stderr: "kubeconfig"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := func(direct bool) (int, string, string) {
				noOtherStartup(t)
				f.mu.Lock()
				f.deny = map[string]bool{}
				if tc.setup != nil {
					tc.setup()
				}
				f.mu.Unlock()
				var out bytes.Buffer
				var stdout io.Writer = &out
				if tc.badStdout {
					stdout = failingWriter{}
				}
				var errOut bytes.Buffer
				if !direct {
					return dispatch(context.Background(), tc.args, nil, stdout, &errOut), out.String(), errOut.String()
				}
				cmd, ok := usercmd.Lookup(tc.args[0])
				if !ok {
					t.Fatalf("%s is not a shared user command", tc.args[0])
				}
				env := usercmd.Env{Stdout: stdout, Stderr: &errOut, Version: version, Now: previewNow}
				return cmd(context.Background(), env, tc.args[1:]), out.String(), errOut.String()
			}
			code, stdout, stderr := run(false)
			if code != tc.code || !strings.Contains(stdout, tc.stdout) || !strings.Contains(stderr, tc.stderr) {
				t.Fatalf("exit %d, want %d\nstdout: %s\nstderr: %s", code, tc.code, stdout, stderr)
			}
			if tc.badStdout && stdout != "" {
				t.Fatalf("a failed write left output %q", stdout)
			}
			dcode, dstdout, dstderr := run(true)
			if dcode != code || dstdout != stdout || dstderr != stderr {
				t.Fatalf("the shared command differs from the standalone dispatch:\nexit %d / %d\nstdout %q\n%q\nstderr %q\n%q", code, dcode, stdout, dstdout, stderr, dstderr)
			}
		})
	}
}

// TestUserCommandSurface: exactly preview, evidence, replay and status are
// shared; service and prototype commands remain standalone-only.
func TestUserCommandSurface(t *testing.T) {
	for _, name := range []string{"preview", "evidence", "replay", "status"} {
		if _, ok := usercmd.Lookup(name); !ok {
			t.Errorf("%s is not a shared user command", name)
		}
	}
	for _, name := range []string{"controller", "download-server", "generate", "deliver", "convert", "acceptance", "validate", "", "bogus"} {
		if _, ok := usercmd.Lookup(name); ok {
			t.Errorf("%q is a shared user command", name)
		}
	}
}

// TestPreviewSignalsProcessBoundary runs the real main: SIGINT and SIGTERM
// during the observation end the preview with an incomplete report and exit
// status 1, not a signal death.
func TestPreviewSignalsProcessBoundary(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			f := newFakeCluster(t)
			f.delay[pathBindings] = time.Minute
			cmd := exec.Command(exe, append(append([]string{"preview"}, base(f.kubeconfig(t))...), "-f", fixture("proposed.yaml"), "--format", "json")...)
			cmd.Env = append(os.Environ(), "KONSTAPEL_TEST_MAIN=1")
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			// Signal once the delayed bindings read is in flight.
			deadline := time.Now().Add(30 * time.Second)
			for !strings.Contains(strings.Join(f.recorded(), "\n"), "GET "+pathBindings) {
				if time.Now().After(deadline) {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
					t.Fatalf("the preview did not reach the bindings read; stderr %s", stderr.String())
				}
				time.Sleep(10 * time.Millisecond)
			}
			if err := cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			err := cmd.Wait()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || !exitErr.Exited() || exitErr.ExitCode() != usercmd.ExitPreviewFailed {
				t.Fatalf("%v: %v (stderr %s)", sig, err, stderr.String())
			}
			r := decodeReport(t, stdout.String())
			if r.Complete || !strings.Contains(stderr.String(), "incomplete") || !strings.Contains(stdout.String(), "canceled") {
				t.Fatalf("%v: complete %t errors %v stderr %s", sig, r.Complete, codes(r.Errors), stderr.String())
			}
		})
	}
}

// `konstapel evidence` is dispatched before the C2P provider is started:
// with no provider manifest present, the command still reaches its own
// kubeconfig handling.
func TestEvidenceStartsNoProviderOrDelivery(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir) // bin/c2p-konstapel-kyverno-manifest.json does not exist here
	var out, errOut bytes.Buffer
	code := dispatch(context.Background(), []string{"evidence", "status", "dc-north", "--kubeconfig", filepath.Join(dir, "absent")}, nil, &out, &errOut)
	if msg := errOut.String(); code != 1 || !strings.Contains(msg, "kubeconfig") || strings.Contains(msg, "manifest") || strings.Contains(msg, "provider") {
		t.Fatalf("evidence dispatch: exit %d %s", code, msg)
	}
}

// TestVersionCommand: "version" and "--version" print the shared version
// text without any startup, the same text as kubectl-konstapel.
func TestVersionCommand(t *testing.T) {
	noOtherStartup(t)
	want := usercmd.VersionText(usercmd.Env{Version: version})
	for _, arg := range []string{"version", "--version"} {
		var out, errOut bytes.Buffer
		if code := dispatch(context.Background(), []string{arg}, nil, &out, &errOut); code != 0 || out.String() != want || errOut.Len() != 0 {
			t.Errorf("%s: exit %d stdout %q stderr %q", arg, code, out.String(), errOut.String())
		}
	}
}

// TestRootHelpAndUnknownCommandsStartNothing (add-kubectl-plugin task 5.2):
// root help and unknown commands are answered by the command tree of
// internal/cli and never reach the service or prototype startup. Before
// the tree, these arguments went to the prototype path, which loads the
// repository content and starts the C2P provider. The test runs in the
// repository root, where that path would reach the provider startup.
func TestRootHelpAndUnknownCommandsStartNothing(t *testing.T) {
	t.Chdir("../..")
	for _, tc := range []struct {
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{[]string{"-h"}, 0, "Usage: konstapel <command> [flags]", ""},
		{[]string{"--help"}, 0, "Service and prototype commands:", ""},
		{[]string{"help", "controller"}, 0, "  download-server", ""},
		{[]string{"bogus"}, 1, "", `konstapel: unknown command "bogus"`},
		{[]string{"--bogus", "generate"}, 1, "", `konstapel: unknown command "--bogus"`},
		// Task 5.4: the completion command prints a script and starts
		// nothing either.
		{[]string{"completion", "bash"}, 0, "__start_konstapel", ""},
		{[]string{"completion", "fish"}, 1, "", "konstapel completion: name one shell"},
		// enable-independent-bundle-authoring task 1.3: the authoring
		// commands are in the standalone tree.
		{[]string{"-h"}, 0, "Bundle authoring commands:\n  bundle", ""},
		{[]string{"bundle", "-h"}, 0, "init      create a bundle project", ""},
		{[]string{"bundle", "bogus"}, 1, "", `konstapel bundle: unknown command "bogus"`},
	} {
		noOtherStartup(t)
		var out, errOut bytes.Buffer
		code := dispatch(context.Background(), tc.args, nil, &out, &errOut)
		if code != tc.code || !strings.Contains(out.String(), tc.stdout) || !strings.Contains(errOut.String(), tc.stderr) {
			t.Errorf("%q: exit %d stdout %q stderr %q", tc.args, code, out.String(), errOut.String())
		}
	}
}
