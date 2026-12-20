package main

// Evidence output failures through the built entry points: when standard
// output is a closed pipe, the process exits with status 1 (not a SIGPIPE
// death) and reports the failure on standard error. A completed operation is
// neither retried nor undone.

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"context"
	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/attachments"
)

// runClosedStdout runs argv with a standard output whose reader is closed.
func (e *entryPoints) runClosedStdout(t *testing.T, argv []string, env ...string) (code int, signaled bool, stderr string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append([]string{"PATH=" + e.bin, "HOME=" + t.TempDir(), "TMPDIR=" + t.TempDir()}, env...)
	var errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = w, &errOut
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	w.Close()
	err = cmd.Wait()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return 0, false, errOut.String()
	case errors.As(err, &exitErr):
		return exitErr.ExitCode(), !exitErr.Exited(), errOut.String()
	}
	t.Fatalf("%v: %v", argv, err)
	return
}

func TestEvidenceClosedStdout(t *testing.T) {
	if testing.Short() {
		t.Skip("builds both programs")
	}
	e := buildEntryPoints(t)
	for i := range e.invokers {
		inv := e.invokers[i]
		t.Run(inv.name, func(t *testing.T) {
			dir := t.TempDir()
			w := newEvidenceWorld(t, dir)
			other := newAPIServer(t, &authorizer{roles: w.api.authz.roles}, previewWorld(t), w.att)
			kc := writeKubeconfig(t, filepath.Join(dir, "kubeconfig"), w.api.srv, other.srv, "reader")
			p := func(name string) string { return filepath.Join(dir, name) }
			manifest := strings.Replace(attachmentManifest, "name: dc-north-2026", "name: dc-north-registered", 1)
			if err := os.WriteFile(p("registered.yaml"), []byte(manifest), 0o600); err != nil {
				t.Fatal(err)
			}
			transfer := func(op, token string, extra ...string) []string {
				return append([]string{"evidence", op, "dc-north-2026", "--uid", w.uid, "--server", w.service.URL, "--ca-file", p("ca.crt"), "--token-file", p(token), "--kubeconfig", kc}, extra...)
			}
			run := func(what string, args []string, wantStderr ...string) (creates, service int) {
				t.Helper()
				w.api.take()
				w.takeReceived()
				code, signaled, stderr := e.runClosedStdout(t, inv.argv(args...))
				if signaled || code != 1 {
					t.Fatalf("%s: exit %d (signaled %v), want exit status 1; stderr %q", what, code, signaled, stderr)
				}
				for _, s := range wantStderr {
					if !strings.Contains(stderr, s) {
						t.Fatalf("%s: stderr %q lacks %q", what, stderr, s)
					}
				}
				for _, r := range w.api.take() {
					if r.Verb == "create" && !strings.Contains(r.Query, "dryRun") {
						creates++
					}
				}
				return creates, len(w.takeReceived())
			}
			for _, o := range []string{"json", "text"} {
				run("status "+o, []string{"evidence", "status", "dc-north-2026", "-o", o, "--kubeconfig", kc}, "output could not be written")
			}
			run("dry run", []string{"evidence", "register", "-f", p("registered.yaml"), "--document", p("doc.pdf"), "--dry-run", "--kubeconfig", kc, "--context", "registrar"},
				"dry run", "completed", "output could not be written")
			var list v1alpha1.EvidenceAttachmentList
			if w.att.List(context.Background(), &list) != nil || len(list.Items) != 1 {
				t.Fatalf("dry run changed the records: %d", len(list.Items))
			}
			if c, _ := run("register", []string{"evidence", "register", "-f", p("registered.yaml"), "--document", p("doc.pdf"), "--kubeconfig", kc, "--context", "registrar"},
				"was registered", "but its output could not be written"); c != 1 {
				t.Fatalf("register sent %d create requests, want 1 (no retry)", c)
			}
			if err := w.att.List(context.Background(), &list); err != nil || len(list.Items) != 2 {
				t.Fatalf("register left %d records, want the seeded one and one new record (%v)", len(list.Items), err)
			}
			a := &v1alpha1.EvidenceAttachment{}
			if err := w.att.Get(context.Background(), client.ObjectKey{Name: "dc-north-registered"}, a); err != nil {
				t.Fatalf("the registration was undone: %v", err)
			}

			ref := attachments.Ref{ClusterID: "kube-system:cluster-1", UID: w.uid}
			if _, n := run("upload", transfer("upload", "uploader.token", "--file", p("doc.pdf")), "was committed", "but its output could not be written"); n != 1 {
				t.Fatalf("upload sent %d service requests, want 1", n)
			}
			if n := w.store.Attempts(ref); n != 1 {
				t.Fatalf("upload reached storage %d times, want 1 (no retry)", n)
			}
			w.recordCommitment(t)
			out := p("copy.pdf")
			if _, n := run("download", transfer("download", "auditor.token", "--output", out), "completed", "was written", "but its output could not be written"); n != 1 {
				t.Fatalf("download sent %d service requests, want 1", n)
			}
			if got, _ := os.ReadFile(out); !bytes.Equal(got, w.doc) {
				t.Fatal("the downloaded file was removed or changed")
			}
		})
	}
}
