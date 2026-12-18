package main

// Credential selection without a usable caller kubeconfig. Evidence loads
// the kubeconfig with client-go deferred loading, which can fall back to the
// in-cluster ServiceAccount. Preview and status never fall back. An
// explicit but invalid selection fails in every command before any request.
// client-go reads the ServiceAccount files from a fixed path under
// /var/run/secrets, so a test cannot supply them: the fallback that succeeds
// is not testable here. These tests cover what is observable.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCredentialSelection(t *testing.T) {
	if testing.Short() {
		t.Skip("builds both programs")
	}
	if _, err := os.Stat("/var/run/secrets/kubernetes.io/serviceaccount/token"); err == nil {
		t.Skip("this host has a ServiceAccount token, so the absent-kubeconfig case is not observable")
	}
	e := buildEntryPoints(t)
	lab := newAPIServer(t, newAuthorizer(t), previewWorld(t), nil)
	other := newAPIServer(t, &authorizer{}, previewWorld(t), nil)
	dir := t.TempDir()
	kc := writeKubeconfig(t, filepath.Join(dir, "kubeconfig"), lab.srv, other.srv, "previewer")
	garbage := filepath.Join(dir, "garbage")
	if err := os.WriteFile(garbage, []byte("{not: [a kubeconfig"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")
	port := lab.srv.URL[strings.LastIndex(lab.srv.URL, ":")+1:]
	// Any in-cluster attempt would point at the lab server.
	inCluster := []string{"KUBERNETES_SERVICE_HOST=127.0.0.1", "KUBERNETES_SERVICE_PORT=" + port}

	commands := []struct {
		name string
		args []string
	}{
		{"preview", []string{"preview", "-f", "../../testdata/preview/cli/unchanged.yaml", "--content-root", "../../content", "--format", "json"}},
		{"status", []string{"status"}},
		{"evidence", []string{"evidence", "status", "dc-north-2026"}},
	}
	cases := []struct {
		name  string
		args  []string
		env   []string
		wants map[string]string // command -> text in the output
	}{
		{name: "explicit missing kubeconfig", args: []string{"--kubeconfig", missing}, env: append([]string{"KUBECONFIG=" + kc}, inCluster...),
			wants: map[string]string{"preview": "kubeconfig", "status": "kubeconfig:", "evidence": "kubeconfig:"}},
		{name: "explicit invalid kubeconfig", args: []string{"--kubeconfig", garbage}, env: append([]string{"KUBECONFIG=" + kc}, inCluster...),
			wants: map[string]string{"preview": "kubeconfig", "status": "kubeconfig:", "evidence": "kubeconfig:"}},
		{name: "explicit unknown context", args: []string{"--kubeconfig", kc, "--context", "absent"}, env: inCluster,
			wants: map[string]string{"preview": "absent", "status": "kubeconfig:", "evidence": "kubeconfig:"}},
		{name: "unknown context from KUBECONFIG", args: []string{"--context", "absent"}, env: append([]string{"KUBECONFIG=" + kc}, inCluster...),
			wants: map[string]string{"preview": "absent", "status": "kubeconfig:", "evidence": "kubeconfig:"}},
		{name: "invalid KUBECONFIG", env: append([]string{"KUBECONFIG=" + garbage}, inCluster...),
			wants: map[string]string{"preview": "kubeconfig", "status": "kubeconfig:", "evidence": "kubeconfig:"}},
		// Without the ServiceAccount files the deferred loader of evidence
		// finds no configuration. Preview and status have no loader fallback
		// at all: they report that no context is selected even with the
		// in-cluster environment variables set.
		{name: "no kubeconfig", env: inCluster,
			wants: map[string]string{"preview": "no context selected and no current context", "status": "no context selected and no current context", "evidence": "no configuration has been provided"}},
	}
	for _, tc := range cases {
		for _, cmd := range commands {
			t.Run(tc.name+"/"+cmd.name, func(t *testing.T) {
				var first *result
				for _, inv := range e.invokers {
					res := e.run(t, inv.argv(append(append([]string{}, cmd.args...), tc.args...)...), tc.env...)
					if reqs, o := lab.take(), other.take(); len(reqs)+len(o) != 0 {
						t.Errorf("%s: requests were sent: %v %v", inv.name, reqs, o)
					}
					if res.code == 0 {
						t.Errorf("%s: exit 0, want a failure", inv.name)
					}
					if !strings.Contains(res.stdout+res.stderr, tc.wants[cmd.name]) {
						t.Errorf("%s: output lacks %q", inv.name, tc.wants[cmd.name])
					}
					if first != nil && (unify(res.stdout) != unify(first.stdout) || unify(res.stderr) != unify(first.stderr) || res.code != first.code) {
						t.Errorf("%s differs from %s", inv.name, e.invokers[0].name)
					}
					first = &res
				}
			})
		}
	}
}
