package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/go-hclog"
	"github.com/oscal-compass/compliance-to-policy-go/v2/plugin"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
)

// builtPlugins builds the konstapel-provider executable and writes the
// C2P plugin manifests with the jq programs of scripts/build.sh, as the
// image ships them, into one plugin directory.
func builtPlugins(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	jq, err := exec.LookPath("jq")
	if err != nil {
		t.Fatalf("jq (pinned in devbox.json) writes the plugin manifests: %v", err)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "konstapel-provider")
	build := exec.Command("go", "build", "-o", bin, "./cmd/konstapel-provider")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	raw, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	script, err := os.ReadFile(filepath.Join(root, "scripts", "build.sh"))
	if err != nil {
		t.Fatal(err)
	}
	written := 0
	for _, line := range strings.Split(string(script), "\n") {
		if !strings.HasPrefix(line, "jq -n ") || !strings.Contains(line, "> bin/c2p-") {
			continue
		}
		open, end := strings.Index(line, "'"), strings.LastIndex(line, "'")
		_, out, _ := strings.Cut(line, "> bin/")
		if open < 0 || end <= open {
			t.Fatalf("cannot read the jq program of %s", line)
		}
		cmd := exec.Command(jq, "-n", "--arg", "version", "test", "--arg", "hash", hex.EncodeToString(sum[:]), line[open+1:end])
		manifest, err := cmd.Output()
		if err != nil {
			t.Fatalf("jq for %s: %v", out, err)
		}
		if err := os.WriteFile(filepath.Join(dir, strings.TrimSpace(out)), manifest, 0o644); err != nil {
			t.Fatal(err)
		}
		written++
	}
	if written != 2 {
		t.Fatalf("scripts/build.sh writes %d plugin manifests, want the Kyverno and the konstapel-trivy one", written)
	}
	return dir
}

// The konstapel-trivy plugin manifest that ships with the Trivy package
// reader (task 3.14, task 5.2's analysis) serves conversion only. The
// pinned C2P-Go framework finds it for the konstapel-trivy validation
// component and starts the single konstapel-provider executable. Under it
// the plugin converts a supported Trivy package with the production
// registry, to the results of the in-process conversion, and refuses
// regeneration. Without a capture the framework refuses to configure it,
// and a prototype capture cannot render policy under it, because the
// entry gives none of the prototype's options. The package is a synthetic
// reader fixture, not evidence that real Trivy assessments are ready.
func TestTrivyPluginManifestConvertsOnly(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and starts the plugin")
	}
	ctx := context.Background()
	reg := trivyRunRegistry(t, nil)
	e := newTrivyEnv(t, reg, trivyOptions{})
	r, pkg := e.published(e.started())
	if pkg == "" {
		t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
	}
	capture := filepath.Join(pkg, collector.CaptureFile)

	dir := builtPlugins(t)
	manifests, err := plugin.FindPlugins(dir, dir, plugin.WithProviderIds([]plugin.ID{"konstapel-trivy"}), plugin.WithPluginType(plugin.PVPPluginName))
	if err != nil {
		t.Fatal(err)
	}
	m, ok := manifests["konstapel-trivy"]
	if !ok || len(manifests) != 1 {
		t.Fatalf("manifests %v", manifests)
	}
	if filepath.Base(m.ExecutablePath) != "konstapel-provider" || !strings.Contains(m.Description, "not supported") {
		t.Fatalf("manifest %+v", m)
	}
	if b, _ := json.Marshal(m.Configuration); string(b) != `[{"name":"capture","description":"","required":true}]` {
		t.Fatalf("configuration %s, want only the required capture", b)
	}
	if _, err := m.ResolveOptions(map[string]string{}, hclog.NewNullLogger()); err == nil {
		t.Fatal("the framework configures the konstapel-trivy plugin without a capture")
	}
	t.Cleanup(plugin.Cleanup)
	start := func(t *testing.T, selections map[string]string) error {
		t.Helper()
		opts, err := m.ResolveOptions(selections, hclog.NewNullLogger())
		if err != nil {
			return err
		}
		p, err := plugin.NewPolicyPlugin(m, plugin.ClientFactory(hclog.NewNullLogger()))
		if err != nil {
			t.Fatal(err)
		}
		return p.Configure(ctx, opts)
	}

	t.Run("converts a Trivy package", func(t *testing.T) {
		opts, err := m.ResolveOptions(map[string]string{"capture": capture, "root": "/", "output": t.TempDir()}, hclog.NewNullLogger())
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := opts["root"]; ok || len(opts) != 1 {
			t.Fatalf("options %v pass more than the capture", opts)
		}
		p, err := plugin.NewPolicyPlugin(m, plugin.ClientFactory(hclog.NewNullLogger()))
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Configure(ctx, opts); err != nil {
			t.Fatal(err)
		}
		got, err := p.GetResults(ctx, trivyPolicy())
		if err != nil {
			t.Fatal(err)
		}
		in := &c2p.Provider{}
		if err := in.Configure(ctx, map[string]string{"capture": capture}); err != nil {
			t.Fatal(err)
		}
		want, err := in.GetResults(ctx, trivyPolicy())
		if err != nil {
			t.Fatal(err)
		}
		gs, ws := converted(t, got), converted(t, want)
		if len(gs) == 0 || len(gs) != len(ws) {
			t.Fatalf("%d converted subjects, want %d", len(gs), len(ws))
		}
		for k, w := range ws {
			if g := gs[k]; g.Result != w.Result || g.State != w.State || g.Outcome != w.Outcome || g.Reason != w.Reason {
				t.Fatalf("%s: plugin %+v, in process %+v", k, g, w)
			}
		}
		if err := p.Generate(ctx, trivyPolicy()); err == nil || !strings.Contains(err.Error(), "never regenerated") {
			t.Fatalf("the konstapel-trivy plugin regenerated a frozen package: %v", err)
		}
	})
	t.Run("renders no policy", func(t *testing.T) {
		root, _ := filepath.Abs("../..")
		if err := start(t, map[string]string{"capture": filepath.Join(root, "testdata", "capture.json"), "root": root, "output": t.TempDir(),
			"namespace": "konstapel-acceptance", "owner": assessment.ProviderID}); err == nil || !strings.Contains(err.Error(), "missing provider configuration") {
			t.Fatalf("the konstapel-trivy plugin configured the policy-rendering prototype: %v", err)
		}
	})
}
