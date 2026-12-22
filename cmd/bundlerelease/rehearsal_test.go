package main

// TestReleaseRehearsalLinuxHardening rehearses the bundle-release workflow
// for konstapel-linux-hardening 0.1.0 and 0.2.0 without publishing anything
// (split-hardening-policy-validations task 3.3; docs/policy-bundles.md,
// "Release rehearsal"). It runs the workflow's own steps, in its order and
// with its tools, in the shared disposable environment of
// rehearsal_fixture_test.go: bundlerelease verify, scripts/bundles/package.sh
// from a detached worktree of the source commit, freeze (the pinned Kyverno
// CLI on the unpacked frozen layer), verify -package, tag, publish with the
// pinned Cosign CLI, and verify-release. The source repository holds a 0.1.0
// source commit (the retained released/0.1.0.json as the definition)
// followed by the 0.2.0 commit.
//
// It checks the provenance (SLSA predicate, builder, source commit,
// materials), the signatures through the consumer verifier's payload check,
// that both versions' digests are distinct and reproducible, that the
// documented 0.1.0 and 0.2.0 pins match what the pipeline builds, and that a
// retained 0.1.0 package still replays unchanged once 0.2.0 is published.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/baselinecheck"
	"github.com/backend-bunny/Konstapel/internal/bundle/content"
	"github.com/backend-bunny/Konstapel/internal/bundle/publish"
	"github.com/backend-bunny/Konstapel/internal/bundle/registry"
	"github.com/backend-bunny/Konstapel/internal/bundle/release"
)

const (
	rhName = "konstapel-linux-hardening"
	// rhBuilder is the official builder: the release workflow on main.
	rhBuilder = "https://github.com/backend-bunny/Konstapel/.github/workflows/bundle-release.yml@refs/heads/main"
	rhSource  = "https://github.com/backend-bunny/Konstapel"
	// The published 0.1.0 release: its tag's commit and that commit's time,
	// the two inputs package.sh takes from HEAD. docs/policy-bundles.md
	// records the resulting digests.
	rhPublishedCommit = "c8a4ec89df236ed3c50f1abcc7fc794f8fd3d5bc"
	rhPublishedTime   = "2026-11-13T18:49:47+01:00"
	rhUser, rhPass    = "rehearsal", "rehearsal-write-only"
	// rhBaseline is the named baseline of the format v2 0.2.0.
	rhBaseline = "nist-800-53-rev5-moderate"
)

func TestReleaseRehearsalLinuxHardening(t *testing.T) {
	r := newRehearsal(t, rhName)
	root, tmp, src, env := r.root, r.tmp, r.src, r.env

	// The 0.1.0 source commit, then the 0.2.0 commit on top of it.
	defPath := filepath.Join(src, "bundles", rhName, "definition.json")
	def020, err := os.ReadFile(defPath)
	if err != nil {
		t.Fatal(err)
	}
	def010, err := os.ReadFile(filepath.Join(src, "bundles", rhName, "released", "0.1.0.json"))
	if err != nil {
		t.Fatal(err)
	}
	rhWrite(t, defPath, def010)
	commit010 := r.commit("bundle: konstapel-linux-hardening 0.1.0 source", "2026-11-13T18:49:47+01:00")
	rhWrite(t, defPath, def020)
	commit020 := r.commit("bundle: konstapel-linux-hardening 0.2.0 source", "2026-11-27T12:00:00+01:00")
	r.push()
	r.useWorkflow(commit020)
	fetch := func(d string) *registry.Result {
		t.Helper()
		return r.fetch(rhName, d)
	}

	// 0.1.0 first, as released.
	v010 := r.release(rhName, "0.1.0", commit010)
	t.Logf("0.1.0: digest %s content %s", v010.digest, v010.content)

	// The retained 0.1.0 package: what an assessment freezes from the
	// verified registry bytes before 0.2.0 exists.
	before := fetch(v010.digest)
	retained := filepath.Join(tmp, "retained-0.1.0")
	var ver010 release.Verification
	rhReadJSON(t, v010.verification, &ver010)
	desc010, _, err := bundle.Unpack(before.Layer)
	if err != nil {
		t.Fatal(err)
	}
	id := bundle.FrozenIdentity{
		FrozenVersion: bundle.FrozenVersion, Name: rhName, Version: "0.1.0",
		Digests: bundle.Digests{Revision: commit010, Content: desc010.ContentDigest(), Archive: before.LayerDigest, OCI: v010.digest},
		Source:  desc010.Source, Receipt: *ver010.Receipt,
	}
	if _, err := bundle.WriteFrozen(retained, before.Manifest, before.Layer, id); err != nil {
		t.Fatal(err)
	}

	// Then 0.2.0, into the same repository.
	v020 := r.release(rhName, "0.2.0", commit020)
	t.Logf("0.2.0: digest %s content %s", v020.digest, v020.content)

	t.Run("provenance", func(t *testing.T) {
		for _, e := range []*rhEdition{v010, v020} {
			r.checkProvenance(t, e)
		}
	})

	t.Run("signatures", func(t *testing.T) {
		r.checkSignature(t, v010, v020)
		r.checkSignature(t, v020, v010)
	})

	t.Run("digests are distinct and reproducible", func(t *testing.T) {
		if v010.digest == v020.digest || v010.content == v020.content {
			t.Fatalf("0.1.0 %s/%s and 0.2.0 %s/%s are not distinct", v010.digest, v010.content, v020.digest, v020.content)
		}
		for _, e := range []*rhEdition{v010, v020} {
			r.checkReproducible(t, e)
		}
		if strings.Join(v010.checks, ",") == strings.Join(v020.checks, ",") {
			t.Errorf("0.1.0 and 0.2.0 ship the same checks %v", v010.checks)
		}
	})

	t.Run("documented pins", func(t *testing.T) {
		pb, err := os.ReadFile(filepath.Join(root, "docs", "policy-bundles.md"))
		if err != nil {
			t.Fatal(err)
		}
		// The published 0.1.0: the documented manifest digest is what the
		// pipeline's packaging step builds from the published tag's commit
		// and time, and its content digest is this run's 0.1.0 content.
		row := regexp.MustCompile("`" + rhName + "` 0\\.1\\.0 \\(source `([0-9a-f]{7,40})`, content `(sha256:[0-9a-f]{64})`\\) \\| `[^`@]+@(sha256:[0-9a-f]{64})`").FindSubmatch(pb)
		if row == nil {
			t.Fatal("docs/policy-bundles.md has no published konstapel-linux-hardening 0.1.0 row")
		}
		if !strings.HasPrefix(rhPublishedCommit, string(row[1])) || string(row[2]) != v010.content {
			t.Errorf("documented 0.1.0 source %s content %s; the pipeline built content %s", row[1], row[2], v010.content)
		}
		wt := filepath.Join(tmp, "source-1") // the 0.1.0 source worktree
		out := filepath.Join(tmp, "published-0.1.0")
		rhRun(t, wt, env, "go", "run", "-mod=readonly", "./cmd/bundlepack", "-root", ".", "-name", rhName, "-out", out,
			"-revision", rhPublishedCommit, "-time", rhPublishedTime)
		if got := rhTree(t, out, ""); !strings.Contains(got, "manifest "+string(row[3])) {
			t.Errorf("the published 0.1.0 inputs build %s, documented %s", got, row[3])
		}
		// 0.2.0 is unpublished: its manifest digest depends on the release
		// commit, so the docs pin its content digest and the example keeps a
		// placeholder digest until the verified release replaces it.
		m := regexp.MustCompile("0\\.2\\.0 release input: content digest `(sha256:[0-9a-f]{64})`").FindSubmatch(pb)
		if m == nil || string(m[1]) != v020.content {
			t.Errorf("docs/policy-bundles.md pins 0.2.0 content %q; the pipeline built %s", m, v020.content)
		}
		ex, err := os.ReadFile(filepath.Join(root, "docs", "examples", "bundles", "linux-hardening-0.2.0.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(ex, []byte("content digest "+v020.content)) {
			t.Errorf("the 0.2.0 example does not name the built content digest %s", v020.content)
		}
		pin := regexp.MustCompile(`(?m)^    digest: (sha256:[0-9a-f]{64})$`).FindSubmatch(ex)
		if pin == nil || string(pin[1]) != "sha256:"+strings.Repeat("0", 64) || string(pin[1]) == v010.digest {
			t.Errorf("the 0.2.0 example pins %q; until publication it must be the all-zero placeholder", pin)
		}
		var names []string
		for _, l := range regexp.MustCompile(`(?m)^    - name: (\S+)$`).FindAllSubmatch(ex, -1) {
			names = append(names, string(l[1]))
		}
		slices.Sort(names)
		if strings.Join(names, ",") != strings.Join(v020.checks, ",") {
			t.Errorf("the 0.2.0 example selects %v; the built 0.2.0 ships %v", names, v020.checks)
		}
	})

	// The 0.2.0 release inputs as a consumer reads them back anonymously
	// from the registry (expand-workload-policy-bundles task 1.3): every
	// copied file is its source at the release commit, the licenses,
	// provenance, upstream record, identity mapping and both component
	// definitions ship (format v2, under content/oscal/), the named baseline
	// verifies, the declared minimum controller is judged as documented,
	// every delivered policy is one single-validation
	// ValidatingPolicy without parameters, a PolicyException ships only as a
	// CLI test input, and the release commit carries the keyless official
	// rule the real workflow signs for.
	t.Run("0.2.0 release inputs", func(t *testing.T) {
		d, files, err := bundle.Unpack(fetch(v020.digest).Layer)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.VerifyPayload(files); err != nil {
			t.Fatal(err)
		}
		if d.Name != rhName || d.Version != "0.2.0" || d.ContentDigest() != v020.content || d.Source.Revision != commit020 {
			t.Fatalf("registry serves %s@%s content %s revision %s", d.Name, d.Version, d.ContentDigest(), d.Source.Revision)
		}
		rawDef := rhRun(t, r.src, r.env, "git", "cat-file", "blob", commit020+":bundles/"+rhName+"/definition.json")
		def, err := bundle.LoadDefinition([]byte(rawDef))
		if err != nil {
			t.Fatal(err)
		}
		from := map[string]string{}
		for _, in := range def.Include {
			if in.From != "" {
				from[in.To] = in.From
			}
		}
		roles := map[string]string{}
		for _, f := range d.Files {
			roles[f.Path] = f.Role
			if src, ok := from[f.Path]; ok {
				if want := rhRun(t, r.src, r.env, "git", "cat-file", "blob", commit020+":"+src); !bytes.Equal(files[f.Path].Data, []byte(want)) {
					t.Errorf("%s differs from %s at %s", f.Path, src, commit020)
				}
			}
		}
		for p, role := range map[string]string{
			"LICENSE": bundle.RoleLicense, "NOTICE": bundle.RoleLicense,
			"content/upstream/kyverno/LICENSE": bundle.RoleLicense, "content/upstream/nist/LICENSE.md": bundle.RoleLicense,
			"licenses/kyverno-LICENSE": bundle.RoleLicense, "licenses/nist-LICENSE.md": bundle.RoleLicense,
			"content/provenance.json": bundle.RoleProvenance,
			// Format v2: the OSCAL documents are under content/oscal/, and the
			// privileged mapping is the copy without Framework_Short_Name.
			"content/oscal/privileged-containers/component-definition.json": bundle.RoleComponentDefinition,
			"content/oscal/linux-hardening/split/component-definition.json": bundle.RoleComponentDefinition,
			"content/linux-hardening/split/variants.json":                   bundle.RoleUpstream,
			"content/linux-hardening/sources.json":                          bundle.RoleUpstream,
		} {
			if roles[p] != role {
				t.Errorf("%s is missing or has role %q, want %q", p, roles[p], role)
			}
		}
		// The vendored upstream originals are the recorded revision, under
		// Apache-2.0, with the recorded checksums.
		var sources struct {
			Repository string                              `json:"sourceRepository"`
			Revision   string                              `json:"sourceRevision"`
			License    struct{ SPDX, File, SHA256 string } `json:"license"`
			Checks     []struct {
				Check        string `json:"check"`
				PolicyFile   string `json:"policyFile"`
				PolicySHA256 string `json:"policySha256"`
			} `json:"checks"`
		}
		if err := json.Unmarshal(files["content/linux-hardening/sources.json"].Data, &sources); err != nil {
			t.Fatal(err)
		}
		if sources.Repository != "https://github.com/kyverno/policies" || len(sources.Revision) != 40 || sources.License.SPDX != "Apache-2.0" ||
			hexSum(files[sources.License.File].Data) != sources.License.SHA256 || len(sources.Checks) != 4 {
			t.Errorf("upstream record %s@%s license %+v, %d checks", sources.Repository, sources.Revision, sources.License, len(sources.Checks))
		}
		for _, s := range sources.Checks {
			if roles[s.PolicyFile] != bundle.RoleUpstream || hexSum(files[s.PolicyFile].Data) != s.PolicySHA256 {
				t.Errorf("upstream policy %s of %s: role %q, checksum differs from the record", s.PolicyFile, s.Check, roles[s.PolicyFile])
			}
		}
		// Compatibility as docs/policy-bundles.md "Minimum controller
		// release" states it: 0.2.0 is format v2 content (named baseline,
		// enable-independent-bundle-authoring 6.1), which 0.7.0 is the
		// first release to read.
		if d.Compatibility.Provider != content.DefaultProvider || d.Compatibility.Konstapel != "0.7.0" || !slices.Equal(d.Scope.OS, []string{"linux"}) {
			t.Errorf("compatibility %+v scope %+v", d.Compatibility, d.Scope)
		}
		for v, want := range map[string]bool{"0.1.0": false, "0.2.0-rc.1": false, "0.2.0": false, "0.6.0": false, "0.7.0-rc.1": false, "0.7.0": true, "0.8.0": true} {
			if got := (content.Compatibility{Controller: v}).Check(d); got.Compatible != want {
				t.Errorf("controller %s: %+v, want compatible=%v", v, got, want)
			}
		}
		if len(d.Policies) != len(v020.checks) {
			t.Errorf("%d policies for %d checks", len(d.Policies), len(v020.checks))
		}
		for _, p := range d.Policies {
			var pol struct {
				APIVersion string `json:"apiVersion"`
				Kind       string `json:"kind"`
				Spec       struct {
					Validations []json.RawMessage `json:"validations"`
				} `json:"spec"`
			}
			if err := yaml.Unmarshal(files[p.Path].Data, &pol); err != nil {
				t.Fatal(err)
			}
			if p.ParameterSchema != "" || len(p.Checks) != 1 || pol.APIVersion != "policies.kyverno.io/v1" || pol.Kind != "ValidatingPolicy" || len(pol.Spec.Validations) != 1 {
				t.Errorf("policy %s: %s %s, %d validations, %d checks, parameters %q", p.Name, pol.APIVersion, pol.Kind, len(pol.Spec.Validations), len(p.Checks), p.ParameterSchema)
			}
		}
		for p, f := range files {
			if bytes.Contains(f.Data, []byte("kind: PolicyException")) && roles[p] != bundle.RoleTest {
				t.Errorf("%s (role %q) holds a PolicyException outside the test fixtures", p, roles[p])
			}
		}
		// The named baseline verifies against its build-resolved catalog
		// and maps every check; the content declares no parameter contract.
		if d.Format != bundle.FormatV2 || len(d.Baselines) != 1 || d.Baselines[0].Name != rhBaseline || d.ParameterContract != "" {
			t.Fatalf("format %s, baselines %+v, parameter contract %q", d.Format, d.Baselines, d.ParameterContract)
		}
		verified, err := baselinecheck.Verify(d, files)
		if err != nil {
			t.Fatal(err)
		}
		if len(verified) != 1 || verified[0].Name != rhBaseline || !slices.Equal(verified[0].Policies, v020.checks) {
			t.Errorf("verified baselines %+v, want %s mapping %v", verified, rhBaseline, v020.checks)
		}
		var official struct {
			Sources []struct {
				Name, Repository string
				Publisher        struct {
					Type, Issuer, Identity string
					Provenance             struct{ SourceRepository, Builder string }
				}
			}
		}
		rawRules := rhRun(t, r.src, r.env, "git", "cat-file", "blob", commit020+":bundles/official-sources.yaml")
		if err := yaml.Unmarshal([]byte(rawRules), &official); err != nil {
			t.Fatal(err)
		}
		var rule int
		for _, s := range official.Sources {
			if s.Name != rhName {
				continue
			}
			rule++
			p := s.Publisher
			if s.Repository != "ghcr.io/backend-bunny/bundles/"+rhName || p.Type != "keyless" || p.Issuer != "https://token.actions.githubusercontent.com" ||
				p.Identity != rhBuilder || p.Provenance.Builder != rhBuilder || p.Provenance.SourceRepository != rhSource {
				t.Errorf("official rule %+v", s)
			}
		}
		if rule != 1 {
			t.Errorf("%d official rules name %s, want 1", rule, rhName)
		}
	})

	t.Run("retained 0.1.0 replays unchanged after 0.2.0", func(t *testing.T) {
		f, err := bundle.ReadFrozen(retained)
		if err != nil {
			t.Fatal(err)
		}
		var checks []string
		for _, p := range f.Descriptor.Policies {
			for _, ch := range p.Checks {
				checks = append(checks, ch.CheckID)
			}
		}
		slices.Sort(checks)
		if f.Identity.Digests.OCI != v010.digest || f.Descriptor.Version != "0.1.0" || f.Descriptor.ContentDigest() != v010.content ||
			strings.Join(checks, ",") != strings.Join(v010.checks, ",") || slices.Contains(checks, "restrict-added-capabilities") {
			t.Errorf("retained 0.1.0 reads as %s %s %v", f.Identity.Digests.OCI, f.Descriptor.ContentDigest(), checks)
		}
		// The registry still serves the same bytes for the 0.1.0 digest and
		// tag, and the release still verifies.
		after := fetch(v010.digest)
		if !bytes.Equal(after.Manifest, before.Manifest) || !bytes.Equal(after.Layer, before.Layer) {
			t.Error("the 0.1.0 digest serves other bytes once 0.2.0 is published")
		}
		if d := rhTagDigest(t, r.reg, "rehearsal/"+rhName, "0.1.0"); d != v010.digest {
			t.Errorf("tag 0.1.0 now names %s, want %s", d, v010.digest)
		}
		if _, err := r.bundlerelease(nil, "verify-release", "-name", rhName, "-digest", v010.digest, "-record", v010.record,
			"-sources", r.sources, "-public-key-file", r.pubFile, "-out", filepath.Join(tmp, "reverify-0.1.0.json")); err != nil {
			t.Error(err)
		}
		// Rerunning the 0.1.0 publication writes and signs nothing.
		again := r.must([]string{"BUNDLE_REGISTRY_USERNAME=" + rhUser, "BUNDLE_REGISTRY_PASSWORD=" + rhPass}, append([]string{
			"publish", "-name", rhName, "-commit", commit010, "-version", "0.1.0", "-package", v010.pkg,
			"-out", filepath.Join(tmp, "republish-0.1.0.json"),
			"-registry", r.prefix, "-sources", r.sources, "-signing", "key", "-key", filepath.Join(r.keyDir, "release.key"),
		}, r.workflow...)...)
		if again["outcome"] != string(publish.AlreadyPublished) || again["added"] != "" || again["digest"] != v010.digest {
			t.Errorf("republishing 0.1.0: %v", again)
		}
		// Substituting the 0.2.0 layer, or a 0.2.0 manifest, into the
		// retained package is refused, never read as 0.1.0.
		m020 := rhBlob(t, v020.pkg, v020.digest)
		for name, b := range map[string][]byte{bundle.FrozenManifest: m020, bundle.FrozenLayer: rhBlob(t, v020.pkg, rhLayer(t, m020))} {
			dir := filepath.Join(tmp, "substituted-"+filepath.Base(name))
			rhCopyDir(t, retained, dir)
			rhWrite(t, filepath.Join(dir, filepath.FromSlash(name)), b)
			if _, err := bundle.ReadFrozen(dir); err == nil {
				t.Errorf("a retained 0.1.0 package with the 0.2.0 %s read back", filepath.Base(name))
			}
		}
	})
}

// rhWriteAuth requires Basic credentials for every request that is not a
// read, as the official registry requires a token for writes only.
func rhWriteAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if u, p, ok := r.BasicAuth(); !ok || u != rhUser || p != rhPass {
				w.Header().Set("WWW-Authenticate", `Basic realm="rehearsal"`)
				http.Error(w, "authentication required", http.StatusUnauthorized)
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}

func rhRun(t *testing.T, dir string, env []string, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Env = dir, env
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s %s: %v\n%s%s", name, strings.Join(args, " "), err, out.String(), errOut.String())
	}
	return out.String()
}

func rhWrite(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func rhReadJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

// rhWithout drops variables with any of the prefixes.
func rhWithout(env []string, prefixes ...string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(kv string) bool {
		return slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(kv, p) })
	})
}

// rhKV parses the tool's key=value output.
func rhKV(out string) map[string]string {
	m := map[string]string{}
	for l := range strings.Lines(out) {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			m[k] = v
		}
	}
	return m
}

// rhCopyTracked copies root's tracked files, as they are in its working
// tree, to dst.
func rhCopyTracked(t *testing.T, root, dst string) {
	t.Helper()
	cmd := exec.Command("git", "-C", root, "ls-files", "-z", "--cached")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}
	for p := range strings.SplitSeq(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		from, to := filepath.Join(root, p), filepath.Join(dst, p)
		fi, err := os.Lstat(from)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
			t.Fatal(err)
		}
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			l, err := os.Readlink(from)
			if err == nil {
				err = os.Symlink(l, to)
			}
			if err != nil {
				t.Fatal(err)
			}
		case fi.Mode().IsRegular():
			b, err := os.ReadFile(from)
			if err == nil {
				err = os.WriteFile(to, b, fi.Mode().Perm())
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	}
}

func rhCopyDir(t *testing.T, from, to string) {
	t.Helper()
	if err := os.CopyFS(to, os.DirFS(from)); err != nil {
		t.Fatal(err)
	}
}

func rhFingerprint(t *testing.T, pubFile string) string {
	t.Helper()
	raw, err := os.ReadFile(pubFile)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		t.Fatal("no PEM public key")
	}
	sum := sha256.Sum256(blk.Bytes)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// rhBlob reads a blob of an OCI layout.
func rhBlob(t *testing.T, layout, digest string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(layout, "blobs", "sha256", strings.TrimPrefix(digest, "sha256:")))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func rhLayer(t *testing.T, manifest []byte) string {
	t.Helper()
	d, _, err := bundle.ValidateManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// rhTree summarizes an OCI layout: its manifest digest and every file's
// digest except skip.
func rhTree(t *testing.T, dir, skip string) string {
	t.Helper()
	idx, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var index struct {
		Manifests []struct{ Digest string } `json:"manifests"`
	}
	if err := json.Unmarshal(idx, &index); err != nil || len(index.Manifests) != 1 {
		t.Fatalf("%s/index.json: %v", dir, err)
	}
	lines := []string{"manifest " + index.Manifests[0].Digest}
	err = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if rel == skip {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		lines = append(lines, rel+" "+hex.EncodeToString(sum[:]))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(lines[1:])
	return strings.Join(lines, "\n")
}

// rhPayload returns the DSSE payload of the single proof of kind.
func rhPayload(t *testing.T, res *registry.Result, kind registry.ProofKind) []byte {
	t.Helper()
	var found [][]byte
	for _, p := range res.Proofs {
		if p.Kind != kind {
			continue
		}
		var b struct {
			DSSE struct {
				Payload string `json:"payload"`
			} `json:"dsseEnvelope"`
		}
		if err := json.Unmarshal(p.Bundle, &b); err != nil {
			t.Fatal(err)
		}
		raw, err := base64.StdEncoding.DecodeString(b.DSSE.Payload)
		if err != nil {
			t.Fatal(err)
		}
		found = append(found, raw)
	}
	if len(found) != 1 {
		t.Fatalf("%d %s proofs for %s", len(found), kind, res.Digest)
	}
	return found[0]
}

type rhStatementDoc struct {
	PredicateType string `json:"predicateType"`
	Subject       []struct {
		Digest map[string]string `json:"digest"`
	} `json:"subject"`
	Predicate struct {
		BuildDefinition struct {
			BuildType          string `json:"buildType"`
			ExternalParameters struct {
				Bundle struct{ Name, Version string }      `json:"bundle"`
				Source struct{ Repository, Commit string } `json:"source"`
			} `json:"externalParameters"`
			InternalParameters struct {
				Workflow *publish.Workflow `json:"workflow"`
			} `json:"internalParameters"`
			ResolvedDependencies []struct {
				Name   string            `json:"name"`
				URI    string            `json:"uri"`
				Digest map[string]string `json:"digest"`
			} `json:"resolvedDependencies"`
		} `json:"buildDefinition"`
		RunDetails struct {
			Builder struct {
				ID string `json:"id"`
			} `json:"builder"`
		} `json:"runDetails"`
	} `json:"predicate"`
}

// rhStatement decodes the in-toto statement of the provenance proof.
func rhStatement(t *testing.T, res *registry.Result, kind registry.ProofKind) rhStatementDoc {
	t.Helper()
	var st rhStatementDoc
	if err := json.Unmarshal(rhPayload(t, res, kind), &st); err != nil {
		t.Fatal(err)
	}
	return st
}

// rhTagDigest resolves a tag anonymously.
func rhTagDigest(t *testing.T, reg *httptest.Server, repo, tag string) string {
	t.Helper()
	req, _ := http.NewRequest(http.MethodHead, reg.URL+"/v2/"+repo+"/manifests/"+tag, nil)
	req.Header.Set("Accept", "application/vnd.oci.image.manifest.v1+json")
	resp, err := reg.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.Header.Get("Docker-Content-Digest")
}
