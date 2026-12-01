package main

// TestReleaseRehearsalLinuxHardening rehearses the bundle-release workflow
// for konstapel-linux-hardening 0.1.0 and 0.2.0 without publishing anything
// (split-hardening-policy-validations task 3.3; docs/policy-bundles.md,
// "Release rehearsal"). It runs the workflow's own steps, in its order and
// with its tools: bundlerelease verify, scripts/bundles/package.sh from a
// detached worktree of the source commit, freeze (the pinned Kyverno CLI on
// the unpacked frozen layer), verify -package, tag, publish with the pinned
// Cosign CLI, and verify-release. Only the environment is disposable:
//
//   - a throwaway Git repository holding a copy of this checkout, with a 0.1.0
//     source commit (the retained released/0.1.0.json as the definition)
//     followed by the 0.2.0 commit, and a local bare "origin" for the tags;
//   - an in-process TLS registry on loopback (anonymous reads, authenticated
//     writes, no referrers API, so proofs use the OCI tag schema as on ghcr.io);
//   - a per-run Cosign key pair with an empty password in a temporary
//     directory, under a public-key rule that names the official builder;
//     no transparency log, no signing configuration, outbound HTTP(S) routed
//     to a closed port, and GitHub Actions' environment removed so no OIDC
//     token can be requested.
//
// It checks the provenance (SLSA predicate, builder, source commit,
// materials), the signatures through the consumer verifier's payload check,
// that both versions' digests are distinct and reproducible, that the
// documented 0.1.0 and 0.2.0 pins match what the pipeline builds, and that a
// retained 0.1.0 package still replays unchanged once 0.2.0 is published.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	ggcr "github.com/google/go-containerregistry/pkg/registry"

	"github.com/backend-bunny/Konstapel/internal/bundle"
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
)

// rhEdition is one version run through the pipeline.
type rhEdition struct {
	version, commit, pkg string
	digest, content      string
	record, verification string
	checks               []string
}

func TestReleaseRehearsalLinuxHardening(t *testing.T) {
	for _, tool := range []string{"git", "cosign", "kyverno", "go", "bash", "sha256sum"} {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("GITHUB_ACTIONS") == "true" {
				t.Fatalf("%s is required in CI (devbox run -- task test): %v", tool, err)
			}
			t.Skipf("%s not on PATH; run through devbox (task test)", tool)
		}
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	// The tool the workflow runs from its main checkout.
	tool := filepath.Join(tmp, "bin", "bundlerelease")
	rhRun(t, root, os.Environ(), "go", "build", "-mod=readonly", "-o", tool, "./cmd/bundlerelease")

	// Isolated Git: no user or system configuration (signing, hooks, URL
	// rewrites), fixed identities and dates so the commits are reproducible.
	gitConfig := filepath.Join(tmp, "gitconfig")
	rhWrite(t, gitConfig, nil)
	home := filepath.Join(tmp, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	gitEnv := []string{
		"GIT_CONFIG_GLOBAL=" + gitConfig, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=rehearsal", "GIT_AUTHOR_EMAIL=rehearsal@example.test",
		"GIT_COMMITTER_NAME=rehearsal", "GIT_COMMITTER_EMAIL=rehearsal@example.test",
	}
	env := append(rhWithout(os.Environ(), "GIT_", "GITHUB_", "ACTIONS_", "SIGSTORE_", "COSIGN_", "BUNDLE_REGISTRY_"), gitEnv...)

	// The disposable source repository: this checkout's tracked files, first
	// as the 0.1.0 source commit, then as the 0.2.0 commit on top of it.
	src := filepath.Join(tmp, "src")
	rhCopyTracked(t, root, src)
	origin := filepath.Join(tmp, "origin.git")
	rhRun(t, tmp, env, "git", "init", "-q", "--bare", origin)
	rhRun(t, src, env, "git", "init", "-q", "-b", "main")
	rhRun(t, src, env, "git", "remote", "add", "origin", origin)
	defPath := filepath.Join(src, "bundles", rhName, "definition.json")
	def020, err := os.ReadFile(defPath)
	if err != nil {
		t.Fatal(err)
	}
	def010, err := os.ReadFile(filepath.Join(src, "bundles", rhName, "released", "0.1.0.json"))
	if err != nil {
		t.Fatal(err)
	}
	commit := func(msg, date string) string {
		rhRun(t, src, env, "git", "add", "-A")
		rhRun(t, src, append(env, "GIT_AUTHOR_DATE="+date, "GIT_COMMITTER_DATE="+date), "git", "commit", "-q", "--no-verify", "-m", msg)
		return strings.TrimSpace(rhRun(t, src, env, "git", "rev-parse", "HEAD"))
	}
	rhWrite(t, defPath, def010)
	commit010 := commit("bundle: konstapel-linux-hardening 0.1.0 source", "2026-11-13T18:49:47+01:00")
	rhWrite(t, defPath, def020)
	commit020 := commit("bundle: konstapel-linux-hardening 0.2.0 source", "2026-11-27T12:00:00+01:00")
	rhRun(t, src, env, "git", "push", "-q", "origin", "main")
	rhRun(t, src, env, "git", "fetch", "-q", "origin")

	// The disposable registry: anonymous reads, Basic-authenticated writes, and
	// no referrers API, like ghcr.io: referrers use the OCI tag schema.
	reg := httptest.NewTLSServer(rhWriteAuth(ggcr.New(ggcr.Logger(log.New(io.Discard, "", 0)))))
	defer reg.Close()
	caFile := filepath.Join(tmp, "registry-ca.pem")
	rhWrite(t, caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: reg.Certificate().Raw}))
	host := strings.TrimPrefix(reg.URL, "https://")
	prefix := host + "/rehearsal"
	repository := prefix + "/" + rhName

	// The per-run key and the rule naming it, the local registry and the
	// official builder and source repository.
	keyDir := filepath.Join(tmp, "keys")
	if err := os.Mkdir(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cosignEnv := append(slices.Clone(env),
		"HOME="+home, "TUF_ROOT="+filepath.Join(tmp, "tuf-unused"), "COSIGN_PASSWORD=", "SSL_CERT_FILE="+caFile,
		"HTTPS_PROXY=http://127.0.0.1:9", "HTTP_PROXY=http://127.0.0.1:9", "NO_PROXY=127.0.0.1,localhost",
		"https_proxy=http://127.0.0.1:9", "http_proxy=http://127.0.0.1:9", "no_proxy=127.0.0.1,localhost")
	for _, prefix := range []string{"release", "other"} {
		rhRun(t, keyDir, cosignEnv, "cosign", "generate-key-pair", "--output-key-prefix", prefix)
	}
	pubFile, otherPub := filepath.Join(keyDir, "release.pub"), filepath.Join(keyDir, "other.pub")
	fingerprint := rhFingerprint(t, pubFile)
	sources := filepath.Join(tmp, "sources.yaml")
	rhWrite(t, sources, fmt.Appendf(nil, `version: 1
sources:
  - name: %s
    repository: %s
    publisher:
      type: public-key
      publicKey: {kind: Secret, name: rehearsal-release-key}
      keyFingerprint: %s
      provenance:
        sourceRepository: %s
        builder: %s
`, rhName, repository, fingerprint, rhSource, rhBuilder))

	bundlerelease := func(extraEnv []string, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, tool, args...)
		cmd.Dir, cmd.Env = src, append(slices.Clone(cosignEnv), extraEnv...)
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		err := cmd.Run()
		if err != nil {
			err = fmt.Errorf("bundlerelease %s: %w\n%s%s", args[0], err, out.String(), errOut.String())
		}
		return out.String(), err
	}
	must := func(extraEnv []string, args ...string) map[string]string {
		t.Helper()
		out, err := bundlerelease(extraEnv, args...)
		if err != nil {
			t.Fatal(err)
		}
		return rhKV(out)
	}
	pkgCount := 0
	packageAt := func(c string) string {
		t.Helper()
		pkgCount++
		wt := filepath.Join(tmp, fmt.Sprintf("source-%d", pkgCount))
		out := filepath.Join(tmp, fmt.Sprintf("bundle-%d", pkgCount))
		rhRun(t, src, env, "git", "worktree", "add", "-q", "--detach", wt, c)
		rhRun(t, wt, env, "bash", filepath.Join(wt, "scripts", "bundles", "package.sh"), rhName, out)
		return out
	}
	wf := []string{"-workflow-repository", rhSource, "-workflow-path", ".github/workflows/bundle-release.yml", "-workflow-ref", "refs/heads/main", "-workflow-commit", commit020}

	// release runs the workflow's jobs for one source commit.
	runRelease := func(version, c string) *rhEdition {
		t.Helper()
		e := &rhEdition{version: version, commit: c}
		req := must(nil, "verify", "-name", rhName, "-commit", c)
		if req["version"] != version || req["tag"] != release.TagName(rhName, version) {
			t.Fatalf("verify %s: %v", c, req)
		}
		e.pkg = packageAt(c)
		fr := must(nil, "freeze", "-name", rhName, "-commit", c, "-package", e.pkg)
		vp := must(nil, "verify", "-name", rhName, "-commit", c, "-package", e.pkg)
		if fr["digest"] != vp["digest"] || fr["tests"] == "0" {
			t.Fatalf("freeze %v, verify %v", fr, vp)
		}
		e.digest, e.content = fr["digest"], fr["content"]
		if tg := must(nil, "tag", "-name", rhName, "-commit", c, "-version", version); tg["state"] != string(release.TagCreated) {
			t.Fatalf("tag: %v", tg)
		}
		rhRun(t, src, env, "git", "fetch", "-q", "--tags", "origin")
		pubDir := filepath.Join(tmp, "publication-"+version)
		if err := os.Mkdir(pubDir, 0o700); err != nil {
			t.Fatal(err)
		}
		e.record = filepath.Join(pubDir, "record.json")
		pub := must([]string{"BUNDLE_REGISTRY_USERNAME=" + rhUser, "BUNDLE_REGISTRY_PASSWORD=" + rhPass}, append([]string{
			"publish", "-name", rhName, "-commit", c, "-version", version, "-package", e.pkg,
			"-out", filepath.Join(pubDir, "publication.json"), "-record-out", e.record,
			"-registry", prefix, "-sources", sources, "-signing", "key", "-key", filepath.Join(keyDir, "release.key"),
		}, wf...)...)
		if pub["digest"] != e.digest || pub["outcome"] != string(publish.Created) || pub["added"] != "signature,provenance" || strings.HasPrefix(pub["status"], "complete") {
			t.Fatalf("publish: %v", pub)
		}
		e.verification = filepath.Join(pubDir, "verification.json")
		vr := must(nil, "verify-release", "-name", rhName, "-digest", e.digest, "-record", e.record,
			"-sources", sources, "-public-key-file", pubFile, "-out", e.verification)
		if vr["status"] != "complete" || vr["sourceCommit"] != c || vr["builder"] != rhBuilder || vr["content"] != e.content || vr["signer"] != "key "+fingerprint {
			t.Fatalf("verify-release: %v", vr)
		}
		d, _, err := bundle.Unpack(rhBlob(t, e.pkg, rhLayer(t, rhBlob(t, e.pkg, e.digest))))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range d.Policies {
			for _, ch := range p.Checks {
				e.checks = append(e.checks, ch.CheckID)
			}
		}
		slices.Sort(e.checks)
		return e
	}

	// Anonymous consumer reads, as verify-release does them.
	reader, err := registry.NewClient(registry.Options{Transport: reg.Client().Transport.(*http.Transport).Clone()})
	if err != nil {
		t.Fatal(err)
	}
	fetch := func(d string) *registry.Result {
		t.Helper()
		res, err := reader.Fetch(ctx, bundle.BundleSource{Name: rhName, Repository: repository}, d)
		if err != nil {
			t.Fatal(err)
		}
		if err := res.RequireProofs(registry.RequiredProofs...); err != nil {
			t.Fatal(err)
		}
		return res
	}

	// 0.1.0 first, as released.
	v010 := runRelease("0.1.0", commit010)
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
	v020 := runRelease("0.2.0", commit020)
	t.Logf("0.2.0: digest %s content %s", v020.digest, v020.content)

	t.Run("provenance", func(t *testing.T) {
		for _, e := range []*rhEdition{v010, v020} {
			defBlob := rhRun(t, src, env, "git", "cat-file", "blob", e.commit+":bundles/"+rhName+"/definition.json")
			defSum := sha256.Sum256([]byte(defBlob))
			var rec publish.Record
			rhReadJSON(t, e.record, &rec)
			frozenRec, err := os.ReadFile(filepath.Join(e.pkg, "publication-record.json"))
			if err != nil {
				t.Fatal(err)
			}
			recRaw, _ := os.ReadFile(e.record)
			if !bytes.Equal(bytes.TrimSpace(frozenRec), bytes.TrimSpace(recRaw)) {
				t.Errorf("%s: publish recorded another record than freeze wrote", e.version)
			}
			st := rhStatement(t, fetch(e.digest), registry.ProofProvenance)
			p := st.Predicate
			want := map[string]string{
				"predicateType":    "https://slsa.dev/provenance/v1",
				"subject":          strings.TrimPrefix(e.digest, "sha256:"),
				"buildType":        publish.ProvenanceBuildType,
				"bundle":           rhName + "@" + e.version,
				"source":           rhSource + "@" + e.commit,
				"builder":          rhBuilder,
				"workflow":         rhSource + " .github/workflows/bundle-release.yml refs/heads/main " + commit020,
				"material source":  "git+" + rhSource + " gitCommit=" + e.commit,
				"material def":     "git+" + rhSource + "@" + e.commit + "#bundles/" + rhName + "/definition.json sha256=" + hex.EncodeToString(defSum[:]),
				"material content": "bundle-content:" + rhName + "@" + e.version + " sha256=" + strings.TrimPrefix(e.content, "sha256:"),
			}
			got := map[string]string{
				"predicateType": st.PredicateType,
				"buildType":     p.BuildDefinition.BuildType,
				"bundle":        p.BuildDefinition.ExternalParameters.Bundle.Name + "@" + p.BuildDefinition.ExternalParameters.Bundle.Version,
				"source":        p.BuildDefinition.ExternalParameters.Source.Repository + "@" + p.BuildDefinition.ExternalParameters.Source.Commit,
				"builder":       p.RunDetails.Builder.ID,
			}
			if len(st.Subject) == 1 {
				got["subject"] = st.Subject[0].Digest["sha256"]
			}
			if w := p.BuildDefinition.InternalParameters.Workflow; w != nil {
				got["workflow"] = strings.Join([]string{w.Repository, w.Path, w.Ref, w.Commit}, " ")
			}
			var tests, tools []string
			for _, m := range p.BuildDefinition.ResolvedDependencies {
				var ds []string
				for k, v := range m.Digest {
					ds = append(ds, k+"="+v)
				}
				line := strings.TrimSpace(m.URI + " " + strings.Join(ds, " "))
				switch m.Name {
				case "source":
					got["material source"] = line
				case "bundle-definition":
					got["material def"] = line
				case "bundle-content":
					got["material content"] = line
				case "test":
					tests = append(tests, line)
				case "tool":
					tools = append(tools, m.URI)
				}
			}
			for k, w := range want {
				if got[k] != w {
					t.Errorf("%s provenance %s = %q, want %q", e.version, k, got[k], w)
				}
			}
			if len(tests) == 0 || len(tests) != len(rec.Tests.Files) || rec.Tests.Result == "" {
				t.Errorf("%s provenance names %d test materials, the record %d (%s)", e.version, len(tests), len(rec.Tests.Files), rec.Tests.Result)
			}
			if !slices.ContainsFunc(tools, func(u string) bool { return strings.Contains(u, "cosign") }) ||
				!slices.ContainsFunc(tools, func(u string) bool { return strings.Contains(u, "go") }) {
				t.Errorf("%s provenance tools %v lack the Go toolchain or the signing Cosign CLI", e.version, tools)
			}
			var v release.Verification
			rhReadJSON(t, e.verification, &v)
			r := v.Receipt
			if v.Status != release.StatusComplete || r == nil || r.Subject.Version != e.version || r.Subject.Digest != e.digest ||
				r.Provenance.Revision != e.commit || r.Provenance.Workflow.Commit != commit020 || r.Provenance.Content != e.content ||
				r.Signer.KeyFingerprint != fingerprint || r.Proofs.Signature.Manifest == "" || r.Proofs.Attestation.Manifest == "" {
				t.Errorf("%s verification record: %+v", e.version, v)
			}
		}
	})

	t.Run("signatures", func(t *testing.T) {
		for _, e := range []*rhEdition{v010, v020} {
			// The `cosign sign` statement (Cosign 3: predicate sign/v1)
			// names exactly this digest; verify-release (above) enforces the
			// payload binding, this reads it back.
			sig := rhStatement(t, fetch(e.digest), registry.ProofSignature)
			if sig.PredicateType != registry.CosignSignPredicateType || len(sig.Subject) != 1 || sig.Subject[0].Digest["sha256"] != strings.TrimPrefix(e.digest, "sha256:") {
				t.Errorf("%s signature statement is %s over %v, want %s over %s", e.version, sig.PredicateType, sig.Subject, registry.CosignSignPredicateType, e.digest)
			}
			// Another key, and the other version's record, are refused.
			if _, err := bundlerelease(nil, "verify-release", "-name", rhName, "-digest", e.digest, "-record", e.record,
				"-sources", sources, "-public-key-file", otherPub, "-out", filepath.Join(tmp, "wrong-key-"+e.version+".json")); err == nil {
				t.Errorf("%s verified under another public key", e.version)
			}
			other := v020
			if e == v020 {
				other = v010
			}
			if _, err := bundlerelease(nil, "verify-release", "-name", rhName, "-digest", e.digest, "-record", other.record,
				"-sources", sources, "-public-key-file", pubFile, "-out", filepath.Join(tmp, "wrong-record-"+e.version+".json")); err == nil {
				t.Errorf("%s verified against the %s publication record", e.version, other.version)
			}
		}
	})

	t.Run("digests are distinct and reproducible", func(t *testing.T) {
		if v010.digest == v020.digest || v010.content == v020.content {
			t.Fatalf("0.1.0 %s/%s and 0.2.0 %s/%s are not distinct", v010.digest, v010.content, v020.digest, v020.content)
		}
		for _, e := range []*rhEdition{v010, v020} {
			again := packageAt(e.commit)
			if a, b := rhTree(t, e.pkg, "publication-record.json"), rhTree(t, again, ""); a != b {
				t.Errorf("%s: repackaging %s changed the frozen layout:\n%s\n%s", e.version, e.commit, a, b)
			}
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
		if d := rhTagDigest(t, reg, "rehearsal/"+rhName, "0.1.0"); d != v010.digest {
			t.Errorf("tag 0.1.0 now names %s, want %s", d, v010.digest)
		}
		if _, err := bundlerelease(nil, "verify-release", "-name", rhName, "-digest", v010.digest, "-record", v010.record,
			"-sources", sources, "-public-key-file", pubFile, "-out", filepath.Join(tmp, "reverify-0.1.0.json")); err != nil {
			t.Error(err)
		}
		// Rerunning the 0.1.0 publication writes and signs nothing.
		again := must([]string{"BUNDLE_REGISTRY_USERNAME=" + rhUser, "BUNDLE_REGISTRY_PASSWORD=" + rhPass}, append([]string{
			"publish", "-name", rhName, "-commit", commit010, "-version", "0.1.0", "-package", v010.pkg,
			"-out", filepath.Join(tmp, "republish-0.1.0.json"),
			"-registry", prefix, "-sources", sources, "-signing", "key", "-key", filepath.Join(keyDir, "release.key"),
		}, wf...)...)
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
