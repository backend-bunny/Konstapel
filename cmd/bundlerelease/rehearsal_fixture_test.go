package main

// The shared signed-bundle release fixture (expand-workload-policy-bundles
// task 2.4): one disposable environment in which a rehearsal runs the
// bundle-release workflow's own steps and tools for any bundle of this
// checkout, and the checks every rehearsed edition must pass. Only the
// environment is disposable:
//
//   - a throwaway Git repository holding a copy of this checkout's tracked
//     files, without user or system Git configuration, and a local bare
//     "origin" for the tags;
//   - an in-process TLS registry on loopback (anonymous reads, authenticated
//     writes, no referrers API, so proofs use the OCI tag schema as on
//     ghcr.io);
//   - a per-run Cosign key pair with an empty password in a temporary
//     directory, under a public-key rule per bundle that names the official
//     builder and source repository; no transparency log, no signing
//     configuration, outbound HTTP(S) routed to a closed port, and GitHub
//     Actions' environment removed so no OIDC token can be requested.
//
// Nothing leaves the test's temporary directory: no production identity,
// registry, tag or release is touched.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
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

// rehearsal is one disposable release environment.
type rehearsal struct {
	t                      *testing.T
	ctx                    context.Context
	root, tmp, tool, src   string
	env, cosignEnv         []string
	reg                    *httptest.Server
	prefix                 string
	keyDir, pubFile, other string
	fingerprint, sources   string
	// workflow is the workflow record publish writes (set by useWorkflow).
	workflow       []string
	workflowCommit string
	packages       int
	reader         *registry.Client
}

// rhEdition is one version run through the pipeline.
type rhEdition struct {
	name, version, commit, pkg string
	digest, content            string
	record, verification       string
	checks                     []string
}

// newRehearsal prepares the environment for the named bundles: the tools,
// the source repository (one initial copy, not yet committed), the registry,
// the keys and one public-key rule per bundle.
func newRehearsal(t *testing.T, names ...string) *rehearsal {
	t.Helper()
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
	r := &rehearsal{t: t, root: root, tmp: t.TempDir()}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	t.Cleanup(cancel)
	r.ctx = ctx

	// The tool the workflow runs from its main checkout.
	r.tool = filepath.Join(r.tmp, "bin", "bundlerelease")
	rhRun(t, root, os.Environ(), "go", "build", "-mod=readonly", "-o", r.tool, "./cmd/bundlerelease")

	// Isolated Git: no user or system configuration (signing, hooks, URL
	// rewrites), fixed identities and dates so the commits are reproducible.
	gitConfig := filepath.Join(r.tmp, "gitconfig")
	rhWrite(t, gitConfig, nil)
	home := filepath.Join(r.tmp, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	gitEnv := []string{
		"GIT_CONFIG_GLOBAL=" + gitConfig, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=rehearsal", "GIT_AUTHOR_EMAIL=rehearsal@example.test",
		"GIT_COMMITTER_NAME=rehearsal", "GIT_COMMITTER_EMAIL=rehearsal@example.test",
	}
	r.env = append(rhWithout(os.Environ(), "GIT_", "GITHUB_", "ACTIONS_", "SIGSTORE_", "COSIGN_", "BUNDLE_REGISTRY_"), gitEnv...)

	// The disposable source repository: this checkout's tracked files.
	r.src = filepath.Join(r.tmp, "src")
	rhCopyTracked(t, root, r.src)
	origin := filepath.Join(r.tmp, "origin.git")
	rhRun(t, r.tmp, r.env, "git", "init", "-q", "--bare", origin)
	rhRun(t, r.src, r.env, "git", "init", "-q", "-b", "main")
	rhRun(t, r.src, r.env, "git", "remote", "add", "origin", origin)

	// The disposable registry: anonymous reads, Basic-authenticated writes, and
	// no referrers API, like ghcr.io: referrers use the OCI tag schema.
	r.reg = httptest.NewTLSServer(rhWriteAuth(ggcr.New(ggcr.Logger(log.New(io.Discard, "", 0)))))
	t.Cleanup(r.reg.Close)
	caFile := filepath.Join(r.tmp, "registry-ca.pem")
	rhWrite(t, caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.reg.Certificate().Raw}))
	r.prefix = strings.TrimPrefix(r.reg.URL, "https://") + "/rehearsal"

	// The per-run key and the rules naming it, the local registry and the
	// official builder and source repository.
	r.keyDir = filepath.Join(r.tmp, "keys")
	if err := os.Mkdir(r.keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	r.cosignEnv = append(slices.Clone(r.env),
		"HOME="+home, "TUF_ROOT="+filepath.Join(r.tmp, "tuf-unused"), "COSIGN_PASSWORD=", "SSL_CERT_FILE="+caFile,
		"HTTPS_PROXY=http://127.0.0.1:9", "HTTP_PROXY=http://127.0.0.1:9", "NO_PROXY=127.0.0.1,localhost",
		"https_proxy=http://127.0.0.1:9", "http_proxy=http://127.0.0.1:9", "no_proxy=127.0.0.1,localhost")
	for _, prefix := range []string{"release", "other"} {
		rhRun(t, r.keyDir, r.cosignEnv, "cosign", "generate-key-pair", "--output-key-prefix", prefix)
	}
	r.pubFile, r.other = filepath.Join(r.keyDir, "release.pub"), filepath.Join(r.keyDir, "other.pub")
	r.fingerprint = rhFingerprint(t, r.pubFile)
	var rules strings.Builder
	rules.WriteString("version: 1\nsources:\n")
	for _, name := range names {
		fmt.Fprintf(&rules, `  - name: %s
    repository: %s
    publisher:
      type: public-key
      publicKey: {kind: Secret, name: rehearsal-release-key}
      keyFingerprint: %s
      provenance:
        sourceRepository: %s
        builder: %s
`, name, r.repository(name), r.fingerprint, rhSource, rhBuilder)
	}
	r.sources = filepath.Join(r.tmp, "sources.yaml")
	rhWrite(t, r.sources, []byte(rules.String()))

	// Anonymous consumer reads, as verify-release does them.
	r.reader, err = registry.NewClient(registry.Options{Transport: r.reg.Client().Transport.(*http.Transport).Clone()})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// repository is the disposable repository of the named bundle.
func (r *rehearsal) repository(name string) string { return r.prefix + "/" + name }

// commit commits the source tree as it is at date and returns the commit.
func (r *rehearsal) commit(msg, date string) string {
	r.t.Helper()
	rhRun(r.t, r.src, r.env, "git", "add", "-A")
	rhRun(r.t, r.src, append(slices.Clone(r.env), "GIT_AUTHOR_DATE="+date, "GIT_COMMITTER_DATE="+date), "git", "commit", "-q", "--no-verify", "-m", msg)
	return strings.TrimSpace(rhRun(r.t, r.src, r.env, "git", "rev-parse", "HEAD"))
}

// push pushes main to the local origin.
func (r *rehearsal) push() {
	r.t.Helper()
	rhRun(r.t, r.src, r.env, "git", "push", "-q", "origin", "main")
	rhRun(r.t, r.src, r.env, "git", "fetch", "-q", "origin")
}

// useWorkflow sets the workflow record: the release workflow on main at
// commit, as the dispatched workflow reports it.
func (r *rehearsal) useWorkflow(commit string) {
	r.workflowCommit = commit
	r.workflow = []string{"-workflow-repository", rhSource, "-workflow-path", ".github/workflows/bundle-release.yml", "-workflow-ref", "refs/heads/main", "-workflow-commit", commit}
}

func (r *rehearsal) bundlerelease(extraEnv []string, args ...string) (string, error) {
	cmd := exec.CommandContext(r.ctx, r.tool, args...)
	cmd.Dir, cmd.Env = r.src, append(slices.Clone(r.cosignEnv), extraEnv...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	if err != nil {
		err = fmt.Errorf("bundlerelease %s: %w\n%s%s", args[0], err, out.String(), errOut.String())
	}
	return out.String(), err
}

func (r *rehearsal) must(extraEnv []string, args ...string) map[string]string {
	r.t.Helper()
	out, err := r.bundlerelease(extraEnv, args...)
	if err != nil {
		r.t.Fatal(err)
	}
	return rhKV(out)
}

// writer is the environment of the publish step: the registry credential.
func (r *rehearsal) writer() []string {
	return []string{"BUNDLE_REGISTRY_USERNAME=" + rhUser, "BUNDLE_REGISTRY_PASSWORD=" + rhPass}
}

// packageAt runs scripts/bundles/package.sh for name from a detached
// worktree of commit c, as the workflow's package job does.
func (r *rehearsal) packageAt(name, c string) string {
	r.t.Helper()
	r.packages++
	wt := filepath.Join(r.tmp, fmt.Sprintf("source-%d", r.packages))
	out := filepath.Join(r.tmp, fmt.Sprintf("bundle-%d", r.packages))
	rhRun(r.t, r.src, r.env, "git", "worktree", "add", "-q", "--detach", wt, c)
	rhRun(r.t, wt, r.env, "bash", filepath.Join(wt, "scripts", "bundles", "package.sh"), name, out)
	return out
}

// release runs the workflow's jobs for one bundle version at source commit
// c: verify, package, freeze, verify -package, tag, publish with the
// per-run key, and verify-release.
func (r *rehearsal) release(name, version, c string) *rhEdition {
	t := r.t
	t.Helper()
	if r.workflow == nil {
		t.Fatal("useWorkflow first")
	}
	e := &rhEdition{name: name, version: version, commit: c}
	req := r.must(nil, "verify", "-name", name, "-commit", c)
	if req["version"] != version || req["tag"] != release.TagName(name, version) {
		t.Fatalf("verify %s: %v", c, req)
	}
	e.pkg = r.packageAt(name, c)
	fr := r.must(nil, "freeze", "-name", name, "-commit", c, "-package", e.pkg)
	vp := r.must(nil, "verify", "-name", name, "-commit", c, "-package", e.pkg)
	if fr["digest"] != vp["digest"] || fr["tests"] == "0" {
		t.Fatalf("freeze %v, verify %v", fr, vp)
	}
	e.digest, e.content = fr["digest"], fr["content"]
	if tg := r.must(nil, "tag", "-name", name, "-commit", c, "-version", version); tg["state"] != string(release.TagCreated) {
		t.Fatalf("tag: %v", tg)
	}
	rhRun(t, r.src, r.env, "git", "fetch", "-q", "--tags", "origin")
	pubDir := filepath.Join(r.tmp, "publication-"+name+"-"+version)
	if err := os.Mkdir(pubDir, 0o700); err != nil {
		t.Fatal(err)
	}
	e.record = filepath.Join(pubDir, "record.json")
	pub := r.must(r.writer(), append([]string{
		"publish", "-name", name, "-commit", c, "-version", version, "-package", e.pkg,
		"-out", filepath.Join(pubDir, "publication.json"), "-record-out", e.record,
		"-registry", r.prefix, "-sources", r.sources, "-signing", "key", "-key", filepath.Join(r.keyDir, "release.key"),
	}, r.workflow...)...)
	if pub["digest"] != e.digest || pub["outcome"] != string(publish.Created) || pub["added"] != "signature,provenance" || strings.HasPrefix(pub["status"], "complete") {
		t.Fatalf("publish: %v", pub)
	}
	e.verification = filepath.Join(pubDir, "verification.json")
	vr := r.must(nil, "verify-release", "-name", name, "-digest", e.digest, "-record", e.record,
		"-sources", r.sources, "-public-key-file", r.pubFile, "-out", e.verification)
	if vr["status"] != "complete" || vr["sourceCommit"] != c || vr["builder"] != rhBuilder || vr["content"] != e.content || vr["signer"] != "key "+r.fingerprint {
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

// fetch reads the named bundle anonymously, with all required proofs.
func (r *rehearsal) fetch(name, digest string) *registry.Result {
	r.t.Helper()
	res, err := r.reader.Fetch(r.ctx, bundle.BundleSource{Name: name, Repository: r.repository(name)}, digest)
	if err != nil {
		r.t.Fatal(err)
	}
	if err := res.RequireProofs(registry.RequiredProofs...); err != nil {
		r.t.Fatal(err)
	}
	return res
}

// checkProvenance reads the attestation back from the registry: a SLSA
// provenance v1 statement over the exact digest with the official builder,
// the source commit, the workflow record and the materials (source commit,
// definition, content, every test file of the publication record, the Go
// and Cosign tools); and the verification record names the same.
func (r *rehearsal) checkProvenance(t *testing.T, e *rhEdition) {
	t.Helper()
	defBlob := rhRun(t, r.src, r.env, "git", "cat-file", "blob", e.commit+":bundles/"+e.name+"/definition.json")
	defSum := sha256.Sum256([]byte(defBlob))
	var rec publish.Record
	rhReadJSON(t, e.record, &rec)
	frozenRec, err := os.ReadFile(filepath.Join(e.pkg, "publication-record.json"))
	if err != nil {
		t.Fatal(err)
	}
	recRaw, _ := os.ReadFile(e.record)
	if !bytes.Equal(bytes.TrimSpace(frozenRec), bytes.TrimSpace(recRaw)) {
		t.Errorf("%s %s: publish recorded another record than freeze wrote", e.name, e.version)
	}
	st := rhStatement(t, r.fetch(e.name, e.digest), registry.ProofProvenance)
	p := st.Predicate
	want := map[string]string{
		"predicateType":    "https://slsa.dev/provenance/v1",
		"subject":          strings.TrimPrefix(e.digest, "sha256:"),
		"buildType":        publish.ProvenanceBuildType,
		"bundle":           e.name + "@" + e.version,
		"source":           rhSource + "@" + e.commit,
		"builder":          rhBuilder,
		"workflow":         rhSource + " .github/workflows/bundle-release.yml refs/heads/main " + r.workflowCommit,
		"material source":  "git+" + rhSource + " gitCommit=" + e.commit,
		"material def":     "git+" + rhSource + "@" + e.commit + "#bundles/" + e.name + "/definition.json sha256=" + hex.EncodeToString(defSum[:]),
		"material content": "bundle-content:" + e.name + "@" + e.version + " sha256=" + strings.TrimPrefix(e.content, "sha256:"),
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
			t.Errorf("%s %s provenance %s = %q, want %q", e.name, e.version, k, got[k], w)
		}
	}
	if len(tests) == 0 || len(tests) != len(rec.Tests.Files) || rec.Tests.Result == "" {
		t.Errorf("%s %s provenance names %d test materials, the record %d (%s)", e.name, e.version, len(tests), len(rec.Tests.Files), rec.Tests.Result)
	}
	if !slices.ContainsFunc(tools, func(u string) bool { return strings.Contains(u, "cosign") }) ||
		!slices.ContainsFunc(tools, func(u string) bool { return strings.Contains(u, "go") }) {
		t.Errorf("%s %s provenance tools %v lack the Go toolchain or the signing Cosign CLI", e.name, e.version, tools)
	}
	var v release.Verification
	rhReadJSON(t, e.verification, &v)
	rc := v.Receipt
	if v.Status != release.StatusComplete || rc == nil || rc.Subject.Version != e.version || rc.Subject.Digest != e.digest ||
		rc.Provenance.Revision != e.commit || rc.Provenance.Workflow.Commit != r.workflowCommit || rc.Provenance.Content != e.content ||
		rc.Signer.KeyFingerprint != r.fingerprint || rc.Proofs.Signature.Manifest == "" || rc.Proofs.Attestation.Manifest == "" {
		t.Errorf("%s %s verification record: %+v", e.name, e.version, v)
	}
}

// checkSignature reads the `cosign sign` statement back (Cosign 3:
// predicate sign/v1) and checks it names exactly the digest; verify-release
// enforced the payload binding. Another public key, and the publication
// record of any other edition, are refused.
func (r *rehearsal) checkSignature(t *testing.T, e *rhEdition, others ...*rhEdition) {
	t.Helper()
	sig := rhStatement(t, r.fetch(e.name, e.digest), registry.ProofSignature)
	if sig.PredicateType != registry.CosignSignPredicateType || len(sig.Subject) != 1 || sig.Subject[0].Digest["sha256"] != strings.TrimPrefix(e.digest, "sha256:") {
		t.Errorf("%s %s signature statement is %s over %v, want %s over %s", e.name, e.version, sig.PredicateType, sig.Subject, registry.CosignSignPredicateType, e.digest)
	}
	if _, err := r.bundlerelease(nil, "verify-release", "-name", e.name, "-digest", e.digest, "-record", e.record,
		"-sources", r.sources, "-public-key-file", r.other, "-out", filepath.Join(r.tmp, "wrong-key-"+e.name+"-"+e.version+".json")); err == nil {
		t.Errorf("%s %s verified under another public key", e.name, e.version)
	}
	for _, o := range others {
		if _, err := r.bundlerelease(nil, "verify-release", "-name", e.name, "-digest", e.digest, "-record", o.record,
			"-sources", r.sources, "-public-key-file", r.pubFile, "-out", filepath.Join(r.tmp, "wrong-record-"+e.name+"-"+e.version+"-"+o.version+".json")); err == nil {
			t.Errorf("%s %s verified against the %s %s publication record", e.name, e.version, o.name, o.version)
		}
	}
}

// checkReproducible repackages the edition's commit and requires a
// byte-identical layout.
func (r *rehearsal) checkReproducible(t *testing.T, e *rhEdition) {
	t.Helper()
	again := r.packageAt(e.name, e.commit)
	if a, b := rhTree(t, e.pkg, "publication-record.json"), rhTree(t, again, ""); a != b {
		t.Errorf("%s %s: repackaging %s changed the frozen layout:\n%s\n%s", e.name, e.version, e.commit, a, b)
	}
}
