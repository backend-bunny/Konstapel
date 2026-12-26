//go:build live

package controller

// TestLiveBundlesExternalProject (bundles acceptance group,
// enable-independent-bundle-authoring task 5.5) is the path of an external
// author end to end, with no file of this repository in the bundle and no
// identity of the official release workflow:
//
//  1. The author workflow of the konstapel CLI (init, mapping, LICENSE,
//     test, commit, build) builds the example project outside this
//     repository. The build writes the layout and its unsigned
//     provenance.json.
//  2. The push library of "konstapel bundle push" pushes the layout to the
//     disposable TLS + htpasswd registry. The push does not sign.
//  3. The pinned Cosign CLI signs the pushed digest and attests
//     provenance.json for it (cosign attest --type slsaprovenance1) with a
//     throwaway key pair that exists only for this run, as the publisher of
//     an external project does (docs/policy-bundles.md, "Sign a pushed
//     bundle").
//  4. The controller reads the bundle under a rule that names the author's
//     key, the project repository and the builder ID of the build command.
//     Proofs of an untrusted key and an attestation with a mismatched
//     bundle.yaml digest are rejected and deliver nothing. The valid
//     bundle resolves, the Deny binding is EngineReady and the delivered
//     policy denies a Pod without the required label.
//
// The controller under test is the exact candidate: the manager compiled
// into this test binary from the checkout under test (startBundleManagerAt),
// not a released image, binary or other build. The authoring commands also
// run in process from the checkout. The project declares the minimum
// controller release of format v2 (scaffold.MinimumKonstapel, 0.7.0). The
// in-process manager reports that version only to the compatibility check
// (stack.Options.ControllerVersion), as TestLiveBundlesHardening does for its
// declared minimum, and the build records it as the konstapel version. The
// version is a label: it selects no release, image or build. The evidence
// records the commit of the checkout (epCandidate).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/authorcmd"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/projectbuild"
	"github.com/backend-bunny/Konstapel/internal/bundle/publish"
	"github.com/backend-bunny/Konstapel/internal/bundle/registry"
	"github.com/backend-bunny/Konstapel/internal/bundle/scaffold"
	"github.com/backend-bunny/Konstapel/internal/bundle/sign"
	"github.com/backend-bunny/Konstapel/internal/targeting"
	"github.com/backend-bunny/Konstapel/internal/usercmd"
)

const (
	epBundle = "acme"
	epRepo   = "https://git.example.com/acme/policies"
	epPolicy = scaffold.ExamplePolicy
)

// epAuthor runs the author workflow of the konstapel CLI on the example
// project in a new directory outside this repository and returns the
// built layout.
func epAuthor(t *testing.T) string {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	for k, v := range map[string]string{"GIT_AUTHOR_NAME": "Author", "GIT_AUTHOR_EMAIL": "author@example.com",
		"GIT_COMMITTER_NAME": "Author", "GIT_COMMITTER_EMAIL": "author@example.com"} {
		t.Setenv(k, v)
	}
	run := func(args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := authorcmd.Bundle(context.Background(), usercmd.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut, Version: scaffold.MinimumKonstapel}, args); code != 0 {
			t.Fatalf("konstapel bundle %v: exit %d: %s%s", args, code, out.String(), errOut.String())
		}
		return out.String()
	}
	git := func(dir string, args ...string) {
		t.Helper()
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	work := t.TempDir()
	dir := filepath.Join(work, epBundle)
	run("init", "--repository", epRepo, dir)
	epResolveMapping(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "LICENSE"), []byte("Example license\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("test", dir)
	git(work, "init", "-q", "--object-format=sha1", ".")
	git(work, "add", "-A")
	git(work, "commit", "-q", "-m", "acme bundle")
	layout := filepath.Join(work, "layout")
	out := run("build", "--out", layout, dir)
	if !strings.Contains(out, "The bundle is not pushed and not signed. The provenance is not attested.") {
		t.Fatalf("build output: %s", out)
	}
	return layout
}

// epResolveMapping maps the example check to the example control and
// removes the mapping placeholder, as the author does before a build.
func epResolveMapping(t *testing.T, dir string) {
	t.Helper()
	p := filepath.Join(dir, "oscal", "component-definition.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, c := range doc["component-definition"].(map[string]any)["components"].([]any) {
		cis, _ := c.(map[string]any)["control-implementations"].([]any)
		for _, ci := range cis {
			for _, ir := range ci.(map[string]any)["implemented-requirements"].([]any) {
				req := ir.(map[string]any)
				req["control-id"] = "example-1"
				req["description"] = "The check covers the labels of the example control completely."
				var keep []any
				for _, prop := range req["props"].([]any) {
					if prop.(map[string]any)["name"] != "mapping-placeholder" {
						keep = append(keep, prop)
					}
				}
				req["props"] = keep
			}
		}
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, out, 0o644); err != nil {
		t.Fatal(err)
	}
}

// epCosign generates a throwaway Cosign key pair (empty password) named
// name in dir and returns the pinned Cosign CLI in key mode for reg (no
// transparency log, no other network), the public key and its fingerprint.
func epCosign(t *testing.T, reg obRegistry, dir, name string) (*sign.Cosign, []byte, string) {
	t.Helper()
	bin, err := exec.LookPath("cosign")
	if err != nil {
		t.Fatalf("the pinned Cosign CLI is required (devbox run): %v", err)
	}
	home := filepath.Join(dir, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TUF_ROOT=" + filepath.Join(dir, "tuf-unused"), "COSIGN_PASSWORD=",
		"HTTPS_PROXY=http://127.0.0.1:9", "HTTP_PROXY=http://127.0.0.1:9", "NO_PROXY=127.0.0.1,localhost"}
	gen := exec.Command(bin, "generate-key-pair", "--output-key-prefix", name)
	gen.Dir, gen.Env = dir, env
	if out, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("cosign generate-key-pair: %v\n%s", err, out)
	}
	pub, err := os.ReadFile(filepath.Join(dir, name+".pub"))
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(pub)
	if blk == nil {
		t.Fatalf("%s.pub is not PEM", name)
	}
	sum := sha256.Sum256(blk.Bytes)
	caFile := filepath.Join(dir, "registry-ca.pem")
	if err := os.WriteFile(caFile, reg.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return &sign.Cosign{Path: bin, Mode: sign.Key, Key: filepath.Join(dir, name+".key"), RegistryCA: caFile, RegistryHost: reg.host,
		Credential: registry.Credential{Username: "reader-a", Password: reg.users["reader-a"]}, Environ: env, Timeout: 2 * time.Minute}, pub, "sha256:" + hex.EncodeToString(sum[:])
}

// epCandidate identifies the controller under test: the in-process build of
// the checkout at its HEAD commit, and whether tracked files differ from
// that commit. Git runs in the package directory and examines the whole
// work tree. The compatibility version is only the label that the manager
// reports.
func epCandidate(t *testing.T) map[string]any {
	t.Helper()
	head, err := exec.Command("git", "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatalf("git rev-parse HEAD: %v", err)
	}
	status, err := exec.Command("git", "status", "--porcelain", "--untracked-files=no").Output()
	if err != nil {
		t.Fatalf("git status: %v", err)
	}
	return map[string]any{"artifact": "in-process build of the checkout under test (no image, release or other binary)",
		"revision": strings.TrimSpace(string(head)), "uncommittedChanges": len(bytes.TrimSpace(status)) > 0,
		"compatibilityVersion": scaffold.MinimumKonstapel}
}

// epProbe is a server-side dry-run of a Pod in ns with labels; it returns
// the admission error.
func (l *live) epProbe(ns string, labels map[string]string) error {
	return l.c.Create(l.ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "ep-probe", Namespace: ns, Labels: labels},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "registry.invalid/x:1"}}}}, client.DryRunAll)
}

func TestLiveBundlesExternalProject(t *testing.T) {
	l := newLive(t)
	l.installCRDs()
	s := newBAScenario(l)
	reg := startOBRegistry(t, l)
	s.containers = append(s.containers, reg.name)

	// 1. Author and build.
	layout := epAuthor(t)
	v, err := projectbuild.Verify(layout)
	if err != nil {
		t.Fatal(err)
	}
	pred, err := os.ReadFile(filepath.Join(layout, projectbuild.ProvenanceFile))
	if err != nil {
		t.Fatal(err)
	}
	digest := v.ManifestDigest
	if v.Descriptor.Name != epBundle || v.Descriptor.Format != bundle.FormatV2 || v.Descriptor.Compatibility.Konstapel != scaffold.MinimumKonstapel {
		t.Fatalf("built %s %s format %s minimum %s", v.Descriptor.Name, v.Descriptor.Version, v.Descriptor.Format, v.Descriptor.Compatibility.Konstapel)
	}

	// 2. Push the same layout to three repositories, with the push library
	// of "konstapel bundle push".
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: reg.pool, MinVersion: tls.VersionTLS12}
	pushClient, err := registry.NewClient(registry.Options{Transport: tr,
		Credentials: publish.HostCredential(reg.host, registry.Credential{Username: "reader-a", Password: reg.users["reader-a"]})})
	if err != nil {
		t.Fatal(err)
	}
	push := func(variant string) string {
		t.Helper()
		repository := reg.host + "/external/" + variant + "/" + epBundle
		res, err := publish.Push(l.ctx, v.Archive, publish.PushTarget{Repository: repository, Client: pushClient})
		if err != nil || res.Digest != digest {
			t.Fatalf("push %s: %v", repository, err)
		}
		return repository
	}

	// 3. Sign and attest with Cosign and throwaway keys: the author's key
	// for the valid and the mismatched variant, another key for the
	// untrusted variant.
	keys := t.TempDir()
	author, authorPub, authorFP := epCosign(t, reg, keys, "author")
	stranger, _, _ := epCosign(t, reg, keys, "stranger")
	var doc map[string]any
	if err := json.Unmarshal(pred, &doc); err != nil {
		t.Fatal(err)
	}
	for _, d := range doc["buildDefinition"].(map[string]any)["resolvedDependencies"].([]any) {
		if m := d.(map[string]any); m["name"] == "bundle-definition" {
			m["digest"] = map[string]any{"sha256": strings.Repeat("c", 64)}
		}
	}
	mismatched, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	repos := map[string]string{}
	for _, c := range []struct {
		variant   string
		signer    *sign.Cosign
		predicate []byte
	}{{"valid", author, pred}, {"untrusted", stranger, pred}, {"mismatched-definition", author, mismatched}} {
		repository := push(c.variant)
		ref := repository + "@" + digest
		if err := c.signer.Sign(l.ctx, ref); err != nil {
			t.Fatalf("cosign sign %s: %v", c.variant, err)
		}
		if err := c.signer.Attest(l.ctx, ref, c.predicate); err != nil {
			t.Fatalf("cosign attest %s: %v", c.variant, err)
		}
		repos[c.variant] = repository
	}
	l.record("external-published", map[string]any{"bundle": epBundle, "version": v.Descriptor.Version, "digest": digest,
		"sourceRevision": v.Descriptor.Source.Revision, "definition": v.Record.Source.Definition, "repositories": repos,
		"signer": "cosign key mode (throwaway keys), sign and attest --type slsaprovenance1"})

	// 4. The cluster rule names the author's key, the project repository
	// and the builder ID of the build command.
	const ns = "konstapel-bundles-external"
	s.namespace(ns)
	src := func(variant string) bundle.BundleSource {
		return bundle.BundleSource{Name: epBundle, Repository: repos[variant],
			CredentialSecret: &bundle.ObjectRef{Name: obCredSecret},
			CA:               &bundle.ObjectRef{Kind: bundle.KindConfigMap, Name: obCAConfig},
			Publisher: bundle.Publisher{Type: bundle.SignerPublicKey, PublicKey: &bundle.ObjectRef{Kind: bundle.KindSecret, Name: obKeySecret, Key: "cosign.pub"},
				KeyFingerprint: authorFP, Provenance: bundle.ProvenanceRule{SourceRepository: epRepo, Builder: projectbuild.ProvenanceBuilder}}}
	}
	sourcesCM := func(variant string) *corev1.ConfigMap {
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: obSourcesCM}, Data: map[string]string{"sources.yaml": obSourcesYAML(t, src(variant))}}
	}
	for _, o := range []client.Object{
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: obCAConfig}, Data: map[string]string{"ca.crt": string(reg.caPEM)}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: obCredSecret}, Type: corev1.SecretTypeDockerConfigJson,
			Data: map[string][]byte{corev1.DockerConfigJsonKey: obDockerConfig(reg.host, "reader-a", reg.users["reader-a"])}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: obKeySecret}, Data: map[string][]byte{"cosign.pub": authorPub}},
		sourcesCM("untrusted"),
	} {
		l.obApply(o)
	}
	var stopMu sync.Mutex
	stop := l.startBundleManagerAt(ns, t.TempDir(), scaffold.MinimumKonstapel)
	t.Cleanup(func() {
		s.teardown()
		stopMu.Lock()
		defer stopMu.Unlock()
		stop()
	})
	profile := func(name string) *v1alpha1.ComplianceProfile {
		p := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: v1alpha1.ComplianceProfileSpec{Bundle: v1alpha1.BundleReference{Name: epBundle, Digest: digest}, Baseline: scaffold.DefaultBaseline,
				Policies: []v1alpha1.ProfilePolicy{{Name: epPolicy, Parameters: &apiextensionsv1.JSON{Raw: []byte(`{"labels":[{"key":"team"}]}`)}}}}}
		if err := l.c.Create(l.ctx, p); err != nil {
			t.Fatal(err)
		}
		s.profiles = append(s.profiles, name)
		return p
	}
	binding := func(name, profile string) {
		b := bindingObj(name, profile, v1alpha1.ModeDeny, map[string]v1alpha1.LabelValue{envLabel: v1alpha1.LabelValue(name)})
		b.SetUID("")
		if err := l.c.Create(l.ctx, b); err != nil {
			t.Fatal(err)
		}
		s.bindings = append(s.bindings, name)
	}

	// Rejected: proofs of a key that the rule does not name, and the
	// author's attestation with a mismatched bundle.yaml digest. Each
	// delivers nothing, and a Pod without the label is admitted.
	s.namespace("ep-reject")
	rejected := map[string]string{}
	for _, c := range []struct{ variant, class string }{
		{"untrusted", "(Untrusted)"},
		{"mismatched-definition", "provenance materials contradict the bundle payload"},
	} {
		l.obApply(sourcesCM(c.variant))
		p := profile("ep-" + c.variant)
		binding("ep-reject", p.Name)
		rejected[c.variant] = l.waitProfile(p.Name, v1alpha1.ReasonContentUnavailable, c.class)
		l.baNothingDelivered("ep-reject", v1alpha1.ReasonContentUnavailable)
		if err := l.epProbe("ep-reject", nil); err != nil {
			t.Fatalf("%s: a Pod without the label was denied although nothing was delivered: %v", c.variant, err)
		}
		s.remove([]string{"ep-reject"}, []string{p.Name})
	}
	l.record("external-rejected", map[string]any{"rejected": rejected, "delivered": "nothing; a Pod without the label is admitted"})

	// Accepted: the author's proofs under the author's rule.
	l.obApply(sourcesCM("valid"))
	s.namespace("ep-deny")
	p := profile("ep-acme")
	binding("ep-deny", p.Name)
	l.waitProfile(p.Name, "Resolved", "")
	b := l.waitReady("ep-deny", 1)
	if b.Status.Profile == nil || b.Status.Profile.BundleDigest != digest {
		t.Fatalf("ep-deny status does not name %s: %s", digest, toJSON(b.Status))
	}
	applied := l.policiesFor("ep-deny")
	if len(applied) != 1 {
		t.Fatalf("ep-deny policies %v", applied)
	}
	pol := l.policy(applied[0])
	actions, _, _ := unstructured.NestedStringSlice(pol.Object, "spec", "validationActions")
	if a := pol.GetAnnotations(); a[targeting.AnnotationBundleDigest] != digest || a[targeting.AnnotationBundle] != epBundle || len(actions) != 1 || actions[0] != string(v1alpha1.ModeDeny) {
		t.Fatalf("the delivered policy is not the Deny rendering of %s@%s: %v %v", epBundle, digest, a, actions)
	}
	var deniedMsg string
	l.eventually("ep-deny denies a Pod without the team label", func() (bool, string) {
		err := l.epProbe("ep-deny", nil)
		if err == nil {
			return false, "admitted"
		}
		deniedMsg = err.Error()
		return true, ""
	})
	if err := l.epProbe("ep-deny", map[string]string{"team": "platform"}); err != nil {
		t.Fatalf("a Pod with the team label was denied: %v", err)
	}
	l.record("external-delivered", map[string]any{"digest": digest, "binding": "ep-deny", "policy": applied[0],
		"withoutLabel": deniedMsg, "withLabel": "admitted", "builder": projectbuild.ProvenanceBuilder, "controller": epCandidate(t)})
}
