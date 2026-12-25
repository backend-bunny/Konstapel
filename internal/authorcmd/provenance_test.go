package authorcmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/bundle/projectbuild"
	"github.com/backend-bunny/Konstapel/internal/bundle/registry"
	"github.com/backend-bunny/Konstapel/internal/bundle/registry/kubeaccess"
	"github.com/backend-bunny/Konstapel/internal/bundle/verify"
)

// staticCredential is the write credential of the test registry.
type staticCredential registry.Credential

func (c staticCredential) Credential(context.Context, bundle.BundleSource, string) (registry.Credential, error) {
	return registry.Credential(c), nil
}

// attach writes a referrer manifest (manifest) with the Sigstore bundle of
// p, as `cosign sign` and `cosign attest` do. The test registry has no
// referrers API, so the referrers tag schema index carries it.
func attach(t *testing.T, s *registry.Session, p registry.Proof, manifest []byte) {
	t.Helper()
	ctx := t.Context()
	repo := s.Repository
	cfg := ocispec.Descriptor{MediaType: bundle.EmptyConfigMediaType, Digest: bundle.EmptyConfigDigest, Size: 2}
	if ok, _ := repo.Blobs().Exists(ctx, cfg); !ok {
		if err := repo.Blobs().Push(ctx, cfg, bytes.NewReader([]byte("{}"))); err != nil {
			t.Fatal(s.Err("push config", err))
		}
	}
	bd := ocispec.Descriptor{MediaType: p.BundleMediaType, Digest: digest.Digest(p.BundleDigest), Size: int64(len(p.Bundle))}
	if err := repo.Blobs().Push(ctx, bd, bytes.NewReader(p.Bundle)); err != nil {
		t.Fatal(s.Err("push bundle", err))
	}
	md := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: digest.FromBytes(manifest), Size: int64(len(manifest))}
	if err := repo.Manifests().Push(ctx, md, bytes.NewReader(manifest)); err != nil {
		t.Fatal(s.Err("push referrer", err))
	}
}

// retarget returns referrer manifest m with the subject of a.
func retarget(t *testing.T, m []byte, a *bundle.Archive) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(m, &doc); err != nil {
		t.Fatal(err)
	}
	doc["subject"] = map[string]any{"mediaType": ocispec.MediaTypeImageManifest, "digest": a.ManifestDigest, "size": len(a.Manifest)}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestExternalProjectProvenance is the end-to-end path of an external
// author (enable-independent-bundle-authoring task 5.5): build a project
// outside the Konstapel repository, push it to a disposable registry,
// attest the written provenance.json for the pushed digest with the
// author's own throwaway key in the Cosign layout, and verify it with the
// retrieval and verification code of the controller under a rule that
// names the author's key and repository. Neither build nor push signs.
// The verifier refuses an attestation of another subject, an untrusted
// signer, a mismatched bundle.yaml digest and the rule of the official
// release workflow.
func TestExternalProjectProvenance(t *testing.T) {
	layout := buildLayout(t)
	v, err := projectbuild.Verify(layout)
	if err != nil {
		t.Fatal(err)
	}
	pred, err := os.ReadFile(filepath.Join(layout, projectbuild.ProvenanceFile))
	if err != nil {
		t.Fatal(err)
	}
	reg := newTestRegistry(t)
	cred := staticCredential{Username: reg.user, Password: reg.pass}
	client, err := registry.NewClient(registry.Options{Transport: reg.srv.Client().Transport, Credentials: cred})
	if err != nil {
		t.Fatal(err)
	}
	author, err := bundletest.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := bundletest.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	reader := kubeaccess.NewMemoryReader()
	for name, s := range map[string]*bundletest.Signer{"acme-key": author, "stranger-key": stranger} {
		reader.Put(bundle.KindSecret, name, kubeaccess.NewObject("Opaque", map[string][]byte{bundle.DefaultPublicKey: s.PublicKey}))
	}
	verifier, err := verify.New(reader)
	if err != nil {
		t.Fatal(err)
	}
	rule := func(repository string) bundle.BundleSource {
		return bundle.BundleSource{Name: "acme", Repository: repository, Publisher: bundle.Publisher{
			Type: bundle.SignerPublicKey, PublicKey: &bundle.ObjectRef{Kind: bundle.KindSecret, Name: "acme-key"}, KeyFingerprint: author.Fingerprint,
			Provenance: bundle.ProvenanceRule{SourceRepository: repo, Builder: projectbuild.ProvenanceBuilder}}}
	}
	// publish pushes the layout with the push command and attaches the
	// signature by signer and the attestation whose referrer manifest is
	// attestation (nil: the attestation of pred by signer).
	publish := func(name string, signer *bundletest.Signer, attestation func() (registry.Proof, []byte)) string {
		t.Helper()
		repository := reg.host() + "/acme/" + name
		t.Setenv("BUNDLE_REGISTRY_USERNAME", reg.user)
		t.Setenv("BUNDLE_REGISTRY_PASSWORD", reg.pass)
		code, out, errOut := run("push", "--repository", repository, layout)
		if code != 0 || !strings.Contains(out, "Manifest digest: "+v.ManifestDigest) || !strings.Contains(out, "The bundle is not signed.") {
			t.Fatalf("push: exit %d stdout %q stderr %q", code, out, errOut)
		}
		s, err := client.Open(t.Context(), bundle.BundleSource{Name: "acme", Repository: repository})
		if err != nil {
			t.Fatal(err)
		}
		sig, err := signer.Signature(v.Archive)
		if err != nil {
			t.Fatal(err)
		}
		attach(t, s, sig, sig.Manifest)
		var att registry.Proof
		manifest := []byte(nil)
		if attestation == nil {
			if att, err = signer.Attestation(v.Archive, pred); err != nil {
				t.Fatal(err)
			}
			manifest = att.Manifest
		} else {
			att, manifest = attestation()
		}
		attach(t, s, att, manifest)
		return repository
	}
	accept := func(src bundle.BundleSource) (*verify.Accepted, error) {
		t.Helper()
		res, err := client.Fetch(t.Context(), src, v.ManifestDigest)
		if err != nil {
			t.Fatal(err)
		}
		if res.ReferrersSource != registry.ReferrersFromTagSchema {
			t.Errorf("referrers from %q, want the tag schema fallback", res.ReferrersSource)
		}
		return verifier.Accept(t.Context(), src, res)
	}

	// The pushed bundle without proofs is not accepted.
	t.Setenv("BUNDLE_REGISTRY_USERNAME", reg.user)
	t.Setenv("BUNDLE_REGISTRY_PASSWORD", reg.pass)
	unsigned := reg.host() + "/acme/unsigned"
	if code, _, errOut := run("push", "--repository", unsigned, layout); code != 0 {
		t.Fatal(errOut)
	}
	if res, err := client.Fetch(t.Context(), rule(unsigned), v.ManifestDigest); err != nil {
		t.Fatal(err)
	} else if _, err := verifier.Accept(t.Context(), rule(unsigned), res); !errors.Is(err, registry.ErrMissingProofs) {
		t.Fatalf("unsigned: %v", err)
	}

	// Accepted: the author's key, repository and the build command's builder.
	accepted := publish("labels", author, nil)
	acc, err := accept(rule(accepted))
	if err != nil {
		t.Fatal(err)
	}
	p := acc.Provenance
	if p.Subject != v.ManifestDigest || p.SourceRepository != repo || p.SourceRevision != v.Descriptor.Source.Revision ||
		p.DefinitionPath != "acme/bundle.yaml" || p.DefinitionFormat != bundle.ProjectFormatV1 || p.Definition.Digest != "sha256:"+v.Record.Source.Definition ||
		p.Builder != projectbuild.ProvenanceBuilder || p.BuilderRevision != "9.9.9" {
		t.Fatalf("provenance %+v", p)
	}
	if acc.Receipt.Signer.Kind != bundle.SignerPublicKey || acc.Receipt.Subject.Digest != v.ManifestDigest {
		t.Fatalf("receipt %+v", acc.Receipt)
	}

	t.Run("attestation of another subject", func(t *testing.T) {
		// The author's attestation of another digest, listed as a
		// referrer of this bundle.
		repository := publish("wrong-subject", author, func() (registry.Proof, []byte) {
			other := *v.Archive
			other.ManifestDigest = "sha256:" + strings.Repeat("0", 64)
			att, err := author.Attestation(&other, pred)
			if err != nil {
				t.Fatal(err)
			}
			return att, retarget(t, att.Manifest, v.Archive)
		})
		_, err := accept(rule(repository))
		if !errors.Is(err, verify.ErrNoValidProof) || !errors.Is(err, verify.ErrSubject) {
			t.Fatalf("error %v", err)
		}
	})

	t.Run("untrusted signer", func(t *testing.T) {
		repository := publish("stranger", stranger, nil)
		_, err := accept(rule(repository))
		if !errors.Is(err, verify.ErrNoValidProof) {
			t.Fatalf("error %v", err)
		}
		// The same proofs under a rule that names the stranger's key are
		// accepted: the rule, not the bundle, selects the signer.
		src := rule(repository)
		src.Publisher.PublicKey.Name, src.Publisher.KeyFingerprint = "stranger-key", stranger.Fingerprint
		if _, err := accept(src); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("mismatched definition digest", func(t *testing.T) {
		var doc map[string]any
		if err := json.Unmarshal(pred, &doc); err != nil {
			t.Fatal(err)
		}
		for _, d := range doc["buildDefinition"].(map[string]any)["resolvedDependencies"].([]any) {
			if m := d.(map[string]any); m["name"] == verify.MaterialDefinition {
				m["digest"] = map[string]any{"sha256": strings.Repeat("c", 64)}
			}
		}
		bad, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		repository := publish("mismatched-definition", author, func() (registry.Proof, []byte) {
			att, err := author.Attestation(v.Archive, bad)
			if err != nil {
				t.Fatal(err)
			}
			return att, att.Manifest
		})
		if _, err := accept(rule(repository)); !errors.Is(err, verify.ErrProvenanceMaterial) {
			t.Fatalf("error %v", err)
		}
	})

	t.Run("rule of the official release workflow", func(t *testing.T) {
		// The author's proofs do not satisfy a rule that names the official
		// builder, and the official identity is not implied for the
		// author's rule.
		src := rule(accepted)
		src.Publisher.Provenance.Builder = "https://github.com/backend-bunny/Konstapel/.github/workflows/bundle-release.yml@refs/heads/main"
		if _, err := accept(src); !errors.Is(err, verify.ErrProvenanceBuilder) {
			t.Fatalf("error %v", err)
		}
		src = rule(accepted)
		src.Publisher.Provenance.SourceRepository = "https://github.com/backend-bunny/Konstapel"
		if _, err := accept(src); !errors.Is(err, verify.ErrProvenanceSource) {
			t.Fatalf("error %v", err)
		}
	})
}
