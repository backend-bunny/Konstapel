package provfixture

import (
	"path/filepath"

	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/bundle/registry"
)

// BuilderRevision is the organization builder's own revision that the
// provenance of the named-baseline fixtures records.
const BuilderRevision = "591d6fea5e6517bffc906540cec1e94c3def738a"

// Baseline is the one named baseline of the subject of LoadV2.
const Baseline = bundletest.OfficialBaseline

// LoadV2 is Load for content with named baselines (bundle format v2,
// enable-independent-bundle-authoring 6.1): the subject is the official
// format v2 candidate bundles/<Name>/definition.json, built in memory by
// bundletest.Official (minimum controller release 0.7.0), and the proofs
// are those of two fresh in-memory keys (bundletest.Signer): the signature
// and provenance that `cosign sign --key` and `cosign attest --key --type
// slsaprovenance1` produce without a transparency log. The proof names are
// the ones of Load: sign-org, sign-other, prov-valid, prov-valid-other and
// prov-wrong-builder. The keys exist only in the test process.
func LoadV2() (*Fixtures, error) {
	repo := filepath.Join(dir(), "..", "..", "..", "..", "..")
	a, err := bundletest.Official(repo, bundletest.OfficialOptions{V2: true})
	if err != nil {
		return nil, err
	}
	org, err := bundletest.NewSigner()
	if err != nil {
		return nil, err
	}
	other, err := bundletest.NewSigner()
	if err != nil {
		return nil, err
	}
	f := &Fixtures{Manifest: a.Manifest, Layer: a.Layer, Subject: a.ManifestDigest, LayerDigest: a.LayerDigest,
		FPOrg: org.Fingerprint, FPOther: other.Fingerprint, PubOrg: org.PublicKey, PubOther: other.PublicKey,
		Proofs: map[string]registry.Proof{}}
	for _, p := range []struct {
		signer          *bundletest.Signer
		builder         string
		signature, prov string
	}{
		{org, Builder, "sign-org", "prov-valid"},
		{other, Builder, "sign-other", "prov-valid-other"},
		{org, "https://ci.example.test/konstapel/other-builder@refs/heads/main", "", "prov-wrong-builder"},
	} {
		res, err := p.signer.Result(a, Repository, p.builder, BuilderRevision)
		if err != nil {
			return nil, err
		}
		for _, proof := range res.Proofs {
			switch {
			case proof.Kind == registry.ProofSignature && p.signature != "":
				f.Proofs[p.signature] = proof
			case proof.Kind == registry.ProofProvenance:
				f.Proofs[p.prov] = proof
			}
		}
	}
	return f, nil
}
