package bundletest

import (
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/registry"
)

// ResultFor is the retrieval of a from repository with a signature by s
// and a provenance attestation by s of predicate, as `cosign sign --key`
// and `cosign attest --key --type slsaprovenance1 --predicate` write them
// without a transparency log.
func (s *Signer) ResultFor(a *bundle.Archive, repository string, predicate []byte) (*registry.Result, error) {
	sig, err := s.proof(a, registry.ProofSignature, predicateSign, []byte("{}"))
	if err != nil {
		return nil, err
	}
	prov, err := s.Attestation(a, predicate)
	if err != nil {
		return nil, err
	}
	return &registry.Result{Repository: repository, Digest: a.ManifestDigest, Manifest: a.Manifest, LayerDigest: a.LayerDigest, Layer: a.Layer,
		Proofs: []registry.Proof{sig, prov}}, nil
}

// Signature is the referrer of a signature by s of a's manifest digest.
func (s *Signer) Signature(a *bundle.Archive) (registry.Proof, error) {
	return s.proof(a, registry.ProofSignature, predicateSign, []byte("{}"))
}

// Attestation is the referrer of a SLSA provenance v1 attestation by s of
// predicate for a's manifest digest.
func (s *Signer) Attestation(a *bundle.Archive, predicate []byte) (registry.Proof, error) {
	return s.proof(a, registry.ProofProvenance, predicateProvenance, predicate)
}
