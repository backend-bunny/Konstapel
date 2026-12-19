// Package clirelease holds the non-public rehearsal signer for the native CLI
// release (add-kubectl-plugin task 4.1). The release workflow attests the
// archives with GitHub artifact attestations; this test code issues
// look-alike attestation bundles from a disposable, in-memory certificate
// authority and timestamp authority instead, so that
// scripts/ci/test_cli_release.py can run the documented `gh attestation
// verify` commands offline (--bundle with --custom-trusted-root) against
// real archives, altered archives and wrong identities. Nothing here
// contacts Sigstore, Rekor or GitHub, and nothing is published.
package clirelease

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	sgbundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"
	sigdsse "github.com/sigstore/sigstore/pkg/signature/dsse"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	bundleMediaType = "application/vnd.dev.sigstore.bundle.v0.3+json"
	slsaProvenance  = "https://slsa.dev/provenance/v1"
	githubIssuer    = "https://token.actions.githubusercontent.com"
	// The organization of the rehearsal CA. It is neither "sigstore.dev"
	// nor "GitHub, Inc.", so `gh attestation verify --custom-trusted-root`
	// uses its custom-root policy: a signed timestamp is required.
	rehearsalOrg = "Konstapel release rehearsal"
)

// Attestation is one bundle to issue. The fields are the values that a
// GitHub Actions OIDC token puts in a Fulcio certificate.
type Attestation struct {
	Name     string   `json:"name"`     // output file: NAME.sigstore.json
	Subjects []string `json:"subjects"` // files whose sha256 the statement names
	Repo     string   `json:"repo"`     // owner/name
	Workflow string   `json:"workflow"` // .github/workflows/x.yml
	Ref      string   `json:"ref"`      // refs/heads/main
	Commit   string   `json:"commit"`   // source commit
	Runner   string   `json:"runner"`   // github-hosted or self-hosted
	// Untrusted signs with a second CA that the trusted root omits.
	Untrusted bool `json:"untrusted"`
}

type authority struct {
	root, inter *x509.Certificate
	key         *ecdsa.PrivateKey
}

func newAuthority() (*authority, error) {
	rk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	name := pkix.Name{Organization: []string{rehearsalOrg}, CommonName: "rehearsal root"}
	rt := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: name, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true}
	rc, err := sign(rt, rt, &rk.PublicKey, rk)
	if err != nil {
		return nil, err
	}
	ik, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	it := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{Organization: []string{rehearsalOrg}, CommonName: "rehearsal intermediate"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour), KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true}
	ic, err := sign(it, rc, &ik.PublicKey, rk)
	if err != nil {
		return nil, err
	}
	return &authority{root: rc, inter: ic, key: ik}, nil
}

func sign(tmpl, parent *x509.Certificate, pub crypto.PublicKey, key crypto.Signer) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func utf8Ext(oid asn1.ObjectIdentifier, value string) (pkix.Extension, error) {
	v, err := asn1.MarshalWithParams(value, "utf8")
	return pkix.Extension{Id: oid, Value: v}, err
}

func fulcioOID(n int) asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, n}
}

// leaf issues a Fulcio-style certificate with the GitHub Actions extensions
// that `gh attestation verify` checks.
func (a *authority) leaf(at Attestation) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	repoURL := "https://github.com/" + at.Repo
	workflowRef := repoURL + "/" + at.Workflow + "@" + at.Ref
	san, err := url.Parse(workflowRef)
	if err != nil {
		return nil, nil, err
	}
	owner := at.Repo[:len(at.Repo)-len(filepath.Base(at.Repo))-1]
	exts := []pkix.Extension{{Id: fulcioOID(1), Value: []byte(githubIssuer)}}
	for _, kv := range []struct {
		n int
		v string
	}{
		{8, githubIssuer}, {9, workflowRef}, {10, at.Commit}, {11, at.Runner}, {12, repoURL}, {13, at.Commit},
		{14, at.Ref}, {16, "https://github.com/" + owner}, {18, workflowRef}, {19, at.Commit}, {20, "push"},
		{21, repoURL + "/actions/runs/1/attempts/1"}, {22, "public"},
	} {
		e, err := utf8Ext(fulcioOID(kv.n), kv.v)
		if err != nil {
			return nil, nil, err
		}
		exts = append(exts, e)
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(10 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		URIs: []*url.URL{san}, ExtraExtensions: exts}
	cert, err := sign(tmpl, a.inter, &key.PublicKey, a.key)
	return cert, key, err
}

func statement(at Attestation) ([]byte, error) {
	type subject struct {
		Name   string            `json:"name"`
		Digest map[string]string `json:"digest"`
	}
	var subjects []subject
	for _, p := range at.Subjects {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		s := sha256.Sum256(b)
		subjects = append(subjects, subject{Name: filepath.Base(p), Digest: map[string]string{"sha256": hex.EncodeToString(s[:])}})
	}
	repoURL := "https://github.com/" + at.Repo
	return json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       subjects,
		"predicateType": slsaProvenance,
		"predicate": map[string]any{
			"buildDefinition": map[string]any{
				"buildType":          "https://actions.github.io/buildtypes/workflow/v1",
				"externalParameters": map[string]any{"workflow": map[string]string{"ref": at.Ref, "repository": repoURL, "path": at.Workflow}},
				"resolvedDependencies": []any{map[string]any{"uri": "git+" + repoURL + "@" + at.Ref,
					"digest": map[string]string{"gitCommit": at.Commit}}},
			},
			"runDetails": map[string]any{"builder": map[string]string{"id": "https://github.com/actions/runner/" + at.Runner},
				"metadata": map[string]string{"invocationId": "rehearsal"}},
		},
	})
}

// issue writes one Sigstore bundle v0.3: certificate, DSSE envelope and an
// RFC 3161 timestamp, without a transparency log entry (the trusted root
// lists no log, so none is required).
func issue(a *authority, tsa *ca.VirtualSigstore, at Attestation) ([]byte, error) {
	cert, key, err := a.leaf(at)
	if err != nil {
		return nil, err
	}
	stmt, err := statement(at)
	if err != nil {
		return nil, err
	}
	sv, err := signature.LoadECDSASigner(key, crypto.SHA256)
	if err != nil {
		return nil, err
	}
	signer, err := dsse.NewEnvelopeSigner(&sigdsse.SignerAdapter{SignatureSigner: sv, Pub: &key.PublicKey})
	if err != nil {
		return nil, err
	}
	env, err := signer.SignPayload(context.Background(), "application/vnd.in-toto+json", stmt)
	if err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if err != nil {
		return nil, err
	}
	tsr, err := tsa.TimestampResponse(sig)
	if err != nil {
		return nil, err
	}
	return protojson.Marshal(&protobundle.Bundle{
		MediaType: bundleMediaType,
		VerificationMaterial: &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_Certificate{Certificate: &protocommon.X509Certificate{RawBytes: cert.Raw}},
			TimestampVerificationData: &protobundle.TimestampVerificationData{
				Rfc3161Timestamps: []*protocommon.RFC3161SignedTimestamp{{SignedTimestamp: tsr}},
			},
		},
		Content: &protobundle.Bundle_DsseEnvelope{DsseEnvelope: &protodsse.Envelope{
			Payload: stmt, PayloadType: env.PayloadType, Signatures: []*protodsse.Signature{{Sig: sig}},
		}},
	})
}

// trustedRoot is the one-line trusted_root.jsonl that gh reads: the
// rehearsal CA and the timestamp authority, no logs.
func trustedRoot(a *authority, tsa *ca.VirtualSigstore) ([]byte, error) {
	cas := []root.CertificateAuthority{&root.FulcioCertificateAuthority{Root: a.root, Intermediates: []*x509.Certificate{a.inter},
		ValidityPeriodStart: time.Now().Add(-time.Hour), ValidityPeriodEnd: time.Now().Add(2 * time.Hour), URI: "https://fulcio.rehearsal.invalid"}}
	tr, err := root.NewTrustedRoot(root.TrustedRootMediaType01, cas, map[string]*root.TransparencyLog{}, tsa.TimestampingAuthorities(),
		map[string]*root.TransparencyLog{})
	if err != nil {
		return nil, err
	}
	raw, err := tr.MarshalJSON()
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// write issues every requested bundle into dir and writes trusted_root.jsonl.
func write(dir string, specs []Attestation) error {
	trusted, err := newAuthority()
	if err != nil {
		return err
	}
	other, err := newAuthority()
	if err != nil {
		return err
	}
	tsa, err := ca.NewVirtualSigstore()
	if err != nil {
		return err
	}
	for _, s := range specs {
		a := trusted
		if s.Untrusted {
			a = other
		}
		b, err := issue(a, tsa, s)
		if err != nil {
			return fmt.Errorf("%s: %w", s.Name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, s.Name+".sigstore.json"), append(b, '\n'), 0o644); err != nil {
			return err
		}
	}
	tr, err := trustedRoot(trusted, tsa)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "trusted_root.jsonl"), tr, 0o644)
}

// TestWriteRehearsalAttestations is the entry point of the Python
// rehearsal: KONSTAPEL_REHEARSAL_SPEC names a JSON list of Attestation and
// KONSTAPEL_REHEARSAL_OUT an existing directory. Without them it is skipped.
func TestWriteRehearsalAttestations(t *testing.T) {
	spec, out := os.Getenv("KONSTAPEL_REHEARSAL_SPEC"), os.Getenv("KONSTAPEL_REHEARSAL_OUT")
	if spec == "" || out == "" {
		t.Skip("KONSTAPEL_REHEARSAL_SPEC and KONSTAPEL_REHEARSAL_OUT are not set")
	}
	raw, err := os.ReadFile(spec)
	if err != nil {
		t.Fatal(err)
	}
	var specs []Attestation
	if err := json.Unmarshal(raw, &specs); err != nil {
		t.Fatal(err)
	}
	if err := write(out, specs); err != nil {
		t.Fatal(err)
	}
}

// TestRehearsalBundlesVerify keeps the signer honest without gh: a bundle
// verifies with sigstore-go under the policy that gh uses for a custom
// trusted root, and does not verify for other bytes or from another CA.
func TestRehearsalBundlesVerify(t *testing.T) {
	dir := t.TempDir()
	artifact := filepath.Join(dir, "konstapel_0.0.0_linux_amd64.tar.gz")
	if err := os.WriteFile(artifact, []byte("archive bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	base := Attestation{Subjects: []string{artifact}, Repo: "backend-bunny/Konstapel", Workflow: ".github/workflows/release-please.yml",
		Ref: "refs/heads/main", Commit: "0123456789abcdef0123456789abcdef01234567", Runner: "github-hosted"}
	good, foreign := base, base
	good.Name, foreign.Name, foreign.Untrusted = "good", "foreign", true
	if err := write(dir, []Attestation{good, foreign}); err != nil {
		t.Fatal(err)
	}
	trJSON, err := os.ReadFile(filepath.Join(dir, "trusted_root.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	tr, err := root.NewTrustedRootFromJSON(trJSON)
	if err != nil {
		t.Fatal(err)
	}
	v, err := verify.NewVerifier(tr, verify.WithObserverTimestamps(1))
	if err != nil {
		t.Fatal(err)
	}
	identity, err := verify.NewShortCertificateIdentity(githubIssuer, "",
		"", `^https://github\.com/backend-bunny/Konstapel/\.github/workflows/release-please\.yml@refs/heads/main$`)
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, content []byte) error {
		b, err := sgbundle.LoadJSONFromPath(filepath.Join(dir, name+".sigstore.json"))
		if err != nil {
			t.Fatal(err)
		}
		s := sha256.Sum256(content)
		res, err := v.Verify(b, verify.NewPolicy(verify.WithArtifactDigest("sha256", s[:]), verify.WithCertificateIdentity(identity)))
		if err != nil {
			return err
		}
		if got := res.Signature.Certificate.SourceRepositoryDigest; got != base.Commit {
			t.Fatalf("source digest %q", got)
		}
		if got := res.Signature.Certificate.SourceRepositoryRef; got != base.Ref {
			t.Fatalf("source ref %q", got)
		}
		return nil
	}
	if err := check("good", []byte("archive bytes")); err != nil {
		t.Fatalf("rehearsal bundle does not verify: %v", err)
	}
	if err := check("good", []byte("altered bytes")); err == nil {
		t.Fatal("an altered artifact verified")
	}
	if err := check("foreign", []byte("archive bytes")); err == nil {
		t.Fatal("a bundle from an untrusted CA verified")
	}
}
