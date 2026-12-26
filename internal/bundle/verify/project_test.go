package verify

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/buildrecord"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest/projecttest"
	"github.com/backend-bunny/Konstapel/internal/bundle/registry"
	"github.com/backend-bunny/Konstapel/internal/bundle/registry/kubeaccess"
)

// The provenance rules of a project build (docs/policy-bundles.md, "Bundle
// provenance v1", the project form; enable-independent-bundle-authoring
// task 5.5). The payload is the synthetic project build of package
// bundletest: format v2 with the build record content/build.json and the
// fixture result content/test-result.json. The predicate is
// projecttest.ProjectProvenance, written from the documented contract.

// projectFixture is a project build, its valid predicate and an
// organization key that the rule trusts.
type projectFixture struct {
	a      *bundle.Archive
	d      *bundle.Descriptor
	pred   []byte
	priv   *ecdsa.PrivateKey
	reader *kubeaccess.MemoryReader
	src    bundle.BundleSource
}

func newProjectFixture(t *testing.T, o projecttest.ProjectOptions) projectFixture {
	t.Helper()
	a, err := projecttest.Project(o)
	if err != nil {
		t.Fatal(err)
	}
	pred, err := projecttest.ProjectProvenance(a, buildrecord.Builder)
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pubPEM, fp := pemPublicKey(t, &priv.PublicKey)
	r := kubeaccess.NewMemoryReader()
	putValue(r, bundle.KindSecret, "author", bundle.DefaultPublicKey, pubPEM)
	src := keySource("author", fp)
	src.Name = a.Descriptor.Name
	src.Repository = "registry.example.test/acme/labels"
	src.Publisher.Provenance = bundle.ProvenanceRule{SourceRepository: a.Descriptor.Source.Repository, Builder: buildrecord.Builder}
	return projectFixture{a: a, d: a.Descriptor, pred: pred, priv: priv, reader: r, src: src}
}

// result is the retrieval with a signature and an attestation of pred,
// both by priv, for subject.
func (f projectFixture) result(t *testing.T, priv *ecdsa.PrivateKey, subject string, pred []byte) *registry.Result {
	t.Helper()
	sig := referrerProof(t, registry.ProofSignature, subject, keyBundle(t, priv, statementFor(subject, registry.CosignSignPredicateType), ""))
	prov := referrerProof(t, registry.ProofProvenance, subject, keyBundle(t, priv, provenanceStatement(t, subject, pred), ""))
	return &registry.Result{Repository: f.src.Repository, Digest: f.a.ManifestDigest, Manifest: f.a.Manifest,
		LayerDigest: f.a.LayerDigest, Layer: f.a.Layer, Proofs: []registry.Proof{sig, prov}}
}

// edit returns a changed copy of the predicate.
func editPredicate(t *testing.T, pred []byte, fn func(p map[string]any)) []byte {
	t.Helper()
	var p map[string]any
	if err := json.Unmarshal(pred, &p); err != nil {
		t.Fatal(err)
	}
	fn(p)
	out, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func pBD(p map[string]any) map[string]any { return p["buildDefinition"].(map[string]any) }
func pExt(p map[string]any) map[string]any {
	return pBD(p)["externalParameters"].(map[string]any)
}
func pDeps(p map[string]any) []any { return pBD(p)["resolvedDependencies"].([]any) }
func pDep(t *testing.T, p map[string]any, name string) map[string]any {
	t.Helper()
	for _, d := range pDeps(p) {
		if d.(map[string]any)["name"] == name {
			return d.(map[string]any)
		}
	}
	t.Fatalf("no %s material", name)
	return nil
}

// dropDeps removes the materials for which drop is true.
func dropDeps(p map[string]any, drop func(m map[string]any) bool) {
	var keep []any
	for _, d := range pDeps(p) {
		if !drop(d.(map[string]any)) {
			keep = append(keep, d)
		}
	}
	pBD(p)["resolvedDependencies"] = keep
}

func TestProjectProvenanceAccepted(t *testing.T) {
	ctx := context.Background()
	for _, path := range []string{projecttest.ProjectPath, "."} {
		t.Run(path, func(t *testing.T) {
			f := newProjectFixture(t, projecttest.ProjectOptions{Path: path})
			acc, err := newVerifier(t, f.reader, nil).Accept(ctx, f.src, f.result(t, f.priv, f.a.ManifestDigest, f.pred))
			wantErr(t, err)
			p := acc.Provenance
			defPath := path + "/bundle.yaml"
			if path == "." {
				defPath = "bundle.yaml"
			}
			if p.Subject != f.a.ManifestDigest || p.Builder != buildrecord.Builder || p.BuilderRevision != projecttest.ProjectKonstapel ||
				p.SourceRepository != f.d.Source.Repository || p.SourceRevision != f.d.Source.Revision ||
				p.DefinitionFormat != bundle.ProjectFormatV1 || p.DefinitionPath != defPath ||
				p.Definition.URI != "git+"+f.d.Source.Repository+"@"+f.d.Source.Revision+"#"+defPath ||
				p.Definition.Digest != "sha256:"+bundletestSum(projecttest.ProjectDefinition) || p.ContentDigest != f.d.ContentDigest() {
				t.Fatalf("provenance %+v", p)
			}
			// The fixture result and the three files of each of the two
			// policies; konstapel, Kyverno and the resolver.
			if len(p.Tests) != 7 || len(p.Tools) != 3 {
				t.Fatalf("tests %+v tools %+v", p.Tests, p.Tools)
			}
			if acc.Receipt.Provenance.Builder != buildrecord.Builder || acc.Receipt.Provenance.Revision != f.d.Source.Revision ||
				acc.Receipt.Subject.Digest != f.a.ManifestDigest || acc.Receipt.Signer.Kind != bundle.SignerPublicKey {
				t.Fatalf("receipt %+v", acc.Receipt)
			}
			// The retained evidence verifies again offline.
			rc, err := newVerifier(t, f.reader, nil).Recheck(ctx, f.src, acc.Recheck, f.a.Layer)
			if err != nil || rc.Outcome != RecheckValid {
				t.Fatalf("recheck %+v %v", rc, err)
			}
		})
	}
}

func bundletestSum(b []byte) string { return strings.TrimPrefix(sha(b), "sha256:") }

// TestProjectProvenanceRejected: every case is signed by a key and judged
// under a rule; only the named check can reject it.
func TestProjectProvenanceRejected(t *testing.T) {
	ctx := context.Background()
	f := newProjectFixture(t, projecttest.ProjectOptions{})
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherSubject := sha([]byte("another manifest"))
	edit := func(fn func(p map[string]any)) []byte { return editPredicate(t, f.pred, fn) }
	defPath := projecttest.ProjectPath + "/bundle.yaml"
	setPath := func(v string) func(p map[string]any) {
		return func(p map[string]any) {
			pExt(p)["definition"].(map[string]any)["path"] = v
			pDep(t, p, "bundle-definition")["uri"] = "git+" + f.d.Source.Repository + "@" + f.d.Source.Revision + "#" + v
		}
	}
	official, err := bundletest.Provenance(f.a, buildrecord.Builder, projecttest.ProjectKonstapel)
	if err != nil {
		t.Fatal(err)
	}
	// A payload whose build record and fixture result disagree with it.
	inconsistent := func(fn func(files map[string][]byte, rec *buildrecord.Record, res *buildrecord.Result)) func(t *testing.T) (*bundle.Archive, []byte) {
		return func(t *testing.T) (*bundle.Archive, []byte) {
			a, err := projecttest.Project(projecttest.ProjectOptions{Mutate: fn})
			if err != nil {
				t.Fatal(err)
			}
			// The predicate states the payload's own records where they
			// parse, as a writer that skipped the check would.
			p := editPredicate(t, f.pred, func(p map[string]any) {
				pDep(t, p, "bundle-content")["digest"] = map[string]any{"sha256": strings.TrimPrefix(a.Descriptor.ContentDigest(), "sha256:")}
				for _, d := range pDeps(p) {
					m := d.(map[string]any)
					if m["name"] == "test" {
						for _, file := range a.Descriptor.Files {
							if "bundle-file:"+file.Path == m["uri"] {
								m["digest"] = map[string]any{"sha256": file.SHA256}
							}
						}
					}
				}
			})
			return a, p
		}
	}
	src := f.src
	with := func(fn func(s *bundle.BundleSource)) bundle.BundleSource { s := src; fn(&s); return s }
	cases := []struct {
		name    string
		src     bundle.BundleSource
		pred    []byte
		signer  *ecdsa.PrivateKey
		subject string
		payload func(t *testing.T) (*bundle.Archive, []byte)
		want    []error
	}{
		{name: "valid", pred: f.pred},
		// Subject and signer.
		{name: "attestation for another subject", pred: f.pred, subject: otherSubject, want: []error{ErrNoValidProof, ErrSubject}},
		{name: "untrusted signer", pred: f.pred, signer: other, want: []error{ErrNoValidProof, ErrSignature}},
		{name: "rule of the official release workflow identity", src: with(func(s *bundle.BundleSource) {
			s.Publisher = bundle.Publisher{Type: bundle.SignerKeyless, Issuer: bundle.GitHubActionsIssuer,
				Identity:   "https://github.com/backend-bunny/Konstapel/.github/workflows/bundle-release.yml@refs/heads/main",
				Provenance: bundle.ProvenanceRule{SourceRepository: f.d.Source.Repository, Builder: "https://github.com/backend-bunny/Konstapel/.github/workflows/bundle-release.yml@refs/heads/main"}}
		}), pred: f.pred, want: []error{ErrNoValidProof, ErrSigner}},
		{name: "rule names another builder", src: with(func(s *bundle.BundleSource) { s.Publisher.Provenance.Builder = "https://ci.example.test/other" }),
			pred: f.pred, want: []error{ErrProvenanceBuilder}},
		// Source.
		{name: "rule names another source repository", src: with(func(s *bundle.BundleSource) {
			s.Publisher.Provenance.SourceRepository = "https://git.example.com/acme/fork"
		}), pred: f.pred, want: []error{ErrProvenanceSource}},
		{name: "attested repository is not the rule's", pred: edit(func(p map[string]any) {
			pExt(p)["source"].(map[string]any)["repository"] = "https://git.example.com/acme/fork"
			pDep(t, p, "source")["uri"] = "git+https://git.example.com/acme/fork"
		}), want: []error{ErrProvenanceSource}},
		{name: "another commit", pred: edit(func(p map[string]any) {
			c := strings.Repeat("b", 40)
			pExt(p)["source"].(map[string]any)["commit"] = c
			pDep(t, p, "source")["digest"] = map[string]any{"gitCommit": c}
			pDep(t, p, "bundle-definition")["uri"] = "git+" + f.d.Source.Repository + "@" + c + "#" + defPath
		}), want: []error{ErrProvenanceSource}},
		{name: "definition at another commit", pred: edit(func(p map[string]any) {
			pDep(t, p, "bundle-definition")["uri"] = "git+" + f.d.Source.Repository + "@" + strings.Repeat("b", 40) + "#" + defPath
		}), want: []error{ErrProvenanceMaterial}},
		// Definition.
		{name: "mismatched definition digest", pred: edit(func(p map[string]any) {
			pDep(t, p, "bundle-definition")["digest"] = map[string]any{"sha256": strings.Repeat("c", 64)}
		}), want: []error{ErrProvenanceMaterial}},
		{name: "definition path of another project", pred: edit(setPath("policies/other/bundle.yaml")), want: []error{ErrProvenanceMaterial}},
		{name: "official definition path", pred: edit(func(p map[string]any) {
			pDep(t, p, "bundle-definition")["uri"] = "git+" + f.d.Source.Repository + "@" + f.d.Source.Revision + "#bundles/acme-labels/definition.json"
		}), want: []error{ErrProvenanceMaterial}},
		{name: "path escape", pred: edit(setPath("../acme-labels/bundle.yaml")), want: []error{ErrProvenanceContract}},
		{name: "inner path escape", pred: edit(setPath("policies/../acme-labels/bundle.yaml")), want: []error{ErrProvenanceContract}},
		{name: "absolute path", pred: edit(setPath("/policies/acme-labels/bundle.yaml")), want: []error{ErrProvenanceContract}},
		{name: "dot element", pred: edit(setPath("policies/./acme-labels/bundle.yaml")), want: []error{ErrProvenanceContract}},
		{name: "backslash", pred: edit(setPath(`policies\acme-labels\bundle.yaml`)), want: []error{ErrProvenanceContract}},
		{name: "space", pred: edit(setPath("policies/acme labels/bundle.yaml")), want: []error{ErrProvenanceContract}},
		{name: "another definition file", pred: edit(setPath(projecttest.ProjectPath + "/definition.json")), want: []error{ErrProvenanceContract}},
		{name: "another definition format", pred: edit(func(p map[string]any) {
			pExt(p)["definition"].(map[string]any)["format"] = "konstapel.policy.bundle.project/v2"
		}), want: []error{ErrProvenanceContract}},
		{name: "unknown definition field", pred: edit(func(p map[string]any) {
			pExt(p)["definition"].(map[string]any)["sha256"] = strings.Repeat("a", 64)
		}), want: []error{ErrProvenanceContract}},
		{name: "no definition", pred: edit(func(p map[string]any) { delete(pExt(p), "definition") }), want: []error{ErrProvenanceMaterial}},
		{name: "provenance of the official layout", pred: official, want: []error{ErrProvenanceMaterial}},
		// Tests: exactly those that ran.
		{name: "a test that did not run", pred: edit(func(p map[string]any) {
			dropDeps(p, func(m map[string]any) bool {
				return m["name"] == "test" && strings.HasSuffix(m["uri"].(string), "/pass.yaml") && strings.Contains(m["uri"].(string), bundletest.V2TeamPolicy)
			})
		}), want: []error{ErrProvenanceMaterial}},
		{name: "fixture result not attested", pred: edit(func(p map[string]any) {
			dropDeps(p, func(m map[string]any) bool { return m["uri"] == "bundle-file:"+buildrecord.ResultPath })
		}), want: []error{ErrProvenanceMaterial}},
		{name: "test file not in the payload", pred: edit(func(p map[string]any) {
			pBD(p)["resolvedDependencies"] = append(pDeps(p), map[string]any{"name": "test", "uri": "bundle-file:content/tests/x/extra.yaml",
				"digest": map[string]any{"sha256": strings.Repeat("d", 64)}})
		}), want: []error{ErrProvenanceMaterial}},
		{name: "test digest differs", pred: edit(func(p map[string]any) {
			for _, d := range pDeps(p) {
				if m := d.(map[string]any); m["name"] == "test" {
					m["digest"] = map[string]any{"sha256": strings.Repeat("d", 64)}
					break
				}
			}
		}), want: []error{ErrProvenanceMaterial}},
		{name: "payload test file that the result did not read", payload: func(t *testing.T) (*bundle.Archive, []byte) {
			a, err := projecttest.Project(projecttest.ProjectOptions{Mutate: func(files map[string][]byte, _ *buildrecord.Record, _ *buildrecord.Result) {
				files["content/extra-test.yaml"] = []byte("x: 1\n")
			}})
			if err != nil {
				t.Fatal(err)
			}
			p, err := projecttest.ProjectProvenance(a, buildrecord.Builder)
			if err != nil {
				t.Fatal(err)
			}
			var sha string
			for _, file := range a.Descriptor.Files {
				if file.Path == "content/extra-test.yaml" {
					sha = file.SHA256
				}
			}
			return a, editPredicate(t, p, func(p map[string]any) {
				pBD(p)["resolvedDependencies"] = append(pDeps(p), map[string]any{"name": "test", "uri": "bundle-file:content/extra-test.yaml", "digest": map[string]any{"sha256": sha}})
			})
		}, want: []error{ErrProvenanceMaterial}},
		// Tools: exactly those of the build record.
		{name: "a tool that did not run", pred: edit(func(p map[string]any) {
			pBD(p)["resolvedDependencies"] = append(pDeps(p), map[string]any{"name": "tool", "uri": "pkg:github/sigstore/cosign@v3.1.6"})
		}), want: []error{ErrProvenanceMaterial}},
		{name: "a tool is missing", pred: edit(func(p map[string]any) {
			dropDeps(p, func(m map[string]any) bool {
				return m["name"] == "tool" && strings.Contains(m["uri"].(string), "kyverno")
			})
		}), want: []error{ErrProvenanceMaterial}},
		{name: "another tool version", pred: edit(func(p map[string]any) {
			for _, d := range pDeps(p) {
				if m := d.(map[string]any); m["name"] == "tool" && strings.Contains(m["uri"].(string), "kyverno") {
					m["uri"] = "pkg:github/kyverno/kyverno@1.19.1"
				}
			}
		}), want: []error{ErrProvenanceMaterial}},
		{name: "tool with a digest", pred: edit(func(p map[string]any) {
			for _, d := range pDeps(p) {
				if m := d.(map[string]any); m["name"] == "tool" {
					m["digest"] = map[string]any{"sha256": strings.Repeat("e", 64)}
					break
				}
			}
		}), want: []error{ErrProvenanceMaterial}},
		// Payload records that disagree with the payload.
		{name: "failed fixture result", payload: inconsistent(func(_ map[string][]byte, _ *buildrecord.Record, res *buildrecord.Result) {
			res.Passed = false
			res.Policies[0].Configurations[0].Cases[1].Result = "pass"
		}), want: []error{ErrProvenanceMaterial}},
		{name: "build record names another bundle.yaml digest than the result", payload: inconsistent(func(_ map[string][]byte, rec *buildrecord.Record, _ *buildrecord.Result) {
			rec.Source.Definition = strings.Repeat("c", 64)
		}), want: []error{ErrProvenanceMaterial}},
		{name: "fixture result of other test inputs", payload: inconsistent(func(files map[string][]byte, _ *buildrecord.Record, _ *buildrecord.Result) {
			files["content/tests/"+bundletest.V2TeamPolicy+"/fail.yaml"] = []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: other\n")
		}), want: []error{ErrProvenanceMaterial}},
		{name: "build record of another commit", payload: inconsistent(func(_ map[string][]byte, rec *buildrecord.Record, _ *buildrecord.Result) {
			rec.Source.Revision = strings.Repeat("b", 40)
		}), want: []error{ErrProvenanceMaterial}},
		{name: "build record of another tool", payload: inconsistent(func(_ map[string][]byte, rec *buildrecord.Record, _ *buildrecord.Result) {
			rec.Tools.Kyverno = "1.19.1"
		}), want: []error{ErrProvenanceMaterial}},
		// A local import of the profile closure (catalog.json, imported by
		// a relative path) that is not the document its resolution record
		// pins: the attested source commit does not cover these bytes.
		{name: "mismatched local import", payload: inconsistent(func(files map[string][]byte, _ *buildrecord.Record, _ *buildrecord.Result) {
			files["content/oscal/custom/catalog.json"] = append(files["content/oscal/custom/catalog.json"], '\n')
		}), want: []error{ErrProvenanceMaterial}},
		// Bounds.
		{name: "oversized predicate", pred: edit(func(p map[string]any) {
			l := pDeps(p)
			for i := 0; i < 600; i++ {
				l = append(l, map[string]any{"name": "tool", "uri": fmt.Sprintf("pkg:generic/t%d@%s", i, strings.Repeat("v", 2000))})
			}
			pBD(p)["resolvedDependencies"] = l
		}), want: []error{ErrProvenanceContract}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule, signer, subject := tc.src, tc.signer, tc.subject
			if rule.Name == "" {
				rule = src
			}
			if signer == nil {
				signer = f.priv
			}
			a, pred := f.a, tc.pred
			if tc.payload != nil {
				a, pred = tc.payload(t)
			}
			if subject == "" {
				subject = a.ManifestDigest
			}
			res := &registry.Result{Repository: rule.Repository, Digest: a.ManifestDigest, Manifest: a.Manifest,
				LayerDigest: a.LayerDigest, Layer: a.Layer, Proofs: []registry.Proof{
					referrerProof(t, registry.ProofSignature, a.ManifestDigest, keyBundle(t, signer, statementFor(a.ManifestDigest, registry.CosignSignPredicateType), "")),
					referrerProof(t, registry.ProofProvenance, subject, keyBundle(t, signer, provenanceStatement(t, subject, pred), "")),
				}}
			_, err := newVerifier(t, f.reader, nil).Accept(ctx, rule, res)
			wantErr(t, err, tc.want...)
		})
	}
}

// CheckProvenance needs the payload of a project build; without it the
// rules of a project build cannot be applied.
func TestProjectProvenanceNeedsThePayload(t *testing.T) {
	f := newProjectFixture(t, projecttest.ProjectOptions{})
	ctx := context.Background()
	proofs, err := newVerifier(t, f.reader, nil).VerifyProofs(ctx, f.src, f.result(t, f.priv, f.a.ManifestDigest, f.pred))
	wantErr(t, err)
	_, err = CheckProvenance(f.src, f.d, nil, f.a.ManifestDigest, proofs)
	wantErr(t, err, ErrProvenanceMaterial)
	_, payload, err := bundle.Unpack(f.a.Layer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CheckProvenance(f.src, f.d, payload, f.a.ManifestDigest, proofs); err != nil {
		t.Fatal(err)
	}
}

// The project form is refused on a payload of the official layout.
func TestOfficialPayloadRefusesProjectDefinition(t *testing.T) {
	f := loadProv(t)
	ctx := context.Background()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pubPEM, fp := pemPublicKey(t, &priv.PublicKey)
	r := kubeaccess.NewMemoryReader()
	putValue(r, bundle.KindSecret, "k", bundle.DefaultPublicKey, pubPEM)
	src := keySource("k", fp)
	src.Publisher.Provenance = bundle.ProvenanceRule{SourceRepository: provSourceRepo, Builder: provBuilder}
	pred := editPredicate(t, f.validPredicate, func(p map[string]any) {
		pExt(p)["definition"] = map[string]any{"format": bundle.ProjectFormatV1, "path": "bundles/konstapel-privileged-containers/bundle.yaml"}
	})
	res := f.result()
	res.Proofs = []registry.Proof{
		referrerProof(t, registry.ProofSignature, f.subject, keyBundle(t, priv, statementFor(f.subject, registry.CosignSignPredicateType), "")),
		referrerProof(t, registry.ProofProvenance, f.subject, keyBundle(t, priv, provenanceStatement(t, f.subject, pred), "")),
	}
	_, err := newVerifier(t, r, nil).Accept(ctx, src, res)
	wantErr(t, err, ErrProvenanceMaterial)
	// The same predicate without the definition is the valid official form.
	res.Proofs[1] = referrerProof(t, registry.ProofProvenance, f.subject, keyBundle(t, priv, provenanceStatement(t, f.subject, f.validPredicate), ""))
	if _, err := newVerifier(t, r, nil).Accept(ctx, src, res); err != nil {
		t.Fatal(err)
	}
}

// Keyless: an external author's own OIDC identity under its own trusted
// root, never the official release workflow identity.
func TestProjectProvenanceKeyless(t *testing.T) {
	f := newProjectFixture(t, projecttest.ProjectOptions{})
	ctx := context.Background()
	vs := newVirtualSigstore(t)
	r := rootReader(partsOf(t, vs, false).json(t))
	const author = "mailto:bundles@acme.example.test"
	subject := f.a.ManifestDigest
	sign := func(identity string, pred []byte) *registry.Result {
		sig, _ := keylessBundle(t, vs, keylessOpts{identity: identity, issuer: testIssuer, statement: statementFor(subject, registry.CosignSignPredicateType)})
		prov, _ := keylessBundle(t, vs, keylessOpts{identity: identity, issuer: testIssuer, statement: provenanceStatement(t, subject, pred)})
		res := f.result(t, f.priv, subject, f.pred)
		res.Proofs = []registry.Proof{referrerProof(t, registry.ProofSignature, subject, sig), referrerProof(t, registry.ProofProvenance, subject, prov)}
		return res
	}
	src := keylessSource(testIssuer, author, rootRef)
	src.Name, src.Repository = f.src.Name, f.src.Repository
	src.Publisher.Provenance = f.src.Publisher.Provenance

	acc, err := newVerifier(t, r, nil).Accept(ctx, src, sign(author, f.pred))
	wantErr(t, err)
	if acc.Receipt.Signer.Identity != author || acc.Provenance.DefinitionFormat != bundle.ProjectFormatV1 {
		t.Fatalf("receipt %+v provenance %+v", acc.Receipt, acc.Provenance)
	}
	// Another identity of the same issuer and root.
	_, err = newVerifier(t, r, nil).Accept(ctx, src, sign("mailto:other@acme.example.test", f.pred))
	wantErr(t, err, ErrNoValidProof, ErrSigner)
	// The rule of the official release workflow identity does not accept
	// the author's proofs.
	official := src
	official.Publisher.Identity = "https://github.com/backend-bunny/Konstapel/.github/workflows/bundle-release.yml@refs/heads/main"
	_, err = newVerifier(t, r, nil).Accept(ctx, official, sign(author, f.pred))
	wantErr(t, err, ErrNoValidProof, ErrSigner)
	// A mismatched definition digest signed by the trusted identity.
	bad := editPredicate(t, f.pred, func(p map[string]any) {
		pDep(t, p, "bundle-definition")["digest"] = map[string]any{"sha256": strings.Repeat("c", 64)}
	})
	_, err = newVerifier(t, r, nil).Accept(ctx, src, sign(author, bad))
	wantErr(t, err, ErrProvenanceMaterial)
}

// TestProjectProvenanceGitHubActionsKeyless: an external author signs the
// provenance that "konstapel bundle build" wrote, keyless, in the author's
// own GitHub Actions workflow (docs/policy-bundles.md, "Sign a pushed
// bundle"). The rule names the GitHub Actions issuer, the exact identity of
// that workflow and the project builder; the predicate keeps its builder
// record. The signer is pinned only by the exact issuer and identity: no
// other workflow, ref, repository or issuer, and not the official release
// identity, is accepted, and the official release identity is not needed.
// The virtual Sigstore stands in for Fulcio and Rekor; no real Cosign
// keyless run is part of this test.
func TestProjectProvenanceGitHubActionsKeyless(t *testing.T) {
	f := newProjectFixture(t, projecttest.ProjectOptions{})
	ctx := context.Background()
	const (
		workflow = "https://github.com/acme/policies/.github/workflows/bundle.yml@refs/heads/main"
		official = "https://github.com/backend-bunny/Konstapel/.github/workflows/bundle-release.yml@refs/heads/main"
	)
	vs := newVirtualSigstore(t)
	r := rootReader(partsOf(t, vs, false).json(t))
	subject := f.a.ManifestDigest
	// sign returns the retrieval with a signature by (sigID, issuer) and a
	// provenance attestation of pred by (provID, issuer).
	sign := func(sigID, provID, issuer string, pred []byte) *registry.Result {
		sig, _ := keylessBundle(t, vs, keylessOpts{identity: sigID, issuer: issuer, statement: statementFor(subject, registry.CosignSignPredicateType)})
		prov, _ := keylessBundle(t, vs, keylessOpts{identity: provID, issuer: issuer, statement: provenanceStatement(t, subject, pred)})
		res := f.result(t, f.priv, subject, f.pred)
		res.Proofs = []registry.Proof{referrerProof(t, registry.ProofSignature, subject, sig), referrerProof(t, registry.ProofProvenance, subject, prov)}
		return res
	}
	rule := keylessSource(bundle.GitHubActionsIssuer, workflow, rootRef)
	rule.Name, rule.Repository = f.src.Name, f.src.Repository
	rule.Publisher.Provenance = bundle.ProvenanceRule{SourceRepository: f.d.Source.Repository, Builder: buildrecord.Builder}
	if err := rule.Validate(); err != nil {
		t.Fatalf("a GitHub Actions keyless rule with the project builder: %v", err)
	}

	acc, err := newVerifier(t, r, nil).Accept(ctx, rule, sign(workflow, workflow, bundle.GitHubActionsIssuer, f.pred))
	wantErr(t, err)
	if s := acc.Receipt.Signer; s.Kind != bundle.SignerKeyless || s.Issuer != bundle.GitHubActionsIssuer || s.Identity != workflow {
		t.Fatalf("receipt signer %+v", s)
	}
	if p := acc.Provenance; p.Builder != buildrecord.Builder || p.BuilderRevision != projecttest.ProjectKonstapel ||
		p.DefinitionFormat != bundle.ProjectFormatV1 || p.Subject != subject {
		t.Fatalf("provenance %+v", p)
	}

	for name, tc := range map[string]struct {
		sigID, provID, issuer string
		pred                  []byte
		want                  []error
	}{
		// The right issuer with another workflow identity.
		"another workflow file":          {sigID: "https://github.com/acme/policies/.github/workflows/other.yml@refs/heads/main", want: []error{ErrNoValidProof, ErrSigner}},
		"the workflow on another ref":    {sigID: "https://github.com/acme/policies/.github/workflows/bundle.yml@refs/heads/dev", want: []error{ErrNoValidProof, ErrSigner}},
		"the workflow on a pull request": {sigID: "https://github.com/acme/policies/.github/workflows/bundle.yml@refs/pull/1/merge", want: []error{ErrNoValidProof, ErrSigner}},
		"the workflow of a fork":         {sigID: "https://github.com/attacker/policies/.github/workflows/bundle.yml@refs/heads/main", want: []error{ErrNoValidProof, ErrSigner}},
		"an identity with a suffix":      {sigID: workflow + "x", want: []error{ErrNoValidProof, ErrSigner}},
		"the official release identity":  {sigID: official, want: []error{ErrNoValidProof, ErrSigner}},
		"the repository, not a workflow": {sigID: "https://github.com/acme/policies", want: []error{ErrNoValidProof, ErrSigner}},
		"provenance by another workflow": {provID: "https://github.com/acme/policies/.github/workflows/other.yml@refs/heads/main", want: []error{ErrNoValidProof, ErrSigner}},
		// The right identity under another issuer.
		"another issuer":                  {issuer: testIssuer, want: []error{ErrNoValidProof, ErrSigner}},
		"an issuer with a trailing slash": {issuer: bundle.GitHubActionsIssuer + "/", want: []error{ErrNoValidProof, ErrSigner}},
		"an issuer on a longer host":      {issuer: "https://token.actions.githubusercontent.com.example.test", want: []error{ErrNoValidProof, ErrSigner}},
		// The right signer with a predicate that is not the build's.
		"a workflow record in place of the builder record": {pred: editPredicate(t, f.pred, func(p map[string]any) {
			pBD(p)["internalParameters"] = map[string]any{"workflow": map[string]any{
				"repository": "https://github.com/acme/policies", "path": ".github/workflows/bundle.yml", "ref": "refs/heads/main", "commit": strings.Repeat("e", 40)}}
		}), want: []error{ErrProvenanceBuilder}},
		"the workflow named as the builder": {pred: editPredicate(t, f.pred, func(p map[string]any) {
			p["runDetails"].(map[string]any)["builder"].(map[string]any)["id"] = workflow
			pBD(p)["internalParameters"] = map[string]any{"workflow": map[string]any{
				"repository": "https://github.com/acme/policies", "path": ".github/workflows/bundle.yml", "ref": "refs/heads/main", "commit": strings.Repeat("e", 40)}}
		}), want: []error{ErrProvenanceBuilder}},
		"another content digest": {pred: editPredicate(t, f.pred, func(p map[string]any) {
			pDep(t, p, "bundle-content")["digest"] = map[string]any{"sha256": strings.Repeat("c", 64)}
		}), want: []error{ErrProvenanceMaterial}},
	} {
		t.Run(name, func(t *testing.T) {
			sigID, provID, issuer, pred := workflow, workflow, bundle.GitHubActionsIssuer, f.pred
			if tc.sigID != "" {
				sigID, provID = tc.sigID, tc.sigID
			}
			if tc.provID != "" {
				provID = tc.provID
			}
			if tc.issuer != "" {
				issuer = tc.issuer
			}
			if tc.pred != nil {
				pred = tc.pred
			}
			_, err := newVerifier(t, r, nil).Accept(ctx, rule, sign(sigID, provID, issuer, pred))
			wantErr(t, err, tc.want...)
		})
	}

	// The rule of the official release workflow is unchanged: it names the
	// workflow as the builder, so it refuses the predicate of the project
	// build (builder ID and builder record) even from its own identity, and
	// the author's identity is not its signer.
	officialRule := keylessSource(bundle.GitHubActionsIssuer, official, rootRef)
	officialRule.Name, officialRule.Repository = f.src.Name, f.src.Repository
	officialRule.Publisher.Provenance.SourceRepository = f.d.Source.Repository
	if err := officialRule.Validate(); err != nil {
		t.Fatal(err)
	}
	_, err = newVerifier(t, r, nil).Accept(ctx, officialRule, sign(official, official, bundle.GitHubActionsIssuer, f.pred))
	wantErr(t, err, ErrProvenanceBuilder)
	if !strings.Contains(err.Error(), "is not the configured") {
		t.Fatalf("error %v", err)
	}
	_, err = newVerifier(t, r, nil).Accept(ctx, officialRule, sign(workflow, workflow, bundle.GitHubActionsIssuer, f.pred))
	wantErr(t, err, ErrNoValidProof, ErrSigner)
}

// TestProjectProvenanceMixedRules judges the same project build, signed in
// four ways, under four rules of different kinds: a GitHub Actions author
// workflow with the project builder, the official release workflow, another
// issuer with the project builder and a public key. A rule accepts only the
// proofs of its own signer, and the official workflow rule accepts none,
// because its builder is not the project builder.
func TestProjectProvenanceMixedRules(t *testing.T) {
	f := newProjectFixture(t, projecttest.ProjectOptions{})
	ctx := context.Background()
	const (
		workflow = "https://github.com/acme/policies/.github/workflows/bundle.yml@refs/heads/main"
		official = "https://github.com/backend-bunny/Konstapel/.github/workflows/bundle-release.yml@refs/heads/main"
		author   = "mailto:bundles@acme.example.test"
	)
	vs := newVirtualSigstore(t)
	r := rootReader(partsOf(t, vs, false).json(t))
	key, err := f.reader.Get(ctx, bundle.KindSecret, "author")
	if err != nil {
		t.Fatal(err)
	}
	r.Put(bundle.KindSecret, "author", key)
	subject := f.a.ManifestDigest
	keyless := func(identity, issuer string) *registry.Result {
		sig, _ := keylessBundle(t, vs, keylessOpts{identity: identity, issuer: issuer, statement: statementFor(subject, registry.CosignSignPredicateType)})
		prov, _ := keylessBundle(t, vs, keylessOpts{identity: identity, issuer: issuer, statement: provenanceStatement(t, subject, f.pred)})
		res := f.result(t, f.priv, subject, f.pred)
		res.Proofs = []registry.Proof{referrerProof(t, registry.ProofSignature, subject, sig), referrerProof(t, registry.ProofProvenance, subject, prov)}
		return res
	}
	rule := func(issuer, identity, builder string) bundle.BundleSource {
		s := keylessSource(issuer, identity, rootRef)
		s.Name, s.Repository = f.src.Name, f.src.Repository
		s.Publisher.Provenance = bundle.ProvenanceRule{SourceRepository: f.d.Source.Repository, Builder: builder}
		return s
	}
	rules := map[string]bundle.BundleSource{
		"author workflow": rule(bundle.GitHubActionsIssuer, workflow, buildrecord.Builder),
		"official":        rule(bundle.GitHubActionsIssuer, official, official),
		"other issuer":    rule(testIssuer, author, buildrecord.Builder),
		"public key":      f.src,
	}
	proofs := map[string]*registry.Result{
		"author workflow": keyless(workflow, bundle.GitHubActionsIssuer),
		"official":        keyless(official, bundle.GitHubActionsIssuer),
		"other issuer":    keyless(author, testIssuer),
		"public key":      f.result(t, f.priv, subject, f.pred),
	}
	for rn, src := range rules {
		if err := src.Validate(); err != nil {
			t.Fatalf("rule %s: %v", rn, err)
		}
		for pn, res := range proofs {
			t.Run(rn+"/"+pn, func(t *testing.T) {
				_, err := newVerifier(t, r, nil).Accept(ctx, src, res)
				switch {
				case rn == "official" && pn == "official":
					wantErr(t, err, ErrProvenanceBuilder)
				case rn == pn:
					wantErr(t, err)
				default:
					wantErr(t, err, ErrNoValidProof)
				}
			})
		}
	}
}
