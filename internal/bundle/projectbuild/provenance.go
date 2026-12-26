package projectbuild

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strings"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/buildrecord"
	"github.com/backend-bunny/Konstapel/internal/bundle/verify"
)

// ProvenanceFile is the provenance predicate that Write puts into the
// layout directory, next to oci-layout, index.json and blobs/. It is not a
// blob of the layout: a push never sends it, and it is not part of the
// payload or the manifest digest. The publisher attests it for the pushed
// digest with Cosign (cosign attest --type slsaprovenance1); neither build
// nor push signs it.
const ProvenanceFile = "provenance.json"

// ProvenanceBuilder is runDetails.builder.id of the provenance that a build
// writes (buildrecord.Builder). It identifies the build implementation,
// "konstapel bundle build", and every author who builds with it writes the
// same value: it does not identify a publisher or a trusted signer. A
// cluster rule for a project bundle names it in
// publisher.provenance.builder. Trust comes from the signer that the rule
// names, not from this identifier.
const ProvenanceBuilder = buildrecord.Builder

// ErrTooManyMaterials: the provenance of the build would state more
// materials than the provenance contract allows (verify.MaxMaterials). The
// build fails; it does not omit a material.
var ErrTooManyMaterials = errors.New("too many provenance materials")

// printableURI is a material URI: printable ASCII without space.
var printableURI = regexp.MustCompile(`^[\x21-\x7e]+$`)

// Provenance returns the SLSA provenance v1 predicate of a verified built
// payload, in the project form of the Konstapel bundle provenance contract
// (docs/policy-bundles.md, "Bundle provenance v1"). Every claim comes from
// the payload: the bundle, the source repository and commit, the path and
// digest of bundle.yaml and the tools from the build record, the tests
// from the fixture result (the result and the fixture files that it read)
// and the content digest from the descriptor. It records no time, host or
// person, so the same payload gives the same bytes.
//
// It refuses a payload whose build record or fixture result does not agree
// with the descriptor and the other payload files (buildrecord.Check: for
// example a source commit, a bundle.yaml digest or a test input that is not
// the built one, or a failed result), and it checks the predicate with the
// verifier of the cluster (verify.CheckClaims) under the rule of the
// bundle's own source repository and ProvenanceBuilder. It signs nothing.
func Provenance(d *bundle.Descriptor, payload fs.FS) ([]byte, error) {
	rec, res, err := buildrecord.Check(d, payload)
	if err != nil {
		return nil, fmt.Errorf("provenance: %w", err)
	}
	if p := rec.Source.Path; p != "." && !buildrecord.PortablePath(p) {
		return nil, fmt.Errorf("provenance: the project path %q must use only letters, digits, '.', '_', '-' and '/'", p)
	}
	files := map[string]bundle.File{}
	for _, f := range d.Files {
		files[f.Path] = f
	}

	type dep struct {
		Name   string            `json:"name"`
		URI    string            `json:"uri"`
		Digest map[string]string `json:"digest,omitempty"`
	}
	repo, commit := d.Source.Repository, d.Source.Revision
	deps := []dep{
		{Name: verify.MaterialSource, URI: "git+" + repo, Digest: map[string]string{"gitCommit": commit}},
		{Name: verify.MaterialDefinition, URI: "git+" + repo + "@" + commit + "#" + rec.DefinitionPath(), Digest: map[string]string{"sha256": rec.Source.Definition}},
		{Name: verify.MaterialContent, URI: "bundle-content:" + d.Name + "@" + d.Version, Digest: map[string]string{"sha256": strings.TrimPrefix(d.ContentDigest(), "sha256:")}},
	}
	for _, p := range res.TestFiles() {
		f, ok := files[p]
		if !ok || f.Role != bundle.RoleTest {
			return nil, fmt.Errorf("provenance: the test file %s is not in the inventory with the role %s", p, bundle.RoleTest)
		}
		deps = append(deps, dep{Name: verify.MaterialTest, URI: "bundle-file:" + p, Digest: map[string]string{"sha256": f.SHA256}})
	}
	for _, uri := range rec.ToolURIs() {
		deps = append(deps, dep{Name: verify.MaterialTool, URI: uri})
	}
	// The contract allows at most verify.MaxMaterials materials. The
	// predicate states every test file that the fixtures read, so a build
	// with more fails here; it never omits a material to fit.
	if len(deps) > verify.MaxMaterials {
		return nil, fmt.Errorf("%w: the build has %d materials (%d of them test files), more than the %d that the provenance contract allows; the build omits none, so use fewer fixture files",
			ErrTooManyMaterials, len(deps), len(res.TestFiles()), verify.MaxMaterials)
	}
	for _, x := range deps {
		if len(x.URI) > verify.MaxProvenanceString || !printableURI.MatchString(x.URI) {
			return nil, fmt.Errorf("provenance: the %s material %q is not a URI of printable characters without space of at most %d bytes", x.Name, x.URI, verify.MaxProvenanceString)
		}
	}

	var p struct {
		BuildDefinition struct {
			BuildType          string `json:"buildType"`
			ExternalParameters struct {
				Bundle struct {
					Name    string `json:"name"`
					Version string `json:"version"`
				} `json:"bundle"`
				Source struct {
					Repository string `json:"repository"`
					Commit     string `json:"commit"`
				} `json:"source"`
				Definition struct {
					Format string `json:"format"`
					Path   string `json:"path"`
				} `json:"definition"`
			} `json:"externalParameters"`
			InternalParameters struct {
				Builder struct {
					Revision string `json:"revision"`
				} `json:"builder"`
			} `json:"internalParameters"`
			ResolvedDependencies []dep `json:"resolvedDependencies"`
		} `json:"buildDefinition"`
		RunDetails struct {
			Builder struct {
				ID string `json:"id"`
			} `json:"builder"`
		} `json:"runDetails"`
	}
	bd := &p.BuildDefinition
	bd.BuildType = verify.ProvenanceBuildType
	ext := &bd.ExternalParameters
	ext.Bundle.Name, ext.Bundle.Version = d.Name, d.Version
	ext.Source.Repository, ext.Source.Commit = repo, commit
	ext.Definition.Format, ext.Definition.Path = buildrecord.DefinitionFormat, rec.DefinitionPath()
	// The builder record: the revision of the builder is the version of
	// the konstapel program that built the bundle.
	bd.InternalParameters.Builder.Revision = rec.Tools.Konstapel
	bd.ResolvedDependencies = deps
	p.RunDetails.Builder.ID = ProvenanceBuilder

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(p); err != nil {
		return nil, err
	}
	out := buf.Bytes()
	rule := bundle.ProvenanceRule{SourceRepository: repo, Builder: ProvenanceBuilder}
	if _, err := verify.CheckClaims(rule, d, payload, out); err != nil {
		return nil, fmt.Errorf("provenance: the predicate does not satisfy the provenance contract: %w", err)
	}
	return out, nil
}
