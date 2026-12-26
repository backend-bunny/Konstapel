package buildrecord

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"slices"
	"strings"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/baselinecheck"
)

// Archive paths of a project build. A project file is at "content/" + its
// project path, so content/ is the image of the project directory.
const (
	ContentDir = baselinecheck.ClosureRoot
	// RecordPath is the build record (role provenance). Its presence with
	// this role marks a payload as a project build (IsProjectBuild).
	RecordPath = "content/build.json"
	// ResultPath is the fixture result (role test).
	ResultPath = "content/test-result.json"
	// TestsDir is the project directory of the fixtures.
	TestsDir = "tests"
)

// The provenance of a project build (docs/policy-bundles.md, "Bundle
// provenance v1", the project form).
const (
	// Builder is runDetails.builder.id in the provenance that
	// "konstapel bundle build" writes. It identifies the build
	// implementation, the build command itself: not a person, a pipeline,
	// a publisher, a trusted signer or the official release workflow. Every
	// author who uses the command writes the same value. Trust comes from
	// the signer that the cluster rule names, never from this identifier.
	Builder = "https://github.com/backend-bunny/Konstapel/blob/main/docs/policy-bundles.md#build-a-bundle"
	// DefinitionFormat is the source definition format of a project build
	// (bundle.yaml), which externalParameters.definition.format names.
	DefinitionFormat = bundle.ProjectFormatV1
)

// IsProjectBuild reports whether the inventory of d holds the build record
// of a project build: RecordPath with the role provenance. The payload, not
// the provenance, selects the rules that apply to its provenance.
func IsProjectBuild(d *bundle.Descriptor) bool {
	for _, f := range d.Files {
		if f.Path == RecordPath && f.Role == bundle.RoleProvenance {
			return true
		}
	}
	return false
}

// DefinitionPath is the path of bundle.yaml in the source repository: the
// project path of the build record and the definition file name.
func (r *Record) DefinitionPath() string {
	if r.Source.Path == "." {
		return bundle.ProjectFile
	}
	return r.Source.Path + "/" + bundle.ProjectFile
}

// ToolURIs are the tool materials of a project build: the konstapel
// program that built the bundle, the Kyverno CLI that ran the fixtures and
// the OSCAL profile resolver that resolved the baselines, each with the
// version of the build record, in this order. The build ran no other tool
// that changes the payload. Git only reads the commit.
func (r *Record) ToolURIs() []string {
	return []string{
		"pkg:generic/konstapel@" + url.PathEscape(r.Tools.Konstapel),
		"pkg:github/kyverno/kyverno@" + url.PathEscape(r.Tools.Kyverno),
		"pkg:generic/" + url.PathEscape(r.Tools.Resolver.Name) + "@" + url.PathEscape(r.Tools.Resolver.Version) +
			"?library=" + url.QueryEscape(r.Tools.Resolver.Library),
	}
}

// TestFiles are the payload paths of the test materials of a project
// build: the fixture result and every fixture file that the test run read
// (each input below tests/), sorted.
func (res *Result) TestFiles() []string {
	out := []string{ResultPath}
	for _, in := range res.Inputs {
		if strings.HasPrefix(in.Path, TestsDir+"/") {
			out = append(out, ContentDir+in.Path)
		}
	}
	slices.Sort(out)
	return out
}

// Check verifies the records of a project build in a payload whose files
// already agree with the inventory of d (bundle.ReadLayout, or
// bundle.Unpack and Descriptor.VerifyPayload): the build record names the
// descriptor's bundle and source; the fixture result passed for this
// bundle, its Kyverno CLI is the recorded one, and its inputs are exactly
// the files below content/policies/, content/schemas/ and content/tests/
// plus bundle.yaml with the recorded digest; each policy is in the result
// with its check; and each baseline's resolution record names the
// recorded resolver, each document of its profile closure (the profile,
// local imports and locked copies) is in the payload with the role of its
// model and the recorded size and SHA-256, and its mappings have the
// inventory role of their model. It does not validate the content itself
// (bundle.ValidateContent).
func Check(d *bundle.Descriptor, payload fs.FS) (*Record, *Result, error) {
	if d.Format != bundle.FormatV2 {
		return nil, nil, fmt.Errorf("descriptor format %s: a project build writes %s", d.Format, bundle.FormatV2)
	}
	roles := map[string]string{}
	for _, f := range d.Files {
		roles[f.Path] = f.Role
	}
	read := func(p, role string) ([]byte, error) {
		if roles[p] != role {
			return nil, fmt.Errorf("%s is not in the inventory with the role %s", p, role)
		}
		return fs.ReadFile(payload, p)
	}
	raw, err := read(RecordPath, bundle.RoleProvenance)
	if err != nil {
		return nil, nil, err
	}
	rec, err := ParseRecord(raw)
	if err != nil {
		return nil, nil, err
	}
	if rec.Bundle.Name != d.Name || rec.Bundle.Version != d.Version || rec.Source.Repository != d.Source.Repository || rec.Source.Revision != d.Source.Revision {
		return nil, nil, fmt.Errorf("the build record is for %s %s from %s at %s, the descriptor for %s %s from %s at %s",
			rec.Bundle.Name, rec.Bundle.Version, rec.Source.Repository, rec.Source.Revision, d.Name, d.Version, d.Source.Repository, d.Source.Revision)
	}

	raw, err = read(ResultPath, bundle.RoleTest)
	if err != nil {
		return nil, nil, err
	}
	result, err := ParseResult(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", ResultPath, err)
	}
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if !result.Passed {
		fail("%s: %w", ResultPath, ErrFailedResult)
	}
	if result.Bundle.Name != d.Name || result.Bundle.Version != d.Version {
		fail("%s is for %s %s, not %s %s", ResultPath, result.Bundle.Name, result.Bundle.Version, d.Name, d.Version)
	}
	if result.Kyverno != rec.Tools.Kyverno {
		fail("%s is from Kyverno CLI %s, the build record names %s", ResultPath, result.Kyverno, rec.Tools.Kyverno)
	}
	if result.ParameterContract != bundle.ParameterContractV1 {
		fail("%s: parameter contract %s", ResultPath, result.ParameterContract)
	}
	inputs := map[string]bool{}
	definition := false
	for _, in := range result.Inputs {
		if in.Path == bundle.ProjectFile {
			definition = true
			if in.SHA256 != rec.Source.Definition {
				fail("%s: %s has the SHA-256 %s, the build record %s", ResultPath, bundle.ProjectFile, in.SHA256, rec.Source.Definition)
			}
			continue
		}
		if !ValidPath(in.Path) {
			fail("%s: input %q is not a clean relative path", ResultPath, in.Path)
			continue
		}
		inputs[ContentDir+in.Path] = true
		data, err := fs.ReadFile(payload, ContentDir+in.Path)
		if err != nil {
			fail("%s: input %s is not in the bundle", ResultPath, in.Path)
			continue
		}
		if hexSum(data) != in.SHA256 {
			fail("%s: input %s has other bytes in the bundle", ResultPath, in.Path)
		}
	}
	if !definition {
		fail("%s does not name %s as an input", ResultPath, bundle.ProjectFile)
	}
	for _, f := range d.Files {
		for _, dir := range []string{"policies/", "schemas/", TestsDir + "/"} {
			if strings.HasPrefix(f.Path, ContentDir+dir) && !inputs[f.Path] {
				fail("%s is not an input of %s", f.Path, ResultPath)
			}
		}
	}
	tested := map[string]PolicyResult{}
	for _, pr := range result.Policies {
		tested[pr.Name] = pr
	}
	for _, p := range d.Policies {
		pr, ok := tested[p.Name]
		if !ok {
			fail("policy %s is not in %s", p.Name, ResultPath)
			continue
		}
		for _, c := range p.Checks {
			if pr.RuleID != c.RuleID || pr.CheckID != c.CheckID {
				fail("policy %s: %s tests the check %s/%s, the descriptor names %s/%s", p.Name, ResultPath, pr.RuleID, pr.CheckID, c.RuleID, c.CheckID)
			}
		}
	}
	if len(tested) != len(d.Policies) {
		fail("%s tests %d policies, the descriptor names %d", ResultPath, len(tested), len(d.Policies))
	}
	if len(errs) > 0 {
		return nil, nil, errors.Join(errs...)
	}

	// Baselines: each record names the build's resolver, and its sources
	// and mappings have the inventory role of their model.
	for _, b := range d.Baselines {
		raw, err := read(b.Resolution, bundle.RoleResolution)
		if err != nil {
			return nil, nil, err
		}
		r, err := baselinecheck.ParseRecord(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("baseline %s: %w", b.Name, err)
		}
		if r.Resolver != rec.Tools.Resolver {
			return nil, nil, fmt.Errorf("baseline %s: resolver %v, the build record names %v", b.Name, r.Resolver, rec.Tools.Resolver)
		}
		if _, err := read(b.Catalog, bundle.RoleResolvedCatalog); err != nil {
			return nil, nil, err
		}
		// Every document of the profile closure, the profile, each local
		// import and each locked copy, is a committed project file that the
		// build read at the recorded commit. Its bytes in the payload must
		// be the bytes that the resolution record pins, so a source commit
		// claim covers the whole closure, not only bundle.yaml.
		for _, s := range r.Sources {
			want := bundle.RoleCatalog
			if s.Model == "profile" {
				want = bundle.RoleProfile
			}
			data, err := read(ContentDir+s.Path, want)
			if err != nil {
				return nil, nil, fmt.Errorf("baseline %s: source %s: %w", b.Name, s.Path, err)
			}
			if int64(len(data)) != s.Size || hexSum(data) != s.SHA256 {
				return nil, nil, fmt.Errorf("baseline %s: source %s does not match its resolution record: %d bytes, sha256 %s in the bundle; %d bytes, sha256 %s recorded",
					b.Name, s.Path, len(data), hexSum(data), s.Size, s.SHA256)
			}
		}
		for _, m := range b.Mappings {
			if roles[m] != bundle.RoleComponentDefinition {
				return nil, nil, fmt.Errorf("baseline %s: mapping %s is not in the inventory with the role %s", b.Name, m, bundle.RoleComponentDefinition)
			}
		}
	}
	return rec, result, nil
}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
