// Package projectbuild builds the distributable bundle of a bundle project
// (enable-independent-bundle-authoring task 5.2): "konstapel bundle
// build".
//
// A build reads the project only from a clean Git commit (openSource,
// export), applies the gates of a distributable build (no unresolved
// mapping placeholder, a LICENSE, a current and passed fixture result,
// the import lock and every baseline resolution with its mappings),
// derives a format v2 descriptor and packs it with the archive and layout
// code of the official bundles (bundle.BuildDescriptor, bundle.WriteLayout).
// It reads no file of the Konstapel source tree, uses no cluster and no
// network, and does not push or sign. Next to the layout it writes the
// unsigned provenance predicate of the build (Provenance, ProvenanceFile),
// which the publisher attests for the pushed digest with Cosign.
package projectbuild

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing/fstest"
	"time"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/baseline"
	"github.com/backend-bunny/Konstapel/internal/bundle/buildrecord"
	"github.com/backend-bunny/Konstapel/internal/bundle/fixtures"
	"github.com/backend-bunny/Konstapel/internal/bundle/oscalresolve"
)

// Project files that a build reads besides bundle.yaml, the lock and the
// directories of the source definition.
const (
	licenseFile = "LICENSE"
	noticeFile  = "NOTICE"
	licensesDir = "licenses/"
)

// Archive paths. A project file is at "content/" + its project path, so
// content/ is the image of the project directory: relative references
// between project files, the paths of the resolution records and the
// source-profile links of the resolved catalogs stay valid. LICENSE,
// NOTICE and licenses/ keep their own payload locations. The build writes
// the other files below content/.
const (
	ContentDir = buildrecord.ContentDir
	// RecordPath is the build record (role provenance).
	RecordPath = buildrecord.RecordPath
	// ResultPath is the fixture result (role test).
	ResultPath = buildrecord.ResultPath
	// ChecksumsPath is the sha256sum list of every other content/ file
	// (role checksums).
	ChecksumsPath = "content/SHA256SUMS"
)

// The build record of a built bundle (bundle.BuildFormatV1, the file
// content/build.json with the role provenance). Package buildrecord
// defines it, because the runtime verifier of a project build reads it.
type (
	Record       = buildrecord.Record
	RecordSource = buildrecord.RecordSource
	RecordTools  = buildrecord.RecordTools
)

// MaxRecordBytes bounds a build record.
const MaxRecordBytes = buildrecord.MaxRecordBytes

// ParseRecord strictly decodes a build record (buildrecord.ParseRecord).
func ParseRecord(raw []byte) (*Record, error) { return buildrecord.ParseRecord(raw) }

// CatalogPath is the archive path of the resolved catalog of a baseline
// (role resolved-catalog). It is directly below content/, so that its
// source-profile link, a project path, resolves relative to it.
func CatalogPath(name string) string { return ContentDir + "baseline-" + name + ".catalog.json" }

// ResolutionPath is the archive path of the resolution record of a
// baseline (role resolution).
func ResolutionPath(name string) string { return ContentDir + "baseline-" + name + ".resolution.json" }

// Errors of the build gate.
var (
	// ErrNoLicense: the project has no LICENSE file at the commit.
	ErrNoLicense = errors.New("no LICENSE")
)

// Options select a build.
type Options struct {
	// Dir is the project directory: a directory of a Git work tree.
	Dir string
	// Builder is the version of the konstapel program. The build record
	// names it.
	Builder string
	// Resolver resolves the baseline profiles. The zero value looks up
	// the pinned OSCAL CLI in PATH.
	Resolver oscalresolve.Resolver
}

// Built is a built bundle.
type Built struct {
	Archive *bundle.Archive
	Record  *Record
	Source  Source
}

// Build builds the bundle of the project in o.Dir from its clean Git
// commit. It refuses, with the reason: a project outside a Git work tree,
// without a commit or with an uncommitted file (ErrNoCommit,
// ErrUncommitted); a project that does not load; an unresolved mapping
// placeholder (bundle.ErrUnresolvedMapping); no LICENSE (ErrNoLicense); a
// missing, stale or failed fixture result (fixtures.ErrNoResult,
// ErrStaleResult, ErrFailedResult); an import lock that does not agree
// with the project; and a baseline that does not resolve offline with the
// pinned resolver or has an invalid mapping. The built archive is verified
// as Verify verifies a layout before Build returns it.
func Build(ctx context.Context, o Options) (*Built, error) {
	g, src, err := openSource(ctx, o.Dir)
	if err != nil {
		return nil, err
	}
	// The provenance names the repository path of bundle.yaml in a URI
	// fragment without escapes (buildrecord.PortablePath).
	if src.Path != "." && !buildrecord.PortablePath(src.Path) {
		return nil, fmt.Errorf("the project path %q must use only letters, digits, '.', '_', '-' and '/', because the provenance of the bundle names it", src.Path)
	}
	// The fixture result is the one file that a build reads from the work
	// tree. Its content binds it to the committed inputs (CheckResult).
	result, err := fixtures.ReadResult(o.Dir)
	if err != nil {
		return nil, err
	}
	resultBytes, err := result.Encode()
	if err != nil {
		return nil, err
	}

	exp, err := os.MkdirTemp("", "konstapel-bundle-build-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(exp)
	if err := g.export(ctx, src, exp); err != nil {
		return nil, fmt.Errorf("read commit %s: %w", src.Revision, err)
	}
	project, err := bundle.LoadProject(exp)
	if err != nil {
		return nil, fmt.Errorf("commit %s: %w", src.Revision, err)
	}
	def := project.Definition

	var problems []error
	if err := project.CheckDistributable(); err != nil {
		problems = append(problems, err)
	}
	if info, err := os.Lstat(filepath.Join(exp, licenseFile)); err != nil || !info.Mode().IsRegular() {
		problems = append(problems, fmt.Errorf("%w: a distributable bundle needs a LICENSE file in the project directory at commit %s; Konstapel does not write one", ErrNoLicense, src.Revision))
	}
	if err := os.WriteFile(filepath.Join(exp, fixtures.ResultFile), resultBytes, 0o644); err != nil {
		return nil, err
	}
	if _, err := fixtures.CheckResult(ctx, exp); err != nil {
		problems = append(problems, err)
	}
	baselines, err := baseline.Build(ctx, exp, def, o.Resolver)
	if err != nil {
		problems = append(problems, err)
	}
	if len(problems) > 0 {
		return nil, errors.Join(problems...)
	}

	rec := &Record{Format: bundle.BuildFormatV1}
	rec.Bundle.Name, rec.Bundle.Version = def.Name, def.Version
	defRaw, err := os.ReadFile(filepath.Join(exp, bundle.ProjectFile))
	if err != nil {
		return nil, err
	}
	rec.Source = RecordSource{
		Repository: def.Source.Repository, Revision: src.Revision, Path: src.Path,
		Time: src.Time.Format(time.RFC3339), Definition: hexSum(defRaw),
	}
	rec.Tools = RecordTools{Konstapel: o.Builder, Kyverno: result.Kyverno}

	payload := fstest.MapFS{}
	var include []bundle.Include
	add := func(to, role string, data []byte) {
		payload[to] = &fstest.MapFile{Data: data}
		include = append(include, bundle.Include{From: to, To: to, Role: role})
	}

	// OSCAL documents: the closure of each baseline and its mappings.
	oscalRoles := map[string]string{}
	d := bundle.Descriptor{
		Format: bundle.FormatV2, Name: def.Name, Version: def.Version,
		Source:            bundle.Source{Repository: def.Source.Repository, Revision: src.Revision},
		Scope:             bundle.Scope{Workloads: def.Scope.Workloads, OS: def.Scope.OS},
		Compatibility:     bundle.Compatibility{Provider: def.Compatibility.Provider, Konstapel: def.Compatibility.Konstapel},
		ParameterContract: def.ParameterContract,
	}
	for i, b := range baselines {
		r, err := baseline.ParseRecord(b.Record)
		if err != nil {
			return nil, fmt.Errorf("baseline %s: %w", b.Name, err)
		}
		if i == 0 {
			rec.Tools.Resolver = r.Resolver
		} else if r.Resolver != rec.Tools.Resolver {
			return nil, fmt.Errorf("baseline %s: resolver %v differs from %v", b.Name, r.Resolver, rec.Tools.Resolver)
		}
		for _, s := range r.Sources {
			role := bundle.RoleCatalog
			if s.Model == "profile" {
				role = bundle.RoleProfile
			}
			oscalRoles[s.Path] = role
		}
		mappings := make([]string, 0, len(b.MappingPaths))
		for _, m := range b.MappingPaths {
			oscalRoles[m] = bundle.RoleComponentDefinition
			mappings = append(mappings, ContentDir+m)
		}
		add(CatalogPath(b.Name), bundle.RoleResolvedCatalog, b.Catalog)
		add(ResolutionPath(b.Name), bundle.RoleResolution, b.Record)
		d.Baselines = append(d.Baselines, bundle.Baseline{
			Name: b.Name, Profile: ContentDir + b.Profile, Catalog: CatalogPath(b.Name),
			Resolution: ResolutionPath(b.Name), Mappings: mappings,
		})
	}
	for _, p := range def.Policies {
		pol := bundle.Policy{Name: p.Name, Path: ContentDir + p.Path}
		if p.ParameterSchema != "" {
			pol.ParameterSchema = ContentDir + p.ParameterSchema
		}
		for _, c := range p.Checks {
			pol.Checks = append(pol.Checks, bundle.Check{RuleID: c.RuleID, CheckID: c.CheckID})
		}
		d.Policies = append(d.Policies, pol)
	}

	// Project files, in path order.
	err = filepath.WalkDir(exp, func(full string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		rel, err := filepath.Rel(exp, full)
		if err != nil {
			return err
		}
		p := filepath.ToSlash(rel)
		role := ""
		switch {
		case p == licenseFile || p == noticeFile || strings.HasPrefix(p, licensesDir):
			role = bundle.RoleLicense
		case strings.HasPrefix(p, "policies/"):
			role = bundle.RolePolicy
		case strings.HasPrefix(p, "schemas/"):
			role = bundle.RoleSchema
		case strings.HasPrefix(p, fixtures.TestsDir+"/"):
			role = bundle.RoleTest
		case oscalRoles[p] != "":
			role = oscalRoles[p]
		default:
			// bundle.yaml (its digest is in the build record), bundle.lock
			// (the records keep each locked URL), the fixture result (added
			// below) and OSCAL documents that no baseline uses.
			return nil
		}
		data, err := os.ReadFile(full)
		if err != nil {
			return err
		}
		to := p
		if role != bundle.RoleLicense {
			to = ContentDir + p
		}
		add(to, role, data)
		return nil
	})
	if err != nil {
		return nil, err
	}
	for p := range oscalRoles {
		if _, ok := payload[ContentDir+p]; !ok {
			return nil, fmt.Errorf("OSCAL document %s is not in commit %s", p, src.Revision)
		}
	}
	for p := range oscalRoles {
		v, err := oscalVersion(payload[ContentDir+p].Data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		d.OSCAL = append(d.OSCAL, bundle.OSCALDocument{Path: ContentDir + p, Version: v})
	}
	for _, b := range d.Baselines {
		v, err := oscalVersion(payload[b.Catalog].Data)
		if err != nil {
			return nil, fmt.Errorf("baseline %s resolved catalog: %w", b.Name, err)
		}
		d.OSCAL = append(d.OSCAL, bundle.OSCALDocument{Path: b.Catalog, Version: v})
	}
	sort.Slice(d.OSCAL, func(i, j int) bool { return d.OSCAL[i].Path < d.OSCAL[j].Path })

	add(ResultPath, bundle.RoleTest, resultBytes)
	recBytes, err := rec.Encode()
	if err != nil {
		return nil, err
	}
	add(RecordPath, bundle.RoleProvenance, recBytes)
	include = append(include, bundle.Include{Generate: bundle.GenerateSHA256Sums, To: ChecksumsPath, Role: bundle.RoleChecksums})
	sort.Slice(include, func(i, j int) bool { return include[i].To < include[j].To })

	a, err := bundle.BuildDescriptor(d, include, payload, src.Time)
	if err != nil {
		return nil, fmt.Errorf("pack the bundle: %w", err)
	}
	_, files, err := bundle.UnpackFormat(a.Layer, bundle.FormatV2)
	if err != nil {
		return nil, fmt.Errorf("built bundle: %w", err)
	}
	if _, err := checkPayload(a.Descriptor, files); err != nil {
		return nil, fmt.Errorf("built bundle failed verification: %w", err)
	}
	return &Built{Archive: a, Record: rec, Source: src}, nil
}

// oscalVersion returns metadata.oscal-version of an OSCAL JSON document.
func oscalVersion(raw []byte) (string, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return "", err
	}
	for k, v := range top {
		if k == "$schema" {
			continue
		}
		var body struct {
			Metadata struct {
				OSCALVersion string `json:"oscal-version"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(v, &body); err != nil {
			return "", err
		}
		if body.Metadata.OSCALVersion == "" {
			return "", errors.New("metadata.oscal-version is missing")
		}
		return body.Metadata.OSCALVersion, nil
	}
	return "", errors.New("the document has no OSCAL model")
}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Write writes the built bundle as an OCI image layout into the new
// directory out, which must not exist, and verifies it there (Verify).
// Then it writes the provenance predicate of the verified payload
// (Provenance) into the same directory as ProvenanceFile. It writes into a
// temporary directory next to out and renames it, so out exists only with
// a verified layout and its predicate. It signs nothing.
func Write(out string, b *Built) (*Verified, error) {
	if _, err := os.Lstat(out); err == nil {
		return nil, fmt.Errorf("%s exists; a build writes only a new directory", out)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	parent := filepath.Dir(filepath.Clean(out))
	tmp, err := os.MkdirTemp(parent, "."+filepath.Base(filepath.Clean(out))+"-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	layout := filepath.Join(tmp, "layout")
	if err := bundle.WriteLayout(layout, b.Archive); err != nil {
		return nil, err
	}
	v, err := Verify(layout)
	if err != nil {
		return nil, fmt.Errorf("written layout failed verification: %w", err)
	}
	if v.ManifestDigest != b.Archive.ManifestDigest {
		return nil, fmt.Errorf("written layout has the manifest %s, not %s", v.ManifestDigest, b.Archive.ManifestDigest)
	}
	// The provenance predicate of the verified payload, next to the
	// layout files. It is not signed.
	pred, err := Provenance(v.Descriptor, v.Payload)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(layout, ProvenanceFile), pred, 0o644); err != nil {
		return nil, err
	}
	v.Provenance = pred
	if _, err := os.Lstat(out); err == nil {
		return nil, fmt.Errorf("%s exists; a build writes only a new directory", out)
	}
	if err := os.Rename(layout, out); err != nil {
		return nil, err
	}
	return v, nil
}

// Verified is a verified built layout.
type Verified struct {
	Descriptor     *bundle.Descriptor
	ManifestDigest string
	Record         *Record
	// Archive holds the exact manifest and layer bytes that were verified.
	// A push sends these bytes unchanged.
	Archive *bundle.Archive
	// Payload holds the verified payload files of Archive.
	Payload fs.FS
	// Provenance is the predicate that Write put into the layout directory
	// (ProvenanceFile). Verify does not read that file and leaves it nil.
	Provenance []byte
}

// Verify checks a built layout without the resolver, Kyverno, Git or the
// project: the OCI layout, the manifest (artifact type of format v2), the
// archive and its complete inventory (bundle.ReadLayout), and then the
// payload (checkPayload).
func Verify(dir string) (*Verified, error) {
	a, payload, err := bundle.ReadLayout(dir, bundle.FormatV2)
	if err != nil {
		return nil, err
	}
	rec, err := checkPayload(a.Descriptor, payload)
	if err != nil {
		return nil, err
	}
	return &Verified{Descriptor: a.Descriptor, ManifestDigest: a.ManifestDigest, Record: rec, Archive: a, Payload: payload}, nil
}

// checkPayload checks the joins in a verified format v2 payload
// (buildrecord.Check: the build record, the fixture result and the
// baselines' resolution records against the descriptor and the payload)
// and then the content with the runtime content validation
// (bundle.ValidateContent with the baseline verifier of package
// baselinecheck): the policy checks of format v2 and, without the
// resolver, each record against its resolved catalog and sources, and the
// mappings. A built bundle is thus accepted by the reader that the
// controller uses.
func checkPayload(d *bundle.Descriptor, payload fs.FS) (*Record, error) {
	rec, _, err := buildrecord.Check(d, payload)
	if err != nil {
		return nil, err
	}
	if err := bundle.ValidateContent(d, payload); err != nil {
		return nil, fmt.Errorf("content validation: %w", err)
	}
	return rec, nil
}
