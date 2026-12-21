// Package baseline resolves the named baselines of a bundle project at
// build time and validates their mappings
// (enable-independent-bundle-authoring task 3.1).
//
// For each baseline of the source definition, Build verifies the import
// lock offline (package importlock), resolves the baseline profile with
// the pinned OSCAL resolver (package oscalresolve), writes a resolution
// record (bundle.ResolutionFormatV1) that relates the source documents to
// the resolved catalog, and validates the authored component-definition
// mappings against that resolved catalog. Verify reruns the deterministic
// resolution and refuses a resolved catalog or record with other bytes.
//
// A reader of a built bundle checks a record without the resolver
// (Record.Check, ValidateMappings). Runtime reconciliation never runs the
// resolver.
package baseline

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/importlock"
	"github.com/backend-bunny/Konstapel/internal/bundle/oscalresolve"
)

// Result is one resolved baseline of a project.
type Result struct {
	// Name and Profile are the baseline's name and source profile.
	Name    string
	Profile string
	// MappingPaths are the baseline's component definitions.
	MappingPaths []string
	// Catalog is the canonical resolved catalog (role resolved-catalog).
	Catalog []byte
	// Record is the canonical resolution record (role resolution).
	Record []byte
	// Mappings are the validated mappings of the baseline, sorted by rule,
	// control and statement.
	Mappings []Mapping
}

// Built is a resolved catalog and resolution record to verify.
type Built struct {
	Name    string
	Catalog []byte
	Record  []byte
}

// ProviderName is the title of the validation component of a contract:
// the part of compatibility.provider before "/".
func ProviderName(contract string) string {
	name, _, _ := strings.Cut(contract, "/")
	return name
}

// Build resolves every baseline of the project at dir offline and
// validates the mappings. It fails when the import lock does not match
// the project, the resolver toolchain is not the pinned version, a
// profile does not resolve within the adapter contract, two source
// catalogs with different bytes define a selected control identifier, or
// a mapping is invalid. Results are in baseline order.
func Build(ctx context.Context, dir string, def *bundle.ProjectDefinition, resolver oscalresolve.Resolver) ([]Result, error) {
	if err := def.Validate(); err != nil {
		return nil, err
	}
	profiles := make([]string, 0, len(def.Baselines))
	for _, b := range def.Baselines {
		profiles = append(profiles, b.Profile)
	}
	lock, _, err := importlock.Verify(dir, profiles)
	if err != nil {
		return nil, err
	}
	urls := map[string]string{}
	for _, e := range lock.Imports {
		urls[e.Path] = e.URL
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	read := func(p string) ([]byte, error) { return readFile(root, p) }

	results := make([]Result, 0, len(def.Baselines))
	mapped := make([]MappedBaseline, 0, len(def.Baselines))
	for _, b := range def.Baselines {
		res, err := resolver.Resolve(ctx, lock.Request(dir, b.Profile))
		if err != nil {
			return nil, fmt.Errorf("baseline %s: %w", b.Name, err)
		}
		record, ix, err := newRecord(b.Name, b.Profile, res, urls, read)
		if err != nil {
			return nil, err
		}
		enc, err := record.Encode()
		if err != nil {
			return nil, fmt.Errorf("baseline %s: %w", b.Name, err)
		}
		results = append(results, Result{Name: b.Name, Profile: b.Profile, MappingPaths: b.Mappings, Catalog: res.Catalog, Record: enc})
		mapped = append(mapped, MappedBaseline{Record: record, catalog: ix, Mappings: b.Mappings})
	}

	in := MappingInput{
		Provider:    ProviderName(def.Compatibility.Provider),
		Checks:      map[string]string{},
		Definitions: map[string][]byte{},
		Baselines:   mapped,
	}
	for _, p := range def.Policies {
		for _, c := range p.Checks {
			in.Checks[c.RuleID] = c.CheckID
		}
	}
	for _, b := range def.Baselines {
		for _, m := range b.Mappings {
			if _, ok := in.Definitions[m]; ok {
				continue
			}
			raw, err := read(m)
			if err != nil {
				return nil, fmt.Errorf("baseline %s: mapping %s: %w", b.Name, m, err)
			}
			in.Definitions[m] = raw
		}
	}
	mappings, err := ValidateMappings(in)
	if err != nil {
		return nil, fmt.Errorf("mapping validation: %w", err)
	}
	for i := range results {
		results[i].Mappings = mappings[results[i].Name]
	}
	return results, nil
}

// newRecord builds the resolution record of one resolved profile and
// checks it against the source bytes, as a reader does.
func newRecord(name, profile string, res oscalresolve.Result, urls map[string]string, read ReadFunc) (*Record, *catalogIndex, error) {
	resolved, err := parseCatalog(res.Catalog)
	if err != nil {
		return nil, nil, fmt.Errorf("baseline %s: resolved catalog: %w", name, err)
	}
	r := &Record{
		Format:   bundle.ResolutionFormatV1,
		Baseline: name,
		Profile:  profile,
		Resolver: Resolver{Name: res.Toolchain.Name, Version: res.Toolchain.Version, Library: res.Toolchain.Library},
		Catalog:  Catalog{UUID: resolved.uuid, Size: int64(len(res.Catalog)), SHA256: digest(res.Catalog)},
	}
	catalogs := map[string]*catalogIndex{}
	for _, d := range res.Documents {
		r.Sources = append(r.Sources, Source{Path: d.Path, Model: d.Model, Size: d.Size, SHA256: d.SHA256, URL: urls[d.Path]})
		if d.Model != "catalog" {
			continue
		}
		raw, err := read(d.Path)
		if err != nil {
			return nil, nil, fmt.Errorf("baseline %s: source %s: %w", name, d.Path, err)
		}
		if digest(raw) != d.SHA256 {
			return nil, nil, fmt.Errorf("baseline %s: source %s changed during the build", name, d.Path)
		}
		if catalogs[d.Path], err = parseCatalog(raw); err != nil {
			return nil, nil, fmt.Errorf("baseline %s: source catalog %s: %w", name, d.Path, err)
		}
	}
	if r.Controls, err = attribute(name, resolved, r.Sources, catalogs); err != nil {
		return nil, nil, err
	}
	ix, err := r.Check(res.Catalog, read)
	if err != nil {
		return nil, nil, err
	}
	return r, ix, nil
}

// Verify is the native validator of built baselines: it checks each
// supplied record against its catalog and the project sources
// (Record.Check), then reruns Build and requires the same bytes for every
// baseline. A changed source, a tampered resolved catalog or record, or a
// different resolver gives an error that names the baseline.
func Verify(ctx context.Context, dir string, def *bundle.ProjectDefinition, resolver oscalresolve.Resolver, built []Built) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	read := func(p string) ([]byte, error) { return readFile(root, p) }
	byName := map[string]Built{}
	for _, b := range built {
		if _, dup := byName[b.Name]; dup {
			return fmt.Errorf("baseline %s is supplied more than once", b.Name)
		}
		byName[b.Name] = b
	}
	var errs []error
	known := map[string]bool{}
	for _, b := range def.Baselines {
		known[b.Name] = true
		got, ok := byName[b.Name]
		if !ok {
			errs = append(errs, fmt.Errorf("baseline %s: no resolved catalog and record", b.Name))
			continue
		}
		r, err := ParseRecord(got.Record)
		if err != nil {
			errs = append(errs, fmt.Errorf("baseline %s: %w", b.Name, err))
			continue
		}
		if r.Baseline != b.Name || r.Profile != b.Profile {
			errs = append(errs, fmt.Errorf("baseline %s: the record is for baseline %s with profile %s, not profile %s", b.Name, r.Baseline, r.Profile, b.Profile))
			continue
		}
		if _, err := r.Check(got.Catalog, read); err != nil {
			errs = append(errs, err)
		}
	}
	for _, b := range built {
		if !known[b.Name] {
			errs = append(errs, fmt.Errorf("baseline %s is not a baseline of the project", b.Name))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	results, err := Build(ctx, dir, def, resolver)
	if err != nil {
		return fmt.Errorf("resolve the baselines again: %w", err)
	}
	for _, res := range results {
		got := byName[res.Name]
		if !bytes.Equal(got.Record, res.Record) {
			errs = append(errs, fmt.Errorf("baseline %s: the resolution record is not the record of a new resolution of the same sources", res.Name))
		}
		if !bytes.Equal(got.Catalog, res.Catalog) {
			errs = append(errs, fmt.Errorf("baseline %s: the resolved catalog is not the result of a new resolution of the same sources", res.Name))
		}
	}
	return errors.Join(errs...)
}

// readFile reads a regular project file below root, at most
// oscalresolve.MaxDocumentBytes. A symbolic link fails.
func readFile(root *os.Root, p string) ([]byte, error) {
	info, err := root.Lstat(filepath.FromSlash(p))
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", p)
	}
	f, err := root.Open(filepath.FromSlash(p))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, oscalresolve.MaxDocumentBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > oscalresolve.MaxDocumentBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", p, oscalresolve.MaxDocumentBytes)
	}
	return raw, nil
}
