package baselinecheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/importref"
)

// MaxRecordBytes bounds a resolution record before it is decoded.
const MaxRecordBytes = 16 << 20

// RecordFormats are the resolution record formats that this build reads.
var RecordFormats = []string{bundle.ResolutionFormatV1}

// Record is a resolution record (bundle.ResolutionFormatV1, inventory role
// resolution). It relates one named baseline's source documents to the
// catalog that the build resolved from them. Every path is relative to the
// closure root, which is the project root: the same paths that the
// resolved catalog itself uses for its source-profile link.
//
// The record proves byte identities, not that a mapping is correct. The
// reviewed build and the publisher trust remain responsible for authorship.
type Record struct {
	Format string `json:"format"`
	// Baseline is the name of the baseline in the source definition.
	Baseline string `json:"baseline"`
	// Profile is the source profile of the baseline. It is in Sources.
	Profile string `json:"profile"`
	// Resolver is the resolver that produced the catalog.
	Resolver Resolver `json:"resolver"`
	// Sources are all documents of the profile closure, sorted by path.
	Sources []Source `json:"sources"`
	// Catalog identifies the resolved catalog.
	Catalog Catalog `json:"catalog"`
	// Controls lists each control of the resolved catalog in document
	// order with the source catalog that defines it.
	Controls []Control `json:"controls"`
}

// Resolver identifies the profile resolver (oscalresolve.Toolchain).
type Resolver struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Library string `json:"library"`
}

// Source is one source document of the closure.
type Source struct {
	Path string `json:"path"`
	// Model is "profile" or "catalog".
	Model  string `json:"model"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	// URL is the locked import URL of a copy in oscal/imports/ (task 1.4).
	// An authored document has no URL.
	URL string `json:"url,omitempty"`
}

// Catalog identifies a resolved catalog by its bytes and its uuid.
type Catalog struct {
	UUID   string `json:"uuid"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Control is one control of the resolved catalog. Source is the SHA-256
// of the source catalog that defines a control with this identifier: the
// original source identity of the control.
type Control struct {
	ID     string `json:"id"`
	Source string `json:"source"`
}

var (
	dnsLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	hex64    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// closurePath checks a slash-separated path of the closure: clean,
// relative, without a parent step, and a .json document under oscal/.
func closurePath(p string) error {
	if p == "" || path.IsAbs(p) || path.Clean(p) != p || strings.Contains(p, `\`) || p == ".." || strings.HasPrefix(p, "../") {
		return fmt.Errorf("path %q must be a clean relative path", p)
	}
	if !strings.HasPrefix(p, importref.OSCALDir) || path.Ext(p) != ".json" {
		return fmt.Errorf("path %q must be a .json document under %s", p, importref.OSCALDir)
	}
	return nil
}

// ParseRecord strictly decodes and validates a resolution record. It
// refuses, with the reason: more than MaxRecordBytes; repeated JSON keys;
// a format other than RecordFormats, by name (bundle.ErrUnsupportedFormat),
// before other members are read; unknown members; trailing data; and every
// invalid value (Validate).
func ParseRecord(data []byte) (*Record, error) {
	if len(data) > MaxRecordBytes {
		return nil, fmt.Errorf("resolution record: %d bytes is more than the limit of %d", len(data), MaxRecordBytes)
	}
	if err := bundle.NoDuplicateJSONKeys(data); err != nil {
		return nil, fmt.Errorf("decode resolution record: %w", err)
	}
	var head struct {
		Format *string `json:"format"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return nil, fmt.Errorf("decode resolution record: %w", err)
	}
	if head.Format == nil {
		return nil, errors.New("decode resolution record: the format member is missing or not a string")
	}
	if !slices.Contains(RecordFormats, *head.Format) {
		return nil, fmt.Errorf("resolution record: %w %q: this reader reads %q", bundle.ErrUnsupportedFormat, *head.Format, bundle.ResolutionFormatV1)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var r Record
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("decode resolution record: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("decode resolution record: data after the record")
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return &r, nil
}

// Validate checks the record without reading any document.
func (r *Record) Validate() error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if !slices.Contains(RecordFormats, r.Format) {
		fail("unsupported format %q: want %q", r.Format, bundle.ResolutionFormatV1)
	}
	if !dnsLabel.MatchString(r.Baseline) {
		fail("baseline %q must be a DNS label", r.Baseline)
	}
	if err := closurePath(r.Profile); err != nil {
		fail("profile: %v", err)
	}
	if r.Resolver.Name == "" || r.Resolver.Version == "" || r.Resolver.Library == "" {
		fail("resolver name, version and library are required")
	}
	catalogs := map[string]bool{}
	profile := false
	for i, s := range r.Sources {
		at := fmt.Sprintf("sources[%d]", i)
		if err := closurePath(s.Path); err != nil {
			fail("%s: %v", at, err)
		}
		if i > 0 && r.Sources[i-1].Path >= s.Path {
			fail("%s: %q is not in path order or is repeated", at, s.Path)
		}
		switch s.Model {
		case "catalog":
			catalogs[s.SHA256] = true
		case "profile":
			profile = profile || s.Path == r.Profile
		default:
			fail("%s: model %q must be profile or catalog", at, s.Model)
		}
		if s.Size < 0 {
			fail("%s: negative size", at)
		}
		if !hex64.MatchString(s.SHA256) {
			fail("%s: sha256 must be 64 lowercase hex characters", at)
		}
		imported := strings.HasPrefix(s.Path, importref.ImportsDir)
		switch {
		case imported && s.URL == "":
			fail("%s: %s is a locked copy and needs its url", at, s.Path)
		case !imported && s.URL != "":
			fail("%s: %s is an authored document and has no url", at, s.Path)
		case s.URL != "":
			if u, err := importref.CheckURL(s.URL); err != nil {
				fail("%s: %v", at, err)
			} else if importref.LocalPath(u) != s.Path {
				fail("%s: %s is not the local copy of %s", at, s.Path, s.URL)
			}
		}
	}
	if !profile {
		fail("profile %q is not a profile in sources", r.Profile)
	}
	if len(catalogs) == 0 {
		fail("sources contain no catalog")
	}
	if r.Catalog.UUID == "" || r.Catalog.Size <= 0 || !hex64.MatchString(r.Catalog.SHA256) {
		fail("catalog needs a uuid, a positive size and a sha256 of 64 lowercase hex characters")
	}
	if len(r.Controls) == 0 {
		fail("controls must not be empty: a baseline has at least one control")
	}
	seen := map[string]bool{}
	for i, c := range r.Controls {
		switch {
		case c.ID == "":
			fail("controls[%d]: id is required", i)
		case seen[c.ID]:
			fail("controls[%d]: id %q is repeated", i, c.ID)
		}
		seen[c.ID] = true
		if !catalogs[c.Source] {
			fail("controls[%d] %q: source %q is not the sha256 of a source catalog", i, c.ID, c.Source)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("resolution record: %w", errors.Join(errs...))
	}
	return nil
}

// Encode writes the canonical record: members in declaration order, sources
// in path order, controls in catalog order, two-space indentation and a
// final newline. It validates the record first.
func (r *Record) Encode() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ReadFunc returns the bytes of a closure document by its path.
type ReadFunc func(path string) ([]byte, error)

// Check verifies a record against a resolved catalog and the source
// documents without running the resolver, as a reader of a built bundle
// can: the catalog has the recorded size, digest and uuid, its
// source-profile link names the recorded profile, each source has its
// recorded bytes and model, the controls are those of the catalog in the
// same order, and each control has exactly one source identity (no two
// source catalogs with different bytes define it). It returns the index of
// the resolved catalog for the mapping validation.
//
// The decoding and indexing of each document is cached by its SHA-256
// (verifiedDocuments); the cache hashes the bytes again before each
// lookup. Every other check of this record runs on each call.
func (r *Record) Check(catalog []byte, read ReadFunc) (*catalogIndex, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	if int64(len(catalog)) != r.Catalog.Size || digest(catalog) != r.Catalog.SHA256 {
		return nil, fmt.Errorf("baseline %s: the resolved catalog (%d bytes, sha256 %s) is not the catalog of its resolution record (%d bytes, sha256 %s)",
			r.Baseline, len(catalog), digest(catalog), r.Catalog.Size, r.Catalog.SHA256)
	}
	resolved, err := verifiedCatalog(catalog, r.Catalog.SHA256)
	if err != nil {
		return nil, fmt.Errorf("baseline %s: resolved catalog: %w", r.Baseline, err)
	}
	if resolved.uuid != r.Catalog.UUID {
		return nil, fmt.Errorf("baseline %s: the resolved catalog uuid %q is not the recorded uuid %q", r.Baseline, resolved.uuid, r.Catalog.UUID)
	}
	if got := resolved.sourceProfile(); got != r.Profile {
		return nil, fmt.Errorf("baseline %s: the resolved catalog names source profile %q, not %q", r.Baseline, got, r.Profile)
	}
	sources := map[string]*catalogIndex{}
	for _, s := range r.Sources {
		raw, err := read(s.Path)
		if err != nil {
			return nil, fmt.Errorf("baseline %s: source %s: %w", r.Baseline, s.Path, err)
		}
		if int64(len(raw)) != s.Size || digest(raw) != s.SHA256 {
			return nil, fmt.Errorf("baseline %s: source %s (%d bytes, sha256 %s) does not match its resolution record (%d bytes, sha256 %s)",
				r.Baseline, s.Path, len(raw), digest(raw), s.Size, s.SHA256)
		}
		doc, err := verifiedDocument(raw, s.SHA256)
		var ie *indexError
		switch {
		case errors.As(err, &ie) && s.Model != "catalog":
			// A catalog that does not index: report the model first.
			return nil, fmt.Errorf("baseline %s: source %s is a catalog, not a %s", r.Baseline, s.Path, s.Model)
		case errors.As(err, &ie):
			return nil, fmt.Errorf("baseline %s: source catalog %s: %w", r.Baseline, s.Path, ie.err)
		case err != nil:
			return nil, fmt.Errorf("baseline %s: source %s: %w", r.Baseline, s.Path, err)
		case doc.model != s.Model:
			return nil, fmt.Errorf("baseline %s: source %s is a %s, not a %s", r.Baseline, s.Path, doc.model, s.Model)
		case doc.model == "catalog":
			sources[s.Path] = doc.catalog
		}
	}
	controls, err := attribute(r.Baseline, resolved, r.Sources, sources)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(controls, r.Controls) {
		return nil, fmt.Errorf("baseline %s: the recorded controls and their sources are not those of the resolved catalog", r.Baseline)
	}
	return resolved, nil
}

// NewRecord builds the resolution record of one resolved profile from the
// resolved catalog, the resolver identity and the closure documents of
// the resolution (path, model, size, SHA-256 and, for a locked copy, its
// URL). It attributes each resolved control to the source catalog that
// defines it and then checks the record against the source bytes, as a
// reader does (Record.Check).
func NewRecord(name, profile string, catalog []byte, resolver Resolver, sources []Source, read ReadFunc) (*Record, error) {
	resolved, err := parseCatalog(catalog)
	if err != nil {
		return nil, fmt.Errorf("baseline %s: resolved catalog: %w", name, err)
	}
	r := &Record{
		Format:   bundle.ResolutionFormatV1,
		Baseline: name,
		Profile:  profile,
		Resolver: resolver,
		Sources:  sources,
		Catalog:  Catalog{UUID: resolved.uuid, Size: int64(len(catalog)), SHA256: digest(catalog)},
	}
	catalogs := map[string]*catalogIndex{}
	for _, s := range sources {
		if s.Model != "catalog" {
			continue
		}
		raw, err := read(s.Path)
		if err != nil {
			return nil, fmt.Errorf("baseline %s: source %s: %w", name, s.Path, err)
		}
		if digest(raw) != s.SHA256 {
			return nil, fmt.Errorf("baseline %s: source %s changed during the build", name, s.Path)
		}
		if catalogs[s.Path], err = parseCatalog(raw); err != nil {
			return nil, fmt.Errorf("baseline %s: source catalog %s: %w", name, s.Path, err)
		}
	}
	if r.Controls, err = attribute(name, resolved, r.Sources, catalogs); err != nil {
		return nil, err
	}
	if _, err := r.Check(catalog, read); err != nil {
		return nil, err
	}
	return r, nil
}

// ProviderName is the title of the validation component of a contract:
// the part of compatibility.provider before "/".
func ProviderName(contract string) string {
	name, _, _ := strings.Cut(contract, "/")
	return name
}

// parseCatalog decodes and indexes a catalog document.
func parseCatalog(raw []byte) (*catalogIndex, error) {
	model, body, err := oscalModel(raw)
	if err != nil {
		return nil, err
	}
	if model != "catalog" {
		return nil, fmt.Errorf("the document is a %s, not a catalog", model)
	}
	return indexCatalog(body)
}

// attribute gives each control of the resolved catalog its source identity:
// the SHA-256 of the source catalogs that define a control with its
// identifier. A profile cannot add a control, so at least one source
// defines it. When source catalogs with different bytes define the same
// identifier, the identifier does not name one control: the author must
// give the controls distinct identifiers. Identical copies are one source
// identity.
func attribute(name string, resolved *catalogIndex, sources []Source, catalogs map[string]*catalogIndex) ([]Control, error) {
	var errs []error
	out := make([]Control, 0, len(resolved.order))
	for _, id := range resolved.order {
		var paths, sums []string
		for _, s := range sources {
			ix := catalogs[s.Path]
			if ix == nil {
				continue
			}
			if _, ok := ix.statements[id]; ok {
				paths = append(paths, s.Path)
				if !slices.Contains(sums, s.SHA256) {
					sums = append(sums, s.SHA256)
				}
			}
		}
		switch len(sums) {
		case 1:
			out = append(out, Control{ID: id, Source: sums[0]})
		case 0:
			errs = append(errs, fmt.Errorf("control %q of the resolved catalog is in no source catalog", id))
		default:
			errs = append(errs, fmt.Errorf("control %q is defined by different source catalogs (%s): Konstapel does not equate controls because their identifiers match; give each control a distinct identifier, or select only one of the catalogs",
				id, strings.Join(paths, ", ")))
		}
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("baseline %s: catalog identifier conflict: %w", name, errors.Join(errs...))
	}
	return out, nil
}
