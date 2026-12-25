// Package buildrecord reads the records that a bundle project build
// ("konstapel bundle build", package projectbuild) puts into the payload of
// a format v2 bundle: the build record content/build.json
// (bundle.BuildFormatV1, Record) and the fixture result
// content/test-result.json (bundle.TestResultFormatV1, Result). Check
// verifies that both agree with the descriptor and with the other payload
// files. Materials gives the provenance materials that these records
// support (docs/policy-bundles.md, "Bundle provenance v1", the project
// form).
//
// The build uses Check before it writes and pushes a layout, and the
// provenance verifier of the cluster (internal/bundle/verify) uses the same
// Check for the provenance of a project build. The package links no
// authoring tool, so the runtime can use it.
package buildrecord

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/baselinecheck"
)

// MaxRecordBytes bounds a build record.
const MaxRecordBytes = 64 << 10

// Record is the build metadata of a built bundle (bundle.BuildFormatV1),
// the file content/build.json with the role provenance. It identifies the
// source commit and the tools of the build. It records no host, user,
// absolute path or wall-clock time: the same commit, project and tools
// give the same bytes.
type Record struct {
	Format string `json:"format"`
	Bundle struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"bundle"`
	Source RecordSource `json:"source"`
	Tools  RecordTools  `json:"tools"`
}

// RecordSource is the source commit of a build.
type RecordSource struct {
	// Repository and Revision are source.repository and source.revision
	// of the descriptor.
	Repository string `json:"repository"`
	Revision   string `json:"revision"`
	// Path is the project directory relative to the top of the
	// repository, "." for the top.
	Path string `json:"path"`
	// Time is the committer time of the revision (RFC 3339, UTC). It is
	// also the time of each archive entry.
	Time string `json:"time"`
	// Definition is the SHA-256 of bundle.yaml at the revision. The
	// bundle does not contain bundle.yaml; the fixture result names this
	// digest as an input.
	Definition string `json:"definition"`
}

// RecordTools are the tools of a build.
type RecordTools struct {
	// Konstapel is the version of the konstapel program that built the
	// bundle.
	Konstapel string `json:"konstapel"`
	// Resolver is the OSCAL profile resolver of every baseline.
	Resolver baselinecheck.Resolver `json:"resolver"`
	// Kyverno is the Kyverno CLI version of the fixture result.
	Kyverno string `json:"kyverno"`
}

var (
	hex64Pattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Validate checks the values of the record.
func (r *Record) Validate() error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if r.Format != bundle.BuildFormatV1 {
		fail("format %q: want %q", r.Format, bundle.BuildFormatV1)
	}
	if r.Bundle.Name == "" || r.Bundle.Version == "" {
		fail("bundle.name and bundle.version are required")
	}
	if !strings.HasPrefix(r.Source.Repository, "https://") {
		fail("source.repository %q must be an https URL", r.Source.Repository)
	}
	if !commitPattern.MatchString(r.Source.Revision) {
		fail("source.revision %q must be a full 40-character commit", r.Source.Revision)
	}
	if r.Source.Path != "." && !ValidPath(r.Source.Path) {
		fail("source.path %q must be \".\" or a clean relative path", r.Source.Path)
	}
	if t, err := time.Parse(time.RFC3339, r.Source.Time); err != nil || t.UTC().Format(time.RFC3339) != r.Source.Time {
		fail("source.time %q must be an RFC 3339 UTC time in seconds", r.Source.Time)
	}
	if !hex64Pattern.MatchString(r.Source.Definition) {
		fail("source.definition must be 64 lowercase hex characters")
	}
	if !printable(r.Tools.Konstapel) {
		fail("tools.konstapel %q must be a printable version of at most 128 bytes", r.Tools.Konstapel)
	}
	if r.Tools.Resolver.Name == "" || r.Tools.Resolver.Version == "" || r.Tools.Resolver.Library == "" {
		fail("tools.resolver needs name, version and library")
	}
	if !printable(r.Tools.Kyverno) {
		fail("tools.kyverno %q must be a printable version of at most 128 bytes", r.Tools.Kyverno)
	}
	return errors.Join(errs...)
}

// ValidPath reports whether p is a clean relative slash path inside a
// repository: not empty, not ".", not absolute, without "." or ".."
// elements and without repeated or trailing slashes.
func ValidPath(p string) bool {
	return p != "" && p != "." && !path.IsAbs(p) && path.Clean(p) == p && p != ".." && !strings.HasPrefix(p, "../")
}

// portablePath is a slash path of letters, digits, '.', '_' and '-'.
var portablePath = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`)

// PortablePath reports whether p is a valid path (ValidPath) of portable
// characters only: letters, digits, '.', '_', '-' and '/'. The provenance of
// a project build names the repository path of its bundle.yaml in a URI
// fragment, so the path must not need escapes.
func PortablePath(p string) bool { return ValidPath(p) && portablePath.MatchString(p) }

func printable(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if c > unicode.MaxASCII || !unicode.IsPrint(c) || c == ' ' {
			return false
		}
	}
	return true
}

// Encode returns the canonical bytes of the record: indented JSON in the
// member order of the types, with a final newline.
func (r *Record) Encode() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// ParseRecord strictly decodes a build record: the format by name, no
// unknown or repeated member, no trailing data, valid values and the
// canonical encoding.
func ParseRecord(raw []byte) (*Record, error) {
	if len(raw) > MaxRecordBytes {
		return nil, fmt.Errorf("build record: %d bytes is more than the limit of %d", len(raw), MaxRecordBytes)
	}
	if err := bundle.NoDuplicateJSONKeys(raw); err != nil {
		return nil, fmt.Errorf("build record: %w", err)
	}
	var head struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return nil, fmt.Errorf("build record: %w", err)
	}
	if head.Format != bundle.BuildFormatV1 {
		return nil, fmt.Errorf("build record: %w %q: this reader reads %q", bundle.ErrUnsupportedFormat, head.Format, bundle.BuildFormatV1)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var r Record
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("build record: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("build record: trailing data after the JSON document")
	}
	enc, err := r.Encode()
	if err != nil {
		return nil, fmt.Errorf("build record: %w", err)
	}
	if !bytes.Equal(enc, raw) {
		return nil, errors.New("build record: not in the canonical form that konstapel bundle build writes")
	}
	return &r, nil
}
