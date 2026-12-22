// Package vendored reads the named baselines of the built-in vendored
// content tree (the image's content/ directory, served as the bundle
// konstapel-vendored) with the runtime baseline reader of format v2
// content (internal/bundle/baselinecheck), so the vendored content and the
// official format v2 bundles declare and verify the same baseline in the
// same way (enable-independent-bundle-authoring task 6.1).
//
// The vendored tree is not a bundle archive: its identity is the sha256 of
// content/SHA256SUMS, and its OSCAL documents are at content/X, not at the
// closure location content/oscal/X of a format v2 archive. Read therefore
// presents the tree as a synthetic format v2 descriptor (the vendored
// logical policies, provider konstapel-kyverno/v1, the listed files and
// the one baseline nist-800-53-rev5-moderate) and a payload that serves
// each closure document at its archive path from its file in the tree, and
// calls baselinecheck.Verify. The resolution record keeps its closure
// paths (oscal/...), the same bytes as in the official bundles.
//
// A tree whose SHA256SUMS does not list the baseline's resolution record
// (a historical vendored tree, such as the one with digest
// sha256:39dcd9f6…) declares no named baselines: Read returns a Tree
// without baselines and no error, so historical packages read and replay
// as before. A tree that lists only some of the baseline's files, or whose
// files do not verify, is an error.
package vendored

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/baselinecheck"
)

// SumsPath is the checksum list of the vendored tree, relative to its root
// (the parent of content/). The tree's digest is the sha256 of this file.
const SumsPath = "content/SHA256SUMS"

// Provider is the provider contract of the vendored policies.
const Provider = "konstapel-kyverno/v1"

// BaselineName is the one named baseline of the vendored content.
const BaselineName = "nist-800-53-rev5-moderate"

// Tree paths of the baseline's documents, relative to the root.
const (
	// ProfilePath is the source profile of the baseline.
	ProfilePath = assessment.NIST + "NIST_SP-800-53_rev5_MODERATE-baseline_profile.json"
	// CatalogPath is the build-resolved catalog of the baseline. Its
	// archive path is the same.
	CatalogPath = "content/baseline-nist-800-53-rev5-moderate.catalog.json"
	// ResolutionPath is the resolution record of the baseline. Its archive
	// path is the same.
	ResolutionPath = "content/baseline-nist-800-53-rev5-moderate.resolution.json"
)

// MappingPaths are the mapping documents of the baseline, in order: the
// privileged-container mapping and the Linux hardening mapping, both
// without a Framework_Short_Name (the C2P framework of a named baseline is
// its name).
var MappingPaths = []string{
	"content/privileged-containers/component-definition.json",
	"content/linux-hardening/named/component-definition.json",
}

// closureDir is the archive directory of the closure documents. A tree
// file content/X is the archive file content/oscal/X.
const closureDir = baselinecheck.ClosureRoot + "oscal/"

// ArchivePath is the archive path of the closure document at the tree path
// p (content/X is content/oscal/X).
func ArchivePath(p string) (string, error) {
	rest, ok := strings.CutPrefix(p, baselinecheck.ClosureRoot)
	if !ok || rest == "" {
		return "", fmt.Errorf("vendored content: %s is not in %s", p, baselinecheck.ClosureRoot)
	}
	return closureDir + rest, nil
}

// TreePath is the tree path of the closure document at the archive path a
// (content/oscal/X is content/X). Other archive paths are tree paths.
func TreePath(a string) string {
	if rest, ok := strings.CutPrefix(a, closureDir); ok {
		return baselinecheck.ClosureRoot + rest
	}
	return a
}

// ClosurePath is the closure path of the tree path p (content/X is
// oscal/X): the path of resolution records, source-profile links and
// control-implementation sources.
func ClosurePath(p string) (string, error) {
	a, err := ArchivePath(p)
	if err != nil {
		return "", err
	}
	return strings.TrimPrefix(a, baselinecheck.ClosureRoot), nil
}

// Tree is a vendored content tree as Read verified it.
type Tree struct {
	// Digest is "sha256:<hex>" of content/SHA256SUMS.
	Digest string
	// Descriptor is the synthetic format v2 descriptor of the tree, or nil
	// when the tree declares no named baselines. Its name and version are
	// empty: the caller serves the tree under its own name. Treat it as
	// read-only; it is shared by every Tree of the same digest.
	Descriptor *bundle.Descriptor
	// Payload serves the descriptor's files by their archive paths. Every
	// read is checked against the listed digest and size again.
	Payload fs.FS
	// Baselines are the verified named baselines, in descriptor order;
	// empty for a tree without them.
	Baselines []Baseline
}

// Baseline is one verified named baseline of the vendored tree.
type Baseline struct {
	baselinecheck.VerifiedBaseline
	// Profile and Catalog are the tree paths of the source profile and
	// the resolved catalog, and Definitions the tree paths of the mapping
	// documents, in descriptor order.
	Profile, Catalog string
	Definitions      []string
}

// Named reports whether the tree declares named baselines.
func (t *Tree) Named() bool { return len(t.Baselines) > 0 }

// Baseline returns the named baseline name.
func (t *Tree) Baseline(name string) (*Baseline, bool) {
	for i := range t.Baselines {
		if t.Baselines[i].Name == name {
			return &t.Baselines[i], true
		}
	}
	return nil, false
}

// Mapped returns, for each named baseline, the logical policies that it
// maps (sorted), or nil for a tree without named baselines.
func (t *Tree) Mapped() map[string][]string {
	if !t.Named() {
		return nil
	}
	out := make(map[string][]string, len(t.Baselines))
	for _, b := range t.Baselines {
		out[b.Name] = slices.Clone(b.Policies)
	}
	return out
}

// DescriptorFor is a copy of the descriptor that names the bundle name, for
// readers that check the name of the bundle they serve (a coverage handle).
// It is nil for a tree without named baselines.
func (t *Tree) DescriptorFor(name string) *bundle.Descriptor {
	if t.Descriptor == nil {
		return nil
	}
	d := *t.Descriptor
	d.Name = name
	return &d
}

// ContentSet is the assessment content set of the baseline (the named
// path of the C2P conversion, assessment.ContentSet.Named) with tree
// paths: the mapping documents, every vendored policy, the resolved
// catalog and the source profile, and the verified mappings. Applies maps
// a tree path to its closure path before Record.SourceApplies. SchemaRoot
// is left empty for the caller.
func (b *Baseline) ContentSet() (assessment.ContentSet, error) {
	rec := b.Record
	named := &assessment.NamedBaseline{
		Name:          b.Name,
		CatalogSHA256: rec.Catalog.SHA256,
		Applies: func(definition, source string) (bool, error) {
			closure, err := ClosurePath(definition)
			if err != nil {
				return false, err
			}
			return rec.SourceApplies(closure, source)
		},
	}
	for _, s := range rec.Sources {
		if s.Path == rec.Profile {
			named.ProfileSHA256 = s.SHA256
		}
	}
	if named.ProfileSHA256 == "" {
		return assessment.ContentSet{}, fmt.Errorf("vendored content: the resolution record of baseline %s does not list its profile %s", b.Name, rec.Profile)
	}
	for _, m := range b.Mappings {
		named.Mappings = append(named.Mappings, assessment.Mapping{Rule: m.Rule, ControlID: m.ControlID, StatementID: m.StatementID,
			Rationale: m.Rationale, Definition: TreePath(baselinecheck.ClosureRoot + m.Definition)})
	}
	return assessment.ContentSet{Definitions: slices.Clone(b.Definitions), Policies: maps.Clone(assessment.ShippedPolicies),
		Catalog: b.Catalog, Profile: b.Profile, Named: named}, nil
}

// memo holds the verified baselines of each digest. Read checks every
// listed file on each call; the same SHA256SUMS bytes then list the same
// files with the same digests, so the baseline verification
// (baselinecheck.Verify, which parses the catalogs) gives the same result
// for every tree of that digest and runs once.
var (
	memoMu sync.Mutex
	memo   = map[string]*verified{}
)

// maxMemo bounds the memo; it is cleared when full.
const maxMemo = 8

type verified struct {
	descriptor *bundle.Descriptor
	baselines  []Baseline
}

// Read verifies the vendored tree at root (the parent of content/) and
// returns its named baselines. A tree without the resolution record of the
// baseline in SHA256SUMS has none, and Read does not check its files (the
// historical readers check them as before). For any other tree Read
// checks every file that SHA256SUMS lists; a tree that lists only some of
// the baseline's files, or whose files or baseline do not verify, is an
// error.
func Read(root fs.FS) (*Tree, error) {
	sums, err := fs.ReadFile(root, SumsPath)
	if err != nil {
		return nil, fmt.Errorf("vendored content: %w", err)
	}
	h := sha256.Sum256(sums)
	digest := "sha256:" + hex.EncodeToString(h[:])
	listed, order, err := parseSums(sums)
	if err != nil {
		return nil, err
	}
	t := &Tree{Digest: digest}
	named := []string{ResolutionPath, CatalogPath}
	named = append(named, MappingPaths...)
	var have, missing []string
	for _, p := range named {
		if _, ok := listed[p]; ok {
			have = append(have, p)
		} else {
			missing = append(missing, p)
		}
	}
	switch {
	case len(have) == 0:
		// A historical tree: no named baselines.
		t.Payload = &payload{root: root, files: map[string]bundle.File{}}
		return t, nil
	case len(missing) > 0:
		return nil, fmt.Errorf("vendored content %s lists only some files of baseline %s: %s missing from %s", digest, BaselineName, strings.Join(missing, ", "), SumsPath)
	}
	sizes, err := checkFiles(root, listed, order)
	if err != nil {
		return nil, fmt.Errorf("vendored content %s: %w", digest, err)
	}
	memoMu.Lock()
	v, ok := memo[digest]
	memoMu.Unlock()
	if ok {
		t.Descriptor, t.Baselines = v.descriptor, v.baselines
		t.Payload = newPayload(root, v.descriptor)
		return t, nil
	}
	v, err = verify(root, listed, sizes, order)
	if err != nil {
		return nil, fmt.Errorf("vendored content %s: %w", digest, err)
	}
	memoMu.Lock()
	if len(memo) >= maxMemo {
		memo = map[string]*verified{}
	}
	memo[digest] = v
	memoMu.Unlock()
	t.Descriptor, t.Baselines = v.descriptor, v.baselines
	t.Payload = newPayload(root, v.descriptor)
	return t, nil
}

// parseSums returns the listed files by tree path (hex digest) in listing
// order.
func parseSums(sums []byte) (map[string]string, []string, error) {
	listed := map[string]string{}
	var order []string
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		sum, p, ok := strings.Cut(sc.Text(), "  ")
		if !ok || len(sum) != 64 || !fs.ValidPath(p) || !strings.HasPrefix(p, baselinecheck.ClosureRoot) {
			return nil, nil, fmt.Errorf("vendored content: malformed %s line %q", SumsPath, sc.Text())
		}
		if _, dup := listed[p]; dup {
			return nil, nil, fmt.Errorf("vendored content: %s lists %s twice", SumsPath, p)
		}
		listed[p] = sum
		order = append(order, p)
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	return listed, order, nil
}

// checkFiles checks every listed file against its digest and returns the
// file sizes.
func checkFiles(root fs.FS, listed map[string]string, order []string) (map[string]int64, error) {
	sizes := make(map[string]int64, len(order))
	for _, p := range order {
		raw, err := fs.ReadFile(root, p)
		if err != nil {
			return nil, err
		}
		h := sha256.Sum256(raw)
		if hex.EncodeToString(h[:]) != listed[p] {
			return nil, fmt.Errorf("%s does not match %s", p, SumsPath)
		}
		sizes[p] = int64(len(raw))
	}
	return sizes, nil
}

// verify builds the synthetic descriptor of the checked files and
// verifies its baseline.
func verify(root fs.FS, listed map[string]string, sizes map[string]int64, order []string) (*verified, error) {
	recordRaw, err := fs.ReadFile(root, ResolutionPath)
	if err != nil {
		return nil, err
	}
	record, err := baselinecheck.ParseRecord(recordRaw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ResolutionPath, err)
	}
	// The closure documents are at content/oscal/X in the archive view:
	// the record's sources and the mapping documents.
	closure := map[string]bool{}
	for _, s := range record.Sources {
		closure[baselinecheck.ClosureRoot+s.Path] = true
	}
	mappings := make([]string, 0, len(MappingPaths))
	for _, p := range MappingPaths {
		a, err := ArchivePath(p)
		if err != nil {
			return nil, err
		}
		closure[a] = true
		mappings = append(mappings, a)
	}
	profile, err := ArchivePath(ProfilePath)
	if err != nil {
		return nil, err
	}
	d := &bundle.Descriptor{Format: bundle.FormatV2, Compatibility: bundle.Compatibility{Provider: Provider},
		Baselines: []bundle.Baseline{{Name: BaselineName, Profile: profile, Catalog: CatalogPath, Resolution: ResolutionPath, Mappings: mappings}}}
	for _, name := range slices.Sorted(maps.Keys(assessment.ShippedPolicies)) {
		p := assessment.ShippedPolicies[name]
		if _, ok := listed[p]; !ok {
			return nil, fmt.Errorf("policy %s at %s is not listed in %s", name, p, SumsPath)
		}
		d.Policies = append(d.Policies, bundle.Policy{Name: name, Path: p, Checks: []bundle.Check{{RuleID: name, CheckID: name}}})
	}
	for _, m := range mappings {
		d.OSCAL = append(d.OSCAL, bundle.OSCALDocument{Path: m, Version: "1.1.3"})
	}
	for _, s := range record.Sources {
		d.OSCAL = append(d.OSCAL, bundle.OSCALDocument{Path: baselinecheck.ClosureRoot + s.Path, Version: "1.2.3"})
	}
	d.OSCAL = append(d.OSCAL, bundle.OSCALDocument{Path: CatalogPath, Version: "1.2.3"})
	for _, p := range order {
		archive := p
		if a, err := ArchivePath(p); err == nil && closure[a] {
			archive = a
			delete(closure, a)
		}
		d.Files = append(d.Files, bundle.File{Path: archive, Size: sizes[p], SHA256: listed[p]})
	}
	if len(closure) > 0 {
		return nil, fmt.Errorf("the closure of baseline %s names files that %s does not list: %s", BaselineName, SumsPath, strings.Join(slices.Sorted(maps.Keys(closure)), ", "))
	}
	slices.SortFunc(d.Files, func(a, b bundle.File) int { return strings.Compare(a.Path, b.Path) })
	vbs, err := baselinecheck.Verify(d, newPayload(root, d))
	if err != nil {
		return nil, err
	}
	out := &verified{descriptor: d}
	for i, vb := range vbs {
		b := Baseline{VerifiedBaseline: vb, Profile: TreePath(d.Baselines[i].Profile), Catalog: TreePath(d.Baselines[i].Catalog)}
		for _, m := range d.Baselines[i].Mappings {
			b.Definitions = append(b.Definitions, TreePath(m))
		}
		out.baselines = append(out.baselines, b)
	}
	return out, nil
}

// payload serves the descriptor's files by archive path from the tree.
// Only ReadFile is supported: every read is checked against the listed
// digest and size, so a reader never sees other bytes than Read verified.
type payload struct {
	root  fs.FS
	files map[string]bundle.File
}

func newPayload(root fs.FS, d *bundle.Descriptor) *payload {
	p := &payload{root: root, files: make(map[string]bundle.File, len(d.Files))}
	for _, f := range d.Files {
		p.files[f.Path] = f
	}
	return p
}

// Open is not supported; use fs.ReadFile.
func (p *payload) Open(name string) (fs.File, error) {
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
}

// ReadFile returns the listed file at the archive path name.
func (p *payload) ReadFile(name string) ([]byte, error) {
	f, ok := p.files[name]
	if !ok {
		return nil, &fs.PathError{Op: "read", Path: name, Err: fs.ErrNotExist}
	}
	raw, err := fs.ReadFile(p.root, TreePath(name))
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(raw)
	if hex.EncodeToString(h[:]) != f.SHA256 || int64(len(raw)) != f.Size {
		return nil, &fs.PathError{Op: "read", Path: name, Err: errors.New("does not match its listed digest")}
	}
	return raw, nil
}
