package collector

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/baselinecheck"
	"github.com/backend-bunny/Konstapel/internal/bundle/vendored"
	"github.com/backend-bunny/Konstapel/internal/publication"
)

// Diagnostic reasons for content that cannot back an assessment export. A
// run that is not purely vendored never exports OSCAL from any content but
// its own content set (each applied bundle's frozen copy); these reasons
// replace it with an explicit diagnostic.
const (
	// ReasonContentUnavailable: the run's bundle could not be resolved and
	// frozen when the run started or while it collected (not configured,
	// untrusted, incompatible, missing from cache and registry, ...).
	ReasonContentUnavailable = "ContentUnavailable"
	// ReasonContentLost: the frozen copy was lost or no longer verifies
	// before export; it is never re-resolved under later configuration.
	ReasonContentLost = "ContentLost"
	// ReasonContentIncompatible: the frozen bundle cannot be exported by this
	// controller (different OSCAL schemas, no component definition, ...).
	ReasonContentIncompatible = "ContentIncompatible"
	// ReasonContentMismatch: the capture references a bundle the run did
	// not freeze, or the run froze an applied bundle the capture does not
	// assess.
	ReasonContentMismatch = "ContentMismatch"
)

// ContentFailure is a content problem that makes a run's package a
// Diagnostic with Reason.
type ContentFailure struct {
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

func (c *ContentFailure) Error() string { return c.Reason + ": " + c.Message }

func contentFailure(reason, format string, a ...any) *ContentFailure {
	return &ContentFailure{Reason: reason, Message: fmt.Sprintf(format, a...)}
}

// trustedSchemas are the OSCAL schemas a frozen bundle must carry
// byte-identical to the image's own: they validate the bundle's documents
// and every exported document, here and in every downstream verifier that
// reads them from the package.
var trustedSchemas = []string{"content/schemas/oscal-1.1.3.json", "content/schemas/oscal-1.2.3.json"}

// RunContent is the content set of a run that is not purely vendored
// (see publication.RunContent): one member per applied bundle, or the
// desired bundle alone when nothing was applied. Desired is recorded beside
// the members and never stands in for them.
type RunContent struct {
	Desired *v1alpha1.BundleReference
	// DesiredVendored marks Desired as the image's vendored bundle.
	DesiredVendored bool
	// DesiredBaseline is the named baseline that the run's profile
	// selected with Desired when the run started (format v2 content), or
	// "". It is the baseline of a desired member from which nothing was
	// applied; an applied member's baseline is the one its contributions
	// record.
	DesiredBaseline string
	// Members are sorted by manifest digest.
	Members []ContentMember
	// Failure is a run-level content failure (an unreadable content
	// record). It, or any member's failure, makes the package a Diagnostic.
	Failure *ContentFailure
}

// ContentMember is one bundle of a run's content set.
type ContentMember struct {
	Ref v1alpha1.BundleReference
	// Applied: contributions the run assesses were applied from it.
	// Otherwise it is the desired bundle the plan names (nothing applied).
	Applied bool
	// Vendored: the image's vendored content tree at Root
	// (VendoredContentSet).
	Vendored bool
	// Root is the member's content root: its frozen directory (Frozen set),
	// or the image's content root for the vendored member. Empty on failure.
	Root   string
	Frozen *bundle.Frozen
	// Failure is why the member's content is unavailable or lost.
	Failure *ContentFailure
}

// Path is the member's package directory.
func (m ContentMember) Path() string { return publication.ContentPath(m.Ref.Digest) }

// failure is the run's content failure: the run-level one, or every
// failed member's, reported under the first member's reason.
func (rc *RunContent) failure() *ContentFailure {
	if rc.Failure != nil {
		return rc.Failure
	}
	var first *ContentFailure
	var msgs []string
	for _, m := range rc.Members {
		if m.Failure == nil {
			continue
		}
		if first == nil {
			first = m.Failure
		}
		msgs = append(msgs, m.Failure.Message)
	}
	if first == nil {
		return nil
	}
	return &ContentFailure{Reason: first.Reason, Message: strings.Join(msgs, "; ")}
}

// memberContent returns the content set of a member for baseline (the
// named baseline of format v2 content, or ""). A frozen copy of format v1
// content must carry the controller's own OSCAL schemas. Format v2 content
// carries no OSCAL schemas: its documents are validated against the
// controller's (NamedBaseline.SchemaRoot).
func memberContent(m ContentMember, baseline, trustedRoot string) (assessment.ContentSet, error) {
	if m.Vendored {
		return VendoredContentSet(m.Root, m.Ref.Name+"@"+m.Ref.Digest, baseline, trustedRoot)
	}
	id := m.Frozen.Identity
	if m.Frozen.Descriptor.Format == bundle.FormatV2 {
		set, err := FrozenContentSet(m.Frozen, baseline)
		if err == nil {
			set.Named.SchemaRoot = trustedRoot
		}
		return set, err
	}
	for _, p := range trustedSchemas {
		want, err := os.ReadFile(filepath.Join(trustedRoot, filepath.FromSlash(p)))
		if err != nil {
			return assessment.ContentSet{}, err
		}
		got, err := os.ReadFile(filepath.Join(m.Root, filepath.FromSlash(p)))
		if err != nil || !bytes.Equal(got, want) {
			return assessment.ContentSet{}, contentFailure(ReasonContentIncompatible, "%s@%s: %s is missing or differs from the controller's schema", id.Name, id.Version, p)
		}
	}
	return FrozenContentSet(m.Frozen, baseline)
}

// VendoredContentSet is the content set of the vendored content tree at
// root (the parent of content/) for baseline, read with the shared
// vendored reader (internal/bundle/vendored); label names the content in
// messages.
//
// A tree with named baselines (the built-in vendored content since
// enable-independent-bundle-authoring 6.1) is exported for the one named
// baseline that the run records, exactly as format v2 content: the set is
// that baseline's mapping documents, resolved catalog, source profile and
// verified mappings (ContentSet.Named, with tree paths), and its
// SchemaRoot is trustedRoot. An empty baseline is incompatible and an
// undeclared one a mismatch: no baseline is guessed. A tree without named
// baselines (a historical tree) is assessment.Shipped, and a recorded
// baseline is then a mismatch.
func VendoredContentSet(root, label, baseline, trustedRoot string) (assessment.ContentSet, error) {
	t, err := vendored.Read(os.DirFS(root))
	if errors.Is(err, fs.ErrNotExist) {
		// The tree cannot be read at all (for example no content root):
		// the export fails (ExportFailed), as it did before the vendored
		// content had named baselines. It is not a property of the content.
		return assessment.ContentSet{}, fmt.Errorf("%s: %w", label, err)
	}
	if err != nil {
		return assessment.ContentSet{}, contentFailure(ReasonContentIncompatible, "%s: %v", label, err)
	}
	if !t.Named() {
		if baseline != "" {
			return assessment.ContentSet{}, contentFailure(ReasonContentMismatch, "%s: the vendored content has no named baselines, but the capture records the baseline %q", label, baseline)
		}
		return assessment.Shipped, nil
	}
	if baseline == "" {
		return assessment.ContentSet{}, contentFailure(ReasonContentIncompatible,
			"%s: the vendored content is exported for one named baseline, and the run records none (no assessed contribution records a baseline and the run's profile selection names none)", label)
	}
	b, ok := t.Baseline(baseline)
	if !ok {
		return assessment.ContentSet{}, contentFailure(ReasonContentMismatch, "%s: the vendored content declares no baseline %q", label, baseline)
	}
	set, err := b.ContentSet()
	if err != nil {
		return assessment.ContentSet{}, contentFailure(ReasonContentIncompatible, "%s: %v", label, err)
	}
	set.Named.SchemaRoot = trustedRoot
	return set, nil
}

// FrozenContentSet is a frozen bundle's content set for baseline.
//
// For format v1 content (frozenVersion 1) baseline must be empty: the set
// is the component definitions the bundle declares as OSCAL entry points,
// in declaration order, each declared check's policy manifest, and the
// fixed closure of that format (V1Catalog and V1Profile).
//
// For format v2 content (frozenVersion 2) baseline names one of its
// baselines, which the baseline verifier checks again: the set is that
// baseline's mapping documents, its resolved catalog and source profile
// and its verified mappings (ContentSet.Named). Its SchemaRoot is left
// empty for the caller. Content without that baseline is a mismatch, and
// an empty baseline is incompatible: a format v2 export never guesses a
// baseline.
func FrozenContentSet(f *bundle.Frozen, baseline string) (assessment.ContentSet, error) {
	d := f.Descriptor
	if d.Format == bundle.FormatV2 {
		return namedContentSet(f, baseline)
	}
	if baseline != "" {
		return assessment.ContentSet{}, contentFailure(ReasonContentMismatch, "%s@%s: format %s content has no named baselines, but the capture records the baseline %q", d.Name, d.Version, d.Format, baseline)
	}
	// Format v1 content has the fixed OSCAL closure of that format.
	set := assessment.ContentSet{Policies: map[string]string{}, Catalog: assessment.V1Catalog, Profile: assessment.V1Profile}
	// The validation provider is the contract's provider: the engine's for
	// engine content, the registered provider's for reporting-only checks.
	set.Provider, _, _ = strings.Cut(d.Compatibility.Provider, "/")
	for _, o := range d.OSCAL {
		raw, err := fs.ReadFile(f.Payload, o.Path)
		if err != nil {
			return set, contentFailure(ReasonContentIncompatible, "%s@%s: %s: %v", d.Name, d.Version, o.Path, err)
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(raw, &doc); err != nil {
			return set, contentFailure(ReasonContentIncompatible, "%s@%s: %s is not an OSCAL document", d.Name, d.Version, o.Path)
		}
		if _, ok := doc["component-definition"]; ok {
			set.Definitions = append(set.Definitions, o.Path)
		}
	}
	for _, p := range d.Policies {
		for _, c := range p.Checks {
			set.Policies[c.RuleID] = p.Path
		}
	}
	if len(set.Definitions) == 0 {
		return set, contentFailure(ReasonContentIncompatible, "%s@%s declares no component definition", d.Name, d.Version)
	}
	return set, nil
}

// namedContentSet is FrozenContentSet for format v2 content.
func namedContentSet(f *bundle.Frozen, name string) (assessment.ContentSet, error) {
	d := f.Descriptor
	if name == "" {
		return assessment.ContentSet{}, contentFailure(ReasonContentIncompatible,
			"%s@%s: format v2 content is exported for one named baseline, and the run records none (no assessed contribution records a baseline and the run's profile selection names none)", d.Name, d.Version)
	}
	i := slices.IndexFunc(d.Baselines, func(b bundle.Baseline) bool { return b.Name == name })
	if i < 0 {
		return assessment.ContentSet{}, contentFailure(ReasonContentMismatch, "%s@%s declares no baseline %q", d.Name, d.Version, name)
	}
	b := d.Baselines[i]
	if len(b.Mappings) == 0 {
		return assessment.ContentSet{}, contentFailure(ReasonContentIncompatible, "%s@%s: baseline %q has no mapping document", d.Name, d.Version, name)
	}
	verified, err := baselinecheck.Verify(d, f.Payload)
	if err != nil {
		return assessment.ContentSet{}, contentFailure(ReasonContentIncompatible, "%s@%s: %v", d.Name, d.Version, err)
	}
	vb := verified[i]
	if vb.Name != name {
		return assessment.ContentSet{}, contentFailure(ReasonContentIncompatible, "%s@%s: the verified baselines are not in descriptor order", d.Name, d.Version)
	}
	rec := vb.Record
	profileSHA := ""
	for _, s := range rec.Sources {
		if s.Path == rec.Profile {
			profileSHA = s.SHA256
		}
	}
	named := &assessment.NamedBaseline{
		Name:          name,
		CatalogSHA256: rec.Catalog.SHA256,
		ProfileSHA256: profileSHA,
		Applies: func(definition, source string) (bool, error) {
			closure, ok := strings.CutPrefix(definition, baselinecheck.ClosureRoot)
			if !ok {
				return false, fmt.Errorf("%s is not in the closure root %s", definition, baselinecheck.ClosureRoot)
			}
			return rec.SourceApplies(closure, source)
		},
	}
	for _, m := range vb.Mappings {
		named.Mappings = append(named.Mappings, assessment.Mapping{Rule: m.Rule, ControlID: m.ControlID, StatementID: m.StatementID,
			Rationale: m.Rationale, Definition: baselinecheck.ClosureRoot + m.Definition})
	}
	set := assessment.ContentSet{Definitions: slices.Clone(b.Mappings), Policies: map[string]string{},
		Catalog: b.Catalog, Profile: b.Profile, Named: named}
	set.Provider, _, _ = strings.Cut(d.Compatibility.Provider, "/")
	for _, p := range d.Policies {
		for _, c := range p.Checks {
			set.Policies[c.RuleID] = p.Path
		}
	}
	return set, nil
}

// contentRevision is the descriptor's record of the run's content set; nil
// for vendored runs. Members are packaged (Frozen, with their path) only
// in an assessment package.
func contentRevision(req ExportRequest, kind publication.PackageKind) *publication.RunContent {
	rc := req.Content
	if rc == nil {
		return nil
	}
	out := &publication.RunContent{Applied: []publication.ContentRevision{}}
	var plan *publication.ContentRevision
	for _, m := range rc.Members {
		r := publication.ContentRevision{Bundle: m.Ref.Name, ManifestDigest: m.Ref.Digest, Vendored: m.Vendored}
		if kind == publication.KindAssessment {
			r.Frozen, r.Path = true, m.Path()
		}
		if f := m.Frozen; f != nil {
			id := f.Identity
			r.Version, r.ContentDigest, r.ArchiveDigest, r.SourceRevision = id.Version, id.Digests.Content, id.Digests.Archive, id.Digests.Revision
			r.SourceRule, r.TrustRevision = id.Receipt.SourceRule, id.Receipt.TrustRevision
			if !id.Receipt.VerifiedAt.IsZero() {
				at := id.Receipt.VerifiedAt.UTC()
				r.VerifiedAt = &at
			}
		}
		if m.Applied {
			out.Applied = append(out.Applied, r)
		} else {
			plan = &r
		}
	}
	if d := rc.Desired; d != nil {
		if plan != nil && plan.Bundle == d.Name && plan.ManifestDigest == d.Digest {
			out.Desired = plan
		} else {
			out.Desired = &publication.ContentRevision{Bundle: d.Name, ManifestDigest: d.Digest, Vendored: rc.DesiredVendored}
		}
	}
	out.Differences = publication.ContentDifferences(out.Applied, out.Desired)
	return out
}
