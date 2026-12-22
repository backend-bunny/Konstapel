package coverage

// Named baselines of format v2 content (enable-independent-bundle-authoring
// task 4.2).
//
// A format v2 bundle declares named baselines. The bundle build resolved
// each baseline profile with its pinned resolver into a resolved catalog
// and wrote a resolution record. The ComplianceProfile selects one baseline
// by name (spec.baseline). For such content the reader resolves no profile:
//
//   - the inventory is every control of the selected baseline's resolved
//     catalog, after the runtime baseline reader (baselinecheck) checked
//     the catalog and every source document against the record;
//   - the resolved catalog digest qualifies every control and statement
//     ID, and each control keeps the digest of the source catalog that
//     defines it (provenance only);
//   - the mappings are the authored mappings that baselinecheck validated
//     for that baseline and no other: a mapping of another baseline or
//     catalog is never attributed, even when its control ID is the same.
//
// A missing, unknown or unverifiable baseline makes the inventory
// unresolved. It never falls back to another baseline, to the source
// catalog, or to the v1 profile resolution.

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"slices"
	"strings"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/baselinecheck"
)

// NamedBaseline identifies the selected named baseline of a report's
// inventory: its name, its resolution record, the resolver of the build
// and the source documents of its profile closure with their original
// identities.
type NamedBaseline struct {
	Name       string           `json:"name"`
	Resolution ResolutionRef    `json:"resolution"`
	Resolver   ResolverRef      `json:"resolver"`
	Sources    []BaselineSource `json:"sources"`
}

// ResolutionRef is the resolution record of a named baseline.
type ResolutionRef struct {
	// Path is the content path of the record (role resolution).
	Path   string `json:"path"`
	Format string `json:"format"`
	Digest string `json:"digest"`
}

// ResolverRef is the profile resolver that the bundle build used.
type ResolverRef struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Library string `json:"library"`
}

// BaselineSource is one source document of a named baseline's profile
// closure, as its resolution record identifies it.
type BaselineSource struct {
	// Path is the content path of the document.
	Path  string `json:"path"`
	Model string `json:"model"`
	// Digest is "sha256:<hex>" of the document bytes.
	Digest string `json:"digest"`
	// URL is the locked import URL of a copied remote document.
	URL string `json:"url,omitempty"`
}

// SourceResolution is the source kind of a resolution record.
const SourceResolution = "resolution"

// named reports whether the reader reads a named baseline: the content
// declares named baselines, or the caller names one.
func (l *loader) named() bool { return len(l.c.Baselines) > 0 || l.o.Baseline != "" }

// checkedFS serves the handle's files to baselinecheck, each read checked
// against the verified inventory again (Content.read).
type checkedFS struct{ l *loader }

func (f checkedFS) Open(name string) (fs.File, error) {
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
}

func (f checkedFS) ReadFile(name string) ([]byte, error) {
	raw, _, err := f.l.raw(name)
	if err != nil {
		return nil, err
	}
	return slices.Clone(raw), nil
}

// selectedBaseline returns the declared baseline that Options.Baseline
// names, or the blocking limitation that explains why there is none.
func (l *loader) selectedBaseline() (bundle.Baseline, *Limitation) {
	name := l.o.Baseline
	var names []string
	for _, b := range l.c.Baselines {
		names = append(names, b.Name)
	}
	switch {
	case len(l.c.Baselines) == 0:
		return bundle.Baseline{}, blocking(CodeBaselineNotDeclared, "", name,
			"the selection names baseline %q, but the content declares no named baselines; no baseline is assumed", name)
	case name == "":
		return bundle.Baseline{}, blocking(CodeBaselineNotNamed, "", "",
			"the content declares named baselines (%s), but the selection names none; no baseline is guessed", strings.Join(names, ", "))
	case l.o.Profile != "":
		return bundle.Baseline{}, blocking(CodeSemanticsUnsupported, l.o.Profile, "",
			"a profile entry point cannot be named for content with named baselines; the baseline selects the profile")
	case l.c.descriptor == nil:
		return bundle.Baseline{}, blocking(CodeBaselineUnverified, "", name,
			"the content handle has no verified descriptor, so baseline %q cannot be verified", name)
	}
	for _, b := range l.c.Baselines {
		if b.Name == name {
			return b, nil
		}
	}
	return bundle.Baseline{}, blocking(CodeBaselineUnknown, "", name,
		"the content declares no baseline %q (declared: %s); no other baseline is used", name, strings.Join(names, ", "))
}

// readNamed reads the inventory of the selected named baseline.
func readNamed(l *loader) (*Baseline, error) {
	r := &resolver{l: l, memo: map[string]*selection{}, catalogs: map[string]*catalogIndex{}}
	fail := func(lim *Limitation) (*Baseline, error) {
		r.add(lim)
		return nil, &UnresolvedError{Documents: r.documents(), Limitations: sortLimitations(r.lims)}
	}
	sel, lim := l.selectedBaseline()
	if lim != nil {
		return fail(lim)
	}
	record, err := baselinecheck.CheckBaseline(l.c.descriptor, checkedFS{l}, sel.Name)
	if err != nil {
		return fail(blocking(CodeBaselineUnverified, sel.Resolution, sel.Name, "baseline %s does not verify against its resolution record: %s", sel.Name, firstLine(err.Error())))
	}
	recordRaw, recordDigest, err := l.raw(sel.Resolution)
	if err != nil {
		return fail(blocking(CodeDocumentUnavailable, sel.Resolution, "", "%v", err))
	}
	var head struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(recordRaw, &head); err != nil {
		return fail(blocking(CodeDocumentInvalid, sel.Resolution, "", "resolution record: %v", err))
	}
	profile, lim := l.describe(sel.Profile, ModelProfile)
	if lim != nil {
		return fail(lim)
	}
	doc, lim := l.load(sel.Catalog, ModelCatalog)
	if lim != nil {
		return fail(lim)
	}
	cat, lim := r.catalog(doc)
	if lim != nil {
		return fail(lim)
	}
	if len(cat.order) == 0 {
		return fail(blocking(CodeEmptySelection, sel.Catalog, "", "the resolved catalog of baseline %s has no controls", sel.Name))
	}
	sources := map[string]string{}
	for _, c := range record.Controls {
		sources[c.ID] = "sha256:" + c.Source
	}
	named := &NamedBaseline{Name: sel.Name, Resolution: ResolutionRef{Path: sel.Resolution, Format: head.Format, Digest: recordDigest},
		Resolver: ResolverRef{Name: record.Resolver.Name, Version: record.Resolver.Version, Library: record.Resolver.Library},
		Sources:  []BaselineSource{}}
	for _, s := range record.Sources {
		named.Sources = append(named.Sources, BaselineSource{Path: baselinecheck.ClosureRoot + s.Path, Model: s.Model, Digest: "sha256:" + s.SHA256, URL: s.URL})
	}
	b := &Baseline{Profile: profile, Catalog: doc.Ref, Named: named, index: map[string]int{}, stmts: map[string]map[string]bool{}, cat: cat}
	ids := slices.Clone(cat.order)
	slices.SortFunc(ids, compareIDs)
	for i, id := range ids {
		e := cat.controls[id]
		c := e.c
		src, ok := sources[id]
		if !ok {
			return fail(blocking(CodeBaselineUnverified, sel.Resolution, id, "control %s of the resolved catalog has no source identity in the resolution record", id))
		}
		c.SourceCatalog = src
		b.Controls = append(b.Controls, c)
		b.index[id] = i
		b.stmts[id] = e.stmts
	}
	if len(record.Controls) != len(ids) {
		return fail(blocking(CodeBaselineUnverified, sel.Resolution, "", "the resolution record lists %d controls, the resolved catalog has %d", len(record.Controls), len(ids)))
	}
	return b, nil
}

// describe identifies a document of the content without decoding its
// model: the closure digest check, unique keys, a single root of the
// expected model, and its metadata. A named baseline's source profile is
// read this way: the build resolved it, so the reader never interprets it,
// and its OSCAL version need not be one that the reader decodes.
func (l *loader) describe(p, model string) (DocumentRef, *Limitation) {
	raw, dig, err := l.raw(p)
	if err != nil {
		return DocumentRef{}, blocking(CodeDocumentUnavailable, p, "", "%v", err)
	}
	if err := bundle.NoDuplicateJSONKeys(raw); err != nil {
		return DocumentRef{}, blocking(CodeDocumentInvalid, p, "", "%v", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return DocumentRef{}, blocking(CodeDocumentInvalid, p, "", "not a JSON object: %v", err)
	}
	delete(top, "$schema")
	body, ok := top[model]
	if len(top) != 1 || !ok {
		return DocumentRef{}, blocking(CodeDocumentInvalid, p, "", "not a single-root OSCAL %s", model)
	}
	var head struct {
		Metadata struct {
			Title        string `json:"title"`
			Version      string `json:"version"`
			OSCALVersion string `json:"oscal-version"`
		} `json:"metadata"`
	}
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&head); err != nil {
		return DocumentRef{}, blocking(CodeDocumentInvalid, p, "", "metadata: %v", err)
	}
	m := head.Metadata
	return DocumentRef{Path: p, Model: model, Digest: dig, OSCALVersion: m.OSCALVersion, Title: m.Title, Version: m.Version}, nil
}

// readNamedMappings are the mappings of the selected named baseline, as
// baselinecheck validated them for the whole content. Content whose
// mappings do not verify has unresolved mappings: no control can then be
// said to lack one.
func readNamedMappings(l *loader, b *Baseline) *Mappings {
	m := &Mappings{Resolved: true, Definitions: []DocumentRef{}, edges: map[string][]*edge{}}
	add := func(lim *Limitation) {
		m.Limitations = append(m.Limitations, *lim)
		if lim.Blocking {
			m.Resolved = false
		}
	}
	var sel bundle.Baseline
	for _, x := range l.c.Baselines {
		if x.Name == b.Named.Name {
			sel = x
		}
	}
	for _, p := range sel.Mappings {
		ref, lim := l.describe(p, ModelComponentDefinition)
		if lim != nil {
			add(lim)
			continue
		}
		m.Definitions = append(m.Definitions, ref)
	}
	verified, err := baselinecheck.Verify(l.c.descriptor, checkedFS{l})
	if err != nil {
		add(blocking(CodeMappingsUnverified, "", b.Named.Name, "the mappings of the content do not verify: %s", firstLine(err.Error())))
		m.Limitations = sortLimitations(m.Limitations)
		return m
	}
	checks := map[string]string{}
	for _, p := range l.c.Policies {
		for _, c := range p.Checks {
			checks[c.RuleID] = c.CheckID
		}
	}
	for _, v := range verified {
		if v.Name != b.Named.Name {
			continue
		}
		for _, x := range v.Mappings {
			def := baselinecheck.ClosureRoot + x.Definition
			e := &edge{control: x.ControlID, statement: x.StatementID, rule: x.Rule, ruleDescription: x.RuleDescription,
				requirementDesc: x.RequirementDescription, statementDesc: x.StatementDescription, definitions: []string{def}}
			switch {
			case b.index == nil || !b.has(x.ControlID):
				add(blocking(CodeBaselineUnverified, def, x.ControlID, "control %s is not in the inventory of baseline %s", x.ControlID, b.Named.Name))
				continue
			case checks[x.Rule] != x.Check:
				e.problems = append(e.problems, *blocking(CodeCheckUndeclared, def, x.Rule, "rule %s maps check %s, which is not the content's check %q", x.Rule, x.Check, checks[x.Rule]))
			default:
				e.checkIDs = []string{x.Check}
			}
			m.edges[x.ControlID] = append(m.edges[x.ControlID], e)
		}
	}
	m.Limitations = sortLimitations(m.Limitations)
	return m
}

// has reports whether id is a control of the inventory.
func (b *Baseline) has(id string) bool {
	_, ok := b.index[id]
	return ok
}

// baselinePolicies are the logical policies that provide a resolved
// mapping of the baseline.
func baselinePolicies(c Content, m *Mappings) map[string]bool {
	policyOf := map[string]string{}
	for _, p := range c.Policies {
		for _, ch := range p.Checks {
			policyOf[ch.RuleID] = p.Name
		}
	}
	out := map[string]bool{}
	for _, es := range m.edges {
		for _, e := range es {
			if len(e.problems) == 0 {
				out[policyOf[e.rule]] = true
			}
		}
	}
	return out
}

// namedSelectionNotices are the notices for selected policies that the
// named baseline does not map. Targeting refuses such a selection, so a
// report sees one only for a selection that was never applied. The policy
// adds no check to a row; its observations stay unattributed.
func namedSelectionNotices(c Content, sel Selection, m *Mappings, baseline string) []Limitation {
	if !m.Resolved || sel.Bundle != c.Bundle {
		return nil
	}
	mapped := baselinePolicies(c, m)
	var out []Limitation
	for _, p := range sel.Policies {
		if !mapped[p.Name] && slices.ContainsFunc(c.Policies, func(x bundle.Policy) bool { return x.Name == p.Name }) {
			out = append(out, *notice(CodePolicyNotInBaseline, "", p.Name,
				"selected policy %s is not mapped to baseline %s; no control of the baseline is attributed to it", p.Name, baseline))
		}
	}
	return out
}
