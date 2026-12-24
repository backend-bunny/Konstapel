package coverage

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// Named baselines of format v2 content (enable-independent-bundle-authoring
// task 4.2), over the synthetic v2 bundle of bundletest: baseline custom
// (lab-1 mapped to the team policy, lab-2 to the owner policy) and baseline
// ccm (ccm-1 mapped to the team policy, ccm-2 unmapped).

const (
	v2Resolved   = "content/baselines/%s/resolved-catalog.json"
	v2Resolution = "content/baselines/%s/resolution.json"
)

// v2Content is the verified content handle of the synthetic v2 bundle.
func v2Content(t *testing.T, o bundletest.V2Options) (Content, map[string][]byte) {
	t.Helper()
	a, err := bundletest.V2(o)
	if err != nil {
		t.Fatal(err)
	}
	d, payload, err := bundle.Unpack(a.Layer)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for p, f := range payload {
		files[p] = f.Data
	}
	c, err := FromDescriptor(v1alpha1.BundleReference{Name: d.Name, Digest: a.ManifestDigest}, d, payload)
	if err != nil {
		t.Fatal(err)
	}
	return c, files
}

func fileDigest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func named(c Content, baseline string, policies ...string) Selection {
	s := selecting(c, policies...)
	s.Baseline = baseline
	return s
}

func pathOf(format, baseline string) string { return strings.Replace(format, "%s", baseline, 1) }

func automationOf(r *Report) map[string]string {
	out := map[string]string{}
	for _, c := range r.Controls {
		out[c.ID] = c.Automation
	}
	return out
}

// Every control of the selected baseline is a row: mapped and selected,
// mapped and unselected, and unmapped. The resolved catalog digest
// qualifies each one, and each keeps its source catalog for provenance.
func TestNamedBaselineInventory(t *testing.T) {
	c, files := v2Content(t, bundletest.V2Options{})
	for _, tc := range []struct {
		baseline string
		policies []string
		want     map[string]string
		source   string
	}{
		{bundletest.V2Custom, []string{bundletest.V2TeamPolicy}, map[string]string{"lab-1": AutomationPartial, "lab-2": AutomationUnselected}, "content/oscal/custom/catalog.json"},
		{bundletest.V2CCM, []string{bundletest.V2TeamPolicy}, map[string]string{"ccm-1": AutomationPartial, "ccm-2": AutomationNone}, "content/oscal/ccm/catalog.json"},
	} {
		r := Build(Input{Content: c, Selection: named(c, tc.baseline, tc.policies...), Options: opts(t),
			Packaging: &Packaging{ContentPath: "bundles/x"}})
		resolved := fileDigest(files[pathOf(v2Resolved, tc.baseline)])
		switch {
		case r.SchemaVersion != SchemaVersionV2 || r.Inputs.Semantics != SemanticsV2:
			t.Fatalf("%s: version %s semantics %s", tc.baseline, r.SchemaVersion, r.Inputs.Semantics)
		case !r.Inventory.Resolved || !r.Mappings.Resolved:
			t.Fatalf("%s: unresolved: %+v", tc.baseline, r.Limitations)
		case r.Inventory.Catalog.Digest != resolved || r.Inventory.Catalog.Path != pathOf(v2Resolved, tc.baseline):
			t.Fatalf("%s: catalog %+v", tc.baseline, r.Inventory.Catalog)
		case r.Inventory.Baseline == nil || r.Inventory.Baseline.Name != tc.baseline || r.Inventory.Baseline.Resolution.Path != pathOf(v2Resolution, tc.baseline):
			t.Fatalf("%s: baseline %+v", tc.baseline, r.Inventory.Baseline)
		case r.Inventory.Profile.Path != "content/oscal/"+tc.baseline+"/profile.json":
			t.Fatalf("%s: profile %+v", tc.baseline, r.Inventory.Profile)
		case !mapsEqual(automationOf(r), tc.want):
			t.Fatalf("%s: automation %v, want %v", tc.baseline, automationOf(r), tc.want)
		}
		for _, row := range r.Controls {
			if row.QualifiedID != resolved+"#"+row.ID || row.SourceCatalog != fileDigest(files[tc.source]) {
				t.Fatalf("%s: %s qualified %s source %s", tc.baseline, row.ID, row.QualifiedID, row.SourceCatalog)
			}
		}
		// The rows carry the authored rationale and rule description.
		ch := row(t, r, map[string]string{bundletest.V2Custom: "lab-1", bundletest.V2CCM: "ccm-1"}[tc.baseline]).Checks
		if len(ch) != 1 || ch[0].Selection != CheckSelected || ch[0].RequirementDescription != "Partial: the team label only." ||
			ch[0].Description != "Partial evidence: "+bundletest.V2TeamPolicy+"." || ch[0].CheckID != bundletest.V2TeamPolicy {
			t.Fatalf("%s: checks %+v", tc.baseline, ch)
		}
		// Every document read is a source, with the resolution record.
		var kinds []string
		for _, s := range r.Sources {
			kinds = append(kinds, s.Path+"="+s.Kind)
		}
		for _, want := range []string{"bundles/x/" + pathOf(v2Resolution, tc.baseline) + "=" + SourceResolution,
			"bundles/x/" + pathOf(v2Resolved, tc.baseline) + "=" + ModelCatalog, "bundles/x/" + tc.source + "=" + ModelCatalog,
			"bundles/x/content/oscal/component-definition.json=" + ModelComponentDefinition} {
			if !slices.Contains(kinds, want) {
				t.Fatalf("%s: sources %v lack %s", tc.baseline, kinds, want)
			}
		}
		f, err := Render(r)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyFiles(f); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"Schema: " + SchemaVersionV2, "Baseline: " + tc.baseline, "Named baseline: " + tc.baseline, "Source catalog: sha256:"} {
			if !bytes.Contains(f.Text, []byte(want)) {
				t.Fatalf("%s: text lacks %q", tc.baseline, want)
			}
		}
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// A selected policy that the baseline does not map adds nothing to a row
// and is reported; the CCM baseline does not map the owner policy.
func TestNamedBaselineUnmappedSelection(t *testing.T) {
	c, _ := v2Content(t, bundletest.V2Options{})
	r := Build(Input{Content: c, Selection: named(c, bundletest.V2CCM, bundletest.V2TeamPolicy, bundletest.V2OwnerPolicy), Options: opts(t)})
	if !hasCode(r.Limitations, CodePolicyNotInBaseline) || !mapsEqual(automationOf(r), map[string]string{"ccm-1": AutomationPartial, "ccm-2": AutomationNone}) {
		t.Fatalf("automation %v limitations %+v", automationOf(r), r.Limitations)
	}
}

// A missing, unknown, contradictory or unverifiable baseline is an
// unresolved inventory with no controls, never another baseline or a
// guessed list.
func TestNamedBaselineNeverGuessed(t *testing.T) {
	c, _ := v2Content(t, bundletest.V2Options{})
	unresolved := func(name string, r *Report, code string) {
		t.Helper()
		if r.Inventory.Resolved || len(r.Controls) != 0 || !hasCode(r.Limitations, code) || r.SchemaVersion != SchemaVersionV2 {
			t.Fatalf("%s: resolved %v, %d controls, version %s, limitations %+v", name, r.Inventory.Resolved, len(r.Controls), r.SchemaVersion, r.Limitations)
		}
		if _, err := Render(r); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	unresolved("no baseline", Build(Input{Content: c, Selection: selecting(c, bundletest.V2TeamPolicy), Options: opts(t)}), CodeBaselineNotNamed)
	unresolved("unknown baseline", Build(Input{Content: c, Selection: named(c, "nist"), Options: opts(t)}), CodeBaselineUnknown)
	o := opts(t)
	o.Baseline = bundletest.V2CCM
	unresolved("options and selection differ", Build(Input{Content: c, Selection: named(c, bundletest.V2Custom), Options: o}), CodeBaselineUnknown)
	if _, err := ReadBaseline(c, opts(t)); err == nil {
		t.Fatal("ReadBaseline guessed a baseline")
	}

	// Content without named baselines refuses a baseline name.
	priv := official(t, privileged)
	unresolved("v1 content", Build(Input{Content: priv, Selection: named(priv, bundletest.V2Custom, privPolicy), Options: opts(t)}), CodeBaselineNotDeclared)

	// A resolved catalog that is not the catalog of its resolution record.
	tampered, _ := v2Content(t, bundletest.V2Options{Mutate: func(files map[string][]byte, _ *bundle.Descriptor) {
		p := pathOf(v2Resolved, bundletest.V2Custom)
		files[p] = bytes.Replace(files[p], []byte("Control lab-2"), []byte("Control lab-X"), 1)
	}})
	unresolved("tampered catalog", Build(Input{Content: tampered, Selection: named(tampered, bundletest.V2Custom), Options: opts(t)}), CodeBaselineUnverified)

	// Bytes that change after verification fail their inventory digest.
	changed, _ := v2Content(t, bundletest.V2Options{})
	p := pathOf(v2Resolved, bundletest.V2Custom)
	m := changed.payload.(fstest.MapFS)
	m[p] = &fstest.MapFile{Data: append(slices.Clone(m[p].Data), ' ')}
	unresolved("changed after verification", Build(Input{Content: changed, Selection: named(changed, bundletest.V2Custom), Options: opts(t)}), CodeBaselineUnverified)
}

// Mappings that do not verify leave a resolved inventory whose rows are
// unknown: no control is said to lack a mapping.
func TestNamedBaselineMappingsUnverified(t *testing.T) {
	c, _ := v2Content(t, bundletest.V2Options{Mutate: func(files map[string][]byte, _ *bundle.Descriptor) {
		p := "content/oscal/component-definition.json"
		files[p] = bytes.Replace(files[p], []byte(`"Partial: the owner label only."`), []byte(`""`), 1)
	}})
	r := Build(Input{Content: c, Selection: named(c, bundletest.V2CCM, bundletest.V2TeamPolicy), Options: opts(t)})
	if !r.Inventory.Resolved || r.Mappings.Resolved || !hasCode(r.Limitations, CodeMappingsUnverified) {
		t.Fatalf("inventory %v mappings %v limitations %+v", r.Inventory.Resolved, r.Mappings.Resolved, r.Limitations)
	}
	if !mapsEqual(automationOf(r), map[string]string{"ccm-1": AutomationUnknown, "ccm-2": AutomationUnknown}) {
		t.Fatalf("automation %v", automationOf(r))
	}
}

// Identical control IDs of two catalogs stay distinct: each baseline
// qualifies lab-1 with its own resolved catalog, and a document or
// mapping of one catalog is never attributed to the other.
func TestNamedBaselineIdenticalIDs(t *testing.T) {
	c, files := v2Content(t, bundletest.V2Options{SharedIDs: true})
	custom := Build(Input{Content: c, Selection: named(c, bundletest.V2Custom, bundletest.V2OwnerPolicy), Options: opts(t)})
	ccm := Build(Input{Content: c, Selection: named(c, bundletest.V2CCM, bundletest.V2OwnerPolicy), Options: opts(t)})
	a, b := row(t, custom, bundletest.V2SharedControl), row(t, ccm, bundletest.V2SharedControl)
	if a.QualifiedID == b.QualifiedID || a.SourceCatalog == b.SourceCatalog ||
		a.SourceCatalog != fileDigest(files["content/oscal/custom/catalog.json"]) || b.SourceCatalog != fileDigest(files["content/oscal/ccm/catalog.json"]) {
		t.Fatalf("identities %s/%s and %s/%s", a.QualifiedID, a.SourceCatalog, b.QualifiedID, b.SourceCatalog)
	}
	// custom maps lab-1 to the team policy and lab-2 to the owner policy;
	// ccm maps only its own lab-1 to the team policy.
	if !mapsEqual(automationOf(custom), map[string]string{"lab-1": AutomationUnselected, "lab-2": AutomationPartial}) ||
		!mapsEqual(automationOf(ccm), map[string]string{"lab-1": AutomationUnselected, "lab-2": AutomationNone}) {
		t.Fatalf("custom %v ccm %v", automationOf(custom), automationOf(ccm))
	}

	// A document registered against the custom resolved catalog names
	// lab-1: attributed under custom, another catalog under ccm.
	customDigest := fileDigest(files[pathOf(v2Resolved, bundletest.V2Custom)])
	ctx := namedContext(supportingEntry("doc-custom", "bind-a", customDigest, "lab-1"))
	for _, tc := range []struct {
		baseline, want string
	}{{bundletest.V2Custom, SupportingAttributed}, {bundletest.V2CCM, SupportingOtherCatalog}} {
		r := Build(Input{AsOf: evClosed, Scope: Scope{Kind: "Binding", Binding: &ObjectRef{Name: "bind-a", UID: "bind-a"}}, Content: c,
			Selection: named(c, tc.baseline), Options: opts(t), Supporting: ctx})
		if got := r.SupportingEvidence.Entries[0].Attribution; got != tc.want {
			t.Fatalf("%s: attribution %s, want %s", tc.baseline, got, tc.want)
		}
		if refs := row(t, r, "lab-1").SupportingEvidence; (tc.want == SupportingAttributed) != (len(refs) == 1) {
			t.Fatalf("%s: lab-1 references %+v", tc.baseline, refs)
		}
	}
}

func supportingEntry(source, binding, catalog string, controls ...string) SupportingEntry {
	e := SupportingEntry{Source: source, Revision: "sha256:" + strings.Repeat("a", 64), ObservedAt: evClosed.Add(-time.Minute), BindingUID: binding,
		CatalogDigest: catalog, Association: SupportingAssociationValid, Content: SupportingContentAvailable,
		ValidFrom: evStarted.Add(-24 * time.Hour), ValidUntil: evClosed.Add(24 * time.Hour), Access: AccessNotIncluded,
		Document: &SupportingDocument{Title: "Private title " + source, Issuer: "Private issuer " + source, Size: 1, SHA256: strings.Repeat("b", 64)}}
	for _, id := range controls {
		e.Controls = append(e.Controls, SupportingControl{ID: id})
	}
	return e
}

func namedContext(entries ...SupportingEntry) *SupportingEvidenceContext {
	return &SupportingEvidenceContext{Version: SupportingContextVersion, Integration: IntegrationAvailable, Entries: entries}
}

// A namespace projection of a named baseline discloses the public
// inventory of its baseline only: no document, control or catalog
// identity of another baseline, binding or namespace.
func TestNamedBaselineNamespaceProjection(t *testing.T) {
	c, files := v2Content(t, bundletest.V2Options{})
	custom := fileDigest(files[pathOf(v2Resolved, bundletest.V2Custom)])
	ccm := fileDigest(files[pathOf(v2Resolved, bundletest.V2CCM)])
	ccmSource := fileDigest(files["content/oscal/ccm/catalog.json"])
	staleCustom := "sha256:" + strings.Repeat("d", 64)
	ctx := namedContext(
		supportingEntry("doc-own", "bind-a", custom, "lab-1"),
		supportingEntry("doc-other-baseline", "bind-a", ccm, "ccm-1"),
		supportingEntry("doc-not-selected", "bind-a", custom, "lab-9"),
		supportingEntry("doc-other-binding", "bind-b", custom, "lab-2"),
		// The same baseline name and control ID under the catalog digest of
		// an earlier revision of the baseline.
		supportingEntry("doc-stale-catalog", "bind-a", staleCustom, "lab-1"),
	)
	in := Input{AsOf: evClosed, Content: c, Selection: named(c, bundletest.V2Custom, bundletest.V2TeamPolicy), Options: opts(t), Supporting: ctx}

	platform := in
	platform.Scope = Scope{Kind: "Binding", Binding: &ObjectRef{Name: "bind-a", UID: "bind-a"}}
	pr := Build(platform)
	got := map[string]string{}
	for _, e := range pr.SupportingEvidence.Entries {
		got[e.Source] = e.Attribution
	}
	if !mapsEqual(got, map[string]string{"doc-own": SupportingAttributed, "doc-other-baseline": SupportingOtherCatalog,
		"doc-not-selected": SupportingNotInBaseline, "doc-other-binding": SupportingOtherBinding, "doc-stale-catalog": SupportingOtherCatalog}) {
		t.Fatalf("platform attributions %v", got)
	}

	ns := in
	ns.Scope = Scope{Kind: "Namespace", Binding: &ObjectRef{Name: "bind-a", UID: "bind-a"}, Namespaces: []NamespaceRef{{Name: evNS, UID: evNSUID}}}
	nr := Build(ns)
	if len(nr.SupportingEvidence.Entries) != 1 || nr.SupportingEvidence.Entries[0].Source != "doc-own" ||
		nr.SupportingEvidence.Entries[0].Document != nil || nr.SupportingEvidence.Entries[0].Access != AccessRestricted {
		t.Fatalf("namespace entries %+v", nr.SupportingEvidence.Entries)
	}
	if !hasCode(nr.Limitations, CodeSupportingWithheld) || len(row(t, nr, "lab-1").SupportingEvidence) != 1 {
		t.Fatalf("namespace limitations %+v", nr.Limitations)
	}
	f, err := Render(nr)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range [][]byte{f.JSON, f.Text} {
		for _, secret := range []string{ccm, strings.TrimPrefix(ccm, "sha256:"), ccmSource, "ccm-1", "lab-9", "bind-b",
			"doc-other-baseline", "doc-not-selected", "doc-other-binding", "doc-stale-catalog", staleCustom, strings.Repeat("d", 64),
			"Private title", "Private issuer"} {
			if bytes.Contains(out, []byte(secret)) {
				t.Fatalf("the namespace report discloses %q", secret)
			}
		}
	}

	// An unresolved inventory in a namespace shows no entry at all: none
	// can be shown to belong to the baseline.
	unknown := ns
	unknown.Selection = named(c, "nist")
	ur := Build(unknown)
	if len(ur.SupportingEvidence.Entries) != 0 || !hasCode(ur.Limitations, CodeSupportingWithheld) {
		t.Fatalf("unresolved namespace entries %+v", ur.SupportingEvidence.Entries)
	}
	// Reader compatibility: both renderings read back as v2, as written.
	for _, r := range []*Report{nr, ur} {
		if r.SchemaVersion != SchemaVersionV2 {
			t.Fatalf("schema %s", r.SchemaVersion)
		}
		readable(t, r)
	}
}

// Switching the baseline changes which observations a report attributes:
// a contribution applied under another baseline of the same content is
// never attributed, and one whose baseline the capture does not record
// stays unresolved instead of counted.
func TestNamedBaselineSwitchingEvidence(t *testing.T) {
	c, _ := v2Content(t, bundletest.V2Options{})
	team := bundletest.V2TeamPolicy
	underCustom := contrib{binding: "bind-a", revision: "r1", policy: team, bundle: c.Bundle}
	underCCM := contrib{binding: "bind-a", revision: "r2", policy: team, bundle: c.Bundle}
	cap := capture(t, []contrib{underCustom, underCCM}, pod("p1"))
	reportAll(&cap, evClosed.Add(-time.Minute), "pass")
	cap.Contributions = []targeting.Contribution{
		{Binding: targeting.ObjectRevision{Name: "bind-a", UID: types.UID("bind-a")}, Policy: team, Revision: "r1", Baseline: bundletest.V2Custom},
		{Binding: targeting.ObjectRevision{Name: "bind-a", UID: types.UID("bind-a")}, Policy: team, Revision: "r2", Baseline: bundletest.V2CCM},
	}
	ev := evaluated(t, cap, evMaxAge)
	keyOf := func(rev string) string {
		for _, e := range cap.Expected {
			if e.Contribution.Revision == rev {
				return e.Key()
			}
		}
		t.Fatalf("no observation of %s", rev)
		return ""
	}
	for _, tc := range []struct {
		baseline, control, own, other string
	}{{bundletest.V2Custom, "lab-1", "r1", "r2"}, {bundletest.V2CCM, "ccm-1", "r2", "r1"}} {
		r := Build(Input{Content: c, Selection: named(c, tc.baseline, team), Options: opts(t), Evidence: ev})
		ch := row(t, r, tc.control).Checks[0]
		if !ch.Evidence.Resolved || !slices.Equal(observationsOf(ch), []string{keyOf(tc.own)}) {
			t.Fatalf("%s: observations %v", tc.baseline, observationsOf(ch))
		}
		attr := map[string]string{}
		for _, x := range r.TechnicalEvidence.Contributions {
			attr[x.Revision] = x.Attribution
		}
		if attr[tc.own] != AttributionAttributed || attr[tc.other] != AttributionOtherBaseline || !hasCode(r.Limitations, CodeEvidenceOtherBaseline) {
			t.Fatalf("%s: attributions %v", tc.baseline, attr)
		}
		if ctl := record(t, r, keyOf(tc.other)).Controls; len(ctl) != 0 {
			t.Fatalf("%s: the other baseline's observation is referenced by %v", tc.baseline, ctl)
		}
	}

	// Without the recorded baselines nothing is attributed or counted.
	unknown := clone(cap)
	unknown.Contributions = nil
	r := Build(Input{Content: c, Selection: named(c, bundletest.V2Custom, team), Options: opts(t), Evidence: evaluated(t, unknown, evMaxAge)})
	ch := row(t, r, "lab-1").Checks[0]
	if ch.Evidence.Resolved || ch.Evidence.Evidence != nil || row(t, r, "lab-1").Evidence.Resolved || !hasCode(r.Limitations, CodeEvidenceBaselineUnknown) {
		t.Fatalf("unknown baselines: check %+v limitations %+v", ch.Evidence, r.Limitations)
	}
	for _, x := range r.TechnicalEvidence.Contributions {
		if x.Attribution != AttributionUnresolved {
			t.Fatalf("contribution %s attributed %s", x.Revision, x.Attribution)
		}
	}
}

// A reporting-only capture of the run's frozen selection records no named
// baseline: its contributions of the report's content are attributed under
// the selection's baseline, for which the package was exported. A
// baseline that a contribution records is still used as recorded, and a
// capture that is not of the selection stays unresolved.
func TestNamedSelectedCaptureEvidence(t *testing.T) {
	c, _ := v2Content(t, bundletest.V2Options{})
	team := bundletest.V2TeamPolicy
	cap := capture(t, []contrib{{binding: "bind-a", revision: "r1", policy: team, bundle: c.Bundle}}, pod("p1"))
	reportAll(&cap, evClosed.Add(-time.Minute), "pass")
	cap.Contributions = nil
	for _, tc := range []struct{ baseline, control string }{{bundletest.V2Custom, "lab-1"}, {bundletest.V2CCM, "ccm-1"}} {
		ev := evaluated(t, cap, evMaxAge)
		ev.Selected = true
		r := Build(Input{Content: c, Selection: named(c, tc.baseline, team), Options: opts(t), Evidence: ev})
		ch := row(t, r, tc.control).Checks[0]
		if !ch.Evidence.Resolved || len(observationsOf(ch)) != 1 || hasCode(r.Limitations, CodeEvidenceBaselineUnknown) {
			t.Fatalf("%s: check %+v limitations %+v", tc.baseline, ch.Evidence, r.Limitations)
		}
		for _, x := range r.TechnicalEvidence.Contributions {
			if x.Attribution != AttributionAttributed {
				t.Fatalf("%s: contribution %s attributed %s", tc.baseline, x.Revision, x.Attribution)
			}
		}
	}

	// A recorded baseline is used as recorded: another one is not
	// attributed to the selection's baseline.
	recorded := clone(cap)
	recorded.Contributions = []targeting.Contribution{
		{Binding: targeting.ObjectRevision{Name: "bind-a", UID: types.UID("bind-a")}, Policy: team, Revision: "r1", Baseline: bundletest.V2CCM}}
	ev := evaluated(t, recorded, evMaxAge)
	ev.Selected = true
	r := Build(Input{Content: c, Selection: named(c, bundletest.V2Custom, team), Options: opts(t), Evidence: ev})
	if ch := row(t, r, "lab-1").Checks[0]; len(observationsOf(ch)) != 0 || !hasCode(r.Limitations, CodeEvidenceOtherBaseline) {
		t.Fatalf("recorded other baseline: check %+v limitations %+v", ch.Evidence, r.Limitations)
	}

	// Not of the selection: unresolved, as without recorded baselines.
	r = Build(Input{Content: c, Selection: named(c, bundletest.V2Custom, team), Options: opts(t), Evidence: evaluated(t, cap, evMaxAge)})
	if ch := row(t, r, "lab-1").Checks[0]; ch.Evidence.Resolved || !hasCode(r.Limitations, CodeEvidenceBaselineUnknown) {
		t.Fatalf("not selected: check %+v limitations %+v", ch.Evidence, r.Limitations)
	}
}

// A v1 report never carries a v2 field, and the package owner accepts
// exactly the versions coverage writes.
func TestNamedReportVersions(t *testing.T) {
	if !slices.Equal(collector.CoverageSchemaVersions, []string{SchemaVersion, SchemaVersionV2}) {
		t.Fatalf("package versions %v", collector.CoverageSchemaVersions)
	}
	priv := official(t, privileged)
	v1 := Build(Input{Content: priv, Selection: selecting(priv, privPolicy), Options: opts(t)})
	if v1.SchemaVersion != SchemaVersion || v1.Inventory.Baseline != nil || v1.Inputs.Semantics != Semantics {
		t.Fatalf("v1 report %s %s", v1.SchemaVersion, v1.Inputs.Semantics)
	}
	raw, err := RenderJSON(v1)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"baseline"`)) || bytes.Contains(raw, []byte(`"sourceCatalog"`)) {
		t.Fatal("a v1 report renders named-baseline fields")
	}
	for name, mutate := range map[string]func(*Report){
		"selection baseline": func(r *Report) { r.Inputs.Selection.Baseline = "custom" },
		"inventory baseline": func(r *Report) { r.Inventory.Baseline = &NamedBaseline{Name: "custom"} },
		"source catalog":     func(r *Report) { r.Controls[0].SourceCatalog = "sha256:" + strings.Repeat("0", 64) },
		"v2 semantics":       func(r *Report) { r.Inputs.Semantics = SemanticsV2 },
	} {
		r := clone(v1)
		mutate(r)
		if _, err := RenderJSON(r); err == nil {
			t.Fatalf("%s: rendered a v1 report with a v2 field", name)
		}
		b, _ := json.MarshalIndent(r, "", "  ")
		if _, err := Parse(append(b, '\n')); err == nil {
			t.Fatalf("%s: parsed a v1 report with a v2 field", name)
		}
	}
	c, _ := v2Content(t, bundletest.V2Options{})
	v2 := Build(Input{Content: c, Selection: named(c, bundletest.V2Custom), Options: opts(t)})
	v2.Inputs.Semantics = Semantics
	if _, err := RenderJSON(v2); err == nil {
		t.Fatal("rendered a v2 report with v1 semantics")
	}
	// The selection digest is unchanged without a baseline and changes
	// with it, so a baseline switch is a scope change.
	sel := selecting(priv, privPolicy)
	before := InputsDigest("b", nil, &sel)
	sel.Baseline = "custom"
	if InputsDigest("b", nil, &sel) == before {
		t.Fatal("the inputs digest ignores the baseline")
	}
	other := named(c, bundletest.V2Custom)
	switched := named(c, bundletest.V2CCM)
	if InputsDigest("b", nil, &other) == InputsDigest("b", nil, &switched) {
		t.Fatal("a baseline switch keeps the inputs digest")
	}
}
