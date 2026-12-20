package imagesources

import (
	"slices"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
)

// reviewedStatements are the catalog statements that the owner confirmed on
// 2026-12-20 (openspec/changes/expand-workload-policy-bundles/
// oscal-mapping-review.md), with the prose of each statement in the pinned
// NIST SP 800-53 Rev 5.2.0 catalog. A change of the catalog text, of the
// owning control or of the part kind fails here and needs a new review.
var reviewedStatements = map[string]bundletest.CatalogPart{
	"cm-6_smt.b": {Control: "cm-6", Name: "item", Prose: "Implement the configuration settings;"},
	"cm-7_smt.b": {Control: "cm-7", Name: "item",
		Prose: "Prohibit or restrict the use of the following functions, ports, protocols, software, and/or services: {{ insert: param, cm-7_prm_2 }}."},
}

// approvedStatements is the owner-approved mapping set (2026-12-20),
// statement -> checks. The digest check maps only cm-6_smt.b. AC-6, SI-7,
// SI-7(1), CM-7(2), CM-7(5) and SR-11 stay unmapped.
var approvedStatements = map[string][]string{
	"cm-6_smt.b": {digestCheck, registryCheck},
	"cm-7_smt.b": {registryCheck},
}

// Each mapped statement ID of the component definition is a part of the
// pinned catalog, owned by the mapped control, with the reviewed prose, and
// each control is in the pinned Moderate profile. The mapping set of the
// file equals the approved set exactly: no statement, control or check more
// or less.
func TestCatalogStatementReferences(t *testing.T) {
	parts, err := bundletest.CatalogParts(root)
	if err != nil {
		t.Fatal(err)
	}
	moderate, err := bundletest.ModerateControls(root)
	if err != nil {
		t.Fatal(err)
	}
	got, err := bundletest.DefinitionStatements(root, componentDef)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(approvedStatements) {
		t.Errorf("the component definition implements %d statements, want %d: %v", len(got), len(approvedStatements), got)
	}
	for id, want := range approvedStatements {
		st, ok := got[id]
		if !ok {
			t.Errorf("approved statement %s is not implemented", id)
			continue
		}
		if !slices.Equal(st.Rules, want) {
			t.Errorf("%s maps %v, want %v", id, st.Rules, want)
		}
		reviewed, ok := reviewedStatements[id]
		if !ok {
			t.Errorf("%s has no reviewed catalog text", id)
			continue
		}
		if st.Control != reviewed.Control {
			t.Errorf("%s is implemented under %s, want %s", id, st.Control, reviewed.Control)
		}
		if p, ok := parts[id]; !ok {
			t.Errorf("the pinned catalog has no part %s", id)
		} else if p != reviewed {
			t.Errorf("catalog part %s is %+v, the review confirmed %+v", id, p, reviewed)
		}
		if !moderate[st.Control] {
			t.Errorf("control %s of %s is not in the pinned Moderate profile", st.Control, id)
		}
	}
	// The review found these candidates outside the Moderate baseline that
	// this bundle selects. That is a fact of the selected baseline, not a
	// finding that a check cannot support them under another baseline; the
	// review also found no supported rationale for them from these checks.
	for _, c := range []string{"cm-7.4", "si-7.6", "si-7.15", "cm-14"} {
		if moderate[c] {
			t.Errorf("%s is in the pinned Moderate profile; the review recorded it outside", c)
		}
		if _, ok := parts[c+"_smt"]; !ok {
			t.Errorf("the pinned catalog has no statement of %s", c)
		}
	}
	// The table in bundle_test.go and the export expectations use the same
	// approved set.
	for _, rules := range wantMappings {
		for id, checks := range rules {
			if !slices.Equal(checks, approvedStatements[id]) {
				t.Errorf("wantMappings %s = %v, approved %v", id, checks, approvedStatements[id])
			}
		}
	}
}
