package external_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// A scan narrower than its run (add-narrow-scan-combined-evidence task
// 2.1, owner interim contract of 2026-12-04): its retrieved result counts
// only within the scan's authorized scope, the run's frozen inventory
// stays the denominator, and what the provider reports outside the scope
// is withheld with an OutsideScanScope diagnostic, never projected into
// the package.

// scanOnly is a scan input naming subjects with their checks.
func scanOnly(subjects map[string][]string) *providerkit.ScanInput {
	in := &providerkit.ScanInput{}
	for uid, checks := range subjects {
		in.Subjects = append(in.Subjects, providerkit.ScanSubject{UID: uid, Checks: checks})
	}
	return in
}

func supplementedInventory() external.Inventory {
	inv := testInventory()
	inv.Supplements = true
	return inv
}

// mixedResult reports in and outside a scan of team-a.
func mixedResult(t *testing.T) string {
	return document(t, map[string]any{
		"supplements": []any{
			map[string]string{"id": "image-a", "parent": webA, "kind": "image"},
			map[string]string{"id": "image-b", "parent": webB, "kind": "image"},
		},
		"evidence": []any{
			evidence("e-owner", "2026-11-27T10:00:00Z", [2]string{nsA, ownerLabel}),
			evidence("e-web-a", "2026-11-27T10:00:00Z", [2]string{webA, imagePosture}),
			evidence("e-web-b", "2026-11-27T10:00:00Z", [2]string{webB, imagePosture}),
			evidence("e-mixed", "2026-11-27T10:00:00Z", [2]string{webA, imagePosture}, [2]string{webB, imagePosture}),
			evidence("e-image-a", "2026-11-27T10:00:00Z", [2]string{"image-a", imagePosture}),
		},
		"limitations": []any{
			map[string]string{"subject": webA, "check": imagePosture, "message": "about team-a"},
			map[string]string{"subject": webB, "message": "about team-b"},
		},
	})
}

func diagnostics(a external.Attribution) []string {
	var out []string
	for _, d := range a.Diagnostics {
		out = append(out, string(d.Reason)+" "+d.Item)
	}
	return out
}

func expectations(ms []external.Missing) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.Subject+"/"+m.Check)
	}
	return out
}

func evidenceIDs(a external.Attribution) []string {
	var out []string
	for _, e := range a.Evidence {
		out = append(out, e.ID)
	}
	return out
}

// A scan authorized for namespace team-a reports team-b's workload: those
// items are withheld, team-b's expectation stays missing, and the
// projection the package retains accepts exactly the same against the
// run's whole inventory.
func TestScanCollectionCountsOnlyTheAuthorizedNamespaces(t *testing.T) {
	doc := mixedResult(t)
	c, _ := newTransfer(t, doc, &reads{})
	inv := supplementedInventory()
	part := external.ScanPartition(inv, scanOnly(map[string][]string{nsA: {ownerLabel}, webA: {imagePosture}}))
	got, err := external.ScanCollection(c.frozen, inv, part, c.st.ref(), []byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	wantDiag := []string{"OutsideScanScope supplements[1]", "OutsideScanScope evidence[2]", "OutsideScanScope evidence[3]", "OutsideScanScope limitations[1]"}
	switch {
	case !slices.Equal(evidenceIDs(got.Attribution), []string{"e-owner", "e-web-a", "e-image-a"}):
		t.Fatalf("evidence %v", evidenceIDs(got.Attribution))
	case got.Withheld != 2 || !slices.Equal(diagnostics(got.Attribution), wantDiag):
		t.Fatalf("withheld %d diagnostics %v", got.Withheld, diagnostics(got.Attribution))
	case !slices.Equal(expectations(got.Missing), []string{webB + "/" + imagePosture}) || got.Missing[0].Limitation != "":
		// The inventory is the denominator: team-b's expectation is
		// missing, without the scan's limitation about it.
		t.Fatalf("missing %+v", got.Missing)
	case len(got.Supplements) != 1 || got.Supplements[0].ID != "image-a":
		t.Fatalf("supplements %+v", got.Supplements)
	case len(got.Inventory.Subjects) != 3:
		t.Fatalf("the collection's inventory is not the run's: %+v", got.Inventory.Subjects)
	}
	projected, err := external.ProjectWithin(inv, part, []byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{webB, "image-b", "e-web-b", "e-mixed", "about team-b"} {
		if strings.Contains(string(projected), leak) {
			t.Errorf("the projection retains %q", leak)
		}
	}
	res, err := providerkit.ParseCollectionResult(projected, nil)
	if err != nil {
		t.Fatal(err)
	}
	again := external.Attribute(inv, res)
	if !again.Clean() || !slices.Equal(evidenceIDs(again), evidenceIDs(got.Attribution)) ||
		!slices.Equal(expectations(again.Missing), expectations(got.Missing)) || len(again.Supplements) != 1 {
		t.Fatalf("the projection attributes differently against the inventory: %+v", again)
	}
}

// A scan authorized for some checks only: evidence and limitations of
// another check are withheld or ignored, and that check's expectations
// stay missing.
func TestScanCollectionCountsOnlyTheAuthorizedChecks(t *testing.T) {
	doc := mixedResult(t)
	c, _ := newTransfer(t, doc, &reads{})
	inv := supplementedInventory()
	// The namespace subject is scanned for no check of its own.
	part := external.ScanPartition(inv, scanOnly(map[string][]string{nsA: {}, webA: {imagePosture}, webB: {imagePosture}}))
	got, err := external.ScanCollection(c.frozen, inv, part, c.st.ref(), []byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(evidenceIDs(got.Attribution), []string{"e-web-a", "e-web-b", "e-mixed", "e-image-a"}) || got.Withheld != 1 ||
		!slices.Equal(diagnostics(got.Attribution), []string{"OutsideScanScope evidence[0]"}) ||
		!slices.Equal(expectations(got.Missing), []string{nsA + "/" + ownerLabel}) {
		t.Fatalf("evidence %v withheld %d diagnostics %v missing %v", evidenceIDs(got.Attribution), got.Withheld, diagnostics(got.Attribution), expectations(got.Missing))
	}
}

// A scan whose partition covers the run attributes exactly as Collect
// does; a partition that is not the inventory's is refused.
func TestScanCollectionWithinTheWholeInventory(t *testing.T) {
	doc := mixedResult(t)
	c, _ := newTransfer(t, doc, &reads{})
	inv := supplementedInventory()
	res, err := providerkit.ParseCollectionResult([]byte(doc), nil)
	if err != nil {
		t.Fatal(err)
	}
	part := external.ScanPartition(inv, scanOnly(map[string][]string{nsA: {ownerLabel}, webA: {imagePosture}, webB: {imagePosture}}))
	got, err := external.ScanCollection(c.frozen, inv, part, c.st.ref(), []byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := external.Attribute(inv, res)
	if !slices.Equal(evidenceIDs(got.Attribution), evidenceIDs(want)) || got.Withheld != want.Withheld ||
		!slices.Equal(diagnostics(got.Attribution), diagnostics(want)) || !slices.Equal(expectations(got.Missing), expectations(want.Missing)) {
		t.Fatalf("a full scan %+v, Collect %+v", got.Attribution, want)
	}
	for name, bad := range map[string]external.Inventory{
		"an unknown subject": {Subjects: []external.Subject{{UID: outsideUID, Checks: []string{imagePosture}}}},
		"an unknown check":   {Subjects: []external.Subject{{UID: webA, Checks: []string{ownerLabel}}}},
	} {
		if _, err := external.ScanCollection(c.frozen, inv, bad, c.st.ref(), []byte(doc)); err == nil {
			t.Errorf("%s: the partition was accepted", name)
		}
	}
}
