package external

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// The writer's partition and source attribution
// (add-narrow-scan-combined-evidence tasks 3.1 and 3.2, design Decision
// 2): the partitions of a combined run are disjoint and together the
// run's inventory, and each source names what it withholds.

// The scan's partition keeps only the expectations it was authorized
// for; the existing evidence's every other. A subject with no check left
// in a partition is omitted, and each scope lists only its subjects'
// namespaces. Both read back as a valid record's partitions.
func TestPartitionsAreDisjointAndCoverTheInventory(t *testing.T) {
	ns := Subject{UID: "uid-a", NamespaceUID: "uid-a", Resource: providerkit.NamespaceResource, Name: "a", Revision: "rev-ns", Checks: []string{"quota"}}
	e := cInventory(ns, cSubject("w1", "a", "owner", "posture"), cSubject("w2", "b", "owner"))
	e.Supplements = true
	// ScanPartition keeps a scanned namespace subject without checks.
	scanned := ScanPartition(e, scanInput(map[string][]string{"uid-a": {}, "w1": {"posture"}}))
	if len(scanned.Subjects) != 2 || len(scanned.Subjects[0].Checks) != 0 {
		t.Fatalf("scan partition %+v", scanned.Subjects)
	}
	s, c := Partitions(e, scanned)
	sub := func(inv Inventory) []string {
		var out []string
		for _, x := range inv.Subjects {
			for _, k := range x.Checks {
				out = append(out, x.UID+"/"+k)
			}
		}
		return out
	}
	nss := func(inv Inventory) []string {
		var out []string
		for _, n := range inv.Scope.Namespaces {
			out = append(out, n.UID)
		}
		return out
	}
	switch {
	case !slices.Equal(sub(s), []string{"w1/posture"}) || !slices.Equal(nss(s), []string{"uid-a"}):
		t.Fatalf("scan partition %v %v", sub(s), nss(s))
	case !slices.Equal(sub(c), []string{"uid-a/quota", "w1/owner", "w2/owner"}) || !slices.Equal(nss(c), []string{"uid-a", "uid-b"}):
		t.Fatalf("existing partition %v %v", sub(c), nss(c))
	case !s.Supplements || !c.Supplements || !slices.Equal(s.CheckKinds, e.CheckKinds) || s.Scope.Cluster != e.Scope.Cluster:
		t.Fatalf("partition settings %+v %+v", s, c)
	}
	r := CombinedRecord{Inventory: e, Sources: []Source{{Source: SourceScan, Inventory: s}, {Source: SourceExisting, Inventory: c}}}
	if err := r.partition(); err != nil {
		t.Fatalf("a reader refuses the writer's partitions: %v", err)
	}
	// A scan that covers the run leaves the existing evidence nothing.
	if s, c := Partitions(e, e); s.Expectations() != e.Expectations() || c.Expectations() != 0 || len(c.Subjects) != 0 {
		t.Fatalf("full scan partitions %v %v", sub(s), sub(c))
	}
}

func scanInput(subjects map[string][]string) *providerkit.ScanInput {
	in := &providerkit.ScanInput{}
	for uid, checks := range subjects {
		in.Subjects = append(in.Subjects, providerkit.ScanSubject{UID: uid, Checks: checks})
	}
	return in
}

// Each source accepts exactly what AttributeWithin accepts and names what
// it withholds: the other partition's items as OutsideScanScope (scan)
// or InsideScanScope (existing evidence), an item across both partitions
// as CrossesSourcePartition, never moved to the other source.
func TestAttributeSourceNamesWhatItWithholds(t *testing.T) {
	e := cInventory(cSubject("w1", "a", "owner", "posture"), cSubject("w2", "b", "owner"))
	e.Supplements = true
	s, c := Partitions(e, cInventory(cSubject("w1", "a", "posture")))
	raw, err := json.Marshal(map[string]any{
		"evidence": []any{
			map[string]any{"id": "posture", "attributions": []any{map[string]string{"subject": "w1", "check": "posture"}}, "observed": combinedObserved},
			map[string]any{"id": "owner", "attributions": []any{map[string]string{"subject": "w1", "check": "owner"}}, "observed": combinedObserved},
			map[string]any{"id": "both", "attributions": []any{map[string]string{"subject": "w1", "check": "owner"}, map[string]string{"subject": "w1", "check": "posture"}}, "observed": combinedObserved},
			map[string]any{"id": "other", "attributions": []any{map[string]string{"subject": "w2", "check": "owner"}}, "observed": combinedObserved},
			map[string]any{"id": "unknown", "attributions": []any{map[string]string{"subject": "w1", "check": "posture"}, map[string]string{"subject": "nope", "check": "owner"}}, "observed": combinedObserved},
		},
		"supplements": []any{map[string]string{"id": "c1", "parent": "w2", "kind": "Container"}},
		"limitations": []any{map[string]string{"subject": "w2", "message": "b"}, map[string]string{"subject": "w1", "check": "posture", "message": "a"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := providerkit.ParseCollectionResult(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	reasons := func(a Attribution) []string {
		var out []string
		for _, d := range a.Diagnostics {
			out = append(out, string(d.Reason)+" "+d.Item)
		}
		return out
	}
	ids := func(a Attribution) []string {
		var out []string
		for _, x := range a.Evidence {
			out = append(out, x.ID)
		}
		return out
	}
	for name, c := range map[string]struct {
		within Inventory
		kind   SourceKind
		ids    []string
		want   []string
	}{
		"scan": {s, SourceScan, []string{"posture"}, []string{"OutsideScanScope supplements[0]", "OutsideScanScope evidence[1]", "CrossesSourcePartition evidence[2]",
			"OutsideScanScope evidence[3]", "OutOfScope evidence[4]", "OutsideScanScope limitations[0]"}},
		// evidence[4]'s first attribution is a scanned expectation: the
		// first attribution that is not accepted names the reason.
		"existing evidence": {c, SourceExisting, []string{"owner", "other"}, []string{"InsideScanScope evidence[0]", "CrossesSourcePartition evidence[2]",
			"InsideScanScope evidence[4]", "InsideScanScope limitations[1]"}},
	} {
		t.Run(name, func(t *testing.T) {
			a := AttributeSource(e, c.within, c.kind, res)
			if !slices.Equal(ids(a), c.ids) || !slices.Equal(reasons(a), c.want) {
				t.Fatalf("accepted %v, diagnostics %v", ids(a), reasons(a))
			}
			// The accepted set is AttributeWithin's, so the projection the
			// package retains reads back clean against the partition.
			w := AttributeWithin(e, c.within, res)
			if !slices.Equal(ids(w), ids(a)) || w.Withheld != a.Withheld || len(w.Supplements) != len(a.Supplements) {
				t.Fatalf("AttributeWithin accepted %v, AttributeSource %v", ids(w), ids(a))
			}
			payload, err := ProjectWithin(e, c.within, raw)
			if err != nil {
				t.Fatal(err)
			}
			again, err := SourceAttribution(e, c.within, c.kind, payload)
			if err != nil || !again.Clean() {
				t.Fatalf("the projection is not clean: %+v %v", again.Diagnostics, err)
			}
		})
	}
	// The interim attribution of a scan alone keeps its reasons.
	if got := reasons(AttributeWithin(e, s, res)); !slices.Contains(got, "OutsideScanScope evidence[2]") {
		t.Fatalf("interim diagnostics %v", got)
	}
}
