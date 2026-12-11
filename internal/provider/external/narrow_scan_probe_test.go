package external_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/external/externaltest"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// Reader-compatibility probes for a scan narrower than the run
// (add-external-assessment-providers task 4.5, design 4K "Can one package
// carry both sources?"). They pin what the 0.5.0 readers do with the
// shapes a combined capture could take. ReadRecord, the provider result
// parser and Attribute are unchanged since 0.5.0; this build reads
// provider record version 2 with ReadCombinedRecord instead
// (add-narrow-scan-combined-evidence task 2.2, combined_test.go).

func narrowInventory() external.Inventory {
	return external.Inventory{Scope: provider.Scope{Cluster: "c", Namespaces: []provider.Namespace{{Name: "a", UID: "ns-a"}, {Name: "b", UID: "ns-b"}}},
		Subjects: []external.Subject{
			// w1 is in the scan's authorized scope, w2 outside it.
			{UID: "w1", NamespaceUID: "ns-a", Resource: "apps/v1/deployments", Name: "one", Revision: "r", Checks: []string{"owner"}},
			{UID: "w2", NamespaceUID: "ns-b", Resource: "apps/v1/deployments", Name: "two", Revision: "r", Checks: []string{"owner"}},
		}}
}

// A provider record of another shape is refused explicitly by the version
// 1 reader that 0.5.0's package readers call first: a later version, or a
// member it does not know, such as sources. A record revision is
// therefore a safe gate for released readers: they refuse the package
// instead of reading it as one result. The version 2 reader refuses these
// shapes too: none is a complete version 2 record.
func TestRecordReadersRefuseALaterRecordShape(t *testing.T) {
	reg := external.Expected(externaltest.Registration("reporting")).Identity()
	raw, err := json.Marshal(external.Record{Version: external.RecordVersion, Registration: reg, Inventory: narrowInventory()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := external.ReadRecord(raw); err != nil {
		t.Fatalf("the current record shape: %v", err)
	}
	edit := func(f func(map[string]any)) []byte {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		f(m)
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for name, doc := range map[string][]byte{
		"version 2": edit(func(m map[string]any) { m["version"] = 2 }),
		"a sources member": edit(func(m map[string]any) {
			m["sources"] = []any{map[string]any{"kind": "Scan"}, map[string]any{"kind": "Existing"}}
		}),
		"a second capture member": edit(func(m map[string]any) { m["existingCapture"] = map[string]any{"file": "existing-capture.json"} }),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := external.ReadRecord(doc); err == nil {
				t.Fatal("a record of another shape was read")
			}
			if _, err := external.ReadCombinedRecord(doc); err == nil {
				t.Fatal("a record of another shape was read as version 2")
			}
		})
	}
}

// Provenance cannot travel inside a provider result: an evidence item
// with a member the protocol does not define is refused, so marking items
// as scanned or previously available needs a protocol revision.
func TestCollectionResultRefusesPerItemProvenance(t *testing.T) {
	item := `{"id":"e1","attributions":[{"subject":"w1","check":"owner"}],"observed":"2026-12-04T10:00:00Z"`
	if _, err := providerkit.ParseCollectionResult([]byte(`{"evidence":[`+item+`}]}`), nil); err != nil {
		t.Fatalf("a plain item: %v", err)
	}
	if _, err := providerkit.ParseCollectionResult([]byte(`{"evidence":[`+item+`,"source":"Scan"}]}`), nil); err == nil {
		t.Fatal("an item with a source member was read")
	}
}

// One host-merged payload of two provider results is the shape released
// readers would misread: it parses and is assessed as a single result,
// nothing in it or in the assessment says which source an item came from,
// its digest is neither result's, and two results that reuse an item id
// cannot be merged without renaming the provider's items.
func TestMergedResultsReadAsOneResult(t *testing.T) {
	scanned := `{"evidence":[{"id":"e1","attributions":[{"subject":"w1","check":"owner"}],"observed":"2026-12-04T10:00:00Z"}]}`
	existing := `{"evidence":[{"id":"e2","attributions":[{"subject":"w2","check":"owner"}],"observed":"2026-12-01T10:00:00Z"}]}`
	merged := `{"evidence":[` +
		`{"id":"e1","attributions":[{"subject":"w1","check":"owner"}],"observed":"2026-12-04T10:00:00Z"},` +
		`{"id":"e2","attributions":[{"subject":"w2","check":"owner"}],"observed":"2026-12-01T10:00:00Z"}]}`
	inv := narrowInventory()
	res, err := providerkit.ParseCollectionResult([]byte(merged), nil)
	if err != nil {
		t.Fatal(err)
	}
	attr := external.Attribute(inv, res)
	if len(attr.Evidence) != 2 || len(attr.Missing) != 0 {
		t.Fatalf("attribution %+v", attr)
	}
	at := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	ok := at.Add(-time.Hour)
	ev := &external.Evaluated{Observations: []external.EvaluatorObservation{
		{Subject: "w1", Check: "owner", State: providerv1.EvidenceState_EVIDENCE_STATE_ATTRIBUTABLE.String(), Raw: "present", Outcome: "OUTCOME_PASS", Evaluated: &ok},
		{Subject: "w2", Check: "owner", State: providerv1.EvidenceState_EVIDENCE_STATE_ATTRIBUTABLE.String(), Raw: "present", Outcome: "OUTCOME_PASS", Evaluated: &ok},
	}}
	a, err := external.Assess(external.EvaluationInput{Payload: []byte(merged), At: at, Inventory: inv}, ev)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range a.Results {
		if r.State != collector.Attributable {
			t.Fatalf("result %+v", r)
		}
	}
	if d := providerkit.Digest([]byte(merged)); d == providerkit.Digest([]byte(scanned)) || d == providerkit.Digest([]byte(existing)) {
		t.Fatal("the merged payload has a provider result's digest")
	}
	// The merge loses the source: the assessment and the attribution have
	// no member that could say which result an item came from.
	for _, v := range []any{a.Results[0], attr.Evidence[0]} {
		b, _ := json.Marshal(v)
		if strings.Contains(strings.ToLower(string(b)), "source") {
			t.Fatalf("%s records a source", b)
		}
	}
	// Two results that both use the id e1 cannot be merged as they are.
	clash := strings.Replace(merged, `"id":"e2"`, `"id":"e1"`, 1)
	if _, err := providerkit.ParseCollectionResult([]byte(clash), nil); err == nil {
		t.Fatal("a merged payload with a repeated id was read")
	}
}
