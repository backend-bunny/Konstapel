package external_test

import (
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
)

func assessInventory() external.Inventory {
	return external.Inventory{Scope: provider.Scope{Cluster: "c", Namespaces: []provider.Namespace{{Name: "a", UID: "ns-a"}}},
		Subjects: []external.Subject{
			{UID: "w1", NamespaceUID: "ns-a", Resource: "apps/v1/deployments", Name: "one", Revision: "r", Checks: []string{"owner"}},
			{UID: "w2", NamespaceUID: "ns-a", Resource: "apps/v1/deployments", Name: "two", Revision: "r", Checks: []string{"owner"}},
		}}
}

// The host's assessment never widens the collection and never accepts
// evidence evaluated after the evaluation time; the projection keeps only
// accepted items and is stable.
func TestAssessAndProject(t *testing.T) {
	payload := []byte(`{"evidence":[` +
		`{"id":"e1","attributions":[{"subject":"w1","check":"owner"}],"observed":"2026-11-29T10:00:00Z"},` +
		`{"id":"e2","attributions":[{"subject":"w2","check":"owner"},{"subject":"elsewhere","check":"owner"}],"observed":"2026-11-29T10:00:00Z"}],` +
		`"limitations":[{"subject":"w2","message":"partly unreadable"},{"subject":"elsewhere","message":"secret"}]}`)
	inv := assessInventory()
	projected, err := external.Project(inv, payload)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := external.Project(inv, payload)
	if string(projected) != string(again) || strings.Contains(string(projected), "elsewhere") || strings.Contains(string(projected), "secret") ||
		!strings.Contains(string(projected), "partly unreadable") || !strings.Contains(string(projected), `"e1"`) {
		t.Fatalf("projection %s", projected)
	}
	if clean, _ := external.Project(inv, projected); string(clean) != string(projected) {
		t.Fatal("a clean payload was projected again")
	}

	at := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	late, early := at.Add(time.Second), at.Add(-time.Hour)
	ev := &external.Evaluated{Observations: []external.EvaluatorObservation{
		{Subject: "w1", Check: "owner", State: providerv1.EvidenceState_EVIDENCE_STATE_ATTRIBUTABLE.String(), Raw: "present", Outcome: "OUTCOME_PASS", Evaluated: &late},
		{Subject: "w2", Check: "owner", State: providerv1.EvidenceState_EVIDENCE_STATE_ATTRIBUTABLE.String(), Raw: "present", Outcome: "OUTCOME_PASS", Evaluated: &early},
		{Subject: "elsewhere", Check: "owner", State: providerv1.EvidenceState_EVIDENCE_STATE_MISSING.String()},
	}, StaleScopes: 1}
	a, err := external.Assess(external.EvaluationInput{Payload: projected, At: at, Inventory: inv}, ev)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Results) != 2 || a.StaleScopes != 1 {
		t.Fatalf("results %+v", a)
	}
	w1, w2 := a.Results[0], a.Results[1]
	switch {
	case w1.State != collector.Rejected:
		t.Errorf("late evidence: %+v", w1)
	case w2.State != collector.Missing || len(w2.Reasons) != 2 || w2.Reasons[0] != "limitation: partly unreadable":
		t.Errorf("unaccepted evidence: %+v", w2)
	case len(a.Diagnostics) != 2 || a.Diagnostics[0].Reason != external.DiagnosticUnacceptedEvidence || a.Diagnostics[1].Reason != external.DiagnosticObservationOutOfScope ||
		strings.Contains(a.Diagnostics[1].Message, "elsewhere"):
		t.Errorf("diagnostics %+v", a.Diagnostics)
	}
}
