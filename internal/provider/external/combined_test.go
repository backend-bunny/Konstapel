package external

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/targeting"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// Readers of provider record version 2 (add-narrow-scan-combined-evidence
// task 2.2, owner decision 2026-12-08). No release writes such a record
// yet, so these tests build records as the writer of task 3.2 will:
// attribute and project each provider result within its source's
// partition of the run's inventory, evaluate it, and combine the two
// assessments.

var combinedAt = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

const combinedObserved = "2026-12-08T10:00:00Z"

func cSubject(uid, ns string, checks ...string) Subject {
	return Subject{UID: uid, NamespaceUID: "uid-" + ns, Resource: "apps/v1/deployments", Name: uid, Revision: "rev-" + uid, Checks: checks}
}

// cInventory is an inventory of subjects whose scope lists exactly their
// namespaces, in order.
func cInventory(subjects ...Subject) Inventory {
	inv := Inventory{Scope: provider.Scope{Cluster: "c"}, Subjects: []Subject{}, CheckKinds: []string{"reporting.example.io/v1/Posture"}}
	seen := map[string]bool{}
	for _, s := range subjects {
		inv.Subjects = append(inv.Subjects, s)
		if !seen[s.NamespaceUID] {
			seen[s.NamespaceUID] = true
			inv.Scope.Namespaces = append(inv.Scope.Namespaces, provider.Namespace{Name: strings.TrimPrefix(s.NamespaceUID, "uid-"), UID: s.NamespaceUID})
		}
	}
	return inv
}

// cView is a scope view expecting exactly inv's expectations, with stale
// scopes of the given reasons.
func cView(inv Inventory, stale ...string) collector.CaptureV2 {
	v := collector.CaptureV2{Stale: []targeting.StaleScope{}}
	for _, s := range inv.Subjects {
		for _, c := range s.Checks {
			v.Expected = append(v.Expected, collector.Expected{Cluster: "c", NamespaceUID: s.NamespaceUID,
				Workload: collector.Workload{Resource: s.Resource, NamespaceUID: s.NamespaceUID, Name: s.Name, UID: s.UID, StateSHA256: s.Revision},
				Check:    collector.Check{EnginePolicy: "policy-" + c, Name: c}, Contribution: collector.Contribution{LogicalPolicy: c}})
		}
	}
	for _, r := range stale {
		v.Stale = append(v.Stale, targeting.StaleScope{Reason: targeting.Reason(r), Message: r})
	}
	return v
}

type cItem struct {
	id string
	at [][2]string
}

func cResult(items ...cItem) string {
	var ev []map[string]any
	for _, it := range items {
		var as []map[string]string
		for _, a := range it.at {
			as = append(as, map[string]string{"subject": a[0], "check": a[1]})
		}
		ev = append(ev, map[string]any{"id": it.id, "attributions": as, "observed": combinedObserved})
	}
	b, _ := json.Marshal(map[string]any{"evidence": ev})
	return string(b)
}

// cAttest is an evaluator's answer for payload: each attributed
// expectation passes, observed when the item was.
func cAttest(t *testing.T, payload []byte, stale uint32) Evaluated {
	t.Helper()
	res, err := providerkit.ParseCollectionResult(payload, nil)
	if err != nil {
		t.Fatal(err)
	}
	ev := Evaluated{Implementation: "sha256:" + strings.Repeat("1", 64), Observations: []EvaluatorObservation{}, StaleScopes: stale}
	for _, e := range res.GetEvidence() {
		at := e.GetObserved().AsTime().UTC()
		for _, a := range e.GetAttributions() {
			ev.Observations = append(ev.Observations, EvaluatorObservation{Subject: a.GetSubject(), Check: a.GetCheck(),
				State: providerv1.EvidenceState_EVIDENCE_STATE_ATTRIBUTABLE.String(), Raw: "present", Outcome: providerv1.Outcome_OUTCOME_PASS.String(), Evaluated: &at})
		}
	}
	return ev
}

// cSource is what a writer records for the provider result raw of a
// source of kind whose partition of e is p: attributed and projected
// within p, then evaluated.
func cSource(t *testing.T, e, p Inventory, kind SourceKind, raw string) (Source, []byte) {
	t.Helper()
	res, err := providerkit.ParseCollectionResult([]byte(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	a := AttributeWithin(e, p, res)
	payload, err := ProjectWithin(e, p, []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	file := collector.CaptureFile
	if kind == SourceExisting {
		file = collector.ExistingCaptureFile
	}
	s := Source{Source: kind, CaptureFile: file, Inventory: p, ResultSizeBytes: uint64(len(raw)), ResultSHA256: providerkit.Digest([]byte(raw)),
		Projected: !bytes.Equal(payload, []byte(raw)), Withheld: a.Withheld, Diagnostics: a.Diagnostics, Evaluation: cAttest(t, payload, 0)}
	if kind == SourceScan {
		s.OperationID = "op-1"
	}
	return s, payload
}

func cUncaptured(p Inventory, reason string) Source {
	return Source{Source: SourceExisting, Inventory: p, Uncaptured: &Uncaptured{Reason: reason}, Evaluation: Evaluated{}}
}

func cFrozen() Frozen {
	return Frozen{Registration: "reporting", UID: "uid-reporting", Revision: 1, Provider: "example-reporting", ContractVersion: 1,
		ReleaseDigest: "sha256:" + strings.Repeat("1", 64), Protocol: "konstapel.provider.v1", ProtocolRevision: 2, EvaluatorVersion: 1, PayloadVersion: 1,
		Capabilities: []v1alpha1.AssessmentProviderCapability{}}
}

// cRecord completes a record of the run's inventory e and its two
// sources as the writer does: each source's assessment, their
// combination.
func cRecord(t *testing.T, e Inventory, view collector.CaptureV2, scan, existing Source, payloads [][]byte) CombinedRecord {
	t.Helper()
	r := CombinedRecord{Version: RecordVersionCombined, Registration: cFrozen(), Inventory: e, View: view, EvaluatedAt: combinedAt,
		Content: []ContentRef{{Bundle: "reporting-checks", ManifestDigest: "sha256:" + strings.Repeat("f", 64)}}, Sources: []Source{scan, existing}}
	names := map[string]bool{}
	for _, s := range e.Subjects {
		for _, c := range s.Checks {
			if !names[c] {
				names[c] = true
				r.Checks = append(r.Checks, CheckDefinition{Kind: "reporting.example.io/v1/Posture", Name: c, Definition: json.RawMessage(`{"name":"` + c + `"}`)})
			}
		}
	}
	parts, combined, _, err := r.Derive(payloads, []*Evaluated{&r.Sources[0].Evaluation, &r.Sources[1].Evaluation})
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	r.Sources[0].Assessed, r.Sources[1].Assessed, r.Assessed = parts[0], parts[1], combined
	return r
}

// cRead is r written and read back, checked against its payloads as a
// reader does.
func cRead(r CombinedRecord, payloads [][]byte) (CombinedRecord, collector.Evaluation, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return CombinedRecord{}, collector.Evaluation{}, err
	}
	got, err := ReadCombinedRecord(raw)
	if err != nil {
		return CombinedRecord{}, collector.Evaluation{}, err
	}
	for i, s := range got.Sources {
		if s.Uncaptured == nil {
			if err := got.CheckPayload(s, payloads[i]); err != nil {
				return CombinedRecord{}, collector.Evaluation{}, err
			}
		}
	}
	ev, err := got.verifyStored(payloads)
	return got, ev, err
}

func cStates(r CombinedRecord) map[Expectation]string {
	out := map[Expectation]string{}
	for _, x := range r.Assessed.Results {
		out[x.Expectation] = string(x.Source) + "/" + string(x.State)
	}
	return out
}

// twoNamespaces is a run of w1 (namespace a, scanned) and w2 (namespace
// b, existing evidence), one check each.
func twoNamespaces(t *testing.T, scanRaw, existingRaw string) (CombinedRecord, [][]byte) {
	t.Helper()
	e := cInventory(cSubject("w1", "a", "owner"), cSubject("w2", "b", "owner"))
	s, sp := cSource(t, e, cInventory(cSubject("w1", "a", "owner")), SourceScan, scanRaw)
	c, cp := cSource(t, e, cInventory(cSubject("w2", "b", "owner")), SourceExisting, existingRaw)
	payloads := [][]byte{sp, cp}
	return cRecord(t, e, cView(e), s, c, payloads), payloads
}

// A scan of namespace a and existing evidence for namespace b: each
// expectation is assessed from its own source, both in one denominator,
// and the record keeps each source's partition and result identity.
func TestCombinedRecordAssessesEachExpectationFromItsSource(t *testing.T) {
	r, payloads := twoNamespaces(t, cResult(cItem{"s1", [][2]string{{"w1", "owner"}}}), cResult(cItem{"c1", [][2]string{{"w2", "owner"}}}))
	got, ev, err := cRead(r, payloads)
	if err != nil {
		t.Fatal(err)
	}
	want := map[Expectation]string{{"w1", "owner"}: "Scan/Attributable", {"w2", "owner"}: "Existing/Attributable"}
	if s := cStates(got); len(s) != 2 || s[Expectation{"w1", "owner"}] != want[Expectation{"w1", "owner"}] || s[Expectation{"w2", "owner"}] != want[Expectation{"w2", "owner"}] {
		t.Fatalf("results %v", s)
	}
	if ev.Evidence.Expected != 2 || ev.Evidence.Attributable != 2 {
		t.Fatalf("evaluation %+v", ev.Evidence)
	}
	if got.Sources[0].OperationID != "op-1" || got.Sources[1].ResultSHA256 != providerkit.Digest(payloads[1]) || got.Sources[0].Projected || got.Sources[1].Projected {
		t.Fatalf("sources %+v", got.Sources)
	}
}

// The scan is authorized for check image of w1, existing evidence covers
// check owner of the same workload. Each result reports both checks: each
// source keeps only its own check, the other is withheld with a
// diagnostic, and the workload's two expectations come from two sources.
func TestCombinedRecordSplitsChecksOfOneWorkload(t *testing.T) {
	e := cInventory(cSubject("w1", "a", "image", "owner"))
	both := cResult(cItem{"i", [][2]string{{"w1", "image"}}}, cItem{"o", [][2]string{{"w1", "owner"}}})
	s, sp := cSource(t, e, cInventory(cSubject("w1", "a", "image")), SourceScan, both)
	c, cp := cSource(t, e, cInventory(cSubject("w1", "a", "owner")), SourceExisting, both)
	if !s.Projected || !c.Projected || s.Withheld != 1 || c.Withheld != 1 {
		t.Fatalf("each source withholds the other's check: %+v %+v", s, c)
	}
	payloads := [][]byte{sp, cp}
	got, _, err := cRead(cRecord(t, e, cView(e), s, c, payloads), payloads)
	if err != nil {
		t.Fatal(err)
	}
	st := cStates(got)
	if st[Expectation{"w1", "image"}] != "Scan/Attributable" || st[Expectation{"w1", "owner"}] != "Existing/Attributable" {
		t.Fatalf("results %v", st)
	}
	// Each source's evaluator received its own checks only.
	for i, want := range []string{"image", "owner"} {
		in := got.SourceInput(got.Sources[i], payloads[i])
		if len(in.Checks) != 1 || in.Checks[0].Name != want || in.Inventory.Expectations() != 1 || !in.At.Equal(combinedAt) {
			t.Fatalf("%s input %+v", got.Sources[i].Source, in)
		}
	}
}

// Missing, stale or unaccepted scan evidence never falls back to existing
// evidence: the scan result lacks w1, the existing result has fresh
// evidence for it, and w1 stays missing from the scan's source. A
// package whose existing capture kept that evidence, or whose stored
// assessment takes w1 from existing evidence, is refused.
func TestCombinedRecordNeverFallsBackInsideTheScan(t *testing.T) {
	fresh := cResult(cItem{"c1", [][2]string{{"w2", "owner"}}}, cItem{"c-w1", [][2]string{{"w1", "owner"}}})
	r, payloads := twoNamespaces(t, `{}`, fresh)
	if r.Sources[1].Withheld != 1 || !r.Sources[1].Projected {
		t.Fatalf("the existing evidence for the scanned expectation is not withheld: %+v", r.Sources[1])
	}
	got, ev, err := cRead(r, payloads)
	if err != nil {
		t.Fatal(err)
	}
	if st := cStates(got); st[Expectation{"w1", "owner"}] != "Scan/Missing" || st[Expectation{"w2", "owner"}] != "Existing/Attributable" {
		t.Fatalf("results %v", st)
	}
	if ev.Evidence.Completeness == publication.Complete || ev.Evidence.Missing != 1 {
		t.Fatalf("evaluation %+v", ev.Evidence)
	}

	t.Run("the existing capture keeps the scanned expectation's evidence", func(t *testing.T) {
		kept := [][]byte{payloads[0], []byte(fresh)}
		f := r
		f.Sources = append([]Source(nil), r.Sources...)
		f.Sources[1].Projected = false
		if _, _, err := cRead(f, kept); err == nil || !strings.Contains(err.Error(), "its partition does not accept") {
			t.Fatalf("read: %v", err)
		}
	})
	t.Run("the stored assessment takes w1 from existing evidence", func(t *testing.T) {
		f := r
		f.Assessed = CombinedAssessed{Results: append([]SourcedResult(nil), r.Assessed.Results...)}
		for i, x := range f.Assessed.Results {
			if x.Subject == "w1" {
				at := combinedAt.Add(-time.Hour)
				f.Assessed.Results[i] = SourcedResult{Result: Result{Expectation: x.Expectation, State: collector.Attributable, Outcome: "pass", Raw: "present", Evaluated: &at}, Source: SourceExisting}
			}
		}
		if _, _, err := cRead(f, payloads); err == nil {
			t.Fatal("a fallback to existing evidence was read")
		}
	})
	t.Run("the existing evaluator reports the scanned expectation", func(t *testing.T) {
		// The observation is outside the existing source's partition: a
		// diagnostic, never the scan's expectation's evidence.
		f := r
		f.Sources = append([]Source(nil), r.Sources...)
		obs := append([]EvaluatorObservation(nil), f.Sources[1].Evaluation.Observations...)
		at := combinedAt.Add(-time.Hour)
		obs = append(obs, EvaluatorObservation{Subject: "w1", Check: "owner", State: providerv1.EvidenceState_EVIDENCE_STATE_ATTRIBUTABLE.String(), Raw: "present",
			Outcome: providerv1.Outcome_OUTCOME_PASS.String(), Evaluated: &at})
		f.Sources[1].Evaluation.Observations = obs
		f = cRecord(t, f.Inventory, f.View, f.Sources[0], f.Sources[1], payloads)
		got, _, err := cRead(f, payloads)
		if err != nil {
			t.Fatal(err)
		}
		if st := cStates(got); st[Expectation{"w1", "owner"}] != "Scan/Missing" || len(got.Sources[1].Assessed.Diagnostics) != 1 {
			t.Fatalf("results %v, diagnostics %+v", st, got.Sources[1].Assessed.Diagnostics)
		}
	})
	t.Run("stale scan evidence", func(t *testing.T) {
		// The scan's evaluator reports a stale scope: the run records it
		// and existing evidence completes nothing.
		f := r
		f.Sources = append([]Source(nil), r.Sources...)
		f.Sources[0].Evaluation.StaleScopes = 1
		f.View = cView(f.Inventory, ReasonEvaluatorStaleScope)
		f = cRecord(t, f.Inventory, f.View, f.Sources[0], f.Sources[1], payloads)
		_, ev, err := cRead(f, payloads)
		if err != nil || ev.Evidence.StaleScopes != 1 || ev.Evidence.Completeness == publication.Complete {
			t.Fatalf("evaluation %+v: %v", ev.Evidence, err)
		}
	})
}

// Existing evidence that is stale is recorded per source, and the view
// counts the stale scopes of both sources: a view that counts another
// number is refused.
func TestCombinedRecordCountsEachSourcesStaleScopes(t *testing.T) {
	r, payloads := twoNamespaces(t, cResult(cItem{"s1", [][2]string{{"w1", "owner"}}}), cResult(cItem{"c1", [][2]string{{"w2", "owner"}}}))
	r.Sources[0].Evaluation.StaleScopes, r.Sources[1].Evaluation.StaleScopes = 1, 1
	r = cRecord(t, r.Inventory, cView(r.Inventory, ReasonEvaluatorStaleScope, ReasonEvaluatorStaleScope), r.Sources[0], r.Sources[1], payloads)
	if _, ev, err := cRead(r, payloads); err != nil || ev.Evidence.StaleScopes != 2 || r.Assessed.StaleScopes != 2 {
		t.Fatalf("evaluation %+v: %v", ev.Evidence, err)
	}
	r.View = cView(r.Inventory, ReasonEvaluatorStaleScope)
	if _, _, err := cRead(r, payloads); err == nil || !strings.Contains(err.Error(), "stale scopes") {
		t.Fatalf("one source's stale scopes: %v", err)
	}
}

// An item whose attributions cross both partitions cannot be split under
// protocol revision 2 (an item's details are indivisible), so each source
// withholds it whole with a diagnostic. Both expectations stay in the
// denominator, missing, never out of scope. A capture that retains the
// item is refused.
func TestCombinedRecordWithholdsAnItemAcrossBothPartitions(t *testing.T) {
	e := cInventory(cSubject("w1", "a", "image", "owner"))
	across := cResult(cItem{"x", [][2]string{{"w1", "image"}, {"w1", "owner"}}})
	s, sp := cSource(t, e, cInventory(cSubject("w1", "a", "image")), SourceScan, across)
	c, cp := cSource(t, e, cInventory(cSubject("w1", "a", "owner")), SourceExisting, across)
	for _, x := range []Source{s, c} {
		if x.Withheld != 1 || len(x.Diagnostics) != 1 || x.Diagnostics[0].Item != "evidence[0]" {
			t.Fatalf("%s: %+v", x.Source, x)
		}
	}
	payloads := [][]byte{sp, cp}
	got, ev, err := cRead(cRecord(t, e, cView(e), s, c, payloads), payloads)
	if err != nil {
		t.Fatal(err)
	}
	if st := cStates(got); st[Expectation{"w1", "image"}] != "Scan/Missing" || st[Expectation{"w1", "owner"}] != "Existing/Missing" || ev.Evidence.Expected != 2 {
		t.Fatalf("results %v, evaluation %+v", st, ev.Evidence)
	}
	for i := range got.Sources {
		f := got
		f.Sources = append([]Source(nil), got.Sources...)
		f.Sources[i].Projected, f.Sources[i].ResultSizeBytes = false, uint64(len(across))
		kept := [][]byte{payloads[0], payloads[1]}
		kept[i] = []byte(across)
		if err := f.CheckPayload(f.Sources[i], kept[i]); err == nil {
			t.Fatalf("the %s capture retains the item across both partitions", f.Sources[i].Source)
		}
	}
}

// Existing evidence that was not captured (Collect stopped) leaves its
// partition missing with the stop's reason, beside the assessed scan.
func TestCombinedRecordWithoutExistingCapture(t *testing.T) {
	e := cInventory(cSubject("w1", "a", "owner"), cSubject("w2", "b", "owner"))
	s, sp := cSource(t, e, cInventory(cSubject("w1", "a", "owner")), SourceScan, cResult(cItem{"s1", [][2]string{{"w1", "owner"}}}))
	payloads := [][]byte{sp, nil}
	r := cRecord(t, e, cView(e, v1alpha1.ReasonScanScopeNarrower), s, cUncaptured(cInventory(cSubject("w2", "b", "owner")), string(StopDeadline)), payloads)
	got, _, err := cRead(r, payloads)
	if err != nil {
		t.Fatal(err)
	}
	if st := cStates(got); st[Expectation{"w1", "owner"}] != "Scan/Attributable" || st[Expectation{"w2", "owner"}] != "Existing/Missing" {
		t.Fatalf("results %v", st)
	}
	r.Sources[1].Evaluation = cAttest(t, []byte(cResult(cItem{"c1", [][2]string{{"w2", "owner"}}})), 0)
	if _, _, err := cRead(r, payloads); err == nil {
		t.Fatal("an uncaptured source with an evaluation was read")
	}
}

// Every record that does not assign each expectation to exactly one
// source, or does not bind its sources unambiguously, is refused before
// anything is assessed: readers never choose a source by order or
// freshness.
func TestCombinedRecordRefusesAmbiguousAssignments(t *testing.T) {
	good, _ := twoNamespaces(t, cResult(cItem{"s1", [][2]string{{"w1", "owner"}}}), cResult(cItem{"c1", [][2]string{{"w2", "owner"}}}))
	raw, err := json.Marshal(good)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCombinedRecord(raw); err != nil {
		t.Fatalf("the good record: %v", err)
	}
	edit := func(f func(r *CombinedRecord)) CombinedRecord {
		var r CombinedRecord
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		f(&r)
		return r
	}
	w1, w2 := cSubject("w1", "a", "owner"), cSubject("w2", "b", "owner")
	for name, c := range map[string]struct {
		r    CombinedRecord
		want string
	}{
		"overlapping partitions (S ∩ C ≠ ∅)": {edit(func(r *CombinedRecord) { r.Sources[1].Inventory = cInventory(w1, w2) }), "assigned to both"},
		"incomplete partitions (S ∪ C ≠ E)": {edit(func(r *CombinedRecord) {
			r.Inventory = cInventory(w1, w2, cSubject("w3", "b", "owner"))
		}), "assigned to no source"},
		"one source":         {edit(func(r *CombinedRecord) { r.Sources = r.Sources[:1] }), "exactly 2 sources"},
		"three sources":      {edit(func(r *CombinedRecord) { r.Sources = append(r.Sources, r.Sources[1]) }), "exactly 2 sources"},
		"an unknown source":  {edit(func(r *CombinedRecord) { r.Sources[1].Source = "Cache" }), "not Existing"},
		"sources reordered":  {edit(func(r *CombinedRecord) { r.Sources[0], r.Sources[1] = r.Sources[1], r.Sources[0] }), "not Scan"},
		"an empty partition": {edit(func(r *CombinedRecord) { r.Sources[0].Inventory = cInventory(); r.Inventory = cInventory(w2) }), "no expectations"},
		"another subject": {edit(func(r *CombinedRecord) {
			r.Sources[1].Inventory = cInventory(cSubject("w9", "b", "owner"))
		}), "not in the run's inventory"},
		"another revision": {edit(func(r *CombinedRecord) {
			x := w2
			x.Revision = "live"
			r.Sources[1].Inventory = cInventory(x)
		}), "identity or revision"},
		"an unexpected check": {edit(func(r *CombinedRecord) {
			r.Sources[1].Inventory = cInventory(cSubject("w2", "b", "owner", "image"))
		}), "does not expect"},
		"a subject without checks":       {edit(func(r *CombinedRecord) { r.Sources[1].Inventory.Subjects[0].Checks = []string{} }), "without checks"},
		"a namespace of another subject": {edit(func(r *CombinedRecord) { r.Sources[1].Inventory.Scope = r.Inventory.Scope }), "exactly its subjects' namespaces"},
		"another cluster":                {edit(func(r *CombinedRecord) { r.Sources[1].Inventory.Scope.Cluster = "other" }), "another cluster"},
		"a scan without a capture": {edit(func(r *CombinedRecord) {
			r.Sources[0].Uncaptured, r.Sources[0].CaptureFile = &Uncaptured{Reason: "deadline"}, ""
		}), "always captured"},
		"existing evidence with an operation": {edit(func(r *CombinedRecord) { r.Sources[1].OperationID = "op-1" }), "no operation identity"},
		"swapped capture files": {edit(func(r *CombinedRecord) {
			r.Sources[0].CaptureFile, r.Sources[1].CaptureFile = r.Sources[1].CaptureFile, r.Sources[0].CaptureFile
		}), "capture is"},
		"an uncaptured source with a capture": {edit(func(r *CombinedRecord) { r.Sources[1].Uncaptured = &Uncaptured{Reason: "deadline"} }), "names no capture"},
		"no result digest":                    {edit(func(r *CombinedRecord) { r.Sources[1].ResultSHA256 = "" }), "not a sha256 digest"},
	} {
		t.Run(name, func(t *testing.T) {
			b, err := json.Marshal(c.r)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ReadCombinedRecord(b); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error with %q", err, c.want)
			}
		})
	}
	t.Run("a version 1 record", func(t *testing.T) {
		b, _ := json.Marshal(Record{Version: RecordVersion})
		if _, err := ReadCombinedRecord(b); err == nil {
			t.Fatal("read")
		}
	})
	t.Run("an unknown member", func(t *testing.T) {
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		m["superseded"] = []any{}
		b, _ := json.Marshal(m)
		if _, err := ReadCombinedRecord(b); err == nil {
			t.Fatal("read")
		}
	})
}

// Two results that report the same expectation (overlapping reports):
// each source keeps only its own, so the expectation counts once. A
// combination that assessed it from both sources is refused, as is a
// stored assessment that names the wrong source.
func TestCombinedRecordCountsOverlappingReportsOnce(t *testing.T) {
	same := cResult(cItem{"e1", [][2]string{{"w1", "owner"}}}, cItem{"e2", [][2]string{{"w2", "owner"}}})
	r, payloads := twoNamespaces(t, same, same)
	got, ev, err := cRead(r, payloads)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Evidence.Expected != 2 || ev.Evidence.Attributable != 2 || got.Sources[0].Withheld != 1 || got.Sources[1].Withheld != 1 {
		t.Fatalf("evaluation %+v, sources %+v", ev.Evidence, got.Sources)
	}
	// The combination never takes an expectation from two sources.
	twice := got.Sources[0].Assessed
	twice.Results = append(append([]Result(nil), twice.Results...), got.Sources[1].Assessed.Results...)
	if _, err := got.combine([]Assessed{twice, got.Sources[1].Assessed}); err == nil {
		t.Fatal("an expectation assessed by both sources was combined")
	}
	if _, err := got.combine([]Assessed{got.Sources[1].Assessed, got.Sources[0].Assessed}); err == nil {
		t.Fatal("a source's assessment outside its partition was combined")
	}
	wrong := got
	wrong.Assessed = CombinedAssessed{Results: append([]SourcedResult(nil), got.Assessed.Results...)}
	wrong.Assessed.Results[0].Source = SourceExisting
	if _, err := wrong.verifyStored(payloads); err == nil {
		t.Fatal("a stored assessment naming the wrong source was read")
	}
}

// A capture is checked against its recorded result identity: the bytes
// of the result unless recorded as the host's projection.
func TestCombinedRecordChecksEachResultIdentity(t *testing.T) {
	r, payloads := twoNamespaces(t, cResult(cItem{"s1", [][2]string{{"w1", "owner"}}}), cResult(cItem{"c1", [][2]string{{"w2", "owner"}}}))
	s := r.Sources[0]
	if err := r.CheckPayload(s, payloads[0]); err != nil {
		t.Fatal(err)
	}
	if err := r.CheckPayload(s, payloads[1]); err == nil {
		t.Fatal("the existing evidence's payload was read as the scan's")
	}
	s.Projected = true
	if err := r.CheckPayload(s, payloads[0]); err == nil || !strings.Contains(err.Error(), "projection") {
		t.Fatalf("a projection that is the result's bytes: %v", err)
	}
}
