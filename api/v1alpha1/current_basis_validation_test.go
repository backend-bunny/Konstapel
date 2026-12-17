package v1alpha1_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/crdtest"
)

// add-reporting-current-status 1.1: status.applicability of a run is
// additive, bounded and written once; it cannot change or be removed.
func TestRunApplicabilityIsWrittenOnce(t *testing.T) {
	v := crdtest.Load(t, "../../config/crd/bases")["AssessmentRun"]
	app := func(version int, sha, age string) map[string]any {
		return map[string]any{"version": version, "sha256": sha, "maxEvidenceAge": age}
	}
	digest := strings.Repeat("a", 64)
	run := func(a map[string]any) map[string]any {
		o := runWithIntent(t, nil)
		if a != nil {
			o["status"] = map[string]any{"bindingConfiguration": "generation-1/epoch-1", "applicability": a}
		}
		return o
	}
	for name, o := range map[string]map[string]any{
		"absent":         run(nil),
		"recorded":       run(app(1, digest, "2h0m0s")),
		"future version": run(app(7, digest, "90m")),
	} {
		if errs := v.Validate(o); len(errs) > 0 {
			t.Errorf("%s rejected: %v", name, errs.ToAggregate())
		}
	}
	for name, o := range map[string]map[string]any{
		"version zero":  run(app(0, digest, "2h")),
		"short digest":  run(app(1, "abc", "2h")),
		"upper digest":  run(app(1, strings.Repeat("A", 64), "2h")),
		"days":          run(app(1, digest, "1d")),
		"no age":        run(map[string]any{"version": 1, "sha256": digest}),
		"no digest":     run(map[string]any{"version": 1, "maxEvidenceAge": "2h"}),
		"no version":    run(map[string]any{"sha256": digest, "maxEvidenceAge": "2h"}),
		"oversized age": run(app(1, digest, strings.Repeat("1", 32)+"s")),
		"negative age":  run(app(1, digest, "-2h")),
		"zero age":      run(app(1, digest, "0s")),
	} {
		if errs := v.Validate(o); len(errs) == 0 {
			t.Errorf("%s accepted", name)
		}
	}
	prev := func() map[string]any { return run(app(1, digest, "2h0m0s")) }
	for name, c := range map[string]struct {
		next map[string]any
		want string
	}{
		"removed":        {run(nil), "never removed"},
		"redigested":     {run(app(1, strings.Repeat("b", 64), "2h0m0s")), "written once"},
		"reversioned":    {run(app(2, digest, "2h0m0s")), "written once"},
		"age changed":    {run(app(1, digest, "1h")), "written once"},
		"status dropped": {runWithIntent(t, nil), "never removed"},
		"status emptied": {func() map[string]any { o := runWithIntent(t, nil); o["status"] = map[string]any{}; return o }(), "never removed"},
	} {
		errs := v.ValidateUpdate(c.next, prev())
		if len(errs) == 0 || !strings.Contains(errs.ToAggregate().Error(), c.want) {
			t.Errorf("%s: want %q, got %v", name, c.want, errs.ToAggregate())
		}
	}
	if errs := v.ValidateUpdate(prev(), run(nil)); len(errs) > 0 {
		t.Errorf("first write rejected: %v", errs.ToAggregate())
	}
	if errs := v.ValidateUpdate(prev(), prev()); len(errs) > 0 {
		t.Errorf("unchanged rewrite rejected: %v", errs.ToAggregate())
	}
}

const basisBinding = `
apiVersion: compliance.erenius.io/v1alpha1
kind: ComplianceBinding
metadata: {name: b}
spec:
  profileRef: {name: baseline}
  namespaceSelector: {matchLabels: {env: prod}}
  mode: Audit
  assessment: {interval: 24h, maxEvidenceAge: 2h, collectionTimeout: 5m, retention: 2160h}
status:
  assessment:
    current:
      evidence: {completeness: Incomplete, expected: 0, attributable: 0, missing: 0, rejected: 0, unresolved: 0}
      outcomes: {pass: 0, fail: 0, error: 0, unknown: 0, skip: 0, notApplicable: 0, acceptedRisk: 0}
      evaluatedAt: "2026-12-16T10:00:00Z"
`

// add-reporting-current-status 1.1: status.assessment.current.basis has
// bounded enums and a bounded reason; a NoAssessment basis names no run;
// a watermark has exactly one ordering key shape; a recorded continuity
// gap has a start and is never restored before it starts (owner decision
// B, 2026-12-17).
func TestCurrentBasisValidation(t *testing.T) {
	v := crdtest.Load(t, "../../config/crd/bases")["ComplianceBinding"]
	ref := map[string]any{"name": "rep-manual-1", "uid": "uid-run-1"}
	with := func(basis map[string]any) map[string]any {
		o := obj(t, basisBinding)
		if basis != nil {
			o["status"].(map[string]any)["assessment"].(map[string]any)["current"].(map[string]any)["basis"] = basis
		}
		return o
	}
	closedMark := map[string]any{"run": ref, "closed": "2026-12-16T09:00:00Z", "started": "2026-12-16T08:55:00Z"}
	failedMark := map[string]any{"run": ref, "created": "2026-12-16T09:00:00Z"}
	for name, o := range map[string]map[string]any{
		"absent":        with(nil),
		"no assessment": with(map[string]any{"source": "LastAssessment", "state": "NoAssessment", "reason": "no full-binding run concluded"}),
		"usable": with(map[string]any{"source": "LastAssessment", "state": "Usable", "run": ref, "closed": "2026-12-16T09:00:00Z",
			"watermark": closedMark, "earliestExpiry": "2026-12-16T10:30:00Z"}),
		"changed": with(map[string]any{"source": "LastAssessment", "state": "Changed", "run": ref, "changedAt": "2026-12-16T09:30:00Z",
			"reason": strings.Repeat("r", 256), "watermark": closedMark}),
		"failed without closure": with(map[string]any{"source": "LastAssessment", "state": "Unusable", "run": ref, "watermark": failedMark}),
		"continuity lost, open": with(map[string]any{"source": "LastAssessment", "state": "Unknown", "run": ref, "watermark": closedMark,
			"continuityLost": map[string]any{"since": "2026-12-16T09:30:00Z"}}),
		"continuity lost, restored": with(map[string]any{"source": "LastAssessment", "state": "Unknown", "run": ref, "watermark": closedMark,
			"continuityLost": map[string]any{"since": "2026-12-16T09:30:00Z", "restored": "2026-12-16T09:30:00Z"}}),
		"continuity lost before any run": with(map[string]any{"source": "LastAssessment", "state": "NoAssessment",
			"continuityLost": map[string]any{"since": "2026-12-16T09:30:00Z", "restored": "2026-12-16T09:35:00Z"}}),
	} {
		if errs := v.Validate(o); len(errs) > 0 {
			t.Errorf("%s rejected: %v", name, errs.ToAggregate())
		}
	}
	for name, c := range map[string]struct {
		basis map[string]any
		want  string
	}{
		"unknown state":     {map[string]any{"source": "LastAssessment", "state": "Stale"}, "Unsupported value"},
		"unknown source":    {map[string]any{"source": "Continuous", "state": "Usable", "run": ref}, "Unsupported value"},
		"no source":         {map[string]any{"state": "Unknown"}, "Required value"},
		"no state":          {map[string]any{"source": "LastAssessment"}, "Required value"},
		"over-long reason":  {map[string]any{"source": "LastAssessment", "state": "Unknown", "reason": strings.Repeat("r", 257)}, "Too long"},
		"no assessment run": {map[string]any{"source": "LastAssessment", "state": "NoAssessment", "run": ref}, "names no run"},
		"no assessment watermark": {map[string]any{"source": "LastAssessment", "state": "NoAssessment", "watermark": failedMark},
			"names no run"},
		"closed without run": {map[string]any{"source": "LastAssessment", "state": "Unknown", "closed": "2026-12-16T09:00:00Z"}, "closed requires run"},
		"watermark both keys": {map[string]any{"source": "LastAssessment", "state": "Unknown", "run": ref,
			"watermark": map[string]any{"run": ref, "closed": "2026-12-16T09:00:00Z", "started": "2026-12-16T08:55:00Z", "created": "2026-12-16T08:50:00Z"}},
			"a closed run has closed and started"},
		"watermark no key": {map[string]any{"source": "LastAssessment", "state": "Unknown", "run": ref, "watermark": map[string]any{"run": ref}},
			"a closed run has closed and started"},
		"watermark closed no start": {map[string]any{"source": "LastAssessment", "state": "Unknown", "run": ref,
			"watermark": map[string]any{"run": ref, "closed": "2026-12-16T09:00:00Z"}}, "a closed run has closed and started"},
		"oversized run name": {map[string]any{"source": "LastAssessment", "state": "Unknown", "run": map[string]any{"name": strings.Repeat("a", 254), "uid": "u"}},
			"Too long"},
		"continuity restored before lost": {map[string]any{"source": "LastAssessment", "state": "Unknown",
			"continuityLost": map[string]any{"since": "2026-12-16T09:30:00Z", "restored": "2026-12-16T09:29:59Z"}}, "restored is not before since"},
		"continuity lost without since": {map[string]any{"source": "LastAssessment", "state": "Unknown",
			"continuityLost": map[string]any{"restored": "2026-12-16T09:30:00Z"}}, "Required value"},
		"continuity lost not a time": {map[string]any{"source": "LastAssessment", "state": "Unknown",
			"continuityLost": map[string]any{"since": "yesterday"}}, "since"},
	} {
		errs := v.Validate(with(c.basis))
		if len(errs) == 0 || !strings.Contains(errs.ToAggregate().Error(), c.want) {
			t.Errorf("%s: want %q, got %v", name, c.want, errs.ToAggregate())
		}
	}
}

// add-reporting-current-status 1.1: objects written without the new
// fields validate and round-trip unchanged, through the schema (pruning
// and defaulting) and through the Go types.
func TestObjectsWithoutApplicabilityOrBasisRoundTrip(t *testing.T) {
	crds := crdtest.Load(t, "../../config/crd/bases")
	run := runWithIntent(t, nil)
	run["status"] = map[string]any{"phase": "Completed", "bindingConfiguration": "generation-1/epoch-1",
		"binding": map[string]any{"name": "baseline-audit", "uid": "uid-b"},
		"window":  map[string]any{"started": "2026-12-16T08:55:00Z", "closed": "2026-12-16T09:00:00Z"}}
	for kind, o := range map[string]map[string]any{"AssessmentRun": run, "ComplianceBinding": obj(t, basisBinding)} {
		want := normalize(t, o)
		if errs := crds[kind].Validate(o); len(errs) > 0 {
			t.Fatalf("%s rejected: %v", kind, errs.ToAggregate())
		}
		if !reflect.DeepEqual(normalize(t, o), want) {
			t.Errorf("%s changed by the schema:\n got %v\nwant %v", kind, o, want)
		}
		var typed runtime.Object = &v1alpha1.AssessmentRun{}
		if kind == "ComplianceBinding" {
			typed = &v1alpha1.ComplianceBinding{}
		}
		raw, err := json.Marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, typed); err != nil {
			t.Fatal(err)
		}
		again, err := json.Marshal(typed)
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(again, &got); err != nil {
			t.Fatal(err)
		}
		delete(got["metadata"].(map[string]any), "creationTimestamp")
		if !reflect.DeepEqual(normalize(t, got), normalize(t, want)) {
			t.Errorf("%s does not round-trip through the Go types:\n got %s\nwant %s", kind, again, raw)
		}
		if strings.Contains(string(again), `"applicability"`) || strings.Contains(string(again), `"basis"`) {
			t.Errorf("%s gained a new field: %s", kind, again)
		}
	}
}

// normalize is o through JSON, so numbers compare equal across decoders.
func normalize(t *testing.T, o map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
