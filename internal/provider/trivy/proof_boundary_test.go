package trivy_test

// The boundary of Trivy's payload version 1 conformance declaration (owner
// decisions O1 and O4, 2026-12-15): payload version 1 declares no
// attributable outcome only because no production-valid version 1 input
// carries a proven evaluation time. These tests pin that a payload that
// tries to carry one is refused by the production decoder, by the
// production evaluator and at the capture boundary of replay, and that no
// production-valid input gives an attributable observation even when its
// evidence would be fresh. internal/controller
// (TestTrivyPackageCarriesNoEvaluationTimeProof) pins the same for stored
// packages through storage validation and offline replay.

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
)

// proofEdits are crafted payload version 1 documents that state an
// evaluation or scan time beside the fields the payload defines.
var proofEdits = map[string]func(object){
	"payload proof member": func(o object) { o["provenEvaluationTime"] = "2026-12-15T10:00:00Z" },
	"payload proof list": func(o object) {
		o["evaluationTimeProof"] = []any{object{"report": "x", "time": "2026-12-15T10:00:00Z"}}
	},
	"report proof member": func(o object) { at(o, "reports", 0)["evaluationTime"] = "2026-12-15T10:00:00Z" },
	"provenance proof member": func(o object) {
		at(o, "reports", 0, "provenance")["provenEvaluationTime"] = "2026-12-15T10:00:00Z"
	},
	"scan time known": func(o object) {
		at(o, "reports", 0, "provenance")["scanTime"] = object{"state": "Known", "reason": "", "time": "2026-12-15T10:00:00Z"}
	},
	"scan time member": func(o object) { at(o, "reports", 0, "provenance", "scanTime")["time"] = "2026-12-15T10:00:00Z" },
	"scan time stated known": func(o object) {
		at(o, "reports", 0, "provenance", "scanTime")["state"] = "Known"
	},
}

// proofInput is a production-valid payload version 1 evaluation input
// over the real 1.1 rollout with operator-written reports, one minute
// after the operator processed them: as fresh as version 1 evidence can be.
func proofInput(t *testing.T) provider.ReportingInput {
	t.Helper()
	p := rolloutPhase(t)
	inv := freeze(t, p)
	payload := payloadOf(t, inv, scopeOf(p), map[string][]object{"fixtures": operatorWritten(t, rawReports(t, "vulnerabilityreports.json"))}, nil)
	var processed time.Time
	for _, r := range rawReports(t, "vulnerabilityreports.json") {
		if ts, _ := time.Parse(time.RFC3339, str(t, r, "report", "updateTimestamp")); ts.After(processed) {
			processed = ts
		}
	}
	return inputOf(t, inv, payload, processed.Add(time.Minute), "Low")
}

func TestPayloadVersion1CarriesNoEvaluationTimeProof(t *testing.T) {
	in := proofInput(t)
	reg, err := conformanceRegistry()
	if err != nil {
		t.Fatal(err)
	}

	// The unmodified input is production-valid at every threshold and
	// gives no attributable observation and no outcome, although its
	// reports are one minute old and hold Critical findings.
	if _, err := trivy.DecodePayload(trivy.CaptureVersion, in.Payload); err != nil {
		t.Fatal(err)
	}
	env, err := collector.EncodeEnvelope(conformanceHeader(), in.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := trivy.ReadCapture(env, reg); err != nil {
		t.Fatal(err)
	}
	for _, threshold := range []string{"Low", "Medium", "High", "Critical"} {
		x := in
		x.Checks = append([]provider.ReportingCheck(nil), in.Checks...)
		x.Checks[1].Parameters = json.RawMessage(`{"minimumSeverity":"` + threshold + `"}`)
		ev, err := trivy.Reporting{}.Evaluate(x)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range ev.Observations {
			if o.State == string(collector.Attributable) || o.Outcome != "" || o.Evaluated != nil {
				t.Errorf("%s: %s/%s is %s %q", threshold, o.Subject, o.Check, o.State, o.Outcome)
			}
		}
	}

	// Evaluator logic only, never v1 conformance evidence: the same input
	// with the test-only synthetic proof fails exposure, so the input
	// differs from an attributable one by the proof alone, which no
	// production path supplies.
	ev, err := trivy.EvaluateWithProvenEvaluationTimes(in, provenAtProcessing)
	if err != nil {
		t.Fatal(err)
	}
	failed := 0
	for _, o := range ev.Observations {
		if o.Outcome == "fail" {
			failed++
		}
	}
	if failed == 0 {
		t.Fatal("the synthetic proof gives no failure; the input does not pin the boundary")
	}

	for name, edit := range proofEdits {
		t.Run(name, func(t *testing.T) {
			var o object
			if err := json.Unmarshal(in.Payload, &o); err != nil {
				t.Fatal(err)
			}
			edit(o)
			payload, err := json.Marshal(o)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := trivy.DecodePayload(trivy.CaptureVersion, payload); err == nil {
				t.Error("the decoder accepts the proof")
			}
			x := in
			x.Payload = payload
			if ev, err := (trivy.Reporting{}).Evaluate(x); err == nil {
				t.Errorf("the production evaluator accepts the proof: %+v", ev)
			}
			if err := (trivy.Reporting{}).CheckPackageConsistency(x); err == nil {
				t.Error("package consistency validation accepts the proof")
			}
			env, err := collector.EncodeEnvelope(conformanceHeader(), payload)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := trivy.ReadCapture(env, reg); !errors.Is(err, collector.ErrUnsupportedCapture) {
				t.Errorf("the capture boundary of replay: %v", err)
			}
		})
	}
}
