package trivy_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
)

// Owner decision O3 (2026-12-16): payload version 1 freezes the
// evidence-age reference time, freshnessAssessedAt, once, equal to the
// provider record's evaluatedAt. Its canonical form is RFC 3339 in UTC with
// exactly nine fractional digits; the copies agree when they name the
// same instant to the nanosecond. It records when freshness was assessed,
// not when Trivy scanned, and it is package consistency, not
// authenticity.

// The decoder accepts only the canonical form and refuses a missing, zero
// or ambiguous value.
func TestFreshnessAssessedAtIsCanonical(t *testing.T) {
	payload := encode(t, mixedCollectionOnly(t))
	if p, err := trivy.DecodePayload(trivy.CaptureVersion, payload); err != nil || p.FreshnessAssessedAt != "2026-12-15T12:00:00.000000000Z" {
		t.Fatalf("canonical %q: %v", p.FreshnessAssessedAt, err)
	}
	ns := time.Date(2026, 12, 15, 12, 0, 0, 123456789, time.FixedZone("CET", 3600))
	if got := trivy.FormatReferenceTime(ns); got != "2026-12-15T11:00:00.123456789Z" {
		t.Fatalf("FormatReferenceTime %s", got)
	}
	if p, err := trivy.DecodePayload(trivy.CaptureVersion, mustAssessedAt(t, payload, ns)); err != nil {
		t.Fatal(err)
	} else if at, err := p.AssessedAt(); err != nil || !at.Equal(ns) {
		t.Fatalf("the nanosecond instant is not kept: %s %v", at, err)
	}
	for name, v := range map[string]any{
		"absent":             nil,
		"empty":              "",
		"zero time":          "0001-01-01T00:00:00.000000000Z",
		"seconds only":       "2026-12-15T12:00:00Z",
		"three digits":       "2026-12-15T12:00:00.000Z",
		"ten digits":         "2026-12-15T12:00:00.0000000000Z",
		"an offset":          "2026-12-15T13:00:00.000000000+01:00",
		"a zero offset":      "2026-12-15T12:00:00.000000000+00:00",
		"lowercase z":        "2026-12-15T12:00:00.000000000z",
		"a space separator":  "2026-12-15 12:00:00.000000000Z",
		"not a time":         "yesterday",
		"a number":           1797336000,
		"an invalid instant": "2026-02-30T12:00:00.000000000Z",
	} {
		t.Run(name, func(t *testing.T) {
			raw := mutate(t, payload, func(o object) {
				if v == nil {
					delete(o, "freshnessAssessedAt")
				} else {
					o["freshnessAssessedAt"] = v
				}
			})
			if _, err := trivy.DecodePayload(trivy.CaptureVersion, raw); err == nil {
				t.Fatal("the decoder accepted it")
			}
		})
	}
}

// The payload's copy and the record's evaluatedAt (ReportingInput.At) must
// be the same instant to the nanosecond. Package consistency validation
// and Evaluate refuse a missing or different value in either copy, and
// accept the same instant in another zone. A consistent change of both
// copies is accepted: only a signature or receipt detects it.
func TestFreshnessAssessedAtCopiesMustAgree(t *testing.T) {
	in := shopInput(t, evalAt, "", report("shop", "replicaset-web-1-app", "app", digestApp), report("shop", "replicaset-web-1-init", "init", digestInit))
	if err := (trivy.Reporting{}).CheckPackageConsistency(in); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(in *provider.ReportingInput){
		"the record one nanosecond later": func(in *provider.ReportingInput) { in.At = in.At.Add(time.Nanosecond) },
		"the record one second earlier":   func(in *provider.ReportingInput) { in.At = in.At.Add(-time.Second) },
		"the record has none":             func(in *provider.ReportingInput) { in.At = time.Time{} },
		"the payload one nanosecond later": func(in *provider.ReportingInput) {
			in.Payload = mustAssessedAt(t, in.Payload, in.At.Add(time.Nanosecond))
		},
		"the payload has none": func(in *provider.ReportingInput) {
			in.Payload = mutate(t, in.Payload, func(o object) { delete(o, "freshnessAssessedAt") })
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := in
			edit(&x)
			if err := (trivy.Reporting{}).CheckPackageConsistency(x); err == nil {
				t.Error("package consistency validation accepts it")
			}
			if _, err := trivy.Evaluate(x); err == nil {
				t.Error("Evaluate accepts it")
			}
		})
	}
	zoned := in
	zoned.At = in.At.In(time.FixedZone("CET", 3600))
	if err := (trivy.Reporting{}).CheckPackageConsistency(zoned); err != nil {
		t.Fatalf("the same instant in another zone: %v", err)
	}
	both := closedAt(t, in, in.At.Add(time.Hour))
	if err := (trivy.Reporting{}).CheckPackageConsistency(both); err != nil {
		t.Fatalf("a consistent change of both copies is consistent (only a signature detects it): %v", err)
	}
}

// Freshness is decided at the frozen reference time with the frozen
// maxEvidenceAge, at nanosecond precision: a report exactly maxEvidenceAge
// old at freshnessAssessedAt is not stale, and one nanosecond more makes
// it stale. The same package gives the same answer at any later wall-clock
// time, because nothing but the frozen time is read.
func TestFreshnessBoundaryUsesTheFrozenReferenceTime(t *testing.T) {
	in := shopInput(t, evalAt, "", report("shop", "replicaset-web-1-app", "app", digestApp), report("shop", "replicaset-web-1-init", "init", digestInit))
	// The reports were processed one hour before evalAt; the frozen age
	// is two hours.
	boundary := evalAt.Add(time.Hour)
	at := closedAt(t, in, boundary)
	if o := observe(t, at)["shop-pod/coverage"]; o.State != string(collector.Unresolved) || strings.Contains(reasonLine(o, "app"), trivy.ReasonOlderThanMaxEvidenceAge) {
		t.Fatalf("exactly maxEvidenceAge old: %+v", o)
	}
	past := closedAt(t, in, boundary.Add(time.Nanosecond))
	if o := observe(t, past)["shop-pod/coverage"]; o.State != string(collector.Rejected) || !strings.Contains(reasonLine(o, "app"), trivy.ReasonOlderThanMaxEvidenceAge) {
		t.Fatalf("one nanosecond past maxEvidenceAge: %+v", o)
	}
	// Evaluate has no other time input: the package evaluates as at its
	// closure whenever it is replayed (the replay after the wall clock
	// advanced is TestTrivyReplayAfterTheClockAdvances in
	// internal/controller).
	first, err := trivy.Evaluate(at)
	if err != nil {
		t.Fatal(err)
	}
	again, err := trivy.Evaluate(at)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(first)
	b, _ := json.Marshal(again)
	if string(a) != string(b) {
		t.Fatal("the same frozen package evaluates differently")
	}
}

// The reference time does not bypass open point O1: a production-valid
// payload version 1 with its reference time yields no attributable
// observation and no outcome at any threshold, also when its reports are
// fresh by that time. TestPayloadVersion1CarriesNoEvaluationTimeProof
// covers the crafted proof members.
func TestFreshnessAssessedAtIsNoProofOfScanTime(t *testing.T) {
	in := proofInput(t)
	p, err := trivy.DecodePayload(trivy.CaptureVersion, in.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if at, err := p.AssessedAt(); err != nil || !at.Equal(in.At) {
		t.Fatalf("the proof input does not freeze its reference time: %s %v", p.FreshnessAssessedAt, err)
	}
	for _, threshold := range []string{"Low", "Medium", "High", "Critical"} {
		x := in
		x.Checks = append([]provider.ReportingCheck(nil), in.Checks...)
		x.Checks[1].Parameters = json.RawMessage(`{"minimumSeverity":"` + threshold + `"}`)
		ev, err := trivy.Evaluate(x)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range ev.Observations {
			if o.State == string(collector.Attributable) || o.Outcome != "" || o.Evaluated != nil {
				t.Errorf("%s: %s/%s is %s %q", threshold, o.Subject, o.Check, o.State, o.Outcome)
			}
		}
	}
	// A report cannot carry it, and it is no scan time.
	for name, edit := range map[string]func(object){
		"on a report":      func(o object) { at(o, "reports", 0)["freshnessAssessedAt"] = p.FreshnessAssessedAt },
		"as the scan time": func(o object) { at(o, "reports", 0, "provenance", "scanTime")["time"] = p.FreshnessAssessedAt },
		"as a known scan time": func(o object) {
			at(o, "reports", 0, "provenance")["scanTime"] = object{"state": "Known", "reason": "", "time": p.FreshnessAssessedAt}
		},
	} {
		t.Run(name, func(t *testing.T) {
			raw := mutate(t, in.Payload, edit)
			if _, err := trivy.DecodePayload(trivy.CaptureVersion, raw); err == nil {
				t.Error("the decoder accepts it")
			}
		})
	}
}

// mixedCollectionOnly is the collection of the golden.
func mixedCollectionOnly(t *testing.T) trivy.Collection {
	t.Helper()
	_, c, _ := mixedCollection(t, mixedReports())
	return c
}
