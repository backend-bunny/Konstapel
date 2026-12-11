package stack_test

// Release fixtures for reporting-only content (add-policy-bundle-distribution
// 6.6), validated with the test-only reporting provider. Its fixtures in
// internal/provider/reporttest/testdata/release-fixtures are synthetic: they
// exercise the evaluator and the freeze gate, and prove nothing about a real
// producer's reports. They live in this leaf test package so that publish
// and reportfixture tests do not import the test-only provider.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/bundle/publish"
	"github.com/backend-bunny/Konstapel/internal/bundle/reportfixture"
	"github.com/backend-bunny/Konstapel/internal/bundle/stack"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest"
	"github.com/backend-bunny/Konstapel/internal/publication"
)

var fixtureCases = []string{"attribution", "complete", "incomplete-missing", "provenance"}

// reportingFixtures reads the synthetic fixtures as payload test files.
func reportingFixtures(t *testing.T, cases ...string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, c := range cases {
		b, err := os.ReadFile(filepath.Join(stack.RepoRoot, "internal", "provider", "reporttest", "testdata", "release-fixtures", c, reportfixture.FileName))
		if err != nil {
			t.Fatal(err)
		}
		out["tests/"+c+"/"+reportfixture.FileName] = b
	}
	return out
}

func reportingLayout(t *testing.T, o bundletest.ReportingOptions) string {
	t.Helper()
	if o.Contract == "" {
		o.Contract = reporttest.Contract
	}
	api, kind, _ := strings.Cut(strings.TrimPrefix(reporttest.CheckKind, "reporttest.konstapel.io/"), "/")
	o.APIVersion, o.Kind = "reporttest.konstapel.io/"+api, kind
	a, err := bundletest.Reporting(stack.RepoRoot, o)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "oci")
	if err := bundle.WriteLayout(dir, a); err != nil {
		t.Fatal(err)
	}
	return dir
}

func evaluators(t *testing.T, evs ...reportfixture.Evaluator) *reportfixture.Set {
	t.Helper()
	s, err := reportfixture.NewSet(evs...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// testFreeze is a freeze that explicitly allows the test-only evaluator.
func testFreeze(t *testing.T) publish.FreezeInput {
	return publish.FreezeInput{
		DefinitionSHA256: strings.Repeat("ab", 32),
		Tools:            []publish.Tool{{Name: "go", Version: "go1.27.3"}},
		Evaluators:       evaluators(t, reporttest.FixtureEvaluator{}),
		AllowTestOnly:    true,
	}
}

func TestFreezeRunsReportingFixturesThroughTheirEvaluator(t *testing.T) {
	dir := reportingLayout(t, bundletest.ReportingOptions{Fixtures: reportingFixtures(t, fixtureCases...)})
	f, err := publish.Freeze(context.Background(), dir, testFreeze(t))
	if err != nil {
		t.Fatal(err)
	}
	rec := f.Record
	id := reporttest.FixtureEvaluator{}.Identity()
	evaluator := publish.Tool{Name: id.Name, Version: id.Version}
	if rec.Tests.Runner != id.Name || rec.Tests.Result != publish.TestsPassed || len(rec.Tests.Files) != len(fixtureCases) {
		t.Fatalf("tests %+v", rec.Tests)
	}
	if rec.Reporting == nil || rec.Reporting.Contract != reporttest.Contract || rec.Reporting.Evaluator != evaluator || !rec.Reporting.TestOnly {
		t.Fatalf("reporting %+v", rec.Reporting)
	}
	if len(rec.Tools) != 2 || rec.Tools[0].Name != "go" || rec.Tools[1] != evaluator {
		t.Fatalf("tools %+v", rec.Tools)
	}
	// Each result is bound to its fixture's payload digest and records the
	// completeness and outcomes the evaluator returned.
	want := map[string]struct {
		completeness       publication.Completeness
		pass, fail, issues int
	}{
		"attribution":        {publication.Incomplete, 0, 0, 3},
		"complete":           {publication.Complete, 1, 1, 0},
		"incomplete-missing": {publication.Incomplete, 1, 0, 1},
		"provenance":         {publication.Incomplete, 0, 1, 3},
	}
	for i, r := range rec.Reporting.Results {
		c := strings.Split(r.Path, "/")[1]
		w := want[c]
		file := rec.Tests.Files[i]
		if r.Path != file.Path || r.SHA256 != file.SHA256 || r.Evidence.Completeness != w.completeness ||
			r.Outcomes.Pass != w.pass || r.Outcomes.Fail != w.fail || r.Evidence.Expected-r.Evidence.Attributable != w.issues {
			t.Errorf("%s: result %+v, want %+v", c, r, w)
		}
	}
	// The record is bound to the frozen bytes: Load accepts it unchanged.
	g, err := publish.Load(dir)
	if err != nil || string(g.RecordJSON) != string(f.RecordJSON) {
		t.Fatalf("load: %v", err)
	}
	// Deterministic: the same inputs give the same record bytes.
	dir2 := reportingLayout(t, bundletest.ReportingOptions{Fixtures: reportingFixtures(t, fixtureCases...)})
	h, err := publish.Freeze(context.Background(), dir2, testFreeze(t))
	if err != nil || string(h.RecordJSON) != string(f.RecordJSON) {
		t.Fatalf("second freeze: %v", err)
	}
}

// A test-only evaluator never validates a real release: freeze refuses it
// unless explicitly allowed, and a test-only record is refused by every
// release step after freeze.
func TestTestOnlyEvaluatorNeverValidatesARelease(t *testing.T) {
	fixtures := reportingFixtures(t, fixtureCases...)
	in := testFreeze(t)
	in.AllowTestOnly = false
	dir := reportingLayout(t, bundletest.ReportingOptions{Fixtures: fixtures})
	if _, err := publish.Freeze(context.Background(), dir, in); !errors.Is(err, publish.ErrFrozenInputs) || !strings.Contains(err.Error(), "test-only") {
		t.Fatalf("freeze without AllowTestOnly: %v", err)
	}
	noRecord(t, dir)

	f, err := publish.Freeze(context.Background(), dir, testFreeze(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Record.CheckReleasable(); !errors.Is(err, publish.ErrFrozenInputs) {
		t.Fatalf("releasable: %v", err)
	}
	if _, err := publish.Publish(context.Background(), f, publish.Target{}); !errors.Is(err, publish.ErrFrozenInputs) || !strings.Contains(err.Error(), "test-only") {
		t.Fatalf("publish: %v", err)
	}
	if _, err := publish.BuildProvenance(f.Record, publish.ProvenanceInput{}); err == nil || !strings.Contains(err.Error(), "test-only") {
		t.Fatalf("provenance: %v", err)
	}
	// bundlerelease additionally requires the recorded evaluator to be one
	// it supports (cmd/bundlerelease), so clearing the mark does not help.
	if !f.Record.Reporting.TestOnly {
		t.Fatal("test-only evaluator produced an unmarked record")
	}
}

type fakeEvaluator struct {
	contract string
	testOnly bool
	eval     func(json.RawMessage, time.Time) (reportfixture.Evaluation, error)
}

func (f fakeEvaluator) Contract() string { return f.contract }
func (f fakeEvaluator) Identity() reportfixture.Identity {
	return reportfixture.Identity{Name: "fake-evaluator", Version: "1"}
}
func (f fakeEvaluator) TestOnly() bool { return f.testOnly }
func (f fakeEvaluator) Evaluate(raw json.RawMessage, at time.Time) (reportfixture.Evaluation, error) {
	return f.eval(raw, at)
}

// echo returns each fixture's expected observations: an evaluator that
// accepts anything, to prove that only the contract's own one is used.
func echo(raw json.RawMessage, _ time.Time) (reportfixture.Evaluation, error) {
	var in reporttest.Input
	if err := json.Unmarshal(raw, &in); err != nil {
		return reportfixture.Evaluation{}, err
	}
	var ev reportfixture.Evaluation
	for _, s := range in.Subjects {
		for _, c := range in.Checks {
			ev.Observations = append(ev.Observations, reportfixture.Observation{Subject: s.NamespaceUID + "/" + s.WorkloadUID + "/" + s.Container, Check: c, State: reportfixture.Missing})
		}
	}
	return ev, nil
}

func rewrite(t *testing.T, fixtures map[string][]byte, c string, edit func(string) string) map[string][]byte {
	t.Helper()
	p := "tests/" + c + "/" + reportfixture.FileName
	s := string(fixtures[p])
	e := edit(s)
	if e == s {
		t.Fatalf("edit of %s changed nothing", p)
	}
	out := map[string][]byte{}
	for k, v := range fixtures {
		out[k] = v
	}
	out[p] = []byte(e)
	return out
}

func noRecord(t *testing.T, dir string) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(dir, publish.RecordFile)); !os.IsNotExist(err) {
		t.Fatalf("a record was written: %v", err)
	}
}

func TestFreezeRefusesUntrustworthyReportingFixtures(t *testing.T) {
	all := reportingFixtures(t, fixtureCases...)
	other := fakeEvaluator{contract: "other-provider/v1", eval: echo}
	nondeterministic := 0
	for _, tc := range []struct {
		name string
		opts bundletest.ReportingOptions
		in   func(*publish.FreezeInput)
		want string
	}{
		{name: "no evaluator is supported", in: func(in *publish.FreezeInput) { in.Evaluators = nil }, want: "no supported reporting fixture evaluator"},
		{name: "no fallback to another contract's evaluator", in: func(in *publish.FreezeInput) { in.Evaluators = evaluators(t, other) }, want: "no supported reporting fixture evaluator"},
		{name: "another version of the contract", opts: bundletest.ReportingOptions{Contract: "konstapel-reporttest/v2"}, want: "no supported reporting fixture evaluator"},
		{name: "kyverno runner is never used", in: func(in *publish.FreezeInput) { in.Evaluators = nil; in.Runner = publish.Kyverno{Path: "/bin/true"} }, want: "no supported reporting fixture evaluator"},
		{name: "no fixtures", opts: bundletest.ReportingOptions{Fixtures: map[string][]byte{}}, want: "no reporting fixtures"},
		{name: "a test file nothing would run", opts: bundletest.ReportingOptions{Fixtures: nil}, want: "is not a reporting fixture"},
		{name: "a kyverno fixture", opts: bundletest.ReportingOptions{Fixtures: map[string][]byte{"tests/k/" + publish.FixtureFile: []byte("name: k\n")}}, want: "is not a reporting fixture"},
		{name: "only complete evidence", opts: bundletest.ReportingOptions{Fixtures: reportingFixtures(t, "complete")}, want: "no fixture expecting incomplete evidence"},
		{name: "only incomplete evidence", opts: bundletest.ReportingOptions{Fixtures: reportingFixtures(t, "attribution", "provenance")}, want: "no fixture expecting passing"},
		{name: "a check without fixtures", opts: bundletest.ReportingOptions{Checks: []bundletest.ReportingCheck{{Name: "image-posture-current"}, {Name: "image-signed"}}}, want: `check "image-signed" has no fixture`},
		{name: "a check the bundle does not declare", opts: bundletest.ReportingOptions{Checks: []bundletest.ReportingCheck{{Name: "image-signed"}}}, want: `observes check "image-posture-current"`},
		{name: "mismatched outcome", opts: bundletest.ReportingOptions{Fixtures: rewrite(t, all, "complete", func(s string) string {
			return strings.Replace(s, `"outcome": "fail"`, `"outcome": "pass"`, 1)
		})}, want: "do not summarize"},
		{name: "mismatched observation and summary", opts: bundletest.ReportingOptions{Fixtures: rewrite(t, all, "incomplete-missing", func(s string) string {
			return strings.Replace(s, `"state": "Missing"`, `"state": "Rejected"`, 1)
		})}, want: "do not summarize"},
		{name: "consistent but wrong expectation", opts: bundletest.ReportingOptions{Fixtures: rewrite(t, all, "provenance", func(s string) string {
			return strings.Replace(s, `"maxEvidenceAge": "24h"`, `"maxEvidenceAge": "23h"`, 1)
		})}, want: "differs from the expected result"},
		{name: "incompatible input", opts: bundletest.ReportingOptions{Fixtures: rewrite(t, all, "complete", func(s string) string {
			return strings.Replace(s, `"payloadVersion": 1`, `"payloadVersion": 2`, 1)
		})}, want: "incompatible input"},
		{name: "unknown input field", opts: bundletest.ReportingOptions{Fixtures: rewrite(t, all, "complete", func(s string) string {
			return strings.Replace(s, `"payloadVersion": 1`, `"payloadVersion": 1, "endpoint": "https://scanner.example"`, 1)
		})}, want: "incompatible input"},
		{name: "a command in the fixture", opts: bundletest.ReportingOptions{Fixtures: rewrite(t, all, "complete", func(s string) string {
			return strings.Replace(s, `"format":`, `"command": ["sh", "-c", "true"], "format":`, 1)
		})}, want: "unknown field"},
		{name: "a fixture for another contract", opts: bundletest.ReportingOptions{Fixtures: rewrite(t, all, "complete", func(s string) string {
			return strings.Replace(s, `"contract": "konstapel-reporttest/v1"`, `"contract": "other-provider/v1"`, 1)
		})}, want: "fixture is for other-provider/v1"},
		{name: "an unpinned fixture contract", opts: bundletest.ReportingOptions{Fixtures: rewrite(t, all, "complete", func(s string) string {
			return strings.Replace(s, `"contract": "konstapel-reporttest/v1"`, `"contract": "konstapel-reporttest"`, 1)
		})}, want: "not a pinned"},
		{name: "another fixture format", opts: bundletest.ReportingOptions{Fixtures: rewrite(t, all, "complete", func(s string) string {
			return strings.Replace(s, "reporting-fixture/v1", "reporting-fixture/v2", 1)
		})}, want: "fixture format"},
		{name: "no evaluation time", opts: bundletest.ReportingOptions{Fixtures: rewrite(t, all, "complete", func(s string) string {
			return strings.Replace(s, `"evaluationTime": "2026-12-01T12:00:00Z",`, ``, 1)
		})}, want: "no explicit evaluationTime"},
		{name: "a nondeterministic evaluator", in: func(in *publish.FreezeInput) {
			e := reporttest.FixtureEvaluator{}
			in.Evaluators = evaluators(t, fakeEvaluator{contract: reporttest.Contract, testOnly: true, eval: func(raw json.RawMessage, at time.Time) (reportfixture.Evaluation, error) {
				nondeterministic++
				return e.Evaluate(raw, at.Add(time.Duration(nondeterministic%2)*time.Hour))
			}})
		}, want: "not deterministic"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := tc.opts
			if o.Fixtures == nil && tc.name != "a test file nothing would run" {
				o.Fixtures = all
			}
			dir := reportingLayout(t, o)
			in := testFreeze(t)
			if tc.in != nil {
				tc.in(&in)
			}
			_, err := publish.Freeze(context.Background(), dir, in)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("freeze error %v, want %q", err, tc.want)
			}
			noRecord(t, dir)
		})
	}
}

// Record binding: a reporting record is accepted only for its own bundle's
// contract and fixtures, with its evaluator recorded as runner and tool.
func TestLoadRejectsUnboundReportingRecords(t *testing.T) {
	fixtures := reportingFixtures(t, fixtureCases...)
	dir := reportingLayout(t, bundletest.ReportingOptions{Fixtures: fixtures})
	good, err := publish.Freeze(context.Background(), dir, testFreeze(t))
	if err != nil {
		t.Fatal(err)
	}
	clone := func() publish.Record {
		r := good.Record
		rp := *r.Reporting
		rp.Results = append([]publish.FixtureResult(nil), rp.Results...)
		r.Reporting = &rp
		r.Tools = append([]publish.Tool(nil), r.Tools...)
		return r
	}
	for _, tc := range []struct {
		name string
		edit func(*publish.Record)
	}{
		{"no reporting results", func(r *publish.Record) { r.Reporting = nil }},
		{"another contract", func(r *publish.Record) { r.Reporting.Contract = "other-provider/v1" }},
		{"the engine contract", func(r *publish.Record) { r.Reporting.Contract = bundle.EngineContract }},
		{"evaluator not the runner", func(r *publish.Record) { r.Tests.Runner = "kyverno test --require-tests" }},
		{"evaluator not a tool", func(r *publish.Record) { r.Tools = r.Tools[:1] }},
		{"a result missing", func(r *publish.Record) { r.Reporting.Results = r.Reporting.Results[1:] }},
		{"a result for another file", func(r *publish.Record) { r.Reporting.Results[0].SHA256 = strings.Repeat("0", 64) }},
		{"an inconsistent summary", func(r *publish.Record) { r.Reporting.Results[0].Evidence.Completeness = publication.Complete }},
		{"outcomes not counting attributable evidence", func(r *publish.Record) { r.Reporting.Results[1].Outcomes.Pass++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := clone()
			tc.edit(&r)
			d := reportingLayout(t, bundletest.ReportingOptions{Fixtures: fixtures})
			if err := os.WriteFile(filepath.Join(d, publish.RecordFile), r.Canonical(), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := publish.Load(d); !errors.Is(err, publish.ErrFrozenInputs) {
				t.Fatalf("load: %v", err)
			}
		})
	}
}
