package main

import (
	"errors"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle/publish"
	"github.com/backend-bunny/Konstapel/internal/bundle/reportfixture"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest"
)

// No reporting-only contract is supported for release yet
// (add-policy-bundle-distribution 6.6): freeze refuses every reporting-only
// bundle, Trivy's included, and the test-only provider's contract can never
// validate a release.
func TestReleaseSupportsNoReportingContractYet(t *testing.T) {
	s := releaseEvaluators()
	if got := s.Contracts(); len(got) != 0 {
		t.Fatalf("release evaluators %v; adding one needs its evaluator, fixtures and an owner decision", got)
	}
	for _, c := range []string{reporttest.Contract, "konstapel-trivy/v1"} {
		if _, err := s.Lookup(c); !errors.Is(err, reportfixture.ErrUnsupported) {
			t.Errorf("%s: %v", c, err)
		}
	}
}

func TestReleaseRefusesRecordsOfUnsupportedOrTestOnlyEvaluators(t *testing.T) {
	id := reporttest.FixtureEvaluator{}.Identity()
	rec := func(testOnly bool, version string) publish.Record {
		var r publish.Record
		r.Reporting = &publish.Reporting{Contract: reporttest.Contract, Evaluator: publish.Tool{Name: id.Name, Version: version}, TestOnly: testOnly}
		return r
	}
	withTest, err := reportfixture.NewSet(reporttest.FixtureEvaluator{})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		rec publish.Record
		set *reportfixture.Set
	}{
		"marked test-only":                     {rec(true, id.Version), withTest},
		"mark removed, contract unsupported":   {rec(false, id.Version), releaseEvaluators()},
		"mark removed, evaluator is test-only": {rec(false, id.Version), withTest},
		"another evaluator version":            {rec(false, "2"), withTest},
	} {
		if err := checkReleaseRecord(tc.rec, tc.set); !errors.Is(err, publish.ErrFrozenInputs) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := checkReleaseRecord(publish.Record{}, releaseEvaluators()); err != nil {
		t.Errorf("engine record: %v", err)
	}
}
