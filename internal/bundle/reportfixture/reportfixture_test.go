package reportfixture_test

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/bundle/reportfixture"
)

// The fixtures are the test-only provider's; reading them as files keeps
// this package's tests independent of that provider (its own tests run them
// through its evaluator).
const fixtures = "../../provider/reporttest/testdata/release-fixtures/"

const contract = "konstapel-reporttest/v1"

// echo evaluates to whatever eval returns, for any input.
type echo struct {
	contract string
	eval     func() reportfixture.Evaluation
}

func (e echo) Contract() string               { return e.contract }
func (echo) Identity() reportfixture.Identity { return okID }
func (echo) TestOnly() bool                   { return true }
func (e echo) Evaluate(json.RawMessage, time.Time) (reportfixture.Evaluation, error) {
	return e.eval(), nil
}

type fake struct {
	contract string
	id       reportfixture.Identity
}

func (f fake) Contract() string                 { return f.contract }
func (f fake) Identity() reportfixture.Identity { return f.id }
func (fake) TestOnly() bool                     { return false }
func (fake) Evaluate(json.RawMessage, time.Time) (reportfixture.Evaluation, error) {
	return reportfixture.Evaluation{}, nil
}

var okID = reportfixture.Identity{Name: "fake-evaluator", Version: "1"}

// Contracts are pinned and exact: no unpinned contract, no duplicate, no
// other version and no default.
func TestSetSupportsOnlyExactPinnedContracts(t *testing.T) {
	for name, evs := range map[string][]reportfixture.Evaluator{
		"unpinned":      {fake{"fake", okID}},
		"major only":    {fake{"fake/1", okID}},
		"duplicate":     {fake{"fake/v1", okID}, fake{"fake/v1", okID}},
		"no identity":   {fake{"fake/v1", reportfixture.Identity{}}},
		"spaced name":   {fake{"fake/v1", reportfixture.Identity{Name: "fake evaluator", Version: "1"}}},
		"nil evaluator": {nil},
	} {
		if _, err := reportfixture.NewSet(evs...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	s, err := reportfixture.NewSet(fake{"fake/v1", okID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Lookup("fake/v1"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"fake", "fake/v2", "fake/v10", "other/v1", ""} {
		if _, err := s.Lookup(c); !errors.Is(err, reportfixture.ErrUnsupported) {
			t.Errorf("lookup %q: %v", c, err)
		}
	}
	var none *reportfixture.Set
	if _, err := none.Lookup("fake/v1"); !errors.Is(err, reportfixture.ErrUnsupported) {
		t.Errorf("nil set: %v", err)
	}
}

func readFixture(t *testing.T, c string) reportfixture.Fixture {
	t.Helper()
	raw, err := os.ReadFile(fixtures + c + "/" + reportfixture.FileName)
	if err != nil {
		t.Fatal(err)
	}
	f, err := reportfixture.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestRunComparesFindingsAndCompleteness(t *testing.T) {
	for _, c := range []string{"attribution", "complete", "incomplete-missing", "provenance"} {
		f := readFixture(t, c)
		ev := echo{contract, func() reportfixture.Evaluation {
			return reportfixture.Evaluation{Observations: f.Expected.Observations}
		}}
		if _, err := reportfixture.Run(ev, f); err != nil {
			t.Errorf("%s: %v", c, err)
		}
	}
	f := readFixture(t, "complete")
	same := func() reportfixture.Evaluation {
		return reportfixture.Evaluation{Observations: f.Expected.Observations}
	}
	if _, err := reportfixture.Run(echo{"other/v1", same}, f); err == nil || !strings.Contains(err.Error(), "fixture is for") {
		t.Errorf("another contract's evaluator: %v", err)
	}
	if _, err := reportfixture.Run(nil, f); err == nil {
		t.Error("nil evaluator ran")
	}
	// An evaluator that finds nothing differs from the expected result.
	if _, err := reportfixture.Run(fake{contract, okID}, f); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Errorf("empty evaluation: %v", err)
	}
	// Same findings, other completeness: a stale scope makes it Incomplete.
	stale := f
	stale.Expected.Evidence.StaleScopes = 1
	if _, err := reportfixture.Run(echo{contract, same}, stale); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Errorf("stale-scope expectation accepted for complete evidence: %v", err)
	}
	// Nondeterministic evaluation is refused.
	n := 0
	flaky := echo{contract, func() reportfixture.Evaluation {
		n++
		return reportfixture.Evaluation{Observations: f.Expected.Observations[:n%2+1]}
	}}
	if _, err := reportfixture.Run(flaky, f); err == nil || !strings.Contains(err.Error(), "not deterministic") {
		t.Errorf("nondeterministic: %v", err)
	}
	// An evaluator giving unknown evidence an outcome is refused.
	bad := func() reportfixture.Evaluation {
		obs := append([]reportfixture.Observation(nil), f.Expected.Observations...)
		obs[0].State = reportfixture.Missing
		return reportfixture.Evaluation{Observations: obs}
	}
	if _, err := reportfixture.Run(echo{contract, bad}, f); err == nil || !strings.Contains(err.Error(), "carries an outcome") {
		t.Errorf("outcome on missing evidence: %v", err)
	}
}

func TestParseRefusesNonDataFixtures(t *testing.T) {
	raw, err := os.ReadFile(fixtures + "complete/" + reportfixture.FileName)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for name, bad := range map[string]string{
		"empty":           "",
		"trailing data":   s + "{}",
		"install field":   strings.Replace(s, `"format":`, `"install": "helm install trivy", "format":`, 1),
		"endpoint field":  strings.Replace(s, `"format":`, `"endpoint": "https://scanner.example", "format":`, 1),
		"null input":      strings.Replace(s, `"input": {`, `"input": null, "x": {`, 1),
		"no observations": strings.Replace(s, `"observations": [`, `"observations": null, "y": [`, 1),
	} {
		if _, err := reportfixture.Parse([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Unknown evidence is never a pass: a non-attributable observation
	// carrying an outcome is refused even when the counts agree.
	bad := strings.Replace(s, "\"state\": \"Attributable\",\n        \"raw\": \"Passed\"", "\"state\": \"Missing\",\n        \"raw\": \"Passed\"", 1)
	bad = strings.Replace(strings.Replace(bad, `"attributable": 2,`, `"attributable": 1,`, 1), `"missing": 0,`, `"missing": 1,`, 1)
	bad = strings.Replace(strings.Replace(bad, `"completeness": "Complete"`, `"completeness": "Incomplete"`, 1), `"pass": 1,`, `"pass": 0,`, 1)
	if bad == s {
		t.Fatal("mutation changed nothing")
	}
	if _, err := reportfixture.Parse([]byte(bad)); err == nil || !strings.Contains(err.Error(), "carries an outcome") {
		t.Errorf("outcome on missing evidence: %v", err)
	}
}

func TestCoverageNeedsEveryCaseForEveryCheck(t *testing.T) {
	all := []reportfixture.Fixture{readFixture(t, "complete"), readFixture(t, "incomplete-missing")}
	if err := reportfixture.Coverage([]string{"image-posture-current"}, all); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		checks   []string
		fixtures []reportfixture.Fixture
	}{
		"no fixtures":         {[]string{"image-posture-current"}, nil},
		"no incomplete":       {[]string{"image-posture-current"}, all[:1]},
		"no pass or complete": {[]string{"image-posture-current"}, []reportfixture.Fixture{readFixture(t, "attribution")}},
		"undeclared check":    {[]string{"other"}, all},
		"uncovered check":     {[]string{"image-posture-current", "other"}, all},
	} {
		if err := reportfixture.Coverage(tc.checks, tc.fixtures); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Provider neutral: the fixture contract imports no provider package.
func TestImportsNoProvider(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range strings.Fields(string(out)) {
		if strings.Contains(d, "/internal/provider") {
			t.Errorf("reportfixture depends on %s", d)
		}
	}
}
