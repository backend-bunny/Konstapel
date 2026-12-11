package reporttest_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle/reportfixture"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest"
)

// The synthetic release fixtures (add-policy-bundle-distribution 6.6) pass
// through the provider's fixture evaluator and together cover passing,
// failing and incomplete evidence for the check they exercise. They test
// the evaluator and the shared runner only.
func TestReleaseFixturesPassThroughTheFixtureEvaluator(t *testing.T) {
	dirs, err := filepath.Glob(filepath.Join("testdata", "release-fixtures", "*", reportfixture.FileName))
	if err != nil || len(dirs) < 4 {
		t.Fatalf("fixtures %v (%v)", dirs, err)
	}
	ev := reporttest.FixtureEvaluator{}
	if !ev.TestOnly() || ev.Contract() != reporttest.Contract {
		t.Fatalf("evaluator %s test-only %v", ev.Contract(), ev.TestOnly())
	}
	var all []reportfixture.Fixture
	for _, p := range dirs {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		f, err := reportfixture.Parse(raw)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if _, err := reportfixture.Run(ev, f); err != nil {
			t.Errorf("%s: %v", p, err)
		}
		all = append(all, f)
	}
	if err := reportfixture.Coverage([]string{"image-posture-current"}, all); err != nil {
		t.Error(err)
	}
}
