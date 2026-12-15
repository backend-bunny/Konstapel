package trivy_test

// Task 4.4: the outcome examples in docs/assessment-providers.md are
// outputs of trivy.Evaluate. The test evaluates the fixtures, renders the
// observations of the Pod and compares them with the marked JSON blocks, so
// an example cannot drift from the evaluator. Under the current contract no
// example is a pass, and none is whole-control compliance. Under owner
// decision A (task 4.2) no payload version 1 example fails either; the
// only failure is the synthetic example with a proven evaluation time.

import (
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/provider"
)

type documentedObservation struct {
	Check     string     `json:"check"`
	State     string     `json:"state"`
	Outcome   string     `json:"outcome,omitempty"`
	Evaluated *time.Time `json:"evaluated,omitempty"`
	Reasons   []string   `json:"reasons"`
}

func documented(got map[string]provider.ReportingObservation) any {
	var out []documentedObservation
	for _, c := range []string{"exposure", "coverage"} {
		o := got["shop-pod/"+c]
		out = append(out, documentedObservation{c, o.State, o.Outcome, o.Evaluated, o.Reasons})
	}
	b, _ := json.Marshal(out)
	var v any
	_ = json.Unmarshal(b, &v)
	return v
}

func TestDocumentedTrivyOutcomes(t *testing.T) {
	app := func(fs ...vuln) []object {
		return []object{report("shop", "replicaset-web-1-app", "app", digestApp, fs...), report("shop", "replicaset-web-1-init", "init", digestInit)}
	}
	want := map[string]any{
		"vulnerable-but-unproven":         documented(evalShop(t, evalAt, "", app(high, low)...)),
		"stale-and-previously-vulnerable": documented(evalShop(t, staleAt, "", app(high, low)...)),
		"stale-but-previously-clean":      documented(evalShop(t, staleAt, "", app()...)),
		"clean-but-unproven":              documented(evalShop(t, evalAt, "", app()...)),
		// Synthetic (task 4.2): a proven evaluation time that payload
		// version 1 cannot express (design open point O1).
		"synthetic-vulnerable-beside-missing": documented(evalShopProven(t, evalAt, "", report("shop", "replicaset-web-1-app", "app", digestApp, high, low))),
	}
	doc, err := os.ReadFile("../../../docs/assessment-providers.md")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile("(?s)<!-- trivy-outcome:([a-z-]+) -->\n```json\n(.*?)\n```")
	got := map[string]any{}
	for _, m := range re.FindAllStringSubmatch(string(doc), -1) {
		var v any
		if err := json.Unmarshal([]byte(m[2]), &v); err != nil {
			t.Fatalf("example %s: %v", m[1], err)
		}
		got[m[1]] = v
	}
	for name, w := range want {
		if !reflect.DeepEqual(got[name], w) {
			t.Errorf("example %q differs from the evaluator output", name)
		}
	}
	if len(got) != len(want) {
		t.Errorf("found %d examples, want %d", len(got), len(want))
	}
	// No example is a pass, and the text claims no support or compliance.
	for name, v := range got {
		for _, o := range v.([]any) {
			outcome := o.(map[string]any)["outcome"]
			if outcome == "pass" || outcome == "fail" && !strings.HasPrefix(name, "synthetic-") {
				t.Errorf("example %s shows %v", name, outcome)
			}
		}
	}
	text := string(doc)
	for _, s := range []string{"`previously reported; current evidence stale`", "design open point O1", "OlderThanMaxEvidenceAge", "OperatorConfigurationUnknown", "EvaluationTimeInFuture", "ScanProvenanceUnavailable", "maxEvidenceAge", "never requests a rescan"} {
		if !strings.Contains(text, s) {
			t.Errorf("the documentation does not name %s", s)
		}
	}
}
