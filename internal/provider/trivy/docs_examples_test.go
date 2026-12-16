package trivy_test

// Task 3.5: the Trivy examples in docs/assessment-providers.md are parts of
// the golden capture. The test extracts each marked JSON block and compares
// it with the golden, so an example cannot drift from the captured data.

import (
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
)

func TestDocumentedTrivyExamples(t *testing.T) {
	raw, err := os.ReadFile("testdata/capture-v1-mixed.json")
	if err != nil {
		t.Fatal(err)
	}
	var g struct {
		Payload struct {
			Namespaces []any `json:"namespaces"`
			Reports    []struct {
				Namespace  string `json:"namespace"`
				Name       string `json:"name"`
				Provenance any    `json:"provenance"`
			} `json:"reports"`
			Uses []struct {
				Namespace string `json:"namespace"`
				Container struct {
					Kind string `json:"kind"`
				} `json:"container"`
			} `json:"uses"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	var frozen struct {
		Payload struct {
			PayloadVersion      any `json:"payloadVersion"`
			MaxEvidenceAge      any `json:"maxEvidenceAge"`
			FreshnessAssessedAt any `json:"freshnessAssessedAt"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(raw, &frozen); err != nil {
		t.Fatal(err)
	}
	var uses struct {
		Payload struct {
			Uses []any `json:"uses"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(raw, &uses); err != nil {
		t.Fatal(err)
	}
	use := func(ns string) any {
		for i, u := range g.Payload.Uses {
			if u.Namespace == ns && u.Container.Kind == "Regular" {
				return uses.Payload.Uses[i]
			}
		}
		t.Fatalf("no regular use in %s", ns)
		return nil
	}
	var prov any
	for _, r := range g.Payload.Reports {
		if r.Namespace == "shop" && r.Name == "replicaset-web-1-app" {
			prov = r.Provenance
		}
	}
	want := map[string]any{
		"provenance":      prov,
		"use-correlated":  use("shop"),
		"use-unavailable": use("gone"),
		"namespaces":      any(g.Payload.Namespaces),
		"frozen-inputs": map[string]any{"payloadVersion": frozen.Payload.PayloadVersion, "maxEvidenceAge": frozen.Payload.MaxEvidenceAge,
			"freshnessAssessedAt": frozen.Payload.FreshnessAssessedAt},
	}

	doc, err := os.ReadFile("../../../docs/assessment-providers.md")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile("(?s)<!-- trivy-example:([a-z-]+) -->\n```json\n(.*?)\n```")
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
			t.Errorf("example %q differs from the golden capture", name)
		}
	}
	if len(got) != len(want) {
		t.Errorf("found %d examples, want %d", len(got), len(want))
	}

	// Real scan time, database and scope limits stay distinct in the text.
	text := string(doc)
	for _, s := range []string{"inputs.maxEvidenceAge", "evaluatedAt", "package consistency check", "ScanTimeNotRecorded", "DatabaseProvenanceNotRecorded", "SourceUnavailable", string(collector.ReasonWindows), string(collector.ReasonUnsupportedContainerKind), string(collector.UseExcluded), string(collector.UseUnsupported), trivy.ReasonSourceUnavailable, "Unattributed"} {
		if !strings.Contains(text, s) {
			t.Errorf("the documentation does not name %s", s)
		}
	}
}
