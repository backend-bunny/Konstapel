package preview

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// The Kyverno CEL expression limit (owner decision 2026-12-24): a proposed
// profile with parameters whose rendered expression is too long does not
// resolve in the preview, with the controller's error text (the policy,
// the reserved variable, the rendered size and the limit) in the preview's
// diagnostic format, and the report shows no parameter value.
func TestPreviewExpressionLimit(t *testing.T) {
	const schema = `{"type":"object","additionalProperties":false,"properties":{"v":{"type":"array","maxItems":256,"items":{"type":"string"}}}}`
	const marker = "CANARY-5f0b2c91-param-value"
	raw, err := os.ReadFile("../../testdata/targeting/parameters/params-source.yaml")
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := targeting.ParsePolicyManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, content: fakeContent{}, snap: &Snapshot{Complete: true, Cluster: clusterID, Contracts: map[string]int{},
		Live: Live{StoredSpecs: map[Identity]map[string]any{}}}}
	b := targeting.Bundle{Name: "labels", Digest: digestLabels, Policies: []targeting.BundlePolicy{{Name: "require-labels", Scope: targeting.ScopeNamespaced,
		GenericParameters: true, ParameterContract: parameters.ContractV1, ParameterSchema: []byte(schema)}},
		Baselines: []targeting.BundleBaseline{{Name: "custom", Policies: []string{"require-labels"}}}}
	w.content[b.Ref()] = &targeting.Content{Bundle: b, Policies: map[string]targeting.PolicySource{"require-labels": {Manifest: manifest,
		SourceDigest: "sha256:" + strings.Repeat("e", 64), ParametersValidated: true, ParameterSchema: []byte(schema), ParameterContract: parameters.ContractV1}}}
	w.ns("team-a", "ns-a", map[string]string{"team": "a"})
	w.live(labelsProfile(digestLabels, "custom", `{v: [a]}`), "p-labels", 3, 0).
		live(bindingWith("labels-b", "labels", "Deny", "{matchLabels: {team: a}}"), "b-labels", 1, 1).
		apply(true)

	items := make([]string, 200)
	for i := range items {
		items[i] = `"` + marker + strings.Repeat("é", 120) + `"`
	}
	size := 11 + 200*(2+len(marker)+6*120) + 2*199 + 3
	want := (&parameters.ExpressionTooLargeError{Policy: "require-labels", Size: size, Limit: parameters.MaxExpressionSize}).Error()

	c := w.compare(mustSet(t, labelsProfile(digestLabels, "custom", `{"v": [`+strings.Join(items, ", ")+`]}`)), nil)
	if c.Complete {
		t.Fatal("a proposal with too large parameters is complete")
	}
	found := false
	for _, d := range c.Errors {
		if d.Code == CompareUnresolvedCandidate && d.Name == "labels-b" && strings.HasSuffix(d.Message, ": InvalidConfiguration: "+want) {
			found = true
		}
	}
	report, _ := json.Marshal(c)
	if !found {
		t.Fatalf("no diagnostic with the renderer's error %q:\n%s", want, report)
	}
	if strings.Contains(string(report), marker[:8]) || strings.Contains(string(report), "dyn(") {
		t.Fatalf("the report shows a parameter value:\n%s", report)
	}
}
