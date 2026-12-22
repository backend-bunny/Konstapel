package preview

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// Effective parameters and baseline identity in the preview
// (enable-independent-bundle-authoring task 3.3): the preview resolves
// format v2 content with the controller's own resolver, so its effective
// parameters, configuration digests and revision effects are the
// controller's.

const (
	digestLabels        = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	digestLabelsDefault = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
)

// labelsWorld serves format v2 content "labels" at two digests: the second
// changes the minimumReplicas default from 2 to 3. Both declare the
// baselines custom and ccm, which map require-labels.
func labelsWorld(t *testing.T) *world {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/targeting/parameters/params-source.yaml")
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := targeting.ParsePolicyManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	schema, err := os.ReadFile("../bundle/parameters/testdata/structured-labels.json")
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(schema, []byte(`"default": 2`), []byte(`"default": 3`), 1)
	w := &world{t: t, content: fakeContent{}, snap: &Snapshot{Complete: true, Cluster: clusterID, Contracts: map[string]int{},
		Live: Live{StoredSpecs: map[Identity]map[string]any{}}}}
	for digest, s := range map[string][]byte{digestLabels: schema, digestLabelsDefault: changed} {
		b := targeting.Bundle{Name: "labels", Digest: digest, Policies: []targeting.BundlePolicy{{Name: "require-labels", Scope: targeting.ScopeNamespaced,
			GenericParameters: true, ParameterContract: parameters.ContractV1, ParameterSchema: s}},
			Baselines: []targeting.BundleBaseline{{Name: "custom", Policies: []string{"require-labels"}}, {Name: "ccm", Policies: []string{"require-labels"}}}}
		w.content[b.Ref()] = &targeting.Content{Bundle: b, Policies: map[string]targeting.PolicySource{"require-labels": {Manifest: manifest,
			SourceDigest: "sha256:" + strings.Repeat("e", 64), ParametersValidated: true, ParameterSchema: s, ParameterContract: parameters.ContractV1}}}
	}
	w.ns("team-a", "ns-a", map[string]string{"team": "a"})
	return w
}

func labelsProfile(digest, baseline, params string) string {
	doc := "apiVersion: compliance.erenius.io/v1alpha1\nkind: ComplianceProfile\nmetadata:\n  name: labels\nspec:\n  bundle: {name: labels, digest: " + digest + "}\n"
	if baseline != "" {
		doc += "  baseline: " + baseline + "\n"
	}
	doc += "  policies:\n    - name: require-labels\n"
	if params != "" {
		doc += "      parameters: " + params + "\n"
	}
	return doc
}

const labelsValues = `{labels: [{key: app, allowedValues: [web]}]}`

func liveLabels(t *testing.T) *world {
	t.Helper()
	return labelsWorld(t).
		live(labelsProfile(digestLabels, "custom", labelsValues), "p-labels", 3, 0).
		live(bindingWith("labels-b", "labels", "Deny", "{matchLabels: {team: a}}"), "b-labels", 1, 1).
		apply(true)
}

// Preview/runtime parity: the observed side is exactly targeting.Resolve
// of the observed configuration (effective parameters, baseline,
// configuration digest and revision), and it renders the engine policy
// that the world applied.
func TestPreviewEffectiveParametersMatchTheController(t *testing.T) {
	w := liveLabels(t)
	a := newAdapter(w.snap, &Candidate{Profiles: w.snap.Live.Profiles, Bindings: w.snap.Live.Bindings})
	if err := a.resolve(context.Background(), w.content); err != nil {
		t.Fatal(err)
	}
	var bundles []targeting.Bundle
	for _, c := range w.content {
		bundles = append(bundles, c.Bundle)
	}
	slices.SortFunc(bundles, func(x, y targeting.Bundle) int { return strings.Compare(x.Digest, y.Digest) })
	ns := []targeting.Namespace{{Name: "team-a", UID: "ns-a", Labels: map[string]string{"team": "a"}}}
	want := targeting.Resolve(targeting.Input{Cluster: clusterID, Bundles: bundles, Profiles: w.snap.Live.Profiles, Bindings: w.snap.Live.Bindings, Namespaces: ns})
	got, _ := json.Marshal(a.base.res)
	exp, _ := json.Marshal(want)
	if string(got) != string(exp) {
		t.Fatalf("preview resolution differs from the controller's:\n got %s\nwant %s", got, exp)
	}
	c := want.Bindings[0].Contributions[0]
	if c.Baseline != "custom" || !strings.Contains(string(c.Parameters), `"minimumReplicas":2`) {
		t.Fatalf("contribution %+v", c)
	}
	if len(w.snap.Applied) != 1 || w.snap.Applied[0].Contribution.Revision != c.Revision || w.snap.Applied[0].Contribution.Baseline != "custom" ||
		!bytes.Equal(w.snap.Applied[0].Contribution.Parameters, c.Parameters) {
		t.Fatalf("applied %+v", w.snap.Applied)
	}
	// An unchanged restatement is no impact.
	cmp := w.compare(mustSet(t, labelsProfile(digestLabels, "custom", labelsValues)), nil)
	if !cmp.Complete || cmp.ImpactCount != 0 {
		t.Fatalf("restated profile: %+v", cmp)
	}
}

func TestPreviewBaselineChange(t *testing.T) {
	w := liveLabels(t)
	c := w.compare(mustSet(t, labelsProfile(digestLabels, "ccm", labelsValues)), nil)
	row := rowFor(t, c, "labels-b", "require-labels")
	if !slices.Contains(categories(row), string(CategoryBaseline)) || row.RevisionEffect != RevisionReplacement || row.SemanticallyEquivalent {
		t.Fatalf("row %+v", row)
	}
	if row.Before.Baseline != "custom" || row.After.Baseline != "ccm" {
		t.Fatalf("sides %+v %+v", row.Before, row.After)
	}
	if slices.Contains(categories(row), string(CategoryParameters)) {
		t.Error("a baseline change is not a parameter change")
	}
	// The baseline is part of the configuration fingerprint.
	if c.Objects[0].Disposition != Replaced {
		t.Errorf("object %+v: a baseline edit must be a replacement", c.Objects[0])
	}
}

// A written-out default has the same effective parameters: the row is a
// semantically equivalent replacement (the profile generation advances),
// never a parameter change.
func TestPreviewWrittenOutDefaultIsEquivalent(t *testing.T) {
	w := liveLabels(t)
	c := w.compare(mustSet(t, labelsProfile(digestLabels, "custom", `{labels: [{key: app, allowedValues: [web]}], settings: {minimumReplicas: 2}}`)), nil)
	row := rowFor(t, c, "labels-b", "require-labels")
	if slices.Contains(categories(row), string(CategoryParameters)) || !row.SemanticallyEquivalent || row.RevisionEffect != RevisionReplacement {
		t.Fatalf("row %+v categories %v", row, categories(row))
	}
	if !reflect.DeepEqual(row.Before.EffectiveParameters, row.After.EffectiveParameters) || row.Before.ConfigurationDigest != row.After.ConfigurationDigest {
		t.Fatal("a written-out default changed the effective configuration")
	}
}

func TestPreviewParameterEdit(t *testing.T) {
	w := liveLabels(t)
	c := w.compare(mustSet(t, labelsProfile(digestLabels, "custom", `{labels: [{key: app, allowedValues: [web, api]}]}`)), nil)
	row := rowFor(t, c, "labels-b", "require-labels")
	if !slices.Contains(categories(row), string(CategoryParameters)) || row.SemanticallyEquivalent {
		t.Fatalf("row %+v", row)
	}
	if reflect.DeepEqual(row.Before.EffectiveParameters, row.After.EffectiveParameters) {
		t.Fatal("effective parameters did not change")
	}
}

// Spec: Bundle defaults change. Adopting content with another default is
// visible: the pin changes, and so do the effective parameters, although
// the profile values stay the same.
func TestPreviewBundleDefaultChange(t *testing.T) {
	w := liveLabels(t)
	c := w.compare(mustSet(t, labelsProfile(digestLabelsDefault, "custom", labelsValues)), nil)
	row := rowFor(t, c, "labels-b", "require-labels")
	cats := categories(row)
	if !slices.Contains(cats, string(CategoryBundlePin)) || !slices.Contains(cats, string(CategoryParameters)) {
		t.Fatalf("categories %v", cats)
	}
	if !reflect.DeepEqual(row.Before.Parameters, row.After.Parameters) {
		t.Fatal("the profile values are the same")
	}
	before, _ := json.Marshal(row.Before.EffectiveParameters)
	after, _ := json.Marshal(row.After.EffectiveParameters)
	if !strings.Contains(string(before), `"minimumReplicas":2`) || !strings.Contains(string(after), `"minimumReplicas":3`) {
		t.Fatalf("effective before %s after %s", before, after)
	}
	for _, i := range row.Impacts {
		if i.Category == CategoryParameters && !strings.Contains(i.Reason, "other defaults") {
			t.Errorf("reason %q does not explain the changed default", i.Reason)
		}
	}
}

// Invalid proposed values are the controller's InvalidConfiguration: the
// comparison names the policy and the path, and nothing is delivered.
func TestPreviewInvalidEffectiveParameters(t *testing.T) {
	w := liveLabels(t)
	c := w.compare(mustSet(t, labelsProfile(digestLabels, "custom", `{labels: [{key: app, allowedValues: [web]}], settings: {minimumReplicas: 0}}`)), nil)
	raw, _ := json.Marshal(c)
	if c.Complete || !strings.Contains(string(raw), "/settings/minimumReplicas") {
		t.Fatalf("comparison %s", raw)
	}
}

func TestFingerprintCoversTheBaseline(t *testing.T) {
	a := mustSet(t, labelsProfile(digestLabels, "custom", labelsValues)).Objects[0]
	b := mustSet(t, labelsProfile(digestLabels, "ccm", labelsValues)).Objects[0]
	if a.Fingerprint == b.Fingerprint {
		t.Fatal("the baseline does not reach the fingerprint")
	}
	if a.Fingerprint != Fingerprint(&v1alpha1.ComplianceProfile{Spec: a.Profile.Spec}, nil) {
		t.Fatal("fingerprint is not stable")
	}
	// spec.baseline is required (task 6.1): a profile without one is an
	// invalid proposal, never a profile without a baseline.
	if _, errs := Parse("none.yaml", []byte(labelsProfile(digestLabels, "", labelsValues)), Limits{}); len(errs) != 1 || errs[0].Code != CodeInvalidSpec ||
		errs[0].Field != "spec.baseline" {
		t.Fatalf("a profile without a baseline: %v", errs)
	}
}
