package collector

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	oscal "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// Export of format v2 content for one named baseline (task 4.3 of
// enable-independent-bundle-authoring). The synthetic bundle has one
// component definition with a control implementation for each of its two
// baselines: custom maps both checks, ccm only the team check.

// frozenNamed writes a frozen copy of the synthetic v2 bundle and returns
// it with its directory.
func frozenNamed(t *testing.T, o bundletest.V2Options) (*bundle.Frozen, string) {
	t.Helper()
	a, err := bundletest.V2(o)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "frozen")
	id := bundletest.Identity(a, "rule", "trust-1", time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC))
	if _, err := bundle.WriteFrozen(dir, a.Manifest, a.Layer, id); err != nil {
		t.Fatal(err)
	}
	f, err := bundle.ReadFrozen(dir)
	if err != nil {
		t.Fatal(err)
	}
	return f, dir
}

// namedSet is the content set of baseline name with the trusted schemas.
func namedSet(t *testing.T, f *bundle.Frozen, name string) assessment.ContentSet {
	t.Helper()
	set, err := FrozenContentSet(f, name)
	if err != nil {
		t.Fatal(err)
	}
	set.Named.SchemaRoot = repo(t)
	return set
}

func TestNamedContentSetConvertsOneBaseline(t *testing.T) {
	f, root := frozenNamed(t, bundletest.V2Options{TeamSchema: true})
	custom, ccm := namedSet(t, f, bundletest.V2Custom), namedSet(t, f, bundletest.V2CCM)
	if custom.Catalog != "content/baselines/custom/resolved-catalog.json" || custom.Profile != "content/oscal/custom/profile.json" ||
		!slices.Equal(custom.Definitions, []string{"content/oscal/component-definition.json"}) || custom.Provider != "konstapel-kyverno" {
		t.Fatalf("custom set %+v", custom)
	}
	if custom.Identity() == ccm.Identity() {
		t.Fatal("two baselines of one bundle have one identity")
	}

	// The verified mappings, with the resolved catalog's statement parts
	// and the baseline name as their framework.
	ms, err := assessment.MappingsOf(root, custom)
	if err != nil {
		t.Fatal(err)
	}
	team := ms[bundletest.V2TeamPolicy]
	if len(ms) != 2 || len(team) != 1 || team[0].ControlID != "lab-1" || team[0].StatementID != "" || team[0].ControlStatement != "lab-1_smt" ||
		team[0].Framework != bundletest.V2Custom || team[0].Definition != "content/oscal/component-definition.json" || team[0].Rationale != "Partial: the team label only." {
		t.Fatalf("custom mappings %+v", ms)
	}

	for _, tc := range []struct {
		set     assessment.ContentSet
		rules   []string
		want    []string
		without []string
	}{
		{custom, []string{bundletest.V2TeamPolicy}, []string{"lab-1"}, []string{"lab-2", "ccm-1"}},
		{custom, nil, []string{"lab-1", "lab-2"}, []string{"ccm-1"}},
		{ccm, []string{bundletest.V2TeamPolicy}, []string{"ccm-1"}, []string{"lab-1", "lab-2"}},
	} {
		input, plan, err := assessment.InputFromSet(root, tc.set, tc.rules)
		if err != nil {
			t.Fatalf("%s %v: %v", tc.set.Named.Name, tc.rules, err)
		}
		if input == nil {
			t.Fatal("no input")
		}
		var got []string
		for _, s := range plan.ReviewedControls.ControlSelections {
			if s.IncludeControls != nil {
				for _, c := range *s.IncludeControls {
					got = append(got, c.ControlId)
				}
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s %v: reviewed controls %v, want %v", tc.set.Named.Name, tc.rules, got, tc.want)
		}
		res := (*plan.BackMatter.Resources)[0]
		if res.Title != tc.set.Named.Name || (*res.Rlinks)[0].Href != tc.set.Catalog {
			t.Errorf("%s: control source %s at %s", tc.set.Named.Name, res.Title, (*res.Rlinks)[0].Href)
		}
	}
	if _, _, err := assessment.InputFromSet(root, ccm, []string{bundletest.V2OwnerPolicy}); err == nil || !strings.Contains(err.Error(), "maps no control to rule "+bundletest.V2OwnerPolicy) {
		t.Fatalf("a rule the baseline does not map: %v", err)
	}
	noSchemas := custom
	named := *custom.Named
	named.SchemaRoot = ""
	noSchemas.Named = &named
	if _, _, err := assessment.InputFromSet(root, noSchemas, nil); err == nil || !strings.Contains(err.Error(), "no trusted OSCAL schema root") {
		t.Fatalf("without trusted schemas: %v", err)
	}
}

// The C2P framework of a named baseline is its name. An authored
// Framework_Short_Name of another value names another framework and is
// refused by the mapping validation (so no frozen copy exists) and by the
// export (TestValidationAndExportAgreeOnC2PCompatibility); the same value is
// accepted. The packaged bytes stay authored.
func TestNamedBaselineFramework(t *testing.T) {
	// withFramework gives control implementation i (0: custom, 1: ccm) the
	// Framework_Short_Name values[i].
	withFramework := func(values ...string) bundletest.V2Options {
		return bundletest.V2Options{Version: "0.1.1", Mutate: func(files map[string][]byte, _ *bundle.Descriptor) {
			p := "content/oscal/component-definition.json"
			var doc map[string]any
			if err := json.Unmarshal(files[p], &doc); err != nil {
				t.Fatal(err)
			}
			comps := assessment.At(doc, "component-definition", "components").([]any)
			for i, ci := range comps[0].(map[string]any)["control-implementations"].([]any) {
				ci.(map[string]any)["props"] = []any{map[string]any{"name": "Framework_Short_Name", "ns": "https://konstapel.dev/ns", "value": values[i]}}
			}
			raw, err := json.MarshalIndent(doc, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			files[p] = append(raw, '\n')
		}}
	}
	for _, values := range [][]string{{"NIST_SP-800-53", bundletest.V2CCM}, {bundletest.V2CCM, bundletest.V2CCM}} {
		a, err := bundletest.V2(withFramework(values...))
		if err != nil {
			t.Fatal(err)
		}
		d, payload, err := bundle.Unpack(a.Layer)
		if err != nil {
			t.Fatal(err)
		}
		if err := bundle.ValidateContent(d, payload); err == nil || !strings.Contains(err.Error(), `a control implementation of baseline custom states the Framework_Short_Name "`+values[0]+`"`) {
			t.Fatalf("%v: %v", values, err)
		}
	}
	f, dir := frozenNamed(t, withFramework(bundletest.V2Custom, bundletest.V2CCM))
	for _, name := range []string{bundletest.V2Custom, bundletest.V2CCM} {
		if _, _, err := assessment.InputFromSet(dir, namedSet(t, f, name), nil); err != nil {
			t.Fatalf("%s: the baseline's own name: %v", name, err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "content/oscal/component-definition.json"))
	if err != nil || !strings.Contains(string(raw), `"value": "ccm"`) || strings.Contains(string(raw), "compliance-trestle") {
		t.Fatalf("the frozen mapping changed: %v", err)
	}
}

// Each part converts the one baseline that the contributions applied from
// its member record; a desired member from which nothing was applied uses
// the run's selected baseline, and never guesses one. A reporting-only
// capture (the Selected role) always uses the run's frozen selection: its
// frozen view records no baseline (subjects with an empty one), a recorded
// baseline must be the selected one, and without a selection nothing is
// selected.
func TestMemberBaseline(t *testing.T) {
	ref := v1alpha1.BundleReference{Name: "acme-labels", Digest: "sha256:" + strings.Repeat("a", 64)}
	other := v1alpha1.BundleReference{Name: "other", Digest: "sha256:" + strings.Repeat("b", 64)}
	contribution := func(r v1alpha1.BundleReference, baseline string) targeting.Contribution {
		return targeting.Contribution{BundleName: r.Name, BundleDigest: r.Digest, Baseline: baseline}
	}
	applied := &ContentMember{Ref: ref, Applied: true}
	desired := &ContentMember{Ref: ref}
	rc := &RunContent{Desired: &ref, DesiredBaseline: bundletest.V2CCM}
	var failure *ContentFailure
	for name, tc := range map[string]struct {
		c       CaptureV2
		m       *ContentMember
		want    string
		failure string
	}{
		"applied":           {CaptureV2{Contributions: []targeting.Contribution{contribution(ref, "custom"), contribution(other, "ccm")}}, applied, "custom", ""},
		"subject":           {CaptureV2{Subjects: []targeting.EvidenceSubject{{BundleName: ref.Name, BundleDigest: ref.Digest, Baseline: "custom"}}}, applied, "custom", ""},
		"two baselines":     {CaptureV2{Contributions: []targeting.Contribution{contribution(ref, "custom"), contribution(ref, "ccm")}}, applied, "", ReasonContentIncompatible},
		"subject differs":   {CaptureV2{Contributions: []targeting.Contribution{contribution(ref, "custom")}, Subjects: []targeting.EvidenceSubject{{BundleName: ref.Name, BundleDigest: ref.Digest}}}, applied, "", ReasonContentIncompatible},
		"desired":           {CaptureV2{}, desired, bundletest.V2CCM, ""},
		"applied, recorded": {CaptureV2{Contributions: []targeting.Contribution{contribution(ref, "")}}, applied, "", ""},
		"applied, none":     {CaptureV2{}, applied, "", ""},
	} {
		got, err := memberBaseline(tc.c, rc, tc.m, false)
		switch {
		case tc.failure != "":
			if !errors.As(err, &failure) || failure.Reason != tc.failure {
				t.Errorf("%s: %q %v", name, got, err)
			}
		case err != nil || got != tc.want:
			t.Errorf("%s: %q %v, want %q", name, got, err, tc.want)
		}
	}

	viewSubject := targeting.EvidenceSubject{BundleName: ref.Name, BundleDigest: ref.Digest}
	recorded := viewSubject
	recorded.Baseline = bundletest.V2CCM
	otherBaseline := viewSubject
	otherBaseline.Baseline = bundletest.V2Custom
	for name, tc := range map[string]struct {
		c       CaptureV2
		rc      *RunContent
		want    string
		failure string
	}{
		"view without a baseline": {CaptureV2{Subjects: []targeting.EvidenceSubject{viewSubject}}, rc, bundletest.V2CCM, ""},
		"nothing recorded":        {CaptureV2{}, rc, bundletest.V2CCM, ""},
		"the selected baseline":   {CaptureV2{Subjects: []targeting.EvidenceSubject{recorded}}, rc, bundletest.V2CCM, ""},
		"another baseline":        {CaptureV2{Subjects: []targeting.EvidenceSubject{otherBaseline}}, rc, "", ReasonContentMismatch},
		"two baselines":           {CaptureV2{Subjects: []targeting.EvidenceSubject{recorded, otherBaseline}}, rc, "", ReasonContentIncompatible},
		"no selection":            {CaptureV2{Subjects: []targeting.EvidenceSubject{viewSubject}}, &RunContent{Desired: &ref}, "", ""},
	} {
		got, err := memberBaseline(tc.c, tc.rc, desired, true)
		switch {
		case tc.failure != "":
			if !errors.As(err, &failure) || failure.Reason != tc.failure {
				t.Errorf("selected, %s: %q %v", name, got, err)
			}
		case err != nil || got != tc.want:
			t.Errorf("selected, %s: %q %v, want %q", name, got, err, tc.want)
		}
	}
}

// A control mapped as a whole (a requirement-level Rule_Id) has its
// rationale in the generated requirement's remarks and no statement; a
// finding of it targets the control's statement part.
func TestControlLevelCoverage(t *testing.T) {
	cov := coverage{controls: map[string]map[string][]string{"lab-1": {"": {"Partial."}}, "cm-6": {"cm-6_smt.b": {"Settings."}}},
		statement: map[string]string{"lab-1": "lab-1_smt", "cm-6": "cm-6_smt"}}
	reqs := cov.requirements(func() string { return "u" })
	raw, err := json.Marshal(reqs)
	if err != nil {
		t.Fatal(err)
	}
	if want := `[{"control-id":"cm-6","remarks":"Settings.","statements":[{"remarks":"Settings.","statement-id":"cm-6_smt.b","uuid":"u"}],"uuid":"u"},{"control-id":"lab-1","remarks":"Partial.","uuid":"u"}]`; string(raw) != want {
		t.Fatalf("requirements %s", raw)
	}
	findings := []oscal.Finding{{Target: oscal.FindingTarget{TargetId: "lab-1_smt"}}, {Target: oscal.FindingTarget{TargetId: "cm-6_smt"}}}
	if err := retargetFindings(&findings, cov); err != nil || findings[0].Target.TargetId != "lab-1_smt" || findings[1].Target.TargetId != "cm-6_smt.b" {
		t.Fatalf("targets %+v: %v", findings, err)
	}
	delete(cov.statement, "lab-1")
	if err := retargetFindings(&[]oscal.Finding{{Target: oscal.FindingTarget{TargetId: "lab-1_smt"}}}, cov); err == nil {
		t.Fatal("a control without a statement part was targeted")
	}
}

// Package verification joins each contribution to the content it was
// applied from: content with named baselines needs a declared baseline
// that maps the policy, other content records none.
func TestPackagedMemberCheckBaseline(t *testing.T) {
	x := targeting.Contribution{Policy: "require-team-label", BundleName: "acme-labels", BundleDigest: "sha256:x"}
	v1 := packagedMember{}
	v2 := packagedMember{baselines: map[string][]string{"custom": {"require-owner-label", "require-team-label"}, "ccm": {"require-owner-label"}}}
	var failure *ContentFailure
	for name, tc := range map[string]struct {
		m        packagedMember
		baseline string
		want     string
	}{
		"v1 none":     {v1, "", ""},
		"v1 recorded": {v1, "custom", "has no named baselines"},
		"v2 mapped":   {v2, "custom", ""},
		"v2 none":     {v2, "", "records no baseline"},
		"v2 unknown":  {v2, "pci", "does not declare"},
		"v2 unmapped": {v2, "ccm", "does not map policy"},
	} {
		y := x
		y.Baseline = tc.baseline
		err := tc.m.checkBaseline(y)
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if !errors.As(err, &failure) || failure.Reason != ReasonContentMismatch || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
