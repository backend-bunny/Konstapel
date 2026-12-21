package assessment

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// FrameworkTree copies a synthetic content tree of testdata/frameworks and
// the repository's OSCAL schemas and vendored privileged-container policy
// into a new root, and returns the root and its content set. No document
// of the tree has a NIST identifier.
func frameworkTree(t *testing.T, name string) (string, ContentSet) {
	t.Helper()
	root := t.TempDir()
	copyTree(t, filepath.Join("testdata/frameworks", name), root)
	for _, f := range []string{"content/schemas/oscal-1.1.3.json", "content/schemas/oscal-1.2.3.json", SourcePolicy} {
		copyFile(t, filepath.Join(repo(t), f), filepath.Join(root, f))
	}
	dir := map[string]string{"custom": "content/org/", "ccm": "content/ccm/"}[name]
	return root, ContentSet{
		Definitions: []string{dir + "component-definition.json"},
		Policies:    map[string]string{PolicyName: SourcePolicy},
		Catalog:     dir + "catalog.json",
		Profile:     dir + "profile.json",
	}
}

func copyTree(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		copyFile(t, p, filepath.Join(to, rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// editTree replaces text in one file of root; the text must be there.
func editTree(t *testing.T, root, rel, from, to string) {
	t.Helper()
	p := filepath.Join(root, rel)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), from) {
		t.Fatalf("%s: fixture text %q not found", rel, from)
	}
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), from, to, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
}

// nistText matches any trace of the NIST content in a document.
var nistText = regexp.MustCompile(`(?i)nist|800-53|800_53|moderate|_smt`)

// A custom and a CCM-shaped catalog validate and convert like the NIST
// content: each mapping keeps its own control, statement and rationale, the
// C2P framework is the content's own Framework_Short_Name, and the plan's
// control source is the content set's catalog. Nothing names NIST.
func TestFrameworkNeutralMappingsAndPlan(t *testing.T) {
	type want struct {
		control, statement, controlStatement string
	}
	cases := map[string]struct {
		framework string
		want      []want
		reviewed  []string
		rationale string
	}{
		"custom": {"example_org_kubernetes", []want{{"KSC-1", "KSC-1.stmt.b", "KSC-1.stmt"}}, []string{"KSC-1"}, "Partial KSC-1 item b evidence"},
		"ccm": {"ccm_shaped_synthetic", []want{{"XWS-01", "XWS-01_stm.1", "XWS-01_stm"}, {"XWS-01", "XWS-01_stm.2", "XWS-01_stm"}, {"XWS-02", "XWS-02_stm", "XWS-02_stm"}},
			[]string{"XWS-01", "XWS-02"}, "Partial XWS-01 and XWS-02 evidence"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			root, set := frameworkTree(t, name)
			all, err := MappingsOf(root, set)
			if err != nil {
				t.Fatal(err)
			}
			ms := all[PolicyName]
			if len(all) != 1 || len(ms) != len(c.want) {
				t.Fatalf("mappings %+v", all)
			}
			for i, m := range ms {
				w := c.want[i]
				if m.ControlID != w.control || m.StatementID != w.statement || m.ControlStatement != w.controlStatement ||
					m.Framework != c.framework || m.Definition != set.Definitions[0] {
					t.Errorf("mapping %d = %+v, want %+v in %s", i, m, w, c.framework)
				}
				if !strings.HasPrefix(m.Rationale, c.rationale) || !strings.Contains(m.Rationale, "full control satisfaction") && !strings.Contains(m.Rationale, "full KSC-1 satisfaction") {
					t.Errorf("rationale does not state its partial coverage: %q", m.Rationale)
				}
			}

			input, plan, err := InputFromSet(root, set, nil)
			if err != nil {
				t.Fatal(err)
			}
			if input == nil || plan.BackMatter == nil || len(*plan.BackMatter.Resources) != 1 {
				t.Fatalf("plan back matter %+v", plan.BackMatter)
			}
			src := (*plan.BackMatter.Resources)[0]
			if src.Title != c.framework || len(*src.Rlinks) != 1 || (*src.Rlinks)[0].Href != set.Catalog {
				t.Fatalf("control source %s %+v, want %s at %s", src.Title, *src.Rlinks, c.framework, set.Catalog)
			}
			var reviewed []string
			for _, sel := range plan.ReviewedControls.ControlSelections {
				for _, inc := range *sel.IncludeControls {
					reviewed = append(reviewed, inc.ControlId)
				}
			}
			slices.Sort(reviewed)
			if !slices.Equal(reviewed, c.reviewed) {
				t.Errorf("reviewed controls %v, want %v", reviewed, c.reviewed)
			}
			b, _ := json.Marshal(plan)
			if loc := nistText.FindIndex(b); loc != nil {
				t.Errorf("plan names NIST content: %s", b[max(0, loc[0]-80):min(len(b), loc[1]+80)])
			}
		})
	}
}

// The vendored NIST mappings keep their identities: the statement part of
// each control is <control>_smt and the framework is nist_800_53.
func TestShippedMappingsKeepTheirFramework(t *testing.T) {
	all, err := Mappings(repo(t))
	if err != nil {
		t.Fatal(err)
	}
	for rule, ms := range all {
		for _, m := range ms {
			if m.ControlStatement != m.ControlID+"_smt" || m.Framework != "nist_800_53" {
				t.Errorf("%s: %+v", rule, m)
			}
		}
	}
}

// Mapping validation follows the catalog's structure and the profile's
// selection, not an identifier convention, and refuses each profile or
// document construct that it cannot apply exactly.
func TestFrameworkNeutralMappingErrors(t *testing.T) {
	const (
		cd      = "content/org/component-definition.json"
		profile = "content/org/profile.json"
		catalog = "content/org/catalog.json"
	)
	type edit struct{ file, from, to string }
	cases := map[string]struct {
		edits []edit
		want  string
	}{
		"control the profile does not select": {[]edit{{cd, `"control-id": "KSC-1"`, `"control-id": "KSC-3"`}, {cd, `"KSC-1.stmt.b"`, `"KSC-3.stmt"`}},
			"control KSC-3 is not in the baseline of the profile content/org/profile.json"},
		"unknown control":     {[]edit{{cd, `"control-id": "KSC-1"`, `"control-id": "KSC-9"`}}, "unsupported control KSC-9: not in the catalog"},
		"guidance part":       {[]edit{{cd, `"KSC-1.stmt.b"`, `"KSC-1.gdn"`}}, "invalid statement KSC-1.gdn for control KSC-1"},
		"nested control part": {[]edit{{cd, `"KSC-1.stmt.b"`, `"KSC-1.1.stmt"`}}, "invalid statement KSC-1.1.stmt for control KSC-1"},
		"other catalog source": {[]edit{{cd, `"source": "catalog.json"`, `"source": "../ccm/catalog.json"`}},
			"mapping catalog source unresolved: ../ccm/catalog.json is not the catalog content/org/catalog.json"},
		"import of another document": {[]edit{{profile, `{"href": "catalog.json", "media-type"`, `{"href": "other.json", "media-type"`}},
			"does not resolve to the catalog content/org/catalog.json"},
		"selection by pattern": {[]edit{{profile, `{"with-ids": ["KSC-1", "KSC-2"]}`, `{"matching": [{"pattern": "KSC-*"}]}`}},
			`include-controls[0] by "matching" is not supported`},
		"unknown selected control": {[]edit{{profile, `"KSC-2"]`, `"KSC-7"]`}}, `names "KSC-7", which is not a control`},
		"alters": {[]edit{{profile, `"merge": {"as-is": true},`, `"merge": {"as-is": true}, "modify": {"alters": [{"control-id": "KSC-1", "removes": [{"by-id": "KSC-1.stmt.b"}]}]},`}},
			`modify "alters" is not supported`},
		"duplicate identifier": {[]edit{{catalog, `"id": "KSC-1.gdn"`, `"id": "KSC-1.stmt.a"`}}, `identifier "KSC-1.stmt.a" appears more than once`},
		"component definition of another OSCAL version": {[]edit{{cd, `"oscal-version": "1.1.3"`, `"oscal-version": "1.2.3"`}},
			"the C2P conversion reads only OSCAL 1.1.3 component definitions"},
		"catalog of an unsupported OSCAL version": {[]edit{{catalog, `"oscal-version": "1.1.3"`, `"oscal-version": "1.0.0"`}},
			"OSCAL 1.0.0 is not supported: no schema content/schemas/oscal-1.0.0.json"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			root, set := frameworkTree(t, "custom")
			for _, e := range c.edits {
				editTree(t, root, e.file, e.from, e.to)
			}
			_, err := MappingsOf(root, set)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error containing %q", err, c.want)
			}
		})
	}

	root, set := frameworkTree(t, "custom")
	for _, missing := range []ContentSet{{Definitions: set.Definitions, Policies: set.Policies, Profile: set.Profile}, {Definitions: set.Definitions, Policies: set.Policies, Catalog: set.Catalog}} {
		if _, err := MappingsOf(root, missing); err == nil || !strings.Contains(err.Error(), "the content set names no") {
			t.Errorf("a content set without its catalog or profile validated: %v", err)
		}
	}
	escape := set
	escape.Catalog = "../catalog.json"
	if _, err := MappingsOf(root, escape); err == nil || !strings.Contains(err.Error(), "not a clean path inside the content root") {
		t.Errorf("a catalog outside the root validated: %v", err)
	}
}

// The C2P conversion converts one framework. An implementation without a
// Framework_Short_Name, or of a second framework, would be dropped by C2P
// without an error; the conversion refuses it instead.
func TestConversionRefusesImplementationsC2PWouldDrop(t *testing.T) {
	const cd = "content/ccm/component-definition.json"
	root, set := frameworkTree(t, "ccm")
	var doc map[string]any
	if err := Read(filepath.Join(root, cd), &doc); err != nil {
		t.Fatal(err)
	}
	impl := Map(Map(At(doc, "component-definition", "components").([]any)[0])["control-implementations"].([]any)[0])
	delete(impl, "props")
	if err := Write(filepath.Join(root, cd), doc); err != nil {
		t.Fatal(err)
	}
	if _, err := MappingsOf(root, set); err != nil {
		t.Fatalf("the edited mapping is not valid: %v", err)
	}
	if _, _, err := InputFromSet(root, set, nil); err == nil || !strings.Contains(err.Error(), "has no Framework_Short_Name") {
		t.Fatalf("an implementation without a framework converted: %v", err)
	}

	root, set = frameworkTree(t, "ccm")
	doc = nil
	if err := Read(filepath.Join(root, cd), &doc); err != nil {
		t.Fatal(err)
	}
	sw := Map(At(doc, "component-definition", "components").([]any)[0])
	impls := sw["control-implementations"].([]any)
	second := clone(Map(impls[0]))
	second["uuid"] = "0b6e3f6c-71a4-4d1e-8f0a-3c2d1e0f9a19"
	Map(second["props"].([]any)[0])["value"] = "other_framework"
	second["implemented-requirements"] = second["implemented-requirements"].([]any)[1:]
	for _, r := range second["implemented-requirements"].([]any) {
		Map(r)["uuid"] = "0b6e3f6c-71a4-4d1e-8f0a-3c2d1e0f9a20"
		Map(Map(r)["statements"].([]any)[0])["uuid"] = "0b6e3f6c-71a4-4d1e-8f0a-3c2d1e0f9a21"
	}
	sw["control-implementations"] = append(impls, second)
	if err := Write(filepath.Join(root, cd), doc); err != nil {
		t.Fatal(err)
	}
	if _, err := MappingsOf(root, set); err != nil {
		t.Fatalf("the edited mapping is not valid: %v", err)
	}
	if _, _, err := InputFromSet(root, set, nil); err == nil || !strings.Contains(err.Error(), `state the frameworks "ccm_shaped_synthetic" and "other_framework"`) {
		t.Fatalf("two frameworks converted: %v", err)
	}
}

// The C2P model must hold a component definition without loss: a member
// that the model does not have is refused with its path, never dropped.
// Shipped definitions decode without loss.
func TestDecodeComponentDefinitionDropsNothing(t *testing.T) {
	root, set := frameworkTree(t, "custom")
	raw, err := os.ReadFile(filepath.Join(root, set.Definitions[0]))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeComponentDefinition(raw); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ from, to, want string }{
		{`"description": "Privileged containers are denied or reported.",`, `"description": "Privileged containers are denied or reported.", "x-extension": "kept?",`,
			"does not keep /component-definition/components/0/control-implementations/0/implemented-requirements/0/statements/0/x-extension"},
		{`"version": "1.0.0",`, `"version": "1.0.0", "published": "2026-12-01T00:00:00Z", "unknown": {"a": 1},`, "does not keep /component-definition/metadata/unknown"},
	} {
		edited := strings.Replace(string(raw), c.from, c.to, 1)
		if edited == string(raw) {
			t.Fatalf("fixture text %q not found", c.from)
		}
		if _, err := DecodeComponentDefinition([]byte(edited)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("got %v, want %q", err, c.want)
		}
	}
	// A time stamp may change its representation, not its instant.
	if _, err := DecodeComponentDefinition([]byte(strings.Replace(string(raw), `"2026-12-01T00:00:00Z"`, `"2026-12-01T01:00:00+01:00"`, 1))); err != nil {
		t.Errorf("an equal instant in another representation: %v", err)
	}
	for _, rel := range []string{"content/component-definition.json", "content/linux-hardening/component-definition.json",
		"content/linux-hardening/split/component-definition.json", "content/host-isolation/component-definition.json", "content/image-sources/component-definition.json"} {
		raw, err := os.ReadFile(filepath.Join(repo(t), rel))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeComponentDefinition(raw); err != nil {
			t.Errorf("%s: %v", rel, err)
		}
	}
}
