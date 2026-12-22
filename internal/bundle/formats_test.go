package bundle

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Strict parse and compatibility fixtures of the formats allocated by
// enable-independent-bundle-authoring task 1.1 (testdata/formats).

const formatFixtures = "testdata/formats"

// releasedDescriptorV1 is the bundle.json of a released package's frozen
// bundle: the v1 shape that released readers and writers use.
const releasedDescriptorV1 = "../../testdata/providers/replay/package/bundles/f7dd4714093e5bb47955fd21f9e9dbab54f7ec3495ca99450a1d5591a8c205e8/bundle/bundle.json"

func readFixture(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Each parser accepts exactly its formats and refuses any other by name,
// before it reports a member that it does not know.
func TestDescriptorFormatFixtures(t *testing.T) {
	type parser struct {
		name  string
		parse func([]byte) (*Descriptor, error)
	}
	runtime := parser{"ParseDescriptor", ParseDescriptor}
	v2 := parser{"ParseDescriptorV2", ParseDescriptorV2}
	dir := filepath.Join(formatFixtures, "descriptor")
	cases := []struct {
		file   string
		parser parser
		// want is "" for success, otherwise a substring of the error.
		want        string
		unsupported bool
	}{
		{releasedDescriptorV1, runtime, "", false},
		{releasedDescriptorV1, v2, `unsupported format "konstapel.policy.bundle/v1": this reader reads "konstapel.policy.bundle/v2"`, true},
		{filepath.Join(dir, "v2-valid.json"), v2, "", false},
		// The runtime reads v2 since profiles select its baselines (3.2);
		// content validation verifies them (baselinecheck.CheckContent).
		{filepath.Join(dir, "v2-valid.json"), runtime, "", false},
		{filepath.Join(dir, "v3-future.json"), runtime, `unsupported format "konstapel.policy.bundle/v3": this reader reads "konstapel.policy.bundle/v1" and "konstapel.policy.bundle/v2"`, true},
		{filepath.Join(dir, "v3-future.json"), v2, `unsupported format "konstapel.policy.bundle/v3"`, true},
		{filepath.Join(dir, "v2-unknown-member.json"), v2, `unknown field "crosswalks"`, false},
		{filepath.Join(dir, "v2-unsupported-parameter-contract.json"), v2, `unsupported parameterContract "konstapel.policy.parameters/v2": this reader reads "konstapel.policy.parameters/v1"`, false},
		{filepath.Join(dir, "v2-no-baselines.json"), v2, "baselines must declare at least one named baseline", false},
		{filepath.Join(dir, "v2-duplicate-key.json"), v2, `duplicate JSON key "name"`, false},
	}
	for _, tc := range cases {
		t.Run(tc.parser.name+"/"+filepath.Base(tc.file), func(t *testing.T) {
			d, err := tc.parser.parse(readFixture(t, tc.file))
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.want == "" && d == nil:
				t.Fatal("no descriptor")
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("got %v, want an error containing %q", err, tc.want)
			case tc.want != "" && errors.Is(err, ErrUnsupportedFormat) != tc.unsupported:
				t.Fatalf("errors.Is(%v, ErrUnsupportedFormat) = %t, want %t", err, !tc.unsupported, tc.unsupported)
			}
		})
	}
}

func TestDescriptorFormatMember(t *testing.T) {
	for in, want := range map[string]string{
		`{"name":"x"}`:                "format member is missing",
		`{"format":2}`:                "format member must be a string",
		`{"format":"a","format":"b"}`: "duplicate JSON key",
		`[]`:                          "decode bundle.json",
		`{"format":"konstapel.policy.bundle/v1","x":`: "decode bundle.json",
	} {
		if _, err := DescriptorFormat([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", in, err, want)
		}
	}
}

func v2Fixture(t *testing.T) *Descriptor {
	t.Helper()
	d, err := ParseDescriptorV2(readFixture(t, filepath.Join(formatFixtures, "descriptor", "v2-valid.json")))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func setRole(d *Descriptor, p, role string) {
	for i := range d.Files {
		if d.Files[i].Path == p {
			d.Files[i].Role = role
		}
	}
}

func TestDescriptorV2Rules(t *testing.T) {
	const (
		cd       = "content/oscal/component-definition.json"
		resolved = "content/baselines/ccm/resolved-catalog.json"
	)
	cases := map[string]struct {
		mutate func(*Descriptor)
		want   string
	}{
		"two checks in one engine policy": {func(d *Descriptor) {
			d.Policies[0].Checks = append(d.Policies[0].Checks, Check{"second", "second"})
		}, "exactly one check; write one policy for each check"},
		"schema without contract":   {func(d *Descriptor) { d.ParameterContract = "" }, "parameterContract is required"},
		"contract without a schema": {func(d *Descriptor) { d.Policies[0].ParameterSchema = "" }, "no policy declares a parameterSchema"},
		"duplicate baseline":        {func(d *Descriptor) { d.Baselines[1].Name = "custom" }, `duplicate baseline name "custom"`},
		"baseline name":             {func(d *Descriptor) { d.Baselines[0].Name = "Custom_1" }, "must be a DNS label"},
		"profile is a catalog":      {func(d *Descriptor) { d.Baselines[0].Profile = "content/oscal/custom/catalog.json" }, `has role "catalog", want "profile"`},
		"catalog is a source":       {func(d *Descriptor) { d.Baselines[0].Catalog = "content/oscal/custom/catalog.json" }, `want "resolved-catalog"`},
		"resolution missing": {func(d *Descriptor) { d.Baselines[0].Resolution = "content/baselines/custom/absent.json" },
			"is not in the file inventory"},
		"no mappings":         {func(d *Descriptor) { d.Baselines[0].Mappings = nil }, "mappings must name at least one component definition"},
		"repeated mapping":    {func(d *Descriptor) { d.Baselines[0].Mappings = []string{cd, cd} }, "duplicate path"},
		"mapping is a policy": {func(d *Descriptor) { d.Baselines[0].Mappings = []string{"content/policies/require-team-label.yaml"} }, `want "component-definition"`},
		"orphan resolved catalog": {func(d *Descriptor) {
			d.Baselines = d.Baselines[:1]
		}, `"content/baselines/ccm/resolved-catalog.json" (role resolved-catalog) is not used by a baseline`},
		"undeclared OSCAL document": {func(d *Descriptor) {
			for i, o := range d.OSCAL {
				if o.Path == resolved {
					d.OSCAL = append(d.OSCAL[:i:i], d.OSCAL[i+1:]...)
					break
				}
			}
		}, "is not declared in oscal"},
		"resolution record as OSCAL": {func(d *Descriptor) {
			d.OSCAL = append(d.OSCAL, OSCALDocument{Path: "content/baselines/ccm/resolution.json", Version: "1.1.3"})
		}, `has role "resolution"; an OSCAL document has role`},
		"unknown role": {func(d *Descriptor) { setRole(d, "NOTICE", "binary") }, `unknown role "binary" in format konstapel.policy.bundle/v2`},
		"v1 with baselines": {func(d *Descriptor) {
			d.Format = FormatV1
		}, "baselines exist only in format konstapel.policy.bundle/v2"},
		"v1 with a parameter contract": {func(d *Descriptor) {
			d.Format = FormatV1
		}, "parameterContract exists only in format konstapel.policy.bundle/v2"},
		"v1 with a v2 role": {func(d *Descriptor) {
			d.Format = FormatV1
		}, `unknown role "resolved-catalog" in format konstapel.policy.bundle/v1`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			d := v2Fixture(t)
			tc.mutate(d)
			err := d.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
	// Under a reporting-only contract a policy may keep several checks.
	d := v2Fixture(t)
	d.Compatibility.Provider = "konstapel-reporttest/v1"
	d.Policies[1].Checks = append(d.Policies[1].Checks, Check{"second", "second"})
	if err := d.Validate(); err != nil && strings.Contains(err.Error(), "exactly one check") {
		t.Fatalf("reporting-only contract: %v", err)
	}
}

// A v1 descriptor encodes exactly as before format v2 existed: the v2
// members are omitted, so v1 builds keep their digests.
func TestDescriptorV1EncodingUnchanged(t *testing.T) {
	raw := readFixture(t, releasedDescriptorV1)
	d, err := ParseDescriptor(raw)
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var a, b map[string]any
	if err := json.Unmarshal(raw, &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out, &b); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"baselines", "parameterContract"} {
		if _, ok := b[k]; ok {
			t.Errorf("a v1 descriptor encodes %q", k)
		}
	}
	if len(a) != len(b) {
		t.Errorf("members: released %d, re-encoded %d", len(a), len(b))
	}
}

func TestProjectFixtures(t *testing.T) {
	dir := filepath.Join(formatFixtures, "project")
	cases := map[string]struct {
		want        string
		unsupported bool
	}{
		"v1-valid.yaml":                      {"", false},
		"v2-future.yaml":                     {`unsupported format "konstapel.policy.bundle.project/v2": this reader reads "konstapel.policy.bundle.project/v1"`, true},
		"v1-unknown-member.yaml":             {"field revision not found", false},
		"v1-duplicate-key.yaml":              {`key "name" is repeated`, false},
		"v1-alias.yaml":                      {"anchors are not allowed", false},
		"v1-explicit-tag.yaml":               {"explicit tags are not allowed", false},
		"v1-multi-document.yaml":             {"exactly one YAML document", false},
		"v1-path-escape.yaml":                {"must be a clean relative path", false},
		"v1-missing-parameter-contract.yaml": {"parameterContract is required", false},
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(cases) {
		t.Fatalf("%d fixtures in %s, %d cases: every fixture needs a case", len(entries), dir, len(cases))
	}
	for file, tc := range cases {
		t.Run(file, func(t *testing.T) {
			d, err := ParseProject(readFixture(t, filepath.Join(dir, file)))
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.want == "" && (d == nil || len(d.Baselines) != 2 || d.Policies[0].ParameterSchema == ""):
				t.Fatalf("decoded %+v", d)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("got %v, want an error containing %q", err, tc.want)
			case tc.want != "" && errors.Is(err, ErrUnsupportedFormat) != tc.unsupported:
				t.Fatalf("errors.Is(%v, ErrUnsupportedFormat) = %t, want %t", err, !tc.unsupported, tc.unsupported)
			}
		})
	}
}

func TestProjectRules(t *testing.T) {
	valid := func(t *testing.T) *ProjectDefinition {
		d, err := ParseProject(readFixture(t, filepath.Join(formatFixtures, "project", "v1-valid.yaml")))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	cases := map[string]struct {
		mutate func(*ProjectDefinition)
		want   string
	}{
		"two checks in one engine policy": {func(d *ProjectDefinition) {
			d.Policies[0].Checks = append(d.Policies[0].Checks, ProjectCheck{"second", "second"})
		}, "exactly one check"},
		"policy outside policies/": {func(d *ProjectDefinition) { d.Policies[0].Path = "schemas/require-team-label.yaml" }, "must be a file under policies/"},
		"schema outside schemas/":  {func(d *ProjectDefinition) { d.Policies[0].ParameterSchema = "policies/x.json" }, "must be a file under schemas/"},
		"absolute profile":         {func(d *ProjectDefinition) { d.Baselines[0].Profile = "/etc/profile.json" }, "clean relative path"},
		"backslash mapping":        {func(d *ProjectDefinition) { d.Baselines[0].Mappings = []string{`oscal\cd.json`} }, "clean relative path"},
		"repeated policy path":     {func(d *ProjectDefinition) { d.Policies[1].Path = d.Policies[0].Path }, "duplicate path"},
		"repeated check id": {func(d *ProjectDefinition) {
			d.Policies[1].Checks[0].CheckID = d.Policies[0].Checks[0].CheckID
		}, "duplicate checkID"},
		"no baselines":           {func(d *ProjectDefinition) { d.Baselines = nil }, "at least one named baseline"},
		"repeated baseline":      {func(d *ProjectDefinition) { d.Baselines[1].Name = d.Baselines[0].Name }, "duplicate baseline name"},
		"plain http repository":  {func(d *ProjectDefinition) { d.Source.Repository = "http://git.example.com/x" }, "https URL"},
		"windows-only scope":     {func(d *ProjectDefinition) { d.Scope.OS = []string{"plan9"} }, "not a recognized"},
		"unsupported contract":   {func(d *ProjectDefinition) { d.ParameterContract = "konstapel.policy.parameters/v9" }, "unsupported parameterContract"},
		"bad compatibility":      {func(d *ProjectDefinition) { d.Compatibility.Konstapel = "latest" }, "must be SemVer"},
		"mapping is a directory": {func(d *ProjectDefinition) { d.Baselines[0].Mappings = []string{"oscal/"} }, "clean relative path"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			d := valid(t)
			tc.mutate(d)
			err := d.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
	big := make([]byte, MaxProjectBytes+1)
	if _, err := ParseProject(big); err == nil || !strings.Contains(err.Error(), "more than the limit") {
		t.Fatalf("oversized definition: %v", err)
	}
}

// The "Format versions" table of docs/policy-bundles.md names every format
// identifier that this package defines or allocates, released and new.
func TestFormatTableDocumented(t *testing.T) {
	doc := string(readFixture(t, "../../docs/policy-bundles.md"))
	start := strings.Index(doc, "\n## Format versions\n")
	if start < 0 {
		t.Fatal("docs/policy-bundles.md has no Format versions section")
	}
	section := doc[start+1:]
	if end := strings.Index(section[1:], "\n## "); end >= 0 {
		section = section[:end+1]
	}
	for _, id := range []string{
		FormatV1, FormatV2, ArtifactType, ArtifactTypeV2, ProjectFormatV1, ParameterContractV1,
		LockFormatV1, ResolutionFormatV1, TestsFormatV1, TestResultFormatV1, BuildFormatV1,
	} {
		if !strings.Contains(section, "`"+id+"`") {
			t.Errorf("the Format versions table does not name `%s`", id)
		}
	}
	if FrozenVersion != 1 || FrozenVersionV2 != 2 || !strings.Contains(section, "| Frozen bundle | `bundle/identity.json` `frozenVersion` | 1 | 2 |") {
		t.Errorf("the Format versions table does not record frozenVersion %d and its successor %d", FrozenVersion, FrozenVersionV2)
	}
}
