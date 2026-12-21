package bundle_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/oscalresolve"
	"github.com/backend-bunny/Konstapel/internal/bundle/scaffold"
)

// Source-project loading (enable-independent-bundle-authoring task 1.3).

const loadDefinition = `format: konstapel.policy.bundle.project/v1
name: acme-labels
version: 0.1.0
source:
  repository: https://git.example.com/acme/policies
scope:
  workloads: [Pod]
  os: [linux]
compatibility:
  provider: konstapel-kyverno/v1
  konstapel: 0.7.0
parameterContract: konstapel.policy.parameters/v1
policies:
  - name: require-team-label
    path: policies/require-team-label.yaml
    parameterSchema: schemas/require-team-label.json
    checks:
      - ruleID: require-team-label
        checkID: require-team-label
baselines:
  - name: custom
    profile: oscal/custom/profile.json
    mappings: [oscal/component-definition.json, oscal/extra.json]
  - name: ccm
    profile: oscal/ccm/profile.json
    mappings: [oscal/component-definition.json]
`

const placeholderProp = `{"name": "mapping-placeholder", "ns": "https://konstapel.dev/ns", "value": "unresolved"}`

// writeProject writes a project with the given files over a default set.
// A nil value removes the file.
func writeProject(t *testing.T, override map[string]*string) string {
	t.Helper()
	s := func(v string) *string { return &v }
	files := map[string]*string{
		"bundle.yaml":                      s(loadDefinition),
		"policies/require-team-label.yaml": s("kind: ValidatingPolicy\n"),
		"schemas/require-team-label.json":  s("{}\n"),
		"oscal/custom/profile.json":        s(`{"profile": {"uuid": "u"}}`),
		"oscal/ccm/profile.json":           s(`{"profile": {"uuid": "u"}}`),
		"oscal/component-definition.json":  s(`{"component-definition": {"components": [{"control-implementations": [{"implemented-requirements": [{"control-id": "x", "props": [` + placeholderProp + `]}, {"control-id": "y"}]}]}]}}`),
		"oscal/extra.json":                 s(`{"component-definition": {"a/b~c": {"props": [{"name": "Rule_Id", "value": "r"}, ` + placeholderProp + `]}}}`),
		"NOTES.txt":                        s("unrelated author file\n"),
	}
	for k, v := range override {
		files[k] = v
	}
	dir := t.TempDir()
	for name, data := range files {
		if data == nil {
			continue
		}
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(*data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestLoadProjectPlaceholders(t *testing.T) {
	dir := writeProject(t, nil)
	p, err := bundle.LoadProject(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p.Definition.Name != "acme-labels" || p.Dir != dir {
		t.Errorf("loaded %q from %q", p.Definition.Name, p.Dir)
	}
	want := []string{
		"oscal/component-definition.json#/component-definition/components/0/control-implementations/0/implemented-requirements/0 (baseline custom, ccm)",
		"oscal/extra.json#/component-definition/a~1b~0c (baseline custom)",
	}
	var got []string
	for _, ph := range p.Placeholders {
		got = append(got, ph.String())
	}
	if !slices.Equal(got, want) {
		t.Errorf("placeholders\n got %q\nwant %q", got, want)
	}
	err = p.CheckDistributable()
	var ue *bundle.UnresolvedMappingError
	if !errors.Is(err, bundle.ErrUnresolvedMapping) || !errors.As(err, &ue) || len(ue.Placeholders) != 2 {
		t.Fatalf("CheckDistributable: %v", err)
	}
	for _, w := range append(want, "unresolved mapping placeholder: 2", `remove its "mapping-placeholder" property`) {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("error %q does not contain %q", err, w)
		}
	}

	// A placeholder in another namespace or under another name is not the
	// marker; without the marker the project is distributable.
	resolved := `{"component-definition": {"props": [{"name": "mapping-placeholder", "ns": "https://example.com/ns", "value": "unresolved"}, {"name": "placeholder", "ns": "https://konstapel.dev/ns"}]}}`
	dir = writeProject(t, map[string]*string{"oscal/component-definition.json": &resolved, "oscal/extra.json": &resolved})
	if p, err = bundle.LoadProject(dir); err != nil {
		t.Fatal(err)
	}
	if len(p.Placeholders) != 0 || p.CheckDistributable() != nil {
		t.Errorf("resolved project: placeholders %v, %v", p.Placeholders, p.CheckDistributable())
	}
	// A marker with another value is still a placeholder.
	other := `{"component-definition": {"props": [{"name": "mapping-placeholder", "ns": "https://konstapel.dev/ns", "value": "reviewed"}]}}`
	dir = writeProject(t, map[string]*string{"oscal/extra.json": &other})
	if p, err = bundle.LoadProject(dir); err != nil || len(p.Placeholders) != 2 {
		t.Errorf("marker with another value: %v %v", p, err)
	}
}

func TestLoadProjectRefusals(t *testing.T) {
	s := func(v string) *string { return &v }
	for _, tc := range []struct {
		name     string
		override map[string]*string
		link     [2]string // symlink target, link path
		want     string
	}{
		{"no definition", map[string]*string{"bundle.yaml": nil}, [2]string{}, "bundle.yaml does not exist"},
		{"invalid definition", map[string]*string{"bundle.yaml": s(loadDefinition + "extra: 1\n")}, [2]string{}, "field extra not found"},
		{"missing policy", map[string]*string{"policies/require-team-label.yaml": nil}, [2]string{}, "policies[0].path: policies/require-team-label.yaml does not exist"},
		{"missing schema", map[string]*string{"schemas/require-team-label.json": nil}, [2]string{}, "policies[0].parameterSchema: schemas/require-team-label.json does not exist"},
		{"missing profile", map[string]*string{"oscal/ccm/profile.json": nil}, [2]string{}, `baselines[1] "ccm" profile: oscal/ccm/profile.json does not exist`},
		{"missing mapping", map[string]*string{"oscal/extra.json": nil}, [2]string{}, "mapping oscal/extra.json (baseline custom): oscal/extra.json does not exist"},
		{"profile is a catalog", map[string]*string{"oscal/ccm/profile.json": s(`{"catalog": {}}`)}, [2]string{}, `oscal/ccm/profile.json is not an OSCAL profile document (top-level members ["catalog"])`},
		{"mapping is a profile", map[string]*string{"oscal/extra.json": s(`{"profile": {}}`)}, [2]string{}, "oscal/extra.json is not an OSCAL component-definition document"},
		{"two models", map[string]*string{"oscal/extra.json": s(`{"profile": {}, "component-definition": {}}`)}, [2]string{}, "is not an OSCAL component-definition document"},
		{"duplicate key hides a placeholder", map[string]*string{"oscal/extra.json": s(`{"component-definition": {"props": [` + placeholderProp + `], "props": []}}`)}, [2]string{}, `duplicate JSON key "props"`},
		{"invalid JSON", map[string]*string{"oscal/extra.json": s(`{"component-definition": `)}, [2]string{}, "oscal/extra.json: invalid JSON"},
		{"trailing data", map[string]*string{"oscal/extra.json": s(`{"component-definition": {}} {}`)}, [2]string{}, "trailing data"},
		{"symlinked file", map[string]*string{"oscal/extra.json": nil}, [2]string{"component-definition.json", "oscal/extra.json"}, "oscal/extra.json is a symbolic link"},
		{"symlinked directory", map[string]*string{"oscal/ccm/profile.json": nil}, [2]string{"custom", "oscal/ccm"}, "oscal/ccm is a symbolic link"},
		{"directory", map[string]*string{"schemas/require-team-label.json": nil, "schemas/require-team-label.json/x": s("")}, [2]string{}, "schemas/require-team-label.json is not a regular file"},
		{"symlinked definition", map[string]*string{"bundle.yaml": nil, "other.yaml": s(loadDefinition)}, [2]string{"other.yaml", "bundle.yaml"}, "bundle.yaml is a symbolic link"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeProject(t, tc.override)
			if tc.link[1] != "" {
				if err := os.Symlink(tc.link[0], filepath.Join(dir, filepath.FromSlash(tc.link[1]))); err != nil {
					t.Fatal(err)
				}
			}
			_, err := bundle.LoadProject(dir)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want %q", err, tc.want)
			}
		})
	}
	if _, err := bundle.LoadProject(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Error("a missing project directory loads")
	}
}

// TestLoadProjectFromAnyDirectory: a project loads by an absolute or a
// relative path from a working directory outside it, and a scaffolded
// project loads with its generated placeholder.
func TestLoadProjectFromAnyDirectory(t *testing.T) {
	base := t.TempDir()
	files, err := scaffold.Plan(scaffold.Options{Name: "acme", Repository: "https://git.example.com/acme/policies", Now: time.Unix(0, 0)})
	if err != nil {
		t.Fatal(err)
	}
	proj := filepath.Join(base, "repo", "bundles", "acme")
	if err := scaffold.Write(proj, files); err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Join(base, "repo"))
	for _, dir := range []string{proj, filepath.Join("bundles", "acme")} {
		p, err := bundle.LoadProject(dir)
		if err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
		if len(p.Placeholders) != 1 || p.Placeholders[0].Path != "oscal/component-definition.json" || !errors.Is(p.CheckDistributable(), bundle.ErrUnresolvedMapping) {
			t.Errorf("%s: placeholders %v", dir, p.Placeholders)
		}
		raw, err := p.ReadFile("policies/require-labels.yaml", 1<<20)
		if err != nil || !strings.Contains(string(raw), "kind: ValidatingPolicy") {
			t.Errorf("ReadFile: %v", err)
		}
		if _, err := p.ReadFile("policies/require-labels.yaml", 10); err == nil || !strings.Contains(err.Error(), "larger than 10 bytes") {
			t.Errorf("ReadFile limit: %v", err)
		}
		for _, bad := range []string{"../repo/x", "/etc/passwd", "policies/../bundle.yaml", "policies/absent.yaml"} {
			if _, err := p.ReadFile(bad, 1<<20); err == nil {
				t.Errorf("ReadFile(%q) succeeded", bad)
			}
		}
	}
}

func TestProjectDocumentBoundMatchesResolver(t *testing.T) {
	if bundle.MaxProjectDocumentBytes != oscalresolve.MaxDocumentBytes {
		t.Errorf("MaxProjectDocumentBytes %d, oscalresolve.MaxDocumentBytes %d", bundle.MaxProjectDocumentBytes, oscalresolve.MaxDocumentBytes)
	}
}
