package scaffold

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/oscalresolve"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
)

const (
	repo      = "https://git.example.com/acme/policies"
	reference = "../oscalresolve/testdata/reference/"
	schema113 = "../../../content/schemas/oscal-1.1.3.json"
)

var fixed = time.Date(2026, 12, 21, 10, 30, 0, 0, time.UTC)

func plan(t *testing.T, o Options) []File {
	t.Helper()
	files, err := Plan(o)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func paths(files []File) []string {
	var out []string
	for _, f := range files {
		out = append(out, f.Path)
	}
	return out
}

func file(t *testing.T, files []File, p string) []byte {
	t.Helper()
	for _, f := range files {
		if f.Path == p {
			return f.Data
		}
	}
	t.Fatalf("no file %s in %q", p, paths(files))
	return nil
}

func doc(path string) Document {
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	return Document{Name: filepath.Base(path), Data: raw}
}

var uuidPattern = regexp.MustCompile(`"uuid": "([0-9a-f-]{36})"`)

// TestGeneratedTree: the files of a new project without supplied
// documents. docs/policy-bundles.md "Bundle projects" shows this tree.
func TestGeneratedTree(t *testing.T) {
	want := []string{
		"bundle.yaml",
		"oscal/catalog.json",
		"oscal/component-definition.json",
		"oscal/profile.json",
		"policies/require-labels.yaml",
		"schemas/require-labels.json",
		"tests/require-labels/fail.yaml",
		"tests/require-labels/invalid-undeclared-member.json",
		"tests/require-labels/parameters.json",
		"tests/require-labels/pass.yaml",
		"tests/require-labels/tests.yaml",
	}
	if got := paths(plan(t, Options{Name: "acme", Repository: repo, Now: fixed})); !slices.Equal(got, want) {
		t.Errorf("tree\n got %q\nwant %q", got, want)
	}
	raw, err := os.ReadFile("../../../docs/policy-bundles.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range want {
		if !strings.Contains(string(raw), p) {
			t.Errorf("docs/policy-bundles.md does not name the generated file %s", p)
		}
	}
}

// TestStableIdentities: every generated UUID is a version 5 UUID of the
// project identity and a role. The same inputs give the same bytes; another
// time changes only last-modified; another repository or name changes
// every UUID.
func TestStableIdentities(t *testing.T) {
	o := Options{Name: "acme", Repository: repo, Now: fixed}
	a, b := plan(t, o), plan(t, o)
	for i := range a {
		if a[i].Path != b[i].Path || !bytes.Equal(a[i].Data, b[i].Data) {
			t.Errorf("%s differs between two plans", a[i].Path)
		}
	}
	ids := map[string]string{}
	for _, f := range a {
		for _, m := range uuidPattern.FindAllStringSubmatch(string(f.Data), -1) {
			u, err := uuid.Parse(m[1])
			if err != nil || u.Version() != 5 {
				t.Errorf("%s: %s is not a version 5 UUID", f.Path, m[1])
			}
			if prev, dup := ids[m[1]]; dup {
				t.Errorf("%s repeats the UUID of %s", f.Path, prev)
			}
			ids[m[1]] = f.Path
		}
	}
	for _, role := range []string{"catalog", "profile", "component-definition", "component/software", "component/validation", "control-implementation", "implemented-requirement/require-labels"} {
		if _, ok := ids[ID(repo, "acme", role)]; !ok {
			t.Errorf("no generated UUID for role %s", role)
		}
	}
	if len(ids) != 7 {
		t.Errorf("%d generated UUIDs, want 7", len(ids))
	}

	later := o
	later.Now = fixed.Add(48 * time.Hour)
	stamp := regexp.MustCompile(`"last-modified": "[^"]*"`)
	for i, f := range plan(t, later) {
		if !bytes.Equal(stamp.ReplaceAll(f.Data, nil), stamp.ReplaceAll(a[i].Data, nil)) {
			t.Errorf("%s: another time changes more than last-modified", f.Path)
		}
	}
	for _, other := range []Options{
		{Name: "acme", Repository: repo + "-fork", Now: fixed},
		{Name: "acme2", Repository: repo, Now: fixed},
	} {
		for _, f := range plan(t, other) {
			for _, m := range uuidPattern.FindAllStringSubmatch(string(f.Data), -1) {
				if _, same := ids[m[1]]; same {
					t.Errorf("%+v: %s keeps the UUID %s", other, f.Path, m[1])
				}
			}
		}
	}
}

// TestIdentityNamespaceIsFrozen: changing the namespace or the name layout
// would give new projects other identities. Each value below is the UUID
// of the documented derivation.
func TestIdentityNamespaceIsFrozen(t *testing.T) {
	want := uuid.NewSHA1(uuid.MustParse("5c0f3d7e-8a52-4d0b-9a8e-2f6b1e4c7d31"),
		[]byte("konstapel.policy.bundle.project/v1\x00"+repo+"\x00acme\x00catalog")).String()
	if got := ID(repo, "acme", "catalog"); got != want {
		t.Errorf("ID %s, want %s", got, want)
	}
}

// TestGeneratedContentIsValid: the generated documents are valid OSCAL
// 1.1.3, the definition parses, the schema compiles under the parameter
// contract and accepts the example values, and the example policy is one
// single-validation ValidatingPolicy with the reserved params variable.
func TestGeneratedContentIsValid(t *testing.T) {
	files := plan(t, Options{Name: "acme", Repository: repo, Now: fixed})
	dir := t.TempDir()
	if err := Write(dir, files); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"oscal/catalog.json", "oscal/profile.json", "oscal/component-definition.json"} {
		if err := assessment.Schema(filepath.Join(dir, p), schema113); err != nil {
			t.Errorf("%s is not valid OSCAL 1.1.3: %v", p, err)
		}
	}
	def, err := bundle.ParseProject(file(t, files, "bundle.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if def.Name != "acme" || def.Version != DefaultVersion || def.Baselines[0].Name != DefaultBaseline ||
		def.Compatibility.Konstapel != MinimumKonstapel || def.Source.Repository != repo {
		t.Errorf("definition %+v", def)
	}
	s, err := parameters.CompileSchema(file(t, files, "schemas/require-labels.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, eff, err := s.EffectiveJSON(file(t, files, "tests/require-labels/parameters.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(eff), `{"allowedValues":[],"key":"owner"}`) {
		t.Errorf("effective values %s lack the allowedValues default", eff)
	}
	if _, _, err := s.EffectiveJSON([]byte(`{}`)); err == nil {
		t.Error("the schema accepts values without labels")
	}

	var pol struct {
		APIVersion string `yaml:"apiVersion"`
		Kind       string `yaml:"kind"`
		Metadata   struct {
			Name string `yaml:"name"`
		} `yaml:"metadata"`
		Spec struct {
			Variables []struct {
				Name string `yaml:"name"`
			} `yaml:"variables"`
			Validations []any `yaml:"validations"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(file(t, files, "policies/require-labels.yaml"), &pol); err != nil {
		t.Fatal(err)
	}
	var params int
	for _, v := range pol.Spec.Variables {
		if v.Name == "params" {
			params++
		}
	}
	if pol.APIVersion != "policies.kyverno.io/v1" || pol.Kind != "ValidatingPolicy" || pol.Metadata.Name != def.Policies[0].Name ||
		len(pol.Spec.Validations) != 1 || params != 1 {
		t.Errorf("example policy %+v", pol)
	}

	// The component definition maps the check to no control: its one
	// implemented requirement is the placeholder, and no statement is
	// claimed.
	var cd struct {
		CD struct {
			Components []struct {
				Type  string `json:"type"`
				Title string `json:"title"`
				CI    []struct {
					Source string `json:"source"`
					IR     []struct {
						ControlID  string `json:"control-id"`
						Statements []any  `json:"statements"`
					} `json:"implemented-requirements"`
				} `json:"control-implementations"`
			} `json:"components"`
		} `json:"component-definition"`
	}
	if err := json.Unmarshal(file(t, files, "oscal/component-definition.json"), &cd); err != nil {
		t.Fatal(err)
	}
	ir := cd.CD.Components[0].CI[0].IR
	if len(ir) != 1 || ir[0].ControlID != PlaceholderControl || ir[0].Statements != nil || cd.CD.Components[0].CI[0].Source != "profile.json" ||
		cd.CD.Components[1].Type != "validation" || cd.CD.Components[1].Title != assessment.ProviderID {
		t.Errorf("component definition %+v", cd)
	}
	p, err := bundle.LoadProject(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Placeholders) != 1 || !errors.Is(p.CheckDistributable(), bundle.ErrUnresolvedMapping) {
		t.Errorf("placeholders %v", p.Placeholders)
	}
}

// requireResolver returns a Resolver for the installed oscal-cli, as the
// tests of oscalresolve do.
func requireResolver(t *testing.T) oscalresolve.Resolver {
	t.Helper()
	if _, err := oscalresolve.Resolver.Check(oscalresolve.Resolver{}, context.Background()); err != nil {
		if os.Getenv("KONSTAPEL_REQUIRE_OSCAL_RESOLVER") != "" {
			t.Fatalf("%s is required (KONSTAPEL_REQUIRE_OSCAL_RESOLVER is set): %v", oscalresolve.ToolName, err)
		}
		t.Skipf("%s is not installed; run the tests in the Devbox environment", oscalresolve.ToolName)
	}
	return oscalresolve.Resolver{}
}

// TestBaselinesResolve: the pinned resolver resolves the baseline profile
// of a generated project, of a project with supplied catalogs and of a
// project with a supplied profile.
func TestBaselinesResolve(t *testing.T) {
	r := requireResolver(t)
	for _, tc := range []struct {
		name     string
		o        Options
		controls []string
	}{
		{"generated", Options{}, []string{`"id": "example-1"`}},
		{"supplied catalogs", Options{Catalogs: []Document{doc(reference + "catalog-a.json"), doc(reference + "catalog-b.json")}}, []string{`"id": "org-1"`, `"id": "org-2"`}},
		{"supplied profile", Options{Profile: ptr(doc(reference + "profile-base.json")), Catalogs: []Document{doc(reference + "catalog-a.json")}}, []string{`"id": "org-1.1"`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.o.Name, tc.o.Repository, tc.o.Now = "acme", repo, fixed
			dir := t.TempDir()
			if err := Write(dir, plan(t, tc.o)); err != nil {
				t.Fatal(err)
			}
			p, err := bundle.LoadProject(dir)
			if err != nil {
				t.Fatal(err)
			}
			res, err := r.Resolve(context.Background(), oscalresolve.Request{Root: filepath.Join(dir, "oscal"), Profile: strings.TrimPrefix(p.Definition.Baselines[0].Profile, "oscal/")})
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range tc.controls {
				if !strings.Contains(string(res.Catalog), c) {
					t.Errorf("resolved catalog lacks %s", c)
				}
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

// TestSuppliedDocuments: supplied documents are copied unchanged and
// replace only the documents of their kind; a wrong model, a repeated key,
// a file name that is not .json and two documents with one name fail.
func TestSuppliedDocuments(t *testing.T) {
	base := Options{Name: "acme", Repository: repo, Now: fixed}
	catA, catB, prof := doc(reference+"catalog-a.json"), doc(reference+"catalog-b.json"), doc(reference+"profile-base.json")
	cdDoc := Document{Name: "mappings.json", Data: []byte(`{"component-definition": {"uuid": "11111111-2222-4333-8444-555555555555"}}`)}

	o := base
	o.Catalogs = []Document{catA, catB}
	files := plan(t, o)
	if !bytes.Equal(file(t, files, "oscal/catalog-a.json"), catA.Data) || !bytes.Equal(file(t, files, "oscal/catalog-b.json"), catB.Data) {
		t.Error("supplied catalogs are not copied unchanged")
	}
	if slices.Contains(paths(files), "oscal/catalog.json") {
		t.Error("a catalog is generated next to the supplied catalogs")
	}
	prof1 := string(file(t, files, "oscal/profile.json"))
	if !strings.Contains(prof1, `"href": "catalog-a.json"`) || !strings.Contains(prof1, `"href": "catalog-b.json"`) || !strings.Contains(prof1, `"include-all": {}`) {
		t.Errorf("generated profile does not import the supplied catalogs:\n%s", prof1)
	}

	o = base
	o.Profile, o.Catalogs, o.ComponentDefinitions, o.Baseline = &prof, []Document{catA}, []Document{cdDoc}, "org"
	files = plan(t, o)
	if got := paths(files); slices.Contains(got, "oscal/profile.json") || slices.Contains(got, "oscal/catalog.json") || slices.Contains(got, "oscal/component-definition.json") {
		t.Errorf("documents generated next to supplied ones: %q", got)
	}
	var supplied []string
	for _, f := range files {
		if f.Supplied {
			supplied = append(supplied, f.Path)
		}
	}
	if !slices.Equal(supplied, []string{"oscal/catalog-a.json", "oscal/mappings.json", "oscal/profile-base.json"}) {
		t.Errorf("supplied %q", supplied)
	}
	def, err := bundle.ParseProject(file(t, files, "bundle.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if b := def.Baselines[0]; b.Name != "org" || b.Profile != "oscal/profile-base.json" || !slices.Equal(b.Mappings, []string{"oscal/mappings.json"}) {
		t.Errorf("baseline %+v", b)
	}
	dir := t.TempDir()
	if err := Write(dir, files); err != nil {
		t.Fatal(err)
	}
	p, err := bundle.LoadProject(dir)
	if err != nil || len(p.Placeholders) != 0 || p.CheckDistributable() != nil {
		t.Errorf("project with supplied mappings: %v %v", p, err)
	}

	for _, tc := range []struct {
		name string
		mod  func(*Options)
		want string
	}{
		{"catalog as profile", func(o *Options) { o.Profile = &catA }, "supplied profile: catalog-a.json is not an OSCAL profile document"},
		{"profile as catalog", func(o *Options) { o.Catalogs = []Document{prof} }, "supplied catalog: profile-base.json is not an OSCAL catalog document"},
		{"repeated key", func(o *Options) {
			o.ComponentDefinitions = []Document{{Name: "x.json", Data: []byte(`{"component-definition": {"uuid": "a", "uuid": "b"}}`)}}
		}, `duplicate JSON key "uuid"`},
		{"not json", func(o *Options) { o.Catalogs = []Document{{Name: "catalog.xml", Data: catA.Data}} }, "must end in .json"},
		{"same name", func(o *Options) { o.Catalogs = []Document{catA, catA} }, "two documents have the project path oscal/catalog-a.json"},
		{"generated name", func(o *Options) { o.Catalogs = []Document{{Name: "profile.json", Data: catA.Data}} }, "two documents have the project path oscal/profile.json"},
		{"path in name", func(o *Options) { o.Catalogs = []Document{{Name: "../catalog.json", Data: catA.Data}} }, "must end in .json"},
		{"http repository", func(o *Options) { o.Repository = "http://git.example.com/x" }, "must be an https URL"},
		{"repository credentials", func(o *Options) { o.Repository = "https://user:pw@git.example.com/x" }, "must be an https URL without credentials"},
		{"bad name", func(o *Options) { o.Name = "Acme Policies" }, `name "Acme Policies" must be a DNS label`},
		{"bad baseline", func(o *Options) { o.Baseline = "NIST 800" }, `name "NIST 800" must be a DNS label`},
		{"bad version", func(o *Options) { o.Version = "1" }, `version "1" must be SemVer`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := base
			tc.mod(&o)
			if _, err := Plan(o); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want %q", err, tc.want)
			}
		})
	}
}

func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if d.IsDir() {
			out[rel] = "dir"
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			target, err := os.Readlink(p)
			out[rel] = "link " + target
			return err
		}
		raw, err := os.ReadFile(p)
		out[rel] = string(raw)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestWriteRefusesOverwrite: init writes into an existing directory with
// other files, but when one of its files or a parent of one exists, it
// writes nothing, names every conflict and leaves the directory unchanged.
func TestWriteRefusesOverwrite(t *testing.T) {
	files := plan(t, Options{Name: "acme", Repository: repo, Now: fixed})

	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "NOTES.txt"), []byte("mine\n"), 0o644)
	os.Mkdir(filepath.Join(dir, "oscal"), 0o755)
	if err := Write(dir, files); err != nil {
		t.Fatalf("existing directory with other files: %v", err)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "NOTES.txt")); string(raw) != "mine\n" {
		t.Error("NOTES.txt changed")
	}

	for _, tc := range []struct {
		name  string
		setup func(dir string)
		want  string
	}{
		{"same project again", func(dir string) { Write(dir, files) }, "bundle.yaml, oscal/catalog.json"},
		{"one file", func(dir string) {
			os.MkdirAll(filepath.Join(dir, "policies"), 0o755)
			os.WriteFile(filepath.Join(dir, "policies/require-labels.yaml"), []byte("mine\n"), 0o644)
		}, "policies/require-labels.yaml already exists in"},
		{"file where a directory goes", func(dir string) { os.WriteFile(filepath.Join(dir, "tests"), []byte("mine\n"), 0o644) }, "tests already exists"},
		{"symbolic link", func(dir string) { os.Symlink("/etc/hostname", filepath.Join(dir, "bundle.yaml")) }, "bundle.yaml already exists"},
		{"dangling symbolic link", func(dir string) { os.Symlink("absent", filepath.Join(dir, "bundle.yaml")) }, "bundle.yaml already exists"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.setup(dir)
			before := snapshot(t, dir)
			err := Write(dir, files)
			if !errors.Is(err, fs.ErrExist) || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "wrote nothing") {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
			if after := snapshot(t, dir); !mapsEqual(before, after) {
				t.Errorf("the directory changed:\nbefore %v\nafter  %v", keys(before), keys(after))
			}
		})
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// TestWriteUndoesAPartialProject: when a file cannot be created after
// the check, the files and directories that Write created are removed.
func TestWriteUndoesAPartialProject(t *testing.T) {
	dir := t.TempDir()
	files := []File{{Path: "a/one.txt", Data: []byte("1")}, {Path: "b/two.txt", Data: []byte("2")}, {Path: "b/two.txt", Data: []byte("again")}}
	err := Write(dir, files)
	if !errors.Is(err, fs.ErrExist) {
		t.Fatalf("error %v", err)
	}
	if got := snapshot(t, dir); len(got) != 1 {
		t.Errorf("left %v", keys(got))
	}
}
