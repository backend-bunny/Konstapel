// Package scaffold creates a new bundle project: "konstapel bundle init"
// (enable-independent-bundle-authoring task 1.3).
//
// A new project holds editable boilerplate: bundle.yaml, one
// single-validation example policy with its parameter schema, example test
// inputs and OSCAL documents. The author can supply existing OSCAL
// catalogs, a profile and component definitions; the scaffold copies their
// bytes unchanged and generates only the documents that are missing.
//
// The scaffold claims no compliance. A component definition that it
// generates maps the example check to no control: its implemented
// requirement carries the unresolved mapping placeholder
// (bundle.MappingPlaceholderProp), which bundle.LoadProject reports and
// bundle.Project.CheckDistributable refuses. The scaffold writes no
// publisher identity, signing key or license.
//
// Identities: every UUID that the scaffold generates is a UUID version 5
// of the project identity (source repository and bundle name) and a fixed
// role name, so the same inputs give the same UUIDs. The scaffold writes
// them into the documents; later operations read them from there and never
// generate them again. A supplied document keeps its own UUIDs.
//
// The scaffold never replaces a file: when any file that it would write
// exists, it writes nothing.
package scaffold

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle"
)

// Defaults of Options.
const (
	DefaultVersion  = "0.1.0"
	DefaultBaseline = "custom"
	// MinimumKonstapel is the compatibility.konstapel of a new project: the
	// first release that reads format v2 bundles.
	MinimumKonstapel = "0.7.0"
	// OSCALVersion is the OSCAL version of the generated documents.
	OSCALVersion = "1.1.3"
	// ExamplePolicy is the name, rule ID and check ID of the example check.
	ExamplePolicy = "require-labels"
	// PlaceholderControl is the control-id of a generated implemented
	// requirement. It names no control of any catalog.
	PlaceholderControl = "replace-with-a-control-id"
)

// Generated project paths.
const (
	pathCatalog             = "oscal/catalog.json"
	pathProfile             = "oscal/profile.json"
	pathComponentDefinition = "oscal/component-definition.json"
)

// identityNamespace is the UUID namespace of generated identities. Do not
// change it: a change gives every new project other UUIDs.
var identityNamespace = uuid.MustParse("5c0f3d7e-8a52-4d0b-9a8e-2f6b1e4c7d31")

// Document is an existing OSCAL document that the author supplies.
type Document struct {
	// Name is the file name in the project, below oscal/.
	Name string
	// Data are the unchanged bytes.
	Data []byte
}

// Options describe a new project.
type Options struct {
	// Name is the bundle name, a DNS label.
	Name string
	// Repository is the https URL of the source repository of the project.
	Repository string
	// Version is the SemVer of the first bundle (DefaultVersion if empty).
	Version string
	// Baseline is the name of the baseline (DefaultBaseline if empty).
	Baseline string
	// Catalogs, Profile and ComponentDefinitions are supplied documents.
	// With a Profile, the scaffold generates no catalog and no profile;
	// with Catalogs only, it generates a profile that imports all of
	// their controls. With ComponentDefinitions, it generates no
	// component definition.
	Catalogs             []Document
	Profile              *Document
	ComponentDefinitions []Document
	// Now is the time for the metadata last-modified of generated OSCAL
	// documents. It is not part of an identity. Zero means time.Now.
	Now time.Time
}

// File is one file of a new project.
type File struct {
	// Path is the slash-separated project path.
	Path string
	Data []byte
	// Supplied is true for a copy of a supplied document.
	Supplied bool
}

// Plan returns the files of a new project in path order. It writes
// nothing.
func Plan(o Options) ([]File, error) {
	if o.Version == "" {
		o.Version = DefaultVersion
	}
	if o.Baseline == "" {
		o.Baseline = DefaultBaseline
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if err := checkRepository(o.Repository); err != nil {
		return nil, err
	}
	g := generator{o: o, modified: o.Now.UTC().Truncate(time.Second).Format(time.RFC3339)}
	files := map[string]File{}
	add := func(f File) error {
		if _, dup := files[f.Path]; dup {
			return fmt.Errorf("two documents have the project path %s; give the supplied documents different file names", f.Path)
		}
		files[f.Path] = f
		return nil
	}
	supply := func(d Document, model string) (string, error) {
		if d.Name != path.Base(d.Name) || d.Name == "" || d.Name == "." || d.Name == ".." || strings.Contains(d.Name, `\`) || path.Ext(d.Name) != ".json" {
			return "", fmt.Errorf("supplied %s %q: the file name must end in .json", model, d.Name)
		}
		if len(d.Data) > bundle.MaxProjectDocumentBytes {
			return "", fmt.Errorf("supplied %s %s is larger than %d bytes", model, d.Name, bundle.MaxProjectDocumentBytes)
		}
		if err := bundle.DecodeOSCAL(d.Name, d.Data, model); err != nil {
			return "", fmt.Errorf("supplied %s: %w", model, err)
		}
		p := "oscal/" + d.Name
		return p, add(File{Path: p, Data: d.Data, Supplied: true})
	}

	var catalogs []string
	for _, c := range o.Catalogs {
		p, err := supply(c, "catalog")
		if err != nil {
			return nil, err
		}
		catalogs = append(catalogs, p)
	}
	var profile string
	switch {
	case o.Profile != nil:
		p, err := supply(*o.Profile, "profile")
		if err != nil {
			return nil, err
		}
		profile = p
	default:
		if len(catalogs) == 0 {
			if err := add(File{Path: pathCatalog, Data: g.catalog()}); err != nil {
				return nil, err
			}
			catalogs = []string{pathCatalog}
		}
		if err := add(File{Path: pathProfile, Data: g.profile(catalogs)}); err != nil {
			return nil, err
		}
		profile = pathProfile
	}
	var mappings []string
	for _, c := range o.ComponentDefinitions {
		p, err := supply(c, "component-definition")
		if err != nil {
			return nil, err
		}
		mappings = append(mappings, p)
	}
	if len(mappings) == 0 {
		if err := add(File{Path: pathComponentDefinition, Data: g.componentDefinition(profile)}); err != nil {
			return nil, err
		}
		mappings = []string{pathComponentDefinition}
	}

	def, err := g.definition(profile, mappings)
	if err != nil {
		return nil, err
	}
	for _, f := range append([]File{{Path: bundle.ProjectFile, Data: def}}, templates()...) {
		if err := add(f); err != nil {
			return nil, err
		}
	}
	out := make([]File, 0, len(files))
	for _, f := range files {
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	return out, nil
}

func checkRepository(r string) error {
	u, err := url.Parse(r)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		strings.ContainsFunc(r, func(c rune) bool { return c <= ' ' || c == 0x7f }) {
		return fmt.Errorf("the repository %q must be an https URL without credentials, query or fragment", r)
	}
	return nil
}

// Write creates the files below dir. It creates dir when it does not
// exist. When any file exists, or a path element is not a directory, it
// writes nothing and names every such file. It creates each file
// exclusively and removes the files that it created when a later file
// fails.
func Write(dir string, files []File) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	var exist []string
	for _, f := range files {
		elems := strings.Split(f.Path, "/")
		for i := range elems {
			at := strings.Join(elems[:i+1], "/")
			info, err := root.Lstat(at)
			if errors.Is(err, fs.ErrNotExist) {
				break
			}
			if err != nil {
				return err
			}
			if i == len(elems)-1 || !info.IsDir() {
				exist = append(exist, at)
				break
			}
		}
	}
	if len(exist) > 0 {
		slices.Sort(exist)
		return &ExistError{Dir: dir, Paths: slices.Compact(exist)}
	}
	var created []string
	undo := func() {
		for _, p := range slices.Backward(created) {
			root.Remove(p)
		}
	}
	for _, f := range files {
		if d := path.Dir(f.Path); d != "." {
			if err := mkdirAll(root, d, &created); err != nil {
				undo()
				return err
			}
		}
		h, err := root.OpenFile(f.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			undo()
			return err
		}
		created = append(created, f.Path)
		_, werr := h.Write(f.Data)
		if cerr := h.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			undo()
			return werr
		}
	}
	return nil
}

// ExistError names the files of a new project that exist. It matches
// fs.ErrExist.
type ExistError struct {
	Dir   string
	Paths []string
}

func (e *ExistError) Error() string {
	verb := "exist"
	if len(e.Paths) == 1 {
		verb = "exists"
	}
	return fmt.Sprintf("%s already %s in %s; init does not replace a file, and it wrote nothing", strings.Join(e.Paths, ", "), verb, e.Dir)
}

func (e *ExistError) Is(target error) bool { return target == fs.ErrExist }

// mkdirAll creates the missing directories of d and records them.
func mkdirAll(root *os.Root, d string, created *[]string) error {
	elems := strings.Split(d, "/")
	for i := range elems {
		at := strings.Join(elems[:i+1], "/")
		err := root.Mkdir(at, 0o755)
		switch {
		case err == nil:
			*created = append(*created, at)
		case errors.Is(err, fs.ErrExist):
			if info, serr := root.Lstat(at); serr != nil || !info.IsDir() {
				return fmt.Errorf("%s exists and is not a directory", at)
			}
		default:
			return err
		}
	}
	return nil
}

// LocalDocument reads a supplied document from the file system.
func LocalDocument(file string) (Document, error) {
	f, err := os.Open(file)
	if err != nil {
		return Document{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return Document{}, err
	}
	if !info.Mode().IsRegular() {
		return Document{}, fmt.Errorf("%s is not a regular file", file)
	}
	if info.Size() > bundle.MaxProjectDocumentBytes {
		return Document{}, fmt.Errorf("%s is larger than %d bytes", file, bundle.MaxProjectDocumentBytes)
	}
	data := make([]byte, info.Size())
	if _, err := f.ReadAt(data, 0); err != nil && info.Size() > 0 {
		return Document{}, err
	}
	return Document{Name: filepath.Base(file), Data: data}, nil
}

type generator struct {
	o        Options
	modified string
}

// ID returns the generated UUID of role for a project. The name of the
// UUID is "konstapel.policy.bundle.project/v1", the repository, the bundle
// name and role, separated by NUL bytes.
func ID(repository, name, role string) string {
	return uuid.NewSHA1(identityNamespace, []byte(strings.Join([]string{bundle.ProjectFormatV1, repository, name, role}, "\x00"))).String()
}

func (g generator) id(role string) string { return ID(g.o.Repository, g.o.Name, role) }

func (g generator) metadata(title string) map[string]any {
	return map[string]any{
		"title":         title,
		"last-modified": g.modified,
		"version":       g.o.Version,
		"oscal-version": OSCALVersion,
	}
}

func (g generator) catalog() []byte {
	return encode(map[string]any{"catalog": map[string]any{
		"uuid":     g.id("catalog"),
		"metadata": g.metadata(g.o.Name + " controls"),
		"controls": []any{map[string]any{
			"id":    "example-1",
			"title": "Example control",
			"parts": []any{map[string]any{
				"id":    "example-1_smt",
				"name":  "statement",
				"prose": "Replace this example control with the controls of your organization, or supply your catalog with --catalog.",
			}},
		}},
	}})
}

func (g generator) profile(catalogs []string) []byte {
	var imports []any
	for _, c := range catalogs {
		imports = append(imports, map[string]any{"href": path.Base(c), "include-all": map[string]any{}})
	}
	return encode(map[string]any{"profile": map[string]any{
		"uuid":     g.id("profile"),
		"metadata": g.metadata(g.o.Name + " baseline " + g.o.Baseline),
		"imports":  imports,
		"merge":    map[string]any{"as-is": true},
	}})
}

func (g generator) componentDefinition(profile string) []byte {
	const k8s = "https://oscal-compass.github.io/compliance-trestle/schemas/oscal/cd/kubernetes"
	rule := func(name, value string) map[string]any {
		return map[string]any{"name": name, "ns": k8s, "value": value, "remarks": "rule_set_0"}
	}
	return encode(map[string]any{"component-definition": map[string]any{
		"uuid":     g.id("component-definition"),
		"metadata": g.metadata(g.o.Name + " mappings"),
		"components": []any{
			map[string]any{
				"uuid":        g.id("component/software"),
				"type":        "software",
				"title":       "Kubernetes workloads",
				"description": "Replace this description with the scope of the checks of this bundle.",
				"props": []any{
					rule("Rule_Id", ExamplePolicy),
					rule("Rule_Description", "Example check: every workload has the labels of the parameters."),
				},
				"control-implementations": []any{map[string]any{
					"uuid":        g.id("control-implementation"),
					"source":      path.Base(profile),
					"description": "The controls of the baseline profile. Change the source when you map the controls of another profile or catalog.",
					"implemented-requirements": []any{map[string]any{
						"uuid":        g.id("implemented-requirement/" + ExamplePolicy),
						"control-id":  PlaceholderControl,
						"description": "Unresolved mapping. Name the control and its statements that this check supports, and state the rationale and whether the coverage is partial.",
						"props": []any{
							map[string]any{"name": "Rule_Id", "ns": k8s, "value": ExamplePolicy},
							map[string]any{"name": bundle.MappingPlaceholderProp, "ns": bundle.OSCALNamespace, "value": bundle.MappingPlaceholderValue},
						},
					}},
				}},
			},
			map[string]any{
				"uuid": g.id("component/validation"),
				"type": "validation",
				// The provider name, not the contract: content validation
				// and C2P match the validation component by this title.
				"title":       assessment.ProviderID,
				"description": "The Kyverno checks of this bundle.",
				"props": []any{
					rule("Rule_Id", ExamplePolicy),
					rule("Check_Id", ExamplePolicy),
					rule("Check_Description", "Example check: every workload has the labels of the parameters."),
				},
			},
		},
	}})
}

// definition returns bundle.yaml and checks it with bundle.ParseProject.
func (g generator) definition(profile string, mappings []string) ([]byte, error) {
	d := bundle.ProjectDefinition{
		Format:  bundle.ProjectFormatV1,
		Name:    g.o.Name,
		Version: g.o.Version,
		Source:  bundle.ProjectSource{Repository: g.o.Repository},
		Scope: bundle.ProjectScope{
			Workloads: []string{"Pod", "ReplicationController", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"},
			OS:        []string{"linux"},
		},
		Compatibility:     bundle.ProjectCompatibility{Provider: bundle.EngineContract, Konstapel: MinimumKonstapel},
		ParameterContract: bundle.ParameterContractV1,
		Policies: []bundle.ProjectPolicy{{
			Name:            ExamplePolicy,
			Path:            "policies/" + ExamplePolicy + ".yaml",
			ParameterSchema: "schemas/" + ExamplePolicy + ".json",
			Checks:          []bundle.ProjectCheck{{RuleID: ExamplePolicy, CheckID: ExamplePolicy}},
		}},
		Baselines: []bundle.ProjectBaseline{{Name: g.o.Baseline, Profile: profile, Mappings: mappings}},
	}
	var buf bytes.Buffer
	buf.WriteString(definitionHeader)
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(d); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	if _, err := bundle.ParseProject(buf.Bytes()); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

const definitionHeader = `# The source definition of this bundle project. "konstapel bundle init"
# created it. Edit it: the policies and their checks, the scope and the
# named baselines. Each baseline names an OSCAL profile and the component
# definitions with the mappings of its controls.
`

func encode(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		panic(err) // the generated values always encode
	}
	return buf.Bytes()
}
