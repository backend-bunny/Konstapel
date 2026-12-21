package bundle

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
)

// Loading a bundle project from a directory
// (enable-independent-bundle-authoring task 1.3).
//
// LoadProject reads bundle.yaml from an independent project directory,
// checks that every file it names is a regular file of the project, reads
// the OSCAL documents of each baseline and finds the unresolved mapping
// placeholders that "konstapel bundle init" writes. It does not resolve a
// profile (internal/bundle/oscalresolve), read the import lock (task 1.4)
// or compile parameter schemas (internal/bundle/parameters): the
// operations that need them call those packages with the loaded project.

const (
	// MaxProjectDocumentBytes bounds an OSCAL document of a project. It is
	// the bound of oscalresolve.MaxDocumentBytes; a test keeps them equal.
	MaxProjectDocumentBytes = 64 << 20

	// OSCALNamespace is the namespace of the OSCAL properties that
	// Konstapel defines.
	OSCALNamespace = "https://konstapel.dev/ns"
	// MappingPlaceholderProp is the name of the property that marks an
	// unresolved mapping placeholder. "konstapel bundle init" writes it,
	// with the value MappingPlaceholderValue, on each implemented
	// requirement that it generates. The author removes it after they
	// supply the control, the statements and the rationale of the mapping.
	MappingPlaceholderProp = "mapping-placeholder"
	// MappingPlaceholderValue is the value of MappingPlaceholderProp.
	MappingPlaceholderValue = "unresolved"
)

// ErrUnresolvedMapping marks a project that still has an unresolved
// mapping placeholder. Such a project cannot pass the distributable-build
// gate.
var ErrUnresolvedMapping = errors.New("unresolved mapping placeholder")

// Project is a bundle project loaded from a directory.
type Project struct {
	// Dir is the project directory as given to LoadProject.
	Dir string
	// Definition is the decoded and validated bundle.yaml.
	Definition *ProjectDefinition
	// Placeholders are the unresolved mapping placeholders in the mapping
	// documents of every baseline, in path and document order. A document
	// that two baselines use is reported once.
	Placeholders []MappingPlaceholder
}

// MappingPlaceholder is one unresolved mapping placeholder.
type MappingPlaceholder struct {
	// Path is the project path of the component definition.
	Path string
	// Pointer is the JSON pointer (RFC 6901) of the object that carries
	// the placeholder property.
	Pointer string
	// Baselines are the baselines that use the document, in definition
	// order.
	Baselines []string
}

func (p MappingPlaceholder) String() string {
	return fmt.Sprintf("%s#%s (baseline %s)", p.Path, p.Pointer, strings.Join(p.Baselines, ", "))
}

// LoadProject loads the bundle project in dir. It refuses, with the
// reason: a missing or invalid bundle.yaml (ParseProject); a named file
// that is missing, not a regular file, or reached through a symbolic link;
// an OSCAL document of more than MaxProjectDocumentBytes, with invalid
// JSON or a repeated key; a baseline profile that is not an OSCAL profile;
// and a mapping that is not an OSCAL component definition. Unresolved
// mapping placeholders do not make it fail: it returns them in
// Placeholders, and CheckDistributable refuses them. It reads only files
// below dir and works the same from every working directory.
func LoadProject(dir string) (*Project, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open bundle project: %w", err)
	}
	defer root.Close()
	raw, err := readProjectFile(root, ProjectFile, MaxProjectBytes)
	if err != nil {
		return nil, err
	}
	def, err := ParseProject(raw)
	if err != nil {
		return nil, err
	}
	p := &Project{Dir: dir, Definition: def}

	var errs []error
	for i, pol := range def.Policies {
		for _, ref := range []struct{ field, path string }{{"path", pol.Path}, {"parameterSchema", pol.ParameterSchema}} {
			if ref.path == "" {
				continue
			}
			if err := statProjectFile(root, ref.path); err != nil {
				errs = append(errs, fmt.Errorf("policies[%d].%s: %w", i, ref.field, err))
			}
		}
	}
	users := map[string][]string{} // mapping path -> baselines
	var mappings []string
	for i, b := range def.Baselines {
		if _, err := readOSCAL(root, b.Profile, "profile"); err != nil {
			errs = append(errs, fmt.Errorf("baselines[%d] %q profile: %w", i, b.Name, err))
		}
		for _, m := range b.Mappings {
			if _, seen := users[m]; !seen {
				mappings = append(mappings, m)
			}
			users[m] = append(users[m], b.Name)
		}
	}
	slices.Sort(mappings)
	for _, m := range mappings {
		doc, err := readOSCAL(root, m, "component-definition")
		if err != nil {
			errs = append(errs, fmt.Errorf("mapping %s (baseline %s): %w", m, strings.Join(users[m], ", "), err))
			continue
		}
		for _, ptr := range placeholders(doc, "") {
			p.Placeholders = append(p.Placeholders, MappingPlaceholder{Path: m, Pointer: ptr, Baselines: users[m]})
		}
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("bundle project %s: %w", dir, errors.Join(errs...))
	}
	return p, nil
}

// CheckDistributable refuses a project with unresolved mapping
// placeholders: the generated boilerplate claims no mapping, so a
// distributable build must not contain it. The error is an
// *UnresolvedMappingError, which wraps ErrUnresolvedMapping and names
// every placeholder. Development operations can use a project with
// placeholders.
func (p *Project) CheckDistributable() error {
	if len(p.Placeholders) == 0 {
		return nil
	}
	return &UnresolvedMappingError{Placeholders: p.Placeholders}
}

// UnresolvedMappingError lists the unresolved mapping placeholders of a
// project.
type UnresolvedMappingError struct {
	Placeholders []MappingPlaceholder
}

func (e *UnresolvedMappingError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %d in the mappings; replace each with the control, its statements and the rationale of the mapping, then remove its %q property:",
		ErrUnresolvedMapping, len(e.Placeholders), MappingPlaceholderProp)
	for _, ph := range e.Placeholders {
		b.WriteString("\n  " + ph.String())
	}
	return b.String()
}

func (e *UnresolvedMappingError) Unwrap() error { return ErrUnresolvedMapping }

// ReadFile reads a regular file of the project at the slash-separated
// project path rel, with at most limit bytes. It refuses a path outside
// the project, a symbolic link in the path and a file that is not regular.
func (p *Project) ReadFile(rel string, limit int64) ([]byte, error) {
	root, err := os.OpenRoot(p.Dir)
	if err != nil {
		return nil, fmt.Errorf("open bundle project: %w", err)
	}
	defer root.Close()
	return readProjectFile(root, rel, limit)
}

// statProjectFile checks that rel is a regular file of the project and
// that no element of its path is a symbolic link. A symbolic link can
// make the same tree mean different bytes on another checkout, so a
// project does not use them.
func statProjectFile(root *os.Root, rel string) error {
	if rel == "" || path.IsAbs(rel) || path.Clean(rel) != rel || strings.Contains(rel, `\`) || rel == ".." || strings.HasPrefix(rel, "../") {
		return fmt.Errorf("path %q must be a clean relative path in the project", rel)
	}
	elems := strings.Split(rel, "/")
	for i := range elems {
		at := strings.Join(elems[:i+1], "/")
		info, err := root.Lstat(at)
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%s does not exist in the project", rel)
		}
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			return fmt.Errorf("%s: %s is a symbolic link; a project file must be a regular file", rel, at)
		case i < len(elems)-1 && !info.IsDir():
			return fmt.Errorf("%s: %s is not a directory", rel, at)
		case i == len(elems)-1 && !info.Mode().IsRegular():
			return fmt.Errorf("%s is not a regular file", rel)
		}
	}
	return nil
}

func readProjectFile(root *os.Root, rel string, limit int64) ([]byte, error) {
	if err := statProjectFile(root, rel); err != nil {
		return nil, err
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", rel, err)
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", rel, limit)
	}
	return raw, nil
}

// readOSCAL reads an OSCAL JSON document of the project and checks that
// its one top-level member is model.
func readOSCAL(root *os.Root, rel, model string) (any, error) {
	raw, err := readProjectFile(root, rel, MaxProjectDocumentBytes)
	if err != nil {
		return nil, err
	}
	return decodeOSCAL(rel, raw, model)
}

// decodeOSCAL decodes an OSCAL JSON document and checks that its one
// top-level member is model.
func decodeOSCAL(name string, raw []byte, model string) (any, error) {
	if err := noDuplicateJSONKeys(raw); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%s: invalid JSON: %w", name, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: trailing data after the JSON document", name)
	}
	if _, ok := doc[model].(map[string]any); !ok || len(doc) != 1 {
		var got []string
		for k := range doc {
			got = append(got, k)
		}
		slices.Sort(got)
		return nil, fmt.Errorf("%s is not an OSCAL %s document (top-level members %q)", name, model, got)
	}
	return doc, nil
}

// DecodeOSCAL checks that raw is one OSCAL JSON document of the given
// model ("catalog", "profile" or "component-definition") with no repeated
// key.
func DecodeOSCAL(name string, raw []byte, model string) error {
	_, err := decodeOSCAL(name, raw, model)
	return err
}

// placeholders returns the JSON pointers of every object whose props hold
// the mapping placeholder property, in document order.
func placeholders(v any, at string) []string {
	var out []string
	switch v := v.(type) {
	case map[string]any:
		if props, ok := v["props"].([]any); ok && slices.ContainsFunc(props, isPlaceholder) {
			out = append(out, at)
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			out = append(out, placeholders(v[k], at+"/"+pointerEscape(k))...)
		}
	case []any:
		for i, e := range v {
			out = append(out, placeholders(e, fmt.Sprintf("%s/%d", at, i))...)
		}
	}
	return out
}

func isPlaceholder(v any) bool {
	p, ok := v.(map[string]any)
	return ok && p["name"] == MappingPlaceholderProp && p["ns"] == OSCALNamespace
}

func pointerEscape(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}
