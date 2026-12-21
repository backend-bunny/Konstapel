package bundle

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// The source definition of an independent bundle project
// (enable-independent-bundle-authoring task 1.1).
//
// A bundle project is a directory in the author's own repository:
//
//	bundle.yaml   the source definition (ProjectDefinition)
//	policies/     engine policies or check definitions
//	schemas/      parameter schemas (ParameterContractV1)
//	oscal/        OSCAL catalogs, profiles and component definitions
//	tests/        fixtures (task 5.1)
//	LICENSE       required for a distributable build; NOTICE and licenses/
//	              are optional
//
// The definition names what an author maintains: identity, scope,
// compatibility, the policies and their checks, and the named baselines.
// The build (task 5.2) derives a format v2 descriptor from it: it resolves
// each baseline's profile, inventories every file, and takes the source
// revision and time from a clean Git commit. So the definition has no
// revision, digest, resolved catalog or file inventory. ParseProject only
// decodes and validates the definition's bytes; LoadProject
// (project_load.go, task 1.3) loads a project from its directory.
const (
	// ProjectFile is the source definition's fixed name in a project.
	ProjectFile = "bundle.yaml"
	// MaxProjectBytes bounds a source definition before it is decoded.
	MaxProjectBytes = 1 << 20
)

// ProjectFormats are the source definition formats that this build reads.
var ProjectFormats = []string{ProjectFormatV1}

// projectDirs fixes where each kind of reference may point.
const (
	projectPolicies = "policies/"
	projectSchemas  = "schemas/"
	projectOSCAL    = "oscal/"
)

// ProjectDefinition is a decoded bundle.yaml.
type ProjectDefinition struct {
	Format string `yaml:"format"`
	Name   string `yaml:"name"`
	// Version is the SemVer of the bundle that the project builds.
	Version       string               `yaml:"version"`
	Source        ProjectSource        `yaml:"source"`
	Scope         ProjectScope         `yaml:"scope"`
	Compatibility ProjectCompatibility `yaml:"compatibility"`
	// ParameterContract is required exactly when a policy declares a
	// parameter schema (ParameterContractV1).
	ParameterContract string            `yaml:"parameterContract,omitempty"`
	Policies          []ProjectPolicy   `yaml:"policies"`
	Baselines         []ProjectBaseline `yaml:"baselines"`
}

// ProjectSource is the repository of the project. The revision is never
// written here: the build takes it from the commit it builds.
type ProjectSource struct {
	Repository string `yaml:"repository"`
}

// ProjectScope is Scope with YAML names.
type ProjectScope struct {
	Workloads []string `yaml:"workloads"`
	OS        []string `yaml:"os"`
}

// ProjectCompatibility is Compatibility with YAML names.
type ProjectCompatibility struct {
	Provider  string `yaml:"provider"`
	Konstapel string `yaml:"konstapel"`
}

// ProjectCheck is Check with YAML names.
type ProjectCheck struct {
	RuleID  string `yaml:"ruleID"`
	CheckID string `yaml:"checkID"`
}

// ProjectPolicy is one policy of the project. Path is under policies/ and
// ParameterSchema, if any, under schemas/.
type ProjectPolicy struct {
	Name            string         `yaml:"name"`
	Path            string         `yaml:"path"`
	ParameterSchema string         `yaml:"parameterSchema,omitempty"`
	Checks          []ProjectCheck `yaml:"checks"`
}

// ProjectBaseline is one named baseline: a source OSCAL profile and the
// component definitions whose mappings apply to it, all under oscal/. The
// build resolves the profile (task 3.1); remote imports come only from the
// dependency lock (task 1.4).
type ProjectBaseline struct {
	Name     string   `yaml:"name"`
	Profile  string   `yaml:"profile"`
	Mappings []string `yaml:"mappings"`
}

// ParseProject strictly decodes and validates a source definition. It
// refuses, with the reason: more than MaxProjectBytes; a format other than
// ProjectFormats, by name (ErrUnsupportedFormat), before other members are
// read; more than one YAML document; anchors, aliases, merge keys and
// explicit tags; repeated and unknown members; and every invalid value.
func ParseProject(data []byte) (*ProjectDefinition, error) {
	if len(data) > MaxProjectBytes {
		return nil, fmt.Errorf("%s: %d bytes is more than the limit of %d", ProjectFile, len(data), MaxProjectBytes)
	}
	var root yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("decode %s: %w", ProjectFile, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("decode %s: exactly one YAML document is allowed", ProjectFile)
	}
	if err := plainYAML(&root); err != nil {
		return nil, fmt.Errorf("decode %s: %w", ProjectFile, err)
	}
	format, err := projectFormat(&root)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(ProjectFormats, format) {
		return nil, fmt.Errorf("%s: %w %q: this reader reads %s", ProjectFile, ErrUnsupportedFormat, format, quoteList(ProjectFormats))
	}
	strict := yaml.NewDecoder(bytes.NewReader(data))
	strict.KnownFields(true)
	var d ProjectDefinition
	if err := strict.Decode(&d); err != nil {
		return nil, fmt.Errorf("decode %s: %w", ProjectFile, err)
	}
	if err := d.Validate(); err != nil {
		return nil, err
	}
	return &d, nil
}

// PlainYAML is the check of plainYAML for other project documents, such
// as fixture manifests and fixture resources.
func PlainYAML(n *yaml.Node) error { return plainYAML(n) }

// plainYAML refuses YAML features that make a definition mean something
// other than what it shows: anchors, aliases, merge keys and explicit
// tags. Repeated keys are refused here too, at every level, so the check
// does not depend on the decoder's target type.
func plainYAML(n *yaml.Node) error {
	if n.Anchor != "" {
		return fmt.Errorf("line %d: anchors are not allowed", n.Line)
	}
	if n.Kind == yaml.AliasNode {
		return fmt.Errorf("line %d: aliases are not allowed", n.Line)
	}
	if n.Style&yaml.TaggedStyle != 0 {
		return fmt.Errorf("line %d: explicit tags are not allowed", n.Line)
	}
	if n.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || k.Tag == "!!merge" {
				return fmt.Errorf("line %d: keys must be plain strings; merge keys are not allowed", k.Line)
			}
			if seen[k.Value] {
				return fmt.Errorf("line %d: key %q is repeated", k.Line, k.Value)
			}
			seen[k.Value] = true
		}
	}
	for _, c := range n.Content {
		if err := plainYAML(c); err != nil {
			return err
		}
	}
	return nil
}

// projectFormat returns the top-level format member of a decoded document.
func projectFormat(root *yaml.Node) (string, error) {
	doc := root
	if doc.Kind == yaml.DocumentNode && len(doc.Content) == 1 {
		doc = doc.Content[0]
	}
	if doc.Kind != yaml.MappingNode {
		return "", fmt.Errorf("decode %s: the document must be a mapping", ProjectFile)
	}
	for i := 0; i+1 < len(doc.Content); i += 2 {
		if doc.Content[i].Value != "format" {
			continue
		}
		v := doc.Content[i+1]
		if v.Kind != yaml.ScalarNode || v.Tag != "!!str" {
			return "", fmt.Errorf("decode %s: the format member must be a string", ProjectFile)
		}
		return v.Value, nil
	}
	return "", fmt.Errorf("decode %s: the format member is missing", ProjectFile)
}

// projectPath checks a reference to a project file: a clean relative path
// below dir, with no parent step and no backslash.
func projectPath(p, dir string) error {
	switch {
	case p == "" || path.IsAbs(p) || path.Clean(p) != p || strings.Contains(p, `\`) || p == ".." || strings.HasPrefix(p, "../"):
		return fmt.Errorf("path %q must be a clean relative path in the project", p)
	case !strings.HasPrefix(p, dir) || p == dir:
		return fmt.Errorf("path %q must be a file under %s", p, dir)
	}
	return nil
}

// Validate checks the definition without reading any project file. It is
// the same contract as a format v2 descriptor where they overlap: names,
// versions, scope, compatibility, unique check identities, one check per
// engine policy and the parameter contract.
func (d *ProjectDefinition) Validate() error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if !slices.Contains(ProjectFormats, d.Format) {
		fail("unsupported format %q: want %s", d.Format, quoteList(ProjectFormats))
	}
	if !namePattern.MatchString(d.Name) {
		fail("name %q must be a DNS label", d.Name)
	}
	if !semverPattern.MatchString(d.Version) {
		fail("version %q must be SemVer", d.Version)
	}
	if !strings.HasPrefix(d.Source.Repository, "https://") {
		fail("source.repository %q must be an https URL", d.Source.Repository)
	}
	validateCompatibility(Compatibility{Provider: d.Compatibility.Provider, Konstapel: d.Compatibility.Konstapel}, fail)
	validateScope(Scope{Workloads: d.Scope.Workloads, OS: d.Scope.OS}, fail)

	if len(d.Policies) == 0 {
		fail("policies must not be empty")
	}
	names, paths, ruleIDs, checkIDs := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	schemas := false
	for i, p := range d.Policies {
		at := fmt.Sprintf("policies[%d]", i)
		if !namePattern.MatchString(p.Name) {
			fail("%s: name %q must be a DNS label", at, p.Name)
		}
		if names[p.Name] {
			fail("%s: duplicate policy name %q", at, p.Name)
		}
		names[p.Name] = true
		if err := projectPath(p.Path, projectPolicies); err != nil {
			fail("%s.path: %v", at, err)
		} else if paths[p.Path] {
			fail("%s.path: duplicate path %q", at, p.Path)
		}
		paths[p.Path] = true
		if p.ParameterSchema != "" {
			schemas = true
			if err := projectPath(p.ParameterSchema, projectSchemas); err != nil {
				fail("%s.parameterSchema: %v", at, err)
			}
		}
		if len(p.Checks) == 0 {
			fail("%s %q: checks must not be empty", at, p.Name)
		}
		if d.Compatibility.Provider == EngineContract && len(p.Checks) > 1 {
			fail("%s %q: under %s a policy has exactly one check; write one policy for each check", at, p.Name, EngineContract)
		}
		for j, c := range p.Checks {
			switch {
			case c.RuleID == "" || c.CheckID == "":
				fail("%s.checks[%d]: ruleID and checkID are required", at, j)
				continue
			case ruleIDs[c.RuleID]:
				fail("%s.checks[%d]: duplicate ruleID %q", at, j, c.RuleID)
			case checkIDs[c.CheckID]:
				fail("%s.checks[%d]: duplicate checkID %q", at, j, c.CheckID)
			}
			ruleIDs[c.RuleID], checkIDs[c.CheckID] = true, true
		}
	}
	validateParameterContract(d.ParameterContract, schemas, fail)

	if len(d.Baselines) == 0 {
		fail("baselines must declare at least one named baseline")
	}
	baselines := map[string]bool{}
	for i, b := range d.Baselines {
		at := fmt.Sprintf("baselines[%d]", i)
		if !namePattern.MatchString(b.Name) {
			fail("%s: name %q must be a DNS label", at, b.Name)
		}
		if baselines[b.Name] {
			fail("%s: duplicate baseline name %q", at, b.Name)
		}
		baselines[b.Name] = true
		if err := projectPath(b.Profile, projectOSCAL); err != nil {
			fail("%s.profile: %v", at, err)
		}
		if len(b.Mappings) == 0 {
			fail("%s %q: mappings must name at least one component definition", at, b.Name)
		}
		seen := map[string]bool{}
		for j, m := range b.Mappings {
			if err := projectPath(m, projectOSCAL); err != nil {
				fail("%s.mappings[%d]: %v", at, j, err)
			} else if seen[m] {
				fail("%s.mappings[%d]: duplicate path %q", at, j, m)
			}
			seen[m] = true
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s: %w", ProjectFile, errors.Join(errs...))
	}
	return nil
}
