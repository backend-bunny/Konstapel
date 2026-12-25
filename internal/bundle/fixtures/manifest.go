// Package fixtures validates and runs the rendered-policy fixtures of a
// bundle project: "konstapel bundle validate" and "konstapel bundle test"
// (enable-independent-bundle-authoring task 5.1).
//
// Each policy of a project has a fixture manifest, tests/<policy>/tests.yaml
// (bundle.TestsFormatV1). It names one or more parameter configurations,
// each with the resources that the check must pass and the resources that
// it must fail, and for a policy with a parameter schema the parameter
// values that the contract must reject. Prepare reads the manifests,
// checks the shape of every policy (one ValidatingPolicy, one validation,
// the reserved params variable), computes the effective parameters of each
// configuration with the schema and renders the policy with
// targeting.Render: the renderer of the controller, preview and replay,
// with the same parameter and ownership contract. Run gives each
// rendered configuration and its resources to the explicitly installed
// Kyverno CLI (Kyverno) and returns a Result (bundle.TestResultFormatV1).
// CheckResult is the gate of a distributable build: it refuses a missing
// or failed result and a result whose inputs, rendered policies or Kyverno
// version differ from the current ones.
//
// Nothing here uses the network or a cluster. Local fixture results show
// how the pinned Kyverno CLI evaluates the rendered policies; they do not
// show admission permissions, background reports or the result of a live
// engine.
package fixtures

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/buildrecord"
)

// Fixed project paths and limits of the fixture contract.
const (
	// TestsDir holds one directory of fixtures for each policy.
	TestsDir = buildrecord.TestsDir
	// ManifestFile is the fixture manifest in tests/<policy>/.
	ManifestFile = "tests.yaml"

	// MaxManifestBytes bounds a fixture manifest.
	MaxManifestBytes = 64 << 10
	// MaxFileBytes bounds a policy file and a resource file.
	MaxFileBytes = 1 << 20
	// MaxInputFiles bounds the files below policies/, schemas/ and tests/.
	MaxInputFiles = 1024
	// MaxInputBytes bounds the sum of their sizes.
	MaxInputBytes = 64 << 20
	// MaxConfigurations bounds the configurations of one policy.
	MaxConfigurations = 32
	// MaxInvalid bounds the invalid-parameter fixtures of one policy.
	MaxInvalid = 32
	// MaxResources bounds the resources of one configuration.
	MaxResources = 256
	// MaxErrorText bounds an expected error text of an invalid-parameter
	// fixture.
	MaxErrorText = 512
)

// Expected results of a resource.
const (
	Pass = "pass"
	Fail = "fail"
)

var namePattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// Manifest is a decoded fixture manifest.
type Manifest struct {
	Format string `yaml:"format"`
	// Configurations are the named parameter configurations of the policy.
	Configurations []Configuration `yaml:"configurations"`
	// InvalidParameters are parameter values that the contract must
	// refuse. Only a policy with a parameter schema has them, and it must
	// have at least one.
	InvalidParameters []InvalidParameters `yaml:"invalidParameters,omitempty"`
}

// Configuration is one named configuration: the parameter values of the
// profile and the resources with their expected results.
type Configuration struct {
	// Name is a DNS label, unique in the manifest.
	Name string `yaml:"name"`
	// Parameters is the JSON file of the parameter values, relative to the
	// manifest. A policy with a parameter schema requires it; a policy
	// without one must not have it.
	Parameters string `yaml:"parameters,omitempty"`
	// Pass and Fail are YAML files of Kubernetes resources, relative to
	// the manifest. Each resource of a file must have that result.
	Pass []string `yaml:"pass,omitempty"`
	Fail []string `yaml:"fail,omitempty"`
}

// InvalidParameters is parameter values that the contract must refuse.
type InvalidParameters struct {
	// Name is a DNS label, unique among the invalid-parameter fixtures.
	Name string `yaml:"name"`
	// Parameters is the JSON file of the values, relative to the manifest.
	Parameters string `yaml:"parameters"`
	// Error, if set, is text that the error must contain.
	Error string `yaml:"error,omitempty"`
}

// ParseManifest strictly decodes a fixture manifest: one plain YAML
// document (no anchors, aliases, merge keys, tags or repeated keys) with
// the format bundle.TestsFormatV1 and no unknown member. It checks the
// names, the file references and the counts, not the referenced files.
func ParseManifest(data []byte) (*Manifest, error) {
	if len(data) > MaxManifestBytes {
		return nil, fmt.Errorf("%d bytes is more than the limit of %d", len(data), MaxManifestBytes)
	}
	var root yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("decode: exactly one YAML document is allowed")
	}
	if err := bundle.PlainYAML(&root); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	doc := &root
	if doc.Kind == yaml.DocumentNode && len(doc.Content) == 1 {
		doc = doc.Content[0]
	}
	if doc.Kind != yaml.MappingNode {
		return nil, errors.New("decode: the document must be a mapping")
	}
	format := ""
	for i := 0; i+1 < len(doc.Content); i += 2 {
		if doc.Content[i].Value == "format" {
			format = doc.Content[i+1].Value
		}
	}
	if format != bundle.TestsFormatV1 {
		return nil, fmt.Errorf("%w %q: this reader reads %q", bundle.ErrUnsupportedFormat, format, bundle.TestsFormatV1)
	}
	strict := yaml.NewDecoder(bytes.NewReader(data))
	strict.KnownFields(true)
	var m Manifest
	if err := strict.Decode(&m); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	if err := m.validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

func (m *Manifest) validate() error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if len(m.Configurations) == 0 {
		fail("configurations must name at least one configuration")
	}
	if len(m.Configurations) > MaxConfigurations {
		fail("%d configurations is more than the limit of %d", len(m.Configurations), MaxConfigurations)
	}
	if len(m.InvalidParameters) > MaxInvalid {
		fail("%d invalidParameters is more than the limit of %d", len(m.InvalidParameters), MaxInvalid)
	}
	names := map[string]bool{}
	for i, c := range m.Configurations {
		at := fmt.Sprintf("configurations[%d]", i)
		if !namePattern.MatchString(c.Name) {
			fail("%s: name %q must be a DNS label", at, c.Name)
		} else if names[c.Name] {
			fail("%s: duplicate configuration name %q", at, c.Name)
		}
		names[c.Name] = true
		if c.Parameters != "" {
			if err := checkRef(c.Parameters); err != nil {
				fail("%s.parameters: %v", at, err)
			}
		}
		if len(c.Pass)+len(c.Fail) == 0 {
			fail("%s %q: name at least one pass or fail resource file", at, c.Name)
		}
		seen := map[string]bool{}
		for _, list := range []struct {
			field string
			files []string
		}{{"pass", c.Pass}, {"fail", c.Fail}} {
			for j, f := range list.files {
				if err := checkRef(f); err != nil {
					fail("%s.%s[%d]: %v", at, list.field, j, err)
				} else if seen[f] {
					fail("%s.%s[%d]: %s is named more than one time in the configuration", at, list.field, j, f)
				}
				seen[f] = true
			}
		}
	}
	invalid := map[string]bool{}
	for i, v := range m.InvalidParameters {
		at := fmt.Sprintf("invalidParameters[%d]", i)
		if !namePattern.MatchString(v.Name) {
			fail("%s: name %q must be a DNS label", at, v.Name)
		} else if invalid[v.Name] {
			fail("%s: duplicate name %q", at, v.Name)
		}
		invalid[v.Name] = true
		if err := checkRef(v.Parameters); err != nil {
			fail("%s.parameters: %v", at, err)
		}
		if len(v.Error) > MaxErrorText {
			fail("%s.error: more than %d bytes", at, MaxErrorText)
		}
	}
	return errors.Join(errs...)
}

// checkRef checks a file reference of a manifest: a clean relative path
// below the manifest's directory.
func checkRef(p string) error {
	switch {
	case p == "":
		return errors.New("the file name is empty")
	case path.IsAbs(p) || path.Clean(p) != p || strings.Contains(p, `\`) || p == "." || p == ".." || strings.HasPrefix(p, "../"):
		return fmt.Errorf("%q must be a clean relative path below the directory of %s", p, ManifestFile)
	case p == ManifestFile:
		return fmt.Errorf("%q is the manifest", p)
	}
	return nil
}
