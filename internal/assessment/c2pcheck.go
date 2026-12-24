package assessment

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	oscal "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/oscal-compass/oscal-sdk-go/extensions"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

// The C2P checks of a component definition (enable-independent-bundle-
// authoring task 4.4, owner decisions of 2026-12-24). The export applies
// them to the component definitions it converts. The mapping validation
// of format v2 content (internal/bundle/baselinecheck: bundle validate,
// bundle build and the runtime reader) applies the same functions, so both
// refuse the same documents with the same *C2PError and JSON pointer:
//
//   - DecodeComponentDefinition: OSCAL 1.1.3 and a lossless decode through
//     the C2P model.
//   - CheckComponentDefinitionSchema: the OSCAL 1.1.3 JSON schema.
//   - CheckNamedFramework: the Framework_Short_Name of each control
//     implementation of a named baseline is the baseline name.
//
// Catalogs and profiles do not go through C2P and do not get these checks.

// pinnedC2PSchema is the OSCAL 1.1.3 JSON schema that the mapping
// validation uses. It is a byte copy of content/schemas/oscal-1.1.3.json,
// the schema of the controller's trusted root that the export uses
// (TestPinnedC2PSchemaIsTheContentSchema), embedded so that validation
// needs no file and no network.
//
//go:embed c2pschema/oscal-1.1.3.json
var pinnedC2PSchema []byte

// c2pSchemaURL is the URL under which a C2P schema is compiled. Every
// schema is compiled from bytes under this URL and with no loader, so no
// reference is fetched and the diagnostics do not depend on where the
// bytes came from.
const c2pSchemaURL = "urn:konstapel:oscal-" + C2POSCALVersion + "-schema"

var (
	pinnedOnce   sync.Once
	pinnedSchema *jsonschema.Schema
	pinnedErr    error
)

// PinnedC2PSchema returns the compiled pinned OSCAL 1.1.3 schema.
func PinnedC2PSchema() (*jsonschema.Schema, error) {
	pinnedOnce.Do(func() { pinnedSchema, pinnedErr = CompileC2PSchema(pinnedC2PSchema) })
	return pinnedSchema, pinnedErr
}

// noLoader refuses every external reference.
type noLoader struct{}

func (noLoader) Load(url string) (any, error) {
	return nil, fmt.Errorf("the C2P schema refers to %s: Konstapel does not load external schema references", url)
}

// CompileC2PSchema compiles OSCAL 1.1.3 JSON schema bytes (the pinned copy,
// or the copy in a trusted root) for CheckComponentDefinitionSchema.
func CompileC2PSchema(raw []byte) (*jsonschema.Schema, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.UseLoader(noLoader{})
	if err := c.AddResource(c2pSchemaURL, doc); err != nil {
		return nil, err
	}
	return c.Compile(c2pSchemaURL)
}

var schemaPrinter = message.NewPrinter(language.English)

// CheckComponentDefinitionSchema validates the component definition raw
// against schema (CompileC2PSchema). A refusal is a *C2PError whose
// pointer is the instance location of the most specific violation (the
// deepest location, then pointer and message order), so the diagnostic
// does not depend on the order in which the validator reports violations.
func CheckComponentDefinitionSchema(raw []byte, schema *jsonschema.Schema) error {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	err = schema.Validate(doc)
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return err
	}
	type leaf struct{ ptr, msg string }
	var leaves []leaf
	var walk func(e *jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if len(e.Causes) == 0 {
			ptr := ""
			for _, t := range e.InstanceLocation {
				ptr += "/" + pointerToken(t)
			}
			leaves = append(leaves, leaf{ptr, e.ErrorKind.LocalizedString(schemaPrinter)})
		}
		for _, c := range e.Causes {
			walk(c)
		}
	}
	walk(ve)
	// The most specific violation first: the deepest instance location.
	// The OSCAL schema accepts one of several models, so a violation in a
	// component definition also gives a violation at the document root
	// for each other model.
	slices.SortFunc(leaves, func(a, b leaf) int {
		if c := strings.Count(b.ptr, "/") - strings.Count(a.ptr, "/"); c != 0 {
			return c
		}
		if c := strings.Compare(a.ptr, b.ptr); c != 0 {
			return c
		}
		return strings.Compare(a.msg, b.msg)
	})
	if len(leaves) == 0 {
		return &C2PError{msg: fmt.Sprintf("the component definition does not conform to the OSCAL %s schema", C2POSCALVersion)}
	}
	first := leaves[0]
	at := first.ptr
	if at == "" {
		at = "the document root"
	}
	more := ""
	if n := len(slices.Compact(leaves)) - 1; n > 0 {
		more = fmt.Sprintf(" (and %d more schema violations, including those of the other OSCAL models)", n)
	}
	return &C2PError{Pointer: first.ptr, msg: fmt.Sprintf("the component definition does not conform to the OSCAL %s schema at %s: %s%s", C2POSCALVersion, at, first.msg, more)}
}

// CheckNamedFramework checks the Framework_Short_Name properties of the
// control implementations of def that apply to the named baseline (applies
// reports it for a control implementation source). C2P converts the
// control implementations of one framework, and the framework of a named
// baseline is its name: each such property must state the baseline name.
// Konstapel compares the names exactly. It does not infer that two names
// or two catalogs are equivalent. A refusal is a *C2PError with the
// pointer of the property value.
func CheckNamedFramework(def *oscal.ComponentDefinition, baseline string, applies func(source string) (bool, error)) error {
	if def.Components == nil {
		return nil
	}
	for i, c := range *def.Components {
		if c.ControlImplementations == nil {
			continue
		}
		for j, ci := range *c.ControlImplementations {
			if ci.Props == nil {
				continue
			}
			ok, err := applies(ci.Source)
			if err != nil {
				return fmt.Errorf("control implementation source %q: %w", ci.Source, err)
			}
			if !ok {
				continue
			}
			for k, p := range *ci.Props {
				if p.Name != extensions.FrameworkProp || p.Value == baseline {
					continue
				}
				ptr := fmt.Sprintf("/component-definition/components/%d/control-implementations/%d/props/%d/value", i, j, k)
				return &C2PError{Pointer: ptr, msg: fmt.Sprintf("a control implementation of baseline %s states the Framework_Short_Name %q at %s: the C2P framework of a named baseline is its name", baseline, p.Value, ptr)}
			}
		}
	}
	return nil
}
