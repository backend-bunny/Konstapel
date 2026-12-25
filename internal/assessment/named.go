package assessment

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	oscal "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/oscal-compass/compliance-to-policy-go/v2/framework/actions"
	"github.com/oscal-compass/oscal-sdk-go/extensions"
	"github.com/oscal-compass/oscal-sdk-go/settings"
)

// The C2P conversion of a named baseline (format v2 content, task 4.3 of
// enable-independent-bundle-authoring). The baseline verifier
// (internal/bundle/baselinecheck) is the authority on what the mappings of
// a baseline are; the conversion presents exactly those mappings to C2P:
//
//   - Only the control implementations that apply to the baseline are
//     converted (NamedBaseline.Applies): a component definition can map
//     several baselines.
//   - The C2P framework is the baseline name. Each converted control
//     implementation gets it as its trestle Framework_Short_Name; an
//     authored Framework_Short_Name with another value is refused rather
//     than replaced, because it would name another framework.
//   - The verifier reads the C2P rule properties (Rule_Id,
//     Rule_Description, Check_Id, Check_Description) by name. C2P reads
//     them only in the trestle namespace, so the conversion puts a rule
//     property of another namespace in that namespace.
//   - A Rule_Id on an implemented requirement (a mapping of the whole
//     control) is kept, not only statement mappings.
//
// These changes apply to the in-memory conversion input only. The packaged
// content keeps the authored bytes. After the conversion, the controls
// that C2P maps for each assessed rule must be the verified mappings'
// controls, so nothing is dropped or added silently.

// c2pRuleProps are the C2P rule properties that the baseline verifier
// reads by name.
var c2pRuleProps = []string{extensions.RuleIdProp, extensions.RuleDescriptionProp, extensions.CheckIdProp, extensions.CheckDescriptionProp}

// c2pProp returns p in the trestle namespace when it is a C2P rule
// property of another namespace.
func c2pProp(p oscal.Property) oscal.Property {
	if slices.Contains(c2pRuleProps, p.Name) && !strings.Contains(p.Ns, extensions.TrestleNameSpace) {
		p.Ns = extensions.TrestleNameSpace
	}
	return p
}

// namedMappings returns the named baseline's mappings by rule, with the
// control statement parts of its resolved catalog and the baseline name
// as their framework.
func namedMappings(root string, set ContentSet) (map[string][]Mapping, error) {
	n := set.Named
	parts, err := statementParts(root, set.Catalog)
	if err != nil {
		return nil, fmt.Errorf("baseline %s: %w", n.Name, err)
	}
	out := map[string][]Mapping{}
	for _, m := range n.Mappings {
		stmt, ok := parts[m.ControlID]
		if !ok {
			return nil, fmt.Errorf("baseline %s: control %s is not in the resolved catalog %s", n.Name, m.ControlID, set.Catalog)
		}
		m.ControlStatement, m.Framework = stmt, n.Name
		out[m.Rule] = append(out[m.Rule], m)
	}
	for rule := range out {
		slices.SortFunc(out[rule], func(a, b Mapping) int {
			return strings.Compare(a.ControlID+"\x00"+a.StatementID, b.ControlID+"\x00"+b.StatementID)
		})
	}
	return out, nil
}

// statementParts indexes the catalog at rel and returns the statement part
// of each control ("" for a control without one).
func statementParts(root, rel string) (map[string]string, error) {
	if err := localPath("catalog", rel); err != nil {
		return nil, err
	}
	var doc Object
	if err := Read(filepath.Join(root, filepath.FromSlash(rel)), &doc); err != nil {
		return nil, err
	}
	body, ok := doc["catalog"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is not an OSCAL catalog", rel)
	}
	b := &baseline{all: map[string]bool{}, statements: map[string]map[string]bool{}, statement: map[string]string{}}
	if err := b.index(body, map[string][]string{}); err != nil {
		return nil, fmt.Errorf("%s: %w", rel, err)
	}
	out := make(map[string]string, len(b.all))
	for id := range b.all {
		out[id] = b.statement[id]
	}
	return out, nil
}

// namedInput is InputFromSet for a named baseline.
func namedInput(root string, set ContentSet, rules []string) (*actions.InputContext, *oscal.AssessmentPlan, error) {
	n := set.Named
	switch {
	case n.Name == "":
		return nil, nil, fmt.Errorf("the named baseline has no name")
	case n.Applies == nil:
		return nil, nil, fmt.Errorf("baseline %s: no control implementation source check", n.Name)
	case n.SchemaRoot == "":
		return nil, nil, fmt.Errorf("baseline %s: no trusted OSCAL schema root", n.Name)
	}
	if err := localPath("catalog", set.Catalog); err != nil {
		return nil, nil, err
	}
	assessed := func(rule string) bool { return rules == nil || slices.Contains(rules, rule) }
	// want are the verified controls of each assessed rule, and byDef the
	// assessed rules that each component definition maps in the baseline.
	want := map[string]map[string]bool{}
	byDef := map[string]map[string]bool{}
	for _, m := range n.Mappings {
		if !assessed(m.Rule) {
			continue
		}
		if want[m.Rule] == nil {
			want[m.Rule] = map[string]bool{}
		}
		want[m.Rule][m.ControlID] = true
		if byDef[m.Definition] == nil {
			byDef[m.Definition] = map[string]bool{}
		}
		byDef[m.Definition][m.Rule] = true
	}
	for _, r := range rules {
		if want[r] == nil {
			return nil, nil, fmt.Errorf("baseline %s maps no control to rule %s", n.Name, r)
		}
	}
	// The OSCAL 1.1.3 schema of the controller's trusted root, compiled as
	// the mapping validation compiles its pinned copy (CompileC2PSchema).
	schemaRaw, err := os.ReadFile(filepath.Join(n.SchemaRoot, "content/schemas", "oscal-"+C2POSCALVersion+".json"))
	if err != nil {
		return nil, nil, fmt.Errorf("baseline %s: trusted OSCAL schema: %w", n.Name, err)
	}
	schema, err := CompileC2PSchema(schemaRaw)
	if err != nil {
		return nil, nil, fmt.Errorf("baseline %s: trusted OSCAL schema: %w", n.Name, err)
	}
	var defs []indexedDefinition
	for i, rel := range set.Definitions {
		if byDef[rel] == nil {
			continue // maps no assessed rule in this baseline
		}
		if err := localPath("component definition", rel); err != nil {
			return nil, nil, err
		}
		path := filepath.Join(root, filepath.FromSlash(rel))
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, err
		}
		// The C2P checks in the order of the mapping validation of format
		// v2 content, which applies the same functions: a document that it
		// refuses is refused here with the same JSON pointer.
		def, err := DecodeComponentDefinition(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", rel, err)
		}
		if err := CheckComponentDefinitionSchema(raw, schema); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", rel, err)
		}
		scoped, err := scopeNamed(*def, rel, n, byDef[rel])
		if err != nil {
			return nil, nil, err
		}
		if scoped != nil {
			defs = append(defs, indexedDefinition{i, scoped})
		}
	}
	merged, err := mergeDefinitions(defs)
	if err != nil {
		return nil, nil, fmt.Errorf("baseline %s: %w", n.Name, err)
	}
	// The conversion must map exactly the verified controls of each
	// assessed rule.
	var implementations []oscal.ControlImplementationSet
	for _, c := range *merged.Components {
		if c.ControlImplementations != nil {
			implementations = append(implementations, *c.ControlImplementations...)
		}
	}
	selected, _, err := settings.ByFramework(n.Name, implementations)
	if err != nil {
		return nil, nil, fmt.Errorf("baseline %s: %w", n.Name, err)
	}
	for _, rule := range slices.Sorted(maps.Keys(want)) {
		applicable, err := selected.ApplicableControls(rule)
		if err != nil {
			return nil, nil, fmt.Errorf("baseline %s: the C2P conversion maps no control to rule %s: %w", n.Name, rule, err)
		}
		got := map[string]bool{}
		for _, c := range applicable {
			got[c.ControlId] = true
		}
		if !maps.Equal(got, want[rule]) {
			return nil, nil, fmt.Errorf("baseline %s: the C2P conversion maps rule %s to the controls %v, not to the verified controls %v",
				n.Name, rule, slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(want[rule])))
		}
	}
	return c2pInput(*merged, set.ProviderName(), set.Catalog)
}

// scopeNamed keeps, of the component definition at rel, the control
// implementations that apply to the named baseline and the rule sets,
// requirements and statements of the given rules. It returns nil when no
// rule of a software component remains.
func scopeNamed(def oscal.ComponentDefinition, rel string, n *NamedBaseline, rules map[string]bool) (*oscal.ComponentDefinition, error) {
	if err := CheckNamedFramework(&def, n.Name, func(source string) (bool, error) { return n.Applies(rel, source) }); err != nil {
		return nil, fmt.Errorf("%s: %w", rel, err)
	}
	var comps []oscal.DefinedComponent
	kept := false
	for _, c := range *def.Components {
		if c.Props != nil {
			drop := map[string]bool{}
			for _, p := range *c.Props {
				if p.Name == ruleIDName && !rules[p.Value] {
					drop[p.Remarks] = true
				}
			}
			var props []oscal.Property
			for _, p := range *c.Props {
				if !drop[p.Remarks] || p.Remarks == "" {
					props = append(props, c2pProp(p))
					kept = kept || (p.Name == ruleIDName && c.Type != "validation")
				}
			}
			c.Props = nil
			if len(props) > 0 {
				c.Props = &props
			}
		}
		if c.ControlImplementations != nil {
			var sets []oscal.ControlImplementationSet
			for _, ci := range *c.ControlImplementations {
				applies, err := n.Applies(rel, ci.Source)
				if err != nil {
					return nil, fmt.Errorf("%s: control implementation source %q: %w", rel, ci.Source, err)
				}
				if !applies {
					continue
				}
				props := []oscal.Property{}
				if ci.Props != nil {
					for _, p := range *ci.Props {
						if p.Name == extensions.FrameworkProp {
							continue // equal to n.Name (CheckNamedFramework)
						}
						props = append(props, p)
					}
				}
				props = append(props, oscal.Property{Name: extensions.FrameworkProp, Ns: extensions.TrestleNameSpace, Value: n.Name})
				ci.Props = &props
				var reqs []oscal.ImplementedRequirementControlImplementation
				for _, req := range ci.ImplementedRequirements {
					mapped := false
					if req.Props != nil {
						var props []oscal.Property
						for _, p := range *req.Props {
							if p.Name == ruleIDName {
								if !rules[p.Value] {
									continue
								}
								mapped = true
							}
							props = append(props, c2pProp(p))
						}
						req.Props = nil
						if len(props) > 0 {
							req.Props = &props
						}
					}
					var stmts []oscal.ControlStatementImplementation
					if req.Statements != nil {
						for _, st := range *req.Statements {
							if st.Props == nil {
								continue
							}
							var props []oscal.Property
							referenced := false
							for _, p := range *st.Props {
								if p.Name == ruleIDName {
									if !rules[p.Value] {
										continue
									}
									referenced = true
								}
								props = append(props, c2pProp(p))
							}
							if referenced {
								st.Props = &props
								stmts = append(stmts, st)
							}
						}
					}
					req.Statements = nil
					if len(stmts) > 0 {
						req.Statements = &stmts
					}
					if mapped || len(stmts) > 0 {
						reqs = append(reqs, req)
					}
				}
				if len(reqs) > 0 {
					ci.ImplementedRequirements = reqs
					sets = append(sets, ci)
				}
			}
			c.ControlImplementations = nil
			if len(sets) > 0 {
				c.ControlImplementations = &sets
			}
		}
		comps = append(comps, c)
	}
	if !kept {
		return nil, nil
	}
	def.Components = &comps
	return &def, nil
}
