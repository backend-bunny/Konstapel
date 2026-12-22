package assessment

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	oscal "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/oscal-compass/oscal-sdk-go/settings"
)

// ComponentDefinitions are the shipped mapping documents, relative to the
// repository root. The first loop's privileged-container check and the Linux
// hardening bundle are separate documents composed by reference; neither
// copies the other's checks.
var ComponentDefinitions = []string{
	"content/component-definition.json",
	"content/linux-hardening/component-definition.json",
}

const (
	ruleIDName  = "Rule_Id"
	checkIDName = "Check_Id"
)

// Mapping is one check's bounded mapping to one catalog statement.
type Mapping struct {
	Rule        string `json:"rule"`
	ControlID   string `json:"controlId"`
	StatementID string `json:"statementId"`
	// Rationale is the rule's Rule_Description: its partial-coverage limits.
	Rationale  string `json:"rationale"`
	Definition string `json:"definition"`
	// ControlStatement is the statement part of the control in the
	// catalog (the part named "statement"): the target of a finding for
	// a control whose mapping names more than one statement.
	ControlStatement string `json:"controlStatement,omitempty"`
	// Framework is the C2P Framework_Short_Name of the control
	// implementation, or "" when it has none. It selects the control
	// implementations that C2P converts; it never selects a provider.
	Framework string `json:"framework,omitempty"`
}

// ValidateDefinition validates one shipped component definition against
// the vendored content's catalog and profile (Shipped):
//   - the document states OSCAL 1.1.3, is valid against that schema and
//     decodes through the C2P model without loss, and the source of each
//     control implementation is the content set's catalog;
//   - every implemented control is a control of the catalog that the
//     content set's profile selects, and every statement is a statement
//     part of that control (the part named "statement" or a part in it);
//   - every statement names at least one rule, every rule the software
//     component declares (with a description) is mapped at least once and has
//     a Check_Id in the konstapel-kyverno validation provider, and nothing
//     maps an undeclared rule;
//   - every rule is a vendored policy (policies maps rule -> manifest path).
func ValidateDefinition(root, rel string, policies map[string]string) (*oscal.ComponentDefinition, []Mapping, error) {
	return ValidateDefinitionFor(root, rel, policies, ProviderID)
}

// ValidateDefinitionFor is ValidateDefinition for the content of another
// provider: the Check_Id of every rule must be in the validation component
// titled provider, the provider name of the bundle's contract. Reporting-only
// check content (add-assessment-provider-contract Decision 8) uses the same
// closure and mapping rules under its own provider's name. The catalog and
// profile are the fixed closure of format v1 content (V1Catalog, V1Profile).
func ValidateDefinitionFor(root, rel string, policies map[string]string, provider string) (*oscal.ComponentDefinition, []Mapping, error) {
	return ValidateDefinitionIn(root, rel, ContentSet{Policies: policies, Provider: provider, Catalog: V1Catalog, Profile: V1Profile})
}

// ValidateDefinitionIn is ValidateDefinition for the component definition
// rel of any content set, against the set's own catalog and profile.
func ValidateDefinitionIn(root, rel string, set ContentSet) (*oscal.ComponentDefinition, []Mapping, error) {
	b, err := loadBaseline(root, set)
	if err != nil {
		return nil, nil, err
	}
	return validateDefinition(root, rel, set.Policies, b, set.ProviderName())
}

func validateDefinition(root, rel string, policies map[string]string, b *baseline, providerID string) (*oscal.ComponentDefinition, []Mapping, error) {
	path := filepath.Join(root, rel)
	if e := Schema(path, filepath.Join(root, "content/schemas/oscal-1.1.3.json")); e != nil {
		return nil, nil, fmt.Errorf("schema %s: %w", rel, e)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	def, err := DecodeComponentDefinition(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", rel, err)
	}
	if def.Components == nil {
		return nil, nil, fmt.Errorf("%s: no components", rel)
	}
	declared := map[string]string{} // rule -> description
	checks := map[string]bool{}
	provider := false
	var out []Mapping
	for _, comp := range *def.Components {
		if comp.Type == "validation" && comp.Title == providerID {
			provider = true
			if comp.Props != nil {
				for _, p := range *comp.Props {
					if p.Name == checkIDName {
						checks[p.Value] = true
					}
				}
			}
		}
		if comp.Type != "software" {
			continue
		}
		if comp.Props != nil {
			sets := map[string]string{}
			for _, p := range *comp.Props {
				if p.Name == ruleIDName {
					sets[p.Remarks] = p.Value
					declared[p.Value] = ""
				}
			}
			for _, p := range *comp.Props {
				if p.Name == "Rule_Description" && sets[p.Remarks] != "" {
					declared[sets[p.Remarks]] = p.Value
				}
			}
		}
		if comp.ControlImplementations == nil {
			continue
		}
		for _, ci := range *comp.ControlImplementations {
			if filepath.Clean(filepath.Join(filepath.Dir(path), ci.Source)) != filepath.Clean(filepath.Join(root, filepath.FromSlash(b.catalog))) {
				return nil, nil, fmt.Errorf("%s: mapping catalog source unresolved: %s is not the catalog %s", rel, ci.Source, b.catalog)
			}
			framework, _ := settings.GetFrameworkShortName(ci)
			for _, req := range ci.ImplementedRequirements {
				if !b.all[req.ControlId] {
					return nil, nil, fmt.Errorf("%s: unsupported control %s: not in the catalog", rel, req.ControlId)
				}
				if !b.controls[req.ControlId] {
					return nil, nil, fmt.Errorf("%s: control %s is not in the baseline of the profile %s", rel, req.ControlId, b.profile)
				}
				if req.Statements == nil || len(*req.Statements) == 0 {
					return nil, nil, fmt.Errorf("%s: control %s maps no statement", rel, req.ControlId)
				}
				for _, stmt := range *req.Statements {
					if !b.statements[req.ControlId][stmt.StatementId] {
						return nil, nil, fmt.Errorf("%s: invalid statement %s for control %s: not a statement part of the control in the catalog", rel, stmt.StatementId, req.ControlId)
					}
					n := 0
					if stmt.Props != nil {
						for _, p := range *stmt.Props {
							if p.Name == ruleIDName {
								n++
								out = append(out, Mapping{Rule: p.Value, ControlID: req.ControlId, StatementID: stmt.StatementId, Definition: rel,
									ControlStatement: b.statement[req.ControlId], Framework: framework})
							}
						}
					}
					if n == 0 {
						return nil, nil, fmt.Errorf("%s: statement %s maps no rule", rel, stmt.StatementId)
					}
				}
			}
		}
	}
	if !provider {
		return nil, nil, fmt.Errorf("%s: missing validation provider %s", rel, providerID)
	}
	if len(out) == 0 {
		return nil, nil, fmt.Errorf("%s: missing bounded mapping", rel)
	}
	mapped := map[string]bool{}
	for i, m := range out {
		desc, ok := declared[m.Rule]
		if !ok {
			return nil, nil, fmt.Errorf("%s: statement %s maps undeclared rule %s", rel, m.StatementID, m.Rule)
		}
		out[i].Rationale = desc
		mapped[m.Rule] = true
	}
	for rule, desc := range declared {
		switch {
		case desc == "":
			return nil, nil, fmt.Errorf("%s: rule %s has no Rule_Description", rel, rule)
		case !mapped[rule]:
			return nil, nil, fmt.Errorf("%s: rule %s is not mapped to any statement", rel, rule)
		case !checks[rule]:
			return nil, nil, fmt.Errorf("%s: rule %s has no Check_Id in %s", rel, rule, providerID)
		case policies[rule] == "":
			return nil, nil, fmt.Errorf("%s: rule %s is not a vendored policy", rel, rule)
		}
		if _, e := os.Stat(filepath.Join(root, policies[rule])); e != nil {
			return nil, nil, fmt.Errorf("%s: rule %s policy: %w", rel, rule, e)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Rule+out[i].StatementID < out[j].Rule+out[j].StatementID
	})
	return def, out, nil
}

// ShippedPolicies maps every logical check the shipped component definitions
// may reference to its shipped policy manifest.
var ShippedPolicies = map[string]string{
	PolicyName:                      SourcePolicy,
	"disallow-privilege-escalation": "content/linux-hardening/variants/disallow-privilege-escalation.yaml",
	"disallow-capabilities-strict":  "content/linux-hardening/variants/disallow-capabilities-strict.yaml",
	"require-run-as-nonroot":        "content/linux-hardening/variants/require-run-as-nonroot.yaml",
	"restrict-seccomp-strict":       "content/linux-hardening/variants/restrict-seccomp-strict.yaml",
}

// ContentSet names the mapping documents and policies of one content tree:
// the image's vendored content (Shipped) or one frozen bundle. Every path is
// relative to the tree's root.
type ContentSet struct {
	// Definitions are the component definitions, in composition order.
	Definitions []string
	// Policies maps every rule the definitions may reference to its policy
	// manifest.
	Policies map[string]string
	// Provider is the provider name of the content's contract: the title of
	// the validation component every rule's Check_Id must be in and the C2P
	// provider its results are dispatched to. Empty is ProviderID, the
	// engine provider (vendored and engine bundle content).
	Provider string
	// Catalog is the root-relative path of the catalog that is the source
	// of every control implementation; the plan's control source links to
	// it. Profile is the profile that selects the baseline of the catalog;
	// a generated system context imports it. Both are required: no
	// framework, catalog or profile is assumed.
	Catalog, Profile string
	// Named is set for one named baseline of format v2 content. Catalog is
	// then the baseline's build-resolved catalog (every control of it is in
	// the baseline) and Profile its source profile, which is identified,
	// not applied again; Definitions are the baseline's mapping documents.
	// The mappings are the ones the baseline verifier validated
	// (internal/bundle/baselinecheck), not the format v1 rules of
	// ValidateDefinition. Nil for the vendored set and format v1 content.
	Named *NamedBaseline
}

// NamedBaseline is the named baseline of a content set of format v2
// content (enable-independent-bundle-authoring task 4.3).
type NamedBaseline struct {
	// Name is the baseline name. It is the C2P framework of the
	// conversion: the framework comes from the validated baseline, never
	// from a provider or plugin selection.
	Name string
	// CatalogSHA256 and ProfileSHA256 are the sha256 of the resolved
	// catalog and of the source profile. With Name they identify the
	// baseline across content roots (two bundles can carry the same
	// paths with other bytes).
	CatalogSHA256, ProfileSHA256 string
	// Mappings are the verified mappings of the baseline. Their Definition
	// is root-relative, and StatementID is empty for a mapping of the
	// whole control. MappingsOf sets ControlStatement (from the resolved
	// catalog) and Framework (Name).
	Mappings []Mapping
	// Applies reports whether the control implementation with source in
	// the component definition at the root-relative path definition
	// applies to the baseline. Only those implementations are converted.
	Applies func(definition, source string) (bool, error)
	// SchemaRoot holds the controller's trusted OSCAL schemas
	// (content/schemas/oscal-<version>.json). Format v2 content does not
	// carry OSCAL schemas; its documents are validated against these.
	SchemaRoot string
}

// Identity identifies the baseline of a content set: for a named baseline
// its name and the digests of its resolved catalog and source profile, and
// for other sets the catalog and profile paths of their fixed closure.
func (s ContentSet) Identity() string {
	if n := s.Named; n != nil {
		return "named\x00" + n.Name + "\x00" + n.CatalogSHA256 + "\x00" + n.ProfileSHA256
	}
	return "closure\x00" + s.Catalog + "\x00" + s.Profile
}

// ProviderName is the set's validation provider: Provider, or ProviderID.
func (s ContentSet) ProviderName() string {
	if s.Provider == "" {
		return ProviderID
	}
	return s.Provider
}

// Shipped is the vendored content set.
var Shipped = ContentSet{Definitions: ComponentDefinitions, Policies: ShippedPolicies, Catalog: V1Catalog, Profile: V1Profile}

// Mappings validates every shipped component definition and returns each
// logical check's bounded mappings, keyed by rule. A rule may appear in only
// one definition, so composing them never duplicates a check.
func Mappings(root string) (map[string][]Mapping, error) { return MappingsOf(root, Shipped) }

// MappingsOf is Mappings for the content set of any content tree. For a
// named baseline they are its verified mappings (NamedBaseline.Mappings)
// with the statement parts of its resolved catalog and the baseline name
// as their framework.
func MappingsOf(root string, set ContentSet) (map[string][]Mapping, error) {
	if set.Named != nil {
		return namedMappings(root, set)
	}
	b, err := loadBaseline(root, set)
	if err != nil {
		return nil, err
	}
	out := map[string][]Mapping{}
	owner := map[string]string{}
	for _, rel := range set.Definitions {
		_, ms, err := validateDefinition(root, rel, set.Policies, b, set.ProviderName())
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			if o, ok := owner[m.Rule]; ok && o != rel {
				return nil, fmt.Errorf("rule %s is mapped by both %s and %s", m.Rule, o, rel)
			}
			owner[m.Rule] = rel
			out[m.Rule] = append(out[m.Rule], m)
		}
	}
	for rule := range out {
		slices.SortFunc(out[rule], func(a, b Mapping) int { return strings.Compare(a.StatementID, b.StatementID) })
	}
	return out, nil
}
