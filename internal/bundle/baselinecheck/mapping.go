package baselinecheck

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"slices"
	"sort"
	"strings"

	oscal "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"

	"github.com/backend-bunny/Konstapel/internal/assessment"
)

// C2P property names of a component definition.
const (
	ruleIDProp      = "Rule_Id"
	ruleDescProp    = "Rule_Description"
	checkIDProp     = "Check_Id"
	softwareType    = "software"
	validationType  = "validation"
	maxMappingFiles = 256
)

// Mapping is one authored mapping of a check to a control or a statement
// of a baseline's resolved catalog. The resolved catalog digest of the
// baseline and ControlID (and StatementID) identify the target; Konstapel
// never derives a mapping from another catalog.
type Mapping struct {
	// Baseline is the name of the baseline.
	Baseline string `json:"baseline"`
	// Rule and Check are the C2P Rule_Id and Check_Id of the check.
	Rule  string `json:"rule"`
	Check string `json:"check"`
	// ControlID is a control of the resolved catalog.
	ControlID string `json:"controlId"`
	// StatementID is a statement part of that control, or empty when the
	// check maps to the control as a whole.
	StatementID string `json:"statementId,omitempty"`
	// Rationale is the authored description of the statement, or else of
	// the implemented requirement: what the check covers, and its limits.
	Rationale string `json:"rationale"`
	// Definition is the component definition of the mapping.
	Definition string `json:"definition"`

	// RuleDescription is the Rule_Description of the rule, and
	// RequirementDescription and StatementDescription are the authored
	// descriptions that Rationale is taken from. They are for readers such
	// as the coverage report and are not part of the mapping identity.
	RuleDescription        string `json:"-"`
	RequirementDescription string `json:"-"`
	StatementDescription   string `json:"-"`
}

// MappedBaseline is one baseline for ValidateMappings: its verified
// resolution record and catalog, and its mapping documents.
type MappedBaseline struct {
	Record *Record
	// catalog is the index that Record.Check returned.
	catalog *catalogIndex
	// Mappings are the paths of the component definitions of the baseline.
	Mappings []string
}

// MappingInput is the input of ValidateMappings.
type MappingInput struct {
	// Provider is the title of the validation component of each check:
	// the provider name of the bundle's compatibility contract, for
	// example konstapel-kyverno for konstapel-kyverno/v1.
	Provider string
	// Checks maps each Rule_Id of the bundle to its Check_Id.
	Checks map[string]string
	// Definitions maps the path of each component definition to its bytes.
	Definitions map[string][]byte
	// Baselines are the baselines, each with its verified record.
	Baselines []MappedBaseline
}

// NewMappedBaseline checks record against catalog and the source documents
// (Record.Check) and returns the baseline for ValidateMappings.
func NewMappedBaseline(record *Record, catalog []byte, read ReadFunc, mappings []string) (MappedBaseline, error) {
	ix, err := record.Check(catalog, read)
	if err != nil {
		return MappedBaseline{}, err
	}
	return MappedBaseline{Record: record, catalog: ix, Mappings: mappings}, nil
}

// Component definition shapes. Only the members that a mapping uses are
// read here; decodeDefinition refuses members that C2P would not keep.
type prop struct {
	Name    string `json:"name"`
	Value   string `json:"value"`
	Remarks string `json:"remarks"`
}

type statement struct {
	StatementID string `json:"statement-id"`
	Description string `json:"description"`
	Props       []prop `json:"props"`
}

type requirement struct {
	ControlID   string      `json:"control-id"`
	Description string      `json:"description"`
	Props       []prop      `json:"props"`
	Statements  []statement `json:"statements"`
}

type implementation struct {
	Source       string        `json:"source"`
	Requirements []requirement `json:"implemented-requirements"`
}

type component struct {
	Type            string           `json:"type"`
	Title           string           `json:"title"`
	Props           []prop           `json:"props"`
	Implementations []implementation `json:"control-implementations"`
}

type componentDefinition struct {
	Components []component `json:"components"`
}

// ruleSet is one declared rule: the index of its software component and
// its Rule_Description.
type ruleSet struct {
	component   int
	description string
}

// definition is a decoded component definition with its rule sets.
type definition struct {
	path string
	doc  componentDefinition
	// model is the document in the C2P model (DecodeComponentDefinition).
	model *oscal.ComponentDefinition
	rules map[string]ruleSet  // Rule_Id -> declaration
	check map[string][]string // Rule_Id -> Check_Id values of the provider
}

// target is where a control implementation's source points for one
// baseline: its profile, or one of its source catalogs (by SHA-256).
type target struct {
	ok      bool
	catalog string // "" for the profile
}

// ValidateMappings validates the authored mappings of every baseline
// against that baseline's resolved catalog and returns them by baseline
// name. These rules apply (docs/policy-bundles.md "Named baselines"):
//
//   - A control implementation applies to a baseline that lists its
//     component definition when its source is the baseline profile or a
//     source catalog of the baseline closure (a relative path from the
//     component definition, or a locked import URL). Every control
//     implementation applies to at least one baseline that lists it, and
//     every listed component definition has a control implementation for
//     the baseline.
//   - Each mapped control is a control of the resolved catalog; with a
//     catalog source, that catalog is its source identity. Each mapped
//     statement is a statement part of that control in the resolved
//     catalog, so tailoring applies. A control that only another baseline
//     or catalog provides is an error: no crosswalk inference.
//   - Rule_Id on an implemented requirement maps the control, Rule_Id on a
//     statement maps the statement. Each requirement and statement maps at
//     least one rule and has a rationale (description).
//   - Each rule is declared by its software component with a
//     Rule_Description, has exactly one Check_Id in the validation
//     component titled Provider, and is a check of the bundle with that
//     Check_Id. Each declared rule is mapped.
//   - In one baseline, a rule has its mappings in one component definition
//     and no mapping repeats. Each check of the bundle is mapped in at least
//     one baseline.
//   - Each component definition passes the C2P check of the export
//     (assessment.DecodeComponentDefinition): it states OSCAL 1.1.3 and
//     the C2P model keeps each of its members. It conforms to the pinned
//     OSCAL 1.1.3 schema (assessment.CheckComponentDefinitionSchema). Each
//     control implementation that applies to a baseline states no
//     Framework_Short_Name or the baseline name
//     (assessment.CheckNamedFramework). The error wraps the
//     *assessment.C2PError with the JSON pointer.
func ValidateMappings(in MappingInput) (map[string][]Mapping, error) {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if len(in.Definitions) > maxMappingFiles {
		return nil, fmt.Errorf("more than %d component definitions", maxMappingFiles)
	}
	defs := map[string]*definition{}
	paths := make([]string, 0, len(in.Definitions))
	for p := range in.Definitions {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		d, err := decodeDefinition(p, in.Definitions[p], in.Provider, in.Checks)
		if err != nil {
			errs = append(errs, err) // keeps an *assessment.C2PError
			continue
		}
		defs[p] = d
	}

	// users lists, for each component definition, the baselines that
	// list it, in baseline order.
	users := map[string][]int{}
	for i, b := range in.Baselines {
		if b.Record == nil || b.catalog == nil {
			return nil, fmt.Errorf("baseline %d has no verified resolution record", i)
		}
		for _, m := range b.Mappings {
			if _, ok := in.Definitions[m]; !ok {
				fail("baseline %s: mapping %s is not a supplied component definition", b.Record.Baseline, m)
				continue
			}
			users[m] = append(users[m], i)
		}
	}
	for _, p := range paths {
		if len(users[p]) == 0 {
			fail("%s: no baseline lists this component definition", p)
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}

	out := map[string][]Mapping{}
	mappedRules := map[string]bool{}        // over all baselines
	owner := map[string]map[string]string{} // baseline -> rule -> definition
	for _, p := range paths {
		d := defs[p]
		for ci, comp := range d.doc.Components {
			for ii, impl := range comp.Implementations {
				at := fmt.Sprintf("%s: components[%d].control-implementations[%d]", p, ci, ii)
				applied := false
				var names []string
				for _, bi := range users[p] {
					b := in.Baselines[bi]
					names = append(names, b.Record.Baseline)
					tg, err := resolveSource(p, impl.Source, b.Record)
					if err != nil {
						fail("%s: source %q: %v", at, impl.Source, err)
						applied = true // reported; do not report it again below
						break
					}
					if !tg.ok {
						continue
					}
					applied = true
					ms := validateImplementation(at, b, tg, ci, comp, impl, d, fail)
					for _, m := range ms {
						if owner[m.Baseline] == nil {
							owner[m.Baseline] = map[string]string{}
						}
						if o, ok := owner[m.Baseline][m.Rule]; ok && o != p {
							fail("baseline %s: rule %s is mapped by both %s and %s: keep the mappings of a rule for one baseline in one component definition", m.Baseline, m.Rule, o, p)
							continue
						}
						owner[m.Baseline][m.Rule] = p
						out[m.Baseline] = append(out[m.Baseline], m)
						mappedRules[m.Rule] = true
					}
				}
				if !applied {
					fail("%s: source %q is not the profile or a source catalog of baseline %s: a control implementation applies only to a baseline that lists its component definition",
						at, impl.Source, strings.Join(names, ", "))
				}
			}
		}
		for _, bi := range users[p] {
			b := in.Baselines[bi]
			// The export's Framework_Short_Name check for this baseline:
			// the control implementations that apply to it must state its
			// name, if they state a framework. A source error has its own
			// error above.
			if err := assessment.CheckNamedFramework(d.model, b.Record.Baseline, func(source string) (bool, error) {
				tg, err := resolveSource(p, source, b.Record)
				return err == nil && tg.ok, nil
			}); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", p, err))
			}
			found := false
			for _, comp := range d.doc.Components {
				for _, impl := range comp.Implementations {
					if tg, err := resolveSource(p, impl.Source, b.Record); err == nil && tg.ok {
						found = true
					}
				}
			}
			if !found {
				fail("baseline %s lists %s, but no control implementation of it has the baseline profile %s or one of its source catalogs as source", b.Record.Baseline, p, b.Record.Profile)
			}
		}
		rules := make([]string, 0, len(d.rules))
		for r := range d.rules {
			rules = append(rules, r)
		}
		sort.Strings(rules)
		for _, r := range rules {
			if !mappedAnywhere(d, r) {
				fail("%s: rule %s is declared but not mapped to a control or statement", p, r)
			}
		}
	}
	checks := make([]string, 0, len(in.Checks))
	for r := range in.Checks {
		checks = append(checks, r)
	}
	sort.Strings(checks)
	for _, r := range checks {
		if !mappedRules[r] {
			fail("check %s is not mapped in any baseline: map it to a control or statement of at least one baseline", r)
		}
	}

	// Repeated mappings in one baseline.
	for name, ms := range out {
		sort.Slice(ms, func(i, j int) bool {
			a, b := ms[i], ms[j]
			if a.Rule != b.Rule {
				return a.Rule < b.Rule
			}
			if a.ControlID != b.ControlID {
				return a.ControlID < b.ControlID
			}
			return a.StatementID < b.StatementID
		})
		for i := 1; i < len(ms); i++ {
			a, b := ms[i-1], ms[i]
			if a.Rule == b.Rule && a.ControlID == b.ControlID && a.StatementID == b.StatementID {
				what := "control " + a.ControlID
				if a.StatementID != "" {
					what = "statement " + a.StatementID
				}
				fail("baseline %s: rule %s maps %s more than once", name, a.Rule, what)
			}
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return out, nil
}

// mappedAnywhere reports whether a control implementation of d maps rule r,
// whether or not it applies to a baseline. An inapplicable implementation
// has its own error.
func mappedAnywhere(d *definition, r string) bool {
	for _, comp := range d.doc.Components {
		for _, impl := range comp.Implementations {
			for _, req := range impl.Requirements {
				if slices.Contains(ruleIDs(req.Props), r) {
					return true
				}
				for _, s := range req.Statements {
					if slices.Contains(ruleIDs(s.Props), r) {
						return true
					}
				}
			}
		}
	}
	return false
}

// decodeDefinition decodes a component definition and its rule
// declarations.
func decodeDefinition(p string, raw []byte, provider string, checks map[string]string) (*definition, error) {
	kind, body, err := oscalModel(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	if kind != "component-definition" {
		return nil, fmt.Errorf("%s: the document is a %s, not a component definition", p, kind)
	}
	// The export converts the component definitions of a baseline with
	// C2P. Apply the export's own checks here, in its order (OSCAL version
	// and a lossless decode, then the OSCAL 1.1.3 schema, with the JSON
	// pointer of a refused member), so content that the export would
	// refuse does not validate. The schema is the pinned copy embedded in
	// the program: no file and no network. Catalogs and profiles do not go
	// through C2P and do not get these checks. CheckNamedFramework runs in
	// ValidateMappings, which knows the baselines.
	model, err := assessment.DecodeComponentDefinition(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	schema, err := assessment.PinnedC2PSchema()
	if err != nil {
		return nil, fmt.Errorf("the pinned OSCAL %s schema: %w", assessment.C2POSCALVersion, err)
	}
	if err := assessment.CheckComponentDefinitionSchema(raw, schema); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	// Decode the typed view from the already checked body.
	enc, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	d := &definition{path: p, model: model, rules: map[string]ruleSet{}, check: map[string][]string{}}
	if err := json.Unmarshal(enc, &d.doc); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	var errs []error
	fail := func(format string, a ...any) {
		errs = append(errs, fmt.Errorf("%s: "+format, append([]any{p}, a...)...))
	}
	if len(d.doc.Components) == 0 {
		fail("no components")
	}
	validation := false
	for ci, comp := range d.doc.Components {
		at := fmt.Sprintf("components[%d]", ci)
		switch comp.Type {
		case validationType:
			if len(comp.Implementations) > 0 {
				fail("%s: a validation component maps no controls; put control implementations in the software component", at)
			}
			if comp.Title != provider {
				continue
			}
			validation = true
			sets, err := propSets(comp.Props, ruleIDProp, checkIDProp)
			if err != nil {
				fail("%s %q: %v", at, comp.Title, err)
				continue
			}
			for _, s := range sets {
				if s[ruleIDProp] == "" || s[checkIDProp] == "" {
					fail("%s %q: each rule set needs one Rule_Id and one Check_Id", at, comp.Title)
					continue
				}
				d.check[s[ruleIDProp]] = append(d.check[s[ruleIDProp]], s[checkIDProp])
			}
		case softwareType:
			sets, err := propSets(comp.Props, ruleIDProp, ruleDescProp)
			if err != nil {
				fail("%s %q: %v", at, comp.Title, err)
				continue
			}
			for _, s := range sets {
				rule := s[ruleIDProp]
				switch {
				case rule == "":
					fail("%s %q: a rule set has a Rule_Description but no Rule_Id", at, comp.Title)
					continue
				case strings.TrimSpace(s[ruleDescProp]) == "":
					fail("%s %q: rule %s has no Rule_Description", at, comp.Title, rule)
				}
				if prev, dup := d.rules[rule]; dup {
					fail("%s %q: rule %s is also declared by components[%d]", at, comp.Title, rule, prev.component)
					continue
				}
				d.rules[rule] = ruleSet{component: ci, description: strings.TrimSpace(s[ruleDescProp])}
			}
		default:
			if len(comp.Implementations) > 0 || len(ruleIDs(comp.Props)) > 0 {
				fail("%s: a %q component cannot declare or map rules: use a %s component", at, comp.Type, softwareType)
			}
		}
	}
	if !validation {
		fail("no validation component titled %q", provider)
	}
	rules := make([]string, 0, len(d.rules))
	for r := range d.rules {
		rules = append(rules, r)
	}
	sort.Strings(rules)
	for _, r := range rules {
		want, ok := checks[r]
		got := d.check[r]
		switch {
		case !ok:
			fail("rule %s is not a check of the bundle", r)
		case len(got) == 0:
			fail("rule %s has no Check_Id in the validation component %q", r, provider)
		case len(got) > 1:
			fail("rule %s has more than one Check_Id in the validation component %q", r, provider)
		case got[0] != want:
			fail("rule %s has Check_Id %q, but the bundle declares checkID %q", r, got[0], want)
		}
	}
	checked := make([]string, 0, len(d.check))
	for r := range d.check {
		checked = append(checked, r)
	}
	sort.Strings(checked)
	for _, r := range checked {
		if _, ok := d.rules[r]; !ok {
			fail("the validation component %q names rule %s, which no software component declares", provider, r)
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return d, nil
}

// propSets groups the properties named a or b by their remarks (the C2P
// rule set). Each set has at most one value of each name. A property with
// one of these names and no remarks is an error.
func propSets(props []prop, a, b string) ([]map[string]string, error) {
	var order []string
	sets := map[string]map[string]string{}
	for _, p := range props {
		if p.Name != a && p.Name != b {
			continue
		}
		if p.Remarks == "" {
			return nil, fmt.Errorf("property %s %q has no remarks: name its rule set in remarks", p.Name, p.Value)
		}
		s, ok := sets[p.Remarks]
		if !ok {
			s = map[string]string{}
			sets[p.Remarks] = s
			order = append(order, p.Remarks)
		}
		if _, dup := s[p.Name]; dup {
			return nil, fmt.Errorf("rule set %q has more than one %s", p.Remarks, p.Name)
		}
		s[p.Name] = p.Value
	}
	out := make([]map[string]string, 0, len(order))
	for _, r := range order {
		out = append(out, sets[r])
	}
	return out, nil
}

// ruleIDs returns the Rule_Id values of props.
func ruleIDs(props []prop) []string {
	var out []string
	for _, p := range props {
		if p.Name == ruleIDProp {
			out = append(out, p.Value)
		}
	}
	return out
}

// resolveSource finds where a control implementation source in the
// component definition at from points for baseline r. A relative reference
// resolves against from; an https reference must be a locked import of the
// baseline closure. Other references fail.
func resolveSource(from, source string, r *Record) (target, error) {
	if source == "" {
		return target{}, errors.New("a control implementation needs a source")
	}
	u, err := url.Parse(source)
	if err != nil {
		return target{}, fmt.Errorf("invalid reference: %v", err)
	}
	var p string
	switch {
	case u.Scheme == "https":
		for _, s := range r.Sources {
			if s.URL == source {
				p = s.Path
			}
		}
		if p == "" {
			return target{}, nil
		}
	case u.Scheme != "" || u.Host != "" || u.User != nil || path.IsAbs(u.Path) || strings.Contains(source, `\`):
		return target{}, errors.New("use a path relative to the component definition or a locked https import URL")
	case u.Fragment != "" || u.RawQuery != "" || strings.ContainsAny(source, "#?"):
		return target{}, errors.New("a source reference has no query or fragment")
	default:
		p = path.Join(path.Dir(from), u.Path)
		if p == ".." || strings.HasPrefix(p, "../") {
			return target{}, errors.New("the reference is outside the project")
		}
	}
	if p == r.Profile {
		return target{ok: true}, nil
	}
	for _, s := range r.Sources {
		if s.Path == p && s.Model == "catalog" {
			return target{ok: true, catalog: s.SHA256}, nil
		}
	}
	return target{}, nil
}

// SourceApplies reports whether a control implementation with source in
// the component definition at the closure path definition applies to the
// baseline of r: its source is the baseline profile or a source catalog of
// the baseline closure (ValidateMappings). An export converts only these
// control implementations of a baseline.
func (r *Record) SourceApplies(definition, source string) (bool, error) {
	tg, err := resolveSource(definition, source, r)
	return tg.ok, err
}

// validateImplementation checks one control implementation against one
// baseline and returns its mappings.
func validateImplementation(at string, b MappedBaseline, tg target, ci int, comp component, impl implementation, d *definition, fail func(string, ...any)) []Mapping {
	name := b.Record.Baseline
	sources := map[string]string{}
	for _, c := range b.Record.Controls {
		sources[c.ID] = c.Source
	}
	var out []Mapping
	if len(impl.Requirements) == 0 {
		fail("%s: no implemented requirements", at)
	}
	for ri, req := range impl.Requirements {
		rat := fmt.Sprintf("%s.implemented-requirements[%d] %q", at, ri, req.ControlID)
		stmts, isControl := b.catalog.statements[req.ControlID]
		switch {
		case req.ControlID == "":
			fail("%s: control-id is required", rat)
			continue
		case !isControl:
			fail("baseline %s: %s: %q is not a control of the resolved baseline catalog; Konstapel does not map it from another catalog or baseline", name, rat, req.ControlID)
			continue
		case tg.catalog != "" && sources[req.ControlID] != tg.catalog:
			fail("baseline %s: %s: control %q of the resolved baseline does not come from the source catalog of this control implementation", name, rat, req.ControlID)
			continue
		}
		mapping := func(rule, stmt, stmtDesc, rationale, where string) {
			rs, ok := d.rules[rule]
			if !ok || rs.component != ci {
				fail("%s: %s maps rule %s, which component %q does not declare", rat, where, rule, comp.Title)
				return
			}
			if strings.TrimSpace(rationale) == "" {
				fail("%s: %s maps rule %s without a rationale: write what the check covers, and its limits, in the description", rat, where, rule)
				return
			}
			out = append(out, Mapping{
				Baseline: name, Rule: rule, Check: d.check[rule][0], ControlID: req.ControlID,
				StatementID: stmt, Rationale: strings.TrimSpace(rationale), Definition: d.path,
				RuleDescription: rs.description, RequirementDescription: strings.TrimSpace(req.Description),
				StatementDescription: strings.TrimSpace(stmtDesc),
			})
		}
		n := 0
		for _, rule := range ruleIDs(req.Props) {
			n++
			mapping(rule, "", "", req.Description, "the requirement")
		}
		for si, s := range req.Statements {
			where := fmt.Sprintf("statements[%d] %q", si, s.StatementID)
			if !stmts[s.StatementID] {
				fail("baseline %s: %s: %s is not a statement of control %q in the resolved baseline catalog", name, rat, where, req.ControlID)
				continue
			}
			rules := ruleIDs(s.Props)
			if len(rules) == 0 {
				fail("%s: %s maps no rule", rat, where)
			}
			rationale := s.Description
			if strings.TrimSpace(rationale) == "" {
				rationale = req.Description
			}
			for _, rule := range rules {
				n++
				mapping(rule, s.StatementID, s.Description, rationale, where)
			}
		}
		if n == 0 {
			fail("%s: maps no rule: add a Rule_Id to the requirement or to a statement", rat)
		}
	}
	return out
}
