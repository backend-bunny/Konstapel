package bundletest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing/fstest"

	"github.com/backend-bunny/Konstapel/internal/bundle"
)

// NamedBaseline is the OSCAL content of format v2 test content with the one
// named baseline OfficialBaseline: the repository's NIST SP 800-53 Rev 5
// catalog and Moderate profile under content/oscal/, their resolved catalog
// and resolution record, and a component definition that maps every check
// of the given policies to the statement ac-6_smt. Tests add it to a
// definition of their own (AddTo) when the subject is not the mapping
// itself, for example the scope of crafted policies.
type NamedBaseline struct {
	// Files are the source files by archive path.
	Files map[string][]byte
	// Include packages Files (From and To are the archive path).
	Include []bundle.Include
	// OSCAL are the OSCAL documents of the descriptor.
	OSCAL []bundle.OSCALDocument
	// Baseline is the descriptor's baseline.
	Baseline bundle.Baseline
}

// NamedBaselineMapping is the archive path of the component definition of
// NamedBaselineFor.
const NamedBaselineMapping = "content/oscal/checks/component-definition.json"

// NamedBaselineFor builds the NamedBaseline of policies for the provider
// contract (its validation component is titled with the provider name).
func NamedBaselineFor(repo, contract string, policies []bundle.Policy) (*NamedBaseline, error) {
	read := func(p string) ([]byte, error) { return os.ReadFile(filepath.Join(repo, filepath.FromSlash(p))) }
	v2Catalog, v2Profile := "content/oscal/"+strings.TrimPrefix(catalogPath, "content/"), "content/oscal/"+strings.TrimPrefix(profilePath, "content/")
	nb := &NamedBaseline{Files: map[string][]byte{},
		OSCAL: []bundle.OSCALDocument{{Path: NamedBaselineMapping, Version: "1.1.3"}, {Path: v2Catalog, Version: "1.2.3"},
			{Path: v2Profile, Version: "1.2.3"}, {Path: v2ResolvedCatalog, Version: "1.2.3"}},
		Baseline: bundle.Baseline{Name: OfficialBaseline, Profile: v2Profile, Catalog: v2ResolvedCatalog, Resolution: v2Resolution,
			Mappings: []string{NamedBaselineMapping}}}
	for _, f := range []struct{ from, to, role string }{
		{catalogPath, v2Catalog, bundle.RoleCatalog},
		{profilePath, v2Profile, bundle.RoleProfile},
		{v2ResolvedCatalog, v2ResolvedCatalog, bundle.RoleResolvedCatalog},
		{v2Resolution, v2Resolution, bundle.RoleResolution},
	} {
		b, err := read(f.from)
		if err != nil {
			return nil, err
		}
		nb.Files[f.to] = b
		nb.Include = append(nb.Include, bundle.Include{From: f.to, To: f.to, Role: f.role})
	}
	provider, _, _ := strings.Cut(contract, "/")
	nb.Files[NamedBaselineMapping] = namedMapping(provider, policies)
	nb.Include = append(nb.Include, bundle.Include{From: NamedBaselineMapping, To: NamedBaselineMapping, Role: bundle.RoleComponentDefinition})
	return nb, nil
}

// AddTo makes def a format v2 definition with this baseline and adds the
// files to src (source path = archive path).
func (nb *NamedBaseline) AddTo(def *bundle.Definition, src fstest.MapFS) error {
	for p, b := range nb.Files {
		if _, ok := src[p]; ok {
			return fmt.Errorf("source %s exists", p)
		}
		src[p] = &fstest.MapFile{Data: b}
	}
	def.Format = bundle.FormatV2
	def.OSCAL = nb.OSCAL
	def.Baselines = []bundle.Baseline{nb.Baseline}
	def.Include = append(def.Include, nb.Include...)
	return nil
}

// namedMapping maps every check of policies to ac-6_smt of the NIST
// catalog (closure path relative to NamedBaselineMapping).
func namedMapping(provider string, policies []bundle.Policy) []byte {
	const ns = "https://oscal-compass.github.io/compliance-trestle/schemas/oscal/cd/kubernetes"
	var sw, val, stmt []any
	i := 0
	for _, p := range policies {
		for _, c := range p.Checks {
			set := fmt.Sprintf("rule_set_%d", i)
			i++
			sw = append(sw,
				map[string]any{"name": "Rule_Id", "ns": ns, "value": c.RuleID, "remarks": set},
				map[string]any{"name": "Rule_Description", "ns": ns, "value": "Test mapping of " + c.RuleID + ".", "remarks": set})
			val = append(val,
				map[string]any{"name": "Rule_Id", "ns": ns, "value": c.RuleID, "remarks": set},
				map[string]any{"name": "Check_Id", "ns": ns, "value": c.CheckID, "remarks": set})
			stmt = append(stmt, map[string]any{"name": "Rule_Id", "ns": ns, "value": c.RuleID})
		}
	}
	return mustJSON(map[string]any{"component-definition": map[string]any{
		"uuid":     "0b6f1a52-3c1d-4e8b-9a7e-000000000001",
		"metadata": v2Meta("Test check mappings"),
		"components": []any{
			map[string]any{"uuid": "0b6f1a52-3c1d-4e8b-9a7e-000000000002", "type": "software", "title": "Kubernetes workloads",
				"description": "Test workloads.", "props": sw,
				"control-implementations": []any{map[string]any{
					"uuid": "0b6f1a52-3c1d-4e8b-9a7e-000000000003", "source": "../upstream/nist/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json",
					"description": "NIST r5",
					"implemented-requirements": []any{map[string]any{
						"uuid": "0b6f1a52-3c1d-4e8b-9a7e-000000000004", "control-id": "ac-6", "description": "Test evidence only.",
						"statements": []any{map[string]any{"statement-id": "ac-6_smt", "uuid": "0b6f1a52-3c1d-4e8b-9a7e-000000000005",
							"description": "Test evidence only.", "props": stmt}},
					}},
				}}},
			map[string]any{"uuid": "0b6f1a52-3c1d-4e8b-9a7e-000000000006", "type": "validation", "title": provider,
				"description": "Test checks.", "props": val},
		},
	}})
}
