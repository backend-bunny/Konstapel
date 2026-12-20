package bundletest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

// CatalogPart is one part of a control in the pinned NIST catalog.
type CatalogPart struct {
	// Control is the ID of the control (or enhancement) that owns the part.
	Control string
	// Name is the part name, for example "statement" or "item".
	Name string
	// Prose is the text of the part, with parameter placeholders verbatim.
	Prose string
}

type catalogPart struct {
	ID    string        `json:"id"`
	Name  string        `json:"name"`
	Prose string        `json:"prose"`
	Parts []catalogPart `json:"parts"`
}

type catalogControl struct {
	ID       string           `json:"id"`
	Parts    []catalogPart    `json:"parts"`
	Controls []catalogControl `json:"controls"`
}

// CatalogParts reads the NIST SP 800-53 catalog that the repository pins
// (repo is the repository root) and returns every part with an ID, keyed by
// that ID, with the control that owns it. Tests use it to prove that a mapped
// statement ID names the reviewed statement of the expected control.
func CatalogParts(repo string) (map[string]CatalogPart, error) {
	raw, err := os.ReadFile(filepath.Join(repo, filepath.FromSlash(catalogPath)))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Catalog struct {
			Groups []struct {
				Controls []catalogControl `json:"controls"`
			} `json:"groups"`
		} `json:"catalog"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", catalogPath, err)
	}
	out := map[string]CatalogPart{}
	var parts func(control string, ps []catalogPart) error
	parts = func(control string, ps []catalogPart) error {
		for _, p := range ps {
			if p.ID != "" {
				if _, dup := out[p.ID]; dup {
					return fmt.Errorf("%s: part %s appears twice", catalogPath, p.ID)
				}
				out[p.ID] = CatalogPart{Control: control, Name: p.Name, Prose: p.Prose}
			}
			if err := parts(control, p.Parts); err != nil {
				return err
			}
		}
		return nil
	}
	var controls func(cs []catalogControl) error
	controls = func(cs []catalogControl) error {
		for _, c := range cs {
			if err := parts(c.ID, c.Parts); err != nil {
				return err
			}
			if err := controls(c.Controls); err != nil {
				return err
			}
		}
		return nil
	}
	for _, g := range doc.Catalog.Groups {
		if err := controls(g.Controls); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ModerateControls reads the pinned Moderate baseline profile and returns
// the control IDs that it includes.
func ModerateControls(repo string) (map[string]bool, error) {
	raw, err := os.ReadFile(filepath.Join(repo, filepath.FromSlash(profilePath)))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Profile struct {
			Imports []struct {
				IncludeControls []struct {
					WithIDs []string `json:"with-ids"`
				} `json:"include-controls"`
			} `json:"imports"`
		} `json:"profile"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", profilePath, err)
	}
	out := map[string]bool{}
	for _, imp := range doc.Profile.Imports {
		for _, inc := range imp.IncludeControls {
			for _, id := range inc.WithIDs {
				out[id] = true
			}
		}
	}
	return out, nil
}

// DefinitionStatements reads an OSCAL component definition (rel is relative
// to repo) and returns, for each implemented statement, its control and the
// sorted Rule_Id values that map to it. It reads the document directly, not
// through the assessment mapping code, so a test can compare the file with a
// reviewed table independently.
func DefinitionStatements(repo, rel string) (map[string]DefinitionStatement, error) {
	raw, err := os.ReadFile(filepath.Join(repo, filepath.FromSlash(rel)))
	if err != nil {
		return nil, err
	}
	var doc struct {
		ComponentDefinition struct {
			Components []struct {
				ControlImplementations []struct {
					ImplementedRequirements []struct {
						ControlID  string `json:"control-id"`
						Statements []struct {
							StatementID string `json:"statement-id"`
							Description string `json:"description"`
							Props       []struct {
								Name  string `json:"name"`
								Value string `json:"value"`
							} `json:"props"`
						} `json:"statements"`
					} `json:"implemented-requirements"`
				} `json:"control-implementations"`
			} `json:"components"`
		} `json:"component-definition"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", rel, err)
	}
	out := map[string]DefinitionStatement{}
	for _, c := range doc.ComponentDefinition.Components {
		for _, ci := range c.ControlImplementations {
			for _, req := range ci.ImplementedRequirements {
				for _, s := range req.Statements {
					if _, dup := out[s.StatementID]; dup {
						return nil, fmt.Errorf("%s: statement %s is implemented twice", rel, s.StatementID)
					}
					st := DefinitionStatement{Control: req.ControlID, Description: s.Description}
					for _, p := range s.Props {
						if p.Name == "Rule_Id" {
							st.Rules = append(st.Rules, p.Value)
						}
					}
					slices.Sort(st.Rules)
					out[s.StatementID] = st
				}
			}
		}
	}
	return out, nil
}

// DefinitionStatement is one implemented statement of a component definition.
type DefinitionStatement struct {
	Control     string
	Description string
	Rules       []string
}
