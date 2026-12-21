package baselinecheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/backend-bunny/Konstapel/internal/bundle"
)

// catalogIndex is the identifier inventory of one OSCAL catalog.
type catalogIndex struct {
	// uuid is the catalog uuid.
	uuid string
	// order lists the control identifiers in the order of the document:
	// at each level the controls before the groups (the member order of
	// the canonical resolved catalog), and each control before its own
	// controls.
	order []string
	// statements maps each control to the identifiers of its statement
	// parts and their descendant parts. Parts of a nested control belong
	// to that control only.
	statements map[string]map[string]bool
	// links are the metadata links of the catalog.
	links []map[string]any
}

// decodeJSON decodes one JSON object with numbers kept as text. It refuses
// repeated member names and trailing data, so every reader sees the same
// document.
func decodeJSON(raw []byte) (map[string]any, error) {
	if err := bundle.NoDuplicateJSONKeys(raw); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("invalid JSON: data after the document")
	}
	if obj == nil {
		return nil, errors.New("the document is not a JSON object")
	}
	return obj, nil
}

// oscalModel returns the model of an OSCAL JSON document and its body. A
// top-level $schema is allowed; any other second member is not.
func oscalModel(raw []byte) (string, map[string]any, error) {
	top, err := decodeJSON(raw)
	if err != nil {
		return "", nil, err
	}
	model, body := "", map[string]any(nil)
	for k, v := range top {
		if k == "$schema" {
			continue
		}
		m, ok := v.(map[string]any)
		if model != "" || !ok {
			return "", nil, errors.New("the document must have exactly one OSCAL model object")
		}
		model, body = k, m
	}
	if model == "" {
		return "", nil, errors.New("the document has no OSCAL model")
	}
	return model, body, nil
}

// indexCatalog indexes a catalog body. Every group, control, parameter and
// part identifier must be unique in the catalog, so that an identifier
// names one thing.
func indexCatalog(body map[string]any) (*catalogIndex, error) {
	ix := &catalogIndex{statements: map[string]map[string]bool{}}
	ix.uuid, _ = body["uuid"].(string)
	if meta, ok := body["metadata"].(map[string]any); ok {
		links, _ := meta["links"].([]any)
		for _, l := range links {
			if m, ok := l.(map[string]any); ok {
				ix.links = append(ix.links, m)
			}
		}
	}
	kinds := map[string]string{}
	add := func(id, kind string) error {
		if id == "" {
			if kind == "part" {
				return nil
			}
			return fmt.Errorf("a %s has no id", kind)
		}
		if prev, dup := kinds[id]; dup {
			return fmt.Errorf("identifier %q appears more than once (%s and %s)", id, prev, kind)
		}
		kinds[id] = kind
		return nil
	}
	var parts func(list any, into map[string]bool) error
	parts = func(list any, into map[string]bool) error {
		for _, raw := range asList(list) {
			p, ok := raw.(map[string]any)
			if !ok {
				return errors.New("a part is not an object")
			}
			id, _ := p["id"].(string)
			if err := add(id, "part"); err != nil {
				return err
			}
			if into != nil && id != "" {
				into[id] = true
			}
			if err := parts(p["parts"], into); err != nil {
				return err
			}
		}
		return nil
	}
	params := func(list any) error {
		for _, raw := range asList(list) {
			p, ok := raw.(map[string]any)
			if !ok {
				return errors.New("a parameter is not an object")
			}
			id, _ := p["id"].(string)
			if err := add(id, "parameter"); err != nil {
				return err
			}
		}
		return nil
	}
	var controls func(list any) error
	controls = func(list any) error {
		for _, raw := range asList(list) {
			c, ok := raw.(map[string]any)
			if !ok {
				return errors.New("a control is not an object")
			}
			id, _ := c["id"].(string)
			if err := add(id, "control"); err != nil {
				return err
			}
			ix.order = append(ix.order, id)
			stmts := map[string]bool{}
			ix.statements[id] = stmts
			if err := params(c["params"]); err != nil {
				return err
			}
			for _, raw := range asList(c["parts"]) {
				p, ok := raw.(map[string]any)
				if !ok {
					return errors.New("a part is not an object")
				}
				var into map[string]bool
				if name, _ := p["name"].(string); name == "statement" {
					into = stmts
				}
				if err := parts([]any{p}, into); err != nil {
					return err
				}
			}
			if err := controls(c["controls"]); err != nil {
				return err
			}
		}
		return nil
	}
	var groups func(list any) error
	groups = func(list any) error {
		for _, raw := range asList(list) {
			g, ok := raw.(map[string]any)
			if !ok {
				return errors.New("a group is not an object")
			}
			if id, _ := g["id"].(string); id != "" {
				if err := add(id, "group"); err != nil {
					return err
				}
			}
			if err := params(g["params"]); err != nil {
				return err
			}
			if err := parts(g["parts"], nil); err != nil {
				return err
			}
			if err := controls(g["controls"]); err != nil {
				return err
			}
			if err := groups(g["groups"]); err != nil {
				return err
			}
		}
		return nil
	}
	if err := params(body["params"]); err != nil {
		return nil, err
	}
	if err := controls(body["controls"]); err != nil {
		return nil, err
	}
	if err := groups(body["groups"]); err != nil {
		return nil, err
	}
	return ix, nil
}

// asList returns v as a JSON array, or nil.
func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

// sourceProfile returns the href of the source-profile link of a resolved
// catalog, or "" when there is not exactly one.
func (ix *catalogIndex) sourceProfile() string {
	href, n := "", 0
	for _, l := range ix.links {
		if l["rel"] == "source-profile" {
			href, _ = l["href"].(string)
			n++
		}
	}
	if n != 1 {
		return ""
	}
	return href
}
