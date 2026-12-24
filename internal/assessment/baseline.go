package assessment

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	oscal "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
)

// The OSCAL closure of the vendored content and of every format v1 bundle:
// the pinned NIST SP 800-53 Rev 5 catalog and its Moderate baseline
// profile, at the fixed paths the v1 format defines. Generic mapping
// validation and export never assume it: they use the Catalog and Profile
// of the ContentSet. Only the content sets of that format name it
// (Shipped, a frozen format v1 bundle, the v1 content validation).
const (
	V1Catalog = NIST + "NIST_SP-800-53_rev5_catalog.json"
	V1Profile = NIST + "NIST_SP-800-53_rev5_MODERATE-baseline_profile.json"
)

// C2POSCALVersion is the OSCAL version of the model through which C2P
// converts component definitions into assessment plans and results
// (go-oscal oscal-1-1-3). Component definitions must state it and must
// decode through that model without loss.
const C2POSCALVersion = "1.1.3"

// baseline is the control inventory that a content set's mappings are
// validated and exported against: the controls of its catalog that its
// profile selects, with their statement parts. Nothing in it depends on a
// framework, a catalog name or an identifier convention.
type baseline struct {
	catalog, profile string
	// controls are the controls the profile selects.
	controls map[string]bool
	// all are every control of the catalog.
	all map[string]bool
	// statements maps each control to its statement part (the part named
	// "statement") and that part's descendant parts. The parts of a nested
	// control belong to that control only.
	statements map[string]map[string]bool
	// statement is the identifier of each control's statement part, or ""
	// when the control has none.
	statement map[string]string
}

// localPath checks that p is a clean, local, slash-separated path.
func localPath(what, p string) error {
	if p == "" {
		return fmt.Errorf("the content set names no %s", what)
	}
	if path.Clean(p) != p || !filepath.IsLocal(filepath.FromSlash(p)) || strings.Contains(p, `\`) {
		return fmt.Errorf("the %s path %q is not a clean path inside the content root", what, p)
	}
	return nil
}

// readModel reads the OSCAL JSON document at rel, checks that its single
// model is want and validates it against the schema of the OSCAL version
// it states (content/schemas/oscal-<version>.json under root). A version
// without a schema is not supported.
func readModel(root, rel, want string) (Object, error) {
	var doc Object
	if err := Read(filepath.Join(root, filepath.FromSlash(rel)), &doc); err != nil {
		return nil, err
	}
	body, ok := doc[want].(map[string]any)
	if len(doc) != 1 || !ok {
		return nil, fmt.Errorf("%s is not an OSCAL %s", rel, want)
	}
	version := Str(At(body, "metadata", "oscal-version"))
	schema := filepath.Join(root, "content/schemas", "oscal-"+version+".json")
	if version == "" || strings.ContainsAny(version, `/\`) {
		return nil, fmt.Errorf("%s states no valid oscal-version", rel)
	}
	if _, err := os.Stat(schema); err != nil {
		return nil, fmt.Errorf("%s: OSCAL %s is not supported: no schema content/schemas/oscal-%s.json", rel, version, version)
	}
	if err := Schema(filepath.Join(root, filepath.FromSlash(rel)), schema); err != nil {
		return nil, fmt.Errorf("schema %s: %w", rel, err)
	}
	return body, nil
}

// loadBaseline reads the catalog and profile of set and indexes the
// profile's selection of the catalog. The profile must import only that
// catalog. It refuses each profile construct that it cannot apply exactly
// (selection by pattern, removal or addition of parts), rather than
// approximate the baseline. A format v2 bundle tailors its baselines with
// the pinned resolver at build time instead (internal/bundle/baseline).
func loadBaseline(root string, set ContentSet) (*baseline, error) {
	if err := localPath("catalog", set.Catalog); err != nil {
		return nil, err
	}
	if err := localPath("profile", set.Profile); err != nil {
		return nil, err
	}
	catalog, err := readModel(root, set.Catalog, "catalog")
	if err != nil {
		return nil, err
	}
	profile, err := readModel(root, set.Profile, "profile")
	if err != nil {
		return nil, err
	}
	b := &baseline{catalog: set.Catalog, profile: set.Profile, controls: map[string]bool{}, all: map[string]bool{},
		statements: map[string]map[string]bool{}, statement: map[string]string{}}
	children := map[string][]string{}
	if err := b.index(catalog, children); err != nil {
		return nil, fmt.Errorf("%s: %w", set.Catalog, err)
	}
	if err := b.selectControls(profile, children); err != nil {
		return nil, fmt.Errorf("%s: %w", set.Profile, err)
	}
	if len(b.controls) == 0 {
		return nil, fmt.Errorf("%s selects no control of %s", set.Profile, set.Catalog)
	}
	return b, nil
}

// index records the controls and statement parts of a catalog body. Every
// control, group, parameter and part identifier must be unique, so that an
// identifier names one thing.
func (b *baseline) index(body Object, children map[string][]string) error {
	seen := map[string]string{}
	add := func(id, kind string) error {
		if id == "" {
			if kind == "part" {
				return nil
			}
			return fmt.Errorf("a %s has no id", kind)
		}
		if prev, dup := seen[id]; dup {
			return fmt.Errorf("identifier %q appears more than once (%s and %s)", id, prev, kind)
		}
		seen[id] = kind
		return nil
	}
	var parts func(list any, into map[string]bool) error
	parts = func(list any, into map[string]bool) error {
		for _, raw := range asList(list) {
			p := Map(raw)
			id := Str(p["id"])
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
			if err := add(Str(Map(raw)["id"]), "parameter"); err != nil {
				return err
			}
		}
		return nil
	}
	var controls func(parent string, list any) error
	controls = func(parent string, list any) error {
		for _, raw := range asList(list) {
			c := Map(raw)
			id := Str(c["id"])
			if err := add(id, "control"); err != nil {
				return err
			}
			b.all[id] = true
			if parent != "" {
				children[parent] = append(children[parent], id)
			}
			stmts := map[string]bool{}
			b.statements[id] = stmts
			if err := params(c["params"]); err != nil {
				return err
			}
			for _, raw := range asList(c["parts"]) {
				p := Map(raw)
				var into map[string]bool
				if Str(p["name"]) == "statement" {
					if b.statement[id] != "" {
						return fmt.Errorf("control %q has more than one statement part", id)
					}
					b.statement[id] = Str(p["id"])
					into = stmts
				}
				if err := parts([]any{p}, into); err != nil {
					return err
				}
			}
			if err := controls(id, c["controls"]); err != nil {
				return err
			}
		}
		return nil
	}
	var groups func(list any) error
	groups = func(list any) error {
		for _, raw := range asList(list) {
			g := Map(raw)
			if id := Str(g["id"]); id != "" {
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
			if err := controls("", g["controls"]); err != nil {
				return err
			}
			if err := groups(g["groups"]); err != nil {
				return err
			}
		}
		return nil
	}
	if err := params(body["params"]); err != nil {
		return err
	}
	if err := controls("", body["controls"]); err != nil {
		return err
	}
	return groups(body["groups"])
}

// selectControls applies the profile's imports to the indexed catalog.
// Supported: imports of the catalog (a relative href, or "#uuid" naming a
// back-matter resource with a relative rlink to it), include-all,
// include-controls and exclude-controls by with-ids with
// with-child-controls, merge, and modify set-parameters (which change no
// control or statement identity). Everything else fails.
func (b *baseline) selectControls(profile Object, children map[string][]string) error {
	for k := range profile {
		switch k {
		case "uuid", "metadata", "imports", "merge", "modify", "back-matter":
		default:
			return fmt.Errorf("profile member %q is not supported", k)
		}
	}
	if modify := Map(profile["modify"]); modify != nil {
		for k := range modify {
			if k != "set-parameters" {
				return fmt.Errorf("modify %q is not supported: it changes the statements of the catalog; use a format v2 baseline that the pinned resolver tailors", k)
			}
		}
	}
	imports := asList(profile["imports"])
	if len(imports) == 0 {
		return errors.New("the profile imports nothing")
	}
	var walk func(id string, set map[string]bool, child bool)
	walk = func(id string, set map[string]bool, child bool) {
		set[id] = true
		if child {
			for _, c := range children[id] {
				walk(c, set, true)
			}
		}
	}
	ids := func(sel Object, what string) (map[string]bool, error) {
		for k := range sel {
			if k != "with-ids" && k != "with-child-controls" {
				return nil, fmt.Errorf("%s by %q is not supported: select controls by with-ids", what, k)
			}
		}
		child := false
		switch v := sel["with-child-controls"]; v {
		case nil, "no":
		case "yes":
			child = true
		default:
			return nil, fmt.Errorf("%s with-child-controls %v is not supported", what, v)
		}
		list := asList(sel["with-ids"])
		if len(list) == 0 {
			return nil, fmt.Errorf("%s has no with-ids", what)
		}
		out := map[string]bool{}
		for _, raw := range list {
			id := Str(raw)
			if !b.all[id] {
				return nil, fmt.Errorf("%s names %q, which is not a control of %s", what, id, b.catalog)
			}
			walk(id, out, child)
		}
		return out, nil
	}
	for i, raw := range imports {
		imp := Map(raw)
		at := fmt.Sprintf("imports[%d]", i)
		if err := b.importsCatalog(profile, Str(imp["href"])); err != nil {
			return fmt.Errorf("%s: %w", at, err)
		}
		selected := map[string]bool{}
		for k := range imp {
			switch k {
			case "href", "include-all", "include-controls", "exclude-controls":
			default:
				return fmt.Errorf("%s: %q is not supported", at, k)
			}
		}
		_, all := imp["include-all"]
		incs := asList(imp["include-controls"])
		switch {
		case all && len(incs) > 0:
			return fmt.Errorf("%s: include-all and include-controls together", at)
		case all:
			for id := range b.all {
				selected[id] = true
			}
		case len(incs) == 0:
			return fmt.Errorf("%s selects no control: use include-all or include-controls", at)
		}
		for j, inc := range incs {
			got, err := ids(Map(inc), fmt.Sprintf("%s.include-controls[%d]", at, j))
			if err != nil {
				return err
			}
			for id := range got {
				selected[id] = true
			}
		}
		for j, exc := range asList(imp["exclude-controls"]) {
			got, err := ids(Map(exc), fmt.Sprintf("%s.exclude-controls[%d]", at, j))
			if err != nil {
				return err
			}
			for id := range got {
				delete(selected, id)
			}
		}
		for id := range selected {
			b.controls[id] = true
		}
	}
	return nil
}

// importsCatalog checks that an import href of the profile resolves to the
// catalog: a path relative to the profile, or "#uuid" naming a back-matter
// resource of which at least one rlink is such a path.
func (b *baseline) importsCatalog(profile Object, href string) error {
	dir := path.Dir(b.profile)
	is := func(ref string) bool {
		u, err := url.Parse(ref)
		if err != nil || u.Scheme != "" || u.Host != "" || u.RawQuery != "" || u.Fragment != "" || path.IsAbs(u.Path) || u.Path == "" {
			return false
		}
		return path.Join(dir, u.Path) == b.catalog
	}
	if id, ok := strings.CutPrefix(href, "#"); ok {
		for _, r := range asList(At(profile, "back-matter", "resources")) {
			if Str(Map(r)["uuid"]) != id {
				continue
			}
			for _, l := range asList(Map(r)["rlinks"]) {
				if is(Str(Map(l)["href"])) {
					return nil
				}
			}
		}
		return fmt.Errorf("import %q does not resolve to the catalog %s", href, b.catalog)
	}
	if !is(href) {
		return fmt.Errorf("import %q does not resolve to the catalog %s", href, b.catalog)
	}
	return nil
}

func asList(v any) []any { l, _ := v.([]any); return l }

// C2PError is the refusal of DecodeComponentDefinition: the component
// definition states another OSCAL version, or the C2P model does not keep
// one of its members. Pointer is the JSON pointer (RFC 6901) of that member
// or of metadata/oscal-version. The mapping validation of format v2
// content (internal/bundle/baselinecheck) and the export use this one
// check, so they refuse the same documents with the same pointer.
type C2PError struct {
	// Pointer is the JSON pointer of the refused member.
	Pointer string
	msg     string
}

func (e *C2PError) Error() string { return e.msg }

// versionPointer is the JSON pointer of the OSCAL version of a component
// definition.
const versionPointer = "/component-definition/metadata/oscal-version"

// DecodeComponentDefinition decodes an OSCAL component definition through
// the C2P model (go-oscal oscal-1-1-3). It refuses a document that does
// not state OSCAL C2POSCALVersion and a document that the model cannot
// hold without loss: each member and array element must survive a round
// trip, so the conversion never drops a field silently. (Time stamps may
// change their representation, not their instant.) A refusal is a
// *C2PError with the JSON pointer of the member; when several members are
// lost, it names the first in member-name and array order, so the pointer
// does not depend on map order.
//
// It is the only check of this rule. The export applies it to the
// component definitions it converts, and the mapping validation of format
// v2 content applies it to the component definitions of each baseline
// (bundle validate, bundle build and the runtime reader). Catalogs and
// profiles do not go through C2P and have their own rules.
func DecodeComponentDefinition(raw []byte) (*oscal.ComponentDefinition, error) {
	var original map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&original); err != nil {
		return nil, err
	}
	body := Map(original["component-definition"])
	if body == nil {
		return nil, errors.New("not an OSCAL component definition")
	}
	if v := Str(At(body, "metadata", "oscal-version")); v != C2POSCALVersion {
		return nil, &C2PError{Pointer: versionPointer, msg: fmt.Sprintf("the component definition states OSCAL %q at %s: the C2P conversion reads only OSCAL %s component definitions", v, versionPointer, C2POSCALVersion)}
	}
	var env struct {
		Definition oscal.ComponentDefinition `json:"component-definition"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	again, err := json.Marshal(map[string]any{"component-definition": env.Definition})
	if err != nil {
		return nil, err
	}
	var round map[string]any
	dec = json.NewDecoder(bytes.NewReader(again))
	dec.UseNumber()
	if err := dec.Decode(&round); err != nil {
		return nil, err
	}
	// A top-level member other than component-definition (for example
	// $schema) is not in the model either: lossAt reports it.
	if p := lossAt(original, round, ""); p != "" {
		return nil, &C2PError{Pointer: p, msg: fmt.Sprintf("the C2P OSCAL %s model does not keep %s: Konstapel does not drop fields silently", C2POSCALVersion, p)}
	}
	return &env.Definition, nil
}

// pointerToken escapes a member name for a JSON pointer (RFC 6901).
func pointerToken(k string) string {
	return strings.ReplaceAll(strings.ReplaceAll(k, "~", "~0"), "/", "~1")
}

// lossAt returns the JSON pointer of the first value of a that b does not
// keep, or "". It visits object members in name order.
func lossAt(a, b any, at string) string {
	switch x := a.(type) {
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok {
			return at
		}
		for _, k := range slices.Sorted(maps.Keys(x)) {
			w, ok := y[k]
			if !ok {
				return at + "/" + pointerToken(k)
			}
			if p := lossAt(x[k], w, at+"/"+pointerToken(k)); p != "" {
				return p
			}
		}
		for _, k := range slices.Sorted(maps.Keys(y)) {
			if _, ok := x[k]; !ok {
				return at + "/" + pointerToken(k)
			}
		}
		return ""
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return at
		}
		for i := range x {
			if p := lossAt(x[i], y[i], fmt.Sprintf("%s/%d", at, i)); p != "" {
				return p
			}
		}
		return ""
	case string:
		y, ok := b.(string)
		if !ok {
			return at
		}
		if x == y {
			return ""
		}
		t1, e1 := time.Parse(time.RFC3339Nano, x)
		t2, e2 := time.Parse(time.RFC3339Nano, y)
		if e1 == nil && e2 == nil && t1.Equal(t2) {
			return ""
		}
		return at
	default:
		if !reflect.DeepEqual(a, b) {
			return at
		}
		return ""
	}
}
