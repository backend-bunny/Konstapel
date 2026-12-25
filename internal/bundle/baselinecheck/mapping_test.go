package baselinecheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/importref"
	"github.com/backend-bunny/Konstapel/internal/bundle/oscalresolve"
)

// The reference documents and resolved catalogs of the adapter (task 1.2).
// The expected catalogs are real outputs of the pinned resolver, so the
// mapping tests need no resolver.
const (
	referenceDir = "../oscalresolve/testdata/reference"
	expectedDir  = "../oscalresolve/testdata/expected"
	trestleK8s   = "https://oscal-compass.github.io/compliance-trestle/schemas/oscal/cd/kubernetes"
	provider     = "konstapel-kyverno"
)

func readRef(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(referenceDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// projectFiles returns the reference documents as project files under
// oscal/, with their relative references unchanged.
func projectFiles(t *testing.T, names ...string) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	for _, n := range names {
		files["oscal/"+n] = readRef(t, n)
	}
	return files
}

func readMap(files map[string][]byte) ReadFunc {
	return func(p string) ([]byte, error) {
		raw, ok := files[p]
		if !ok {
			return nil, os.ErrNotExist
		}
		return raw, nil
	}
}

// expectedResult is the resolver result of an expected catalog, moved to
// the project layout: its source-profile link names oscal/<profile>.
func expectedResult(t *testing.T, profile string, files map[string][]byte, closure ...string) oscalresolve.Result {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(expectedDir, profile))
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte(`"href": "`+profile+`"`), []byte(`"href": "oscal/`+profile+`"`), 1)
	res := oscalresolve.Result{
		Catalog:   raw,
		Toolchain: oscalresolve.Toolchain{Name: oscalresolve.ToolName, Version: oscalresolve.SupportedVersion, Library: oscalresolve.SupportedLibraryVersion},
	}
	for _, n := range closure {
		p := "oscal/" + n
		model, _, err := oscalModel(files[p])
		if err != nil {
			t.Fatal(err)
		}
		res.Documents = append(res.Documents, oscalresolve.Document{Path: p, Model: model, SHA256: digest(files[p]), Size: int64(len(files[p]))})
	}
	return res
}

// fixture holds two baselines from the expected catalogs: org (profile-org:
// catalog-a through profile-base, and catalog-b, with set-parameters and
// alters) and flat (profile-flat: catalog-a without org-2).
type fixture struct {
	files     map[string][]byte
	org, flat MappedBaseline
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	files := projectFiles(t, "catalog-a.json", "catalog-b.json", "profile-base.json", "profile-org.json", "profile-flat.json")
	read := readMap(files)
	mk := func(name, profile string, closure ...string) MappedBaseline {
		rec, ix, err := newRecord(name, "oscal/"+profile, expectedResult(t, profile, files, closure...), nil, read)
		if err != nil {
			t.Fatalf("baseline %s: %v", name, err)
		}
		return MappedBaseline{Record: rec, catalog: ix}
	}
	return fixture{
		files: files,
		org:   mk("org", "profile-org.json", "catalog-a.json", "catalog-b.json", "profile-base.json", "profile-org.json"),
		flat:  mk("flat", "profile-flat.json", "catalog-a.json", "profile-flat.json"),
	}
}

// Component definition builders. rules are the rules the software
// component declares; the validation component gives each its Check_Id.
type req struct {
	control string
	desc    string
	rules   []string // control-level Rule_Id
	stmts   []stmt
}

type stmt struct {
	id, desc string
	rules    []string
}

type impl struct {
	source string
	reqs   []req
}

func ruleProps(rules []string) []any {
	var out []any
	for _, r := range rules {
		out = append(out, map[string]any{"name": "Rule_Id", "ns": trestleK8s, "value": r})
	}
	return out
}

func componentDef(t *testing.T, rules []string, validationTitle string, impls ...impl) []byte {
	t.Helper()
	var sw, val []any
	for i, r := range rules {
		set := "rule_set_" + string(rune('0'+i))
		sw = append(sw,
			map[string]any{"name": "Rule_Id", "ns": trestleK8s, "value": r, "remarks": set},
			map[string]any{"name": "Rule_Description", "ns": trestleK8s, "value": "Partial evidence of " + r + ".", "remarks": set})
		val = append(val,
			map[string]any{"name": "Rule_Id", "value": r, "remarks": set},
			map[string]any{"name": "Check_Id", "value": r, "remarks": set})
	}
	var cis []any
	for _, im := range impls {
		var reqs []any
		for _, r := range im.reqs {
			m := map[string]any{"uuid": "00000000-0000-4000-8000-000000000001", "control-id": r.control, "description": r.desc}
			if len(r.rules) > 0 {
				m["props"] = ruleProps(r.rules)
			}
			var ss []any
			for _, s := range r.stmts {
				sm := map[string]any{"statement-id": s.id, "uuid": "00000000-0000-4000-8000-000000000002", "description": s.desc}
				if len(s.rules) > 0 {
					sm["props"] = ruleProps(s.rules)
				}
				ss = append(ss, sm)
			}
			if len(ss) > 0 {
				m["statements"] = ss
			}
			reqs = append(reqs, m)
		}
		cis = append(cis, map[string]any{"uuid": "00000000-0000-4000-8000-000000000003", "source": im.source, "description": "Mappings.", "implemented-requirements": reqs})
	}
	sc := map[string]any{"uuid": "00000000-0000-4000-8000-000000000004", "type": "software", "title": "Kubernetes workloads", "description": "Workloads.", "props": sw}
	if len(cis) > 0 {
		sc["control-implementations"] = cis
	}
	doc := map[string]any{"component-definition": map[string]any{
		"uuid":     "00000000-0000-4000-8000-000000000005",
		"metadata": map[string]any{"title": "Mappings", "last-modified": "2026-01-01T00:00:00Z", "version": "1.0.0", "oscal-version": "1.1.3"},
		"components": []any{
			sc,
			map[string]any{"uuid": "00000000-0000-4000-8000-000000000006", "type": "validation", "title": validationTitle, "description": "Checks.", "props": val},
		},
	}}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

var checks = map[string]string{"require-labels": "require-labels", "image-sources": "image-sources"}

// validDefs is a valid mapping set: org maps require-labels to a statement
// that alters added and to a catalog-b control by its catalog source; flat
// maps image-sources to org-3, which only flat selects.
func validDefs(t *testing.T) map[string][]byte {
	return map[string][]byte{
		"oscal/mappings-org.json": componentDef(t, []string{"require-labels"}, provider,
			impl{source: "profile-org.json", reqs: []req{{control: "org-1", desc: "Labels.", stmts: []stmt{{id: "org-1_smt.c", desc: "Partial: exceptions are labelled.", rules: []string{"require-labels"}}}}}},
			impl{source: "catalog-b.json", reqs: []req{{control: "iam-01", desc: "Partial: access labels only.", rules: []string{"require-labels"}}}}),
		"oscal/mappings-flat.json": componentDef(t, []string{"image-sources"}, provider,
			impl{source: "profile-flat.json", reqs: []req{{control: "org-3", desc: "Partial: registry names only.", rules: []string{"image-sources"}}}}),
	}
}

func (f fixture) input(defs map[string][]byte, org, flat []string) MappingInput {
	o, fl := f.org, f.flat
	o.Mappings, fl.Mappings = org, flat
	return MappingInput{Provider: provider, Checks: checks, Definitions: defs, Baselines: []MappedBaseline{o, fl}}
}

func TestValidateMappings(t *testing.T) {
	f := newFixture(t)
	got, err := ValidateMappings(f.input(validDefs(t), []string{"oscal/mappings-org.json"}, []string{"oscal/mappings-flat.json"}))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]Mapping{
		"org": {
			{Baseline: "org", Rule: "require-labels", Check: "require-labels", ControlID: "iam-01", Rationale: "Partial: access labels only.", Definition: "oscal/mappings-org.json"},
			{Baseline: "org", Rule: "require-labels", Check: "require-labels", ControlID: "org-1", StatementID: "org-1_smt.c", Rationale: "Partial: exceptions are labelled.", Definition: "oscal/mappings-org.json"},
		},
		"flat": {
			{Baseline: "flat", Rule: "image-sources", Check: "image-sources", ControlID: "org-3", Rationale: "Partial: registry names only.", Definition: "oscal/mappings-flat.json"},
		},
	}
	gj, _ := json.Marshal(got)
	wj, _ := json.Marshal(want)
	if !bytes.Equal(gj, wj) {
		t.Fatalf("mappings\n got %s\nwant %s", gj, wj)
	}

	// One component definition for both baselines: each control
	// implementation applies to the baseline of its source profile only.
	shared := map[string][]byte{"oscal/mappings.json": componentDef(t, []string{"require-labels", "image-sources"}, provider,
		impl{source: "profile-org.json", reqs: []req{{control: "org-2", desc: "Partial.", rules: []string{"require-labels"}}}},
		impl{source: "profile-flat.json", reqs: []req{{control: "org-1", desc: "Partial.", rules: []string{"require-labels", "image-sources"}}}})}
	got, err = ValidateMappings(f.input(shared, []string{"oscal/mappings.json"}, []string{"oscal/mappings.json"}))
	if err != nil {
		t.Fatal(err)
	}
	if len(got["org"]) != 1 || got["org"][0].ControlID != "org-2" || len(got["flat"]) != 2 {
		t.Fatalf("shared mappings %+v", got)
	}
}

func TestValidateMappingsRefusals(t *testing.T) {
	f := newFixture(t)
	org, flat := []string{"oscal/mappings-org.json"}, []string{"oscal/mappings-flat.json"}
	labels := []string{"require-labels"}
	orgDef := func(t *testing.T, rules []string, title string, impls ...impl) map[string][]byte {
		defs := validDefs(t)
		defs["oscal/mappings-org.json"] = componentDef(t, rules, title, impls...)
		return defs
	}
	one := func(source, control, desc string, rules []string, stmts ...stmt) impl {
		return impl{source: source, reqs: []req{{control: control, desc: desc, rules: rules, stmts: stmts}}}
	}
	cases := []struct {
		name string
		defs map[string][]byte
		org  []string
		want string
	}{
		{"excluded control", orgDef(t, labels, provider, one("profile-org.json", "iam-02", "Partial.", labels)),
			org, `"iam-02" is not a control of the resolved baseline catalog; Konstapel does not map it from another catalog or baseline`},
		{"control of another baseline only (no crosswalk)", orgDef(t, labels, provider, one("profile-org.json", "org-3", "Partial.", labels)),
			org, `"org-3" is not a control of the resolved baseline catalog`},
		{"placeholder control", orgDef(t, labels, provider, one("profile-org.json", "replace-with-a-control-id", "Unresolved.", labels)),
			org, `"replace-with-a-control-id" is not a control`},
		{"statement removed by tailoring", orgDef(t, labels, provider, one("profile-org.json", "org-1", "Partial.", nil, stmt{"org-1_gdn", "Partial.", labels})),
			org, `statements[0] "org-1_gdn" is not a statement of control "org-1"`},
		{"statement of a nested control", orgDef(t, labels, provider, one("profile-org.json", "org-1", "Partial.", nil, stmt{"org-1.1_smt", "Partial.", labels})),
			org, `"org-1.1_smt" is not a statement of control "org-1"`},
		{"statement of another control", orgDef(t, labels, provider, one("profile-org.json", "org-2", "Partial.", nil, stmt{"org-1_smt", "Partial.", labels})),
			org, `"org-1_smt" is not a statement of control "org-2"`},
		{"unknown statement", orgDef(t, labels, provider, one("profile-org.json", "org-1", "Partial.", nil, stmt{"org-1_smt.z", "Partial.", labels})),
			org, `"org-1_smt.z" is not a statement`},
		{"control of another source catalog", orgDef(t, labels, provider, one("catalog-a.json", "iam-01", "Partial.", labels)),
			org, `control "iam-01" of the resolved baseline does not come from the source catalog of this control implementation`},
		{"no rationale", orgDef(t, labels, provider, one("profile-org.json", "org-1", " ", labels)),
			org, `maps rule require-labels without a rationale`},
		{"statement maps no rule", orgDef(t, labels, provider, one("profile-org.json", "org-1", "Partial.", labels, stmt{"org-1_smt", "Partial.", nil})),
			org, `statements[0] "org-1_smt" maps no rule`},
		{"requirement maps no rule", orgDef(t, labels, provider, one("profile-org.json", "org-1", "Partial.", nil), one("profile-org.json", "org-2", "Partial.", labels)),
			org, `maps no rule: add a Rule_Id`},
		{"undeclared rule", orgDef(t, labels, provider, one("profile-org.json", "org-1", "Partial.", []string{"require-labels", "image-sources"})),
			org, `maps rule image-sources, which component "Kubernetes workloads" does not declare`},
		{"rule not a check", orgDef(t, []string{"require-labels", "other"}, provider, one("profile-org.json", "org-1", "Partial.", []string{"require-labels", "other"})),
			org, `rule other is not a check of the bundle`},
		{"validation title is the contract", orgDef(t, labels, "konstapel-kyverno/v1", one("profile-org.json", "org-1", "Partial.", labels)),
			org, `no validation component titled "konstapel-kyverno"`},
		{"declared rule not mapped", orgDef(t, []string{"require-labels", "image-sources"}, provider, one("profile-org.json", "org-1", "Partial.", labels)),
			org, `rule image-sources is declared but not mapped`},
		{"source of no listing baseline", orgDef(t, labels, provider, one("profile-flat.json", "org-1", "Partial.", labels)),
			org, `source "profile-flat.json" is not the profile or a source catalog of baseline org`},
		{"unlocked https source", orgDef(t, labels, provider, one("https://oscal.example/catalog.json", "org-1", "Partial.", labels)),
			org, `is not the profile or a source catalog of baseline org`},
		{"file source", orgDef(t, labels, provider, one("file:///etc/catalog.json", "org-1", "Partial.", labels)),
			org, `use a path relative to the component definition or a locked https import URL`},
		{"escaping source", orgDef(t, labels, provider, one("../../catalog.json", "org-1", "Partial.", labels)),
			org, `the reference is outside the project`},
		{"fragment source", orgDef(t, labels, provider, one("profile-org.json#x", "org-1", "Partial.", labels)),
			org, `no query or fragment`},
		{"repeated mapping", orgDef(t, labels, provider, one("profile-org.json", "org-1", "Partial.", labels), one("profile-org.json", "org-1", "Partial.", labels)),
			org, `rule require-labels maps control org-1 more than once`},
		{"rule in two definitions", func() map[string][]byte {
			defs := validDefs(t)
			defs["oscal/more.json"] = componentDef(t, labels, provider, one("profile-org.json", "org-2", "Partial.", labels))
			return defs
		}(), []string{"oscal/mappings-org.json", "oscal/more.json"}, `rule require-labels is mapped by both oscal/mappings-org.json and oscal/more.json`},
		{"definition of no baseline", func() map[string][]byte {
			defs := validDefs(t)
			defs["oscal/unused.json"] = componentDef(t, labels, provider, one("profile-org.json", "org-2", "Partial.", labels))
			return defs
		}(), org, `oscal/unused.json: no baseline lists this component definition`},
		{"check of no baseline", map[string][]byte{"oscal/mappings-org.json": validDefs(t)["oscal/mappings-org.json"], "oscal/mappings-flat.json": componentDef(t, labels, provider, one("profile-flat.json", "org-1", "Partial.", labels))},
			org, `check image-sources is not mapped in any baseline`},
		{"listed definition without an implementation", orgDef(t, labels, provider), org, `baseline org lists oscal/mappings-org.json, but no control implementation`},
		{"not a component definition", func() map[string][]byte {
			defs := validDefs(t)
			defs["oscal/mappings-org.json"] = readRef(t, "catalog-a.json")
			return defs
		}(), org, `the document is a catalog, not a component definition`},
		{"repeated JSON key", func() map[string][]byte {
			defs := validDefs(t)
			defs["oscal/mappings-org.json"] = []byte(`{"component-definition":{"components":[]},"component-definition":{}}`)
			return defs
		}(), org, `duplicate`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ValidateMappings(f.input(c.defs, c.org, flat))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v\nwant %q", err, c.want)
			}
		})
	}

	// A mapping to a control by its source catalog applies to every
	// baseline that selects the control, but fails in a baseline without
	// it: it never moves to another control.
	defs := map[string][]byte{"oscal/mappings.json": componentDef(t, []string{"require-labels", "image-sources"}, provider,
		one("catalog-a.json", "org-2", "Partial.", []string{"require-labels", "image-sources"}))}
	_, err := ValidateMappings(f.input(defs, []string{"oscal/mappings.json"}, []string{"oscal/mappings.json"}))
	if err == nil || !strings.Contains(err.Error(), `baseline flat: `) || !strings.Contains(err.Error(), `"org-2" is not a control of the resolved baseline catalog`) {
		t.Fatalf("catalog source in two baselines: %v", err)
	}
	defs["oscal/mappings.json"] = componentDef(t, []string{"require-labels", "image-sources"}, provider,
		one("catalog-a.json", "org-1", "Partial.", []string{"require-labels", "image-sources"}))
	got, err := ValidateMappings(f.input(defs, []string{"oscal/mappings.json"}, []string{"oscal/mappings.json"}))
	if err != nil || len(got["org"]) != 2 || len(got["flat"]) != 2 {
		t.Fatalf("catalog source in two baselines: %+v %v", got, err)
	}
}

// cdHead starts a component definition that passes the C2P check: a
// test document lists its components after it and closes two objects.
const cdHead = `{"component-definition":{"uuid":"00000000-0000-4000-8000-000000000009","metadata":{"title":"t","last-modified":"2026-01-01T00:00:00Z","version":"1","oscal-version":"1.1.3"},`

func TestComponentDefinitionRuleSets(t *testing.T) {
	cases := map[string]struct{ props, want string }{
		"rule without remarks":   {`[{"name":"Rule_Id","value":"require-labels"}]`, `has no remarks`},
		"two rules in one set":   {`[{"name":"Rule_Id","value":"a","remarks":"s"},{"name":"Rule_Id","value":"b","remarks":"s"}]`, `more than one Rule_Id`},
		"no description":         {`[{"name":"Rule_Id","value":"require-labels","remarks":"s"}]`, `rule require-labels has no Rule_Description`},
		"description only":       {`[{"name":"Rule_Description","value":"x","remarks":"s"}]`, `has a Rule_Description but no Rule_Id`},
		"rule in two components": {`[{"name":"Rule_Id","value":"require-labels","remarks":"s"},{"name":"Rule_Description","value":"x","remarks":"s"}]`, `is also declared by components[0]`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			comps := `{"uuid":"00000000-0000-4000-8000-00000000000a","type":"software","title":"a","description":"d","props":` + c.props + `}`
			if name == "rule in two components" {
				comps += `,{"uuid":"00000000-0000-4000-8000-00000000000b","type":"software","title":"b","description":"d","props":` + c.props + `}`
			}
			raw := cdHead + `"components":[` + comps + `,{"uuid":"00000000-0000-4000-8000-00000000000c","type":"validation","title":"konstapel-kyverno","description":"d","props":[{"name":"Rule_Id","value":"require-labels","remarks":"s"},{"name":"Check_Id","value":"require-labels","remarks":"s"}]}]}}`
			_, err := decodeDefinition("cd.json", []byte(raw), provider, checks)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
	raw := cdHead + `"components":[{"uuid":"00000000-0000-4000-8000-00000000000a","type":"software","title":"a","description":"d","props":[{"name":"Rule_Id","value":"require-labels","remarks":"s"},{"name":"Rule_Description","value":"x","remarks":"s"}]},` +
		`{"uuid":"00000000-0000-4000-8000-00000000000c","type":"validation","title":"konstapel-kyverno","description":"d","props":[{"name":"Rule_Id","value":"require-labels","remarks":"s"},{"name":"Check_Id","value":"other","remarks":"s"},{"name":"Rule_Id","value":"x","remarks":"t"},{"name":"Check_Id","value":"x","remarks":"t"}]},` +
		`{"uuid":"00000000-0000-4000-8000-00000000000d","type":"service","title":"svc","description":"d","props":[{"name":"Rule_Id","value":"y","remarks":"u"}]}]}}`
	_, err := decodeDefinition("cd.json", []byte(raw), provider, checks)
	for _, want := range []string{`rule require-labels has Check_Id "other", but the bundle declares checkID "require-labels"`, `names rule x, which no software component declares`, `a "service" component cannot declare or map rules`} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("got %v, want %q", err, want)
		}
	}
}

// TestRecordCheck covers the record of the org baseline and the checks
// that a reader without the resolver makes.
func TestRecordCheck(t *testing.T) {
	f := newFixture(t)
	r := f.org.Record
	sum := func(name string) string { return digest(f.files["oscal/"+name]) }
	want := []Control{{"org-1", sum("catalog-a.json")}, {"org-1.1", sum("catalog-a.json")}, {"org-2", sum("catalog-a.json")}, {"iam-01", sum("catalog-b.json")}}
	if len(r.Controls) != len(want) {
		t.Fatalf("controls %+v", r.Controls)
	}
	for i := range want {
		if r.Controls[i] != want[i] {
			t.Fatalf("controls %+v, want %+v", r.Controls, want)
		}
	}
	enc, err := r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseRecord(enc)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := back.Encode(); !bytes.Equal(again, enc) {
		t.Fatal("the record does not round-trip")
	}
	catalog := expectedResult(t, "profile-org.json", f.files).Catalog
	read := readMap(f.files)
	if _, err := back.Check(catalog, read); err != nil {
		t.Fatal(err)
	}

	// Tampered resolved output and sources.
	tampered := bytes.Replace(catalog, []byte("Exceptions are recorded."), []byte("Exceptions are ignored.!"), 1)
	if _, err := back.Check(tampered, read); err == nil || !strings.Contains(err.Error(), "is not the catalog of its resolution record") {
		t.Fatalf("tampered catalog: %v", err)
	}
	forged := *back
	forged.Catalog.SHA256, forged.Catalog.Size = digest(tampered), int64(len(tampered))
	if _, err := forged.Check(tampered, read); err != nil {
		t.Fatalf("a consistent forgery passes the resolver-free check (Verify reruns the resolver): %v", err)
	}
	swapped := *back
	swapped.Controls = append([]Control(nil), back.Controls...)
	swapped.Controls[3].Source = sum("catalog-a.json")
	if _, err := swapped.Check(catalog, read); err == nil || !strings.Contains(err.Error(), "recorded controls and their sources are not those") {
		t.Fatalf("swapped source: %v", err)
	}
	changed := map[string][]byte{}
	for k, v := range f.files {
		changed[k] = v
	}
	changed["oscal/catalog-b.json"] = append(append([]byte(nil), changed["oscal/catalog-b.json"]...), '\n')
	if _, err := back.Check(catalog, readMap(changed)); err == nil || !strings.Contains(err.Error(), "source oscal/catalog-b.json") {
		t.Fatalf("changed source: %v", err)
	}
	moved := bytes.Replace(catalog, []byte(`"href": "oscal/profile-org.json"`), []byte(`"href": "oscal/profile-flat.json"`), 1)
	movedRec := *back
	movedRec.Catalog.SHA256, movedRec.Catalog.Size = digest(moved), int64(len(moved))
	if _, err := movedRec.Check(moved, read); err == nil || !strings.Contains(err.Error(), `names source profile "oscal/profile-flat.json"`) {
		t.Fatalf("other source profile: %v", err)
	}
}

func TestParseRecordRefusals(t *testing.T) {
	f := newFixture(t)
	enc, err := f.org.Record.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRecord(bytes.Replace(enc, []byte(bundle.ResolutionFormatV1), []byte("konstapel.policy.bundle.resolution/v2"), 1)); !errors.Is(err, bundle.ErrUnsupportedFormat) {
		t.Fatalf("future format: %v", err)
	}
	cases := map[string]struct {
		edit func(map[string]any)
		want string
	}{
		"unknown member":   {func(m map[string]any) { m["extra"] = 1 }, "unknown field"},
		"bad baseline":     {func(m map[string]any) { m["baseline"] = "Org" }, "must be a DNS label"},
		"profile escape":   {func(m map[string]any) { m["profile"] = "../profile.json" }, "clean relative path"},
		"profile missing":  {func(m map[string]any) { m["profile"] = "oscal/other.json" }, "is not a profile in sources"},
		"no resolver":      {func(m map[string]any) { m["resolver"] = map[string]any{"name": "oscal-cli"} }, "resolver name, version and library"},
		"unsorted sources": {func(m map[string]any) { s := m["sources"].([]any); s[0], s[1] = s[1], s[0] }, "not in path order"},
		"no controls":      {func(m map[string]any) { m["controls"] = []any{} }, "controls must not be empty"},
		"repeated control": {func(m map[string]any) { c := m["controls"].([]any); m["controls"] = append(c, c[0]) }, "is repeated"},
		"unknown source": {func(m map[string]any) {
			m["controls"].([]any)[0].(map[string]any)["source"] = strings.Repeat("0", 64)
		}, "is not the sha256 of a source catalog"},
		"authored url": {func(m map[string]any) {
			m["sources"].([]any)[0].(map[string]any)["url"] = "https://oscal.example/catalog-a.json"
		}, "is an authored document and has no url"},
		"locked url with a query": {func(m map[string]any) {
			const ref = "https://oscal.example/catalog-a.json?token=query-secret"
			u, _ := url.Parse(ref)
			src := m["sources"].([]any)[0].(map[string]any)
			src["url"], src["path"] = ref, importref.LocalPath(u)
		}, "contains a query"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			var m map[string]any
			if err := json.Unmarshal(enc, &m); err != nil {
				t.Fatal(err)
			}
			c.edit(m)
			raw, _ := json.Marshal(m)
			if _, err := ParseRecord(raw); err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "secret") {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
	if _, err := ParseRecord(append(append([]byte(nil), enc...), []byte("{}")...)); err == nil {
		t.Fatal("trailing data accepted")
	}
	if _, err := ParseRecord(bytes.Replace(enc, []byte(`"baseline"`), []byte(`"baseline": "x", "baseline"`), 1)); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("repeated key: %v", err)
	}
}

// TestAttributeConflicts checks the source identity of each resolved
// control without the resolver: two source catalogs with different bytes
// that define a selected identifier conflict, identical copies do not.
func TestAttributeConflicts(t *testing.T) {
	resolved, err := parseCatalog([]byte(`{"catalog":{"uuid":"u","metadata":{},"controls":[{"id":"c-1"},{"id":"c-2","controls":[{"id":"c-2.1"}]}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := parseCatalog([]byte(`{"catalog":{"controls":[{"id":"c-1"},{"id":"c-2","controls":[{"id":"c-2.1"}]}]}}`))
	b, _ := parseCatalog([]byte(`{"catalog":{"controls":[{"id":"c-1","title":"other"}]}}`))
	sa, sb := strings.Repeat("a", 64), strings.Repeat("b", 64)
	_, err = attribute("x", resolved, []Source{{Path: "oscal/a.json", SHA256: sa}, {Path: "oscal/b.json", SHA256: sb}},
		map[string]*catalogIndex{"oscal/a.json": a, "oscal/b.json": b})
	if err == nil || !strings.Contains(err.Error(), `control "c-1" is defined by different source catalogs (oscal/a.json, oscal/b.json)`) {
		t.Fatalf("conflict: %v", err)
	}
	got, err := attribute("x", resolved, []Source{{Path: "oscal/a.json", SHA256: sa}, {Path: "oscal/copy.json", SHA256: sa}},
		map[string]*catalogIndex{"oscal/a.json": a, "oscal/copy.json": a})
	if err != nil || len(got) != 3 || got[2] != (Control{"c-2.1", sa}) {
		t.Fatalf("identical copies: %+v %v", got, err)
	}
	_, err = attribute("x", resolved, []Source{{Path: "oscal/b.json", SHA256: sb}}, map[string]*catalogIndex{"oscal/b.json": b})
	if err == nil || !strings.Contains(err.Error(), `control "c-2" of the resolved catalog is in no source catalog`) {
		t.Fatalf("unknown control: %v", err)
	}
	if _, err := parseCatalog([]byte(`{"catalog":{"controls":[{"id":"c-1","parts":[{"id":"c-1"}]}]}}`)); err == nil || !strings.Contains(err.Error(), "appears more than once") {
		t.Fatalf("duplicate identifier: %v", err)
	}
}
