package baseline

// Test helpers shared with the mapping tests of package baselinecheck,
// which owns the reader; the build tests use the same reference documents.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func digest(raw []byte) string {
	s := sha256.Sum256(raw)
	return hex.EncodeToString(s[:])
}

// expectedCatalog is an expected resolved catalog of the adapter, moved to
// the project layout: its source-profile link names oscal/<profile>.
func expectedCatalog(t *testing.T, profile string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(expectedDir, profile))
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Replace(raw, []byte(`"href": "`+profile+`"`), []byte(`"href": "oscal/`+profile+`"`), 1)
}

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
