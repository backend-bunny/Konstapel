package baseline

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/importlock"
	"github.com/backend-bunny/Konstapel/internal/bundle/oscalresolve"
	"github.com/backend-bunny/Konstapel/internal/bundle/scaffold"
)

// requireResolver returns a Resolver for the installed oscal-cli. The pinned
// Devbox environment provides it and sets KONSTAPEL_REQUIRE_OSCAL_RESOLVER,
// so a missing tool fails there. Without that variable the test stops
// without a result.
func requireResolver(t *testing.T) oscalresolve.Resolver {
	t.Helper()
	if _, err := exec.LookPath(oscalresolve.ToolName); err != nil {
		if os.Getenv("KONSTAPEL_REQUIRE_OSCAL_RESOLVER") != "" {
			t.Fatalf("%s is required (KONSTAPEL_REQUIRE_OSCAL_RESOLVER is set): %v", oscalresolve.ToolName, err)
		}
		t.Skipf("%s is not installed; run the tests in the Devbox environment", oscalresolve.ToolName)
	}
	return oscalresolve.Resolver{}
}

const remoteCatalogURL = "https://oscal.example.invalid/catalogs/catalog-b.json"

// definitionYAML has three named baselines over the same checks: org (a
// multi-source profile with tailoring), flat (a custom profile of one
// catalog) and cloud (a profile with a locked remote import).
const definitionYAML = `format: konstapel.policy.bundle.project/v1
name: acme-labels
version: 0.1.0
source:
  repository: https://git.example.com/acme/policy-bundles
scope:
  workloads: [Pod]
  os: [linux]
compatibility:
  provider: konstapel-kyverno/v1
  konstapel: 0.7.0
policies:
  - name: require-labels
    path: policies/require-labels.yaml
    checks:
      - ruleID: require-labels
        checkID: require-labels
  - name: image-sources
    path: policies/image-sources.yaml
    checks:
      - ruleID: image-sources
        checkID: image-sources
baselines:
  - name: org
    profile: oscal/profile-org.json
    mappings: [oscal/mappings-org.json]
  - name: flat
    profile: oscal/profile-flat.json
    mappings: [oscal/mappings-flat.json]
  - name: cloud
    profile: oscal/profile-remote.json
    mappings: [oscal/mappings-cloud.json]
`

// writeProject writes the project of definitionYAML below a new directory
// and returns the directory and the parsed definition.
func writeProject(t *testing.T) (string, *bundle.ProjectDefinition) {
	t.Helper()
	dir := t.TempDir()
	files := projectFiles(t, "catalog-a.json", "catalog-b.json", "profile-base.json", "profile-org.json", "profile-flat.json", "profile-remote.json")
	for p, raw := range validDefs(t) {
		files[p] = raw
	}
	files["oscal/mappings-cloud.json"] = componentDef(t, []string{"image-sources"}, provider,
		impl{source: remoteCatalogURL, reqs: []req{{control: "ivs-01", desc: "Partial: isolation labels only.", rules: []string{"image-sources"}}}})
	// Lock the remote import of profile-remote with the bytes of catalog-b.
	u, err := importlock.CheckURL(remoteCatalogURL)
	if err != nil {
		t.Fatal(err)
	}
	remote := readRef(t, "catalog-b.json")
	local := importlock.LocalPath(u)
	files[local] = remote
	lock := &importlock.Lock{Format: bundle.LockFormatV1, Imports: []importlock.Import{{URL: remoteCatalogURL, Path: local, Model: "catalog", Size: int64(len(remote)), SHA256: digest(remote)}}}
	enc, err := lock.Encode()
	if err != nil {
		t.Fatal(err)
	}
	files[importlock.File] = enc
	files[bundle.ProjectFile] = []byte(definitionYAML)
	for p, raw := range files {
		dst := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	def, err := bundle.ParseProject([]byte(definitionYAML))
	if err != nil {
		t.Fatal(err)
	}
	return dir, def
}

func builtOf(results []Result) []Built {
	out := make([]Built, 0, len(results))
	for _, r := range results {
		out = append(out, Built{Name: r.Name, Catalog: r.Catalog, Record: r.Record})
	}
	return out
}

// TestBuildNamedBaselines resolves three named baselines with the pinned
// resolver, checks their records and mappings, and verifies the result.
func TestBuildNamedBaselines(t *testing.T) {
	resolver := requireResolver(t)
	ctx := context.Background()
	dir, def := writeProject(t)
	results, err := Build(ctx, dir, def, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 3 || results[0].Name != "org" || results[1].Name != "flat" || results[2].Name != "cloud" {
		t.Fatalf("results %+v", results)
	}

	// The org catalog is the reviewed catalog of the adapter, with the
	// source-profile link at the project path.
	f := newFixture(t)
	if want := expectedResult(t, "profile-org.json", f.files).Catalog; !bytes.Equal(normalizeUUID(t, results[0].Catalog), normalizeUUID(t, want)) {
		t.Fatalf("org catalog differs from the expected catalog:\n%s", results[0].Catalog)
	}
	org, err := ParseRecord(results[0].Record)
	if err != nil {
		t.Fatal(err)
	}
	if org.Profile != "oscal/profile-org.json" || org.Resolver.Version != oscalresolve.SupportedVersion || len(org.Sources) != 4 || len(org.Controls) != 4 {
		t.Fatalf("org record %s", results[0].Record)
	}
	if org.Controls[3] != (Control{ID: "iam-01", Source: digest(readRef(t, "catalog-b.json"))}) {
		t.Fatalf("iam-01 source %+v", org.Controls[3])
	}
	if len(results[0].Mappings) != 2 || results[0].Mappings[1].StatementID != "org-1_smt.c" {
		t.Fatalf("org mappings %+v", results[0].Mappings)
	}

	// The locked copy keeps its URL in the record.
	cloud, err := ParseRecord(results[2].Record)
	if err != nil {
		t.Fatal(err)
	}
	var locked *Source
	for i := range cloud.Sources {
		if cloud.Sources[i].URL != "" {
			locked = &cloud.Sources[i]
		}
	}
	if locked == nil || locked.URL != remoteCatalogURL || !strings.HasPrefix(locked.Path, importlock.ImportsDir) || len(cloud.Controls) != 1 || cloud.Controls[0].Source != locked.SHA256 {
		t.Fatalf("cloud record %s", results[2].Record)
	}
	if len(results[2].Mappings) != 1 || results[2].Mappings[0].ControlID != "ivs-01" {
		t.Fatalf("cloud mappings %+v", results[2].Mappings)
	}

	// Deterministic: a second build in another directory gives the same
	// bytes, and Verify accepts the result.
	dir2, _ := writeProject(t)
	again, err := Build(ctx, dir2, def, resolver)
	if err != nil {
		t.Fatal(err)
	}
	for i := range results {
		if !bytes.Equal(results[i].Catalog, again[i].Catalog) || !bytes.Equal(results[i].Record, again[i].Record) {
			t.Fatalf("baseline %s is not deterministic", results[i].Name)
		}
	}
	if err := Verify(ctx, dir, def, resolver, builtOf(results)); err != nil {
		t.Fatal(err)
	}

	// Tampered resolved output: a changed catalog fails the record check,
	// and a forged record that matches it fails the new resolution.
	tampered := builtOf(results)
	tampered[1].Catalog = bytes.Replace(tampered[1].Catalog, []byte("Images come from approved registries."), []byte("Images come from every registry."), 1)
	if err := Verify(ctx, dir, def, resolver, tampered); err == nil || !strings.Contains(err.Error(), "is not the catalog of its resolution record") {
		t.Fatalf("tampered catalog: %v", err)
	}
	rec, _ := ParseRecord(tampered[1].Record)
	rec.Catalog.SHA256, rec.Catalog.Size = digest(tampered[1].Catalog), int64(len(tampered[1].Catalog))
	if tampered[1].Record, err = rec.Encode(); err != nil {
		t.Fatal(err)
	}
	if err := Verify(ctx, dir, def, resolver, tampered); err == nil || !strings.Contains(err.Error(), "baseline flat: the resolution record is not the record of a new resolution") ||
		!strings.Contains(err.Error(), "baseline flat: the resolved catalog is not the result of a new resolution") {
		t.Fatalf("forged record: %v", err)
	}
	if err := Verify(ctx, dir, def, resolver, builtOf(results)[:2]); err == nil || !strings.Contains(err.Error(), "baseline cloud: no resolved catalog and record") {
		t.Fatalf("missing baseline: %v", err)
	}

	// A changed source after the build fails before the resolver runs.
	path := filepath.Join(dir, "oscal", "catalog-a.json")
	raw, _ := os.ReadFile(path)
	if err := os.WriteFile(path, bytes.Replace(raw, []byte("Policy Review"), []byte("Policy Reviews"), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Verify(ctx, dir, def, resolver, builtOf(results)); err == nil || !strings.Contains(err.Error(), "source oscal/catalog-a.json") {
		t.Fatalf("changed source: %v", err)
	}
}

// normalizeUUID removes the catalog uuid, which is content-addressed over
// the catalog and so depends on the source-profile path.
func normalizeUUID(t *testing.T, raw []byte) []byte {
	t.Helper()
	var doc map[string]map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc["catalog"], "uuid")
	out, _ := json.Marshal(doc)
	return out
}

// TestBuildRefusals runs the build on projects that the resolver accepts
// or refuses for reasons of the baseline contract.
func TestBuildRefusals(t *testing.T) {
	resolver := requireResolver(t)
	ctx := context.Background()

	write := func(t *testing.T, dir, p string, raw []byte) {
		t.Helper()
		dst := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// catalog-c has its own control c-1 and a different control with the
	// identifier org-1 of catalog-a.
	catalogC := `{"catalog":{"uuid":"5f0d6b8e-3c1a-4c55-9a3e-0a1b2c3d4e03","metadata":{"title":"C","last-modified":"2026-01-03T00:00:00Z","version":"1.0.0","oscal-version":"1.1.3"},` +
		`"controls":[{"id":"c-1","title":"C one","parts":[{"id":"c-1_smt","name":"statement","prose":"C one."}]},` +
		`{"id":"org-1","title":"Another org-1","parts":[{"id":"c-org-1_smt","name":"statement","prose":"Not the org-1 of catalog A."}]}]}}`
	profile := func(imports string) []byte {
		return []byte(`{"profile":{"uuid":"5f0d6b8e-3c1a-4c55-9a3e-0a1b2c3d4e31","metadata":{"title":"P","last-modified":"2026-06-01T00:00:00Z","version":"1.0.0","oscal-version":"1.1.3"},` +
			`"imports":` + imports + `,"merge":{"as-is":true}}}`)
	}
	project := func(t *testing.T, prof []byte, defs map[string][]byte) (string, *bundle.ProjectDefinition) {
		dir, def := writeProject(t)
		write(t, dir, "oscal/catalog-c.json", []byte(catalogC))
		write(t, dir, "oscal/profile-flat.json", prof)
		for p, raw := range defs {
			write(t, dir, p, raw)
		}
		return dir, def
	}
	flatDefs := func(source, control string) map[string][]byte {
		return map[string][]byte{"oscal/mappings-flat.json": componentDef(t, []string{"image-sources"}, provider,
			impl{source: source, reqs: []req{{control: control, desc: "Partial.", rules: []string{"image-sources"}}}})}
	}

	t.Run("same identifier selected from two catalogs", func(t *testing.T) {
		dir, def := project(t, profile(`[{"href":"catalog-a.json","include-controls":[{"with-ids":["org-1"]}]},{"href":"catalog-c.json","include-controls":[{"with-ids":["org-1"]}]}]`), flatDefs("profile-flat.json", "org-1"))
		_, err := Build(ctx, dir, def, resolver)
		if err == nil || !strings.Contains(err.Error(), `"org-1"`) || !strings.Contains(err.Error(), "more than once") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("identifier of an unselected control of another catalog", func(t *testing.T) {
		// The resolver accepts this profile: it selects org-1 from
		// catalog-a only. The identifier still names two different
		// controls in the closure, so the build refuses to attribute it.
		dir, def := project(t, profile(`[{"href":"catalog-a.json","include-controls":[{"with-ids":["org-1"]}]},{"href":"catalog-c.json","include-controls":[{"with-ids":["c-1"]}]}]`), flatDefs("profile-flat.json", "c-1"))
		_, err := Build(ctx, dir, def, resolver)
		if err == nil || !strings.Contains(err.Error(), `catalog identifier conflict`) || !strings.Contains(err.Error(), `control "org-1" is defined by different source catalogs (oscal/catalog-a.json, oscal/catalog-c.json)`) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("distinct identifiers from two catalogs", func(t *testing.T) {
		dir, def := project(t, profile(`[{"href":"catalog-a.json","include-controls":[{"with-ids":["org-3"]}]},{"href":"catalog-c.json","include-controls":[{"with-ids":["c-1"]}]}]`), flatDefs("catalog-c.json", "c-1"))
		results, err := Build(ctx, dir, def, resolver)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := ParseRecord(results[1].Record)
		if err != nil {
			t.Fatal(err)
		}
		// as-is keeps catalog-c's ungrouped control before the groups.
		if len(rec.Controls) != 2 || rec.Controls[0] != (Control{ID: "c-1", Source: digest([]byte(catalogC))}) ||
			rec.Controls[1] != (Control{ID: "org-3", Source: digest(readRef(t, "catalog-a.json"))}) {
			t.Fatalf("record %s", results[1].Record)
		}
	})
	t.Run("mapping to a control of the catalog that the profile does not select", func(t *testing.T) {
		dir, def := project(t, profile(`[{"href":"catalog-a.json","include-controls":[{"with-ids":["org-3"]}]},{"href":"catalog-c.json","include-controls":[{"with-ids":["c-1"]}]}]`), flatDefs("catalog-a.json", "org-2"))
		_, err := Build(ctx, dir, def, resolver)
		if err == nil || !strings.Contains(err.Error(), `"org-2" is not a control of the resolved baseline catalog`) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("stale lock", func(t *testing.T) {
		dir, def := writeProject(t)
		if err := os.Remove(filepath.Join(dir, importlock.File)); err != nil {
			t.Fatal(err)
		}
		_, err := Build(ctx, dir, def, resolver)
		if err == nil || !strings.Contains(err.Error(), "lock") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("missing mapping document", func(t *testing.T) {
		dir, def := writeProject(t)
		if err := os.Remove(filepath.Join(dir, "oscal", "mappings-flat.json")); err != nil {
			t.Fatal(err)
		}
		_, err := Build(ctx, dir, def, resolver)
		if err == nil || !strings.Contains(err.Error(), "mapping oscal/mappings-flat.json") {
			t.Fatalf("got %v", err)
		}
	})
}

// TestBuildScaffoldedProject builds the project of "konstapel bundle init":
// the generated mapping placeholder fails, and the project builds after the
// author names a control of the baseline.
func TestBuildScaffoldedProject(t *testing.T) {
	resolver := requireResolver(t)
	ctx := context.Background()
	dir := t.TempDir()
	files, err := scaffold.Plan(scaffold.Options{Name: "acme-labels", Repository: "https://git.example.com/acme/policies", Now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if err := scaffold.Write(dir, files); err != nil {
		t.Fatal(err)
	}
	p, err := bundle.LoadProject(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Build(ctx, dir, p.Definition, resolver)
	if err == nil || !strings.Contains(err.Error(), `"`+scaffold.PlaceholderControl+`" is not a control of the resolved baseline catalog`) {
		t.Fatalf("placeholder: %v", err)
	}

	// Resolve the placeholder as the generated guide says.
	cdPath := filepath.Join(dir, "oscal", "component-definition.json")
	raw, err := os.ReadFile(cdPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	comp := doc["component-definition"].(map[string]any)["components"].([]any)[0].(map[string]any)
	ir := comp["control-implementations"].([]any)[0].(map[string]any)["implemented-requirements"].([]any)[0].(map[string]any)
	ir["control-id"] = "example-1"
	ir["description"] = "Partial: the check covers the labels of workloads only."
	ir["props"] = ir["props"].([]any)[:1]
	if raw, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cdPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if p, err = bundle.LoadProject(dir); err != nil || len(p.Placeholders) != 0 {
		t.Fatalf("load %+v %v", p, err)
	}
	results, err := Build(ctx, dir, p.Definition, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || len(results[0].Mappings) != 1 || results[0].Mappings[0].ControlID != "example-1" || results[0].Mappings[0].Rule != scaffold.ExamplePolicy {
		t.Fatalf("results %+v", results)
	}
}
