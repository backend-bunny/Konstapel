package trivy_test

// Task 5.4: the initial Trivy check bundle, bundles/konstapel-trivy-image-checks,
// judged by the shared bundle tooling only. Nothing here is Trivy-specific
// machinery: the definition is built by bundle.Build, validated by
// bundle.ValidateContent, its mappings read by assessment.MappingsOf and its
// compatibility judged by content.Compatibility. The bundle is unreleased:
// nothing has been published, tagged or signed with a real key, no official
// source rule names it, and konstapel-trivy/v1 is not registered.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/content"
	"github.com/backend-bunny/Konstapel/internal/bundle/publish"
	"github.com/backend-bunny/Konstapel/internal/bundle/reportfixture"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
)

const (
	bundleName   = "konstapel-trivy-image-checks"
	repoRoot     = "../../.."
	nistCatalog  = "content/upstream/nist/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json"
	nistModerate = "content/upstream/nist/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline_profile.json"
)

// The source definition deliberately omits compatibility.konstapel: the first
// controller release that supports and registers konstapel-trivy/v1 does not
// exist, and the shared schema requires SemVer, so no placeholder is invented
// in the repository. Tests inject this clearly test-only minimum, never a
// real release number.
const testOnlyMinimum = "1.2.3"

var buildTime = time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)

func buildTrivyBundle(t *testing.T) (*bundle.Archive, *bundle.Descriptor, fstest.MapFS) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, "bundles", bundleName, "definition.unreleased.json"))
	if err != nil {
		t.Fatal(err)
	}
	def, err := bundle.LoadDefinition(raw)
	if err != nil {
		t.Fatal(err)
	}
	def.Source.Revision = strings.Repeat("b", 40)
	def.Compatibility.Konstapel = testOnlyMinimum
	a, err := bundle.Build(def, os.DirFS(repoRoot), buildTime)
	if err != nil {
		t.Fatal(err)
	}
	d, files, err := bundle.Unpack(a.Layer)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.VerifyPayload(files); err != nil {
		t.Fatal(err)
	}
	return a, d, files
}

func sha(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, path))
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(raw)
	return hex.EncodeToString(s[:])
}

// The bundle builds reproducibly, validates under the shared content rules,
// is independently versioned, and names the Trivy contract.
func TestTrivyBundleBuildsAndValidates(t *testing.T) {
	a, d, files := buildTrivyBundle(t)
	if err := bundle.ValidateContent(d, files); err != nil {
		t.Fatalf("shared validation rejects the Trivy bundle: %v", err)
	}
	b, _, _ := buildTrivyBundle(t)
	if a.ManifestDigest != b.ManifestDigest || a.LayerDigest != b.LayerDigest {
		t.Error("the Trivy bundle is not reproducible")
	}
	if d.Name != bundleName || d.Version != "0.1.0" || d.Format != bundle.FormatV1 || d.Compatibility.Provider != trivy.Contract {
		t.Errorf("descriptor %s %s %s %s", d.Name, d.Version, d.Format, d.Compatibility.Provider)
	}
	var names []string
	for _, p := range d.Policies {
		names = append(names, p.Name)
		if len(p.Checks) != 1 || p.Checks[0].RuleID != p.Name || p.Checks[0].CheckID != p.Name || p.ParameterSchema != "" {
			t.Errorf("policy %+v", p)
		}
		// The packaged definition is the task 5.3 file, byte for byte.
		if string(files[p.Path].Data) != checkFile(t, p.Name) {
			t.Errorf("%s differs from its source definition", p.Path)
		}
	}
	if !slices.Equal(names, []string{coverageCheck, exposureCheck}) {
		t.Errorf("policies %v", names)
	}
	// Nothing executable or permission-bearing is carried: only YAML and
	// JSON payload files plus the license texts.
	for _, f := range d.Files {
		switch filepath.Ext(f.Path) {
		case ".yaml", ".json", ".md", "":
		default:
			t.Errorf("unexpected payload file %s", f.Path)
		}
	}
}

// Pinned OSCAL RA-5 mappings: both checks map partially to the single
// statement ra-5_smt.a of the repository's pinned NIST SP 800-53 Rev 5
// catalog, whose bytes are the repository's pinned vendored ones.
func TestTrivyBundleRA5MappingsArePinnedAndPartial(t *testing.T) {
	_, d, files := buildTrivyBundle(t)
	root := t.TempDir()
	for p, f := range files {
		dst := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, f.Data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	policies := map[string]string{}
	for _, p := range d.Policies {
		policies[p.Checks[0].RuleID] = p.Path
	}
	got, err := assessment.MappingsOf(root, assessment.ContentSet{
		Definitions: []string{"content/component-definition.json"}, Policies: policies, Provider: trivy.Name,
		Catalog: assessment.V1Catalog, Profile: assessment.V1Profile})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("mapped rules %v", got)
	}
	for _, rule := range []string{coverageCheck, exposureCheck} {
		ms := got[rule]
		if len(ms) != 1 || ms[0].ControlID != "ra-5" || ms[0].StatementID != "ra-5_smt.a" {
			t.Fatalf("%s mappings %+v, want exactly ra-5 ra-5_smt.a", rule, ms)
		}
		// The rationale pins the owner-decided contribution split and the
		// exclusions: exact text, so a dropped exclusion or a blurred
		// contribution fails here.
		if got := ms[0].Rationale; got != wantRationale[rule] {
			t.Errorf("%s rationale\n got %q\nwant %q", rule, got, wantRationale[rule])
		}
		for _, want := range append([]string{"Partial RA-5 technical evidence", "Neither check proves full RA-5 implementation"}, exclusions...) {
			if !strings.Contains(ms[0].Rationale, want) {
				t.Errorf("%s rationale lacks %q", rule, want)
			}
		}
	}
	if !strings.Contains(wantRationale[exposureCheck], "A pass does not imply that scanning or analysis satisfies the whole statement") ||
		!strings.Contains(wantRationale[exposureCheck], "Absence of findings is unknown, not a pass, while scanner filtering provenance is unverified") ||
		!strings.Contains(wantRationale[exposureCheck], "Trivy is unregistered and unsupported") {
		t.Error("exposure rationale lost its pass or provenance limitation")
	}

	// Statement id AND wording are verified against the exact shipped catalog
	// bytes: the component definition quotes the catalog's ra-5_smt.a prose.
	prose := statementProse(t, files[nistCatalog].Data, "ra-5", "ra-5_smt.a")
	if prose != wantStatementProse {
		t.Errorf("pinned catalog ra-5_smt.a prose %q, want %q", prose, wantStatementProse)
	}
	var cd struct {
		CD struct {
			Components []struct {
				CI []struct {
					IR []struct {
						ControlID  string `json:"control-id"`
						Statements []struct {
							ID          string `json:"statement-id"`
							Description string `json:"description"`
						} `json:"statements"`
					} `json:"implemented-requirements"`
				} `json:"control-implementations"`
			} `json:"components"`
		} `json:"component-definition"`
	}
	if err := json.Unmarshal(files["content/component-definition.json"].Data, &cd); err != nil {
		t.Fatal(err)
	}
	st := cd.CD.Components[0].CI[0].IR[0].Statements
	if cd.CD.Components[0].CI[0].IR[0].ControlID != "ra-5" || len(st) != 1 || st[0].ID != "ra-5_smt.a" {
		t.Fatalf("statements %+v, want exactly ra-5 ra-5_smt.a", st)
	}
	if !strings.Contains(st[0].Description, "\""+prose+"\"") {
		t.Errorf("statement description does not quote the pinned catalog wording %q: %s", prose, st[0].Description)
	}
	for _, want := range []string{"Scan coverage", "vulnerability exposure", "Neither proves the statement"} {
		if !strings.Contains(st[0].Description, want) {
			t.Errorf("statement description lacks %q", want)
		}
	}

	// The catalog is the repository's pinned one: same bytes, the OSCAL 1.2.3
	// document at NIST revision f0de6d8d (content/provenance.json), listed in
	// content/SHA256SUMS, with the statement present in it.
	for _, p := range []string{nistCatalog, nistModerate} {
		if got, want := hex.EncodeToString(sum(files[p].Data)), sha(t, p); got != want {
			t.Errorf("%s: packaged digest %s != repository %s", p, got, want)
		}
		sums, err := os.ReadFile(filepath.Join(repoRoot, "content", "SHA256SUMS"))
		if err != nil || !strings.Contains(string(sums), sha(t, p)+"  "+p) {
			t.Errorf("%s is not pinned in content/SHA256SUMS: %v", p, err)
		}
	}
	var cat struct {
		Catalog struct {
			Metadata struct {
				Version      string `json:"version"`
				OSCALVersion string `json:"oscal-version"`
			} `json:"metadata"`
		} `json:"catalog"`
	}
	if err := json.Unmarshal(files[nistCatalog].Data, &cat); err != nil {
		t.Fatal(err)
	}
	if cat.Catalog.Metadata.Version != "5.2.0" || cat.Catalog.Metadata.OSCALVersion != "1.2.3" {
		t.Errorf("catalog %+v", cat.Catalog.Metadata)
	}
	if !strings.Contains(string(files[nistCatalog].Data), `"id": "ra-5_smt.a"`) {
		t.Error("the pinned catalog has no statement ra-5_smt.a")
	}

	// Provenance and licenses are packaged and state what the bundle is not.
	var prov map[string]any
	if err := json.Unmarshal(files["content/provenance.json"].Data, &prov); err != nil {
		t.Fatal(err)
	}
	if prov["nistRevision"] != "f0de6d8d8c059d374f15e0ae07508d82e370fc1d" || prov["nistCatalogVersion"] != "5.2.0" ||
		!strings.Contains(prov["mappingStatus"].(string), "partial") || !strings.Contains(prov["scanner"].(string), "not packaged") {
		t.Errorf("provenance %v", prov)
	}
	for _, p := range []string{"LICENSE", "NOTICE", "content/upstream/nist/LICENSE.md", "licenses/nist-LICENSE.md"} {
		if _, ok := files[p]; !ok {
			t.Errorf("missing license file %s", p)
		}
	}
}

const wantStatementProse = "Monitor and scan for vulnerabilities in the system and hosted applications {{ insert: param, ra-5_prm_1 }} and when new vulnerabilities potentially affecting the system are identified and reported;"

var exclusions = []string{
	"non-image assets",
	"scan-frequency requirements beyond the configured freshness policy",
	"scanner and vulnerability-database updates",
	"remediation",
	"organizational analysis",
}

var wantRationale = map[string]string{
	coverageCheck: "Partial RA-5 technical evidence. Scan coverage (ImageScanCoverage): evidence that the expected container images of the selected namespaced workloads have attributable, sufficiently fresh Trivy Operator vulnerability reports. It does not assess the vulnerabilities found. Neither check proves full RA-5 implementation. Exclusions: non-image assets (hosts, nodes, cluster configuration, source code, other hosted applications); scan-frequency requirements beyond the configured freshness policy; scanner and vulnerability-database updates; remediation; organizational analysis.",
	exposureCheck: "Partial RA-5 technical evidence. Vulnerability exposure (ImageVulnerabilityExposure): assessment of the reported vulnerabilities of the scanned container images against the configured minimumSeverity policy. A pass does not imply that scanning or analysis satisfies the whole statement. Absence of findings is unknown, not a pass, while scanner filtering provenance is unverified. Trivy is unregistered and unsupported. Neither check proves full RA-5 implementation. Exclusions: non-image assets (hosts, nodes, cluster configuration, source code, other hosted applications); scan-frequency requirements beyond the configured freshness policy; scanner and vulnerability-database updates; remediation; organizational analysis.",
}

// statementProse finds a statement part's prose in an OSCAL catalog.
func statementProse(t *testing.T, catalog []byte, control, id string) string {
	t.Helper()
	var doc any
	if err := json.Unmarshal(catalog, &doc); err != nil {
		t.Fatal(err)
	}
	var found string
	var inControl bool
	var walk func(any)
	walk = func(x any) {
		switch v := x.(type) {
		case map[string]any:
			prev := inControl
			if v["id"] == control {
				inControl = true
			}
			if inControl && v["id"] == id {
				found, _ = v["prose"].(string)
			}
			for _, c := range v {
				walk(c)
			}
			inControl = prev
		case []any:
			for _, c := range v {
				walk(c)
			}
		}
	}
	walk(doc)
	if found == "" {
		t.Fatalf("catalog has no %s prose in %s", id, control)
	}
	return found
}

func sum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

// Mapping mistakes are the shared validator's rejections: a statement the
// pinned catalog lacks, a mapped rule without a Check_Id in konstapel-trivy,
// and a check missing from the mapping.
func TestTrivyBundleMappingRejections(t *testing.T) {
	cases := map[string]struct {
		edit func(string) string
		want string
	}{
		"statement not in the pinned catalog": {func(s string) string { return strings.Replace(s, `"ra-5_smt.a"`, `"ra-5_smt.z"`, 1) }, "invalid statement ra-5_smt.z"},
		"control outside the catalog":         {func(s string) string { return strings.Replace(s, `"control-id": "ra-5"`, `"control-id": "ra-99"`, 1) }, "ra-99"},
		"validation component of another provider": {func(s string) string {
			return strings.Replace(s, `"title": "konstapel-trivy"`, `"title": "konstapel-kyverno"`, 1)
		}, "missing validation provider konstapel-trivy"},
		"an unmapped check": {func(s string) string {
			return strings.Replace(s, `{"name": "Rule_Id", "ns": "https://oscal-compass.github.io/compliance-trestle/schemas/oscal/cd/kubernetes", "value": "`+exposureCheck+`"}`, "", 1)
		}, ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, d, files := buildTrivyBundle(t)
			cd := "content/component-definition.json"
			before := string(files[cd].Data)
			after := c.edit(before)
			if name == "an unmapped check" {
				// Drop the statement's second Rule_Id through the JSON model.
				var doc map[string]any
				if err := json.Unmarshal(files[cd].Data, &doc); err != nil {
					t.Fatal(err)
				}
				comps := doc["component-definition"].(map[string]any)["components"].([]any)
				ci := comps[0].(map[string]any)["control-implementations"].([]any)[0].(map[string]any)
				st := ci["implemented-requirements"].([]any)[0].(map[string]any)["statements"].([]any)[0].(map[string]any)
				st["props"] = st["props"].([]any)[:1]
				raw, _ := json.Marshal(doc)
				after, c.want = string(raw), "is not mapped to any statement"
			}
			if after == before {
				t.Fatal("the edit changed nothing")
			}
			files[cd] = &fstest.MapFile{Data: []byte(after)}
			err := bundle.ValidateContent(d, files)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
		})
	}
}

// Compatibility is the shared one: the production providers refuse the
// contract (the bundle is unreleased and Trivy unsupported); a registry
// holding the descriptor accepts it from the minimum controller release.
func TestTrivyBundleCompatibilityIsTheSharedCheck(t *testing.T) {
	_, d, _ := buildTrivyBundle(t)
	if v := (content.Compatibility{Controller: testOnlyMinimum, Providers: installed.Registry().Contracts()}).Check(d); v.Compatible {
		t.Error("the production registry accepts the unreleased Trivy bundle")
	}
	r := registryWith(t, trivy.Descriptor())
	if v := (content.Compatibility{Controller: d.Compatibility.Konstapel, Providers: r.Contracts()}).Check(d); !v.Compatible {
		t.Errorf("registry with trivy.Descriptor(): %v", v.Reasons)
	}
	if v := (content.Compatibility{Controller: "1.2.2", Providers: r.Contracts()}).Check(d); v.Compatible {
		t.Error("a controller older than the declared minimum accepts the bundle")
	}
}

// The unreleased state is explicit: the source definition states no minimum
// controller (none is known), and the shared build refuses it as is, so the
// bundle cannot be built for release until a real release number is recorded.
func TestTrivyBundleHasNoMinimumControllerYet(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot, "bundles", bundleName, "definition.unreleased.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Compatibility map[string]string `json:"compatibility"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if v, ok := doc.Compatibility["konstapel"]; ok {
		t.Fatalf("compatibility.konstapel is %q: no controller release supports konstapel-trivy/v1 yet", v)
	}
	if doc.Compatibility["provider"] != trivy.Contract {
		t.Errorf("compatibility %v", doc.Compatibility)
	}
	def, err := bundle.LoadDefinition(raw)
	if err != nil {
		t.Fatal(err)
	}
	def.Source.Revision = strings.Repeat("b", 40)
	if _, err := bundle.Build(def, os.DirFS(repoRoot), buildTime); err == nil || !strings.Contains(err.Error(), "compatibility.konstapel") {
		t.Fatalf("the unmodified definition builds (%v): the unreleasable state is not enforced", err)
	}
}

// The source definition is named definition.unreleased.json on purpose. The
// repository's shared guards treat every bundles/*/definition.json as a
// distributable bundle: it needs a rule in bundles/official-sources.yaml
// (internal/bundle/release), an installed production provider
// (internal/provider/installed) and a delivered-policy entry in the Kyverno
// permission matrix (internal/targeting). The Trivy bundle satisfies none of
// them, by design: it is unreleased, konstapel-trivy/v1 is unregistered, and
// its checks are reporting-only. The name also keeps package.sh and the
// bundle-release workflow, which read bundles/<name>/definition.json, from
// packaging or releasing it. Releasing renames the file together with the
// registration, the official-sources rule and the freeze support below; this
// test must then be replaced.
func TestTrivyBundleIsNotReleasable(t *testing.T) {
	if _, err := os.Stat(filepath.Join(repoRoot, "bundles", bundleName, "definition.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("bundles/%s/definition.json exists (%v): the bundle would be releasable before Trivy is supported", bundleName, err)
	}
	sources, err := os.ReadFile(filepath.Join(repoRoot, "bundles", "official-sources.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sources), bundleName) {
		t.Errorf("bundles/official-sources.yaml names %s before its release is authorized", bundleName)
	}
	if _, err := installed.Registry().Lookup(trivy.Contract); err == nil {
		t.Errorf("%s is registered in the production registry", trivy.Contract)
	}
}

// Release workflow gap, recorded executably. bundlerelease freeze
// (publish.Freeze) now tests reporting-only content through the evaluator
// explicitly supported for its pinned contract (add-policy-bundle-distribution
// 6.6), but no evaluator exists for konstapel-trivy/v1 (trivy.Evaluate, task
// 4.1, is blocked on scan attribution) and the bundle has no reporting
// fixtures, so it cannot be frozen: not without an evaluator, not with only
// another contract's evaluator (no fallback), and never skipped. Task 5.4
// stays open until its evaluator and meaningful fixtures exist and pass.
func TestTrivyBundleCannotBeFrozenWithoutItsEvaluatorAndFixtures(t *testing.T) {
	a, _, _ := buildTrivyBundle(t)
	other, err := reportfixture.NewSet(reporttest.FixtureEvaluator{})
	if err != nil {
		t.Fatal(err)
	}
	for name, set := range map[string]*reportfixture.Set{"no evaluators": nil, "only another contract's": other} {
		dir := filepath.Join(t.TempDir(), "oci")
		if err := bundle.WriteLayout(dir, a); err != nil {
			t.Fatal(err)
		}
		_, err := publish.Freeze(t.Context(), dir, publish.FreezeInput{DefinitionSHA256: strings.Repeat("0", 64), Evaluators: set, AllowTestOnly: true})
		if !errors.Is(err, publish.ErrFrozenInputs) || !errors.Is(err, reportfixture.ErrUnsupported) || !strings.Contains(err.Error(), trivy.Contract) {
			t.Fatalf("%s: freeze error %v", name, err)
		}
	}
}
