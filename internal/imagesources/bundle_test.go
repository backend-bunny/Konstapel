package imagesources

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	// bundle.ValidateContent verifies the named baseline of format v2
	// content only when the verifier is linked.
	_ "github.com/backend-bunny/Konstapel/internal/bundle/baselinecheck"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

const (
	packagedBundle = "konstapel-image-sources"
	definitionFile = "bundles/konstapel-image-sources/definition.json"
	registeredFile = "bundles/konstapel-image-sources/definition.json"
	componentDef   = "content/image-sources/component-definition.json"
	// packagedComponentDef is the component definition in the format v2
	// payload, where every OSCAL document is under content/oscal/.
	packagedComponentDef = "content/oscal/image-sources/component-definition.json"
	registrySchemaFile   = "content/image-sources/schemas/restrict-image-registries.json"
	// vendoredDigest is the sha256 of content/SHA256SUMS: the identity of the
	// vendored bundle, which the image-source packaging must not change.
	vendoredDigest = "7fa297e74fad6a49ea4f638ea4be7437c2d6984cd0184b8985fcce6f354fd245"
	// minController is the first Konstapel release that reads format v2
	// content with named baselines and renders parameters under the generic
	// parameter contract (enable-independent-bundle-authoring). Release
	// 0.6.0 does not contain that change, so a controller of 0.6.0 or older
	// would refuse the content or deliver the unrendered empty params
	// placeholder of the registry check. The next release is 0.7.0.
	minController = "0.7.0"
)

// wantMappings is the owner-confirmed design of the partial mappings
// (2026-12-20), written out so that a broader or narrower mapping fails here:
// control -> statement -> rules. Each statement is a catalog statement of the
// pinned NIST Rev 5.2.0 catalog (catalog_test.go), and each control is in the
// Moderate baseline. The digest check is
// not mapped to cm-7_smt.b: pinning a digest does not restrict which software
// is allowed.
var wantMappings = map[string]map[string][]string{
	"cm-6": {"cm-6_smt.b": {digestCheck, registryCheck}},
	"cm-7": {"cm-7_smt.b": {registryCheck}},
}

func buildImageBundle(t *testing.T) (*bundle.Archive, fstest.MapFS) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, definitionFile))
	if err != nil {
		t.Fatal(err)
	}
	def, err := bundle.LoadDefinition(raw)
	if err != nil {
		t.Fatal(err)
	}
	def.Source.Revision = strings.Repeat("c", 40)
	a, err := bundle.Build(def, os.DirFS(root), time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	_, files, err := bundle.Unpack(a.Layer)
	if err != nil {
		t.Fatal(err)
	}
	return a, files
}

func semverParts(t *testing.T, v string) [3]int {
	t.Helper()
	var out [3]int
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		t.Fatalf("version %q is not MAJOR.MINOR.PATCH", v)
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			t.Fatalf("version %q: %v", v, err)
		}
		out[i] = n
	}
	return out
}

// The bundle holds exactly the two checks, one policy and one rule and check
// ID each, in the Linux workload scope. Only the registry check declares a
// parameter schema, and the controller that renders it is the minimum
// release: an older controller would deliver the unrendered placeholder.
func TestBundleDeclaresTheTwoChecks(t *testing.T) {
	a, _ := buildImageBundle(t)
	d := a.Descriptor
	if d.Name != packagedBundle || d.Version != "0.1.0" {
		t.Fatalf("identity %s@%s", d.Name, d.Version)
	}
	var got []string
	for _, p := range d.Policies {
		if len(p.Checks) != 1 || p.Checks[0].RuleID != p.Name || p.Checks[0].CheckID != p.Name {
			t.Errorf("policy %s has checks %+v, want exactly one with the same rule and check ID", p.Name, p.Checks)
		}
		if p.Path != "content/image-sources/variants/"+p.Name+".yaml" {
			t.Errorf("policy %s ships %s", p.Name, p.Path)
		}
		wantSchema := ""
		if p.Name == registryCheck {
			wantSchema = registrySchemaFile
		}
		if p.ParameterSchema != wantSchema {
			t.Errorf("policy %s parameter schema %q, want %q", p.Name, p.ParameterSchema, wantSchema)
		}
		got = append(got, p.Name)
	}
	slices.Sort(got)
	if !slices.Equal(got, checks) {
		t.Fatalf("policies %v, want %v", got, checks)
	}
	if len(d.Scope.OS) != 1 || d.Scope.OS[0] != "linux" {
		t.Errorf("scope.os %v, want exactly [linux]", d.Scope.OS)
	}
	workloads := append([]string(nil), d.Scope.Workloads...)
	sort.Strings(workloads)
	if w := "CronJob,DaemonSet,Deployment,Job,Pod,ReplicaSet,ReplicationController,StatefulSet"; strings.Join(workloads, ",") != w {
		t.Errorf("workloads %v, want %s", workloads, w)
	}
	if d.Compatibility.Provider != "konstapel-kyverno/v1" {
		t.Errorf("provider %q, want konstapel-kyverno/v1", d.Compatibility.Provider)
	}
	if d.Compatibility.Konstapel != minController {
		t.Errorf("minimum Konstapel %q, want %s (the first release that reads format v2 content)", d.Compatibility.Konstapel, minController)
	}
	if semverParts(t, d.Compatibility.Konstapel) == semverParts(t, "0.6.0") || !(semverParts(t, d.Compatibility.Konstapel)[1] >= 7) {
		t.Errorf("minimum Konstapel %s is a release without format v2 content", d.Compatibility.Konstapel)
	}
	if d.Format != bundle.FormatV2 || d.ParameterContract != parameters.ContractV1 || len(d.Baselines) != 1 || d.Baselines[0].Name != officialBaseline {
		t.Errorf("format %s, parameter contract %q, baselines %+v", d.Format, d.ParameterContract, d.Baselines)
	}
	var inv struct {
		Variants []struct {
			Check string `json:"check"`
		} `json:"variants"`
	}
	raw, err := os.ReadFile(filepath.Join(root, variantsFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &inv); err != nil {
		t.Fatal(err)
	}
	var inventoried []string
	for _, v := range inv.Variants {
		inventoried = append(inventoried, v.Check)
	}
	slices.Sort(inventoried)
	if !slices.Equal(inventoried, got) {
		t.Errorf("variants.json records %v, the bundle ships %v", inventoried, got)
	}
}

// The packaged parameter schema is the repository schema, a schema of the
// generic parameter contract, and the registry check reads its parameters
// from the reserved params variable. Neither check declares the removed
// typed parameters; the digest check declares no parameters at all.
func TestBundleParameterSchemaIsTheShippedSchema(t *testing.T) {
	_, files := buildImageBundle(t)
	repo, err := os.ReadFile(filepath.Join(root, registrySchemaFile))
	if err != nil || !bytes.Equal(repo, files[registrySchemaFile].Data) {
		t.Error("the packaged schema differs from the repository file")
	}
	if _, err := parameters.CompileSchema(files[registrySchemaFile].Data); err != nil {
		t.Errorf("the packaged schema is not a contract schema: %v", err)
	}
	for check, parameterized := range map[string]bool{registryCheck: true, digestCheck: false} {
		var m map[string]any
		if err := yaml.Unmarshal(files["content/image-sources/variants/"+check+".yaml"].Data, &m); err != nil {
			t.Fatal(err)
		}
		if err := parameters.CheckPolicy(m, parameterized); err != nil {
			t.Errorf("%s: %v", check, err)
		}
		if err := targeting.CheckSourceAnnotations(m); err != nil {
			t.Errorf("%s: %v", check, err)
		}
	}
}

// A missing, empty or malformed allowlist is an error from the packaged
// schema, never a silent allow-all. The digest check accepts no parameter.
// The corpus covers the injection and example-registry cases.
func TestBundleRequiresAnAllowlist(t *testing.T) {
	_, files := buildImageBundle(t)
	schema := files[registrySchemaFile].Data
	bp := targeting.BundlePolicy{Name: registryCheck, Scope: targeting.ScopeNamespaced, GenericParameters: true,
		ParameterContract: parameters.ContractV1, ParameterSchema: schema}
	effective := func(raw string) (json.RawMessage, error) {
		pol := v1alpha1.ProfilePolicy{Name: registryCheck}
		if raw != "" {
			pol.Parameters = &apiextensionsv1.JSON{Raw: []byte(raw)}
		}
		return targeting.EffectiveParameters(bp, pol)
	}
	for _, raw := range []string{"", "null", `{}`, `{"allowedRegistries":null}`, `{"allowedRegistries":[]}`, `{"allowedRegistries":"ghcr.io"}`,
		`{"allowedRegistries":["https://ghcr.io"]}`, `{"allowedRegistries":["ghcr.io/team"]}`, `{"allowedRegistries":["*.example.com"]}`,
		`{"allowedRegistries":["eu.foo.io/","bar.io/"]}`, `{"allowedRegistries":["ghcr.io"],"allowAll":true}`,
		`{"allowedRegistries":["ghcr.io\"] + [\"evil.example"]}`, `{"allowedRegistries":["ghcr.io' || true || '"]}`} {
		if got, err := effective(raw); err == nil {
			t.Errorf("%q: the packaged schema accepted the parameters as %s", raw, got)
		}
		if raw != "" && bundle.ValidatePolicyParameters(registryCheck, schema, []byte(raw)) == nil {
			t.Errorf("%q: the content validation accepted the parameters", raw)
		}
	}
	if err := bundle.ValidatePolicyParameters(registryCheck, schema, []byte(`{"allowedRegistries":["ghcr.io","quay.io:5000"]}`)); err != nil {
		t.Errorf("a valid allowlist is rejected: %v", err)
	}
	// The effective parameters are the profile's, in its order and with
	// the alias as written: nothing normalizes them outside the policy. The
	// schema refuses an exact duplicate (owner decision 9, 2026-12-24).
	if got, err := effective(`{"allowedRegistries":["quay.io","docker.io","index.docker.io"]}`); err != nil || string(got) != `{"allowedRegistries":["quay.io","docker.io","index.docker.io"]}` {
		t.Errorf("effective allowlist %s (%v)", got, err)
	}
	if got, err := effective(`{"allowedRegistries":["quay.io","docker.io","quay.io"]}`); err == nil {
		t.Errorf("the packaged schema accepted an exact duplicate as %s", got)
	}
	if bundle.ValidatePolicyParameters(registryCheck, schema, []byte(`{"allowedRegistries":["quay.io","docker.io","quay.io"]}`)) == nil {
		t.Error("the content validation accepted an exact duplicate")
	}
	if err := bundle.ValidatePolicyParameters(digestCheck, nil, []byte(`{"allowedRegistries":["ghcr.io"]}`)); err == nil {
		t.Error("the digest check accepted parameters")
	}
	if err := bundle.ValidatePolicyParameters(digestCheck, nil, nil); err != nil {
		t.Errorf("the digest check needs no parameters: %v", err)
	}
	// The shipped example values carry no enabled registry: the source
	// params placeholder is the empty object, whose allowlist is empty and
	// allows no registry.
	src := string(files["content/image-sources/variants/"+registryCheck+".yaml"].Data)
	if !strings.Contains(src, "- name: params\n            expression: \"{}\"") {
		t.Error("the shipped registry check has default parameters")
	}
	for _, p := range []string{"eu.foo.io", "bar.io"} {
		if strings.Contains(src, p) {
			t.Errorf("the shipped registry check names the example registry %s", p)
		}
	}
}

// The identity is stable: the same definition and source revision rebuild the
// same layer and manifest, and the payload passes the content validation the
// controller and the release verification run. That validation resolves every
// control and statement in the packaged catalog and the Moderate profile.
func TestBundleIsReproducibleAndValid(t *testing.T) {
	a, files := buildImageBundle(t)
	b, _ := buildImageBundle(t)
	if a.LayerDigest != b.LayerDigest || a.ManifestDigest != b.ManifestDigest {
		t.Fatal("the image-sources bundle is not reproducible")
	}
	d, payload, err := bundle.Unpack(a.Layer)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.VerifyPayload(payload); err != nil {
		t.Fatal(err)
	}
	if err := bundle.ValidateContent(d, files); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "oci")
	if err := bundle.WriteLayout(dir, a); err != nil {
		t.Fatal(err)
	}
	if _, _, err := bundle.VerifyLayout(dir); err != nil {
		t.Fatal(err)
	}
}

// A different source revision changes the revision digest but never the
// content digest, which covers the file inventory only.
func TestBundleContentDigestIgnoresTheSourceRevision(t *testing.T) {
	a, _ := buildImageBundle(t)
	raw, _ := os.ReadFile(filepath.Join(root, definitionFile))
	def, _ := bundle.LoadDefinition(raw)
	def.Source.Revision = strings.Repeat("d", 40)
	b, err := bundle.Build(def, os.DirFS(root), time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if a.Descriptor.ContentDigest() != b.Descriptor.ContentDigest() {
		t.Error("the content digest depends on the source revision")
	}
	if a.ManifestDigest == b.ManifestDigest {
		t.Error("the manifest digest ignores the source revision")
	}
}

// The mappings are exactly the reviewed table. The shared validation has
// already closed them against the catalog and the Moderate baseline; this
// pins the table itself and the partial wording of every rationale.
func TestBundleMappings(t *testing.T) {
	a, files := buildImageBundle(t)
	if got := a.Descriptor.OSCAL; len(got) != 4 || got[0].Path != packagedComponentDef {
		t.Fatalf("oscal entry points %+v", got)
	}
	got := map[string]map[string][]string{}
	set := assessment.ContentSet{Definitions: []string{componentDef}, Policies: map[string]string{}, Catalog: assessment.V1Catalog, Profile: assessment.V1Profile}
	for _, p := range a.Descriptor.Policies {
		set.Policies[p.Name] = p.Path
	}
	ms, err := assessment.MappingsOf(root, set)
	if err != nil {
		t.Fatal(err)
	}
	for rule, list := range ms {
		for _, m := range list {
			if got[m.ControlID] == nil {
				got[m.ControlID] = map[string][]string{}
			}
			got[m.ControlID][m.StatementID] = append(got[m.ControlID][m.StatementID], rule)
			for _, want := range []string{"Partial ", "technical evidence", "applies to Windows workloads", "Windows Pod manifests", "does not establish full", "does not observe running containers",
				"background policy report", "ComplianceBinding selects", "resourceFilters", "does not show admission enforcement",
				"not proof that the organization established an adequate baseline", "PolicyException"} {
				if !strings.Contains(m.Rationale, want) {
					t.Errorf("rule %s rationale lacks %q: %s", rule, want, m.Rationale)
				}
			}
			// The registry mapping to CM-7 holds only under the organization's
			// parameter assignment, and an allowed registry does not authorize
			// every image in it.
			if m.StatementID == "cm-7_smt.b" && (!strings.Contains(m.Rationale, "cm-7_prm_2") || !strings.Contains(m.Rationale, "does not establish that every image in it is authorized")) {
				t.Errorf("rule %s rationale does not state the cm-7_prm_2 condition: %s", rule, m.Rationale)
			}
			if rule == digestCheck && !strings.Contains(m.Rationale, "not signature verification, publisher trust or vulnerability status") {
				t.Errorf("rule %s rationale does not bound digest pinning: %s", rule, m.Rationale)
			}
			if strings.Contains(m.Rationale, "Windows workload is not applicable") {
				t.Errorf("rule %s rationale still excludes Windows workloads: %s", rule, m.Rationale)
			}
		}
	}
	for _, s := range got {
		for _, r := range s {
			slices.Sort(r)
		}
	}
	if fmt.Sprint(got) != fmt.Sprint(wantMappings) {
		t.Fatalf("mappings\n got  %v\n want %v", got, wantMappings)
	}
	mapped := map[string]bool{}
	for _, list := range ms {
		for _, m := range list {
			mapped[m.Rule] = true
		}
	}
	for _, c := range checks {
		if !mapped[c] {
			t.Errorf("check %s has no mapping", c)
		}
	}
	repo, err := os.ReadFile(filepath.Join(root, componentDef))
	if err != nil || !bytes.Equal(repo, files[packagedComponentDef].Data) {
		t.Error("the packaged component definition differs from the repository file")
	}
	profile := string(files["content/oscal/upstream/nist/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline_profile.json"].Data)
	for c := range wantMappings {
		if !strings.Contains(profile, `"`+c+`"`) {
			t.Errorf("the Moderate profile does not include %s", c)
		}
	}
}

// Hand-breaks of the packaged mapping fail the shared content validation: a
// statement the catalog lacks, a control outside the Moderate baseline, a
// statement of another control, an unmapped check and a rule that no
// validation component declares.
func TestBundleMappingsRejectBrokenContent(t *testing.T) {
	a, files := buildImageBundle(t)
	cases := map[string]func(string) string{
		"statement not in the catalog": func(s string) string { return strings.Replace(s, `"cm-7_smt.b"`, `"cm-7_smt.z"`, 1) },
		"statement of another control": func(s string) string { return strings.Replace(s, `"cm-7_smt.b"`, `"cm-6_smt.b"`, 1) },
		"control not in the catalog":   func(s string) string { return strings.Replace(s, `"control-id": "cm-7"`, `"control-id": "zz-7"`, 1) },
		"control outside Moderate":     func(s string) string { return strings.Replace(s, `"control-id": "cm-7"`, `"control-id": "sc-24"`, 1) },
		"check without a Check_Id": func(s string) string {
			i := strings.Index(s, `"name": "Check_Id"`)
			return s[:i] + `"name": "Check_Idx"` + s[i+len(`"name": "Check_Id"`):]
		},
		"undeclared rule": func(s string) string {
			i := strings.Index(s, `"statement-id"`)
			return s[:i] + strings.Replace(s[i:], `"value": "restrict-image-registries"`, `"value": "restrict-image-nothing"`, 1)
		},
	}
	orig := string(files[packagedComponentDef].Data)
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			bad := mutate(orig)
			if bad == orig {
				t.Fatal("the mutation did not change the document")
			}
			copied := fstest.MapFS{}
			for p, f := range files {
				copied[p] = f
			}
			copied[packagedComponentDef] = &fstest.MapFile{Data: []byte(bad)}
			if err := bundle.ValidateContent(a.Descriptor, copied); err == nil {
				t.Fatal("content validation accepted a broken mapping")
			}
		})
	}
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func parseSums(t *testing.T, raw []byte) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		h, f, ok := strings.Cut(l, "  ")
		if !ok {
			t.Fatalf("checksum line %q", l)
		}
		out[f] = h
	}
	return out
}

// The packaged checksum list matches the payload, and the files the
// repository pins in content/image-sources/SHA256SUMS are packaged
// byte-identical. Nothing the vendored bundle pins changes.
func TestBundleChecksumsAndVendoredIdentity(t *testing.T) {
	_, files := buildImageBundle(t)
	packaged := parseSums(t, files["content/SHA256SUMS"].Data)
	for p, want := range packaged {
		f, ok := files[p]
		if !ok {
			t.Errorf("content/SHA256SUMS lists %s, which is not in the payload", p)
			continue
		}
		if got := sha(f.Data); got != want {
			t.Errorf("%s: payload %s, content/SHA256SUMS %s", p, got, want)
		}
	}
	for p, want := range sumsFile(t, checksumsFile) {
		if p == componentDef {
			p = packagedComponentDef // format v2: OSCAL documents are under content/oscal/
		}
		f, ok := files[p]
		if !ok {
			t.Errorf("%s is pinned in %s but not packaged", p, checksumsFile)
			continue
		}
		if sha(f.Data) != want {
			t.Errorf("%s: packaged bytes differ from the pinned digest", p)
		}
	}
	raw, err := os.ReadFile(filepath.Join(root, "content/SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	vendored := parseSums(t, raw)
	// Format v2 content carries every OSCAL document under content/oscal/.
	for p, packaged := range map[string]string{
		"content/upstream/kyverno/LICENSE":                                                                     "content/upstream/kyverno/LICENSE",
		"content/upstream/nist/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json":                   "content/oscal/upstream/nist/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json",
		"content/upstream/nist/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline_profile.json": "content/oscal/upstream/nist/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline_profile.json",
	} {
		want, ok := vendored[p]
		if !ok || files[packaged] == nil || sha(files[packaged].Data) != want {
			t.Errorf("%s: the bundle does not carry the file that content/SHA256SUMS pins (%v)", packaged, ok)
		}
	}
	if got := sha(raw); got != vendoredDigest {
		t.Fatalf("vendored bundle digest %s, want %s", got, vendoredDigest)
	}
}

// The upstream source ships with its license, the unchanged original and the
// local suites, at paths their relative policy references resolve. The
// complete Apache-2.0 text and the NIST license are carried twice, as the
// release verification expects.
func TestBundleShipsSourcesLicensesAndSuites(t *testing.T) {
	a, files := buildImageBundle(t)
	roles := map[string]string{}
	for _, f := range a.Descriptor.Files {
		roles[f.Path] = f.Role
	}
	for _, p := range []string{"LICENSE", "NOTICE", "content/upstream/kyverno/LICENSE", "content/upstream/nist/LICENSE.md", "licenses/kyverno-LICENSE", "licenses/nist-LICENSE.md"} {
		if roles[p] != bundle.RoleLicense {
			t.Errorf("license file %s missing or has role %q", p, roles[p])
		}
	}
	if got := sha(files["licenses/kyverno-LICENSE"].Data); got != licenseSHA256 {
		t.Errorf("the packaged Kyverno license is %s, want %s", got, licenseSHA256)
	}
	if !bytes.Contains(files["licenses/kyverno-LICENSE"].Data, []byte("Apache License")) {
		t.Error("the packaged Kyverno license is not the Apache-2.0 text")
	}
	for _, p := range []string{"content/image-sources/sources.json", "content/image-sources/variants.json",
		"content/upstream/kyverno/restrict-image-registries/restrict-image-registries.yaml"} {
		if roles[p] != bundle.RoleUpstream {
			t.Errorf("source file %s missing or has role %q", p, roles[p])
		}
	}
	s := loadSources(t)
	for _, src := range s.Sources {
		for _, f := range vendoredFiles(t, src.VendoredPath) {
			if _, ok := roles[f]; !ok {
				t.Errorf("vendored file %s is not packaged", f)
			}
		}
	}
	for _, d := range []string{"forms", "references"} {
		if roles["tests/image-sources/"+d+"/kyverno-test.yaml"] != bundle.RoleTest {
			t.Errorf("local suite %s is not shipped", d)
		}
	}
	for p, role := range roles {
		if role != bundle.RoleTest || !strings.HasSuffix(p, "/kyverno-test.yaml") || !strings.HasPrefix(p, "tests/") {
			continue
		}
		for _, line := range strings.Split(string(files[p].Data), "\n") {
			l := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "-"))
			if strings.HasPrefix(l, "../") && strings.HasSuffix(l, ".yaml") {
				target := filepath.ToSlash(filepath.Join(filepath.Dir(p), l))
				if _, ok := files[target]; !ok {
					t.Errorf("%s references %s, which is not in the payload", p, target)
				}
			}
		}
	}
	for _, p := range a.Descriptor.Policies {
		if strings.Contains(p.Path, "content/upstream/") {
			t.Errorf("policy %s ships an unmodified upstream policy", p.Name)
		}
	}
}

// The bundle is registered: bundles/<name>/definition.json makes package.sh
// and the manually dispatched bundle-release workflow see it, and
// bundles/official-sources.yaml holds its keyless publisher rule. Registration
// does not publish it; a release needs a separate maintainer dispatch. The
// Kyverno permission matrix covers its two policies (internal/targeting).
func TestBundleIsRegistered(t *testing.T) {
	if _, err := os.Stat(filepath.Join(root, registeredFile)); err != nil {
		t.Fatalf("%s: %v", registeredFile, err)
	}
	if _, err := os.Stat(filepath.Join(root, "bundles/konstapel-image-sources/definition.unreleased.json")); !os.IsNotExist(err) {
		t.Fatalf("bundles/konstapel-image-sources/definition.unreleased.json still exists (%v)", err)
	}
	sources, err := os.ReadFile(filepath.Join(root, "bundles/official-sources.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sources), "repository: ghcr.io/backend-bunny/bundles/"+packagedBundle+"\n") {
		t.Errorf("bundles/official-sources.yaml has no %s rule", packagedBundle)
	}
	matrix, err := os.ReadFile(filepath.Join(root, "docs/integration/kyverno-permission-matrix.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"restrict-image-registries", "require-image-digest"} {
		if !strings.Contains(string(matrix), "content/image-sources/variants/"+n+".yaml") {
			t.Errorf("permission matrix does not cover %s", n)
		}
	}
}
