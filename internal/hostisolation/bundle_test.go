package hostisolation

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
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	// Format v2 content passes the content check only with the baseline
	// verifier linked, as in the controller and the release tools.
	_ "github.com/backend-bunny/Konstapel/internal/bundle/baselinecheck"
)

const (
	definitionFile = "bundles/konstapel-host-isolation/definition.json"
	componentDef   = "content/host-isolation/component-definition.json"
	// packagedComponentDef is the component definition in the format v2
	// payload, where every OSCAL document is under content/oscal/.
	packagedComponentDef = "content/oscal/host-isolation/component-definition.json"
	// officialBaseline is the named baseline the bundle declares (6.1).
	officialBaseline = "nist-800-53-rev5-moderate"
	// minController is the first Konstapel release that reads format v2.
	minController = "0.7.0"
	// vendoredDigest is the sha256 of content/SHA256SUMS: the identity of the
	// vendored bundle, which the host checks must not change.
	vendoredDigest = "39dcd9f643a36ab2302f1959c8fa5089e91c11977f427359aa315606354bba71"
)

// wantMappings is the owner-confirmed design of the partial mappings
// (2026-12-20), written out so that a broader or narrower mapping fails here:
// control -> statement -> rules. Each statement is a catalog statement of the
// pinned NIST Rev 5.2.0 catalog (catalog_test.go), and each control is in the
// Moderate baseline.
var wantMappings = map[string]map[string][]string{
	"ac-6": {"ac-6_smt": {"disallow-host-ipc", "disallow-host-network", "disallow-host-path", "disallow-host-pid"}},
	"cm-6": {"cm-6_smt.b": {"disallow-host-ipc", "disallow-host-network", "disallow-host-path", "disallow-host-pid", "disallow-host-ports"}},
	"cm-7": {"cm-7_smt.b": {"disallow-host-network", "disallow-host-ports"}},
}

func buildHostBundle(t *testing.T) (*bundle.Archive, fstest.MapFS) {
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

// The bundle holds exactly the five checks, one policy and one rule and check
// ID each, in the Linux workload scope. It is format v2 content with the one
// named Moderate baseline and no parameter contract (no parameter schema, no
// rendering), so it requires the first release that reads format v2.
func TestBundleDeclaresTheFiveChecks(t *testing.T) {
	a, _ := buildHostBundle(t)
	d := a.Descriptor
	if d.Name != "konstapel-host-isolation" || d.Version != "0.1.0" {
		t.Fatalf("identity %s@%s", d.Name, d.Version)
	}
	var got []string
	for _, p := range d.Policies {
		if len(p.Checks) != 1 || p.Checks[0].RuleID != p.Name || p.Checks[0].CheckID != p.Name {
			t.Errorf("policy %s has checks %+v, want exactly one with the same rule and check ID", p.Name, p.Checks)
		}
		if p.Path != "content/host-isolation/variants/"+p.Name+".yaml" {
			t.Errorf("policy %s ships %s", p.Name, p.Path)
		}
		if p.ParameterSchema != "" {
			t.Errorf("policy %s declares a parameter schema", p.Name)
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
	if d.Compatibility.Provider != "konstapel-kyverno/v1" || d.Compatibility.Konstapel != minController {
		t.Errorf("compatibility %+v, want konstapel-kyverno/v1 and minimum Konstapel %s (the first release that reads format v2 content)", d.Compatibility, minController)
	}
	if d.Format != bundle.FormatV2 || d.ParameterContract != "" || len(d.Baselines) != 1 || d.Baselines[0].Name != officialBaseline ||
		!slices.Equal(d.Baselines[0].Mappings, []string{packagedComponentDef}) {
		t.Errorf("format %s, parameter contract %q, baselines %+v", d.Format, d.ParameterContract, d.Baselines)
	}
	var inv struct {
		Variants []struct {
			Check string `json:"check"`
			File  string `json:"file"`
		} `json:"variants"`
	}
	decodeStrictLoose(t, variantsFile, &inv)
	var inventoried []string
	for _, v := range inv.Variants {
		inventoried = append(inventoried, v.Check)
		if !slices.Contains(got, v.Check) {
			t.Errorf("variant inventory names %s, which the bundle does not ship", v.Check)
		}
	}
	slices.Sort(inventoried)
	if !slices.Equal(inventoried, got) {
		t.Errorf("variants.json records %v, the bundle ships %v", inventoried, got)
	}
}

func decodeStrictLoose(t *testing.T, rel string, v any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
}

// The identity is stable: the same definition and source revision rebuild the
// same layer and manifest, and the payload passes the content validation the
// controller and the release verification run. That validation resolves every
// control and statement in the packaged catalog and the Moderate profile.
func TestBundleIsReproducibleAndValid(t *testing.T) {
	a, files := buildHostBundle(t)
	b, _ := buildHostBundle(t)
	if a.LayerDigest != b.LayerDigest || a.ManifestDigest != b.ManifestDigest {
		t.Fatal("the host-isolation bundle is not reproducible")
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
	a, _ := buildHostBundle(t)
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
	a, files := buildHostBundle(t)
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
			for _, want := range []string{"Partial ", "technical evidence", "Windows", "does not establish full",
				"background policy report", "ComplianceBinding selects", "resourceFilters", "does not show admission enforcement",
				"not proof that the organization established an adequate baseline", "PolicyException"} {
				if !strings.Contains(m.Rationale, want) {
					t.Errorf("rule %s rationale lacks %q: %s", rule, want, m.Rationale)
				}
			}
			// A CM-7 mapping holds only under the organization's parameter
			// assignment; the rationale keeps that condition visible.
			if m.StatementID == "cm-7_smt.b" && (!strings.Contains(m.Rationale, "cm-7_prm_2") || !strings.Contains(m.Rationale, "does not verify")) {
				t.Errorf("rule %s rationale does not state the cm-7_prm_2 condition: %s", rule, m.Rationale)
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
	// Every check is mapped, and the packaged copy is the repository file.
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
	a, files := buildHostBundle(t)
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
			return s[:i] + strings.Replace(s[i:], `"value": "disallow-host-ipc"`, `"value": "disallow-host-nothing"`, 1)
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

// The packaged checksum list matches the payload, and the files the
// repository pins in content/host-isolation/SHA256SUMS are packaged
// byte-identical. Nothing the vendored bundle pins changes.
func TestBundleChecksumsAndVendoredIdentity(t *testing.T) {
	_, files := buildHostBundle(t)
	packaged := sumsFile2(t, files["content/SHA256SUMS"].Data)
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
	// The catalog, the Moderate profile and the shared license are the
	// vendored files: the vendored checksum list pins them, and the bundle
	// carries the same bytes. Format v2 content carries every OSCAL document
	// under content/oscal/ and no OSCAL schema (the controller validates
	// against its own schemas).
	vendored := sumsFile2(t, raw)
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
	for p := range files {
		if strings.HasPrefix(p, "content/schemas/") {
			t.Errorf("format v2 content ships the OSCAL schema %s", p)
		}
	}
	if got := sha(raw); got != vendoredDigest {
		t.Fatalf("vendored bundle digest %s, want %s", got, vendoredDigest)
	}
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func sumsFile2(t *testing.T, raw []byte) map[string]string {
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

// The upstream sources ship with their license, the unchanged originals and
// the local suites, at paths their relative policy references resolve.
func TestBundleShipsSourcesLicensesAndSuites(t *testing.T) {
	a, files := buildHostBundle(t)
	roles := map[string]string{}
	for _, f := range a.Descriptor.Files {
		roles[f.Path] = f.Role
	}
	for _, p := range []string{"LICENSE", "NOTICE", "content/upstream/kyverno/LICENSE", "content/upstream/nist/LICENSE.md", "licenses/kyverno-LICENSE", "licenses/nist-LICENSE.md"} {
		if roles[p] != bundle.RoleLicense {
			t.Errorf("license file %s missing or has role %q", p, roles[p])
		}
	}
	for _, p := range []string{"content/host-isolation/sources.json", "content/host-isolation/variants.json",
		"content/upstream/kyverno/disallow-host-namespaces/disallow-host-namespaces.yaml",
		"content/upstream/kyverno/disallow-host-path/disallow-host-path.yaml",
		"content/upstream/kyverno/disallow-host-ports/disallow-host-ports.yaml"} {
		if roles[p] != bundle.RoleUpstream {
			t.Errorf("source file %s missing or has role %q", p, roles[p])
		}
	}
	for _, s := range []string{"forms", "values"} {
		if roles["tests/host-isolation/"+s+"/kyverno-test.yaml"] != bundle.RoleTest {
			t.Errorf("local suite %s is not shipped", s)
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
	// The five checks do not ship the combined upstream policy as a policy.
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
// Kyverno permission matrix covers its five policies (internal/targeting).
func TestBundleIsRegistered(t *testing.T) {
	if _, err := os.Stat(filepath.Join(root, "bundles/konstapel-host-isolation/definition.json")); err != nil {
		t.Fatalf("bundles/konstapel-host-isolation/definition.json: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "bundles/konstapel-host-isolation/definition.unreleased.json")); !os.IsNotExist(err) {
		t.Fatalf("bundles/konstapel-host-isolation/definition.unreleased.json still exists (%v)", err)
	}
	sources, err := os.ReadFile(filepath.Join(root, "bundles/official-sources.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sources), "repository: ghcr.io/backend-bunny/bundles/konstapel-host-isolation\n") {
		t.Error("bundles/official-sources.yaml has no konstapel-host-isolation rule")
	}
	matrix, err := os.ReadFile(filepath.Join(root, "docs/integration/kyverno-permission-matrix.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"ipc", "network", "path", "pid", "ports"} {
		if !strings.Contains(string(matrix), "content/host-isolation/variants/disallow-host-"+n+".yaml") {
			t.Errorf("permission matrix does not cover disallow-host-%s", n)
		}
	}
}
