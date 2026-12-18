package imagesources

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

const (
	root          = "../.."
	revision      = "39ad3cebdfcd9da4cd8129f36ae9b0f4016d5d27"
	sourcesFile   = "content/image-sources/sources.json"
	variantsFile  = "content/image-sources/variants.json"
	checksumsFile = "content/image-sources/SHA256SUMS"
	licenseSHA256 = "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4"

	registryCheck = "restrict-image-registries"
	digestCheck   = "require-image-digest"
)

// The two logical checks of design decision 1C, written out so that a
// renamed, merged or dropped check fails here rather than in an inventory.
var checks = []string{digestCheck, registryCheck}

type subValidation struct {
	Index   int    `json:"index"`
	ID      string `json:"id"`
	Summary string `json:"summary"`
}

type sourcesManifest struct {
	Bundle           string `json:"bundle"`
	Change           string `json:"change"`
	SourceRepository string `json:"sourceRepository"`
	SourceRevision   string `json:"sourceRevision"`
	SourceCommitDate string `json:"sourceCommitDate"`
	Fetch            string `json:"fetch"`
	License          struct {
		SPDX   string `json:"spdx"`
		File   string `json:"file"`
		SHA256 string `json:"sha256"`
		URL    string `json:"url"`
		Detail string `json:"detail"`
	} `json:"license"`
	Notices   string `json:"notices"`
	Checksums string `json:"checksums"`
	Sources   []struct {
		Source         string          `json:"source"`
		Title          string          `json:"title"`
		SourceURL      string          `json:"sourceUrl"`
		SourcePath     string          `json:"sourcePath"`
		VendoredPath   string          `json:"vendoredPath"`
		PolicyFile     string          `json:"policyFile"`
		PolicySHA256   string          `json:"policySha256"`
		APIVersion     string          `json:"apiVersion"`
		Kind           string          `json:"kind"`
		SubValidations []subValidation `json:"subValidations"`
		Checks         []string        `json:"checks"`
		Modifications  string          `json:"modifications"`
	} `json:"sources"`
	UnsourcedSemantics map[string]string `json:"unsourcedSemantics"`
}

func decodeStrict(t *testing.T, rel string, v any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
}

func loadSources(t *testing.T) sourcesManifest {
	t.Helper()
	var s sourcesManifest
	decodeStrict(t, sourcesFile, &s)
	return s
}

func readFile(t *testing.T, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fileSum(t *testing.T, rel string) string {
	t.Helper()
	sum := sha256.Sum256(readFile(t, rel))
	return hex.EncodeToString(sum[:])
}

// sumsFile reads a sha256sum list with repository-relative paths.
func sumsFile(t *testing.T, rel string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(readFile(t, rel))), "\n") {
		sum, path, ok := strings.Cut(line, "  ")
		if !ok || len(sum) != 64 {
			t.Fatalf("%s: malformed line %q", rel, line)
		}
		if _, dup := out[path]; dup {
			t.Fatalf("%s: %s listed twice", rel, path)
		}
		out[path] = sum
	}
	return out
}

func vendoredFiles(t *testing.T, dir string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil || len(files) == 0 {
		t.Fatalf("%s: %d files, %v", dir, len(files), err)
	}
	return files
}

// Every vendored file, the shared license, both inventories, the two
// variants, the registry parameter schema, the component definition and the
// bundle provenance are pinned in content/image-sources/SHA256SUMS, and
// nothing else is: the list is the closed set of image-source content.
func TestChecksumsCoverExactlyTheImageSourceContent(t *testing.T) {
	s := loadSources(t)
	sums := sumsFile(t, checksumsFile)
	want := []string{s.License.File, sourcesFile, variantsFile, "content/image-sources/component-definition.json", "content/image-sources/provenance.json", "content/image-sources/schemas/restrict-image-registries.json"}
	for _, src := range s.Sources {
		want = append(want, vendoredFiles(t, src.VendoredPath)...)
	}
	for _, c := range checks {
		want = append(want, "content/image-sources/variants/"+c+".yaml")
	}
	var got []string
	for p, sum := range sums {
		got = append(got, p)
		if fileSum(t, p) != sum {
			t.Errorf("%s: SHA256SUMS %s, file %s", p, sum, fileSum(t, p))
		}
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("%s lists %v, want %v", checksumsFile, got, want)
	}
	if variants := vendoredFiles(t, "content/image-sources/variants"); len(variants) != len(checks) {
		t.Errorf("variants directory holds %v", variants)
	}
}

// The vendored bundle's identity is the sha256 of content/SHA256SUMS. The
// image-source content must not enter it, and no other bundle's list may
// claim it.
func TestVendoredBundleIdentityIsUnchanged(t *testing.T) {
	vendored := sumsFile(t, "content/SHA256SUMS")
	for p := range sumsFile(t, checksumsFile) {
		if p == "content/upstream/kyverno/LICENSE" {
			continue // shared, byte-identical at every vendored revision
		}
		if _, ok := vendored[p]; ok {
			t.Errorf("%s is listed in content/SHA256SUMS; that would change the vendored bundle identity", p)
		}
		if _, ok := sumsFile(t, "content/host-isolation/SHA256SUMS")[p]; ok {
			t.Errorf("%s is also listed by the host-isolation checksums", p)
		}
	}
	for p := range vendored {
		if strings.HasPrefix(p, "content/image-sources/") || strings.Contains(p, "/restrict-image-registries/") {
			t.Errorf("content/SHA256SUMS lists image-source content %s", p)
		}
	}
	if vendored["content/upstream/kyverno/LICENSE"] != licenseSHA256 {
		t.Error("the shared license changed")
	}
}

func TestSourcesMatchTheVendoredFiles(t *testing.T) {
	s := loadSources(t)
	if s.Bundle != "image-sources" || s.Change != "expand-workload-policy-bundles" || s.Checksums != checksumsFile {
		t.Errorf("manifest header %q %q %q", s.Bundle, s.Change, s.Checksums)
	}
	if s.SourceRepository != "https://github.com/kyverno/policies" || s.SourceRevision != revision || !strings.Contains(s.Fetch, revision) || s.SourceCommitDate == "" {
		t.Errorf("source pin %s@%s", s.SourceRepository, s.SourceRevision)
	}
	if s.License.SPDX != "Apache-2.0" || s.License.SHA256 != licenseSHA256 || fileSum(t, s.License.File) != licenseSHA256 ||
		s.License.URL != "https://github.com/kyverno/policies/blob/"+revision+"/LICENSE" || s.Notices == "" {
		t.Errorf("license record %+v, notices %q", s.License, s.Notices)
	}
	// The digest check has no upstream ValidatingPolicy; the record must say
	// so rather than imply an upstream digest policy.
	if len(s.UnsourcedSemantics) != 1 || !strings.Contains(s.UnsourcedSemantics[digestCheck], "no ValidatingPolicy") {
		t.Errorf("unsourced semantics %v", s.UnsourcedSemantics)
	}
	if len(s.Sources) != 1 {
		t.Fatalf("%d sources, want 1", len(s.Sources))
	}
	src := s.Sources[0]
	if src.Source != registryCheck || !slices.Equal(src.Checks, []string{registryCheck, digestCheck}) {
		t.Errorf("source %s derives %v", src.Source, src.Checks)
	}
	if src.SourcePath != "best-practices-vpol/"+src.Source ||
		src.SourceURL != "https://github.com/kyverno/policies/tree/"+revision+"/"+src.SourcePath ||
		src.VendoredPath != "content/upstream/kyverno/"+src.Source ||
		src.PolicyFile != src.VendoredPath+"/"+src.Source+".yaml" {
		t.Errorf("paths do not resolve to the pinned source: %+v", src)
	}
	if fileSum(t, src.PolicyFile) != src.PolicySHA256 {
		t.Errorf("policy %s: file %s, recorded %s", src.PolicyFile, fileSum(t, src.PolicyFile), src.PolicySHA256)
	}
	// The upstream Artifact Hub package records the same policy digest.
	var pkg struct {
		Digest string `json:"digest"`
	}
	if err := yaml.Unmarshal(readFile(t, src.VendoredPath+"/artifacthub-pkg.yml"), &pkg); err != nil || pkg.Digest != src.PolicySHA256 {
		t.Errorf("artifacthub-pkg.yml digest %q, %v", pkg.Digest, err)
	}
	if !strings.HasPrefix(src.Modifications, "None: vendored byte-for-byte") {
		t.Errorf("modifications %q", src.Modifications)
	}
	var policy struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Metadata   struct {
			Name string `json:"name"`
		} `json:"metadata"`
		Spec struct {
			Validations []map[string]any `json:"validations"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal(readFile(t, src.PolicyFile), &policy); err != nil {
		t.Fatal(err)
	}
	if policy.APIVersion != "policies.kyverno.io/v1" || policy.Kind != "ValidatingPolicy" || policy.APIVersion != src.APIVersion || policy.Kind != src.Kind || policy.Metadata.Name != src.Source {
		t.Errorf("policy is %s %s %s", policy.APIVersion, policy.Kind, policy.Metadata.Name)
	}
	if len(src.SubValidations) != len(policy.Spec.Validations) || len(policy.Spec.Validations) != 1 {
		t.Fatalf("%d sub-validation identities for %d validations", len(src.SubValidations), len(policy.Spec.Validations))
	}
	for i, sv := range src.SubValidations {
		if sv.Index != i || !strings.HasPrefix(sv.ID, src.Source+".") || sv.Summary == "" {
			t.Errorf("sub-validation %d: %+v", i, sv)
		}
	}
}

// Only new-group v1 policy and exception resources are vendored, including
// the hidden upstream CLI and Chainsaw fixtures.
func TestVendoredPolicyResourcesAreNewGroupV1(t *testing.T) {
	for _, src := range loadSources(t).Sources {
		for _, rel := range vendoredFiles(t, src.VendoredPath) {
			if !strings.HasSuffix(rel, ".yaml") {
				continue
			}
			for _, doc := range strings.Split(string(readFile(t, rel)), "\n---") {
				var m struct{ APIVersion, Kind string }
				if yaml.Unmarshal([]byte(doc), &m) != nil {
					continue
				}
				if strings.Contains(m.APIVersion, "kyverno.io") && strings.HasSuffix(m.Kind, "Policy") || m.Kind == "PolicyException" {
					if m.APIVersion != "policies.kyverno.io/v1" {
						t.Errorf("%s: %s %s", rel, m.APIVersion, m.Kind)
					}
				}
			}
		}
	}
}
