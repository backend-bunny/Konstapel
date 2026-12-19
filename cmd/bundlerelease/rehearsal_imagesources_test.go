package main

// TestReleaseRehearsalImageSources rehearses the bundle-release workflow for
// konstapel-image-sources 0.1.0 in the shared disposable environment
// (rehearsal_fixture_test.go) without publishing anything
// (expand-workload-policy-bundles task 3.5; docs/policy-bundles.md,
// "Release rehearsal: konstapel-image-sources 0.1.0"). It runs the
// workflow's own steps and tools: verify, package.sh, freeze with the
// pinned Kyverno CLI (the upstream and local suites the bundle ships),
// verify -package, tag, publish with the pinned Cosign CLI and a per-run
// key, and verify-release.
//
// On the bytes read back anonymously from the disposable registry it
// checks the provenance and signatures, the reproducible layout, the
// documented content pin, that every shipped file equals its source at the
// release commit (sources, licenses, local variants and suites), that the
// vendored upstream policy is the reviewed revision and checksum, the
// declared and judged controller compatibility (0.7.0, the first release
// that renders the typed allowlist), the typed parameter contract (the
// registry check's schema is exactly the generated one and its source
// allowlist is empty, the digest check has no parameter), and that nothing
// in the bundle enables a native exception: the upstream PolicyException
// fixtures ship only as CLI test inputs.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/content"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

const (
	isName = "konstapel-image-sources"
	// isUpstreamRevision is the reviewed kyverno/policies revision the
	// vendored registry source comes from (content/image-sources/sources.json).
	isUpstreamRevision = "39ad3cebdfcd9da4cd8129f36ae9b0f4016d5d27"
	isRegistry         = "restrict-image-registries"
)

// isChecks are the two logical checks of the bundle, sorted.
var isChecks = []string{"require-image-digest", isRegistry}

func TestReleaseRehearsalImageSources(t *testing.T) {
	r := newRehearsal(t, isName)
	c := r.commit("bundle: konstapel-image-sources 0.1.0 source", "2026-12-19T12:00:00+01:00")
	r.push()
	r.useWorkflow(c)
	e := r.release(isName, "0.1.0", c)
	t.Logf("0.1.0: digest %s content %s", e.digest, e.content)
	if !slices.Equal(e.checks, isChecks) {
		t.Fatalf("released checks %v, want %v", e.checks, isChecks)
	}
	res := r.fetch(isName, e.digest)
	d, files, err := bundle.Unpack(res.Layer)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.VerifyPayload(files); err != nil {
		t.Fatal(err)
	}
	if d.Name != isName || d.Version != "0.1.0" || d.ContentDigest() != e.content || d.Source.Revision != c {
		t.Fatalf("registry serves %s@%s content %s revision %s", d.Name, d.Version, d.ContentDigest(), d.Source.Revision)
	}

	t.Run("provenance", func(t *testing.T) { r.checkProvenance(t, e) })
	t.Run("signatures", func(t *testing.T) { r.checkSignature(t, e) })
	t.Run("reproducible", func(t *testing.T) { r.checkReproducible(t, e) })

	t.Run("documented content pin", func(t *testing.T) {
		// The manifest digest depends on the release commit; the docs pin the
		// content digest, which the real release must report.
		for _, doc := range []string{"docs/policy-bundles.md", "docs/integration/image-sources.md"} {
			raw, err := os.ReadFile(filepath.Join(r.root, doc))
			if err != nil {
				t.Fatal(err)
			}
			m := regexp.MustCompile("`" + isName + "` 0\\.1\\.0 release input: content digest `(sha256:[0-9a-f]{64})`").FindSubmatch(raw)
			if m == nil || string(m[1]) != e.content {
				t.Errorf("%s pins image-sources 0.1.0 content %q; the pipeline built %s", doc, m, e.content)
			}
		}
	})

	t.Run("sources and licenses", func(t *testing.T) {
		// Every shipped file that the definition copies equals the file at
		// the release commit, byte for byte.
		raw := rhRun(t, r.src, r.env, "git", "cat-file", "blob", c+":bundles/"+isName+"/definition.json")
		def, err := bundle.LoadDefinition([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		from := map[string]string{}
		for _, in := range def.Include {
			if in.From != "" {
				from[in.To] = in.From
			}
		}
		roles := map[string]string{}
		for _, f := range d.Files {
			roles[f.Path] = f.Role
			src, ok := from[f.Path]
			if !ok {
				continue
			}
			want := rhRun(t, r.src, r.env, "git", "cat-file", "blob", c+":"+src)
			if !bytes.Equal(files[f.Path].Data, []byte(want)) {
				t.Errorf("%s differs from %s at %s", f.Path, src, c)
			}
		}
		for _, p := range []string{"LICENSE", "NOTICE", "content/upstream/kyverno/LICENSE", "content/upstream/nist/LICENSE.md", "licenses/kyverno-LICENSE", "licenses/nist-LICENSE.md"} {
			if roles[p] != bundle.RoleLicense {
				t.Errorf("license %s is missing or has role %q", p, roles[p])
			}
		}
		if roles["content/image-sources/provenance.json"] != bundle.RoleProvenance || roles["content/image-sources/component-definition.json"] != bundle.RoleComponentDefinition {
			t.Errorf("provenance or component definition missing: %v", roles)
		}
		// The vendored upstream policy is the reviewed revision, under
		// Apache-2.0, with the recorded checksum; it is the source of both
		// checks (the digest test itself is local, unsourcedSemantics).
		var sources struct {
			Repository string `json:"sourceRepository"`
			Revision   string `json:"sourceRevision"`
			License    struct {
				SPDX, File, SHA256 string
			} `json:"license"`
			Sources []struct {
				PolicyFile   string   `json:"policyFile"`
				PolicySHA256 string   `json:"policySha256"`
				Checks       []string `json:"checks"`
			} `json:"sources"`
			Unsourced map[string]string `json:"unsourcedSemantics"`
		}
		if err := json.Unmarshal(files["content/image-sources/sources.json"].Data, &sources); err != nil {
			t.Fatal(err)
		}
		if sources.Repository != "https://github.com/kyverno/policies" || sources.Revision != isUpstreamRevision || sources.License.SPDX != "Apache-2.0" ||
			hexSum(files[sources.License.File].Data) != sources.License.SHA256 {
			t.Errorf("upstream record %s@%s license %+v", sources.Repository, sources.Revision, sources.License)
		}
		var covered []string
		for _, s := range sources.Sources {
			if roles[s.PolicyFile] != bundle.RoleUpstream || hexSum(files[s.PolicyFile].Data) != s.PolicySHA256 {
				t.Errorf("upstream policy %s: role %q, checksum differs from the record", s.PolicyFile, roles[s.PolicyFile])
			}
			covered = append(covered, s.Checks...)
		}
		slices.Sort(covered)
		if !slices.Equal(covered, isChecks) || sources.Unsourced["require-image-digest"] == "" {
			t.Errorf("the upstream sources account for %v (unsourced %v), want %v", covered, sources.Unsourced, isChecks)
		}
	})

	t.Run("controller compatibility", func(t *testing.T) {
		// 0.7.0 is the first release that renders the typed allowlist; an
		// older controller would render the empty source allowlist.
		if d.Compatibility.Provider != content.DefaultProvider || d.Compatibility.Konstapel != "0.7.0" {
			t.Fatalf("compatibility %+v", d.Compatibility)
		}
		for v, want := range map[string]bool{"0.2.0": false, "0.6.0": false, "0.7.0-rc.1": false, "0.7.0": true, "0.8.0": true} {
			if got := (content.Compatibility{Controller: v}).Check(d); got.Compatible != want {
				t.Errorf("controller %s: %+v, want compatible=%v", v, got, want)
			}
		}
	})

	t.Run("typed parameter", func(t *testing.T) {
		for _, p := range d.Policies {
			var m map[string]any
			if err := yaml.Unmarshal(files[p.Path].Data, &m); err != nil {
				t.Fatal(err)
			}
			typed, err := targeting.PolicyParameterTypes(m)
			if err != nil {
				t.Fatal(err)
			}
			if p.Name != isRegistry {
				if len(typed) != 0 || p.ParameterSchema != "" {
					t.Errorf("%s declares parameters %v (schema %q)", p.Name, typed, p.ParameterSchema)
				}
				continue
			}
			if len(typed) != 1 || typed[0].Name != "allowedRegistries" || p.ParameterSchema == "" ||
				!targeting.ParameterSchemaMatches(typed, files[p.ParameterSchema].Data) {
				t.Errorf("%s: typed %v, schema %q is not the generated schema", p.Name, typed, p.ParameterSchema)
			}
			// No usable default: the shipped allowlist is empty until
			// Konstapel renders the profile value.
			vars, _ := m["spec"].(map[string]any)["variables"].([]any)
			found := false
			for _, v := range vars {
				if vm, _ := v.(map[string]any); vm["name"] == "allowedRegistries" {
					found = true
					if vm["expression"] != "[]" {
						t.Errorf("the shipped allowlist is %v, want []", vm["expression"])
					}
				}
			}
			if !found {
				t.Error("the registry check has no allowedRegistries variable")
			}
		}
	})

	t.Run("no native exception", func(t *testing.T) {
		for _, p := range d.Policies {
			var pol struct {
				APIVersion string `json:"apiVersion"`
				Kind       string `json:"kind"`
				Spec       struct {
					Validations []json.RawMessage `json:"validations"`
				} `json:"spec"`
			}
			if err := yaml.Unmarshal(files[p.Path].Data, &pol); err != nil {
				t.Fatal(err)
			}
			if pol.APIVersion != "policies.kyverno.io/v1" || pol.Kind != "ValidatingPolicy" || len(pol.Spec.Validations) != 1 {
				t.Errorf("policy %s is %s %s with %d validations", p.Name, pol.APIVersion, pol.Kind, len(pol.Spec.Validations))
			}
		}
		// Upstream PolicyException fixtures ship only as CLI test inputs
		// (and as upstream metadata); the controller delivers policy files
		// only.
		roles := map[string]string{}
		for _, f := range d.Files {
			roles[f.Path] = f.Role
		}
		for p, f := range files {
			if bytes.Contains(f.Data, []byte("kind: PolicyException")) && roles[p] != bundle.RoleTest {
				t.Errorf("%s (role %q) holds a PolicyException outside the test fixtures", p, roles[p])
			}
		}
	})
}
