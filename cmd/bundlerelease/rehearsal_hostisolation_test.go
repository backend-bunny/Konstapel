package main

// TestReleaseRehearsalHostIsolation rehearses the bundle-release workflow
// for konstapel-host-isolation 0.1.0 in the shared disposable environment
// (rehearsal_fixture_test.go) without publishing anything
// (expand-workload-policy-bundles task 2.4; docs/policy-bundles.md,
// "Release rehearsal: konstapel-host-isolation 0.1.0"). It runs the
// workflow's own steps and tools: verify, package.sh, freeze with the
// pinned Kyverno CLI (the upstream and local suites the bundle ships),
// verify -package, tag, publish with the pinned Cosign CLI and a per-run
// key, and verify-release.
//
// On the bytes read back anonymously from the disposable registry it
// checks the provenance and signatures, the reproducible layout, the
// documented content pin, that every shipped file equals its source at the
// release commit (sources, licenses, local variants and suites), that the
// vendored upstream policies are the reviewed revision and checksums, the
// declared and judged controller compatibility (0.7.0, the first release
// that reads format v2 content), the named baseline (it verifies against
// its build-resolved catalog and maps all five checks), and that the bundle
// delivers only single-validation ValidatingPolicies with no parameters:
// the upstream PolicyException fixtures ship only as CLI test inputs, so
// nothing in the bundle enables a native exception.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/baselinecheck"
	"github.com/backend-bunny/Konstapel/internal/bundle/content"
)

const (
	hiName = "konstapel-host-isolation"
	// hiUpstreamRevision is the reviewed kyverno/policies revision the
	// vendored host sources come from (content/host-isolation/sources.json).
	hiUpstreamRevision = "39ad3cebdfcd9da4cd8129f36ae9b0f4016d5d27"
	hiBaseline         = "nist-800-53-rev5-moderate"
)

// hiChecks are the five logical checks of the bundle.
var hiChecks = []string{"disallow-host-ipc", "disallow-host-network", "disallow-host-path", "disallow-host-pid", "disallow-host-ports"}

func TestReleaseRehearsalHostIsolation(t *testing.T) {
	r := newRehearsal(t, hiName)
	c := r.commit("bundle: konstapel-host-isolation 0.1.0 source", "2026-12-18T12:00:00+01:00")
	r.push()
	r.useWorkflow(c)
	e := r.release(hiName, "0.1.0", c)
	t.Logf("0.1.0: digest %s content %s", e.digest, e.content)
	if !slices.Equal(e.checks, hiChecks) {
		t.Fatalf("released checks %v, want %v", e.checks, hiChecks)
	}
	res := r.fetch(hiName, e.digest)
	d, files, err := bundle.Unpack(res.Layer)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.VerifyPayload(files); err != nil {
		t.Fatal(err)
	}
	if d.Name != hiName || d.Version != "0.1.0" || d.ContentDigest() != e.content || d.Source.Revision != c {
		t.Fatalf("registry serves %s@%s content %s revision %s", d.Name, d.Version, d.ContentDigest(), d.Source.Revision)
	}

	t.Run("provenance", func(t *testing.T) { r.checkProvenance(t, e) })
	t.Run("signatures", func(t *testing.T) { r.checkSignature(t, e) })
	t.Run("reproducible", func(t *testing.T) { r.checkReproducible(t, e) })

	t.Run("documented content pin", func(t *testing.T) {
		// The manifest digest depends on the release commit; the docs pin the
		// content digest, which the real release must report.
		for _, doc := range []string{"docs/policy-bundles.md", "docs/integration/host-isolation.md"} {
			raw, err := os.ReadFile(filepath.Join(r.root, doc))
			if err != nil {
				t.Fatal(err)
			}
			m := regexp.MustCompile("`" + hiName + "` 0\\.1\\.0 release input: content digest `(sha256:[0-9a-f]{64})`").FindSubmatch(raw)
			if m == nil || string(m[1]) != e.content {
				t.Errorf("%s pins host-isolation 0.1.0 content %q; the pipeline built %s", doc, m, e.content)
			}
		}
	})

	t.Run("sources and licenses", func(t *testing.T) {
		// Every shipped file that the definition copies equals the file at
		// the release commit, byte for byte.
		raw := rhRun(t, r.src, r.env, "git", "cat-file", "blob", c+":bundles/"+hiName+"/definition.json")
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
		if roles["content/host-isolation/provenance.json"] != bundle.RoleProvenance || roles["content/oscal/host-isolation/component-definition.json"] != bundle.RoleComponentDefinition {
			t.Errorf("provenance or component definition missing: %v", roles)
		}
		// The vendored upstream policies are the reviewed revision, under
		// Apache-2.0, with the recorded checksums.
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
		}
		if err := json.Unmarshal(files["content/host-isolation/sources.json"].Data, &sources); err != nil {
			t.Fatal(err)
		}
		if sources.Repository != "https://github.com/kyverno/policies" || sources.Revision != hiUpstreamRevision || sources.License.SPDX != "Apache-2.0" ||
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
		if !slices.Equal(covered, hiChecks) {
			t.Errorf("the upstream sources account for %v, want %v", covered, hiChecks)
		}
	})

	t.Run("controller compatibility", func(t *testing.T) {
		if d.Compatibility.Provider != content.DefaultProvider || d.Compatibility.Konstapel != "0.7.0" {
			t.Fatalf("compatibility %+v", d.Compatibility)
		}
		for v, want := range map[string]bool{"0.2.0": false, "0.6.0": false, "0.7.0-rc.1": false, "0.7.0": true, "0.8.0": true} {
			if got := (content.Compatibility{Controller: v}).Check(d); got.Compatible != want {
				t.Errorf("controller %s: %+v, want compatible=%v", v, got, want)
			}
		}
	})

	t.Run("named baseline", func(t *testing.T) {
		if d.Format != bundle.FormatV2 || len(d.Baselines) != 1 || d.Baselines[0].Name != hiBaseline || d.ParameterContract != "" {
			t.Fatalf("format %s, baselines %+v, parameter contract %q", d.Format, d.Baselines, d.ParameterContract)
		}
		verified, err := baselinecheck.Verify(d, files)
		if err != nil {
			t.Fatal(err)
		}
		if len(verified) != 1 || verified[0].Name != hiBaseline || !slices.Equal(verified[0].Policies, hiChecks) {
			t.Errorf("verified baselines %+v, want %s mapping %v", verified, hiBaseline, hiChecks)
		}
	})

	t.Run("no native exception", func(t *testing.T) {
		for _, p := range d.Policies {
			if p.ParameterSchema != "" {
				t.Errorf("policy %s declares parameters", p.Name)
			}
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

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
