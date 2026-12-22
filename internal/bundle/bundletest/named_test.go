package bundletest_test

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	_ "github.com/backend-bunny/Konstapel/internal/bundle/baselinecheck"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
)

const repo = "../../.."

// The named-baseline (format v2) fixtures pass the same content validation
// as a release build, including the baseline verifier, and declare the one
// baseline OfficialBaseline (enable-independent-bundle-authoring 6.1).
func TestNamedBaselineFixturesValidate(t *testing.T) {
	build := map[string]func() (*bundle.Archive, error){
		"official": func() (*bundle.Archive, error) {
			return bundletest.Official(repo, bundletest.OfficialOptions{V2: true})
		},
		"tightened official": func() (*bundle.Archive, error) {
			return bundletest.Official(repo, bundletest.OfficialOptions{V2: true, Version: "0.2.1", Konstapel: "0.1.0",
				Edit: map[string]func([]byte) ([]byte, error){bundletest.OfficialPolicy: bundletest.TightenPolicy}})
		},
		"differing": func() (*bundle.Archive, error) { return bundletest.Differing(repo, bundletest.Options{V2: true}) },
		"named baseline of crafted policies": func() (*bundle.Archive, error) {
			pol := func(name string) bundle.Policy {
				return bundle.Policy{Name: name, Path: "content/policies/" + name + ".yaml", Checks: []bundle.Check{{RuleID: name, CheckID: name}}}
			}
			def := bundle.Definition{Name: "crafted", Version: "0.1.0",
				Source:        bundle.Source{Repository: "https://github.com/backend-bunny/Konstapel", Revision: strings.Repeat("c", 40)},
				Policies:      []bundle.Policy{pol("first"), pol("second")},
				Scope:         bundle.Scope{Workloads: []string{"Pod"}, OS: []string{"linux"}},
				Compatibility: bundle.Compatibility{Provider: bundle.EngineContract, Konstapel: "0.1.0"},
				Include: []bundle.Include{
					{From: "LICENSE", To: "LICENSE", Role: bundle.RoleLicense},
					{From: "prov.json", To: "content/provenance.json", Role: bundle.RoleProvenance},
					{Generate: bundle.GenerateSHA256Sums, To: "content/SHA256SUMS", Role: bundle.RoleChecksums},
				}}
			src := fstest.MapFS{"LICENSE": {Data: []byte("license\n")}, "prov.json": {Data: []byte("{}\n")}}
			for _, p := range def.Policies {
				src[p.Path] = &fstest.MapFile{Data: []byte("apiVersion: policies.kyverno.io/v1\nkind: ValidatingPolicy\nmetadata:\n  name: " + p.Name +
					"\nspec:\n  matchConstraints:\n    resourceRules:\n      - apiGroups: [\"\"]\n        apiVersions: [\"v1\"]\n        operations: [\"CREATE\"]\n        resources: [\"pods\"]\n" +
					"  validations:\n    - expression: \"true\"\n")}
				def.Include = append(def.Include, bundle.Include{From: p.Path, To: p.Path, Role: bundle.RolePolicy})
			}
			nb, err := bundletest.NamedBaselineFor(repo, def.Compatibility.Provider, def.Policies)
			if err != nil {
				return nil, err
			}
			if err := nb.AddTo(&def, src); err != nil {
				return nil, err
			}
			return bundle.Build(def, src, time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC))
		},
		"reporting": func() (*bundle.Archive, error) {
			return bundletest.Reporting(repo, bundletest.ReportingOptions{V2: true, Contract: "konstapel-reporttest/v1",
				APIVersion: "reporting.example.test/v1", Kind: "Check",
				Checks: []bundletest.ReportingCheck{{Name: "image-posture-current"}, {Name: "image-signed"}}})
		},
	}
	for name, b := range build {
		t.Run(name, func(t *testing.T) {
			a, err := b()
			if err != nil {
				t.Fatal(err)
			}
			d, files, err := bundle.Unpack(a.Layer)
			if err != nil {
				t.Fatal(err)
			}
			if err := bundle.CheckManifestFormat(a.Manifest, d); err != nil {
				t.Fatal(err)
			}
			if err := bundle.ValidateContent(d, files); err != nil {
				t.Fatalf("content validation: %v", err)
			}
			if d.Format != bundle.FormatV2 || len(d.Baselines) != 1 || d.Baselines[0].Name != bundletest.OfficialBaseline {
				t.Fatalf("format %s baselines %+v", d.Format, d.Baselines)
			}
			for p := range files {
				if strings.HasPrefix(p, "content/schemas/oscal-") {
					t.Errorf("format v2 content packages the OSCAL schema %s", p)
				}
			}
		})
	}
}

// The crafted format v2 bundle carries its markers: the crafted statement
// and rationale in the mapping and the crafted title in the resolved
// catalog of its baseline.
func TestDifferingV2CarriesItsMarkers(t *testing.T) {
	a, err := bundletest.Differing(repo, bundletest.Options{V2: true})
	if err != nil {
		t.Fatal(err)
	}
	d, files, err := bundle.Unpack(a.Layer)
	if err != nil {
		t.Fatal(err)
	}
	b := d.Baselines[0]
	if b.Mappings[0] != bundletest.OfficialMapping {
		t.Errorf("mapping %s", b.Mappings[0])
	}
	cd := string(files[b.Mappings[0]].Data)
	if !strings.Contains(cd, `"statement-id": "`+bundletest.Statement+`"`) || strings.Contains(cd, `"statement-id": "`+bundletest.VendoredStatement+`"`) ||
		!strings.Contains(cd, bundletest.Rationale) {
		t.Error("the crafted mapping is not in the component definition")
	}
	if !strings.Contains(string(files[b.Catalog].Data), bundletest.CatalogTitle) {
		t.Error("the crafted title is not in the resolved catalog")
	}
	if d.Name != bundletest.Name || d.Version != bundletest.Version || !slices.Contains(d.Scope.Workloads, "Pod") {
		t.Errorf("descriptor %s %s %v", d.Name, d.Version, d.Scope.Workloads)
	}
}
