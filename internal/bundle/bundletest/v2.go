package bundletest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/backend-bunny/Konstapel/internal/bundle"
)

// A synthetic format v2 bundle with two named baselines, for tests of the
// runtime reader of format v2 (enable-independent-bundle-authoring task
// 3.2). No Konstapel release writes format v2 yet (task 5.2 adds the
// writer), so this package packs the archive itself.
//
// Baseline V2Custom maps both policies (controls lab-1 and lab-2 of a
// custom catalog). Baseline V2CCM, a CCM-shaped catalog, maps only
// V2TeamPolicy (control ccm-1): V2OwnerPolicy has no mapping in it.
const (
	V2Name        = "acme-labels"
	V2Version     = "0.1.0"
	V2Custom      = "custom"
	V2CCM         = "ccm"
	V2TeamPolicy  = "require-team-label"
	V2OwnerPolicy = "require-owner-label"
)

// V2Options adjust the synthetic v2 bundle.
type V2Options struct {
	// Name and Version default to V2Name and V2Version.
	Name, Version string
	// TeamSchema gives V2TeamPolicy a parameter schema under the generic
	// parameter contract (the reserved params variable).
	TeamSchema bool
	// Mutate, when set, changes the payload files and the descriptor
	// before the inventory is computed, so a test can build valid archives
	// with invalid baselines.
	Mutate func(files map[string][]byte, d *bundle.Descriptor)
	// Roles gives the inventory roles of files that Mutate adds. A file
	// without a role is a test file.
	Roles map[string]string
	// SharedIDs gives the CCM-shaped catalog the control IDs of the custom
	// catalog (lab-1 and lab-2, see V2SharedControl): two catalogs with
	// identical control IDs and different bytes, each in its own baseline.
	// The CCM baseline then maps V2TeamPolicy to its own lab-1.
	SharedIDs bool
	// ClosureOSCALVersion, when set, is the OSCAL version of the source
	// catalogs, the profiles and the resolved catalogs (not of the
	// component definition), for example 1.2.3 as in the NIST documents.
	ClosureOSCALVersion string
}

// V2SharedControl is the control that both catalogs define with
// V2Options.SharedIDs.
const V2SharedControl = "lab-1"

const v2Provider = "konstapel-kyverno"

func v2Policy(name, label string, params bool) string {
	vars := ""
	if params {
		vars = "  variables:\n    - name: params\n      expression: \"{}\"\n"
	}
	return `apiVersion: policies.kyverno.io/v1
kind: ValidatingPolicy
metadata:
  name: ` + name + `
spec:
  validationActions: [Audit]
  evaluation:
    background:
      enabled: true
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["pods"]
` + vars + `  validations:
    - expression: "has(object.metadata.labels) && '` + label + `' in object.metadata.labels"
      message: "The workload has no ` + label + ` label."
`
}

// withOSCALVersion returns the document raw (written by mustJSON) with the
// OSCAL version v.
func withOSCALVersion(raw []byte, v string) []byte {
	out := bytes.Replace(raw, []byte(`"oscal-version": "1.1.3"`), []byte(`"oscal-version": "`+v+`"`), 1)
	if bytes.Equal(out, raw) {
		panic("no OSCAL version to replace")
	}
	return out
}

func mustJSON(v any) []byte {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		panic(err)
	}
	return append(raw, '\n')
}

func v2Meta(title string) map[string]any {
	return map[string]any{"title": title, "last-modified": "2026-01-01T00:00:00Z", "version": "1.0.0", "oscal-version": "1.1.3"}
}

func v2Control(id string) map[string]any {
	return map[string]any{"id": id, "title": "Control " + id, "parts": []any{
		map[string]any{"id": id + "_smt", "name": "statement", "prose": "The organization labels workloads (" + id + ")."},
	}}
}

func v2Catalog(uuid, title string, ids ...string) []byte {
	var cs []any
	for _, id := range ids {
		cs = append(cs, v2Control(id))
	}
	return mustJSON(map[string]any{"catalog": map[string]any{"uuid": uuid, "metadata": v2Meta(title), "controls": cs}})
}

func v2Profile(uuid, catalog string) []byte {
	return mustJSON(map[string]any{"profile": map[string]any{"uuid": uuid, "metadata": v2Meta("Profile"),
		"imports": []any{map[string]any{"href": catalog, "include-all": map[string]any{}}}}})
}

// v2Resolved is the resolved catalog of a baseline: the controls of its
// source catalog with a source-profile link to the closure path profile.
func v2Resolved(uuid, profile string, ids ...string) []byte {
	var cs []any
	for _, id := range ids {
		cs = append(cs, v2Control(id))
	}
	meta := v2Meta("Resolved")
	meta["links"] = []any{map[string]any{"rel": "source-profile", "href": profile}}
	return mustJSON(map[string]any{"catalog": map[string]any{"uuid": uuid, "metadata": meta, "controls": cs}})
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// v2Record is the resolution record of a baseline whose closure is one
// catalog and one profile (closure paths) and whose resolved catalog is
// resolved.
func v2Record(name, profile, catalogPath string, files map[string][]byte, resolved []byte, resolvedUUID string, ids ...string) []byte {
	catalog := files["content/"+catalogPath]
	prof := files["content/"+profile]
	sources := []map[string]any{
		{"path": catalogPath, "model": "catalog", "size": len(catalog), "sha256": sum(catalog)},
		{"path": profile, "model": "profile", "size": len(prof), "sha256": sum(prof)},
	}
	sort.Slice(sources, func(i, j int) bool { return sources[i]["path"].(string) < sources[j]["path"].(string) })
	var controls []any
	for _, id := range ids {
		controls = append(controls, map[string]any{"id": id, "source": sum(catalog)})
	}
	return mustJSON(map[string]any{
		"format":   bundle.ResolutionFormatV1,
		"baseline": name,
		"profile":  profile,
		"resolver": map[string]any{"name": "oscal-cli", "version": "3.2.0", "library": "7.2.0"},
		"sources":  sources,
		"catalog":  map[string]any{"uuid": resolvedUUID, "size": len(resolved), "sha256": sum(resolved)},
		"controls": controls,
	})
}

// v2ComponentDefinition maps V2TeamPolicy and V2OwnerPolicy in the custom
// baseline and only V2TeamPolicy in the CCM baseline.
func v2ComponentDefinition(ccmControl string) []byte {
	rules := []string{V2OwnerPolicy, V2TeamPolicy}
	var sw, val []any
	for i, r := range rules {
		set := fmt.Sprintf("rule_set_%d", i)
		sw = append(sw,
			map[string]any{"name": "Rule_Id", "ns": "https://konstapel.dev/ns", "value": r, "remarks": set},
			map[string]any{"name": "Rule_Description", "ns": "https://konstapel.dev/ns", "value": "Partial evidence: " + r + ".", "remarks": set})
		val = append(val,
			map[string]any{"name": "Rule_Id", "value": r, "remarks": set},
			map[string]any{"name": "Check_Id", "value": r, "remarks": set})
	}
	req := func(uuid, control, desc, rule string) map[string]any {
		return map[string]any{"uuid": uuid, "control-id": control, "description": desc,
			"props": []any{map[string]any{"name": "Rule_Id", "ns": "https://konstapel.dev/ns", "value": rule}}}
	}
	return mustJSON(map[string]any{"component-definition": map[string]any{
		"uuid":     "6b0c7c55-6c62-4f62-9d53-000000000001",
		"metadata": v2Meta("Label mappings"),
		"components": []any{
			map[string]any{"uuid": "6b0c7c55-6c62-4f62-9d53-000000000002", "type": "software", "title": "Kubernetes workloads",
				"description": "Workloads.", "props": sw,
				"control-implementations": []any{
					map[string]any{"uuid": "6b0c7c55-6c62-4f62-9d53-000000000003", "source": "custom/profile.json", "description": "Custom baseline.",
						"implemented-requirements": []any{
							req("6b0c7c55-6c62-4f62-9d53-000000000004", "lab-1", "Partial: the team label only.", V2TeamPolicy),
							req("6b0c7c55-6c62-4f62-9d53-000000000005", "lab-2", "Partial: the owner label only.", V2OwnerPolicy),
						}},
					map[string]any{"uuid": "6b0c7c55-6c62-4f62-9d53-000000000006", "source": "ccm/profile.json", "description": "CCM-shaped baseline.",
						"implemented-requirements": []any{
							req("6b0c7c55-6c62-4f62-9d53-000000000007", ccmControl, "Partial: the team label only.", V2TeamPolicy),
						}},
				}},
			map[string]any{"uuid": "6b0c7c55-6c62-4f62-9d53-000000000008", "type": "validation", "title": v2Provider,
				"description": "Checks.", "props": val},
		},
	}})
}

// V2 builds the synthetic format v2 bundle with a format v2 manifest.
func V2(o V2Options) (*bundle.Archive, error) {
	name, version := o.Name, o.Version
	if name == "" {
		name = V2Name
	}
	if version == "" {
		version = V2Version
	}
	ccmIDs := []string{"ccm-1", "ccm-2"}
	if o.SharedIDs {
		ccmIDs = []string{V2SharedControl, "lab-2"}
	}
	files := map[string][]byte{
		"LICENSE":                                 []byte("Synthetic test content.\n"),
		"content/provenance.json":                 []byte("{}\n"),
		"content/policies/team.yaml":              []byte(v2Policy(V2TeamPolicy, "team", o.TeamSchema)),
		"content/policies/owner.yaml":             []byte(v2Policy(V2OwnerPolicy, "owner", false)),
		"content/oscal/custom/catalog.json":       v2Catalog("6b0c7c55-6c62-4f62-9d53-000000000010", "Custom catalog", "lab-1", "lab-2"),
		"content/oscal/custom/profile.json":       v2Profile("6b0c7c55-6c62-4f62-9d53-000000000011", "catalog.json"),
		"content/oscal/ccm/catalog.json":          v2Catalog("6b0c7c55-6c62-4f62-9d53-000000000012", "CCM-shaped catalog", ccmIDs...),
		"content/oscal/ccm/profile.json":          v2Profile("6b0c7c55-6c62-4f62-9d53-000000000013", "catalog.json"),
		"content/oscal/component-definition.json": v2ComponentDefinition(ccmIDs[0]),
	}
	closure := []string{"content/oscal/custom/catalog.json", "content/oscal/custom/profile.json", "content/oscal/ccm/catalog.json", "content/oscal/ccm/profile.json"}
	if o.ClosureOSCALVersion != "" {
		for _, p := range closure {
			files[p] = withOSCALVersion(files[p], o.ClosureOSCALVersion)
		}
	}
	customResolved := v2Resolved("6b0c7c55-6c62-4f62-9d53-000000000020", "oscal/custom/profile.json", "lab-1", "lab-2")
	ccmResolved := v2Resolved("6b0c7c55-6c62-4f62-9d53-000000000021", "oscal/ccm/profile.json", ccmIDs...)
	if o.ClosureOSCALVersion != "" {
		customResolved = withOSCALVersion(customResolved, o.ClosureOSCALVersion)
		ccmResolved = withOSCALVersion(ccmResolved, o.ClosureOSCALVersion)
	}
	files["content/baselines/custom/resolved-catalog.json"] = customResolved
	files["content/baselines/ccm/resolved-catalog.json"] = ccmResolved
	files["content/baselines/custom/resolution.json"] = v2Record(V2Custom, "oscal/custom/profile.json", "oscal/custom/catalog.json", files, customResolved, "6b0c7c55-6c62-4f62-9d53-000000000020", "lab-1", "lab-2")
	files["content/baselines/ccm/resolution.json"] = v2Record(V2CCM, "oscal/ccm/profile.json", "oscal/ccm/catalog.json", files, ccmResolved, "6b0c7c55-6c62-4f62-9d53-000000000021", ccmIDs...)

	d := &bundle.Descriptor{
		Format: bundle.FormatV2, Name: name, Version: version,
		Source: bundle.Source{Repository: "https://git.example.com/acme/policy-bundles", Revision: strings.Repeat("a", 40)},
		Policies: []bundle.Policy{
			{Name: V2OwnerPolicy, Path: "content/policies/owner.yaml", Checks: []bundle.Check{{RuleID: V2OwnerPolicy, CheckID: V2OwnerPolicy}}},
			{Name: V2TeamPolicy, Path: "content/policies/team.yaml", Checks: []bundle.Check{{RuleID: V2TeamPolicy, CheckID: V2TeamPolicy}}},
		},
		Scope:         bundle.Scope{Workloads: []string{"Pod"}, OS: []string{"linux"}},
		Compatibility: bundle.Compatibility{Provider: bundle.EngineContract, Konstapel: "0.1.0"},
		Baselines: []bundle.Baseline{
			{Name: V2Custom, Profile: "content/oscal/custom/profile.json", Catalog: "content/baselines/custom/resolved-catalog.json",
				Resolution: "content/baselines/custom/resolution.json", Mappings: []string{"content/oscal/component-definition.json"}},
			{Name: V2CCM, Profile: "content/oscal/ccm/profile.json", Catalog: "content/baselines/ccm/resolved-catalog.json",
				Resolution: "content/baselines/ccm/resolution.json", Mappings: []string{"content/oscal/component-definition.json"}},
		},
	}
	if o.TeamSchema {
		files["content/schemas/team.json"] = []byte(`{"type":"object","additionalProperties":false,"properties":{"team":{"type":"string","default":"platform"}}}` + "\n")
		d.Policies[1].ParameterSchema = "content/schemas/team.json"
		d.ParameterContract = bundle.ParameterContractV1
	}
	roles := map[string]string{
		"LICENSE": bundle.RoleLicense, "content/provenance.json": bundle.RoleProvenance,
		"content/policies/team.yaml": bundle.RolePolicy, "content/policies/owner.yaml": bundle.RolePolicy,
		"content/schemas/team.json":         bundle.RoleSchema,
		"content/oscal/custom/catalog.json": bundle.RoleCatalog, "content/oscal/ccm/catalog.json": bundle.RoleCatalog,
		"content/oscal/custom/profile.json": bundle.RoleProfile, "content/oscal/ccm/profile.json": bundle.RoleProfile,
		"content/oscal/component-definition.json":        bundle.RoleComponentDefinition,
		"content/baselines/custom/resolved-catalog.json": bundle.RoleResolvedCatalog,
		"content/baselines/ccm/resolved-catalog.json":    bundle.RoleResolvedCatalog,
		"content/baselines/custom/resolution.json":       bundle.RoleResolution,
		"content/baselines/ccm/resolution.json":          bundle.RoleResolution,
	}
	for p, role := range roles {
		if role == bundle.RoleCatalog || role == bundle.RoleProfile || role == bundle.RoleComponentDefinition || role == bundle.RoleResolvedCatalog {
			v := "1.1.3"
			if o.ClosureOSCALVersion != "" && role != bundle.RoleComponentDefinition {
				v = o.ClosureOSCALVersion
			}
			d.OSCAL = append(d.OSCAL, bundle.OSCALDocument{Path: p, Version: v})
		}
	}
	sort.Slice(d.OSCAL, func(i, j int) bool { return d.OSCAL[i].Path < d.OSCAL[j].Path })
	if o.Mutate != nil {
		o.Mutate(files, d)
	}

	// The inventory: every file with its role, and SHA256SUMS over content/.
	var sums []string
	for p, data := range files {
		if strings.HasPrefix(p, "content/") {
			sums = append(sums, sum(data)+"  "+p+"\n")
		}
	}
	sort.Strings(sums)
	files["content/SHA256SUMS"] = []byte(strings.Join(sums, ""))
	roles["content/SHA256SUMS"] = bundle.RoleChecksums
	d.Files = nil
	for _, p := range slices.Sorted(maps.Keys(files)) {
		role, ok := roles[p]
		if !ok {
			role, ok = o.Roles[p]
		}
		if !ok {
			role = bundle.RoleTest
		}
		d.Files = append(d.Files, bundle.File{Path: p, Role: role, Size: int64(len(files[p])), SHA256: sum(files[p])})
	}
	if err := d.Validate(); err != nil {
		return nil, err
	}
	desc, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, err
	}
	files[bundle.DescriptorPath] = append(desc, '\n')
	return pack(d, files)
}

// pack writes the deterministic layer and a format v2 manifest.
func pack(d *bundle.Descriptor, files map[string][]byte) (*bundle.Archive, error) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	zw.Header = gzip.Header{OS: 255}
	tw := tar.NewWriter(zw)
	mtime := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	for _, p := range slices.Sorted(maps.Keys(files)) {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: p, Size: int64(len(files[p])), Mode: 0o644, ModTime: mtime, Format: tar.FormatPAX}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(files[p]); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	a := &bundle.Archive{Descriptor: d, Layer: buf.Bytes()}
	a.LayerDigest = "sha256:" + sum(a.Layer)
	manifest, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"artifactType":  bundle.ArtifactTypeV2,
		"config":        map[string]any{"mediaType": bundle.EmptyConfigMediaType, "digest": bundle.EmptyConfigDigest, "size": 2},
		"layers":        []any{map[string]any{"mediaType": bundle.LayerMediaType, "digest": a.LayerDigest, "size": len(a.Layer)}},
	})
	if err != nil {
		return nil, err
	}
	a.Manifest = manifest
	a.ManifestDigest = "sha256:" + sum(manifest)
	got, _, err := bundle.Unpack(a.Layer)
	if err != nil {
		return nil, err
	}
	if err := bundle.CheckManifestFormat(a.Manifest, got); err != nil {
		return nil, err
	}
	return a, nil
}
