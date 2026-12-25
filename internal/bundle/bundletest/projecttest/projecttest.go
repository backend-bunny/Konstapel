// Package projecttest builds a synthetic project build: the payload that
// "konstapel bundle build" writes for a bundle project
// (enable-independent-bundle-authoring task 5.2), with its build record and
// fixture result, built without Git, Kyverno or the OSCAL resolver. It is
// the synthetic V2 bundle of package bundletest without
// content/provenance.json and with the fixture files, the fixture result
// and the build record, all consistent with the payload
// (buildrecord.Check). For tests of the provenance rules of a project
// build (task 5.5). It is separate from bundletest because buildrecord
// imports baselinecheck, whose in-package tests import bundletest. Only
// tests import it.
package projecttest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/buildrecord"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
)

const (
	// ProjectPath is the default project directory in the repository.
	ProjectPath = "policies/acme-labels"
	// ProjectKonstapel and ProjectKyverno are the recorded tool versions.
	ProjectKonstapel = "0.7.0-test"
	ProjectKyverno   = "1.19.2"
)

// ProjectDefinition is the synthetic bundle.yaml whose digest the build
// record and the fixture result name. The payload does not contain it.
var ProjectDefinition = []byte("format: " + bundle.ProjectFormatV1 + "\nname: " + bundletest.V2Name + "\n")

// ProjectOptions adjust the synthetic project build.
type ProjectOptions struct {
	// Path is the project directory in the repository, "." for the top
	// (default ProjectPath).
	Path string
	// Mutate, when set, changes the payload files, the build record and the
	// fixture result after they are made consistent and before the
	// inventory is computed, so a test can build an inconsistent payload.
	Mutate func(files map[string][]byte, rec *buildrecord.Record, res *buildrecord.Result)
}

// Project builds the synthetic project build with a format v2 manifest.
func Project(o ProjectOptions) (*bundle.Archive, error) {
	path := o.Path
	if path == "" {
		path = ProjectPath
	}
	var buildErr error
	a, err := bundletest.V2(bundletest.V2Options{
		Roles: map[string]string{buildrecord.RecordPath: bundle.RoleProvenance},
		Mutate: func(files map[string][]byte, d *bundle.Descriptor) {
			delete(files, "content/provenance.json")
			for _, p := range []string{bundletest.V2OwnerPolicy, bundletest.V2TeamPolicy} {
				dir := "content/" + buildrecord.TestsDir + "/" + p + "/"
				files[dir+"tests.yaml"] = []byte("format: " + bundle.TestsFormatV1 + "\nconfigurations:\n  - name: default\n    pass: [pass.yaml]\n    fail: [fail.yaml]\n")
				files[dir+"pass.yaml"] = []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: pass\n  labels: {" + strings.TrimPrefix(strings.TrimSuffix(p, "-label"), "require-") + ": x}\n")
				files[dir+"fail.yaml"] = []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: fail\n")
			}
			rec := &buildrecord.Record{Format: bundle.BuildFormatV1}
			rec.Bundle.Name, rec.Bundle.Version = d.Name, d.Version
			rec.Source = buildrecord.RecordSource{Repository: d.Source.Repository, Revision: d.Source.Revision, Path: path,
				Time: "2026-12-21T00:00:00Z", Definition: sum(ProjectDefinition)}
			rec.Tools.Konstapel, rec.Tools.Kyverno = ProjectKonstapel, ProjectKyverno
			rec.Tools.Resolver.Name, rec.Tools.Resolver.Version, rec.Tools.Resolver.Library = "oscal-cli", "3.2.0", "7.2.0"

			res := &buildrecord.Result{Format: bundle.TestResultFormatV1, ParameterContract: bundle.ParameterContractV1, Kyverno: ProjectKyverno, Passed: true}
			res.Bundle.Name, res.Bundle.Version = d.Name, d.Version
			res.Inputs = []buildrecord.Input{{Path: bundle.ProjectFile, SHA256: sum(ProjectDefinition)}}
			for _, p := range slices.Sorted(maps.Keys(files)) {
				rel, ok := strings.CutPrefix(p, "content/")
				if ok && (strings.HasPrefix(rel, "policies/") || strings.HasPrefix(rel, "schemas/") || strings.HasPrefix(rel, buildrecord.TestsDir+"/")) {
					res.Inputs = append(res.Inputs, buildrecord.Input{Path: rel, SHA256: sum(files[p])})
				}
			}
			slices.SortFunc(res.Inputs, func(a, b buildrecord.Input) int { return strings.Compare(a.Path, b.Path) })
			for _, pol := range d.Policies {
				c := pol.Checks[0]
				dir := buildrecord.TestsDir + "/" + pol.Name + "/"
				res.Policies = append(res.Policies, buildrecord.PolicyResult{Name: pol.Name, RuleID: c.RuleID, CheckID: c.CheckID, Source: sum(files[pol.Path]),
					Configurations: []buildrecord.ConfigurationResult{{Name: "default", Policy: "konstapel-" + pol.Name, Rendered: sum([]byte(pol.Name)),
						Cases: []buildrecord.CaseResult{
							{File: dir + "pass.yaml", Resource: "Pod/default/pass", Expected: "pass", Result: "pass"},
							{File: dir + "fail.yaml", Resource: "Pod/default/fail", Expected: "fail", Result: "fail"},
						}}}})
			}
			if o.Mutate != nil {
				o.Mutate(files, rec, res)
			}
			recBytes, err := rec.Encode()
			if err != nil {
				buildErr = err
				return
			}
			resBytes, err := res.Encode()
			if err != nil {
				buildErr = err
				return
			}
			files[buildrecord.RecordPath], files[buildrecord.ResultPath] = recBytes, resBytes
		},
	})
	if buildErr != nil {
		return nil, buildErr
	}
	return a, err
}

// ProjectProvenance is the provenance predicate of the project form for the
// project build a (docs/policy-bundles.md, "Bundle provenance v1"), written
// field by field from the documented contract and the payload's build
// record and fixture result, with the builder record of builder.
func ProjectProvenance(a *bundle.Archive, builder string) ([]byte, error) {
	d, payload, err := bundle.Unpack(a.Layer)
	if err != nil {
		return nil, err
	}
	rec, res, err := buildrecord.Check(d, payload)
	if err != nil {
		return nil, err
	}
	shas := map[string]string{}
	for _, f := range d.Files {
		shas[f.Path] = f.SHA256
	}
	repo, commit := d.Source.Repository, d.Source.Revision
	deps := []any{
		map[string]any{"name": "source", "uri": "git+" + repo, "digest": map[string]string{"gitCommit": commit}},
		map[string]any{"name": "bundle-definition", "uri": "git+" + repo + "@" + commit + "#" + rec.DefinitionPath(), "digest": map[string]string{"sha256": rec.Source.Definition}},
		map[string]any{"name": "bundle-content", "uri": "bundle-content:" + d.Name + "@" + d.Version, "digest": map[string]string{"sha256": strings.TrimPrefix(d.ContentDigest(), "sha256:")}},
	}
	for _, p := range res.TestFiles() {
		if shas[p] == "" {
			return nil, fmt.Errorf("test file %s is not in the payload", p)
		}
		deps = append(deps, map[string]any{"name": "test", "uri": "bundle-file:" + p, "digest": map[string]string{"sha256": shas[p]}})
	}
	for _, uri := range rec.ToolURIs() {
		deps = append(deps, map[string]any{"name": "tool", "uri": uri})
	}
	return json.Marshal(map[string]any{
		"buildDefinition": map[string]any{
			"buildType": "https://github.com/backend-bunny/Konstapel/blob/main/docs/policy-bundles.md#bundle-provenance-v1",
			"externalParameters": map[string]any{
				"bundle":     map[string]string{"name": d.Name, "version": d.Version},
				"source":     map[string]string{"repository": repo, "commit": commit},
				"definition": map[string]string{"format": bundle.ProjectFormatV1, "path": rec.DefinitionPath()},
			},
			"internalParameters":   map[string]any{"builder": map[string]string{"revision": rec.Tools.Konstapel}},
			"resolvedDependencies": deps,
		},
		"runDetails": map[string]any{"builder": map[string]string{"id": builder}},
	})
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
