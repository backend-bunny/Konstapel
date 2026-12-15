// Package intreetest writes the test-only reporting provider's in-tree
// packages (add-trivy-vulnerability-assessment tasks 3.6 and 3.7) and
// builds the test registry that reads them. It is test-only: it imports
// internal/provider/reporttest, which panics when linked into a binary,
// and no shipped binary links either. It is separate from reporttest so
// that the synthetic adapter keeps importing no Kyverno-shaped package
// (internal/provider/conformance TestHarnessHasNoKyvernoDependencies).
package intreetest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/yaml"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/coverage"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/projection"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// Synthetic in-tree packages (add-trivy-vulnerability-assessment tasks 3.6
// and 3.7). A package of the synthetic provider is written as the shared
// in-tree run (task 3.9) will write one: a version 3 capture envelope
// without a registration, a provider record of version 3 with the frozen
// inputs and the pure evaluator's results, and the stored evaluation of a
// host-built scope view, exported through collector.Export. No production
// code writes such a package; tests write them to validate the shared
// record path with a provider no production registry installs.

// InTreeRegistry is a test registry: the production Kyverno provider (the
// default) and the synthetic provider with its in-tree reporting
// implementation (Reporting).
func InTreeRegistry(t testing.TB) *provider.Registry {
	t.Helper()
	r, err := provider.New(kyverno.Contract, kyverno.Descriptor(), reporttest.Descriptor())
	if err == nil {
		r, err = r.WithReporting(map[string]provider.Reporting{reporttest.Contract: reporttest.Reporting{}})
	}
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The synthetic package's fixed scenario: two namespaces, each with one
// Deployment running one container of its own image, one check, and a
// posture report per image (team-a's passes, team-b's is violated).
const (
	PackageCluster   = "kube-system:test"
	PackageCheck     = "posture"
	PackageBinding   = "rep"
	PackageNamespace = "team-a"
)

var (
	packageClosed  = time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	packageStarted = packageClosed.Add(-5 * time.Minute)
	packageAge     = 2 * time.Hour
)

type packageWorkload struct {
	namespace, namespaceUID, uid, digest, verdict string
}

var packageWorkloads = []packageWorkload{
	{"team-a", "uid-team-a", "uid-dep-a", "sha256:" + strings.Repeat("a", 64), "Passed"},
	{"team-b", "uid-team-b", "uid-dep-b", "sha256:" + strings.Repeat("b", 64), "Violated"},
}

// PackageOptions vary the synthetic package.
type PackageOptions struct {
	// Root is the repository root: the bundle's catalog content and the
	// trusted OSCAL schemas are read from it.
	Root string
	// Namespace, when set, makes the package PackageNamespace's projection,
	// as a namespace request's run packages it.
	Namespace bool
	// Uncaptured, when set, is why the collection closed without a
	// capture: the package retains none and is a Diagnostic.
	Uncaptured string
}

// InTreePackage is a written synthetic package and what it was written
// from.
type InTreePackage struct {
	Dir     string
	Record  external.InTreeRecord
	Payload json.RawMessage
	// Frozen is the frozen copy of the bundle the package was exported
	// from, as the content cache holds it. Removing it evicts the cache.
	Frozen string
}

// WritePackage writes a synthetic in-tree package into a new directory.
func WritePackage(t testing.TB, o PackageOptions) InTreePackage {
	t.Helper()
	fail := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	i := strings.LastIndex(reporttest.CheckKind, "/")
	api, kindName := reporttest.CheckKind[:i], reporttest.CheckKind[i+1:]
	a, err := bundletest.Reporting(o.Root, bundletest.ReportingOptions{Contract: reporttest.Contract, APIVersion: api, Kind: kindName,
		Checks: []bundletest.ReportingCheck{{Name: PackageCheck}}})
	fail(err)
	d := a.Descriptor
	ref := v1alpha1.BundleReference{Name: d.Name, Digest: a.ManifestDigest}
	id := bundle.FrozenIdentity{FrozenVersion: bundle.FrozenVersion, Name: d.Name, Version: d.Version, Source: d.Source,
		Digests: bundle.Digests{Revision: d.Source.Revision, Content: d.ContentDigest(), Archive: a.LayerDigest, OCI: a.ManifestDigest}}
	frozenDir := filepath.Join(t.TempDir(), "frozen")
	f, err := bundle.WriteFrozen(frozenDir, a.Manifest, a.Layer, id)
	fail(err)
	definition, err := yaml.YAMLToJSON(f.Payload["content/checks/"+PackageCheck+".yaml"].Data)
	fail(err)

	revision := targeting.CheckRevision(targeting.CheckInput{Cluster: PackageCluster, BindingUID: "uid-rep", BindingEpoch: 1, ProfileUID: "uid-rep",
		ProfileGeneration: 1, Provider: reporttest.Contract, EvaluatorVersion: reporttest.Descriptor().EvaluatorVersion, Kind: reporttest.CheckKind, Policy: PackageCheck,
		BundleName: ref.Name, BundleDigest: ref.Digest, ConfigurationDigest: "sha256:" + strings.Repeat("e", 64)})
	enginePolicy := "konstapel-" + PackageCheck + "-0000000000000000"
	workloads := slices.Clone(packageWorkloads)
	if o.Namespace {
		workloads = workloads[:1]
	}

	inv := external.Inventory{Scope: provider.Scope{Cluster: PackageCluster, Namespaces: []provider.Namespace{}}, Subjects: []external.Subject{},
		CheckKinds: []string{reporttest.CheckKind}}
	view := collector.CaptureV2{Version: collector.CaptureV2Version, Cluster: PackageCluster, Window: collector.CaptureWindow{Started: packageStarted, Closed: packageClosed},
		MappingSHA256: ref.Digest, Stale: []targeting.StaleScope{}, Workloads: []collector.Workload{}, Reports: []assessment.Object{},
		Checks: []collector.Check{{EnginePolicy: enginePolicy, Name: PackageCheck, SHA256: assessment.Digest(string(definition))}}}
	in := reporttest.Input{MaxEvidenceAge: packageAge.String(), Checks: []string{PackageCheck}, Subjects: []reporttest.Subject{}, Reports: []reporttest.Report{}}
	evaluated := packageClosed.Add(-30 * time.Minute)
	for _, w := range packageWorkloads {
		in.Subjects = append(in.Subjects, reporttest.Subject{NamespaceUID: w.namespaceUID, WorkloadUID: w.uid, Container: "app", Image: "registry.example/app@" + w.digest})
		in.Reports = append(in.Reports, reporttest.Report{ID: "posture-" + w.namespace, Digest: w.digest, EvaluatedAt: &evaluated, Verdicts: map[string]string{PackageCheck: w.verdict}})
	}
	for _, w := range workloads {
		state := assessment.Digest(w.uid)
		inv.Scope.Namespaces = append(inv.Scope.Namespaces, provider.Namespace{Name: w.namespace, UID: w.namespaceUID})
		inv.Subjects = append(inv.Subjects, external.Subject{UID: w.uid, NamespaceUID: w.namespaceUID, Resource: "apps/v1/deployments", Name: "web",
			Revision: state, Checks: []string{PackageCheck}})
		view.Subjects = append(view.Subjects, targeting.EvidenceSubject{Cluster: PackageCluster, Namespace: w.namespace, NamespaceUID: types.UID(w.namespaceUID),
			BindingName: PackageBinding, BindingUID: "uid-rep", Revision: revision, EnginePolicy: enginePolicy, LogicalPolicy: PackageCheck,
			Mode: v1alpha1.ModeAudit, Checks: []string{}, Resources: []string{"apps/v1/deployments"}, ProfileName: "rep", ProfileUID: "uid-rep",
			ProfileGeneration: 1, BundleName: ref.Name, BundleDigest: ref.Digest, ConfigurationDigest: "sha256:" + strings.Repeat("e", 64),
			SourceDigest: "sha256:" + strings.Repeat("5", 64)})
		view.Workloads = append(view.Workloads, collector.Workload{Resource: "apps/v1/deployments", Namespace: w.namespace, NamespaceUID: w.namespaceUID,
			Name: "web", UID: w.uid, StateSHA256: state})
	}
	scope := publication.Scope{Kind: publication.ScopeBinding, ClusterID: PackageCluster, BindingUID: "uid-rep",
		Revision: "frozen-" + packageStarted.Format(time.RFC3339)}
	for _, n := range inv.Scope.Namespaces {
		scope.NamespaceUIDs = append(scope.NamespaceUIDs, n.UID)
	}
	if o.Namespace {
		w := workloads[0]
		view.Projection = &collector.Projection{Namespace: w.namespace, NamespaceUID: w.namespaceUID}
		scope.Kind = publication.ScopeNamespace
		scope.Request = &publication.RequestRef{Namespace: w.namespace, Name: "nightly", UID: "uid-request", NamespaceUID: w.namespaceUID}
	}
	view.Expected, err = collector.BuildInventory(view.Subjects, view.Checks, view.Workloads, view.MappingSHA256)
	fail(err)

	payload, err := reporttest.Payload(in)
	fail(err)
	if o.Namespace {
		payload, err = reporttest.Extractor{}.Extract(payload, projection.Scope{Name: workloads[0].namespace, UID: workloads[0].namespaceUID})
		fail(err)
	}
	rec := external.InTreeRecord{Version: external.RecordVersionInTree,
		Provider: external.InTreeProvider{Contract: reporttest.Contract, PayloadVersion: reporttest.PayloadVersion, EvaluatorVersion: reporttest.Descriptor().EvaluatorVersion,
			InventoryShape: external.InventoryShapeOf(reporttest.Descriptor().Inventory)},
		Inventory: inv, View: view, EvaluatedAt: packageClosed, Content: []external.ContentRef{{Bundle: ref.Name, ManifestDigest: ref.Digest}},
		Checks:  []external.InTreeCheck{{Kind: reporttest.CheckKind, Name: PackageCheck, Definition: definition, CheckRevision: revision}},
		Inputs:  external.InTreeInputs{MaxEvidenceAge: packageAge.String()},
		Results: []external.Result{}}
	reg := &collector.RegisteredCapture{}
	var failure *collector.ContentFailure
	if o.Uncaptured != "" {
		rec.Uncaptured = &external.Uncaptured{Reason: o.Uncaptured}
		rec.Results = external.UncapturedAssessment(inv, o.Uncaptured).Results
		failure = &collector.ContentFailure{Reason: collector.ReasonCollectionIncomplete,
			Message: fmt.Sprintf("the %s collection closed without a capture (%s)", reporttest.Contract, o.Uncaptured)}
		payload = nil
	} else {
		ev, err := reporttest.Reporting{}.Evaluate(rec.Input(payload))
		fail(err)
		as, err := external.AssessInTree(inv, packageClosed, ev)
		fail(err)
		rec.Results, rec.StaleScopes = as.Results, as.StaleScopes
		reg.Capture, err = collector.EncodeEnvelope(rec.Provider.Header(), payload)
		fail(err)
	}
	stored, err := rec.Derive()
	fail(err)
	raw, err := json.MarshalIndent(rec, "", "  ")
	fail(err)
	reg.Record = append(raw, '\n')
	if _, err := external.ReadInTreeRecord(reg.Record); err != nil {
		t.Fatalf("the synthetic record does not read back: %v", err)
	}

	dir := filepath.Join(t.TempDir(), "package")
	req := collector.ExportRequest{Root: o.Root, TrustedRoot: o.Root, Out: dir,
		Run:   publication.RunRef{ClusterID: PackageCluster, BindingUID: "uid-rep", RunUID: "uid-run"},
		Scope: scope, BindingConfiguration: "generation-1/epoch-1", Capture: view, Evaluation: stored, Registered: reg, Failure: failure,
		Content: &collector.RunContent{Desired: &ref, Members: []collector.ContentMember{{Ref: ref, Root: frozenDir, Frozen: f}}}}
	if _, err := collector.Export(context.Background(), req); err != nil {
		t.Fatalf("export: %v", err)
	}
	return InTreePackage{Dir: dir, Record: rec, Payload: payload, Frozen: frozenDir}
}

// RegistryWith is a test registry whose synthetic provider descriptor is
// changed by f, with impl as its in-tree implementation (none when nil).
func RegistryWith(t testing.TB, f func(d *provider.Descriptor), impl provider.Reporting) *provider.Registry {
	t.Helper()
	d := reporttest.Descriptor()
	f(&d)
	r, err := provider.New(kyverno.Contract, kyverno.Descriptor(), d)
	if err != nil {
		t.Fatal(err)
	}
	if impl != nil {
		if r, err = r.WithReporting(map[string]provider.Reporting{d.Contract(): impl}); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

// ReaderRegistry is a test registry that runtime-registers only the
// production Kyverno provider (the default) and installs the synthetic
// provider, its descriptor changed by f, as a package reader only
// (provider.Registry.WithReaders, owner decision B): impl's evaluator and
// extractor, and no collection, since the reader holds impl only as a
// provider.ReportingReader.
func ReaderRegistry(t testing.TB, f func(d *provider.Descriptor), impl provider.ReportingReader) *provider.Registry {
	t.Helper()
	d := reporttest.Descriptor()
	f(&d)
	r, err := provider.New(kyverno.Contract, kyverno.Descriptor())
	if err == nil {
		r, err = r.WithReaders(provider.ReaderCapability{Descriptor: d, Reader: ReaderOnly{impl}})
	}
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// ReaderOnly exposes only the package-reader methods of an in-tree
// implementation, so a reader capability built from it cannot collect.
// It keeps the implementation's package consistency validation
// (provider.PackageConsistency), which is part of reading a package.
type ReaderOnly struct{ provider.ReportingReader }

// CheckPackageConsistency implements provider.PackageConsistency with the
// wrapped reader's check, and accepts every package when the reader has
// none (its payload repeats no frozen input of the record).
func (r ReaderOnly) CheckPackageConsistency(in provider.ReportingInput) error {
	if c, ok := r.ReportingReader.(provider.PackageConsistency); ok {
		return c.CheckPackageConsistency(in)
	}
	return nil
}

// RewriteRecord edits the package's record and, so that the edit is not
// caught by the stored-evaluation check alone, its stored evaluation to
// the edited record's derivation.
func RewriteRecord(t testing.TB, dir string, f func(r *external.InTreeRecord)) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, collector.RegisteredRecordFile))
	if err != nil {
		t.Fatal(err)
	}
	var rec external.InTreeRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	f(&rec)
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	RewriteFile(t, dir, collector.RegisteredRecordFile, append(b, '\n'))
	if ev, err := rec.Derive(); err == nil {
		b, err := json.MarshalIndent(ev, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		RewriteFile(t, dir, collector.EvaluationFile, append(b, '\n'))
	}
}

// RewriteCapture replaces the package's capture with the envelope of h
// and payload.
func RewriteCapture(t testing.TB, dir string, h collector.CaptureHeader, payload []byte) {
	t.Helper()
	b, err := collector.EncodeEnvelope(h, payload)
	if err != nil {
		t.Fatal(err)
	}
	RewriteFile(t, dir, collector.CaptureFile, b)
	rebindCoverage(t, dir, b)
}

// rebindCoverage keeps a package's coverage report bound to the rewritten
// capture: it records the capture's new digest as the report's source and
// re-renders both files, so a test of another check is not stopped by the
// coverage source check. A package without coverage is unchanged.
func rebindCoverage(t testing.TB, dir string, capture []byte) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, coverage.JSONFile))
	if err != nil {
		return
	}
	r, err := coverage.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(capture)
	for i := range r.Sources {
		if r.Sources[i].Path == collector.CaptureFile {
			r.Sources[i].SHA256 = hex.EncodeToString(sum[:])
		}
	}
	f, err := coverage.Render(r)
	if err != nil {
		t.Fatal(err)
	}
	RewriteFile(t, dir, coverage.JSONFile, f.JSON)
	RewriteFile(t, dir, coverage.TextFile, f.Text)
}

// RebindCoverage records the current digest of every file that a package's
// coverage report names as a source and re-renders both coverage files, so a
// test that edits such a file (for example evaluation.json) reaches the check
// it targets instead of the coverage source check. A package without
// coverage is unchanged.
func RebindCoverage(t testing.TB, dir string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, coverage.JSONFile))
	if err != nil {
		return
	}
	r, err := coverage.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	for i := range r.Sources {
		b, err := os.ReadFile(filepath.Join(dir, r.Sources[i].Path))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		r.Sources[i].SHA256 = hex.EncodeToString(sum[:])
	}
	f, err := coverage.Render(r)
	if err != nil {
		t.Fatal(err)
	}
	RewriteFile(t, dir, coverage.JSONFile, f.JSON)
	RewriteFile(t, dir, coverage.TextFile, f.Text)
}

// RewriteFile replaces a package file and its descriptor entry (size and
// digest), so a test changes what the package says without breaking its
// file inventory.
func RewriteFile(t testing.TB, dir, name string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, publication.DescriptorFile)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	files, _ := d["files"].([]any)
	found := false
	for _, f := range files {
		if e := f.(map[string]any); e["path"] == name {
			sum := sha256.Sum256(raw)
			e["sha256"], e["size"], found = hex.EncodeToString(sum[:]), len(raw), true
		}
	}
	if !found {
		t.Fatalf("%s is not inventoried", name)
	}
	out, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
}
