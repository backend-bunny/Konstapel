package collector

import (
	"context"
	"github.com/backend-bunny/Konstapel/internal/bundle/vendored/vendoredtest"
	"path/filepath"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/publication"
)

// The helpers below give the external tests of this directory (package
// collector_test) controller packages to validate with the storage
// backend, which imports this package and so cannot be imported here.

// ExportedPackage is a binding-scope Assessment package of a capture with
// failures, exported from the vendored content.
func ExportedPackage(t *testing.T) (string, publication.Descriptor) {
	t.Helper()
	req, d := exported(t)
	return req.Out, d
}

// NamespacePackage is a namespace-scope Assessment package of a projected
// capture.
func NamespacePackage(t *testing.T) (string, publication.Descriptor) {
	t.Helper()
	dir, d := namespacePackage(t, nil)
	if d.PackageKind != publication.KindAssessment {
		t.Fatalf("%+v", d.Diagnostic)
	}
	return dir, d
}

// NamespaceDiagnosticPackage is a namespace-scope Diagnostic package of a
// projected capture whose run content failed with failure.
func NamespaceDiagnosticPackage(t *testing.T, failure *ContentFailure) (string, publication.Descriptor) {
	t.Helper()
	dir, d := namespacePackage(t, &RunContent{Failure: failure})
	if d.PackageKind != publication.KindDiagnostic {
		t.Fatalf("not a diagnostic package: %+v", d)
	}
	return dir, d
}

// HistoricalExportedPackage is ExportedPackage for a capture recorded
// against the historical vendored tree and exported from it: its capture is
// the version 2 document.
func HistoricalExportedPackage(t *testing.T) (string, publication.Descriptor) {
	t.Helper()
	req, d := historicalExported(t)
	return req.Out, d
}

// HistoricalNamespacePackage is NamespacePackage for a capture recorded
// against the historical vendored tree: its projection is the version 2
// document.
func HistoricalNamespacePackage(t *testing.T) (string, publication.Descriptor) {
	t.Helper()
	c, _ := historicalMixedCapture(t)
	dir, d := namespacePackageOf(t, c, vendoredtest.HistoricalRoot(t, repo(t)), nil)
	if d.PackageKind != publication.KindAssessment {
		t.Fatalf("%+v", d.Diagnostic)
	}
	return dir, d
}

func namespacePackage(t *testing.T, content *RunContent) (string, publication.Descriptor) {
	t.Helper()
	c, _ := mixedCapture(t)
	return namespacePackageOf(t, c, repo(t), content)
}

func namespacePackageOf(t *testing.T, c CaptureV2, root string, content *RunContent) (string, publication.Descriptor) {
	t.Helper()
	p, err := Project(c, "uid-shop-dev")
	if err != nil {
		t.Fatal(err)
	}
	run := publication.RunRef{ClusterID: p.Cluster, BindingUID: "uid-audit-all", RunUID: "run-ns"}
	req := ExportRequest{Root: root, Out: filepath.Join(t.TempDir(), "pkg"), Run: run, BindingConfiguration: "b",
		Scope: publication.Scope{Kind: publication.ScopeNamespace, ClusterID: run.ClusterID, BindingUID: run.BindingUID,
			Request:       &publication.RequestRef{Namespace: "shop-dev", Name: "r", UID: "req-1", NamespaceUID: "uid-shop-dev"},
			NamespaceUIDs: []string{"uid-shop-dev"}, Revision: "s"},
		Capture: p, Evaluation: evaluate(t, p, nil, maxAge), Inputs: frozenInputs(p), Content: content}
	d, err := Export(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return req.Out, d
}

// FrozenPackage is a package whose capture records the closure's frozen
// evaluation inputs (Kyverno payload 3): binding scope, or namespace scope
// when namespace is set. Its reports predate the window and are
// attributable only through the recorded boundaries.
func FrozenPackage(t *testing.T, namespace bool) (string, publication.Descriptor, CaptureV3) {
	t.Helper()
	req, p := frozenRequest(t, namespace)
	d, err := Export(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if d.PackageKind != publication.KindAssessment {
		t.Fatalf("%+v", d.Diagnostic)
	}
	return req.Out, d, p
}

// ScanPackages exports one frozen capture (FrozenPackage) twice: without
// a scan disposition, as every earlier package, and with scan.
func ScanPackages(t *testing.T, namespace bool, scan *publication.ScanDisposition) (without, with string) {
	t.Helper()
	req, _ := frozenRequest(t, namespace)
	if _, err := Export(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	without = req.Out
	req.Out, req.Scan = filepath.Join(t.TempDir(), "pkg"), scan
	if _, err := Export(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	return without, req.Out
}

func frozenRequest(t *testing.T, namespace bool) (ExportRequest, CaptureV3) {
	t.Helper()
	// Payload 3 records no named baseline: the capture is recorded against
	// the historical vendored tree and exported from it.
	root := vendoredtest.HistoricalRoot(t, repo(t))
	c, _ := continuousCapture(t)
	req := exportReq(t, c, Evaluation{}, root)
	if namespace {
		m, _ := historicalMixedCapture(t)
		for i := range m.Reports {
			for _, r := range m.Reports[i]["results"].([]any) {
				r.(map[string]any)["timestamp"] = map[string]any{"seconds": float64(m.Window.Started.Add(-30 * time.Minute).Unix()), "nanos": float64(0)}
			}
		}
		p, err := Project(m, "uid-shop-dev")
		if err != nil {
			t.Fatal(err)
		}
		c = p
		run := publication.RunRef{ClusterID: p.Cluster, BindingUID: "uid-audit-all", RunUID: "run-ns"}
		req = ExportRequest{Root: root, Out: filepath.Join(t.TempDir(), "pkg"), Run: run, BindingConfiguration: "b",
			Scope: publication.Scope{Kind: publication.ScopeNamespace, ClusterID: run.ClusterID, BindingUID: run.BindingUID,
				Request:       &publication.RequestRef{Namespace: "shop-dev", Name: "r", UID: "req-1", NamespaceUID: "uid-shop-dev"},
				NamespaceUIDs: []string{"uid-shop-dev"}, Revision: "s"}}
	}
	var bs []Boundary
	for _, w := range c.Workloads {
		bs = append(bs, Boundary{WorkloadUID: w.UID, StateSHA256: w.StateSHA256, Since: c.Window.Started.Add(-time.Hour)})
	}
	in := FreezeEvaluationInputs(maxAge, bs)
	req.Capture, req.Evaluation, req.Inputs = c, evaluate(t, c, bs, maxAge), &in
	if req.Evaluation.Evidence.Attributable == 0 {
		t.Fatalf("nothing attributable: %+v", req.Evaluation.Evidence)
	}
	return req, CaptureV3{Version: CaptureV3Version, Capture: c, EvaluationInputs: in}
}

// Rehash rewrites a package's descriptor inventory after an edit.
func Rehash(t *testing.T, dir string, d publication.Descriptor) { rehash(t, dir, d) }
