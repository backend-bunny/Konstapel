package controller

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest/intreetest"
	"github.com/backend-bunny/Konstapel/internal/s3store"
)

// Trivy's conformance declaration for payload version 1 states no
// attributable outcome (owner decisions O1 and O4, 2026-12-15). It holds
// only while no stored version 1 package can carry a proven evaluation
// time. A package whose capture payload or provider record states one,
// beside the members their formats define, is refused by storage
// validation and by offline replay, with the runtime registration and with
// the reader capability alone (task 3.12), for binding and namespace
// packages. The test-only proven-time path of the evaluator has no input
// in a package (trivy's TestProductionPassesNoEvaluationTimeProof and
// TestPayloadVersion1CarriesNoEvaluationTimeProof).
func TestTrivyPackageCarriesNoEvaluationTimeProof(t *testing.T) {
	run := trivyRunRegistry(t, nil)
	binding, namespace := trivyBindingAndNamespacePackages(t, run)
	const proven = "2026-12-15T10:00:00Z"
	edits := map[string]func(t *testing.T, dir string){
		"payload proof member": func(t *testing.T, dir string) {
			editTrivyPayload(t, dir, run, func(o map[string]any) { o["provenEvaluationTime"] = proven })
		},
		"report scan time known": func(t *testing.T, dir string) {
			editTrivyPayload(t, dir, run, func(o map[string]any) {
				for _, r := range o["reports"].([]any) {
					pv := r.(map[string]any)["provenance"].(map[string]any)
					pv["scanTime"] = map[string]any{"state": "Known", "reason": "", "time": proven}
				}
			})
		},
		"report provenance proof member": func(t *testing.T, dir string) {
			editTrivyPayload(t, dir, run, func(o map[string]any) {
				for _, r := range o["reports"].([]any) {
					r.(map[string]any)["provenance"].(map[string]any)["provenEvaluationTime"] = proven
				}
			})
		},
		"record proof member": func(t *testing.T, dir string) {
			editTrivyRecordJSON(t, dir, func(o map[string]any) { o["evaluationTimeProof"] = proven })
		},
		"record inputs proof member": func(t *testing.T, dir string) {
			editTrivyRecordJSON(t, dir, func(o map[string]any) {
				o["inputs"].(map[string]any)["provenEvaluationTime"] = proven
			})
		},
	}
	for regName, reg := range map[string]*provider.Registry{"runtime": run, "reader": trivyReaderRegistry(t)} {
		for kind, src := range map[string]string{"binding": binding, "namespace": namespace} {
			t.Run(regName+"/"+kind, func(t *testing.T) {
				if _, err := s3store.ValidatePackageWith(src, reg); err != nil {
					t.Fatalf("the unchanged package: %v", err)
				}
				if _, err := c2p.ReplayPackageWith(src, reg); err != nil {
					t.Fatalf("the unchanged package replays: %v", err)
				}
				_, payload := trivyCaptureOf(t, src, run)
				if p := trivyPayloadOf(t, payload); len(p.Reports) == 0 {
					t.Fatal("the package retains no report; the report edits would change nothing")
				}
				for name, edit := range edits {
					t.Run(name, func(t *testing.T) {
						dir := filepath.Join(t.TempDir(), "pkg")
						copyTree(t, src, dir)
						edit(t, dir)
						// Refused for the proof itself: the strict decoders
						// know no member that carries one.
						if _, err := s3store.ValidatePackageWith(dir, reg); err == nil || !strings.Contains(err.Error(), "unknown field") {
							t.Errorf("storage validation: %v", err)
						}
						if rp, err := c2p.ReplayPackageWith(dir, reg); err == nil || !strings.Contains(err.Error(), "unknown field") {
							t.Errorf("replay: %s %v", rp.Status, err)
						}
					})
				}
			})
		}
	}
}

// editTrivyPayload rewrites the package's capture payload as JSON,
// keeping its file inventory consistent.
func editTrivyPayload(t *testing.T, dir string, reg *provider.Registry, f func(map[string]any)) {
	t.Helper()
	h, payload := trivyCaptureOf(t, dir, reg)
	var o map[string]any
	if err := json.Unmarshal(payload, &o); err != nil {
		t.Fatal(err)
	}
	f(o)
	b, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	intreetest.RewriteCapture(t, dir, h, b)
}

// editTrivyRecordJSON rewrites the package's provider record as JSON,
// keeping its file inventory consistent.
func editTrivyRecordJSON(t *testing.T, dir string, f func(map[string]any)) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, collector.RegisteredRecordFile))
	if err != nil {
		t.Fatal(err)
	}
	var o map[string]any
	if err := json.Unmarshal(raw, &o); err != nil {
		t.Fatal(err)
	}
	f(o)
	b, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	intreetest.RewriteFile(t, dir, collector.RegisteredRecordFile, b)
}
