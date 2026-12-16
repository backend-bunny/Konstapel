package trivy_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
)

// Release R of owner decision B (task 3.14): the production registry
// installs Trivy's package reader and no runtime registration. The reader
// set reads payload version 1 and evaluator version 1 and nothing else.
// The registry itself, which selection, compatibility, readiness, watches
// and the in-tree run use, does not know the contract.
//
// The packages and captures these tests read are synthetic or test-written
// fixtures. They validate the reader. They are not evidence that real
// Trivy assessments are ready.
func TestProductionInstallsOnlyTheTrivyReader(t *testing.T) {
	r := installed.Registry()
	if _, serr := r.Lookup(trivy.Contract); serr == nil || serr.Reason != provider.ReasonUnknownProvider {
		t.Fatalf("the production runtime registry resolves %s: %v", trivy.Contract, serr)
	}
	if slices.Contains(r.Contracts(), trivy.Contract) || slices.Contains(r.ReportingContracts(), trivy.Contract) {
		t.Fatalf("the production runtime registry names %s: %v %v", trivy.Contract, r.Contracts(), r.ReportingContracts())
	}
	for _, d := range r.Descriptors() {
		if d.Name == trivy.Name {
			t.Fatalf("the production runtime registry describes %s (readiness, watches, reads)", d.Contract())
		}
	}
	if err := r.CheckCapture(trivy.Contract, trivy.CaptureVersion); err == nil {
		t.Error("the production runtime registry reads Trivy captures, which only the reader set may do")
	}
	if impl, err := r.Reporting(trivy.Contract); impl != nil || err == nil {
		t.Error("the production registry installs a Trivy writer")
	}

	rs := r.Readers()
	d, serr := rs.Lookup(trivy.Contract)
	if serr != nil || !reflect.DeepEqual(d, trivy.Descriptor()) {
		t.Fatalf("the production reader set: %+v %v, want trivy.Descriptor()", d, serr)
	}
	if err := rs.CheckCapture(trivy.Contract, trivy.CaptureVersion); err != nil {
		t.Fatal(err)
	}
	if err := rs.CheckEvaluator(trivy.Contract, trivy.EvaluatorVersion); err != nil {
		t.Fatal(err)
	}
	if only, err := rs.ReportingOnly(trivy.Contract); err != nil || !only {
		t.Fatalf("reporting-only %v %v", only, err)
	}
	for _, v := range []int{0, trivy.CaptureVersion + 1} {
		if err := rs.CheckCapture(trivy.Contract, v); err == nil {
			t.Errorf("the production reader reads payload version %d", v)
		}
	}
	for _, v := range []int{0, trivy.EvaluatorVersion + 1} {
		if err := rs.CheckEvaluator(trivy.Contract, v); err == nil {
			t.Errorf("the production reader evaluates with evaluator version %d", v)
		}
	}
	if _, serr := rs.Lookup(trivy.Name + "/v2"); serr == nil {
		t.Error("the production reader set reads konstapel-trivy/v2")
	}
}

// The installed reader is trivy.PackageReader: it cannot collect, and it
// keeps the package consistency validation of task 3.13
// (provider.PackageConsistency), so no refactor of the installation can
// drop that check from production reads without this test failing. The
// end-to-end refusal is TestTrivyMaxEvidenceAgeCopiesMustAgree in
// internal/controller, which reads with the production registry.
func TestProductionTrivyReaderKeepsConsistencyAndCannotCollect(t *testing.T) {
	impl, err := installed.Registry().Readers().ReportingReader(trivy.Contract)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := impl.(trivy.PackageReader); !ok {
		t.Fatalf("the production Trivy reader is %T, want trivy.PackageReader", impl)
	}
	if _, ok := impl.(provider.PackageConsistency); !ok {
		t.Fatal("the production Trivy reader has no package consistency validation")
	}
	if _, ok := impl.(provider.Reporting); ok {
		t.Fatal("the production Trivy reader can collect")
	}
	var methods []string
	typ := reflect.TypeFor[trivy.PackageReader]()
	for i := range typ.NumMethod() {
		methods = append(methods, typ.Method(i).Name)
	}
	if want := []string{"CheckPackageConsistency", "Evaluate", "Extractor"}; !slices.Equal(methods, want) {
		t.Fatalf("trivy.PackageReader methods %v, want %v", methods, want)
	}
	// The reader is Reporting's evaluator and extractor, not a copy.
	if reflect.TypeOf(impl.Extractor(trivy.CaptureVersion)) != reflect.TypeOf(trivy.Reporting{}.Extractor(trivy.CaptureVersion)) ||
		impl.Extractor(trivy.CaptureVersion+1) != nil {
		t.Error("the reader's extractor is not Reporting's")
	}
}

// The production reader set reads the payload golden and every retained
// conformance capture exactly as a test registry with the Trivy descriptor
// does, and refuses the same captures under another payload or evaluator
// version explicitly. The production runtime registry, which the in-tree
// run reads its own captures back with, still refuses them.
func TestProductionReaderReadsTheGoldenAndConformanceCaptures(t *testing.T) {
	captures := map[string][]byte{"golden": mustRead(t, filepath.Join("testdata", "capture-v1-mixed.json"))}
	root := filepath.Join("..", "..", "..")
	cases, err := os.ReadDir(filepath.Join(root, conformanceCases))
	if err != nil {
		t.Fatal(err)
	}
	a := trivyAdapter{root: root}
	for _, c := range cases {
		if !c.IsDir() {
			continue
		}
		var tc struct {
			Input json.RawMessage `json:"input"`
		}
		if err := json.Unmarshal(mustRead(t, filepath.Join(root, conformanceCases, c.Name(), "case.json")), &tc); err != nil {
			t.Fatal(err)
		}
		retained, err := a.Retain(tc.Input)
		if err != nil {
			t.Fatalf("%s: %v", c.Name(), err)
		}
		var r struct {
			Capture json.RawMessage `json:"capture"`
		}
		if err := json.Unmarshal(retained, &r); err != nil {
			t.Fatal(err)
		}
		captures["conformance "+c.Name()] = r.Capture
	}
	if len(captures) < 4 {
		t.Fatalf("%d captures, want the golden and the three conformance cases", len(captures))
	}
	production := installed.Registry()
	readers, test := production.Readers(), trivyRegistry(t)
	for name, raw := range captures {
		t.Run(name, func(t *testing.T) {
			wh, wp, err := trivy.ReadCapture(raw, test)
			if err != nil {
				t.Fatal(err)
			}
			gh, gp, err := trivy.ReadCapture(raw, readers)
			if err != nil {
				t.Fatalf("the production reader refuses it: %v", err)
			}
			if gh != wh || !reflect.DeepEqual(gp, wp) {
				t.Fatalf("the production reader reads %s differently from a test registry", name)
			}
			doc, err := collector.ReadCapture(raw, readers)
			if err != nil {
				t.Fatal(err)
			}
			if err := doc.CheckEvaluator(readers); err != nil {
				t.Fatal(err)
			}
			if _, err := collector.ReadCapture(raw, production); !errors.Is(err, collector.ErrUnsupportedCapture) {
				t.Fatalf("the production runtime registry reads a Trivy capture: %v", err)
			}
			for what, h := range map[string]collector.CaptureHeader{
				"payload version 2":   {Version: gh.Version, Provider: gh.Provider, PayloadVersion: trivy.CaptureVersion + 1, EvaluatorVersion: gh.EvaluatorVersion},
				"evaluator version 2": {Version: gh.Version, Provider: gh.Provider, PayloadVersion: gh.PayloadVersion, EvaluatorVersion: trivy.EvaluatorVersion + 1},
				"contract v2":         {Version: gh.Version, Provider: trivy.Name + "/v2", PayloadVersion: gh.PayloadVersion, EvaluatorVersion: gh.EvaluatorVersion},
			} {
				var env struct {
					Payload json.RawMessage `json:"payload"`
				}
				if err := json.Unmarshal(raw, &env); err != nil || len(env.Payload) == 0 {
					t.Fatalf("envelope payload: %v", err)
				}
				other := envelope(t, h, env.Payload)
				doc, err := collector.ReadCapture(other, readers)
				if err == nil {
					err = doc.CheckEvaluator(readers)
				}
				if !errors.Is(err, collector.ErrUnsupportedCapture) {
					t.Errorf("%s: the production reader does not refuse it explicitly: %v", what, err)
				}
			}
		})
	}
}
