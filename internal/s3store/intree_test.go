package s3store_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/projection"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest/intreetest"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/s3store"
)

// Record validation of provider record version 3, an in-tree
// reporting-only provider's package (add-trivy-vulnerability-assessment
// task 3.7, design Decision 5), with the test-only provider in a test
// registry. Registered packages (versions 1 and 2) keep their checks
// (internal/controller TestRegisteredReadersAreUnchanged and the existing
// registered-package tests), and Kyverno packages keep theirs.

func writeInTree(t *testing.T, o intreetest.PackageOptions) intreetest.InTreePackage {
	t.Helper()
	o.Root = "../.."
	return intreetest.WritePackage(t, o)
}

func inTreeKinds() map[string]intreetest.PackageOptions {
	return map[string]intreetest.PackageOptions{
		"binding":                       {},
		"namespace":                     {Namespace: true},
		"binding without a capture":     {Uncaptured: "Deadline"},
		"namespace without a capture":   {Namespace: true, Uncaptured: "Deadline"},
		"binding of an empty inventory": {Uncaptured: external.ReasonNoSubjects},
	}
}

func TestInTreePackagesValidate(t *testing.T) {
	reg := intreetest.InTreeRegistry(t)
	for name, o := range inTreeKinds() {
		t.Run(name, func(t *testing.T) {
			p := writeInTree(t, o)
			d, err := s3store.ValidatePackageWith(p.Dir, reg)
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case o.Uncaptured == "" && (d.PackageKind != publication.KindAssessment || d.Evidence.Attributable != d.Evidence.Expected):
				t.Fatalf("a captured package: %s %+v", d.PackageKind, d.Evidence)
			case o.Uncaptured != "" && (d.PackageKind != publication.KindDiagnostic || d.Evidence.Attributable != 0):
				t.Fatalf("an uncaptured package: %s %+v", d.PackageKind, d.Evidence)
			case o.Namespace && (d.Scope.Kind != publication.ScopeNamespace || d.Evidence.Expected != 1):
				t.Fatalf("a namespace package: %+v %+v", d.Scope, d.Evidence)
			case !o.Namespace && o.Uncaptured == "" && (d.Evidence.Expected != 2 || d.Outcomes.Pass != 1 || d.Outcomes.Fail != 1):
				t.Fatalf("the binding package: %+v %+v", d.Evidence, d.Outcomes)
			}
			if o.Namespace {
				for _, f := range []string{collector.CaptureFile, collector.RegisteredRecordFile, collector.EvaluationFile} {
					raw, _ := os.ReadFile(filepath.Join(p.Dir, f))
					for _, leak := range []string{"uid-team-b", "uid-dep-b", "team-b", strings.Repeat("b", 64)} {
						if bytes.Contains(raw, []byte(leak)) {
							t.Errorf("%s discloses %q", f, leak)
						}
					}
				}
			}
		})
	}
}

// A reader capability installed without a runtime registration (owner
// decision B, task 3.12) validates every kind of package exactly as the
// runtime registration does, and refuses a payload, evaluator or contract
// version it does not read, explicitly.
func TestReaderOnlyInstallationValidatesInTreePackages(t *testing.T) {
	keep := func(*provider.Descriptor) {}
	runtime, reader := intreetest.InTreeRegistry(t), intreetest.ReaderRegistry(t, keep, reporttest.Reporting{})
	if got := reader.ReportingContracts(); len(got) != 0 {
		t.Fatalf("the reader-only registry writes %v", got)
	}
	for name, o := range inTreeKinds() {
		t.Run(name, func(t *testing.T) {
			p := writeInTree(t, o)
			want, err := s3store.ValidatePackageWith(p.Dir, runtime)
			if err != nil {
				t.Fatal(err)
			}
			got, err := s3store.ValidatePackageWith(p.Dir, reader)
			if err != nil {
				t.Fatalf("the reader capability does not validate the package: %v", err)
			}
			if a, b := mustJSON(t, got), mustJSON(t, want); !bytes.Equal(a, b) {
				t.Fatalf("descriptor %s, runtime %s", a, b)
			}
			for refusal, tc := range map[string]struct {
				reg  *provider.Registry
				want string
			}{
				"another contract version":  {intreetest.ReaderRegistry(t, func(d *provider.Descriptor) { d.Version = 2 }, reporttest.Reporting{}), "is not installed; this build installs konstapel-reporttest/v2"},
				"another payload version":   {intreetest.ReaderRegistry(t, func(d *provider.Descriptor) { d.Capture = provider.CaptureCompatibility{Write: 2, Read: []int{2}} }, reporttest.Reporting{}), "reads capture versions [2], not 1"},
				"another evaluator version": {intreetest.ReaderRegistry(t, func(d *provider.Descriptor) { d.EvaluatorVersion = 2 }, reporttest.Reporting{}), "evaluates with evaluator version 2, not 1"},
			} {
				if _, err := s3store.ValidatePackageWith(p.Dir, tc.reg); !errors.Is(err, collector.ErrUnsupportedCapture) || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("%s: %v, want %q", refusal, err, tc.want)
				}
			}
		})
	}
}

// The production registry installs no test-only provider (its only
// in-tree reporting-only reader is Trivy's, task 3.14), so it refuses
// every test-only provider's package as an unsupported
// provider, captured or not.
func TestProductionRefusesTestOnlyInTreePackages(t *testing.T) {
	for name, o := range inTreeKinds() {
		t.Run(name, func(t *testing.T) {
			p := writeInTree(t, o)
			_, err := s3store.ValidatePackage(p.Dir)
			if !errors.Is(err, collector.ErrUnsupportedCapture) || !strings.Contains(err.Error(), "is not installed") {
				t.Fatalf("got %v, want the test-only contract refused as not installed", err)
			}
		})
	}
}

// Installed providers that do not read the package as recorded refuse it:
// nothing falls back to another provider, version, shape or evaluator.
func TestInTreePackagesRequireTheInstalledProvider(t *testing.T) {
	keep := func(*provider.Descriptor) {}
	cases := map[string]struct {
		reg  *provider.Registry
		want string
	}{
		"Kyverno only":             {intreetest.RegistryWith(t, func(d *provider.Descriptor) { d.Name, d.Checks[0].Kind = "konstapel-other", "x.konstapel.io/v1/Other" }, nil), "is not installed"},
		"another contract version": {intreetest.RegistryWith(t, func(d *provider.Descriptor) { d.Version = 2 }, nil), "is not installed; this build installs konstapel-reporttest/v2"},
		"another payload version": {intreetest.RegistryWith(t, func(d *provider.Descriptor) { d.Capture = provider.CaptureCompatibility{Write: 2, Read: []int{2}} }, reporttest.Reporting{}),
			"reads capture versions [2], not 1"},
		"another evaluator version": {intreetest.RegistryWith(t, func(d *provider.Descriptor) { d.EvaluatorVersion = 2 }, reporttest.Reporting{}),
			"evaluates with evaluator version 2, not 1"},
		"the container inventory shape": {intreetest.RegistryWith(t, func(d *provider.Descriptor) { d.Inventory = provider.InventoryContainers }, reporttest.Reporting{}),
			"inventory shape is Containers, not the recorded Workloads"},
		"a delivering provider": {intreetest.RegistryWith(t, func(d *provider.Descriptor) {
			d.Checks = append(d.Checks, provider.CheckKind{Kind: "reporttest.konstapel.io/v1/Engine", Delivery: true,
				Modes: []v1alpha1.EnforcementMode{v1alpha1.ModeAudit}, Parameters: provider.ParameterContract{Source: provider.ParametersNone}})
		}, nil), "not reporting-only"},
		"another check kind": {intreetest.RegistryWith(t, func(d *provider.Descriptor) { d.Checks[0].Kind = "reporttest.konstapel.io/v1/Other" }, reporttest.Reporting{}),
			"which the installed provider does not evaluate"},
		"no in-tree implementation": {intreetest.RegistryWith(t, keep, nil), provider.ErrNoReporting.Error()},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			kinds := []intreetest.PackageOptions{{}, {Namespace: true}}
			if name != "no in-tree implementation" {
				// A package without a capture evaluates nothing, but its
				// provider identity is checked all the same.
				kinds = append(kinds, intreetest.PackageOptions{Uncaptured: "Deadline"})
			}
			for _, o := range kinds {
				p := writeInTree(t, o)
				_, err := s3store.ValidatePackageWith(p.Dir, tc.reg)
				if !errors.Is(err, collector.ErrUnsupportedCapture) && !errors.Is(err, provider.ErrNoReporting) || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("%+v: got %v, want %q", o, err, tc.want)
				}
			}
		})
	}
}

// Each identity or version mismatch between the capture header, the
// record's provider identity and the installed descriptor is refused, and
// so is a package whose stored evaluation the installed evaluator does not
// recompute from the package alone.
func TestInTreePackageMismatchesAreRefused(t *testing.T) {
	reg := intreetest.InTreeRegistry(t)
	// A registry reading payload versions 1 and 2, so a header and record
	// that disagree on the payload version are both readable.
	both := intreetest.RegistryWith(t, func(d *provider.Descriptor) { d.Capture.Read = []int{1, 2} }, reporttest.Reporting{})
	cases := map[string]struct {
		reg  *provider.Registry
		edit func(t *testing.T, p intreetest.InTreePackage)
		want error
		text string
	}{
		"a capture header of another payload version": {both, func(t *testing.T, p intreetest.InTreePackage) {
			h := p.Record.Provider.Header()
			h.PayloadVersion = 2
			intreetest.RewriteCapture(t, p.Dir, h, p.Payload)
		}, collector.ErrUnsupportedCapture, "is not the provider record's"},
		"a record of another payload version": {both, func(t *testing.T, p intreetest.InTreePackage) {
			intreetest.RewriteRecord(t, p.Dir, func(r *external.InTreeRecord) { r.Provider.PayloadVersion = 2 })
		}, collector.ErrUnsupportedCapture, "is not the provider record's"},
		"a record of another evaluator version": {reg, func(t *testing.T, p intreetest.InTreePackage) {
			intreetest.RewriteRecord(t, p.Dir, func(r *external.InTreeRecord) { r.Provider.EvaluatorVersion = 2 })
		}, collector.ErrUnsupportedCapture, "evaluator version 1, not 2"},
		"a capture header of another evaluator version": {reg, func(t *testing.T, p intreetest.InTreePackage) {
			h := p.Record.Provider.Header()
			h.EvaluatorVersion = 2
			intreetest.RewriteCapture(t, p.Dir, h, p.Payload)
		}, collector.ErrUnsupportedCapture, "is not the provider record's"},
		"a record of another contract": {reg, func(t *testing.T, p intreetest.InTreePackage) {
			intreetest.RewriteRecord(t, p.Dir, func(r *external.InTreeRecord) { r.Provider.Contract = "konstapel-reporttest/v2" })
		}, collector.ErrUnsupportedCapture, "is not installed"},
		"a capture of another contract": {intreetest.RegistryWith(t, func(d *provider.Descriptor) {}, reporttest.Reporting{}), func(t *testing.T, p intreetest.InTreePackage) {
			h := p.Record.Provider.Header()
			h.Provider = kyverno.Contract
			intreetest.RewriteCapture(t, p.Dir, h, p.Payload)
		}, collector.ErrUnsupportedCapture, ""},
		"a record of the container inventory shape": {reg, func(t *testing.T, p intreetest.InTreePackage) {
			intreetest.RewriteRecord(t, p.Dir, func(r *external.InTreeRecord) {
				r.Provider.InventoryShape, r.Provider.ContainerInventoryVersion = external.InventoryShapeContainers, collector.ContainerInventoryVersion
				r.Containers = json.RawMessage(`{"version":2,"uses":[],"unattributed":[]}`)
			})
		}, collector.ErrUnsupportedCapture, "inventory shape is Workloads, not the recorded Containers"},
		"a capture with a registration": {reg, func(t *testing.T, p intreetest.InTreePackage) {
			h := p.Record.Provider.Header()
			h.Registration = &collector.CaptureRegistration{Name: "example", UID: "u", Revision: 1, ReleaseDigest: "sha256:" + strings.Repeat("1", 64),
				Protocol: "konstapel.provider.v1", ProtocolRevision: 1}
			intreetest.RewriteCapture(t, p.Dir, h, p.Payload)
		}, external.ErrRemoteIdentity, ""},
		"a record with a registration": {reg, func(t *testing.T, p intreetest.InTreePackage) {
			raw, _ := os.ReadFile(filepath.Join(p.Dir, collector.RegisteredRecordFile))
			raw = bytes.Replace(raw, []byte(`"version": 3,`), []byte(`"version": 3, "registration": {"registration": "example"},`), 1)
			intreetest.RewriteFile(t, p.Dir, collector.RegisteredRecordFile, raw)
		}, external.ErrRemoteIdentity, ""},
		"a recorded result the evaluator does not give": {reg, func(t *testing.T, p intreetest.InTreePackage) {
			intreetest.RewriteRecord(t, p.Dir, func(r *external.InTreeRecord) { r.Results[0].Outcome, r.Results[0].Raw = "fail", "Violated" })
		}, nil, "the installed evaluator's results are not the provider record's results"},
		"a payload the record's results do not come from": {reg, func(t *testing.T, p intreetest.InTreePackage) {
			intreetest.RewriteCapture(t, p.Dir, p.Record.Provider.Header(), bytes.Replace(p.Payload, []byte(`"Passed"`), []byte(`"Violated"`), 1))
		}, nil, "the installed evaluator's results are not the provider record's results"},
		"a recorded maxEvidenceAge the evaluation did not use": {reg, func(t *testing.T, p intreetest.InTreePackage) {
			intreetest.RewriteRecord(t, p.Dir, func(r *external.InTreeRecord) { r.Inputs.MaxEvidenceAge = "1h0m0s" })
		}, nil, "is not the frozen 1h0m0s"},
		"a stored evaluation that is not the record's": {reg, func(t *testing.T, p intreetest.InTreePackage) {
			raw, _ := os.ReadFile(filepath.Join(p.Dir, collector.EvaluationFile))
			intreetest.RewriteFile(t, p.Dir, collector.EvaluationFile, bytes.Replace(raw, []byte(`"raw": "Passed"`), []byte(`"raw": "Passing"`), 1))
		}, nil, "is not the evaluation of the provider record's results"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			p := writeInTree(t, intreetest.PackageOptions{})
			tc.edit(t, p)
			_, err := s3store.ValidatePackageWith(p.Dir, tc.reg)
			if err == nil || tc.want != nil && !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("got %v, want %v %q", err, tc.want, tc.text)
			}
		})
	}
}

// Packages without a capture follow the uncaptured rules every record
// version shares.
func TestInTreeUncapturedPackagesFollowTheSharedRules(t *testing.T) {
	reg := intreetest.InTreeRegistry(t)
	p := writeInTree(t, intreetest.PackageOptions{})
	intreetest.RewriteRecord(t, p.Dir, func(r *external.InTreeRecord) {
		r.Uncaptured, r.Results, r.StaleScopes = &external.Uncaptured{Reason: "Deadline"}, external.UncapturedAssessment(r.Inventory, "Deadline").Results, 0
	})
	_, err := s3store.ValidatePackageWith(p.Dir, reg)
	if err == nil || !strings.Contains(err.Error(), "an in-tree package without a capture must retain none and be a Diagnostic") {
		t.Fatalf("an uncaptured Assessment retaining a capture: %v", err)
	}
}

// otherExtractor is the synthetic implementation with another namespace
// extractor, or none.
type otherExtractor struct {
	reporttest.Reporting
	x projection.Extractor
}

func (o otherExtractor) Extractor(int) projection.Extractor { return o.x }

// leakyExtractor reads back no namespace for anything: every item has
// unknown scope.
type leakyExtractor struct{ reporttest.Extractor }

func (leakyExtractor) Disclosures(raw json.RawMessage) ([]projection.Disclosure, error) {
	return []projection.Disclosure{{Item: "payload"}}, nil
}

// A namespace package discloses only its namespace, read back by the
// provider's namespace extractor: a sibling namespace's subject or
// evidence in the capture, a scope or container inventory naming another
// namespace, and a provider without an extractor are refused.
func TestInTreeNamespacePackagesDiscloseOnlyTheirNamespace(t *testing.T) {
	reg := intreetest.InTreeRegistry(t)
	var full reporttest.Input
	if err := json.Unmarshal(writeInTree(t, intreetest.PackageOptions{}).Payload, &full); err != nil {
		t.Fatal(err)
	}
	payload := func(f func(in *reporttest.Input)) []byte {
		var in reporttest.Input
		_ = json.Unmarshal(mustJSON(t, full), &in)
		in.Subjects = in.Subjects[:1]
		in.Reports = in.Reports[:1]
		f(&in)
		b, err := reporttest.Payload(in)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	cases := map[string]struct {
		reg  *provider.Registry
		edit func(t *testing.T, p intreetest.InTreePackage)
		want error
	}{
		"a sibling namespace's subject": {reg, func(t *testing.T, p intreetest.InTreePackage) {
			intreetest.RewriteCapture(t, p.Dir, p.Record.Provider.Header(), payload(func(in *reporttest.Input) { in.Subjects = full.Subjects }))
		}, projection.ErrDisclosure},
		"a sibling namespace's report": {reg, func(t *testing.T, p intreetest.InTreePackage) {
			intreetest.RewriteCapture(t, p.Dir, p.Record.Provider.Header(), payload(func(in *reporttest.Input) { in.Reports = full.Reports }))
		}, projection.ErrDisclosure},
		"an extractor that cannot attribute": {mustReporting(t, otherExtractor{x: leakyExtractor{}}), func(*testing.T, intreetest.InTreePackage) {},
			projection.ErrDisclosure},
		"no extractor": {mustReporting(t, otherExtractor{}), func(*testing.T, intreetest.InTreePackage) {}, collector.ErrNamespaceProjection},
		"a scope with another namespace": {reg, func(t *testing.T, p intreetest.InTreePackage) {
			intreetest.RewriteRecord(t, p.Dir, func(r *external.InTreeRecord) {
				r.Inventory.Scope.Namespaces = append(r.Inventory.Scope.Namespaces, provider.Namespace{Name: "team-b", UID: "uid-team-b"})
			})
		}, nil},
		"withheld items": {reg, func(t *testing.T, p intreetest.InTreePackage) {
			intreetest.RewriteRecord(t, p.Dir, func(r *external.InTreeRecord) { r.Withheld = 1 })
		}, nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			p := writeInTree(t, intreetest.PackageOptions{Namespace: true})
			tc.edit(t, p)
			_, err := s3store.ValidatePackageWith(p.Dir, tc.reg)
			if err == nil || !strings.Contains(err.Error(), "namespace scope") || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want a namespace refusal %v", err, tc.want)
			}
		})
	}
}

func mustReporting(t *testing.T, impl provider.Reporting) *provider.Registry {
	t.Helper()
	r, err := provider.New(kyverno.Contract, kyverno.Descriptor(), reporttest.Descriptor())
	if err == nil {
		r, err = r.WithReporting(map[string]provider.Reporting{reporttest.Contract: impl})
	}
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Record versions other than 1, 2 and 3 are refused by storage validation,
// whatever else the package holds (task 3.10, Decision 5). A version 3
// record that names a version 1 or 2 is not read as a registered record
// either: the record is decoded as version 3 or refused.
func TestUnknownRecordVersionsAreRefused(t *testing.T) {
	reg := intreetest.InTreeRegistry(t)
	for name, version := range map[string]any{"0": 0, "4": 4, "negative": -1, "a string": "3", "absent": nil} {
		t.Run(name, func(t *testing.T) {
			p := writeInTree(t, intreetest.PackageOptions{})
			raw, err := os.ReadFile(filepath.Join(p.Dir, collector.RegisteredRecordFile))
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			if version == nil {
				delete(m, "version")
			} else {
				m["version"] = version
			}
			edited, _ := json.MarshalIndent(m, "", "  ")
			intreetest.RewriteFile(t, p.Dir, collector.RegisteredRecordFile, edited)
			if _, err := s3store.ValidatePackageWith(p.Dir, reg); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}
