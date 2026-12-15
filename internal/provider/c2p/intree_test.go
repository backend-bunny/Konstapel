package c2p_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/oscal-compass/compliance-to-policy-go/v2/policy"
	"github.com/oscal-compass/oscal-sdk-go/extensions"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/projection"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest/intreetest"
)

// Offline replay and C2P conversion of provider record version 3, an
// in-tree reporting-only provider's package
// (add-trivy-vulnerability-assessment task 3.8, design Decision 5), with
// the test-only provider in a test registry. Registered packages (record
// versions 1 and 2) replay unchanged (internal/controller
// TestRegisteredReadersAreUnchanged and the registered replay tests), and
// so do Kyverno payload 2 and 3 packages (reevaluation_test.go).

func writeInTree(t *testing.T, o intreetest.PackageOptions) intreetest.InTreePackage {
	t.Helper()
	o.Root = repoRoot(t)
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

// storedOf is the package's stored evaluation, as retained.
func storedOf(t *testing.T, dir string) collector.Evaluation {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, collector.EvaluationFile))
	if err != nil {
		t.Fatal(err)
	}
	var ev collector.Evaluation
	if err := json.Unmarshal(raw, &ev); err != nil {
		t.Fatal(err)
	}
	return ev
}

// countingReporting is the synthetic implementation that counts its
// evaluations.
type countingReporting struct {
	reporttest.Reporting
	calls *atomic.Int32
}

func (c countingReporting) Evaluate(in provider.ReportingInput) (provider.ReportingEvaluation, error) {
	c.calls.Add(1)
	return c.Reporting.Evaluate(in)
}

// A build that installs the provider and reads the recorded payload and
// evaluator versions recomputes a captured package from its frozen inputs
// alone and reproduces the stored evaluation (Recomputed). A package
// without a capture has nothing to evaluate (Unavailable). The report
// keeps the stored evaluation and the re-evaluation apart and names the
// recorded evidence-age bound the re-evaluation used.
func TestInTreePackagesReplay(t *testing.T) {
	for name, o := range inTreeKinds() {
		t.Run(name, func(t *testing.T) {
			calls := &atomic.Int32{}
			reg := intreetest.RegistryWith(t, func(*provider.Descriptor) {}, countingReporting{calls: calls})
			p := writeInTree(t, o)
			r, err := c2p.ReplayPackageWith(p.Dir, reg)
			if err != nil {
				t.Fatal(err)
			}
			sameJSON(t, r.Stored, storedOf(t, p.Dir))
			if r.Capture != p.Record.Provider.Header() || !r.EvaluatedAt.Equal(p.Record.EvaluatedAt) || r.Sources != nil || r.Inputs != nil {
				t.Fatalf("replay identity: %+v at %s", r.Capture, r.EvaluatedAt)
			}
			rep := r.Report()
			if o.Uncaptured != "" {
				if r.Status != c2p.Unavailable || r.Recomputed != nil || !errors.Is(r.Reason, collector.ErrReevaluationUnavailable) ||
					!strings.Contains(r.Reason.Error(), "closed without a capture ("+o.Uncaptured+")") || calls.Load() != 0 {
					t.Fatalf("an uncaptured package: %s %v (%d evaluations)", r.Status, r.Reason, calls.Load())
				}
				if rep.Reevaluation.Reason == "" || rep.Reevaluation.Equivalent != nil || rep.Reevaluation.MaxEvidenceAge != "" {
					t.Fatalf("report %+v", rep.Reevaluation)
				}
				return
			}
			if r.Status != c2p.Recomputed || r.Recomputed == nil || r.Reason != nil || calls.Load() != 1 {
				t.Fatalf("a captured package: %s %v (%d evaluations)", r.Status, r.Reason, calls.Load())
			}
			sameJSON(t, *r.Recomputed, r.Stored)
			if e := rep.Reevaluation; e.Equivalent == nil || !*e.Equivalent || e.MaxEvidenceAge != p.Record.Inputs.MaxEvidenceAge || e.Boundaries != nil ||
				e.Reason != "" || *e.Evidence != rep.Stored.Evidence || *e.Outcomes != rep.Stored.Outcomes {
				t.Fatalf("report %+v", e)
			}
		})
	}
}

// A reader capability installed without a runtime registration (owner
// decision B, task 3.12) replays and converts every kind of package
// exactly as the runtime registration does, with its pure evaluator and
// extractor only: it holds no Collect. A version it does not read fails
// explicitly, never as an empty or passing result.
func TestReaderOnlyInstallationReplaysAndConverts(t *testing.T) {
	ctx := context.Background()
	keep := func(*provider.Descriptor) {}
	runtime := intreetest.InTreeRegistry(t)
	for name, o := range inTreeKinds() {
		t.Run(name, func(t *testing.T) {
			calls := &atomic.Int32{}
			reader := intreetest.ReaderRegistry(t, keep, countingReporting{calls: calls})
			p := writeInTree(t, o)
			want, err := c2p.ReplayPackageWith(p.Dir, runtime)
			if err != nil {
				t.Fatal(err)
			}
			got, err := c2p.ReplayPackageWith(p.Dir, reader)
			if err != nil {
				t.Fatalf("the reader capability does not replay the package: %v", err)
			}
			sameJSON(t, got.Report(), want.Report())
			if wantCalls := map[bool]int32{true: 0, false: 1}[o.Uncaptured != ""]; calls.Load() != wantCalls {
				t.Fatalf("%d evaluations, want %d", calls.Load(), wantCalls)
			}
			if o.Uncaptured != "" {
				return
			}
			if got.Status != c2p.Recomputed {
				t.Fatalf("replay %s: %v", got.Status, got.Reason)
			}
			pl := policy.Policy{{Rule: extensions.Rule{ID: "posture-rule"}, Checks: []extensions.Check{{ID: intreetest.PackageCheck}}}}
			results := map[string]policy.PVPResult{}
			for via, readers := range map[string]collector.CaptureReaders{"runtime": runtime, "reader": reader} {
				d := &c2p.Provider{Readers: readers}
				if err := d.Configure(ctx, config(t, filepath.Join(p.Dir, collector.CaptureFile))); err != nil {
					t.Fatalf("%s: %v", via, err)
				}
				if results[via], err = d.GetResults(ctx, pl); err != nil {
					t.Fatalf("%s: %v", via, err)
				}
			}
			sameJSON(t, results["reader"], results["runtime"])
			for refusal, tc := range map[string]struct {
				reg  *provider.Registry
				want string
			}{
				"another contract version": {intreetest.ReaderRegistry(t, func(d *provider.Descriptor) { d.Version = 2 }, reporttest.Reporting{}), "is not installed; this build installs konstapel-reporttest/v2"},
				"another payload version":  {intreetest.ReaderRegistry(t, func(d *provider.Descriptor) { d.Capture = provider.CaptureCompatibility{Write: 2, Read: []int{2}} }, reporttest.Reporting{}), "reads capture versions [2], not 1"},
			} {
				if _, err := c2p.ReplayPackageWith(p.Dir, tc.reg); !errors.Is(err, collector.ErrUnsupportedCapture) || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("replay, %s: %v, want %q", refusal, err, tc.want)
				}
				d := &c2p.Provider{Readers: tc.reg}
				if err := d.Configure(ctx, config(t, filepath.Join(p.Dir, collector.CaptureFile))); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("conversion, %s: %v, want %q", refusal, err, tc.want)
				}
			}
			newer := intreetest.ReaderRegistry(t, func(d *provider.Descriptor) { d.EvaluatorVersion = 2 }, reporttest.Reporting{})
			if r, err := c2p.ReplayPackageWith(p.Dir, newer); err != nil || r.Status != c2p.Unavailable || r.Recomputed != nil {
				t.Errorf("replay without the evaluator: %v %+v", err, r)
			}
			if err := (&c2p.Provider{Readers: newer}).Configure(ctx, config(t, filepath.Join(p.Dir, collector.CaptureFile))); err == nil ||
				!strings.Contains(err.Error(), "evaluator version 2, not 1") {
				t.Errorf("conversion without the evaluator: %v", err)
			}
		})
	}
}

// Replay needs only the package: it is copied away from where it was
// written, its source reports are gone (the payload was frozen at the
// run's closure), the content cache's frozen bundle is evicted, any
// cluster or proxy request would reach a trap, and the replay still
// recomputes the stored evaluation. An altered package is refused.
func TestInTreeReplayNeedsOnlyThePackage(t *testing.T) {
	reg := intreetest.InTreeRegistry(t)
	for name, o := range map[string]intreetest.PackageOptions{"binding": {}, "namespace": {Namespace: true}} {
		t.Run(name, func(t *testing.T) {
			p := writeInTree(t, o)
			moved := filepath.Join(t.TempDir(), "retained")
			copyTree(t, p.Dir, moved)
			for _, gone := range []string{p.Dir, p.Frozen} {
				if err := os.RemoveAll(gone); err != nil {
					t.Fatal(err)
				}
			}
			tr := newTrap(t)
			t.Chdir(t.TempDir())
			r, err := c2p.ReplayPackageWith(moved, reg)
			if err != nil || r.Status != c2p.Recomputed {
				t.Fatalf("%v %+v", err, r)
			}
			if n := tr.hits.Load(); n != 0 {
				t.Fatalf("replay made %d network requests", n)
			}
			path := filepath.Join(moved, collector.EvaluationFile)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, path, append(raw, ' '))
			if _, err := c2p.ReplayPackageWith(moved, reg); err == nil {
				t.Fatal("an altered package was replayed")
			}
		})
	}
}

// The binding's or the clock's current values never enter a replay: the
// recorded maxEvidenceAge, parameters, check revision and evaluation time
// are the evaluator's only inputs. A record whose maxEvidenceAge is not
// what the evaluation used fails the recomputation rather than being
// re-evaluated with the new value.
func TestInTreeReplayUsesTheRecordedInputs(t *testing.T) {
	reg := intreetest.RegistryWith(t, func(*provider.Descriptor) {}, inputSpy{seen: &[]provider.ReportingInput{}})
	p := writeInTree(t, intreetest.PackageOptions{})
	r, err := c2p.ReplayPackageWith(p.Dir, reg)
	if err != nil || r.Status != c2p.Recomputed {
		t.Fatalf("%v %+v", err, r)
	}
	spy := mustSpy(t, reg)
	if len(*spy.seen) != 1 {
		t.Fatalf("%d evaluations", len(*spy.seen))
	}
	in, want := (*spy.seen)[0], p.Record.Input(p.Payload)
	sameJSON(t, in, want)
	if !in.At.Equal(p.Record.EvaluatedAt) || in.MaxEvidenceAge.String() != p.Record.Inputs.MaxEvidenceAge {
		t.Fatalf("evaluated at %s with %s", in.At, in.MaxEvidenceAge)
	}

	intreetest.RewriteRecord(t, p.Dir, func(r *external.InTreeRecord) { r.Inputs.MaxEvidenceAge = "1h0m0s" })
	if _, err := c2p.ReplayPackageWith(p.Dir, intreetest.InTreeRegistry(t)); err == nil || !strings.Contains(err.Error(), "is not the frozen 1h0m0s") {
		t.Fatalf("a recorded maxEvidenceAge the evaluation did not use: %v", err)
	}
}

// inputSpy is the synthetic implementation that records its inputs.
type inputSpy struct {
	reporttest.Reporting
	seen *[]provider.ReportingInput
}

func (s inputSpy) Evaluate(in provider.ReportingInput) (provider.ReportingEvaluation, error) {
	*s.seen = append(*s.seen, in)
	return s.Reporting.Evaluate(in)
}

func mustSpy(t *testing.T, reg *provider.Registry) inputSpy {
	t.Helper()
	impl, err := reg.Reporting(reporttest.Contract)
	if err != nil {
		t.Fatal(err)
	}
	return impl.(inputSpy)
}

// A build that reads the payload but not the recorded evaluator version
// returns the verified stored evaluation as Unavailable with an explicit
// reason, and never evaluates with its own evaluator version. The stored
// evaluation is still verified: an altered one is refused.
func TestInTreeReplayWithoutTheRecordedEvaluator(t *testing.T) {
	for name, o := range map[string]intreetest.PackageOptions{"binding": {}, "namespace": {Namespace: true}} {
		t.Run(name, func(t *testing.T) {
			calls := &atomic.Int32{}
			reg := intreetest.RegistryWith(t, func(d *provider.Descriptor) { d.EvaluatorVersion = 2 }, countingReporting{calls: calls})
			p := writeInTree(t, o)
			r, err := c2p.ReplayPackageWith(p.Dir, reg)
			if err != nil {
				t.Fatal(err)
			}
			if r.Status != c2p.Unavailable || r.Recomputed != nil || !errors.Is(r.Reason, collector.ErrReevaluationUnavailable) ||
				errors.Is(r.Reason, collector.ErrUnsupportedCapture) || !strings.Contains(r.Reason.Error(), "evaluates with evaluator version 2, not 1") {
				t.Fatalf("%s %v", r.Status, r.Reason)
			}
			if calls.Load() != 0 {
				t.Fatalf("the evaluator of another version evaluated %d times", calls.Load())
			}
			sameJSON(t, r.Stored, storedOf(t, p.Dir))
			if rep := r.Report(); rep.Reevaluation.Equivalent != nil || rep.Reevaluation.Evidence != nil || !strings.Contains(rep.Reevaluation.Reason, "re-evaluation unavailable") {
				t.Fatalf("an unavailable re-evaluation reports results: %+v", rep.Reevaluation)
			}
			raw, err := os.ReadFile(filepath.Join(p.Dir, collector.EvaluationFile))
			if err != nil {
				t.Fatal(err)
			}
			intreetest.RewriteFile(t, p.Dir, collector.EvaluationFile, []byte(strings.Replace(string(raw), `"Passed"`, `"Passing"`, 1)))
			if _, err := c2p.ReplayPackageWith(p.Dir, reg); err == nil || !strings.Contains(err.Error(), "is not the evaluation of the provider record's results") {
				t.Fatalf("an altered stored evaluation: %v", err)
			}
		})
	}
}

// Every other incompatibility is an explicit unsupported-capture error,
// captured or not: the production registry (which installs no in-tree
// reporting-only provider), an uninstalled contract or contract version,
// an unread payload version, another inventory shape or check kind, a
// delivering provider, and a captured package whose provider has no
// in-tree implementation. Nothing falls back to Kyverno, another provider
// or another version.
func TestInTreeReplayRefusesWhatItCannotRead(t *testing.T) {
	keep := func(*provider.Descriptor) {}
	cases := map[string]struct {
		reg  *provider.Registry
		want string
	}{
		"the production registry": {nil, "is not installed"},
		"Kyverno only": {intreetest.RegistryWith(t, func(d *provider.Descriptor) { d.Name, d.Checks[0].Kind = "konstapel-other", "x.konstapel.io/v1/Other" }, nil),
			"is not installed"},
		"another contract version": {intreetest.RegistryWith(t, func(d *provider.Descriptor) { d.Version = 2 }, nil), "is not installed; this build installs konstapel-reporttest/v2"},
		"another payload version": {intreetest.RegistryWith(t, func(d *provider.Descriptor) { d.Capture = provider.CaptureCompatibility{Write: 2, Read: []int{2}} },
			reporttest.Reporting{}), "reads capture versions [2], not 1"},
		"another payload and evaluator version": {intreetest.RegistryWith(t, func(d *provider.Descriptor) {
			d.Capture, d.EvaluatorVersion = provider.CaptureCompatibility{Write: 2, Read: []int{2}}, 2
		}, reporttest.Reporting{}), "reads capture versions [2], not 1"},
		"the container inventory shape": {intreetest.RegistryWith(t, func(d *provider.Descriptor) { d.Inventory = provider.InventoryContainers }, reporttest.Reporting{}),
			"inventory shape is Containers, not the recorded Workloads"},
		"a delivering provider": {intreetest.RegistryWith(t, func(d *provider.Descriptor) {
			d.Checks = append(d.Checks, provider.CheckKind{Kind: "reporttest.konstapel.io/v1/Engine", Delivery: true,
				Modes: []v1alpha1.EnforcementMode{v1alpha1.ModeAudit}, Parameters: provider.ParameterContract{Source: provider.ParametersNone}})
		}, nil), "not reporting-only"},
		"another check kind": {intreetest.RegistryWith(t, func(d *provider.Descriptor) { d.Checks[0].Kind = "reporttest.konstapel.io/v1/Other" }, reporttest.Reporting{}),
			"which the installed provider does not evaluate"},
		"no in-tree implementation": {intreetest.RegistryWith(t, keep, nil), provider.ErrNoReporting.Error()},
		"no in-tree implementation nor evaluator version": {intreetest.RegistryWith(t, func(d *provider.Descriptor) { d.EvaluatorVersion = 2 }, nil),
			provider.ErrNoReporting.Error()},
	}
	// Replay only reads, so each kind of package is written once.
	packages := map[string]intreetest.InTreePackage{}
	for kind, o := range inTreeKinds() {
		packages[kind] = writeInTree(t, o)
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			for kind, p := range packages {
				if strings.HasPrefix(name, "no in-tree implementation") && p.Record.Uncaptured != nil {
					// Without a capture nothing is evaluated or disclosed
					// (below); the provider identity is checked all the
					// same in every other case.
					continue
				}
				var err error
				if tc.reg == nil {
					_, err = c2p.ReplayPackage(p.Dir)
				} else {
					_, err = c2p.ReplayPackageWith(p.Dir, tc.reg)
				}
				if !errors.Is(err, collector.ErrUnsupportedCapture) || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("%s: got %v, want an unsupported capture naming %q", kind, err, tc.want)
				}
			}
		})
	}
	// Without an in-tree implementation, a package without a capture has
	// nothing to evaluate or disclose: its stored evaluation is returned.
	for kind, p := range packages {
		if p.Record.Uncaptured == nil {
			continue
		}
		if r, err := c2p.ReplayPackageWith(p.Dir, intreetest.RegistryWith(t, keep, nil)); err != nil || r.Status != c2p.Unavailable {
			t.Fatalf("%s: %v %s", kind, err, r.Status)
		}
	}
}

// The identity checks of storage validation hold in replay: a record or
// capture with a registration, a capture header that is not the record's
// provider, and results the installed evaluator does not reproduce are
// refused, never replayed as Unavailable or as another provider's.
func TestInTreeReplayRefusesMismatches(t *testing.T) {
	reg := intreetest.InTreeRegistry(t)
	newer := intreetest.RegistryWith(t, func(d *provider.Descriptor) { d.EvaluatorVersion = 2 }, reporttest.Reporting{})
	cases := map[string]struct {
		edit func(t *testing.T, p intreetest.InTreePackage)
		want error
		text string
	}{
		"a capture with a registration": {func(t *testing.T, p intreetest.InTreePackage) {
			h := p.Record.Provider.Header()
			h.Registration = &collector.CaptureRegistration{Name: "example", UID: "u", Revision: 1, ReleaseDigest: "sha256:" + strings.Repeat("1", 64),
				Protocol: "konstapel.provider.v1", ProtocolRevision: 1}
			intreetest.RewriteCapture(t, p.Dir, h, p.Payload)
		}, external.ErrRemoteIdentity, ""},
		"a record with a registration": {func(t *testing.T, p intreetest.InTreePackage) {
			raw, _ := os.ReadFile(filepath.Join(p.Dir, collector.RegisteredRecordFile))
			raw = []byte(strings.Replace(string(raw), `"version": 3,`, `"version": 3, "registration": {"registration": "example"},`, 1))
			intreetest.RewriteFile(t, p.Dir, collector.RegisteredRecordFile, raw)
		}, external.ErrRemoteIdentity, ""},
		"a record with an endpoint": {func(t *testing.T, p intreetest.InTreePackage) {
			raw, _ := os.ReadFile(filepath.Join(p.Dir, collector.RegisteredRecordFile))
			raw = []byte(strings.Replace(string(raw), `"contract":`, `"endpoint": "https://example", "contract":`, 1))
			intreetest.RewriteFile(t, p.Dir, collector.RegisteredRecordFile, raw)
		}, external.ErrRemoteIdentity, "provider.endpoint"},
		"a capture header of another evaluator version": {func(t *testing.T, p intreetest.InTreePackage) {
			h := p.Record.Provider.Header()
			h.EvaluatorVersion = 2
			intreetest.RewriteCapture(t, p.Dir, h, p.Payload)
		}, collector.ErrUnsupportedCapture, "is not the provider record's"},
		"a capture of another contract": {func(t *testing.T, p intreetest.InTreePackage) {
			h := p.Record.Provider.Header()
			h.Provider = kyverno.Contract
			intreetest.RewriteCapture(t, p.Dir, h, p.Payload)
		}, collector.ErrUnsupportedCapture, ""},
		"a recorded result the evaluator does not give": {func(t *testing.T, p intreetest.InTreePackage) {
			intreetest.RewriteRecord(t, p.Dir, func(r *external.InTreeRecord) { r.Results[0].Outcome, r.Results[0].Raw = "fail", "Violated" })
		}, nil, "the installed evaluator's results are not the provider record's results"},
		"a payload the record's results do not come from": {func(t *testing.T, p intreetest.InTreePackage) {
			intreetest.RewriteCapture(t, p.Dir, p.Record.Provider.Header(), []byte(strings.Replace(string(p.Payload), `"Passed"`, `"Violated"`, 1)))
		}, nil, "the installed evaluator's results are not the provider record's results"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			p := writeInTree(t, intreetest.PackageOptions{})
			tc.edit(t, p)
			_, err := c2p.ReplayPackageWith(p.Dir, reg)
			if err == nil || tc.want != nil && !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("got %v, want %v %q", err, tc.want, tc.text)
			}
			// An identity mismatch is refused by a build without the
			// recorded evaluator version too, never reported Unavailable.
			if tc.want != nil {
				if _, err := c2p.ReplayPackageWith(p.Dir, newer); err == nil || !errors.Is(err, tc.want) {
					t.Fatalf("without the recorded evaluator: got %v, want %v", err, tc.want)
				}
			}
		})
	}
}

// noExtractor is the synthetic implementation with another namespace
// extractor, or none.
type noExtractor struct {
	reporttest.Reporting
	x projection.Extractor
}

func (o noExtractor) Extractor(int) projection.Extractor { return o.x }

// A namespace package replays only when it discloses only its namespace,
// read back by the provider's namespace extractor, with or without the
// recorded evaluator version.
func TestInTreeNamespaceReplayDisclosesOnlyItsNamespace(t *testing.T) {
	var full reporttest.Input
	if err := json.Unmarshal(writeInTree(t, intreetest.PackageOptions{}).Payload, &full); err != nil {
		t.Fatal(err)
	}
	sibling, err := reporttest.Payload(full)
	if err != nil {
		t.Fatal(err)
	}
	for name, reg := range map[string]*provider.Registry{
		"installed evaluator": intreetest.InTreeRegistry(t),
		"another evaluator":   intreetest.RegistryWith(t, func(d *provider.Descriptor) { d.EvaluatorVersion = 2 }, reporttest.Reporting{}),
	} {
		t.Run(name, func(t *testing.T) {
			p := writeInTree(t, intreetest.PackageOptions{Namespace: true})
			intreetest.RewriteCapture(t, p.Dir, p.Record.Provider.Header(), sibling)
			if _, err := c2p.ReplayPackageWith(p.Dir, reg); !errors.Is(err, projection.ErrDisclosure) || !strings.Contains(err.Error(), "namespace scope") {
				t.Fatalf("a sibling namespace's subject and report: %v", err)
			}
			p = writeInTree(t, intreetest.PackageOptions{Namespace: true})
			intreetest.RewriteRecord(t, p.Dir, func(r *external.InTreeRecord) { r.Withheld = 1 })
			if _, err := c2p.ReplayPackageWith(p.Dir, reg); err == nil || !strings.Contains(err.Error(), "namespace scope") {
				t.Fatalf("withheld items: %v", err)
			}
		})
	}
	p := writeInTree(t, intreetest.PackageOptions{Namespace: true})
	reg := intreetest.RegistryWith(t, func(*provider.Descriptor) {}, noExtractor{})
	if _, err := c2p.ReplayPackageWith(p.Dir, reg); !errors.Is(err, collector.ErrNamespaceProjection) {
		t.Fatalf("no extractor: %v", err)
	}
}

// Registered replay never reads an in-tree provider's record, with or
// without an evaluator: it names no registration to read its capture
// under.
func TestRegisteredReplayRefusesAnInTreePackage(t *testing.T) {
	p := writeInTree(t, intreetest.PackageOptions{})
	for name, rp := range map[string]*external.Replayer{"without a Replayer": nil, "with a Replayer": {}} {
		if _, err := c2p.ReplayRegistered(context.Background(), p.Dir, rp); err == nil || !strings.Contains(err.Error(), "is an in-tree provider's record, not a registered provider's") {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// The plugin converts an in-tree package as continuous export converted
// it: the record's scope view and the stored evaluation through the same
// SnapshotProvider, once the installed evaluator has recomputed the
// stored evaluation from the package. Generate is refused. The production
// registry, a build without the recorded evaluator version and a capture
// configured under another file name are refused.
func TestDispatchConvertsAnInTreePackage(t *testing.T) {
	ctx := context.Background()
	reg := intreetest.InTreeRegistry(t)
	for name, o := range map[string]intreetest.PackageOptions{"binding": {}, "namespace": {Namespace: true}} {
		t.Run(name, func(t *testing.T) {
			p := writeInTree(t, o)
			pl := policy.Policy{{Rule: extensions.Rule{ID: "posture-rule"}, Checks: []extensions.Check{{ID: intreetest.PackageCheck}}}}
			direct := &collector.SnapshotProvider{Snapshot: collector.Snapshot{Capture: p.Record.View, Evaluation: storedOf(t, p.Dir), EvaluatorReasons: true}}
			if err := direct.Configure(ctx, nil); err != nil {
				t.Fatal(err)
			}
			want, err := direct.GetResults(ctx, pl)
			if err != nil {
				t.Fatal(err)
			}
			dispatch := &c2p.Provider{Readers: reg}
			if err := dispatch.Configure(ctx, config(t, filepath.Join(p.Dir, collector.CaptureFile))); err != nil {
				t.Fatal(err)
			}
			got, err := dispatch.GetResults(ctx, pl)
			if err != nil {
				t.Fatal(err)
			}
			sameJSON(t, got, want)
			sameSubjects(t, packaged(t, p.Dir), normalized([]policy.PVPResult{got}))
			if err := dispatch.Generate(ctx, pl); err == nil || !strings.Contains(err.Error(), "never regenerated") {
				t.Fatalf("a frozen in-tree package was regenerated: %v", err)
			}

			// A copy of the package with its capture under another name.
			alt := filepath.Join(t.TempDir(), "renamed")
			copyTree(t, p.Dir, alt)
			renamed := filepath.Join(alt, "other-capture.json")
			copyFile(t, filepath.Join(alt, collector.CaptureFile), renamed)
			for refusal, tc := range map[string]struct {
				readers collector.CaptureReaders
				path    string
				want    string
			}{
				"the production registry":         {nil, filepath.Join(p.Dir, collector.CaptureFile), "is not installed"},
				"another evaluator version":       {intreetest.RegistryWith(t, func(d *provider.Descriptor) { d.EvaluatorVersion = 2 }, reporttest.Reporting{}), filepath.Join(p.Dir, collector.CaptureFile), "evaluator version 2, not 1"},
				"no in-tree implementation":       {intreetest.RegistryWith(t, func(*provider.Descriptor) {}, nil), filepath.Join(p.Dir, collector.CaptureFile), provider.ErrNoReporting.Error()},
				"a capture under another name":    {reg, renamed, "converted as its package's capture.json"},
				"readers that are not a registry": {readersOnly{reg}, filepath.Join(p.Dir, collector.CaptureFile), "only with an installed provider registry"},
			} {
				d := &c2p.Provider{Readers: tc.readers}
				if err := d.Configure(ctx, config(t, tc.path)); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("%s: %v, want an error naming %q", refusal, err, tc.want)
				}
			}
		})
	}
}

// readersOnly is a CaptureReaders that is not a provider registry.
type readersOnly struct{ r *provider.Registry }

func (o readersOnly) CheckCapture(contract string, v int) error { return o.r.CheckCapture(contract, v) }
func (o readersOnly) CheckEvaluator(contract string, v int) error {
	return o.r.CheckEvaluator(contract, v)
}

// Replay refuses a provider record whose version is not one it reads, and
// never replays it as another version's package (task 3.10, Decision 5).
func TestReplayRefusesUnknownRecordVersions(t *testing.T) {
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
			if r, err := c2p.ReplayPackageWith(p.Dir, reg); err == nil {
				t.Fatalf("replayed: %s", r.Status)
			}
		})
	}
}
