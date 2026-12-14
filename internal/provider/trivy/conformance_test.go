package trivy_test

// Task 4.5: Trivy through the shared provider conformance suite
// (internal/provider/conformance) with cases derived from the task 1.1
// saved real reports (testdata/providers/conformance/v1/konstapel-trivy).
//
// The adapter drives the unchanged Trivy code and the host's paths:
// collection under the host's bounds (provider.Collect over
// trivy.Reporting.Collect), evaluation with trivy.Evaluate checked by the
// shared seam (external.AssessInTree), the capture boundary with a test
// registry that installs the Trivy descriptor (trivy.ReadCapture), the
// run's frozen selection (RunContent.Resolve), and namespace projection
// (CaptureDocument.ProjectNamespace and ValidateNamespace with the Trivy
// extractor). Trivy stays unregistered: nothing here touches
// installed.Registry().
//
// Under the current contract (payload version 1, design seam row 13)
// nothing passes. No case asserts an exposure pass or fresh, attributable
// coverage, and TestTrivyConformanceNeverPasses pins that for every case
// at its own time and later.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/conformance"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/projection"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
	"github.com/backend-bunny/Konstapel/internal/publication"
)

var updateConformance = flag.Bool("update", false, "rewrite the Trivy conformance golden results")

const conformanceCases = "testdata/providers/conformance/v1/konstapel-trivy"

// The task 1.1 capture holds one namespace; its UID is the one the other
// tests of the retained rollout use.
const (
	conformanceNamespace = "fixtures"
	conformanceCoverage  = "coverage"
	conformanceExposure  = "exposure"
)

// conformanceSelection is the bundle a run froze as its selection.
var conformanceSelection = v1alpha1.BundleReference{Name: "trivy-conformance-selection", Digest: "sha256:" + strings.Repeat("7", 64)}

// conformanceInput is the Trivy conformance payload. Workloads and Reports name
// retained task 1.1 fixture files (repository relative): the frozen
// workload scope and the VulnerabilityReports a cluster serves. Payload is
// a collected, replayed or projected konstapel-trivy/v1 payload that
// replaces the reports. The reports are served as the API server records
// the operator's write (operatorWritten): the 1.1 capture does not retain
// managed fields. Nothing else of a report is changed.
type conformanceInput struct {
	Workloads       string          `json:"workloads"`
	Reports         []string        `json:"reports,omitempty"`
	Payload         json.RawMessage `json:"payload,omitempty"`
	MaxEvidenceAge  string          `json:"maxEvidenceAge"`
	MinimumSeverity string          `json:"minimumSeverity,omitempty"`
}

// trivyAdapter is the conformance.Provider of konstapel-trivy/v1. root is
// the repository root.
type trivyAdapter struct{ root string }

var _ conformance.Provider = trivyAdapter{}

func (trivyAdapter) Contract() string { return trivy.Contract }

func decodeTrivyInput(raw json.RawMessage) (conformanceInput, time.Duration, error) {
	var in conformanceInput
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return in, 0, err
	}
	if dec.More() {
		return in, 0, errors.New("data after the input")
	}
	age, err := time.ParseDuration(in.MaxEvidenceAge)
	if err != nil {
		return in, 0, err
	}
	if in.Payload != nil && len(in.Reports) > 0 {
		return in, 0, errors.New("the input names reports and a payload")
	}
	return in, age, nil
}

func (a trivyAdapter) path(name string) (string, error) {
	if name == "" || filepath.IsAbs(name) || strings.Contains(name, "..") {
		return "", fmt.Errorf("fixture %q must be a repository-relative path", name)
	}
	return filepath.Join(a.root, name), nil
}

func (a trivyAdapter) readFixture(name string, into any) error {
	p, err := a.path(name)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, into)
}

// frozen is the input's frozen scope: the namespace, the container
// inventory and the collection inputs. It never reads evidence.
type frozen struct {
	phase      phase
	collection provider.ReportingCollection
}

func (a trivyAdapter) frozen(in conformanceInput, age time.Duration) (frozen, error) {
	var ws []workload
	if err := a.readFixture(in.Workloads, &ws); err != nil {
		return frozen{}, err
	}
	p := phase{Workloads: ws}
	p.Namespace.Name, p.Namespace.UID = conformanceNamespace, fixtureNamespaceUID
	workloads, host := hostListing(p)
	inv, err := collector.FreezeContainers(workloads, host, nil)
	if err != nil {
		return frozen{}, err
	}
	raw, err := json.Marshal(inv)
	if err != nil {
		return frozen{}, err
	}
	c := provider.ReportingCollection{Scope: scopeOf(p), Containers: raw, MaxEvidenceAge: age, Checks: checksOf(in)}
	seen := map[string]bool{}
	for _, u := range inv.Uses {
		w := u.Workload
		if !seen[w.NamespaceUID+"/"+w.UID] {
			seen[w.NamespaceUID+"/"+w.UID] = true
			c.Subjects = append(c.Subjects, provider.ReportingSubject{UID: w.UID, NamespaceUID: w.NamespaceUID, Resource: w.Resource, Name: w.Name,
				Checks: []string{conformanceCoverage, conformanceExposure}})
		}
	}
	return frozen{phase: p, collection: c}, nil
}

func checksOf(in conformanceInput) []provider.ReportingCheck {
	cs := []provider.ReportingCheck{{Name: conformanceCoverage, Kind: trivy.CoverageKind}, {Name: conformanceExposure, Kind: trivy.ExposureKind}}
	if in.MinimumSeverity != "" {
		cs[1].Parameters = json.RawMessage(`{"minimumSeverity":"` + in.MinimumSeverity + `"}`)
	}
	return cs
}

// reports are the input's retained reports as a cluster serves them.
func (a trivyAdapter) reports(in conformanceInput) ([]object, error) {
	var out []object
	for _, name := range in.Reports {
		var rs []object
		if err := a.readFixture(name, &rs); err != nil {
			return nil, err
		}
		for _, r := range rs {
			m, _ := r["metadata"].(object)
			rep, _ := r["report"].(object)
			ts, _ := rep["updateTimestamp"].(string)
			if m == nil || ts == "" {
				return nil, fmt.Errorf("%s: a report without metadata or updateTimestamp", name)
			}
			m["managedFields"] = []any{object{"apiVersion": "aquasecurity.github.io/v1alpha1", "manager": "trivy-operator", "operation": "Update", "time": ts,
				"fieldsType": "FieldsV1", "fieldsV1": object{"f:metadata": object{}, "f:report": object{".": object{}}}}}
			out = append(out, r)
		}
	}
	return out, nil
}

// payload is the input's payload: its own, or the collection of its
// reports (none without evidence) by trivy.Reporting over a source that
// lists them.
func (a trivyAdapter) payload(in conformanceInput, f frozen) (json.RawMessage, error) {
	if in.Payload != nil {
		return in.Payload, nil
	}
	rs, err := a.reports(in)
	if err != nil {
		return nil, err
	}
	payload, _, err := trivy.Reporting{}.Collect(context.Background(), f.collection, stubSources{lists: map[string][]object{conformanceNamespace: rs}})
	return payload, err
}

func subjectKey(s provider.ReportingSubject) string {
	return fmt.Sprintf("%s %s uid=%s", s.Resource, s.Name, s.UID)
}

func (a trivyAdapter) Inventory(raw json.RawMessage) ([]conformance.Expectation, error) {
	in, age, err := decodeTrivyInput(raw)
	if err != nil {
		return nil, err
	}
	f, err := a.frozen(in, age)
	if err != nil {
		return nil, err
	}
	var out []conformance.Expectation
	for _, s := range f.collection.Subjects {
		for _, c := range s.Checks {
			out = append(out, conformance.Expectation{Subject: subjectKey(s), Check: c})
		}
	}
	return out, nil
}

// Evaluate is trivy.Evaluate over the frozen inputs, as the in-tree run
// evaluates them, and the shared seam's check of its answer. The raw
// outcome is the evaluator's own; a Trivy report states no outcome.
func (a trivyAdapter) Evaluate(raw json.RawMessage, at time.Time) (conformance.Evaluation, error) {
	in, age, err := decodeTrivyInput(raw)
	if err != nil {
		return conformance.Evaluation{}, err
	}
	f, err := a.frozen(in, age)
	if err != nil {
		return conformance.Evaluation{}, err
	}
	payload, err := a.payload(in, f)
	if err != nil {
		return conformance.Evaluation{}, err
	}
	c := f.collection
	ri := provider.ReportingInput{PayloadVersion: trivy.CaptureVersion, EvaluatorVersion: trivy.EvaluatorVersion, Payload: payload, At: at,
		Subjects: c.Subjects, Containers: c.Containers, Checks: c.Checks, MaxEvidenceAge: c.MaxEvidenceAge}
	ev, err := trivy.Reporting{}.Evaluate(ri)
	if err != nil {
		return conformance.Evaluation{}, err
	}
	inv := external.Inventory{}
	byUID := map[string]provider.ReportingSubject{}
	for _, s := range c.Subjects {
		inv.Subjects = append(inv.Subjects, external.Subject{UID: s.UID, NamespaceUID: s.NamespaceUID, Resource: s.Resource, Name: s.Name, Checks: s.Checks})
		byUID[s.UID] = s
	}
	if _, err := external.AssessInTree(inv, at, ev); err != nil {
		return conformance.Evaluation{}, fmt.Errorf("the shared seam refuses the evaluation: %w", err)
	}
	out := conformance.Evaluation{StaleScopes: ev.StaleScopes}
	for _, o := range ev.Observations {
		obs := conformance.Observation{Subject: subjectKey(byUID[o.Subject]), Check: o.Check, State: conformance.State(o.State)}
		if obs.State == conformance.Attributable {
			obs.Raw, obs.Outcome, obs.Evaluated = o.Outcome, conformance.Outcome(o.Outcome), o.Evaluated
		}
		out.Observations = append(out.Observations, obs)
	}
	return out, nil
}

func (trivyAdapter) WithoutEvidence(raw json.RawMessage) (json.RawMessage, error) {
	in, _, err := decodeTrivyInput(raw)
	if err != nil {
		return nil, err
	}
	in.Reports, in.Payload = nil, nil
	return json.Marshal(in)
}

func (trivyAdapter) MaxEvidenceAge(raw json.RawMessage) (time.Duration, error) {
	_, age, err := decodeTrivyInput(raw)
	return age, err
}

// ---- Lifecycle ----

// Cluster serves the input's reports in the fixture namespace.
func (a trivyAdapter) Cluster(raw json.RawMessage) (client.Client, []client.Object, error) {
	in, _, err := decodeTrivyInput(raw)
	if err != nil {
		return nil, nil, err
	}
	if in.Payload != nil {
		return nil, nil, errors.New("a collected payload has no source objects")
	}
	rs, err := a.reports(in)
	if err != nil {
		return nil, nil, err
	}
	var objs []client.Object
	for _, r := range rs {
		u := &unstructured.Unstructured{Object: r}
		u.SetGroupVersionKind(reportGVK)
		u.SetResourceVersion("")
		objs = append(objs, u)
	}
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(reportGVK, meta.RESTScopeNamespace)
	return fake.NewClientBuilder().WithRESTMapper(mapper).WithReturnManagedFields().WithObjects(objs...).Build(), objs, nil
}

// Collect is the host's bounded collection of the input's frozen scope.
func (a trivyAdapter) Collect(ctx context.Context, c client.Reader, raw json.RawMessage) (json.RawMessage, []string, error) {
	in, age, err := decodeTrivyInput(raw)
	if err != nil {
		return nil, nil, err
	}
	f, err := a.frozen(in, age)
	if err != nil {
		return nil, nil, err
	}
	payload, limits, err := provider.Collect(ctx, c, trivy.Descriptor(), f.collection.Scope, provider.DefaultLimits(),
		func(ctx context.Context, src provider.Sources) (json.RawMessage, []string, error) {
			return trivy.Reporting{}.Collect(ctx, f.collection, src)
		})
	if err != nil {
		return nil, nil, err
	}
	in.Reports, in.Payload = nil, payload
	out, err := json.Marshal(in)
	return out, limits, err
}

// trivyRetained is a run's retained capture, the frozen inputs its record
// keeps (the input without evidence) and the selection it froze.
type trivyRetained struct {
	Capture   json.RawMessage          `json:"capture"`
	Frozen    json.RawMessage          `json:"frozen"`
	Selection v1alpha1.BundleReference `json:"selection"`
}

func conformanceRegistry() (*provider.Registry, error) {
	return provider.New(kyverno.Contract, kyverno.Descriptor(), trivy.Descriptor())
}

func conformanceHeader() collector.CaptureHeader {
	return collector.CaptureHeader{Version: collector.CaptureEnvelopeVersion, Provider: trivy.Contract, PayloadVersion: trivy.CaptureVersion, EvaluatorVersion: trivy.EvaluatorVersion}
}

// Retain writes the collected payload in the capture envelope.
func (a trivyAdapter) Retain(raw json.RawMessage) ([]byte, error) {
	in, age, err := decodeTrivyInput(raw)
	if err != nil {
		return nil, err
	}
	f, err := a.frozen(in, age)
	if err != nil {
		return nil, err
	}
	payload, err := a.payload(in, f)
	if err != nil {
		return nil, err
	}
	env, err := collector.EncodeEnvelope(conformanceHeader(), payload)
	if err != nil {
		return nil, err
	}
	bare, err := a.WithoutEvidence(raw)
	if err != nil {
		return nil, err
	}
	return json.Marshal(trivyRetained{Capture: env, Frozen: bare, Selection: conformanceSelection})
}

// Replay reads the capture through trivy.ReadCapture and resolves its
// content role against the run's frozen selection, available or not.
func (a trivyAdapter) Replay(b []byte, content conformance.Content) (json.RawMessage, error) {
	var r trivyRetained
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	reg, err := conformanceRegistry()
	if err != nil {
		return nil, err
	}
	if _, _, err := trivy.ReadCapture(r.Capture, reg); err != nil {
		return nil, err
	}
	doc, err := collector.ReadCapture(r.Capture, reg)
	if err != nil {
		return nil, err
	}
	use, err := doc.ContentUse(reg)
	if err != nil {
		return nil, err
	}
	m := collector.ContentMember{Ref: r.Selection}
	if content == conformance.ContentUnavailable {
		m.Failure = &collector.ContentFailure{Reason: collector.ReasonContentUnavailable, Message: "the selection was not packaged with the run"}
	}
	rc := &collector.RunContent{Desired: &r.Selection, Members: []collector.ContentMember{m}}
	if _, err := rc.Resolve(use); err != nil {
		var cf *collector.ContentFailure
		if errors.As(err, &cf) && cf.Reason == collector.ReasonContentUnavailable {
			return nil, fmt.Errorf("%w: %w", conformance.ErrContentUnavailable, err)
		}
		return nil, err
	}
	in, _, err := decodeTrivyInput(r.Frozen)
	if err != nil {
		return nil, err
	}
	in.Payload = doc.Payload
	return json.Marshal(in)
}

// ---- Projection ----

func (a trivyAdapter) Namespaces(raw json.RawMessage) ([]projection.Scope, error) {
	in, age, err := decodeTrivyInput(raw)
	if err != nil {
		return nil, err
	}
	f, err := a.frozen(in, age)
	if err != nil {
		return nil, err
	}
	var out []projection.Scope
	for _, n := range f.collection.Scope.Namespaces {
		out = append(out, projection.Scope{Name: n.Name, UID: n.UID})
	}
	return out, nil
}

func (a trivyAdapter) document(in conformanceInput, age time.Duration) (collector.CaptureDocument, error) {
	f, err := a.frozen(in, age)
	if err != nil {
		return collector.CaptureDocument{}, err
	}
	payload, err := a.payload(in, f)
	if err != nil {
		return collector.CaptureDocument{}, err
	}
	env, err := collector.EncodeEnvelope(conformanceHeader(), payload)
	if err != nil {
		return collector.CaptureDocument{}, err
	}
	reg, err := conformanceRegistry()
	if err != nil {
		return collector.CaptureDocument{}, err
	}
	return collector.ReadCapture(env, reg)
}

// Extract is the host's namespace projection with the Trivy extractor.
// The extract keeps the frozen workload scope of the namespace: the task
// 1.1 capture holds one namespace, so that is the input's.
func (a trivyAdapter) Extract(raw json.RawMessage, ns projection.Scope) (json.RawMessage, error) {
	in, age, err := decodeTrivyInput(raw)
	if err != nil {
		return nil, err
	}
	doc, err := a.document(in, age)
	if err != nil {
		return nil, err
	}
	ext, err := doc.ProjectNamespace(ns, extractors())
	if err != nil {
		return nil, err
	}
	in.Reports, in.Payload = nil, ext.Payload
	return json.Marshal(in)
}

func (a trivyAdapter) Validate(raw json.RawMessage, ns projection.Scope) error {
	in, age, err := decodeTrivyInput(raw)
	if err != nil {
		return err
	}
	doc, err := a.document(in, age)
	if err != nil {
		return err
	}
	return doc.ValidateNamespace(ns, extractors())
}

// ---- Leaker: the projection regressions in Trivy's payload ----

var _ conformance.Leaker = trivyAdapter{}

func payloadMap(raw json.RawMessage) (conformanceInput, map[string]any, error) {
	in, _, err := decodeTrivyInput(raw)
	if err != nil || in.Payload == nil {
		return in, nil, err
	}
	var m map[string]any
	return in, m, json.Unmarshal(in.Payload, &m)
}

// WithSiblingCounts adds a count of every source report of the input to
// the extract's payload.
func (a trivyAdapter) WithSiblingCounts(input, extract json.RawMessage, _ projection.Scope) (json.RawMessage, bool, error) {
	src, _, err := decodeTrivyInput(input)
	if err != nil {
		return nil, false, err
	}
	rs, err := a.reports(src)
	if err != nil || len(rs) == 0 {
		return nil, false, err
	}
	in, m, err := payloadMap(extract)
	if err != nil || m == nil {
		return nil, false, err
	}
	m["sourceReports"] = len(rs)
	if in.Payload, err = json.Marshal(m); err != nil {
		return nil, false, err
	}
	out, err := json.Marshal(in)
	return out, true, err
}

// WithSourceCopy replaces the extract's reports with the input's source
// reports, whole.
func (a trivyAdapter) WithSourceCopy(input, extract json.RawMessage, _ projection.Scope) (json.RawMessage, bool, error) {
	src, _, err := decodeTrivyInput(input)
	if err != nil {
		return nil, false, err
	}
	rs, err := a.reports(src)
	if err != nil || len(rs) == 0 {
		return nil, false, err
	}
	in, m, err := payloadMap(extract)
	if err != nil || m == nil {
		return nil, false, err
	}
	copied := make([]any, len(rs))
	for i, r := range rs {
		copied[i] = r
	}
	m["reports"] = copied
	if in.Payload, err = json.Marshal(m); err != nil {
		return nil, false, err
	}
	out, err := json.Marshal(in)
	return out, true, err
}

// ---- Tests ----

func conformanceRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "go.mod")); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The cases that conformance.Run verifies: every check of the shared suite
// (golden, invariants, lifecycle and projection) passes for them.
func TestTrivyConformance(t *testing.T) {
	root := conformanceRoot(t)
	conformance.Run(t, trivyAdapter{root: root}, filepath.Join(root, conformanceCases), *updateConformance)
}

// conformance.RunMutations is not run for Trivy: it requires every
// deliberate regression to be exposed by some case, and some regressions
// need evidence that Trivy under the current contract never gives (an
// attributable unknown or not applicable outcome) or that the shared
// staleness rule refuses (an attributable failure, see
// TestTrivyConformancePersistentFailure). Recording that needs a harness
// design change (task 4.5 evidence, owner decision pending).

// persistentFailureCases are the real task 1.1 cases that the shared
// suite refuses for one reason only: an established exposure failure stays
// attributable with the failing report's processing time after the
// evidence-age limit (design Decision 4 rule 5 and owner choice 17), and
// the shared suite requires attributable evidence to become stale. They
// are outside conformanceCases' case directories, so conformance.Run does
// not read them.
const persistentFailureCases = conformanceCases + "/persistent-failure"

// The conflict is pinned: each persistent-failure case breaks only the
// stale-evidence rule, only for failing exposure observations, and its
// result is the reviewed golden. Every other check of the suite passes.
// When the harness or the evaluator changes, this test fails and the
// cases move.
func TestTrivyConformancePersistentFailure(t *testing.T) {
	root := conformanceRoot(t)
	a := trivyAdapter{root: root}
	dirs, err := conformance.Dirs(filepath.Join(root, persistentFailureCases))
	if err != nil || len(dirs) == 0 {
		t.Fatalf("cases %v: %v", dirs, err)
	}
	run, err := conformance.Dirs(filepath.Join(root, conformanceCases))
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range dirs {
		t.Run(filepath.Base(dir), func(t *testing.T) {
			if slices.Contains(run, dir) {
				t.Fatalf("%s is also a conformance.Run case", dir)
			}
			c, want, err := conformance.Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			got, errs := conformance.Check(a, c)
			errs = append(errs, conformance.CheckLifecycle(a, c)...)
			errs = append(errs, conformance.CheckProjection(a, c)...)
			if k := conformance.Kinds(errs); !slices.Equal(k, []conformance.Kind{conformance.KindStaleEvidence}) {
				t.Errorf("violation kinds %q, want only %q: %v", k, conformance.KindStaleEvidence, errs)
			}
			failing := 0
			for _, o := range got.Observations {
				if o.State == conformance.Attributable {
					failing++
					if o.Check != conformanceExposure || o.Outcome != conformance.Fail {
						t.Errorf("attributable %+v is not a failing exposure", o)
					}
				}
			}
			if failing == 0 {
				t.Error("no failing exposure: the case belongs to conformance.Run")
			}
			for _, e := range errs {
				if !strings.Contains(e.Error(), " / "+conformanceExposure+": ") {
					t.Errorf("violation outside a failing exposure: %v", e)
				}
			}
			if *updateConformance {
				if err := conformance.Write(dir, got); err != nil {
					t.Fatal(err)
				}
				return
			}
			if want == nil {
				t.Fatalf("%s has no %s; run with -update after reviewing the case", dir, conformance.ExpectedFile)
			}
			g, _ := json.Marshal(got)
			w, _ := json.Marshal(want)
			if !bytes.Equal(g, w) {
				t.Errorf("result differs from %s:\n%s", conformance.ExpectedFile, g)
			}
		})
	}
}

// Under the current contract nothing passes (seam row 13): no golden and
// no evaluation of any case, at its own time or a day later, states a pass
// or attributable coverage, and none is complete.
func TestTrivyConformanceNeverPasses(t *testing.T) {
	root := conformanceRoot(t)
	a := trivyAdapter{root: root}
	var dirs []string
	for _, r := range []string{conformanceCases, persistentFailureCases} {
		ds, err := conformance.Dirs(filepath.Join(root, r))
		if err != nil || len(ds) == 0 {
			t.Fatalf("cases under %s %v: %v", r, ds, err)
		}
		dirs = append(dirs, ds...)
	}
	for _, dir := range dirs {
		c, want, err := conformance.Load(dir)
		if err != nil || want == nil {
			t.Fatalf("%s: %v (golden present: %t)", dir, err, want != nil)
		}
		if want.Outcomes.Pass != 0 || want.Evidence.Completeness == publication.Complete {
			t.Errorf("%s: golden states %+v, %+v", dir, want.Outcomes, want.Evidence)
		}
		obs := slices.Clone(want.Observations)
		for _, at := range []time.Time{c.EvaluationTime, c.EvaluationTime.Add(24 * time.Hour)} {
			ev, err := a.Evaluate(c.Input, at)
			if err != nil {
				t.Fatal(err)
			}
			obs = append(obs, ev.Observations...)
		}
		for _, o := range obs {
			if o.Outcome == conformance.Pass || (o.Check == conformanceCoverage && o.State == conformance.Attributable) {
				t.Errorf("%s: %+v", dir, o)
			}
		}
	}
}
