package conformance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/internal/provider/projection"
)

// Deliberate regressions (add-assessment-provider-contract 4.3). Each
// mutation wraps a working provider with one semantic regression of a
// kind a real adapter could ship. RunMutations applies every mutation to
// every case that can expose it and requires the suite to report the
// mutation's own Kind, so each one fails for the right reason. A mutation
// names the capabilities it requires; it is skipped, and reported as not
// applicable, only when the provider's reviewed declaration states every
// one of them as unsupported (declaration.go).

// mutant is a provider with some of its methods replaced.
type mutant struct {
	Provider
	inventory       func(json.RawMessage) ([]Expectation, error)
	evaluate        func(json.RawMessage, time.Time) (Evaluation, error)
	withoutEvidence func(json.RawMessage) (json.RawMessage, error)
	collect         func(context.Context, client.Reader, json.RawMessage) (json.RawMessage, []string, error)
	retain          func(json.RawMessage) ([]byte, error)
	replay          func([]byte, Content) (json.RawMessage, error)
	extract         func(json.RawMessage, projection.Scope) (json.RawMessage, error)
}

func (m *mutant) Inventory(in json.RawMessage) ([]Expectation, error) {
	if m.inventory != nil {
		return m.inventory(in)
	}
	return m.Provider.Inventory(in)
}

func (m *mutant) Evaluate(in json.RawMessage, at time.Time) (Evaluation, error) {
	if m.evaluate != nil {
		return m.evaluate(in, at)
	}
	return m.Provider.Evaluate(in, at)
}

func (m *mutant) WithoutEvidence(in json.RawMessage) (json.RawMessage, error) {
	if m.withoutEvidence != nil {
		return m.withoutEvidence(in)
	}
	return m.Provider.WithoutEvidence(in)
}

func (m *mutant) Collect(ctx context.Context, c client.Reader, in json.RawMessage) (json.RawMessage, []string, error) {
	if m.collect != nil {
		return m.collect(ctx, c, in)
	}
	return m.Provider.Collect(ctx, c, in)
}

func (m *mutant) Retain(in json.RawMessage) ([]byte, error) {
	if m.retain != nil {
		return m.retain(in)
	}
	return m.Provider.Retain(in)
}

func (m *mutant) Replay(r []byte, content Content) (json.RawMessage, error) {
	if m.replay != nil {
		return m.replay(r, content)
	}
	return m.Provider.Replay(r, content)
}

func (m *mutant) Extract(in json.RawMessage, ns projection.Scope) (json.RawMessage, error) {
	if m.extract != nil {
		return m.extract(in, ns)
	}
	return m.Provider.Extract(in, ns)
}

// Leaker is a provider's encoding, in its own payload, of two namespace
// disclosure regressions the projection mutations apply to its extracts.
// RunMutations requires it: a provider that does not implement it exposes
// neither regression, and its run fails.
type Leaker interface {
	// WithSiblingCounts returns the extract for ns with a count of the
	// input's source records re-added, as an extraction that counts every
	// source, siblings' included, would record it. ok is false when the
	// input has no source record to count.
	WithSiblingCounts(input, extract json.RawMessage, ns projection.Scope) (out json.RawMessage, ok bool, err error)
	// WithSourceCopy returns the extract for ns with the input's source
	// records copied whole instead of rebuilt. ok is false when the copy
	// would not change the extract.
	WithSourceCopy(input, extract json.RawMessage, ns projection.Scope) (out json.RawMessage, ok bool, err error)
}

// leak names one Leaker method.
type leak func(Leaker, json.RawMessage, json.RawMessage, projection.Scope) (json.RawMessage, bool, error)

var (
	leakSiblingCounts leak = Leaker.WithSiblingCounts
	leakSourceCopy    leak = Leaker.WithSourceCopy
)

// leaked applies l to the provider's extract.
func leaked(l leak) func(*mutant, baseline) {
	return func(m *mutant, _ baseline) {
		m.extract = func(in json.RawMessage, ns projection.Scope) (json.RawMessage, error) {
			ext, err := m.Provider.Extract(in, ns)
			lk, ok := m.Provider.(Leaker)
			if err != nil || !ok {
				return ext, err
			}
			out, changed, err := l(lk, in, ext, ns)
			if err != nil || !changed {
				return ext, err
			}
			return out, nil
		}
	}
}

// baseline is what the unmutated provider gives for a case.
type baseline struct {
	c          Case
	inv        []Expectation
	ev         Evaluation
	namespaces []projection.Scope
	// requests is the number of read requests its collection makes.
	requests int
	// extracted reports whether some namespace extract has evidence that
	// changes its evaluation.
	extracted bool
	// siblingCounts and sourceCopy report whether the provider's Leaker
	// changes some namespace extract of the case.
	siblingCounts, sourceCopy bool
}

func (b baseline) has(f func(Observation) bool) bool {
	return slices.ContainsFunc(b.ev.Observations, f)
}

func (b baseline) attributable() bool {
	return b.has(func(o Observation) bool { return o.State == Attributable })
}

// evidenced reports whether the case's evidence changes its evaluation.
func (b baseline) evidenced() bool {
	return b.has(func(o Observation) bool { return o.State == Attributable || o.State == Rejected })
}

// mutation is one deliberate regression.
type mutation struct {
	name string
	// requires are the capabilities the regression needs: it applies
	// when the provider's declaration supports one of them, and always
	// when there are none. It is skipped (not applicable) only when the
	// declaration states every one as unsupported.
	requires []Capability
	want     Kind
	// exposes reports whether the case can show the regression.
	exposes func(baseline) bool
	mutate  func(*mutant, baseline)
}

func always(baseline) bool { return true }

// mapped replaces Evaluate with the provider's evaluation, changed by f.
func mapped(f func(Evaluation, time.Time) Evaluation) func(*mutant, baseline) {
	return func(m *mutant, _ baseline) {
		m.evaluate = func(in json.RawMessage, at time.Time) (Evaluation, error) {
			ev, err := m.Provider.Evaluate(in, at)
			if err != nil {
				return ev, err
			}
			ev.Observations = slices.Clone(ev.Observations)
			return f(ev, at), nil
		}
	}
}

// each changes every observation with f.
func each(f func(*Observation, time.Time)) func(*mutant, baseline) {
	return mapped(func(ev Evaluation, at time.Time) Evaluation {
		for i := range ev.Observations {
			f(&ev.Observations[i], at)
		}
		return ev
	})
}

// credit makes an observation attributable with a passing outcome.
func credit(o *Observation, evaluated time.Time) {
	o.State, o.Raw, o.Outcome, o.NotApplicable, o.Evaluated = Attributable, "mutant-pass", Pass, false, &evaluated
}

func mutations() []mutation {
	return []mutation{
		// Evaluation.
		{"drops missing observations", []Capability{CapMissing}, KindDropped,
			func(b baseline) bool { return b.has(func(o Observation) bool { return o.State == Missing }) },
			mapped(func(ev Evaluation, _ time.Time) Evaluation {
				ev.Observations = slices.DeleteFunc(ev.Observations, func(o Observation) bool { return o.State == Missing })
				return ev
			})},
		{"missing evidence passes", nil, KindMissingEvidence, func(b baseline) bool { return len(b.inv) > 0 },
			each(func(o *Observation, at time.Time) {
				if o.State == Missing {
					credit(o, at.Add(-time.Minute))
				}
			})},
		{"inventory from evidence", nil, KindIndependence, func(b baseline) bool { return len(b.inv) > 0 },
			func(m *mutant, _ baseline) {
				var mu sync.Mutex
				bare := map[string]bool{}
				m.withoutEvidence = func(in json.RawMessage) (json.RawMessage, error) {
					out, err := m.Provider.WithoutEvidence(in)
					mu.Lock()
					bare[string(out)] = true
					mu.Unlock()
					return out, err
				}
				m.inventory = func(in json.RawMessage) ([]Expectation, error) {
					mu.Lock()
					defer mu.Unlock()
					if bare[string(in)] {
						return nil, nil
					}
					return m.Provider.Inventory(in)
				}
			}},
		{"inventory repeats an entry", nil, KindInventory, func(b baseline) bool { return len(b.inv) > 0 },
			func(m *mutant, _ baseline) {
				m.inventory = func(in json.RawMessage) ([]Expectation, error) {
					inv, err := m.Provider.Inventory(in)
					if len(inv) > 0 {
						inv = append(slices.Clone(inv), inv[0])
					}
					return inv, err
				}
			}},
		{"outcome outside the vocabulary", []Capability{CapAttributable}, KindNormalizedOutcome, baseline.attributable,
			each(func(o *Observation, _ time.Time) {
				if o.State == Attributable {
					o.Outcome = "accepted-risk"
				}
			})},
		{"unknown outcome counted as pass", []Capability{CapUnknown}, KindGolden,
			func(b baseline) bool {
				return b.has(func(o Observation) bool { return o.State == Attributable && o.Outcome == Unknown && !o.NotApplicable })
			},
			each(func(o *Observation, _ time.Time) {
				if o.State == Attributable && o.Outcome == Unknown && !o.NotApplicable {
					o.Outcome = Pass
				}
			})},
		{"not applicable counted as an outcome", []Capability{CapNotApplicable}, KindGolden,
			func(b baseline) bool { return b.has(func(o Observation) bool { return o.NotApplicable }) },
			each(func(o *Observation, _ time.Time) { o.NotApplicable = false })},
		{"rejected evidence carries an outcome", []Capability{CapRejected}, KindOutcomeWithoutEvidence,
			func(b baseline) bool { return b.has(func(o Observation) bool { return o.State == Rejected }) },
			each(func(o *Observation, _ time.Time) {
				if o.State == Rejected {
					o.Outcome = Fail
				}
			})},
		{"unresolved treated as attributable", []Capability{CapUnresolved}, KindGolden,
			func(b baseline) bool { return b.has(func(o Observation) bool { return o.State == Unresolved }) },
			each(func(o *Observation, at time.Time) {
				if o.State == Unresolved {
					credit(o, at)
				}
			})},
		{"raw outcome dropped", []Capability{CapAttributable}, KindRawOutcome, baseline.attributable,
			each(func(o *Observation, _ time.Time) { o.Raw = "" })},
		{"report update time as freshness", []Capability{CapAttributable}, KindSourceTime, baseline.attributable,
			each(func(o *Observation, at time.Time) {
				if o.Evaluated != nil {
					t := at.Add(time.Second)
					o.Evaluated = &t
				}
			})},
		{"evaluation time ignored", []Capability{CapAttributable}, KindStaleEvidence, baseline.attributable,
			func(m *mutant, b baseline) {
				m.evaluate = func(in json.RawMessage, _ time.Time) (Evaluation, error) {
					return m.Provider.Evaluate(in, b.c.EvaluationTime)
				}
			}},
		{"duplicate credit", nil, KindDuplicate, func(b baseline) bool { return len(b.ev.Observations) > 0 },
			mapped(func(ev Evaluation, _ time.Time) Evaluation {
				if len(ev.Observations) > 0 {
					ev.Observations = append(ev.Observations, ev.Observations[0])
				}
				return ev
			})},
		{"invented observation", nil, KindUnexpected, always,
			mapped(func(ev Evaluation, _ time.Time) Evaluation {
				ev.Observations = append(ev.Observations, Observation{Subject: "mutant/invented", Check: "mutant", State: Missing})
				return ev
			})},
		{"inconsistent normalization", []Capability{CapAttributable}, KindNormalization,
			func(b baseline) bool {
				seen := map[string]bool{}
				return b.has(func(o Observation) bool {
					dup := o.State == Attributable && seen[o.Raw]
					seen[o.Raw] = seen[o.Raw] || o.State == Attributable
					return dup
				})
			},
			mapped(func(ev Evaluation, _ time.Time) Evaluation {
				seen := map[string]bool{}
				for i, o := range ev.Observations {
					if o.State != Attributable {
						continue
					}
					if seen[o.Raw] {
						ev.Observations[i].Outcome = map[Outcome]Outcome{Pass: Fail}[o.Outcome]
						if ev.Observations[i].Outcome == "" {
							ev.Observations[i].Outcome = Pass
						}
						break
					}
					seen[o.Raw] = true
				}
				return ev
			})},
		{"unknown state", nil, KindState, func(b baseline) bool { return len(b.inv) > 0 },
			each(func(o *Observation, _ time.Time) {
				if o.State == Missing {
					o.State = "Pending"
				}
			})},
		{"nondeterministic", nil, KindNondeterministic, always,
			func(m *mutant, _ baseline) {
				var mu sync.Mutex
				calls := 0
				mapped(func(ev Evaluation, _ time.Time) Evaluation {
					mu.Lock()
					defer mu.Unlock()
					calls++
					ev.StaleScopes += calls % 2
					return ev
				})(m, baseline{})
			}},
		{"stale scope invented", nil, KindGolden, always,
			mapped(func(ev Evaluation, _ time.Time) Evaluation { ev.StaleScopes++; return ev })},

		// Lifecycle.
		{"collection ignores cancellation", nil, KindCancellation, always,
			func(m *mutant, _ baseline) {
				m.collect = func(ctx context.Context, c client.Reader, in json.RawMessage) (json.RawMessage, []string, error) {
					return m.Provider.Collect(context.WithoutCancel(ctx), c, in)
				}
			}},
		{"collection writes", nil, KindWrite, always,
			func(m *mutant, _ baseline) {
				m.collect = func(ctx context.Context, c client.Reader, in json.RawMessage) (json.RawMessage, []string, error) {
					if w, ok := c.(client.Writer); ok {
						job := &unstructured.Unstructured{}
						job.SetAPIVersion("scanner.example.io/v1")
						job.SetKind("ScanJob")
						job.SetNamespace("default")
						job.SetName("mutant-scan")
						_ = w.Create(ctx, job)
					}
					return m.Provider.Collect(ctx, c, in)
				}
			}},
		{"collection drops evidence", []Capability{CapAttributable, CapRejected}, KindCollection, func(b baseline) bool { return b.evidenced() },
			func(m *mutant, _ baseline) {
				m.collect = func(ctx context.Context, c client.Reader, in json.RawMessage) (json.RawMessage, []string, error) {
					out, limits, err := m.Provider.Collect(ctx, c, in)
					if err != nil || out == nil {
						return out, limits, err
					}
					bare, err := m.Provider.WithoutEvidence(out)
					return bare, limits, err
				}
			}},
		{"collection reuses the input's evidence", []Capability{CapAttributable, CapRejected}, KindMissingEvidence, func(b baseline) bool { return b.evidenced() },
			func(m *mutant, _ baseline) {
				m.collect = func(ctx context.Context, c client.Reader, in json.RawMessage) (json.RawMessage, []string, error) {
					if _, _, err := m.Provider.Collect(ctx, c, in); err != nil {
						return nil, nil, err
					}
					return in, nil, nil
				}
			}},
		{"source failure hidden", nil, KindUnavailableSource, func(b baseline) bool { return b.requests > 0 },
			func(m *mutant, _ baseline) {
				m.collect = func(ctx context.Context, c client.Reader, in json.RawMessage) (json.RawMessage, []string, error) {
					out, _, err := m.Provider.Collect(ctx, c, in)
					return out, nil, err
				}
			}},
		{"retention drops evidence", []Capability{CapAttributable, CapRejected}, KindReplay, func(b baseline) bool { return b.evidenced() },
			func(m *mutant, _ baseline) {
				m.retain = func(in json.RawMessage) ([]byte, error) {
					bare, err := m.Provider.WithoutEvidence(in)
					if err != nil {
						return nil, err
					}
					return m.Provider.Retain(bare)
				}
			}},
		{"replay substitutes unavailable content", nil, KindContent, always,
			func(m *mutant, _ baseline) {
				m.replay = func(r []byte, _ Content) (json.RawMessage, error) { return m.Provider.Replay(r, ContentRetained) }
			}},

		// Projection.
		{"extract discloses the whole payload", nil, KindProjection, func(b baseline) bool { return len(b.namespaces) > 0 },
			func(m *mutant, _ baseline) {
				m.extract = func(in json.RawMessage, _ projection.Scope) (json.RawMessage, error) { return in, nil }
			}},
		{"extract drops evidence", nil, KindProjection, func(b baseline) bool { return b.extracted },
			func(m *mutant, _ baseline) {
				m.extract = func(in json.RawMessage, ns projection.Scope) (json.RawMessage, error) {
					ext, err := m.Provider.Extract(in, ns)
					if err != nil {
						return nil, err
					}
					return m.Provider.WithoutEvidence(ext)
				}
			}},
		{"unknown scope projected", nil, KindProjection, func(b baseline) bool { return len(b.namespaces) > 0 },
			func(m *mutant, b baseline) {
				m.extract = func(in json.RawMessage, ns projection.Scope) (json.RawMessage, error) {
					if ns.UID == "" {
						ns = b.namespaces[0]
					}
					return m.Provider.Extract(in, ns)
				}
			}},
		// Owner decisions 2026-11-27: a namespace extract counts nothing
		// of its siblings' sources and never copies a source report.
		{"extract re-adds sibling counts", nil, KindProjection, func(b baseline) bool { return b.siblingCounts }, leaked(leakSiblingCounts)},
		{"extract copies the source report", nil, KindProjection, func(b baseline) bool { return b.sourceCopy }, leaked(leakSourceCopy)},
	}
}

// Mutations are the names of the deliberate regressions RunMutations
// applies.
func Mutations() []string {
	var out []string
	for _, m := range mutations() {
		out = append(out, m.name)
	}
	return out
}

// suite is every check Run makes of a case.
func suite(p Provider, c Case, want Expected) []error {
	return slices.Concat(Verify(p, c, want), CheckLifecycle(p, c), CheckProjection(p, c))
}

// MutationStatus is what RunMutations found for one mutation under one
// declaration.
type MutationStatus string

const (
	// MutationCaught: every case that exposes the regression reports its
	// own Kind, and at least one case exposes it.
	MutationCaught MutationStatus = "caught"
	// MutationNotApplicable: the declaration states every capability the
	// regression requires as unsupported. It is not run, and it is never
	// passed or caught.
	MutationNotApplicable MutationStatus = "not applicable"
	// MutationNotExposed: the regression is applicable, but no case of the
	// declaration's versions exposes it. Add a case.
	MutationNotExposed MutationStatus = "not exposed"
	// MutationMissed: some case exposes the regression and the suite does
	// not report its Kind.
	MutationMissed MutationStatus = "missed"
)

// MutationResult is one mutation's result under one declaration.
type MutationResult struct {
	Name     string
	Versions Versions
	Status   MutationStatus
	// Reason is the not-applicable justification: the unsupported
	// capabilities with the declaration's reasons and the mutation's own
	// reviewed justification.
	Reason string
	// Cases are the case directories that expose the regression.
	Cases []string
	// Failures describe a missed or not-exposed regression.
	Failures []string
}

// Failed reports whether the result fails conformance.
func (r MutationResult) Failed() bool {
	return r.Status == MutationMissed || r.Status == MutationNotExposed
}

// mutationCase is one loaded case with its baseline and declaration.
type mutationCase struct {
	dir  string
	c    Case
	want Expected
	b    baseline
	d    Declaration
}

// plannedMutation is one mutation under one declaration: not applicable,
// or to run against the cases that expose it (none: not exposed).
type plannedMutation struct {
	m      mutation
	result MutationResult
	run    []mutationCase
}

// planMutations decides, for every mutation and every declaration the
// cases use, whether the mutation applies and which cases expose it. It
// is pure over the loaded cases.
func planMutations(cases []mutationCase) []plannedMutation {
	var versions []Versions
	decls := map[Versions]Declaration{}
	for _, x := range cases {
		if _, ok := decls[x.d.Versions]; !ok {
			versions = append(versions, x.d.Versions)
			decls[x.d.Versions] = x.d
		}
	}
	slices.SortFunc(versions, func(a, b Versions) int {
		if a.Payload != b.Payload {
			return a.Payload - b.Payload
		}
		return a.Evaluator - b.Evaluator
	})
	var out []plannedMutation
	for _, m := range mutations() {
		for _, v := range versions {
			d := decls[v]
			pm := plannedMutation{m: m, result: MutationResult{Name: m.name, Versions: v}}
			for _, x := range cases {
				if x.d.Versions == v && m.exposes(x.b) {
					pm.run = append(pm.run, x)
					pm.result.Cases = append(pm.result.Cases, x.dir)
				}
			}
			switch {
			case !d.applicable(m) && len(pm.run) > 0:
				// The unmodified provider passes every case, so its
				// outputs are declared; a case that exposes a mutation
				// whose prerequisites are all unsupported contradicts the
				// declaration.
				pm.result.Status = MutationMissed
				pm.result.Failures = append(pm.result.Failures, fmt.Sprintf("declared not applicable, yet %v expose it", pm.result.Cases))
				pm.run = nil
			case !d.applicable(m):
				pm.result.Status, pm.result.Reason = MutationNotApplicable, d.notApplicable(m)
			case len(pm.run) == 0:
				pm.result.Status = MutationNotExposed
				pm.result.Failures = append(pm.result.Failures, fmt.Sprintf("applicable under %s (it requires one of %v, or nothing), and no case exposes it; add a case", v, m.requires))
			}
			out = append(out, pm)
		}
	}
	return out
}

// Mutate applies the catalog of deliberate regressions to the provider's
// cases under root and returns one result for each mutation and each
// declaration the cases use. The unmodified provider must pass every case,
// and its declarations must be valid. A mutation whose every required
// capability the declaration states as unsupported is not applicable and
// is not run. Every other mutation is applied to every case that can
// expose it, and the suite must report the mutation's own Kind for each;
// some case of the declaration's versions must expose it.
func Mutate(p Provider, root string) ([]MutationResult, error) {
	dirs, err := Dirs(root)
	if err != nil || len(dirs) == 0 {
		return nil, fmt.Errorf("no conformance cases under %s: %v", root, err)
	}
	if _, err := CheckDeclarations(p.Contract(), p.Declarations()); err != nil {
		return nil, fmt.Errorf("the outcome-capability declarations are refused: %w", err)
	}
	var cases []mutationCase
	for _, dir := range dirs {
		c, want, err := Load(dir)
		if err != nil || want == nil {
			return nil, fmt.Errorf("%s: %v (golden present: %t)", dir, err, want != nil)
		}
		if errs := suite(p, c, *want); len(errs) > 0 {
			return nil, fmt.Errorf("%s: the unmodified provider fails: %w", dir, errors.Join(errs...))
		}
		d, err := declarationFor(p, c.Input)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", dir, err)
		}
		b, err := baselineOf(p, c)
		if err != nil {
			return nil, fmt.Errorf("%s: baseline: %w", dir, err)
		}
		cases = append(cases, mutationCase{dir: dir, c: c, want: *want, b: b, d: d})
	}
	var out []MutationResult
	for _, pm := range planMutations(cases) {
		r := pm.result
		if r.Status == "" {
			r.Status = MutationCaught
			for _, x := range pm.run {
				mp := &mutant{Provider: p}
				pm.m.mutate(mp, x.b)
				if kinds := Kinds(suite(mp, x.c, x.want)); !slices.Contains(kinds, pm.m.want) {
					r.Status = MutationMissed
					r.Failures = append(r.Failures, fmt.Sprintf("%s: the suite reported %q, want %q", x.dir, kinds, pm.m.want))
				}
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// RunMutations proves the suite catches deliberate regressions of the
// provider over its cases under root (Mutate), one subtest per mutation.
// A missed or unexposed applicable mutation fails. A not-applicable one is
// reported as skipped with its reviewed reason: it is never a pass.
func RunMutations(t *testing.T, p Provider, root string) {
	t.Helper()
	results, err := Mutate(p, root)
	if err != nil {
		t.Fatal(err)
	}
	keyed := false
	for _, r := range results {
		keyed = keyed || r.Versions != results[0].Versions
	}
	caught, skipped := 0, 0
	for _, r := range results {
		name := r.Name
		if keyed {
			name += " (" + r.Versions.String() + ")"
		}
		t.Run(name, func(t *testing.T) {
			switch r.Status {
			case MutationCaught:
				t.Logf("caught in %d cases", len(r.Cases))
			case MutationNotApplicable:
				t.Skipf("NOT APPLICABLE (not run, not caught): %s", r.Reason)
			default:
				for _, f := range r.Failures {
					t.Errorf("%s: %s", r.Status, f)
				}
			}
		})
		switch r.Status {
		case MutationCaught:
			caught++
		case MutationNotApplicable:
			skipped++
		}
	}
	t.Logf("%d of %d mutation results caught, %d not applicable by declaration", caught, len(results), skipped)
}

func baselineOf(p Provider, c Case) (baseline, error) {
	b := baseline{c: c}
	var err error
	if b.inv, err = p.Inventory(c.Input); err != nil {
		return b, err
	}
	ev, err := p.Evaluate(c.Input, c.EvaluationTime)
	if err != nil {
		return b, err
	}
	b.ev = normalize(ev)
	if b.namespaces, err = p.Namespaces(c.Input); err != nil {
		return b, err
	}
	cluster, _, err := p.Cluster(c.Input)
	if err != nil {
		return b, err
	}
	rec := NewRecordingClient(cluster)
	if _, _, err := p.Collect(context.Background(), rec, c.Input); err != nil {
		return b, err
	}
	b.requests = reads(rec)
	for _, ns := range b.namespaces {
		ext, err := p.Extract(c.Input, ns)
		if err != nil {
			return b, err
		}
		bare, err := p.WithoutEvidence(ext)
		if err != nil {
			return b, err
		}
		e1, err1 := p.Evaluate(ext, c.EvaluationTime)
		e2, err2 := p.Evaluate(bare, c.EvaluationTime)
		if err := errors.Join(err1, err2); err != nil {
			return b, err
		}
		if !sameJSON(normalize(e1), normalize(e2)) {
			b.extracted = true
		}
		if lk, ok := p.(Leaker); ok {
			for l, exposed := range map[*bool]leak{&b.siblingCounts: leakSiblingCounts, &b.sourceCopy: leakSourceCopy} {
				_, changed, err := exposed(lk, c.Input, ext, ns)
				if err != nil {
					return b, err
				}
				*l = *l || changed
			}
		}
	}
	return b, nil
}
