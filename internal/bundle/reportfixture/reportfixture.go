// Package reportfixture is the release fixture contract for reporting-only
// bundle content (add-policy-bundle-distribution task 6.6, design Decision
// 8). The engine contract keeps its Kyverno fixtures; a bundle under any
// other provider contract is tested by the pure evaluator explicitly
// supported for exactly that pinned contract.
//
// A fixture is data only: a versioned, strictly decoded JSON document with
// the contract, an explicit evaluation time, the provider's frozen input
// payload and the expected result (every observation, the evidence summary
// with its completeness, and the outcome counts). It cannot name a command,
// an executable, an endpoint or a provider to install: unknown fields are
// refused. Run evaluates it with the evaluator alone, which reads no
// cluster, scanner, registry or clock, and refuses any difference from the
// expected result. There is no default evaluator and no fallback.
//
// The package is provider neutral: it imports no provider package. A
// provider supplies its Evaluator; the release tool decides which
// evaluators a Set supports.
package reportfixture

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/backend-bunny/Konstapel/internal/publication"
)

const (
	// Format identifies the fixture document format. Other formats are
	// refused, never interpreted.
	Format = "konstapel.policy.bundle.reporting-fixture/v1"
	// FileName is the base name of a reporting fixture in a bundle payload
	// (role "test").
	FileName = "reporting-fixture.json"
	// MaxBytes bounds one fixture document.
	MaxBytes = 1 << 20
)

// contractPattern is a pinned provider contract, name/vN, as the bundle
// descriptor requires it.
var contractPattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*/v[0-9]+$`)

var printable = regexp.MustCompile(`^[\x21-\x7e]([\x20-\x7e]{0,126}[\x21-\x7e])?$`)

// Pinned reports whether contract is a pinned name/vN provider contract.
func Pinned(contract string) bool { return contractPattern.MatchString(contract) }

// State is a provider-neutral evidence state of one observation.
type State string

const (
	Attributable State = "Attributable"
	Missing      State = "Missing"
	Rejected     State = "Rejected"
	Unresolved   State = "Unresolved"
)

// Outcome is a normalized check outcome.
type Outcome string

const (
	Pass    Outcome = "pass"
	Fail    Outcome = "fail"
	Error   Outcome = "error"
	Skip    Outcome = "skip"
	Unknown Outcome = "unknown"
)

// Observation is the evaluation of one subject and check. Raw, Outcome,
// NotApplicable and Evaluated are set only for attributable evidence.
type Observation struct {
	Subject       string     `json:"subject"`
	Check         string     `json:"check"`
	State         State      `json:"state"`
	Raw           string     `json:"raw,omitempty"`
	Outcome       Outcome    `json:"outcome,omitempty"`
	NotApplicable bool       `json:"notApplicable,omitempty"`
	Evaluated     *time.Time `json:"evaluated,omitempty"`
}

// Evaluation is what an evaluator returns for one input.
type Evaluation struct {
	Observations []Observation
	// StaleScopes counts scopes whose expected checks are unknown; any makes
	// the evidence Incomplete.
	StaleScopes int
}

// Expected is a fixture's expected result: findings and completeness.
type Expected struct {
	Observations []Observation               `json:"observations"`
	Evidence     publication.EvidenceSummary `json:"evidence"`
	Outcomes     publication.OutcomeCounts   `json:"outcomes"`
}

// Fixture is one reporting fixture document.
type Fixture struct {
	Format      string `json:"format"`
	Contract    string `json:"contract"`
	Description string `json:"description"`
	// EvaluationTime is the explicit evaluation boundary.
	EvaluationTime time.Time `json:"evaluationTime"`
	// Input is the provider's frozen input payload, decoded only by its
	// evaluator.
	Input    json.RawMessage `json:"input"`
	Expected Expected        `json:"expected"`
}

// Identity names an evaluator and its version in release evidence.
type Identity struct {
	Name    string
	Version string
}

// Evaluator is one provider's pure fixture evaluator for one pinned
// contract. Evaluate must read only its arguments: no cluster, scanner,
// registry, network or clock.
type Evaluator interface {
	Contract() string
	Identity() Identity
	// TestOnly marks an evaluator that may never validate a real release.
	TestOnly() bool
	// Evaluate decodes the input strictly (an incompatible input is an
	// error) and evaluates it at the explicit time.
	Evaluate(input json.RawMessage, at time.Time) (Evaluation, error)
}

// ErrUnsupported is returned for a contract no evaluator in the set
// supports.
var ErrUnsupported = errors.New("no supported reporting fixture evaluator")

// Set is the explicit set of evaluators a release tool supports, keyed by
// exact contract. The zero value supports nothing.
type Set struct {
	byContract map[string]Evaluator
}

// NewSet returns a set of evaluators with pinned, distinct contracts and
// printable identities.
func NewSet(evs ...Evaluator) (*Set, error) {
	s := &Set{byContract: map[string]Evaluator{}}
	for _, e := range evs {
		if e == nil {
			return nil, errors.New("nil evaluator")
		}
		c, id := e.Contract(), e.Identity()
		if !Pinned(c) {
			return nil, fmt.Errorf("evaluator contract %q is not a pinned name/vN contract", c)
		}
		if !printable.MatchString(id.Name) || !printable.MatchString(id.Version) || strings.ContainsRune(id.Name, ' ') {
			return nil, fmt.Errorf("evaluator for %s needs a printable name without spaces and a version, got %q %q", c, id.Name, id.Version)
		}
		if _, dup := s.byContract[c]; dup {
			return nil, fmt.Errorf("two evaluators for %s", c)
		}
		s.byContract[c] = e
	}
	return s, nil
}

// Lookup returns the evaluator for exactly contract. Nothing else matches:
// no default, no other version and no fallback.
func (s *Set) Lookup(contract string) (Evaluator, error) {
	if !Pinned(contract) {
		return nil, fmt.Errorf("%w: contract %q is not pinned to a version", ErrUnsupported, contract)
	}
	if s != nil {
		if e, ok := s.byContract[contract]; ok {
			return e, nil
		}
	}
	return nil, fmt.Errorf("%w for %s (supported: %v)", ErrUnsupported, contract, s.Contracts())
}

// Contracts lists the supported contracts, sorted.
func (s *Set) Contracts() []string {
	if s == nil {
		return []string{}
	}
	out := make([]string, 0, len(s.byContract))
	for c := range s.byContract {
		out = append(out, c)
	}
	slices.Sort(out)
	return out
}

// Parse decodes a fixture strictly: bounded, the known format, no unknown
// fields, no trailing data, a pinned contract, an explicit time, an input
// and a well-formed expected result whose summary matches its observations.
func Parse(raw []byte) (Fixture, error) {
	var f Fixture
	if len(raw) == 0 || len(raw) > MaxBytes {
		return f, fmt.Errorf("fixture is %d bytes; want 1 to %d", len(raw), MaxBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return f, fmt.Errorf("fixture: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return f, errors.New("fixture has trailing data")
	}
	switch {
	case f.Format != Format:
		return f, fmt.Errorf("fixture format %q is not %q", f.Format, Format)
	case !Pinned(f.Contract):
		return f, fmt.Errorf("fixture contract %q is not a pinned name/vN contract", f.Contract)
	case f.EvaluationTime.IsZero():
		return f, errors.New("fixture has no explicit evaluationTime")
	case len(bytes.TrimSpace(f.Input)) == 0 || bytes.Equal(bytes.TrimSpace(f.Input), []byte("null")):
		return f, errors.New("fixture has no input")
	case f.Expected.Observations == nil:
		return f, errors.New("fixture states no expected observations")
	}
	if err := checkObservations(f.Expected.Observations); err != nil {
		return f, fmt.Errorf("expected: %w", err)
	}
	if err := f.Expected.Evidence.Validate(); err != nil {
		return f, fmt.Errorf("expected evidence: %w", err)
	}
	if f.Expected.Evidence.Completeness == publication.NoTargets {
		return f, errors.New("expected evidence is NoTargets; a fixture must expect observations")
	}
	ev, out := Summarize(Evaluation{Observations: f.Expected.Observations, StaleScopes: f.Expected.Evidence.StaleScopes})
	if ev != f.Expected.Evidence || out != f.Expected.Outcomes {
		return f, fmt.Errorf("expected evidence %+v and outcomes %+v do not summarize the expected observations (%+v, %+v)", f.Expected.Evidence, f.Expected.Outcomes, ev, out)
	}
	return f, nil
}

// checkObservations enforces the shape every observation list must have:
// unique subject and check pairs, known states, and outcomes only for
// attributable evidence (unknown evidence is never a pass).
func checkObservations(obs []Observation) error {
	seen := map[[2]string]bool{}
	var errs []error
	for _, o := range obs {
		k := [2]string{o.Subject, o.Check}
		if o.Subject == "" || o.Check == "" {
			errs = append(errs, fmt.Errorf("observation %+v lacks a subject or check", o))
		}
		if seen[k] {
			errs = append(errs, fmt.Errorf("%s / %s is observed twice", o.Subject, o.Check))
		}
		seen[k] = true
		switch o.State {
		case Attributable:
			switch o.Outcome {
			case Pass, Fail, Error, Skip, Unknown:
			default:
				errs = append(errs, fmt.Errorf("%s / %s: attributable evidence has outcome %q", o.Subject, o.Check, o.Outcome))
			}
			if o.Raw == "" || o.Evaluated == nil {
				errs = append(errs, fmt.Errorf("%s / %s: attributable evidence needs its raw outcome and evaluation time", o.Subject, o.Check))
			}
			if o.NotApplicable && o.Outcome == Pass {
				errs = append(errs, fmt.Errorf("%s / %s: not-applicable evidence is never a pass", o.Subject, o.Check))
			}
		case Missing, Rejected, Unresolved:
			if o.Raw != "" || o.Outcome != "" || o.NotApplicable || o.Evaluated != nil {
				errs = append(errs, fmt.Errorf("%s / %s: %s evidence carries an outcome", o.Subject, o.Check, o.State))
			}
		default:
			errs = append(errs, fmt.Errorf("%s / %s: unknown state %q", o.Subject, o.Check, o.State))
		}
	}
	return errors.Join(errs...)
}

// Summarize counts evidence states and outcomes in the shared summary
// vocabulary. Not-applicable evidence is attributable but not a pass.
func Summarize(ev Evaluation) (publication.EvidenceSummary, publication.OutcomeCounts) {
	e := publication.EvidenceSummary{Expected: len(ev.Observations), StaleScopes: ev.StaleScopes}
	var o publication.OutcomeCounts
	for _, obs := range ev.Observations {
		switch obs.State {
		case Attributable:
			e.Attributable++
			if obs.NotApplicable {
				o.NotApplicable++
				continue
			}
			switch obs.Outcome {
			case Pass:
				o.Pass++
			case Fail:
				o.Fail++
			case Error:
				o.Error++
			case Skip:
				o.Skip++
			default:
				o.Unknown++
			}
		case Missing:
			e.Missing++
		case Rejected:
			e.Rejected++
		default:
			e.Unresolved++
		}
	}
	switch {
	case e.Expected == 0 && e.StaleScopes == 0:
		e.Completeness = publication.NoTargets
	case e.Attributable == e.Expected && e.StaleScopes == 0:
		e.Completeness = publication.Complete
	default:
		e.Completeness = publication.Incomplete
	}
	return e, o
}

// Result is a fixture's passing result as release evidence records it.
type Result struct {
	Evidence publication.EvidenceSummary
	Outcomes publication.OutcomeCounts
}

// Run evaluates a parsed fixture with ev and returns its result only when
// the evaluation equals the expected one exactly: every observation, the
// evidence summary with its completeness, and the outcome counts. The
// evaluator must implement the fixture's contract, accept its input and be
// deterministic for the same input and time.
func Run(ev Evaluator, f Fixture) (Result, error) {
	if ev == nil {
		return Result{}, errors.New("no evaluator")
	}
	if f.Contract != ev.Contract() {
		return Result{}, fmt.Errorf("fixture is for %s, the evaluator implements %s", f.Contract, ev.Contract())
	}
	got, err := ev.Evaluate(f.Input, f.EvaluationTime)
	if err != nil {
		return Result{}, fmt.Errorf("incompatible input: %w", err)
	}
	again, err := ev.Evaluate(f.Input, f.EvaluationTime)
	if err != nil {
		return Result{}, fmt.Errorf("incompatible input on re-evaluation: %w", err)
	}
	got, again = normalize(got), normalize(again)
	if !sameJSON(got, again) {
		return Result{}, errors.New("evaluation is not deterministic for the same input and time")
	}
	if err := checkObservations(got.Observations); err != nil {
		return Result{}, fmt.Errorf("evaluation: %w", err)
	}
	e, o := Summarize(got)
	want := normalize(Evaluation{Observations: f.Expected.Observations, StaleScopes: f.Expected.Evidence.StaleScopes})
	var diffs []string
	if !sameJSON(got.Observations, want.Observations) {
		g, _ := json.Marshal(got.Observations)
		diffs = append(diffs, "observations: got "+string(g))
	}
	if e != f.Expected.Evidence {
		diffs = append(diffs, fmt.Sprintf("evidence: got %+v, want %+v", e, f.Expected.Evidence))
	}
	if o != f.Expected.Outcomes {
		diffs = append(diffs, fmt.Sprintf("outcomes: got %+v, want %+v", o, f.Expected.Outcomes))
	}
	if len(diffs) > 0 {
		return Result{}, fmt.Errorf("evaluation differs from the expected result:\n%s", strings.Join(diffs, "\n"))
	}
	return Result{Evidence: e, Outcomes: o}, nil
}

// Coverage checks that a bundle's fixtures name only its checks and, for
// each check, expect passing, failing and incomplete (non-attributable)
// evidence, and that at least one fixture expects Complete and one
// Incomplete evidence. Fixtures then prove completeness as well as
// findings for every check.
func Coverage(checks []string, fixtures []Fixture) error {
	type cov struct{ pass, fail, incomplete bool }
	got := map[string]*cov{}
	for _, c := range checks {
		got[c] = &cov{}
	}
	var complete, incomplete bool
	var errs []error
	for _, f := range fixtures {
		switch f.Expected.Evidence.Completeness {
		case publication.Complete:
			complete = true
		case publication.Incomplete:
			incomplete = true
		}
		for _, o := range f.Expected.Observations {
			c, ok := got[o.Check]
			if !ok {
				errs = append(errs, fmt.Errorf("fixture observes check %q, which the bundle does not declare", o.Check))
				continue
			}
			switch {
			case o.State != Attributable:
				c.incomplete = true
			case o.NotApplicable:
			case o.Outcome == Pass:
				c.pass = true
			case o.Outcome == Fail:
				c.fail = true
			}
		}
	}
	for _, name := range checks {
		c := got[name]
		var lack []string
		if !c.pass {
			lack = append(lack, "passing")
		}
		if !c.fail {
			lack = append(lack, "failing")
		}
		if !c.incomplete {
			lack = append(lack, "incomplete")
		}
		if len(lack) > 0 {
			errs = append(errs, fmt.Errorf("check %q has no fixture expecting %s evidence", name, strings.Join(lack, ", ")))
		}
	}
	if !complete || !incomplete {
		errs = append(errs, errors.New("fixtures must include at least one Complete and one Incomplete evidence result"))
	}
	return errors.Join(errs...)
}

func normalize(ev Evaluation) Evaluation {
	obs := slices.Clone(ev.Observations)
	if obs == nil {
		obs = []Observation{}
	}
	for i := range obs {
		if obs[i].Evaluated != nil {
			t := obs[i].Evaluated.UTC()
			obs[i].Evaluated = &t
		}
	}
	slices.SortFunc(obs, func(a, b Observation) int {
		return cmp.Or(cmp.Compare(a.Subject, b.Subject), cmp.Compare(a.Check, b.Check))
	})
	return Evaluation{Observations: obs, StaleScopes: ev.StaleScopes}
}

func sameJSON(a, b any) bool {
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}
