package conformance

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/provider/projection"
)

// restricted is a declaration like Trivy's under payload version 1: only
// the unknown evidence states, every outcome unsupported, and a reviewed
// justification for each mutation that needs an attributable observation.
func restricted() Declaration {
	d := Declaration{
		Contract:  "example/v1",
		Versions:  Versions{Payload: 1, Evaluator: 1},
		Supported: []Capability{CapMissing, CapRejected, CapUnresolved},
		Unsupported: map[Capability]string{
			CapAttributable: "no usable evidence", CapPass: "no pass", CapFail: "no failure", CapError: "no error",
			CapSkip: "no skip", CapUnknown: "no attributable unknown", CapNotApplicable: "no not-applicable",
		},
		NotApplicable: map[string]string{},
	}
	for _, m := range mutations() {
		if !d.applicable(m) {
			d.NotApplicable[m.name] = "reviewed: " + m.name
		}
	}
	return d
}

func full() Declaration {
	return Declaration{Contract: "example/v1", Versions: Versions{Payload: 1, Evaluator: 1}, Supported: AllCapabilities}
}

func clone(d Declaration) Declaration {
	d.Supported = slices.Clone(d.Supported)
	d.Unsupported = maps.Clone(d.Unsupported)
	d.NotApplicable = maps.Clone(d.NotApplicable)
	return d
}

// Spec "The declaration contradicts itself": the harness refuses a
// declaration that is incomplete, names an unknown capability, states one
// both ways, or contradicts itself; and a mutation's exclusion needs its
// own reviewed justification.
func TestDeclarationRefusesContradictions(t *testing.T) {
	for name, d := range map[string]Declaration{"full": full(), "restricted": restricted()} {
		if err := d.Validate("example/v1"); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if n := len(restricted().NotApplicable); n != 7 {
		t.Fatalf("%d mutations need an attributable observation, want 7", n)
	}
	for name, tc := range map[string]struct {
		edit func(*Declaration)
		want string
	}{
		"stated both ways":   {func(d *Declaration) { d.Supported = append(d.Supported, CapSkip) }, "outcome:skip is stated 2 times"},
		"repeated":           {func(d *Declaration) { d.Supported = append(d.Supported, CapMissing) }, "state:Missing is stated 2 times"},
		"unknown capability": {func(d *Declaration) { d.Unsupported["outcome:accepted-risk"] = "x" }, `capability "outcome:accepted-risk" is not one the harness knows`},
		"unstated":           {func(d *Declaration) { delete(d.Unsupported, CapSkip) }, "outcome:skip is stated neither"},
		"no reason":          {func(d *Declaration) { d.Unsupported[CapSkip] = " " }, "outcome:skip is unsupported without a reviewed reason"},
		"attributable, no outcome": {func(d *Declaration) {
			d.Supported = append(d.Supported, CapAttributable)
			delete(d.Unsupported, CapAttributable)
		}, "state:Attributable is supported but no outcome is"},
		"outcome, not attributable": {func(d *Declaration) {
			d.Supported = append(d.Supported, CapFail)
			delete(d.Unsupported, CapFail)
		}, "an outcome is supported but state:Attributable is not"},
		"unknown mutation":      {func(d *Declaration) { d.NotApplicable["no such mutation"] = "x" }, `"no such mutation", which is not a mutation`},
		"applicable mutation":   {func(d *Declaration) { d.NotApplicable["drops missing observations"] = "x" }, `mutation "drops missing observations" is applicable`},
		"unjustified exclusion": {func(d *Declaration) { delete(d.NotApplicable, "raw outcome dropped") }, `mutation "raw outcome dropped" requires one of [state:Attributable], all unsupported, and has no reviewed justification`},
		"empty justification":   {func(d *Declaration) { d.NotApplicable["raw outcome dropped"] = "" }, `mutation "raw outcome dropped" is excluded without a reviewed justification`},
		"other contract":        {func(d *Declaration) { d.Contract = "other/v1" }, `the declaration is for "other/v1"`},
		"no versions":           {func(d *Declaration) { d.Versions = Versions{} }, "needs a positive payload and evaluator version"},
		"blanket exemption":     {func(d *Declaration) { d.NotApplicable = map[string]string{} }, "has no reviewed justification of its own"},
	} {
		t.Run(name, func(t *testing.T) {
			d := clone(restricted())
			tc.edit(&d)
			if err := d.Validate("example/v1"); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
	if _, err := CheckDeclarations("example/v1", []Declaration{full(), restricted()}); err == nil || !strings.Contains(err.Error(), "declared twice") {
		t.Fatalf("two declarations for one version: %v", err)
	}
	if _, err := CheckDeclarations("example/v1", nil); err == nil {
		t.Fatal("no declaration accepted")
	}
	other := restricted()
	other.Versions.Payload = 2
	if ds, err := CheckDeclarations("example/v1", []Declaration{full(), other}); err != nil || len(ds) != 2 {
		t.Fatalf("declarations keyed by version: %v %v", ds, err)
	}
}

// Spec "The evaluator produces an undeclared outcome", and "Conformance
// keeps outcomes, states and completeness distinct": an attributable
// unknown outcome and an Unresolved state are separate capabilities.
func TestUndeclaredOutcomeFails(t *testing.T) {
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	obs := func(s State, o Outcome, na bool) Observation {
		x := Observation{Subject: "s", Check: string(s) + string(o), State: s, Outcome: o, NotApplicable: na}
		if s == Attributable {
			x.Raw, x.Evaluated = "raw", &at
		}
		return x
	}
	unknownStates := Evaluation{Observations: []Observation{obs(Missing, "", false), obs(Rejected, "", false), obs(Unresolved, "", false)}}
	if errs := undeclaredErrors(restricted(), "", unknownStates); len(errs) > 0 {
		t.Fatalf("declared states refused: %v", errs)
	}
	for _, tc := range []struct {
		o    Observation
		want []string
	}{
		{obs(Attributable, Pass, false), []string{"state:Attributable", "outcome:pass"}},
		{obs(Attributable, Fail, false), []string{"state:Attributable", "outcome:fail"}},
		{obs(Attributable, Unknown, false), []string{"state:Attributable", "outcome:unknown"}},
		{obs(Attributable, Pass, true), []string{"state:Attributable", "outcome:not-applicable"}},
	} {
		errs := undeclaredErrors(restricted(), "", Evaluation{Observations: []Observation{tc.o}})
		if len(errs) != len(tc.want) {
			t.Fatalf("%+v: %v", tc.o, errs)
		}
		for i, err := range errs {
			if KindOf(err) != KindUndeclared || !strings.Contains(err.Error(), tc.want[i]+" is not declared") {
				t.Errorf("%+v: %v, want %s", tc.o, err, tc.want[i])
			}
		}
	}
	// An attributable unknown outcome without the Unresolved state, and
	// the reverse: neither stands in for the other.
	d := clone(full())
	d.Supported = slices.DeleteFunc(d.Supported, func(c Capability) bool { return c == CapUnresolved })
	d.Unsupported = map[Capability]string{CapUnresolved: "never unresolved"}
	d.NotApplicable = map[string]string{"unresolved treated as attributable": "reviewed"}
	if err := d.Validate("example/v1"); err != nil {
		t.Fatal(err)
	}
	if errs := undeclaredErrors(d, "", Evaluation{Observations: []Observation{obs(Attributable, Unknown, false)}}); len(errs) > 0 {
		t.Fatalf("attributable unknown refused: %v", errs)
	}
	if errs := undeclaredErrors(d, "", Evaluation{Observations: []Observation{obs(Unresolved, "", false)}}); len(errs) != 1 || KindOf(errs[0]) != KindUndeclared {
		t.Fatalf("an Unresolved state passed as an attributable unknown: %v", errs)
	}
	// Completeness is not a capability: incomplete evidence of declared
	// states is no violation.
	if sum, _ := Summarize(unknownStates); sum.Completeness != "Incomplete" {
		t.Fatalf("%+v", sum)
	}
}

// exposing is a baseline that exposes every mutation that needs no
// attributable observation, with the given observations.
func exposing(obs ...Observation) baseline {
	return baseline{inv: []Expectation{{Subject: "s", Check: "c"}}, ev: Evaluation{Observations: obs},
		namespaces: []projection.Scope{{Name: "n", UID: "u"}}, requests: 1, extracted: true, siblingCounts: true, sourceCopy: true}
}

func planned(cases ...mutationCase) map[string]plannedMutation {
	out := map[string]plannedMutation{}
	for _, pm := range planMutations(cases) {
		out[pm.result.Name] = pm
	}
	return out
}

// Spec "A prerequisite is unsupported by contract", "A supported outcome
// has no case" and "A provider seeks a blanket exemption", on the
// mutation plan.
func TestMutationPlanSkipsOnlyUnsupportedPrerequisites(t *testing.T) {
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	unknownStates := exposing(Observation{State: Missing}, Observation{State: Rejected}, Observation{State: Unresolved})

	// An unsupported prerequisite permits the skip, with the reviewed
	// reason, and the mutation is never run or caught. Every other
	// mutation is run against the case.
	d := restricted()
	plan := planned(mutationCase{dir: "case", b: unknownStates, d: d})
	if len(plan) != len(mutations()) {
		t.Fatalf("%d planned", len(plan))
	}
	for _, m := range mutations() {
		pm := plan[m.name]
		if _, excluded := d.NotApplicable[m.name]; excluded {
			if pm.result.Status != MutationNotApplicable || len(pm.run) > 0 || !strings.Contains(pm.result.Reason, d.NotApplicable[m.name]) ||
				!strings.Contains(pm.result.Reason, "unsupported (") {
				t.Errorf("%s: %+v", m.name, pm.result)
			}
			continue
		}
		if pm.result.Status != "" || len(pm.run) != 1 {
			t.Errorf("%s: %s %v, want it run", m.name, pm.result.Status, pm.result.Failures)
		}
	}

	// A missing applicable case fails: the same declaration with
	// attributable failures supported makes the attributable mutations
	// applicable, and no case exposes them.
	more := clone(d)
	more.Supported = append(more.Supported, CapAttributable, CapFail)
	delete(more.Unsupported, CapAttributable)
	delete(more.Unsupported, CapFail)
	for _, name := range []string{"outcome outside the vocabulary", "raw outcome dropped", "report update time as freshness", "evaluation time ignored", "inconsistent normalization"} {
		delete(more.NotApplicable, name)
	}
	if err := more.Validate("example/v1"); err != nil {
		t.Fatal(err)
	}
	plan = planned(mutationCase{dir: "case", b: unknownStates, d: more})
	for _, name := range []string{"outcome outside the vocabulary", "raw outcome dropped", "report update time as freshness", "evaluation time ignored", "inconsistent normalization"} {
		if pm := plan[name]; pm.result.Status != MutationNotExposed || !pm.result.Failed() {
			t.Errorf("%s: %+v, want not exposed", name, pm.result)
		}
	}

	// A supported outcome without a case: not applicable outcomes
	// declared, no case has one.
	plan = planned(mutationCase{dir: "case", b: unknownStates, d: full()})
	if pm := plan["not applicable counted as an outcome"]; pm.result.Status != MutationNotExposed {
		t.Errorf("not applicable without a case: %+v", pm.result)
	}

	// A case that exposes a mutation declared not applicable contradicts
	// the declaration.
	attributable := exposing(Observation{State: Attributable, Raw: "r", Outcome: Fail, Evaluated: &at})
	plan = planned(mutationCase{dir: "case", b: attributable, d: d})
	if pm := plan["raw outcome dropped"]; pm.result.Status != MutationMissed || len(pm.run) > 0 {
		t.Errorf("exposed although not applicable: %+v", pm.result)
	}

	// Declarations are keyed by version: one mutation has one result for
	// each declaration the cases use.
	v2 := full()
	v2.Versions.Payload = 2
	attributableV2 := exposing(Observation{State: Attributable, Raw: "r", Outcome: Fail, Evaluated: &at}, Observation{State: Attributable, Raw: "r", Outcome: Fail, Evaluated: &at})
	results := planMutations([]mutationCase{{dir: "v1", b: unknownStates, d: d}, {dir: "v2", b: attributableV2, d: v2}})
	byVersion := map[Versions]MutationStatus{}
	for _, pm := range results {
		if pm.result.Name == "raw outcome dropped" {
			byVersion[pm.result.Versions] = pm.result.Status
			if pm.result.Versions == v2.Versions && !slices.Equal(pm.result.Cases, []string{"v2"}) {
				t.Errorf("version 2 runs %v", pm.result.Cases)
			}
		}
	}
	if byVersion[d.Versions] != MutationNotApplicable || byVersion[v2.Versions] != "" || len(byVersion) != 2 {
		t.Errorf("raw outcome dropped by version: %v", byVersion)
	}
}
