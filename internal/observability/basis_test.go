package observability

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

// add-reporting-current-status design Decision 8: the current basis
// families.
const (
	basisFamily       = "konstapel_binding_current_basis"
	basisStateFamily  = "konstapel_binding_current_basis_state"
	basisClosedFamily = "konstapel_binding_current_basis_closed_timestamp_seconds"
)

var gamma = BindingRef{Name: "gamma", UID: "uid-gamma-1"}

// policyEngineFixture holds continuously observed bindings in every current
// view state: known, expired and not yet evaluated.
func policyEngineFixture() AssessmentSnapshot {
	s := assessmentOf(alpha, beta, gamma)
	s.Bindings[0].Current.OldestEvaluated = ptr(t0.Add(-10 * time.Minute))
	s.Bindings[1].Current.ValidUntil = ptr(t0.Add(-time.Minute))
	s.Bindings[2].Current, s.Bindings[2].LatestClosed = nil, nil
	return s
}

// withoutBasisFamilies removes the HELP, TYPE and sample lines of the
// current basis families from a text exposition.
func withoutBasisFamilies(exp string) string {
	var keep []string
	for _, line := range strings.SplitAfter(exp, "\n") {
		f := strings.Fields(line)
		name := ""
		switch {
		case len(f) >= 3 && f[0] == "#":
			name = f[2]
		case len(f) > 0:
			name, _, _ = strings.Cut(f[0], "{")
		}
		if name == basisFamily || name == basisStateFamily || name == basisClosedFamily {
			continue
		}
		keep = append(keep, line)
	}
	return strings.Join(keep, "")
}

// basisSeries returns the scraped series of the current basis families.
func basisSeries(got map[string]float64) map[string]float64 {
	return withPrefix(got, basisFamily)
}

// A policy-engine (Kyverno) binding keeps every series it exposed before
// the basis families existed, byte for byte. The golden was captured from
// the hub before add-reporting-current-status task 5.1. The only addition
// is the basis one-hot with basis="continuous", and only for a binding
// whose current view the owner evaluated.
func TestPolicyEngineSeriesGainOnlyContinuousBasis(t *testing.T) {
	h, _ := newHub(t, DomainAssessment)
	term := h.Acquire()
	mustOK(t, h.PublishAssessment(term, t0, policyEngineFixture()))
	exp := exposition(t, h)
	golden(t, "testdata/observability/policy-engine-exposition.txt", []byte(withoutBasisFamilies(exp)))

	want := map[string]float64{
		`konstapel_binding_current_basis{basis="continuous",binding="alpha"}`:      1,
		`konstapel_binding_current_basis{basis="last_assessment",binding="alpha"}`: 0,
		`konstapel_binding_current_basis{basis="continuous",binding="beta"}`:       1,
		`konstapel_binding_current_basis{basis="last_assessment",binding="beta"}`:  0,
	}
	if got := basisSeries(scrape(t, h)); !maps.Equal(got, want) {
		t.Errorf("policy-engine basis series = %v, want %v", got, want)
	}
}

// lastAssessmentStatus is a reporting-only binding's status in one basis
// state, shaped as the assessment owner writes it (design Decision 4).
func lastAssessmentStatus(state v1alpha1.CurrentBasisState, closed time.Time) *v1alpha1.CurrentEvidence {
	c := &v1alpha1.CurrentEvidence{Evidence: v1alpha1.EvidenceSummary{Completeness: "Incomplete"}, EvaluatedAt: metav1.NewTime(t0),
		Basis: &v1alpha1.CurrentBasis{Source: v1alpha1.CurrentBasisLastAssessment, State: state,
			Run: &v1alpha1.RunReference{Name: "run-basis-7", UID: "uid-run-basis-7"}, Closed: &metav1.Time{Time: closed}}}
	switch state {
	case v1alpha1.BasisUsable:
		c.Evidence = v1alpha1.EvidenceSummary{Completeness: "Complete", Expected: 3, Attributable: 3}
		c.Outcomes = v1alpha1.OutcomeCounts{Pass: 2, Fail: 1}
		c.OldestEvaluation = &metav1.Time{Time: closed.Add(-5 * time.Minute)}
		c.NextExpiry = &metav1.Time{Time: t0.Add(time.Hour)}
	case v1alpha1.BasisExpired:
		c.NextExpiry = &metav1.Time{Time: t0.Add(-time.Minute)}
	case v1alpha1.BasisNoAssessment:
		c.Basis.Run, c.Basis.Closed = nil, nil
	}
	return c
}

func reportingOnly(ref BindingRef, cur *v1alpha1.CurrentEvidence) BindingAssessment {
	b := assessmentOf(ref).Bindings[0]
	b.Current = CurrentFromStatus(cur)
	return b
}

// latestClosedSeries returns the series of the latest closed view.
func latestClosedSeries(got map[string]float64) map[string]float64 {
	out := map[string]float64{}
	for k, v := range got {
		if strings.Contains(k, `view="latest_closed"`) || strings.HasPrefix(k, "konstapel_binding_last_closed_") ||
			strings.HasPrefix(k, "konstapel_binding_snapshot_collection_started_") {
			out[k] = v
		}
	}
	return out
}

// Each basis state projects as Decision 8 specifies: a usable basis
// projects the run's counts, oldest evaluation and expiry; every other
// state makes the current view unknown with its counts omitted. The basis
// identifies the last assessment, its state is one-hot, and the basis
// run's closure is exposed whenever it closed. The latest closed view
// keeps the run's own summary in every state.
func TestLastAssessmentBasisStatesProject(t *testing.T) {
	closed := t0.Add(-20 * time.Minute)
	states := []v1alpha1.CurrentBasisState{v1alpha1.BasisUsable, v1alpha1.BasisExpired, v1alpha1.BasisChanged,
		v1alpha1.BasisUnusable, v1alpha1.BasisUnknown, v1alpha1.BasisNoAssessment}
	tokens := map[v1alpha1.CurrentBasisState]string{v1alpha1.BasisUsable: "usable", v1alpha1.BasisExpired: "expired",
		v1alpha1.BasisChanged: "changed", v1alpha1.BasisUnusable: "unusable", v1alpha1.BasisUnknown: "unknown",
		v1alpha1.BasisNoAssessment: "no_assessment"}
	var closedView map[string]float64
	for _, state := range states {
		h, _ := newHub(t, DomainAssessment)
		term := h.Acquire()
		mustOK(t, h.PublishAssessment(term, t0, AssessmentSnapshot{Bindings: []BindingAssessment{reportingOnly(alpha, lastAssessmentStatus(state, closed))}}))
		got := scrape(t, h)

		want := map[string]float64{
			`konstapel_binding_current_basis{basis="continuous",binding="alpha"}`:      0,
			`konstapel_binding_current_basis{basis="last_assessment",binding="alpha"}`: 1,
		}
		for _, v := range BasisStates {
			want[`konstapel_binding_current_basis_state{binding="alpha",state="`+v+`"}`] = b2f(v == tokens[state])
		}
		if state != v1alpha1.BasisNoAssessment {
			want[`konstapel_binding_current_basis_closed_timestamp_seconds{binding="alpha"}`] = float64(closed.Unix())
		}
		if g := basisSeries(got); !maps.Equal(g, want) {
			t.Errorf("%s: basis series = %v, want %v", state, g, want)
		}

		known := got[`konstapel_binding_assessment_status{binding="alpha",status="known",view="current"}`] == 1
		unknown := got[`konstapel_binding_assessment_status{binding="alpha",status="unknown",view="current"}`] == 1
		var current []string
		for k := range got {
			if strings.Contains(k, `view="current"`) && !strings.HasPrefix(k, "konstapel_binding_assessment_status{") {
				current = append(current, k)
			}
		}
		_, expiry := got[`konstapel_binding_current_evidence_expiry_timestamp_seconds{binding="alpha"}`]
		switch state {
		case v1alpha1.BasisUsable:
			if !known || got[`konstapel_binding_assessment_checks{binding="alpha",state="pass",view="current"}`] != 2 ||
				got[`konstapel_binding_assessment_checks{binding="alpha",state="fail",view="current"}`] != 1 ||
				got[`konstapel_binding_assessment_complete{binding="alpha",view="current"}`] != 1 ||
				got[`konstapel_binding_oldest_evaluation_timestamp_seconds{binding="alpha",view="current"}`] != float64(closed.Add(-5*time.Minute).Unix()) ||
				got[`konstapel_binding_current_evidence_expiry_timestamp_seconds{binding="alpha"}`] != float64(t0.Add(time.Hour).Unix()) {
				t.Errorf("usable basis does not project the run's summary: %v", withPrefix(got, "konstapel_binding_"))
			}
		default:
			if !unknown || len(current) != 0 {
				t.Errorf("%s: current view is not unknown without counts: unknown=%v %v", state, unknown, current)
			}
			// Expired keeps the passed expiry queryable; the others record none.
			if expiry != (state == v1alpha1.BasisExpired) {
				t.Errorf("%s: expiry series present = %v", state, expiry)
			}
		}

		cv := latestClosedSeries(got)
		if len(cv) == 0 {
			t.Fatalf("%s: no latest closed series", state)
		}
		if closedView == nil {
			closedView = cv
		} else if !maps.Equal(cv, closedView) {
			t.Errorf("%s: latest closed view = %v, want %v", state, cv, closedView)
		}
		if out := exposition(t, h); strings.Contains(out, "run-basis-7") || strings.Contains(out, "uid-run-basis-7") || strings.Contains(out, "uid-alpha") {
			t.Errorf("%s: run or binding identity leaked into labels", state)
		}
	}
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// The latest closed view does not change when a usable basis passes its
// expiry or the owner records it as expired or changed. Until the owner
// records another state, the basis state stays the recorded one (a
// republish of the same status); the current view is unknown from the
// expiry on.
func TestLatestClosedUnchangedWhenBasisExpiresOrChanges(t *testing.T) {
	h, clk := newHub(t, DomainAssessment)
	term := h.Acquire()
	closed := t0.Add(-20 * time.Minute)
	publish := func(state v1alpha1.CurrentBasisState) map[string]float64 {
		t.Helper()
		mustOK(t, h.PublishAssessment(term, clk.Now(), AssessmentSnapshot{Bindings: []BindingAssessment{reportingOnly(alpha, lastAssessmentStatus(state, closed))}}))
		return scrape(t, h)
	}
	before := publish(v1alpha1.BasisUsable)
	want := latestClosedSeries(before)

	clk.SetTime(t0.Add(time.Hour)) // the usable basis's expiry
	got := publish(v1alpha1.BasisUsable)
	if got[`konstapel_binding_assessment_status{binding="alpha",status="unknown",view="current"}`] != 1 ||
		got[`konstapel_binding_current_basis_state{binding="alpha",state="usable"}`] != 1 {
		t.Errorf("at the expiry: %v", withPrefix(got, "konstapel_binding_current"))
	}
	if !maps.Equal(latestClosedSeries(got), want) {
		t.Error("the latest closed view changed at the current expiry")
	}
	for _, state := range []v1alpha1.CurrentBasisState{v1alpha1.BasisExpired, v1alpha1.BasisChanged} {
		got := publish(state)
		if !maps.Equal(latestClosedSeries(got), want) {
			t.Errorf("the latest closed view changed when the basis became %s", state)
		}
		if got[`konstapel_binding_current_basis_closed_timestamp_seconds{binding="alpha"}`] != float64(closed.Unix()) {
			t.Errorf("%s: the basis closure is not kept", state)
		}
	}
}

// The basis families are absent while the assessment projection is not
// ready: before an owner publishes, after the projection is older than
// its maximum age, after withdrawal and after leadership loss.
func TestBasisSeriesAbsentWhileProjectionNotReady(t *testing.T) {
	snap := AssessmentSnapshot{Bindings: []BindingAssessment{
		reportingOnly(alpha, lastAssessmentStatus(v1alpha1.BasisUsable, t0.Add(-20*time.Minute))), assessmentOf(beta).Bindings[0]}}
	absent := func(name string, got map[string]float64) {
		t.Helper()
		if s := basisSeries(got); len(s) != 0 {
			t.Errorf("%s: basis series %v", name, s)
		}
	}
	h, clk := newHub(t, DomainAssessment)
	absent("follower", scrape(t, h))
	term := h.Acquire()
	absent("unpublished", scrape(t, h))
	mustOK(t, h.PublishAssessment(term, t0, snap))
	if len(basisSeries(scrape(t, h))) == 0 {
		t.Fatal("no basis series while ready")
	}
	clk.SetTime(t0.Add(DefaultMaxAge + time.Second))
	absent("stale", scrape(t, h))
	mustOK(t, h.PublishAssessment(term, clk.Now(), snap))
	mustOK(t, h.Withdraw(term, DomainAssessment))
	absent("withdrawn", scrape(t, h))
	mustOK(t, h.PublishAssessment(term, clk.Now(), snap))
	h.Release(term)
	absent("released", scrape(t, h))
}

// Basis series are keyed by binding object: a binding deleted and created
// again under the same name exposes none while the owners disagree on its
// UID, and the new object starts without the earlier object's state or
// closure.
func TestBasisSeriesKeyedByBindingUID(t *testing.T) {
	h, clk := newHub(t, DomainTargeting, DomainAssessment)
	term := h.Acquire()
	old := reportingOnly(alpha, lastAssessmentStatus(v1alpha1.BasisChanged, t0.Add(-20*time.Minute)))
	mustOK(t, h.PublishTargeting(term, t0, targetingOf(alpha)))
	mustOK(t, h.PublishAssessment(term, t0, AssessmentSnapshot{Bindings: []BindingAssessment{old}}))
	if scrape(t, h)[`konstapel_binding_current_basis_state{binding="alpha",state="changed"}`] != 1 {
		t.Fatal("the first object's basis is not exposed")
	}

	clk.SetTime(t0.Add(time.Second))
	mustOK(t, h.PublishTargeting(term, clk.Now(), targetingOf(alpha2)))
	if s := basisSeries(scrape(t, h)); len(s) != 0 {
		t.Errorf("ambiguous binding exposes %v", s)
	}

	clk.SetTime(t0.Add(2 * time.Second))
	recreated := reportingOnly(alpha2, lastAssessmentStatus(v1alpha1.BasisNoAssessment, time.Time{}))
	recreated.LatestClosed = nil
	mustOK(t, h.PublishAssessment(term, clk.Now(), AssessmentSnapshot{Bindings: []BindingAssessment{recreated}}))
	want := map[string]float64{
		`konstapel_binding_current_basis{basis="continuous",binding="alpha"}`:      0,
		`konstapel_binding_current_basis{basis="last_assessment",binding="alpha"}`: 1,
	}
	for _, v := range BasisStates {
		want[`konstapel_binding_current_basis_state{binding="alpha",state="`+v+`"}`] = b2f(v == "no_assessment")
	}
	if got := basisSeries(scrape(t, h)); !maps.Equal(got, want) {
		t.Errorf("recreated binding basis = %v, want %v", got, want)
	}
}

// Basis labels are bounded enums: a state this version does not know is
// projected as unknown, never usable; a snapshot that carries a token
// outside the vocabulary, or a closure without a basis run, is rejected;
// and the families add a fixed number of series per binding.
func TestBasisSeriesAreBoundedEnums(t *testing.T) {
	c := CurrentFromStatus(&v1alpha1.CurrentEvidence{EvaluatedAt: metav1.NewTime(t0),
		Basis: &v1alpha1.CurrentBasis{Source: v1alpha1.CurrentBasisLastAssessment, State: "Revoked"}})
	if c.LastAssessment == nil || c.LastAssessment.State != BasisUnknown || !c.Unavailable || projectCurrent(c, t0).status != AssessmentUnknown {
		t.Errorf("an unrecognized basis state = %+v", c.LastAssessment)
	}
	for name, la := range map[string]*LastAssessment{
		"unknown token":         {State: "Usable"},
		"no_assessment closure": {State: BasisNoAssessment, Closed: ptr(t0)},
	} {
		s := assessmentOf(alpha)
		s.Bindings[0].Current.LastAssessment = la
		h, _ := newHub(t, DomainAssessment)
		if err := h.PublishAssessment(h.Acquire(), t0, s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	h, _ := newHub(t, DomainAssessment)
	term := h.Acquire()
	var bs []BindingAssessment
	refs := []BindingRef{alpha, beta, gamma}
	for i, state := range []v1alpha1.CurrentBasisState{v1alpha1.BasisUsable, v1alpha1.BasisUnknown} {
		bs = append(bs, reportingOnly(refs[i], lastAssessmentStatus(state, t0.Add(-time.Hour))))
	}
	bs = append(bs, assessmentOf(gamma).Bindings[0])
	mustOK(t, h.PublishAssessment(term, t0, AssessmentSnapshot{Bindings: bs}))
	perBinding := map[string]int{}
	for k := range basisSeries(scrape(t, h)) {
		_, rest, _ := strings.Cut(k, `binding="`)
		name, _, _ := strings.Cut(rest, `"`)
		perBinding[name]++
	}
	// last assessment: 2 basis + 6 states + 1 closure; continuous: 2 basis.
	if want := map[string]int{"alpha": 9, "beta": 9, "gamma": 2}; !maps.Equal(perBinding, want) {
		t.Errorf("basis series per binding = %v, want %v", perBinding, want)
	}
	if !slices.Equal(BasisStates, []string{string(BasisUsable), string(BasisExpired), string(BasisChanged), string(BasisUnusable), string(BasisUnknown), string(BasisNoAssessment)}) ||
		!slices.Equal(basisValues, []string{string(BasisContinuous), string(BasisLastAssessment)}) {
		t.Error("typed basis enums differ from the catalog vocabularies")
	}
}
