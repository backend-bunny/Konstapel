package external

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/projection"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// Evaluation of registered captures (add-external-assessment-providers
// 3.3, design Decisions 5 and 11).
//
// The host evaluates the payload its package retains, never anything
// else: the evaluator endpoint receives that payload, the frozen scope,
// the run's frozen content references and verified check definitions, and
// the explicit evaluation time (the run's closure). The evaluator's
// observations are then assessed against the frozen inventory and the
// payload's own attribution (Assess): they can narrow what the collection
// attributed, never widen it.

// ContentRef is one bundle of the run's frozen content set.
type ContentRef struct {
	Bundle         string `json:"bundle"`
	ManifestDigest string `json:"manifestDigest"`
}

// CheckDefinition is one verified check definition the run assesses.
type CheckDefinition struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	// Definition is the verified definition document as JSON.
	Definition json.RawMessage `json:"definition"`
}

// EvaluationInput is one evaluation's frozen input.
type EvaluationInput struct {
	// PayloadVersion and EvaluatorVersion are the capture's.
	PayloadVersion   int32
	EvaluatorVersion int32
	// Payload is the CollectionResult the package retains: the captured
	// result, or its projection to accepted items (Project).
	Payload   []byte
	At        time.Time
	Inventory Inventory
	Content   []ContentRef
	Checks    []CheckDefinition
}

// EvaluatorObservation is an evaluator's observation as received.
type EvaluatorObservation struct {
	Subject string `json:"subject"`
	Check   string `json:"check"`
	// State is the protocol's evidence state name.
	State string `json:"state"`
	// Raw and Outcome (the protocol's outcome name) are set only for
	// attributable evidence.
	Raw           string     `json:"raw,omitempty"`
	Outcome       string     `json:"outcome,omitempty"`
	NotApplicable bool       `json:"notApplicable,omitempty"`
	Evaluated     *time.Time `json:"evaluated,omitempty"`
}

// Evaluated is an evaluator's answer and the implementation that gave it.
type Evaluated struct {
	// Implementation is the release digest the evaluator endpoint
	// described.
	Implementation string                 `json:"implementation"`
	Observations   []EvaluatorObservation `json:"observations"`
	StaleScopes    uint32                 `json:"staleScopes"`
}

// EvaluateCapture sends in to f's evaluator endpoint, and only there (Decision
// 11), within timeout. The kit refuses an evaluator of another evaluator
// version or one that does not read f's payload version before anything is
// sent. When ctx ends Evaluate returns its error; every other failure
// (no evaluator endpoint, unavailable, incompatible, refused, malformed,
// deadline) is a Stop: the evaluation is unavailable and nothing of it is
// used.
func EvaluateCapture(ctx context.Context, d *Dialer, f Frozen, in EvaluationInput, timeout time.Duration) (*Evaluated, *Stop, error) {
	if !f.Allows(v1alpha1.ProviderCapabilityEvaluate) || f.EvaluatorEndpoint == nil {
		return nil, &Stop{Reason: StopUnavailable, Message: fmt.Sprintf("revision %d of registration %s allows no evaluation", f.Revision, f.Registration)}, nil
	}
	switch {
	case timeout <= 0:
		return nil, nil, errors.New("external evaluation: no timeout")
	case in.At.IsZero():
		return nil, nil, errors.New("external evaluation: no explicit evaluation time")
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	stop := func(reason StopReason, format string, a ...any) (*Evaluated, *Stop, error) {
		if ctx.Err() != nil {
			return nil, nil, fmt.Errorf("external %s evaluation: %w", f.Contract(), ctx.Err())
		}
		if cctx.Err() != nil {
			reason = StopDeadline
		}
		return nil, &Stop{Reason: reason, Message: bound(fmt.Sprintf(format, a...), 512)}, nil
	}
	conn, err := d.ConnectEvaluator(cctx, f)
	if err != nil {
		var p *Problem
		if errors.As(err, &p) && p.Condition == v1alpha1.ProviderConditionCompatible {
			return stop(StopIncompatible, "%s", p.Error())
		}
		return stop(StopUnavailable, "%s", bound(err.Error(), 512))
	}
	defer func() { _ = conn.Close() }()
	pin := providerkit.EvaluateInput{PayloadVersion: uint32(in.PayloadVersion), EvaluatorVersion: uint32(in.EvaluatorVersion), Payload: in.Payload, At: in.At}
	_, pin.Scope = in.Inventory.proto()
	for _, c := range in.Content {
		pin.Content = append(pin.Content, &providerv1.ContentReference{Bundle: c.Bundle, ManifestDigest: c.ManifestDigest})
	}
	for _, c := range in.Checks {
		pin.Checks = append(pin.Checks, &providerv1.CheckDefinition{Kind: c.Kind, Name: c.Name, Definition: c.Definition})
	}
	ev, err := conn.Client.Evaluate(cctx, pin)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return stop(StopDeadline, "Evaluate: %s", bound(err.Error(), 512))
		}
		return stop(stopReason(err), "Evaluate: %s", bound(err.Error(), 512))
	}
	out := &Evaluated{Implementation: conn.Description.GetImplementation(), Observations: []EvaluatorObservation{}, StaleScopes: ev.StaleScopes}
	for _, o := range ev.Observations {
		x := EvaluatorObservation{Subject: o.GetSubject(), Check: o.GetCheck(), State: o.GetState().String(), NotApplicable: o.GetNotApplicable()}
		if o.GetState() == providerv1.EvidenceState_EVIDENCE_STATE_ATTRIBUTABLE {
			at := o.GetEvaluated().AsTime().UTC()
			x.Raw, x.Outcome, x.Evaluated = o.GetRaw(), o.GetOutcome().String(), &at
		}
		out.Observations = append(out.Observations, x)
	}
	return out, nil, nil
}

// Evaluation diagnostics: observations the host does not use.
const (
	// DiagnosticObservationOutOfScope: an observation of a subject and
	// check that is not an expectation of the frozen inventory.
	DiagnosticObservationOutOfScope DiagnosticReason = "ObservationOutOfScope"
	// DiagnosticUnacceptedEvidence: an attributable observation of an
	// expectation that has no accepted evidence in the payload.
	DiagnosticUnacceptedEvidence DiagnosticReason = "UnacceptedEvidence"
)

// Result is the host's assessment of one frozen expectation.
type Result struct {
	Expectation
	// State is a collector.ObservationState.
	State collector.ObservationState `json:"state"`
	// Outcome is the normalized outcome ("pass", "fail", "error", "skip"
	// or "unknown") and Raw the provider's own, of attributable evidence.
	Outcome       string     `json:"outcome,omitempty"`
	Raw           string     `json:"raw,omitempty"`
	NotApplicable bool       `json:"notApplicable,omitempty"`
	Evaluated     *time.Time `json:"evaluated,omitempty"`
	// Reasons explain evidence that is not attributable: the provider's
	// limitation, and why the host did not use an observation.
	Reasons []string `json:"reasons,omitempty"`
}

// Assessed is an evaluation assessed against its frozen inventory.
type Assessed struct {
	// Results are one per frozen expectation, sorted by subject and check.
	Results []Result `json:"results"`
	// StaleScopes are the evaluator's.
	StaleScopes int `json:"staleScopes"`
	// Diagnostics locate the observations the host did not use, never
	// repeating provider-supplied identifiers; bounded by MaxDiagnostics.
	Diagnostics        []Diagnostic `json:"diagnostics,omitempty"`
	DiagnosticsOmitted int          `json:"diagnosticsOmitted,omitempty"`
}

func (a *Assessed) diagnose(reason DiagnosticReason, item, format string, args ...any) {
	if len(a.Diagnostics) >= MaxDiagnostics {
		a.DiagnosticsOmitted++
		return
	}
	a.Diagnostics = append(a.Diagnostics, Diagnostic{Reason: reason, Item: item, Message: fmt.Sprintf(format, args...)})
}

// Assess assesses ev, the evaluation of in, against the frozen inventory
// and the payload's attribution (Attribute):
//
//   - an observation of anything but a frozen expectation (a subject
//     outside the inventory, a supplement, an unexpected check) is a
//     diagnostic;
//   - an attributable observation counts only when the payload has
//     accepted evidence for that expectation; otherwise the expectation is
//     missing and the observation a diagnostic;
//   - attributable evidence evaluated after in.At is rejected;
//   - an expectation without an observation is missing, with the
//     provider's limitation as its reason when it gave one.
//
// It reads nothing but its arguments, so the package's recorded
// observations always assess to the same results.
func Assess(in EvaluationInput, ev *Evaluated) (Assessed, error) {
	res, err := providerkit.ParseCollectionResult(in.Payload, nil)
	if err != nil {
		return Assessed{}, fmt.Errorf("the evaluated payload: %w", err)
	}
	attr := Attribute(in.Inventory, res)
	covered := map[Expectation]bool{}
	for _, e := range attr.Evidence {
		for _, x := range e.Attributions {
			covered[x] = true
		}
	}
	limitation := map[Expectation]string{}
	for _, m := range attr.Missing {
		limitation[m.Expectation] = m.Limitation
	}
	expected := map[Expectation]bool{}
	for _, s := range in.Inventory.Subjects {
		for _, c := range s.Checks {
			expected[Expectation{Subject: s.UID, Check: c}] = true
		}
	}
	a := Assessed{Results: []Result{}, StaleScopes: int(ev.StaleScopes)}
	got := map[Expectation]Result{}
	for i, o := range ev.Observations {
		x := Expectation{Subject: o.Subject, Check: o.Check}
		item := fmt.Sprintf("observations[%d]", i)
		if !expected[x] {
			a.diagnose(DiagnosticObservationOutOfScope, item, "not used: it is not an expectation of the frozen inventory")
			continue
		}
		r := Result{Expectation: x}
		switch o.State {
		case providerv1.EvidenceState_EVIDENCE_STATE_ATTRIBUTABLE.String():
			switch {
			case !covered[x]:
				a.diagnose(DiagnosticUnacceptedEvidence, item, "not used: the payload has no accepted evidence for its expectation")
				r.State, r.Reasons = collector.Missing, []string{"the evaluator reported evidence the collection did not accept"}
			case o.Evaluated == nil || o.Evaluated.After(in.At):
				r.State, r.Reasons = collector.Rejected, []string{"the evidence was evaluated after the evaluation time"}
			default:
				r.State, r.Raw, r.Outcome, r.NotApplicable = collector.Attributable, o.Raw, normalize(o.Outcome), o.NotApplicable
				at := o.Evaluated.UTC()
				r.Evaluated = &at
			}
		case providerv1.EvidenceState_EVIDENCE_STATE_MISSING.String():
			r.State = collector.Missing
		case providerv1.EvidenceState_EVIDENCE_STATE_REJECTED.String():
			r.State, r.Reasons = collector.Rejected, []string{"the evaluator rejected the evidence"}
		case providerv1.EvidenceState_EVIDENCE_STATE_UNRESOLVED.String():
			r.State, r.Reasons = collector.Unresolved, []string{"the evaluator could not attribute the evidence"}
		default:
			return Assessed{}, fmt.Errorf("%s has evidence state %q", item, o.State)
		}
		got[x] = r
	}
	for _, s := range in.Inventory.Subjects {
		for _, c := range s.Checks {
			x := Expectation{Subject: s.UID, Check: c}
			r, ok := got[x]
			if !ok {
				r = Result{Expectation: x, State: collector.Missing}
			}
			if r.State != collector.Attributable && limitation[x] != "" {
				r.Reasons = append([]string{"limitation: " + limitation[x]}, r.Reasons...)
			}
			a.Results = append(a.Results, r)
		}
	}
	slices.SortFunc(a.Results, func(p, q Result) int {
		if p.Subject != q.Subject {
			return strings.Compare(p.Subject, q.Subject)
		}
		return strings.Compare(p.Check, q.Check)
	})
	return a, nil
}

// normalize is a protocol outcome name as the host counts it.
func normalize(outcome string) string {
	switch outcome {
	case providerv1.Outcome_OUTCOME_PASS.String():
		return "pass"
	case providerv1.Outcome_OUTCOME_FAIL.String():
		return "fail"
	case providerv1.Outcome_OUTCOME_ERROR.String():
		return "error"
	case providerv1.Outcome_OUTCOME_SKIP.String():
		return "skip"
	}
	return "unknown"
}

// Evaluation is the assessment as the evaluation of view, the host's
// frozen scope view of the run: each result is the observation of the
// view's one expected observation of its subject (the workload UID) and
// check (the logical policy). The view's stale scopes are its own.
func (a Assessed) Evaluation(view collector.CaptureV2) (collector.Evaluation, error) {
	byExpectation := map[Expectation]string{}
	for _, e := range view.Expected {
		x := Expectation{Subject: e.Workload.UID, Check: e.Contribution.LogicalPolicy}
		if _, dup := byExpectation[x]; dup {
			return collector.Evaluation{}, fmt.Errorf("the scope view expects check %s of subject %s twice", x.Check, x.Subject)
		}
		byExpectation[x] = e.Key()
	}
	if len(byExpectation) != len(a.Results) {
		return collector.Evaluation{}, fmt.Errorf("the scope view has %d expected observations, the inventory %d", len(byExpectation), len(a.Results))
	}
	ev := collector.Evaluation{Observations: []collector.Observation{}}
	for _, r := range a.Results {
		key, ok := byExpectation[r.Expectation]
		if !ok {
			return collector.Evaluation{}, fmt.Errorf("the scope view does not expect check %s of subject %s", r.Check, r.Subject)
		}
		o := collector.Observation{Key: key, State: r.State, Outcome: r.Outcome, Raw: r.Raw, Evaluated: r.Evaluated, Reasons: slices.Clone(r.Reasons)}
		if r.NotApplicable {
			o.Applicability = collector.NotApplicable
		}
		ev.Observations = append(ev.Observations, o)
	}
	slices.SortFunc(ev.Observations, func(p, q collector.Observation) int { return strings.Compare(p.Key, q.Key) })
	ev.Evidence, ev.Outcomes = collector.Tally(ev.Observations, len(view.Stale))
	return ev, nil
}

// Clean reports whether a's payload discloses nothing the host withheld:
// no item was withheld and no supplement or limitation ignored. Only a
// clean payload is packaged and acknowledged byte for byte.
func (a Attribution) Clean() bool {
	return a.Withheld == 0 && len(a.Diagnostics) == 0 && a.DiagnosticsOmitted == 0
}

// Project is the payload reduced to what attribution against inv
// accepted: the accepted evidence items, supplements and limitations, in
// payload order, as compact canonical JSON. A result whose attribution is
// Clean is returned unchanged. The projection is what a package retains
// and the evaluator evaluates when the provider returned anything outside
// the frozen scope, so withheld data is never packaged or evaluated.
func Project(inv Inventory, payload []byte) ([]byte, error) {
	return project(inv, nil, payload)
}

// ProjectWithin is Project for the result of a scan authorized for within,
// a partition of inv (AttributeWithin): what the scan was not authorized
// for is never packaged or evaluated. Attributed against inv, the
// projection accepts exactly what AttributeWithin accepted, so a package
// that records inv as its inventory replays to the same assessment.
func ProjectWithin(inv, within Inventory, payload []byte) ([]byte, error) {
	return project(inv, &within, payload)
}

func project(inv Inventory, within *Inventory, payload []byte) ([]byte, error) {
	res, err := providerkit.ParseCollectionResult(payload, nil)
	if err != nil {
		return nil, err
	}
	attr, kept := attribute(inv, within, scanScope, res)
	if attr.Clean() {
		return payload, nil
	}
	accepted := map[string]bool{}
	for _, e := range attr.Evidence {
		accepted[e.ID] = true
	}
	supplements := map[string]bool{}
	for _, s := range attr.Supplements {
		supplements[s.ID] = true
	}
	out := &providerv1.CollectionResult{}
	for _, s := range res.GetSupplements() {
		if supplements[s.GetId()] {
			out.Supplements = append(out.Supplements, s)
		}
	}
	for _, e := range res.GetEvidence() {
		if accepted[e.GetId()] {
			out.Evidence = append(out.Evidence, e)
		}
	}
	for i, l := range res.GetLimitations() {
		if kept[i] {
			out.Limitations = append(out.Limitations, l)
		}
	}
	raw, err := protojson.Marshal(out)
	if err != nil {
		return nil, err
	}
	// protojson's spacing is deliberately unstable; the compact form is
	// not.
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return nil, err
	}
	if _, err := providerkit.ParseCollectionResult(buf.Bytes(), nil); err != nil {
		return nil, fmt.Errorf("the projection: %w", err)
	}
	return buf.Bytes(), nil
}

// Disclosures are the namespaces payload's accepted items disclose, by
// their inventory subjects' namespace UIDs, for projection.Check: every
// evidence item and limitation of a namespace package must belong to its
// namespace instance.
func Disclosures(inv Inventory, payload []byte) ([]projection.Disclosure, error) {
	res, err := providerkit.ParseCollectionResult(payload, nil)
	if err != nil {
		return nil, err
	}
	ns := map[string]string{}
	for _, s := range inv.Subjects {
		ns[s.UID] = s.NamespaceUID
	}
	for _, s := range res.GetSupplements() {
		ns[s.GetId()] = ns[s.GetParent()]
	}
	out := []projection.Disclosure{}
	for i, e := range res.GetEvidence() {
		for j, at := range e.GetAttributions() {
			out = append(out, projection.Disclosure{Item: fmt.Sprintf("evidence[%d].attributions[%d]", i, j), NamespaceUID: ns[at.GetSubject()]})
		}
	}
	for i, l := range res.GetLimitations() {
		out = append(out, projection.Disclosure{Item: fmt.Sprintf("limitations[%d]", i), NamespaceUID: ns[l.GetSubject()]})
	}
	for i, s := range res.GetSupplements() {
		out = append(out, projection.Disclosure{Item: fmt.Sprintf("supplements[%d]", i), NamespaceUID: ns[s.GetId()]})
	}
	return out, nil
}
