package external

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/publication"
)

// The provider record of a registered provider's package
// (collector.RegisteredRecordFile) and replay from it
// (add-external-assessment-providers 3.3, design Decision 5).
//
// A package retains the capture (the registered capture document), the
// stored evaluation (evaluation.json) and this record: the frozen
// registration identity, inventory and scope view, the evaluation inputs
// and the evaluator's observations as received. Replay reads the package's
// files only. It retrieves and checks the stored evaluation without any
// evaluator, and recomputes it only through an operator-installed,
// compatible evaluator given to it: the two are never confused, and no
// source, scan, registry or executable is ever reached.

// RecordVersion is the provider record's format version.
const RecordVersion = 1

// Record is a registered provider package's provider record.
type Record struct {
	Version int `json:"version"`
	// Registration is the frozen identity the capture records, without
	// endpoint configuration or capabilities.
	Registration Frozen    `json:"registration"`
	Inventory    Inventory `json:"inventory"`
	// View is the host's frozen scope view: the subjects, checks,
	// workloads and expected observations the stored evaluation counts,
	// and the stale scopes (the host's limitations, then the evaluator's).
	View collector.CaptureV2 `json:"view"`
	// EvaluatedAt is the explicit evaluation time, the run's closure.
	EvaluatedAt time.Time         `json:"evaluatedAt"`
	Content     []ContentRef      `json:"content"`
	Checks      []CheckDefinition `json:"checks"`
	// Evaluation is the evaluator's answer as received.
	Evaluation Evaluated `json:"evaluation"`
	// Assessed is the host's assessment of it (Assess).
	Assessed Assessed `json:"assessed"`
	// Projected is true when the capture's payload is the host's
	// projection of the provider's result (Project), not its bytes.
	Projected bool `json:"projected"`
	// ResultSizeBytes and ResultSHA256 identify the provider's result.
	ResultSizeBytes uint64 `json:"resultSizeBytes"`
	ResultSHA256    string `json:"resultSha256"`
	// Limitations are the host's, then the provider's.
	Limitations []string `json:"limitations,omitempty"`
	// Withheld and Diagnostics are the collection's attribution
	// diagnostics; a namespace package records none.
	Withheld    int          `json:"withheld,omitempty"`
	Diagnostics []Diagnostic `json:"diagnostics,omitempty"`
	// Uncaptured is set when the collection closed without a capture
	// (owner decision 2026-12-03): the package is a Diagnostic that
	// retains no capture, the evaluator was never called (Evaluation is
	// empty) and every expectation is missing with this reason.
	Uncaptured *Uncaptured `json:"uncaptured,omitempty"`
}

// Uncaptured records why a registered collection closed without a
// capture.
type Uncaptured struct {
	// Reason is the bounded stop reason (a StopReason), or NoSubjects
	// when the inventory had nothing to collect.
	Reason string `json:"reason"`
}

// ReasonNoSubjects is the Uncaptured reason of an inventory without
// subjects: nothing was collected.
const ReasonNoSubjects = "NoSubjects"

// UncapturedAssessment is the assessment of a collection that closed
// without a capture: every expectation of inv is missing, with the
// reason, and nothing was evaluated.
func UncapturedAssessment(inv Inventory, reason string) Assessed {
	a := Assessed{Results: []Result{}}
	for _, s := range inv.Subjects {
		for _, c := range s.Checks {
			a.Results = append(a.Results, Result{Expectation: Expectation{Subject: s.UID, Check: c}, State: collector.Missing,
				Reasons: []string{"no capture: the collection closed without one (" + reason + ")"}})
		}
	}
	slices.SortFunc(a.Results, func(p, q Result) int {
		if p.Subject != q.Subject {
			return strings.Compare(p.Subject, q.Subject)
		}
		return strings.Compare(p.Check, q.Check)
	})
	return a
}

// Identity is f without endpoint configuration and capabilities, which
// are configuration, not identity (design Decision 10).
func (f Frozen) Identity() Frozen {
	f.Endpoint, f.EvaluatorEndpoint, f.Capabilities = nil, nil, []v1alpha1.AssessmentProviderCapability{}
	return f
}

// Input is the record's evaluation input for payload.
func (r Record) Input(payload []byte) EvaluationInput {
	return EvaluationInput{PayloadVersion: r.Registration.PayloadVersion, EvaluatorVersion: r.Registration.EvaluatorVersion, Payload: payload,
		At: r.EvaluatedAt, Inventory: r.Inventory, Content: r.Content, Checks: r.Checks}
}

// Derive is the stored evaluation the record and payload determine: the
// assessment of the recorded observations, as the evaluation of the view.
// The evaluator's stale scopes must be the view's last ones.
func (r Record) Derive(payload []byte, ev *Evaluated) (Assessed, collector.Evaluation, error) {
	if u := r.Uncaptured; u != nil {
		if len(payload) > 0 || ev.Implementation != "" || len(ev.Observations) > 0 || ev.StaleScopes != 0 {
			return Assessed{}, collector.Evaluation{}, errors.New("a record without a capture has no payload or evaluation")
		}
		a := UncapturedAssessment(r.Inventory, u.Reason)
		out, err := a.Evaluation(r.View)
		return a, out, err
	}
	a, err := Assess(r.Input(payload), ev)
	if err != nil {
		return Assessed{}, collector.Evaluation{}, err
	}
	if n := countStale(r.View); n != a.StaleScopes {
		return Assessed{}, collector.Evaluation{}, fmt.Errorf("the evaluator reports %d stale scopes, the view records %d", a.StaleScopes, n)
	}
	out, err := a.Evaluation(r.View)
	return a, out, err
}

// ReasonEvaluatorStaleScope is the reason of a view's stale scope the
// evaluator reported.
const ReasonEvaluatorStaleScope = "EvaluatorStaleScope"

func countStale(v collector.CaptureV2) int {
	n := 0
	for _, s := range v.Stale {
		if string(s.Reason) == ReasonEvaluatorStaleScope {
			n++
		}
	}
	return n
}

// ReadRecord strictly decodes a provider record.
func ReadRecord(raw []byte) (Record, error) {
	var r Record
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Record{}, fmt.Errorf("%s: %w", collector.RegisteredRecordFile, err)
	}
	if r.Version != RecordVersion {
		return Record{}, fmt.Errorf("%s version %d is not %d", collector.RegisteredRecordFile, r.Version, RecordVersion)
	}
	return r, nil
}

// Replayer is an operator-installed evaluator replay may use: its
// registration's frozen identity and evaluator endpoint, reached with
// Dialer. Its release may differ from the capture's (a provider upgrade);
// its contract and evaluator version may not, and its endpoint must read
// the capture's payload version.
type Replayer struct {
	Dialer  *Dialer
	Frozen  Frozen
	Timeout time.Duration
}

// compatible reports why rp cannot recompute captures of want.
func (rp *Replayer) compatible(want Frozen) error {
	switch {
	case rp.Frozen.Contract() != want.Contract() || rp.Frozen.EvaluatorVersion != want.EvaluatorVersion:
		return fmt.Errorf("replay unavailable: the evaluator of registration %s evaluates %s with evaluator %d; the capture needs %s evaluator %d",
			rp.Frozen.Registration, rp.Frozen.Contract(), rp.Frozen.EvaluatorVersion, want.Contract(), want.EvaluatorVersion)
	case rp.Timeout <= 0:
		return errors.New("replay: no evaluation timeout")
	}
	return nil
}

// Replayed is a registered package's replay.
type Replayed struct {
	Header collector.CaptureHeader
	// Stored is the evaluation retrieved from evaluation.json, checked
	// against the capture, the record and the view. It is never
	// recomputed.
	Stored collector.Evaluation
	// Recomputed is the evaluation the given evaluator made of the
	// retained payload, equivalent to Stored; nil when no evaluator was
	// given (Reason then wraps collector.ErrReevaluationUnavailable).
	Recomputed *collector.Evaluation
	// Implementation is the release digest of the evaluator that
	// recomputed, which may differ from the capture's.
	Implementation string
	EvaluatedAt    time.Time
	Reason         error
	// Sources are a combined package's sources (provider record version
	// 2), in the record's order; nil for a single-source package.
	Sources []ReplayedSource
}

// ReplayPackage replays the registered package in dir. Its files must be
// exactly those its descriptor inventories, its capture must read back
// under the registration the record names, and the stored evaluation must
// be the host's assessment of the recorded observations (Record.Derive).
// Without rp the stored evaluation is returned and nothing is recomputed.
// With rp the retained payload is evaluated again at the recorded
// evaluation time by rp's evaluator only; an incompatible or unavailable
// evaluator, or one whose results differ, is an explicit error.
//
// A provider record of version 2 is a combined package's (CombinedRecord,
// add-narrow-scan-combined-evidence): both captures are read and checked
// against their sources' partitions, and the stored evaluation must be
// the combination of both sources' assessments. A version 1 record binds
// at most capture.json; a package that also retains another capture is
// refused. Every other record version is refused.
func ReplayPackage(ctx context.Context, dir string, rp *Replayer) (Replayed, error) {
	d, err := publication.LoadDescriptor(dir)
	if err != nil {
		return Replayed{}, err
	}
	if err := publication.VerifyDir(dir, d); err != nil {
		return Replayed{}, err
	}
	read := func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, name)) }
	raw, err := read(collector.RegisteredRecordFile)
	if err != nil {
		return Replayed{}, err
	}
	switch version, err := RecordVersionOf(raw); {
	case err != nil:
		return Replayed{}, err
	case version == RecordVersionCombined:
		return replayCombined(ctx, dir, d, raw, rp)
	case version != RecordVersion:
		return Replayed{}, fmt.Errorf("%s version %d is not %d or %d", collector.RegisteredRecordFile, version, RecordVersion, RecordVersionCombined)
	}
	rec, err := ReadRecord(raw)
	if err != nil {
		return Replayed{}, err
	}
	// A version 1 record binds one capture at most: a second one beside
	// it is never read as part of the package or ignored (0.5.0 ignored
	// it; add-narrow-scan-combined-evidence).
	for _, f := range d.Files {
		if f.Path == collector.ExistingCaptureFile || (f.Role == publication.RoleCapture && f.Path != collector.CaptureFile) {
			return Replayed{}, fmt.Errorf("%s binds one capture, but the package also retains %s: only a provider record of version %d binds two sources",
				collector.RegisteredRecordFile, f.Path, RecordVersionCombined)
		}
	}
	var doc collector.CaptureDocument
	if rec.Uncaptured != nil {
		// Nothing was captured: a Diagnostic, or for an inventory without
		// subjects the built-in empty-scope Assessment, retaining none.
		empty := rec.Uncaptured.Reason == ReasonNoSubjects && len(rec.Inventory.Subjects) == 0
		if (d.PackageKind != publication.KindDiagnostic && !empty) || slices.ContainsFunc(d.Files, func(f publication.File) bool { return f.Path == collector.CaptureFile }) {
			return Replayed{}, errors.New("a registered package without a capture must retain none and be a Diagnostic, or an Assessment of an inventory without subjects")
		}
		doc.Header = collector.CaptureHeader{Provider: rec.Registration.Contract(), PayloadVersion: int(rec.Registration.PayloadVersion),
			EvaluatorVersion: int(rec.Registration.EvaluatorVersion)}
	} else {
		capture, err := read(collector.CaptureFile)
		if err != nil {
			return Replayed{}, err
		}
		if doc, err = collector.ReadCapture(capture, rec.Registration.CaptureReaders()); err != nil {
			return Replayed{}, err
		}
	}
	stored, err := read(collector.EvaluationFile)
	if err != nil {
		return Replayed{}, err
	}
	var ev collector.Evaluation
	dec := json.NewDecoder(bytes.NewReader(stored))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ev); err != nil {
		return Replayed{}, fmt.Errorf("%s: %w", collector.EvaluationFile, err)
	}
	if err := (collector.Snapshot{Capture: rec.View, Evaluation: ev}).Validate(); err != nil {
		return Replayed{}, fmt.Errorf("stored evaluation: %w", err)
	}
	_, derived, err := rec.Derive(doc.Payload, &rec.Evaluation)
	if err != nil {
		return Replayed{}, fmt.Errorf("stored evaluation: %w", err)
	}
	if !collector.SameEvaluation(derived, ev) {
		return Replayed{}, fmt.Errorf("stored evaluation: %s is not the host's assessment of the recorded observations", collector.EvaluationFile)
	}
	out := Replayed{Header: doc.Header, Stored: ev, EvaluatedAt: rec.EvaluatedAt}
	if rec.Uncaptured != nil {
		out.Reason = fmt.Errorf("%w: the collection closed without a capture (%s), so there is nothing to evaluate", collector.ErrReevaluationUnavailable, rec.Uncaptured.Reason)
		return out, nil
	}
	if rp == nil {
		out.Reason = fmt.Errorf("%w: %s is recomputed only by a compatible evaluator the operator installed, and none was given", collector.ErrReevaluationUnavailable, doc.Header)
		return out, nil
	}
	if err := rp.compatible(rec.Registration); err != nil {
		return Replayed{}, err
	}
	again, stop, err := EvaluateCapture(ctx, rp.Dialer, rp.Frozen, rec.Input(doc.Payload), rp.Timeout)
	switch {
	case err != nil:
		return Replayed{}, err
	case stop != nil:
		return Replayed{}, fmt.Errorf("replay unavailable: evaluation %s: %s", stop.Reason, stop.Message)
	}
	_, recomputed, err := rec.Derive(doc.Payload, again)
	if err != nil {
		return Replayed{}, fmt.Errorf("replay: %w", err)
	}
	if !collector.SameEvaluation(recomputed, ev) {
		return Replayed{}, errors.New("replay: the evaluator's results are not equivalent to the stored evaluation")
	}
	out.Recomputed, out.Implementation = &recomputed, again.Implementation
	return out, nil
}
