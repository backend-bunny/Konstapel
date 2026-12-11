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
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/projection"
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

// ErrIncompleteRegistration marks a provider record (version 1 or 2)
// whose registration identity is empty, incomplete or malformed. Readers
// refuse such a record whether or not its package retains a capture: a
// package without one has nothing else that binds it to a registration,
// so it would otherwise be accepted as a registered provider's package
// under a missing or false identity (add-trivy-vulnerability-assessment
// design Decision 5, task 3.6.1).
var ErrIncompleteRegistration = errors.New("incomplete registration identity")

// CheckRecorded checks that f is a complete registration identity as a
// provider record holds it: Identity of a registration frozen by Expected.
// Every member must hold a value that a registration the
// AssessmentProvider API admits yields, and no member may be missing:
//
//   - registration, uid, revision, releaseDigest, protocol and
//     protocolRevision: as a capture's registration requires them
//     (collector.CaptureRegistration.Validate);
//   - provider: a provider name (a lowercase DNS label of at most 63
//     characters) that is not reserved for built-in providers
//     (konstapel, konstapel-*);
//   - contractVersion, evaluatorVersion and payloadVersion: at least 1;
//   - protocol: a protocol the API admits (konstapel.provider.v1);
//   - capabilities, endpoint and evaluatorEndpoint: none, because they
//     are configuration, not identity.
//
// Every refusal wraps ErrIncompleteRegistration and names the member.
// Every record that a released writer (0.5.0 and later) wrote meets
// these rules: each one records Identity of a registration that the API
// server admitted.
func (f Frozen) CheckRecorded() error {
	fail := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", ErrIncompleteRegistration, fmt.Sprintf(format, a...))
	}
	if f.Registration == "" && f.UID == "" && f.Revision == 0 && f.Provider == "" && f.ReleaseDigest == "" && f.Protocol == "" {
		return fail("the record names no registration")
	}
	if err := f.CaptureRegistration().Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrIncompleteRegistration, err)
	}
	if f.ContractVersion < 1 || f.EvaluatorVersion < 1 || f.PayloadVersion < 1 {
		return fail("the contract, evaluator and payload versions start at 1, not %d, %d and %d", f.ContractVersion, f.EvaluatorVersion, f.PayloadVersion)
	}
	name, _, err := provider.ParseContract(f.Contract())
	switch {
	case err != nil || name != f.Provider || len(f.Provider) > 63:
		return fail("the provider name %q must be a lowercase DNS label of at most 63 characters", bound(f.Provider, 80))
	case f.Provider == "konstapel" || strings.HasPrefix(f.Provider, "konstapel-"):
		return fail("the provider name %q is reserved for built-in providers, which have no registration", f.Provider)
	case f.Protocol != v1alpha1.ProviderProtocolV1:
		return fail("the protocol %q is not one a registration admits (%s)", bound(string(f.Protocol), 80), v1alpha1.ProviderProtocolV1)
	case len(f.Capabilities) > 0 || f.Endpoint != nil || f.EvaluatorEndpoint != nil:
		return fail("the recorded registration carries capabilities or endpoint configuration, which are not identity")
	}
	return nil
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

// ReadRecord strictly decodes a provider record of version 1 and refuses
// one whose registration identity is incomplete (Frozen.CheckRecorded).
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
	if err := r.Registration.CheckRecorded(); err != nil {
		return Record{}, fmt.Errorf("%s: %w", collector.RegisteredRecordFile, err)
	}
	return r, nil
}

// readRecordedCapture reads a capture document of a package whose
// provider record records reg: under reg's readers (its contract, payload
// version and registration), and with reg's evaluator version, which the
// record's evaluation inputs and replay use.
func readRecordedCapture(raw []byte, reg Frozen) (collector.CaptureDocument, error) {
	readers := reg.CaptureReaders()
	doc, err := collector.ReadCapture(raw, readers)
	if err != nil {
		return collector.CaptureDocument{}, err
	}
	if err := doc.CheckEvaluator(readers); err != nil {
		return collector.CaptureDocument{}, err
	}
	return doc, nil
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
// exactly those its descriptor inventories, the record's registration
// identity must be complete (Frozen.CheckRecorded, with or without a
// capture), its capture must read back under that registration and with
// its evaluator version, and the stored evaluation must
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
	case version == RecordVersionInTree:
		// An in-tree provider's record is never read as a registered
		// one: it names no registration to read its capture under.
		return Replayed{}, fmt.Errorf("%s version %d is an in-tree provider's record, not a registered provider's (%d or %d)",
			collector.RegisteredRecordFile, version, RecordVersion, RecordVersionCombined)
	case version != RecordVersion:
		return Replayed{}, fmt.Errorf("%s version %d is not %d or %d", collector.RegisteredRecordFile, version, RecordVersion, RecordVersionCombined)
	}
	rec, err := ReadRecord(raw)
	if err != nil {
		return Replayed{}, err
	}
	if err := checkOneCapture(d, RecordVersion); err != nil {
		return Replayed{}, err
	}
	var doc collector.CaptureDocument
	if rec.Uncaptured != nil {
		if err := checkUncapturedPackage(d, "a registered", *rec.Uncaptured, rec.Inventory); err != nil {
			return Replayed{}, err
		}
		doc.Header = collector.CaptureHeader{Provider: rec.Registration.Contract(), PayloadVersion: int(rec.Registration.PayloadVersion),
			EvaluatorVersion: int(rec.Registration.EvaluatorVersion)}
	} else {
		capture, err := read(collector.CaptureFile)
		if err != nil {
			return Replayed{}, err
		}
		if doc, err = readRecordedCapture(capture, rec.Registration); err != nil {
			return Replayed{}, err
		}
	}
	ev, err := readStoredEvaluation(dir, rec.View)
	if err != nil {
		return Replayed{}, err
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

// The invariants every provider record version shares
// (add-trivy-vulnerability-assessment task 3.6): the dispatch on the
// record's version (RecordVersionOf), the stored evaluation as one
// evaluation of the record's view, derived from what the record records
// (Assessed.Evaluation), and the rules of a package whose collection
// closed without a capture (UncapturedAssessment and
// checkUncapturedPackage). Each record type adds its own identity and
// authorization checks.

// checkOneCapture refuses a package of a single-source record (versions 1
// and 3) that retains another capture beside capture.json: it is never
// read as part of the package or ignored (0.5.0 ignored it;
// add-narrow-scan-combined-evidence).
func checkOneCapture(d publication.Descriptor, version int) error {
	for _, f := range d.Files {
		if f.Path == collector.ExistingCaptureFile || (f.Role == publication.RoleCapture && f.Path != collector.CaptureFile) {
			if version == RecordVersion {
				return fmt.Errorf("%s binds one capture, but the package also retains %s: only a provider record of version %d binds two sources",
					collector.RegisteredRecordFile, f.Path, RecordVersionCombined)
			}
			return fmt.Errorf("%s version %d binds one capture, but the package also retains %s", collector.RegisteredRecordFile, version, f.Path)
		}
	}
	return nil
}

// checkUncapturedPackage is the package rule of a collection that closed
// without a capture: nothing was captured, so the package retains no
// capture and is a Diagnostic, or, for an inventory without subjects
// (ReasonNoSubjects), the built-in empty-scope Assessment. what names the
// package type in the refusal ("a registered", "an in-tree").
func checkUncapturedPackage(d publication.Descriptor, what string, u Uncaptured, inv Inventory) error {
	empty := u.Reason == ReasonNoSubjects && len(inv.Subjects) == 0
	if (d.PackageKind != publication.KindDiagnostic && !empty) || slices.ContainsFunc(d.Files, func(f publication.File) bool { return f.Path == collector.CaptureFile }) {
		return fmt.Errorf("%s package without a capture must retain none and be a Diagnostic, or an Assessment of an inventory without subjects", what)
	}
	return nil
}

// readStoredEvaluation reads a package's stored evaluation strictly and
// checks that it is one evaluation of the record's view
// (collector.Snapshot.Validate).
func readStoredEvaluation(dir string, view collector.CaptureV2) (collector.Evaluation, error) {
	stored, err := os.ReadFile(filepath.Join(dir, collector.EvaluationFile))
	if err != nil {
		return collector.Evaluation{}, err
	}
	var ev collector.Evaluation
	dec := json.NewDecoder(bytes.NewReader(stored))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ev); err != nil {
		return collector.Evaluation{}, fmt.Errorf("%s: %w", collector.EvaluationFile, err)
	}
	if err := (collector.Snapshot{Capture: view, Evaluation: ev}).Validate(); err != nil {
		return collector.Evaluation{}, fmt.Errorf("stored evaluation: %w", err)
	}
	return ev, nil
}

// NamespaceRecordScope checks the namespace part every single-source
// provider record (versions 1 and 3) shares: the record's view is the
// projection to the package's namespace, and the record counts or
// locates no withheld item. It returns the namespace the package may
// disclose. Storage validation and in-tree replay share it.
func NamespaceRecordScope(d publication.Descriptor, view collector.CaptureV2, withheld int, diagnostics []Diagnostic) (projection.Scope, error) {
	q := d.Scope.Request
	switch p := view.Projection; {
	case q == nil || p == nil || p.NamespaceUID != q.NamespaceUID || p.Namespace != q.Namespace:
		return projection.Scope{}, errors.New("namespace scope: the provider record's view is not this namespace's projection")
	case withheld != 0 || len(diagnostics) > 0:
		return projection.Scope{}, errors.New("namespace scope: the provider record counts or locates withheld items")
	}
	if err := collector.ValidateProjection(view); err != nil {
		return projection.Scope{}, fmt.Errorf("namespace scope: %w", err)
	}
	return projection.Scope{Name: q.Namespace, UID: q.NamespaceUID}, nil
}

// NamespaceRecordInventory checks that a single-source record's inventory
// names only the package's namespace, and that its diagnostic, if any, is
// a namespace diagnostic's fixed text.
func NamespaceRecordInventory(d publication.Descriptor, ns projection.Scope, inv Inventory) error {
	for _, s := range inv.Subjects {
		if s.NamespaceUID != ns.UID {
			return errors.New("namespace scope: the inventory names another namespace")
		}
	}
	if err := collector.ValidateNamespaceDiagnostic(d.Diagnostic); err != nil {
		return fmt.Errorf("namespace scope: %w", err)
	}
	return nil
}
