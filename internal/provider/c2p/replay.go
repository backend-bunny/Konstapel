package c2p

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/publication"
)

// Package replay (add-assessment-provider-contract 4.5) keeps two results
// apart: the evaluation stored at closure, which every continuous package
// holds and replay retrieves, and the re-evaluation of the package's frozen
// inputs, which only a package that records them supports (Kyverno payload
// 3, and an in-tree reporting-only provider's package, provider record
// version 3). It reads the package's local files only: no cluster,
// registry, content cache, binding, profile, scanner or clock.

// ReevaluationStatus says whether a package's frozen inputs were
// re-evaluated.
type ReevaluationStatus string

const (
	// Recomputed: the package records its evaluation inputs, and
	// re-evaluating them at the recorded closure gave exactly the stored
	// evaluation.
	Recomputed ReevaluationStatus = "Recomputed"
	// Unavailable: the package is not re-evaluated, and Reason says why:
	// it records no evaluation inputs, it has no capture, its registered
	// evaluator was not given, or this build does not evaluate with the
	// evaluator version it records. Its stored evaluation is still
	// retrieved and validated.
	Unavailable ReevaluationStatus = "Unavailable"
)

// Replay is the result of replaying one continuous package.
type Replay struct {
	// Capture is the capture's compatibility identity.
	Capture collector.CaptureHeader
	// Stored is the closure evaluation retrieved from evaluation.json and
	// validated against its capture. It is never recomputed.
	Stored collector.Evaluation
	// Status says whether Recomputed holds a re-evaluation.
	Status ReevaluationStatus
	// Recomputed is the re-evaluation of the frozen inputs, nil when
	// Status is Unavailable.
	Recomputed *collector.Evaluation
	// Inputs are the frozen inputs Recomputed was evaluated with, nil when
	// Status is Unavailable.
	Inputs *collector.EvaluationInputs
	// EvaluatedAt is the recorded closure, the time of both evaluations.
	EvaluatedAt time.Time
	// Reason explains an Unavailable status. It wraps
	// collector.ErrReevaluationUnavailable.
	Reason error
	// Sources are a registered combined package's sources (provider
	// record version 2): the scan, then the existing evidence. Nil for
	// every other package.
	Sources []external.ReplayedSource
	// MaxEvidenceAge is the evidence-age bound an in-tree reporting-only
	// provider's package records (provider record version 3) and its
	// re-evaluation used; empty for every other package and when nothing
	// was re-evaluated.
	MaxEvidenceAge string
}

// ReplayPackage replays the continuous package in dir: its files must be
// exactly those its descriptor inventories, its capture a Kyverno payload 2
// or 3 read through the capture boundary with the production registry and
// its recorded evaluator, and evaluation.json one evaluation of that
// capture. A payload 3 is re-evaluated from its frozen inputs alone and
// must reproduce the stored evaluation exactly; anything else is an error.
// A payload 2 records no inputs: the replay returns its stored evaluation
// with status Unavailable, never a recomputation with inputs from
// elsewhere.
//
// A package with a provider record is dispatched on the record's version.
// A registered provider's package (versions 1 and 2) is replayed by
// ReplayRegistered without an evaluator: its stored evaluation, status
// Unavailable. A combined package (provider record version 2) also
// reports its two sources. An in-tree reporting-only provider's package
// (version 3) is replayed by ReplayInTree.
//
// The installed providers are the production registry
// (installed.Registry). Its only in-tree reporting-only provider is the
// Trivy package reader (add-trivy-vulnerability-assessment task 3.14), so
// it replays supported Trivy version 3 packages and refuses every other
// version 3 package as an unsupported capture.
func ReplayPackage(dir string) (Replay, error) {
	return ReplayPackageWith(dir, installed.Registry())
}

// ReplayPackageWith is ReplayPackage with the given installed providers,
// for tests with a test registry (one that installs the test-only
// reporting provider). Production replays with installed.Registry() only.
// A package is read with the registry's package-reader set
// (provider.Registry.Readers): its runtime registrations and its reader
// capabilities (owner decision B, task 3.12).
func ReplayPackageWith(dir string, reg *provider.Registry) (Replay, error) {
	if reg == nil {
		return Replay{}, fmt.Errorf("%w: no installed providers to read it with", collector.ErrUnsupportedCapture)
	}
	readers := reg.Readers()
	if record := filepath.Join(dir, collector.RegisteredRecordFile); fileExists(record) {
		if inTreeRecord(record) {
			return replayInTree(dir, readers)
		}
		return ReplayRegistered(context.Background(), dir, nil)
	}
	d, err := publication.LoadDescriptor(dir)
	if err != nil {
		return Replay{}, err
	}
	if err := publication.VerifyDir(dir, d); err != nil {
		return Replay{}, err
	}
	raw, err := os.ReadFile(filepath.Join(dir, collector.CaptureFile))
	if err != nil {
		return Replay{}, err
	}
	doc, err := collector.ReadCapture(raw, readers)
	if err != nil {
		return Replay{}, err
	}
	if !doc.Continuous() {
		return Replay{}, fmt.Errorf("%w: %s is not a continuous package's capture", collector.ErrUnsupportedCapture, doc.Header)
	}
	ev, err := os.ReadFile(filepath.Join(dir, collector.EvaluationFile))
	if err != nil {
		return Replay{}, err
	}
	// ReadSnapshot also requires a payload 3's stored evaluation to be the
	// re-evaluation of its inputs.
	s, err := collector.ReadSnapshot(doc, readers, ev)
	if err != nil {
		return Replay{}, err
	}
	out := Replay{Capture: doc.Header, Stored: s.Evaluation, EvaluatedAt: s.Capture.Window.Closed}
	again, err := doc.Reevaluate(readers)
	switch {
	case errors.Is(err, collector.ErrReevaluationUnavailable):
		out.Status, out.Reason = Unavailable, err
		return out, nil
	case err != nil:
		return Replay{}, err
	}
	frozen, err := doc.Frozen()
	if err != nil {
		return Replay{}, err
	}
	out.Status, out.Recomputed, out.Inputs = Recomputed, &again, &frozen.EvaluationInputs
	return out, nil
}

// fileExists reports whether path exists: the dispatch's test for a
// provider record, as before.
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// inTreeRecord reports whether the provider record file is a readable
// record of version 3, an in-tree provider's. Every other record,
// including one that cannot be read, is a registered provider's and is
// refused or read exactly as before by ReplayRegistered.
func inTreeRecord(path string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	v, err := external.RecordVersionOf(raw)
	return err == nil && v == external.RecordVersionInTree
}

// ReplayInTree replays an in-tree reporting-only provider's package
// (provider record version 3, add-trivy-vulnerability-assessment task
// 3.8) with external.ReplayInTree and the given installed providers. Its
// status is Recomputed when the installed provider reads the recorded
// payload and evaluator versions: its pure evaluator recomputed the
// retained payload from the record's frozen inputs and reproduced the
// stored evaluation exactly. It is Unavailable, with the verified stored
// evaluation and an explicit Reason, when the build reads the payload but
// does not evaluate with the recorded evaluator version, or when the
// collection closed without a capture. Every other incompatibility is an
// error wrapping collector.ErrUnsupportedCapture. Nothing reaches a
// cluster, registry, content cache or scanner, and the evaluation time is
// the record's.
//
// It reads with the registry's package-reader set (Registry.Readers).
func ReplayInTree(dir string, reg *provider.Registry) (Replay, error) {
	if reg == nil {
		return Replay{}, fmt.Errorf("%w: no installed providers to read it with", collector.ErrUnsupportedCapture)
	}
	return replayInTree(dir, reg.Readers())
}

func replayInTree(dir string, readers provider.PackageReaders) (Replay, error) {
	r, err := external.ReplayInTree(dir, readers)
	if err != nil {
		return Replay{}, err
	}
	p := r.Package
	out := Replay{Capture: p.Capture.Header, Stored: p.Stored, EvaluatedAt: p.Record.EvaluatedAt, Status: Unavailable, Reason: r.Reason}
	if r.Recomputed != nil {
		out.Status, out.Recomputed, out.Reason, out.MaxEvidenceAge = Recomputed, r.Recomputed, nil, p.Record.Inputs.MaxEvidenceAge
	}
	return out, nil
}

// ReplayRegistered replays a registered provider's package
// (add-external-assessment-providers 3.3) with external.ReplayPackage:
// the stored evaluation is retrieved and checked against the capture and
// the provider record, and is recomputed only when rp, an
// operator-installed compatible evaluator, is given. Without one the
// status is Unavailable; an incompatible or unavailable evaluator, or
// results that are not equivalent, are errors. Nothing reaches a source,
// a scan or a registry, and no executable is fetched.
func ReplayRegistered(ctx context.Context, dir string, rp *external.Replayer) (Replay, error) {
	r, err := external.ReplayPackage(ctx, dir, rp)
	if err != nil {
		return Replay{}, err
	}
	out := Replay{Capture: r.Header, Stored: r.Stored, EvaluatedAt: r.EvaluatedAt, Status: Unavailable, Reason: r.Reason, Sources: r.Sources}
	if r.Recomputed != nil {
		out.Status, out.Recomputed, out.Reason = Recomputed, r.Recomputed, nil
	}
	return out, nil
}

// ReplayReport is the JSON form of a Replay that `konstapel replay`
// prints: the stored evaluation and the re-evaluation in separate fields,
// so a stored result is never presented as a recomputed one.
type ReplayReport struct {
	Capture collector.CaptureHeader `json:"capture"`
	// EvaluatedAt is the recorded closure.
	EvaluatedAt  time.Time          `json:"evaluatedAt"`
	Stored       StoredReport       `json:"stored"`
	Reevaluation ReevaluationReport `json:"reevaluation"`
	// Sources are a combined package's sources, each with its capture,
	// result identity and stored counts; absent for every other package.
	Sources []external.ReplayedSource `json:"sources,omitempty"`
}

// StoredReport summarizes the evaluation stored at closure.
type StoredReport struct {
	// Source is the package file the evaluation was retrieved from.
	Source   string                      `json:"source"`
	Evidence publication.EvidenceSummary `json:"evidence"`
	Outcomes publication.OutcomeCounts   `json:"outcomes"`
}

// ReevaluationReport summarizes the re-evaluation, or says why there is
// none.
type ReevaluationReport struct {
	Status ReevaluationStatus `json:"status"`
	// Reason is set when Status is Unavailable.
	Reason string `json:"reason,omitempty"`
	// MaxEvidenceAge and Boundaries are the frozen inputs used: the limit
	// and the number of continuity boundaries.
	MaxEvidenceAge string `json:"maxEvidenceAge,omitempty"`
	Boundaries     *int   `json:"boundaries,omitempty"`
	// Equivalent reports that the re-evaluation equals the stored
	// evaluation; a replay that does not is an error, not a report.
	Equivalent *bool                        `json:"equivalent,omitempty"`
	Evidence   *publication.EvidenceSummary `json:"evidence,omitempty"`
	Outcomes   *publication.OutcomeCounts   `json:"outcomes,omitempty"`
}

// Report is the replay's JSON form.
func (r Replay) Report() ReplayReport {
	out := ReplayReport{Capture: r.Capture, EvaluatedAt: r.EvaluatedAt,
		Stored:       StoredReport{Source: collector.EvaluationFile, Evidence: r.Stored.Evidence, Outcomes: r.Stored.Outcomes},
		Reevaluation: ReevaluationReport{Status: r.Status}, Sources: r.Sources}
	switch {
	case r.Status == Recomputed && r.Recomputed != nil && r.Inputs == nil:
		// A registered capture recomputed by its evaluator, or an in-tree
		// provider's recomputed with its record's frozen inputs (which
		// report their evidence-age bound).
		same := collector.SameEvaluation(*r.Recomputed, r.Stored)
		ev, oc := r.Recomputed.Evidence, r.Recomputed.Outcomes
		out.Reevaluation.MaxEvidenceAge = r.MaxEvidenceAge
		out.Reevaluation.Equivalent, out.Reevaluation.Evidence, out.Reevaluation.Outcomes = &same, &ev, &oc
	case r.Status == Recomputed && r.Recomputed != nil && r.Inputs != nil:
		n, same := len(r.Inputs.Boundaries), collector.SameEvaluation(*r.Recomputed, r.Stored)
		ev, oc := r.Recomputed.Evidence, r.Recomputed.Outcomes
		out.Reevaluation.MaxEvidenceAge, out.Reevaluation.Boundaries = r.Inputs.MaxEvidenceAge, &n
		out.Reevaluation.Equivalent, out.Reevaluation.Evidence, out.Reevaluation.Outcomes = &same, &ev, &oc
	case r.Reason != nil:
		out.Reevaluation.Reason = r.Reason.Error()
	}
	return out
}
