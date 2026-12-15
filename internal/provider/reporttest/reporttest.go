// Package reporttest is a synthetic, test-only reporting provider. It
// exists to keep the shared provider contract honest: its subjects are
// container images of workloads, its evidence is one posture report per
// image digest shared by every workload running that image, and its checks
// are named verdicts. It has no engine policy, validation index or policy
// report, so any Kyverno assumption in the shared harness or selection
// fails against it.
//
// It is not a model of Trivy or any real producer, establishes no producer
// support, and its fixtures are not producer-compatibility evidence. It is
// never part of the production registry (internal/provider/installed), no
// shipped binary links it (checked by go list in installed_test.go), and
// linking it into a non-test binary panics at startup.
package reporttest

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/conformance"
)

func init() {
	if !testing.Testing() {
		panic("internal/provider/reporttest is test-only and must not be linked into a binary")
	}
}

const (
	// Name, Version and Contract identify the synthetic provider.
	Name     = "konstapel-reporttest"
	Version  = 1
	Contract = "konstapel-reporttest/v1"
	// CheckKind is its reporting-only check kind.
	CheckKind = "reporttest.konstapel.io/v1/ImagePosture"
	// PayloadVersion is the only input payload version it reads.
	PayloadVersion = 1
)

// ParameterSchema is the descriptor-owned parameter contract of its checks.
var ParameterSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"maxEvidenceAge":{"type":"string","pattern":"^[0-9]+(s|m|h)$"}}}`)

// Descriptor is the synthetic provider's capability contract: reporting
// only (Audit, no delivery), read-only list/get of its own report type.
func Descriptor() provider.Descriptor {
	return provider.Descriptor{
		Name: Name, Version: Version, EvaluatorVersion: 1,
		Checks: []provider.CheckKind{{Kind: CheckKind, Delivery: false,
			Modes:      []v1alpha1.EnforcementMode{v1alpha1.ModeAudit},
			Parameters: provider.ParameterContract{Source: provider.ParametersFromDescriptor, Schema: ParameterSchema}}},
		Capture:  provider.CaptureCompatibility{Write: PayloadVersion, Read: []int{PayloadVersion}},
		Reads:    []provider.Read{Postures()},
		TestOnly: true,
	}
}

// Input is the synthetic payload: a frozen subject inventory and checks,
// and the posture reports observed for it.
type Input struct {
	PayloadVersion int `json:"payloadVersion"`
	// MaxEvidenceAge bounds report age at the evaluation time.
	MaxEvidenceAge string    `json:"maxEvidenceAge"`
	Subjects       []Subject `json:"subjects"`
	Checks         []string  `json:"checks"`
	Reports        []Report  `json:"reports"`
}

// Subject is one container of one workload instance and the image it runs.
type Subject struct {
	NamespaceUID string `json:"namespaceUID"`
	WorkloadUID  string `json:"workloadUID"`
	Container    string `json:"container"`
	// Image is the reference the workload runs; only a digest reference
	// (…@sha256:<hex>) identifies what a report evaluated.
	Image string `json:"image"`
}

// Report is one posture report for one image digest. EvaluatedAt is when
// the producer evaluated the image; UpdatedAt is when the report object was
// last written and never counts as freshness.
type Report struct {
	ID          string            `json:"id"`
	Digest      string            `json:"digest"`
	EvaluatedAt *time.Time        `json:"evaluatedAt,omitempty"`
	UpdatedAt   *time.Time        `json:"updatedAt,omitempty"`
	Verdicts    map[string]string `json:"verdicts"`
}

// Adapter implements conformance.Adapter for the synthetic provider.
type Adapter struct{}

var _ conformance.Adapter = Adapter{}

// Contract implements conformance.Adapter.
func (Adapter) Contract() string { return Contract }

// Versions implements conformance.Adapter: the input's payload version and
// the descriptor's evaluator version, which Evaluate implements.
func (Adapter) Versions(raw json.RawMessage) (conformance.Versions, error) {
	in, _, err := decode(raw)
	if err != nil {
		return conformance.Versions{}, err
	}
	return conformance.Versions{Payload: in.PayloadVersion, Evaluator: Descriptor().EvaluatorVersion}, nil
}

// Declarations implements conformance.Adapter: the reviewed
// outcome-capability declaration of payload version 1 and evaluator
// version 1. Evaluate states every evidence state, and normalized maps
// Passed, Violated, Errored and NotApplicable to pass, fail, error and not
// applicable, and every other verdict to an attributable unknown.
func (Adapter) Declarations() []conformance.Declaration {
	return []conformance.Declaration{{
		Contract: Contract,
		Versions: conformance.Versions{Payload: PayloadVersion, Evaluator: Descriptor().EvaluatorVersion},
		Supported: []conformance.Capability{conformance.CapAttributable, conformance.CapMissing, conformance.CapRejected, conformance.CapUnresolved,
			conformance.CapPass, conformance.CapFail, conformance.CapError, conformance.CapUnknown, conformance.CapNotApplicable},
		Unsupported: map[conformance.Capability]string{
			conformance.CapSkip: "the synthetic verdict vocabulary has no skip: normalized maps an unrecognized verdict, a skip included, to an attributable unknown",
		},
	}}
}

func decode(raw json.RawMessage) (Input, time.Duration, error) {
	var in Input
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return in, 0, err
	}
	age, err := in.validate()
	return in, age, err
}

// validate checks the frozen payload's version and returns its
// evidence-age limit.
func (in Input) validate() (time.Duration, error) {
	if in.PayloadVersion != PayloadVersion {
		return 0, fmt.Errorf("payload version %d is not supported (reads %d)", in.PayloadVersion, PayloadVersion)
	}
	age, err := time.ParseDuration(in.MaxEvidenceAge)
	if err != nil || age <= 0 {
		return 0, fmt.Errorf("maxEvidenceAge %q must be a positive duration", in.MaxEvidenceAge)
	}
	return age, nil
}

// unique refuses a subject or check listed twice: a duplicate association
// is an invalid payload, never two independent observations.
func (in Input) unique() error {
	subjects := map[string]bool{}
	for _, s := range in.Subjects {
		if subjects[s.key()] {
			return fmt.Errorf("subject %s is listed twice", s.key())
		}
		subjects[s.key()] = true
	}
	checks := map[string]bool{}
	for _, c := range in.Checks {
		if checks[c] {
			return fmt.Errorf("check %q is listed twice", c)
		}
		checks[c] = true
	}
	return nil
}

func (s Subject) key() string { return s.NamespaceUID + "/" + s.WorkloadUID + "/" + s.Container }

// digest is the image digest a subject runs, or "" when its reference does
// not pin one.
func (s Subject) digest() string {
	_, d, ok := strings.Cut(s.Image, "@")
	if !ok || !strings.HasPrefix(d, "sha256:") || len(d) != len("sha256:")+64 {
		return ""
	}
	return d
}

// Inventory implements conformance.Adapter: every subject times every
// check, from the frozen scope only.
func (Adapter) Inventory(raw json.RawMessage) ([]conformance.Expectation, error) {
	in, _, err := decode(raw)
	if err != nil {
		return nil, err
	}
	if err := in.unique(); err != nil {
		return nil, err
	}
	var out []conformance.Expectation
	for _, s := range in.Subjects {
		if s.NamespaceUID == "" || s.WorkloadUID == "" || s.Container == "" {
			return nil, fmt.Errorf("subject %+v lacks identity", s)
		}
		for _, c := range in.Checks {
			out = append(out, conformance.Expectation{Subject: s.key(), Check: c})
		}
	}
	return out, nil
}

// normalized maps the synthetic verdict vocabulary. Anything unrecognized
// is unknown, never a pass.
func normalized(raw string) (conformance.Outcome, bool) {
	switch raw {
	case "Passed":
		return conformance.Pass, false
	case "Violated":
		return conformance.Fail, false
	case "Errored":
		return conformance.Error, false
	case "NotApplicable":
		return conformance.Unknown, true
	}
	return conformance.Unknown, false
}

type candidate struct {
	verdict string
	at      time.Time
}

// Evaluate implements conformance.Adapter: it decodes the payload strictly
// and evaluates it with the pure evaluator.
func (Adapter) Evaluate(raw json.RawMessage, at time.Time) (conformance.Evaluation, error) {
	in, _, err := decode(raw)
	if err != nil {
		return conformance.Evaluation{}, err
	}
	return Evaluate(in, at)
}

// Evaluate is the synthetic provider's pure evaluator: it reads only the
// frozen input and the explicit evaluation time at, never a clock. Per
// subject and check, a report for the subject's exact digest is usable when
// it has an evaluation time not after at and at most maxEvidenceAge before
// it (evidence exactly maxEvidenceAge old is still usable). The newest
// usable verdict counts once, however many reports repeat it; equally new
// conflicting verdicts are unresolved; a subject without a digest is
// unresolved for every check. Report update time never counts. The raw
// verdict is kept; unrecognized verdicts (a warning, say) normalize to
// unknown. A zero time is refused.
func Evaluate(in Input, at time.Time) (conformance.Evaluation, error) {
	if at.IsZero() {
		return conformance.Evaluation{}, fmt.Errorf("an explicit evaluation time is required")
	}
	age, err := in.validate()
	if err != nil {
		return conformance.Evaluation{}, err
	}
	if err := in.unique(); err != nil {
		return conformance.Evaluation{}, err
	}
	ev := conformance.Evaluation{Observations: []conformance.Observation{}}
	for _, s := range in.Subjects {
		d := s.digest()
		for _, c := range in.Checks {
			o := conformance.Observation{Subject: s.key(), Check: c}
			if d == "" {
				o.State = conformance.Unresolved
				ev.Observations = append(ev.Observations, o)
				continue
			}
			var usable []candidate
			seen := false
			for _, r := range in.Reports {
				v, ok := r.Verdicts[c]
				if r.Digest != d || !ok {
					continue
				}
				seen = true
				if r.EvaluatedAt == nil || r.EvaluatedAt.After(at) || at.Sub(*r.EvaluatedAt) > age || v == "" {
					continue
				}
				usable = append(usable, candidate{verdict: v, at: r.EvaluatedAt.UTC()})
			}
			slices.SortFunc(usable, func(a, b candidate) int { return cmp.Or(b.at.Compare(a.at), cmp.Compare(a.verdict, b.verdict)) })
			switch {
			case len(usable) == 0 && !seen:
				o.State = conformance.Missing
			case len(usable) == 0:
				o.State = conformance.Rejected
			case len(usable) > 1 && usable[0].at.Equal(usable[1].at) && usable[0].verdict != usable[1].verdict:
				o.State = conformance.Unresolved
			default:
				t := usable[0].at
				o.State, o.Raw, o.Evaluated = conformance.Attributable, usable[0].verdict, &t
				o.Outcome, o.NotApplicable = normalized(usable[0].verdict)
			}
			ev.Observations = append(ev.Observations, o)
		}
	}
	return ev, nil
}

// MaxEvidenceAge implements conformance.Adapter.
func (Adapter) MaxEvidenceAge(raw json.RawMessage) (time.Duration, error) {
	_, age, err := decode(raw)
	return age, err
}

// WithoutEvidence implements conformance.Adapter.
func (Adapter) WithoutEvidence(raw json.RawMessage) (json.RawMessage, error) {
	in, _, err := decode(raw)
	if err != nil {
		return nil, err
	}
	in.Reports = []Report{}
	return json.Marshal(in)
}
