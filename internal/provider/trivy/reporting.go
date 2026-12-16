package trivy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/projection"
)

// Trivy on the shared in-tree run path (add-trivy-vulnerability-assessment
// task 3.4, design Decision 5).
//
// Reporting is Trivy's in-tree implementation of the shared record path
// (provider.Reporting): the shared in-tree run (internal/controller,
// assessment_intree.go) collects through it, evaluates with it and
// projects a namespace package's capture with its Extractor, and record
// validation and offline replay (internal/provider/external, intree.go)
// read a Trivy package through the same three. Nothing here runs,
// stages, validates or publishes: those are the shared path's, unchanged.
//
// Trivy stays unregistered. The production registry
// (internal/provider/installed) installs Descriptor only as a package
// reader (PackageReader, owner decision B, task 3.14) and never Reporting,
// so no production run reaches the in-tree path for konstapel-trivy/v1 and
// production writes no Trivy capture or record. Production storage
// validation, replay and conversion read Trivy packages of payload version
// 1 and evaluator version 1 from their frozen inputs, and refuse other
// versions explicitly. Only test registries install Reporting
// (Registry.WithReporting), as task 3.9's tests install the test-only
// provider. Registration waits on the scan attribution blocker (design
// seam row 13) and task 6.2.
//
// Evaluate is the pure evaluator of task 4.1 (Evaluate in evaluate.go).
// Under payload version 1 it never passes: exposure fails on a correlated
// disallowed finding and is otherwise not attributable, and coverage is
// never fresh (design seam row 13).

// Reporting is the konstapel-trivy/v1 in-tree reporting implementation.
type Reporting struct{}

var (
	_ provider.Reporting            = Reporting{}
	_ provider.PackageConsistency   = Reporting{}
	_ provider.ReferenceTimeFreezer = Reporting{}
)

// Collect implements provider.Reporting: the read-only collection of task
// 3.2 (the package-level Collect) over the run's frozen inputs, encoded as
// the payload of task 3.3 without its evidence-age reference time, which
// the in-tree run freezes at its closure (FreezeReferenceTime). A host
// bound or the end of ctx is returned unchanged, so the host discards
// everything read.
func (Reporting) Collect(ctx context.Context, in provider.ReportingCollection, src provider.Sources) (json.RawMessage, []string, error) {
	c, limits, err := Collect(ctx, in, src)
	if err != nil {
		return nil, nil, err
	}
	// The payload freezes the run's effective maxEvidenceAge, the value
	// the provider record records (owner decision C, task 3.13).
	payload, err := encodeCollected(c, in.MaxEvidenceAge)
	if err != nil {
		return nil, nil, err
	}
	return payload, limits, nil
}

// FreezeReferenceTime implements provider.ReferenceTimeFreezer: it freezes
// the run's closure at, the provider record's evaluatedAt, into a payload
// that Collect returned, as freshnessAssessedAt (owner decision O3). It
// refuses a zero time and a payload that is not a collected payload of
// this version, including one whose reference time is frozen already: the
// time is frozen once. It is the writer's step only; a package reader
// never calls it (PackageReader has no such method).
func (Reporting) FreezeReferenceTime(payload json.RawMessage, at time.Time) (json.RawMessage, error) {
	if at.IsZero() {
		return nil, fmt.Errorf("%s payload: the reference time to freeze is the zero time", Contract)
	}
	p, err := decodeCollected(payload)
	if err != nil {
		return nil, err
	}
	age, _ := p.Age()
	return encodePayload(p.Collection, age, at)
}

// Extractor implements provider.Reporting: the namespace extractor of
// payload version CaptureVersion, nil for every other version, whose
// captures are then never disclosed in a namespace package.
func (Reporting) Extractor(payloadVersion int) projection.Extractor {
	if payloadVersion != CaptureVersion {
		return nil
	}
	return Extractor{}
}

// Evaluate implements provider.Reporting: the pure evaluator Evaluate
// (task 4.1).
func (Reporting) Evaluate(in provider.ReportingInput) (provider.ReportingEvaluation, error) {
	return Evaluate(in)
}

// CheckPackageConsistency implements provider.PackageConsistency: package
// consistency validation of the payload's frozen inputs against the
// provider record's (CheckPackageConsistency). It is not cryptographic
// verification.
func (Reporting) CheckPackageConsistency(in provider.ReportingInput) error {
	_, err := CheckPackageConsistency(in)
	return err
}

// PackageReader is Trivy's package reader (owner decision B, task 3.14):
// the pure evaluator Evaluate, the namespace extractor and the package
// consistency validation of Reporting, without Collect. The production
// registry (internal/provider/installed) installs it as a reader
// capability (provider.Registry.WithReaders) through ReaderCapability, so
// production storage validation, offline replay and C2P conversion read
// konstapel-trivy/v1 packages from their frozen inputs only, and no
// production run collects, writes or evaluates new Trivy evidence.
//
// It has no Collect by type, so the reader capability cannot collect even
// through a type assertion, and it keeps CheckPackageConsistency, so a
// production read refuses a package whose payload and provider record
// disagree on a frozen input (task 3.13). That check is package
// consistency validation, not cryptographic verification.
type PackageReader struct{}

var (
	_ provider.ReportingReader    = PackageReader{}
	_ provider.PackageConsistency = PackageReader{}
)

// Evaluate implements provider.ReportingReader with the pure evaluator
// Evaluate, as Reporting.Evaluate does.
func (PackageReader) Evaluate(in provider.ReportingInput) (provider.ReportingEvaluation, error) {
	return Evaluate(in)
}

// Extractor implements provider.ReportingReader with Reporting.Extractor.
func (PackageReader) Extractor(payloadVersion int) projection.Extractor {
	return Reporting{}.Extractor(payloadVersion)
}

// CheckPackageConsistency implements provider.PackageConsistency with
// CheckPackageConsistency, as Reporting.CheckPackageConsistency does.
func (PackageReader) CheckPackageConsistency(in provider.ReportingInput) error {
	_, err := CheckPackageConsistency(in)
	return err
}

// ReaderCapability is Trivy's package-reader capability: Descriptor and
// PackageReader, with no runtime registration. Installing it makes no
// binding resolve, no Trivy content compatible and no collection
// possible (provider.Registry.WithReaders).
func ReaderCapability() provider.ReaderCapability {
	return provider.ReaderCapability{Descriptor: Descriptor(), Reader: PackageReader{}}
}

// Extractor is the projection.Extractor of the konstapel-trivy/v1 payload
// of version CaptureVersion. Every item of a Trivy payload is namespaced:
// a namespace read, a VulnerabilityReport (the operator writes one in the
// namespace of the workload it scanned) and a container use. A report is
// never shared across namespaces: two namespaces that run one image digest
// each have their own reports, and the extract of one never keeps the
// other's, whatever its digest.
type Extractor struct{}

var _ projection.Extractor = Extractor{}

// Extract keeps the namespace read, the reports and the uses of the
// namespace instance ns.UID, rebuilt through the strict payload type (the
// allowlist). A report's trivy-operator.resource.namespace label that names
// another namespace than the report's own is withheld: it is never
// identity (task 1.2), and it is the only member that names a namespace
// independently of the report's location. Because attribution reads only
// reports in the use's own namespace, the extract's attribution is the
// payload's for those uses, and it is checked as such (validate).
func (Extractor) Extract(raw json.RawMessage, ns projection.Scope) (json.RawMessage, error) {
	if ns.UID == "" {
		return nil, errors.New("the scope names no namespace instance")
	}
	p, err := decodePayload(CaptureVersion, raw)
	if err != nil {
		return nil, err
	}
	out := Collection{Namespaces: []NamespaceRead{}, Reports: []Report{}, Uses: []UseAttribution{}}
	for _, n := range p.Namespaces {
		if n.UID == ns.UID {
			out.Namespaces = append(out.Namespaces, n)
		}
	}
	for _, r := range p.Reports {
		if r.NamespaceUID != ns.UID {
			continue
		}
		if r.Resource.Namespace != "" && r.Resource.Namespace != r.Namespace {
			r.Resource.Namespace = ""
		}
		out.Reports = append(out.Reports, r)
	}
	for _, u := range p.Uses {
		if u.NamespaceUID == ns.UID {
			out.Uses = append(out.Uses, u)
		}
	}
	// The extract keeps the run's frozen maxEvidenceAge and reference
	// time, so a namespace package agrees with its record as the binding
	// package does.
	age, _ := p.Age()
	at, _ := p.AssessedAt()
	return encodePayload(out, age, at)
}

// Disclosures lists every namespace-attributable item of an extract, read
// from the extract alone: each namespace read, each report (its own
// namespace, and the namespace its resource label names, when set) and
// each use. The strict decoder refuses an extract that Extract could not
// have produced, so nothing is left out unread.
func (Extractor) Disclosures(raw json.RawMessage) ([]projection.Disclosure, error) {
	p, err := decodePayload(CaptureVersion, raw)
	if err != nil {
		return nil, err
	}
	out := []projection.Disclosure{}
	for i, n := range p.Namespaces {
		out = append(out, projection.Disclosure{Item: fmt.Sprintf("namespaces[%d]", i), Namespace: n.Name, NamespaceUID: n.UID})
	}
	for i, r := range p.Reports {
		out = append(out, projection.Disclosure{Item: fmt.Sprintf("reports[%d]", i), Namespace: r.Namespace, NamespaceUID: r.NamespaceUID})
		if r.Resource.Namespace != "" {
			out = append(out, projection.Disclosure{Item: fmt.Sprintf("reports[%d].resource", i), Namespace: r.Resource.Namespace})
		}
	}
	for i, u := range p.Uses {
		out = append(out, projection.Disclosure{Item: fmt.Sprintf("uses[%d]", i), Namespace: u.Namespace, NamespaceUID: u.NamespaceUID})
	}
	return out, nil
}
