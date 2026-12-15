package trivy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
)

// The konstapel-trivy/v1 capture payload (add-trivy-vulnerability-assessment
// task 3.3, design Decisions 4 and 5).
//
// A Trivy capture is a version 3 collector.CaptureEnvelope that names
// konstapel-trivy/v1, payload version CaptureVersion and the evaluator
// version, and records no registration: Trivy is an in-tree provider. Its
// payload is a Payload. It retains, for each included runtime container use
// of the frozen container inventory, the attribution decision with the
// correlated (competing included) and rejected reports in canonical order;
// the normalized reports with every finding; the normalized provenance with
// the unknown members kept explicit; and the diagnostics (the use's
// reasons, each report's problems and provenance reasons, and how each
// namespace was read).
//
// The payload is read only through ReadCapture: collector.ReadCapture
// first (the installed registry must read the payload version, and a
// registration is refused), then CheckEvaluator, then the strict decoder
// of this file. The shared in-tree record path reads the envelope the same
// way (external.ReadInTreeCapture, then CheckEvaluator in record
// validation) before it hands the payload to the provider.
//
// Readers ship before writers. Nothing in production writes this payload:
// encodePayload is called only by Trivy's in-tree implementation
// (Reporting.Collect and Extractor.Extract, task 3.4), whose only caller is
// the shared in-tree run (task 3.9), and the production registry installs
// neither the descriptor nor that implementation.
//
// Payload version 1 cannot state scan provenance. Under the pinned
// operator no report records the scan execution or the configuration it
// consumed (design seam row 13), so the decoder refuses a payload whose
// scan time or database is not Unknown, or whose scanner or configuration
// is not an Unattributed observation. Recording provenance needs a new
// payload version once upstream records that chain or a separately
// approved contract replaces it.
//
// The payload freezes the run's effective maxEvidenceAge (owner decision
// C, task 3.13), in canonical Go duration form, beside the provider
// record's inputs.maxEvidenceAge. The two must agree: CheckPackageConsistency
// refuses a payload whose value is not the record's, and Evaluate calls it
// before it evaluates with the frozen value. The reference time of
// evidence age is not in the payload: it is the record's evaluatedAt (the
// view's closure), which reaches Evaluate as ReportingInput.At (design
// open point O3). Payload version 1 was revised in place to add the
// value: no release wrote or read it (design "Owner decisions 2026-12-15",
// decision C).
//
// Agreement of the two values is package consistency, not authenticity.
// A change of both values to one new value is consistent, and only the
// package's signature and the run's receipt detect it.

// Payload is the konstapel-trivy/v1 capture payload, version
// CaptureVersion: the payload version, the run's frozen effective
// maxEvidenceAge and one read-only collection.
type Payload struct {
	// PayloadVersion repeats the envelope's payload version.
	PayloadVersion int `json:"payloadVersion"`
	// MaxEvidenceAge is the run's frozen effective evidence-age bound in
	// canonical time.Duration form (for example "2h0m0s"), equal to the
	// provider record's inputs.maxEvidenceAge. It is required and
	// positive.
	MaxEvidenceAge string `json:"maxEvidenceAge"`
	Collection
}

// Age is the payload's frozen maxEvidenceAge. It refuses an absent,
// invalid, non-positive or non-canonical value.
func (p Payload) Age() (time.Duration, error) {
	return parseAge(p.MaxEvidenceAge)
}

// parseAge parses a frozen maxEvidenceAge: a positive time.Duration in
// canonical form, as the provider record states it.
func parseAge(s string) (time.Duration, error) {
	if s == "" {
		return 0, errors.New("maxEvidenceAge is required")
	}
	d, err := time.ParseDuration(s)
	switch {
	case err != nil || d <= 0:
		return 0, fmt.Errorf("maxEvidenceAge %q is not a positive duration", bounded(s))
	case d.String() != s:
		return 0, fmt.Errorf("maxEvidenceAge %q is not in canonical form (%s)", bounded(s), d)
	}
	return d, nil
}

// bounded shortens a value for an error message.
func bounded(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

// CheckPackageConsistency is package consistency validation: it decodes the
// payload of in strictly and requires its frozen maxEvidenceAge to be the
// provider record's (in.MaxEvidenceAge, from inputs.maxEvidenceAge). It
// reads only in. It is not cryptographic verification: values that agree
// prove neither the package's origin nor that it is unchanged since it
// was signed; only the signature and the run's receipt do.
func CheckPackageConsistency(in provider.ReportingInput) (Payload, error) {
	p, err := decodePayload(in.PayloadVersion, in.Payload)
	if err != nil {
		return Payload{}, err
	}
	age, err := p.Age()
	if err != nil {
		return Payload{}, fmt.Errorf("%s payload: %w", Contract, err)
	}
	if age != in.MaxEvidenceAge {
		return Payload{}, fmt.Errorf("%s payload: the frozen maxEvidenceAge %s is not the provider record's %s, so the package is not consistent", Contract, p.MaxEvidenceAge, in.MaxEvidenceAge)
	}
	return p, nil
}

// ReadCapture reads a konstapel-trivy/v1 capture document. It reads the
// envelope through collector.ReadCapture with readers (the installed
// provider registry), refuses any other provider, a legacy document and a
// registration, requires CheckEvaluator, and decodes the payload strictly.
// Every refusal wraps collector.ErrUnsupportedCapture and names what is
// unsupported; nothing is read as an empty or partial capture.
func ReadCapture(raw []byte, readers collector.CaptureReaders) (collector.CaptureHeader, Payload, error) {
	doc, err := collector.ReadCapture(raw, readers)
	if err != nil {
		return collector.CaptureHeader{}, Payload{}, err
	}
	h := doc.Header
	switch {
	case h.Legacy() || h.Provider != Contract:
		return h, Payload{}, fmt.Errorf("%w: %s is not a %s capture", collector.ErrUnsupportedCapture, h, Contract)
	case h.Registration != nil:
		return h, Payload{}, fmt.Errorf("%w: %s records a registration; %s is an in-tree provider and has none", collector.ErrUnsupportedCapture, h, Contract)
	}
	if err := doc.CheckEvaluator(readers); err != nil {
		return h, Payload{}, err
	}
	p, err := decodePayload(h.PayloadVersion, doc.Payload)
	if err != nil {
		return h, Payload{}, fmt.Errorf("%w: %s: %w", collector.ErrUnsupportedCapture, h, err)
	}
	return h, p, nil
}

// decodePayload decodes a payload of the given version strictly: no
// unknown member, no data after the payload, the payload's own version
// equal to the header's, and every rule of validate.
func decodePayload(version int, raw json.RawMessage) (Payload, error) {
	if version != CaptureVersion {
		return Payload{}, fmt.Errorf("%s payload version %d is not read by this build (it reads %d)", Contract, version, CaptureVersion)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var p Payload
	if err := dec.Decode(&p); err != nil {
		return Payload{}, fmt.Errorf("%s payload: %w", Contract, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Payload{}, fmt.Errorf("%s payload: data after the payload", Contract)
	}
	if p.PayloadVersion != version {
		return Payload{}, fmt.Errorf("%s payload: payloadVersion %d is not the header's %d", Contract, p.PayloadVersion, version)
	}
	if err := p.validate(); err != nil {
		return Payload{}, fmt.Errorf("%s payload: %w", Contract, err)
	}
	return p, nil
}

// encodePayload is the payload of a collection with the run's frozen
// effective maxEvidenceAge, compact, as a capture envelope retains it. It
// refuses a payload the decoder would refuse. Reporting.Collect and
// Extractor.Extract call it; only test registries install them (readers
// before writers).
func encodePayload(c Collection, maxEvidenceAge time.Duration) (json.RawMessage, error) {
	p := Payload{PayloadVersion: CaptureVersion, MaxEvidenceAge: maxEvidenceAge.String(), Collection: c}
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("%s payload: %w", Contract, err)
	}
	return json.Marshal(p)
}

// CheckInventory checks that the payload belongs to the frozen container
// inventory inv: its namespaces are exactly those that hold an included
// use, and its attribution is exactly what Attribute gives for inv over
// the retained namespace reads and reports. So every included runtime use
// has exactly one attribution with its frozen identity, digest and scan
// subject, no use is added, and no retained decision differs from the
// correlation rule.
func (p Payload) CheckInventory(inv collector.ContainerInventory) error {
	want := map[string]string{}
	for _, u := range inv.Uses {
		if u.Scope == collector.UseIncluded {
			want[u.Workload.NamespaceUID] = u.Workload.Namespace
		}
	}
	got := map[string]string{}
	for _, n := range p.Namespaces {
		got[n.UID] = n.Name
	}
	if !maps.Equal(got, want) {
		return fmt.Errorf("%s payload: namespaces %v are not those of the frozen container inventory's included uses %v",
			Contract, slices.Sorted(maps.Values(got)), slices.Sorted(maps.Values(want)))
	}
	if uses := Attribute(inv, p.Namespaces, p.Reports); !reflect.DeepEqual(uses, p.Uses) {
		return fmt.Errorf("%s payload: the attribution is not the frozen container inventory's (%d uses recorded, %d frozen)", Contract, len(p.Uses), len(uses))
	}
	return nil
}

var (
	statuses       = []AttributionStatus{Correlated, Competing, Missing, Rejected, Unresolved}
	useReasons     = []string{ReasonReportMissing, ReasonOwnerUIDMismatch, ReasonReportDigestMismatch, ReasonImageIdentityUnresolved, ReasonScanSubjectUnknown, ReasonReportMalformed, ReasonCompetingReports, ReasonSourceUnavailable, ReasonUnidentifiedReport}
	rejectReasons  = []string{ReasonOwnerUIDMismatch, ReasonImageIdentityUnresolved, ReasonReportMalformed, ReasonReportDigestMismatch}
	writerProblems = []string{"", ReasonForeignReportWriter, ReasonReportWriterUnknown}
	containerKinds = []collector.ContainerKind{collector.ContainerInit, collector.ContainerRegular}
)

// validate checks the rules every payload of version 1 holds, without the
// frozen inventory (CheckInventory adds it) or the provider record
// (CheckPackageConsistency adds it): a positive canonical maxEvidenceAge, every
// list is present and in canonical order, every report is named by a use, every correlated
// report is evidence for its use, each status is consistent with its
// reasons and reports, and no provenance member is stated as known.
func (p Payload) validate() error {
	if _, err := p.Age(); err != nil {
		return err
	}
	if p.Namespaces == nil || p.Reports == nil || p.Uses == nil {
		return errors.New("namespaces, reports and uses are required")
	}
	reads := map[string]NamespaceRead{}
	names := map[string]bool{}
	for _, n := range p.Namespaces {
		switch {
		case n.Name == "" || n.UID == "":
			return fmt.Errorf("namespace %q (uid %q) needs a name and a uid", n.Name, n.UID)
		case reads[n.UID].UID != "" || names[n.Name]:
			return fmt.Errorf("namespace %s (uid %s) is listed twice", n.Name, n.UID)
		case n.Unidentified < 0:
			return fmt.Errorf("namespace %s: unidentified %d is negative", n.Name, n.Unidentified)
		}
		reads[n.UID], names[n.Name] = n, true
	}
	reports := map[ReportRef]Report{}
	for i, r := range p.Reports {
		if i > 0 && p.Reports[i-1].compare(r.ReportRef) >= 0 {
			return fmt.Errorf("report %s/%s: reports are not in canonical order or are listed twice", r.Namespace, r.Name)
		}
		if err := validateReport(r, reads); err != nil {
			return fmt.Errorf("report %s/%s: %w", r.Namespace, r.Name, err)
		}
		reports[r.ReportRef] = r
	}
	named := map[ReportRef]bool{}
	for i, u := range p.Uses {
		if i > 0 && p.Uses[i-1].UseKey() >= u.UseKey() {
			return fmt.Errorf("use %s/%s: uses are not in canonical order or are listed twice", u.Namespace, u.Container.Name)
		}
		if err := validateUse(u, reads, reports); err != nil {
			return fmt.Errorf("use %s/%s (%s): %w", u.Namespace, u.Container.Name, u.Container.Kind, err)
		}
		for _, r := range u.Reports {
			named[r] = true
		}
		for _, r := range u.Rejected {
			named[r.ReportRef] = true
		}
	}
	for _, r := range p.Reports {
		if !named[r.ReportRef] {
			return fmt.Errorf("report %s/%s is retained but no use names it", r.Namespace, r.Name)
		}
	}
	return nil
}

func validateReport(r Report, reads map[string]NamespaceRead) error {
	switch n := reads[r.NamespaceUID]; {
	case r.Name == "" || r.UID == "":
		return errors.New("a report needs a name and a uid")
	case n.UID == "" || n.Name != r.Namespace:
		return fmt.Errorf("namespace %s (uid %s) is not a namespace read", r.Namespace, r.NamespaceUID)
	case r.Findings == nil || r.Provenance.ReportWriters == nil:
		return errors.New("findings and reportWriters are required")
	case !slices.IsSortedFunc(r.Findings, Finding.compare):
		return errors.New("findings are not in canonical order")
	case !sortedSet(r.Problems):
		return errors.New("problems are not sorted and unique")
	case r.Owner != nil && r.Owner.UID == "":
		return errors.New("the owner needs a uid")
	}
	pv := r.Provenance
	switch {
	case pv.ScanTime != (Unknown{State: ProvenanceUnknown, Reason: ReasonScanTimeNotRecorded}):
		return fmt.Errorf("scanTime %+v: payload version %d records no scan time (%s)", pv.ScanTime, CaptureVersion, ReasonScanTimeNotRecorded)
	case pv.Database != (Unknown{State: ProvenanceUnknown, Reason: ReasonDatabaseNotRecorded}):
		return fmt.Errorf("database %+v: payload version %d records no database provenance (%s)", pv.Database, CaptureVersion, ReasonDatabaseNotRecorded)
	case pv.Scanner.Attribution != ProvenanceUnattributed || pv.Scanner.Reason != ReasonScannerIsConfiguration:
		return fmt.Errorf("scanner %s/%s: payload version %d keeps the scanner only as an %s observation (%s)",
			pv.Scanner.Attribution, pv.Scanner.Reason, CaptureVersion, ProvenanceUnattributed, ReasonScannerIsConfiguration)
	case pv.Configuration.Attribution != ProvenanceUnattributed || pv.Configuration.Reason != ReasonScannerConfigurationUnknown:
		return fmt.Errorf("configuration %s/%s: payload version %d keeps the scanner configuration only as an %s observation (%s)",
			pv.Configuration.Attribution, pv.Configuration.Reason, CaptureVersion, ProvenanceUnattributed, ReasonScannerConfigurationUnknown)
	case pv.ProcessedAtProblem != processedAtProblem(pv.ProcessedAt) && !(pv.ProcessedAt == "" && pv.ProcessedAtProblem == "" && noBody(r)):
		return fmt.Errorf("processedAtProblem %q does not describe processedAt %q", pv.ProcessedAtProblem, pv.ProcessedAt)
	case !slices.Contains(writerProblems, pv.WriterProblem):
		return fmt.Errorf("writerProblem %q is not known", pv.WriterProblem)
	case !slices.IsSortedFunc(pv.ReportWriters, compareWriters):
		return errors.New("reportWriters are not in canonical order")
	case (len(pv.ReportWriters) == 0) != (pv.WriterProblem == ReasonReportWriterUnknown):
		return fmt.Errorf("writerProblem %q does not describe %d report writers", pv.WriterProblem, len(pv.ReportWriters))
	}
	return nil
}

func validateUse(u UseAttribution, reads map[string]NamespaceRead, reports map[ReportRef]Report) error {
	read := reads[u.NamespaceUID]
	switch {
	case read.UID == "" || read.Name != u.Namespace:
		return fmt.Errorf("namespace %s (uid %s) is not a namespace read", u.Namespace, u.NamespaceUID)
	case (u.PodUID == "") == (u.WorkloadResource == "" && u.WorkloadUID == ""),
		u.PodUID == "" && (u.WorkloadResource == "" || u.WorkloadUID == ""):
		return errors.New("a use names either its Pod or its workload resource and uid")
	case !slices.Contains(containerKinds, u.Container.Kind) || u.Container.Name == "":
		return fmt.Errorf("container %q of kind %q is not a runtime container use", u.Container.Name, u.Container.Kind)
	case u.Digest != "" && !sha256Digest.MatchString(u.Digest):
		return fmt.Errorf("digest %q is not a sha256 digest", u.Digest)
	case u.Subject != nil && (u.Subject.Kind == "" || u.Subject.Name == "" || u.Subject.UID == ""):
		return errors.New("the scan subject needs a kind, a name and a uid")
	case !slices.Contains(statuses, u.Status):
		return fmt.Errorf("status %q is not known", u.Status)
	case !sortedSet(u.Reasons):
		return errors.New("reasons are not sorted and unique")
	}
	for _, r := range u.Reasons {
		if !slices.Contains(useReasons, r) {
			return fmt.Errorf("reason %q is not known", r)
		}
	}
	var evidence []Report
	for i, ref := range u.Reports {
		r, ok := reports[ref]
		switch {
		case i > 0 && u.Reports[i-1].compare(ref) >= 0:
			return errors.New("reports are not in canonical order or are listed twice")
		case !ok:
			return fmt.Errorf("report %s/%s is not retained", ref.Namespace, ref.Name)
		case r.NamespaceUID != u.NamespaceUID || r.Container != u.Container.Name || u.Subject == nil || r.Owner == nil ||
			r.Owner.Kind != u.Subject.Kind || r.Owner.UID != u.Subject.UID || u.Digest == "" || r.Artifact.Digest != u.Digest || len(r.Problems) > 0:
			return fmt.Errorf("report %s/%s is not evidence for the use: it must name the use's scan subject by uid, container and digest, and be well formed", ref.Namespace, ref.Name)
		}
		evidence = append(evidence, r)
	}
	for i, rej := range u.Rejected {
		switch {
		case i > 0 && u.Rejected[i-1].compare(rej.ReportRef) >= 0:
			return errors.New("rejected reports are not in canonical order or are listed twice")
		case reports[rej.ReportRef].UID == "":
			return fmt.Errorf("rejected report %s/%s is not retained", rej.Namespace, rej.Name)
		case !slices.Contains(rejectReasons, rej.Reason):
			return fmt.Errorf("rejected report %s/%s: reason %q is not known", rej.Namespace, rej.Name, rej.Reason)
		case slices.Contains(u.Reports, rej.ReportRef):
			return fmt.Errorf("report %s/%s is both evidence and rejected", rej.Namespace, rej.Name)
		}
	}
	unidentified := read.Unavailable || read.Unidentified > 0
	switch u.Status {
	case Correlated:
		if len(u.Reasons) != 0 || len(evidence) == 0 || !identical(evidence) || unidentified {
			return errors.New("a Correlated use has no reasons, a fully read namespace and one or more identical correlated reports")
		}
	case Competing:
		if !slices.Equal(u.Reasons, []string{ReasonCompetingReports}) || len(evidence) < 2 || identical(evidence) || unidentified {
			return errors.New("a Competing use has reason CompetingReports, a fully read namespace and two or more correlated reports that differ")
		}
	case Missing:
		if !slices.Equal(u.Reasons, []string{ReasonReportMissing}) || len(u.Reports) != 0 || len(u.Rejected) != 0 || unidentified {
			return errors.New("a Missing use has reason ReportMissing, a fully read namespace and no report")
		}
	case Rejected:
		if len(u.Reasons) != 1 || (u.Reasons[0] != ReasonOwnerUIDMismatch && u.Reasons[0] != ReasonReportDigestMismatch) ||
			len(u.Reports) != 0 || len(u.Rejected) == 0 || unidentified {
			return errors.New("a Rejected use has reason OwnerUIDMismatch or ReportDigestMismatch, a fully read namespace, rejected reports and no correlated report")
		}
	case Unresolved:
		if len(u.Reasons) == 0 {
			return errors.New("an Unresolved use names its reasons")
		}
	}
	return nil
}

// noBody reports whether the report body could not be read, so nothing
// of it, including its processing time, was normalized.
func noBody(r Report) bool {
	return slices.Contains(r.Problems, problemBodyMissing) || slices.Contains(r.Problems, problemBodyInvalid)
}

// processedAtProblem is the 1.3 rule 1 description of a report's
// updateTimestamp.
func processedAtProblem(s string) string {
	if s == "" {
		return ReasonEvaluationTimeMissing
	}
	if t, err := time.Parse(time.RFC3339, s); err != nil || t.IsZero() {
		return ReasonEvaluationTimeInvalid
	}
	return ""
}

func compareWriters(a, b ReportWriter) int {
	if c := strings.Compare(a.Time, b.Time); c != 0 {
		return c
	}
	if c := strings.Compare(a.Manager, b.Manager); c != 0 {
		return c
	}
	return strings.Compare(a.Operation, b.Operation)
}

// sortedSet reports whether s is strictly increasing: sorted and unique.
func sortedSet(s []string) bool {
	for i := 1; i < len(s); i++ {
		if s[i-1] >= s[i] {
			return false
		}
	}
	return true
}
