package external

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/targeting"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// Combined packages (add-narrow-scan-combined-evidence, design Decisions
// 1 to 3 and 6, owner decision 2026-12-08). A run whose scan is narrower
// than the run assesses the scan's retrieved result for the scan's
// partition of the run's frozen inventory, and existing evidence
// (Collect) for the rest. The package retains each result as its own
// version 3 capture (collector.CaptureFile for the scan,
// collector.ExistingCaptureFile for the existing evidence) and binds both
// in provider record version 2 (CombinedRecord):
//
//   - the partitions are disjoint and together exactly the run's
//     inventory, so each expectation has exactly one source and the
//     inventory stays the denominator;
//   - each source's retained payload is attributed against its own
//     partition only, so neither source completes the other's
//     expectations and no evidence counts twice;
//   - each source records its evaluator's answer and its assessment, and
//     the stored evaluation is their combination;
//   - the record holds every input of both evaluations, so replay never
//     reads live configuration.
//
// Readers refuse every record that does not meet these rules, never
// choosing between sources by order or freshness. Readers shipped first
// (0.6.0, readers before writers); the controller writes combined
// packages only behind its own writer setting (task 3.1 and 3.2,
// internal/controller/assessment_combined.go). Packages with one source
// keep record version 1 (Record).

// RecordVersionCombined is the provider record version of a combined
// package. Readers of version 1 only (0.5.0 and earlier) refuse it.
const RecordVersionCombined = 2

// SourceKind names a combined package's evidence source.
type SourceKind string

const (
	// SourceScan: the run's scan, its result retrieved for the scan's
	// authorized expectations (newly scanned evidence).
	SourceScan SourceKind = "Scan"
	// SourceExisting: Collect for the run's other expectations
	// (previously available evidence). It is never attributed to the
	// scan.
	SourceExisting SourceKind = "Existing"
)

// combinedSources are a version 2 record's sources, in their recorded
// order, with each one's capture document.
var combinedSources = []struct {
	kind SourceKind
	file string
}{{SourceScan, collector.CaptureFile}, {SourceExisting, collector.ExistingCaptureFile}}

var resultDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Source is one source of a combined package.
type Source struct {
	Source SourceKind `json:"source"`
	// CaptureFile is the package file that retains the source's payload;
	// empty when the source was not captured.
	CaptureFile string `json:"captureFile,omitempty"`
	// OperationID is the scan's operation identity: the scan source's in
	// a binding package only. Namespace packages never carry it, and
	// existing evidence has none.
	OperationID string `json:"operationID,omitempty"`
	// Inventory is the source's partition of the run's inventory: the
	// run's subjects it assesses, each with only its checks, and only
	// their namespaces. The evaluator received exactly this.
	Inventory Inventory `json:"inventory"`
	// ResultSizeBytes and ResultSHA256 identify the provider's result.
	ResultSizeBytes uint64 `json:"resultSizeBytes"`
	ResultSHA256    string `json:"resultSha256"`
	// Projected is true when the capture's payload is the host's
	// projection of the result to its partition, not its bytes.
	Projected bool `json:"projected"`
	// Limitations are the provider's, for this result.
	Limitations []string `json:"limitations,omitempty"`
	// Withheld and Diagnostics are the source's attribution diagnostics
	// against its partition; a namespace package records none.
	Withheld    int          `json:"withheld,omitempty"`
	Diagnostics []Diagnostic `json:"diagnostics,omitempty"`
	// Uncaptured is set when the source closed without a capture (only
	// existing evidence: Collect stopped or the window ended). The
	// evaluator was not called and each of its expectations is missing.
	Uncaptured *Uncaptured `json:"uncaptured,omitempty"`
	// Evaluation is the evaluator's answer for this source, as received.
	Evaluation Evaluated `json:"evaluation"`
	// Assessed is the host's assessment of it against the partition.
	Assessed Assessed `json:"assessed"`
}

// SourcedResult is a combined assessment's result with its source.
type SourcedResult struct {
	Result
	Source SourceKind `json:"source"`
}

// CombinedAssessed is the combination of a combined package's source
// assessments: one result per expectation of the run's inventory, each
// naming its source, and the evaluator's stale scopes of both sources.
type CombinedAssessed struct {
	Results     []SourcedResult `json:"results"`
	StaleScopes int             `json:"staleScopes"`
}

// CombinedRecord is the provider record version 2 of a combined package.
type CombinedRecord struct {
	Version      int    `json:"version"`
	Registration Frozen `json:"registration"`
	// Inventory is the run's frozen inventory, the denominator.
	Inventory Inventory `json:"inventory"`
	// View is the host's frozen scope view of the whole run; its stale
	// scopes are the host's, then each source's evaluator stale scopes.
	View        collector.CaptureV2 `json:"view"`
	EvaluatedAt time.Time           `json:"evaluatedAt"`
	Content     []ContentRef        `json:"content"`
	// Checks are the run's verified check definitions. Each source's
	// evaluator received those its partition expects (SourceInput).
	Checks []CheckDefinition `json:"checks"`
	// Limitations are the host's.
	Limitations []string `json:"limitations,omitempty"`
	// Sources are the scan, then the existing evidence.
	Sources  []Source         `json:"sources"`
	Assessed CombinedAssessed `json:"assessed"`
}

// RecordVersionOf is the version member of a provider record, read
// without interpreting anything else.
func RecordVersionOf(raw []byte) (int, error) {
	var v struct {
		Version *int `json:"version"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return 0, fmt.Errorf("%s: %w", collector.RegisteredRecordFile, err)
	}
	if v.Version == nil {
		return 0, fmt.Errorf("%s has no version", collector.RegisteredRecordFile)
	}
	return *v.Version, nil
}

// ReadCombinedRecord strictly decodes a provider record of version 2,
// refuses one whose registration identity is incomplete
// (Frozen.CheckRecorded) and checks its sources and partitions (see the
// file comment).
func ReadCombinedRecord(raw []byte) (CombinedRecord, error) {
	var r CombinedRecord
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return CombinedRecord{}, fmt.Errorf("%s: %w", collector.RegisteredRecordFile, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return CombinedRecord{}, fmt.Errorf("%s: data after the record", collector.RegisteredRecordFile)
	}
	if r.Version != RecordVersionCombined {
		return CombinedRecord{}, fmt.Errorf("%s version %d is not %d", collector.RegisteredRecordFile, r.Version, RecordVersionCombined)
	}
	if err := r.Registration.CheckRecorded(); err != nil {
		return CombinedRecord{}, fmt.Errorf("%s: %w", collector.RegisteredRecordFile, err)
	}
	if err := r.validate(); err != nil {
		return CombinedRecord{}, fmt.Errorf("%s: %w", collector.RegisteredRecordFile, err)
	}
	return r, nil
}

// validate checks the record's sources and partitions.
func (r CombinedRecord) validate() error {
	if len(r.Sources) != len(combinedSources) {
		return fmt.Errorf("a combined record has exactly %d sources, the scan then the existing evidence, not %d", len(combinedSources), len(r.Sources))
	}
	for i, want := range combinedSources {
		s := r.Sources[i]
		switch {
		case s.Source != want.kind:
			return fmt.Errorf("source %d is %q, not %s: the sources are the scan, then the existing evidence", i, s.Source, want.kind)
		case s.Source == SourceScan && s.Uncaptured != nil:
			return errors.New("the scan source is always captured: a scan without a retrieved result is no source")
		case s.Source == SourceExisting && s.OperationID != "":
			return errors.New("the existing evidence has no operation identity: it is never attributed to the scan")
		case s.Uncaptured != nil && (s.CaptureFile != "" || s.ResultSizeBytes != 0 || s.ResultSHA256 != "" || s.Projected || s.Withheld != 0 || len(s.Diagnostics) > 0):
			return fmt.Errorf("the %s source was not captured, so it names no capture, result or attribution", s.Source)
		case s.Uncaptured != nil && (s.Uncaptured.Reason == "" || s.Uncaptured.Reason == ReasonNoSubjects):
			return fmt.Errorf("the %s source records no reason it was not captured", s.Source)
		case s.Uncaptured == nil && s.CaptureFile != want.file:
			return fmt.Errorf("the %s source's capture is %q, not %s", s.Source, s.CaptureFile, want.file)
		case s.Uncaptured == nil && !resultDigest.MatchString(s.ResultSHA256):
			return fmt.Errorf("the %s source's result digest is not a sha256 digest", s.Source)
		case s.Withheld < 0:
			return fmt.Errorf("the %s source withholds a negative count", s.Source)
		}
	}
	return r.partition()
}

func sameSubject(a, b Subject) bool {
	return a.UID == b.UID && a.NamespaceUID == b.NamespaceUID && a.Resource == b.Resource && a.Name == b.Name && a.Revision == b.Revision
}

// partition checks that the sources' inventories partition the run's
// inventory: each a non-empty part of it whose subjects are the run's
// (same identity and revision) with checks the run expects of them, and
// each expectation in exactly one.
func (r CombinedRecord) partition() error {
	e := r.Inventory
	subjects := map[string]Subject{}
	expected := map[Expectation]bool{}
	for _, s := range e.Subjects {
		if _, dup := subjects[s.UID]; dup {
			return fmt.Errorf("the run's inventory names subject %s twice", s.UID)
		}
		subjects[s.UID] = s
		for _, c := range s.Checks {
			x := Expectation{Subject: s.UID, Check: c}
			if expected[x] {
				return fmt.Errorf("the run's inventory expects check %s of subject %s twice", c, s.UID)
			}
			expected[x] = true
		}
	}
	namespaces := map[string]provider.Namespace{}
	for _, n := range e.Scope.Namespaces {
		namespaces[n.UID] = n
	}
	owner := map[Expectation]SourceKind{}
	for _, src := range r.Sources {
		p, name := src.Inventory, src.Source
		switch {
		case p.Scope.Cluster != e.Scope.Cluster:
			return fmt.Errorf("the %s partition is of another cluster", name)
		case p.Supplements != e.Supplements:
			return fmt.Errorf("the %s partition does not allow supplements as the run's inventory does", name)
		}
		kinds := map[string]bool{}
		for _, k := range p.CheckKinds {
			if kinds[k] || !slices.Contains(e.CheckKinds, k) {
				return fmt.Errorf("the %s partition's check kinds are not distinct kinds of the run's inventory", name)
			}
			kinds[k] = true
		}
		in, ofSubjects, n := map[string]bool{}, map[string]bool{}, 0
		for _, s := range p.Subjects {
			run, ok := subjects[s.UID]
			switch {
			case !ok:
				return fmt.Errorf("the %s partition names subject %s, which is not in the run's inventory", name, s.UID)
			case in[s.UID]:
				return fmt.Errorf("the %s partition names subject %s twice", name, s.UID)
			case !sameSubject(run, s):
				return fmt.Errorf("the %s partition's subject %s is not the run's: its identity or revision differs", name, s.UID)
			case len(s.Checks) == 0:
				return fmt.Errorf("the %s partition names subject %s without checks", name, s.UID)
			}
			in[s.UID], ofSubjects[s.NamespaceUID] = true, true
			for i, c := range s.Checks {
				x := Expectation{Subject: s.UID, Check: c}
				switch {
				case !expected[x]:
					return fmt.Errorf("the %s partition assigns check %s of subject %s, which the run's inventory does not expect", name, c, s.UID)
				case slices.Contains(s.Checks[:i], c):
					return fmt.Errorf("the %s partition assigns check %s of subject %s twice", name, c, s.UID)
				}
				if other, dup := owner[x]; dup {
					return fmt.Errorf("check %s of subject %s is assigned to both the %s and the %s source: each expectation has exactly one source", c, s.UID, other, name)
				}
				owner[x] = name
				n++
			}
		}
		if n == 0 {
			return fmt.Errorf("the %s partition has no expectations: a combined record has two non-empty partitions", name)
		}
		listed := map[string]bool{}
		for _, ns := range p.Scope.Namespaces {
			if run, ok := namespaces[ns.UID]; !ok || run != ns || listed[ns.UID] {
				return fmt.Errorf("the %s partition's scope names a namespace the run's scope does not, or twice", name)
			}
			listed[ns.UID] = true
		}
		if !maps.Equal(listed, ofSubjects) {
			return fmt.Errorf("the %s partition's scope does not list exactly its subjects' namespaces", name)
		}
	}
	for _, s := range e.Subjects {
		for _, c := range s.Checks {
			if _, ok := owner[Expectation{Subject: s.UID, Check: c}]; !ok {
				return fmt.Errorf("check %s of subject %s is assigned to no source: the partitions together are the run's inventory", c, s.UID)
			}
		}
	}
	return nil
}

// Partitions are the two partitions of a combined run's inventory inv
// (design Decision 2): the scan's, the expectations of scan (the scan's
// partition of inv, ScanPartition) that inv expects, and the existing
// evidence's, every other expectation of inv. They are disjoint and
// together inv. Each keeps a subject only with its checks of the
// partition, in inv's order, and omits it when none remain (a partition
// subject has at least one check); its scope lists exactly its subjects'
// namespaces, in inv's order; the check kinds and supplements are inv's.
// Either may be empty: a run is combined only when both are not.
func Partitions(inv, scan Inventory) (Inventory, Inventory) {
	scanned := map[Expectation]bool{}
	for _, s := range scan.Subjects {
		for _, c := range s.Checks {
			scanned[Expectation{Subject: s.UID, Check: c}] = true
		}
	}
	return restrict(inv, func(x Expectation) bool { return scanned[x] }), restrict(inv, func(x Expectation) bool { return !scanned[x] })
}

// restrict is inv with only the expectations keep accepts (Partitions).
func restrict(inv Inventory, keep func(Expectation) bool) Inventory {
	out := Inventory{Scope: provider.Scope{Cluster: inv.Scope.Cluster}, Subjects: []Subject{}, Supplements: inv.Supplements, CheckKinds: slices.Clone(inv.CheckKinds)}
	namespaces := map[string]bool{}
	for _, s := range inv.Subjects {
		sub := s
		sub.Checks = []string{}
		for _, c := range s.Checks {
			if keep(Expectation{Subject: s.UID, Check: c}) {
				sub.Checks = append(sub.Checks, c)
			}
		}
		if len(sub.Checks) == 0 {
			continue
		}
		out.Subjects = append(out.Subjects, sub)
		namespaces[s.NamespaceUID] = true
	}
	for _, n := range inv.Scope.Namespaces {
		if namespaces[n.UID] {
			out.Scope.Namespaces = append(out.Scope.Namespaces, n)
		}
	}
	return out
}

// SourceAttribution is payload, a provider result of source kind,
// attributed against the run's inventory inv within the source's
// partition (AttributeSource).
func SourceAttribution(inv, within Inventory, kind SourceKind, payload []byte) (Attribution, error) {
	res, err := providerkit.ParseCollectionResult(payload, nil)
	if err != nil {
		return Attribution{}, err
	}
	return AttributeSource(inv, within, kind, res), nil
}

// SourceInput is the evaluation input of source s for payload: the
// registration's versions, the run's closure, the source's partition, the
// run's content and, in the record's order, the check definitions its
// partition expects. The host sends exactly this to the frozen evaluator,
// and replay sends it again: nothing comes from live configuration.
func (r CombinedRecord) SourceInput(s Source, payload []byte) EvaluationInput {
	names := map[string]bool{}
	for _, sub := range s.Inventory.Subjects {
		for _, c := range sub.Checks {
			names[c] = true
		}
	}
	checks := []CheckDefinition{}
	for _, c := range r.Checks {
		if names[c.Name] {
			checks = append(checks, c)
		}
	}
	return EvaluationInput{PayloadVersion: r.Registration.PayloadVersion, EvaluatorVersion: r.Registration.EvaluatorVersion, Payload: payload,
		At: r.EvaluatedAt, Inventory: s.Inventory, Content: r.Content, Checks: checks}
}

// CheckPayload checks that payload is what source s retains: the
// provider's result bytes (their recorded size and digest) unless it is
// recorded as the host's projection, and accepted whole against the
// source's partition within the run's inventory. A payload that retains
// anything its partition does not accept (an item of the other source's
// expectations, an item across both partitions, or one outside the run)
// would disclose or count evidence its source may not contribute.
func (r CombinedRecord) CheckPayload(s Source, payload []byte) error {
	d := providerkit.Digest(payload)
	switch {
	case !s.Projected && (d != s.ResultSHA256 || uint64(len(payload)) != s.ResultSizeBytes):
		return fmt.Errorf("the %s capture is not the recorded result's bytes", s.Source)
	case s.Projected && d == s.ResultSHA256:
		return fmt.Errorf("the %s capture is recorded as a projection but is the result's bytes", s.Source)
	}
	res, err := providerkit.ParseCollectionResult(payload, nil)
	if err != nil {
		return fmt.Errorf("the %s capture: %w", s.Source, err)
	}
	if a := AttributeWithin(r.Inventory, s.Inventory, res); !a.Clean() {
		where := "an item"
		if len(a.Diagnostics) > 0 {
			where = a.Diagnostics[0].Item
		}
		return fmt.Errorf("the %s capture retains %s, which its partition does not accept: each expectation has exactly one source", s.Source, where)
	}
	return nil
}

// deriveSource is source s's assessment of ev for payload against its
// partition (Record.Derive for one source).
func (r CombinedRecord) deriveSource(s Source, payload []byte, ev *Evaluated) (Assessed, error) {
	if u := s.Uncaptured; u != nil {
		if len(payload) > 0 || ev.Implementation != "" || len(ev.Observations) > 0 || ev.StaleScopes != 0 {
			return Assessed{}, errors.New("a source without a capture has no payload or evaluation")
		}
		return UncapturedAssessment(s.Inventory, u.Reason), nil
	}
	return Assess(r.SourceInput(s, payload), ev)
}

// combine is the combination of the sources' assessments, parts in the
// record's source order: each expectation of the run's inventory assessed
// exactly once, by the source whose partition holds it.
func (r CombinedRecord) combine(parts []Assessed) (CombinedAssessed, error) {
	owner := map[Expectation]SourceKind{}
	for _, s := range r.Sources {
		for _, sub := range s.Inventory.Subjects {
			for _, c := range sub.Checks {
				owner[Expectation{Subject: sub.UID, Check: c}] = s.Source
			}
		}
	}
	out := CombinedAssessed{Results: []SourcedResult{}}
	seen := map[Expectation]bool{}
	for i, a := range parts {
		kind := r.Sources[i].Source
		for _, res := range a.Results {
			switch {
			case seen[res.Expectation]:
				return CombinedAssessed{}, fmt.Errorf("check %s of subject %s is assessed twice", res.Check, res.Subject)
			case owner[res.Expectation] != kind:
				return CombinedAssessed{}, fmt.Errorf("the %s source assesses check %s of subject %s outside its partition", kind, res.Check, res.Subject)
			}
			seen[res.Expectation] = true
			out.Results = append(out.Results, SourcedResult{Result: res, Source: kind})
		}
		out.StaleScopes += a.StaleScopes
	}
	for _, s := range r.Inventory.Subjects {
		for _, c := range s.Checks {
			if !seen[Expectation{Subject: s.UID, Check: c}] {
				return CombinedAssessed{}, fmt.Errorf("check %s of subject %s has no assessment", c, s.UID)
			}
		}
	}
	slices.SortFunc(out.Results, func(p, q SourcedResult) int {
		if p.Subject != q.Subject {
			return strings.Compare(p.Subject, q.Subject)
		}
		return strings.Compare(p.Check, q.Check)
	})
	return out, nil
}

// Plain is the combined assessment without its sources.
func (a CombinedAssessed) Plain() Assessed {
	out := Assessed{Results: make([]Result, 0, len(a.Results)), StaleScopes: a.StaleScopes}
	for _, r := range a.Results {
		out.Results = append(out.Results, r.Result)
	}
	return out
}

// Derive is the stored evaluation the record determines for the sources'
// payloads and evaluator answers evs, both in the record's source order:
// each source's assessment against its partition, their combination over
// the run's inventory, and its evaluation of the view. The evaluator's
// stale scopes of both sources must be the view's last ones.
func (r CombinedRecord) Derive(payloads [][]byte, evs []*Evaluated) ([]Assessed, CombinedAssessed, collector.Evaluation, error) {
	if len(payloads) != len(r.Sources) || len(evs) != len(r.Sources) {
		return nil, CombinedAssessed{}, collector.Evaluation{}, fmt.Errorf("%d sources, %d payloads and %d evaluations", len(r.Sources), len(payloads), len(evs))
	}
	parts := make([]Assessed, len(r.Sources))
	for i, s := range r.Sources {
		a, err := r.deriveSource(s, payloads[i], evs[i])
		if err != nil {
			return nil, CombinedAssessed{}, collector.Evaluation{}, fmt.Errorf("the %s source: %w", s.Source, err)
		}
		parts[i] = a
	}
	combined, err := r.combine(parts)
	if err != nil {
		return nil, CombinedAssessed{}, collector.Evaluation{}, err
	}
	if n := countStale(r.View); n != combined.StaleScopes {
		return nil, CombinedAssessed{}, collector.Evaluation{}, fmt.Errorf("the evaluator reports %d stale scopes for both sources, the view records %d", combined.StaleScopes, n)
	}
	out, err := combined.Plain().Evaluation(r.View)
	return parts, combined, out, err
}

// verifyStored checks the record's stored assessments against the
// recorded observations and payloads, and returns the stored evaluation
// they determine.
func (r CombinedRecord) verifyStored(payloads [][]byte) (collector.Evaluation, error) {
	evs := make([]*Evaluated, len(r.Sources))
	for i := range r.Sources {
		evs[i] = &r.Sources[i].Evaluation
	}
	parts, combined, out, err := r.Derive(payloads, evs)
	if err != nil {
		return collector.Evaluation{}, err
	}
	for i, s := range r.Sources {
		if !sameJSON(parts[i], s.Assessed) {
			return collector.Evaluation{}, fmt.Errorf("the %s source's recorded assessment is not the host's assessment of its observations against its partition", s.Source)
		}
	}
	if !sameJSON(combined, r.Assessed) {
		return collector.Evaluation{}, errors.New("the recorded combined assessment is not the sources' assessments combined, each expectation from its own source")
	}
	return out, nil
}

func sameJSON(a, b any) bool {
	x, errA := json.Marshal(a)
	y, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(x, y)
}

// checkDisposition checks the record against the package's scan
// disposition (summary.json) and scope: a combined package's scan is
// Completed; a binding package's scan source names the disposition's
// operation identity and a namespace package's names none; and the view
// names ScanScopeNarrower exactly when the existing evidence was not
// captured.
func (r CombinedRecord) checkDisposition(dir string, d publication.Descriptor) error {
	s, err := publication.ReadScanDisposition(dir, d)
	if err != nil {
		return err
	}
	scan, existing := r.Sources[0], r.Sources[1]
	switch {
	case s == nil || s.Disposition != publication.ScanCompleted:
		return errors.New("a combined package records its scan Completed: only a retrieved scan result is a source")
	case d.Scope.Kind == publication.ScopeNamespace && scan.OperationID != "":
		return errors.New("a namespace package never names the scan's operation identity")
	case d.Scope.Kind != publication.ScopeNamespace && (scan.OperationID == "" || scan.OperationID != s.OperationID):
		return errors.New("the scan source's operation identity is not the scan disposition's")
	}
	narrower := slices.ContainsFunc(r.View.Stale, func(x targeting.StaleScope) bool { return string(x.Reason) == v1alpha1.ReasonScanScopeNarrower })
	switch {
	case existing.Uncaptured == nil && narrower:
		return fmt.Errorf("both sources were captured, so the view names no %s limitation", v1alpha1.ReasonScanScopeNarrower)
	case existing.Uncaptured != nil && !narrower:
		return fmt.Errorf("the existing evidence was not captured, so the view names the %s limitation", v1alpha1.ReasonScanScopeNarrower)
	}
	return nil
}

// ReplayedSource is one source of a combined package as replay read it.
type ReplayedSource struct {
	Source      SourceKind `json:"source"`
	CaptureFile string     `json:"captureFile,omitempty"`
	// ResultSHA256 identifies the provider's result.
	ResultSHA256 string `json:"resultSha256,omitempty"`
	Projected    bool   `json:"projected,omitempty"`
	// Uncaptured is why the source has no capture.
	Uncaptured string `json:"uncaptured,omitempty"`
	// Expected and Attributable count the source's expectations and
	// those with attributable evidence in the stored assessment.
	Expected     int `json:"expected"`
	Attributable int `json:"attributable"`
}

// replayCombined is ReplayPackage for a package whose provider record
// raw is of version 2. The package's capture-role files must be exactly
// the captured sources' capture documents, each read under the recorded
// registration (complete, Frozen.CheckRecorded) and its evaluator
// version, and retaining what its source may contribute
// (CheckPayload); the stored assessments, the stored evaluation and the
// scan disposition must be those the record and the payloads determine
// (Derive). With rp each captured source is evaluated again with its
// recorded input (SourceInput) and the combination must equal the stored
// evaluation.
func replayCombined(ctx context.Context, dir string, d publication.Descriptor, raw []byte, rp *Replayer) (Replayed, error) {
	rec, err := ReadCombinedRecord(raw)
	if err != nil {
		return Replayed{}, err
	}
	want := map[string]bool{}
	for _, s := range rec.Sources {
		if s.Uncaptured == nil {
			want[s.CaptureFile] = true
		}
	}
	for _, f := range d.Files {
		captureName := f.Path == collector.CaptureFile || f.Path == collector.ExistingCaptureFile
		switch {
		case (f.Role == publication.RoleCapture || captureName) && !want[f.Path]:
			return Replayed{}, fmt.Errorf("the package retains %s, which no captured source of its provider record names", f.Path)
		case want[f.Path] && f.Role != publication.RoleCapture:
			return Replayed{}, fmt.Errorf("%s is not inventoried as a capture", f.Path)
		}
		delete(want, f.Path)
	}
	for _, s := range rec.Sources {
		if want[s.CaptureFile] {
			return Replayed{}, fmt.Errorf("the package does not retain %s, which its provider record names", s.CaptureFile)
		}
	}
	payloads := make([][]byte, len(rec.Sources))
	var header collector.CaptureHeader
	for i, s := range rec.Sources {
		if s.Uncaptured != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, s.CaptureFile))
		if err != nil {
			return Replayed{}, err
		}
		doc, err := readRecordedCapture(b, rec.Registration)
		if err != nil {
			return Replayed{}, fmt.Errorf("%s: %w", s.CaptureFile, err)
		}
		if err := rec.CheckPayload(s, doc.Payload); err != nil {
			return Replayed{}, err
		}
		payloads[i] = doc.Payload
		if i == 0 {
			header = doc.Header
		}
	}
	ev, err := readStoredEvaluation(dir, rec.View)
	if err != nil {
		return Replayed{}, err
	}
	derived, err := rec.verifyStored(payloads)
	if err != nil {
		return Replayed{}, fmt.Errorf("stored evaluation: %w", err)
	}
	if !collector.SameEvaluation(derived, ev) {
		return Replayed{}, fmt.Errorf("stored evaluation: %s is not the host's assessment of both sources' recorded observations", collector.EvaluationFile)
	}
	if err := rec.checkDisposition(dir, d); err != nil {
		return Replayed{}, err
	}
	out := Replayed{Header: header, Stored: ev, EvaluatedAt: rec.EvaluatedAt}
	for _, s := range rec.Sources {
		r := ReplayedSource{Source: s.Source, CaptureFile: s.CaptureFile, ResultSHA256: s.ResultSHA256, Projected: s.Projected, Expected: s.Inventory.Expectations()}
		if s.Uncaptured != nil {
			r.Uncaptured = s.Uncaptured.Reason
		}
		for _, x := range s.Assessed.Results {
			if x.State == collector.Attributable {
				r.Attributable++
			}
		}
		out.Sources = append(out.Sources, r)
	}
	if rp == nil {
		out.Reason = fmt.Errorf("%w: %s is recomputed only by a compatible evaluator the operator installed, and none was given", collector.ErrReevaluationUnavailable, header)
		return out, nil
	}
	if err := rp.compatible(rec.Registration); err != nil {
		return Replayed{}, err
	}
	evs := make([]*Evaluated, len(rec.Sources))
	for i, s := range rec.Sources {
		if s.Uncaptured != nil {
			evs[i] = &Evaluated{}
			continue
		}
		again, stop, err := EvaluateCapture(ctx, rp.Dialer, rp.Frozen, rec.SourceInput(s, payloads[i]), rp.Timeout)
		switch {
		case err != nil:
			return Replayed{}, err
		case stop != nil:
			return Replayed{}, fmt.Errorf("replay unavailable: evaluation of the %s source %s: %s", s.Source, stop.Reason, stop.Message)
		}
		evs[i], out.Implementation = again, again.Implementation
	}
	_, _, recomputed, err := rec.Derive(payloads, evs)
	if err != nil {
		return Replayed{}, fmt.Errorf("replay: %w", err)
	}
	if !collector.SameEvaluation(recomputed, ev) {
		return Replayed{}, errors.New("replay: the evaluator's results are not equivalent to the stored evaluation")
	}
	out.Recomputed = &recomputed
	return out, nil
}
