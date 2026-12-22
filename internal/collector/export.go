package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	oscal "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/oscal-compass/compliance-to-policy-go/v2/framework/actions"
	"github.com/oscal-compass/compliance-to-policy-go/v2/policy"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// ExportVersion identifies this exporter in package descriptors.
const ExportVersion = "collector-export/v1"

// ExportRequest describes one frozen, evaluated run to package.
type ExportRequest struct {
	// Root contains the image's verified vendored content/ tree (mapping,
	// catalog, profile, schemas). A run without Content exports from it.
	Root string
	// Content is the run's content set when the run is not purely vendored:
	// one member per applied bundle (each OCI member a frozen copy). OSCAL
	// is then derived per member only from that member's content (its
	// component definitions, policies, catalog and profile) for the
	// observations of the contributions applied from it, and each member is
	// packaged under its own directory. A failed member, or a run-level
	// failure, makes the package a Diagnostic with that reason; no OSCAL is
	// produced from any other content.
	Content *RunContent
	// TrustedRoot is the image's own content tree. With Content, its OSCAL
	// schemas are the ones every document is validated against; a bundle
	// that ships different schema bytes is incompatible.
	TrustedRoot string
	// Out must not exist or be empty; the package is written there.
	Out                  string
	Run                  publication.RunRef
	Scope                publication.Scope
	BindingConfiguration string
	Capture              CaptureV2
	Evaluation           Evaluation
	// Inputs, when set, are the evaluation inputs frozen at the run's
	// closure: the capture is then written as a Kyverno payload 3 envelope
	// that records them, or payload 4 when it records parameters or named
	// baselines (RecordsPayload4), and Evaluation must be exactly their
	// re-evaluation at the closure (CaptureV3.Reevaluate). Without them the
	// capture is the version 2 document, exactly as before, and must record
	// neither. Production sets them since 0.5.0 (the payload 3 readers
	// shipped in 0.4.0). The readers and the writer of payload 4 ship
	// together in 0.7.0 (one-time exception, typed_payload.go).
	Inputs *EvaluationInputs
	// Coverage, when set, produces the package's control coverage summary
	// (coverage.json and coverage.txt) once its kind and content are
	// known. Without it the package is exactly as before.
	Coverage CoverageProducer
	// CoverageOmitted is told why a producer's coverage was left out. The
	// package is then exported without coverage: coverage never blocks or
	// alters the technical evidence.
	CoverageOmitted func(error)
	// Supporting, when set, are the platform package's protected
	// supporting-evidence files (supporting.go). Only a Binding-scope
	// package may carry them.
	Supporting *SupportingFiles
	// Registered, when set, is a registered external provider's capture
	// (add-external-assessment-providers 3.3). Capture is then the host's
	// frozen scope view of it, used for the expected inventory, the
	// summary and the OSCAL conversion, but never written: capture.json is
	// the registered capture document, and the provider record is packaged
	// beside it. Its content is the run's frozen selection
	// (ContentSelected).
	Registered *RegisteredCapture
	// Failure, when set, makes the package a Diagnostic with its reason
	// and message: the run's evidence could not be evaluated (a registered
	// collection that closed without a capture). The evaluation is
	// recorded unchanged; no OSCAL is produced.
	Failure *ContentFailure
	// Scan, when set, is the run's informational scan disposition
	// (publication.ScanDisposition), frozen at closure and written as the
	// "scan" member of summary.json for the package's scope. It never
	// changes the evidence, outcomes or package kind. Without it the
	// summary is exactly as before.
	Scan *publication.ScanDisposition
	// Sources, when set, name the evidence source of each expected
	// observation of a combined registered package, by its key
	// (Expected.Key): its OSCAL subject carries the source and its
	// operation or result identity as namespaced properties
	// (add-narrow-scan-combined-evidence design Decision 5). It changes
	// nothing else; without it the package is exactly as before.
	Sources map[string]EvidenceSource
	// VendoredBaseline is the named baseline that the run's profile
	// selected with the vendored bundle when the run started, or "". It is
	// the baseline of a run without Content from which nothing was
	// applied; when contributions were applied, the baseline is the one
	// they record. Content with named baselines is never exported for a
	// guessed baseline (VendoredContentSet).
	VendoredBaseline string
	// vendored replaces the vendored content set of a run without Content
	// (VendoredContentSet): a test seam for content trees of other
	// catalogs.
	vendored *assessment.ContentSet
}

// EvidenceSource is the source of one expected observation of a combined
// package, as its OSCAL subject names it.
type EvidenceSource struct {
	// Source is the provider record's source: "Scan" (newly scanned by
	// the run's scan) or "Existing" (previously available evidence
	// collected for the run's other expectations).
	Source string
	// OperationID is the scan's operation identity, in a binding package
	// only; ResultSHA256 the captured provider result's digest, empty
	// when the source was not captured.
	OperationID, ResultSHA256 string
}

// sourceRemarks explain each source to readers of the OSCAL results.
var sourceRemarks = map[string]string{
	"Scan":     "Newly scanned: the result of this run's scan, for the expectations the scan was authorized for.",
	"Existing": "Previously available: existing evidence collected by this run for the expectations outside its scan's authorized scope.",
}

// RegisteredCapture is what a registered provider's package retains.
type RegisteredCapture struct {
	// Capture is the version 3 capture document with its registration,
	// written as capture.json byte for byte. It is nil when the
	// collection closed without a capture: no capture.json is written,
	// and the request must carry a Failure or expect no observation.
	Capture []byte
	// Existing is the existing evidence's version 3 capture document of
	// a combined package (provider record version 2), written as
	// ExistingCaptureFile byte for byte with role capture; nil for every
	// other package and when the existing evidence was not captured.
	Existing []byte
	// Record is the provider record (RegisteredRecordFile): the frozen
	// inventory, scope view, evaluation inputs and the evaluator's
	// observations.
	Record []byte
}

// RegisteredRecordFile is the provider record of a registered provider's
// package.
const RegisteredRecordFile = "provider-record.json"

// InTreeRecordVersion is the provider record version of an in-tree
// reporting-only provider's package (external.RecordVersionInTree).
const InTreeRecordVersion = 3

// inTreeRecord reports whether a provider record is of version 3, an
// in-tree reporting-only provider's. It reads only the version member:
// the record's readers validate the rest before anything is exported.
func inTreeRecord(record []byte) bool {
	var r struct {
		Version *int `json:"version"`
	}
	return json.Unmarshal(record, &r) == nil && r.Version != nil && *r.Version == InTreeRecordVersion
}

// ExistingCaptureFile is the second capture document of a combined
// registered package (add-narrow-scan-combined-evidence): the version 3
// envelope of the existing evidence collected beside a narrower scan,
// role capture. Only a provider record of version 2 names it.
const ExistingCaptureFile = "existing-capture.json"

// checkSources checks a combined package's evidence sources: every
// expected observation has exactly one known source, a namespace package
// names no operation identity, and only a registered package has them.
func checkSources(req ExportRequest) error {
	if req.Sources == nil {
		return nil
	}
	if req.Registered == nil {
		return errors.New("evidence sources: only a registered provider's combined package names them")
	}
	if len(req.Sources) != len(req.Capture.Expected) {
		return fmt.Errorf("evidence sources: %d sources for %d expected observations", len(req.Sources), len(req.Capture.Expected))
	}
	for _, e := range req.Capture.Expected {
		src, ok := req.Sources[e.Key()]
		switch {
		case !ok:
			return fmt.Errorf("evidence sources: expected observation %s has no source", e.Key())
		case sourceRemarks[src.Source] == "":
			return fmt.Errorf("evidence sources: unknown source %q", src.Source)
		case src.OperationID != "" && (src.Source != "Scan" || req.Scope.Kind == publication.ScopeNamespace):
			return errors.New("evidence sources: only the scan source of a binding package names an operation identity")
		}
	}
	return nil
}

// sourceProps are the OSCAL properties naming an expected observation's
// evidence source (ExportRequest.Sources).
func sourceProps(src EvidenceSource) []oscal.Property {
	out := []oscal.Property{{Name: "evidence-source", Ns: ns, Value: src.Source, Remarks: sourceRemarks[src.Source]}}
	if src.OperationID != "" {
		out = append(out, oscal.Property{Name: "evidence-source-operation", Ns: ns, Value: src.OperationID})
	}
	if src.ResultSHA256 != "" {
		out = append(out, oscal.Property{Name: "evidence-source-result-sha256", Ns: ns, Value: src.ResultSHA256})
	}
	return out
}

// subjectResourceID is the OSCAL resource identity of the subject of an
// expected observation, by its key.
func subjectResourceID(key string) string {
	h := sha256.Sum256([]byte(key))
	return "konstapel:" + hex.EncodeToString(h[:16])
}

// writeSnapshot writes the package's capture and evaluation. With frozen
// inputs the capture is a payload 3 envelope, or payload 4 when it records
// typed parameters (FrozenPayloadVersion), written only when the inputs
// reproduce the evaluation: a package never records inputs its stored
// evaluation was not made with. A capture with typed parameters needs its
// frozen inputs: it is never written as a version 2 document, which readers
// before payload 4 would read without the parameters.
func writeSnapshot(req ExportRequest) error {
	if err := assessment.Write(filepath.Join(req.Out, EvaluationFile), req.Evaluation); err != nil {
		return err
	}
	if r := req.Registered; r != nil {
		if req.Inputs != nil {
			return errors.New("a registered capture records no Kyverno evaluation inputs")
		}
		switch {
		case r.Capture == nil && req.Failure == nil && len(req.Capture.Expected) > 0:
			return errors.New("a registered package without a capture must be a diagnostic or expect nothing")
		case r.Existing != nil && r.Capture == nil:
			return errors.New("a combined package retains the scan's capture beside the existing evidence's")
		case r.Capture != nil:
			if err := os.WriteFile(filepath.Join(req.Out, CaptureFile), r.Capture, 0o644); err != nil {
				return err
			}
		}
		if r.Existing != nil {
			if err := os.WriteFile(filepath.Join(req.Out, ExistingCaptureFile), r.Existing, 0o644); err != nil {
				return err
			}
		}
		return os.WriteFile(filepath.Join(req.Out, RegisteredRecordFile), r.Record, 0o644)
	}
	if req.Inputs == nil {
		if req.Capture.RecordsPayload4() {
			return fmt.Errorf("the capture records typed parameters or a named baseline, which only %s payload %d records, with the frozen evaluation inputs; the run froze none",
				LegacyProvider, CaptureV4Version)
		}
		return assessment.Write(filepath.Join(req.Out, CaptureFile), req.Capture)
	}
	p := CaptureV3{Version: FrozenPayloadVersion(req.Capture), Capture: req.Capture, EvaluationInputs: *req.Inputs}
	again, err := p.Reevaluate()
	if err != nil {
		return fmt.Errorf("evaluation inputs: %w", err)
	}
	if !SameEvaluation(again, req.Evaluation) {
		return errors.New("evaluation inputs: the frozen inputs do not reproduce the closure evaluation")
	}
	raw, err := EncodeCaptureV3(p, LegacyEvaluatorVersion)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(req.Out, CaptureFile), append(raw, '\n'), 0o644)
}

// Export writes a package for an evaluated capture. When valid OSCAL can be
// produced it is an Assessment package, including for incomplete evidence.
// When it cannot, every OSCAL document is removed and a typed Diagnostic
// package records why; invalid OSCAL is never packaged as an assessment.
// Evidence completeness and outcomes are recorded unchanged either way.
func Export(ctx context.Context, req ExportRequest) (publication.Descriptor, error) {
	if entries, err := os.ReadDir(req.Out); err == nil && len(entries) > 0 {
		return publication.Descriptor{}, fmt.Errorf("output %s is not empty", req.Out)
	}
	if err := os.MkdirAll(req.Out, 0o755); err != nil {
		return publication.Descriptor{}, err
	}
	if err := req.Capture.Validate(); err != nil {
		return publication.Descriptor{}, fmt.Errorf("capture: %w", err)
	}
	switch {
	case req.Scope.Kind == publication.ScopeNamespace:
		// Projection happens before export; verify it, and the evaluation
		// the package summarizes, independently.
		if err := ValidateProjectedEvaluation(req.Capture, req.Evaluation); err != nil {
			return publication.Descriptor{}, fmt.Errorf("namespace package: %w", err)
		}
		if req.Scope.Request == nil || req.Scope.Request.NamespaceUID != req.Capture.Projection.NamespaceUID || req.Scope.Request.Namespace != req.Capture.Projection.Namespace {
			return publication.Descriptor{}, errors.New("namespace package scope does not match its projection")
		}
	case req.Capture.Projection != nil:
		return publication.Descriptor{}, errors.New("a namespace projection cannot be exported as a binding package")
	}
	// The package converts exactly the frozen evaluation of its capture.
	if err := (Snapshot{Capture: req.Capture, Evaluation: req.Evaluation}).Validate(); err != nil {
		return publication.Descriptor{}, fmt.Errorf("evaluation: %w", err)
	}
	if err := checkSources(req); err != nil {
		return publication.Descriptor{}, err
	}
	if err := writeSnapshot(req); err != nil {
		return publication.Descriptor{}, err
	}
	// Supporting files first: the OSCAL results reference the copies.
	if err := writeSupporting(req); err != nil {
		return publication.Descriptor{}, err
	}

	kind := publication.KindAssessment
	var diag *publication.Diagnostic
	var err error
	if rc := req.Content; rc != nil {
		if f := rc.failure(); f != nil {
			err = f
		}
	}
	if req.Failure != nil {
		err = req.Failure
	}
	if err == nil {
		err = writeOSCAL(ctx, req)
	}
	if err != nil {
		for _, p := range []string{"assessment-plan.json", "assessment-results.json", "system-security-plan.json", "content", bundle.FrozenDir, bundlesDir} {
			if rmErr := os.RemoveAll(filepath.Join(req.Out, p)); rmErr != nil {
				return publication.Descriptor{}, rmErr
			}
		}
		kind = publication.KindDiagnostic
		reason := ReasonExportFailed
		if cf := (*ContentFailure)(nil); errors.As(err, &cf) {
			reason = cf.Reason
		}
		diag = &publication.Diagnostic{Reason: reason, MissingExports: []publication.FileRole{publication.RoleAssessmentResults}, Message: truncate(err.Error(), 1024)}
		if req.Scope.Kind == publication.ScopeNamespace {
			// The failure text names the binding's content and wraps raw
			// errors; a namespace sees only the stable reason's fixed text.
			diag = NamespaceDiagnostic(reason)
		}
		if err := assessment.Write(filepath.Join(req.Out, "diagnostic.json"), diag); err != nil {
			return publication.Descriptor{}, err
		}
	}
	export := publication.ExportAssessment
	if kind == publication.KindDiagnostic {
		export = publication.ExportDiagnostic
	}
	summary := map[string]any{"scope": req.Scope.Kind, "evidence": req.Evaluation.Evidence, "outcomes": req.Evaluation.Outcomes, "export": export}
	if req.Scan != nil {
		scan := req.Scan.ForScope(req.Scope.Kind)
		if err := scan.Validate(req.Scope.Kind); err != nil {
			return publication.Descriptor{}, err
		}
		summary["scan"] = scan
	}
	if err := assessment.Write(filepath.Join(req.Out, publication.SummaryFile), summary); err != nil {
		return publication.Descriptor{}, err
	}

	hasCoverage := false
	if req.Coverage != nil {
		if err := writeCoverage(req, kind, diag); err != nil {
			if req.CoverageOmitted != nil {
				req.CoverageOmitted(err)
			}
		} else {
			hasCoverage = true
		}
	}

	files, err := publication.Inventory(req.Out, exportRole)
	if err != nil {
		return publication.Descriptor{}, err
	}
	var enforcement []string
	for _, s := range req.Capture.Subjects {
		if !slices.Contains(enforcement, s.Revision) {
			enforcement = append(enforcement, s.Revision)
		}
	}
	slices.Sort(enforcement)
	checks := []string{"capture-inventory"}
	if kind == publication.KindAssessment {
		checks = append(checks, "oscal-schema-1.1.3", "reference-closure")
		if req.Content != nil {
			checks = append(checks, "frozen-bundle-content")
		}
	}
	if hasCoverage {
		checks = append(checks, "coverage-references")
	}
	protection := publication.ProtectionFor(files)
	if protection != nil {
		checks = append(checks, "supporting-evidence")
	}
	d := publication.Descriptor{
		APIVersion: publication.APIVersion, Kind: publication.DescriptorKind, Run: req.Run, PackageKind: kind,
		Scope: req.Scope, ScopeSHA256: req.Scope.Digest(),
		Revisions: publication.Revisions{BindingConfiguration: req.BindingConfiguration, Enforcement: enforcement, MappingSHA256: req.Capture.MappingSHA256,
			Content: contentRevision(req, kind)},
		Window:   publication.Window{Started: req.Capture.Window.Started, Closed: req.Capture.Window.Closed},
		Evidence: req.Evaluation.Evidence, Outcomes: req.Evaluation.Outcomes, Diagnostic: diag,
		Producer: publication.Producer{Name: "konstapel-controller", Version: ExportVersion, ValidatedAt: time.Now().UTC().Truncate(time.Second), Checks: checks},
		Files:    files, Protection: protection,
	}
	if err := d.Validate(); err != nil {
		return d, err
	}
	if err := assessment.Write(filepath.Join(req.Out, publication.DescriptorFile), d); err != nil {
		return d, err
	}
	if err := publication.VerifyDir(req.Out, d); err != nil {
		return d, err
	}
	if _, err := publication.ReadScanDisposition(req.Out, d); err != nil {
		return d, err
	}
	if err := VerifyCoverage(req.Out, d); err != nil {
		return d, err
	}
	if kind == publication.KindAssessment {
		return d, VerifyContent(req.Out, d.Revisions.Content)
	}
	return d, nil
}

// bundlesDir holds one directory per member of a run's content set.
const bundlesDir = "bundles"

// oscalPart is the OSCAL of one content root: the vendored run's content,
// or one member of a run's content set with the observations of the
// contributions applied from it.
type oscalPart struct {
	// prefix is the package directory of the content ("" for a vendored
	// run, "bundles/<hex>/" for a member).
	prefix string
	root   string
	set    assessment.ContentSet
	member *ContentMember
	// capture holds the part's subjects and expected observations.
	capture CaptureV2
	cov     coverage
	plan    *oscal.AssessmentPlan
	ar      *oscal.AssessmentResults
	mapping string
}

// exportParts splits the request into its OSCAL parts and returns the root
// whose schemas validate every output.
func exportParts(req ExportRequest) ([]*oscalPart, string, error) {
	rc := req.Content
	if rc == nil {
		if req.Registered != nil {
			return nil, "", contentFailure(ReasonContentMismatch, "a registered provider's capture is exported only from its run's frozen content selection")
		}
		set := assessment.Shipped
		if req.vendored != nil {
			set = *req.vendored
		} else {
			// Every contribution of a run without Content was applied
			// from the vendored content.
			baseline, err := recordedBaseline(req.Capture, func(string, string) bool { return true }, "the vendored content")
			if err != nil {
				return nil, "", err
			}
			if baseline == nil {
				baseline = &req.VendoredBaseline
			}
			if set, err = VendoredContentSet(req.Root, "the vendored content", *baseline, req.Root); err != nil {
				return nil, "", err
			}
		}
		return []*oscalPart{{root: req.Root, set: set, capture: req.Capture, mapping: set.Definitions[0]}}, req.Root, nil
	}
	if req.TrustedRoot == "" {
		return nil, "", contentFailure(ReasonContentIncompatible, "no trusted content root is configured to validate frozen bundle content")
	}
	use := KyvernoContentUse(req.Capture)
	if req.Registered != nil {
		// A registered reporting-only capture applies nothing: its
		// content is the run's frozen selection.
		use = ContentUse{Role: ContentSelected, References: []ContentReference{}}
	}
	members, err := rc.Resolve(use)
	if err != nil {
		return nil, "", err
	}
	// Each observation belongs to the bundle its contribution was applied
	// from; overlapping revisions of one policy stay with their own bundle.
	type contribution struct{ binding, revision, policy string }
	bundleOf := map[contribution]v1alpha1.BundleReference{}
	for _, s := range req.Capture.Subjects {
		bundleOf[contribution{string(s.BindingUID), s.Revision, s.EnginePolicy}] = v1alpha1.BundleReference{Name: s.BundleName, Digest: s.BundleDigest}
	}
	var parts []*oscalPart
	for _, m := range members {
		baseline, err := memberBaseline(req.Capture, rc, m, use.Role == ContentSelected)
		if err != nil {
			return nil, "", err
		}
		set, err := memberContent(*m, baseline, req.TrustedRoot)
		if err != nil {
			return nil, "", err
		}
		sub := req.Capture
		sub.Subjects = slices.DeleteFunc(slices.Clone(sub.Subjects), func(s targeting.EvidenceSubject) bool {
			return s.BundleName != m.Ref.Name || s.BundleDigest != m.Ref.Digest
		})
		sub.Expected = slices.DeleteFunc(slices.Clone(sub.Expected), func(e Expected) bool {
			return bundleOf[contribution{e.Contribution.BindingUID, e.Contribution.Revision, e.Contribution.EnginePolicy}] != m.Ref
		})
		prefix := m.Path() + "/"
		parts = append(parts, &oscalPart{prefix: prefix, root: m.Root, set: set, member: m, capture: sub, mapping: prefix + set.Definitions[0]})
	}
	return parts, req.TrustedRoot, nil
}

// memberBaseline is the named baseline that a member's part is exported
// for: the one baseline that the contributions applied from the member,
// and their subjects, record (targeting contract 2, Kyverno capture
// payload 4). A member from which nothing was applied (the desired bundle
// alone) uses the baseline that the run's profile selected with it. Each
// part converts one baseline, so contributions of one member with
// different baselines are refused.
//
// A reporting-only capture (selected: the ContentSelected role) applies
// nothing, and its frozen view records no baseline. Its member is the
// run's frozen selection (Resolve), so its baseline is always the one that
// the run's profile selected with that bundle when the run started
// (RunContent.DesiredBaseline), never a default. A baseline that the view
// records must be that one (else ContentMismatch). Without a selection the
// baseline stays empty, and format v2 content is then refused
// (namedContentSet).
func memberBaseline(c CaptureV2, rc *RunContent, m *ContentMember, selected bool) (string, error) {
	baseline, err := recordedBaseline(c, func(name, digest string) bool { return name == m.Ref.Name && digest == m.Ref.Digest }, m.Ref.Name+"@"+m.Ref.Digest)
	switch {
	case err != nil:
		return "", err
	case selected:
		if baseline != nil && *baseline != "" && *baseline != rc.DesiredBaseline {
			return "", contentFailure(ReasonContentMismatch, "the reporting-only capture of %s@%s records the baseline %q, but the run's profile selected %q with it when the run started",
				m.Ref.Name, m.Ref.Digest, *baseline, rc.DesiredBaseline)
		}
		return rc.DesiredBaseline, nil
	case baseline != nil:
		return *baseline, nil
	}
	if !m.Applied && rc.Desired != nil && rc.Desired.Name == m.Ref.Name && rc.Desired.Digest == m.Ref.Digest {
		return rc.DesiredBaseline, nil
	}
	return "", nil
}

// recordedBaseline is the one baseline that the contributions and subjects
// of the capture whose bundle matches record (possibly ""), or nil when
// none matches: nothing was applied from that content. Several baselines
// are refused, because each part converts one baseline.
func recordedBaseline(c CaptureV2, match func(name, digest string) bool, label string) (*string, error) {
	names := map[string]bool{}
	for _, k := range c.Contributions {
		if match(k.BundleName, k.BundleDigest) {
			names[k.Baseline] = true
		}
	}
	for _, s := range c.Subjects {
		if match(s.BundleName, s.BundleDigest) {
			names[s.Baseline] = true
		}
	}
	switch {
	case len(names) > 1:
		return nil, contentFailure(ReasonContentIncompatible, "the contributions applied from %s record the baselines %q: one package converts one baseline", label, slices.Sorted(maps.Keys(names)))
	case len(names) == 1:
		for name := range names {
			return &name, nil
		}
	}
	return nil, nil
}

// writeOSCAL writes the plan, results, and SSP plus the content they
// reference, then validates schemas and reference closure. A run with a
// content set gets one OSCAL result per member, each derived only from
// that member's content and naming its bundle; the plan joins the members'
// plans, so overlapping revisions are never collapsed into one bundle.
func writeOSCAL(ctx context.Context, req ExportRequest) error {
	parts, schemaRoot, err := exportParts(req)
	if err != nil {
		return err
	}
	ev := req.Evaluation.Evidence
	for _, p := range parts {
		if err := p.export(ctx, req); err != nil {
			return err
		}
	}
	if err := sameBaseline(parts); err != nil {
		return err
	}
	if req.Content != nil {
		// The controller's schemas, at the package path verifiers read.
		for _, s := range trustedSchemas {
			if err := copyFile(filepath.Join(schemaRoot, filepath.FromSlash(s)), filepath.Join(req.Out, filepath.FromSlash(s))); err != nil {
				return err
			}
		}
	}
	plans, ars := make([]*oscal.AssessmentPlan, len(parts)), make([]*oscal.AssessmentResults, len(parts))
	for i, p := range parts {
		plans[i], ars[i] = p.plan, p.ar
	}
	plan, ar := mergePlans(plans), mergeResults(ars)
	plan.Metadata.Title = "Konstapel continuous assessment plan"
	plan.Metadata.OscalVersion = "1.1.3"
	if err := assessment.Write(filepath.Join(req.Out, "assessment-plan.json"), assessment.Object{"assessment-plan": plan}); err != nil {
		return err
	}

	ar.Metadata.Title = "Konstapel continuous assessment results (partial technical evidence)"
	ar.Metadata.OscalVersion = "1.1.3"
	props := []oscal.Property{
		{Name: "evidence-completeness", Ns: ns, Value: string(ev.Completeness)},
		{Name: "expected-observations", Ns: ns, Value: fmt.Sprint(ev.Expected)},
		{Name: "attributable-observations", Ns: ns, Value: fmt.Sprint(ev.Attributable)},
		{Name: "stale-scopes", Ns: ns, Value: fmt.Sprint(ev.StaleScopes)},
		{Name: "cluster-id", Ns: ns, Value: req.Capture.Cluster},
		{Name: "run-uid", Ns: ns, Value: req.Run.RunUID},
	}
	if len(parts) == 1 {
		// One content root: the document is that content's, as before.
		props = append(props, oscal.Property{Name: "mapping-sha256", Ns: ns, Value: assessment.FileHash(filepath.Join(req.Out, filepath.FromSlash(parts[0].mapping)))})
		props = append(props, parts[0].bundleProps()...)
	}
	ar.Metadata.Props = &props
	if res := supportingResources(req.Supporting); len(res) > 0 {
		if ar.BackMatter == nil {
			ar.BackMatter = &oscal.BackMatter{}
		}
		join(&ar.BackMatter.Resources, &res)
	}
	scopeLink := oscal.Link{Href: "capture.json", Rel: "related", Text: "Frozen scope, expected inventory, and raw reports"}
	if r := req.Registered; r != nil && r.Capture == nil {
		// Nothing was captured: the provider record holds the frozen
		// scope, the expected inventory and why there is no capture.
		scopeLink = oscal.Link{Href: RegisteredRecordFile, Rel: "related", Text: "Frozen scope, expected inventory, and why nothing was captured"}
	}
	ar.Metadata.Links = &[]oscal.Link{
		scopeLink,
		{Href: "evaluation.json", Rel: "related", Text: "Per-observation evidence states and reasons"},
	}
	for _, p := range parts {
		if p.member != nil && p.member.Frozen != nil {
			*ar.Metadata.Links = append(*ar.Metadata.Links, oscal.Link{Href: p.prefix + bundle.FrozenIdentityFile, Rel: "related", Text: "Applied bundle identity and verification context, frozen with its content"})
		}
		for _, def := range p.cov.definitions {
			// Each definition that maps an assessed check is referenced, so the
			// package resolves every mapping it relies on.
			*ar.Metadata.Links = append(*ar.Metadata.Links, oscal.Link{Href: p.prefix + def, Rel: "related", Text: "Authored partial mapping"})
		}
	}
	if err := assessment.Write(filepath.Join(req.Out, "assessment-results.json"), assessment.Object{"assessment-results": ar}); err != nil {
		return err
	}
	if err := assessment.Write(filepath.Join(req.Out, "system-security-plan.json"), contextSSP(req.Capture.Cluster, req.Capture.Window.Closed, mergeCoverage(parts), parts[0].prefix+parts[0].set.Profile)); err != nil {
		return err
	}
	schema := filepath.Join(schemaRoot, "content/schemas/oscal-1.1.3.json")
	for _, name := range []string{"assessment-plan", "assessment-results", "system-security-plan"} {
		if err := assessment.Schema(filepath.Join(req.Out, name+".json"), schema); err != nil {
			return fmt.Errorf("%s schema: %w", name, err)
		}
	}
	if err := assessment.ValidateReferences(req.Out); err != nil {
		return err
	}
	// Every engine policy must re-render from the packaged, digest-pinned
	// source; otherwise the evidence is not attributable to that content.
	// A registered reporting-only capture applied no engine policy.
	if req.Registered != nil {
		return nil
	}
	if err := VerifyPackage(req.Out); err != nil {
		return fmt.Errorf("engine policy verification: %w", err)
	}
	return nil
}

// export derives the part's coverage, plan and results and packages its
// content (and frozen proofs) under its prefix.
func (p *oscalPart) export(ctx context.Context, req ExportRequest) error {
	var frozen *bundle.Frozen
	if p.member != nil {
		frozen = p.member.Frozen
	}
	cov, err := coverageFor(p.root, p.set, p.capture, frozen)
	if err != nil {
		return fmt.Errorf("mapping: %w", err)
	}
	p.cov = cov
	input, plan, err := assessment.InputFromSet(p.root, p.set, cov.rules)
	if err != nil {
		return fmt.Errorf("mapping: %w", err)
	}
	if err := os.CopyFS(filepath.Join(req.Out, filepath.FromSlash(p.prefix), "content"), os.DirFS(filepath.Join(p.root, "content"))); err != nil {
		return err
	}
	if frozen != nil {
		// The frozen proofs travel with the content they prove.
		if err := os.CopyFS(filepath.Join(req.Out, filepath.FromSlash(p.prefix), bundle.FrozenDir), os.DirFS(filepath.Join(p.root, bundle.FrozenDir))); err != nil {
			return err
		}
	}
	// The control source is the part's own catalog, packaged under its
	// prefix: never a catalog the part's content does not name.
	assessment.LinkControlSource(plan, p.prefix+p.set.Catalog)
	p.plan = plan

	// The part's results come from the same C2P dispatch the plugin
	// serves, over the part of the frozen snapshot applied from it.
	snap := Snapshot{Capture: req.Capture, Evaluation: req.Evaluation, EvaluatorReasons: req.Registered != nil && inTreeRecord(req.Registered.Record)}
	results, err := convertFor(ctx, input, snap.part(p.capture), p.set.ProviderName())
	if err != nil {
		return fmt.Errorf("conversion: %w", err)
	}
	attributableFail := attributableFailure(results)
	ar, err := actions.Report(ctx, input, "assessment-plan.json", *plan, results)
	if err != nil {
		return fmt.Errorf("report: %w", err)
	}
	ev := req.Evaluation.Evidence
	// sources are the evidence sources of a combined package's subjects,
	// by their resource identity.
	sources := map[string]EvidenceSource{}
	for key, src := range req.Sources {
		sources[subjectResourceID(key)] = src
	}
	for i := range ar.Results {
		r := &ar.Results[i]
		r.Title = "Konstapel continuous assessment"
		r.Description = fmt.Sprintf("Evidence %s: %d of %d expected observations attributable, %d stale scopes. %s",
			ev.Completeness, ev.Attributable, ev.Expected, ev.StaleScopes, cov.summary)
		if p.member != nil {
			id := p.member.Ref.Name + "@" + p.member.Ref.Digest
			r.Title = "Konstapel continuous assessment of " + id
			r.Description = fmt.Sprintf("Contributions applied from %s: %d expected observations. %s", id, len(p.capture.Expected), r.Description)
			props := append([]oscal.Property{{Name: "mapping-sha256", Ns: ns, Value: assessment.FileHash(filepath.Join(req.Out, filepath.FromSlash(p.mapping)))}}, p.bundleProps()...)
			r.Props = &props
		}
		// Only an attributable failure is an observed violation. Missing,
		// rejected, or unresolved evidence and zero targets make no claim.
		if !attributableFail {
			r.Findings = nil
		}
		if err := retargetFindings(r.Findings, cov); err != nil {
			return fmt.Errorf("report: %w", err)
		}
		if r.LocalDefinitions != nil && r.LocalDefinitions.InventoryItems != nil {
			for j := range *r.LocalDefinitions.InventoryItems {
				if item := &(*r.LocalDefinitions.InventoryItems)[j]; item.Props != nil && len(*item.Props) == 0 {
					item.Props = nil
				}
			}
		}
		if r.Observations != nil {
			for j := range *r.Observations {
				o := &(*r.Observations)[j]
				o.Collected = req.Capture.Window.Closed
				if o.Subjects == nil {
					continue
				}
				for k := range *o.Subjects {
					s := &(*o.Subjects)[k]
					if s.Props == nil {
						continue
					}
					attributable := slices.ContainsFunc(*s.Props, func(p oscal.Property) bool {
						return p.Name == "evidence-state" && p.Value == string(Attributable)
					})
					kept := []oscal.Property{}
					var source *EvidenceSource
					for _, p := range *s.Props {
						// Never present an evaluation time for unattributable evidence.
						p.Value = strings.TrimSpace(p.Value)
						if p.Value == "" || (!attributable && p.Name == "evaluated-on") {
							continue
						}
						if src, ok := sources[p.Value]; ok && p.Name == "resource-id" {
							source = &src
						}
						kept = append(kept, p)
					}
					if source != nil {
						// A combined package's subject names its one source.
						kept = append(kept, sourceProps(*source)...)
					}
					s.Props = &kept
				}
			}
		}
	}
	p.ar = ar
	return nil
}

// bundleProps name the part's bundle: its name and manifest digest, and
// for frozen content its version and content digest.
func (p *oscalPart) bundleProps() []oscal.Property {
	m := p.member
	if m == nil {
		return nil
	}
	out := []oscal.Property{{Name: "bundle-name", Ns: ns, Value: m.Ref.Name}}
	if f := m.Frozen; f != nil {
		out = append(out, oscal.Property{Name: "bundle-version", Ns: ns, Value: f.Identity.Version})
	}
	out = append(out, oscal.Property{Name: "bundle-digest", Ns: ns, Value: m.Ref.Digest})
	if f := m.Frozen; f != nil {
		out = append(out, oscal.Property{Name: "bundle-content-digest", Ns: ns, Value: f.Identity.Digests.Content})
	}
	return out
}

// mergePlans joins the members' plans into one: each member's activities,
// tasks, subjects and reviewed controls are kept as generated (their UUIDs
// are fresh per plan); a component defined by several members (the same
// component definition UUID) is listed once.
func mergePlans(plans []*oscal.AssessmentPlan) *oscal.AssessmentPlan {
	out := *plans[0]
	for _, p := range plans[1:] {
		out.ReviewedControls.ControlSelections = append(slices.Clone(out.ReviewedControls.ControlSelections), p.ReviewedControls.ControlSelections...)
		join(&out.ReviewedControls.ControlObjectiveSelections, p.ReviewedControls.ControlObjectiveSelections)
		join(&out.ReviewedControls.Links, p.ReviewedControls.Links)
		join(&out.AssessmentSubjects, p.AssessmentSubjects)
		join(&out.Tasks, p.Tasks)
		if p.LocalDefinitions != nil {
			if out.LocalDefinitions == nil {
				out.LocalDefinitions = &oscal.LocalDefinitions{}
			} else {
				ld := *out.LocalDefinitions
				out.LocalDefinitions = &ld
			}
			join(&out.LocalDefinitions.Activities, p.LocalDefinitions.Activities)
			join(&out.LocalDefinitions.InventoryItems, p.LocalDefinitions.InventoryItems)
			join(&out.LocalDefinitions.Users, p.LocalDefinitions.Users)
			join(&out.LocalDefinitions.ObjectivesAndMethods, p.LocalDefinitions.ObjectivesAndMethods)
			joinComponents(&out.LocalDefinitions.Components, p.LocalDefinitions.Components)
		}
		if p.AssessmentAssets != nil {
			if out.AssessmentAssets == nil {
				out.AssessmentAssets = &oscal.AssessmentAssets{}
			} else {
				aa := *out.AssessmentAssets
				out.AssessmentAssets = &aa
			}
			out.AssessmentAssets.AssessmentPlatforms = append(slices.Clone(out.AssessmentAssets.AssessmentPlatforms), p.AssessmentAssets.AssessmentPlatforms...)
			joinComponents(&out.AssessmentAssets.Components, p.AssessmentAssets.Components)
		}
		if p.BackMatter != nil {
			if out.BackMatter == nil {
				out.BackMatter = &oscal.BackMatter{}
			} else {
				bm := *out.BackMatter
				out.BackMatter = &bm
			}
			join(&out.BackMatter.Resources, p.BackMatter.Resources)
		}
	}
	return &out
}

// mergeResults joins the members' results documents: one result per
// member, each naming its bundle.
func mergeResults(ars []*oscal.AssessmentResults) *oscal.AssessmentResults {
	out := *ars[0]
	for _, a := range ars[1:] {
		out.Results = append(slices.Clone(out.Results), a.Results...)
		if a.BackMatter != nil {
			if out.BackMatter == nil {
				out.BackMatter = &oscal.BackMatter{}
			} else {
				bm := *out.BackMatter
				out.BackMatter = &bm
			}
			join(&out.BackMatter.Resources, a.BackMatter.Resources)
		}
		if a.LocalDefinitions != nil {
			if out.LocalDefinitions == nil {
				out.LocalDefinitions = &oscal.LocalDefinitions{}
			} else {
				ld := *out.LocalDefinitions
				out.LocalDefinitions = &ld
			}
			join(&out.LocalDefinitions.Activities, a.LocalDefinitions.Activities)
			join(&out.LocalDefinitions.InventoryItems, a.LocalDefinitions.InventoryItems)
			join(&out.LocalDefinitions.Users, a.LocalDefinitions.Users)
			joinComponents(&out.LocalDefinitions.Components, a.LocalDefinitions.Components)
		}
	}
	return &out
}

func join[T any](dst **[]T, src *[]T) {
	if src == nil || len(*src) == 0 {
		return
	}
	var have []T
	if *dst != nil {
		have = slices.Clone(**dst)
	}
	have = append(have, *src...)
	*dst = &have
}

func joinComponents(dst **[]oscal.SystemComponent, src *[]oscal.SystemComponent) {
	if src == nil {
		return
	}
	var have []oscal.SystemComponent
	if *dst != nil {
		have = slices.Clone(**dst)
	}
	for _, c := range *src {
		if !slices.ContainsFunc(have, func(x oscal.SystemComponent) bool { return x.UUID == c.UUID }) {
			have = append(have, c)
		}
	}
	*dst = &have
}

// mergeCoverage is the coverage the context SSP states: every part's
// mapped controls, with each member's summary naming its bundle.
func mergeCoverage(parts []*oscalPart) coverage {
	if len(parts) == 1 {
		return parts[0].cov
	}
	out := coverage{controls: map[string]map[string][]string{}, statement: map[string]string{}, framework: parts[0].cov.framework}
	var summaries []string
	for _, p := range parts {
		maps.Copy(out.statement, p.cov.statement)
		for ctl, stmts := range p.cov.controls {
			if out.controls[ctl] == nil {
				out.controls[ctl] = map[string][]string{}
			}
			for st, rs := range stmts {
				for _, r := range rs {
					if !slices.Contains(out.controls[ctl][st], r) {
						out.controls[ctl][st] = append(out.controls[ctl][st], r)
					}
				}
			}
		}
		summaries = append(summaries, fmt.Sprintf("[%s@%s] %s", p.member.Ref.Name, p.member.Ref.Digest, p.cov.summary))
	}
	out.summary = strings.Join(summaries, " ")
	return out
}

func copyFile(from, to string) error {
	b, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	return os.WriteFile(to, b, 0o644)
}

const ns = "https://konstapel.dev/ns"

// pvpResults builds one C2P check per logical policy with one subject per
// expected observation, so overlapping contributions stay distinct subjects
// of one control mapping instead of multiplying coverage.
//
// With evaluatorReasons (an in-tree reporting-only provider's snapshot,
// Snapshot.EvaluatorReasons) each subject also carries one
// "evaluator-reason" property per reason of its observation, in order and
// untruncated, and an attributable subject's reason names them too.
// Without it the results are exactly as before.
func pvpResults(c CaptureV2, ev Evaluation, evaluatorReasons bool) ([]policy.PVPResult, bool) {
	byKey := map[string]Observation{}
	for _, o := range ev.Observations {
		byKey[o.Key] = o
	}
	checks := map[string]*policy.ObservationByCheck{}
	var order []string
	fail := false
	for _, e := range c.Expected {
		lp := e.Contribution.LogicalPolicy
		obs, ok := checks[lp]
		if !ok {
			obs = &policy.ObservationByCheck{Title: lp, Description: "Konstapel controller observations for " + lp + "; see evaluation.json",
				CheckID: lp, Methods: []string{"TEST"}, Collected: c.Window.Closed,
				RelevantEvidences: []policy.Link{{Href: "capture.json", Description: "Frozen scope, expected inventory, and raw reports"}}}
			checks[lp] = obs
			order = append(order, lp)
		}
		o := byKey[e.Key()]
		s := policy.Subject{
			Title:      fmt.Sprintf("%s %s/%s (binding %s, check %d)", e.Workload.Resource, e.Workload.Namespace, e.Workload.Name, e.Contribution.BindingUID, e.Check.Index),
			Type:       "inventory-item",
			ResourceID: subjectResourceID(e.Key()),
			Result:     policy.ResultError,
			Reason:     reason(o),
			Props: []policy.Property{
				{Name: "evidence-state", Value: string(o.State)},
				{Name: "cluster-id", Value: e.Cluster}, {Name: "namespace-uid", Value: e.NamespaceUID},
				{Name: "resource-uid", Value: e.Workload.UID}, {Name: "workload-state-sha256", Value: e.Workload.StateSHA256},
				{Name: "engine-policy", Value: e.Check.EnginePolicy}, {Name: "validation-index", Value: fmt.Sprint(e.Check.Index)},
				{Name: "check-sha256", Value: e.Check.SHA256}, {Name: "binding-uid", Value: e.Contribution.BindingUID},
				{Name: "enforcement-revision", Value: e.Contribution.Revision}, {Name: "mode", Value: e.Contribution.Mode},
				{Name: "source-sha256", Value: e.SourceSHA256},
			},
		}
		if o.Applicability == NotApplicable {
			// Outside the check's scope: not a result for this check. The
			// observation description names the subject so reports show it
			// was excluded, and its raw outcome stays in evaluation.json.
			// C2P keeps the observation description (not its properties).
			obs.Description += "; out of scope (declares Windows): " + s.Title
			continue
		}
		if o.State == Attributable && o.Evaluated != nil {
			s.Result, s.EvaluatedOn, s.Reason = assessment.Normalize(o.Outcome), *o.Evaluated, "source outcome "+o.Outcome
			s.Props = append(s.Props, policy.Property{Name: "source-outcome", Value: o.Outcome},
				policy.Property{Name: "source-report-uid", Value: o.Report}, policy.Property{Name: "source-result-index", Value: fmt.Sprint(o.Index)})
			if o.Raw != "" {
				// A registered provider's own outcome, verbatim.
				s.Reason = "source outcome " + o.Outcome + " (raw " + strconv.Quote(o.Raw) + ")"
				s.Props = append(s.Props, policy.Property{Name: "source-raw-outcome", Value: o.Raw})
			}
			if s.Result == policy.ResultFail {
				fail = true
			}
			if evaluatorReasons && len(o.Reasons) > 0 {
				s.Reason = strings.TrimSpace(truncate(s.Reason+": "+strings.Join(o.Reasons, "; "), 512))
			}
		}
		if evaluatorReasons {
			for _, r := range o.Reasons {
				s.Props = append(s.Props, policy.Property{Name: "evaluator-reason", Value: r})
			}
		}
		obs.Subjects = append(obs.Subjects, s)
	}
	out := policy.PVPResult{}
	for _, lp := range order {
		out.ObservationsByCheck = append(out.ObservationsByCheck, *checks[lp])
	}
	return []policy.PVPResult{out}, fail
}

// contextSSP is the minimal system context the results import. It states
// what it is not: Konstapel does not author a system security plan.
//
// It imports profile, the package path of the content's profile. A
// generated context has one profile import: every part of a combined
// package must use the same baseline (sameBaseline), and its members'
// profiles stay packaged with each member.
func contextSSP(cluster string, at time.Time, cov coverage, profile string) assessment.Object {
	id := func() string { return uuid.NewString() }
	note := "Generated assessment context for a Konstapel-assessed cluster; not an authored system security plan."
	return assessment.Object{"system-security-plan": assessment.Object{
		"uuid":           id(),
		"metadata":       assessment.Object{"title": note, "last-modified": at, "version": "1.0.0", "oscal-version": "1.1.3"},
		"import-profile": assessment.Object{"href": profile},
		"system-characteristics": assessment.Object{
			"system-ids": []any{assessment.Object{"id": cluster}}, "system-name": "Kubernetes cluster " + cluster, "description": note,
			"system-information":     assessment.Object{"information-types": []any{assessment.Object{"uuid": id(), "title": "Cluster workloads", "description": "Workloads selected by ComplianceBindings."}}},
			"status":                 assessment.Object{"state": "operational"},
			"authorization-boundary": assessment.Object{"description": "Namespaces selected by the assessed binding in cluster " + cluster},
		},
		"system-implementation": assessment.Object{
			"users":      []any{assessment.Object{"uuid": id(), "title": "Platform operator", "description": "Operates the assessed cluster."}},
			"components": []any{assessment.Object{"uuid": id(), "type": "this-system", "title": "Assessed cluster", "description": cluster, "status": assessment.Object{"state": "operational"}}},
		},
		"control-implementation": assessment.Object{"description": cov.summary, "implemented-requirements": cov.requirements(id)},
	}}
}

func exportRole(p string) publication.FileRole {
	switch {
	case p == "assessment-results.json":
		return publication.RoleAssessmentResults
	case p == "assessment-plan.json":
		return publication.RoleAssessmentPlan
	case p == "system-security-plan.json":
		return publication.RoleSystemSecurityPlan
	case p == "content/component-definition.json":
		return publication.RoleComponentDefinition
	case p == "capture.json", p == ExistingCaptureFile:
		return publication.RoleCapture
	case p == "evaluation.json":
		return publication.RoleEvidenceExtract
	case p == RegisteredRecordFile:
		return publication.RoleEvidenceExtract
	case p == publication.SummaryFile:
		return publication.RoleSummary
	case p == "diagnostic.json":
		return publication.RoleDiagnostic
	case p == publication.CoverageFile:
		return publication.RoleCoverage
	case p == publication.CoverageTextFile:
		return publication.RoleCoverageText
	case p == publication.SupportingContextFile:
		return publication.RoleSupportingContext
	case strings.HasPrefix(p, publication.SupportingDocumentDir):
		return publication.RoleSupportingDocument
	case strings.HasPrefix(p, "content/"):
		return publication.RoleContent
	case strings.HasPrefix(p, bundlesDir+"/") && strings.Contains(p, "/content/"):
		// A member's content (its proofs under bundle/ are provenance).
		return publication.RoleContent
	}
	return publication.RoleProvenance
}

// reason explains an unattributable observation; OSCAL strings may not have
// leading or trailing whitespace.
func reason(o Observation) string {
	if len(o.Reasons) == 0 {
		return string(o.State)
	}
	return strings.TrimSpace(truncate(string(o.State)+": "+strings.Join(o.Reasons, "; "), 512))
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

// coverage is the bounded control mapping of the checks a capture assesses,
// read from every shipped component definition.
type coverage struct {
	summary string
	// controls maps control id -> statement id -> rationales, sorted on output.
	controls map[string]map[string][]string
	// rules are the assessed checks the plan is scoped to.
	rules []string
	// definitions are the component definitions (package-relative) that map
	// the assessed checks, sorted.
	definitions []string
	// statement maps each mapped control to its statement part in the
	// catalog, the finding target of a control mapped to several
	// statements.
	statement map[string]string
	// framework is the C2P framework of the assessed mappings.
	framework string
}

// coverageFor collects the mappings of the logical policies in the capture's
// scope. A capture with nothing in scope reports the first-loop coverage
// statement for vendored content, and every mapping of a frozen bundle, so
// the context SSP always names a requirement of the content assessed.
func coverageFor(root string, set assessment.ContentSet, c CaptureV2, frozen *bundle.Frozen) (coverage, error) {
	all, err := assessment.MappingsOf(root, set)
	if err != nil {
		return coverage{}, err
	}
	policies := map[string]bool{}
	for _, s := range c.Subjects {
		policies[s.LogicalPolicy] = true
	}
	for _, e := range c.Expected {
		policies[e.Contribution.LogicalPolicy] = true
	}
	// Only the vendored content itself has the first-loop fallback below.
	shipped := frozen == nil && slices.Equal(set.Definitions, assessment.Shipped.Definitions) &&
		set.Catalog == assessment.Shipped.Catalog && set.Profile == assessment.Shipped.Profile
	where := "shipped"
	if frozen != nil {
		where = "frozen bundle " + frozen.Identity.Name + "@" + frozen.Identity.Version
	}
	if !shipped && len(policies) == 0 {
		// Nothing in scope: plan every check the content maps, never
		// the vendored first-loop check.
		for rule := range all {
			policies[rule] = true
		}
	}
	cov := coverage{controls: map[string]map[string][]string{}, statement: map[string]string{}}
	frameworks := map[string]bool{}
	var parts []string
	for _, p := range slices.Sorted(maps.Keys(policies)) {
		ms, ok := all[p]
		if !ok {
			return coverage{}, fmt.Errorf("logical policy %s has no %s control mapping", p, where)
		}
		var ids []string
		for _, m := range ms {
			frameworks[m.Framework] = true
			cov.statement[m.ControlID] = m.ControlStatement
			if cov.controls[m.ControlID] == nil {
				cov.controls[m.ControlID] = map[string][]string{}
			}
			if !slices.Contains(cov.controls[m.ControlID][m.StatementID], m.Rationale) {
				cov.controls[m.ControlID][m.StatementID] = append(cov.controls[m.ControlID][m.StatementID], m.Rationale)
			}
			if m.StatementID == "" {
				// A mapping of the whole control (a named baseline's
				// requirement-level Rule_Id).
				ids = append(ids, m.ControlID)
				continue
			}
			ids = append(ids, m.StatementID)
		}
		parts = append(parts, fmt.Sprintf("%s (%s): %s", p, strings.Join(ids, ", "), ms[0].Rationale))
	}
	cov.rules = slices.Sorted(maps.Keys(policies))
	defs := map[string]bool{}
	for _, p := range cov.rules {
		for _, m := range all[p] {
			defs[m.Definition] = true
		}
	}
	cov.definitions = slices.Sorted(maps.Keys(defs))
	if len(parts) == 0 {
		if !shipped {
			return coverage{}, fmt.Errorf("%s maps no checks", where)
		}
		// Nothing in scope: plan the first-loop check so the package still
		// names the mapping it would have assessed.
		cov.rules = []string{assessment.PolicyName}
		cov.definitions = []string{assessment.ComponentDefinitions[0]}
		cov.summary = assessment.Coverage
		cov.controls["ac-6"] = map[string][]string{"ac-6_smt": {assessment.Coverage}}
		for _, m := range all[assessment.PolicyName] {
			cov.statement[m.ControlID], cov.framework = m.ControlStatement, m.Framework
		}
		return cov, nil
	}
	if len(frameworks) != 1 {
		return coverage{}, fmt.Errorf("the assessed mappings of %s state the C2P frameworks %q: one export converts one framework", where, slices.Sorted(maps.Keys(frameworks)))
	}
	for f := range frameworks {
		cov.framework = f
	}
	cov.summary = "Partial technical evidence only. " + strings.Join(parts, " ")
	return cov, nil
}

// requirements renders one implemented requirement per mapped control, with
// its statements and their partial-coverage rationales. A mapping of the
// whole control (no statement) has its rationale in the requirement's
// remarks only.
func (c coverage) requirements(id func() string) []any {
	var out []any
	for _, ctl := range slices.Sorted(maps.Keys(c.controls)) {
		var stmts []any
		var remarks []string
		for _, st := range slices.Sorted(maps.Keys(c.controls[ctl])) {
			r := strings.Join(c.controls[ctl][st], " ")
			if st != "" {
				stmts = append(stmts, assessment.Object{"statement-id": st, "uuid": id(), "remarks": r})
			}
			remarks = append(remarks, r)
		}
		req := assessment.Object{"uuid": id(), "control-id": ctl, "remarks": strings.Join(remarks, " ")}
		if len(stmts) > 0 {
			req["statements"] = stmts
		}
		out = append(out, req)
	}
	return out
}

// retargetFindings replaces C2P's finding targets with statements of the
// catalog. C2P targets every finding at "<control>_smt" (its own naming,
// which only some catalogs use). A control whose mapping names one
// statement part gets that part (for example cm-6_smt.b), so a finding
// never names more of a control than was assessed. A control mapped to
// several statements, or as a whole (a named baseline's requirement-level
// mapping), gets its statement part in the catalog (the part named
// "statement"). A target that names no mapped control, or a control
// without a statement part, is an error rather than a dangling target.
func retargetFindings(findings *[]oscal.Finding, cov coverage) error {
	if findings == nil {
		return nil
	}
	for j := range *findings {
		tgt := &(*findings)[j].Target
		ctl, ok := strings.CutSuffix(tgt.TargetId, "_smt")
		stmts := cov.controls[ctl]
		switch {
		case !ok || len(stmts) == 0:
			return fmt.Errorf("finding target %q names no mapped control", tgt.TargetId)
		case len(stmts) == 1 && stmts[""] == nil:
			for st := range stmts {
				tgt.TargetId = st
			}
		case cov.statement[ctl] == "":
			return fmt.Errorf("control %s has no statement part in its catalog to target a finding", ctl)
		default:
			tgt.TargetId = cov.statement[ctl]
		}
	}
	return nil
}

// sameBaseline checks that every part of a package uses one baseline: the
// same catalog and profile paths in their content (for a named baseline,
// the same name, resolved catalog and source profile bytes) and the same
// C2P framework. The merged plan, results and generated context then name
// one control source and import one profile, and never attribute a
// control of one catalog to another catalog because its identifier is the
// same.
func sameBaseline(parts []*oscalPart) error {
	first := parts[0]
	for _, p := range parts[1:] {
		if p.set.Identity() != first.set.Identity() || p.cov.framework != first.cov.framework {
			return contentFailure(ReasonContentIncompatible, "the run's content set uses more than one baseline (%s: %s, %s, framework %q; %s: %s, %s, framework %q): one package converts one baseline",
				first.label(), first.set.Catalog, first.set.Profile, first.cov.framework, p.label(), p.set.Catalog, p.set.Profile, p.cov.framework)
		}
	}
	return nil
}

// label names a part's content in messages.
func (p *oscalPart) label() string {
	if p.member == nil {
		return "vendored content"
	}
	return p.member.Ref.Name + "@" + p.member.Ref.Digest
}
