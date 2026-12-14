package trivy

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
)

// Read-only collection (add-trivy-vulnerability-assessment task 3.2).
//
// Collect is the Trivy collection adapter. The host calls it through
// provider.Collect, which grants the readers of the descriptor's only read
// (namespaced VulnerabilityReports, list) limited to the host-frozen scope
// and bounded by the host's collection limits, deadline and cancellation.
// Collect reads each scope namespace that holds an included container use
// of the frozen container inventory (task 3.1) once, normalizes the
// reports it finds and attributes them to the frozen uses under the
// correlation rule of task 1.2 and the competing-report rule of design
// Decision 4. It never writes, never reads a workload, Pod, scan Job,
// ConfigMap or the scanner, never derives an expected use from a report,
// and never evaluates: outcomes, freshness and thresholds belong to the
// pure evaluator (tasks 4.1 and 4.2).
//
// Provenance is normalized but never proven. Under the pinned Trivy
// Operator no report records the scan execution that produced it or the
// configuration that execution consumed (design, Scan attribution
// investigation). The normalized provenance therefore keeps the scan time
// and the database explicitly unknown, and keeps what the report says about
// its scanner and configuration only as an unattributed observation: it is
// a diagnostic, never scan provenance. The proven compatibility contract
// that task 3.2 names is blocked upstream (design seam row 13), so nothing
// here can make evidence fresh or exposure pass.
//
// The capture payload that retains a Collection, its version and its
// strict decoder are task 3.3. Trivy stays unregistered: the production
// registry installs neither the descriptor nor an in-tree implementation,
// so no production run calls Collect.

// AttributionStatus is how the reports of one frozen container use
// correlate.
type AttributionStatus string

const (
	// Correlated: exactly one report passes the correlation rule for the
	// use, or several do and their normalized content is identical (one
	// piece of evidence). Nothing else about the use is unknown.
	Correlated AttributionStatus = "Correlated"
	// Competing: several reports pass the correlation rule for the use and
	// their normalized content differs. All are retained; none is chosen.
	Competing AttributionStatus = "Competing"
	// Missing: no report names the use's scan subject and container.
	// Failed, oversized, expired and pending scans look alike (task 1.4).
	Missing AttributionStatus = "Missing"
	// Rejected: reports name the use but none passes the correlation rule
	// (another owner UID, or another image digest). They never fill the
	// gap.
	Rejected AttributionStatus = "Rejected"
	// Unresolved: whether a report belongs to the use cannot be decided:
	// the use's image identity or scan subject is unresolved, a candidate
	// report is malformed, or the namespace's reports could not all be
	// read or identified.
	Unresolved AttributionStatus = "Unresolved"
)

// Attribution and report reasons.
const (
	ReasonReportMissing           = "ReportMissing"
	ReasonOwnerUIDMismatch        = "OwnerUIDMismatch"
	ReasonReportDigestMismatch    = "ReportDigestMismatch"
	ReasonImageIdentityUnresolved = "ImageIdentityUnresolved"
	ReasonScanSubjectUnknown      = "ScanSubjectUnknown"
	ReasonReportMalformed         = "ReportMalformed"
	ReasonCompetingReports        = "CompetingReports"
	ReasonSourceUnavailable       = "SourceUnavailable"
	ReasonUnidentifiedReport      = "UnidentifiedReportInNamespace"
)

// Provenance states and reasons. No provenance member is ever stated as
// known scan provenance under the pinned operator.
const (
	// ProvenanceUnknown: the producer records no value.
	ProvenanceUnknown = "Unknown"
	// ProvenanceUnattributed: the report states a value, but nothing ties
	// it to the scan execution that produced the findings.
	ProvenanceUnattributed = "Unattributed"

	// ReasonScanTimeNotRecorded: the operator drops the scanner's own scan
	// time (CreatedAt) and stamps report.updateTimestamp with its own
	// clock when it processes the scan output (tasks 1.3 and 1.6).
	ReasonScanTimeNotRecorded = "ScanTimeNotRecorded"
	// ReasonScannerIsConfiguration: report.scanner is the scanner image
	// tag configured at processing time, not the scanner that ran
	// (task 1.6, late-finish).
	ReasonScannerIsConfiguration = "ScannerIdentityIsConfiguration"
	// ReasonScannerConfigurationUnknown: the effective scanner
	// configuration of the scan is not recorded anywhere (task 1.6). What
	// the report shows of the operator's settings is an observation only.
	ReasonScannerConfigurationUnknown = "ScannerConfigurationUnknown"
	// ReasonDatabaseNotRecorded: no report, ConfigMap or log states the
	// vulnerability database version, digest or update time (task 1.4).
	ReasonDatabaseNotRecorded = "DatabaseProvenanceNotRecorded"

	// ReasonEvaluationTimeMissing and ReasonEvaluationTimeInvalid describe
	// report.updateTimestamp (task 1.3 rule 1).
	ReasonEvaluationTimeMissing = "EvaluationTimeMissing"
	ReasonEvaluationTimeInvalid = "EvaluationTimeInvalid"
	// ReasonForeignReportWriter: the latest writer of the report body is
	// not the operator's field manager (task 1.3 rule 1).
	ReasonForeignReportWriter = "ReportContentNotWrittenByOperator"
	// ReasonReportWriterUnknown: no managed-fields entry owns the report
	// body, so its writer is unknown.
	ReasonReportWriterUnknown = "ReportWriterUnknown"
)

// OperatorFieldManager is the field manager of the operator's report
// writes (task 1.3).
const OperatorFieldManager = "trivy-operator"

// Report labels and annotations the operator sets (task 1.1).
const (
	labelContainer    = "trivy-operator.container.name"
	labelResourceKind = "trivy-operator.resource.kind"
	labelResourceName = "trivy-operator.resource.name"
	labelResourceNS   = "trivy-operator.resource.namespace"
	labelSpecHash     = "resource-spec-hash"
	annotationTTL     = "trivy-operator.aquasecurity.github.io/report-ttl"
)

// Collection is one read-only collection's normalized result: the reports
// that name a frozen use, and the attribution of every included runtime
// container use of the frozen container inventory. Every list is in
// canonical order, so the result is a function of the frozen inputs and
// the set of reports read, never of listing order.
type Collection struct {
	// Namespaces are the scope namespaces that hold an included use, each
	// with how its reports were read.
	Namespaces []NamespaceRead `json:"namespaces"`
	// Reports are the normalized reports that some use names as
	// correlated, competing or rejected. Other reports in the namespace
	// belong to no frozen use and are not retained.
	Reports []Report `json:"reports"`
	// Uses are the attributions, one per runtime container use (UseKey)
	// with Scope Included.
	Uses []UseAttribution `json:"uses"`
}

// NamespaceRead is how one scope namespace's reports were read.
type NamespaceRead struct {
	Name string `json:"name"`
	UID  string `json:"uid"`
	// Unavailable is set when the list failed (the API is not served,
	// access is denied, the server failed). Every use in the namespace is
	// then Unresolved.
	Unavailable bool `json:"unavailable,omitempty"`
	// Unidentified counts listed objects without a readable identity
	// (name, UID). Such a report could belong to any use of the
	// namespace, so none of them is Correlated or Missing.
	Unidentified int `json:"unidentified,omitempty"`
}

// ReportRef identifies a report.
type ReportRef struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
}

func (r ReportRef) compare(o ReportRef) int {
	return cmp.Or(cmp.Compare(r.Namespace, o.Namespace), cmp.Compare(r.Name, o.Name), cmp.Compare(r.UID, o.UID))
}

// RejectedReport is a report that names a use but is not evidence for it.
type RejectedReport struct {
	ReportRef
	Reason string `json:"reason"`
}

// ScanSubject is the object the operator reports on for a container use
// (task 1.2): the ReplicaSet for Deployment Pods, the CronJob for its
// Jobs' Pods, the controlling StatefulSet, DaemonSet or Job, or the Pod
// itself without a controller.
type ScanSubject struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	UID  string `json:"uid"`
}

// UseAttribution is the attribution of one runtime container use.
type UseAttribution struct {
	Namespace    string `json:"namespace"`
	NamespaceUID string `json:"namespaceUID"`
	// PodUID is the Pod of the use. Without a Pod, WorkloadResource and
	// WorkloadUID name the workload whose template declares the container.
	PodUID           string                 `json:"podUID,omitempty"`
	WorkloadResource string                 `json:"workloadResource,omitempty"`
	WorkloadUID      string                 `json:"workloadUID,omitempty"`
	Container        collector.ContainerRef `json:"container"`
	// Digest is the frozen inventory's resolved digest, empty when
	// unresolved.
	Digest string `json:"digest,omitempty"`
	// Subject is the scan subject, nil when it is unknown.
	Subject *ScanSubject      `json:"subject,omitempty"`
	Status  AttributionStatus `json:"status"`
	// Reasons explain every status but Correlated; sorted.
	Reasons []string `json:"reasons,omitempty"`
	// Reports pass the correlation rule for the use (owner UID, container
	// and digest), whatever the status: a Competing or Unresolved use can
	// still hold an observed finding.
	Reports []ReportRef `json:"reports,omitempty"`
	// Rejected name the use but are not evidence for it.
	Rejected []RejectedReport `json:"rejected,omitempty"`
}

// UseKey is the use's runtime container identity, equal to
// collector.ContainerUse.UseKey of each association of the use.
func (a UseAttribution) UseKey() string {
	if a.PodUID != "" {
		return strings.Join([]string{a.NamespaceUID, "pod", a.PodUID, string(a.Container.Kind), a.Container.Name}, "\x00")
	}
	return strings.Join([]string{a.NamespaceUID, a.WorkloadResource, a.WorkloadUID, string(a.Container.Kind), a.Container.Name}, "\x00")
}

// Report is one normalized VulnerabilityReport.
type Report struct {
	ReportRef
	NamespaceUID      string `json:"namespaceUID"`
	ResourceVersion   string `json:"resourceVersion,omitempty"`
	CreationTimestamp string `json:"creationTimestamp,omitempty"`
	// Owner is the report's single controller reference, nil when it has
	// none or several.
	Owner *collector.OwnerRef `json:"owner,omitempty"`
	// Container is the trivy-operator.container.name label.
	Container string `json:"container,omitempty"`
	// Resource holds the trivy-operator.resource.* labels. They are never
	// identity: only the owner UID is.
	Resource ResourceLabels `json:"resource"`
	// SpecHash is the resource-spec-hash label.
	SpecHash string   `json:"specHash,omitempty"`
	Artifact Artifact `json:"artifact"`
	OS       OS       `json:"os"`
	// Summary is the report's own counts, nil when absent. The evaluator
	// compares them with Findings.
	Summary *Summary `json:"summary,omitempty"`
	// Findings are every finding the report lists, in canonical order. No
	// finding is dropped, merged or filtered by severity.
	Findings   []Finding  `json:"findings"`
	Provenance Provenance `json:"provenance"`
	// Problems make the report unusable as evidence; sorted.
	Problems []string `json:"problems,omitempty"`
}

// ResourceLabels are the operator's resource labels of a report.
type ResourceLabels struct {
	Kind      string `json:"kind,omitempty"`
	Name      string `json:"name,omitempty"`
	Namespace string `json:"namespace,omitempty"`
}

// Artifact is the scanned image as the report names it. Digest is what
// correlation compares; the repository is never identity (task 1.2).
type Artifact struct {
	Registry   string `json:"registry,omitempty"`
	Repository string `json:"repository,omitempty"`
	Tag        string `json:"tag,omitempty"`
	Digest     string `json:"digest,omitempty"`
}

// OS is the operating system the scanner detected. An empty family is a
// no-OS image (task 1.1), never evidence of absence.
type OS struct {
	Family string `json:"family,omitempty"`
	Name   string `json:"name,omitempty"`
	// EOSL is os.eosl, nil when absent.
	EOSL *bool `json:"eosl,omitempty"`
}

// Summary is report.summary.
type Summary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
	None     int `json:"none"`
}

// Finding is one reported vulnerability. Severity is verbatim, as the
// operator reports it (its vendor severity, task 1.4); FixedVersion is
// empty when the report states no fix.
type Finding struct {
	VulnerabilityID  string `json:"vulnerabilityID"`
	Resource         string `json:"resource,omitempty"`
	InstalledVersion string `json:"installedVersion,omitempty"`
	FixedVersion     string `json:"fixedVersion,omitempty"`
	Severity         string `json:"severity"`
	PackagePURL      string `json:"packagePURL,omitempty"`
	Target           string `json:"target,omitempty"`
}

func (f Finding) compare(o Finding) int {
	return cmp.Or(cmp.Compare(f.VulnerabilityID, o.VulnerabilityID), cmp.Compare(f.Resource, o.Resource),
		cmp.Compare(f.InstalledVersion, o.InstalledVersion), cmp.Compare(f.FixedVersion, o.FixedVersion),
		cmp.Compare(f.PackagePURL, o.PackagePURL), cmp.Compare(f.Target, o.Target), cmp.Compare(f.Severity, o.Severity))
}

// Provenance is a report's normalized source provenance. Under the pinned
// operator the scan time, the scanner that ran, its effective
// configuration and the database are never established: ScanTime and
// Database are Unknown, and Scanner and Configuration are Unattributed
// observations. No member is scan provenance.
type Provenance struct {
	// ProcessedAt is report.updateTimestamp verbatim: the operator's clock
	// when it processed the scan output, an upper bound of the scan and
	// never the scan time or the collection time.
	ProcessedAt string `json:"processedAt,omitempty"`
	// ProcessedAtProblem is EvaluationTimeMissing or EvaluationTimeInvalid.
	// Whether the time is in the future is the evaluator's question.
	ProcessedAtProblem string `json:"processedAtProblem,omitempty"`
	// ReportWriters are the managed-fields entries that own the report
	// body, sorted.
	ReportWriters []ReportWriter `json:"reportWriters"`
	// WriterProblem is set when the latest writers of the body are not all
	// the operator (ReportContentNotWrittenByOperator) or no entry owns
	// the body (ReportWriterUnknown). Even when it is empty, a writer that
	// uses the operator's field manager cannot be told apart (task 1.6,
	// no-rescan-rewrite).
	WriterProblem string `json:"writerProblem,omitempty"`
	// ScanTime is always Unknown (ScanTimeNotRecorded).
	ScanTime Unknown `json:"scanTime"`
	// Scanner is report.scanner, Unattributed (ScannerIdentityIsConfiguration).
	Scanner ScannerObservation `json:"scanner"`
	// Configuration is what the report shows of the operator's settings,
	// Unattributed (ScannerConfigurationUnknown).
	Configuration ConfigurationObservation `json:"configuration"`
	// Database is always Unknown (DatabaseProvenanceNotRecorded).
	Database Unknown `json:"database"`
}

// Unknown is a provenance member the producer does not record.
type Unknown struct {
	State  string `json:"state"`
	Reason string `json:"reason"`
}

// ScannerObservation is the scanner a report names. It is the configured
// image tag at processing time, an unattributed observation.
type ScannerObservation struct {
	Name        string `json:"name,omitempty"`
	Vendor      string `json:"vendor,omitempty"`
	Version     string `json:"version,omitempty"`
	Attribution string `json:"attribution"`
	Reason      string `json:"reason"`
}

// ConfigurationObservation is the part of the operator's configuration
// that a report shows: its report TTL annotation. It is an unattributed
// observation and a diagnostic: it never establishes the configuration the
// scan ran with, and nothing here reads the scanner configuration.
type ConfigurationObservation struct {
	ReportTTL   string `json:"reportTTL,omitempty"`
	Attribution string `json:"attribution"`
	Reason      string `json:"reason"`
}

// ReportWriter is one managed-fields entry that owns the report body.
type ReportWriter struct {
	Manager   string `json:"manager"`
	Operation string `json:"operation,omitempty"`
	Time      string `json:"time,omitempty"`
}

var sha256Digest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Collect reads the VulnerabilityReports of the frozen container uses
// through src and attributes them. in.Containers must be the frozen
// container inventory; every use must belong to a frozen subject and a
// scope namespace, or Collect fails before reading anything. With no
// included use it reads nothing.
//
// A host bound or the end of ctx is returned as the error, unchanged:
// provider.Collect then discards the result. Any other failed list is a
// limitation, and the namespace is Unavailable. A report that cannot be
// used is a limitation and stays traceable in the uses it names.
func Collect(ctx context.Context, in provider.ReportingCollection, src provider.Sources) (Collection, []string, error) {
	inv, namespaces, err := frozenUses(in)
	if err != nil {
		return Collection{}, nil, err
	}
	out := Collection{Namespaces: []NamespaceRead{}, Reports: []Report{}, Uses: []UseAttribution{}}
	if len(namespaces) == 0 {
		return out, nil, nil
	}
	reader, err := src.Source(VulnerabilityReports())
	if err != nil {
		return Collection{}, nil, err
	}
	var reports []Report
	var limits []string
	for _, ns := range namespaces {
		read := NamespaceRead{Name: ns.Name, UID: ns.UID}
		objects, err := reader.List(ctx, ns.Name)
		switch {
		case errors.Is(err, provider.ErrCollectionStopped) || ctx.Err() != nil:
			return Collection{}, nil, cmp.Or(err, ctx.Err())
		case err != nil:
			read.Unavailable = true
			limits = append(limits, fmt.Sprintf("VulnerabilityReports in namespace %s are unavailable: %v", ns.Name, err))
		}
		for _, o := range objects {
			r, err := Normalize(o, ns)
			if err != nil {
				read.Unidentified++
				continue
			}
			reports = append(reports, r)
		}
		if read.Unidentified > 0 {
			limits = append(limits, fmt.Sprintf("%d VulnerabilityReports in namespace %s have no readable identity and are not used as evidence", read.Unidentified, ns.Name))
		}
		out.Namespaces = append(out.Namespaces, read)
	}
	out.Uses = Attribute(inv, out.Namespaces, reports)
	named := map[ReportRef]bool{}
	for _, u := range out.Uses {
		for _, r := range u.Reports {
			named[r] = true
		}
		for _, r := range u.Rejected {
			named[r.ReportRef] = true
		}
	}
	for _, r := range sortedReports(reports) {
		if !named[r.ReportRef] {
			continue
		}
		out.Reports = append(out.Reports, r)
		if len(r.Problems) > 0 {
			limits = append(limits, fmt.Sprintf("VulnerabilityReport %s/%s is not used as evidence: %s", r.Namespace, r.Name, strings.Join(r.Problems, ", ")))
		}
	}
	return out, limits, nil
}

// frozenUses reads the frozen container inventory and returns it with the
// scope namespaces, in scope order, that hold an included use.
func frozenUses(in provider.ReportingCollection) (collector.ContainerInventory, []provider.Namespace, error) {
	if len(in.Containers) == 0 {
		return collector.ContainerInventory{}, nil, fmt.Errorf("%s collection needs the frozen container inventory", Contract)
	}
	inv, err := collector.ReadContainerInventory(in.Containers)
	if err != nil {
		return collector.ContainerInventory{}, nil, err
	}
	subjects := map[string]bool{}
	for _, s := range in.Subjects {
		subjects[s.NamespaceUID+"/"+s.UID] = true
	}
	names := map[string]string{}
	for _, n := range in.Scope.Namespaces {
		names[n.UID] = n.Name
	}
	used := map[string]bool{}
	for _, u := range inv.Uses {
		w := u.Workload
		switch name, ok := names[w.NamespaceUID]; {
		case !subjects[w.NamespaceUID+"/"+w.UID]:
			return collector.ContainerInventory{}, nil, fmt.Errorf("container use %s/%s of %s %s/%s is not of a frozen subject", w.Namespace, u.Container.Name, w.Resource, w.Namespace, w.Name)
		case !ok || name != w.Namespace:
			return collector.ContainerInventory{}, nil, fmt.Errorf("container use %s/%s of %s %s/%s is outside the collection scope", w.Namespace, u.Container.Name, w.Resource, w.Namespace, w.Name)
		}
		if u.Scope == collector.UseIncluded {
			used[w.NamespaceUID] = true
		}
	}
	var namespaces []provider.Namespace
	for _, n := range in.Scope.Namespaces {
		if used[n.UID] {
			namespaces = append(namespaces, n)
		}
	}
	return inv, namespaces, nil
}

// rawMeta is the identity part of a listed report.
type rawMeta struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name              string            `json:"name"`
		Namespace         string            `json:"namespace"`
		UID               string            `json:"uid"`
		ResourceVersion   string            `json:"resourceVersion"`
		CreationTimestamp string            `json:"creationTimestamp"`
		Labels            map[string]string `json:"labels"`
		Annotations       map[string]string `json:"annotations"`
		OwnerReferences   []struct {
			APIVersion string `json:"apiVersion"`
			Kind       string `json:"kind"`
			Name       string `json:"name"`
			UID        string `json:"uid"`
			Controller *bool  `json:"controller"`
		} `json:"ownerReferences"`
		ManagedFields []struct {
			Manager   string                     `json:"manager"`
			Operation string                     `json:"operation"`
			Time      string                     `json:"time"`
			FieldsV1  map[string]json.RawMessage `json:"fieldsV1"`
		} `json:"managedFields"`
	} `json:"metadata"`
}

// rawBody is the report body of a listed report.
type rawBody struct {
	Report *struct {
		UpdateTimestamp string `json:"updateTimestamp"`
		Scanner         struct {
			Name    string `json:"name"`
			Vendor  string `json:"vendor"`
			Version string `json:"version"`
		} `json:"scanner"`
		Registry struct {
			Server string `json:"server"`
		} `json:"registry"`
		Artifact struct {
			Repository string `json:"repository"`
			Tag        string `json:"tag"`
			Digest     string `json:"digest"`
		} `json:"artifact"`
		OS struct {
			Family string `json:"family"`
			Name   string `json:"name"`
			EOSL   *bool  `json:"eosl"`
		} `json:"os"`
		Summary *struct {
			Critical *int `json:"criticalCount"`
			High     *int `json:"highCount"`
			Medium   *int `json:"mediumCount"`
			Low      *int `json:"lowCount"`
			Unknown  *int `json:"unknownCount"`
			None     *int `json:"noneCount"`
		} `json:"summary"`
		Vulnerabilities *[]Finding `json:"vulnerabilities"`
	} `json:"report"`
}

// Normalize reads one listed report of namespace ns. It fails only when the
// object has no readable identity (name, UID and its namespace); every
// other defect is recorded in Report.Problems.
func Normalize(object map[string]any, ns provider.Namespace) (Report, error) {
	raw, err := json.Marshal(object)
	if err != nil {
		return Report{}, err
	}
	var m rawMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return Report{}, fmt.Errorf("report metadata: %w", err)
	}
	md := m.Metadata
	if md.Name == "" || md.UID == "" || md.Namespace != ns.Name {
		return Report{}, fmt.Errorf("report %s/%s has no identity in namespace %s", md.Namespace, md.Name, ns.Name)
	}
	r := Report{
		ReportRef:    ReportRef{Namespace: md.Namespace, Name: md.Name, UID: md.UID},
		NamespaceUID: ns.UID, ResourceVersion: md.ResourceVersion, CreationTimestamp: md.CreationTimestamp,
		Container: md.Labels[labelContainer], SpecHash: md.Labels[labelSpecHash],
		Resource: ResourceLabels{Kind: md.Labels[labelResourceKind], Name: md.Labels[labelResourceName], Namespace: md.Labels[labelResourceNS]},
		Findings: []Finding{},
		Provenance: Provenance{
			ReportWriters: []ReportWriter{},
			ScanTime:      Unknown{State: ProvenanceUnknown, Reason: ReasonScanTimeNotRecorded},
			Database:      Unknown{State: ProvenanceUnknown, Reason: ReasonDatabaseNotRecorded},
			Configuration: ConfigurationObservation{ReportTTL: md.Annotations[annotationTTL],
				Attribution: ProvenanceUnattributed, Reason: ReasonScannerConfigurationUnknown},
			Scanner: ScannerObservation{Attribution: ProvenanceUnattributed, Reason: ReasonScannerIsConfiguration},
		},
	}
	var controllers []collector.OwnerRef
	for _, o := range md.OwnerReferences {
		if o.Controller != nil && *o.Controller {
			controllers = append(controllers, collector.OwnerRef{APIVersion: o.APIVersion, Kind: o.Kind, Name: o.Name, UID: o.UID})
		}
	}
	if len(controllers) == 1 && controllers[0].UID != "" {
		r.Owner = &controllers[0]
	}
	r.Provenance.ReportWriters, r.Provenance.WriterProblem = reportWriters(m)
	var problems []string
	if want := VulnerabilityReports(); m.APIVersion != want.Group+"/"+want.Version || m.Kind != want.Kind {
		problems = append(problems, fmt.Sprintf("UnsupportedLayout(%s/%s)", m.APIVersion, m.Kind))
	}
	var b rawBody
	if err := json.Unmarshal(raw, &b); err != nil {
		problems = append(problems, "ReportBodyInvalid")
		return finish(r, problems), nil
	}
	if b.Report == nil {
		problems = append(problems, "ReportBodyMissing")
		return finish(r, problems), nil
	}
	body := b.Report
	r.Artifact = Artifact{Registry: body.Registry.Server, Repository: body.Artifact.Repository, Tag: body.Artifact.Tag, Digest: body.Artifact.Digest}
	if !sha256Digest.MatchString(r.Artifact.Digest) {
		problems = append(problems, "ArtifactDigestInvalid")
	}
	r.OS = OS{Family: body.OS.Family, Name: body.OS.Name, EOSL: body.OS.EOSL}
	if s := body.Summary; s != nil {
		v := func(p *int) int {
			if p == nil {
				return 0
			}
			return *p
		}
		if s.Critical == nil || s.High == nil || s.Medium == nil || s.Low == nil || s.Unknown == nil {
			problems = append(problems, "SummaryIncomplete")
		}
		r.Summary = &Summary{Critical: v(s.Critical), High: v(s.High), Medium: v(s.Medium), Low: v(s.Low), Unknown: v(s.Unknown), None: v(s.None)}
	}
	if body.Vulnerabilities == nil {
		// The operator always writes the list, empty for no finding: a
		// report without it never reads as one without findings.
		problems = append(problems, "FindingsMissing")
	} else {
		r.Findings = slices.Clone(*body.Vulnerabilities)
		if r.Findings == nil {
			r.Findings = []Finding{}
		}
		if slices.ContainsFunc(r.Findings, func(f Finding) bool { return f.VulnerabilityID == "" }) {
			problems = append(problems, "FindingWithoutID")
		}
		slices.SortStableFunc(r.Findings, Finding.compare)
	}
	r.Provenance.Scanner.Name, r.Provenance.Scanner.Vendor, r.Provenance.Scanner.Version = body.Scanner.Name, body.Scanner.Vendor, body.Scanner.Version
	r.Provenance.ProcessedAt = body.UpdateTimestamp
	if body.UpdateTimestamp == "" {
		r.Provenance.ProcessedAtProblem = ReasonEvaluationTimeMissing
	} else if t, err := time.Parse(time.RFC3339, body.UpdateTimestamp); err != nil || t.IsZero() {
		r.Provenance.ProcessedAtProblem = ReasonEvaluationTimeInvalid
	}
	return finish(r, problems), nil
}

func finish(r Report, problems []string) Report {
	slices.Sort(problems)
	r.Problems = slices.Compact(problems)
	return r
}

// reportWriters are the managed-fields entries that own the report body,
// and whether its latest writers (ties included) are all the operator.
func reportWriters(m rawMeta) ([]ReportWriter, string) {
	out := []ReportWriter{}
	for _, f := range m.Metadata.ManagedFields {
		if _, ok := f.FieldsV1["f:report"]; ok {
			out = append(out, ReportWriter{Manager: f.Manager, Operation: f.Operation, Time: f.Time})
		}
	}
	slices.SortFunc(out, func(a, b ReportWriter) int {
		return cmp.Or(cmp.Compare(a.Time, b.Time), cmp.Compare(a.Manager, b.Manager), cmp.Compare(a.Operation, b.Operation))
	})
	if len(out) == 0 {
		return out, ReasonReportWriterUnknown
	}
	last := out[len(out)-1].Time
	for _, w := range out {
		if w.Time == last && w.Manager != OperatorFieldManager {
			return out, ReasonForeignReportWriter
		}
	}
	return out, ""
}

func sortedReports(rs []Report) []Report {
	return slices.SortedStableFunc(slices.Values(rs), func(a, b Report) int { return a.compare(b.ReportRef) })
}

// scanSubject is the 1.2 rule over the frozen owner chain. Without a Pod
// only the workloads the operator reports on directly have a subject; an
// incomplete or ambiguous chain, or a controller kind the operator does
// not report on, leaves it unknown.
func scanSubject(u collector.ContainerUse) *ScanSubject {
	if u.Has(collector.ReasonOwnerAmbiguous) || u.Has(collector.ReasonOwnerUnavailable) {
		return nil
	}
	if u.Pod == nil {
		kind := map[string]string{"batch/v1/cronjobs": "CronJob", "apps/v1/statefulsets": "StatefulSet", "apps/v1/daemonsets": "DaemonSet"}[u.Workload.Resource]
		if kind == "" {
			return nil
		}
		return &ScanSubject{Kind: kind, Name: u.Workload.Name, UID: u.Workload.UID}
	}
	if len(u.Owners) == 0 {
		return &ScanSubject{Kind: "Pod", Name: u.Pod.Name, UID: u.Pod.UID}
	}
	o := u.Owners[0]
	if o.Kind == "Job" && len(u.Owners) > 1 && u.Owners[1].Kind == "CronJob" {
		o = u.Owners[1]
	}
	switch o.Kind {
	case "ReplicaSet", "StatefulSet", "DaemonSet", "Job", "CronJob":
		return &ScanSubject{Kind: o.Kind, Name: o.Name, UID: o.UID}
	}
	return nil
}

// Attribute attributes reports to the included runtime container uses of
// inv. It is pure and a function of the set of reports: the answer does
// not depend on their order. The rule (tasks 1.2 and design Decision 4):
//
//  1. A report names a use when it is in the use's namespace, its
//     container label is the use's container name, and its single
//     controller reference is the use's scan subject by kind and UID.
//     Labels or names that match the subject without the UID reject the
//     report (OwnerUIDMismatch): another generation's report never fills
//     the gap.
//  2. A report that names the use is evidence only when the use has a
//     resolved digest, the report is well formed, and its artifact digest
//     equals that digest. The repository is not compared.
//  3. Several such reports are one piece of evidence only when their
//     findings, scanner and processing time are identical. Otherwise the
//     use is Competing and none is chosen.
//
// A use in an Unavailable namespace is Unresolved; one in a namespace with
// unidentified reports is never Correlated or Missing.
func Attribute(inv collector.ContainerInventory, namespaces []NamespaceRead, reports []Report) []UseAttribution {
	reads := map[string]NamespaceRead{}
	for _, n := range namespaces {
		reads[n.UID] = n
	}
	reports = sortedReports(reports)
	seen := map[string]bool{}
	out := []UseAttribution{}
	for _, u := range inv.Uses {
		if u.Scope != collector.UseIncluded || seen[u.UseKey()] {
			continue
		}
		seen[u.UseKey()] = true
		a := UseAttribution{Namespace: u.Workload.Namespace, NamespaceUID: u.Workload.NamespaceUID, Container: u.Container, Digest: u.Image.Digest,
			Subject: scanSubject(u)}
		if u.Pod != nil {
			a.PodUID = u.Pod.UID
		} else {
			a.WorkloadResource, a.WorkloadUID = u.Workload.Resource, u.Workload.UID
		}
		attribute(&a, reads[a.NamespaceUID], reports)
		slices.Sort(a.Reasons)
		a.Reasons = slices.Compact(a.Reasons)
		out = append(out, a)
	}
	slices.SortFunc(out, func(x, y UseAttribution) int { return cmp.Compare(x.UseKey(), y.UseKey()) })
	return out
}

func attribute(a *UseAttribution, read NamespaceRead, reports []Report) {
	if read.UID == "" || read.Unavailable {
		a.Status, a.Reasons = Unresolved, []string{ReasonSourceUnavailable}
		return
	}
	if a.Subject == nil {
		a.Status, a.Reasons = Unresolved, []string{ReasonScanSubjectUnknown}
		if a.Digest == "" {
			a.Reasons = append(a.Reasons, ReasonImageIdentityUnresolved)
		}
		return
	}
	var byOwner []Report
	for _, r := range reports {
		if r.NamespaceUID != a.NamespaceUID || r.Container != a.Container.Name {
			continue
		}
		switch {
		case r.Owner != nil && r.Owner.Kind == a.Subject.Kind && r.Owner.UID == a.Subject.UID:
			byOwner = append(byOwner, r)
		case r.Resource.Kind == a.Subject.Kind && r.Resource.Name == a.Subject.Name:
			a.Rejected = append(a.Rejected, RejectedReport{ReportRef: r.ReportRef, Reason: ReasonOwnerUIDMismatch})
		}
	}
	var matching []Report
	malformed, mismatched := false, false
	for _, r := range byOwner {
		switch {
		case a.Digest == "":
			a.Rejected = append(a.Rejected, RejectedReport{ReportRef: r.ReportRef, Reason: ReasonImageIdentityUnresolved})
		case len(r.Problems) > 0:
			malformed = true
			a.Rejected = append(a.Rejected, RejectedReport{ReportRef: r.ReportRef, Reason: ReasonReportMalformed})
		case r.Artifact.Digest != a.Digest:
			mismatched = true
			a.Rejected = append(a.Rejected, RejectedReport{ReportRef: r.ReportRef, Reason: ReasonReportDigestMismatch})
		default:
			matching = append(matching, r)
			a.Reports = append(a.Reports, r.ReportRef)
		}
	}
	slices.SortFunc(a.Rejected, func(x, y RejectedReport) int { return x.compare(y.ReportRef) })
	switch {
	case a.Digest == "":
		a.Status, a.Reasons = Unresolved, []string{ReasonImageIdentityUnresolved}
	case malformed:
		a.Status, a.Reasons = Unresolved, []string{ReasonReportMalformed}
	case len(matching) == 0 && mismatched:
		a.Status, a.Reasons = Rejected, []string{ReasonReportDigestMismatch}
	case len(matching) == 0 && len(a.Rejected) > 0:
		a.Status, a.Reasons = Rejected, []string{ReasonOwnerUIDMismatch}
	case len(matching) == 0:
		a.Status, a.Reasons = Missing, []string{ReasonReportMissing}
	case identical(matching):
		a.Status = Correlated
	default:
		a.Status, a.Reasons = Competing, []string{ReasonCompetingReports}
	}
	if read.Unidentified > 0 && a.Status != Unresolved {
		a.Status = Unresolved
		a.Reasons = append(a.Reasons, ReasonUnidentifiedReport)
	}
}

// identical reports whether every report has the same findings, scanner
// and processing time.
func identical(rs []Report) bool {
	key := func(r Report) []byte {
		b, err := json.Marshal(struct {
			Findings    []Finding
			Scanner     ScannerObservation
			ProcessedAt string
		}{r.Findings, r.Provenance.Scanner, r.Provenance.ProcessedAt})
		if err != nil {
			return nil
		}
		return b
	}
	first := key(rs[0])
	for _, r := range rs[1:] {
		if k := key(r); first == nil || !bytes.Equal(k, first) {
			return false
		}
	}
	return true
}
