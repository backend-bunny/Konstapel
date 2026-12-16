// Package trivy declares the in-tree Trivy vulnerability evidence provider
// (add-trivy-vulnerability-assessment): the konstapel-trivy/v1 contract that
// bundle descriptors name as compatibility.provider, with two reporting-only
// check kinds, one per logical check. The package holds the descriptor
// (task 2.1), the read-only collection adapter Collect (task 3.2, partial:
// it keeps the scanner configuration only as an unattributed observation,
// because the pinned operator proves no scan provenance) and the strict
// reader of the capture payload, ReadCapture (task 3.3, partial), the
// pure evaluator Evaluate (task 4.1, partial: under the current payload
// version exposure fails or stays incomplete, and never passes), and the
// in-tree implementation Reporting that runs Trivy on the shared in-tree
// run path with them (task 3.4).
//
// The descriptor is deliberately not a runtime registration of the
// production registry (internal/provider/installed). Since task 3.14
// (release R of owner decision B) the production registry installs it as a
// package reader only (ReaderCapability, PackageReader): storage
// validation, offline replay and C2P conversion read Trivy packages from
// their frozen inputs. Task 2.1 adds the runtime registration only in a
// later release, after the decision B prerequisites and the live
// acceptance group pass; until then a binding cannot select Trivy content
// and the production compatibility check refuses konstapel-trivy/v1
// bundles, so no partial Trivy support is advertised. Reporting is an
// in-tree reporting implementation (provider.Reporting), but only test
// registries install it, so no production run collects, writes or
// evaluates new Trivy evidence.
//
// Selection, parameter validation and the binding reasons are the shared
// ones: Registry.Select and Registry.TargetingSelector judge Trivy
// selections from this descriptor alone, with no Trivy-specific selection
// path, content format or validator.
package trivy

import (
	"encoding/json"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider"
)

const (
	// Name is the provider identity. It is in the konstapel-* range the
	// AssessmentProvider CRD reserves for built-in providers.
	Name = "konstapel-trivy"
	// Version is the provider contract version bundles select.
	Version = 1
	// Contract is the compatibility.provider value of Trivy bundles.
	Contract = Name + "/v1"
	// EvaluatorVersion versions the evaluation semantics of trivy.Evaluate
	// (task 4.1), which Reporting.Evaluate is (task 3.4).
	EvaluatorVersion = 1
	// CaptureVersion is the konstapel-trivy/v1 capture payload version
	// (task 3.3, Payload): the descriptor's capture.read and capture.write.
	// ReadCapture reads it. Reporting.Collect writes it on the shared
	// in-tree run (task 3.4), but the production registry installs the
	// descriptor as a package reader only and never Reporting, so
	// production reads it and writes none (readers before writers).
	CaptureVersion = 1

	// CheckAPIVersion is the group/version of Trivy check definitions in
	// bundle content.
	CheckAPIVersion = "trivy.konstapel.io/v1"
	// CoverageKind is the check kind of image scan coverage: whether every
	// expected image has attributable, complete, fresh scan evidence. It
	// accepts no parameters.
	CoverageKind = CheckAPIVersion + "/ImageScanCoverage"
	// ExposureKind is the check kind of vulnerability exposure at or above
	// the profile's minimumSeverity. Its only parameter is that threshold,
	// validated against MinimumSeveritySchema.
	ExposureKind = CheckAPIVersion + "/ImageVulnerabilityExposure"
)

// severities are the minimumSeverity values the exposure kind accepts, in
// ascending order. Trivy's UNKNOWN severity is not a threshold: findings of
// unknown severity stay unresolved (task 4.1), never ranked.
var severities = []string{"Low", "Medium", "High", "Critical"}

// Severities returns the accepted minimumSeverity values, lowest first.
func Severities() []string { return append([]string(nil), severities...) }

// MinimumSeveritySchema is the exposure kind's descriptor parameter
// contract: an object with at most one member, minimumSeverity, one of
// Severities. Any other member or value is rejected at selection, never
// ignored. The default when the profile sets none (High) is the
// evaluator's (task 4.1), not the schema's.
func MinimumSeveritySchema() json.RawMessage {
	enum, err := json.Marshal(severities)
	if err != nil {
		panic(err)
	}
	return json.RawMessage(`{"type":"object","additionalProperties":false,` +
		`"properties":{"minimumSeverity":{"type":"string","enum":` + string(enum) + `}}}`)
}

// Descriptor is the Trivy provider's capability contract. Each call
// returns a fresh value.
func Descriptor() provider.Descriptor {
	return provider.Descriptor{
		Name:             Name,
		Version:          Version,
		EvaluatorVersion: EvaluatorVersion,
		// One reporting-only kind per logical check (design, Shared seams
		// (1.5)): the evaluator tells the checks apart by kind, never by a
		// content-chosen name, and a threshold on the coverage check is
		// rejected because its kind accepts no parameters. Reporting-only
		// kinds deliver nothing (no engine policy, scanner job or workload
		// write) and accept Audit only. Neither declares WorkloadExceptions:
		// Trivy checks are exception-ineligible (task 2.5, design Decision
		// 6), so selection rejects SelfService eligibility for them with
		// InvalidConfiguration naming the check. Vulnerability exception
		// targets are add-vulnerability-risk-governance.
		Checks: []provider.CheckKind{
			{
				Kind:       CoverageKind,
				Delivery:   false,
				Modes:      []v1alpha1.EnforcementMode{v1alpha1.ModeAudit},
				Parameters: provider.ParameterContract{Source: provider.ParametersNone},
			},
			{
				Kind:       ExposureKind,
				Delivery:   false,
				Modes:      []v1alpha1.EnforcementMode{v1alpha1.ModeAudit},
				Parameters: provider.ParameterContract{Source: provider.ParametersFromDescriptor, Schema: MinimumSeveritySchema()},
			},
		},
		Capture: provider.CaptureCompatibility{Write: CaptureVersion, Read: []int{CaptureVersion}},
		// Collection reads namespaced VulnerabilityReports only, inside the
		// host-frozen scope. Workload, Pod, ReplicaSet and Job listing for
		// the expected image inventory is host-owned (task 3.1, Inventory
		// below), never a provider read; scanner configuration is not
		// read (configuration provenance awaits an owner decision, design
		// seam row 13).
		Reads: []provider.Read{VulnerabilityReports()},
		// Reports are per container and correlate by controller owner,
		// container name and kubelet digest (design, Correlation evidence
		// (1.2)), so the host freezes the container inventory (task 3.1)
		// independently of any report.
		Inventory: provider.InventoryContainers,
	}
}

// VulnerabilityReports is the provider's only evidence-source read:
// namespaced aquasecurity.github.io/v1alpha1 VulnerabilityReports, as the
// pinned Trivy Operator serves them (task 1.1).
func VulnerabilityReports() provider.Read {
	return provider.Read{Group: "aquasecurity.github.io", Version: "v1alpha1", Resource: "vulnerabilityreports", Kind: "VulnerabilityReport",
		Namespaced: true, Verbs: []string{"get", "list", "watch"}}
}
