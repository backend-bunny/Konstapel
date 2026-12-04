package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// Scan authorization on a ComplianceBinding (add-external-assessment-providers
// design 4A-4B, 4G, 4I). A provider registration that allows Scan makes scans
// available; only a binding's spec.assessment.scan authorizes them, within
// the binding's targets. AssessmentRequest, AssessmentRun spec, content and
// the registration can never enable, broaden or parameterize a scan.

// ScanMode switches a binding's scan authorization on or off.
// +kubebuilder:validation:Enum=Enabled;Disabled
type ScanMode string

const (
	// ScanModeEnabled authorizes scans within the block's settings.
	ScanModeEnabled ScanMode = "Enabled"
	// ScanModeDisabled keeps the block's settings but authorizes no scan.
	ScanModeDisabled ScanMode = "Disabled"
)

// ScanContract pins the provider contract and its version,
// "<name>/v<version>", in the grammar content uses for
// compatibility.provider. A name alone is not a pin.
// +kubebuilder:validation:MinLength=4
// +kubebuilder:validation:MaxLength=74
// +kubebuilder:validation:XValidation:rule="self.matches('^[a-z0-9]+(-[a-z0-9]+)*/v[1-9][0-9]{0,8}$')",message="must be <name>/v<version>, such as example-scan/v1: a lowercase provider name and a contract version of at least 1; a bare name is not a pin"
// +kubebuilder:validation:XValidation:rule="!self.matches('^[^/]{64}')",message="the provider name must be at most 63 characters"
type ScanContract string

// ScanCheckName names one check of the binding's content, in the grammar
// profiles use for policy names.
// +kubebuilder:validation:MinLength=1
// +kubebuilder:validation:MaxLength=253
// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`
type ScanCheckName string

// ScanAuthorization is a compliance administrator's authorization of scans
// for one binding. It holds no images, commands, arguments, environment,
// credentials, role ARNs, service accounts, cloud accounts or regions,
// provider parameters or free-form maps: unknown fields are rejected under
// strict field validation and pruned, never stored or honored, otherwise.
// Provider operational settings belong in the provider's own deployment
// configuration, and outcome-determining settings in versioned content.
// Changing the block is a reporting-only edit.
// +kubebuilder:validation:XValidation:rule="self.mode != 'Enabled' || has(self.contract)",message="contract is required when mode is Enabled",fieldPath=".contract",reason=FieldValueRequired
// +kubebuilder:validation:XValidation:rule="self.mode != 'Enabled' || has(self.targets)",message="targets.namespaceSelector is required when mode is Enabled; use {} for every binding target",fieldPath=".targets",reason=FieldValueRequired
// +kubebuilder:validation:XValidation:rule="self.mode != 'Enabled' || has(self.limits)",message="limits is required when mode is Enabled; use {} for the defaults",fieldPath=".limits",reason=FieldValueRequired
type ScanAuthorization struct {
	// mode is Enabled or Disabled. It has no default. Disabled, like an
	// omitted block, authorizes no scan.
	// +required
	Mode ScanMode `json:"mode"`

	// contract pins the provider contract and version ("<name>/v<version>",
	// such as example-scan/v1) that content selects as
	// compatibility.provider. When a run freezes, the controller resolves it
	// to one exact registration and contract version; content of another
	// contract or version, or a registration that is not Ready, incompatible,
	// without Scan or with new requests disabled, refuses the scan.
	// Required when mode is Enabled.
	// +optional
	Contract ScanContract `json:"contract,omitempty"`

	// targets narrows the binding's targets. Required when mode is Enabled.
	// +optional
	Targets *ScanTargets `json:"targets,omitempty"`

	// triggers are the run triggers that scan: Scheduled, Manual
	// (operator-created binding runs) and Request (AssessmentRequest
	// namespace runs). Each is listed at most once. Defaults to
	// [Scheduled]: manual and request runs scan only when listed.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=3
	// +kubebuilder:default={Scheduled}
	Triggers []TriggerType `json:"triggers,omitempty"`

	// checks restricts scans to these checks of the binding's content for
	// the pinned contract: 1 to 64 unique names. Omitted means every
	// scan-capable check. A name the content does not select for the
	// contract refuses the scan; it is never dropped silently.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	Checks []ScanCheckName `json:"checks,omitempty"`

	// limits bound each scan. Required when mode is Enabled; an empty
	// object takes every default.
	// +optional
	Limits *ScanLimits `json:"limits,omitempty"`
}

// ScanTargets selects the namespaces a binding's scans may cover.
type ScanTargets struct {
	// namespaceSelector selects namespaces by their labels, with standard
	// Kubernetes LabelSelector semantics, and is ANDed with the binding's
	// own targets: the scan namespaces are always a subset of them. It is
	// required; an explicit empty selector ({}) selects every binding
	// target and nothing outside them. Namespace selection never implies a
	// cloud account, region or other scope.
	// +required
	NamespaceSelector *NamespaceSelector `json:"namespaceSelector"`
}

// ScanLimits bound one scan of a binding. Omitted limits default.
type ScanLimits struct {
	// timeout is the total budget of one scan operation, including every
	// attempt and retry: positive and at most 24h. It is separate from
	// collectionTimeout.
	// +optional
	// +kubebuilder:default="2h"
	// +kubebuilder:validation:XValidation:rule="!self.matches('^([0-9]+(\\\\.[0-9]+)?(ns|us|ms|s|m|h))+$') || duration(self) <= duration('24h')",message="must be at most 24h"
	Timeout Duration `json:"timeout,omitempty"`

	// minInterval is the minimum time between two scan starts of the
	// binding, across runs, triggers and controller replicas: at least 1h.
	// +optional
	// +kubebuilder:default="24h"
	// +kubebuilder:validation:XValidation:rule="!self.matches('^([0-9]+(\\\\.[0-9]+)?(ns|us|ms|s|m|h))+$') || duration(self) >= duration('1h')",message="must be at least 1h"
	MinInterval Duration `json:"minInterval,omitempty"`

	// maxAttempts bounds the provider's attempts of one scan operation:
	// 1 to 5.
	// +optional
	// +kubebuilder:default=3
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=5
	MaxAttempts *int32 `json:"maxAttempts,omitempty"`
}

// ScanReservation is the binding's minInterval reservation: the run that
// last reserved a scan start, when, and that scan's deadline. Only the
// controller writes it, with
// an optimistic-concurrency update, so replicas cannot both reserve. A
// reservation counts even when the scan it reserved failed, was revoked or
// timed out.
type ScanReservation struct {
	// runUID is the UID of the run holding the reservation.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	RunUID string `json:"runUID"`
	// reservedAt is when the reservation was taken.
	// +required
	ReservedAt metav1.Time `json:"reservedAt"`
	// deadline is the reserved scan's deadline (reservedAt plus the run's
	// frozen timeout, at most its maximum deadline), which the provider
	// enforces. A later scan of the binding becomes eligible only after it
	// and after minInterval, so two scans never run at once even when a
	// cancellation is unconfirmed. Absent on reservations taken before it
	// was recorded.
	// +optional
	Deadline *metav1.Time `json:"deadline,omitempty"`
}

// ConditionScanReady is a ComplianceBinding condition. It is False, with a
// ScanRefusalReason, when the binding's enabled scan authorization cannot
// currently be honored. Admission cannot see registrations, so only the
// controller reports it.
const ConditionScanReady = "ScanReady"

// ScanRefusalReason is why an authorized scan cannot be honored. Runs record
// it as a Refused scan and collect existing evidence only; enforcement does
// not change. The binding's ScanReady=False uses the same reasons.
// +kubebuilder:validation:Enum=ContractMismatch;ProviderUnavailable;ScanNotAvailable;UnknownCheck;NoTargets;LimitExceeded
type ScanRefusalReason string

const (
	// ScanRefusedContractMismatch: the content selects another contract or
	// contract version than the pin.
	ScanRefusedContractMismatch ScanRefusalReason = "ContractMismatch"
	// ScanRefusedProviderUnavailable: no single Ready, compatible
	// registration of the pinned contract accepts new requests.
	ScanRefusedProviderUnavailable ScanRefusalReason = "ProviderUnavailable"
	// ScanRefusedNotAvailable: the registration does not allow Scan, or
	// its endpoint does not describe it.
	ScanRefusedNotAvailable ScanRefusalReason = "ScanNotAvailable"
	// ScanRefusedUnknownCheck: a listed check is not a scan-capable check
	// of the content for the pinned contract.
	ScanRefusedUnknownCheck ScanRefusalReason = "UnknownCheck"
	// ScanRefusedNoTargets: the effective scan scope is empty.
	ScanRefusedNoTargets ScanRefusalReason = "NoTargets"
	// ScanRefusedLimitExceeded: the scan input exceeds the host's or the
	// provider's negotiated bounds.
	ScanRefusedLimitExceeded ScanRefusalReason = "LimitExceeded"
)
