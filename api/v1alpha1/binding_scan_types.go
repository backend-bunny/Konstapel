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

	// acknowledgedUnconfirmedScan is the explicit administrative recovery
	// of a binding whose previous scan is not known to have stopped at the
	// provider (owner decision 2026-12-05): while
	// status.assessment.scanReservation.termination is Unconfirmed, the
	// binding starts no further scan. Naming that scan exactly, by the run
	// that reserved it and the provider's operation identity when one was
	// recorded, lets later scans start without the provider's
	// confirmation. It never confirms that the scan stopped, never bypasses
	// minInterval, and releases only the named reservation: a later
	// unconfirmed scan blocks again until it is named. The reservation that
	// relies on it records it.
	// +optional
	AcknowledgedUnconfirmedScan *UnconfirmedScanAcknowledgement `json:"acknowledgedUnconfirmedScan,omitempty"`
}

// UnconfirmedScanAcknowledgement names one reserved scan whose termination
// at the provider is unconfirmed, exactly as the binding's status reports
// it.
type UnconfirmedScanAcknowledgement struct {
	// runUID is the UID of the run that reserved the scan:
	// status.assessment.scanReservation.runUID.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	RunUID string `json:"runUID"`
	// operationID is the provider's operation identity of that scan:
	// status.assessment.scanReservation.termination.operationID. It must
	// be set when the status records one and omitted when it does not
	// (Start may have been sent without an answer).
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9]([A-Za-z0-9._:-]*[A-Za-z0-9])?$`
	OperationID string `json:"operationID,omitempty"`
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
// last reserved a scan start, when, that scan's deadline and, once known,
// whether it stopped at the provider. Only the controller writes it, with
// an optimistic-concurrency update, so replicas cannot both reserve. A
// reservation counts even when the scan it reserved failed, was revoked or
// timed out. A later run replaces it only after minInterval and only when
// the reserved scan's termination is Confirmed, or Unconfirmed and named by
// spec.assessment.scan.acknowledgedUnconfirmedScan (owner decision
// 2026-12-05): its deadline passing never establishes that it stopped, so
// two scans of a binding never run at once.
// +kubebuilder:validation:XValidation:rule="self.runUID != oldSelf.runUID || !has(oldSelf.termination) || (has(self.termination) && self.termination == oldSelf.termination)",message="the reserved scan's termination is recorded once"
// +kubebuilder:validation:XValidation:rule="self.runUID != oldSelf.runUID || (has(self.acknowledgedUnconfirmedScan) == has(oldSelf.acknowledgedUnconfirmedScan) && (!has(self.acknowledgedUnconfirmedScan) || self.acknowledgedUnconfirmedScan == oldSelf.acknowledgedUnconfirmedScan))",message="acknowledgedUnconfirmedScan is recorded with the reservation"
type ScanReservation struct {
	// runUID is the UID of the run holding the reservation.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	RunUID string `json:"runUID"`
	// runName is the name of the run holding the reservation. Absent on
	// reservations taken before it was recorded.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	RunName string `json:"runName,omitempty"`
	// reservedAt is when the reservation was taken.
	// +required
	ReservedAt metav1.Time `json:"reservedAt"`
	// deadline is the reserved scan's deadline (reservedAt plus the run's
	// frozen timeout, at most its maximum deadline), which Start carries.
	// Its passing does not establish that the scan stopped; only
	// termination does. Absent on reservations taken before it was
	// recorded.
	// +optional
	Deadline *metav1.Time `json:"deadline,omitempty"`
	// termination is whether the reserved scan is known to have stopped at
	// the provider, recorded once when the controller establishes it.
	// Absent while the scan or its cancellation is in progress.
	// +optional
	Termination *ScanTermination `json:"termination,omitempty"`
	// acknowledgedUnconfirmedScan is the acknowledgement this reservation
	// relied on to replace a previous reservation whose scan's termination
	// was unconfirmed: the scan it named and the binding generation that
	// carried it. Absent when the previous scan's termination was
	// confirmed.
	// +optional
	AcknowledgedUnconfirmedScan *AcknowledgedScan `json:"acknowledgedUnconfirmedScan,omitempty"`
}

// ScanTerminationState is whether a reserved scan is known to have stopped
// at the provider.
// +kubebuilder:validation:Enum=Confirmed;Unconfirmed
type ScanTerminationState string

const (
	// ScanTerminationConfirmed: no Start was sent, or the provider reported
	// a terminal state for the operation.
	ScanTerminationConfirmed ScanTerminationState = "Confirmed"
	// ScanTerminationUnconfirmed: Start was or may have been sent, and the
	// provider did not confirm that the operation stopped. The binding
	// starts no further scan until an acknowledgement names it.
	ScanTerminationUnconfirmed ScanTerminationState = "Unconfirmed"
)

// Scan termination reasons (status.assessment.scanReservation.termination)
// besides the run's Unconfirmed cancellation reasons.
const (
	// ScanTerminationNotDispatched: the run never sent Start.
	ScanTerminationNotDispatched = "NotDispatched"
	// ScanTerminationProviderTerminal: the provider reported the operation
	// succeeded, failed or cancelled while the run followed it.
	ScanTerminationProviderTerminal = "ProviderTerminal"
	// ScanTerminationCancelConfirmed: the run's cancellation is Confirmed.
	ScanTerminationCancelConfirmed = "CancelConfirmed"
	// ScanTerminationNotFollowed: the run closed without following its
	// operation (a run of a controller that did not poll scans).
	ScanTerminationNotFollowed = "NotFollowed"
	// ScanTerminationRunDeleted: the run was deleted before its scan's
	// termination was established.
	ScanTerminationRunDeleted = "RunDeleted"
)

// ScanTermination records whether a reserved scan stopped at the provider
// (owner decision 2026-12-05). An Unconfirmed one keeps the run's
// cancellation reason (AttemptsExhausted, Uncertain, NotFound, Unreachable
// or NoOperation), NotFollowed or RunDeleted.
// +kubebuilder:validation:XValidation:rule="(self.state == 'Confirmed') == (self.reason in ['NotDispatched', 'ProviderTerminal', 'CancelConfirmed'])",message="a Confirmed termination is NotDispatched, ProviderTerminal or CancelConfirmed; an Unconfirmed one has another reason"
type ScanTermination struct {
	// +required
	State ScanTerminationState `json:"state"`
	// reason is how the state was established.
	// +required
	// +kubebuilder:validation:Enum=NotDispatched;ProviderTerminal;CancelConfirmed;AttemptsExhausted;Uncertain;NotFound;Unreachable;NoOperation;NotFollowed;RunDeleted
	Reason string `json:"reason"`
	// operationID is the provider's operation identity the run recorded,
	// when it recorded one: what an acknowledgement names. Like the run's
	// status.scan.operation, it is a deliberate exception to keeping
	// provider identifiers out of status: bindings are readable only by
	// compliance administrators and viewers.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9]([A-Za-z0-9._:-]*[A-Za-z0-9])?$`
	OperationID string `json:"operationID,omitempty"`
	// observedAt is when the controller recorded it.
	// +required
	ObservedAt metav1.Time `json:"observedAt"`
}

// AcknowledgedScan is an acknowledgement a reservation relied on: the
// unconfirmed scan it named and the binding generation that carried it.
type AcknowledgedScan struct {
	// runUID is the run that reserved the acknowledged scan.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	RunUID string `json:"runUID"`
	// operationID is the acknowledged scan's operation identity, when one
	// was recorded.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9]([A-Za-z0-9._:-]*[A-Za-z0-9])?$`
	OperationID string `json:"operationID,omitempty"`
	// bindingGeneration is the binding generation whose spec carried the
	// acknowledgement.
	// +required
	// +kubebuilder:validation:Minimum=1
	BindingGeneration int64 `json:"bindingGeneration"`
}

// ConditionScanReady is a ComplianceBinding condition. It is False, with a
// ScanRefusalReason, when the binding's enabled scan authorization cannot
// currently be honored, and with ReasonPreviousScanUnterminated while the
// binding's previous scan is not known to have stopped and no
// acknowledgement names it. Admission cannot see registrations, so only the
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
