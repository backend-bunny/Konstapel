package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// A run's scan (add-external-assessment-providers design 4D-4F). When a run
// whose binding has a spec.assessment.scan block freezes its content,
// selection and inventory, the controller writes status.scan in the same
// step: the authorization result and its settings, written once. Dispatch
// progress (the minInterval reservation, the operation identity) is
// recorded beside them and only by the controller. A binding without a
// scan block writes no status.scan: its runs never scan.

// RunScanAuthorization is whether the binding authorized the run's scan.
// +kubebuilder:validation:Enum=Authorized;NotAuthorized;Refused
type RunScanAuthorization string

const (
	// RunScanAuthorized: the binding authorizes the scan and it can be
	// honored; dispatch re-checks authorization before every Start.
	RunScanAuthorized RunScanAuthorization = "Authorized"
	// RunScanNotAuthorized: the binding does not authorize this run's scan
	// (mode Disabled, trigger not listed, or a request namespace outside
	// the scan selector). The run collects existing evidence as before,
	// with no limitation.
	RunScanNotAuthorized RunScanAuthorization = "NotAuthorized"
	// RunScanRefused: the authorization applies but cannot be honored. The
	// run collects existing evidence and records a limitation naming the
	// reason; enforcement does not change.
	RunScanRefused RunScanAuthorization = "Refused"
)

// RunScanReason is why a run's scan is not authorized or refused: a
// ScanRefusalReason, or one of the NotAuthorized reasons below.
// +kubebuilder:validation:Enum=ScanDisabled;TriggerNotAuthorized;NamespaceNotAuthorized;ContractMismatch;ProviderUnavailable;ScanNotAvailable;UnknownCheck;NoTargets;LimitExceeded
type RunScanReason string

const (
	// ScanNotAuthorizedDisabled: the binding's scan mode is Disabled.
	ScanNotAuthorizedDisabled RunScanReason = "ScanDisabled"
	// ScanNotAuthorizedTrigger: the binding does not list the run's trigger.
	ScanNotAuthorizedTrigger RunScanReason = "TriggerNotAuthorized"
	// ScanNotAuthorizedNamespace: a request run's namespace is not selected
	// by the scan selector.
	ScanNotAuthorizedNamespace RunScanReason = "NamespaceNotAuthorized"
)

// RunScanState is the dispatch progress of an authorized scan.
// +kubebuilder:validation:Enum=Pending;Dispatched;NotPerformed;Revoked;Lost;Failed;TimedOut
type RunScanState string

const (
	// RunScanPending: not dispatched yet. The controller re-checks
	// authorization, takes the binding's minInterval reservation and sends
	// Start; nextEligibleAt is set while the reservation of another run
	// holds it back.
	RunScanPending RunScanState = "Pending"
	// RunScanDispatched: Start returned an operation, recorded in
	// operation.
	RunScanDispatched RunScanState = "Dispatched"
	// RunScanNotPerformed: the scan was never dispatched: this controller's
	// scan dispatch is disabled (DispatchUnavailable, the default until
	// scan completion exists), the run's collection deadline came before
	// minInterval allowed it, or the run ended before dispatch. Existing
	// evidence is assessed under the normal freshness rules.
	RunScanNotPerformed RunScanState = "NotPerformed"
	// RunScanRevoked: the dispatch re-check found the authorization revoked
	// or the provider disabled; no further Start is sent.
	RunScanRevoked RunScanState = "Revoked"
	// RunScanLost: the staged scan input is gone (a successor without the
	// run's staging); no Start is sent.
	RunScanLost RunScanState = "Lost"
	// RunScanFailed: the provider refused Start (for example
	// OPERATION_CONFLICT) or returned an operation outside the frozen
	// bounds; no further Start is sent.
	RunScanFailed RunScanState = "Failed"
	// RunScanTimedOut: no Start was answered before the run's collection
	// deadline; no further Start is sent.
	RunScanTimedOut RunScanState = "TimedOut"
)

// Run condition types and reasons of scans.
const (
	// ConditionScanAuthorized is True when the run's scan is Authorized and
	// False, with a RunScanReason, when it is NotAuthorized or Refused.
	// Rate limiting by minInterval never sets it False.
	ConditionScanAuthorized = "ScanAuthorized"
	// ConditionScanDispatched reports an authorized scan's dispatch: True
	// once Start returned an operation, Unknown while it is pending, False
	// when it ended without one.
	ConditionScanDispatched = "ScanDispatched"

	// ReasonScanAuthorized is ScanAuthorized=True.
	ReasonScanAuthorized = "Authorized"
	// ReasonScanDispatchPending is ScanDispatched=Unknown while the
	// re-check, reservation or Start is pending.
	ReasonScanDispatchPending = "DispatchPending"
	// ReasonMinIntervalNotElapsed: the binding's previous scan reservation
	// holds the scan back (Unknown while waiting, False when the run's
	// collection deadline came first).
	ReasonMinIntervalNotElapsed = "MinIntervalNotElapsed"
	// ReasonScanDispatchUnavailable: this controller does not dispatch
	// scans. Scan dispatch is off unless the controller runs with the
	// experimental --experimental-scan-dispatch flag, because polling,
	// cancellation and result retrieval (task 4.3) are unfinished. The
	// authorization is recorded unchanged: ScanDispatched=False on a run
	// whose scan is NotPerformed, and the binding's ScanReady=False.
	ReasonScanDispatchUnavailable = "DispatchUnavailable"
	// ReasonScanDispatched is ScanDispatched=True: Start returned an
	// operation. The scan is started, never completed: its result is not
	// retrieved, and the run assesses existing evidence.
	ReasonScanDispatched = "Dispatched"
	// ReasonScanRevoked: authorization was revoked or the provider
	// disabled after the run froze.
	ReasonScanRevoked = "ScanRevoked"
	// ReasonScanLost: the staged scan input is gone.
	ReasonScanLost = "ScanLost"
	// ReasonScanTimedOut: no Start was answered before the run's collection
	// deadline.
	ReasonScanTimedOut = "ScanTimedOut"
	// ReasonScanStartFailed: the provider refused Start.
	ReasonScanStartFailed = "StartFailed"
	// ReasonScanProtocolViolation: Start returned an operation outside the
	// frozen bounds (attempts above maxAttempts, an unusable identity).
	ReasonScanProtocolViolation = "ProtocolViolation"
	// ReasonScanRunEnded: the run ended before dispatch.
	ReasonScanRunEnded = "RunEnded"

	// ReasonScanReady is the binding's ScanReady=True: its enabled scan
	// authorization can currently be honored, as far as the controller can
	// tell without contacting the provider (each run's freeze also checks
	// the endpoint's check kinds and bounds). ScanReady=False uses a
	// ScanRefusalReason, or ReasonScanDispatchUnavailable when everything
	// else is ready but this controller does not dispatch scans.
	ReasonScanReady = "Ready"
)

// FrozenScanContract is the contract a scan is pinned to.
type FrozenScanContract struct {
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]+(-[a-z0-9]+)*$`
	Name string `json:"name"`
	// +required
	// +kubebuilder:validation:Minimum=1
	Version int32 `json:"version"`
}

// FrozenScanRegistration is the exact registration a scan is frozen to.
type FrozenScanRegistration struct {
	// name is the AssessmentProvider's name.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
	// uid is the registration's UID.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	UID string `json:"uid"`
	// revision is the registration's configuration revision
	// (metadata.generation) at freeze.
	// +required
	// +kubebuilder:validation:Minimum=1
	Revision int64 `json:"revision"`
	// releaseDigest is the registered implementation.
	// +required
	// +kubebuilder:validation:Pattern=`^sha256:[0-9a-f]{64}$`
	ReleaseDigest string `json:"releaseDigest"`
	// protocolRevision is the protocol revision the host speaks to it.
	// +required
	// +kubebuilder:validation:Minimum=1
	ProtocolRevision int32 `json:"protocolRevision"`
}

// FrozenScanLimits are the binding's scan limits frozen for the run.
type FrozenScanLimits struct {
	// +required
	Timeout Duration `json:"timeout"`
	// +required
	MinInterval Duration `json:"minInterval"`
	// +required
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=5
	MaxAttempts int32 `json:"maxAttempts"`
}

// FrozenScanScope summarizes the frozen scan subjects: the namespaces and
// workloads of the scan input, whose full list is the staged input.
type FrozenScanScope struct {
	// namespaces is the number of frozen namespace subjects.
	// +required
	// +kubebuilder:validation:Minimum=0
	Namespaces int32 `json:"namespaces"`
	// workloads is the number of frozen workload subjects.
	// +required
	// +kubebuilder:validation:Minimum=0
	Workloads int32 `json:"workloads"`
	// sha256 is the lowercase hex SHA-256 of the RFC 8785 serialization of
	// the scan input's subjects member.
	// +required
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	SHA256 string `json:"sha256"`
}

// ScanDispatch is a scan's minInterval reservation as the run recorded it,
// before its first Start: when the binding's reservation was taken and the
// deadline of the whole scan operation (reservedAt + limits.timeout), which
// every Start for the run's key carries.
// +kubebuilder:validation:XValidation:rule="timestamp(self.reservedAt) < timestamp(self.deadline)",message="reservedAt must be before deadline"
type ScanDispatch struct {
	// +required
	ReservedAt metav1.Time `json:"reservedAt"`
	// +required
	Deadline metav1.Time `json:"deadline"`
}

// ScanOperationReference is the provider's operation identity, recorded as
// soon as Start returns so a successor can Get and Cancel it. It is never
// copied into diagnostics or namespace packages; a platform package's
// informational scan disposition records it.
type ScanOperationReference struct {
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9]([A-Za-z0-9._:-]*[A-Za-z0-9])?$`
	ID string `json:"id"`
}

// RunScanStatus is a run's scan. Its settings (authorization through
// inputDigest) are written once, when the run freezes; dispatch and
// operation are written once each; state and nextEligibleAt report
// progress. Only the controller writes it.
// +kubebuilder:validation:XValidation:rule="self.authorization == oldSelf.authorization && self.bindingGeneration == oldSelf.bindingGeneration && self.trigger == oldSelf.trigger",message="the frozen scan settings are written once"
// +kubebuilder:validation:XValidation:rule="has(self.reason) == has(oldSelf.reason) && (!has(self.reason) || self.reason == oldSelf.reason)",message="the frozen scan settings are written once"
// +kubebuilder:validation:XValidation:rule="has(self.contract) == has(oldSelf.contract) && (!has(self.contract) || self.contract == oldSelf.contract) && has(self.registration) == has(oldSelf.registration) && (!has(self.registration) || self.registration == oldSelf.registration)",message="the frozen scan settings are written once"
// +kubebuilder:validation:XValidation:rule="has(self.checks) == has(oldSelf.checks) && (!has(self.checks) || self.checks == oldSelf.checks) && has(self.limits) == has(oldSelf.limits) && (!has(self.limits) || self.limits == oldSelf.limits)",message="the frozen scan settings are written once"
// +kubebuilder:validation:XValidation:rule="has(self.scope) == has(oldSelf.scope) && (!has(self.scope) || self.scope == oldSelf.scope) && has(self.inputDigest) == has(oldSelf.inputDigest) && (!has(self.inputDigest) || self.inputDigest == oldSelf.inputDigest)",message="the frozen scan settings are written once"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.dispatch) || (has(self.dispatch) && self.dispatch == oldSelf.dispatch)",message="status.scan.dispatch is written once"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.operation) || (has(self.operation) && self.operation == oldSelf.operation)",message="status.scan.operation is written once"
// +kubebuilder:validation:XValidation:rule="self.authorization == 'Authorized' ? !has(self.reason) && has(self.contract) && has(self.registration) && has(self.checks) && has(self.limits) && has(self.scope) && has(self.inputDigest) : has(self.reason) && !has(self.state) && !has(self.dispatch)",message="an Authorized scan has its frozen settings and no reason; any other has a reason and no dispatch"
// +kubebuilder:validation:XValidation:rule="!has(self.operation) || has(self.dispatch)",message="an operation is recorded only after dispatch"
type RunScanStatus struct {
	// authorization is the frozen authorization result.
	// +required
	Authorization RunScanAuthorization `json:"authorization"`
	// reason is why the scan is NotAuthorized or Refused.
	// +optional
	Reason RunScanReason `json:"reason,omitempty"`
	// bindingGeneration is the binding generation the authorization was
	// read from.
	// +required
	// +kubebuilder:validation:Minimum=0
	BindingGeneration int64 `json:"bindingGeneration"`
	// trigger is the run's trigger.
	// +required
	Trigger TriggerType `json:"trigger"`
	// contract is the binding's contract pin.
	// +optional
	Contract *FrozenScanContract `json:"contract,omitempty"`
	// registration is the exact registration the pin resolved to.
	// +optional
	Registration *FrozenScanRegistration `json:"registration,omitempty"`
	// checks are the frozen scan checks, sorted.
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MaxLength=253
	Checks []string `json:"checks,omitempty"`
	// limits are the binding's limits, frozen.
	// +optional
	Limits *FrozenScanLimits `json:"limits,omitempty"`
	// scope summarizes the frozen namespace and workload subjects.
	// +optional
	Scope *FrozenScanScope `json:"scope,omitempty"`
	// inputDigest is "sha256:" and the lowercase hex SHA-256 of the
	// canonical scan input (version 1), the ScanKey's input digest.
	// +optional
	// +kubebuilder:validation:Pattern=`^sha256:[0-9a-f]{64}$`
	InputDigest string `json:"inputDigest,omitempty"`

	// state is the dispatch progress of an Authorized scan.
	// +optional
	State RunScanState `json:"state,omitempty"`
	// nextEligibleAt is when the binding's minInterval reservation allows
	// this run's scan, while it waits for it.
	// +optional
	NextEligibleAt *metav1.Time `json:"nextEligibleAt,omitempty"`
	// dispatch is the reservation the run holds, recorded once before its
	// first Start.
	// +optional
	Dispatch *ScanDispatch `json:"dispatch,omitempty"`
	// operation is the provider's operation identity, recorded once when
	// Start returns.
	// +optional
	Operation *ScanOperationReference `json:"operation,omitempty"`
}
