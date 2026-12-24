package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// EnforcementMode is the admission behaviour of a binding's contributions.
// +kubebuilder:validation:Enum=Audit;Deny
type EnforcementMode string

const (
	// ModeAudit reports violations without rejecting admission.
	ModeAudit EnforcementMode = "Audit"
	// ModeDeny rejects admission of violating resources.
	ModeDeny EnforcementMode = "Deny"
)

// Condition types and reasons reported on ComplianceBinding status.
const (
	// ConditionResolved is True when the profile, content, and selector resolved.
	ConditionResolved = "Resolved"
	// ConditionEngineReady is True when every owned engine policy is ready at
	// the current configuration revision. It never asserts workload compliance.
	ConditionEngineReady = "EngineReady"
	// ConditionProviderReady reports the evidence-source availability of the
	// in-tree reporting-only provider a binding uses (its descriptor's
	// declared APIs, shapes and read access): True when usable, False with
	// the failed prerequisite otherwise. It is absent for a binding that
	// does not use such a provider, and it never asserts scan coverage,
	// evidence freshness or compliance.
	ConditionProviderReady = "ProviderReady"

	ReasonProfileNotFound      = "ProfileNotFound"
	ReasonContentUnavailable   = "ContentUnavailable"
	ReasonUnknownPolicy        = "UnknownPolicy"
	ReasonUnsupportedScope     = "UnsupportedScope"
	ReasonInvalidSelector      = "InvalidSelector"
	ReasonInvalidConfiguration = "InvalidConfiguration"
	ReasonOwnershipConflict    = "OwnershipConflict"
	ReasonStaleRevision        = "StaleRevision"
	ReasonReplacementPending   = "ReplacementPending"
	ReasonResolutionSucceeded  = "Resolved"
)

// ProfileReference names a cluster-scoped ComplianceProfile.
type ProfileReference struct {
	// name of the ComplianceProfile.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
}

// ComplianceBindingSpec applies a profile to selected namespaces in one mode.
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.enforcementEpoch) || (has(self.enforcementEpoch) && ((self.profileRef == oldSelf.profileRef && self.namespaceSelector == oldSelf.namespaceSelector && self.mode == oldSelf.mode) ? self.enforcementEpoch == oldSelf.enforcementEpoch : self.enforcementEpoch == oldSelf.enforcementEpoch + 1))",message="enforcementEpoch is maintained by admission: unchanged for reporting-only edits and incremented by one when profileRef, namespaceSelector or mode change"
type ComplianceBindingSpec struct {
	// profileRef references the profile whose policies this binding contributes.
	// +required
	ProfileRef ProfileReference `json:"profileRef"`

	// namespaceSelector selects Namespaces by their labels with standard
	// Kubernetes LabelSelector semantics. It is required; an explicit empty
	// selector ({}) selects every namespace.
	// +required
	NamespaceSelector *NamespaceSelector `json:"namespaceSelector"`

	// mode is Audit or Deny. It has no default.
	// +required
	Mode EnforcementMode `json:"mode"`

	// assessment configures continuous assessment. Omitted settings default;
	// changing them is a reporting-only edit.
	// +optional
	// +kubebuilder:default={}
	Assessment *BindingAssessment `json:"assessment,omitempty"`

	// enforcementEpoch identifies the enforcement configuration. The
	// konstapel-binding-enforcement-epoch admission policy maintains it; user
	// values are overwritten. It changes only when profileRef,
	// namespaceSelector or mode change, so reporting-only edits keep engine
	// policy identities and accepted exceptions.
	// +optional
	// +kubebuilder:validation:Minimum=1
	EnforcementEpoch int64 `json:"enforcementEpoch,omitempty"`
}

// ResolvedProfile records the profile revision a binding last resolved.
type ResolvedProfile struct {
	Name       string    `json:"name"`
	UID        types.UID `json:"uid"`
	Generation int64     `json:"generation"`
	// bundleDigest is the pinned content digest of that profile revision.
	BundleDigest string `json:"bundleDigest"`
	// baseline is the named baseline that profile revision selects
	// (spec.baseline); empty for content without named baselines. It is
	// controller-observed state, not configuration. Supporting evidence
	// associations are validated against this baseline's qualified identity
	// (bundleDigest, baseline and its resolved catalog digest); a missing or
	// stale value keeps them Pending.
	// +optional
	Baseline string `json:"baseline,omitempty"`
}

// ComplianceBindingStatus reports resolution and engine readiness separately.
// It does not report assessment outcomes.
type ComplianceBindingStatus struct {
	// observedGeneration is the binding generation last processed.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// profile is the profile revision last resolved.
	// +optional
	Profile *ResolvedProfile `json:"profile,omitempty"`

	// configurationRevision identifies the resolved enforcement configuration.
	// +optional
	// +kubebuilder:validation:MaxLength=128
	ConfigurationRevision string `json:"configurationRevision,omitempty"`

	// targetCount is the number of matched namespaces. Absent means unknown;
	// zero is a valid resolved scope and never implies a compliance pass.
	// +optional
	TargetCount *int32 `json:"targetCount,omitempty"`

	// conditions report Resolved and EngineReady separately.
	// +optional
	// +listType=map
	// +listMapKey=type
	// +kubebuilder:validation:MaxItems=16
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// assessment is owned by the assessment controller; see
	// BindingAssessmentStatus. The targeting controller carries it forward.
	// +optional
	Assessment *BindingAssessmentStatus `json:"assessment,omitempty"`
}

// ComplianceBinding applies a ComplianceProfile to namespaces in Audit or Deny mode.
// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster,shortName=cbinding
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Profile",type=string,JSONPath=`.spec.profileRef.name`
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.spec.mode`
// +kubebuilder:printcolumn:name="Targets",type=integer,JSONPath=`.status.targetCount`
// +kubebuilder:printcolumn:name="Resolved",type=string,JSONPath=`.status.conditions[?(@.type=="Resolved")].status`
// +kubebuilder:printcolumn:name="EngineReady",type=string,JSONPath=`.status.conditions[?(@.type=="EngineReady")].status`
type ComplianceBinding struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec ComplianceBindingSpec `json:"spec"`
	// +optional
	Status ComplianceBindingStatus `json:"status,omitzero"`
}

// ComplianceBindingList contains a list of ComplianceBinding.
// +kubebuilder:object:root=true
type ComplianceBindingList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ComplianceBinding `json:"items"`
}

func init() {
	SchemeBuilder.Register(&ComplianceBinding{}, &ComplianceBindingList{})
}
