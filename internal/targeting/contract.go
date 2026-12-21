// Package targeting resolves ComplianceProfiles and ComplianceBindings into
// namespace-scoped policy contributions and exception eligibility.
//
// The types in this file are the shared contract. add-self-service-policy-exceptions
// consumes Eligibility and Contribution revisions. add-continuous-assessments
// consumes Contribution identities and supplies the binding enforcement epoch
// through EnforcementInput.BindingEpoch. Dependent changes may read these types,
// but must not redefine them.
package targeting

import (
	"encoding/json"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

// ContractVersion versions the serialized contract and the revision algorithm.
// EnforcementRevision hashes it, so a bump rotates every delivered engine
// policy name and exception acceptance. Contribution.Check is an optional
// field that no delivered contribution carries; it and CheckRevision are
// versioned by CheckRevisionVersion instead.
//
// Version 2 (enable-independent-bundle-authoring task 3.3, allocated by
// task 1.1) adds the selected named baseline (Contribution.Baseline,
// EnforcementInput.Baseline) and the effective parameters of the generic
// parameter contract (Contribution.Parameters, EffectiveConfigurationDigest).
// The bump renames every delivered engine policy once and ends every
// exception acceptance of a version 1 revision; the owner accepted this for
// the 0.7.0 transition.
const ContractVersion = 2

// ObjectRevision identifies one observed revision of a Kubernetes object.
type ObjectRevision struct {
	Name       string    `json:"name"`
	UID        types.UID `json:"uid"`
	Generation int64     `json:"generation"`
}

// NamespaceRef identifies a namespace instance. A recreated namespace has a new UID.
type NamespaceRef struct {
	Name string    `json:"name"`
	UID  types.UID `json:"uid"`
}

// Contribution is one binding's enforcement of one logical policy. Overlapping
// contributions are never merged: each is delivered and evaluated under its
// own configuration and mode.
type Contribution struct {
	// Cluster is the assessment-loop cluster identity ("kube-system:<uid>").
	Cluster string         `json:"cluster"`
	Binding ObjectRevision `json:"binding"`
	Profile ObjectRevision `json:"profile"`
	// Policy is the logical policy identity within the bundle.
	Policy       string `json:"policy"`
	BundleName   string `json:"bundleName"`
	BundleDigest string `json:"bundleDigest"`
	// Baseline is the named baseline that the profile selects
	// (spec.baseline) for content that declares named baselines (bundle
	// format v2); empty for content without them. The bundle digest pins
	// what the name identifies: the baseline's profile, resolved catalog,
	// resolution record and mappings. EnforcementRevision covers it.
	Baseline string `json:"baseline,omitempty"`
	// ConfigurationDigest covers the policy parameters and exception
	// settings: ConfigurationDigest of the profile policy, or for a policy
	// with a schema under the generic parameter contract
	// EffectiveConfigurationDigest of the contract and the effective
	// parameters.
	ConfigurationDigest string                     `json:"configurationDigest"`
	Mode                v1alpha1.EnforcementMode   `json:"mode"`
	NamespaceSelector   v1alpha1.NamespaceSelector `json:"namespaceSelector"`
	Exceptions          v1alpha1.ExceptionSettings `json:"exceptions"`
	// Parameters are what a delivered contribution renders: the canonical
	// typed parameters (CanonicalTypedParameters) when its source policy
	// declares typed parameters, or the canonical effective parameters
	// (EffectiveParameters: profile values with the schema defaults) when
	// its policy declares a schema under the generic parameter contract.
	// Render renders exactly these, and the rendered policy records them
	// (AnnotationParameters). Absent for every other contribution.
	// ConfigurationDigest, and through it Revision, covers them: through
	// the profile parameters they were derived from for typed parameters,
	// and directly for effective parameters.
	Parameters json.RawMessage `json:"parameters,omitempty"`
	// Revision identifies this contribution's configuration. It is the
	// EnforcementRevision of a delivered contribution, to which engine
	// policy names and exception acceptances are scoped, and the
	// CheckRevision of a reporting-only check whose selection stated its
	// evaluator (Check is then set). Neither is ever derived from engine
	// resources.
	Revision string `json:"revision"`
	// Check is the evaluation identity of a reporting-only check: set
	// exactly when Revision is its CheckRevision, and absent for every
	// delivered contribution.
	Check *ReportingCheck `json:"check,omitempty"`
}

// ReportingCheck is what a reporting-only check is evaluated with, apart
// from the content it resolved against: the provider evaluation contract,
// the check kind, and the profile parameters the selection validated
// against that kind's contract. Assessment runs freeze it (the parameters
// reach evaluation only from here, never from the current profile).
type ReportingCheck struct {
	Provider         string `json:"provider"`
	EvaluatorVersion int    `json:"evaluatorVersion"`
	// Kind is the check definition's kind ("<group>/<version>/<Kind>").
	Kind string `json:"kind"`
	// Parameters are the validated profile parameters in canonical JSON
	// (sorted keys, no insignificant whitespace); absent when the profile
	// sets none (nil, null or {}), so the evaluator's defaults apply.
	Parameters json.RawMessage `json:"parameters,omitempty"`
}

// ContributionRef identifies the contribution revision behind a decision.
type ContributionRef struct {
	Binding  ObjectRevision           `json:"binding"`
	Profile  ObjectRevision           `json:"profile"`
	Mode     v1alpha1.EnforcementMode `json:"mode"`
	Revision string                   `json:"revision"`
}

// Eligibility is the effective self-service exception eligibility for one
// logical policy in one namespace, across every applicable contribution.
type Eligibility struct {
	Namespace NamespaceRef                  `json:"namespace"`
	Policy    string                        `json:"policy"`
	Effective v1alpha1.ExceptionEligibility `json:"effective"`
	// MaxLifetime is the shortest applicable limit; set only when Effective is SelfService.
	MaxLifetime *Duration `json:"maxLifetime,omitempty"`
	// Contributors are every contribution considered, sorted by binding name then Revision.
	Contributors []ContributionRef `json:"contributors"`
	// Errors make eligibility Forbidden; unresolved configuration is not permission.
	Errors []ResolutionError `json:"errors,omitempty"`
}

// Reason values match the ComplianceBinding condition reasons.
type Reason string

const (
	ReasonProfileNotFound      Reason = v1alpha1.ReasonProfileNotFound
	ReasonContentUnavailable   Reason = v1alpha1.ReasonContentUnavailable
	ReasonUnknownPolicy        Reason = v1alpha1.ReasonUnknownPolicy
	ReasonUnsupportedScope     Reason = v1alpha1.ReasonUnsupportedScope
	ReasonInvalidSelector      Reason = v1alpha1.ReasonInvalidSelector
	ReasonInvalidConfiguration Reason = v1alpha1.ReasonInvalidConfiguration
)

// ResolutionError is an explicit, attributable failure to resolve configuration.
type ResolutionError struct {
	Reason  Reason `json:"reason"`
	Binding string `json:"binding,omitempty"`
	Profile string `json:"profile,omitempty"`
	Policy  string `json:"policy,omitempty"`
	Message string `json:"message"`
}

// BindingResult is the resolved scope of one binding. TargetCount of zero is
// a valid resolved scope and never a compliance pass.
type BindingResult struct {
	Binding       ObjectRevision    `json:"binding"`
	Targets       []NamespaceRef    `json:"targets"`
	TargetCount   int               `json:"targetCount"`
	Contributions []Contribution    `json:"contributions"`
	Errors        []ResolutionError `json:"errors,omitempty"`
	// ReportingOnly is true when provider selection accepted the binding's
	// checks as reporting-only: its contributions are never rendered or
	// delivered as engine policies. Not part of the serialized contract.
	ReportingOnly bool `json:"-"`
	// Registered is true when the selection depends on an
	// administrator-registered provider's current state. Not part of the
	// serialized contract.
	Registered bool `json:"-"`
}

// Result is the resolver output, sorted deterministically.
type Result struct {
	ContractVersion int             `json:"contractVersion"`
	Cluster         string          `json:"cluster"`
	Bindings        []BindingResult `json:"bindings"`
	Eligibility     []Eligibility   `json:"eligibility"`
}

// Duration serializes as a Go duration string, for example "168h0m0s".
type Duration struct{ time.Duration }

// MarshalText implements encoding.TextMarshaler.
func (d Duration) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(b []byte) (err error) {
	d.Duration, err = time.ParseDuration(string(b))
	return err
}
