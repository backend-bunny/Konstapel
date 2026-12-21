package targeting

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"k8s.io/apimachinery/pkg/types"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

// EnforcementInput is everything that changes enforcement semantics for one
// contribution. Namespace membership is deliberately absent. A selector match
// change does not change the revision, and evidence records the observed
// namespace UIDs instead.
type EnforcementInput struct {
	Cluster    string
	BindingUID types.UID
	// BindingEpoch is the single binding-side change counter. It is the
	// binding's metadata.generation today. add-continuous-assessments replaces
	// it with an admission-maintained enforcement epoch, so reporting-only edits
	// do not rotate policies or invalidate exceptions. Callers set this field;
	// nothing else in the revision reads the binding generation.
	BindingEpoch      int64
	ProfileUID        types.UID
	ProfileGeneration int64
	Policy            string
	BundleDigest      string
	// Baseline is Contribution.Baseline (contract version 2): the named
	// baseline that the profile selects, or empty for content without
	// named baselines. A baseline edit also advances ProfileGeneration;
	// Baseline makes the revision a function of the selection itself, so
	// it can never stay the same for another baseline.
	Baseline            string
	ConfigurationDigest string
	Mode                v1alpha1.EnforcementMode
	NamespaceSelector   v1alpha1.NamespaceSelector
}

// EnforcementRevision returns the configuration revision for a contribution.
// It is the only place the revision is calculated. Engine policy names and
// exception acceptances bind to it, so a change to any input, including a
// rollback to earlier spec values (which advances the epoch or generation),
// yields a new revision.
func EnforcementRevision(in EnforcementInput) string {
	return digest(struct {
		V int              `json:"v"`
		I EnforcementInput `json:"i"`
	}{ContractVersion, in})
}

// CheckRevisionVersion versions CheckRevision and CheckInput. It is separate
// from ContractVersion, which EnforcementRevision hashes, so changing the
// reporting-only algorithm can never rotate a delivered engine policy name or
// exception acceptance.
const CheckRevisionVersion = 1

// CheckInput is everything that changes the semantics of one reporting-only
// check contribution (add-trivy-vulnerability-assessment Decision 1): the
// provider evaluation contract and evaluator version, the bundle and its
// mappings (name and digest), the logical check and its kind, and its
// parameters and exception settings (ConfigurationDigest). It reads no engine
// resource, policy name, readiness or delivery state.
//
// Edits follow the existing epoch rules. BindingEpoch is BindingEpoch(b): the
// admission-maintained enforcementEpoch, which advances only when profileRef,
// namespaceSelector or mode change, so assessment timing settings
// (spec.assessment) never reach the revision. ProfileGeneration advances with
// every profile edit, so restoring earlier parameters is a new revision, never
// the earlier one. Mode and the selector are absent: a reporting-only check
// is Audit by selection, and both are already behind the epoch. Namespace
// membership is absent, as in EnforcementInput.
type CheckInput struct {
	Cluster           string
	BindingUID        types.UID
	BindingEpoch      int64
	ProfileUID        types.UID
	ProfileGeneration int64
	Provider          string
	EvaluatorVersion  int
	Kind              string
	Policy            string
	BundleName        string
	BundleDigest      string
	// Baseline is Contribution.Baseline. It is omitted when empty, so the
	// CheckRevision of content without named baselines is the same as
	// before the field existed and CheckRevisionVersion stays 1: no
	// earlier input encodes like an input with a baseline.
	Baseline            string `json:",omitempty"`
	ConfigurationDigest string
}

// CheckRevision returns the assessment-check revision of a reporting-only
// contribution. It is domain-separated from EnforcementRevision, so a check
// revision never equals an enforcement revision, and it invents no engine
// policy or enforcement epoch.
func CheckRevision(in CheckInput) string {
	return digest(struct {
		V    int        `json:"v"`
		Type string     `json:"type"`
		I    CheckInput `json:"i"`
	}{CheckRevisionVersion, "reporting-check", in})
}

// CanonicalParameters returns a profile policy's parameters in canonical JSON,
// or nil when it sets none (nil, null or {}, as HasParameters).
func CanonicalParameters(p v1alpha1.ProfilePolicy) (json.RawMessage, error) {
	if !hasParameters(p) {
		return nil, nil
	}
	var v any
	if err := json.Unmarshal(p.Parameters.Raw, &v); err != nil {
		return nil, fmt.Errorf("policy %s: parameters: %w", p.Name, err)
	}
	if m, ok := v.(map[string]any); v == nil || ok && len(m) == 0 {
		return nil, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("policy %s: parameters: %w", p.Name, err)
	}
	return b, nil
}

// ConfigurationDigest covers a profile policy's parameters and exception
// settings. Parameter JSON is canonicalised, so key order does not matter.
func ConfigurationDigest(p v1alpha1.ProfilePolicy) (string, error) {
	var params any
	if p.Parameters != nil && len(p.Parameters.Raw) > 0 {
		if err := json.Unmarshal(p.Parameters.Raw, &params); err != nil {
			return "", fmt.Errorf("policy %s: parameters: %w", p.Name, err)
		}
	}
	ex := p.Exceptions
	if ex.Eligibility == "" {
		ex.Eligibility = v1alpha1.ExceptionsForbidden
	}
	return digest(struct {
		Parameters any                        `json:"parameters"`
		Exceptions v1alpha1.ExceptionSettings `json:"exceptions"`
	}{params, ex}), nil
}

// EffectiveConfigurationDigest is the ConfigurationDigest of a policy with a
// parameter schema under the generic parameter contract: it covers the
// contract (the schema and defaulting semantics), the canonical effective
// parameters (EffectiveParameters) and the normalized exception settings.
// The effective value, not the profile's spelling of it, is the
// configuration: a profile that writes out a default has the same digest as
// one that omits it, and a changed default of newly pinned content changes
// it. The digest is domain-separated from ConfigurationDigest.
func EffectiveConfigurationDigest(contract string, effective json.RawMessage, ex v1alpha1.ExceptionSettings) string {
	if ex.Eligibility == "" {
		ex.Eligibility = v1alpha1.ExceptionsForbidden
	}
	return digest(struct {
		Type       string                     `json:"type"`
		Contract   string                     `json:"parameterContract"`
		Parameters json.RawMessage            `json:"effectiveParameters"`
		Exceptions v1alpha1.ExceptionSettings `json:"exceptions"`
	}{"effective-configuration", contract, effective, ex})
}

// digest hashes the JSON encoding. encoding/json sorts map keys, so the
// encoding of decoded JSON values and fixed structs is canonical.
func digest(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		// Only json.Marshal of the fixed types above reaches here; failure is a bug.
		panic(fmt.Sprintf("targeting: digest: %v", err))
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}
