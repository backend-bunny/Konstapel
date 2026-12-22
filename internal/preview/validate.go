package preview

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

// fieldProblem is one invalid field of a spec.
type fieldProblem struct {
	Field   string
	Message string
}

// Default values of the API server, mirrored from the CRD schema. The
// crd-conformance test checks them against the generated CRDs.
const (
	defaultInterval          = "24h"
	defaultMaxEvidenceAge    = "2h"
	defaultCollectionTimeout = "5m"
	defaultRetention         = "2160h"
	defaultScanTrigger       = v1alpha1.TriggerScheduled
	defaultScanTimeout       = "2h"
	defaultScanMinInterval   = "24h"
	defaultScanMaxAttempts   = int32(3)
)

// DefaultProfile applies the API server defaults to a profile in place:
// exception eligibility defaults to Forbidden.
func DefaultProfile(p *v1alpha1.ComplianceProfile) {
	for i := range p.Spec.Policies {
		pol := &p.Spec.Policies[i]
		if pol.Exceptions.Eligibility == "" {
			pol.Exceptions.Eligibility = v1alpha1.ExceptionsForbidden
		}
		// An explicit JSON null is pruned by the API server: same as omitted.
		if pol.Parameters != nil && isNullJSON(pol.Parameters.Raw) {
			pol.Parameters = nil
		}
	}
}

// DefaultBinding applies the API server defaults to a binding in place: the
// assessment settings. It leaves enforcementEpoch alone; whether an epoch is
// authoritative is the caller's decision (proposed input clears it).
func DefaultBinding(b *v1alpha1.ComplianceBinding) {
	if b.Spec.Assessment == nil {
		b.Spec.Assessment = &v1alpha1.BindingAssessment{}
	}
	a := b.Spec.Assessment
	def := func(d *v1alpha1.Duration, v string) {
		if *d == "" {
			*d = v1alpha1.Duration(v)
		}
	}
	def(&a.Interval, defaultInterval)
	def(&a.MaxEvidenceAge, defaultMaxEvidenceAge)
	def(&a.CollectionTimeout, defaultCollectionTimeout)
	def(&a.Retention, defaultRetention)
	if sc := a.Scan; sc != nil {
		if sc.Triggers == nil {
			sc.Triggers = []v1alpha1.TriggerType{defaultScanTrigger}
		}
		if l := sc.Limits; l != nil {
			def(&l.Timeout, defaultScanTimeout)
			def(&l.MinInterval, defaultScanMinInterval)
			if l.MaxAttempts == nil {
				n := defaultScanMaxAttempts
				l.MaxAttempts = &n
			}
		}
	}
}

func isNullJSON(raw []byte) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || string(t) == "null"
}

var (
	namePattern     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`)
	digestPattern   = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	baselinePattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	durationPattern = regexp.MustCompile(`^([0-9]+(\.[0-9]+)?(ns|us|ms|s|m|h))+$`)
	contractPattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*/v[1-9][0-9]{0,8}$`)
	// operationIDPattern is the CRD's pattern of a provider operation
	// identity.
	operationIDPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._:-]*[A-Za-z0-9])?$`)
)

// ValidateProfileSpec reports every violation of the ComplianceProfile CRD
// schema and rules for a defaulted spec, in field order. It is stricter than
// the API server only in rejecting what the server would prune.
func ValidateProfileSpec(s *v1alpha1.ComplianceProfileSpec) []fieldProblem {
	var out []fieldProblem
	bad := func(field, format string, args ...any) {
		out = append(out, fieldProblem{field, fmt.Sprintf(format, args...)})
	}
	checkName := func(field, v string) {
		switch {
		case len(v) < 1 || len(v) > 253:
			bad(field, "must be 1 to 253 characters")
		case !namePattern.MatchString(v):
			bad(field, "must match %s", namePattern)
		}
	}
	checkName("spec.bundle.name", s.Bundle.Name)
	if !digestPattern.MatchString(s.Bundle.Digest) {
		bad("spec.bundle.digest", "must be a sha256 digest (sha256:<64 lowercase hex>)")
	}
	// spec.baseline is required, as in the CRD schema. Whether the pinned
	// content declares it is decided at resolution (targeting.SelectBaseline).
	switch {
	case s.Baseline == "":
		bad("spec.baseline", "is required: name one named baseline of the pinned bundle")
	case !baselinePattern.MatchString(s.Baseline):
		bad("spec.baseline", "must be a DNS label of 1 to 63 characters (%s)", baselinePattern)
	}
	switch {
	case len(s.Policies) < 1:
		bad("spec.policies", "must list at least one policy")
	case len(s.Policies) > 256:
		bad("spec.policies", "must list at most 256 policies")
	}
	seen := map[string]bool{}
	for i, pol := range s.Policies {
		f := fmt.Sprintf("spec.policies[%d]", i)
		checkName(f+".name", pol.Name)
		if seen[pol.Name] {
			bad(f+".name", "duplicate policy %q", clip(pol.Name))
		}
		seen[pol.Name] = true
		if pol.Parameters != nil {
			if !isJSONObject(pol.Parameters.Raw) {
				bad(f+".parameters", "must be an object")
			}
		}
		ex := pol.Exceptions
		switch ex.Eligibility {
		case v1alpha1.ExceptionsForbidden:
			if ex.MaxLifetime != nil {
				bad(f+".exceptions", "SelfService requires a positive maxLifetime; Forbidden must not set maxLifetime")
			}
		case v1alpha1.ExceptionsSelfService:
			if ex.MaxLifetime == nil || ex.MaxLifetime.Duration <= 0 {
				bad(f+".exceptions", "SelfService requires a positive maxLifetime; Forbidden must not set maxLifetime")
			}
		default:
			bad(f+".exceptions.eligibility", "must be Forbidden or SelfService")
		}
	}
	return out
}

func isJSONObject(raw []byte) bool {
	t := bytes.TrimSpace(raw)
	return len(t) > 0 && t[0] == '{' && json.Valid(t)
}

// ValidateBindingSpec reports every violation of the ComplianceBinding CRD
// schema and rules for a defaulted spec. A missing namespaceSelector is an
// error: it is never read as the explicit empty selector that selects all.
func ValidateBindingSpec(s *v1alpha1.ComplianceBindingSpec) []fieldProblem {
	var out []fieldProblem
	bad := func(field, format string, args ...any) {
		out = append(out, fieldProblem{field, fmt.Sprintf(format, args...)})
	}
	if n := len(s.ProfileRef.Name); n < 1 || n > 253 {
		bad("spec.profileRef.name", "must be 1 to 253 characters")
	}
	if s.Mode != v1alpha1.ModeAudit && s.Mode != v1alpha1.ModeDeny {
		bad("spec.mode", "must be Audit or Deny; it has no default")
	}
	out = append(out, validateSelector("spec.namespaceSelector", "use {} to select every namespace", s.NamespaceSelector)...)
	if a := s.Assessment; a != nil {
		for _, d := range []struct {
			field string
			v     v1alpha1.Duration
		}{{"interval", a.Interval}, {"maxEvidenceAge", a.MaxEvidenceAge}, {"collectionTimeout", a.CollectionTimeout}, {"retention", a.Retention}} {
			if msg := checkDuration(string(d.v)); msg != "" {
				bad("spec.assessment."+d.field, "%s", msg)
			}
		}
		if r := a.DestinationRef; r != nil {
			switch {
			case len(r.Name) < 1 || len(r.Name) > 253 || !namePattern.MatchString(r.Name):
				bad("spec.assessment.destinationRef.name", "must be 1 to 253 characters matching %s", namePattern)
			}
			if len(r.UID) < 1 || len(r.UID) > 64 {
				bad("spec.assessment.destinationRef.uid", "must be 1 to 64 characters")
			}
		}
		if a.Scan != nil {
			out = append(out, validateScan(a.Scan)...)
		}
	}
	return out
}

// validateSelector checks a bounded NamespaceSelector at field.
func validateSelector(field, required string, sel *v1alpha1.NamespaceSelector) []fieldProblem {
	var out []fieldProblem
	bad := func(f, format string, args ...any) {
		out = append(out, fieldProblem{field + f, fmt.Sprintf(format, args...)})
	}
	if sel == nil {
		bad("", "is required; %s", required)
		return out
	}
	if len(sel.MatchLabels) > 64 {
		bad(".matchLabels", "must have at most 64 entries")
	}
	for k, v := range sel.MatchLabels {
		if errs := validation.IsQualifiedName(k); len(errs) > 0 {
			bad(".matchLabels", "key %q: %s", clip(k), strings.Join(errs, "; "))
		}
		if len(v) > 63 {
			bad(".matchLabels", "value of %q must be at most 63 characters", clip(k))
		} else if errs := validation.IsValidLabelValue(string(v)); len(errs) > 0 {
			bad(".matchLabels", "value of %q: %s", clip(k), strings.Join(errs, "; "))
		}
	}
	if len(sel.MatchExpressions) > 32 {
		bad(".matchExpressions", "must have at most 32 entries")
	}
	for i, r := range sel.MatchExpressions {
		f := fmt.Sprintf(".matchExpressions[%d]", i)
		if len(r.Key) > 317 {
			bad(f+".key", "must be at most 317 characters")
		} else if errs := validation.IsQualifiedName(r.Key); len(errs) > 0 {
			bad(f+".key", "%s", strings.Join(errs, "; "))
		}
		switch r.Operator {
		case metav1.LabelSelectorOpIn, metav1.LabelSelectorOpNotIn:
			if len(r.Values) == 0 {
				bad(f+".values", "In and NotIn require values")
			}
		case metav1.LabelSelectorOpExists, metav1.LabelSelectorOpDoesNotExist:
			if len(r.Values) > 0 {
				bad(f+".values", "Exists and DoesNotExist must not set values")
			}
		default:
			bad(f+".operator", "must be In, NotIn, Exists or DoesNotExist")
		}
		if len(r.Values) > 64 {
			bad(f+".values", "must have at most 64 entries")
		}
		for _, v := range r.Values {
			if len(v) > 63 {
				bad(f+".values", "values must be at most 63 characters")
			} else if errs := validation.IsValidLabelValue(v); len(errs) > 0 {
				bad(f+".values", "%s", strings.Join(errs, "; "))
			}
		}
	}
	if len(out) == 0 {
		// Final authority: the standard Kubernetes selector conversion
		// that the resolver itself uses.
		if _, err := sel.AsSelector(); err != nil {
			bad("", "%v", err)
		}
	}
	return out
}

// validateScan checks a defaulted spec.assessment.scan block
// (add-external-assessment-providers design 4B).
func validateScan(sc *v1alpha1.ScanAuthorization) []fieldProblem {
	const field = "spec.assessment.scan"
	var out []fieldProblem
	bad := func(f, format string, args ...any) {
		out = append(out, fieldProblem{field + f, fmt.Sprintf(format, args...)})
	}
	enabled := sc.Mode == v1alpha1.ScanModeEnabled
	if !enabled && sc.Mode != v1alpha1.ScanModeDisabled {
		bad(".mode", "must be Enabled or Disabled; it has no default")
	}
	switch c := string(sc.Contract); {
	case c == "" && enabled:
		bad(".contract", "is required when mode is Enabled")
	case c == "":
	case len(c) < 4 || len(c) > 74 || !contractPattern.MatchString(c):
		bad(".contract", "must be <name>/v<version>, such as example-scan/v1: a lowercase provider name and a contract version of at least 1; a bare name is not a pin")
	case strings.Index(c, "/") > 63:
		bad(".contract", "the provider name must be at most 63 characters")
	}
	switch {
	case sc.Targets != nil:
		out = append(out, validateSelector(field+".targets.namespaceSelector", "use {} for every binding target", sc.Targets.NamespaceSelector)...)
	case enabled:
		bad(".targets", "targets.namespaceSelector is required when mode is Enabled; use {} for every binding target")
	}
	if n := len(sc.Triggers); n < 1 || n > 3 {
		bad(".triggers", "must list 1 to 3 triggers")
	}
	seen := map[string]bool{}
	for i, tr := range sc.Triggers {
		switch tr {
		case v1alpha1.TriggerScheduled, v1alpha1.TriggerManual, v1alpha1.TriggerRequest:
		default:
			bad(fmt.Sprintf(".triggers[%d]", i), "must be Scheduled, Manual or Request")
		}
		if seen[string(tr)] {
			bad(fmt.Sprintf(".triggers[%d]", i), "duplicate trigger %q", clip(string(tr)))
		}
		seen[string(tr)] = true
	}
	if sc.Checks != nil && (len(sc.Checks) < 1 || len(sc.Checks) > 64) {
		bad(".checks", "must list 1 to 64 checks; omit it for every scan-capable check")
	}
	seen = map[string]bool{}
	for i, c := range sc.Checks {
		if len(c) < 1 || len(c) > 253 || !namePattern.MatchString(string(c)) {
			bad(fmt.Sprintf(".checks[%d]", i), "must be 1 to 253 characters matching %s", namePattern)
		}
		if seen[string(c)] {
			bad(fmt.Sprintf(".checks[%d]", i), "duplicate check %q", clip(string(c)))
		}
		seen[string(c)] = true
	}
	switch l := sc.Limits; {
	case l != nil:
		if msg := checkDuration(string(l.Timeout)); msg != "" {
			bad(".limits.timeout", "%s", msg)
		} else if d, _ := time.ParseDuration(string(l.Timeout)); d > 24*time.Hour {
			bad(".limits.timeout", "must be at most 24h")
		}
		if msg := checkDuration(string(l.MinInterval)); msg != "" {
			bad(".limits.minInterval", "%s", msg)
		} else if d, _ := time.ParseDuration(string(l.MinInterval)); d < time.Hour {
			bad(".limits.minInterval", "must be at least 1h")
		}
		if n := l.MaxAttempts; n == nil || *n < 1 || *n > 5 {
			bad(".limits.maxAttempts", "must be 1 to 5")
		}
	case enabled:
		bad(".limits", "limits is required when mode is Enabled; use {} for the defaults")
	}
	if a := sc.AcknowledgedUnconfirmedScan; a != nil {
		if len(a.RunUID) < 1 || len(a.RunUID) > 128 {
			bad(".acknowledgedUnconfirmedScan.runUID", "must be 1 to 128 characters: the run UID of status.assessment.scanReservation")
		}
		if id := a.OperationID; id != "" && (len(id) > 253 || !operationIDPattern.MatchString(id)) {
			bad(".acknowledgedUnconfirmedScan.operationID", "must be at most 253 characters matching %s", operationIDPattern)
		}
	}
	return out
}

func checkDuration(s string) string {
	switch {
	case len(s) < 2 || len(s) > 32:
		return "must be 2 to 32 characters, for example 24h"
	case !durationPattern.MatchString(s):
		return "must be a duration such as 24h, 90m or 2160h; days, cron expressions and signs are not supported"
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return "must be a positive duration"
	}
	return ""
}
