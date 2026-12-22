package collector

import (
	"encoding/json"
	"fmt"
	"regexp"
)

// Captures with policy parameters (owner decisions 2026-12-20).
//
// A delivered contribution whose source policy declares parameters records
// their canonical value (targeting.Contribution.Parameters), and a capture
// freezes its contributions. Before parameters, no contribution recorded
// one, and the released readers (0.4.0 to 0.6.0) decode a Kyverno payload 3
// strictly: they refuse a payload 3 with a recorded value only as an unknown
// field. So a capture that records parameters is a new payload version,
// never an optional field of an existing one:
//
//   - Payload 4 (CaptureV4Version) is a payload 3 (CaptureV3: the closed
//     CaptureV2 and its frozen evaluation inputs) whose contributions may
//     record parameters and named baselines. It exists only inside an
//     envelope (document version 3, unchanged). Format allocation: task 1.1 of the OpenSpec
//     change enable-independent-bundle-authoring (docs/policy-bundles.md,
//     "Format versions").
//   - Payloads 1, 2 and 3 never record parameters or baselines. This build
//     refuses one that does (checkTypedParameters): a legacy version 2 document, an
//     envelope payload 2 or a payload 3. Earlier readers would refuse it
//     only by an unknown field, or (legacy version 2) read it without them.
//   - The writer writes payload 4 exactly when the capture records
//     parameters or a baseline (FrozenPayloadVersion) and payload 3
//     otherwise, as before. Such a capture is never written as a version 2
//     document, which records no evaluation inputs.
//   - Released readers before this build read payloads 1 to 3 and refuse
//     payload 4 as a payload version they do not read. 0.3.0 and earlier
//     refuse every envelope. The owner allows the readers and the writer of
//     payload 4 to ship together in 0.7.0 (one-time exception); that
//     removes only the intervening release, not this versioning.
//
// Final shape (task 4.3 of enable-independent-bundle-authoring, after the
// generic parameter contract of tasks 2.x and the named baselines of tasks
// 3.x): payload 4 has the fields of payload 3 (CaptureV3: the closed
// CaptureV2 and its frozen evaluation inputs). Its capture records, and
// only payload 4 records:
//
//   - contributions[].parameters: the frozen parameters of each delivered
//     contribution: the canonical effective parameters under the generic
//     parameter contract (profile values with the defaults of the pinned
//     schema). The typed RegistryAuthorities parameters that unreleased
//     builds also recorded here are removed (task 6.1); no release wrote
//     them, and the error messages below keep the historical wording
//     "typed parameters" for any recorded parameters.
//   - contributions[].baseline and subjects[].baseline: the named baseline
//     of each contribution and of each of its subjects (targeting contract
//     2). The bundle digest pins what the name identifies: its profile,
//     resolved catalog, resolution record and mappings.
//
// The package beside the capture freezes the content that gives these
// values their meaning: the frozen copy (frozenVersion 2 for format v2
// content) holds the parameter schemas and the baseline closure, and
// package verification re-renders every engine policy from it
// (VerifyPackage). The capture records no second copy of schema or closure
// digests that could contradict the frozen content.
//
// checkPayload4 checks the joins inside a payload 4: a baseline is a DNS
// label, parameters are a JSON object, and a subject records the baseline
// of its contribution. The writer condition is RecordsPayload4. 0.7.0 ships
// the readers and the writer of this shape together (one-time exception);
// no release reads or writes an earlier payload 4 shape.
//
// A namespace projection of a payload 4 keeps payload 4, also when no
// contribution of the namespace records parameters: it is an extract of the
// binding's capture, with the same header.

// CaptureV4Version is the Kyverno payload of a capture with frozen
// evaluation inputs whose contributions may record policy parameters.
const CaptureV4Version = 4

// HasTypedParameters reports whether a contribution of the capture records
// policy parameters.
func (c CaptureV2) HasTypedParameters() bool {
	for _, x := range c.Contributions {
		if len(x.Parameters) > 0 {
			return true
		}
	}
	return false
}

// HasBaselines reports whether a contribution or a subject of the capture
// records a named baseline (targeting.Contribution.Baseline and
// targeting.EvidenceSubject.Baseline, targeting contract 2). Like
// parameters, a baseline is recorded only by payload 4: payloads 1 to 3
// never record one, and readers refuse one that does.
func (c CaptureV2) HasBaselines() bool {
	for _, x := range c.Contributions {
		if x.Baseline != "" {
			return true
		}
	}
	for _, s := range c.Subjects {
		if s.Baseline != "" {
			return true
		}
	}
	return false
}

// RecordsPayload4 reports whether the capture records what only payload 4
// records: policy parameters or a named baseline.
func (c CaptureV2) RecordsPayload4() bool { return c.HasTypedParameters() || c.HasBaselines() }

// FrozenPayloadVersion is the Kyverno payload that a capture with frozen
// evaluation inputs is written as: 4 when it records policy parameters or a
// named baseline (RecordsPayload4), otherwise 3.
func FrozenPayloadVersion(c CaptureV2) int {
	if c.RecordsPayload4() {
		return CaptureV4Version
	}
	return CaptureV3Version
}

// frozenInputsPayload reports whether a Kyverno payload version records frozen
// evaluation inputs (CaptureV3): payloads 3 and 4.
func frozenInputsPayload(v int) bool {
	return v == CaptureV3Version || v == CaptureV4Version
}

// checkTypedParameters refuses policy parameters and named baselines in a
// Kyverno payload before 4.
func checkTypedParameters(c CaptureV2, payload int) error {
	if payload >= CaptureV4Version {
		return nil
	}
	for _, s := range c.Subjects {
		if s.Baseline != "" {
			return fmt.Errorf("the subject of engine policy %s in namespace %s records baseline %q, which only %s payload %d records, not payload %d",
				s.EnginePolicy, s.NamespaceUID, s.Baseline, LegacyProvider, CaptureV4Version, payload)
		}
	}
	for _, x := range c.Contributions {
		if len(x.Parameters) > 0 {
			return fmt.Errorf("the contribution of policy %q (revision %s) records typed parameters, which only %s payload %d records, not payload %d",
				x.Policy, x.Revision, LegacyProvider, CaptureV4Version, payload)
		}
		if x.Baseline != "" {
			return fmt.Errorf("the contribution of policy %q (revision %s) records baseline %q, which only %s payload %d records, not payload %d",
				x.Policy, x.Revision, x.Baseline, LegacyProvider, CaptureV4Version, payload)
		}
	}
	return nil
}

// baselineName is the form of a named baseline: a DNS label, as
// ComplianceProfile.spec.baseline and the bundle descriptor require.
var baselineName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// checkPayload4 checks the joins that a Kyverno payload 4 records inside
// its capture: each recorded baseline is a DNS label, recorded parameters
// are one JSON object, and each subject records exactly the baseline of
// the contribution it belongs to (same binding UID, logical policy and
// revision), when the capture records that contribution. The revision
// covers the baseline (targeting contract 2), so one contribution never
// has two baselines.
func checkPayload4(c CaptureV2) error {
	type key struct{ binding, policy, revision string }
	recorded := map[key]string{}
	for _, x := range c.Contributions {
		if x.Baseline != "" && !baselineName.MatchString(x.Baseline) {
			return fmt.Errorf("the contribution of policy %q (revision %s) records baseline %q, which is not a DNS label", x.Policy, x.Revision, x.Baseline)
		}
		if len(x.Parameters) > 0 {
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(x.Parameters, &obj); err != nil || obj == nil {
				return fmt.Errorf("the contribution of policy %q (revision %s) records parameters that are not a JSON object", x.Policy, x.Revision)
			}
		}
		k := key{string(x.Binding.UID), x.Policy, x.Revision}
		if b, ok := recorded[k]; ok && b != x.Baseline {
			return fmt.Errorf("the contribution of policy %q (revision %s) is recorded with baselines %q and %q", x.Policy, x.Revision, b, x.Baseline)
		}
		recorded[k] = x.Baseline
	}
	for _, s := range c.Subjects {
		if s.Baseline != "" && !baselineName.MatchString(s.Baseline) {
			return fmt.Errorf("the subject of engine policy %s records baseline %q, which is not a DNS label", s.EnginePolicy, s.Baseline)
		}
		if b, ok := recorded[key{string(s.BindingUID), s.LogicalPolicy, s.Revision}]; ok && b != s.Baseline {
			return fmt.Errorf("the subject of engine policy %s in namespace %s records baseline %q, but its contribution records %q", s.EnginePolicy, s.NamespaceUID, s.Baseline, b)
		}
	}
	return nil
}
