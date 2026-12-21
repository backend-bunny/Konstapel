package collector

import "fmt"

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
//     record parameters. It exists only inside an envelope (document
//     version 3, unchanged). Format allocation: task 1.1 of the OpenSpec
//     change enable-independent-bundle-authoring (docs/policy-bundles.md,
//     "Format versions").
//   - Payloads 1, 2 and 3 never record parameters. This build refuses one
//     that does (checkTypedParameters): a legacy version 2 document, an
//     envelope payload 2 or a payload 3. Earlier readers would refuse it
//     only by an unknown field, or (legacy version 2) read it without them.
//   - The writer writes payload 4 exactly when the capture records
//     parameters (FrozenPayloadVersion) and payload 3 otherwise, as before.
//     A capture that records parameters is never written as a version 2
//     document, which records no evaluation inputs.
//   - Released readers before this build read payloads 1 to 3 and refuse
//     payload 4 as a payload version they do not read. 0.3.0 and earlier
//     refuse every envelope. The owner allows the readers and the writer of
//     payload 4 to ship together in 0.7.0 (one-time exception); that
//     removes only the intervening release, not this versioning.
//
// Provisional shape: payload 4 is kept minimal here, the payload 3 fields
// with the recorded contribution parameters. Task 4.3 of
// enable-independent-bundle-authoring finalizes the payload 4 shape and the
// writer condition (the generic variables.params contract of tasks 2.x and
// the baseline identity of tasks 3.x) before 0.7.0. No release ships the
// intermediate shape: release-please #559 (0.7.0) stays blocked until that
// change passes its acceptance gates.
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

// HasBaselines reports whether a contribution of the capture records a
// named baseline (targeting.Contribution.Baseline, targeting contract 2).
// Like parameters, a baseline is recorded only by payload 4: payloads 1 to
// 3 never record one, and readers refuse one that does. Task 4.3 of
// enable-independent-bundle-authoring finalizes the payload 4 shape of the
// baseline identity.
func (c CaptureV2) HasBaselines() bool {
	for _, x := range c.Contributions {
		if x.Baseline != "" {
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
