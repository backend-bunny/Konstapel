## Purpose

Provide independently attributable Linux workload checks for direct host access, with explicit administrator scope and bounded compliance evidence.

## ADDED Requirements

### Requirement: Independent strict host isolation checks

The host-isolation bundle SHALL provide independent checks for hostNetwork,
hostPID, hostIPC, hostPath volumes and host ports. In Deny mode each selected
check SHALL reject its prohibited setting. Omitted or false host namespace
flags and omitted or zero host ports SHALL be allowed. No hostPath path or
nonzero host port SHALL be implicitly allowed.

#### Scenario: Mixed host access settings

- **WHEN** a workload enables hostPID but disables hostNetwork and hostIPC
- **THEN** the selected hostPID check fails independently of the other namespace checks
- **AND** each selected check has its own attributable report outcome

#### Scenario: Host filesystem and port access

- **WHEN** an in-scope workload declares any hostPath volume or a nonzero container hostPort
- **THEN** the respective selected check rejects it in Deny and reports the violation in Audit

### Requirement: Explicit workload scope and governance

Policies SHALL use policies.kyverno.io/v1 and follow binding namespace selection
and Audit/Deny mode without hidden namespace exclusions. They SHALL cover Pods,
supported controller templates and applicable regular, init and ephemeral
containers. Explicit Windows SHALL be out of Linux scope; omitted OS SHALL
follow the existing documented Linux policy convention, not attest node OS.

#### Scenario: Platform namespace is selected

- **WHEN** a binding selects a namespace containing a host-access platform workload
- **THEN** the selected checks apply without an automatic system-namespace bypass
- **AND** administrators must change explicit targeting or use separately supported exception governance

#### Scenario: Audit existing workloads

- **WHEN** Audit assesses pre-existing violating Linux workloads
- **THEN** admission is not blocked and background findings identify the same selected checks
- **AND** existing workloads are not deleted or rewritten

### Requirement: Evidence and release integrity

The bundle SHALL carry immutable sources, licenses, checksums and partial OSCAL
statement mappings. Missing, stale or ambiguous results SHALL remain incomplete
rather than inferred passes. New revisions SHALL use the existing independently
versioned signed OCI workflow and SHALL NOT mutate vendored or published content.

#### Scenario: Inspect and replay a mixed assessment

- **WHEN** a retained assessment contains passing, failing and missing host-isolation results
- **THEN** replay preserves each result, applied content identity and partial mapping
- **AND** shared mappings do not multiply satisfied-control credit

### Requirement: Independent producer outcomes are a release gate

Each logical host-isolation check SHALL use a separate single-validation
policy. Live tests SHALL prove explicit outcomes for all selected checks when
any sibling fails. Absent results SHALL NOT be inferred as passes or removed
from the denominator. A bundle that reproduces issue #362's sibling-reporting
gap SHALL NOT be published.

#### Scenario: One fails and the others pass

- **WHEN** each host-isolation check in turn is the sole violation on a stable subject
- **THEN** every selected check has an explicit independently attributable outcome
- **AND** all-pass and all-fail fixtures also retain the full expected inventory
