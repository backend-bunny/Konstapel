## Purpose

Assess and enforce approved image registry origins and immutable image references as distinct workload configuration requirements without claiming image authenticity or vulnerability safety.

## ADDED Requirements

### Requirement: Explicit approved registry configuration

The approved-registry check SHALL require a nonempty administrator-supplied
allowlist. Missing, empty or malformed configuration SHALL fail resolution with
an actionable error. Registry matching SHALL compare normalized registry
identities, including explicit ports, rather than unsafe string prefixes.
Examples SHALL NOT become enabled defaults.

#### Scenario: Missing configuration

- **WHEN** a profile selects the registry check without a valid allowlist
- **THEN** the binding reports invalid configuration rather than silently allowing all registries
- **AND** selecting only the digest check requires no registry allowlist

#### Scenario: Deceptive registry and implicit default

- **WHEN** images use an allowed registry, a lookalike hostname, or an unqualified reference
- **THEN** only exact allowed normalized registry identities pass
- **AND** an unqualified reference resolves to the documented default registry, which must itself be explicitly allowed

### Requirement: Independent immutable reference requirement

The digest check SHALL require a syntactically valid supported OCI digest in
each selected container image reference, independent of registry approval.
Tag-only references SHALL fail, including version tags other than latest.
A valid tag-plus-digest reference SHALL satisfy digest pinning. The check SHALL
NOT claim that the digest exists, is signed or identifies safe software.

#### Scenario: Registry and digest results differ

- **WHEN** an image comes from an approved registry but has only a tag
- **THEN** registry approval passes and digest pinning fails with separate attributable outcomes
- **AND** a digest-pinned image from an unapproved registry yields the reverse results

### Requirement: Safe parameters and complete container scope

Registry parameters SHALL be schema-validated, rendered as data, included in
revision identity and retained for replay. Parameter changes SHALL not reuse
old exception revisions. Checks SHALL follow the binding scope, Audit/Deny and
supported Pod/template/container coverage without hidden namespace exclusions
or credentials/network access during evaluation.

#### Scenario: Change the registry allowlist

- **WHEN** an administrator changes allowed registries
- **THEN** the semantic policy revision changes and retained assessments preserve their original parameters
- **AND** quotes, malformed authorities and expression-like input cannot inject executable policy expressions

#### Scenario: An init or ephemeral container violates the check

- **WHEN** an applicable init or ephemeral container uses an unapproved registry or tag-only reference
- **THEN** its selected check reports the violation and Deny rejects applicable admission requests
- **AND** Audit admits otherwise-valid requests and retains background evidence for existing subjects

### Requirement: Image references are checked on Windows Pods

An image reference does not depend on the operating system, so both
image-source checks SHALL apply to explicit Windows Pods as to Linux Pods
(owner decision 2026-12-20). Tests of Windows Pod manifests SHALL NOT be
described as Windows-node runtime validation. Host-isolation scope is not
changed by this requirement.

#### Scenario: A Windows Pod uses an unapproved registry or a tag-only reference

- **WHEN** a Pod or Pod template that declares `spec.os.name: windows` has a container with an unapproved registry or a tag-only reference
- **THEN** the selected check reports the violation for that subject exactly as for a Linux Pod, and Deny rejects the applicable admission request
- **AND** a Windows Pod with approved, digest-pinned images passes both checks, and the evidence describes manifest evaluation, not Windows-node runtime validation

### Requirement: Independent producer outcomes are a release gate

Each logical registry or digest check SHALL use a separate single-validation
policy. Live tests SHALL prove both-pass, each mixed outcome and both-fail
results on stable subjects. Absent sibling results SHALL NOT be inferred as
passes or removed from the inventory. A bundle that reproduces issue #362's
unreported-sibling gap SHALL NOT be published.

#### Scenario: One image-source check fails

- **WHEN** exactly one selected image-source check fails
- **THEN** the passing and failing checks both have explicit attributable background outcomes
- **AND** retained OSCAL evidence and replay preserve both results and their exact applied content
