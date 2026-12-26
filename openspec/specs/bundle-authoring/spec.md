# bundle-authoring Specification

## Purpose

Let administrators author, test and distribute policy bundles from independent repositories with installed Konstapel tools.

## Requirements

### Requirement: Independent standalone authoring

The released standalone CLI SHALL expose bundle init, validate, test, build, push, dependency-lock and profile-generation operations. Authoring SHALL work outside the Konstapel repository without Go changes or a running controller. The kubectl plugin and service images SHALL NOT expose or include authoring commands or tool executables.

#### Scenario: Independent repository

- **WHEN** an administrator uses installed release binaries in a new organization repository
- **THEN** they can complete the authoring workflow without accessing Konstapel source files, private build helpers or official release credentials

### Requirement: Scaffolding preserves author responsibility

Scaffolding SHALL create a documented project structure, policy and parameter-schema examples, fixtures and OSCAL boilerplate. It SHALL accept existing OSCAL content. Authors SHALL explicitly supply control mappings and their rationale; generated content MUST NOT invent compliance claims. Init MUST NOT overwrite existing files silently.

#### Scenario: Incomplete mapping

- **WHEN** the scaffold still contains unresolved mapping placeholders
- **THEN** validation identifies them and the bundle cannot pass the distributable-build gate

### Requirement: Explicit toolchain and offline validation

The CLI SHALL version-check required externally installed tools and report actionable missing/incompatible-tool errors. It MUST NOT silently download executables. After explicit import locking, validation, fixtures and builds SHALL operate offline with bounded execution and no cluster access.

#### Scenario: Missing Kyverno or OSCAL resolver

- **WHEN** an operation needs a tool that is absent or unsupported
- **THEN** it fails with the tool name and supported installation/version guidance without launching a download

### Requirement: Rendered fixtures gate distributable builds

Every check SHALL have at least one expected pass and one expected failure fixture. Parameterized fixtures SHALL declare their configurations. Tests SHALL exercise Konstapel-rendered policies and effective values, including rejection of invalid values. Build SHALL refuse missing, failed or stale fixture evidence. Passing local tests MUST NOT imply live admission or background reporting acceptance.

#### Scenario: Changed policy after tests

- **WHEN** a policy, schema, fixture, render contract or effective test configuration changes after a successful test
- **THEN** the old result cannot authorize a distributable build of the new inputs

### Requirement: Deterministic build and explicit OCI push

Build SHALL produce a verified self-contained OCI layout with pinned source provenance, deterministic content and an unsigned provenance predicate next to it. Push SHALL upload that verified layout without rebuilding it, return its immutable manifest digest and reject conflicting version replacement. Build and push MUST NOT sign, attest, configure cluster trust or apply a profile. Documented Cosign signing and attestation SHALL target the returned digest.

#### Scenario: Retry publication

- **WHEN** push is retried for an existing version
- **THEN** identical content is handled idempotently and different content is rejected without overwriting the existing version

### Requirement: One provenance contract with rules for each format

The bundle provenance contract SHALL stay one verification contract with explicit rules for each bundle format: official bundles keep their released rules and project builds follow the project rules. Project provenance SHALL name the source repository, the exact 40-hex commit, and the project-relative `bundle.yaml` path and digest, without the official repository layout. Build SHALL derive it only from the verified build record and fixture result and record only the tests and tools that ran.

#### Scenario: Build refuses claims that do not match

- **WHEN** the build record or fixture result of a payload names another commit, definition digest or test input than the built one, or a failed result
- **THEN** build writes no provenance and no layout

#### Scenario: Local imports belong to the source commit

- **WHEN** a document of a baseline's profile closure, such as a local import, differs from the document that the resolution record pins, or a local import has an uncommitted change
- **THEN** build writes no provenance and the verifier refuses the project provenance

### Requirement: Explicit cluster trust for project provenance

A cluster SHALL accept project provenance only when its subject is the pinned manifest digest, its signer is the key or keyless identity of the central rule, and its source repository, builder, definition digest, tests and tools match the rule and the payload. Project rules MUST NOT inherit the official GitHub release workflow identity.

#### Scenario: Attestation for another digest

- **WHEN** an external author's attestation names another manifest digest than the pinned bundle
- **THEN** verification fails and nothing is delivered

#### Scenario: Untrusted signer

- **WHEN** the proofs of a project bundle are signed by a key or identity that the rule does not name, including the official release workflow identity
- **THEN** verification fails and nothing is delivered

#### Scenario: Mismatched definition digest

- **WHEN** a trusted signer attests a `bundle.yaml` digest, path, commit, test or tool that the payload's build record and fixture result do not contain
- **THEN** verification fails and nothing is delivered

### Requirement: Generated profiles are explicit proposals

Profile generation SHALL require a bundle digest and named baseline, enumerate an explicit check selection and effective parameter values, and identify missing required values. It SHALL produce reviewable local output without applying resources. Audit/Deny mode SHALL remain a binding setting. No implicit all-checks selector SHALL expand during an upgrade.

#### Scenario: Required value is not supplied

- **WHEN** a selected check requires a value without a default
- **THEN** the generator reports that missing value rather than producing a deceptively usable profile with a fabricated registry, credential or permission

### Requirement: Independently reported live acceptance

Release acceptance SHALL exercise an externally authored bundle with mixed pass/fail results and exact expected inventory under Audit/background and Deny. Each logical check SHALL retain independent report identity. Missing sibling results MUST block acceptance instead of becoming passes. The walkthrough SHALL distinguish local fixture results from live engine limitations.

#### Scenario: The first check fails

- **WHEN** a workload fails one selected check and passes another
- **THEN** both outcomes are independently observable with complete attribution, or the release gate fails with the missing evidence explicit

### Requirement: Checks have independent policy identities

The Kyverno authoring contract SHALL represent each independently assessed check with a distinct single-validation ValidatingPolicy and stable Rule_Id/Check_Id mapping. Scaffolding SHALL follow that layout, and validation SHALL reject shapes that depend on sibling validations producing independent reports under the supported engine.

#### Scenario: Author combines independent checks in one validation array

- **WHEN** a policy attempts to supply multiple independently assessed checks through sibling validations
- **THEN** validation reports the unsupported report shape and instructs the author to split the checks rather than accepting a bundle prone to missing sibling evidence
