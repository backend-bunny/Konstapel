# Spec Delta

## MODIFIED Requirements

### Requirement: Centrally administered profiles and bindings

Konstapel SHALL provide cluster-scoped ComplianceProfile and ComplianceBinding
resources. Profiles SHALL identify immutable bundle content, one explicit named
baseline and logical policy settings validated against bundle parameter schemas; bindings SHALL reference a profile and declare namespace scope and
Audit or Deny mode. Application exception permissions SHALL NOT grant write
access to these centrally administered resources.

#### Scenario: An administrator configures a binding

- **WHEN** an authorized administrator creates a profile and binding
- **THEN** the binding resolves to the referenced profile and pinned content
- **AND** application-team credentials cannot modify either resource through their exception role

#### Scenario: Missing or unknown baseline

- **WHEN** a profile omits the required baseline selector or names a baseline absent from its pinned bundle
- **THEN** admission or content resolution reports the invalid selection without choosing an implicit NIST or first-listed baseline

#### Scenario: Selected check has no baseline mapping

- **WHEN** a profile selects a policy check with no mapping in its chosen baseline
- **THEN** resolution rejects that selection rather than silently changing the baseline or dropping the check

#### Scenario: Content without named baselines

- **WHEN** a profile pins bundle content that declares no named baselines, such as a released format v1 bundle
- **THEN** resolution reports InvalidConfiguration for the profile and its bindings without choosing an implicit baseline
- **AND** the bindings deliver no new engine policy
