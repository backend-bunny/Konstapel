# Spec Delta

## ADDED Requirements

### Requirement: Bindings carry an optional scan authorization block

Each ComplianceBinding SHALL support an optional `spec.assessment.scan` block
with `mode` (`Enabled` or `Disabled`, required), `contract` as
`<name>/v<version>`, a `targets.namespaceSelector` intersected with the
binding's targets, `triggers`, `checks` and `limits`. An omitted block SHALL
mean scans are disabled, and existing bindings SHALL NOT scan after an
upgrade. `contract`, `targets` and `limits` SHALL be required when `mode` is
`Enabled`.

#### Scenario: Omit the scan block

- **WHEN** a binding has no `spec.assessment.scan`
- **THEN** its runs never scan and collect existing evidence as before

#### Scenario: Enable scans without a selector

- **WHEN** a binding sets `mode: Enabled` without a contract, selector or limits, or sets a bare contract name
- **THEN** admission rejects the binding with a field-specific explanation

### Requirement: Scan settings have bounded defaults

`triggers` SHALL be unique values from `Scheduled`, `Manual` and `Request`,
defaulting to `Scheduled`. `checks` SHALL be optional, with 1 to 64 unique
check names. `limits.timeout` SHALL default to 2h, be positive and at most
24h; `limits.minInterval` SHALL default to 24h and be at least 1h;
`limits.maxAttempts` SHALL default to 3 and be 1 to 5.

#### Scenario: Enable scans with defaults

- **WHEN** a compliance administrator enables scans with a contract, a namespace selector and empty limits
- **THEN** triggers default to `Scheduled`, timeout to 2h, minInterval to 24h and maxAttempts to 3

#### Scenario: Reject out-of-bounds settings

- **WHEN** a binding repeats a check, sets more than 64 checks, a timeout above 24h, a minInterval below 1h or maxAttempts outside 1 to 5
- **THEN** admission rejects the binding with a field-specific explanation

### Requirement: Scan blocks hold no execution configuration

The scan block SHALL NOT accept images, commands, arguments, environment,
credentials, role ARNs, service accounts, cloud accounts or regions, provider
parameters or free-form maps. Unknown fields SHALL be rejected under strict
field validation and SHALL never be stored or honored. AssessmentRequest SHALL
have no scan field.

#### Scenario: Reject execution configuration

- **WHEN** a binding's scan block carries an image, command, credential, service account, region or other unknown field
- **THEN** strict field validation rejects it and the stored binding never contains it

### Requirement: Only compliance administrators authorize scans

Only compliance administrators SHALL be able to set a binding's scan block.
Namespace users, assessment requesters, provider administrators and the
built-in namespace admin, edit and view roles SHALL NOT. Changes only to the
block SHALL NOT change enforcement revisions, engine policies or exception
eligibility.

#### Scenario: A non-compliance-administrator edits the scan block

- **WHEN** an assessment requester, provider administrator or user with the built-in namespace admin or edit role updates a binding's scan block
- **THEN** authorization denies the request

#### Scenario: Change only scan authorization

- **WHEN** an administrator changes only the scan block
- **THEN** the enforcement revision, engine policies and exceptions are unchanged

### Requirement: Runs freeze scan authorization once

When a run freezes its content, selection and inventory, Konstapel SHALL write
`status.scan` in the same step, exactly once: the authorization result and
reason, binding generation, trigger, contract, exact registration identity,
checks, limits, frozen namespace UIDs and workload identities as counts and a
digest, and the input digest. Later binding edits SHALL NOT change these
settings or widen the frozen scope.

#### Scenario: Freeze an authorized scan

- **WHEN** a scheduled run starts for a binding whose scan authorization applies
- **THEN** `status.scan` records the authorization, registration identity, contract version, checks, limits, frozen scope digest and input digest once

#### Scenario: An empty selector covers only binding targets

- **WHEN** the scan selector is `{}`
- **THEN** the frozen scan scope equals the binding's frozen target namespaces and nothing else

#### Scenario: The binding changes after freeze

- **WHEN** an administrator widens the scan selector or changes limits after a run froze
- **THEN** the run keeps its frozen settings and scope, and only later runs use the new settings

#### Scenario: Rewrite frozen scan settings

- **WHEN** any client tries to change a run's frozen scan settings
- **THEN** the API rejects the change

### Requirement: Scan progress and reservations are controller-owned

Dispatch, operation and cancellation progress SHALL be recorded in run status
separately from the frozen settings. The binding status SHALL record the scan
reservation that enforces `minInterval` across runs and replicas, and a
`ScanReady` condition. Only the controller SHALL write these fields.

#### Scenario: A user writes scan status

- **WHEN** any client other than the controller writes a run's scan status or a binding's scan reservation
- **THEN** the request is denied
