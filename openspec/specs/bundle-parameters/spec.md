# bundle-parameters Specification

## Purpose

Let bundles declare reusable parameter contracts without adding policy-specific controller code, while preserving rendering and evidence identity.

## Requirements

### Requirement: Bounded declarative parameter schemas

Bundles SHALL declare a versioned supported JSON Schema subset for object-rooted parameters, including nested objects, homogeneous arrays, strings, booleans and integers. Schemas SHALL specify properties and support enums, patterns, ranges and collection bounds. Unknown properties, nulls, duplicate keys, unsupported schema constructs and limit violations SHALL be rejected explicitly. Remote schema resolution SHALL be prohibited.

#### Scenario: Structured label requirements

- **WHEN** a schema declares an array of objects containing a label key and a list of allowed values
- **THEN** a profile can supply that structure without controller changes, and invalid nested values produce path-specific errors

#### Scenario: Hostile or unsupported schema

- **WHEN** a schema uses recursive references, remote references or excessive nesting
- **THEN** bundle validation fails rather than fetching content, ignoring constraints or exhausting runtime resources

### Requirement: Defaults fill absence without replacing values

Declared defaults SHALL be applied deterministically to missing properties before validation. Explicit arrays SHALL replace defaults without merging or appending. Explicit false, zero and empty collections SHALL be validated as supplied. Null SHALL be rejected. Defaults SHALL come only from the pinned bundle; missing required properties without defaults SHALL fail.

#### Scenario: Nested default

- **WHEN** a supplied settings object omits minimumReplicas but supplies allowedTeams, and the schema defaults both
- **THEN** minimumReplicas receives its default and allowedTeams retains only the supplied entries

#### Scenario: Invalid default

- **WHEN** a declared default violates its schema or exceeds the effective-value budget
- **THEN** bundle validation rejects the declaration before a profile can use it

### Requirement: Generic values retain their meaning

Canonical parameter encoding SHALL preserve array order, duplicates and scalar values while making object-key ordering deterministic. Uniqueness SHALL be enforced only when declared, by rejection rather than silent deduplication. Generic processing MUST NOT apply registry-specific alias or case normalization.

#### Scenario: Ordered arrays

- **WHEN** an administrator reorders an array
- **THEN** its effective encoding changes and is considered by revision calculation; duplicates remain unless schema validation rejects them

### Requirement: Parameters enter policies as data

The shared renderer SHALL expose the effective parameter object as variables.params in Kyverno ValidatingPolicy CEL. It MUST NOT interpret supplied values as CEL or template source, substitute arbitrary YAML, or permit parameters to override namespace targeting, enforcement mode, ownership or provenance. Unsupported policy kinds SHALL fail validation.

#### Scenario: Expression-like string

- **WHEN** a parameter contains quotes or text resembling CEL syntax
- **THEN** it is rendered as a literal value or rejected by its schema, never executed as parameter-supplied code

### Requirement: Effective values are shared and frozen

Validation, profile generation, preview, rendering, drift checks and evidence production SHALL use the same versioned defaulting and canonicalization contract. Evidence SHALL freeze effective values and schema/content identity. Offline replay SHALL use that frozen contract and reject inconsistent values without consulting current defaults or cluster configuration.

#### Scenario: Bundle defaults change

- **WHEN** a new bundle revision changes a default
- **THEN** existing digest-pinned profiles and retained packages keep their prior effective values, and adoption of the new bundle is explicit and visible in preview

### Requirement: OSCAL parameters are separate

OSCAL control parameter values SHALL remain distinct from executable policy parameters. V1 SHALL NOT infer or execute a binding between them. Authoring documentation SHALL require an explanation of relevant relationships without claiming that matching names establish equivalence.

#### Scenario: Same parameter name in both models

- **WHEN** an OSCAL profile parameter and a policy parameter have the same name
- **THEN** neither silently overrides the other or changes enforcement without an explicit policy-parameter edit
