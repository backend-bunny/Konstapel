# bundle-baselines Specification

## Purpose

Support administrator-selected OSCAL baselines across frameworks with explicit mappings and self-contained, reproducible assessment evidence.

## Requirements

### Requirement: Named framework-neutral baselines

A bundle SHALL declare one or more named baselines, each identifying its OSCAL profile, resolved catalog and applicable check mappings. Administrators SHALL be able to use catalogs and profiles of any framework, for example NIST SP 800-53, CCM v4 or custom catalogs, without Go changes or NIST-specific filenames or identifiers. Exactly one baseline SHALL be selected per ComplianceProfile.

#### Scenario: Reuse policies across frameworks

- **WHEN** a bundle declares baselines of two frameworks (for example NIST and a custom catalog) with explicit mappings for a shared policy
- **THEN** separate ComplianceProfiles can select either baseline and retain distinct baseline and mapping identities

#### Scenario: No verified CCM claim

- **WHEN** documentation describes the frameworks that 0.7.0 release acceptance verified
- **THEN** it names the real NIST catalog and the custom catalog that acceptance used
- **AND** it claims no verified CCM support until real CCM content is validated (follow-up #818)

### Requirement: Pinned offline import closure

External OSCAL dependencies SHALL be fetched only through an explicit authoring operation that records their source and digest and stores local bytes. Updates SHALL require explicit refresh. Builds SHALL use the locked closure offline, reject missing or changed bytes, and include every required imported document. Locally authored inputs SHALL not require network access.

#### Scenario: Upstream content changes

- **WHEN** an upstream URL changes after dependencies are locked
- **THEN** an ordinary build uses the pinned bytes or fails if unavailable, without silently adopting the upstream change

### Requirement: Build-time OSCAL profile resolution

The authoring toolchain SHALL resolve profiles deterministically at build time, including catalog/profile imports, control selection, merge and tailoring within its documented support. Packages SHALL retain source documents, resolved catalogs and resolver identity. Unresolved references, cycles and ambiguous control identities SHALL fail. Runtime reconciliation SHALL consume verified resolved content without remote imports or resolver execution.

#### Scenario: Mixed source catalogs

- **WHEN** an organization profile selects controls of a framework catalog (for example NIST or CCM) and custom controls with distinct identities and sets an OSCAL parameter
- **THEN** its resolved catalog preserves that selection and tailoring together with traceable source references

#### Scenario: Conflicting control identifiers

- **WHEN** different source catalogs contribute indistinguishable control identifiers without explicit authored disambiguation
- **THEN** the build reports the conflict instead of silently overwriting, merging or equating controls

### Requirement: Check mappings are explicit and baseline-specific

Each check available to a baseline SHALL have explicit authored control or statement mappings and a coverage rationale. Selecting a check without a mapping to the chosen baseline SHALL be invalid configuration. Control IDs SHALL be qualified by catalog identity. Cross-catalog mappings MUST NOT automatically transfer outcomes or assert equivalence in v1.

#### Scenario: Unmapped selection

- **WHEN** a profile selects a bundle check mapped only to another baseline
- **THEN** resolution reports that check and the selected baseline as an invalid selection

### Requirement: All baseline controls remain visible

Coverage SHALL enumerate all controls of the selected resolved baseline, including controls with no checks and controls whose mapped checks were not selected. These states SHALL remain distinguishable from assessed pass/fail and missing evidence. Passing technical checks MUST NOT imply full control satisfaction. Framework selection MUST NOT broaden namespace or document access.

#### Scenario: Internal administrative control

- **WHEN** the selected custom baseline contains an administrative control with no technical check
- **THEN** coverage retains it as not technically assessed rather than omitting it or recording a pass

### Requirement: Frozen baseline identity governs downstream evidence

Collection, OSCAL export, coverage, attachment association, current-status applicability and offline replay SHALL use the selected baseline and its exact catalog/profile/mapping digests. Packages SHALL retain the necessary document closure and reject contradictory references. Historical packages MUST NOT be reinterpreted using a later baseline or a default NIST framework.

#### Scenario: Same control ID in a different catalog

- **WHEN** a supporting document or observation names an ID under a different catalog digest
- **THEN** it is not attributed to the selected baseline merely because the ID text matches

#### Scenario: Binding switches its baseline

- **WHEN** a binding's profile reference, profile content or selected baseline changes, including a same-name baseline whose resolved catalog digest changes
- **THEN** supporting-evidence associations stay Pending until the binding's controller-observed status records the new resolution, then become Valid or Mismatched against the resolved baseline's qualified identity including its catalog digest
- **AND** a missing or stale binding status never authorizes an association

#### Scenario: Namespace view withholds out-of-scope supporting entries

- **WHEN** a newly generated v1 or v2 namespace report has supporting entries that are not attributed to its baseline or whose scope cannot be established
- **THEN** it omits those entries and emits a generic SupportingWithheld notice without withheld catalog identifiers or control IDs
- **AND** existing signed packages and historical reports are not rewritten and remain readable

### Requirement: Versioned breaking transition

Changed bundle and evidence shapes SHALL use explicit new versions with clear unsupported-version errors. For the owner-approved 0.7.0 transition, readers and writers MAY ship together. Old bundles SHALL not be silently reinterpreted as new-format bundles, and released bytes SHALL not be rewritten. The release SHALL document required profile migration and older-reader/rollback limitations.

#### Scenario: Older reader opens new evidence

- **WHEN** an older release encounters an unsupported new package or capture version
- **THEN** it refuses that version without rendering incomplete content as a successful assessment
