# Spec Delta

## Purpose

Allow independently deployed assessment providers to supply bounded evidence and
optional scan execution through an authenticated, versioned contract.

## ADDED Requirements

### Requirement: Narrow scans combine the scan result with existing evidence

When an authorized scan's scope is narrower than its run, Konstapel SHALL keep
the run's full frozen inventory as the denominator, assess the retrieved scan
result for the expectations the scan was authorized to scan, and collect
existing evidence for the run's other expectations under the normal
attribution and freshness rules, within the scan's collection window.

#### Scenario: The scan selector selects one of two target namespaces

- **WHEN** a scan of namespace `a` succeeds, its result is retrieved, and the run's inventory also covers namespace `b`
- **THEN** the run assesses `a` from the scan result and `b` from existing evidence collected for `b` only
- **AND** the run counts the expectations of both namespaces in one denominator

#### Scenario: The scan checks are a subset of the run's checks

- **WHEN** the scan is authorized for check `image-posture` and the run also expects `owner-label` for the same workloads
- **THEN** `image-posture` is assessed from the scan result and `owner-label` from existing evidence

#### Scenario: Both results report both checks of one workload

- **WHEN** the scan result and the existing-evidence result each report `image-posture` and `owner-label` for a workload whose `image-posture` the scan is authorized for
- **THEN** `image-posture` is assessed from the scan result only and `owner-label` from the existing evidence only
- **AND** each result's item for the other source's check is withheld with a diagnostic

#### Scenario: The scan covers the whole inventory

- **WHEN** the scan's authorized expectations are all of the run's expectations
- **THEN** no existing evidence is collected and the package is a single-source package as before

### Requirement: Each expectation has exactly one evidence source

Konstapel SHALL partition a combined run's frozen expectations before
collection, by target and check identity: the scan's authorized expectations
use the scan, the rest existing evidence. An item SHALL be accepted only when
every attribution names an expectation of its own source; any other item SHALL
be withheld whole with a diagnostic, never moved to the other source or counted
twice.

#### Scenario: Both results report the same expectation

- **WHEN** the scan result and the existing-evidence result both carry evidence for an expectation inside the scan's authorized scope
- **THEN** only the scan's evidence is accepted for it, the existing evidence's item is withheld with a diagnostic, and the expectation counts once in the denominator

#### Scenario: Existing evidence also reports a scanned expectation

- **WHEN** the existing-evidence result carries an item attributed to an expectation inside the scan's authorized scope
- **THEN** the item is withheld with a diagnostic and the expectation keeps the scan's assessment

#### Scenario: The same supplement is reported by both sources

- **WHEN** both results report a supplement with the same id under the same workload
- **THEN** each source's supplement is kept separately with that source's checks and neither result's evidence completes the other's expectations

### Requirement: An item across both partitions is never split silently

An evidence item whose attributions name expectations of both sources SHALL be
projected into per-expectation observations only when the provider contract
explicitly defines that projection without changing the item's meaning, with
each observation's source provenance kept. Otherwise Konstapel SHALL withhold
the item whole in both sources with an actionable diagnostic, SHALL keep every
affected expectation in the denominator, and SHALL NOT mark any of them out of
scope.

#### Scenario: An item covers a scanned and a collected check

- **WHEN** an item of either result is attributed to `image-posture` (scanned) and `owner-label` (existing evidence) of the same workload, and the provider protocol defines no split of an item
- **THEN** the item is withheld whole with a diagnostic that says it crosses both sources
- **AND** both expectations stay in the denominator, incomplete unless their own source has other accepted evidence for them

### Requirement: Scan results are attributed only to the scan's authorized expectations

Konstapel SHALL attribute a retrieved scan result against the expectations the
frozen scan input authorized. Evidence the scan reports for any other
expectation of the run SHALL be withheld as out of the scan's scope, with a
diagnostic, and SHALL NOT be presented as scanned evidence.

#### Scenario: A scan reports a workload outside its selector

- **WHEN** a scan authorized for namespace `a` reports evidence for a workload of namespace `b` that the run inventory contains
- **THEN** the item is withheld as outside the scan's scope and `b`'s expectation is assessed from existing evidence or stays missing

### Requirement: Combined evidence keeps its provenance

Konstapel SHALL record for every assessed expectation of a combined run whether
its evidence came from the run's scan or from existing evidence, with the
source's operation or result identity and the evidence observation time, in
the package, and SHALL count each source in the run's evidence message.
Existing evidence SHALL NOT be attributed to the scan.

#### Scenario: An auditor reads a combined package

- **WHEN** an auditor reads a combined package's provider record or its OSCAL observations
- **THEN** each observation names its source as scanned or previously available, with the scan's operation or the collection's result identity

### Requirement: Combined runs never hide missing or stale evidence

In a combined run, an expectation without accepted evidence from its source,
with stale evidence, or with unattributable evidence SHALL stay incomplete,
with the source's limitation when one was given. Evidence from the other source
SHALL NOT complete it: missing, stale, invalid or revoked scan evidence SHALL
NOT fall back silently to existing evidence.

#### Scenario: The scan result lacks one of its expectations

- **WHEN** the scan result has no accepted evidence for an expectation inside the scan's authorized scope
- **THEN** that expectation is missing and the run is incomplete, even when existing evidence for it would have been available

#### Scenario: The scan's evidence is stale or rejected

- **WHEN** the evaluator reports the scan's evidence for an expectation inside the scan's authorized scope stale or rejected, and fresh existing evidence for it exists
- **THEN** the expectation stays incomplete with the scan's state and the existing evidence is not used for it

#### Scenario: Existing evidence is stale

- **WHEN** the evaluator reports a stale scope for the existing-evidence source
- **THEN** the run records the stale scope and is incomplete

### Requirement: Combined evidence never overrides revocation

A combined run SHALL NOT change revocation semantics, and no source SHALL
change the denominator or expand the scan's authorization. A scan whose result is
not used because of revocation SHALL contribute no evidence, existing
evidence SHALL then be collected and assessed as in a run without a completed
scan, and no source SHALL remove an expectation from the denominator.

#### Scenario: The scan is revoked after Start

- **WHEN** a narrower scan is revoked after its reservation
- **THEN** the run collects existing evidence for the whole inventory, records the scan as not completed with its revocation reason, and publishes a single-source package

### Requirement: A combined collection that cannot finish stays explicitly limited

When the existing-evidence collection of a combined run stops, is not
performed or its window ends, Konstapel SHALL still assess the scan result for
its expectations, SHALL leave the other expectations missing with the stop's
limitation and the stable code `ScanScopeNarrower`, and SHALL record the scan
`Completed`.

#### Scenario: Collect fails after the scan result was retrieved

- **WHEN** the scan result is retrieved and `Collect` for the other expectations fails
- **THEN** the package assesses the scanned expectations, the others are missing with the `Collect` limitation, and the package names `ScanScopeNarrower`

#### Scenario: A completed combined run

- **WHEN** both the scan result and the existing evidence are captured
- **THEN** the package records the scan `Completed` with the reason `ResultAssessedWithExistingEvidence` and no `ScanScopeNarrower` limitation

### Requirement: Combined packages record both sources in a versioned record

A combined package SHALL retain the scan result and the existing evidence as
two capture documents, each a version 3 envelope of exactly its provider's
result bytes or the host's projection of them, and a provider record of a
version that names both sources and their partition. Single-source packages
SHALL keep the provider record version they had.

#### Scenario: Validation of a combined package

- **WHEN** storage validation or replay reads a combined package
- **THEN** it reads both captures under the recorded registration, checks that the two partitions are disjoint and together equal the inventory, and checks the stored evaluation against both recorded evaluations

#### Scenario: Readers refuse an ambiguous assignment

- **WHEN** a combined package's partitions overlap or do not cover the inventory, a capture retains evidence its partition does not accept, a result is assessed twice or from the other source, or the stored evaluation is not the combination of both sources
- **THEN** storage validation and replay refuse the package and never choose a source by arrival order or freshness

#### Scenario: Replay after a live configuration change

- **WHEN** the binding's scan selector, its scan checks or the provider registration changed after the combined package was published, and an operator replays it with a compatible evaluator
- **THEN** each source is evaluated again with only the payload, partition, check definitions and evaluation time its record froze, and the result equals the stored evaluation

#### Scenario: A second capture beside a single-source record

- **WHEN** a package with provider record version 1 also retains a second capture
- **THEN** storage validation and replay refuse it instead of reading the first capture alone

### Requirement: Older readers refuse combined packages explicitly

A combined package SHALL be refused explicitly by every reader that cannot read
both sources, and SHALL NOT be readable as a single-source package. Readers of
earlier record versions SHALL refuse it by its record version.

#### Scenario: A 0.5.0 reader meets a combined package

- **WHEN** a 0.5.0 storage validation or replay reads a combined package
- **THEN** it refuses the package because its provider record is not a version 1 record, and never publishes or replays it as the scan result alone

### Requirement: Combined readers ship before combined writers

A release SHALL read combined packages before any release writes them. The
reading release SHALL write none, and the writing release SHALL keep combined
writing off by default, behind its own explicit writer setting, until a
release with the readers has shipped. (The scan dispatch gate this change
first named was removed by add-external-assessment-providers task 4.3.a,
owner decision 2026-12-08.)

#### Scenario: A rollback to the reading release

- **WHEN** a cluster rolls back from the writing release to the reading release
- **THEN** the reading release validates and replays every combined package the writing release published, and closes its own narrower scans with the interim limitation
