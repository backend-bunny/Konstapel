# Proposal

## Why

A scan whose authorized scope is narrower than its run (a narrower namespace
selector or fewer checks) leaves the run's other expectations without
evidence. The interim behavior of `add-external-assessment-providers` 4.3
makes those runs incomplete with the explicit `ScanScopeNarrower`
limitation. The owner's target (decision 2026-12-04, that change's task 4.5,
design 4K) is a run that assesses the scan's result for its authorized scope
and the existing evidence for the rest, with provenance. The investigation
of 4.5 showed that the released package contract cannot carry two sources
safely: 0.5.0 readers silently ignore a second capture beside a version 1
provider record, and one merged payload loses provenance and is read as a
single result. This change plans the package-contract revision, readers
before writers.

## What Changes

- Combine two collection operations in one run: the retrieved scan result
  for the scan's authorized expectations, and `Collect` for the run's other
  expectations only. The full frozen run inventory stays the denominator.
- Partition expectations between the two sources, so each expectation has
  exactly one source: no silent overwrite and no double count. An evidence
  item that names an expectation outside its source's partition is withheld
  whole, with a diagnostic.
- Attribute a retrieved scan result against the scan's authorized
  expectations, not the whole run inventory (the interim attributes it
  against the run inventory).
- Evaluate each source's capture separately at the closure with the frozen
  evaluator and combine the two assessments. The provider protocol does not
  change.
- Package contract: a combined package keeps the scan result as
  `capture.json` (an unchanged version 3 envelope), adds the existing
  evidence as `existing-capture.json` (also an unchanged version 3 envelope)
  and records both sources in provider record version 2. Single-source
  packages keep provider record version 1. **BREAKING for older readers
  only**: 0.5.0 and earlier readers refuse combined packages explicitly
  (record version), never read them as one source.
- Release order: one release ships the version 2 readers (storage
  validation, replay, namespace validation) and writes none. A later release
  writes combined packages, off by default behind its own writer setting
  until a release with the readers has shipped (the scan dispatch gate first
  named here was removed by add-external-assessment-providers 4.3.a).
- `ScanScopeNarrower` stays for a run whose existing-evidence collection did
  not happen (a readers-only build, a stopped `Collect` or a window that
  ended). A completed combined run records the scan `Completed` with the new
  reason `ResultAssessedWithExistingEvidence` (the open reason set of
  `konstapel.io/scan-disposition/v1`).

Revocation semantics, phased deadlines, the overlap and termination rules,
the capture envelope version 3, the provider protocol and the scan
disposition version are unchanged.

## Capabilities

### New Capabilities

None. The requirements extend `external-assessment-providers`, which
`add-external-assessment-providers` introduces; this change archives after
that change.

### Modified Capabilities

- `external-assessment-providers`: adds requirements for combined
  narrow-scan evidence (partition, provenance, revocation, package contract,
  reader compatibility and release order). The interim requirement "A scan
  narrower than the run is an explicit limitation" already applies only
  "until narrow-scan evidence exists" and is not modified.

## Impact

- `internal/provider/external`: scan attribution against the scan's
  expectations, inventory partition, provider record version 2 and its
  replay (`record.go`, `scan.go`, `attribution.go`, `evaluate.go`).
- `internal/controller`: the closure of a retrieved narrower scan sends
  `Collect` for the complement within the scan's collection window,
  evaluates both captures and publishes the combined package
  (`assessment_external.go`, `assessment_external_eval.go`,
  `assessment_scan_phase.go`).
- `internal/s3store` and `internal/provider/c2p`: version 2 package
  validation and replay. `internal/collector`: the second capture file and
  OSCAL provenance properties.
- Documentation: assessment contract, scan walkthrough, provider authoring
  guide, protocol reference (replay of combined packages).
- No CRD, chart, protocol or capture envelope change. Stored packages of
  0.5.0 and earlier stay readable unchanged.
