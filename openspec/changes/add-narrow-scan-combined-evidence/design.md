# Design

## Context

See proposal.md for motivation. The investigation that led to this change
is recorded in
[add-external-assessment-providers design 4K, "Can one package carry both
sources?"](../add-external-assessment-providers/design.md#4k-phased-deadlines-polling-result-retrieval-and-cancellation)
(task 4.5). Its results, which this design builds on:

- The version 3 capture envelope (`internal/collector/envelope.go`) is
  strict and holds one provider payload: exactly one provider result's
  bytes, or the host's projection of it. 0.5.0 writes it for registered
  providers, so any new member needs a new envelope version.
- A provider result (`CollectionResult`, protocol revision 2) has no
  provenance member. Its parser refuses unknown members and repeated item
  ids.
- The provider record version 1 (`provider-record.json`) binds a package
  to one result: one result identity, one `projected` flag, one attribution
  summary, one evaluation, one assessment and one `uncaptured` reason. Its
  reader is strict and accepts only version 1.
- 0.5.0 readers (storage validation `validateRegistered`, replay
  `external.ReplayPackage` and `c2p.ReplayPackage`, unchanged on main) read
  only `capture.json`, the record and `evaluation.json`. They accept, and
  never look at, any other inventoried file, and never compare the record's
  result digest with the capture.
- 0.3.0 and 0.4.0 refuse every registered package.
- The interim scan collection attributed the scan result against the run's
  whole inventory, not the scan's authorized expectations. Task 2.1 fixes
  this: it attributes within the scan's partition (`OutsideScanScope`
  diagnostics) and packages the projection to it.

The provider protocol already allows `Collect` with an inventory whose
subjects list only some of their checks, and `Evaluate` with any inventory
and payload of the frozen registration.

## Goals / Non-Goals

**Goals:**

- A combined package that every released reader either reads completely
  or refuses explicitly.
- Each provider result kept byte for byte (or as its host projection) with
  its own digest, acknowledgement and replay.
- One deterministic rule for overlapping observations.

**Non-Goals:**

- No capture envelope version 4, no provider protocol revision, no CRD
  field and no scan disposition version 2.
- No change to revocation, phased deadlines, overlap and termination rules,
  or scan dispatch (add-external-assessment-providers task 4.3.a removed its
  dispatch gate on 2026-12-08).
- No combined packages for the built-in Kyverno provider, which serves no
  scans.

## Decisions

### 1. Two capture documents and provider record version 2

A combined package retains:

- `capture.json`: the scan result's version 3 envelope, exactly as a
  scan-only package retains it today;
- `existing-capture.json` (role `capture`): the existing-evidence result's
  version 3 envelope, exactly as a `Collect` package retains it;
- `provider-record.json` version 2: the frozen registration, the run
  inventory, the scope view, the evaluation time, content and checks as in
  version 1, then `sources`, one entry per source:

  ```json
  {"source": "Scan", "captureFile": "capture.json", "operationID": "...",
   "inventory": {"...": "the source's partition"},
   "resultSizeBytes": 0, "resultSha256": "...", "projected": false,
   "withheld": 0, "diagnostics": [], "uncaptured": null,
   "evaluation": {"...": "the evaluator's answer"}, "assessed": {"...": "..."}}
  ```

  and the combined `assessed`, where every result names its `source`.

Single-source packages, including every scan-only and `Collect`-only
package, keep record version 1, so nothing else changes for older readers.

Alternatives:

- *One host-merged payload* (a projection holding both results' items).
  Rejected: 0.5.0 readers accept it as one result (probe
  `TestMergedResultsReadAsOneResult`), it has no place for provenance, its
  digest is neither result's, and two results that reuse an item id cannot
  be merged without renaming the provider's items.
- *Per-item provenance in `CollectionResult`*. Rejected: it needs protocol
  revision 3 on both sides (probe `TestCollectionResultRefusesPerItemProvenance`),
  and provenance is a host fact (which operation returned the item), not a
  provider claim.
- *Capture envelope version 4 with several payloads*. Safe (0.5.0 refuses
  version 4), but it changes the capture boundary that every built-in and
  registered reader shares, and still needs a record revision for two
  evaluations. A second ordinary version 3 capture changes only the
  registered package.
- *A second capture beside record version 1*. Rejected: 0.5.0 readers
  ignore the second capture silently (probe
  `TestRegisteredPackageReadersAndASecondSource`).

### 2. Expectations are partitioned between the sources

Let `E` be the run's frozen expectations, `S` the expectations of the
frozen scan input (its subjects and their checks, digest-bound) and
`C = E \ S`. The scan result is attributed against `E` restricted to `S`.
`Collect` is sent with `E` restricted to `C` only. The existing attribution
rule then withholds, whole and with a diagnostic, every item that names an
expectation outside its source's partition. Each expectation has exactly
one source, so no observation overwrites another and none is counted twice.
Supplements are accepted per source, under a parent workload of that
source's partition, with that partition's checks. A partition inventory
keeps each subject with only its partition's checks, omits subjects left
with none (the kit requires at least one check per subject), lists only its
subjects' namespaces in its scope, and lists only its checks' kinds.

Options for overlapping observations (owner product choice; recommendation
first):

1. **Partition (recommended).** As above. Deterministic by construction,
   needs no ranking, transfers the least data, and matches the owner's
   wording ("the retrieved result for the authorized scope, existing
   evidence for the rest"). Cost: a scanned expectation without evidence in
   the scan's result stays missing even if older evidence exists.
2. *Collect the whole inventory, prefer the scan.* For `S` the scan's
   evidence wins; existing evidence for `S` is recorded as superseded and
   not counted. Needs a supersession record and a rule for whether existing
   evidence may fill an expectation the scan result left missing (if it
   may, a `Completed` scan presents pre-scan evidence for its own scope).
3. *Freshest observation wins, ties to the scan.* Rejected for v1: depends
   on provider-reported times and can let pre-scan evidence override the
   scan's own scope.

The recommended sub-rule for option 1: no fallback from `S` to existing
evidence.

### 3. Each source is evaluated separately

The host calls `Evaluate` on the frozen evaluator endpoint once per captured
source, with the source's payload and partition inventory, at the same
evaluation time (the closure). It assesses each answer against its partition
(`Assess`) and combines the two assessments into one result list over `E`.
The evaluator's stale scopes are recorded per source and their sum is the
view's `EvaluatorStaleScope` count. Replay with an operator evaluator
recomputes both; without one it returns the stored evaluation. No protocol
change is needed.

### 4. Sequence within the phased deadlines

After the scan result is retrieved (`Retrieved`), within the one collection
window of design 4K, the run sends `Collect` for `C` with the collection
deadline, through its own durable transfer directory. Both results are
acknowledged only after the combined package is durable. If `C` is empty,
nothing else is sent and the package is single-source. If `Collect` stops
or the window ends, the scan's expectations are still assessed, `C` is
missing with the stop's limitation and `ScanScopeNarrower` (spec "A combined
collection that cannot finish stays explicitly limited"), and the source's
record entry carries `uncaptured`. The package is an Assessment whenever
the scan result was captured.

Revocation is unchanged: a scan whose result the 4H and 4K rules do not use
contributes nothing, and the run follows the existing single-source path.

### 5. Provenance outside the record

- OSCAL observations of a combined package carry a namespaced property
  naming the source (scanned or previously available) and its operation or
  result identity. Namespace packages carry the source but never the
  provider's operation identity, as with the scan disposition.
- The scan disposition stays `konstapel.io/scan-disposition/v1`: a combined
  run records `Completed` with the new reason
  `ResultAssessedWithExistingEvidence` (its reason set is open within v1).
- The run's `EvidenceComplete` message counts each source. No CRD field is
  added.

### 6. Namespace projections

Each capture of a namespace package is projected to the namespace on its
own. Version 2 namespace validation checks the disclosures of both payloads
and both partitions against the namespace.

## Risks / Trade-offs

- [Two Evaluate calls and one more Collect share one collection window] →
  The window and its deadline are unchanged; a stop leaves `C` explicitly
  incomplete, never extends the window.
- [The recommended partition leaves scanned expectations without fallback]
  → It is honest about what the scan produced; option 2 stays open to the
  owner and changes only the partition step and the record's `superseded`
  member.
- [A provider whose existing evidence for `C` was derived from an earlier
  scan] → It is existing evidence; the source records the `Collect` result
  identity and each item's observation time, never this run's operation.
- [Readers of version 2 grow the replay surface] → The reading release
  ships fixtures of combined packages and probes that refuse every
  inconsistent partition before any release writes them.

## Migration Plan

1. Reading release: record version 2 readers in storage validation, replay
   (`konstapel replay`), namespace validation and OSCAL references, with
   retained fixtures. It writes no combined package, and its narrower scans
   keep the interim `ScanScopeNarrower` behavior.
2. Writing release (a later minor release): the scan-scope attribution fix,
   partitioned `Collect`, two evaluations and combined packages, off by
   default behind its own writer setting until a release with the readers
   has shipped. (The `--experimental-scan-dispatch` gate first named here was
   removed by add-external-assessment-providers task 4.3.a, owner decision
   2026-12-08.)
3. Rollback from the writing release to the reading release: published
   combined packages stay readable. A run in progress stages its combined
   closure under a new staging name that the reading release does not read;
   it closes the run from the retained scan result with the interim
   behavior, and the unacknowledged `Collect` result expires at the
   provider.
4. Rollback to 0.5.0 or earlier: combined packages are refused explicitly by
   their record version, as documented in the release notes.

The scan-scope attribution fix (task 2.1) changes no package shape and may
ship with the reading release if the owner wants the interim corrected
sooner.
