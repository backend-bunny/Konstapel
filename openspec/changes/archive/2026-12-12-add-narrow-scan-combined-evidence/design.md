# Design

## Context

See proposal.md for motivation. The investigation that led to this change
is recorded in
[add-external-assessment-providers design 4K, "Can one package carry both
sources?"](../archive/2026-12-08-add-external-assessment-providers/design.md#4k-phased-deadlines-polling-result-retrieval-and-cancellation)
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
  version 1, the host's `limitations`, then `sources`, exactly two entries,
  the scan then the existing evidence:

  ```json
  {"source": "Scan", "captureFile": "capture.json", "operationID": "...",
   "inventory": {"...": "the source's partition"},
   "resultSizeBytes": 0, "resultSha256": "...", "projected": false,
   "limitations": [], "withheld": 0, "diagnostics": [], "uncaptured": null,
   "evaluation": {"...": "the evaluator's answer"}, "assessed": {"...": "..."}}
  ```

  and the combined `assessed` (`results`, one per expectation of the run's
  inventory, each naming its `source`, and `staleScopes`, the sum of both
  sources'). The existing evidence is `"source": "Existing"` with
  `captureFile` `existing-capture.json`. `operationID` is recorded only for
  the scan source of a binding package. A source without a capture (only
  the existing evidence can lack one) records `uncaptured` and no capture
  file, result identity, attribution or evaluation.

Single-source packages, including every scan-only and `Collect`-only
package, keep record version 1, so nothing else changes for older readers.

**Readers (task 2.2, 2.3; `external.ReadCombinedRecord`,
`external.ReplayPackage`, `s3store.ValidatePackage`).** A version 2 package
is read only when every check passes; anything else is refused, never read
as one source and never repaired by choosing a source:

- exactly two sources, the scan first; the scan source is captured; the
  existing evidence has no operation identity;
- the partitions are non-empty, disjoint (`S ∩ C = ∅`) and together the
  run's inventory (`S ∪ C = E`); each names the run's subjects with the
  same identity and revision, checks the run expects of them, and exactly
  its subjects' namespaces;
- the package's `capture`-role files (and the names `capture.json` and
  `existing-capture.json`) are exactly the captured sources' capture
  files; each reads back under the recorded registration, is the result's
  bytes (size and digest) unless recorded as `projected` (then never the
  result's bytes), and is accepted whole by its partition within the run's
  inventory (`AttributeWithin` is clean);
- each source's `assessed` is `Assess` of its `evaluation` against its
  partition (an uncaptured source: every expectation missing with its
  reason); the combined `assessed` takes each expectation exactly once,
  from its own source; the evaluator stale scopes of both sources are the
  view's; and `evaluation.json` is the combination's evaluation of the
  view;
- `summary.json` records the scan `Completed`; a binding package's scan
  source names the disposition's operation identity and a namespace
  package's names none; the view names `ScanScopeNarrower` exactly when the
  existing evidence was not captured;
- a namespace package's view is its projection, every inventory and
  captured payload names only its namespace, and no source counts withheld
  items.

A version 1 record binds at most `capture.json`: this build refuses a
second capture beside it (0.5.0 ignored one). Any other record version is
refused. 0.5.0 and earlier refuse version 2 because their strict version 1
reader refuses its members (`sources`) and its version.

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

**Owner decision 2026-12-08 (task 1.1): partition, no fallback.** The
recommended option 1 below is decided, with these rules:

- The frozen expectation inventory is partitioned before collection.
  Expectations inside the authorized scan scope use the scan result only.
  Expectations outside it use existing evidence from `Collect`, under the
  normal freshness and attribution rules.
- The scope is both target identity and check identity: a workload can
  have scanned checks and other checks covered by `Collect`.
- Missing, stale, invalid or revoked scan evidence never falls back
  silently to existing evidence. Inside the scan's partition an
  expectation without accepted, fresh scan evidence stays incomplete. A
  revoked scan contributes no source; its run keeps the explicit
  `ScanRevoked` limitation of add-external-assessment-providers 4K.
- Neither source changes the denominator, expands authorization or
  contributes twice to an expectation.
- An item with observations in both partitions is projected into
  attributable per-expectation observations only when the provider
  contract explicitly supports that without changing its meaning, with
  each observation's source provenance kept. Protocol revision 2 defines
  no such split (an item's details are indivisible), so the host withholds
  the item whole in both sources, with an actionable diagnostic. The
  affected expectations stay in the denominator and are never marked out
  of scope.
- Provider record version 2 preserves the partition, the source
  attribution and the frozen inputs of both evaluations, so replay is
  deterministic. Readers refuse ambiguous assignments; they never choose a
  source by arrival order or freshness.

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
subjects' namespaces in its scope, and lists only kinds of the run's
inventory.

Diagnostics (writer, task 3.2): the scan source keeps `OutsideScanScope`
(task 2.1) for an item of the existing evidence's expectations. The
existing evidence withholds an item of a scanned expectation as
`InsideScanScope`, and either source withholds an item that crosses both
partitions as `CrossesSourcePartition` ("withheld whole: it names
expectations of both sources and cannot be split"). Readers do not
interpret diagnostic reasons; they check that each retained payload is
accepted whole by its partition.

Options that were offered for overlapping observations (option 1 is
decided):

1. **Partition (decided).** As above. Deterministic by construction,
   needs no ranking, transfers the least data, and matches the owner's
   wording ("the retrieved result for the authorized scope, existing
   evidence for the rest"). Cost: a scanned expectation without evidence in
   the scan's result stays missing even if older evidence exists.
2. *Collect the whole inventory, prefer the scan.* For `S` the scan's
   evidence wins; existing evidence for `S` is recorded as superseded and
   not counted. Needs a supersession record and a rule for whether existing
   evidence may fill an expectation the scan result left missing (if it
   may, a `Completed` scan presents pre-scan evidence for its own scope).
   Not chosen.
3. *Freshest observation wins, ties to the scan.* Rejected: depends on
   provider-reported times and can let pre-scan evidence override the
   scan's own scope.

### 3. Each source is evaluated separately

The host calls `Evaluate` on the frozen evaluator endpoint once per captured
source, with the source's payload and partition inventory, at the same
evaluation time (the closure). Its input is fixed by the record
(`CombinedRecord.SourceInput`): the registration's payload and evaluator
versions, the source's retained payload, `evaluatedAt`, the partition's
scope, the run's content references and, in the record's order, the check
definitions whose names the partition expects. It assesses each answer against its partition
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
- [The decided partition leaves scanned expectations without fallback]
  → It is honest about what the scan produced (owner decision 2026-12-08:
  no silent fallback). Option 2 was not chosen.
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
   2026-12-08.) Group 3 implements the writer setting as the controller
   flag `--combined-scan-evidence`, not a chart value, off by default. The
   reading release 0.6.0 shipped on 2026-12-12; turning combined writing on
   by default is an owner decision.
3. Rollback from the writing release to the reading release: published
   combined packages stay readable. A run in progress stages its combined
   closure under a new staging name that the reading release does not read;
   it closes the run from the retained scan result with the interim
   behavior, and the unacknowledged `Collect` result expires at the
   provider.
4. Rollback to 0.5.0 or earlier: combined packages are refused explicitly by
   the version 1 record reader (it refuses the version 2 record), as
   documented in the release notes (`docs/release-readiness.md`, "After
   0.5.0: combined package readers").

The scan-scope attribution fix (task 2.1) changes no package shape and may
ship with the reading release if the owner wants the interim corrected
sooner.
