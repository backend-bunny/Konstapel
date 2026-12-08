# Tasks

## Execution boundaries

Planned from [add-external-assessment-providers](../add-external-assessment-providers/tasks.md)
task 4.5 (owner decision 2026-12-04; investigation in that change's design 4K,
"Can one package carry both sources?"). It extends that change's scan phase
and archives after it. Readers ship before writers: group 2 (readers) is
released before any release contains group 3 (writers). Until group 3
ships, narrower scans keep the interim `ScanScopeNarrower` behavior of that
change's 4.3. Revocation, phased deadlines, overlap and termination rules,
the capture envelope version 3, the provider protocol revision 2 and the
scan disposition version stay unchanged. Combined writing stays off by
default, behind its own explicit writer setting, until a release with the
readers has shipped. The `--experimental-scan-dispatch` gate this plan first
named was removed by that change's task 4.3.a (owner decision 2026-12-08);
the writer setting's shape is an open choice for group 3.

## 1. Decisions

- [ ] 1.1 Owner confirms the overlap rule of design Decision 2 (recommended: partition by expectation, no fallback from the scan's scope to existing evidence; alternatives: prefer the scan with superseded existing evidence, or freshest wins) and the record version 2 shape of Decision 1; record the answer in design.md and adjust groups 2 and 3 only where the choice changes them. Verify: design.md names the decision and date, and `openspec validate add-narrow-scan-combined-evidence --strict` passes.
  <!-- agent: tier=standard risk=medium reason="Owner product decision; recording only" -->

## 2. Readers (reading release, writes nothing)

- [x] 2.1 Attribute a retrieved scan result against the frozen scan input's expectations only (`ScanCollection` takes the scan partition; items outside it are withheld as out of the scan's scope), so the interim `ScanScopeNarrower` count and the accepted evidence agree. Verify: a test where a scan authorized for namespace `a` reports a workload of namespace `b` withholds the item with a diagnostic, and the existing `TestScanNarrowerThanTheRunIsAnExplicitLimitation` and scan conformance tests still pass.
  <!-- agent: tier=deep risk=high reason="Evidence attribution and scan authorization scope" -->
  Evidence: `external.ScanPartition` (the inventory's subjects the frozen scan input names, with its checks for them), `external.AttributeWithin` (Attribute against the run's inventory plus the partition; evidence, limitations and supplements outside it get the new `OutsideScanScope` diagnostic; the inventory stays the denominator) and `external.ProjectWithin`; `external.ScanCollection(f, inv, within, ref, payload)` refuses a partition that is not the inventory's. The controller derives the partition from the digest-checked staged scan input (`scanPartition`; a missing or changed input fails the run `CaptureLost`, never attributing without a scope), stages it in the closure (`scanPartition`), counts `ScanScopeNarrower` from it, and packages the projection to it; a scan closure without it is never published. No package shape change: the record keeps the run's inventory, `projected` and the withheld count, and replay against that inventory accepts the same evidence. Tests: `TestScanCollectionCountsOnlyTheAuthorizedNamespaces`, `TestScanCollectionCountsOnlyTheAuthorizedChecks`, `TestScanCollectionWithinTheWholeInventory` (`internal/provider/external`); `TestNarrowScanCountsOnlyItsAuthorizedScope` (a scan of `team-a` reporting `team-b`: withheld with `OutsideScanScope`, `team-b` missing, `ScanScopeNarrower` in status and package, the capture and evaluator input without `team-b`, replay passes, result not acknowledged), `TestFullScanCountsItsWholeResult`, `TestScanResultWithoutItsInputIsNotAttributed`, `TestScanPartitionOfTheStagedInput` (`internal/controller`); `TestScanNarrowerThanTheRunIsAnExplicitLimitation` and the probes unchanged. Deliberate breaks (attributing against the whole inventory in `ScanCollection` or the controller, or projecting to the whole inventory) fail these tests.
- [ ] 2.2 Add provider record version 2 (`sources` with partition inventory, capture file, operation or result identity, digest, projection, withheld and diagnostics, `uncaptured`, evaluation and assessment; combined assessment with a source per result) and its strict reader; keep version 1 for single-source packages. Verify: tests read both versions and refuse overlapping or incomplete partitions (`S ∩ C ≠ ∅`, `S ∪ C ≠ E`), an unknown source, a capture file that is not inventoried, and a version 2 record with one source.
  <!-- agent: tier=deep risk=high reason="Package contract revision read by storage and replay" -->
- [ ] 2.3 Validate and replay combined packages: `external.ReplayPackage`, `c2p.ReplayPackage` and storage `validateRegistered` read both captures under the recorded registration, check each source's evaluation (`Record.Derive` per source) and the stored evaluation against the combined assessment, recompute both with an operator evaluator, and check namespace disclosures of both payloads. Verify: a retained combined fixture under `testdata/providers/replay/` validates and replays with and without an evaluator; mutations (a swapped capture, a changed partition, a second capture missing, a stored evaluation from one source only) are refused; the probes `TestRegisteredPackageReadersAndASecondSource` and `TestRecordReadersRefuseALaterRecordShape` are updated so version 2 is read by this build and still refused by the 0.5.0 behavior they document.
  <!-- agent: tier=deep risk=high reason="Replay and storage validation of a new package shape" -->
- [ ] 2.4 Document the reading release: assessment contract (combined packages, provenance, partition rule), protocol reference (replay of a combined package) and release notes (combined packages are refused by 0.5.0 and earlier). Verify: `devbox run -- task check` passes, including documentation checks, and the replay commands in the protocol reference run on the retained combined fixture.
  <!-- agent: tier=standard risk=low -->

## 3. Writers (a release after group 2's release)

- [ ] 3.1 After the scan result is retrieved, send `Collect` for the complement partition within the scan's collection window through its own durable transfer; stage the combined closure under a new staging name; acknowledge both results only after the package is durable. Verify: controller tests for an empty complement (no `Collect`), a successful combined run, a stopped `Collect` (scan assessed, complement missing with `ScanScopeNarrower`), a window that ends before `Collect`, a controller restart between the two transfers, revocation before retrieval (single-source package) and a rollback build that closes the run from the retained scan result with the interim behavior.
  <!-- agent: tier=deep risk=high reason="Distributed recovery across two durable transfers within frozen deadlines" -->
- [ ] 3.2 Evaluate each captured source with the frozen evaluator at the closure and combine the assessments; write record version 2, `existing-capture.json`, OSCAL source properties and the scan disposition reason `ResultAssessedWithExistingEvidence`; count each source in the `EvidenceComplete` message. Verify: tests show each expectation assessed once, items crossing partitions withheld, stale scopes per source summed in the view, the published package passing storage validation and replay of group 2, and namespace packages carrying the source but no operation identity.
  <!-- agent: tier=deep risk=high reason="Evidence evaluation, provenance and package publication" -->
- [ ] 3.3 Update the scan walkthrough and provider authoring guide (combined runs, the partition rule, what `ScanScopeNarrower` still means) and the live `TestLiveReferenceProviderScans` case for a narrower selector. Verify: the walkthrough runs as written in the `providers` acceptance group and `TestScanWalkthroughDocumentIsRunnable` passes.
  <!-- agent: tier=standard risk=medium -->

## 4. Integration

- [ ] 4.1 Cross-release check: packages of the writing release validate and replay on the reading release, and 0.5.0 refuses them by record version. Verify: a test or recorded run against a v0.5.0 worktree and against the reading release tag, with results in the pull request.
  <!-- agent: tier=deep risk=high reason="Release integrity across reader and writer releases" -->

## Workflow follow-up

- Archive after add-external-assessment-providers is archived.
