# Proposal

## Why

`scripts/ci/scope-inputs.json` records which test packages, build-tagged tests
and scripts read each repository path. It is generated from a scan and checked
in, with a freshness test that fails when the file is out of date. Two PRs that
each leave the file fresh on their own branch can leave it stale together: #467
and #448 merged concurrently, `main` carried a stale map, and the freshness test
failed `checks` on every later PR until #474 regenerated it (seen on #451).

The stale map is more than a red check. The selection engine reads the same
file, so a map that does not match the tested tree can under-select tests. The
fix is to stop storing a derived fact: compute it from the revisions being
classified, so it cannot disagree with them. See `scope-pr-test-runs` for the
classifier this builds on and for the review that found the problem.

## What Changes

- Compute the input map at run time inside the classifier and delete the
  checked-in `scripts/ci/scope-inputs.json`, the `--write` and `--check`
  regeneration commands, the freshness test and the documentation that tells
  contributors to regenerate.
- Derive the map deterministically from Git revisions, with no network access
  and without touching the checkout: read the tree and blobs through Git
  plumbing at the exact revisions involved, not the working tree.
- Classify with the union of the maps at the merge base, the PR head and the
  tested checkout (the merge result in Actions), so a deleted, moved or renamed
  input, and a reader added concurrently on `main`, cannot silently lose
  coverage.
- Treat discovery failure and unsupported dependency patterns as reasons to
  broaden, never to skip: a failure runs everything; a test package that reads
  repository paths the scan cannot resolve is selected for every change outside
  inert prose. Both emit an actionable diagnostic. The unsupported patterns are
  defined narrowly and measured against the current tree so they do not turn
  most packages into wildcard readers.
- Keep inspection: `python3 scripts/ci/classify.py --print-map` prints the
  derived map for a revision (or the working tree) with no new Task, and the CI
  output and step summary list the selected steps, packages and acceptance
  groups with the reason for each, plus any diagnostics.
- Keep meaningful coverage tests: deletions, renames and moves, discovery
  failures, unsupported patterns, determinism, and the concurrent-PR scenario
  that exposed the stale map.

Out of scope: testing the merged result before it lands (a merge queue), other
concurrent-merge conflicts, selection rules for `examples/**`, flaky-test
tolerance and live-acceptance group narrowing (deferred by `scope-pr-test-runs`).

## Capabilities

### New Capabilities

None. This is CI and developer tooling with no product behavior change; the
change sets `skip_specs: true`, like `scope-pr-test-runs`.

### Modified Capabilities

None.

## Impact

- `scripts/ci/classify.py`, `scripts/ci/scope_inputs.py` (kept as the discovery
  library, minus the generate and check commands), `scripts/ci/scope_report.py`,
  `scripts/ci/test_scope.py`; `scripts/ci/scope-inputs.json` is deleted.
- `.github/workflows/test.yml` and `image.yml` only if outputs change names; both
  already check out full history, which the base-revision read needs.
- `docs/development.md`: the scoping section no longer mentions regeneration and
  documents `--print-map`, the diagnostics and the union of revisions.
- Risk: the union over-selects (never under-selects) relative to head alone, and
  the unsupported-pattern fallback can broaden runs. Both are measured in the
  tasks; neither can remove a test from a run.
