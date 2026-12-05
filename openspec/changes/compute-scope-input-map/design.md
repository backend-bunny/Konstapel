# Design

## Context

See proposal.md for motivation and `scope-pr-test-runs` for the classifier. State
that constrains the approach, as observed on `main` at `1af9912`:

- `scripts/ci/scope_inputs.py` scans `_test.go` files under `cmd/`, `internal/`,
  `pkg/`, `api/` and `examples/`, plus `scripts/**/*.sh` and the Taskfile, and
  writes `scope-inputs.json` with three tables (`go`, `tagged`, `scripts`) of path
  to readers. `classify.py` loads that file; `test_scope.py` asserts it is current.
- The scan reads the working tree, using `git ls-files --cached --others
  --exclude-standard` for the file list. A full scan takes about 0.25 s.
- In Actions the PR workflows check out the merge result of the PR head into the
  base tip (`actions/checkout` default for `pull_request`) with `fetch-depth: 0`.
  The classifier diffs `PR_BASE_SHA...PR_HEAD_SHA`, so the diff holds only the PR's
  own changes, while the tests run on the merge result. A concurrent merge to
  `main` is therefore in the tested tree and not in the PR head.
- `classify.py` runs as `python3 -I`, which keeps the script directory off the
  import path.
- Measured on the current tree: 478 test files in 50 packages. 27 packages call
  `Walk`, `WalkDir`, `Glob`, `ReadDir` or `DirFS` somewhere, but only 11 also
  locate the repository root. Most dynamic reads walk temporary directories, so
  "any dynamic read" is far too broad to count as unsupported.

## Goals / Non-Goals

**Goals:**
- The derived map always matches the revisions it is used with, so no stored
  copy can go stale and no map can describe a different tree than the one tested.
- No change can lose coverage because an input was deleted, moved or renamed, or
  because a reader arrived on `main` after the PR branched.
- Every failure to learn the truth widens the run; none narrows it.

**Non-Goals:**
- Testing the merged result before it lands, and any other concurrent-merge
  conflict. This change makes the derived map consistent with the tested tree; it
  does not replace a merge queue.
- New selection rules, flaky-test tolerance and live-acceptance narrowing.

## Decisions

### 1. Discover from Git objects at a revision

`scope_inputs.scan_revision(root, revision)` lists the revision's tree with
`git ls-tree -r -z --full-tree`, keeps the files the scan reads, and reads their
blobs through one `git cat-file --batch` process. It does not read the working
tree, run `git fetch`, write to the repository or need the network. Output is
sorted, so the result depends only on the tree, not on directory order, locale
or `.gitignore`. Top-level names for the root-literal rule come from the tree's
own first path segments, which replaces today's tracked-plus-untracked listing.

For local inspection, `--worktree` scans the working tree (tracked and
non-ignored files) so a contributor can see a test they have not committed yet.
CI never uses it.

*Alternative:* keep reading the working tree. Rejected: in Actions it is the
merge result only by coincidence of how the job checks out, and it cannot answer
"what did the base revision read".

### 2. Classify with the union of three maps

The classifier scans three revisions and looks a changed path up in each:

| Revision | Why it is needed |
| --- | --- |
| merge base (`git merge-base PR_BASE_SHA PR_HEAD_SHA`) | A deleted, moved or renamed input, and a deleted test, are visible only here |
| PR head (`PR_HEAD_SHA`) | New readers and new paths the PR adds |
| tested checkout (`git rev-parse HEAD`; the merge result in Actions) | Readers that reached `main` after the PR branched; this is the stale-map case |

A path selects every reader any of the maps lists, and the reason records which
revision supplied it. Identical trees are scanned once. The union can only add
tests relative to using the head map alone. Git does not detect renames in the
diff (`--no-renames`, as today), so a move appears as a delete plus an add and
both sides are looked up.

*Alternative:* head only. Rejected: it loses the deleted-input and concurrent
cases the requirements name. *Alternative:* base only. Rejected: it misses
readers the PR adds.

### 3. Failure and unsupported patterns widen the run

- **Discovery failure** (a `git` error, a missing object such as a shallow
  clone, an unreadable blob, a timeout, or a scan that finds fewer test files
  than the tree holds) makes the whole classification a full run, with the
  diagnostic `Input discovery failed for <revision>: <cause>. Running everything.
  Rerun the job; if it repeats, check that the checkout has full history
  (fetch-depth: 0).` An empty map from a failed scan is never used.
- **Unsupported patterns** are detected only in test files that locate the
  repository root, because that is where a read can reach tracked files. A file
  is flagged when it builds a path from the root with no string literal
  (`filepath.Join(root, name)`), or passes a root-derived directory to
  `Walk`, `WalkDir`, `Glob`, `ReadDir` or `DirFS` with no literal prefix. Its
  package becomes a wildcard reader: it is selected for every change whose rule
  is not inert, with the diagnostic `<file>:<line> reads a repository path the
  scan cannot resolve (<pattern>); <package> runs for every non-prose change.
  Make the path a literal, or open an issue to add an explicit input.`
- **Measured before it ships.** The detector was tuned on the current tree. It
  first flagged 10 of 50 test packages (36 findings). Resolving paths that are
  top-level string constants of the same package or an imported package of this
  module cleared 23 findings and left 8 packages (16%): `internal/bundle/cache`,
  `internal/bundle/content`, `internal/bundle/publish`, `internal/observability`,
  `internal/provider/c2p`, `internal/provider/installed`,
  `internal/provider/kyverno` and `internal/targeting`. Together they take about
  32 s wall-clock (82 s CPU), so running them for every non-inert change keeps
  most of the saving (a docs PR's selected checks take about 90 s; the full suite
  takes 15 to 23 minutes). The 10% limit set earlier was a proxy for "the
  fallback must not undo the scoping"; the maintainer accepted 16% on that
  evidence. What remains are real run-time paths (loop variables, struct fields,
  `os.DirFS(repoRoot)`, one `WalkDir(repoRoot)`), and narrowing further would mean
  guessing what they read, which can under-select. The count and cost are
  recorded here and in the PR so a rise is visible.

*Alternative:* treat every dynamic read as unsupported. Rejected: 27 of 50
packages would qualify, which would undo the scoping. *Alternative:* ignore
what the scan cannot see (today's behavior). Rejected: it is exactly the silent
under-selection the requirements rule out.

### 4. Inspection and CI output

`python3 scripts/ci/classify.py --print-map [--rev REV | --worktree]` prints the
derived map as JSON (the three tables, wildcard packages and diagnostics), sorted
and stable. No Task is added: the Taskfile policy asks for tasks only for
recurring workflows, and `devbox run -- python3 ...` covers occasional use.

The classifier adds outputs `reasons` (per changed path: the rule that matched,
the packages and steps it selected, and each reader with the revision that
supplied it), `acceptance-groups` (the groups that will run, which for now is all
of them or none) and `diagnostics`. Values stay on one line and are capped, with
a count of omitted entries. `scope_report.py` renders them in the `checks` step
summary, and the `image` job summary shows the diagnostics.

### 5. Remove the stored map

`scope-inputs.json`, `scope_inputs.py --write` and `--check`, the freshness test
and the documentation about regenerating are deleted. `scope_inputs.py` stays as
the discovery library, imported by `classify.py` through an explicit path insert
because `-I` hides the script directory. Nothing writes a derived file any more,
so there is no regeneration workflow to keep or automate.

### 6. Keep the coverage tests, change what they exercise

The drift tests keep their purpose (every path a test reads selects the package
that reads it; every path read by a tagged test or acceptance script requires
acceptance) but run against the runtime scan. New tests use real Git
repositories: deletions of inputs and of tests, renames and moves, a package
removed outright, shallow and missing-object failures, an empty or corrupt scan,
each unsupported pattern, determinism and independence from the working tree and
from ignored directories, and the concurrent-PR scenario below.

The concurrent-PR scenario: from a base commit, branch `pr` adds a test that
reads `docs/a.md`; meanwhile `main` gains a different test that reads `docs/b.md`.
The tested checkout is the merge of both. The PR edits `docs/b.md`. With the head
map alone the second reader is invisible; the union selects it. The old design
would instead have shipped a stale file that failed `checks` on later PRs.

### 7. Offline closure

`go list` for the package closure runs with `GOFLAGS=-mod=readonly`,
`GOPROXY=off` and `GOTOOLCHAIN=local`. A missing module becomes a closure error,
which the existing fail-closed path turns into a full run with the cause in the
diagnostics, never a network fetch.

"A go is on the PATH" is not enough. Hosted runners ship their own, older Go, and
under `GOTOOLCHAIN=local` it cannot read a newer `go.mod`; before the offline
setting it quietly downloaded the pinned toolchain. The classifier therefore
compares `go env GOVERSION` with the `go` and `toolchain` directives. If the Go on
the PATH is too old, it keeps the other selected steps, runs all Go tests, sets
`needs-go` and tells the reader to run it in the pinned Devbox environment, which
the workflow does by rerunning the classifier there. The first scratch run after
merge (task 2.4) found this: every PR that needed the closure fell back to a full
run until the check was fixed.

## Risks / Trade-offs

- The union and the wildcard fallback select more tests than a perfect map would
  → they can only add, never remove; the count is measured and reviewed.
- Static detection of unsupported patterns is a heuristic and can miss a read →
  the existing shadow-mode miss report and the merged-result run on `main` remain
  the safety net; a missed pattern is the same risk the stored map had.
- `--worktree` can show a map CI would not use → it is documented as inspection
  only and labelled in its output.
- A shallow clone makes every classification a full run → intended, with a
  diagnostic that names the fix; both PR workflows already use `fetch-depth: 0`.
- Replacing the file removes a reviewable diff of what tests read → `--print-map`
  with two revisions can be diffed, and PR reasons list the readers per path.

## Migration Plan

1. Land discovery, the union, failure handling, the new outputs, the deletion of
   the stored map and the documentation in one PR: the engine and the file are
   coupled, so they cannot be switched separately.
2. Before merge, replay the classifier on the PRs merged since `scope-pr-test-runs`
   (#448 to #484) with the runtime map and the old checked-in map, and confirm the
   runtime selection is a superset for each.
3. Rollback is reverting the PR, which restores the checked-in file; there is no
   persistent state and the repository variable `SCOPE_ENFORCE` is unchanged.

## Open Questions

- Whether a contributor-facing annotation (a comment that declares a test's
  inputs) should replace the wildcard fallback for dynamic reads. It would give
  precision back without widening runs, but the first version can ship without it.
