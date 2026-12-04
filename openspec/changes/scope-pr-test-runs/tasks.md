# Tasks

## 1. Classifier core (no behavior change)

- [x] 1.1 Replace `scripts/ci/acceptance-scope.sh` with `scripts/ci/classify.py` and `scope-rules.json`: keep the existing prose allowlist as the legacy decision and every fail-closed case (non-PR event, invalid revisions, unreadable or empty diff, unknown path), and emit per-step flags (`steps`, `go-packages`, `image`, `scoped-*`) alongside the existing `required`/`reason` outputs so current consumers keep working. Verify with the existing real-Git-diff cases in `scripts/ci/test_acceptance.py` (renames and deletions into and out of inert paths, mixed diffs) and the rule cases in `scripts/ci/test_scope.py` showing `go.mod`, `api/**`, `.github/**` and `scripts/**` force full.
  <!-- agent: tier=deep risk=high reason="Skip decisions gate what is tested before publication; must fail closed" -->
- [x] 1.2 Add the Go closure to `classify.py`: from changed `.go` files compute the reverse-dependency closure with `go list -deps -test` including `EmbedFiles`, handle build-tagged files, and output a package list or `full`. Verify with unit tests over a fixture module (leaf change, shared-package change, test-only change, embedded-file change, tagged-file change) and a run against this repository whose closure for a change in `internal/s3store` is a strict subset of `./...`.
  <!-- agent: tier=deep risk=high reason="Under-selection would skip tests silently" -->
- [x] 1.3 Generate `scripts/ci/scope-inputs.json` (`scripts/ci/scope_inputs.py --write`) mapping the non-Go paths tests and acceptance scripts read to their readers, and treat `config/`, `content/`, `testdata/`, `charts/` and `bundles/` as unknown (full) until a rule covers them. Verify by classifying a change to each root, a documentation file read by one package, and an OpenSpec spec read by one package.
  <!-- agent: tier=standard risk=medium -->
- [x] 1.4 Add the drift tests in `scripts/ci/test_scope.py` (picked up by `python3 -m unittest discover -s scripts/ci -p 'test_*.py'`): the generated map is current, every path a test reads selects the reading package or runs full, and every path read by a tagged test or acceptance script requires acceptance. Verify they pass on the tree, fail on a stale map, and detect a new test reading an unmapped path in a scratch tree.
  <!-- agent: tier=deep risk=high reason="The drift test is the guard against a stale map" -->

## 2. Shadow-mode wiring

- [x] 2.1 Run the classifier in the `acceptance-scope` job (rerun inside the pinned Devbox environment only when the Go closure is needed) and expose its flags, package list and reason as job outputs; add the `SCOPE_ENFORCE` repository variable read, treating anything but `true` as shadow. Verify on a docs-only, a leaf-package and a `go.mod` PR that the outputs match the design table and that nothing is skipped in shadow mode. Verified on the docs-only PR #473 (test run 47352119026, `SCOPE_ENFORCE=true`): the scope job classified the diff as go+python with `./internal/provider/installed`, and skipped the Devbox install and the Go selection rerun; #467's own run, which touches `.github/**` and `scripts/**`, selected everything. Verified on a leaf-package or `go.mod` PR: not yet exercised in Actions.
  <!-- agent: tier=standard risk=medium -->
- [x] 2.2 Write the selection to the step summary in `checks` and `image`: what would be skipped and why. Add a miss report (`scripts/ci/scope_report.py`) that reads the full run's step log and Go test output and flags, as a `::warning::` annotation and a summary section that cannot fail the job (the workflow forbids `continue-on-error`), any failing step or package outside the selection. Verify with a deliberately failing test in an unselected package on a scratch branch that the summary names it and the required checks are unaffected. Verified on the scratch PR #478 (closed, not merged; run 47375057093): it mis-scoped `scripts/ci/**` and `.github/**` as needing nothing and forced shadow mode for that PR only, so the full run failed in the Python step that the selection skipped. The `checks` job annotated `Scope selection miss: step python failed but selection would have skipped it`, the report step itself succeeded, and `checks` failed only because the Python step failed. The first attempt failed earlier on the Conventional Commit PR title check (`scratch:` is not an allowed type), not on the report.
  <!-- agent: tier=standard risk=medium -->
- [x] 2.3 Document the classes, the test-input map, the drift test, shadow and enforced modes and the `SCOPE_ENFORCE` switch in `docs/development.md`, replacing the prose-allowlist table; update the command table only if the `PACKAGES` variable on `task test` (task 3.1) is added. Verify documented commands run as written and that links resolve in the docs build.
  <!-- agent: tier=standard risk=low -->

## 3. Enforcement

- [x] 3.1 Add optional `PACKAGES` and `PARTS` variables to `task test` (defaults: all packages, all parts) so the selected Go packages and test parts run through the shared entry point, and make the `checks` job run `deps`, `content`, `build`, `lint`, tests, `policies` through `scripts/ci/run-checks.sh` (same order as `task check`, kept identical by a test) with the docs build unconditional, skipping unselected steps when enforcement is on. Verify with enforcement on that a docs-only PR skips the Go suite and image build while `checks` still reports success, and that a `go.mod` change runs everything. Verified on #473: `scripts/ci/run-checks.sh` logged `skipped: deps|content|build|lint|example|promtool|policies (not selected by the PR classifier)`, ran `task test` for the selected package only and the Python suite, and `checks` still reported success in 3m21s. A `go.mod` PR running everything is covered by unit tests, not yet by an Actions run.
  <!-- agent: tier=standard risk=medium -->
- [x] 3.2 Make `image.yml` a single always-reporting job whose build, test and dry-run steps run only when the image flag is set or the event is not a PR. Verify a docs-only PR reports success with the image steps skipped, an `internal/**` PR runs them, and `workflow_dispatch` always runs them. Verified on #473: the `image` job reported success in 25s with every build, test, dry-run, summary and upload step skipped. Unit tests cover that `internal/**` PRs and `workflow_dispatch` run the steps, and #467's run shows a full image build when `.github/**` changes.
  <!-- agent: tier=standard risk=medium -->
- [x] 3.3 Extend `scripts/ci/acceptance-gate.sh` to fail unless every skipped step maps to an explicit classifier decision consistent with the current mode and event, and to treat any non-PR event as full. Verify with tests for shadow versus enforced mode, missing outputs, a skipped job without a decision, and `main` pushes.
  <!-- agent: tier=deep risk=high reason="Gate integrity for required checks" -->
- [x] 3.4 Confirm publication gates are unaffected: `publish.yml` and `charts.yml` still require the full `main` acceptance for the source commit and `scripts/ci/require-acceptance.py` tests still pass. Verify by running its tests and by reading both workflows for any dependency on a PR-run result.
  <!-- agent: tier=deep risk=high reason="Release integrity" -->

## 4. Acceptance narrowing (after a second shadow period)

- [ ] 4.1 Narrow non-release live groups: select a group when a package holding its `goTests` is in the affected closure, using `scripts/acceptance-groups.json` as the only mapping and never narrowing release groups. Verify with tests that a change to a package used only by `storage` tests selects `storage` and that any chart, image or tooling change selects every group. Do not start before the maintainer records a clean review period.
  <!-- agent: tier=deep risk=high reason="Narrowing live acceptance reduces release-relevant coverage" -->

## Workflow follow-up

- Open the PR describing the change, the checks that were run and any that were not (live acceptance and image build are exercised by the PR's own CI), and note that the maintainer sets `SCOPE_ENFORCE`.
- Archive the change after the review period and enforcement decision are recorded.
