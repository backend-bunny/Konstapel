# Proposal

## Why

Every pull request runs the whole `checks` job (`task check`: dependency and
content checks, build, lint, the full Go suite including the ~8 minute
controller package, Prometheus rule tests, policy fixtures) and the whole
`image` workflow, whatever it changes. The only scoping today is a single
binary decision in `scripts/ci/acceptance-scope.sh`: live cluster acceptance is
skipped when the diff is entirely on a prose allowlist. Several documentation
PRs are in flight at once and each still pays for the full suite, and a
code-only change in a leaf package pays for everything too.

The Go import graph alone cannot be trusted to narrow this: about 59 test
references read `docs/`, 126 read `config/`, and others read `testdata/`,
`content/`, `charts/` and `bundles/`; about ten packages shell out to Helm and
scripts. Selection therefore needs an explicit, drift-checked map of non-Go
test inputs, and a conservative default of running everything.

## What Changes

- Replace `scripts/ci/acceptance-scope.sh` with one classifier that maps the
  complete PR diff to change classes and emits JSON flags for every consumer:
  inert documentation, Go packages (with their reverse-dependency closure),
  chart and policy inputs, image inputs, and everything else.
- Select affected Go packages with `go list` reverse dependencies for changed
  `.go` files and an explicit path-to-package map for non-Go test inputs. A CI
  drift test fails when a test reads a repository path that the map does not
  cover, so the map cannot silently go stale.
- Keep live acceptance binary (prose-only skips it, anything else runs every
  group) while enforcement is introduced. Once shadow data supports it, narrow
  the non-release groups (which install no chart or image) to those whose
  `goTests` live in affected packages, keeping `scripts/acceptance-groups.json`
  as the single mapping. Release groups never narrow.
- Gate the `checks` steps and `image.yml` on the classifier. The required
  checks `checks` and `acceptance` keep their names and always report; skipping
  happens inside jobs, never through workflow-level `paths:` on a required
  workflow.
- Fail closed: an unmapped path, `go.mod`, `go.sum`, `api/**`, `devbox.*`,
  `.github/**`, `scripts/**`, an empty diff, an unreadable diff or missing
  revisions all select the full run. Pushes to `main`, releases, schedules and
  manual runs are always full, so the publication gates that require full
  acceptance for a source commit are unaffected.
- Roll out in shadow mode: the classifier computes and records its selection
  on PRs while the full suite still runs, with a comparison of what selection
  would have skipped, before enforcement is switched on.
- Update `docs/development.md` for the new classification and the shadow and
  enforced modes.

Out of scope: a merge queue, coverage-based test impact analysis, build-graph
tools (Bazel, Nx), changes to the required-check names or rulesets, and any
product behavior.

## Capabilities

### New Capabilities

None. This is CI and developer tooling; no product behavior changes and the
change sets `skip_specs: true` like the other tooling changes.

### Modified Capabilities

None.

## Impact

- `scripts/ci/` (classifier, gate, tests), `.github/workflows/test.yml` and
  `.github/workflows/image.yml`.
- `Taskfile.yml` only if a `task check` variant is needed to run a selected
  package set; any new public task needs a recurring-workflow justification in
  the PR.
- `docs/development.md` command table and CI description.
- Risk: a mapping gap skips a test that should have run. Mitigated by failing
  closed, the drift test, shadow mode before enforcement, and the always-full
  run on `main`.
