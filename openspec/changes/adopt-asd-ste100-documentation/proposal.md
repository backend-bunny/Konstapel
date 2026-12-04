# Proposal

## Why

The repository now has a rule that published documentation follows ASD-STE100 Simplified Technical English (see `AGENTS.md`, "Documentation style"). The existing documents were written before this rule. About 181,000 words in 33 files must move to the new style. Operators and contributors read these documents in a second language. Short, regular sentences reduce errors in procedures and make the documents easier to read and to translate.

## What Changes

- Define the project vocabulary: a glossary of technical names and terms, with one preferred term for each thing. Record the issue of the ASD-STE100 specification that the project uses.
- Add a documentation lint for the measurable rules. Take the structural linter `ste-lint.py` of the MIT-licensed project `danyuchn/asd-ste100-skill`, pinned to one commit and reviewed, and add a thin wrapper for the rules and needs of this repository. The lint reports warnings. It never claims that a document complies with ASD-STE100. A reviewer checks each document against the official specification and dictionary.
- Record a baseline report for all documents in scope. Use it to plan the work and to measure progress.
- Run a pilot on three small documents. Record what the pilot teaches before the main work starts.
- Rewrite the published documents in batches. Each batch is one pull request. A rewrite must not change technical meaning. Commands, code, identifiers, status notices and generated blocks stay as they are.
- Add a CI check that fails when a changed, in-scope document gets new lint warnings. The check ratchets down until the baseline reaches zero.
- Finish with an audit and an independent review of a sample, then archive the change.

Out of scope: OpenSpec artifacts, `docs/research`, historical evidence files, `AGENTS.md`, code comments and the generated `CHANGELOG.md`. Translation of the documents is also out of scope.

## Capabilities

### New Capabilities

None. This change affects documentation and development tooling. No runtime behavior changes. `skip_specs: true` is set.

### Modified Capabilities

None.

## Impact

- Documents: `README.md`, `vision.md`, `ARCHITECTURE.md` and the Markdown files in `site/publish-allowlist.txt`.
- New files: a glossary, the vendored linter with its MIT licence text and a source record (in `scripts/docs-lint/`), a wrapper script with tests, and a baseline report.
- CI: one step in the existing `checks` job. No new public Task command is planned.
- Risk: rewriting can change technical meaning, break text that tests or generated blocks read, or remove status notices. The design describes how to control these risks.
- Cost: documents outside `docs/architecture` and `site/` are acceptance inputs, so each batch pull request runs the full live-acceptance matrix. Batches are large to reduce this cost.
- The documentation-site loop does not pick up this change. It is a separate work package.
