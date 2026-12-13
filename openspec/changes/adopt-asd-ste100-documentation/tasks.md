# Tasks

## 1. Vocabulary, lint and baseline

- [x] 1.1 Record the ASD-STE100 issue that the project uses, create the glossary of technical names and preferred terms (one term for one thing, and words to avoid), and decide whether the glossary is a published page; verify that every technical name in the pilot documents is in the glossary and that a reviewer confirms the glossary terms are consistent with the documents.
  <!-- agent: tier=standard risk=medium -->
- [x] 1.2 Review the pinned upstream `ste-lint.py` (commit `c5026c9e262e62bf8c500a46a195a92b2469765f`) for side effects and for the rules in design decision 2, then vendor it unchanged with the MIT licence text and a source record next to it (not in `NOTICE`, which ships in the image and in the chart packages); verify that the vendored file is byte-identical to the pinned blob (`5e33b0e04a403be82e9c42004cd1c5bd1c4a539d`), that its self-test passes in the Devbox environment, and that the review is recorded in the pull request.
  <!-- agent: tier=standard risk=medium -->
- [x] 1.3 Write the wrapper with unit tests: in-scope file list, removal of generated blocks (line numbers stay), a 20-word limit for ordered-list items and imperative sentences, a six-sentence paragraph limit, a contraction check scoped to authored prose, a merged text and JSON report that states whether the dictionary check ran, an optional local word list from an environment variable, and ratchet mode; document the limits of both scripts; verify that the tests cover each rule, each skipped construct and the ratchet, and that report mode never fails a run.
  <!-- agent: tier=standard risk=medium -->
- [x] 1.4 Run the lint on all in-scope documents and record the baseline (warnings for each file and rule, with the word counts); verify that two runs give the same numbers and that the file list equals `README.md`, `vision.md`, `ARCHITECTURE.md` and `site/publish-allowlist.txt`.
  <!-- agent: tier=standard risk=low -->
  Evidence: baseline table in design.md "Baseline (task 1.4)"; two runs identical; 33 files equal the four sources; dictionary check not performed.

## 2. Pilot

- [x] 2.1 Rewrite `README.md`, `vision.md` and `docs/README.md` with the method in design decision 5; verify with the checks listed for every batch, record the findings in the design section "Pilot findings" (effort, false positives of the lint, glossary gaps, meaning problems found in review), and stop the change if the method does not protect meaning.; verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=standard risk=medium -->
  Evidence: design.md "Pilot findings (task 2.1)". Extraction diff shows no change in code, links, numbers, headings or status words. Lint: hard findings 27 to 1 (one reasoned false positive), advisory 17 to 7. Site build passes. The dictionary check was not performed.

## 3. Rewrite the published documents

- [x] 3.1 Rewrite `ARCHITECTURE.md`, `docs/architecture/README.md`, `docs/releases.md` and `docs/images.md` (about 6,100 words); verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=standard risk=medium -->
  Evidence: design.md "Batch 3.1 findings". Extraction diff shows no change in code, links, numbers, headings or status words. Lint: hard findings 74 to 6 (all reasoned), advisory 46 to 24. Site build passes. `scripts/ci/test_image_signature_payload.py` and `scripts/ci/test_docs_lint.py` pass. The dictionary check was not performed.
- [x] 3.2 Rewrite `docs/development.md` and `docs/integration/alert-runbooks.md` (about 7,000 words); verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=standard risk=medium -->
  Evidence: design.md "Batch 3.2 findings". Extraction diff shows no change in code, links, numbers, headings or status words (expected differences are listed). Lint: hard findings 138 to 8 (all reasoned), advisory 52 to 33. Site build passes. `internal/observability` runbook and query tests, `internal/charttest` starter-rule tests, `scripts/ci/test_scope.py` and `scripts/ci/test_docs_lint.py` pass. The dictionary check was not performed.
- [x] 3.3 Rewrite `docs/integration/external-provider-quickstart.md`, `external-provider-authoring.md`, `assessment-workflows.md`, `reconciliation.md` and `kyverno-rbac.md` (about 5,700 words); verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=standard risk=medium -->
  Evidence: design.md "Batch 3.3 findings". Extraction diff shows no change in code, links, numbers, headings or status words (expected differences are listed). Lint: hard findings 93 to 10 (all reasoned), advisory 54 to 34. Site build passes. `internal/targeting` permission matrix tests (which read `kyverno-rbac.md`), `api/v1alpha1` workflow example tests, `scripts/examples/external-provider.sh` (quickstart and authoring guide) and `scripts/ci/test_docs_lint.py` pass. The dictionary check was not performed.
- [ ] 3.4 Rewrite `docs/integration/assessment-loop.md`, `bundle-audit-walkthrough.md` and `external-provider-chart.md` (about 8,600 words); keep every command exactly, because live acceptance runs documented commands; verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=standard risk=medium -->
- [ ] 3.5 Rewrite `docs/integration/targeting-api.md` (about 5,100 words); verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=standard risk=medium -->
- [ ] 3.6 Rewrite `docs/integration/policy-exceptions.md` (about 5,700 words); verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=deep risk=medium reason="Security-relevant text: a wrong rewrite can change a trust or authorization statement" -->
- [ ] 3.7 Rewrite `docs/integration/metrics.md` (about 5,100 words); keep metric and label names exactly; verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=standard risk=medium -->
- [ ] 3.8 Rewrite `docs/control-coverage.md` (about 6,300 words); verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=standard risk=medium -->
- [ ] 3.9 Rewrite `docs/integration/linux-hardening.md` (about 6,600 words); verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=deep risk=medium reason="Security-relevant text: a wrong rewrite can change a trust or authorization statement" -->
- [ ] 3.10 Rewrite `docs/integration/assessment-contract.md` (about 6,800 words); verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=standard risk=medium -->
- [ ] 3.11 Rewrite `docs/integration/evidence-signing.md` (about 7,600 words); keep every verification command and key-handling statement exactly; verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=deep risk=medium reason="Security-relevant text: a wrong rewrite can change a trust or authorization statement" -->
- [ ] 3.12 Rewrite `docs/integration/external-provider-protocol.md` (about 7,800 words); never edit the generated blocks by hand and run `scripts/generate.sh --check`; verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=deep risk=medium reason="Security-relevant text: a wrong rewrite can change a trust or authorization statement" -->
- [ ] 3.13 Rewrite `docs/policy-preview.md` (about 8,200 words); verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=standard risk=medium -->
- [ ] 3.14 Rewrite `docs/supporting-evidence.md` (about 8,400 words); verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=standard risk=medium -->
- [ ] 3.15 Rewrite `docs/integration/availability.md` (about 9,100 words); verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=standard risk=medium -->
- [ ] 3.16 Rewrite `docs/integration/s3-evidence.md` (about 9,500 words); verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=standard risk=medium -->
- [ ] 3.17 Rewrite the first half of `docs/charts.md` (split at a top-level heading chosen at the start; about 7,000 words); keep the generated markers and the chart value names exactly; verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=standard risk=medium -->
- [ ] 3.18 Rewrite the second half of `docs/charts.md` (about 7,200 words); run `scripts/generate.sh --check` and the chart checks; verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=standard risk=medium -->
- [ ] 3.19 Rewrite the first half of `docs/assessment-providers.md` (split at a top-level heading; about 7,900 words); verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=standard risk=medium -->
- [ ] 3.20 Rewrite the second half of `docs/assessment-providers.md` (about 7,900 words); verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=standard risk=medium -->
- [ ] 3.21 Rewrite the first quarter of `docs/policy-bundles.md` (split at top-level headings chosen at the start; about 8,900 words); verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=standard risk=medium -->
- [ ] 3.22 Rewrite the second quarter of `docs/policy-bundles.md` (about 8,900 words); verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=standard risk=medium -->
- [ ] 3.23 Rewrite the third quarter of `docs/policy-bundles.md` (about 8,900 words); verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=standard risk=medium -->
- [ ] 3.24 Rewrite the fourth quarter of `docs/policy-bundles.md` (about 8,900 words); then confirm that the whole file has zero warnings; verify that the diff changes no command, code, identifier, number, default, status notice or generated block, that tests and scripts which read the document still pass, that the site build and link check pass, and that the lint shows zero warnings or a recorded reason for each remaining warning
  <!-- agent: tier=standard risk=medium -->

## 4. Gate and completion

- [ ] 4.1 Add a step to the `checks` job in `.github/workflows/test.yml` that runs the lint in ratchet mode for changed in-scope files, not inside `task check` (the publish workflow runs that task); verify with a pull request that adds a warning to a changed file (the step fails) and one that adds none (the step passes), and that `scripts/ci` tests guard the step and its place.
  <!-- agent: tier=standard risk=medium -->
- [ ] 4.2 When the batches are done, remove the baseline file, switch the check to strict mode with an explicit list of recorded exceptions, update `docs/development.md` to describe the rule, the lint and its limits, and verify that every in-scope file has zero warnings or a listed exception with a reason.
  <!-- agent: tier=standard risk=medium -->
- [ ] 4.3 Ask an independent reviewer to check a sample of at least 10 percent of the rewritten sections against the official ASD-STE100 specification and dictionary; verify that the findings are fixed or recorded, and record the review in the pull request.
  <!-- agent: tier=deep risk=medium reason="Security-relevant text: a wrong rewrite can change a trust or authorization statement" -->

## Workflow follow-up

- Archive after the acceptance criteria in the design are met.
- This change is separate from the documentation-site loop. Do not start it from that loop without a decision from the maintainer.
