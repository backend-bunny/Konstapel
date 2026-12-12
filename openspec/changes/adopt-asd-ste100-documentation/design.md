# Design

## Context

See proposal.md for the reason and the scope. `AGENTS.md` has the writing rule. The documents in scope are `README.md`, `vision.md`, `ARCHITECTURE.md` and 31 Markdown files in `site/publish-allowlist.txt`. They contain about 181,000 words. The five largest files are `docs/policy-bundles.md` (35,600 words), `docs/assessment-providers.md` (15,800), `docs/charts.md` (14,200), `docs/integration/s3-evidence.md` (9,500) and `docs/integration/availability.md` (9,100).

A rough count shows about 1,160 semicolons in the prose of these documents (about 385 in `docs/policy-bundles.md`). STE does not allow the semicolon, so this rule alone creates much of the work.

Several things depend on the text of these documents:
- Go tests and scripts read some documents, for example `internal/controller/attachment_docs_test.go`.
- `docs/integration/external-provider-protocol.md` has generated blocks (`<!-- BEGIN GENERATED: ... -->`) that `scripts/generate.sh --check` verifies.
- Live acceptance runs commands from the integration documents.
- The documentation site fails the build on a broken link or a broken heading anchor.

## Goals / Non-Goals

**Goals:** Move the published documents to ASD-STE100 without a change in technical meaning. Give authors a tool that finds the measurable problems. Prevent new problems in changed documents.

**Non-Goals:** Full automatic checking of ASD-STE100 (no tool can do this). Translation. Changes to OpenSpec artifacts, research notes, evidence files or code comments. Redistribution of a dictionary.

## Decisions

### 1. The official specification is the authority

The project uses the current issue of the ASD-STE100 specification and dictionary from ASD. Task 1.1 records the issue. The summary in `AGENTS.md` is a short reminder and never replaces the specification.

**Verification gap (the issue is not recorded).** The project does not state an ASD-STE100 issue number or date, because none could be verified. On 2026-12-04 the official site `asd-ste100.org` answered the fetch tool with HTTP 403. The page of ASD Europe on Simplified Technical English (`https://www.asd-europe.org/standards-specifications/simplified-technical-english/`) offers a free download through a request form and does not name an issue. Third-party documentation names an issue and a date, and the maintainer did not confirm them. Do not cite them. The reviewer records the issue from the specification that the reviewer downloads, in this section, before task 4.3.

### 2. A report-only lint: a vendored linter and a thin wrapper

The project does not write a new linter. It vendors `scripts/ste-lint.py` of the MIT-licensed project `danyuchn/asd-ste100-skill`. The pinned source is commit `c5026c9e262e62bf8c500a46a195a92b2469765f` (file blob `5e33b0e04a403be82e9c42004cd1c5bd1c4a539d`, about 3,700 lines). It uses only the Python standard library. It already handles Markdown constructs (fences, HTML blocks, lists, tables) and reports these rules: semicolons, soft phrasal verbs, nominalizations, marketing adjectives, passive voice, present-perfect forms, long sentences, synonym rotation and dangling conjunctions. It has a JSON report, a rule-disable option and a self-test.

The vendored file is not edited. The MIT licence text and a source record (commit, file blob and review result) are kept next to it in `scripts/docs-lint/`. The file `NOTICE` does not change: it ships in the runtime image and in the chart packages, and the linter is not part of the product. Before the first commit, a reviewer reads the file for side effects (the script writes files only in its self-test). A later update of the vendored file is a new reviewed change. Renovate does not track it.

The upstream linter does not check some of our rules. Its limits, from its own documentation and code:
- It applies one 25-word limit to all sentences, because it cannot tell an instruction from a description.
- It has no noun-cluster check and no six-sentence paragraph check.
- Its `--baseline` option is one number for all files, not a number for each file.
- It does not know the generated blocks of this repository.

A wrapper script in this repository closes these gaps. The wrapper:
- builds the list of in-scope files (`README.md`, `vision.md`, `ARCHITECTURE.md` and `site/publish-allowlist.txt`);
- removes generated blocks before the check (the vendored linter checks front matter and tables with its own rules, and the added rules skip code, headings, tables, comments and front matter);
- adds a 20-word limit for ordered-list items and for sentences that start with an imperative verb, a six-sentence limit for a paragraph, and a contraction check;
- calls the vendored linter and merges the findings in one report (text and JSON);
- has a ratchet mode: for each changed in-scope file, the number of warnings must not be higher than the number in the baseline.

**Hard and advisory findings.** The vendored linter calls passive voice and present-perfect forms advisory, because they are heuristics, and the wrapper keeps that. Hard findings are all the other rules, including the rules that the wrapper adds. Hard findings must reach zero, or have a recorded reason. Advisory findings are reported and reviewed, and they never fail the ratchet: a passive sentence is correct when the actor is unknown. The first full run (task 1.3) found 2,065 passive-voice findings, so a zero target for them is not realistic. The contraction check is a project prose convention, documented in `AGENTS.md`. The project does not attribute it to ASD-STE100, because it could not verify the correspondence. The check reads authored prose only. It skips code, commands, literal output, URLs, text in double quotes and block quotes that are quotations. A block quote that starts with a bold label or an alert is authored text and is checked. It does not flag possessives.

**Contraction review (task 1.3).** The first full run found 156 contractions. They were reviewed before any replacement. All 156 are authored prose: negations such as "doesn't", "can't" and "isn't", and a few forms such as "they're" and "There's". None is in code, in double quotes or in a quotation. One is in a block quote that is a project status note, so it is authored text. The rewrite batches replace them as part of the rewrite of each sentence.

**Dictionary check reporting.** The optional word-list check runs only when the maintainer sets `STE_WORDLIST`. Every report says whether it ran. When it did not run, the report says that the words were not checked. A report never says that the dictionary check passed, and it says that the list is not verified as the official dictionary. A shared baseline never includes this check.

Both scripts report heuristics. The reports say so. A finding is a warning for a reviewer, never a verdict. The wrapper has unit tests. It is not a public Task command. CI and contributors call it directly, in the same way as `scripts/docs-site.sh`.

Alternatives: write a new linter (it solves again the Markdown cases that the vendored linter solves); a dedicated commercial STE checker (a licence cost, and an evaluation task). A dedicated checker can be evaluated later without a change to this design.

**Strictness.** The automatic checks cover the structural rules only. The lexical rules (approved words, one meaning for each word) need the official dictionary and a reviewer.

### 3. Dictionary words are reviewed, not committed

The approved-word check is the part of ASD-STE100 that a script can do least well. The repository does not store a dictionary. The licence terms of the official dictionary were not verified, and third-party text reports limits on reproduction. Do not download, commit or redistribute a dictionary without verifying the licence. The script accepts an optional path to a local word list through an environment variable. With a list, it reports words that are not in the list, for the reviewer. Without a list, the reviewer checks words manually. Open question 1 asks if the maintainer has such a list.

### 4. Glossary of technical names

ASD-STE100 allows technical names and terms of the domain. The glossary lists the terms of this project (Kubernetes resource names, product names, C2P and OSCAL terms) and the one preferred form of each. It also lists words that the project avoids, with the preferred word. Rewrites use the glossary so that one term means one thing in all documents.

### 5. Rewrite method that protects meaning

For every document:
1. Keep the structure. Do not rename headings, because the site and other documents link to heading anchors. If a heading must change, update all inbound links in the same pull request. The site build and its link check then verify the change.
2. Do not edit commands, code, identifiers, field names, quoted output, numbers, defaults or limits. Do not edit implementation-status notices (implemented, partial, planned). Do not edit generated blocks by hand.
3. Before the rewrite, search for tests and scripts that read the document. Run the affected tests locally. CI runs `task check` and live acceptance.
4. After the rewrite, review the diff for meaning. For each changed paragraph, the reviewer compares the technical statements (names, numbers, conditions, order of steps) with the old text.
5. Run the lint. The count of warnings for the document must go to zero, or each remaining warning has a recorded reason.

### 6. Batches

A batch is one pull request of at most about 10,000 words. The largest documents are split by top-level heading, and the split points are chosen when the task starts. The order is: the three pilot documents, then entry and development documents, then small guides, then the reference documents in order of size. Documents with security meaning (evidence signing, policy exceptions, the provider protocol, hardening) get the deeper review tier.

Documents outside `docs/architecture` and `site/` are acceptance inputs, so each batch pull request runs the full live-acceptance matrix. Large batches reduce the number of full runs. This cost is accepted.

### 7. A pilot before the main work

The pilot rewrites `README.md`, `vision.md` and `docs/README.md`. These are small, and many people read them. The pilot tests the lint, the glossary and the method. The results go into the design (the section "Pilot findings") before batch work starts. If the method does not protect meaning, stop and change the method.

### 8. CI ratchet, then strict mode

After the lint and the baseline exist, a step in the `checks` job runs the lint in ratchet mode on every pull request. A changed in-scope file must not get more warnings than the baseline records. A migration pull request lowers the baseline for its files. At the end, the baseline file is removed and the check is strict: any warning in an in-scope file fails, unless the file has a recorded exception with a reason. The step must not run inside `task check`, because `publish.yml` runs that task in the release job.

## Risks / Trade-offs

- A rewrite changes technical meaning → structure and number rules, diff review for meaning, tier `deep` for security documents, independent review of a sample at the end.
- A rewrite breaks a test, a generated block or an anchor → the search for readers of the document, `scripts/generate.sh --check`, the site build with strict link and anchor checks.
- The vendored linter has bugs or false results that the project does not own → the pin, a review before the first commit, the wrapper tests, and the rule that findings are warnings.
- The lint gives a false sense of compliance → the output states that it is a heuristic, and the final review uses the official specification.
- Long documents take much review time → batches, with the pilot to calibrate the effort. Reviewing a rewrite is faster than writing one, but it is not free.
- Rewritten text becomes longer when one long sentence becomes four short sentences → accepted. Prefer clear text to short text.
- Many full live-acceptance runs → large batches.

## Migration Plan

Create the glossary and the lint, record the baseline, run the pilot, then merge the batches in the order of tasks. Each batch is independent, so a batch can wait without a problem for the other batches. Turn on the ratchet after the baseline exists. Rollback of one batch is a revert of its pull request. The change has no runtime migration.

## Acceptance criteria

- The glossary exists. The specification issue is recorded.
- The lint has unit tests, runs in CI in ratchet mode, and its limits are documented.
- All in-scope documents have zero hard lint findings, or each remaining hard finding has a recorded reason. Advisory findings (passive voice, present perfect) are reviewed.
- The review of every batch confirms that technical meaning, commands, identifiers, numbers, status notices and generated blocks did not change. The site build, link check, `scripts/generate.sh --check` and `task check` pass.
- An independent reviewer checks a sample of at least 10 percent of the rewritten sections against the official specification and dictionary. The findings are fixed or recorded.
- `AGENTS.md` and `docs/development.md` describe the rule and the lint.

## Baseline (task 1.4)

Recorded on main 46bb7b7 with `python3 scripts/docs-lint/docs_lint.py` in the Devbox environment, 33 in-scope files. The file list equals `README.md`, `vision.md`, `ARCHITECTURE.md` and the 30 paths of `site/publish-allowlist.txt` (computed independently, no extra and no missing file). Two runs (text, JSON and `--write-baseline`) gave identical numbers. Dictionary check: not performed (`STE_WORDLIST` unset), so the words were not checked against any approved-word list. Words are counted by the lint. Hard findings: 3,293. Advisory findings (passive voice, present perfect): 2,190. Rule `dangling-conjunction` has one finding (`docs/policy-preview.md`).

| File | Words | Hard | Adv. | long-sentence | procedural-long | paragraph-long | semicolon | contraction | dangling-conjunction | synonym-rotation | passive-voice | present-perfect |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `ARCHITECTURE.md` | 1790 | 28 | 9 | 4 | 0 | 1 | 20 | 0 | 0 | 3 | 9 | 0 |
| `README.md` | 641 | 3 | 10 | 1 | 0 | 0 | 2 | 0 | 0 | 0 | 10 | 0 |
| `docs/README.md` | 878 | 16 | 4 | 6 | 0 | 0 | 10 | 0 | 0 | 0 | 3 | 1 |
| `docs/architecture/README.md` | 2104 | 8 | 10 | 1 | 1 | 0 | 5 | 0 | 0 | 1 | 9 | 1 |
| `docs/assessment-providers.md` | 15869 | 118 | 160 | 62 | 4 | 7 | 39 | 0 | 0 | 6 | 158 | 2 |
| `docs/charts.md` | 13262 | 325 | 148 | 74 | 22 | 6 | 179 | 40 | 0 | 4 | 145 | 3 |
| `docs/control-coverage.md` | 4854 | 57 | 70 | 31 | 1 | 1 | 20 | 1 | 0 | 3 | 69 | 1 |
| `docs/development.md` | 4891 | 119 | 31 | 38 | 3 | 2 | 70 | 0 | 0 | 6 | 30 | 1 |
| `docs/glossary.md` | 1153 | 0 | 6 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 6 | 0 |
| `docs/images.md` | 1296 | 21 | 13 | 6 | 0 | 1 | 11 | 0 | 0 | 3 | 13 | 0 |
| `docs/integration/alert-runbooks.md` | 2130 | 19 | 21 | 5 | 0 | 0 | 12 | 0 | 0 | 2 | 14 | 7 |
| `docs/integration/assessment-contract.md` | 10295 | 133 | 137 | 55 | 5 | 5 | 61 | 0 | 0 | 7 | 134 | 3 |
| `docs/integration/assessment-loop.md` | 1788 | 40 | 24 | 9 | 0 | 3 | 26 | 0 | 0 | 2 | 24 | 0 |
| `docs/integration/assessment-workflows.md` | 641 | 3 | 9 | 0 | 0 | 0 | 2 | 0 | 0 | 1 | 9 | 0 |
| `docs/integration/availability.md` | 8399 | 225 | 119 | 52 | 7 | 1 | 140 | 18 | 0 | 7 | 109 | 10 |
| `docs/integration/bundle-audit-walkthrough.md` | 1192 | 29 | 12 | 12 | 3 | 0 | 12 | 0 | 0 | 2 | 12 | 0 |
| `docs/integration/evidence-signing.md` | 6546 | 120 | 97 | 38 | 13 | 1 | 60 | 2 | 0 | 6 | 91 | 6 |
| `docs/integration/external-provider-authoring.md` | 1362 | 28 | 4 | 9 | 4 | 1 | 11 | 0 | 0 | 3 | 4 | 0 |
| `docs/integration/external-provider-chart.md` | 3994 | 87 | 37 | 30 | 3 | 1 | 48 | 0 | 0 | 5 | 37 | 0 |
| `docs/integration/external-provider-protocol.md` | 8144 | 123 | 76 | 49 | 11 | 3 | 55 | 0 | 0 | 5 | 76 | 0 |
| `docs/integration/external-provider-quickstart.md` | 2165 | 29 | 11 | 16 | 3 | 1 | 8 | 0 | 0 | 1 | 11 | 0 |
| `docs/integration/kyverno-rbac.md` | 1647 | 28 | 25 | 6 | 0 | 0 | 10 | 10 | 0 | 2 | 23 | 2 |
| `docs/integration/linux-hardening.md` | 5943 | 90 | 58 | 19 | 4 | 0 | 56 | 6 | 0 | 5 | 57 | 1 |
| `docs/integration/metrics.md` | 4309 | 147 | 73 | 22 | 0 | 1 | 119 | 0 | 0 | 5 | 69 | 4 |
| `docs/integration/policy-exceptions.md` | 5027 | 67 | 70 | 18 | 3 | 2 | 31 | 9 | 0 | 4 | 67 | 3 |
| `docs/integration/reconciliation.md` | 392 | 5 | 5 | 1 | 0 | 0 | 3 | 0 | 0 | 1 | 5 | 0 |
| `docs/integration/s3-evidence.md` | 8346 | 106 | 156 | 24 | 12 | 5 | 38 | 22 | 0 | 5 | 152 | 4 |
| `docs/integration/targeting-api.md` | 4750 | 81 | 80 | 16 | 5 | 0 | 44 | 9 | 0 | 7 | 79 | 1 |
| `docs/policy-bundles.md` | 33549 | 910 | 516 | 402 | 41 | 9 | 446 | 0 | 0 | 12 | 514 | 2 |
| `docs/policy-preview.md` | 6922 | 102 | 82 | 50 | 4 | 1 | 39 | 2 | 1 | 5 | 80 | 2 |
| `docs/releases.md` | 1872 | 37 | 14 | 8 | 5 | 2 | 15 | 5 | 0 | 2 | 13 | 1 |
| `docs/supporting-evidence.md` | 7052 | 181 | 100 | 29 | 3 | 2 | 107 | 32 | 0 | 8 | 96 | 4 |
| `vision.md` | 614 | 8 | 3 | 2 | 0 | 0 | 5 | 0 | 0 | 1 | 3 | 0 |
| **Total** | 173817 | 3293 | 2190 | 1095 | 157 | 56 | 1704 | 156 | 1 | 124 | 2131 | 59 |

## Open Questions

1. Does the maintainer have a machine-readable approved-word list for local use? The repository does not contain a dictionary, because the licence was not verified. If a local list is not available, word-level review stays manual. The answer changes the effort of the review, but it does not change the approach.
2. ~~Should the glossary be a published page on the documentation site?~~ Decided in task 1.1: yes. `docs/glossary.md` is in `site/publish-allowlist.txt` and is linked from `docs/README.md` and the architecture guide. Adding it to the allowlist is a publication decision. The pull request says so.
