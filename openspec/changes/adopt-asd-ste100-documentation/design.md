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

## Pilot findings (task 2.1)

Pilot on main faf939e: `README.md`, `vision.md` and `docs/README.md` (2,133 words before, 2,335 after). Conclusion: the method protects meaning for these three documents, so the change continues. The conclusion rests on one author and one reviewer pass and on no dictionary check.

**Lint result.** Hard findings went from 27 to 1 (`vision.md`, `synonym-rotation` for "validate" and "check"). Advisory findings went from 17 to 7. Dictionary check: not performed (`STE_WORDLIST` unset), so no word was checked against an approved-word list. The author chose plain words by judgment only.

**Remaining findings and reasons.**
- `vision.md` `synonym-rotation` ("validate" next to "check"): the two words name different actions. "Integrations must validate their evidence semantics" means confirm that the semantics are correct, and "check" in "assessment checks" is a noun. The lint does not tell a noun from a verb. Not changed, to keep the strength of the statement. Whether the official dictionary approves "validate" is not verified.
- Advisory `passive-voice`: "is planned" and "is deferred" (status wording, kept), "is pinned" (the image is pinned by digest, the actor is not stated in the source), "is published" (status of the first official bundle, kept), "is admitted" (the Pod is admitted in the walkthrough, the actor is Kyverno, kept to keep the order of events as in the source), "is read" in `README.md` is a false positive: it is "read-only" in "The command is read-only".
- One more false positive was found and fixed in the text: "It has read-only scanner evidence" was reported as present perfect ("has read"). The text now says "provides".

**Checks.** An extraction diff (script in `/tmp`, not committed) compared old and new text for code spans, fenced blocks, `<!-- -->` blocks, link targets, autolinks, headings, bold terms, HTML tags, numbers and status words (implemented, partial, planned, deferred, not implemented). Result: no difference. The three files contain no generated block. No heading changed. `scripts/ci/test_docs_lint.py` passes after that fix. One test read the content of `vision.md`: `test_write_baseline_and_ratchet_round_trip` in `scripts/ci/test_docs_lint.py` lowered the `semicolon` count of `vision.md` and so failed when the rewrite removed the semicolons. The pilot changed that test to use its own sample file, so the test no longer depends on the text of a document. Later batches must expect the same kind of dependence in the tests of the wrapper. No Go test reads the three files. Other readers: `scripts/ci/scope-rules.json`, `scripts/ci/test_acceptance.py` (fixtures with file names), `site/publish-allowlist.txt` and `.github/workflows/docs.yml` name them, as paths. The site build and link check are recorded in the pull request.

**Effort.** About 2,300 words took one author pass for the rewrite, two lint passes and one pass to write the extraction script. The script is reusable for the batches. The longest work was the long table cells in `docs/README.md`, because a cell cannot have a list and the lint limits each sentence to 25 words. Estimate for 170,000 words: the pilot suggests that table-heavy and list-heavy documents cost more than plain prose, and that review of meaning, not the rewrite, is the larger share.

**Glossary gaps and conflicts.**
- The glossary lists "installed provider" under "Do not write" for the built-in provider and the external provider. `docs/README.md` and `docs/assessment-providers.md` use "installed-provider descriptor and registry" for the built-in provider. The pilot kept the source wording, because the heading and the guide use it. The batch for `docs/assessment-providers.md` must decide one term.
- The glossary writes "download service" and the old `README.md` wrote "download-server" in prose. The pilot used "download service". No glossary change was needed.
- Terms without a glossary entry that the pilot kept: "OpenSpec change", "slice", "walkthrough", "quickstart", "readiness". The glossary does not list them. They were not added, to keep the change minimal.
- Table cells in `docs/README.md` use the words "guide", "item" and "row" for a document. The glossary has no term for it.

**Meaning review (old against new, sentence by sentence).** No change in a name, number, condition or order of steps was found. Judgment points, all kept as the closest STE form:
- `README.md` first sentence: "being built in Go ... targeting" became "is in development. The project writes it in Go. It targets". The progressive form is lost. The status sentence "Konstapel is in active development" follows, so the meaning stays.
- `README.md` charts paragraph: "digest-pinned controller image" became "The image is pinned by digest". The source does not say who pins it, and the new text does not either.
- `README.md` list of controller functions: a prose list became a bullet list. The items are the same.
- `docs/README.md` "until it lands" (vulnerability risk governance proposal) became "until the follow-up is available". The source word "lands" is an idiom. The new wording is the closest approved meaning, and a reviewer must confirm it.
- `docs/README.md` "native grants and withdrawal remain blocked on an upstream Kyverno release" became "stay blocked until an upstream Kyverno release". The source meaning is a dependency, and the new text keeps it.
- `docs/README.md` external provider item: the source sentence is ambiguous about what "its reference provider chart" belongs to. `docs/integration/external-provider-chart.md` shows that the chart belongs to the quickstart, so the new text puts it with the quickstart. The nested list is a structure change inside one item.
- `docs/README.md` evidence signing row: the status word "Implemented:" covered the whole cell in the source. The new text keeps one "Implemented." and then says "It covers" for each topic, so the status still covers all topics. The same method was used for the control coverage row.
- `vision.md`: "Trivy remains separately installed" is unchanged in meaning, but "remains" is not a simple verb form issue. It was kept.
No place needed the original wording to stay, except the "validate" word above.

**Method assessment.** The extraction diff caught one real problem in the author text: a status word added by mistake (the control coverage row had "Implemented" twice). The lint caught two long paragraphs and one false present perfect. The lint did not catch the loss of a progressive meaning or an idiom ("lands"), so the human meaning review is necessary and it was useful. The extraction diff does not check status words that are not in its list, and it does not check the meaning of prose. Recommendation for the batches: keep the extraction diff script (move it to `scripts/docs-lint` if the maintainer agrees), and keep the meaning review.

## Batch 3.1 findings (task 3.1)

Batch on main 63ae3a6: `ARCHITECTURE.md`, `docs/architecture/README.md`, `docs/releases.md`, `docs/images.md` (7,062 words before and 7,349 after, as the lint counts them; the task estimate of 6,100 was low). Dictionary check: not performed (`STE_WORDLIST` unset).

**Lint result.** Hard findings went from 74 to 6. Advisory findings went from 46 to 24.

**Remaining hard findings and reasons.**
- `synonym-rotation` "validate" and "check" (`ARCHITECTURE.md`), "verify" and "check" (`ARCHITECTURE.md`, `docs/images.md`, `docs/releases.md`): the words name different actions, or "check" is a noun or a job name (the `checks` job, "verify that `checks` ... succeeded"). Kept to keep the strength of the statement.
- `synonym-rotation` "remove" and "delete" (`docs/architecture/README.md`, `docs/images.md`): "remove the site" and "remove the containers" are not the same action as "delete the variable" or "delete the private key". Kept.
- `present-perfect` "has read" (`docs/architecture/README.md`): false positive. The text is "read-only permissions".

**Advisory findings.** Passive voice remains for status wording ("is planned", "are deferred"), for adjectives that the lint reads as passive ("reconciled policy resources", "versioned package contracts", "read-only") and where the source does not name the actor ("is rejected", "is attached", "is serialized").

**Checks.** The extraction diff (script in `/tmp`, not committed, extended with URLs, names, camel-case words, paths and modal words) shows no change in code, fenced blocks, comments, links, headings, bold terms, numbers and status words. Expected differences: list numbers in `docs/images.md` (two new numbered lists), and counts of "not", "cannot" and "must" that rise because contractions were written in full or because a sentence was split. Readers of the four files: `scripts/ci/test_image_signature_payload.py` reads `docs/images.md` and needs the `jq` line in "Verify" unchanged (it is unchanged, and the test passes). `docs/releases.md#automation-app` and `docs/images.md#verify` are linked from workflows and scripts, and no heading changed. No other test reads the four files. The site build passes.

**Meaning review (judgment points).**
- `docs/releases.md` "(one-time package visibility steps for owners, retries and conflicts included)": the source does not say what "included" refers to. The new text says that the linked section includes them.
- `docs/releases.md` "GitHub opens the release PR's `pull_request` runs held at Approval required" became "GitHub holds the `pull_request` runs ... at Approval required". The meaning is the same.
- `docs/releases.md` "even if `main` has moved" became "even if a newer commit is on `main`" (the present perfect is removed).
- `docs/releases.md` "confirm that its runs start" became "check that". `docs/releases.md` "pick up the fix" became "include the fix".
- `docs/releases.md` publish step 4 (61 words) became a nested list with the same five items.
- `docs/images.md` "Tests exercise ..." became "The tests run ... They check ...". "Exercise" is not a simple verb for a test. A reviewer must confirm that "run" fits policy generation and the handshake, and that "check" fits the other items.
- `docs/images.md` the sentence about `scripts/image/go-notices.py` (one sentence with a colon and four clauses) became short sentences, and the failure cases became a list. The review list for a version bump became a numbered list. "confirm" became "check". "should be removed" kept "should".
- `ARCHITECTURE.md` "Konstapel must account for plugin failures" became "must handle plugin failures".
- `ARCHITECTURE.md` "missing reports cannot erase targets" became "cannot delete targets".
- `ARCHITECTURE.md` "Only a package ... is also re-evaluated" became "Replay re-evaluates a package only when its capture records every evaluation input". The actor "Replay" is from the heading of the linked section.
- `ARCHITECTURE.md` "SelfService eligibility ... is rejected" stays passive because the source does not name the actor.
- `docs/architecture/README.md` was already in STE style. Only the lint findings changed.

**Effort.** About 7,300 words. Most of the work was the long sentences in `docs/releases.md` and `docs/images.md`. The extraction diff caught no wrong change. A review of the numbers in lists is needed because new numbered lists add numbers.

## Batch 3.2 findings (task 3.2)

Batch on main 6c0b403: `docs/development.md` and `docs/integration/alert-runbooks.md` (7,021 words before and 7,936 after, as the lint counts them; the task estimate of 7,000 matched the old size). Dictionary check: not performed (`STE_WORDLIST` unset).

**Lint result.** Hard findings went from 138 to 8 (`docs/development.md` 119 to 6, `docs/integration/alert-runbooks.md` 19 to 2). Advisory findings went from 52 to 33.

**Remaining hard findings and reasons.**
- `synonym-rotation` "verify" and "check", "validate" and "check", "confirm" and "check", "delete" and "remove", "fetch" and "retrieve" (`docs/development.md`), "remove" and "delete", "confirmed" and "check" (`docs/integration/alert-runbooks.md`): the words name different actions (a check that Renovate runs and a verification of a checksum, "delete the run" and "remove the finalizer", "deletions not yet confirmed" is a status word of the source, "fetch the chart" and "the system retrieves the result"). Where the two words did name the same action in the table of commands, the text now uses "check".
- `long-sentence` 29 words (`docs/development.md`, table cell of the shadow-mode allowlist): one enumeration of the paths that the allowlist skips. A split would break the table row, and the list is the statement.
- `present-perfect` "had uncommitted" (`docs/development.md`): false positive. The text is "whether it had uncommitted changes", simple past in a subordinate clause.

**Advisory findings.** Passive voice remains for status wording ("is pinned", "are held", "is disabled"), for test outcomes that name no actor ("is refused", "is validated") and where the source does not name the actor.

**Checks.** The extraction diff (script in `/tmp`, not committed) shows no change in fenced blocks, headings, links, URLs, bold terms, HTML tags, status words and numbers, with these expected differences: counts of "not", "no" and "cannot" (contractions written in full, split sentences); the list numbers 1 to 4 of one new numbered list in the Sigstore section; the code spans that the extraction misses in the source because they ran over a line break (`go get github.com/google/trillian@<v>`, `scripts/fetch-chart.sh cert-manager`, `fork/exec …test: no such file or directory`); one more `crypto/mldsa` span (see below); slash words that the rewrite splits ("create/smoke/delete", "chart/CLI" and similar in prose and in table headers) and one more mention of "CI", "LikeC4" and "DOM". The `must` count went from 11 to 10 (see below). Readers: `internal/observability/runbooks_test.go` (every `kubectl get` path of the runbooks against the CRDs and the five parts of each of the seven runbooks), `internal/observability/queries_test.go` (the `promql` blocks), `internal/charttest/starter_rules_test.go` (the runbook anchors and the custom rule example) and `scripts/ci/test_scope.py` (names `docs/development.md` as a path). They pass. No heading changed in either file. The anchors that alert rules and dashboards link (`alert-runbooks.md#konstapel...`) and the heading "Temporary Go toolchain holds" that `renovate.json` names are unchanged. The site build passes.

**Meaning review (judgment points).**
- `docs/development.md` "Update failures must be resolved with compatible pins, not by disabling the check" became "Resolve update failures with compatible pins. Do not disable the check." The imperative states the same obligation.
- `docs/development.md` "(`pkg/cryptoutils` imports it)" became "(its `pkg/cryptoutils` imports `crypto/mldsa`)". The pronoun "it" in the source had no clear antecedent. A reviewer must confirm that `crypto/mldsa` is the intended one.
- `docs/development.md` "Piping logs through `tee` preserves failures" became "A pipe through `tee` preserves failures". The meaning of "preserves failures" stays as in the source.
- `docs/development.md` "Before partitioning, full CI took about 26 minutes" became "Before the split into groups". "Partitioning" is the split of the acceptance matrix in groups.
- `docs/development.md` the `external-providers` and `providers` cells: the long enumerations became short sentences with the subject added ("The tests check", "They run", "The system retrieves ..."). Where the source had no actor, the new text uses "the system" or "the controller" for the host. "installed download server" became "installed download service" (the glossary term). The parenthesis "(`Uncertain`, `Unconfirmed`, later scans `PreviousScanUnterminated` ...)" became "gives `Uncertain` and `Unconfirmed`. Later scans give ...". A reviewer must confirm "gives".
- `docs/development.md` the `diagnostics/` list became a bulleted list of eight items, and the list of the scanned secret types of `scripts/ci/stage-evidence.py` became a bulleted list of eight items. The items are the same.
- `docs/development.md` "at least 15" in the run budget is kept as in the source (minutes).
- `docs/development.md` "Renovate's Devbox manager rejects" became "The Devbox manager of Renovate rejects". "currently" became "at this time". "used to be built" became "was built".
- `docs/integration/alert-runbooks.md` "For 5 minutes, Prometheus has had no target" became "has no target" (present perfect removed). The sense is the hold duration, as in the source. The same change applies to the other "has had/has been" forms of the Meaning paragraphs.
- `docs/integration/alert-runbooks.md` "Never silence these alerts by disabling verification, ..." became an introductory sentence and a list of five "Do not" instructions. Disable or tune a rule through its chart values.
- `docs/integration/alert-runbooks.md` KonstapelPublicationFailing: "Retained failures alone never fire it, and neither do transient failures of other runs ..." became two sentences. The "Meaning" paragraph states two conditions in two sentences ("two conditions are true"), as the source joins them with "and".
- `docs/integration/alert-runbooks.md` "once delivery catches up" became "when delivery is complete". The source phrase is a phrasal verb. A reviewer must confirm "complete".
- `docs/integration/alert-runbooks.md` the first table (alerts, groups, hold) and the table of outcome states are unchanged. The text of the second table intro keeps the meaning that the states mirror the status of the assessment owner.

**Effort.** About 8,000 words. The long enumerations in the acceptance group table cost the most. The extraction diff found no wrong change. It found two of my own mistakes while I wrote (a semicolon kept in a table cell and a wrongly cut sentence), and the lint found the rest.

## Batch 3.3 findings (task 3.3)

Batch on main 010d921: `docs/integration/external-provider-quickstart.md`, `external-provider-authoring.md`, `assessment-workflows.md`, `reconciliation.md` and `kyverno-rbac.md` (6,207 words before and 6,931 after, as the lint counts them; the task estimate was 5,700). Dictionary check: not performed (`STE_WORDLIST` unset).

**Lint result.** Hard findings went from 93 to 10. Advisory findings went from 54 to 34.

**Remaining hard findings and reasons.** All ten are `synonym-rotation`. The words name different actions: "delete" the scratch directory, a run or a `kubectl` object and "remove" a grant, an annotation or a RoleBinding (`external-provider-quickstart.md`, `assessment-workflows.md`, `reconciliation.md`, `kyverno-rbac.md`); the system "gets" a `Work` handle and a token "cannot fetch" a request (`external-provider-quickstart.md`); "verify" a signed provider or a Kyverno version and "check" a value or a test (`external-provider-authoring.md`, `kyverno-rbac.md`); "validate" a CRD schema or package and "check" a header or byte (`external-provider-authoring.md`, `assessment-workflows.md`); "confirm" a cancellation at the provider and "check" at the provider before an acknowledgement (`external-provider-authoring.md`).

**Advisory findings.** Passive voice remains in the two mutation lists of the conformance suite (`quickstart`: "an unlisted host is authorized", "a chunk is corrupted"). Each item names the fault that the suite injects, and the actor is the mutation itself. Other passive forms are status words ("is published", "is configured") or have no actor.

**Checks.** The extraction diff (script in `/tmp`, not committed) shows no change in fenced blocks, headings, links, URLs, comments, status words and numbers. Expected differences: counts of "not", "no", "never", "cannot" and "must" (contractions written in full, split sentences, "must" added to the `Start` obligations of the authoring guide), a few more code spans (`ERROR_REASON_INVALID_REQUEST`, `protojson`, `go test`, `descriptor.json`, `headers.txt`) where the rewrite repeats a name instead of a pronoun, slash words that the rewrite splits ("melange/apko", "worker/evaluator", "pass/fail", "Pod/Deployment") and the two bold list leads that changed wording ("The platform gives the team access, once for each namespace", "Konstapel does not notice the removal of a grant"). Readers: `internal/targeting/permission_matrix_test.go` (the ServiceAccount, aggregation label, resource and chart strings in `kyverno-rbac.md`), `api/v1alpha1/assessment_workflows_test.go` (the YAML examples of `assessment-workflows.md`), `scripts/examples/external-provider.sh` (quoted commands of the quickstart and authoring guide, run in full), `scripts/check-assessment-access.sh` (names the example files, not the text) and `scripts/ci/test_docs_lint.py`. They pass. No heading changed. The site build passes.

**Meaning review (judgment points).**
- `external-provider-quickstart.md` the long mutation lists became bulleted lists with the same items. The `malformed-request`, `idempotent-start`, `scan-input` and `operation-state` table cells were split into sentences. A reviewer must confirm that the retry list of `idempotent-start` ("use the same connection or a fresh connection, a later deadline, or come after the operation ended") keeps the source meaning.
- `external-provider-quickstart.md` "Never commit them" became "Do not commit them". "whatever address it dials" became "for each address that it dials".
- `external-provider-authoring.md` "A cancellation that cannot be confirmed leaves the termination `Unconfirmed`" became "If the controller cannot confirm a cancellation, the termination stays `Unconfirmed`". The actor "the controller" is new. The text of the `#563` scan-scope section ("Flag off", "Flag on") is unchanged apart from the sentence of the disposition of a revoked scan.
- `external-provider-authoring.md` the sentence on `Start` duties ("must record", "must return", "must fail", "must never run longer") keeps each obligation as a separate sentence.
- `assessment-workflows.md` "Scheduling is explicitly disabled (a limitation on `current`) when no evidence backend is configured or ready" keeps its passive form and moved the condition to the front.
- `reconciliation.md` is a historical record. The text keeps past tense, numbers, run names and digests. "The independent implementation contributes" became a bulleted list of eight items, and the "Regression tests cover" sentence became a list of four.
- `kyverno-rbac.md` "Verified for Kyverno chart 3.9.2 ... only" became "The project verified this grant for ... only". The actor "the project" is new, as in the records of dated runs. "Kyverno ... was removed as a SubjectAccessReview storm" became "Kyverno removed it because it caused ...". A reviewer must confirm that Kyverno (not Konstapel) removed the watchdog.
- `kyverno-rbac.md` "the recheck may no longer be needed" became "may be unnecessary". The strength of "may" stays.
- `kyverno-rbac.md` the "Recorded verification" paragraphs state the same observations with an actor ("the project") and in short sentences. The times (30 seconds, 54 seconds, 120 seconds, 60 seconds, two seconds, two minutes) did not change.

**Effort.** About 7,000 words. The conformance tables and the dated verification record cost the most.

## Batch 3.4 findings (task 3.4)

Batch on main 561eb4b: `docs/integration/assessment-loop.md`, `bundle-audit-walkthrough.md` and `external-provider-chart.md` (6,974 words before and 7,683 after, as the lint counts them; the task estimate was 8,600). Dictionary check: not performed (`STE_WORDLIST` unset).

**Lint result.** Hard findings went from 156 to 6. Advisory findings went from 73 to 25.

**Remaining hard findings and reasons.** All six are `synonym-rotation`. Each pair names a different action or a fixed name: the heading "Verify the release independently" (`bundle-audit-walkthrough.md`) and the heading "Verify and install" (`external-provider-chart.md`) must stay, because links and the `reference-provenance-v1` build type depend on headings, and the text near them also "checks" a value; "uninstall" a chart and "remove" recomputation (`external-provider-chart.md`); "validate" a retained package offline and "check" a header or a value; "get" as the RBAC verb of the worker (`get` on Namespaces) and "fetch" a payload; the operation status "confirmed" after a cancellation and "check" a value.

**Advisory findings.** Passive voice remains where the actor is unknown, or where the sentence states a status ("is not acknowledged", "is retained", "is shown"). Sentences with a known actor were rewritten.

**Which acceptance runs read these documents.** The only machine readers are `scripts/examples/reference-provider-signing.sh` (the signing fixture, acceptance group `providers`) and `scripts/ci/test_image_signature_payload.py`. The signing fixture fails if `external-provider-chart.md` stops quoting any of 15 lines, all in fenced blocks (the `Verify and install` commands and the keyed `TRUST` and `PULL` lines). The Python test requires the verbatim payload filter after each `cosign verify` of `bundle-audit-walkthrough.md`. The signing script builds the provenance build type from the anchor `#reference-provenance-v1` of `external-provider-chart.md` (the heading `Reference provenance v1`, which did not change). `bundle-audit-walkthrough.md` states that no CI workflow runs it. `assessment-loop.md` has no machine reader. `internal/charttest/reference_provider_test.go` and `scripts/examples/reference-provider-signing.sh` name `external-provider-chart.md` in comments.

**Checks.** The extraction diff (script in `/tmp`, not committed) shows no change in fenced blocks, headings, links, URLs, comments, status words and numbers. Expected differences: counts of "not", "no", "never", "only", "must" and "should" (contractions and split sentences, "should not publish" for "that should be published", "Each rejection has" for "for ... exact denial reason"), list numbers that the rewrite adds (the source-update steps of `assessment-loop.md`, the repeat steps of `bundle-audit-walkthrough.md`), a few more code spans (`diagnostics/`, `serverName`, `evaluation.json`) where the rewrite repeats a name instead of a pronoun, and slash words that the rewrite splits ("go.mod/go.sum", "regular/init/ephemeral"). The check also reports one status word ("implemented" to "Not implemented" in the sentence "Remote-cluster management is not implemented"), a case difference that the matcher counts. The signing script quote check (all 15 lines found with `grep -F`), `scripts/ci/test_image_signature_payload.py` and `scripts/ci/test_docs_lint.py` pass. The site build passes. No fenced block and no heading changed, so the live acceptance groups were not run locally. CI runs them.

**Meaning review (judgment points).**
- `assessment-loop.md` "Pass/fail/warn/ warning/error map to their corresponding C2P outcomes" keeps the original slash spelling, so no mapping changes.
- `assessment-loop.md` "No remote-cluster management is implemented" stays a passive status notice ("is not implemented").
- `assessment-loop.md` "not evidence that should be published" became "not evidence and you should not publish it". The strength of "should" stays.
- `assessment-loop.md` "the policy ... rejects ... for this policy's exact denial reason" became "rejects ... Each rejection has the exact denial reason of this policy". A reviewer must confirm the same check.
- `assessment-loop.md` the lists of "capture.json version 1 holds" and of the completeness conditions are bulleted lists with the same items.
- `bundle-audit-walkthrough.md` "This page is run by hand; no CI workflow runs it" became "A person runs this page by hand. No CI workflow runs it". The statement that CI does not run the page is unchanged.
- `bundle-audit-walkthrough.md` the step 10 troubleshooting note became three numbered repeat steps. The `kubectl create -f - <<<` command is unchanged. "In the run where we saw this" and "We saw this once" keep the first person of the source.
- `bundle-audit-walkthrough.md` "The profile resolved only after the controller fetched ..., verified ..., and validated the content" became "completed three actions". The third action reads "verified that the content is valid".
- `external-provider-chart.md` "Verifying and installing the digest-pinned image is the installation boundary, not proof from the endpoint" became "The installation boundary is the step where you verify and install the digest-pinned image. It is not proof from the endpoint." A reviewer must confirm the meaning.
- `external-provider-chart.md` "This procedure has not been run against GitHub-generated provenance" became "The project did not run this procedure against GitHub-generated provenance". The actor "the project" is new.
- `external-provider-chart.md` "Cosign up to 3.1.3 also counted the publisher's attestations as signatures" keeps the version numbers. The colon after "signature itself" became a sentence break.
- `external-provider-chart.md` the "Tests" list: long items became nested lists with the same members. The sentence "a ServiceAccount without the role is refused" keeps its passive form.
- `external-provider-chart.md` "Roll back" stays as the name of the operation (heading "Rollback limits"). The sentence of the evaluator compatibility bullet changed from one sentence to three, with the same two cases.

**Effort.** About 7,700 words. The chart document (Install steps, Tests list) cost the most.

## Batch 3.5 findings (task 3.5)

Batch on main 738d97d: `docs/integration/targeting-api.md` (4,750 words before and 5,051 after, as the lint counts them; the task estimate was 5,100). Dictionary check: not performed (`STE_WORDLIST` unset).

**Lint result.** Hard findings went from 81 to 6. Advisory findings went from 80 to 30.

**Remaining hard findings and reasons.** All six are `synonym-rotation`. Each pair names a different action or a fixed name: "validate" the parameters that a provider selection checks and "check" a value; "delete" a policy (the Kubernetes verb and the `Delivery.Withdraw` operation) and "remove" a policy from the desired set (the `Removal` step and the `Retained` list); "fetch" a source and "get" a standard selector (`AsSelector()`); "display" and "show" of the text of a diagnostic; "fix" a profile and "repair" drift (the term of the drift-repair function); "verify" a command and "check" a value.

**Advisory findings.** Passive voice remains where the actor is unknown, or where the sentence states a status ("is scoped to", "is pinned", "are sorted").

**Which tests read this document.** `internal/targeting/fixtures_test.go` (`TestDocsCiteEveryResolverFixture`) requires that the guide cites every `testdata/targeting/resolver/*.yaml` fixture, and no other. `internal/observability/guides_test.go` (`TestOwningGuidesDocumentSignals`) requires, in the section `## Metrics`, the link `metrics.md`, the text `domain="targeting"`, every targeting metric name and existing `Test...` names. `internal/controller/live_test.go` (`docCommands`, `live` tag) runs the commands of the first `sh` block after `### Troubleshooting`. `scripts/ci/test_acceptance.py` and `scripts/ci/test_scope.py` use the path as a path-filter sample, and several other tests and comments name it. The two Go tests, the Python tests and a `go vet -tags live` build pass. The live tests were not run, because no fenced block changed and CI runs the acceptance groups.

**Checks.** The extraction diff (script in `/tmp`, not committed) shows no change in fenced blocks (six, byte-identical, including the indented block in the diagnostics list), headings, links, URLs, comments, status words and code spans. Expected differences: one more "UID" ("the old UID"), counts of "not", "no", "never", "cannot", "must" and "only" (contractions and split sentences, "Therefore" sentences, list items that lost their semicolons). The site build passes.

**Meaning review (judgment points).**
- The "Readiness recheck" bullet keeps its single bullet, with sentences split. The list of cases in which Delivery never writes became four sentences with the same members. "being deleted" became "marked for deletion".
- The "Conflicts" bullet keeps the ambiguity of "a resource without Konstapel's labels and a controller reference to this binding".
- "can't withdraw a newer revision" became "cannot withdraw a newer revision". "can also be run ... given an explicit kubeconfig, context and output directory" became "You must give an explicit kubeconfig". The strength of the requirement is the same, because the script needs those three inputs.
- The list of the check revision inputs became a bulleted list with the same seven members.
- The sentence "A projection older than 2 minutes, or withdrawn ..., exposes no binding series and ..." became two sentences with the same conditions and the same result.
- Semicolons in lists became sentence breaks or plain list items.

**Effort.** About 5,000 words. The Rendering and Readiness recheck lists cost the most.

## Batch 3.6 findings (task 3.6)

Batch on main 46fefbb: `docs/integration/policy-exceptions.md` (about 5,030 words before and 5,296 after, as the lint counts them; the task estimate was 5,700). Dictionary check: not performed (`STE_WORDLIST` unset).

**Lint result.** Hard findings went from 67 to 4. Advisory findings went from 70 to 39.

**Remaining hard findings and reasons.** All four are `synonym-rotation`. "confirm" (what a live test shows) and "check" (what a script or the webhook does). "remove" (an annotation, a finalizer, a webhook) and "delete" (the Kubernetes verb and the `kubectl delete` operation). "validate" (the CRD validation of the examples and the validation of a renewal) and "check". "erase" (the loss of the only copy of a revocation) and "delete". Each pair names a different action. Kept to keep the strength of the statement.

**Advisory findings.** Passive voice remains for status wording ("is blocked", "is recorded", "is rejected", "is kept") and where the source does not name the actor.

**Which files read this document.** No Go test or script reads its text. Several tests and comments name its path (`internal/hardening/split_exceptions_test.go`, `internal/controller/exception.go`, which quotes the path in an admission message). Other documents link to its anchors: `README.md` (the page), `docs/charts.md` (`#acceptance-admission`, `#revocation-processing`), `docs/policy-preview.md` (`#revocation`), `docs/integration/linux-hardening.md` (`#engine-expiry-gate-kyverno-1192`, `#engine-namespace-identity-gate-kyverno-1192`). No heading changed. The Go tests of `api/v1alpha1`, `internal/exception`, `internal/hardening`, `internal/observability` and `internal/charttest` pass, and so do the Python tests in `scripts/ci`. The live tests were not run, because no fenced block changed and CI runs the acceptance groups.

**Checks.** The extraction diff (script in `/tmp`, not committed) shows no change in fenced blocks (six, byte-identical), headings, links, URLs, comments and status words. Expected differences: counts of "not", "no", "never", "cannot", "must" and "only" (split sentences, contractions, added "Therefore" sentences), two more "CRD", one more "group 4", one more `Terminating` ("stays `Terminating` too"), and the multi-line code span that the script cannot match. The site build passes.

**Meaning review (judgment points).**
- "not when an engine stopped granting" became "not when an engine no longer granted" (the `-ing` form is not a simple verb form). The same change was made for "evidence that any engine has stopped granting" ("no longer grants").
- The list of webhook configuration checks in "Revocation processing" became a bullet list with the same five conditions. "is not being deleted" became "is not marked for deletion".
- "Missing or `null` is rejected" became "The CRD rejects a missing or `null` selector", because the introduction says that the CRD enforces the rules. "Blank or whitespace-only values are rejected" became the same form.
- "Resources ... read as `false`" and "a policy that is now `Forbidden` and one whose configuration cannot be resolved" keep the source wording, including the ambiguity of "one".
- "has read the record back ... and found it matching" became "reads the record back ... and finds a match".
- "Do not work around the gap with a Konstapel workload webhook" became "Do not use a Konstapel workload webhook to avoid the gap".
- "has not been backported to" became "the fix is not backported to".
- "If one replica enforced expiry, it would have denied about half" became "it would deny about half". The condition and the result are the same.
- "Widening the scope means creating a new resource" became "To widen the scope, create a new resource".
- "Re-read, check that you still mean to revoke" became "Read the exception again. Check that you still intend to revoke".
- Table cells with semicolons became sentences. The access table row for the gated ClusterRole became a longer cell with short sentences, because a cell cannot have a list.

**Effort.** About 5,000 words. The revocation processing and revocation record sections cost the most, because of the strength of the statements (may, must, only, never) and the number of conditions.

## Batch 3.7 findings (task 3.7)

Batch on main 195b902: `docs/integration/metrics.md` (4,309 words before and 4,552 after, as the lint counts them, including the generated catalog table; the task estimate was 5,100). Dictionary check: not performed (`STE_WORDLIST` unset).

**Lint result.** Hard findings went from 147 to 54. Advisory findings went from 73 to 64. 52 of the 54 hard findings are in the generated catalog table between `<!-- catalog:begin -->` and `<!-- catalog:end -->`. The table comes from `internal/observability/catalog.go` through `go test ./internal/observability -update`, and a test fails if it differs. The table was not edited. Outside the generated table, hard findings went from 95 to 2.

**Remaining hard findings and reasons.** Outside the table, both are `synonym-rotation`. "confirm" (a deletion that storage did not confirm, in the cleanup gauge row) and "check" (what the test or the scrape does). "remove" (the test removes access from a ClusterRole) and "delete" (the Kubernetes verb for a binding or a pod). Each pair names a different action. Inside the generated table: 49 semicolons, one 27-word sentence, "begin" (the marker `catalog:begin`, a false positive) and "display" (in a catalog help text). A change to these needs a change to the `Help`, `Availability` or `Reset` strings in `catalog.go`. That change is outside a documentation batch, because it also changes `testdata/observability/exposition.txt`, the exposition that the tests pin.

**Advisory findings.** Passive voice remains where the actor is unknown or irrelevant, or where the sentence states a state ("is enabled", "is deleted", "is refused"). The scenario tables describe states of a test. Four present-perfect findings remain: "has closed" in the status table (a status word, the state of a run) and three in the generated table.

**Which files read this document.** `internal/observability/catalog_test.go` (`TestCatalogDocumentation`) requires the two catalog markers and the exact generated table. `internal/observability/queries_test.go` requires that every `promql` block of this page and of `alert-runbooks.md` is an evaluated case in `testdata/observability/queries.cases.yaml`, and the other way round. `internal/observability/guides_test.go` requires the link `metrics.md` in the `## Metrics` section of the owning guides. `scripts/ci/test_scope.py` uses the path as a path-filter sample. Several documents link to its anchors (`#producers`, `#integrated-acceptance`). No heading changed. These Go tests and the Python tests pass. The live test `TestLiveHelmMonitoring` is the subject of the text, and no test reads the text. No fenced block changed, so live acceptance was not rerun locally and CI runs it.

**Checks.** The extraction diff (script in `/tmp`, not committed) shows no change in fenced blocks (the 11 `promql` blocks are byte-identical), headings, links, URLs, comments, status words and numbers. It also shows no change in the set of backticked names, which include every metric name, every label name and every label value. Expected differences: one more `warn` code span ("counts `warn` as `unknown`", where the source said "counts it") and one fewer "no" (a rewritten sentence). The generated table is byte-identical. The site build passes.

**Meaning review (judgment points).**
- The `latest_closed` paragraph followed the "Stale evidence" bullet with no blank line, so Markdown renders it as part of that bullet. The new text keeps it in the bullet, with the same render, and splits it into short sentences. The source probably meant a separate paragraph. The structure was not changed.
- "A stalled owner ... all its families while HTTP scrapes still succeed" became "loses readiness and all its families, but HTTP scrapes still succeed". The contrast is the same.
- "Deleting a binding removes its series" became "A deleted binding loses its series". The source does not name an actor, and the new text does not either.
- "keeps serving old values" became "does not continue to serve old values".
- "It is not missing evidence (that is `missing`)" became "because `missing` is the state for missing evidence". The explanation is the same.
- The "No leader" scenario: "the firing `KonstapelBindingUnresolved` resolves" became "the `KonstapelBindingUnresolved` alert that was firing resolves". In the measured table, "90s after" (after what is not stated in the source) became "90s later", so the ambiguity stays.
- "firing" as a state ("firing 146s after the run closed") became "fired" in the measured table where a time is given. The measured value is the time of the first firing, as in the source. The meaning of the numbers is the same.
- The baseline scenario "`no_targets` with zero counts and no completeness" became "`no_targets` appears with zero counts and no completeness". The source does not say which binding. The new text does not either.
- "as an operator would" became "as an operator does". "Tunes them ... `KonstapelCleanupBlocked` disabled and later re-enabled" became "disabled and later enabled again".
- Semicolons in tables and lists became sentence breaks. A table cell with a list of conditions became short sentences.

**Effort.** About 3,600 words outside the generated table. The scenario tables cost the most, because a cell cannot hold a list and each sentence must stay at 25 words or fewer.

## Batch 3.8 findings (task 3.8)

Batch on main e4c9e4e: `docs/control-coverage.md` (4,854 words before and 5,408 after, as the lint counts them; the task estimate was 6,300). Dictionary check: not performed (`STE_WORDLIST` unset).

**Lint result.** Hard findings went from 57 to 3. Advisory findings went from 70 to 36.

**Remaining hard findings and reasons.** The Status blockquote has nine sentences. It is the implementation-status notice, so its content stays as it is. A blank `>` line now splits it into two paragraphs. "begin" is the generated-block marker (for example `coverage-inventory:begin`), a false positive, as in batch 3.7. "verify" and "check" name different actions (a signature or digest verification, and a test or a reader check).

**Which files read this document.** `internal/coverage/doc_test.go` (`TestControlCoverageDocExamples`) requires the seven generated blocks byte for byte, the golden text excerpt, and two prose sentences. The rewrite split the sentence about `policyParameters` into two sentences, so the test pin now holds the new wording. The pin still checks the same claim: policy parameters never hold values of the OSCAL parameters of the control. The "not additive" sentence did not change. `README.md`, `docs/supporting-evidence.md`, `docs/release-readiness.md`, `docs/integration/assessment-contract.md` and `docs/integration/linux-hardening.md` link to this page and its anchors. No heading changed. `go test ./internal/coverage`, `scripts/ci/test_docs_lint.py` and `scripts/ci/test_scope.py` pass.

**Checks.** The extraction diff (script in `/tmp`, not committed) shows no change in the 13 fenced blocks, the generated markers, headings, links, URLs, comments, numbers and status words. The set of control IDs is identical. Expected differences: one more `EvidenceScopeMismatch` and two more `s3store.ValidatePackage` code spans, one more `set-parameter`, and modal-word counts from split sentences and a contraction written in full. The site build passes.

**Meaning review (judgment points).**
- "If the profile selects the same control more than once, the control counts once" became "The profile can select the same control more than once ... The control then counts once". "then" keeps the condition.
- "A report built for another time is refused (`EvidenceScopeMismatch`)" became "The reader refuses a report that is built for another time". The reader is the actor in the surrounding text.
- "Coverage is bounded by each rule's and statement's authored description" became "The authored description of each rule and statement bounds the coverage".
- "In either case neither `none` nor `partial` can be claimed" became "In both cases, you cannot claim `none` or `partial`". The strength is the same.
- The condition list for attribution ("attributed only when ...") became a list of simple sentences under "all of these are true", so no "must" was added.
- The "can break the contract" paragraph and the `integration` table cell became short sentences.

**Effort.** About 4,900 words. The Limitations code table is unchanged. The sentences that a test pins cost the most, because each one needs the test and the text to agree.

## Batch 3.9 findings (task 3.9)

Batch on main af20443: `docs/integration/linux-hardening.md` (5,943 words before and 6,149 after, as the lint counts them; the task estimate was 6,600). Dictionary check: not performed (`STE_WORDLIST` unset).

**Lint result.** Hard findings went from 90 to 7. Advisory findings went from 58 to 51.

**Remaining hard findings and reasons.**
- `long-sentence` 29 words in the first warning of "Migrating to 0.2.0" ("If you stage a permissive 0.2.0 binding ... become self-service where they were `Forbidden`."). The warning states when checks become self-service. It is kept verbatim for safety (see the security review below).
- `semicolon` in the NIST mapping table ("One declared privilege and configuration restriction; no observed privilege transitions"). Tables keyed by check IDs stay byte-identical in this batch.
- `synonym-rotation` "validate" and "check" (validate the runtime side, and a check as a noun), "verify" and "check" (verify that a replacement is `Forbidden`, and a check as a noun), "retrieve" and "get" (content that cannot be retrieved, and `kubectl get` and "gets the Linux rules"), "delete" and "remove" (delete a binding, and the garbage collector removes engine policies), "fetch" and "get" (fetch the upstream directories, and "gets the Linux rules"). Each pair names a different action or a fixed name. The "verify" sentence is a security statement and is kept verbatim.

**Advisory findings.** Passive voice remains where the source does not name the actor and a new actor could change an admission or exception statement ("is denied", "is admitted", "is rejected", "is recorded", "is never substituted"), and for status wording ("is published", "is enabled", "are blocked"). One `present-perfect` finding ("has seven") is a false positive: "has" is the main verb.

**Which files read this document.** `internal/bundle/hardening_test.go` (`TestHardeningIdentityMappingIsDocumented`) requires a row of the identity mapping table for each of the seven identities. `internal/hardening/export_test.go` (`TestSavedBundlePackageResolvesAllReferences`) finds the sentence "Inspect a saved package with these commands." and runs every command of the next `sh` block against a saved package. Both the table and the sentence are byte-identical. `docs/policy-bundles.md` and `docs/release-readiness.md` link to four anchors (`#independently-reported-revision-oci-020`, `#migrating-to-020`, `#exceptions-across-the-split`, `#background-assessment-and-rollout-tasks-4446`). No heading changed. Other files name the path only (`docs/README.md`, `docs/integration/assessment-loop.md`, `docs/examples/bundles/linux-hardening-0.2.0.yaml`, comments in `internal/controller` and `internal/exception` tests). `go test ./internal/hardening`, the identity-mapping test of `internal/bundle`, `scripts/ci/test_docs_lint.py` and `scripts/ci/test_scope.py` pass. Local `task check` was not run: the host load average was about 19 and a live `go test` of another task was running. The change touches only this document and OpenSpec files, so CI `checks` is the full check. No fenced block changed, so live acceptance was not rerun locally. The CI scope classifier (`scripts/ci/classify.py`) reported the document as an acceptance input but did not require full acceptance for this diff, so CI skipped `acceptance-live`. The `acceptance` gate passed with that result.

**Checks.** The extraction diff (script in `/tmp`, not committed) shows no change in the three fenced blocks, headings, links, URLs, comments, code spans and status words. The set and the counts of the check IDs in code spans (nine IDs) are identical, and so is the set of `Test...` names. Every table row is byte-identical, except the three prose cells of the CLI fixtures table (no check ID, same paths and numbers). The blank line that splits the CLI fixtures table in the source is kept, so the render does not change. Expected differences: three bold leads that contained a contraction or an `-ing` verb ("What the evidence is, and is not", "Rollout from Audit to Deny", "Watch admissions and continue the assessment"), the list numbers 1 to 5 of the new list of the staged order, one more "ID" and "OCI 0.2.0" (a repeated subject), and modal-word counts ("not" 51 to 61, "cannot" 4 to 7, "only" 36 to 37, "never" 28 to 27) from contractions written in full, split sentences, "only those rules" for "nothing besides those rules" and "The procedure did not change the old binding" for "the old one was never touched". The site build passes.

**Security-statement review (second pass).** Each trust, authorization, enforcement (Audit or Deny), exception-eligibility, privilege and capability statement was compared old against new for actor, condition, scope, negation and modal strength. The page has no "non-negotiable" statement. Result: no statement changed its actor, condition, scope, negation or modal strength. Kept verbatim for safety: both `Forbidden` warning blocks, "Forbidden precedence is per check", "At no step does any check ... was `Forbidden`", the `hostUsers: false` exemption sentence and the `runAsNonRoot` rules, the Windows bullet of "OS convention" ("must record ... never as passing Linux coverage or as accepted risk"), the model rules of the capabilities and seccomp matrices, the denial and admission sentences of the live tests, "A profile that names ... must name both replacements instead", the dry-run verification of step 2, step 3, the rollback rules ("Never edit, create or delete generated `ValidatingPolicy` objects"), the exception-expression bullets and the blocked native grant cases. Judgment points of the review:
- "every binding that restricts exceptions (any binding whose profile leaves a check `Forbidden`, in `Audit` or `Deny`)" became "A binding restricts exceptions when its profile leaves a check `Forbidden`, in `Audit` or `Deny`. Stage the 0.2.0 counterpart of every such binding". The set of bindings is the same, and "*before*" stays.
- Step 5: "deleting an old restricting binding while an old permissive one remains makes the old checks self-service again" became a conditional sentence with the same condition and result.
- "fails if any is admitted where it or its original was `Forbidden`" (`TestSplitHardeningStagedRestrictionOrder`) became "where the check, or its original, was `Forbidden`". The source pronoun "it" refers to the check, as in "At no step does any check ... become self-service where it or its original was `Forbidden`". A reviewer must confirm.
- "A setting you omit defaults to `Forbidden`, so copying it to only one half never widens the other half" became two sentences with "never" kept.
- "use the migration rather than editing an enforcing profile" became "Use the migration. Do not edit an enforcing profile." The section "Migrating to 0.2.0" already states "Do not edit the profile or binding that currently enforces", so the instruction is not stronger than the page.
- "the old one was never touched" (rollback before step 5) became "The procedure did not change the old binding". The actor "the procedure" is new.
- "no `matchConditions` are added" became "Rendering adds no `matchConditions`". The actor "rendering" is new. The list describes rendered instances against the variant.
- "Null ... lists are treated as empty, as upstream does" became "The variant treats null ... lists as empty". The actor "the variant" is new.
- "failure to start the probe or read its UID mapping fails acceptance instead of passing with unvalidated runtime evidence" became "If the probe does not start, or if its UID mapping cannot be read, acceptance fails instead of a pass with unvalidated runtime evidence".
- "A test fails if a variant changes without the suites being re-run and the evidence re-recorded" became "If a variant changes, a test fails until the suites run again and the evidence is recorded again". The test fails unless both steps occur, as in the source.
- "Workloads that existed before a Deny binding (and so were never admitted under it) are reported with ..." became two sentences ("Some workloads existed ... These workloads are reported with ..."). The statement applies to all such workloads, as in the source.
- "Workloads that genuinely can't comply need an exception once exception support is enabled; until then they block Deny" became three sentences with the same condition ("When exception support is enabled") and the same result ("Until then, they block Deny").
- "Denied creates and updates surface to the workload owners" became "The workload owners see denied creates and updates".

**Meaning review (other judgment points).**
- "The controller serves them alongside the original privileged-container check, with bounded NIST mappings, ..." became "The work includes ...". The source attaches the list to the serving. A reviewer must confirm "The work".
- "following [kind #3436]" became "as [kind #3436] describes".
- "keyed by the validation's index" became "Its key is the index of the validation".
- "`variants.json` and its test pin this down" became "pin this" (phrasal verb removed).
- "Replace ... wholesale" became "Replace all of ...". "Kyverno 1.19.2 keeps honouring" became "continues to honour".
- The "Verification" paragraph of "Exceptions across the split" became two paragraphs in the source order, because it had more than six sentences. Five other paragraphs were split for the same reason, with no change in sentence order.
- List items that ended with semicolons now end with periods, as in batch 3.8. `TestInvalidMappingsAreRejected` covers nine references, which are now a bulleted list with the same members.

**Effort.** About 6,100 words. The migration procedure and the exceptions across the split cost the most, because of the second pass on each security statement.

## Batch 3.10 findings (task 3.10)

Batch on main 5c017c8: `docs/integration/assessment-contract.md` (10,295 words before and 10,660 after, as the lint counts them, with tables and fenced blocks; the task estimate was 6,800). Dictionary check: not performed (`STE_WORDLIST` unset).

**Lint result.** Hard findings went from 133 to 16. Advisory findings went from 137 to 113.

**Remaining hard findings and reasons.**
- `semicolon` (7) in the role grants of the "Access control" table (`get/list/watch/create/delete ...; get ...`) and in two cells of the "Metrics" table. The grants and the metric rows are an authorization and metric reference, and the Metrics section is read by a test, so both tables stay byte-identical.
- `long-sentence` (3), all in tables kept byte-identical: the `NotPerformed` row of the scan disposition table (29 words), and the `Pending` row of the run phase table (31 and 28 words).
- `synonym-rotation` (6): "validate" and "check" (the publisher validates descriptor scope, and "check" as a noun), "verify" and "check" (the `Stage` method verifies the directory), "remove" and "delete" (the `Delete` method removes owned objects), "retrieve" and "get" (a retrieved result, and the `Get` call), "confirm" and "check" (the `Confirmed` state, and "check" as a noun), "repair" and "fix" (delivery repairs a policy, and "fix" in a different sense). Each pair names a different action or a fixed name.

**Advisory findings.** Passive voice remains where the source does not name the actor, and a new actor could change an authorization or status statement ("is denied", "is recorded", "is frozen", "is set"). One `present-perfect` finding ("have stopped") is inside the `NotPerformed` table row, which is byte-identical.

**Which files read this document.** `internal/observability/guides_test.go` (`TestOwningGuidesDocumentSignals`) cuts the section "## Metrics", and requires the link to `metrics.md`, the text `domain="assessment"` and every metric name of the assessment domain. The heading and the section prose that names these items are unchanged, and the metrics table is byte-identical. `internal/controller/scan_walkthrough_doc_test.go` pins the link `assessment-contract.md#unconfirmed-termination` in `scan-walkthrough.md`. No heading changed, so this anchor and the other anchors that nine documents and the scan walkthrough link (`#scan-authorization`, `#freeze-and-dispatch`, `#scan-phases-and-deadlines`, `#revocation-and-cancellation`, `#run-failures-and-the-operation`, `#polling-and-cancellation-budgets`, `#scan-disposition`, `#collector-evidence-rules`, `#package-export`, `#capture-revisions-correlation-and-engine-limits`) still resolve. The page quotes no pinned sentence of the walkthrough test. The statements "The flag is off by default" and "off by default and is not a chart value" are kept. `site/publish-allowlist.txt` lists the page.

**Tests run.** `TestScanWalkthroughDocumentIsRunnable` (`internal/controller`) and `TestOwningGuidesDocumentSignals` (`internal/observability`) pass, as do `scripts/ci/test_docs_lint.py` (35 tests) and `scripts/ci/test_scope.py`. `python3 scripts/agents/select-task.py --check` passes. `openspec validate --all --strict` fails only for `add-policy-bundle-distribution` (21 of 22 items pass), the known failure. The site build passes. Local `task check` was not run: the host load average was above 10 and live `go test` runs of other tasks were active, so CI `checks` is the full check. No fenced block changed, so live acceptance was not rerun locally.

**Checks.** The extraction diff (script in `/tmp`, not committed) shows no change in any fenced block, heading, link, URL, comment, status word, bold lead or italic term. Expected differences: code-span pairing artifacts around "Under `Warn` or `Ignore`" (the source code span crossed a line break), one more "`ScanReady`" and "CRD" and "API" (a repeated subject), "payload 3" twice more (see below), and modal-word counts ("not" 83 to 85, "only" 75 to 76) from split sentences. Every negation of the source has a counterpart in the new text. Tables keep their rows. The only table cells with changed text are "Implements `publication.Publisher`. Does not edit the files above." (the `;` is now a full stop), the `Stage` and `Recover` cells of the `Publisher` table (the `;` is now a full stop), and the `Completed` row of the run phase table. The site build passes.

**Meaning review (judgment points for a reviewer).**
- Compatibility statements. "Releases from 0.6.0 read combined packages", "which is off by default and is not a chart value", "Readers ship first, so a rollback to 0.6.0 still reads these packages", "0.5.0 and earlier refuse combined packages explicitly: their record reader reads version 1 only", "A reader that does not know a role rejects the descriptor (fail closed)", the provider record version 2 and 3 statements, and "no release before this one parses `summary.json`" keep actor, version, condition and strength. "With it" became "With the flag", which is the flag `--combined-scan-evidence`.
- The source sentence "A package whose capture is a Kyverno payload 3 (every new run from this release; the controller writes it, and it needs 0.4.0 or later to read) ..." became three sentences: the package records the boundaries, "Every new run from this release has a payload 3 capture", and "The controller writes it, and a reader needs 0.4.0 or later to read it". The subject of "it needs ... to read" is the payload, so "a reader" is the actor of "read". A reviewer must confirm.
- The source had the doubled word "Replay replay also re-evaluates it from its files alone". The new text reads "Replay of a payload 3 package also re-evaluates it from its files alone". The source sentence follows the sentence about payload 2, where replay reports re-evaluation as unavailable. The subject "it" is therefore the payload 3 package, as in `docs/assessment-providers.md` ("so a package alone re-evaluates to its closure evaluation"). A reviewer must confirm.
- "An `AssessmentProvider` that lists `Scan` makes scans available; only this block authorizes one" became two sentences with "Only this block authorizes one, within the targets of the binding". The status notice (blockquote) is byte-identical.
- "Roles ... are denied create, update and patch" became a list of the same roles. The sentence "Only `konstapel-compliance-admin` writes bindings" is unchanged.
- "A run that is too early is not refused: its scan stays `Pending`" became "The controller does not refuse a run that is too early. Its scan stays `Pending`". The actor "the controller" is new, and the dispatch is by the controller in the source.
- "If the status write of the first plan is lost after its run was created (another writer changed the binding), the next plan reads ... and adopts ..." became "Assume that the status write ... is lost ... In this case, the next plan reads ... It adopts ...". The condition and result are the same.
- "The controller ignores status that someone sends through the main resource" (source: "is ignored", and the next sentence says that only the controller holds status write access), "The admission policy overwrites any value that the creator supplies", "The policy overwrites user-supplied values" and "The API server reports each violation on its own field" name the actor that the source left out. The actors are the ones that the surrounding text names.
- "Content that could not be frozen, ... produce a `Diagnostic` with reason `ContentUnavailable`, ..." became a bulleted list of the five cases with the same reason list after it. The source gives no one-to-one mapping, and the new text gives none.
- "`ExportRequest.CoverageOmitted` is told why" became "`ExportRequest.CoverageOmitted` receives the reason".
- "Downgrading the CRD to a release without the block prunes it from responses" became "If you downgrade the CRD to a release without the block, the CRD prunes the block from responses". The `Replay` and verification test lists are split into bullets with the same test names.
- Long sentences that held lists (settings written once at the freeze, `Start` carries, `ScanReady` reasons, the "Readers refuse ambiguity" cases, projection exclusions) became lists or sentences with the same members and the same order.

**Effort.** About 10,700 words with tables. The scan authorization, freeze and dispatch, and combined package sections cost the most, because of the second pass on each authorization and compatibility statement. The sections "Revocation and cancellation", "Run failures and the operation", "Polling and cancellation budgets" and "Unconfirmed termination" and the recovery procedure of the scan block were already in short sentences. Only the hard findings were fixed there, and their text is unchanged.

## Batch 3.11 findings (task 3.11)

Batch on main 76815d9: `docs/integration/evidence-signing.md` (6,546 words before and 6,672 after, as the lint counts them, with tables and fenced blocks; the task estimate was 7,600). Dictionary check: not performed (`STE_WORDLIST` unset).

**Key-handling statements kept verbatim.** The task requires that every verification command and key-handling statement stays exact. This batch reads "key-handling statement" as a statement about how keys are generated, stored, loaded, decrypted, read, cleared, distributed, rotated or deleted, who can read them, and what Konstapel never does with a key. These statements are byte-identical, with their punctuation, also where the lint reports a finding:
- the first paragraph of "Keys", the "Keys" table, the sentence about the Secret entries, the Secret entries table, and the paragraph "Other key types ...", which includes the scrypt and memory limits;
- "Konstapel never creates, rotates, or deletes signing keys; ..." and the instruction "Create a versioned key pair as a Secret in the controller namespace (...)";
- "Cosign prompts for the password ...", "Give `cosign.pub` to auditors through a channel they already trust, never inside an evidence package." and the next sentence;
- all of "Rotate a signing key" (the four steps, the pending-keys paragraph and "A run whose signature is already stored ...");
- in "Signing readiness": "Messages name the failed check and never contain key bytes or the password." and the paragraph about Secret reads ("The controller does not watch Secrets. ...");
- all of "Who can read signing keys";
- steps 2 and 3 of "Signed publication" (no private key read on recovery; load, pinned-key requirement, refusal of a different key, acceptance of a re-encrypted key);
- "Historical public keys" and "Trust withdrawal after a compromise" (all bullets);
- "It reads the key with its existing Secret `get` in `konstapel-system`" (the link text now wraps differently), step 2 of "Request recovery" after the command ("The key must be in a Secret of exactly that name ..."), step 3 of "What the controller does" ("Signs or reuses"), "The message gives the cause without the Secret's name.", and the words of "the controller logs, which name the run and request but carry no key material" (now a list item);
- in "Download a signed package": "The current signing Secret, the private key, and the destination's signing readiness are never consulted. ...", "They never name the key's Secret.", "The verification above only proves ... a key you already trust." and the paragraph about `trusted.pub`;
- in "Verify a downloaded package": "Verification needs only ... It works offline: ...", "The command prints `Verified OK` and exits 0 only when ...", "The flag does not disable signature checking." and the last sentence.

**Lint result.** Hard findings went from 120 to 20. Advisory findings went from 97 to 93.

**Remaining hard findings and reasons.**
- Key-handling statements kept verbatim (see above): `semicolon` in the "Keys" table (key identity row), in the Secret entries table (`cosign.password` row), in "Konstapel never creates, rotates, or deletes signing keys; ...", in "Who can read signing keys" and in step 3 of "Signed publication". `long-sentence` in "Decryption accepts only ..." (29 words), in the rotation paragraph "If you delete a Secret that is still listed ..." (33), in "Only the controller reads the signing Secret: ..." (33) and in step 3 of "Signed publication" (42, also `procedural-long`). `procedural-long` in "Create a versioned key pair ..." (22) and in step 3 of "What the controller does" (22).
- `semicolon` in the "Recovery roles" table (`get, list, watch, create; ...`). The grants are an authorization reference, and the table stays byte-identical, as in batch 3.10.
- `long-sentence` (30 words) in the `Conflict` row of "Recovery outcomes". The cell is a verification outcome with one disjunction of two conditions and a parenthetical list of commit kinds. A split could change the scope of the parenthesis, so only the `;` became a full stop.
- `synonym-rotation` (6): "delete" and "remove" (delete a Secret or a stored object, and remove a key from the trusted keys or remove a leader; the "delete" sentence is a key-handling statement), "verify" and "check" (cryptographic verification, and `SigningReady` checks or "check" as a noun), "correct" and "fix" (correct a request, and the bold lead "Fix the key."), "confirm" and "check" (`expectedKeyFingerprint` confirms a key, the API term of `KeyConfirmationRequired`), "validate" and "check" ("The format was validated with the pinned tools"), "obtain" and "get" (a key obtained independently of the package, a trust-root statement, and the RBAC verb `get`). Each pair names a different action or a fixed name.

**Advisory findings.** Passive voice remains where the source does not name the actor and a new actor could change a trust, key or storage statement ("is refused", "is accepted", "is read", "is pinned", "is never substituted", "is committed", "was signed", "is deleted"), and for status wording ("are unchanged", "is recorded"). Two `present-perfect` findings ("its `expiresAt` has not passed", "whose `expiresAt` has passed") are kept: a rewrite to a time comparison could move the expiry boundary. The progressive form "is not being deleted" is kept, because it matches the meaning of `RunDeleting` ("The run is being deleted").

**Which files read this document.**
- `api/v1alpha1/signing_recovery_docs_test.go`: `TestSigningRecoveryGuideExamplesAreValid` (the links to and the verbatim YAML of both recovery examples), `TestSigningRecoveryGuideOutcomesMatchTheAPI` (the "Recovery outcomes" phase and reason columns), `TestSigningRecoveryGuideFieldsMatchTheAPI` (the "Request fields" field column and the nested names in code spans), `TestSigningRecoveryGuidePermissionProbes` (the `kubectl auth can-i` block of "Recovery roles").
- `api/v1alpha1/evidencedestination_validation_test.go` (`TestEvidenceSigningExampleIsValid`): the line `cosign generate-key-pair k8s://konstapel-system/konstapel-evidence-signing-2026-11` and the path `docs/examples/evidence-signing/destination.yaml`.
- `internal/evidencesign/cosign_interop_test.go`: `TestCosignInteroperability` runs the first `sh` block after "Verify a downloaded package offline:" with the pinned Cosign. `TestDocumentedVersionsArePinned` reads the version table rows, the bundle media type and the algorithm.
- `internal/controller/signing_lifecycle_test.go` (`TestSigningReasonsAreBoundedAndDocumented`): the reason column of the table between "### Signing readiness" and "### Who can read", and the run reasons in code spans.
- Live tests (build tag `live`): `destination_signing_live_test.go` runs the `sh` blocks after "Create the signing key Secret:" and "Compute a public key's fingerprint:", and `signed_download_live_test.go` runs the block after "Download and verify a signed package:".
- `scripts/ci/test_acceptance.py`: the "### Acceptance" table, test and group columns.
- Anchors that other documents link: `#download-a-signed-package`, `#set-up-signing-for-a-destination`, `#recovery-expiry` (`s3-evidence.md`), `#signing-recovery`, `#who-can-read-signing-keys`, `#status-observability-and-deployment` (`charts.md`, `assessment-contract.md`, `release-readiness.md`), `#mixed-versions-and-rollback` and `#recovery-upgrade-mixed-versions-and-rollback` (`release-readiness.md`). No heading changed. The recovery examples in `docs/examples/evidence-signing/` and comments in `api/v1alpha1` and `internal/evidencesign` name the path or `#signing-recovery`.

All marker sentences, all fenced blocks, the five tables that tests read in the columns that they read, and all headings are byte-identical. A script (in `/tmp`, not committed) that copies the parsing of the live tests found the same `sh` blocks after the four markers and the same nine readiness reasons in the old and the new text.

**Tests run.** `TestSigningRecoveryGuideExamplesAreValid`, `TestSigningRecoveryGuideOutcomesMatchTheAPI`, `TestSigningRecoveryGuideFieldsMatchTheAPI`, `TestSigningRecoveryGuidePermissionProbes`, `TestEvidenceSigningExampleIsValid` (`api/v1alpha1`), `TestCosignInteroperability`, `TestDocumentedVersionsArePinned` (`internal/evidencesign`) and `TestSigningReasonsAreBoundedAndDocumented` (`internal/controller`) pass. `go vet -tags live ./internal/controller` passes. `scripts/ci/test_acceptance.py` (44 tests), `scripts/ci/test_docs_lint.py` (35 tests) and `scripts/ci/test_scope.py` pass. The site build passes. Local `task check` was not run: the host load average was about 14 and `go test` runs of other tasks were active, so CI `checks` is the full check. The live tests were not run locally, because no fenced block and no marker changed.

**Checks.** The extraction diff (script in `/tmp`, not committed) shows no change in any fenced block, heading, link, URL, comment, number, status word, bold lead or italic term. Expected differences: one more `` `Required` `` ("Then enable `Required` on the other destinations"), and modal-word counts ("not" 42 to 48, "cannot" 8 to 10, "no" 47 to 48) from two contractions written in full and from split sentences. Every negation of the source has a counterpart in the new text. Table rows keep their order and their first columns. Cells with changed text: the `mode: Required` row, the `KeyUnavailable` and `UnsupportedKey` rows (a `;` and a contraction), the run state table, three rows of the signature lifecycle table, one row of the status table (`;` became `,` in a list of values), six `Covers` cells of the acceptance table, four cells of "Request fields" and four `Meaning` cells of "Recovery outcomes" (each a `;` that is now a full stop).

**Security-statement review (second pass).** Each trust-root, signature, key custody and rotation, verification-outcome, revocation and "what a signature does or does not prove" statement was compared old against new for actor, condition, scope, negation and modal strength. Each split sentence was checked for a following pronoun or elliptical clause ("It does not", "The controller does") that must still attach to the same antecedent. Result: no statement changed its actor, condition, scope, negation or modal strength. The key-handling statements listed above are verbatim. Judgment points of the review:
- "It does not show that the cluster is compliant, ..., that the controller was uncompromised, or when signing happened: there is no trusted timestamp ..." became "It does not show that ... or that the controller was uncompromised. It also does not show when signing happened. There is no trusted timestamp and no transparency log." The subject "It" of both sentences is the valid signature, and the reason stays next to the time statement.
- "removing that key from your trusted keys is the only remedy" became "the only remedy is to remove that key from your trusted keys". "Only" is kept.
- "Signing is a property of an EvidenceDestination, set by a platform administrator" became "A platform administrator (`konstapel-compliance-admin`) sets it". The actor is the one of the source.
- Freeze the intent: "the first successful load pins it" became "The first successful load then pins the key". The pronoun "it" referred to the key, and a split sentence could attach it to "the intent". The values that the intent records became a list. "for `Required`" stays on the Secret name and the pinned public key only.
- Commit gate: "reads the stored bundle back" became "reads the stored bundle from storage". "Without a stored, verifying bundle nothing is committed" became "If no stored bundle verifies, nothing is committed". No stored bundle means no bundle that verifies, so the condition is the same.
- "While the intent cannot be satisfied (...)" became "Sometimes the intent cannot be satisfied (...). During that time, ...". The parenthesis is unchanged, so it does not become an exhaustive list.
- Mixed versions: "so an older controller that meets one ... reports a conflict" became a conditional sentence with the same condition. "It does not publish or serve it as unsigned" follows the same sentence about "that run", so the pronouns attach as in the source.
- Signature lifecycle, orphan handoff: "; its late response never commits" became "The late response of that upload never commits". After the split, "its" could attach to "the handoff". The source refers to the upload in flight.
- Run state table, `Recovered` row: "naming the EvidenceSigningRequest" became "with a message that names the EvidenceSigningRequest". Step 5 of "What the controller does" says that the message of the `Published` condition names the request. A reviewer must confirm.
- Status paragraph: "Its permissions are the controller's existing Secret `get` ..." became "The permissions of signing are ...". The sentence "Recovery adds the EvidenceSigningRequest CRD ..." was inserted before it by the recovery change, so "Its" could read as recovery. The history of the file shows that "Its" referred to signing, and "Recovery roles" says that recovery gives the controller more grants. A reviewer must confirm.
- Signing recovery: "A platform administrator who has fixed the key can finish that publication" became "After a platform administrator fixes the key, the administrator can finish that publication". "commits it through the same commit gate" became "It commits the archive and its signature through the same commit gate". The commit gate commits a `SignedPublicationCommit` that references both objects. A reviewer must confirm.
- Recovery roles: "No namespace role and not `konstapel-compliance-admin` includes them: recovery is a separate grant" became "No namespace role includes them, and `konstapel-compliance-admin` does not include them. Recovery is a separate grant."
- "Admission does not look up the run. The controller does, and reports `RunNotFound`." became "Admission does not read the run. The controller does, ...". The elliptical "The controller does" now means "reads the run", which "What the controller does" states ("It reads the run uncached").
- Records success: "naming no administrator, Secret, or reason" became "It names no administrator, Secret, or reason". "It" is the AssessmentRequest of the namespace run, as the acceptance table says ("the namespace request is `Completed` and names no administrator").
- "without re-signing or re-committing" became "and does not sign or commit again".
- Recovery expiry: "When the controller's clock has reached `notAfter`" became "When the controller's clock is at or after `notAfter`". This is the same boundary as "at or after that time" in "Before the attempt". "A matching commit ... is adopted unchanged" became "Recovery adopts such a commit unchanged". The actor is recovery, as in the `Recovered` row ("or adopted a matching commit"). "which can be later than the failure record" became "That expiry can be later than the failure record", because the next sentence of the source speaks of "That expiry".
- Unpinned intent: "and state it" became "State the fingerprint in the request", as the example shows. "so check it against the public key your auditors trust" became "Therefore, check it against ...". "It" is still the fingerprint.
- Signature format: "It has no certificate, transparency-log entry, or timestamp" became "The bundle has no certificate, ...", because after the split "It" could attach to "the same content" or "a key". "it does not run Cosign" became "Signing does not run Cosign".
- Verify a downloaded package: "Cosign checks the signature and key without contacting any service" became "Cosign checks the signature and key, and it does not contact any service".
- Migration: "Then roll out to the other destinations" became "Then enable `Required` on the other destinations". The source step is the enablement of `Required` on one destination. A reviewer must confirm.

**Meaning review (other judgment points).**
- The glossary term "package" replaced "evidence package" in the first sentence. "Download service" replaced "download server" in rewritten sentences. "Who can read signing keys" and "never inside an evidence package" keep the old terms, because they are key-handling statements.
- The list items of the introduction, of "What the controller does" and of the signature route checks ended with semicolons. They now end with a full stop or with no punctuation. The values that the success update writes are now a list with the same members.
- Paragraphs that had more than six sentences, in the source or after the splits, are now two paragraphs each, with no change in sentence order.

**Effort.** About 6,700 words with tables. About a third of the prose is key-handling text that stays verbatim, so the rewrite was smaller than the word count suggests. The second pass on the trust, verification and recovery statements cost the most.

## Batch 3.12 findings (task 3.12)

Batch on main 8cedee5: `docs/integration/external-provider-protocol.md` (8,144 words before and 8,921 after, as the lint counts them, with tables and fenced blocks; the task estimate was 7,800). Dictionary check: not performed (`STE_WORDLIST` unset).

**Lint result.** Hard findings went from 123 to 11. Advisory findings went from 76 to 77.

**Remaining hard findings and reasons.**
- `semicolon` (5) and `long-sentence` (3) are all in table cells: the `subjects` row of "Scan input version 1", the "Protocol version" row of the version table, the `Available` and `Compatible` rows of the condition table, and the `capture.json`, `provider-record.json` and `evaluation.json` rows of the two evidence tables. The tables stay byte-identical, as in batches 3.10 and 3.11, because tests and other documents read their cells and the generated tables must not change.
- `synonym-rotation` (3): "delete" and "remove" (delete a registration, and remove the `exceptions` field), "fix" and "correct" ("fixed text" of a reason, and correct a profile), "retrieve" and "get" (the stored evaluation is retrieved, and the RPC `Get`). Each pair names a different action or a fixed name.

**Advisory findings.** Passive voice remains where the source does not name the actor, and for states of a message or a field ("is set", "is bounded", "is repeated", "is malformed"). The progressive "being deleted" in "Selection" step 4 is kept: it matches a registration that is in deletion.

**Which files read this document.**
- `pkg/providerkit/protocol_doc_test.go` (`TestProtocolReference`): the six generated tables between the `BEGIN GENERATED` and `END GENERATED` markers (`rpcs`, `capabilities`, `operation-states`, `evidence-states`, `error-reasons`, `limits`).
- `internal/provider/external/status_test.go` (`TestRegistrationReasonsAreDocumented`): every condition, reason and frozen-identity name in a code span between "## Registration, selection and status" and "## What is not specified here".
- `scripts/examples/external-provider.sh`: the five replay commands, quoted verbatim, in "Replay walkthrough". The check was repeated with `grep -F` on the new text.
- Comments in `internal/controller/combined_package_test.go` and `internal/controller/external_replay_fixture_test.go` name the replay walkthrough.
- Anchors that other documents link: `#registration-selection-and-status`, `#assessment-runs-of-registered-providers`, `#host-collection-seam`, `#scan-input-version-1`, `#combined-packages-provider-record-version-2`, `#exception-eligibility-of-registered-checks`, `#find-the-affected-profiles`, `#transport-and-identity`, `#inventory`, `#errors`, `#request-header-and-versions`, `#start-get-and-cancel`, `#frozen-registration-identity`, `#evidence-formats-and-offline-replay`. No heading changed.

All generated blocks, fenced blocks, tables and headings are byte-identical. The extraction diff (script in `/tmp`, not committed) shows no change in any fenced block, heading, link, URL, comment, bold lead, status word or number. Expected differences: code spans that the old line wrap had split across lines (`TransportLimits{Protocol: srv.Limits()}`, `replay unavailable`, `workload exceptions are unsupported`, the `ERROR_REASON_LIMIT_EXCEEDED` after "Exceeding a protocol bound is"), a few more names in code spans where a pronoun became the name (`NewClientTLSFrom`, `input`, `subject`, `check`, `raw`, `provider`, `protocol_version`, `status.identity`), and modal counts ("never" 59 to 58 and "no" 52 to 56 from "It is never defaulted" to "No default value is ever used for it" and from split sentences, "may" 7 to 8 from "possibly of an upgraded release", "must" 26 to 28 from "required to describe" and from the third clause of "Selection" step 6, which continues the same "must").

**Protocol-statement review (second pass).** Each MUST-style, idempotency, retry, version, deadline and error statement was compared old against new for actor, condition, scope, negation and modal strength. Result: no statement changed. Judgment points:
- "It sends `Cancel`, then `Get`, at most 5 times, also to a registration with `newRequests: Disabled`" became two sentences. "It sends them to a registration with `newRequests: Disabled` too" keeps "them" on `Cancel` and `Get`.
- "A provider must keep `Get` and `Cancel` available ... and must answer `Cancel` of a terminal operation ..." became two sentences with "must" in each.
- "A late `SUCCEEDED` after a cancellation is never read: its result expires ..." became two sentences. "Its" is the late result.
- "It is never defaulted" became "No default value is ever used for it". The negation stays.
- "A provider should stop its work at that deadline, but the protocol does not prove it" became "... The protocol does not prove that it does." "Should" stays.
- The refusal list of `providerkit.CheckInventory` and the list of `ERROR_REASON_INVALID_REQUEST` cases of scan input became lists with the same members. The "more subjects than `max_subjects`" case is its own sentence with `ERROR_REASON_LIMIT_EXCEEDED`.
- Resume: "it returns the bytes received so far together with the error" and "it returns no bytes" keep `Client.ResumeResult` as the subject of "it". The kit's `Server` check is a separate sentence.
- Acknowledge: "then may release its staging" stays "Then it may release its staging". "After that, reading it fails ..." starts a new paragraph, and "that" is still "until then, or until `expires_at`".
- Check order: the items of both numbered lists keep their order and their reason codes. Item 3 of the provider order keeps its two cases.
- Identity rules: the conditions of "A peer is authorized only when" are a nested list of the same four conditions. "Names compare case-insensitively" and the never-match list are unchanged.
- Deadlines: "the provider refuses one in its tap handle, before reading messages" became "before it reads messages". The client refusal and the provider refusal stay two actors.
- Selection: step 3 "Registrations of the name at other contract versions only are `IncompatibleVersion`" became "If the registrations of the name have only other contract versions, the contract is `IncompatibleVersion`". Step 5 keeps "whatever their order, age or health" as "This is true whatever their order, age or health".
- Frozen identity: the list of frozen data and the list of end reasons have the same members as the source sentences. "It is never reinterpreted" became "Frozen work is never reinterpreted".
- Collection seam step 1: "capabilities the frozen revision does not allow end the collection" became "A capability that the frozen revision does not allow ends it in the same way". A reviewer must confirm.
- Collection seam step 3: the description check, the durable transfer, the resume rule, the `result-lost` rule and the acknowledgement rule keep their conditions. "never acknowledges" has the collection as its subject, as in the source.
- Assessment runs, Acknowledgement: "if it was removed or replaced after capture, nothing is evaluated ..., or, after publication, nothing is acknowledged" became two conditional sentences. "Neither ever names the result identifier" follows both. A reviewer must confirm.
- Assessment runs, Evaluation: the four assessment rules are a list with the same conditions. "Evidence evaluated after the evaluation time is rejected" is byte-identical. A registration that allows no evaluation, and an unavailable, incompatible or malformed evaluator, give the same result, `EvaluationUnavailable`.
- Replay: "possibly of an upgraded release" became "It may be of an upgraded release". "An incompatible or unavailable evaluator, or results that differ, are errors" became a sentence with the same three cases.
- Combined packages: the six reader checks keep their text. "Each reads back under the recorded registration, is the result's bytes unless recorded as `projected`, and retains nothing its partition does not accept" became three sentences with "Each one" as the subject.
- Offline replay: "so a flag would not be minimal; it is not provided" became "so a flag would not be minimal. The project does not provide such a flag". The actor "the project" is an addition. A reviewer must confirm.
- "Konstapel's only supported provider is still the in-tree Kyverno provider" became "The in-tree Kyverno provider is still the only supported provider of Konstapel". The order of words changed, and "only" is kept.

**Tests run.** `TestProtocolReference` (`pkg/providerkit`) and `TestRegistrationReasonsAreDocumented` (`internal/provider/external`) pass. `scripts/generate.sh --check` passes. The five replay commands that `scripts/examples/external-provider.sh` greps for are in the new text (checked with `grep -F`). `scripts/ci/test_docs_lint.py` and `scripts/ci/test_scope.py` pass (126 tests). The site build passes. Local `task check` was not run: the host load average was above 17 and `go test` runs of other tasks were active, so CI `checks` is the full check. The script `scripts/examples/external-provider.sh` and the live tests were not run locally, because no fenced block and no replay command changed.

**Effort.** The document has many tables and generated blocks (about a third of its text), and the prose is dense with protocol conditions. A script (in `/tmp`, not committed) copied the verbatim ranges by line number, so the tables and fences could not drift. Paragraphs that had more than six sentences became two paragraphs without a change in sentence order.

## Batch 3.13 findings (task 3.13)

Batch on main d778fd9: `docs/policy-preview.md` (6,922 words before and 7,093 after, as the lint counts them, with tables and fenced blocks; the task estimate was 8,200). Dictionary check: not performed (`STE_WORDLIST` unset).

**Lint result.** Hard findings went from 102 to 28. Advisory findings went from 82 to 65.

**Remaining hard findings and reasons.**
- `semicolon` (16) and `long-sentence` (7) are all in table cells: the flag table (`--bundle-sources-configmap`, `--bundle-cache-dir`, `-f`), the report-field table, the evidence `state` and entry tables, the cluster-access table, the revocation-state table, the impact-category table (`contribution-removed`, `namespace-removed`, `eligibility-changed`), the `content-unavailable` row of the comparison error table, and the access, digest and content-error tables. All tables stay byte-identical, as in batches 3.10 to 3.12, because tests read them (`TestDocumentedPreviewCommands` reads the flag table and the `report-fields` table, `TestImpactCategoriesAreDocumented` reads the category and area cells) and a cell holds a condition that a split could change. One exception: the word "don't" in the `exception-revocation-invalid` cell became "do not" (a contraction; the lint does not report it in tables, but the project convention applies).
- `synonym-rotation` (4): "check" and "validate" in the flag table (a table cell), "delete" and "remove" ("is being deleted" in the `withdrawing` row of the applied-state table), "retrieve" and "obtain" (the `ContentUnavailable` row of the content-error table, and "cannot obtain it" in the evidence text), and "verify" and "validate" ("verifies each record with the owner's own checks" against "validated input sets" in "Semantic comparison"). Each pair names a different action.
- `paragraph-long` (1): the status block at the top is one blockquote. It has two paragraphs (6 and 5 sentences) separated by a `>` line. The lint does not read the `>` line as a paragraph break and counts 11 sentences.

**Advisory findings.** Passive voice remains where the source does not name the actor ("is recorded", "is read", "is observed", "is not kept"), and in the status notice ("are implemented"). Present perfect remains in the `proposed` row of the evidence entry table ("nothing has evaluated it", a table cell) and in "none of it shows that enforcement has converged or been withdrawn": a rewrite to the simple past would weaken the sense "up to now".

**Which files read this document.**
- `internal/preview/doc_test.go` (`TestDocumentedExamplesAreFixtures`): every yaml fence must follow a `<!-- fixture: ... -->` marker and equal its fixture file.
- `internal/preview/doc_compare_test.go` (`TestDocumentedComparisonExamples`, `TestImpactCategoriesAreDocumented`): the worked examples name the results, and the rows `| \`category\` | area |` must exist.
- `internal/preview/observe_test.go` (the matrix test): the strings `docs/examples/policy-preview/reader-rbac.yaml`, `complianceexceptions`, `validatingpolicies`, `60 seconds`, `100,000`, `two recaptures`, `konstapel-policy-preview-bundle-secrets` and `content-access-denied`.
- `internal/preview/observe_revocation_test.go` (`TestRevocationStatesAreDocumented`): the six revocation limitation codes in code spans, and the absence of `exception-revocation-unavailable`.
- `cmd/konstapel/preview_doc_test.go` (`TestDocumentedPreviewCommands`): the `preview-files`, `preview-run` and `preview-output` blocks, the `report-fields` table and the flag table.
- Comments in `internal/controller/preview_*_live_test.go` name `docs/examples/policy-preview/reader-rbac.yaml` (an example file, not this guide). `README.md`, `docs/README.md`, `docs/development.md`, `docs/policy-bundles.md` and `docs/release-readiness.md` link the guide, and the anchor `#local-and-ci-use` is linked from three of them. No heading changed. `site/publish-allowlist.txt` lists the guide.

All fenced blocks, `<!-- ... -->` markers, tables (but the one word above) and headings are byte-identical. The extraction diff (script in `/tmp`, not committed) shows no change in any fenced block, heading, link, URL, comment, bold lead, number or status word. Expected differences: one more `` `preview` `` code span ("`konstapel` dispatches `preview` ... and `preview` shares none of their startup"), and the modal count "not" 92 to 98 from split sentences ("It does not claim" replaces "rather than claiming", "does not assume" replaces "rather than assuming", "They also do not prove", and the three contractions written in full). "may not" is unchanged at 3.

**Preview-claim review (second pass).** Each statement about what the preview does not do, about complete and incomplete results, and about caller access was compared old against new for actor, condition, scope, negation and modal strength. Result: no statement changed. Judgment points:
- "never writes to the cluster", "sends only `GET` requests", the guard refusals (Secret list, watch, subresource, query, other namespace, unreferenced name) and "no other request occurs" keep their text. The guard is the subject of "refuses" in the new sentence.
- Status block: "rather than claiming that no acceptance is affected" became "It does not claim that no acceptance is affected", after a sentence that states "incomplete (exit status 1)". The status words (implemented, `not-available`, incomplete) are unchanged.
- "Evidence ... never makes a report incomplete, never counts in `impactCount`, and never changes the exit status" is unchanged. The sentence "By contrast, an exception input the preview needs but cannot obtain ... makes the report incomplete" became "By contrast, the report is incomplete when the preview needs an exception input and cannot obtain it. This covers a denied or unserved exception or snapshot read, and an exception whose consequence is undetermined (above)." A reviewer must confirm the "covers" sentence.
- `potentiallyAffected` bullet: "because whether it needs renewal ... is not known" became "because it is not known whether the exception needs renewal ...". The actor and the strength are the same.
- Observation limits: the list of cases that make an observation incomplete became a bullet list with the same eight cases (the pair "persistent drift" and "persistent pagination expiry" are two bullets). "never a partial object set" and "can never pass for the cluster" keep "never".
- "Two consecutive agreeing captures detect drift; they do not prove an atomic snapshot or describe the cluster at apply time" became "They do not prove an atomic snapshot. They also do not prove that they describe the cluster at apply time." "Prove" governs both, as in the source.
- Consistency: the list of compared projections became a bullet list of the same five groups ("only" stays in "compares only these relevant projections"). "Status timestamps, report times and unrelated annotations ... are ignored" became "The observation ignores ...". "A digest keyed per run, so not even a digest of a credential leaves the process" is a sentence of the last bullet and keeps the "so".
- Revocation: "Each record is verified with the owner's own checks" became "The observation verifies each record ..."; "gets one limitation" became "has one limitation". "The revoking actor and claim are not kept" and "which is not available yet" are unchanged.
- "A live binding that does not resolve but that the proposal does not touch is the `baseline-unresolved` limitation ... when the reason is the observed configuration itself" became "If a live binding does not resolve and the proposal does not touch it, the result is the `baseline-unresolved` limitation of a complete comparison. This is true when the reason is the observed configuration itself." "The controller reaches the same verdict" starts the next paragraph. A reviewer must confirm that "the same verdict" still points to the limitation.
- Vendored digest: "the comparison is incomplete rather than assuming the controller's image serves it" became "The comparison is incomplete. It does not assume that the image of the controller serves that digest."
- Cache: "The cache is owned by one process at a time" became "One process at a time owns the cache". "Without it, the preview uses a temporary directory and removes it afterwards" has the preview as the actor of both verbs.
- Bundle-source selection: "and an OCI pin is unavailable with error class `Config`" became "An OCI pin is then unavailable ...", where "then" is "without a selected ConfigMap".
- Required caller access and `content-access-denied` statements are byte-identical.
- Not covered: "does not emulate ... and it cannot express ..." became two sentences ("It also cannot express ..."). "Exception acceptance consequences are not analyzed yet" and the list of five "no" claims (evaluates no workload, reads no policy report, retrieves no archived evidence, schedules no assessment) are unchanged, and `not analyzed yet` keeps the status.
- Impact categories, exit status table, JSON field table and the status table of revision effects are byte-identical.
- Candidate: "supplied by the caller; this layer never reads a cluster" became "The caller supplies the **observed live desired state**, and this layer never reads a cluster." The numbered list keeps its numbers and line breaks (items 1 and 2 changed only at the sentence breaks).
- Worked example: "In each, `audit-all` stays in `remaining`" became "In each namespace row, `audit-all` stays in `remaining`". The sentence starts a paragraph, so the noun names the antecedent.
- Reordered selector: "For a binding, a reordered selector also advances the enforcement epoch, because the admission policy compares ..., and `EnforcementRevision` hashes ..." became "... advances the enforcement epoch. The reasons are that the admission policy compares ..., and that `EnforcementRevision` hashes ...". The two reasons keep the same scope. A reviewer must confirm.

**Tests run.** `go test ./internal/preview/ ./cmd/konstapel/` pass (including `TestDocumentedExamplesAreFixtures`, `TestDocumentedComparisonExamples`, `TestImpactCategoriesAreDocumented`, `TestRevocationStatesAreDocumented` and `TestDocumentedPreviewCommands`, which runs the `jq` lines in Devbox). `scripts/ci/test_docs_lint.py` and `scripts/ci/test_scope.py` pass (126 tests). The site build passes. Local `task check` was not run: another `go test ./...` was active on the host, so CI `checks` is the full check. The live tests (`TestLivePolicyPreviewCLI`, `TestLivePolicyPreviewPrivateBundle`) were not run locally, because no fenced block, command or fixture changed.

**Effort.** A script (in `/tmp`, not committed) replaced prose by line range and asserted the first words of each range, so fenced blocks and tables could not drift. Paragraphs with more than six sentences became two paragraphs, and the long projection and failure-case sentences became bullet lists, without a change in the order of statements.

## Batch 3.14 findings (task 3.14)

Batch on main 9e91e60: `docs/supporting-evidence.md` (7,052 words before and 7,177 after, as the lint counts them, with tables and fenced blocks; the task estimate was 8,400). Dictionary check: not performed (`STE_WORDLIST` unset).

**Lint result.** Hard findings went from 181 to 44. Advisory findings stayed at 100.

**Remaining hard findings and reasons.**
- `semicolon` (32) and `long-sentence` (3) are all in table cells: the field table, the `DocumentCommitted` table, the status table of upload and download, the flag table, the lifecycle state table, the example timeline, the integration-problem table, the `notIncluded` and `contentReason` tables, and the role table. All tables stay byte-identical (apart from contractions, below), because tests read two of them (`TestDocumentedAttachmentTimeline` reads the example timeline, `TestDocumentedCleanupBackoff` reads the backoff table, `TestAttachmentAuthorityIsDocumented` reads the role names and the `evidenceattachments/upload` and `evidenceattachments/download` grants) and a cell holds a condition that a split could change.
- `long-sentence` (1) in the status list: the bullet "supporting context in coverage reports, verified document copies ..." is one noun phrase of 28 words with two anchor links.
- `synonym-rotation` (8): "correct" and "fix" ("a corrected document" against "fixed when the record is created"), "validate" and "check" (the controller validates an association, a document is checked against schemas), "remove" and "delete" (new bundle content removed a control, a record is deleted), "verify" and "check" (the `502` row of the status table, a table cell), "get" and "fetch" (the verb `get` in the service-account paragraph against "fetches the bytes"), "confirm" and "check" (the cleanup table, a table cell), "retrieve" and "fetch" (the `NotRetrieved` cell, a table cell), and "repair" and "fix" ("repaired in place"). Each pair names a different action.

**Advisory findings.** Passive voice remains where the source does not name the actor ("is recorded", "is read from storage", "is never packaged", "is frozen with the closure"). Present perfect remains in "has resolved" (a table cell), in "a destination the controller has pinned" (an Upload prerequisite) and in "every commitment ... has expired" (the rollback paragraph), where a rewrite would change "up to now".

**Which files read this document.**
- `api/v1alpha1/attachment_rbac_test.go` (`TestAttachmentAuthorityIsDocumented`): the `konstapel-evidence-attachment-*` role names and the strings `` `evidenceattachments/upload`: `` followed by each uploader verb and `` `evidenceattachments/download`: get ``.
- `internal/attachments/store_test.go` (`TestDocumentedRetentionExample`): the dates 2027-04-01, 2026-08-30, 2027-05-30 and 2026-05-30.
- `internal/controller/assessment_supporting_test.go` (`TestDocumentedSupportingCopyLimits`): the string "64 copies or 256 MiB of copies" (the `PackageLimit` row, unchanged).
- `internal/controller/attachment_docs_test.go` (`TestDocumentedAttachmentTimeline`, `TestDocumentedCleanupBackoff`): the headings `### Example timeline` and `### Recovery` and the two tables under them.
- `internal/publication/protection_test.go` (`TestDocumentedProtectionMarker`): the first `json` fence with `"protection": `.
- `internal/controller/attachment_transfer_live_test.go` (live): the line "Register, upload and download a document:" and the `sh` block after it. The comments and messages in `internal/controller/attachment_storage.go`, `internal/controller/assessment_supporting_test.go` and `internal/attachments/store_test.go` name the guide or its headings ("Retention", "A rollout can make the limitation permanent"). `docs/charts.md`, `docs/control-coverage.md`, `docs/development.md`, `docs/README.md`, `docs/release-readiness.md` and the integration guides link the guide. No heading changed. `site/publish-allowlist.txt` lists the guide.

All fenced blocks, tables (but the contractions below) and headings are byte-identical. In table cells that no test reads, the contractions "isn't", "aren't", "wasn't", "hasn't", "don't", "doesn't", "can't" and "it's" became full words (the lint does not report them in tables, but the project convention applies). The extraction diff (script in `/tmp`, not committed) shows no change in any fenced block, heading, link, URL, comment, bold lead, number or status word. Expected differences: one more `` `--server` `` code span (the new sentence about https), the modal count "cannot" 0 to 9 and "not" 24 to 63 from the written-out contractions and split sentences, and "must not" 1 to 0 with "must" 2 to 3 because the rewrap of "A run you must / not lose" puts the two words on two lines.

**Statement review (second pass).** Each statement about what supporting evidence proves or does not prove, authorization, retention and integrity was compared old against new for actor, condition, scope, negation and modal strength. Result: no statement changed. Judgment points:
- Attribution: "A submitted value is replaced as a whole, so another user's name or a UID the caller does not have never survives" keeps its text. The validating policy "fails closed if the stored value does not match the caller" is now its own sentence with the same subject. "The first commitment is never re-attributed" replaces "it is never re-attributed" after a semicolon. A reviewer must confirm that "it" meant the first commitment.
- Pinning: "...does not retire while any of them still owns storage: committed documents count as retained packages ..." became "... still owns storage. Here, committed documents count as retained packages ...". "Here" keeps the colon explanation attached to the previous sentence in the same paragraph.
- Commitment: "returns that first commitment, whether it is a retry, ..." became "returns that first commitment. This is true whether it is a retry, ...". "Readiness rather than weakening the commit protocol" became "readiness. The commit protocol is not weakened." A reviewer must confirm that the second sentence keeps the claim for the unsupported-service case.
- Upload steps: the numbered list keeps its numbers and order. Each item now starts with "It", and "hashing them" became "It hashes them". "Nothing has been stored at that point" became "Nothing is stored at that point". Step 5 "checks once more that the record isn't withdrawn and that its destination wasn't handed off" became two checks in two sentences. Step 4 starts with "Otherwise, it stages", after the step 3 "if there is one". The intro "and:" became "and does these steps:".
- Withdrawal during an upload: "the controller sees it, records it, and retains it until its expiry like any other commitment" became "sees it and records it. The controller retains it until its expiry like any other commitment." Download: "which must match the recorded commitment exactly" became "The manifest must match the recorded commitment exactly".
- `--server`: "(https only; the token is never sent unencrypted)" became a sentence "The `--server` value is https only, and the token is never sent unencrypted." The Kubeconfig sentences start a new paragraph, so the paragraph keeps at most six sentences.
- Lifecycle: the content check paragraph is split. "Content is checked ... then once a day while `Available` and every minute while `Unavailable`" became "Content is checked ... Then it is checked once a day ...". The paragraph about `expiresAt` starts after "Downloads always verify the full bytes." and needs no antecedent.
- Withdrawal and cleanup: "permanently: the controller records ..., the API rejects ..., and new coverage never selects the record" became three sentences with the same actors. The parenthetical about controllers before task group 4 keeps its status words in two sentences. The finalizer sentence starts a new paragraph, before the table.
- Recovery and cleanup: "Attempts back off; in between" became two sentences. The `TestLiveAttachmentLifecycle` sentence became an intro and a list of the same five cases.
- Handoff: "so the handoff fails safe:" became "The handoff therefore fails safe:". "only a commit already under way ... can still land" is its own sentence. "which the administrator takes over below" is unchanged.
- Runs: "freezes every record that names its binding's exact UID and is not withdrawn, whatever its other states: the record UID and name, ..." became an intro and five bullets with the same items ("the association and its last resolution" is one bullet). "A record that is withdrawn before the run starts never enters it" became "enters the run", and "A record registered later does not enter the run either". The closure paragraph is split in two: "coverage classifies the declared validity at the closure time, so an expired or not-yet-valid document is reported with that state, never as current" became two sentences with "therefore". "it never reads a newer document under the run's identity" became "The run never reads a newer document under its own identity".
- Packages: the verifier "checks that ...; that ...; and that ..." became "checks these points:" and three bullets. "A context that breaks the contract is never packaged: coverage reports it as `ContextInvalid` instead" became "... never packaged. Coverage reports such a context as `ContextInvalid` instead."
- Protected download: the numbered list is unchanged apart from "isn't enough" and the item-final punctuation (semicolon to period). The `403` and `502` statements and "There are no per-document ACLs" are unchanged.
- Rollout: the paragraph "The limitation is permanent for a run that closed in that state" (8 sentences) became two paragraphs of 6 and 6 sentences. "does not change it" became "does not change the closed run". "Only its supporting context is affected: its outcomes ..." became "Only the supporting context of that run is affected. Its outcomes ...", and "or start a new run once it is complete" became "Alternatively, start a new run once the rollout is complete". The "permanent" claim, the "frozen with the run" claim and "never" statements are unchanged. A reviewer must confirm that "the closed run" is the right antecedent for the old "it".
- Acceptance lists: "filling both binding UIDs" became "fills both binding UIDs". The `403` sentence became two sentences ("This is true for the protected packages and source documents that they may not read"). The recovery bullets split at the semicolons. "the retry is answered with the original commitment and uploader. A replica with another retention setting changes neither." keeps "neither" next to its antecedent.
- Authority: the role table, the `can-i` block and the statements about no other role are byte-identical. "the API server does not serve them" is the only change in the paragraph.
- List-item semicolons: the generated list items that ended with a semicolon now end with a period (status list, immutability list, Upload prerequisites, commit manifest list, compatibility list, Downloads headers, Recovery list, handoff list, and the numbered Upload and protected-download lists). The lint reports a semicolon at the end of an item.

**Tests run.** `go test ./api/v1alpha1/ ./internal/attachments/ ./internal/publication/ ./internal/controller/ -run '<the documented tests above>'` pass, with `TestClosedRunKeepsReadersUnverifiedAfterRollout`. `scripts/ci/test_docs_lint.py` and `scripts/ci/test_scope.py` pass (126 tests). The site build passes. Local `task check` was not run, so CI `checks` is the full check. The live tests (`TestLiveAttachmentTransfer`, `TestLiveSupportingEvidenceAcceptance` and the others in the storage, assessments and recovery groups) were not run locally, because no fenced block, command or fixture changed.

**Effort.** A script (in `/tmp`, not committed) replaced prose by exact string, failed when an old string was not unique, and turned item-final semicolons into periods outside fenced blocks, so fenced blocks and tables could not drift.

## Batch 3.15 findings (task 3.15)

Batch on main 5bd8771: `docs/integration/availability.md` (8,405 words before and 8,476 after, as the lint counts them, with tables and fenced blocks; the task estimate was 9,100). Dictionary check: not performed (`STE_WORDLIST` unset).

**Lint result.** Hard findings went from 226 to 122. Advisory findings stayed at 119.

**Remaining hard findings and reasons.**
- `semicolon` (91) and `long-sentence` (25) are all in table cells: entry points, leader election settings, readiness, metrics transitions, measured recovery, write guards, publication fault cases, per-pod budgets, replica-local state, the failure walkthrough, the download retry table, the deployed availability cases, the failover traffic and event tables, the handover table, the supported-version matrix and the failure-mode table. All tables stay byte-identical (apart from contractions, below), because a cell holds a condition, a measured value or a guarantee, and a split could change it.
- `synonym-rotation` (6): "terminate" and "stop" ("no children to terminate" against stopped runnables), "remove" and "delete" (a table cell), "fetch" and "get" ("It fetches the package" against `kubectl ... get`), "verify" and "check" (a table cell), "validate" and "check" ("HA-validated" is a status term), and "correct" and "repair" ("That is correct" is a judgment, "repair" an action). Each pair names a different action.

**Advisory findings.** Passive voice remains where the source does not name the actor ("is recorded", "is rejected", "is cleared", "is refused"). Present perfect remains in "had already made durable", "has stopped on the node" (a rewrite to the simple present would drop "up to now") and in table cells.

**Which files read this document.** No Go test, script or Task workflow reads its text. `internal/availabilitytest/matrix_test.go` reads `openspec/specs/controller-availability/spec.md`, not this document. Comments and test names in `internal/controller/helm_availability_*_live_test.go` and `scripts/acceptance-groups.json` name the `availability` group, not this file. Other documents link it: `docs/release-readiness.md` (anchors `#scans-across-restarts-and-leader-changes` and `#failover-under-traffic`), `docs/charts.md`, `docs/integration/s3-evidence.md` (`#where-a-lost-leaders-work-ends-up`), `docs/integration/targeting-api.md` (`#delayed-former-leaders`) and archived OpenSpec tasks (`#handovers-during-outages-trust-changes-and-revocation`, `#supported-versions`). No heading changed. `site/publish-allowlist.txt` lists the guide.

All fenced blocks and headings are byte-identical. In table cells, the contractions "doesn't", "isn't" and "don't" became full words (the lint does not report them in tables, but the project convention applies). The extraction diff (script in `/tmp`, not committed) shows no change in any fenced block, heading, link, URL, comment, bold lead, number or status word. Expected differences: one more `` `ProtectedReadersUnverified` `` code span (it replaces "stay that way"), the modal count "cannot" 7 to 14 and "not" 42 to 61 from the 24 contractions written in full and two new negations ("The leader does not release it", "It does not serve remembered state"), which replace "rather than" phrases.

**Timing and guarantee review (second pass).** Each number (15s/10s/2s, about 20s, 17-23s, 18.0-18.4s, 4.2s, 7.6-8.8s, 8.6s, 12s, 90s, 45s, 20s, 60s, 3s and 5s, 600s, 120s and 900s, 30 s, 32-41s, 7-15s, 1.0-13.1s, 0.5-9.4s, 2-5s, 18.1s, 10.0s) and each guarantee or non-guarantee was compared old against new for value, actor, condition, scope, negation and modal strength. Result: no statement changed. Judgment points:
- "The timings aren't a recovery SLA: takeover ... took about 20s ..., because the Lease expires rather than being released" became three sentences: "The timings are not a recovery SLA." "Takeover ... took about 20s in `TestLiveLeaderElection`." "The reason is that the Lease expires. The leader does not release it." A reviewer must confirm that "the leader" is the right actor of the old passive "being released". The table row "Release on cancel: off" supports it.
- "A leader that cannot reach the API exits and restarts rather than serving remembered state" became "exits and restarts. It does not serve remembered state." The leader is the actor of both.
- Admission: "so a central restriction applies on every replica at once, also while no replica leads" became "A central restriction therefore applies ..." and keeps its place in the same bullet.
- Leadership loss: the list in parentheses became a sentence "These are the reconcilers, the capability trigger, deferred engine watches and metric owner projections, which are cleared." The clear applies to the projections, as before. The manager exit is its own sentence. "It does not linger as an unelected process" keeps the manager as the subject.
- `TestLiveLeaderObservability`: the eight-sentence paragraph became two paragraphs (6 and 4 sentences). "each with its own Hub, sampled every 25 ms" became "Each manager has its own Hub. The test samples the Hubs every 25 ms." The second paragraph starts with "The successor", so "Its binding series" keeps its antecedent.
- Fault proxy: the long sentence became two, and the paragraph became two paragraphs (5 and 3 sentences). "The other installed replica ... takes over" and "it holds the Lease" stay in one paragraph.
- Download recovery test: the item "while the platform operator still can" became "The platform operator still reaches the old evidence."
- Measured results: the semicolon list items ended with a period. "kube-proxy kept sending" became "continued to send" (same claim, same duration). "each request succeeded on retry, the slowest after 7-15s" became two sentences. "The revoked operator was refused by both download replicas on the first attempt" became "Both download replicas refused the revoked operator on the first attempt". The "(test measurements, not service levels; host load moves them)" became a sentence that keeps both claims.
- Shared hosts: "can starve (...): the kind API server restarted" became "(...). In that state, the kind API server restarted ...", in both places.
- Operations: "Takeover waits ... then for the successor to resync its caches: about 17-23s in the Helm tests, longer under load" became "... resync its caches. Takeover takes about 17-23s in the Helm tests, and longer under load." A reviewer must confirm that the time covers the whole takeover. "Increasing replicas" became "More replicas".
- `ProtectedReadersUnverified`: the bullet became two paragraphs (4 and 3 sentences). "carries it again" became "carries the supporting context again", and "stay that way permanently: the closed run's report ... never rewritten, so schedule ..." became "keep `ProtectedReadersUnverified` permanently, because the report, package and status of a closed run are never rewritten. Therefore, schedule ...". A reviewer must confirm that "that way" meant the reason `ProtectedReadersUnverified`.
- Scan and alert statements: "the default `KonstapelObservationUnavailable` hold (5m) is not reached by a normal takeover" became "A normal takeover does not reach ... hold (5m)".
- Checks lists: the numbered lists keep their numbers and order. Item-final semicolons became periods, and the long items (steps 2, 4, 5 and 6 of `TestLiveReplicaAdmission`, step 3 of `TestLiveLeaderElection`) split at the clause breaks. "the evidence records that it answered before its election" became "The evidence records that the survivor answered before its election".
- Not changed: the Lease, role and RBAC tables, all measured-recovery rows, the guard table, the budget table, the `Failure modes` table, the supported-version matrix and every fenced block.

**Tests run.** `go test ./internal/availabilitytest/` passes. `scripts/ci/test_docs_lint.py` and `scripts/ci/test_scope.py` pass. The site build passes. Local `task check` was not run, because other `go test` runs were active on the host, so CI `checks` is the full check. No live acceptance ran locally, because no fenced block, command or number changed.

**Effort.** A script (in `/tmp`, not committed) replaced prose by exact string and failed when an old string was not unique. It changed table rows only for contractions, so fenced blocks and tables could not drift.

## Batch 3.16 findings (task 3.16)

Batch on main 2686e33: `docs/integration/s3-evidence.md` (8,346 words before and 8,443 after, as the lint counts them, with tables and fenced blocks; the task estimate was 9,500). Dictionary check: not performed (`STE_WORDLIST` unset).

**Lint result.** Hard findings went from 106 to 8. Advisory findings went from 156 to 155.

**Remaining hard findings and reasons.**
- `semicolon` (2) are in two cells of the download route table (protected supporting documents, and the signature routes). Both stay byte-identical, because a cell holds an authorization condition.
- `long-sentence` (1): the "Forced removal" bullet in the orphan section. The sentence is one condition ("If the finalizer is stripped after the inventory was saved but before the runs were handed off") and its consequence. A split would need a new modal or a new subject, so it stays whole.
- `synonym-rotation` (5): "deleted" and "remove" (a package that is deleted against a finalizer that is removed), "validates" and "check" (the publisher re-validates the package before upload, and the tests check it), "fetched" and `get` (the archive is fetched, and `get` is a Kubernetes verb), "verify" and "check" (checksum verification against the availability check), and "confirmed" and "check" (a deletion confirmed by the record, and the `DeletionFailed` check). Each pair names a different action or an API verb.

**Advisory findings.** Passive voice remains where the source does not name the actor ("is rejected", "is added", "is written", "is refused"). Present perfect remains in "has been removed" (twice, the current state of the removed flag), "has expired" (the certificate state that `/readyz` reports) and "has written nothing" (a statement about the current state of a run).

**Which files read this document.**
- `internal/observability/guides_test.go` (`TestOwningGuidesDocumentSignals`) reads the `## Metrics` section: the heading `## Metrics`, the link `metrics.md`, `domain="evidence_storage"`, every metric name of the domain and the producer test names. The Metrics section is byte-identical, except that the semicolon in the cleanup bullet became a full stop.
- Other documents link the anchors `#downloads` (`docs/supporting-evidence.md`, `docs/integration/bundle-audit-walkthrough.md`, `docs/integration/evidence-signing.md`), `#retention` (`docs/integration/assessment-workflows.md`), `#package-kinds` (`docs/integration/evidence-signing.md`) and `#tested-compatibility` (`docs/release-readiness.md`). No heading changed.
- Go comments name the change `add-s3-evidence-publishing`, not this file. `internal/availabilitytest/matrix_test.go` and `testdata/availability/lifecycle-matrix.json` name the owner change only. `site/publish-allowlist.txt` lists the guide.

All fenced blocks, headings, links, URLs, status words and generated blocks are byte-identical. In the route and error tables, the only edit is the contraction "can't" in one cell of the blocked-run reasons table (it became "cannot"). The extraction diff (script in `/tmp`, not committed) shows no change in any fenced block, heading, link, URL, comment, bold lead or status word. Expected differences: modal "cannot" 5 to 15 and "not" 36 to 50 from the contractions written in full, `only` 44 to 45 (see the judgment point on dp-primary below) and the number 403 four to five times ("It also gets 403" in the download test).

**Meaning review (second pass).** Each integrity, retention, credential and "never" statement was compared old against new for actor, condition, scope, negation and modal strength. Result: no statement changed. Judgment points:
- Retirement: the 8-sentence paragraph became two. "Pinned runs finish publishing there" became "at the destination", because the antecedent moved into the previous paragraph. "Orphan intent" starts its own paragraph (it followed the Retirement paragraph without a blank line).
- Orphan intent: "instead of retiring normally, either before deleting ... or as an escalation" became two sentences. "The administrator can do this either before ... or as an escalation of a blocked retirement" keeps both timings.
- Orphan inventory: the 41-word and 51-word list items became sentences. "Under the fence the backend is not contacted, so `remoteState: NotEnumerated` says ..." became "The backend is not contacted. `remoteState: NotEnumerated` therefore says that ...". The receipt field list is unchanged.
- Orphaned disposition and fence: "Konstapel won't delete the package when it passes" became "will not". "only for runs that aren't handed off" became "They run only for runs that are not handed off", and the subject "They" is the list in the same bullet.
- Legacy migration: "The legacy ID must be declared by exactly one destination, and the receipt ... must agree" became "Exactly one destination must declare the legacy ID. The receipt ... must agree". A reviewer must confirm that both requirements stay. The semicolon list of the three verified items kept commas. `spec.legacy` "can be set only when the destination is created, and it never changes" became two sentences with the same modal and "never".
- Controller use: the semicolon sentence about the `credentialSecret` Role became four sentences. "(any name, because the name is chosen here; no `list` or `watch`; see ...)" became "with any name, because the name is chosen here. It grants no `list` or `watch`. See ...". The subject of "It grants" is the generated controller Role. "Values are reused" stays in the same paragraph as the Secret.
- Retention selection: "so an edit made before the first commit applies" became "An edit made before the first commit therefore applies". The paragraph split before the binding-deleted case, and the new paragraph starts with "The run publishes with the retention recorded at closure if its binding was deleted" so that "its binding" has its antecedent.
- Attempt cleanup: the 9-sentence paragraph became two (5 and 4 sentences). The numbered lists of the publisher section keep their numbers and order. Only line breaks inside items 1 and 2 changed, and item 1 got a paragraph break after "ETags are never used as content hashes".
- Downloads: the service account sentence "That file holds a ClusterRole ..., and for a `credentialSecret` destination a Role reading that Secret" became two sentences. The paragraph became two paragraphs. "Its service account" became "The service account of the download server".
- Download steps: "the temporary file is always removed" kept "always". "The same token gets 403 for A, B, C and D" became two sentences with "It also gets 403 for". The list of the test assertions in `TestPublisherRoundTrip` became capitalized fragments with full stops, and the cleanup part became three sentences ("The cleanup removes an interrupted attempt ... An unrelated object in the same bucket survives").
- Compatibility: "Renovate updates the image pin; `task deps:check` requires it to carry a full digest" became "The command `task deps:check` requires the pin to carry a full digest". "it" is the image pin.
- Retention: "one that wasn't keeps that small tombstone" became "A run that was not marked for deletion keeps that small tombstone". "a size or checksum mismatch gives `IntegrityFailed`" is its own sentence.
- Changing the destination: the 7-sentence paragraph became two. "Then delete the old destination" starts the second paragraph and names its object.
- `TestLiveDestinationPins`: "It is released only after that package expires and every version and delete marker of it is gone" became "Each is released only after that package expires, and only when every version and delete marker of it is gone". The two conditions stay joint. A reviewer must confirm that this is the same condition. "dp-primary's is removed through the rotated credentials" became "The package of dp-primary is removed through the rotated credentials". A reviewer must confirm that the package is what the source means.
- Walkthrough: "Use this only when the controller can't finish, for example because it is uninstalled, or the inventory can never be saved" became "Use this only when the controller cannot finish. For example, the controller is uninstalled, or the inventory can never be saved." The cause is now an example and not a reason. A reviewer must confirm.
- Not changed: every table except the one contraction, every fenced block, the Metrics section (apart from one full stop), the orphan hand-off rules and the credential rules.

**Tests run.** `go test ./internal/observability/ ./internal/availabilitytest/` passes. `scripts/ci/test_docs_lint.py` and `scripts/ci/test_scope.py` pass. The site build passes. Local `task check` was not run, because other `go test` runs were active on the host, so CI `checks` is the full check. No live acceptance ran locally, because no fenced block, command or number changed.

**Effort.** A script (in `/tmp`, not committed) replaced prose by exact string and failed when an old string was not unique.

## Batch 3.19 findings (task 3.19)

Batch on main b35e3bc: the first half of `docs/assessment-providers.md`. **Split heading: `## Namespace projection`.** The first half is every line before it (9,572 words by `wc`, 9,739 after). Task 3.20 starts at `## Namespace projection` and continues to the end. The second half is not changed in this batch. Dictionary check: not performed (`STE_WORDLIST` unset).

**Lint result (lines before the split).** Hard findings went from 70 to 18. Advisory findings went from 94 to 96.

**Remaining hard findings and reasons.**
- 12 findings (`long-sentence` and `semicolon`) are in table cells: the `workloadExceptions` and `inventory` rows of the descriptor table, the Deadline and Requests rows of the limits table, the two host-reader rows, and the C2P plugin row of the capture readers table. All stay byte-identical, because the cells hold limits, verbs and compatibility conditions.
- `paragraph-long` (1): the Trivy status blockquote. The lint counts the whole blockquote as one paragraph. The text has four quote paragraphs of at most five sentences each. The notice "only partly implemented", "not in `installed.Registry()`", "No binding can select it" and "This project claims no Trivy support" is unchanged.
- `synonym-rotation` (5): "validates" and "check" (a schema validates parameters, and a check is a noun), "removed" and "deleted" (a source that is removed, and a scan Job that the operator deletes), "fetches" and "get" (a verb of the content owner, and the Kubernetes verb `get`), "retrieves" and "get" (the replay verb, which matches the heading "Replay: retrieval and re-evaluation"), and "altered" and "change" (a package member that is altered, and a wire format change). Each pair names a different action or an API verb.

**Advisory findings.** Passive voice remains where the source does not name the actor. Present perfect remains in two places and is kept: "has reported scan evidence (coverage)" in the Trivy notice (the current state of a report, and the notice stays as written) and "The owner has not yet decided" (a state that is open now).

**Decision on "installed provider" (the Pilot glossary gap).** The glossary lists "installed provider" under "Do not write". The text uses it as a plain description, not as the name of a code concept. The code package is `internal/provider/installed` and the registry call is `installed.Registry()`. These names stay in code format. The rewrite uses "built-in provider" for the provider that the Konstapel code registers (the intro, the Status paragraph, the descriptor text, the Kyverno descriptor line, and five table cells: `name`/`version`, `checks[]`, `UnknownProvider` and `UnsupportedCheck` rows, and the first cell of the capture readers table that now says "the capture of another provider in the registry"). Where the text speaks of any provider in a registry, including test-only providers, it says "provider in the registry" (capability monitor, reporting-only binding status, `ContentUse`, package verification). Quoted error messages in verified blocks keep "installed" ("no installed provider evaluates", "is not installed (installed: ...)"), because they are literal output. The verb use stays ("a provider that is not installed", "An evaluator that is not installed", "The provider is installed at another contract version"). Open for 3.20 and for `docs/README.md`: the second half still has "installed provider" in prose (for example the namespace projection table and the retained formats table) and `docs/README.md` has "installed-provider descriptor and registry". They must use the same decisions.

**Which files read this document.**
- `internal/provider/installed/docs_test.go` reads it twice. `TestDocumentedExamples` reads every `<!-- verified: name -->` JSON block. `TestDocumentedTestsExist` reads every backticked `Test...` name. All blocks and all test names are unchanged, and the test passes.
- `internal/provider/installed/permissions_test.go` and `docs/architecture/model.c4` name the guide in a comment or a source note (section "Captures"). No heading changed.
- `site/publish-allowlist.txt` lists the guide.
- Anchors that other documents link: `#attribution-provenance-and-diagnostics`, `#authoring-a-provider`, `#availability`, `#capabilities-and-permissions`, `#captures`, `#compatibility-retention-and-rollback`, `#configuring-the-limits`, `#namespace-projection`, `#producer-support`, `#registration-is-code-not-data`, `#replay-retrieval-and-re-evaluation`, `#rollback`, `#run-content`, `#versioned-contracts` and `#what-a-production-provider-still-needs`. No heading changed, and the site build passes.

**Extraction diff** (script in `/tmp`, not committed): no change in any fenced block, comment, heading, link, URL, bold lead or status word. Six explained differences: `ProviderReady` 2 to 3 (one sentence became two), `ReadCapture` 5 to 6 ("`ReadCapture` rejects:" replaces "It rejects:"), `registration` 6 to 8 (two split sentences repeat the name), "never" 102 to 103 ("It is never ignored" replaces "instead of being ignored"), "not" 129 to 132 ("The results do not change", "The packages do not change", "The wire format does not change"), and the number 4.4 once more ("Task 4.4 also states").

**Meaning review (old against new).** No status notice, compatibility statement, limit or guarantee changed in actor, condition, scope or strength. Judgment points for the reviewer:
- Status paragraph: "with unchanged results" and "with unchanged packages" became "The results do not change" and "The packages do not change". "which an operator can raise or lower" became "An operator can raise or lower them" with the same unclear antecedent as the source (the limits). The paragraph is now four paragraphs.
- Registration: "A registration names ..." was one list sentence and is now five sentences. "Allowing `Scan` makes scans available but authorizes none" became "A registration that allows `Scan` makes scans available. It authorizes none." "Independently installed external providers are registered separately, by platform administrators" became "Platform administrators register external providers separately". "but their captures are not yet evaluated" became "However, their captures are not yet evaluated". The semicolon in the reference to the change and the file became "the change ... and the file ...".
- Selection: "so nothing is applied in part" stays. "Overlapping bindings ... stay independent selections: a reporting Audit binding never weakens ..." became an example ("For example, ..."). "Surfacing selection errors therefore needs no new API reason" became "Therefore no new API reason is necessary to surface selection errors".
- Collection: "Discarding everything means truncated input never looks complete" became "The collection discards everything. This means that ...". The leadership-loss test list: "In the last test, ..." and "In the same test, ..." replace a parenthetical with a semicolon.
- Limits: ceilings were one colon list and are four sentences (50 times requests, 100 times objects, 128 times bytes, 10,000 objects per page). "Raising the object limit, or lowering the page size, can therefore need more requests too" became "Therefore a higher object limit, or a lower page size, can need more requests too". The Memory paragraph is two paragraphs, and "at about 2.4 times `maxBytes` plus the controller's baseline" became "Raise it to about 2.4 times `maxBytes` plus the controller's baseline", where "it" is `controller.resources.limits.memory`.
- Capabilities and availability: "only the Kyverno engine has a delivery capability" is now a "because" clause. "shows up" became "appears". The Watches paragraph is two paragraphs.
- Trivy notice: "gives no verifiable link from a VulnerabilityReport to the scan ..., or to the configuration" became two sentences with "also". "Watching the configuration can invalidate evidence" became "A watch on the configuration can invalidate evidence". The partial-support and no-support statements are unchanged.
- Captures: "a field added later needs a new version instead of being ignored" became "needs a new version. It is never ignored." The `registration` reason, "because no retained capture can depend on the earlier shape", became "The reason is that no retained capture can depend on the earlier shape:". The three semicolon items became sentences and the second and third start with a capital letter. A reviewer must confirm that the "reason" sentence stays a cause.
- Frozen inputs: "when the closing run evaluates its capture and writes `closed.json`, it records ..." became three sentences. "Export, including an export repeated after a crash, takes them from there" became "Export reads them from that file. This includes an export that is repeated after a crash." The descriptor paragraph is two paragraphs, and "The descriptor" became "The package descriptor" because it opens a new paragraph.
- Reading a capture: one list item with four conditions became four items, and the `registration` item became three items. "It rejects:" became "`ReadCapture` rejects:". The test paragraph about storage validation became sentences, with "validates" repeated as the verb.
- Run content: the 12-sentence item about `status.observedSelectionChange` became sentences with the same facts. "is reported on the run only" became "The controller reports ... only on the run". The parenthesis about `observed` became a sentence. A reviewer must confirm that the controller is the actor of the report.
- Not changed: every table except the five term swaps, every fenced and verified block, the Trivy notice meaning, and the second half.

**Tests run.** `go test ./internal/provider/installed/` passes. `scripts/ci/test_docs_lint.py` (35 tests) and `scripts/ci/test_scope.py` (91 tests) pass. The site build passes. Local `task check` was not run, so CI `checks` is the full check. No live acceptance ran locally, because no fenced block, command or number changed.

**Effort.** A script (in `/tmp`, not committed) applied replacements by exact string and failed when an old string was not unique. The first half needed fewer edits than the other batches, because the text already had short sentences.

## Batch 3.20 findings (task 3.20)

Batch on main 5b1c782: the second half of `docs/assessment-providers.md`, from `## Namespace projection` to the end of the file. The first half (merged in 3.19) is not changed. `docs/README.md` has one phrase swap. Dictionary check: not performed (`STE_WORDLIST` unset).

**Lint result (whole file).** The second half had 49 hard findings and now has 5. The whole file now has 23 hard findings: 18 in the first half (all with the reasons in "Batch 3.19 findings") and 5 in the second half. Advisory findings in the second half went from 66 to 64.

**Remaining hard findings in the second half and reasons.**
- 4 `semicolon` findings are in table cells that hold compatibility conditions and an upstream status: the Kyverno payload 3 row of the retained formats table (0.3.0 and the unreleased builds), the two input rows of the `kyverno.Evaluate` input table, and the Trivy row of the producer support table. All stay byte-identical, except the glossary swap in the first of them.
- `synonym-rotation` (1): "display" in "The controller's display sanitizer" and a later "show". The first is a noun that names a sanitizer, and the second is a verb. They name different things.

**Decision on "installed provider" (from 3.19).** Applied with the same rules. "the installed Kyverno provider" became "the built-in Kyverno provider" (two places). "another installed provider's capture" became "the capture of another provider in the registry". "an installed production provider" became "a built-in production provider". "any installed descriptor" became "any descriptor in the registry". One table cell has "the installed descriptor's" and now has "the built-in descriptor's". Verb uses stay ("an evaluator that is not installed", "evaluator 1 still installed", "stay installed"), as do the quoted message ("provider ... is not installed"), `installed.Registry()`, `internal/provider/installed`, "its installed extractor" and "an installed extractor" (the text speaks of an extractor, not a provider), "operator-installed `Replayer`", "The installed pure evaluator" and the status cell "Installed and supported" of the Kyverno row in the producer support table. `docs/README.md`: "the installed-provider descriptor and registry" became "the built-in provider descriptor and registry" (one phrase, same line count).

**Which files read this document.** Same as in 3.19. `TestDocumentedExamples` reads the `retained-interpretations`, `earlier-release-readers` and `reporttest-descriptor` verified blocks, and `TestDocumentedTestsExist` reads every backticked `Test...` name. All are unchanged, and `go test ./internal/provider/installed/` passes. No heading changed, so the anchors that other documents link still resolve, and the site build passes. No other reader of the `docs/README.md` phrase exists.

**Extraction diff** (script in `/tmp`, not committed): no change in any fenced block, comment, heading, link, URL, number, bold lead or status word. Two explained differences: the code span `provider.Collect` 1 to 2 (a split sentence names it again), and "must" 31 to 32 (see below).

**Meaning review (old against new).** No status notice, compatibility statement, limit or guarantee changed in actor, condition, scope or strength. Judgment points for the reviewer:
- Provenance: the sentence "Any other source ... is named by a sealed reference: ..." became "A sealed reference names any other source ..." with "The sealed reference is `sealed-sha256:` and the SHA-256 of ...". The old "it" became "the sealed reference". The paragraph is two paragraphs.
- Diagnostics: "wraps raw ... errors, so it stays on the platform-scoped run" became "It also wraps ... Therefore the message stays". The paragraph is two paragraphs.
- Supporting evidence: "loses that reference in extraction, and an extract that keeps it is refused" became "The extraction drops that reference. The host refuses an extract that keeps it." The host is the actor of the shared check.
- Retained interpretation: the long sentence is now four sentences. "The reader supplies the age and the boundaries; these captures do not record them" is two sentences with no added cause.
- Retained digests: "with evaluator 1 still installed for the captures that record it" became "Evaluator 1 must stay installed for the captures that record it". This is the one new "must". The source states a requirement ("needs a new evaluator version, with evaluator 1 still installed"), so the strength is the same.
- Rollback, payload 3: "the readers shipped in 0.4.0 first" became "The readers shipped first in 0.4.0". "0.3.0 and the builds between refuse ..., never re-evaluate them ..., and never drop them" became a refusal sentence and "They never re-evaluate such packages with other inputs, and they never drop them". The subject is still 0.3.0 and the builds between.
- Conformance: "an evaluation time no later than the evaluation time and no older than ..." became "an evaluation time. That time is no later than ...". The stale evidence rule is three short sentences with the same relation. The harness sentence "supplies ... ; a conformance capture does not record it (a Kyverno payload 3 package does: ...)" became three sentences, with "A Kyverno payload 3 package does record it".
- Regression catalog: one 87-word sentence became a lead sentence and three bullets (evaluation, lifecycle, projection) with the same items. "run it" became "run the catalog", because the bullets separate the antecedent.
- Public remote suite: the long colon list became a second paragraph that starts "The suite covers". "with mutation catalogues run against ..." became "Mutation catalogues run against ...".
- Pure evaluators: "re-evaluates only a package that records ..." is now a separate sentence from "Package replay converts the evaluation stored at closure". "its conformance adapter only decodes ..." and "older evidence ..." start new sentences.
- C2P export: the `Snapshot.Validate` list became "The check requires ... It also requires only reports that the capture holds, and a summary ...". The generation sentence is two sentences. "another installed provider's capture" became "the capture of another provider in the registry".
- Replay item 1 (a numbered list, so the lines were not reflowed): one imperative sentence with participles became five. "read through the capture boundary with the recorded evaluator" became "Read the capture through the capture boundary with the recorded evaluator". The participle in the source could modify the evaluation and the capture, and the new text names the capture. Reviewer: confirm.
- Replay tests: "while conversion is unchanged" became "and that conversion is unchanged". "while the binding's new limit would give another result" became a separate sentence. The two continuity and evidence-age tests are now separate bullets, and `TestReplayNeedsOnlyThePackage` is a third bullet. `TestRunFreezesEvaluationInputsAtClosure`: the colon result became "The repeated export records ..." with "The test" as the actor of the crash and the edit.
- Authoring: "Do not add the descriptor to `installed.Registry()`: that is the production registry, and adding to it is a production-support decision made in the provider's own change (step 9). It refuses ..." became five sentences, with "The production registry refuses" where the source said "It". The collection step is two paragraphs and "The host runs the function through". "it never resolves or fetches content itself" became "The capture never resolves ...". The source "it" could mean the capture or the provider. Reviewer: confirm.
- Remote providers paragraph is two paragraphs. "which the reference provider chart installs" became "installs that module" (the source antecedent is the independent module).
- Production provider needs: the Registration item has sentence breaks only. The capability item says "any descriptor in the registry".
- Versioned contracts: the capture versions item has sub-items (the same items). The protocol item has four sub-items for the transport (mutual TLS 1.3 with trust and peer authorization, material reload with closed connections, required deadlines, bounded messages and streams), and its last sentence is a new paragraph in the item. "not parallel ones; its protocol revision" became two sentences.
- Not changed: every table except one term swap, every fenced and verified block, the Trivy rows and the not-established list (one semicolon became a sentence break).

**Tests run.** `go test ./internal/provider/installed/` passes. `scripts/ci/test_docs_lint.py` and `scripts/ci/test_scope.py` pass. The site build passes. Local `task check` was not run, so CI `checks` is the full check.

## Open Questions

1. Does the maintainer have a machine-readable approved-word list for local use? The repository does not contain a dictionary, because the licence was not verified. If a local list is not available, word-level review stays manual. The answer changes the effort of the review, but it does not change the approach.
2. ~~Should the glossary be a published page on the documentation site?~~ Decided in task 1.1: yes. `docs/glossary.md` is in `site/publish-allowlist.txt` and is linked from `docs/README.md` and the architecture guide. Adding it to the allowlist is a publication decision. The pull request says so.
