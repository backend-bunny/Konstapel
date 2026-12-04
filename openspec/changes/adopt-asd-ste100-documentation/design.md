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

## Open Questions

1. Does the maintainer have a machine-readable approved-word list for local use? The repository does not contain a dictionary, because the licence was not verified. If a local list is not available, word-level review stays manual. The answer changes the effort of the review, but it does not change the approach.
2. ~~Should the glossary be a published page on the documentation site?~~ Decided in task 1.1: yes. `docs/glossary.md` is in `site/publish-allowlist.txt` and is linked from `docs/README.md` and the architecture guide. Adding it to the allowlist is a publication decision. The pull request says so.
