# Repository workflow

- Make changes on a dedicated branch, using a separate worktree when requested.
- Commit changes on that branch and push the branch to `origin`.
- Open a GitHub pull request targeting `main`. Describe the change and relevant
  validation, including checks that were not run.
- Check the PR's required checks and mergeability, resolve any failures, and merge
  the PR through GitHub using a merge method enabled by the repository.
- Update the local `main` checkout to match the merged remote branch. Preserve
  unrelated work and never discard uncommitted changes.
- After work is complete and merged, remove the task's worktrees and local
  branches, delete merged remote branches if still present, and prune stale
  worktree and remote references. Verify the remaining checkout is clean.
- Tear down task-owned test infrastructure, including disposable clusters,
  containers, and background processes, on success or failure. Preserve unrelated
  infrastructure and useful validation evidence; report anything intentionally
  retained or that could not be cleaned up.
- Do not commit directly to `main`, merge a feature branch into local `main`
  before its PR is merged, or push changes directly to `main` unless the user
  explicitly requests an exception to this workflow.

Carry out this full branch, push, PR, and GitHub merge workflow for every change,
unless the user explicitly asks to stop earlier. Report the PR URL and merge result.

# Development tooling

- Use the pinned Devbox environment for development and validation. With direnv's
  shell hook active, `.envrc` loads it; otherwise use `devbox run -- <command>` or
  enter `devbox shell`. Do not assume the host's Go, Task, or image tools match CI.
- Keep tool declarations in `devbox.json` and regenerate `devbox.lock` with Devbox
  when changing them. Do not hand-edit generated locks or introduce a second
  host/CI bootstrap installation mechanism for tools already managed here.
  Package/image build environments remain declared in melange/apko recipes.
- Use existing Task workflows as the shared local/CI entry points. Run
  `task --list` to discover them. `task check` is the normal cluster-free
  validation workflow; image changes also need the image build/smoke workflows,
  and policy/runtime/C2P changes need the applicable live acceptance checks.
  Choose checks appropriate to the change; do not launch clusters for a docs-only
  edit. See [development](docs/development.md), [images](docs/images.md), and
  [releases](docs/releases.md) for commands and dependency ownership.

# Taskfile scope

- Treat `Taskfile.yml` as a small public interface for recurring developer and CI
  workflows, not a catalog of scripts. Adding a script does **not** imply adding
  a task. Do not create one-task-per-script wrappers or aliases without a distinct
  workflow purpose.
- Before adding a task, check whether an existing workflow should call the new
  helper or whether a direct command is sufficient. Occasional helpers can run
  through Devbox, for example `devbox run -- sh scripts/check-version.sh`.
  Keep version checks, chart downloads, summary rendering, and similar helpers
  behind the workflows that need them.
- Public tasks should describe outcomes a contributor regularly needs, such as
  building, checking, testing policies, running acceptance, or building an image.
  A namespace does not justify exposing every implementation step. If Task-level
  composition needs a private task, mark it `internal: true`.
- Keep branching, retries, data processing, and substantial orchestration in
  scripts or application code. Taskfile should wire together those pieces, state
  required inputs, and provide useful descriptions. Pass user-controlled inputs
  through quoted arguments or environment variables, not shell interpolation.
- CI should call the same workflows used locally. Avoid duplicating their logic
  in YAML or introducing another general-purpose runner such as a Makefile.
- When changing the public task interface, update the development command table
  and remove redundant aliases. Explain the recurring workflow that warrants any
  new public task in the PR description.

# Documentation style

- Write the published documentation in ASD-STE100 Simplified Technical English.
  The published documentation is `README.md`, `vision.md`, `ARCHITECTURE.md` and
  the Markdown files in `site/publish-allowlist.txt`. The rule applies to every
  new or changed sentence in these files.
- The official ASD-STE100 specification and dictionary are the authority. ASD
  provides them through its website (see the ASD Europe page on Simplified
  Technical English). This summary does not replace them, and the project has not
  checked it against the official text. Do not cite it as text of the
  specification. The project uses Issue 9, dated 2025-01-15.
- Use approved dictionary words with their approved meaning and part of speech.
  Technical names and terms of the domain, such as Kubernetes resource names, are
  allowed. Use one term for one thing in all documents.
- Write procedures in short instructions in the active voice, with one
  instruction in each sentence. Use at most 20 words in a procedural sentence and
  25 words in a descriptive sentence. Use at most six sentences in a paragraph.
- Use articles. Do not write noun clusters of more than three nouns. Use the
  passive voice as little as possible.
- Use only the simple verb forms: the infinitive, the imperative, and the simple
  present, past and future. Do not use the present perfect ("has run"). Do not use
  an `-ing` form as a verb.
- Do not use the semicolon. Write two sentences.
- Do not use phrasal verbs. Write "remove the panel", not "take off the panel".
- Use a verb for an action. Write "analyze", not "perform an analysis of".
- Keep the strength of a statement. "May have failed" stays "may have failed".
  Do not delete a word from a sentence to make it shorter.
- A rewrite must not change the technical meaning. Keep commands, code, field and
  API names, quoted output, implementation-status notices (implemented, partial,
  planned) and generated blocks (`<!-- BEGIN GENERATED -->`) as they are. Headings
  and table cells can be short phrases.
- Project convention, not attributed to ASD-STE100: do not use contractions.
  Write "does not", not "doesn't", and "cannot", not "can't". This applies to
  authored prose. It does not apply to code, commands, literal output, URLs and
  quotations that you must keep as they are. The project has not checked this
  convention against the specification.
- Use the terms of `docs/glossary.md`. The glossary is a convention of this
  project. It is not the ASD-STE100 dictionary.
- The project lint, `scripts/docs-lint/docs_lint.py`, reports some structural
  rules and the contraction convention. A report with no findings does not show
  that a text conforms to ASD-STE100. The lint checks words against a list only
  when the maintainer sets a local word list. Every report says whether that
  check ran.
- The published documentation already uses this style. Keep every new or changed
  sentence in it conformant.
- OpenSpec artifacts, `docs/research`, historical evidence files, this file, code
  comments and the generated `CHANGELOG.md` are out of scope for this rule.

# Policy bundle content

- Follow the permanent content-vs-controller
  [authoring guideline](docs/policy-bundles.md#authoring-guideline) for bundle
  content, bundle commands and controller changes. Policy logic, schemas,
  fixtures and mappings belong to content; targeting, mode, ownership, trust
  and evidence belong to the controller.

# Agent model routing

- Follow [task routing](docs/agent-task-routing.md) for OpenSpec task metadata
  and the shared Claude Code/Codex model map in `.claude/task-routing.json`.
- Add an adjacent `<!-- agent: tier=standard risk=low -->` comment to new tasks,
  choosing the actual tier/risk rather than copying the example indiscriminately.
  Use `deep` for authorization, cryptographic trust, distributed recovery,
  concurrency, and release integrity; reserve `light` for mechanical edits.
- Triage unannotated tasks before execution. Their standard default is a
  compatibility fallback, not a low-risk classification.
- The external harness calls `scripts/agents/select-task.py` before starting a
  fresh model invocation. Do not claim that metadata switches a running agent.
- Escalation and model choice never weaken validation or change task scope,
  completion criteria, repository workflow, or release approval boundaries.
