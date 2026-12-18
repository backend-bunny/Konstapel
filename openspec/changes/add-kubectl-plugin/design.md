# Design

## Context

See proposal.md for the motivation. `cmd/konstapel` uses Go `flag` and handwritten dispatch. Preview and replay already have dedicated exit-code handling. Evidence uses the API and transfer service directly. These commands do not need controller startup or the prototype C2P subprocess. Preview has special signal/SIGPIPE behavior that extraction must preserve.

Preview assumes vendored content under `/usr/share/konstapel/content`. Its `-o` means output file, whereas evidence status uses `-o` for format. EvidenceAttachment is cluster-scoped and document transfers use separate service credentials. The existing flake targets the four agreed platforms but builds only `cmd/konstapel` and excludes content from its source set. Existing publishing focuses on OCI images.

The pending `add-policy-change-preview` change remains authoritative for preview semantics. This change must preserve current limitations and must not claim to finish that change's remaining tasks.

## Goals / Non-Goals

**Goals:** Share implementation and tests between entry points, make native installation usable outside the repository, and keep CI independent of kubectl.

**Non-Goals:** Change assessment behavior, add access rights, rename existing flags, expose controller services as plugin commands, or solve unfinished preview capabilities. Framework migration and completion are separate future decisions.

## Decisions

### 1. Thin entry points over shared user commands

Extract preview, evidence and replay command adapters to an internal user-command package with explicit arguments, IO, context and build version. Retain the underlying assessment, content, preview and attachment libraries. Add a thin `cmd/kubectl-konstapel` entry point that dispatches only the user-command surface. Standalone `cmd/konstapel` delegates those commands to the same package and retains service/prototype commands.

Do not shell out to `konstapel` from the plugin or duplicate command parsers. Two thin binaries avoid basename-dependent behavior and accidental exposure of service commands. Keep Go `flag` for this change. Kubectl provides discovery/dispatch, not argument parsing or automatic inheritance of parent context flags. Cobra is already indirect but adding it as a framework is unnecessary here.

Preserve existing command defaults and flags, including the differing `-o` meanings. Help uses the selected invocation name. Root help and unknown commands must not start services or read a cluster. Supply matching version output for both executables without changing preview's controller-version compatibility checks. Keep help/version output separate from machine-readable command output.

### 2. Preserve authentication and execution boundaries

Use the existing caller kubeconfig loading, explicit context and command-specific authorization. Document flags after the plugin's command name, for example `kubectl konstapel preview --context lab -f binding.yaml`. Do not add a generic namespace flag that pretends to scope cluster-scoped attachments. Do not reuse kubeconfig tokens implicitly for the evidence service or add token conveniences in this change.

Credential loading is per command and is unchanged by this change (decision 6). Preserve preview exit 0/1/2, interrupt/incomplete-report and output-failure behavior, replay's offline 0/1/2 contract, and evidence's existing exits. Tests inject identical observations to compare results without relying on live time equality.

### 3. Read-only status views shared with standalone

Add `status`, `status binding NAME` and `status run NAME` to the shared package. All use `--kubeconfig`, `--context` and bounded `--request-timeout` with caller credentials and no in-cluster fallback, like preview (see decision 6). Default output is text; `--format json` selects a versioned report with stable ordering, resource identities, read time, completeness and explicit errors. Do not introduce a new `-o` meaning. Exit 0 means the query completed, even when it reports failing or unknown evidence. Exit 1 means invalid input, an API/read failure, timeout or output failure. There is no compliance-gating exit mode in this version.

The overview lists ComplianceBindings and summarizes their recorded conditions and assessment state. It does not list every run, provider, policy or namespace. A successful empty list reports no bindings rather than compliance. Binding detail gets the named binding and, where present, its explicitly referenced latest run and current basis run; deduplicate identical references and verify their UIDs and binding identity. Do not infer the basis from the newest run by name or fall back to older runs. Run detail gets only the named AssessmentRun and presents its frozen scope, phase, scan state, summary, limitations and publication separately. No document downloads, Secret reads, scanner calls or implicit assessment requests.

Use `assessment.current` as the controller's current view and label run summaries as historical. Keep Resolved and EngineReady distinct from evidence outcomes. Missing status and unavailable basis counts render as unavailable, never healthy zeroes. Show basis state/reason, source evaluation time, next expiry and controller evaluation time when present. Compare recorded expiry to the query clock only to flag elapsed validity, never to extend validity or independently re-evaluate findings. Show the recorded value and elapsed-expiry warning separately. Mark conditions for older observed generations as stale. This is a bounded observation, not an atomic snapshot or a fresh assessment.

A required read failure produces an incomplete report with available authorized information and exit 1. Forbidden, NotFound and UID replacement remain explicit errors, never empty healthy state. Do not retry using privileged credentials. Named gets allow users with resource-name permissions to avoid the overview's list permission. These are cluster-scoped resources; do not imply a namespace-filtered view grants access to full-binding data. Namespace AssessmentRequest views are outside this first version.

Existing `kubectl get` and `describe` remain the raw resource tools. Status adds semantic explanation, not a second assessment engine. The `add-reporting-current-status` contracts remain authoritative; older controllers with absent fields remain visibly unavailable.

### 6. Credential selection stays as implemented

Owner decision (2026-12-18): keep the existing evidence fallback in both entry points; preview and status prohibit in-cluster fallback. This design first said that all commands use caller credentials with no in-cluster fallback. That was wrong for `evidence` only: it uses `callerConfig`, client-go deferred loading like kubectl, and with no kubeconfig found and the ServiceAccount files present it uses the in-cluster ServiceAccount. The first `status` implementation shared `callerConfig` and so also fell back, against this design; it now uses `preview.RESTConfig` like preview, which never falls back. All three commands fail, and do not fall back, when the caller supplies an invalid `--kubeconfig`, an invalid `KUBECONFIG` or an unknown context. Evidence-service authentication stays separate and never reuses Kubernetes credentials. Evidence behavior is unchanged, status no longer falls back, and the plugin extraction adds no credential convenience. A future requirement for explicit opt-in to in-cluster credentials is a deliberate compatibility change. Propose it separately. Tests in `credentials_test.go` check the parity of the three invocations. The in-cluster success path is not testable because client-go reads fixed paths under `/var/run/secrets`.

### 4. Ship a relocatable installation layout

Use archives with `bin/konstapel`, `bin/kubectl-konstapel` and `share/konstapel/content` containing the matching vendored content and its verification metadata. Resolve the real executable location so symlinks into PATH can find content adjacent to the installation prefix. Explicit `--content-root` always wins, including explicit invalid values. With no override, prefer the packaged location when present and retain the existing image content location as a compatibility fallback when the packaged location is absent. Never fall back after verification fails.

Do not change the controller's default. Do not search the caller's working directory for implicit content. Keep existing OCI verification independent of local path discovery. Update the existing Nix package to install both binaries and content in the corresponding prefix layout; reuse its existing dependency ownership rather than introducing another bootstrap path. Embedding the content is an alternative, but a shared installation tree better preserves the existing filesystem verification contract.

### 5. Extend the existing release workflow

Build native archives for linux/amd64, linux/arm64, darwin/amd64 and darwin/arm64 through existing pinned tooling and workflow entry points. Integrate with release-please's approved release path rather than creating a second release authority. Generate checksums and GitHub artifact attestations tying archives to the source commit, with verification instructions. Do not treat checksums alone as publisher authentication. No Krew manifest or index submission in this change.

Run installation/help/version and offline replay smoke checks on all four native targets using suitable runners. Test real kubectl discovery plus representative preview and evidence flows in the existing Linux acceptance environment. Cross-compilation alone is not evidence that a target runs. Release checks must fail rather than advertise a target whose required native validation did not run.

## Risks / Trade-offs

- Extraction could alter signal, output or error behavior → preserve existing tests and add both-entry-point contract tests, including malformed inputs and output failures.
- Copying only a binary would omit preview content → document the installation tree, test symlink relocation, and return actionable content errors.
- Four-target native validation costs runner time → reuse CI infrastructure and distinguish native smoke checks from live cluster acceptance.
- Plugin invocation could imply automatic kubectl credentials or namespace scoping → retain explicit command flags and document actual scope and service authentication.
- Concurrent preview work could change the same files → rebase extraction on the implementation present at apply time and preserve its current behavior and limitations.

## Migration Plan

First extract shared commands with unchanged standalone behavior. Add and test the plugin and read-only status views, then native packaging and Nix alignment. Add release verification and documentation before publishing any archives. Existing CI commands require no migration. Existing container paths remain supported. Users can remove the plugin executable without changing cluster state. Rollback uses an older CLI subject to existing evidence-reader compatibility rules; this change adds no package version or rollback guarantee beyond those rules.

This proposal authorizes planning only. Implementation and release publication remain separate actions.
