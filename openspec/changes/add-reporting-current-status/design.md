# Design

## Context

See proposal.md (Why) for the gap. The state of the code on `main` (be73cc8):

- `AssessmentReconciler.Reconcile` (`internal/controller/assessment.go`) calls
  `evaluate`, which always builds a Kyverno capture (`snapshotContent`) and
  runs `kyverno.Evaluate` at `now`. For a binding whose content names a
  reporting-only contract, targeting resolves its checks as
  `UnsupportedScope` stale scopes (`internal/targeting/selection.go`,
  "this resolution selects no reporting-only provider"), so current evidence
  has no expected observation, no `nextExpiry` and a stale scope per check.
  `Reconcile` requeues at the earliest of the next due time,
  `current.nextExpiry` and the current coverage expiry; for these bindings
  only the due time exists.
- Runs of a reporting-only binding take `startExternal`
  (`assessment_external.go`, registered) or `startInTree`
  (`assessment_intree.go`, in-tree; production installs none). Both freeze at
  start a plan in per-Pod staging: binding revision, provider identity
  (`external.Frozen` or `external.InTreeProvider`), bundle, verified checks
  with revisions and parameters, the host inventory (`external.Inventory`:
  subject UID, namespace UID, resource, name, `collector.WorkloadState`
  revision, expected checks) and, for the `Containers` shape, the frozen
  container inventory. In-tree plans also freeze `maxEvidenceAge`
  (`InTreeInputs`); registered plans do not.
- Staging is deleted after publication commits or the run fails
  (`os.RemoveAll(r.staging(run))`). What survives in the cluster is the
  `AssessmentRun` status: `binding` (name, UID), `bindingConfiguration`
  (`generation-N/epoch-M`), `scope` (namespace count, scope digest),
  `window` (started, closed), `summary` (evidence, outcomes, export,
  `oldestEvaluation`, coverage) and `publication`. Per-observation source
  evaluation times survive only inside the published package.
- `internal/observability.LatestClosed` already selects the latest closed
  full-binding run of one binding UID by closure time, including incomplete
  and diagnostic closures, never a namespace run, and ignoring publication
  state. `currentCoverage` (`assessment_coverage.go`) is the closest
  precedent for a current view derived from a run: it judges the newest
  committed full-binding run's coverage report against the binding's present
  inputs digest (`Current`, `Expired`, `ScopeChanged`, `NoReport`) and
  requeues at its `validUntil`.
- The metrics hub projects `view="current"` from
  `status.assessment.current` (`projectCurrent`: unknown once `nextExpiry`
  passed, or on stale scopes) and `view="latest_closed"` from
  `LatestClosed`.

The decisions below incorporate the owner's review in this chat on 2026-12-16.
The earlier eleven proposed defaults are resolved here. Trivy remains subject
to its separate provenance and reader-before-writer gates.

## Goals / Non-Goals

**Goals:**

- One derivation of current status for every reporting-only binding,
  registered or in-tree, from durable records, with explicit basis states.
- Applicability, expiry, supersession, restart and identity rules as the owner
  decided them, each pinned by tests.
- The Kyverno path, its statuses and its metric values stay byte-for-byte the
  same.

**Non-Goals:**

- Continuous evaluation of reporting-only evidence between runs (no provider
  call, no report read, no package read on reconciliation).
- Starting a run or scan when current status becomes unusable. The next
  scheduled or requested run establishes evidence.
- Changing `latest_closed`, run summaries, packages, publication, coverage
  (`current.coverage` keeps its own rules) or scheduling.
- Trivy design choices 22 and 23 (capability gate, no wait for a scan).

## Decisions

### 1. Dispatch: which bindings take the derivation

`evaluate` first decides whether the binding's content names a reporting-only
contract, with the same resolution the run start uses (`resolveInput`,
`targeting.Resolve`, the content's `Bundle.Provider`, the in-tree registry's
reporting contracts). If it does, `evaluate` returns the last-assessment
derivation (Decision 4). Otherwise it runs the existing Kyverno code
unchanged. The decision does not depend on whether external collection is
enabled: a registered binding on a controller without
`--external-provider-client-cert-dir` still gets a last-assessment status,
which is `Unknown` because its runs record no applicability basis.

*Alternative:* dispatch on the run path taken (external enabled). Rejected:
current status would silently fall back to the Kyverno stale-scope view
depending on a flag.

### 2. Evidence source: the newest concluded full-binding run

The candidate runs are the `AssessmentRun`s labelled with the binding UID
(`LabelRunBinding`) whose `status.binding.uid` equals the binding UID and whose
`spec.scope` is `Binding`. Namespace runs are never candidates.

- **Closed runs** (`window.closed` set) are ordered as `LatestClosed` orders
  them (closure, then collection start, then name). The controller and the
  metrics hub share one selection function so the two views cannot disagree
  on which run is latest.
- **Concluded without closure:** a full-binding run in phase `Failed` with no
  `window.closed` that was created after the newest closure (for example
  `ProviderUnavailable` at start) also concludes the sequence. Use creation time, then name, as a deterministic ordering key for these failures; do not fabricate a closure time.
- Runs still in progress are ignored until they conclude.

The newest concluded run is the **basis run**. Its outcome decides the state:

| Basis run | State |
| --- | --- |
| none | `NoAssessment` |
| closed, export `Assessment` (complete, incomplete or `NoTargets`) | evaluated further (Decisions 3 to 5) |
| closed, export `Diagnostic` or `CaptureLost`, no summary, or failed without closure | `Unusable` |

An incomplete assessment is a usable basis: current status reports its own
incomplete counts, never an older complete run's counts. Publication state
alone does not invalidate a durable valid assessment summary. Diagnostic, missing or lost-capture summaries remain unusable; publication health stays separate.

**No fallback after deletion.** Persist a supersession watermark on the binding:
basis run name/UID, whether it closed, and its ordering key (closure/start/name
for closed runs, creation/name for failed-without-closure runs). Use one pure
selection helper with distinct outputs for latest closed history and current
basis; a newer terminal failure overrides only current, not history. Persist
the watermark before exposing the new basis. A missing basis with only older
candidates yields Unknown, even after restart. A newer eligible run can replace
it. NoAssessment applies only when there is neither a run nor a watermark.

### 3. Applicability basis recorded at run start

At start, `startExternal` and `startInTree` write a new, once-written
`AssessmentRun.status.applicability` beside `bindingConfiguration`, before
anything is dispatched or read from the provider:

```yaml
applicability:
  version: 1
  sha256: <hex sha256 of the canonical v1 inputs>
  maxEvidenceAge: 2h0m0s   # effective binding value at start
```

Canonical v1 inputs (JSON, sorted, versioned):

- binding UID;
- assessment-relevant configuration: the sorted scope namespace UIDs and the
  profile selection as `coverage.SelectionOf` sees it (bundle, policies,
  parameters);
- provider identity: for registered providers the `external.Frozen` identity
  fields (registration UID, contract, release digest, protocol and revision,
  evaluator and payload versions); for in-tree providers
  `external.InTreeProvider` (contract, payload, evaluator, inventory shape,
  container inventory version);
- content and checks: bundle reference (name, digest) and each check's name,
  `CheckRevision` and canonical parameters;
- target inventory: `external.Inventory` subjects (UID, namespace UID,
  resource, name, state revision, expected checks) and supplements, and, for
  the `Containers` shape, the digest of the frozen container inventory.

Schedule interval, collection timeout, retention and destination alone do not
invalidate the assessment. Handle maxEvidenceAge separately in Decision 5.
Do not exclude the whole scan block: preserve the existing revocation contract
for scan-derived contributions, including withdrawal and scope narrowing.
Persist the contribution/disposition metadata needed to check validity without
reading packages; insufficient metadata yields Unknown. Reporting workload
exceptions remain rejected until supported; future support must explicitly
extend applicability inputs.

One function computes these inputs for both the run start and the current
derivation, so digest equality means "same inputs", and a version bump of the
canonical form makes older records `Unknown` instead of silently unequal. A
CEL rule keeps the field write-once, like `observedSelectionChange`.

*Alternatives:* compare `bindingConfiguration` (`generation/epoch`):
rejected, because every spec edit (retention, interval) would invalidate and
it does not cover provider, content or inventory. Read the frozen plan from
the published package: rejected, because it reads the destination on every
reconciliation and fails when the package is unavailable.

### 4. Current derivation and status shape

The derivation reads the candidate runs, the binding (spec and its own
`status.assessment.current.basis`) and the present inputs (Decision 3). It
never calls a provider endpoint (`external.Collect`, Evaluate, Scan) and
never creates a run, request or scan. Reading the provider identity uses the
`AssessmentProvider` object and its recorded status only. Readiness or probe
age does not decide applicability: only identity does. A contract that no
longer resolves to any registration or installed implementation makes the
state `Unknown`.

State, in order of precedence (most conservative first):

1. `NoAssessment`: no basis run and no supersession watermark.
2. `Unusable`: the basis run is a diagnostic, a lost capture, has no summary
   or failed without closing.
3. `Unknown`: the basis run has no `applicability` (closed before the
   upgrade, or on the Kyverno run path), its version is not supported, the
   present inputs cannot be read, the contract resolves nothing, or the
   recorded basis run was deleted (Decision 2). Lost observation continuity
   (Decision 7: a restart, or a recorded window of unreadable inputs that
   the basis run did not start after) is also `Unknown`, but ranks below
   `Changed` and `Expired`, which durable records establish on their own.
4. `Changed`: the present digest differs from the recorded one, or the
   binding status retains `changedAt` for the same basis run UID
   (sticky even while a higher-precedence Unknown/Unusable state is shown).
5. `Expired`: `now >= expiry` (Decision 5).
6. `Usable`.

New optional API, `ComplianceBinding.status.assessment.current.basis`:

```yaml
basis:
  source: LastAssessment          # the only value; absent basis = continuous
  state: Usable                   # Usable|Expired|Changed|Unusable|Unknown|NoAssessment
  run: {name: ..., uid: ...}      # absent for NoAssessment
  closed: 2026-12-15T10:00:00Z    # basis run closure; absent if it never closed
  changedAt: ...                  # sticky per basis UID, retained through Unknown
  reason: <bounded text>          # why the state is not Usable
  continuityLost:                 # most recent unreadable-inputs window, kept across basis runs
    since: ...
    restored: ...                 # absent while the inputs cannot be read
```

`current` fields for a last-assessment basis:

- `Usable`: `evidence`, `outcomes` and `oldestEvaluation` are copied from the
  basis run's summary. `nextExpiry` is the expiry of Decision 5. The first
  limitation says "based on the last assessment <run>, closed <time>; not
  continuously observed".
- any other state: `evidence` is `Incomplete` with zero counts, `outcomes` are
  zero, `oldestEvaluation` is absent, and the limitation states the reason.
  Zero-valued mandatory API fields mean unavailable, not known zero; all
  consumers must check basis state. Omit optional counts where possible.
  `Expired` keeps `nextExpiry` (the passed time), so the existing expiry gauge
  stays queryable "including after it has passed". Proposed shape, Open
  Question 8.
- `evaluatedAt` keeps its meaning (when the controller derived the status). It
  is never an evidence time, and `apply` already ignores changes of
  `evaluatedAt` alone.
- `coverage` is computed by `currentCoverage` exactly as today.

### 5. Expiry from proven source evaluation times

Freeze the binding's effective maxEvidenceAge at start for both provider paths.
For a basis with proven source times, derive the candidate expiry from the
oldest usable source evaluation plus min(frozen age, current effective age).
Persist the earliest derived expiry per basis; subsequent increases must not
extend it or revive expired evidence. A new basis resets this high-water rule.
The whole view expires at that time; per-observation decay is deferred.

Do not assume registered summaries already prove freshness. Validate that the
provider contract establishes the source timestamp's meaning and that all
counts reused as current were evaluated with the required age semantics.
Where durable summary metadata is insufficient, add versioned provenance/
freshness metadata to the run, or return Unknown. Do not relabel old results
or reconstruct missing inputs from current state. Trivy processedAt is only
an upper bound and does not establish a proven source evaluation time.

A diagnostic/missing-only summary can preserve incomplete counts with no pass
and no expiry; a summary claiming attributable outcomes without proven source
times cannot become Usable. Closure, publication, scraping and reconciliation
never refresh age. Keep historical summaries unchanged.

Requeue at the earliest future expiry and the bounded applicability interval.
After expiry, keep its timestamp queryable but do not repeatedly requeue at a
past timestamp (avoid a busy loop).

### 6. Triggers

The derivation runs on every reconciliation of the binding. Existing watches
already cover bindings, profiles (generation), namespaces, runs, requests and
workload state changes. This change adds:

- `AssessmentProvider` changes, mapped to the bindings whose content names the
  registration's contract (identity changes, deletion), with the existing
  `bindingsForProvider` mapper the binding controller uses
  (`internal/controller/manager.go`);
- bundle source, trust and resolution changes that change a binding's
  resolved bundle or check revisions. The binding controller receives them
  through `bundles.bindingEvents`; a channel source has one consumer, so the
  assessment controller needs a fan-out of those events, not a second reader
  of the same channel;
- Pod changes, only when an installed in-tree provider declares the
  `Containers` inventory shape (none in production today), mapped to the
  bindings that select it.

Add a periodic applicability recheck at most every five minutes for reporting
bindings, alongside watches and exact expiry requeues. This is a conservative
implementation default, not an external availability SLA under API outages.
Document the bound, use cache-backed reads, and never contact providers or
initiate scans. Jitter must stay within the bound. Verify dropped-event cases.

### 7. Restart, leader change and binding identity

Every input is durable or re-readable: the run objects and their once-written
`applicability`, the binding spec, the binding's own `current.basis` (for the
sticky `Changed` state and the deleted-basis record) and the present cluster
state. No evidence comes from staging or memory. Observation continuity must be
established independently before reusing a durable basis. A new leader reconstructs the watermark, sticky invalidation and earliest
expiry. Until caches synchronize and applicability is safely established,
status remains Unknown. If lost observation continuity prevents proving the
basis still applies, keep it Unknown until new evidence or a proven continuity
mechanism resolves that uncertainty; current digest equality alone cannot
prove no transient change occurred during downtime. Reconciliation never
claims to detect unobserved change-and-revert events. An expiry that passed while no
controller ran is `Expired` at the first reconciliation.

A window in which the present inputs cannot be read (content, profile,
registration or inventory reads fail, the contract resolves nothing, or the
inputs cannot be digested) is a continuity gap too (owner decision B,
2026-12-17). The derivation records it durably in the binding's own
`current.basis.continuityLost`: `since` at the first unreadable observation,
`restored` at the first readable observation after it, both at the API's
second precision, never `restored` before `since`. The record is kept across
basis runs until a newer window replaces it, and the process mirrors it in
memory so that a failed status write does not lose it. A basis run is usable
only when its durable collection start is in a later second than `restored`:
restored reads, equal digests, a restart or a run that started before,
during or in the restoration second never restore usability. A gap open at a
restart is restored by the new process's first readable observation, so a
run the new process started before then does not qualify either. Every other
rule still applies to a qualifying run.

Candidates are filtered by binding UID, both by label and by
`status.binding.uid`. A binding deleted and created again under the same name
has a new UID and an empty status, so it starts at `NoAssessment` and never
sees the earlier object's runs or `Changed` record. The metrics hub keys
series by UID as today.

### 8. Metrics

- `projectCurrent` treats a present `basis` whose state is not `Usable` as
  `unknown` (counts omitted), before its existing rules. A `Usable` basis
  projects like any current summary: counts, `complete`, the oldest
  evaluation and `konstapel_binding_current_evidence_expiry_timestamp_seconds`
  from `nextExpiry`.
- New additive series (existing metrics do not identify a last-assessment basis):
  - `konstapel_binding_current_basis{binding, basis}`: one-hot,
    `basis` in `continuous`, `last_assessment`.
  - `konstapel_binding_current_basis_state{binding, state}`: one-hot for
    last-assessment bindings only, `state` in `usable`, `expired`, `changed`,
    `unusable`, `unknown`, `no_assessment`.
  - `konstapel_binding_current_basis_closed_timestamp_seconds{binding}`: the
    basis run's closure time, when it closed.
  All are bounded enums, emitted only while the assessment projection is
  fresh and ready, and removed per binding UID.
- `view="latest_closed"` is unchanged. Kyverno bindings get
  `basis="continuous"` and no other change.

*Alternative:* a `basis` label on the existing `view="current"` series.
Rejected as the default because it changes the identity of every existing
current series, including Kyverno's.

### 9. Kyverno path unchanged

The Kyverno code in `evaluate` is not edited, only guarded by Decision 1. A
test pins that a Kyverno binding's status, requeue and metric samples are
equal with and without the change, and that a Kyverno binding never has
`basis`. Kyverno runs record no `applicability`.

## Risks / Trade-offs

- [Whole-view expiry hides observations that are still fresh] → It never
  overstates freshness. Per-observation decay is deferred.
- [An inventory digest churns on unrelated Pod changes for the `Containers`
  shape] → The digest covers only the frozen container fields the run used.
  Production installs no such provider. Re-measure when Trivy registers.
- [Applicability reads cost a workload list on each reconciliation] → The
  Kyverno path already lists the same workloads through the cache. Reads stay
  in the manager cache.
- [A change made and reverted between observations is not seen] → Inherent,
  as for `observedSelectionChange`. Documented; a revert after an observed
  change stays `Changed`.
- [Diverging "latest" selection between status and metrics] → One shared
  selection helper with separate outputs: history stays latest-closed while a terminal failure can supersede current only.
- [Consumers read `current.outcomes` without `basis`] → Counts are zero
  only where mandatory fields require them, marked unavailable by basis state; consumers must not read them as healthy zeroes. Metrics omit counts.

## Migration Plan

1. Ship the API fields (both optional) and readers first: a controller that
   sees no `applicability` reports `Unknown`.
2. Record `applicability` on every reporting-only run start.
3. Enable the derivation and the metrics.

All three may land in one release. After upgrade, each reporting-only binding
is `Unknown` until a new run supplies sufficient applicable, proven evidence; closure alone does not guarantee `Usable`. Kyverno bindings and
historical runs are unchanged. Rollback: an older controller ignores and does
not write the new fields (`basis` is dropped on its next status apply), and
returns to today's always-unknown view. The write-once `applicability` stays
on runs and is harmless to older readers.


## Decision record

Whole-view expiry, a non-extending age limit, frozen external-provider age,
semantic applicability including scan revocation, sticky observed invalidation,
publication-independent valid summaries, terminal-failure supersession,
unavailable counts, bounded periodic rechecks, deferred reporting exceptions,
and Unknown for pre-upgrade runs are accepted. None enables Trivy registration
or turns synthetic provenance into live producer support.

### Owner review before archive (2026-12-17)

The owner reviewed the verification report and decided:

- **A. Restart cost: accepted.** A restart, rollout or leader change can make
  reporting-only bindings `Unknown` until a qualifying run that the new process
  starts concludes. Historical results stay visible, and unavailable current
  counts are never shown as healthy zeroes. Recovery takes the wait for the
  next eligible run plus its execution, longer if that run fails. The
  supported earlier run is a platform-created `Binding`-scope `AssessmentRun`
  with an absent or `Manual` trigger (an `AssessmentRequest` is a namespace run
  and does not qualify). A continuity mechanism may be proposed separately; it
  must prove continuity, not merely retain the previous status. Documented in
  `docs/integration/assessment-contract.md` (PR #687).
- **B. Unreadable inputs: Unknown until a run.** Loss of continuity is
  persisted (`current.basis.continuityLost`, Decision 7), so restored reads,
  unchanged digests or a restart cannot make the old basis `Usable` again.
  Recovery requires a full-binding run whose collection started after the
  inputs could be read again, with continuity maintained through its
  assessment; a run that started before or during the gap cannot restore
  usability. The earlier test that returned a registration deleted and
  recreated with the same UID to `Usable` now expects `Unknown`. Regression
  tests: `TestLastAssessmentUnreadableInputsNeedARunStartedAfterRestore`,
  `TestLastAssessmentOpenGapSurvivesRestart`, `TestContinuityGapBookkeeping`
  and the API validation of the new field.
- **C. Trivy task 4.3 stays open.** The shared current-status integration is
  implemented; the freshness-timer criterion is unverified until production
  evidence has proven scan times, and release R+1 alone does not satisfy it.
  Acceptance must show an attributable, fresh Trivy result becoming stale at
  its recorded expiry without another run or input change. `Usable` describes
  the basis (applicability, continuity, age), not the evidence: status adds a
  limitation when a `Usable` basis has no attributable evidence (zero pass and
  fail are not a clean assessment, nothing expires) or no targets; metrics
  keep `complete` 0 with the unresolved or missing counts and no expiry; the
  policy preview reports `incomplete`, names the last assessment and says that
  `Usable` only means the assessment still applies. Payload version 1 keeps
  every Trivy observation `Unresolved` with its provenance reasons
  (`ScanProvenanceUnavailable`, `OperatorConfigurationUnknown`) in the
  package.
- **D. Interpretations confirmed, subject to these conditions**, verified
  against the implementation:
  1. *No new freshness metadata.* Existing persisted fields prove freshness:
     every attributable observation of a registered or in-tree evaluation
     carries its evaluated time (`external.Assess` rejects one without), the
     summary's `oldestEvaluation` is the oldest of them, and the run records
     `maxEvidenceAge` and its closure. `unprovenFreshness` keeps anything that
     does not add up `Unknown`; a summary without attributable evidence stays
     incomplete with no expiry.
  2. *Profile edits: strict revision-based invalidation, confirmed by the
     owner (2026-12-17):* "Keep strict revision-based invalidation.
     Metadata-only label and annotation edits remain excluded. Spec edits
     that change the expected revision mark the basis Changed, even when
     semantically equivalent. Reverting an edit must not revive the old
     basis. Document this operating effect and test policy reordering,
     omitted versus empty parameters, and change-then-revert. Recovery
     requires a qualifying new run whose evidence matches the expected
     revision. Any future semantic normalization must update revision
     generation, evidence matching and current applicability together in a
     separate design." Labels and annotations never invalidate: neither the
     binding nor the profile CRD bumps `generation` for metadata (status
     subresource), and the digest does not read them
     (`TestLastAssessmentMetadataEditsKeepUsable`). Each check revision
     (`targeting.CheckRevision` in-tree, `EnforcementRevision` for
     registered contributions) hashes the profile `generation`, the
     binding's enforcement epoch and the policy's `ConfigurationDigest`
     (parameters and exception settings), so a reorder of `spec.policies`,
     `parameters: {}` where none were set, or any edit later reverted gives
     `Changed`, and only a run that recorded the expected revision restores
     `Usable` (`TestLastAssessmentRevisionEditsStayChanged`, registered and
     in-tree). The revision is also the key the next run expects evidence
     for, which is why it is kept strict. The operating effect is documented
     in `docs/integration/assessment-contract.md`.
  3. *Registration identity.* The registration UID and the contract identity
     (provider, contract version, release digest, protocol and revision,
     evaluator and payload versions) are applicability inputs; the name is
     not. A same-name replacement with another UID is `Changed`
     (`TestLastAssessmentRegisteredApplicabilityChanges`, "registration
     replaced with another UID").
  4. *Failed-run tie-break.* `AssessmentRun` records its ordering times
     (`window.closed`, `window.started`, `metadata.creationTimestamp`) as
     `metav1.Time`, which the API stores to the second; no finer persisted
     time exists. `WatermarkOf` truncates only to that stored precision, so a
     failure wins only when its creation and the closure fall in the same
     second, and the order is total and restart-independent (then collection
     start, then name). A failure created one second before a closure does not
     supersede it (`TestSelectRunsSharesTheLatestClosedRun`).
  5. *Confirmed:* immediate `Expired` beyond the age limit, unavailable preview
     counts and metrics M1 to M3. The basis state gauge reports the state the
     controller recorded, and the basis closure time is historical metadata,
     not proof of freshness (`docs/integration/metrics.md`,
     `docs/integration/assessment-contract.md`).
