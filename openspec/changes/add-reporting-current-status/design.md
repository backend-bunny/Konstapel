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

The owner decision of 2026-12-15 (proposal) fixes the evidence source and the
required properties. Where the code leaves a choice that the decision does not
settle, this design states a **proposed default** and lists it under Open
Questions for the owner. The specs encode the proposed defaults, so an owner
answer that differs changes the matching scenario.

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
  `ProviderUnavailable` at start) also concludes the sequence. Proposed
  default (Open Question 7).
- Runs still in progress are ignored until they conclude.

The newest concluded run is the **basis run**. Its outcome decides the state:

| Basis run | State |
| --- | --- |
| none | `NoAssessment` |
| closed, export `Assessment` (complete, incomplete or `NoTargets`) | evaluated further (Decisions 3 to 5) |
| closed, export `Diagnostic` or `CaptureLost`, no summary, or failed without closure | `Unusable` |

An incomplete assessment is a usable basis: current status reports its own
incomplete counts, never an older complete run's counts. Publication state
plays no part (proposed default, Open Question 6), as for `latest_closed`.

**No fallback after deletion.** The binding status records the basis run
(name, UID, closure time). If that run no longer exists and the newest
remaining concluded run closed earlier than the recorded closure, the state is
`Unknown` ("the basis run was deleted"), never the older run. A newer run
replaces the record as usual.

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

Excluded, as not assessment-relevant (proposed default, Open Question 4): the
schedule interval, collection timeout, retention, destination, the scan block
and `maxEvidenceAge` (handled by Decision 5).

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

1. `NoAssessment`: no basis run.
2. `Unusable`: the basis run is a diagnostic, a lost capture, has no summary
   or failed without closing.
3. `Unknown`: the basis run has no `applicability` (closed before the
   upgrade, or on the Kyverno run path), its version is not supported, the
   present inputs cannot be read, the contract resolves nothing, or the
   recorded basis run was deleted (Decision 2).
4. `Changed`: the present digest differs from the recorded one, or the
   binding status already records `Changed` for the same basis run UID
   (sticky, proposed default, Open Question 5).
5. `Expired`: `now >= expiry` (Decision 5).
6. `Usable`.

New optional API, `ComplianceBinding.status.assessment.current.basis`:

```yaml
basis:
  source: LastAssessment          # the only value; absent basis = continuous
  state: Usable                   # Usable|Expired|Changed|Unusable|Unknown|NoAssessment
  run: {name: ..., uid: ...}      # absent for NoAssessment
  closed: 2026-12-15T10:00:00Z    # basis run closure; absent if it never closed
  changedAt: ...                  # first observation of a relevant change
  reason: <bounded text>          # why the state is not Usable
```

`current` fields for a last-assessment basis:

- `Usable`: `evidence`, `outcomes` and `oldestEvaluation` are copied from the
  basis run's summary. `nextExpiry` is the expiry of Decision 5. The first
  limitation says "based on the last assessment <run>, closed <time>; not
  continuously observed".
- any other state: `evidence` is `Incomplete` with zero counts, `outcomes` are
  zero, `oldestEvaluation` is absent, and the limitation states the reason.
  `Expired` keeps `nextExpiry` (the passed time), so the existing expiry gauge
  stays queryable "including after it has passed". Proposed shape, Open
  Question 8.
- `evaluatedAt` keeps its meaning (when the controller derived the status). It
  is never an evidence time, and `apply` already ignores changes of
  `evaluatedAt` alone.
- `coverage` is computed by `currentCoverage` exactly as today.

### 5. Expiry from recorded source evaluation times

`expiry = summary.oldestEvaluation + age`, where
`age = min(applicability.maxEvidenceAge, binding's effective maxEvidenceAge now)`.

- `oldestEvaluation` is the run's oldest attributable **source** evaluation
  time, recorded at closure from the evaluation (never collection, upload or
  report-update time). Observations already older than the frozen age at
  closure were rejected by the run's own evaluation and are not attributable.
- Closure, publication, status writes, scrapes and reconciliation do not
  appear in the formula, so they cannot refresh the age.
- A shorter current age applies at once; a longer one never extends past the
  frozen age, because the run did not evaluate under it (proposed default,
  Open Question 2). For registered runs the recorded age is the binding's
  effective age at start, since their plan records none today (Open
  Question 3).
- Whole-view expiry: the whole last-assessment view expires at the oldest
  observation's expiry. This is the same rule as coverage `validUntil` and as
  the current view of the metrics, and it needs no new per-observation data
  (proposed default, Open Question 1).
- No attributable observation: no expiry. The view never reports a pass in
  that case, because its pass count is the run's, which is zero.

`Reconcile` already requeues at `current.nextExpiry`, so the transition to
`Expired` happens at that time without an event or another run.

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

A change that no trigger reports is detected at the next reconciliation of the
binding for any other reason. Open Question 9 asks whether a bounded periodic
re-check is required.

### 7. Restart, leader change and binding identity

Every input is durable or re-readable: the run objects and their once-written
`applicability`, the binding spec, the binding's own `current.basis` (for the
sticky `Changed` state and the deleted-basis record) and the present cluster
state. Nothing comes from staging or memory (`BoundaryTracker` is not used on
this path). A new leader therefore derives the same state and the same
`nextExpiry`, and `Reconcile` requeues at it. An expiry that passed while no
controller ran is `Expired` at the first reconciliation.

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
- New series (proposed, Open Question 8):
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
  overstates freshness. Open Question 1 offers a bounded per-observation
  alternative if the owner wants it.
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
  selection function, with a test that both views pick the same run.
- [Consumers read `current.outcomes` without `basis`] → Counts are zero
  whenever the basis is not `Usable`, and docs state that `basis` marks a view
  that is not continuously observed.

## Migration Plan

1. Ship the API fields (both optional) and readers first: a controller that
   sees no `applicability` reports `Unknown`.
2. Record `applicability` on every reporting-only run start.
3. Enable the derivation and the metrics.

All three may land in one release. After upgrade, each reporting-only binding
is `Unknown` until its first run closes, then `Usable`. Kyverno bindings and
historical runs are unchanged. Rollback: an older controller ignores and does
not write the new fields (`basis` is dropped on its next status apply), and
returns to today's always-unknown view. The write-once `applicability` stays
on runs and is harmless to older readers.

## Open Questions

These need the owner. Each has a proposed default that the specs and tasks
use; a different answer changes the named scenario or task.

1. **Expiry granularity.** Proposed: the whole view expires at oldest
   attributable source evaluation time plus the age (as coverage `validUntil`
   and the current metric do). Alternative: record a bounded per-run
   histogram of source evaluation times and outcomes at closure, and decay
   counts to `rejected` step by step.
2. **`maxEvidenceAge` change after the run.** Proposed: the shorter of the
   frozen and the present age applies at once; a longer age never extends.
   Alternative: any age change is a relevant configuration change and
   invalidates (`Changed`).
3. **Freshness contract of registered providers.** Their plan freezes no
   `maxEvidenceAge` and the host applies none at closure. Proposed: record the
   binding's effective age at start and apply it to the run's
   `oldestEvaluation`. Confirm this is the applicable contract.
4. **Relevant configuration.** Proposed relevant: namespace scope, profile
   selection and parameters, provider identity, content and check revisions,
   inventory. Proposed not relevant: interval, collection timeout, retention,
   destination, scan block.
5. **Sticky invalidation.** Proposed: once a relevant change is observed for a
   basis run, the state stays `Changed` even if the inputs return, until a
   newer run concludes. Alternative: usable again when the digest matches.
6. **Publication failure.** Proposed: a closed run with an assessment export
   is a usable basis whatever its publication state (as `latest_closed`).
   Alternative: require a committed package (as `current.coverage`).
7. **Failed without closure.** Proposed: a full-binding run created after the
   newest closure that fails without closing (for example
   `ProviderUnavailable`) makes the state `Unusable`. Alternative: only
   closed runs supersede.
8. **Status and metric shape.** Proposed: `current.basis` with zero counts when
   not `Usable`, and three new gauges. Alternatives: keep the run's counts
   beside a non-usable state, or add a `basis` label to existing series.
9. **Missed triggers.** Proposed: no periodic re-check beyond the existing
   triggers plus the new ones in Decision 6. Alternative: a bounded periodic
   re-check of applicability for last-assessment bindings.
10. **Exceptions.** Reporting-only check kinds reject workload exceptions
    today, so no exception input exists. Proposed: defer; when they become
    eligible, exception changes join the applicability inputs.
11. **Upgrade.** Proposed: runs closed before the upgrade give `Unknown`.
    Alternative: bootstrap the basis from the published package (reads the
    destination).
