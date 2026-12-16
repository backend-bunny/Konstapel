# Proposal

## Why

A binding whose content selects a reporting-only provider has no usable
current status. `AssessmentReconciler.evaluate` builds current evidence only on
the Kyverno path. For a reporting-only binding it records no expected
observation and one `UnsupportedScope` stale scope per check ("this resolution
selects no reporting-only provider"). So:

- the current view is always `unknown`, even right after a complete run;
- no evidence expiry exists, so the freshness timer never fires for it;
- a `maxEvidenceAge` change does not change its current status.

Scheduled and requested runs work, and the `latest_closed` view shows their
summaries. The gap applies today to **registered external providers**, and it
blocks task 4.3 of `add-trivy-vulnerability-assessment` (design choices 21 to
23) for in-tree reporting providers such as Trivy.

The owner decided on 2026-12-15 that current status of reporting-only bindings
comes from the latest closed full-binding run, under explicit applicability,
expiry, supersession, restart and identity rules, in one shared change for
every reporting-only provider. This change specifies that decision.

## What Changes

- Derive `status.assessment.current` of a reporting-only binding (registered or
  in-tree) from the **latest closed full-binding run of the same binding
  object**, without contacting any provider, starting a scan or creating a
  run. The Kyverno path is unchanged.
- Identify such current status as **based on the last assessment**, not on
  continuous observation: a new optional `current.basis` names the run, its
  closure time and a basis state (`Usable`, `Expired`, `Changed`,
  `Unusable`, `Unknown`, `NoAssessment`). Absent `basis` keeps today's
  meaning (continuous observation).
- Keep `latest_closed` as the unchanged, immutable historical view. Current is
  a separate derivation that can become unknown while `latest_closed` keeps
  the run's own counts and times.
- Record at each reporting-only run's start a once-written **applicability
  basis** on the run (digest of binding identity and relevant configuration,
  provider contract identity, check and content revisions, the frozen target
  inventory, and separately the effective `maxEvidenceAge`). Current status is usable only
  while the binding's present inputs produce the same digest. A relevant change
  invalidates it until a newer full-binding run closes. If applicability
  cannot be established, current status is unknown.
- Expire current status from the run's **recorded source evaluation times**
  (its oldest attributable source evaluation time) plus the applicable
  evidence-age limit. Closure, publication, scraping and reconciliation never
  refresh the age. The existing freshness timer (`current.nextExpiry`) drives
  the transition without an event or another run.
- A newer full-binding run that closes incomplete keeps its own incomplete
  counts. One that closes as a diagnostic or lost capture, or that fails
  without closing, makes current status unknown: it never falls back to an
  older passing run. Namespace request runs never replace the basis.
- Reconstruct current status and its expiry timer after a restart only from
  durable records (runs, binding status, cluster state). A binding deleted
  and created again under the same name never uses runs of the old UID.
- Metrics: the current view of a reporting-only binding comes from the new
  derivation. A new bounded gauge identifies the basis of each binding's
  current view, and the existing expiry gauge carries the basis expiry. See
  design for the three additive series and omitted unavailable counts.
- Add a bounded periodic applicability recheck alongside watches and expiry.
  Persist supersession, sticky invalidation and non-extending expiry state.
  Preserve scan revocation and treat unproven source times as unavailable.
- Documentation: `docs/integration/assessment-contract.md` (status),
  `docs/integration/metrics.md` (views and series) and
  `docs/assessment-providers.md` (registered providers) under the STE rule.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `continuous-assessments`: adds requirements for current status of
  reporting-only bindings derived from the last closed full-binding run:
  source and identification, applicability, expiry from recorded source
  evaluation times, no fallback on newer non-usable runs, no provider
  contact, restart reconstruction and binding identity.
- `prometheus-observability`: adds a requirement that current summaries
  identify their evidence basis and become unknown when a last-assessment
  basis is not usable, while the historical view stays unchanged.

## Impact

- **API (additive):** `ComplianceBinding.status.assessment.current.basis`
  (optional) and `AssessmentRun.status.applicability` (optional, written once
  at run start). CRD schemas and generated deepcopy change. No field is
  removed or renamed, and no existing value changes for Kyverno bindings.
- **Code:** `internal/controller` (`assessment.go` evaluate dispatch, a new
  reporting current derivation beside `assessment_coverage.go`,
  `assessment_external.go` and `assessment_intree.go` to record the
  applicability basis, watches for registration and content changes),
  `internal/observability` (current projection and the basis gauge),
  `internal/observability/catalog.go` and the generated metrics table.
- **Registered external providers:** their bindings gain a usable current view
  for the first time. Their present behavior (always unknown) is the gap this
  change closes, not a compatibility promise.
- **In-tree providers:** production installs none, so nothing changes in
  production until a provider such as Trivy registers. Trivy task 4.3 depends
  on this change for its freshness-timer criterion.
- **Upgrade:** runs that closed before the upgrade have no recorded
  applicability basis. A reporting-only binding then shows `basis.state:
  Unknown` until its first run after the upgrade closes. Kyverno bindings and
  all historical runs, packages and `latest_closed` values are unchanged.
  Rollback to an older controller drops the new optional fields from its
  writes and returns to today's behavior.
- **Not in scope:** Trivy design choices 22 (capability gate) and 23 (no wait
  for a scan), which stay with `add-trivy-vulnerability-assessment`; any new
  run trigger; per-observation re-evaluation of stored packages.
