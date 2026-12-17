# Prometheus metrics

This page tracks `add-prometheus-observability`. It defines the **metric
contract** and the **projection rules**. The metric contract states the
families that Konstapel exposes, with their types, units, label vocabularies,
availability and reset semantics. The projection rules state how owner state
becomes those families. The controller registers the families in the metrics
registry of controller-runtime. The registry also holds the retained
reconciliation, workqueue, client, Go and process collectors.

The controller serves the families only over HTTPS, with a verified
certificate (`--metrics-bind-address`, `--metrics-cert-dir`,
`--metrics-server-name`). The controller authenticates every scrape with a
TokenReview. It authorizes every scrape with a SubjectAccessReview for `get`
on `/metrics`. Metrics are off by default. The `metrics.enabled` value of the
runtime chart turns them on. [Controller metrics](../charts.md#controller-metrics)
describes this, together with reader access and the revocation bounds.

Targeting, assessment, evidence storage and, with bundle sources enabled,
bundle resolution publish projections. See [Producers](#producers).
[Monitoring integration](../charts.md#monitoring-integration) describes the
optional ServiceMonitor and PrometheusRule. [Alert runbooks](alert-runbooks.md)
describes the starter alerts with their runbooks.
The [Grafana dashboards guide](grafana-dashboards.md) describes two dashboards that read these metrics.

The documented setup is verified against a real, pinned Prometheus Operator
and a Prometheus in another namespace ([Verified Operator
setup](../charts.md#verified-operator-setup)). The verification covers these
items:

- discovery through the ServiceMonitor of the chart
- authenticated TLS scrapes
- the loaded starter rules
- denial for an unbound identity
- the file-access policy of the Operator, with the Secret fallback
- revocation within the cache bound

Then the [integrated acceptance](#integrated-acceptance) causes real failures,
replica changes and credential changes. They go through that scrape and the
starter alerts.

## Rules of the contract

- **Names:** every family has the prefix `konstapel_` and uses Prometheus
  naming. Counters end in `_total`. Durations are in seconds. Timestamps are
  Unix seconds and end in `_timestamp_seconds`.
- **Bounded, framework-neutral labels.** The only labels are the binding name
  and fixed enums: `domain`, `condition`, `status`, `capability`, `view`,
  `state`, `operation` and `result`. No label is a namespace, workload, run,
  UID, policy or profile name. No label is a reason or error string, a version
  or digest, or a storage reference. No label is framework content (catalogs,
  controls, baselines). The number of series per family is bounded by the
  number of bindings times the enum sizes. Workloads and retained history do
  not change this number. Framework attribution stays in bundle metadata and
  OSCAL reports. Equivalent summaries attributed to different catalogs expose
  identical metrics.
- **Domains:** every family belongs to one owner domain (`targeting`,
  `assessment`, `bundle_resolution`, `evidence_storage`), or is process-local.
  A domain emits its families only while its projection is fresh and ready.
  Konstapel never shows missing or stale data as a healthy zero.
  `konstapel_observation_ready` and `konstapel_observation_enabled` show which
  case applies.
- **Retained upstream metrics:** Konstapel keeps the reconciliation,
  workqueue, client, Go and process metrics of controller-runtime as upstream
  provides them. This page does not duplicate them.
- **Operation durations** use the buckets 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10,
  30, 60, 120 and 300 seconds.

`internal/observability/catalog.go` is the source of truth. The tests check
the conventions above. They also pin the full exposition
(`testdata/observability/exposition.txt`) and generate the table below.
After you change the catalog, regenerate both with
`go test ./internal/observability -update`.

## Projections

Owners publish immutable snapshots of their synchronized state into the
`observability.Hub`. A scrape only reads those snapshots. A scrape never lists
reports, resolves bundles, reads storage, or asks an owner to recompute.
Therefore a scrape during a registry or storage outage causes no dependency
work.

### Freshness and readiness

A domain is ready (`konstapel_observation_ready 1`) only while all of these
conditions are true. Konstapel checks them against the clock at every scrape:

- the domain is enabled in this process
- this replica is the elected leader, and an owner published in the current
  leadership term
- the published snapshot is at most 2 minutes old (its production time is
  `konstapel_observation_updated_timestamp_seconds`)

An owner republishes on relevant events and at a bounded refresh interval. It
withdraws its projection when it loses watch continuity or cache
synchronization. Snapshots older than the held snapshot are rejected. A
stalled owner therefore loses readiness and all its families, but HTTP scrapes
still succeed. Its last production time stays visible, so you can query its
age.

### Leadership

Owner projections are leader-scoped. Leadership follows the existing Lease
election of the manager. When this replica is elected, a new term starts with
no projections. When the leader context ends, every projection is cleared and
writes from the old term are rejected. A successor exposes summaries only
after owners republish from reconstructed state.

Followers expose `konstapel_observation_enabled`,
`konstapel_observation_ready 0` and their own operation counters. Operation
counters are process-local on every replica and reset on restart. Konstapel
never reconstructs them from records.

### Binding summaries

Binding series are keyed internally by binding UID and labelled by name. A
deleted binding loses its series. A binding recreated with the same name
starts without the runs of the old object. While the targeting and assessment
projections disagree about which object a name denotes, Konstapel exposes
none of the series of that name. Prometheus retains old samples under the
name. Therefore queries that span a recreation must use
`konstapel_binding_created_timestamp_seconds` as the boundary.

Each binding has two views, `current` and `latest_closed`. Each view has a
one-hot `konstapel_binding_assessment_status`:

| Status | Meaning | Counts | `complete` |
| --- | --- | --- | --- |
| `known` | Nonempty, consistent inventory | All states. They sum to the inventory. | 1 when every expected observation is attributable |
| `no_targets` | Known empty scope. It is not a pass. | All states. All are 0. | Absent |
| `no_assessment` | No full-binding run has closed for this object (`latest_closed` only) | Absent | Absent |
| `unknown` | No current evaluation yet, expired current evidence, a lost capture, a stale (unresolved) scope, counts that do not add up, or an unusable [basis](#basis-of-the-current-view) | Absent | Absent |

`state` uses the normalized vocabulary of the assessment owner. The projection
renames it and never reclassifies engine results:

| State | Owner field | Meaning |
| --- | --- | --- |
| `pass`, `fail`, `error`, `skip` | `outcomes` | Attributable engine outcome |
| `accepted_risk` | `outcomes.acceptedRisk` | Attributable, valid accepted risk. It is never a pass. |
| `out_of_scope` | `outcomes.notApplicable` | Known non-applicability. It is never a pass. |
| `unknown` | `outcomes.unknown` | Attributable outcome that the owner does not distinguish. It includes unsupported warning outcomes, such as Kyverno `warn`. It is not missing evidence, because `missing` is the state for missing evidence. |
| `missing` | `evidence.missing` | No matching result |
| `rejected` | `evidence.rejected` | Matching results, none usable. This includes results older than `maxEvidenceAge`. |
| `unresolved` | `evidence.unresolved` | The scope changed during collection, or results conflict |

The status follows a fixed precedence, most conservative first. The order is:
basis not usable, current evidence expired, inventory lost, stale (unresolved)
scope, counts that do not add up, no targets, known. Konstapel counts an accepted risk once, whatever
the engine reported. A summary that would also count its raw outcome is
withheld as `unknown`.

There is no `warn` or `stale` state:

- **Warnings.** Kyverno reports `warn` for a failing policy annotated
  `policies.kyverno.io/scored: "false"`. Konstapel keeps source annotations
  when it renders policies. Therefore organization bundles can produce
  warnings. The vendored content does not produce warnings. The assessment
  owner keeps the raw `warn` in the observation and the OSCAL export. It
  counts `warn` as `unknown` in its summary, so the metric does the same.
  Konstapel counts it once. It is never a pass, a failure or an accepted risk.
  Therefore `unknown` includes unsupported warning outcomes. You must not read
  it as missing evidence alone. To find the warnings, look at the raw outcome
  in the retained `evaluation.json` of the package (observation
  `outcome: warn`) or in OSCAL (subject `result` property `warning`,
  `source-outcome` property `warn`). A native warning count is a tracked
  follow-up. It is not required for 0.2.0.
- **Stale evidence.** Evidence older than `maxEvidenceAge` is never a current
  pass. The owner counts it as `rejected` when it evaluates. Between
  evaluations, the current view becomes `unknown` at the next expiry of the
  owner. `konstapel_binding_current_evidence_expiry_timestamp_seconds` keeps
  that time queryable. `time() >= konstapel_binding_current_evidence_expiry_timestamp_seconds`
  means that the current evidence of the binding is stale. Republishing the
  same summary does not extend the expiry. The `latest_closed` view is the
  latest closed full-binding run of the current binding object. It includes
  incomplete and diagnostic closures. Konstapel selects the run by closure
  time. Namespace-scope request runs never replace it. Publication state does
  not choose it. Its source and closure times stay the times of the run. A
  later query does not make it current.
- **Stale last-assessment evidence.** The current view of a reporting-only
  binding is the summary of its last full-binding run. The owner does not
  observe it continuously. It moves to the basis state `expired` at the expiry
  time of the basis, and it has no counts from then. The same
  expiry gauge keeps that time queryable, also after the expiry. See
  [Basis of the current view](#basis-of-the-current-view).

### Basis of the current view

The owner derives the current view of a binding from one of two sources. The
source is the `basis` label of `konstapel_binding_current_basis`. Exactly one
value is 1 for each binding:

| `basis` | Meaning |
| --- | --- |
| `continuous` | The owner observes the evidence continuously. This is the Kyverno path. Its series are the same as in earlier releases. |
| `last_assessment` | The view is the summary of the last full-binding run of a reporting-only binding. The owner does not observe it continuously. |

Read the metrics of a binding in this order:

1. Read `konstapel_binding_current_basis`. A `continuous` view has no basis
   state series.
2. For `last_assessment`, read `konstapel_binding_current_basis_state`. The
   states are `usable`, `expired`, `changed`, `unusable`, `unknown` and
   `no_assessment`. The
   [status contract](assessment-contract.md#last-assessment-basis) defines them.
3. Use the counts of `view="current"` only if the state is `usable`.
   In every other state, `konstapel_binding_assessment_status{view="current"}`
   is `unknown`, and the series with counts are absent. An absent count is not a
   zero. It never shows a pass.
4. Read `konstapel_binding_assessment_complete{view="current"}`. The state
   `usable` does not show that the evidence is complete.

`konstapel_binding_current_basis_state` shows the state that the controller
recorded in the status of the binding. The projection does not derive the
state again. At the expiry time, the status of `view="current"` becomes
`unknown` immediately. The basis state changes to `expired` when the controller
records it.

A `usable` basis without attributable evidence has `complete` 0, and its
`pass` and `fail` counts are 0. It has no expiry series and no oldest
evaluation series. These zero counts are not a clean result. Trivy evidence of
payload version 1 is an example. Its observations are `unresolved`.

The basis state follows a fixed precedence, most conservative first. The order
is: `no_assessment`, `unusable`, `unknown`, `changed`, `expired`, `usable`.
A `changed` basis stays `changed` until a newer full-binding run concludes. A
newer run that fails without a closure gives the state `unusable`.

After a restart of the controller, the state is `unknown` until a run that the
new process starts closes. The state is also `unknown` after the controller
cannot read the present inputs of the binding. It stays `unknown` until a run
closes that started after the controller could read the inputs again.

`konstapel_binding_current_basis_closed_timestamp_seconds` is the closure time
of the basis run. It is present in every basis state when the basis run closed.
It is historical data about the run. It does not show that the evidence is
fresh. The expiry gauge and the oldest evaluation time show the age of the
evidence.

The `latest_closed` view does not change when the current view expires or
changes. It stays the historical view of the latest closed full-binding run.

This query shows the bindings whose current view is the last assessment:

```promql
max by (job, binding) (konstapel_binding_current_basis{basis="last_assessment"}) == 1
```

This query shows the basis state of a last-assessment view that has no usable
counts:

```promql
max by (job, binding, state) (konstapel_binding_current_basis_state{state!="usable"}) == 1
```

This query shows the age of the run behind a last-assessment current view:

```promql
time() - max by (job, binding) (konstapel_binding_current_basis_closed_timestamp_seconds)
```

### Storage backlog

Publication and cleanup gauges count the retained records of the storage
owner. They remain available after a binding is deleted. A known empty backlog
is 0. An unknown backlog is absent.

## Producers

Each implemented owner runs a leader-elected refresher. The refresher waits
for the cache of the manager to synchronize. Then it republishes on every
change of its objects and every 30 seconds. If it cannot read its state, it
withdraws the projection, so the domain is no longer ready. It does not
continue to serve old values.

| Domain | Source | Notes |
| --- | --- | --- |
| `targeting` | ComplianceBindings in the manager cache, and the cached `PolicyDelivery` and `Assessment` results of the capability monitor | A Condition or `targetCount` observed for an older generation is `unknown` or absent. A capability that cannot be checked (`DependencyUnavailable`) is `unknown`. A missing API or denied access is `false`. The owner reports policy delivery and assessment reporting separately. Therefore reporting can be unavailable while delivery works. |
| `assessment` | ComplianceBindings and AssessmentRuns in the manager cache | Current view: `status.assessment.current`, including `oldestEvaluation` and `nextExpiry` of the owner. Latest closed view: the latest closed full-binding run of the binding object, with its own summary and window. Interval, evidence-age limit and collection timeout are the effective settings of the binding. Konstapel leaves out a binding whose settings do not parse. Due time: `schedule.outstandingSince`, or else the first scheduled time after the newest scheduled run. That time may already have passed while another run held the slot. The due time is absent while the binding has never been planned. Overdue means `time() > due + collection timeout + grace`. |
| `evidence_storage` | AssessmentRun and EvidenceSigningRequest records in the manager cache, including runs whose binding was deleted | See the backlog table below. |
| `bundle_resolution` | The bundle sources Watcher | Ready while the latest Sync of the Watcher read its configuration within two refresh intervals plus one read timeout. A missing or invalid sources ConfigMap is still a successful read. It shows in profile Conditions, not here. |

| Gauge | Counted runs |
| --- | --- |
| `konstapel_publication_pending` | `Publishing` runs whose last attempt did not fail |
| `konstapel_publication_failed` | Unpublished runs that need action. These are `Publishing` runs whose last attempt failed and is retried (`Published=False`, reason `Retrying`, or `SigningPending` while required signing is unmet). They are also `Failed` runs with `SigningFailed` that keep their staged evidence, until recovery publishes them or their `expiresAt` passes. A run that exhausted the publish timeout with `PublicationFailed` keeps no evidence. That is a historical failure and Konstapel does not count it. |
| `konstapel_publication_retained_signing_failures` | The retained `SigningFailed` runs among `konstapel_publication_failed`. They no longer retry. An administrator recovers them with an EvidenceSigningRequest. Subtract them to find the retrying runs. |
| `konstapel_cleanup_pending` | Retained packages past their recorded expiry whose deletion is not confirmed. This includes deletions that failed and are retried with backoff. A retained package is a committed package, or the staged evidence that a `SigningFailed` run keeps until its expiry. |
| `konstapel_cleanup_blocked` | Deletions that storage retention refuses (`RetentionBlocked`). They need action. |
| `konstapel_cleanup_oldest_expiry_timestamp_seconds` | Oldest recorded expiry among pending and blocked cleanup |
| `konstapel_evidence_signing_recovery_requests` | EvidenceSigningRequests by recorded `status.phase` and `status.reason`. Every reason that its phase allows is a series, zero when unused. Konstapel does not count requests that are not yet accepted (no phase). |

A retained `SigningFailed` run leaves `konstapel_publication_failed` in one of
two ways. Recovery publishes it: the run becomes a committed package with the
same expiry in one record update, so Konstapel counts it once. Otherwise its
`expiresAt` passes and its evidence becomes cleanup backlog until the deletion
is confirmed.

Signing recovery emits no Kubernetes Events. The Event recorder of the
controller writes only in the controller namespace. Konstapel does not grant
Event writes outside that namespace. EvidenceSigningRequests and
AssessmentRuns are cluster-scoped, so their Events would need such a grant.
You can observe recovery through the durable request and run status, the
request gauge, the publication gauges and the controller logs. The logs name
the run and the request, but never key material.

Deleted and operator-owned (orphaned) packages are not backlog. A delete
request reduces the backlog only after the run records the confirmed
deletion. After a restart, Konstapel rebuilds the gauges from the records.

`konstapel_operation_attempts_total` and `konstapel_operation_duration_seconds`
count completed storage and resolution attempts on the replica that made them.
They reset when that process restarts:

- `evidence_publication`: one attempt for each stage-and-commit. A failed
  stage or a commit result completes it.
- `evidence_cleanup`: one for each expiry deletion. A package that is already
  gone counts as success.
- `bundle_resolution`: one for each resolution that rechecks retained
  evidence, retrieves, or fails before either. Konstapel does not count reuse
  under a current acceptance.

Labels carry only the operation and `success`/`failure`. Repositories,
digests, identities and error text are never labels.

## Query examples

`task test` evaluates these queries with `promtool test rules`. They run
against series that Konstapel generates from the observability Hub
(`testdata/observability/queries.test.yml`). The expected results are in
`testdata/observability/queries.cases.yaml`. A test fails if any query below
is not one of those cases. After you change the catalog or the projections,
regenerate the series with `go test ./internal/observability -update`.

Rules for aggregating safely:

- **Binding and backlog gauges come from the leader only.** Aggregate them
  with `max by (job, binding)` (or `max by (job)`). Never use `sum`, because
  it would double-count during a leader change.
- **Counters are per replica and reset on restart.** Use `increase` or `rate`
  first, then `sum` across replicas.
- **Group by the scrape identity (`job`, and your cluster label if any).** Two
  releases can have bindings with the same name.
- **Gate on readiness.** A domain that is not ready exposes no values at all.
  Therefore check `konstapel_observation_ready` together with any query on its
  series. Absence never means zero.

An enabled domain without a fresh, ready projection on any replica:

```promql
max by (job, domain) (konstapel_observation_enabled) == 1
unless on (job, domain)
max by (job, domain) (konstapel_observation_ready) == 1
```

Projection age per domain. This measures the production time of the owner,
not the scrape time:

```promql
time() - max by (job, domain) (konstapel_observation_updated_timestamp_seconds)
```

Bindings whose `Resolved` condition is not `true` (false, or unknown for the
current generation):

```promql
max by (job, binding) (konstapel_binding_condition{condition="Resolved", status!="true"}) == 1
```

Failing checks in current evidence:

```promql
max by (job, binding) (konstapel_binding_assessment_checks{view="current", state="fail"}) > 0
```

Accepted risks. Konstapel counts them separately. They are never passes:

```promql
max by (job, binding) (konstapel_binding_assessment_checks{view="current", state="accepted_risk"})
```

Checks without a usable result. `unknown` includes engine warnings. Find them
through the raw outcome in the evidence of the run:

```promql
sum by (job, binding) (
  max by (job, binding, state) (
    konstapel_binding_assessment_checks{view="current", state=~"unknown|missing|rejected|unresolved"}
  )
)
```

Current evidence past the expiry of the owner. The current view is then
`unknown` until the owner evaluates again:

```promql
time() >= max by (job, binding) (konstapel_binding_current_evidence_expiry_timestamp_seconds)
```

Scheduled work overdue past its collection timeout plus a 10-minute grace. A
binding that has never been planned has no due time:

```promql
time() >
  max by (job, binding) (konstapel_binding_scheduled_due_timestamp_seconds)
+ max by (job, binding) (konstapel_binding_collection_timeout_seconds)
+ 600
```

Age of the latest closed full-binding run. This is history. A query never
makes that snapshot current, and Prometheus keeps the old samples of a deleted
binding under the same name. Use `konstapel_binding_created_timestamp_seconds`
as the boundary when a query spans a recreation.

```promql
time() - max by (job, binding) (konstapel_binding_last_closed_timestamp_seconds)
```

Failed publication attempts in 15 minutes, across replicas:

```promql
sum by (job) (increase(konstapel_operation_attempts_total{operation="evidence_publication", result="failure"}[15m]))
```

Failed publications, including retained signing failures:

```promql
max by (job) (konstapel_publication_failed)
```

Retained signing failures that wait for recovery (see
[signing recovery](evidence-signing.md)):

```promql
max by (job) (konstapel_publication_retained_signing_failures) > 0
```

A retrying publication failure with recent failed attempts:

```promql
max by (job) (konstapel_publication_failed - konstapel_publication_retained_signing_failures) > 0
and on (job)
sum by (job) (increase(konstapel_operation_attempts_total{operation="evidence_publication", result="failure"}[15m])) >= 3
```

Blocked retention cleanup:

```promql
max by (job) (konstapel_cleanup_blocked) > 0
```

Binding summaries come from exactly one replica. A count above 1 means that
ownership is ambiguous:

```promql
count by (job, binding) (konstapel_binding_assessment_status{view="current"} == 1)
```

## Integrated acceptance

`TestLiveHelmMonitoring` and `TestLiveHelmMonitoringFailover` (the
`monitoring` and `monitoring-failover` acceptance groups, see [Verified
Operator setup](../charts.md#verified-operator-setup)) check these semantics
end to end, each on its own cluster. A real Prometheus scrapes the
Helm-installed controller over verified TLS. Real failures, replica changes and credential changes then go
through that scrape. They also go through the evaluation by Prometheus of the
starter alerts that the chart renders. Each test reads alert states from the
alerts API of Prometheus and series from its query API. A test never evaluates
a rule itself.

Each test first checks that Prometheus loads the defaults (holds 5m, 5m, 10m,
10m, 5m, 2m and 15m, all `warning`). Then it tunes them with `helm upgrade`, as an
operator does. The tuned values are 1-minute holds, overdue grace 30s,
cleanup lateness 120s, `KonstapelBindingUnresolved` at `critical`, and
`KonstapelCleanupBlocked` disabled and later enabled again. The tests do not
touch the controller Deployment. `KonstapelPublicationFailing` keeps its
default 2-minute hold.

Both tests check the baseline. `TestLiveHelmMonitoringFailover` checks the
five scenarios from "Leader killed" to "Revocation". It also creates the
unresolved binding that the "No leader" scenario needs.
`TestLiveHelmMonitoring` checks the other scenarios.

| Scenario | Real cause | Checked through Prometheus |
| --- | --- | --- |
| Baseline | Three bindings. One has no workload. One has a passing and a failing Pod every 2 minutes. One has a passing Pod with a 90s evidence-age limit. | One owner for each enabled domain (the Lease holder). `bundle_resolution` is disabled and never ready. Followers expose no owner series. `no_targets` appears with zero counts and no completeness. The expiry is the oldest evaluation plus `maxEvidenceAge`. No alert fires. |
| Publication failing | The test S3 fault proxy refuses the requests of one binding during a manual run. | `KonstapelPublicationFailing` fires before the 5-minute publish timeout. The gauge is 1 and at least 3 attempts failed. After storage returns, the run commits and the alert resolves. |
| Cleanup blocked | An S3 legal hold on a package in an object-lock bucket | `KonstapelCleanupBlocked` fires when the expiry deletion is refused (`RetentionBlocked`). It continues to fire after the binding is deleted. When the hold is lifted, the next backed-off attempt deletes the package and the alert resolves. |
| Binding deleted and recreated | The binding is deleted while the cleanup of its package is blocked. Then it is recreated with the same name. | Every series of the old object disappears. The backlog outlives it. The new object has a newer creation time and one series for each view. It never has the latest closed run of the old object. |
| Binding unresolved | A binding names a missing profile. | `KonstapelBindingUnresolved` fires with the configured `critical` severity. |
| Evidence expiry | The reports and background controllers of Kyverno are stopped. | After the expiry passes, the current view is `unknown` or re-evaluated as `rejected`. It is never a pass. A run that closes afterwards counts the aged observation as `rejected` and is incomplete. After reporting resumes, the view is current again. |
| Reporting access lost | The ClusterRole of the controller loses `wgpolicyk8s.io`. | `KonstapelEngineUnavailable` fires for `assessment`. `policy_delivery` stays true and never alerts. Current evidence is never a pass. Scheduling stops and `KonstapelAssessmentOverdue` fires. Both resolve after access returns. |
| Leader killed | The pod of the Lease holder is force-deleted while a run is in flight. | A surviving replica takes the Lease and becomes the only owner. It is the follower, or the replacement pod of the Deployment if that pod wins the expired Lease first. It exposes every binding gauge once, with unchanged values. The series of the killed pod are gone. The other replica exposes no owner series, readiness 0 and zero counters. The run completes. |
| No leader | The Role of the controller loses Lease access. The leader exits with `leader election lost` and restarts. No replica can lead. | Both targets still scrape (`up` 1). `KonstapelObservationUnavailable` fires for exactly the three enabled domains. No binding, capability or backlog series is exposed. The `KonstapelBindingUnresolved` alert that was firing resolves although nothing recovered. The counters of the restarted process reset (`resets`) without an alert. After access returns, one owner is back. `KonstapelBindingUnresolved` fires again only after its full hold, then resolves when its profile exists. |
| Certificate rotation | cert-manager reissues the metrics certificate in place (manual renewal). | The new serial is served without a restart. `min_over_time(up[…])` stays 1 for every target. |
| Token rotation | A new reader token, bound to a Secret, is added to the Secret of the Secret-mode ServiceMonitor. After propagation, the anchor Secret of the old token is deleted. | The controller refuses the old token within the 1-minute authentication cache. Every target continues to scrape with the new token. |
| Revocation | The `konstapel-metrics-reader` binding is deleted and a replica is replaced. | Every target is refused with `403` within the 5-minute allow cache (the new replica at once). `KonstapelMetricsUnavailable` fires. A run still publishes. After the binding is restored, scrapes return within the 30-second denial cache and the alert resolves. |

The group evidence records each measured time and the full alert timeline in
`TestLiveHelmMonitoring.json` and `TestLiveHelmMonitoringFailover.json`. The
values below are from one CI run of the earlier single test (GitHub
runner, 15s scrape and evaluation interval, the tuned holds above):

| Scenario | Measured |
| --- | --- |
| Publication failing | Pending 26s and firing 146s after the run closed, inside its 300s publish timeout, after 11 failed attempts. Committed 10s and resolved 28s after storage returned. |
| Cleanup blocked | Firing 106s after the expiry of the package (1m hold). Deleted 53s and resolved 67s after the hold was lifted (the deletion backs off from 1 minute). |
| Binding recreated | The series of the old object were gone 6s after its deletion. |
| Evidence expiry | The owner re-evaluated at the expiry, so the current view showed `rejected`, never a pass. The view was current again 54s after reporting resumed. |
| Reporting access lost | `KonstapelEngineUnavailable` fired 83s and `KonstapelAssessmentOverdue` fired 219s after the access was removed. Both resolved 44s after it returned. |
| Leader killed | The Lease was taken after 14s. The successor was the only owner after 20s. `KonstapelObservationUnavailable` did not fire (1m hold). |
| No leader | The leader restarted 12s after it lost Lease access. `KonstapelObservationUnavailable` fired for the three enabled domains 90s later. One owner was back 9s after access returned. `KonstapelBindingUnresolved` fired again 101s after that (1m hold). |
| Certificate rotation | The new certificate was served after 48s. No scrape failed. |
| Token rotation | The revoked token was refused after 60s (`500 invalid bearer token`, the 1-minute authentication cache). No scrape failed. |
| Revocation | Every target was refused after 135s (bound: 5 minutes plus a scrape). `KonstapelMetricsUnavailable` fired after 192s. A run published 33s after the revocation. Scrapes were back 39s after the binding returned, and the alert resolved. |

The whole test takes about 30 minutes. The `monitoring` job takes about 35.

## Catalog

<!-- catalog:begin -->
| Metric | Type | Labels | Meaning | Availability | Reset |
| --- | --- | --- | --- | --- | --- |
| `konstapel_observation_enabled` | gauge | `domain` (targeting, assessment, bundle_resolution, evidence_storage) | 1 when the observation domain's feature is enabled and expected to report, 0 when disabled. | Always, for every domain. | Configuration state; constant for a process. |
| `konstapel_observation_ready` | gauge | `domain` (targeting, assessment, bundle_resolution, evidence_storage) | 1 when this replica holds an enabled domain's synchronized leader projection within its maximum age, otherwise 0. | Always, for every domain; 0 while disabled, not leading, unsynchronized or older than the maximum projection age. | Gauge reflecting current owner state; reconstructed from owner state after restart. |
| `konstapel_observation_updated_timestamp_seconds` | gauge, seconds | `domain` (targeting, assessment, bundle_resolution, evidence_storage) | Unix time the owner produced the domain's current projection from synchronized state. | While this replica holds a projection for the domain, even a stale one; cleared on leadership loss or owner withdrawal. | Gauge reflecting current owner state; reconstructed from owner state after restart. |
| `konstapel_binding_created_timestamp_seconds` | gauge, seconds | `binding` | Creation time of the current binding object with this name. | Only while the domain's projection is fresh and ready; absent otherwise. | Per binding UID: removed when the binding is deleted; a recreated name starts without old values. |
| `konstapel_binding_condition` | gauge | `binding`<br>`condition` (Resolved, EngineReady)<br>`status` (true, false, unknown) | One-hot binding condition state: 1 for the current status of Resolved and EngineReady. | Only while the domain's projection is fresh and ready; absent otherwise. | Per binding UID: removed when the binding is deleted; a recreated name starts without old values. |
| `konstapel_binding_target_namespaces` | gauge | `binding` | Known number of target namespaces, even when content is unresolved. | Only when the target inventory is known. | Per binding UID: removed when the binding is deleted; a recreated name starts without old values. |
| `konstapel_capability_condition` | gauge | `capability` (policy_delivery, assessment, exceptions, assessment_trivy)<br>`status` (true, false, unknown) | One-hot prerequisite state of an enabled capability. | Only while the targeting projection is fresh and ready, for capabilities the owner reports as enabled. | Gauge reflecting current owner state; reconstructed from owner state after restart. |
| `konstapel_binding_assessment_status` | gauge | `binding`<br>`view` (current, latest_closed)<br>`status` (known, no_targets, no_assessment, unknown) | One-hot summary availability per view: known, no_targets, no_assessment or unknown. | Only while the domain's projection is fresh and ready; absent otherwise. | Per binding UID: removed when the binding is deleted; a recreated name starts without old values. |
| `konstapel_binding_assessment_checks` | gauge | `binding`<br>`view` (current, latest_closed)<br>`state` (pass, fail, error, skip, accepted_risk, out_of_scope, unknown, missing, rejected, unresolved) | Expected check instances per display state; the states sum to the view's known inventory. | Only while the view's status is known or no_targets (all zero); omitted when the inventory is unknown or the current view expired. | Per binding UID: removed when the binding is deleted; a recreated name starts without old values. |
| `konstapel_binding_assessment_complete` | gauge | `binding`<br>`view` (current, latest_closed) | 1 when every expected observation in the view is attributable, otherwise 0. | Only while the view's status is known (a nonempty inventory). | Per binding UID: removed when the binding is deleted; a recreated name starts without old values. |
| `konstapel_binding_oldest_evaluation_timestamp_seconds` | gauge, seconds | `binding`<br>`view` (current, latest_closed) | Oldest attributable source evaluation time in the view. | Only while the view's status is known and its owner records an attributable source evaluation time. | Per binding UID: removed when the binding is deleted; a recreated name starts without old values. |
| `konstapel_binding_current_evidence_expiry_timestamp_seconds` | gauge, seconds | `binding` | When the oldest attributable current evidence exceeds the evidence-age limit; from then on the current view is unknown until re-evaluated. | While the assessment projection is fresh and ready and the owner records a next expiry for current evidence, including after it has passed. | Per binding UID: removed when the binding is deleted; a recreated name starts without old values. |
| `konstapel_binding_current_basis` | gauge | `binding`<br>`basis` (continuous, last_assessment) | One-hot source of the current view: continuous observation or the last full-binding assessment. The owner does not observe a last-assessment view continuously. | While the assessment projection is fresh and ready and the owner records current evidence for the binding. | Per binding UID: removed when the binding is deleted; a recreated name starts without old values. |
| `konstapel_binding_current_basis_state` | gauge | `binding`<br>`state` (usable, expired, changed, unusable, unknown, no_assessment) | One-hot state of a last-assessment basis. The current view is unknown and has no counts unless the state is usable. | While the assessment projection is fresh and ready, only for a binding whose current view comes from the last assessment. | Per binding UID: removed when the binding is deleted; a recreated name starts without old values. |
| `konstapel_binding_current_basis_closed_timestamp_seconds` | gauge, seconds | `binding` | Closure time of the run that is the basis of a last-assessment current view. | While the assessment projection is fresh and ready and the owner records a basis run that closed, in every basis state. | Per binding UID: removed when the binding is deleted; a recreated name starts without old values. |
| `konstapel_binding_snapshot_collection_started_timestamp_seconds` | gauge, seconds | `binding` | Collection start of the latest closed full-binding run. | Only after a full-binding run has closed. | Per binding UID: removed when the binding is deleted; a recreated name starts without old values. |
| `konstapel_binding_last_closed_timestamp_seconds` | gauge, seconds | `binding` | Closure time of the latest full-binding run, including incomplete and diagnostic closures. | Only after a full-binding run has closed. | Per binding UID: removed when the binding is deleted; a recreated name starts without old values. |
| `konstapel_binding_assessment_interval_seconds` | gauge, seconds | `binding` | Effective scheduled assessment cadence. | Only while the domain's projection is fresh and ready; absent otherwise. | Per binding UID: removed when the binding is deleted; a recreated name starts without old values. |
| `konstapel_binding_max_evidence_age_seconds` | gauge, seconds | `binding` | Effective evidence-age limit. | Only while the domain's projection is fresh and ready; absent otherwise. | Per binding UID: removed when the binding is deleted; a recreated name starts without old values. |
| `konstapel_binding_scheduled_due_timestamp_seconds` | gauge, seconds | `binding` | Earliest outstanding scheduled due time, or the next due time when none is outstanding. | Only while the assessment projection is fresh and ready and the scheduler records a due time. | Per binding UID: removed when the binding is deleted; a recreated name starts without old values. |
| `konstapel_binding_collection_timeout_seconds` | gauge, seconds | `binding` | Configured collection limit, used with the overdue grace period. | Only while the domain's projection is fresh and ready; absent otherwise. | Per binding UID: removed when the binding is deleted; a recreated name starts without old values. |
| `konstapel_operation_attempts_total` | counter | `operation` (bundle_resolution, evidence_publication, evidence_cleanup)<br>`result` (success, failure) | Completed attempts of a bounded operation; each retry is a separate attempt. | Always; zero until the first attempt. | Process-local counter; resets to zero on restart; never reconstructed. |
| `konstapel_operation_duration_seconds` | histogram, seconds | `operation` (bundle_resolution, evidence_publication, evidence_cleanup)<br>`result` (success, failure) | Duration of completed attempts of a bounded operation. | Always; empty until the first attempt. | Process-local counter; resets to zero on restart; never reconstructed. |
| `konstapel_publication_pending` | gauge |  | Closed runs whose evidence package is not yet committed and is still being attempted. | Only while the domain's projection is fresh and ready; absent otherwise. | Gauge reflecting current owner state; reconstructed from owner state after restart. |
| `konstapel_publication_failed` | gauge |  | Closed runs whose publication currently fails and needs action, including retained signing failures until recovery or expiry. | Only while the domain's projection is fresh and ready; absent otherwise. | Gauge reflecting current owner state; reconstructed from owner state after restart. |
| `konstapel_publication_retained_signing_failures` | gauge |  | Runs counted in konstapel_publication_failed that ended SigningFailed and keep their staged evidence for recovery until their expiry. | Only while the domain's projection is fresh and ready; absent otherwise. | Gauge reflecting current owner state; reconstructed from owner state after restart. |
| `konstapel_cleanup_pending` | gauge |  | Retained packages past expiry whose deletion is not yet confirmed. | Only while the domain's projection is fresh and ready; absent otherwise. | Gauge reflecting current owner state; reconstructed from owner state after restart. |
| `konstapel_cleanup_blocked` | gauge |  | Retained packages whose deletion is blocked and needs action. | Only while the domain's projection is fresh and ready; absent otherwise. | Gauge reflecting current owner state; reconstructed from owner state after restart. |
| `konstapel_cleanup_oldest_expiry_timestamp_seconds` | gauge, seconds |  | Expiry of the oldest package with pending or blocked cleanup. | Only while the storage projection is fresh and ready and cleanup is pending or blocked. | Gauge reflecting current owner state; reconstructed from owner state after restart. |
| `konstapel_evidence_signing_recovery_requests` | gauge | `phase` (Pending, Running, Succeeded, Failed)<br>`reason` (Accepted, Waiting, Signing, Committing, Recovered, AlreadyRecovered, RunNotFound, RunDeleting, NotRecoverable, Expired, Orphaned, EvidenceLost, KeyConfirmationRequired, KeyMismatch, SigningFailed, Conflict) | EvidenceSigningRequests by recorded status phase and reason, including terminal requests kept as audit records. | Only while the storage projection is fresh and ready, for every reason allowed with its phase (zero when none); requests without a recorded phase are not counted. | Gauge reflecting current owner state; reconstructed from owner state after restart. |
<!-- catalog:end -->
