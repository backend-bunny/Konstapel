# Alert runbooks

These runbooks belong to the starter alerts that the runtime chart renders with `metrics.prometheusRule.enabled` ([Monitoring integration](../charts.md#monitoring-integration)). Each alert links here through its `runbook_url` annotation. The [metrics guide](metrics.md) describes the metrics that the alerts read.

All starter alerts default to `severity: warning`. Thresholds, windows, holds, severity and enablement are chart values under `metrics.prometheusRule.groups.<group>.rules.<Alert>`.

| Alert | Group | Fires when | Default hold |
| --- | --- | --- | --- |
| [KonstapelMetricsUnavailable](#konstapelmetricsunavailable) | `konstapel-availability` | no target of the release, or no target with a successful scrape | 5m |
| [KonstapelObservationUnavailable](#konstapelobservationunavailable) | `konstapel-availability` | an enabled domain has no fresh, ready projection on exactly one replica | 5m |
| [KonstapelBindingUnresolved](#konstapelbindingunresolved) | `konstapel-operations` | a binding's `Resolved` is false or unknown | 10m |
| [KonstapelEngineUnavailable](#konstapelengineunavailable) | `konstapel-operations` | a capability the controller uses is false or unknown | 10m |
| [KonstapelAssessmentOverdue](#konstapelassessmentoverdue) | `konstapel-operations` | time is past the scheduled due time + collection timeout + `threshold` (600s) | 5m |
| [KonstapelPublicationFailing](#konstapelpublicationfailing) | `konstapel-operations` | a run is currently retrying publication and at least `threshold` (3) attempts failed in `window` (15m) | 2m |
| [KonstapelCleanupBlocked](#konstapelcleanupblocked) | `konstapel-operations` | storage refuses an expiry deletion, or pending cleanup is `threshold` (3600s) past the oldest expiry | 15m |

## How the rules read metrics

- **Scope.** Every selector carries the exact scope matchers of the release (`job`, `namespace` and, with the ServiceMonitor of the chart, `app_kubernetes_io_instance`). Every aggregation keeps those labels. Two releases never mix, even if their bindings have identical names.
- **One owner per domain.** Only the elected leader supplies the binding and backlog gauges. A rule reads them only from the single replica whose domain projection is ready and younger than `metrics.prometheusRule.maxProjectionAge` (default 4m). If no replica qualifies, or if several replicas qualify, the rule reads nothing. An example is a former leader whose samples remain. The rule aggregates with `max` and never sums across replicas. Failed publication attempts are per process, and they reset on restart. The rule counts them with `increase` and then sums them across replicas.
- **Missing data is not health.** When the release is not scraped, or when a domain has no single fresh owner, the operational alerts cannot fire. A firing alert **resolves**. That resolution is *not* recovery. The availability alerts report the gap: `KonstapelMetricsUnavailable` for scraping and `KonstapelObservationUnavailable` for each domain. Before you treat a resolved alert as fixed, make sure that neither alert fires. Then check the recovery in the owning status (the recovery check of each runbook).
- **A failover can restart holds.** A clean Lease handover keeps the hold of a pending alert. The old leader and the new leader can overlap for a short time, or neither can publish for one scrape. The domain then has no single owner. A pending operational alert starts its hold again, so it can fire up to one hold later. The rule never counts its condition twice.
- **Nothing here is a compliance statement.** The starter alerts report the operation of Konstapel. No alert reports a framework score, a violation count, or that workloads pass. For outcome alerts, see [Outcome queries for custom alerts](#outcome-queries-for-custom-alerts).

Never silence these alerts in one of these ways:

- Do not disable verification.
- Do not delete retained records or AssessmentRuns.
- Do not remove finalizers.
- Do not relax the mode of a binding.
- Do not grant exceptions.

Disable or tune a rule through its chart values.

The commands below assume the `konstapel-system` namespace of the chart. They use the status fields that the owning contracts define: [targeting](targeting-api.md#reading-status), [assessments](assessment-contract.md) and [evidence storage](s3-evidence.md). Replace `BINDING` and `RUN` with real names. AssessmentRuns carry the UID of their binding in the `compliance.erenius.io/binding-uid` label, also after the binding is gone.

## KonstapelMetricsUnavailable

**Meaning.** For 5 minutes, Prometheus has no target for this release, or no target has a successful scrape. A ServiceMonitor that selects nothing leaves no `up` series at all, and the rule covers this case explicitly. The alert does not fire when one replica fails and another replica is scraped. `KonstapelObservationUnavailable` reports the failure if that replica was the leader.

**Impact.** No other Konstapel alert can fire. This alert says nothing about enforcement, assessments or evidence. These continue to run.

**Diagnose.**

```sh
# Are the controller pods running, and is the metrics Service backed?
kubectl -n konstapel-system get pods -l app.kubernetes.io/component=controller
kubectl -n konstapel-system get endpointslices -l kubernetes.io/service-name=konstapel-controller-metrics
# Does the ServiceMonitor exist with your Prometheus's selector labels?
kubectl -n konstapel-system get servicemonitor konstapel-controller --show-labels
# May Prometheus's ServiceAccount scrape? (use its namespace and name)
kubectl auth can-i get /metrics --as=system:serviceaccount:monitoring:prometheus
```

Then look at the target on the Targets page of Prometheus:

- **No target:** The `serviceMonitorSelector` or the `serviceMonitorNamespaceSelector` of Prometheus does not admit the ServiceMonitor, or `metrics.enabled` is off. An external scrape job must put the labels of `metrics.prometheusRule.scope.matchers` on its series.
- **401 or 403:** The reader ServiceAccount is not in `metrics.readers` (or it is not bound to `konstapel-metrics-reader`), or its token is invalid. Revocation and grants take effect within the cache bounds in [Controller metrics](../charts.md#controller-metrics).
- **TLS errors:** The CA or the server name does not match the served certificate. See the TLS settings of the ServiceMonitor in [Monitoring integration](../charts.md#monitoring-integration). Never set `insecureSkipVerify`.

**Recovery check.** The target is `UP` and `up` is 1 for at least one pod. Then check `KonstapelObservationUnavailable`. A successful scrape does not mean that the controller rebuilt its projections.

## KonstapelObservationUnavailable

**Meaning.** For 5 minutes, the enabled domain (`targeting`, `assessment`, `bundle_resolution` or `evidence_storage`) has no projection that is ready and fresh on exactly one replica. The causes are:

- No replica leads. Or the new leader did not synchronize its cache and republish yet. A controller can fail to renew or take the Lease, for example when its Role loses access to `leases`. It then exits with `leader election lost` and restarts. It continues to serve metrics, but it owns nothing. Every enabled domain fires while `up` stays 1.
- The owner withdrew its projection, because it cannot read its state (a watch failure or a cache failure). Or the owner did not refresh the projection. The exporter reports `ready 0` when the projection is 2 minutes old.
- Several replicas appear ready, for example a former leader whose last samples remain without staleness markers. Ownership is ambiguous, so the rule reads nothing.

A disabled domain (`konstapel_observation_enabled 0`) never fires. An enabled domain fires even before its first data.

**Impact.** The operational alerts of that domain cannot fire. An alert of that domain that was firing resolved without recovery.

**Diagnose.**

```sh
# Who holds the Lease?
kubectl -n konstapel-system get lease konstapel-controller-leader-election -o jsonpath='{.spec.holderIdentity}{"\n"}'
# Did the controller restart, or report watch or cache errors?
kubectl -n konstapel-system get pods -l app.kubernetes.io/component=controller
kubectl -n konstapel-system logs deploy/konstapel-controller --since=15m
```

In Prometheus, compare the replicas (add your scope matchers):

```promql
konstapel_observation_ready{domain="assessment"}
```

```promql
time() - konstapel_observation_updated_timestamp_seconds{domain="assessment"}
```

Exactly one pod should report `1`, with an age under 2 minutes. A leader at `0` with a growing age is a stalled owner. Its logs name the read that fails. Two pods at `1` mean that the samples of one target are stale. Check that both targets are scraped.

**Recovery check.** One replica reports ready with a fresh projection. Then look at the alerts of the domain below. A condition that persisted through the gap fires again only after its full hold.

## KonstapelBindingUnresolved

**Meaning.** For 10 minutes, the `Resolved` condition of a binding is `False`, or it is unknown (missing, or not observed for the current generation of the binding). This reflects the configuration of the binding, not its workloads.

**Impact.** Enforcement that the system applied before stays in force. Changes to the binding or the profile are not delivered. Exceptions are blocked in the targets of the binding. Assessment evidence is incomplete (stale scope) and is never a pass.

**Diagnose.**

```sh
kubectl get compliancebinding BINDING -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}'
kubectl get compliancebinding BINDING -o jsonpath='{.metadata.generation} {.status.observedGeneration} {.status.profile.name}{"\n"}'
```

The `Resolved` reason (`ProfileNotFound`, `ContentUnavailable`, `UnknownPolicy`, `UnsupportedScope`, `InvalidConfiguration` or `InvalidSelector`) names the fix. See [Troubleshooting](targeting-api.md#troubleshooting). For bundle content (`ContentUnavailable`), check the condition of the profile and [Policy bundles](../policy-bundles.md).

**Recovery check.** `Resolved=True` with `observedGeneration` equal to `metadata.generation`. Then `EngineReady=True` when delivery is complete. The alert resolves when the binding resolves, or when the targeting domain is no longer observable. Only the first case is recovery.

## KonstapelEngineUnavailable

**Meaning.** For 10 minutes, a Kyverno capability that Konstapel uses is unavailable. `capability` is `policy_delivery` (ValidatingPolicy), `assessment` (PolicyReports) or `assessment_trivy` (VulnerabilityReports). The controller emits `assessment_trivy` only for an installation that has the Trivy provider. `false` means that the API is missing or that access for the controller is denied. `unknown` means that the controller could not query the dependency (an API server failure, an aggregation failure or a timeout).

**Impact.** For `policy_delivery`, the controller does not deliver new or changed bindings, but existing policies stay in force. For `assessment`, the controller cannot read reports, so evidence becomes incomplete, but delivery may still work. Neither case implies a workload result.

**Diagnose.**

```sh
kubectl get compliancebindings
kubectl get compliancebinding BINDING -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}'
kubectl api-resources --api-group=policies.kyverno.io
kubectl api-resources --api-group=wgpolicyk8s.io
kubectl auth can-i list policyreports --all-namespaces --as=system:serviceaccount:konstapel-system:konstapel-controller
```

The `EngineReady` reasons (`EngineAPINotServed`, `EngineResourceMissing`, `EngineResourceUnsupported`, `EngineAccessDenied`, `EngineUnavailable`) and their fixes are in [Reading status](targeting-api.md#reading-status). The section [External engine capabilities](../charts.md#external-engine-capabilities) lists the required APIs. Restore Kyverno or the generated RBAC of the controller. Do not grant broader permissions than the generated role.

**Recovery check.** The capability is `true` in `konstapel_capability_condition`, and the affected bindings report `EngineReady=True`. The controller tries again by itself. A restart is not necessary.

## KonstapelAssessmentOverdue

**Meaning.** For 5 minutes, the scheduled assessment obligation of a binding is unmet 600s (`threshold`) after its due time plus the collection timeout of the binding. The due time is `schedule.outstandingSince`. This is the earliest scheduled time that no scheduled run met by closing with an assessment export. If there is no such time, the due time is the next scheduled time. Each binding follows its own interval, and a binding that was never assessed is due at its initial time.

These items do **not** meet the obligation: diagnostic exports, lost captures, deleted or manual runs, and namespace requests. They can advance the latest closure (`konstapel_binding_last_closed_timestamp_seconds`), but not the due time. A run whose publication fails after the run closes does meet the obligation. `KonstapelPublicationFailing` reports that failure separately.

**Impact.** The assessment evidence of the binding is older than its schedule promises. The current evidence may also be expired. For a reporting-only binding, a usable current view needs a new full-binding run. See the stale-evidence query below.

**Diagnose.**

```sh
kubectl get compliancebinding BINDING -o jsonpath='{.status.assessment.schedule.outstandingSince} {.status.assessment.schedule.nextDue} {.status.assessment.schedule.activeRun.name}{"\n"}'
kubectl get compliancebinding BINDING -o jsonpath='{.status.assessment.destination.ready} {.status.assessment.destination.reason}: {.status.assessment.destination.message}{"\n"}'
kubectl get assessmentruns -l compliance.erenius.io/binding-uid=$(kubectl get compliancebinding BINDING -o jsonpath='{.metadata.uid}') \
  -o custom-columns='NAME:.metadata.name,PHASE:.status.phase,EVIDENCE:.status.summary.evidence.completeness,CLOSED:.status.window.closed'
kubectl get assessmentrun RUN -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}'
```

- There is no active run, and the destination is not ready. Scheduling waits for a usable evidence destination ([evidence storage](s3-evidence.md)).
- An active run is stuck `Pending` or `Collecting`. Check its conditions and the engine capabilities (`KonstapelEngineUnavailable`).
- Runs close with a diagnostic export or `CaptureLost`. Each run gives the cause in its conditions. These runs do not meet the obligation, so the alert stays.

**Recovery check.** A scheduled run closes with an assessment export. Then `schedule.outstandingSince` clears or moves to a later time. The status keeps missed times in `schedule.gaps` and `missedTotal`. It does not claim them as assessed.

## KonstapelPublicationFailing

**Meaning.** For 2 minutes, two conditions are true. At least one closed run retries the publication of its evidence package. And at least 3 (`threshold`) publication attempts failed in the last 15m (`window`), summed across replicas. The retrying runs are `konstapel_publication_failed` minus `konstapel_publication_retained_signing_failures`. They are `Publishing` runs whose `Published` condition is `False` with reason `Retrying`, or `SigningPending` while required signing is unmet.

A failing run retries only until the publish timeout. The timeout is 5 minutes after the collection of the run closed. For this reason the default hold is shorter than the timeout. The run then becomes `Failed`, and the alert resolves. The resolution is not recovery. Check the next runs.

- A run that fails with `PublicationFailed` keeps no evidence. It is a historical failure, and it leaves `konstapel_publication_failed`.
- A run that fails with `SigningFailed` keeps its staged evidence. It stays in `konstapel_publication_failed` and in `konstapel_publication_retained_signing_failures` until an EvidenceSigningRequest recovers it or its `expiresAt` passes ([signing recovery](evidence-signing.md)). It does not retry any more, so it does not keep this alert firing. Retained failures alone never fire the alert. Transient failures of other runs that publish within the hold do not fire it either.

**Impact.** The assessment summary of the run stands. The status reports publication success and evidence completeness independently. The evidence package is not committed to storage and cannot be downloaded.

**Diagnose.**

```sh
kubectl get assessmentruns -o custom-columns='NAME:.metadata.name,BINDING:.spec.bindingRef.name,PHASE:.status.phase,PUBLISHED:.status.conditions[?(@.type=="Published")].reason,DEST:.status.destination.name'
kubectl get assessmentrun RUN -o jsonpath='{.status.conditions[?(@.type=="Published")].message}{"\n"}{.status.publication.failure.reason}: {.status.publication.failure.message}{"\n"}'
```

The message names the failing storage operation or signing step. The cause is a missing credential, a refused write, an unreachable endpoint or an unusable signing key ([evidence signing](evidence-signing.md)). Fix the destination or its credentials ([evidence storage](s3-evidence.md)). Never disable signing that the destination requires.

**Recovery check.** New runs reach `Completed` with `status.publication.publishedAt` recorded. Runs that failed with `PublicationFailed` stay `Failed`. The controller did not publish their evidence, and it does not export that evidence again under the old identity.

The metric `konstapel_publication_retained_signing_failures` counts runs that failed with `SigningFailed` until they expire. Fix the key problem. Then recover these runs before their `expiresAt`:

```sh
kubectl get assessmentruns -o custom-columns='NAME:.metadata.name,PHASE:.status.phase,FAILURE:.status.publication.failure.reason,EXPIRES:.status.publication.expiresAt'
kubectl get evidencesigningrequests -o custom-columns='NAME:.metadata.name,RUN:.spec.run.name,PHASE:.status.phase,REASON:.status.reason'
```

`konstapel_evidence_signing_recovery_requests` shows the requests by phase and reason. Recovery emits no Kubernetes Events. The status of the request, the status of the run and the controller logs show what happened.

## KonstapelCleanupBlocked

**Meaning.** For 15 minutes, one of two conditions is true. Storage refuses an expiry deletion (`cleanup.state: RetentionBlocked`: an object lock, a legal hold or a missing delete permission). Or deletions that are not yet confirmed are more than 3600s (`threshold`) past the oldest recorded expiry. The second condition includes `DeletionFailed`, which retries with a backoff of up to an hour.

These records outlive their bindings. Deleting a binding never ends retention, so the alert can concern runs of a deleted binding. The gauges carry no binding name.

**Impact.** Expired evidence stays in storage. The system refuses new downloads of it after expiry. Nothing about current assessments changes.

**Diagnose.**

```sh
kubectl get assessmentruns -o custom-columns='NAME:.metadata.name,BINDING:.spec.bindingRef.name,EXPIRES:.status.publication.expiresAt,CLEANUP:.status.publication.cleanup.state,ATTEMPTS:.status.publication.cleanup.attempts'
kubectl get assessmentrun RUN -o jsonpath='{.status.publication.cleanup.message}{"\n"}{.status.destination.name} {.status.destination.bucket}/{.status.destination.prefix}{"\n"}'
```

- `RetentionBlocked`: remove the object lock or the legal hold on the prefix of the run. Or grant the delete permissions on that prefix. [Evidence storage](s3-evidence.md) lists the permissions. The next retry (within an hour) deletes the package.
- `DeletionFailed`: check `cleanup.message` and the health of the storage backend. Retries continue by themselves.

Do not remove the finalizer of a run, and do not delete the run, to clear the alert. That action releases the record and does not delete the stored evidence.

**Recovery check.** The runs report `cleanup.state: Deleted` and `publication.phase: Deleted`, and `konstapel_cleanup_blocked` and `konstapel_cleanup_pending` return to 0.

## Outcome queries for custom alerts

The starter alerts never page on outcome counts. These framework-neutral queries let you build your own alerts. Each query reads check-instance states of the [binding summaries](metrics.md#binding-summaries). The states mirror the normalized status of the assessment owner:

| State | Binding status field (current view) |
| --- | --- |
| `pass`, `fail`, `error`, `skip` | `status.assessment.current.outcomes` |
| `accepted_risk` | `status.assessment.current.outcomes.acceptedRisk` |
| `out_of_scope` | `status.assessment.current.outcomes.notApplicable` |
| `unknown` (includes engine warnings) | `status.assessment.current.outcomes.unknown` |
| `missing`, `rejected`, `unresolved` | `status.assessment.current.evidence` |

```sh
kubectl get compliancebinding BINDING -o jsonpath='{.status.assessment.current.outcomes}{"\n"}{.status.assessment.current.evidence}{"\n"}{.status.assessment.current.nextExpiry}{"\n"}'
```

The counts are check instances, not satisfied controls. Never turn them into a percentage. In alerts, join them to the owner of the domain, as the starter rules do. Then missing observability is not read as zero.

Failing checks in the current evidence of a binding:

```promql
max by (job, binding) (konstapel_binding_assessment_checks{view="current", state="fail"}) > 0
```

Accepted risks, which are never passes:

```promql
max by (job, binding) (konstapel_binding_assessment_checks{view="current", state="accepted_risk"})
```

Checks without a usable result. `unknown` includes engine warnings, so it is not only missing evidence:

```promql
sum by (job, binding) (
  max by (job, binding, state) (
    konstapel_binding_assessment_checks{view="current", state=~"unknown|missing|rejected|unresolved"}
  )
)
```

Stale current evidence. There is no `stale` state. The freshness gauge keeps the expiry time of the owner, and the current view is `unknown` from then until the owner evaluates again. For a reporting-only binding, the current view is the last assessment, and the owner does not observe it continuously. Check `konstapel_binding_current_basis_state` for the reason that the view has no counts:

```promql
time() >= max by (job, binding) (konstapel_binding_current_evidence_expiry_timestamp_seconds)
```

The bindings whose current view is the last assessment. These views have counts only in the basis state `usable`. The state `usable` does not show that the evidence is complete. Use the next query for completeness:

```promql
max by (job, binding) (konstapel_binding_current_basis{basis="last_assessment"}) == 1
```

A known current summary whose evidence is incomplete. A summary can be available when its evidence is not complete:

```promql
max by (job, binding) (konstapel_binding_assessment_complete{view="current"}) == 0
```

This custom rule in chart values is an example. It fires for failing checks that persist for an hour:

```yaml
metrics:
  prometheusRule:
    groups:
      my-outcomes:
        rules:
          MyBindingHasFailingChecks:
            expr: |-
              max by (__scope_labels__, binding) (
                konstapel_binding_assessment_checks{__scope__, view="current", state="fail"}
                and on (__scope_labels__, instance) __owner(assessment)__
              ) > __threshold__
            threshold: 0
            for: 1h
            runbookURL: https://runbooks.example.org/failing-checks
```

`task test` evaluates every `promql` block on this page. It does the same for the blocks in the [metrics guide](metrics.md#query-examples). It also checks every `kubectl` status path against the CRDs.
