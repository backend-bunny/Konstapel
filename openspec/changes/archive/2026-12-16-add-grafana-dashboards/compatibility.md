# Compatibility pins and panel-to-metric matrix (task 1.1)

Evidence date: 2026-12-13. Versions were checked as non-prerelease GitHub releases.

## Pinned versions

Pins live in `scripts/runtime.env`, next to the other test dependencies. Renovate tracks all of them (`renovate.json`: the generic digest-pinned image rule, and a new `github-releases` rule for the operator version). `task deps:check` validates image form, the vendored CRD, and the install manifest checksum.

| Component | Pin | Source and note |
| --- | --- | --- |
| Grafana | `docker.io/grafana/grafana:13.4.0@sha256:0dcf4655...0d68b2` | Renovate moved the pin from 13.3.3 to 13.4.0 (PR #570, merged). |
| Dashboard sidecar | `quay.io/kiwigrid/k8s-sidecar:2.14.3@sha256:52d311dc...c0880` | Release 2026-11-02. Env contract used: `LABEL`, `LABEL_VALUE`, `FOLDER`, `FOLDER_ANNOTATION`, `NAMESPACE`, `RESOURCE=configmap`. |
| Grafana Operator | `v5.26.0`, image `ghcr.io/grafana/grafana-operator:v5.26.0@sha256:f7051c56...6c5df` | Release 2026-11-16. Install manifest asset `kustomize-namespace_scoped.yaml` (sha256 `7655f1a3...2ea18`). CRD asset `crds.yaml` (sha256 `bbec2889...b695`). |
| Vendored CRD | `testdata/charts/grafana-operator/grafana.integreatly.org_grafanadashboards.yaml` (sha256 `f032bce0...ae2b`) | The one `GrafanaDashboard` document of the release `crds.yaml`. Renew with `scripts/fetch-grafana-operator.sh --refresh`. |

Full digests are in `scripts/runtime.env`. Digests are the multi-arch index digests from the registries on the evidence date. These pins are a tested compatibility baseline, not a claim of support for other versions.

## GrafanaDashboard v1beta1 schema (v5.26.0 CRD)

Verified from the release CRD by `internal/charttest/grafanadashboard_schema_test.go` and by reading `controllers/content/resolver.go` at tag `v5.26.0`.

| Need | Result |
| --- | --- |
| API | `grafana.integreatly.org/v1beta1`, served and storage. Only `spec.instanceSelector` is required. |
| Inline JSON | Supported: `spec.json` (string). `spec.gzipJson` (base64 gzip), `configMapRef`, `url`, `jsonnet`, `oci` and `grafanaCom` are also available. Not needed by the design. |
| Datasource resolution | `spec.datasources[]` with required `inputName` and `datasourceName`. The resolver replaces every literal `${inputName}` in the JSON with `datasourceName` as plain text, before parsing. It does not look up the datasource. A datasource UID works only because the JSON uses the placeholder where a UID is wanted. Separately, `spec.variables[]` (name, value) overrides the current value of a named template variable. For a datasource variable the value is a UID or name. |
| Instance selection | `spec.instanceSelector` is a label selector (`matchLabels`, `matchExpressions`) and is required. The CRD forbids changing it after creation (`spec.instanceSelector is immutable`). An empty selector is schema-valid, so the non-empty rule must be a chart rule. |
| Dashboard UID | `spec.uid`: string, pattern `^[a-zA-Z0-9-_]+$`, maximum length 40, immutable. It overrides the `uid` in the JSON. Without it the operator uses the resource UID. |
| Folder | `spec.folder` (title), `spec.folderUID`, `spec.folderRef` (a `GrafanaFolder` in the same namespace). Rules: `folderUID` and `folderRef` are mutually exclusive, and `folder` cannot combine with either. |
| Namespace scope | `spec.allowCrossNamespaceImport` defaults to false. Matches the design (release namespace only). |
| Other | `suspend`, `resyncPeriod`, `publicSharing`, `patch`, `envs`. The design does not use `publicSharing`. |

Consequences for later tasks:

- `uid` and `instanceSelector` are immutable. A values change to either needs delete and recreate of the resource. Task 2.1 and 2.4 must define upgrade behavior for that case. (Owner decision 2026-12-15: stable names, the API server rejects the change in place. See "Stable names (open question 7, 2026-12-15)".)
- The 40-character UID limit applies to the operator path. Release-scoped default UIDs must be shortened deterministically to at most 40 characters for all delivery modes (design decision 3).
- Canonical JSON that uses `${DS_PROMETHEUS}`-style placeholders works with `datasources`. The sidecar and manual import do not substitute. Task 2.2 must produce the delivery-specific datasource form (design decision 3 already requires an explicit datasource UID for provisioning).

## Unsupported dimensions

No controller metric carries these. They stay out of dashboards (proposal and design already defer them). No metric is invented.

| Dimension | Why unsupported |
| --- | --- |
| Target namespace filter or panel | The only variable label is `binding`. `konstapel_binding_target_namespaces` is a count per binding, not a namespace dimension. |
| Provider filter or panel | No provider label. `capability` has four fixed values (`policy_delivery`, `assessment`, `exceptions`, `assessment_trivy`) and is a prerequisite status. |
| Control or framework coverage percentage | No control label. `docs/control-coverage.md` owns coverage and the metrics are framework-neutral. |
| Compliance percentage | Check counts are not a verdict. Spec forbids a percentage. |
| Scan progress panel | No scan-operation metric. `operation` is only `bundle_resolution`, `evidence_publication`, `evidence_cleanup`. |
| Per-run link or run identity | No run label. |
| Native warning count | `warn` is counted as `unknown`; a native count is a tracked follow-up in `docs/integration/metrics.md`. |
| Per-workload findings | Out of Prometheus by design. |
| Team or tenant isolation | Filters are not access control. |
| Exceptions integration proof | `accepted_risk` is a vocabulary entry only. |

## Panel-to-metric matrix

All names are catalog names (`internal/observability/catalog.go`). `up` is a Prometheus scrape series, not a controller metric. Cross-replica queries use `max by (job, ...)` as in `docs/integration/metrics.md` (never `sum`). Query text here is the intended source, not final dashboard JSON. Tasks 1.2 and 1.3 fix exact queries.

| Concern and panel | Metrics | Labels used | Supported | Notes |
| --- | --- | --- | --- | --- |
| Results: check states, current | `konstapel_binding_assessment_checks` | `binding`, `view="current"`, `state` (10 values) | Yes | Include `unknown`, `missing`, `rejected`, `unresolved`, `accepted_risk`, `out_of_scope`. Show state counts, never a percentage. |
| Results: check states, latest closed | `konstapel_binding_assessment_checks` | `view="latest_closed"` | Yes | Labelled historical. |
| Results: summary availability | `konstapel_binding_assessment_status` | `view`, `status` (`known`, `no_targets`, `no_assessment`, `unknown`) | Yes | One-hot. `no_assessment` only for `latest_closed`. `no_targets` is not a pass. |
| Completeness | `konstapel_binding_assessment_complete`, `konstapel_binding_assessment_status` | `view` | Yes | Absent when status is not `known`/`no_targets`. Separate from failure count. |
| Freshness: oldest evaluation | `konstapel_binding_oldest_evaluation_timestamp_seconds` | `view` | Yes | Evaluation age, not scrape time. |
| Freshness: current evidence expiry | `konstapel_binding_current_evidence_expiry_timestamp_seconds` | `binding` | Yes | `time() >= expiry` means stale current evidence. |
| Freshness: last closed run | `konstapel_binding_last_closed_timestamp_seconds`, `konstapel_binding_snapshot_collection_started_timestamp_seconds` | `binding` | Yes | Closure includes incomplete and diagnostic closures. |
| Binding recreation boundary | `konstapel_binding_created_timestamp_seconds` | `binding` | Yes | Boundary for range queries over a recreated name. |
| Scheduling: cadence and overdue | `konstapel_binding_assessment_interval_seconds`, `konstapel_binding_scheduled_due_timestamp_seconds`, `konstapel_binding_collection_timeout_seconds`, `konstapel_binding_max_evidence_age_seconds` | `binding` | Yes | Use the documented overdue query (due + collection timeout + 10 minutes grace). Manual runs do not show as success. |
| Prerequisites: binding conditions | `konstapel_binding_condition` | `binding`, `condition` (`Resolved`, `EngineReady`), `status` | Yes | One-hot. `unknown` is a distinct state. |
| Prerequisites: capabilities | `konstapel_capability_condition` | `capability`, `status` | Yes | Capability status, not a provider inventory. |
| Scope size | `konstapel_binding_target_namespaces` | `binding` | Yes (count only) | Not a namespace filter. |
| Storage: publication backlog | `konstapel_publication_pending`, `konstapel_publication_failed`, `konstapel_publication_retained_signing_failures` | none | Yes | No binding label. Durable backlog. Subtract retained signing failures to get retrying runs. |
| Storage: cleanup backlog | `konstapel_cleanup_pending`, `konstapel_cleanup_blocked`, `konstapel_cleanup_oldest_expiry_timestamp_seconds` | none | Yes | Known empty backlog is 0, unknown is absent. |
| Storage: signing recovery | `konstapel_evidence_signing_recovery_requests` | `phase`, `reason` | Yes | Optional panel. Not named in the design table. |
| Storage: operation rates and durations | `konstapel_operation_attempts_total`, `konstapel_operation_duration_seconds` | `operation`, `result` | Yes | Process-local counters. Use `rate`/`increase` with reset semantics, per process. Not a durable backlog. |
| Bundle resolution health | `konstapel_operation_attempts_total{operation="bundle_resolution"}`, `konstapel_observation_*{domain="bundle_resolution"}` | `operation`, `result`, `domain` | Yes | Only with bundle sources enabled. |
| Data availability: scrape | `up` | `job`, `namespace` (scrape labels) | Yes | Not a controller metric. Scrape namespace is the installation namespace, not workload scope. |
| Data availability: projection | `konstapel_observation_enabled`, `konstapel_observation_ready`, `konstapel_observation_updated_timestamp_seconds` | `domain` | Yes | Four domains: `targeting`, `assessment`, `bundle_resolution`, `evidence_storage`. Missing or stale is not zero failures. |
| Target namespace or provider panel | none | none | No | See unsupported dimensions. |
| Control coverage percentage | none | none | No | See unsupported dimensions. |
| Scan progress | none | none | No | See unsupported dimensions. |
| Compliance percentage | none | none | No | See unsupported dimensions. |
| Accepted-risk exception status | `konstapel_binding_assessment_checks{state="accepted_risk"}` | `state` | Partial | Shows reported count only. Does not prove exception integration. |

Design table items without a gap: Results, Completeness, Freshness, Scheduling, Prerequisites, Storage, Data availability all have backing metrics. Only the items already deferred by the proposal have none.

## Open questions for the owner

1. Grafana minor: resolved. Renovate moved the pin to 13.4.0 (PR #570). The design names one tested version only.
2. Operator install method for installed acceptance (task 2.4): the pinned `kustomize-namespace_scoped.yaml` release asset (matches the Prometheus Operator bundle pattern) or the upstream Helm chart. The asset is pinned now. Switching later means changing pins.
3. Datasource binding: the operator substitutes `${INPUT}` text, the sidecar does not. Should canonical JSON carry one placeholder form that a helper rewrites per mode (design decision 3 allows a helper), or should it use a datasource template variable with `spec.variables` for the operator? Left to task 1.2/2.2.
4. Immutable `uid` and `instanceSelector`: should a change recreate the GrafanaDashboard (delete, then create) or should the chart reject the change at upgrade? Affects 2.1/2.4. Superseded by open question 7 and the owner decision of 2026-12-15.

## Assessment overview dashboard (task 1.2)

File: `charts/konstapel/dashboards/assessment-overview.json`, default UID `konstapel-assessment-overview` (release-scoped UIDs are task 2.1). Built-in panels only (text, stat, bar gauge, table). Every query is an instant query: a current-state panel never reduces old samples, and no panel draws history across gaps. Selection in this task is only what the queries need: `datasource`, `job` and `binding` (multi-value, All is `.*`). Cluster selection and the interpolation tests for special characters belong to task 1.4.

### Implementation decision: datasource representation

The canonical JSON has no `__inputs`. It declares one template variable `datasource` of type `datasource` (query `prometheus`). Every panel, every target and every template-variable query references `{"type": "prometheus", "uid": "${datasource}"}`. Reasons:

- Manual import works without the import wizard: the dashboard shows a datasource picker and the administrator selects an existing Prometheus datasource.
- The same text works for provisioning. A delivery helper (task 2.2) sets `current.value` of this variable to the explicit datasource UID from chart values. The Grafana Operator path can instead use `spec.variables` (name `datasource`, value the UID), which overrides the same current value and needs no placeholder rewrite. The sidecar and manual import never substitute text.
- No literal `${DS_...}` placeholder text exists, so the operator `spec.datasources` input substitution is not needed.
- A changed datasource UID changes only this one value. Task 2.2 documents that.

Known risk, to be checked in task 2.3 against the pinned Grafana: if the stored UID matches no datasource, Grafana falls back to a default datasource of that type. Provisioned delivery therefore must also verify the UID exists. This answers open question 3 above with the variable approach.

### Panels, queries, units

`$s` is `job=~"$job", binding=~"$binding"`. All replica-exposed series use `max by (job, binding, ...)`, never `sum` over replicas. Totals are `sum` of those per-binding maxima, so they count check instances across bindings, not unique workloads. No query uses `or vector(0)`: an absent series shows "No data", never a healthy zero.

| Panel | Query shape | Unit | Notes |
| --- | --- | --- | --- |
| Metrics scrape | `min by (job) (up)` | none (1 up, 0 down) | Down or no data means the rest is not current. |
| Assessment projection | `max by (job) (konstapel_observation_ready{domain="assessment"})` | none (1 ready, 0 not ready) | |
| Current / Latest closed: bindings by status | `sum by (status) (max by (job, binding, status) (konstapel_binding_assessment_status{view}))` | bindings | Shows `unknown`, `no_targets`, `no_assessment` counts next to the check totals, so bindings without a result are visible beside the totals. |
| Current / Latest closed: check instances by state | `sum by (state) (max by (job, binding, state) (konstapel_binding_assessment_checks{view}))` | check instances | All ten states. Accepted risk, unknown, missing, rejected and unresolved stay separate and are never a pass. |
| Check instances by binding and state | `max by (job, binding, state) (...) > 0` | check instances | Zero rows omitted. |
| Status per binding | `max by (job, binding, status) (konstapel_binding_assessment_status{view}) == 1` | none | |
| Completeness per binding | `max by (job, binding) (konstapel_binding_assessment_complete{view})` | none (1 complete, 0 incomplete) | Separate from failure count. Absent when status is not `known`. |
| Age of oldest evaluation (current, latest closed) | `time() - max by (job, binding) (konstapel_binding_oldest_evaluation_timestamp_seconds{view})` | seconds | Evaluation age, not scrape time. |
| Age of run (latest closed) | `time() - max by (job, binding) (konstapel_binding_last_closed_timestamp_seconds)` | seconds | Historical. |
| Current evidence: time until expiry | `max by (job, binding) (konstapel_binding_current_evidence_expiry_timestamp_seconds) - time()` | seconds | Value at or below 0 shows the text "Expired". |
| Bindings with expired current evidence | `sum(time() >= bool max by (job, binding) (...expiry...))` | bindings | No data when no binding reports an expiry. |
| Bindings never assessed | `... status{view="latest_closed", status="no_assessment"} == 1` | none | |

Absence of a compliance percentage: the dashboard has no percentage, ratio or score panel, and no query divides check counts. The text panel and the panel descriptions say so. `internal/observability/dashboard_queries_test.go` fails on a panel whose title or query mentions a percentage, compliance, coverage or score, and on any non-catalog metric or unsupported dimension.

### Query tests

`TestAssessmentOverviewQueries` reads the queries from the JSON, substitutes the variables with All, and writes `testdata/observability/dashboard-assessment-overview.test.yml` (`go test ./internal/observability -update`). The series come from real Hubs. `promtool test rules` runs in the promtool part of `task test`. Scenarios: mixed outcomes with missing, unknown, accepted-risk and rejected evidence on a leader plus a follower; known empty scope (`no_targets`); never assessed and not yet evaluated; expiry passing while the closed run passed; expired evidence already withdrawn by the owner; scrape failure; projection not ready on all replicas. Every panel must have a case with a non-empty result. Replica transitions, counter resets, binding recreation and special-character interpolation are task 1.4.

## Operational health dashboard (task 1.3)

File: `charts/konstapel/dashboards/operational-health.json`, default UID `konstapel-operational-health`. It uses the same conventions as the overview: the `datasource` template variable, the `job` and `binding` selectors (All is `.*`), instant queries only, built-in panels only, `max by (job, ...)` across replicas, and no `or vector(0)`. Every panel has a description and a unit. It shows no assessment results and no compliance percentage.

| Concern | Panels (metrics) | Runbook anchor |
| --- | --- | --- |
| Scrape and projection | Metrics scrape (`up`), Evidence storage projection, Enabled domains not ready, Domain enabled, Domain projection ready, Domain projection age (`konstapel_observation_*`) | `konstapelmetricsunavailable`, `konstapelobservationunavailable` |
| Binding and capability readiness | Binding conditions, Bindings with a condition not true (`konstapel_binding_condition`), Capabilities (`konstapel_capability_condition`) | `konstapelbindingunresolved`, `konstapelengineunavailable` |
| Scheduling | Scheduled work overdue (due + collection timeout + 600 s grace, the documented query), Time until next scheduled run, Assessment interval, Evidence age limit | `konstapelassessmentoverdue` |
| Storage and retention | Publications pending, Publications failed retrying (failed minus retained signing failures), Retained signing failures, Failed publication attempts in 15 minutes (`increase`, summed over processes), Cleanup pending, Cleanup blocked, Oldest pending cleanup time past expiry | `konstapelpublicationfailing`, `konstapelcleanupblocked` |

Panel links use the same GitHub URL form as the chart's `runbookURL` values. `TestOperationalHealthContract` requires every link to match an existing `##` heading of `docs/integration/alert-runbooks.md`, and requires a link for each of the seven starter alerts.

Behavior the tests fix (`TestOperationalHealthQueries` generates `testdata/observability/dashboard-operational-health.test.yml` from Hub fixtures, six scenarios): healthy owners with bundle resolution disabled (enabled 0, ready 0, not listed as a problem) and mixed `true`, `false` and `unknown` conditions; overdue scheduling, with a never-planned binding that has no due time and no row; failed publications and a retention backlog on two processes; failed scrape (every other panel is No data, never zero); stale projections (readiness 0, age shown, binding and backlog series withdrawn); all owner domains disabled.

Wiring fix: task 1.2 generated `dashboard-assessment-overview.test.yml` but the Taskfile promtool line did not run it. The existing `promtool test rules` line of `task test` now runs it and the new file.

Not in this task: cluster selection and interpolation, multi-installation joins, replica transitions, counter resets and binding recreation (task 1.4). Operation duration histograms, bundle resolution attempts and signing recovery requests are not shown.

## Selection and scope (task 1.4)

Both dashboards now use one selection model. It replaces the `job`-only scope of tasks 1.2 and 1.3: every query that the 1.2 and 1.3 tables show with `max by (job, ...)` now reads `max by (job, namespace, ...)`, and `$s` also contains `namespace=~"$namespace"`.

### Selectors

| Variable | Query | Meaning |
| --- | --- | --- |
| `datasource` | type `datasource`, `prometheus` | Unchanged (task 1.2). Access to the datasource must already be restricted to platform administrators. |
| `cluster` | `label_values(konstapel_observation_ready, <label>)` | Cluster form only (below). |
| `job` | `label_values(konstapel_observation_ready, job)` | Scrape job. |
| `namespace` | `label_values(konstapel_observation_ready{job=~"$job"}, namespace)` | Scrape namespace. |
| `binding` | `label_values(konstapel_binding_assessment_status{job=~"$job", namespace=~"$namespace"}, binding)` | Binding names of the selected installations. |

All selectors are multi-value with All. The All value is `.*`, which Grafana does not escape. Prometheus anchors the expression, so `.*` also matches a series without the label. Every variable has a description in the JSON.

**The scrape namespace is not a workload namespace.** `namespace` is the label that the scrape adds: the namespace of the controller installation (the chart's ServiceMonitor scrapes the release namespace). No Konstapel metric has a target or workload namespace label, and the dashboards do not filter by one. The text panels and the variable description say so.

**Filters provide no authorization.** The datasource, cluster, job, namespace and binding selectors are navigation. A viewer who can query the datasource can read every installation in it. Restrict Grafana and datasource access to administrators before use. The text panels and every variable description say so.

### Installation identity

One installation is one `job` and `namespace` pair. The chart's ServiceMonitor gives every installation the same job (`konstapel-controller-metrics`, the Service name), so the scrape namespace is the label that separates two installations in one Prometheus. This is the default scope of the chart's PrometheusRule (`konstapel.metricsScopeMatchers`: job and namespace).

Rules that the shared contract (`checkDashboardContract`, `queryScopeProblems`) enforces for every panel query:

- Every series selector contains `job=~"$job", namespace=~"$namespace"`.
- Every `by (...)` and `on (...)` list starts with `job, namespace`, before any binding-level grouping. The only exceptions are the outer cross-binding totals `sum by (state)`, `sum by (status)` and `sum by (condition, status)`. They count check instances or bindings across the selected installations, after the per-installation, per-binding maximum.
- No `ignoring` or `without`.
- A range selector reads only a counter (`_total`). Binding and backlog gauges are read only as instant samples, so a query never mixes an old binding object or an old leader into a current value over a range.
- No `cluster` in the canonical form, no `namespace` other than the scrape namespace, and no unknown variable.

A scrape configuration without a `namespace` label still works: the namespace selector shows only All and `job` alone identifies the installation. Each installation then needs its own job value.

### Cluster selection: implementation decision

Grafana JSON is static, and Grafana cannot interpolate a label name safely. Therefore:

- **Canonical form (the shipped JSON): cluster selection is off.** No cluster variable and no cluster label in any query. It is correct for a datasource that holds one cluster. On an aggregated datasource with several clusters it merges installations with the same job, namespace and binding names (the test "aggregated datasource with a cluster label" records this result on purpose).
- **Cluster form: rendered from the canonical JSON with a configurable, validated label name.** `clusterForm` in `internal/observability/dashboard_scope_test.go` is the reference. It validates the label (`validClusterLabel`: a Prometheus label name, no `__` prefix, not one of `job`, `namespace`, `instance`, `binding`, `view`, `state`, `status`, `domain`, `condition`, `capability`, `operation`, `result`, `le`). It then makes plain-text replacements on the canonical tokens, which a Helm template can repeat:
  - `job=~"$job"` becomes `<label>=~"$cluster", job=~"$job"` in every panel query and every variable query.
  - `(job, namespace` becomes `(<label>, job, namespace` in every grouping and join.
  - The job variable query becomes `label_values(konstapel_observation_ready{<label>=~"$cluster"}, job)`.
  - A `cluster` query variable is added after `datasource` (multi-value, All is `.*`).
  
  `TestClusterFormContract` requires that every rendered query satisfies the scope rules with the label, and that removal of the label gives the canonical query back. The cluster is part of the scope before any binding-level aggregation.
- **The label must be query-visible.** External labels of a Prometheus that remote-writes to a receiver (for example Thanos Receive or Mimir) exist in the receiver's data. They do not exist in a query against the local Prometheus, and Prometheus adds them to remote-write, federation and alerts only. Use the cluster form only with a datasource where `label_values(konstapel_observation_ready, <label>)` returns the cluster names. The cluster form on a datasource without the label still works (All matches series without the label) and shows no cluster identity, but it adds a selector with no values. That is why it is not the default.

Configuration summary for the guide (task 3.2): a single-cluster datasource uses the canonical form. An aggregated datasource must use the cluster form with its distinguishing label before any same-name binding is aggregated. Tasks 2.1 and 2.2 add the chart value for the label (default: off) and must render output equal to `clusterForm`.

### Interpolation

`interpolate` in `dashboard_queries_test.go` resolves the variables as the Grafana Prometheus datasource does (`interpolateQueryExpr` and `prometheusSpecialRegexEscape` in `grafana/grafana-prometheus-datasource`, read 2026-12-13 on the default branch): All is the custom value `.*` without escape; a selected value has `\` replaced by four backslashes and each of `$^*{}[]'+?.()|` prefixed by two backslashes; two or more values become `(a|b)`. Every generated query test uses it. `TestInterpolate` pins the escaping. Not covered: values with a double quote (their escape depends on the Grafana feature toggle `prometheusSpecialCharsInLabelValues`). Kubernetes names cannot contain one. Task 2.3 must confirm the escaping against the pinned Grafana 13.4.0, because the source read here is the upstream default branch, not the pinned release.

### Query tests

`TestDashboardScopeQueries` generates `testdata/observability/dashboard-scope.test.yml` (seven scenarios, both dashboards, both forms). The promtool line of `task test` now runs it. As a mutation check, the generated file with every grouping and join reduced back to `job` (the 1.2/1.3 form) fails 34 of its checks. Input series come from real Hubs with one sample per minute. A series that disappears gets a stale marker, as Prometheus writes when a scraped series is gone, a scrape fails or a target is removed.

| Scenario | What the tests fix |
| --- | --- |
| Two installations in one Prometheus (same job and binding name, namespaces `konstapel-system` and `konstapel-staging`) | Separate rows per installation; totals count check instances across both; namespace and binding selection; A's ready bundle-resolution projection does not hide B's not-ready one (`unless on (job, namespace, domain)`); B's later due time does not hide A's overdue binding; the publication backlog subtraction matches per installation. |
| Leader change | Before: single values. Overlap of one sample (old leader's last scrape and new leader's first, with a newer billing count): two bindings, not four, and one row per binding and state with the higher count. Two minutes without a leader: projection not ready, binding panels No data (not zero), enabled domains listed as not ready. After: the new leader's values, and the removed pod's `up` is stale. |
| Counter resets | A restarted process (same target, counter back to 0): `increase` adds 5 + 6 across the reset. A replaced pod: the old series ends with a stale marker and a new target starts. The result is 5.5 + 5 because `increase` extrapolates half a sample interval after the last sample of the old series. Counts are summed per installation. |
| Binding deleted and recreated | Before: the old object's closed run. While the owners disagree on the object (two minutes): the name has no series. After: the new object is `unknown` (current) and `no_assessment` (latest closed), and the old object's closed run, counts and age never appear. |
| Aggregated datasource with cluster label `kube_cluster` | Canonical form merges the two clusters (highest count per state). Cluster form: rows per cluster, totals across both, escaped selection `prod-eu.1` does not match `prod-eux1`. |
| Cluster form without a cluster label | Same result as the canonical form; no cluster identity appears. |
| Selector values with metacharacters | `konstapel.metrics` does not match `konstapelxmetrics`; `payments.eu` does not match `paymentsxeu`; `billing` does not match `billing-v2` (anchored); two values `(payments\\.eu|billing-v2)`. |

### Documented limits

- **Leader overlap.** For at most one scrape interval of the old leader, both replicas can expose summaries. `max` then gives one row per binding and state, but the counts of different states can come from different replicas. The old leader's next scrape has no summaries and Prometheus marks them stale.
- **Gap.** A new leader exposes summaries only after its owners republish (`docs/integration/metrics.md`, "Leadership"). Until then the binding panels show No data and the projection panels show not ready.
- **Staleness.** The instant queries depend on Prometheus stale markers. If Prometheus could not write one (for example, Prometheus itself restarted), a series that is gone stays visible for up to the 5-minute lookback. This applies to an old leader and to a deleted binding object.
- **Counter estimates.** `increase` extrapolates. The failed-attempt count is an estimate, not an exact number of attempts.
- **Cross-binding totals** count check instances across the selected bindings, installations and clusters. They are not unique workloads.

### Open questions for the owner

5. Cluster selection default. Implemented: off in the canonical JSON, and on only through a configured label (the most conservative reading of design decision 2). The alternative is a cluster selector on the label `cluster` in the canonical JSON, which works without the label because All is `.*`, but shows a selector with no values and can bind to an unrelated `cluster` label.
6. Manual import for an aggregated datasource (resolved in task 2.2: `helm template`, no shipped files; the owner can override). The canonical file is the off form. Choices for tasks 2.2 and 3.2: document `helm template` with the cluster value to produce the JSON, or ship a generated cluster-form file per dashboard for the label `cluster` (generated from the canonical JSON, tested equal to `clusterForm`).

## Chart options (task 2.1)

Values `dashboards.*` (schema in `values.schema.json`, guide in `docs/charts.md`, "Grafana dashboards"). Templates: `templates/dashboards.yaml`, helpers `konstapel.validateDashboards`, `konstapel.dashboardUIDPrefix`, `konstapel.dashboardJSON`. Tests: `internal/charttest/dashboards_test.go`.

### Decisions

- **Exclusive, default off.** `dashboards.configMap.enabled` and `dashboards.grafanaOperator.enabled`. Both enabled fails the render. Datasource UID inputs alone render nothing.
- **Validated inputs.** `dashboards.datasource.uid` (pattern `^[a-zA-Z0-9_-]*$`, at most 40, required with a mode). Operator mode: the `GrafanaDashboard` API must be served (same rule as ServiceMonitor), `instanceSelector` must have `matchLabels` or `matchExpressions` (In/NotIn need values, Exists/DoesNotExist take none), `folder` and `folderUID` exclusive (`folderRef` is not offered). ConfigMap mode: non-empty discovery labels (default `grafana_dashboard: "1"`, no `app.kubernetes.io/` keys), optional folder annotation (key `folderAnnotation`, default `grafana_folder`). Helm merges maps, so a user cannot empty the default labels with `{}`. `null` removes them and the schema rejects that.
- **Names.** `<release>-dashboard-<name>` for ConfigMaps. The chart rule that the release namespace is `konstapel-system` means two releases share one namespace, so release scoping is what separates them.
- **UIDs.** `<prefix>-<name>` where `<name>` is `assessment-overview` or `operational-health` (19 and 18 characters). Prefix is `dashboards.uidPrefix` (at most 20 characters, never altered) or the release name. A release name above 20 characters or with characters outside `[a-zA-Z0-9_-]` becomes `<first 11 sanitized characters>-<8 hex of sha256 of the name>`, so `prod.eu` and `prod-eu` do not collide. All UIDs are at most 40 characters. Release `konstapel` gives exactly the canonical file UIDs.
- **Immutable fields.** Until 2026-12-15 `GrafanaDashboard` names were `<release>-dashboard-<name>-<hash8>`, the hash covering `spec.uid` and `spec.instanceSelector`, so that a change renamed the object. Task 2.4 showed that this replacement is not safe (open question 7). Owner decision 2026-12-15: the names are `<release>-dashboard-<name>`, from the release and the dashboard identity only, like the ConfigMaps. No value changes a name. A change of `spec.uid` or `spec.instanceSelector` is then a patch of the same object, which the API server rejects (section "Stable names (open question 7, 2026-12-15)"). The hashed names never shipped: `templates/dashboards.yaml` is not in tag `v0.6.0`, and the 0.7.0 release PR #559 is not merged, so no migration is needed (owner decision 2026-12-16: fixed before adoption). `TestDashboardsUpgradeStability` pins that selector and UID changes keep the names; `TestDashboardsTwoReleases` pins the exact name and the DNS subdomain form for a 53-character release name.
- **Minimal render.** To test UIDs and datasource handling, both modes render the canonical JSON with the `uid` set and the `datasource` variable's `current` set to the datasource UID. Nothing else changes (`TestDashboardJSONOnlyDiffersInUIDAndDatasource`). Size limits, selectors, all-reference datasource checks and the source-equivalence contract stay in task 2.2. The operator `spec.variables` path is not used: one JSON form serves both modes.
- **Cluster value.** Not added in 2.1: a value without the rendering of `clusterForm` would claim a feature that does not work. Task 2.2 added it (below).

### Open questions for the owner

7. Replace on a change of `uid` or `instanceSelector`. Chosen: hash in the name, so Helm creates the new object, then deletes the old one. If the UID and the Grafana instance are the same in both objects (for example only `instanceSelector` widened), the operator deleting the old object may remove the dashboard that the new object just created. The project has not tested this. Task 2.4 must test it against the installed operator. Alternatives: a hook-based delete before create, or a rule that these values never change in place (disable, upgrade, enable). The guide gives the disable and enable route now. **Task 2.4 result: not safe** (section "Installed operator checks (task 2.4)" below). The old object's finalizer deletes the UID, and the new object restores it only at its next resync (default 10 minutes). No product change is made: the guide now states the result and keeps the disable, upgrade, enable route as the only documented way. The owner decided on 2026-12-16: documented route only. The options were: a pre-upgrade hook that deletes the old objects first, a chart rule that rejects an in-place change (a `lookup` of the existing objects), or the documented route alone. **Owner decision 2026-12-15:** stable names, no delete hook, no `lookup` as the only guard. Result: the API server rejects the in-place change (section "Stable names (open question 7, 2026-12-15)"). Resolved 2026-12-16: documented route only.
8. Default UID prefix is the release name, so release `konstapel` matches a manual import of the shipped JSON UIDs. Two installs into one Grafana (one manual, one Helm) then collide by design. Should the default add a fixed marker instead?

## Rendered content, sizes and manual import (task 2.2)

Template helper `konstapel.dashboardJSON` (`charts/konstapel/templates/_helpers.tpl`). Tests: `internal/charttest/dashboards_delivery_test.go` and `internal/observability/dashboard_delivery_test.go`.

### Decisions

- **Source equivalence.** The rendered JSON equals the canonical JSON except three documented substitutions: `uid`, the `current` value of the `datasource` variable, and the cluster form. `TestDashboardSourceEquivalence` checks both delivery modes without a cluster.
- **`dashboards.cluster`** (default empty, off). The label is validated in the template (`konstapel.validateDashboards`) and in the schema exactly as `validClusterLabel`: a Prometheus label name, no `__` prefix, not one of the 13 reserved labels. `TestChartClusterLabelValidationMatchesReference` compares the chart and the reference for every reserved label and a set of valid and invalid names. The template repeats the plain-text replacements of `clusterForm` and fails the render for a query or variable with no scope matcher.
- **Equal to the reference renderer.** `TestChartRendersReferenceClusterForm` renders both dashboards with and without a cluster (labels `cluster`, `kube_cluster`, `_k8s9`) and compares the chart JSON with `clusterForm` output after the `uid` and datasource substitutions. The comparison is byte for byte on the compact JSON with sorted keys (Helm `toJson` and Go `json.Marshal` agree). A mutation of one replacement makes it fail.
- **Sizes.** Rendered ConfigMap data is about 57 KiB of YAML for both dashboards together, cluster form included. The test limit is 128 KiB for each dashboard, with the longest prefix, folder and a 100-character cluster label. The ConfigMap limit is 1 MiB. The annotation limit is 256 KiB for all annotations, and `kubectl apply` copies the whole object into one annotation, so the margin is half of 256 KiB. Folder annotations are tiny (folder at most 200 characters).
- **Datasource references.** Every `datasource` field anywhere in the rendered JSON (panels, targets, variables, annotations) must be `{type: prometheus, uid: ${datasource}}`. The variable exists, has type `datasource` and holds the explicit UID. Panels with queries, targets and query variables name the datasource. No `__inputs`, `__requires` or `${DS_...}`.
- **Selectors.** Tests pin ConfigMap labels (configured labels plus chart labels), the folder annotation (absent without a folder), and the `GrafanaDashboard` `instanceSelector` (`matchLabels` and `matchExpressions`).
- **Prerequisites documented** (`docs/charts.md`): sidecar `LABEL`, `LABEL_VALUE`, `NAMESPACE`, `RESOURCE`, `FOLDER_ANNOTATION` and ConfigMap read RBAC (not added by the chart); operator install, watch namespace, `Grafana` resource in the release namespace (the chart does not set `allowCrossNamespaceImport`), datasource UID. No CRD and no RBAC is added.

### Open question 6 (resolved by default, owner can override)

Manual import for an aggregated datasource: the guide documents `helm template` with `dashboards.cluster` and extraction with `yq`. The chart ships no generated cluster-form files. This adds no new shipped artifact and no second source to keep equal to `clusterForm`. A shipped file for the label `cluster` stays possible if the owner prefers it. Task 2.3 executes the manual-import steps against the pinned Grafana. `yq` is not in the Devbox environment, so the guide names it as an example of a YAML tool.

## Installed checks (task 2.3)

The checks are a phase of `TestLiveHelmMonitoring` (`internal/controller/grafana_dashboards_live_test.go`, `grafana_browser_live_test.go`), after `obs.baseline()` in `TestLiveHelmMonitoring`. They share the release, the Prometheus and the three baseline bindings of that test, so they add no cluster, group or job. The classifier selects them like every other live test of the `monitoring` group. The test reads `charts/konstapel/dashboards` and `docs/charts.md` through literal paths, so the scope map knows both readers. Rules for dashboard sources, templates and pins in `scripts/ci/scope-rules.json` stay with task 3.1.

What runs, with the pins of `scripts/runtime.env`:

| Check | Method |
| --- | --- |
| Pins | Grafana reports exactly the tag of `KONSTAPEL_GRAFANA_IMAGE`. The sidecar and browser run their pinned digests. |
| Sidecar provisioning | `helm upgrade` enables `dashboards.configMap` with a folder and `dashboards.uidPrefix=konstapel-sidecar`. Grafana (anonymous access, disposable namespace, reached only through a port-forward, so no credential exists) and the sidecar (`LABEL`, `LABEL_VALUE`, `FOLDER`, `FOLDER_ANNOTATION`, `NAMESPACE`, `RESOURCE`) provision both dashboards. The test requires `meta.provisioned`, the annotated folder title, equal `panels`, `templating`, `title` and `uid` fields (against the ConfigMap), and the datasource UID as the current value of the `datasource` variable. The RBAC for the sidecar is a test-owned Role, as the guide requires. |
| Sidecar lifecycle | A labelled probe ConfigMap appears as a dashboard and disappears when the test deletes the ConfigMap. |
| Datasource | The provisioned datasource health check reaches the real Prometheus, which scrapes the real controller. |
| Panel queries | Every panel target runs through `/api/ds/query` as an instant query with All, with a real binding and with a binding that does not exist. A query error fails the test. Every query that selects by `$binding` must return no rows for the missing binding. The data of the baseline bindings must appear in the named panels. |
| Browser | A pinned headless Chromium pod loads each dashboard over the DevTools protocol (`golang.org/x/net/websocket`, already in the module graph). The test compares the text of every panel with a fresh `/api/ds/query` result: No data exactly when the query has no rows, a duration format (and no raw epoch number) for every panel with the unit `s`, the text of the value mapping, and the binding names in the status table. A screenshot goes to the acceptance output only. |
| Manual import | The test runs the shell block of `docs/charts.md` (`helm template ... \| yq`) unchanged except for its three placeholders. It imports the canonical files and the extracted cluster-form files through `/api/dashboards/import`, the API that the import page calls, and queries every panel of both forms. |
| Escaping | A throwaway dashboard with a multi-value custom variable sends its query through the real frontend. The test reads the expression from the browser's request to `/api/ds/query` and compares it with the escaping documented in the interpolation section above. |

Not verified, on purpose:

- Visual quality: layout, colours, thresholds and legibility. The browser check reads text, not pixels. The screenshot is for a person.
- Grafana's behaviour when a stored datasource UID matches no datasource. The test requires that the UID exists. It does not provoke the fallback.
- The feature toggle `prometheusSpecialCharsInLabelValues`. The escaping test runs with the default toggles of 13.4.0 only.
- Panels whose query result changes during the test. The browser check compares with a fresh query and retries for two minutes.
- The user interface of the import page. The API is the same one it calls.
- The Grafana Operator (task 2.4, below).

Environment notes from development runs (2026-12-13, a shared, loaded host): the first start of the Grafana container needs several minutes (database migrations), and the node pulls the Grafana, sidecar and browser images from `docker.io` and `quay.io` in the test itself. The wait for the pods is 20 minutes. The `monitoring` budget (`timeoutMinutes`, 35) is unchanged: the CI run of the PR passed in 22 minutes (`TestLiveHelmMonitoring` 970 s, including the new phase), and 1.5 times 22 rounds up to 35. Task 3.1 re-measures it.

Finding of the browser check (first CI run, 2026-12-13): the tables "Assessment interval" and "Evidence age limit" of the operational-health dashboard were 4 grid columns wide. At 1600 pixels the browser rendered only the binding, job and namespace columns, so the value column needed a horizontal scroll. Both panels are now 12 columns wide, in their own row. The query text is unchanged, so no promtool scenario changes.

CI evidence (2026-12-13, run 49143669036, `acceptance-live (monitoring)`, head `b42c4ac`): `TestLiveHelmMonitoring` passed. Grafana 13.4.0 and k8s-sidecar 2.14.3 provisioned both dashboards from the chart ConfigMaps within seconds (a probe dashboard appeared 6.0 s and disappeared 6.0 s after the ConfigMap change). The escaping probe returned exactly the documented expressions for the default toggles: `up{job=~"prod-eu\\.1"}` for one value, `up{job=~"(prod-eu\\.1|a\\|b)"}` for two, and `up{job=~".*"}` for All. The browser check passed for both dashboards after the layout fix above. The manual import block of `docs/charts.md` ran unchanged and needed no correction.

## Installed operator checks (task 2.4)

The checks are a second phase of `TestLiveHelmMonitoring` (`grafanaOperatorDashboards` in `internal/controller/grafana_operator_live_test.go`), directly after the 2.3 phase. They use the same release, Prometheus, bindings, Grafana and browser, so they add no cluster, group, job or Grafana start. The `monitoring-failover` group does not run them.

### Set-up

| Item | Method |
| --- | --- |
| Operator | `scripts/fetch-grafana-operator.sh --install` (checksum-verified `kustomize-namespace_scoped.yaml` of v5.26.0). The test replaces the tag by the digest pin `KONSTAPEL_GRAFANA_OPERATOR_IMAGE` and sets `WATCH_NAMESPACE` to `grafana,konstapel-system`. It copies the rules of the operator's own Role into a Role in `konstapel-system`. This is the platform step that the guide names (open question 2: the release asset is the install method). |
| Grafana | A `Grafana` resource in `konstapel-system` for the Grafana of the 2.3 phase as an external instance (`spec.external`, admin user). The password is random, exists only in the disposable cluster and is never recorded. The resource has two labels (`dashboards`, `team`) so that two different selectors select the same instance. The dashboard reconciler is the same code for internal and external instances. An operator-managed Grafana Deployment is not tested (it would add a second Grafana start). |
| Second release | `konstapel-dash`, a copy of the runtime chart with only `dashboards.yaml` and `_helpers.tpl`. A second full runtime release cannot install in one cluster: the chart's cluster-scoped objects (ClusterRoles, admission policies) have fixed names, and the release namespace must be `konstapel-system`. So "two installation identities" means two releases in the one allowed namespace, with their own names and default UID prefixes. |

### What the phase checks

| Step | Check |
| --- | --- |
| Migration | From the 2.3 state (ConfigMap mode, prefix `konstapel-sidecar`): disable and upgrade, wait until Grafana serves neither UID, then enable the operator mode with the same prefix and folder. Both resources reach `DashboardSynchronized=True` for their generation. |
| Reconciliation | Served `panels`, `templating` and `title` equal the resource `spec.json`. `uid` equals `spec.uid`. Not provisioned, folder `Konstapel`. The `Grafana` resource status lists both dashboards. |
| Datasource and panels | The `datasource` variable holds `konstapel-prom` (provisioned in that Grafana). Every panel query of both served dashboards through `/api/ds/query` with All, no query error, data in representative panels, and the browser check of the overview (units, labels, No data). |
| Upgrade, same values | Names, generations and Grafana dashboard versions unchanged. |
| Upgrade, content change | `dashboards.cluster=kube_cluster`: same names, generation plus one, same UIDs, Grafana updates in place and serves the cluster variable. Every panel query still runs. |
| Two releases | Four dashboards with distinct UIDs in one folder, two pairs with the same titles. Grafana 13.4.0 accepts equal titles in one folder. The first release's versions do not change. |
| Chart version and image | A chart copy with version and `appVersion` 99.0.0 and another `image.digest`: labels change, names, generations and Grafana versions do not. The operator ignores metadata-only updates. |
| Open question 7 (since 2026-12-15) | After a content change (version history 2,1), only `instanceSelector` changes on the second release (one more label, same instance, same UIDs). Asserted: Helm fails with `spec.instanceSelector is immutable`, the revision is `failed`, Grafana serves both UIDs every second for 30 seconds, and the object name, Kubernetes UID, generation and selector and the Grafana id, version and version history are equal before and after. An upgrade with `--reuse-values` only recovers the release (`deployed`) with the same state. Until 2026-12-15 (hashed names) this step only recorded the timeline. |
| UID change in place | `dashboards.uidPrefix` changes. Asserted as above with `spec.uid is immutable`. Grafana does not serve the new UIDs. |
| Instance move in place | A second Grafana (pinned image) with its own `Grafana` resource. The selector moves to it. Asserted as above with `spec.instanceSelector is immutable`. The second Grafana gets no dashboard. |
| Documented route | Disable and upgrade (resources and dashboards gone), then enable with a changed selector: both dashboards come back and stay for 30 seconds. The phase records the new object UIDs and the new version history. |
| Instance move route | Disable, then enable with the selector of the second Grafana: the second Grafana serves both UIDs, the first serves neither, the first release's versions do not change. |
| UID change route | Disable, then enable with a new `uidPrefix`: the second Grafana serves the new UIDs and not the old ones. |
| Uninstall | `helm uninstall` of the second release removes its resources and dashboards. The first release's dashboard versions do not change. |
| Disable | The first release's resources and dashboards go. The manual-import dashboards and the escape probe of the 2.3 phase do not change. |

### CI evidence

Run 49164594883, `acceptance-live (monitoring)`, head `78bb532` (2026-12-13): `TestLiveHelmMonitoring` passed in 1130.82s and the job in 22m53s, within the 35-minute budget. The operator phase ran from the operator install (21:25:08Z) to the last disable (21:27:57Z), about 3 minutes, including the 60-second Q7 observation window. Every step recorded a result: migration from the ConfigMap mode with the same UIDs, reconciliation, panels and the browser check, upgrade, two releases, the version and image-digest upgrade, the Q7 record, the disable and enable route, uninstall and disable. The Q7 record repeated the prototype result: `konstapel-dash-assessment-overview` was still missing 60 seconds after the selector change. The first CI run (49161732083) failed only at the last step, because it counted the GrafanaDashboard resources once, 1 second after Grafana stopped serving the UIDs, while the operator finalizer still ran. The three resource-count checks now wait up to 2 minutes for zero resources. The assertion is unchanged.

### Open question 7: result (hashed names, before 2026-12-15)

Prototype run on a disposable kind cluster (2026-12-13, operator v5.26.0 at the digest pin, Grafana 13.4.0, two dashboard-only releases, Helm 4.3.1), the same steps as the phase, with 12 minutes of observation:

```
helm upgrade (only instanceSelector.matchLabels.team added) returned at 19:42:39Z
operator log 19:42:40.016Z Finalizing GrafanaDashboard konstapel-b-dashboard-assessment-overview-93f71c96
operator log 19:42:40.137Z Finalizing GrafanaDashboard konstapel-b-dashboard-operational-health-9930f629
t+0s   konstapel-b-assessment-overview 404, konstapel-b-operational-health 404, other release 200
t+1s   konstapel-b-operational-health 200 again
t+600s konstapel-b-assessment-overview 200 again
```

Mechanism, from `controllers/dashboard_controller.go` at v5.26.0: `finalize` deletes `spec.uid` from every matching instance without an owner check. The new object with the same content finds the dashboard present and skips the write (`matchesStateInGrafana`). If it runs before the old object's finalizer, the dashboard stays deleted until its next reconcile, which is the resync period (default 10 minutes, `requeueAfter`). With `MAX_CONCURRENT_RECONCILES=1` (default) the order follows the work queue, and the run above shows both orders in one upgrade. A deleted dashboard also loses its Grafana version history. So an in-place change of only `instanceSelector` is not safe. The same applies to any change that keeps the UID and one selected instance.

Not tested: an in-place change of `uidPrefix` alone (the old UID goes and a new UID comes, so the finalizer cannot hit the new dashboard; the guide still asks for the route), and an operator-managed (internal) Grafana.

## Stable names (open question 7, 2026-12-15)

Owner decision 2026-12-15: derive each `GrafanaDashboard` name from the Helm release and the stable dashboard identity only (`<release>-dashboard-<name>`), not from `instanceSelector` or another mutable value. A selector-only change with the same UID and the same Grafana instance should update the existing object without a deletion cleanup. Test that the object UID, the dashboard UID and the version history stay. A UID change or a move to other Grafana instances is a separate migration case. No delete hook. No Helm `lookup` as the only guard (offline render and GitOps do not supply live objects). If the operator cannot reconcile a selector-only update with a stable name, report the evidence before any restriction.

Release state: the hashed names never shipped. `charts/konstapel/templates/dashboards.yaml` is not in tag `v0.6.0` (the latest tag), and the 0.7.0 release PR #559 is open. No migration plan is needed (owner decision 2026-12-16: fixed before adoption).

### Result: the API server rejects the update

The vendored CRD of v5.26.0 has two transition rules: `spec.instanceSelector` with `self == oldSelf` (message `spec.instanceSelector is immutable`), `spec.uid` with `self == oldSelf` and a `has(oldSelf.uid) == has(self.uid)` rule on `spec`. With a stable name, a selector-only change is a patch of the same object, and the API server rejects it before the operator sees it. So a selector-only update cannot reach the operator at all. The operator's finalizer race (task 2.4) no longer applies to a chart upgrade, because the chart never replaces an object.

Prototype on a disposable kind cluster (2026-12-15, Kubernetes v1.37.0 node image pin, operator v5.26.0 at the digest pin, two external Grafana 13.4.0 instances A and B with their own `Grafana` resources, dashboard-only chart copy, Helm 4.3.1, which uses server-side apply). Log retained at `/tmp/gq7-proto/run4.log` on the workstation (no credential in it):

```
install (selector dashboards=inst-a), content change   objects gen 2, A serves both UIDs: version 2, history 2,1
selector-only (team=platform added)   UPGRADE FAILED: server-side apply failed ... spec.instanceSelector: Invalid value: spec.instanceSelector is immutable
                                      revision 3 failed; objects: same metadata.uid, generation 2, selector; A: same id, version 2, history 2,1
upgrade --reuse-values (no --set)      revision 4 deployed; reused values are those of revision 2 (no team label); state unchanged
uidPrefix=gq7new                       spec.uid: Invalid value: "gq7new-assessment-overview": spec.uid is immutable; state unchanged; gq7new-* not served
selector dashboards=inst-b (move)      spec.instanceSelector is immutable; state unchanged; B serves nothing
route: disable, enable with inst-b     finalizer deletes from A (gone after 2 s); new objects (new metadata.uid), B serves both UIDs, version 1
route: disable, enable uidPrefix       old UIDs gone from B, new UIDs served by B, version 1
upgrade --force-replace (Helm 4)       invalid operation: cannot use server-side apply and force replace together
```

Consequences:

- Same UID, same instance, selector-only change: rejected, nothing changes (object UID, generation, dashboard id, version, history). It is not an update. The owner's desired "update in place" is not possible with the pinned CRD, whatever the name is.
- The failed revision does not poison later upgrades: Helm 4 `--reuse-values` starts from the last deployed revision. An explicit `--set key=null` to revert a selector label fails the chart schema (`got null, want string`), so the documented recovery is "upgrade again with the previous values".
- UID change and instance move: also rejected in place. The disable, upgrade, enable route works and is tested. It recreates the objects and the Grafana dashboards, so the version history restarts at 1, and the old instance loses the dashboards.
- Helm 4 `--force-replace` (delete and create) cannot run with server-side apply, so it is no bypass. With client-side apply it would recreate the object and bring back the finalizer race of task 2.4 (not tested).

The `monitoring` group asserts these results in the operator phase (table above). CI evidence: PR #643, run 49520039451, `acceptance-live (monitoring)` at head `cc161ff` passed (`TestLiveHelmMonitoring` 1343.51s, job 27m25s, within the 35-minute budget; before: 1130.82s, 22m53s). The operator phase ran from 11:06:22Z to 11:10:55Z, about 4.5 minutes. Records: `operator-selector-change-in-place`, `operator-uid-change-in-place` and `operator-instance-move-in-place` each show the `is immutable` rejection, a `failed` revision, both UIDs served for 30 seconds, an unchanged snapshot (version history `[2 1]` before and after) and a `deployed` recovery with `--reuse-values` only. `operator-selector-change-route`, `operator-instance-move-route` and `operator-uid-change-route` show the new objects (generation 1) applied to one instance.

### Owner decision 2026-12-16 (open question 7 resolved)

Option 1 is final: the documented route (disable, upgrade, enable) and the API server as the guard. No migration logic, no cleanup hook and no Helm `lookup` guard. The hashed names never shipped, so no user consumed them and no user action is necessary. The stable-name fix and its regression tests stay. The guides state the immutable fields of the pinned operator (`instanceSelector`, `uid`; an instance move is an `instanceSelector` change), the route, the possible downtime, the loss of Grafana version history and the recovery after a rejected upgrade.

### Options for the owner (resolved: option 1)

The chart now renders stable names and documents the API rejection and the disable, upgrade, enable route (the route was already the documented way). The owner decides whether the chart adds a restriction:

1. Documented route only (current state). The API server is the guard; it works offline and with GitOps, because the rejection happens at apply time. Cost: a failed Helm revision and a manual recovery upgrade.
2. Chart render failure when the chart can detect the change: a `lookup` of the existing object compares `spec.uid` and `spec.instanceSelector` and fails the render with the route in the message. Only a convenience on top of option 1: offline render and GitOps see no live object, so the API server stays the real guard.
3. A values-level migration switch (for example a generation suffix value that the user bumps on purpose) that renames the objects on demand. This brings back the delete-and-create of task 2.4 with its finalizer race for the same UID and instance. It is safe only for a UID change or an instance move with no overlap. Not prototyped.
4. Upstream: ask the Grafana Operator to make `instanceSelector` mutable (with cleanup of deselected instances) or to make the finalizer skip a UID that another object still owns. Out of the chart's control.

### Ownership and retention (source of the guide table)

- Sidecar: retention depends on the Grafana provider setting `disableDeletion` (the test uses `false`, Grafana removes the dashboard when the file goes). Tested in 2.3 (probe ConfigMap) and 2.4 (disable of the ConfigMap mode).
- Operator: the finalizer deletes the UID from every selected instance. When it named the folder by title and the folder is then empty, it deletes the folder too (the prototype showed the folder `Konstapel` gone after the last dashboard). Tested: disable, uninstall, second release unchanged, unrelated dashboards unchanged.
- Manual import: the chart never touches it. A UID shared by two methods has two owners: the operator overwrites with `overwrite: true`, so a manually imported dashboard with the release's UID becomes operator-managed and its later deletion removes it (from the source, not tested; related to open question 8).
- Not tested: what an operator that is removed first leaves (the finalizer then blocks the resource deletion, by the source).

### Delivery-mode migration

Documented route: disable, upgrade, check Grafana, enable the new mode with the same `uidPrefix`, upgrade. Tested from ConfigMap mode to operator mode. The reverse direction and a one-step switch are not tested. The guide says so.

## Administrator guide and spec review (task 3.2)

Guide: `docs/integration/grafana-dashboards.md` (published, in `site/publish-allowlist.txt` and the documentation index). It links to `docs/charts.md` for values, prerequisites, manual import and retention, and does not repeat them. It adds the tested versions and limits, denominators, missing-data semantics, and a troubleshooting walkthrough. `docs/charts.md` and `docs/integration/metrics.md` link to it. The guide keeps "disable, upgrade, enable" as the only supported route (open question 7 resolved 2026-12-16).

Delivery walkthroughs: the three methods run in CI in the `monitoring` group (`TestLiveHelmMonitoring`, phases 2.3 and 2.4: manual import with the exact `docs/charts.md` block, sidecar ConfigMaps, Grafana Operator). The guide adds only read-only `kubectl get` commands. They ran on a disposable kind cluster (rendered ConfigMaps, and `GrafanaDashboard` objects against the vendored CRD, no operator): the list by label shows two ConfigMaps, and the `jsonpath` of `DashboardSynchronized` prints the names with an empty status when no operator runs. The status value `True` is asserted by the operator phase.

Spec review (requirement: evidence):
- Administrator artifacts, import without Kubernetes: 2.3 manual import test. Met.
- Optional exclusive delivery, default install, reject ambiguous or unsupported delivery: `internal/charttest` and 2.3/2.4. Met.
- Identity and datasource isolation, two releases, no cluster label: 2.1/2.4 (two releases, upgrade keeps UIDs), 1.4. Met. Gap: no test of a datasource UID that does not exist (Grafana may fall back to another Prometheus). Documented.
- States preserve meaning, producer unavailable: promtool fixtures from Hubs, browser No data check. Met.
- Aggregation, overlapping bindings, replica transition: 1.4 fixtures. Met.
- Access and detail boundaries: the operational health panels link to public runbooks. Gap found: the overview had no link to the retrieval workflow for detailed assessments. Task 3.2 adds a text-panel link to the guide section "A binding shows failures". The link is text in the canonical JSON, not a per-run link.
- Compatibility and executable validation: versions named in the guide, CI inputs wired in 3.1. Met. Version limits: stated in the guide.
Remaining owner items: open question 7 is resolved (2026-12-16: documented route only, no migration, hook or lookup) and open question 8 (a manual import that shares a UID with a release). The guide documents both and states no fix.
