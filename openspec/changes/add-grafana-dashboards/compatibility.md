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

- `uid` and `instanceSelector` are immutable. A values change to either needs delete and recreate of the resource. Task 2.1 and 2.4 must define upgrade behavior for that case.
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
4. Immutable `uid` and `instanceSelector`: should a change recreate the GrafanaDashboard (delete, then create) or should the chart reject the change at upgrade? Affects 2.1/2.4.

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
