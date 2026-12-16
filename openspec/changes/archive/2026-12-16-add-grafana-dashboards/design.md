# Design

## Context

The existing prometheus-observability spec owns metric semantics and optional monitoring integrations. `internal/observability/catalog.go` exposes binding summaries with `current`/`latest_closed` views, expected-check state counts, completeness, evidence expiry, scheduling, prerequisite health and storage operations. The only variable application dimension is binding name. There are no target namespace, provider, control, workload or scan-operation labels. `docs/integration/metrics.md` documents leader projections, two-minute projection validity, replica-safe queries and binding recreation boundaries.

The runtime chart's `templates/metrics.yaml` supports separately enabled ServiceMonitor/PrometheusRule resources. Existing `internal/charttest/metrics_test.go`, observability query fixtures, `scripts/promtool.sh` and monitoring live acceptance provide the integration seams. Dashboards currently do not exist. See proposal.md for motivation.

## Goals / Non-Goals

Goals: administrator visibility using existing metrics, equivalent dashboard content across three delivery methods, explicit datasource/scoping, truthful unknown states and tested chart integration.

Non-goals: a new UI/API, namespace tenant isolation, Grafana/Prometheus installation, metric-cardinality expansion, framework compliance scoring, detailed findings, new alerts, public dashboard sharing, cloud scope, or claims of supported Trivy/Prowler integration. No separate control-coverage dashboard or scan-progress panel until suitable metrics exist. Documentation links do not authorize deployment of a documentation site.

## Decisions

### 1. Two dashboards, four clearly separated concerns

Deliver an assessment overview (results, completeness, freshness, current versus historical view) and operational health (scrape/projection readiness, binding/capability readiness, scheduling, publication and cleanup). Use built-in Grafana panels only.

Panel sources:

| Concern | Existing source | Interpretation |
| --- | --- | --- |
| Results | binding_assessment_status/checks, with `konstapel_` prefix | Expected check instances, separate states, current and latest_closed explicitly labelled |
| Completeness | binding_assessment_complete and assessment_status | Separate from failure count; no_targets is not a pass |
| Freshness | oldest_evaluation, current_evidence_expiry and last_closed timestamps | Evaluation age is distinct from collection/closure and scrape time |
| Scheduling | interval, scheduled_due and collection_timeout | Follow existing documented overdue query; do not infer success from manual runs |
| Prerequisites | binding_condition, capability_condition | Capability status, not a provider inventory or compliance verdict |
| Storage | publication/cleanup gauges and operation counters/histograms | Durable backlog distinct from per-process attempts |
| Data availability | `up`, observation_enabled/ready/updated | Missing target and stale projection are not zero failures |

Use the complete catalog names during implementation, not shorthand table strings. Include a panel-to-metric/query matrix in the dashboard guide. Preserve all supported state vocabulary, including unknown warnings and rejected aged evidence. Accepted-risk values are displayed as reported, with a note that a vocabulary entry does not prove exception integration exists. No unsupported metric is synthesized to fill a panel.

Instant status panels use current samples and readiness, never last-non-null reduction of old healthy values. Trends show history as history and must not bridge missing intervals as current health. Use explicit text as well as color. Test unavailable aggregates and scrape gaps; avoid `or vector(0)` on unknown state. Existing replica-safe queries are the starting point, not simple sums across replicas. Process counters use rates with reset semantics. Cross-binding totals mean check instances across bindings, not deduplicated workloads. Binding recreation must not attach old runs to the new object's current state.

### 2. Scope follows actual labels

Provide datasource, scrape-job/controller-deployment and binding selection. A deployment scope uses the documented scrape labels (for example job plus scrape namespace); clearly label a scrape namespace as the controller installation namespace, not workload scope. Keep installation labels in joins and grouping, including before binding-level aggregation.

Cluster selection is optional and disabled when the datasource has no query-visible cluster label. Support a configurable validated label name and values; external labels on a remote-write receiver do not imply those labels exist in a local Prometheus query. Document configuration for single-cluster and aggregated datasources. Multi-cluster configuration must supply a distinguishing label before any same-name binding aggregation. Bindings filters are regex-escaped through Grafana's supported interpolation. Do not promise target-namespace or provider filters. Do not add controller labels or a new metric to obtain them.

### 3. Canonical JSON and configurable provisioning

Keep canonical dashboard JSON under the runtime chart's files area (for example `charts/konstapel/dashboards/`), making it available from repository tags for manual import and to Helm `.Files`. A helper may apply documented delivery substitutions; do not independently author three dashboards. Test query/panel equivalence after normalizing only delivery-specific metadata.

Manual import offers a Prometheus datasource selector. Provisioned delivery requires an explicit datasource UID/reference and uses it for all panels and template-variable queries; do not rely solely on Grafana import-only `__inputs` for file provisioning. Document changes when a datasource UID changes. Dashboard identity includes a stable release-scoped default UID with an override for multiple clusters/releases in a shared Grafana. Grafana UIDs are instance-wide, so folder separation alone is insufficient. Names must satisfy upstream limits and deterministic shortening must avoid obvious collisions. Manual imports document UID override behavior.

### 4. Optional runtime-chart resources

Two booleans, both false by default: proposed `dashboards.configMap.enabled` and `dashboards.grafanaOperator.enabled`. Fail if both are enabled. Default installation is unchanged. No new controller RBAC or CRD-chart resources.

ConfigMaps contain one JSON asset each, with configurable sidecar discovery labels and an optional folder annotation. Respect Kubernetes object size limits. Use release namespace and names. The operator owns sidecar scope and permissions.

Grafana Operator delivery targets `grafana.integreatly.org/v1beta1` GrafanaDashboard (operator v5 API), using inline JSON, explicit instanceSelector and configurable folder/UID as supported by the tested release. Check API capability and fail on missing prerequisites, as the monitoring chart does. Require a nonempty instance selector; do not default to all Grafanas. V1 creates resources in the release namespace and does not request cross-namespace operator access or public sharing. Existing operator configuration must watch that namespace. Keep datasource binding compatible with the selected release; do not depend on unreleased fields observed on upstream main.

Upstream API source inspected during planning: https://github.com/grafana/grafana-operator/blob/master/api/v1beta1/grafanadashboard_types.go . This establishes the API direction, not a tested release claim. Select exact supported stable Grafana, sidecar and operator versions in task 1.1, pin images/charts through existing test dependency conventions, then validate those actual releases. Versions are an implementation compatibility choice, not a reason to change delivery semantics silently.

### 5. Existing checks plus installed evidence

Use existing Task/check and monitoring acceptance entry points. Add no helper-per-task catalog. Run JSON/UID/source-equivalence and Helm-schema/capability tests cluster-free. Extract/verify the actual shipped panel PromQL into fixtures so query tests cannot drift from the dashboards. Use existing pinned promtool and Hub-generated fixture patterns. Variable substitution must be covered, including special characters and optional cluster selection.

Installed CI acceptance uses a disposable, version-pinned monitoring setup. Exercise manual import through Grafana's import API, sidecar provisioning and operator reconciliation separately, with actual datasource resolution and representative query data. Inspect dashboard rendering for labels, units and no-data display; include a focused browser smoke check where an API import alone cannot establish visible behavior. Verify two releases do not collide, upgrade keeps UIDs, disabling removes chart-owned resources without deleting unrelated dashboards, and missing APIs/default-off behavior. Explicitly document operator/sidecar deletion behavior where Grafana retention differs. Keep credentials and raw diagnostic secrets out of retained evidence.

Extend the existing CI scope inputs and monitoring test inventory so dashboard/chart/dependency changes cannot skip necessary tests. Account for added monitoring duration using measured CI evidence, not an arbitrary timeout increase. Do not run clusters for the planning PR.

### 6. Documentation and access

Document manual import, both Helm modes, datasource/cluster setup, versions, upgrade/disable behavior and a troubleshooting walkthrough in an administrator guide linked from metrics/charts docs. Explain exact denominators and missing-data semantics. Link public runbooks and existing authorized assessment retrieval instructions; do not invent run URLs when metrics contain no run identity. Filters grant no access control. Grafana/datasource access must already be restricted to administrators. Follow AGENTS.md documentation style and glossary for published text, without claiming a passing structural linter proves full STE conformance.

## Risks / Trade-offs

- Missing dimensions limit navigation → explicitly defer namespace/provider filtering and control coverage, rather than increase cardinality.
- Prometheus labels vary by installation → documented scope contract and tested single-/multi-cluster examples.
- Stale samples can look healthy after failover → readiness-gated queries, instant current panels and failure fixtures.
- Operator API evolves → pin and test a released v5 API baseline; do not claim universal version support.
- Installed Grafana tests add CI cost → reuse the monitoring setup and measure budget before changing timeouts.

## Migration Plan

Land canonical assets and query tests, then opt-in chart delivery and installed validation. No runtime or stored-evidence migration. Existing installations render no new resources until opted in. Document that switching delivery methods requires removal of the previous provisioner to avoid dual ownership. Reverting the chart options disables management without changing assessments or monitoring access.
