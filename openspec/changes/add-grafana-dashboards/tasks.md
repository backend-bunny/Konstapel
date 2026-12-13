# Tasks

## 1. Canonical dashboards and query semantics

- [x] 1.1 Establish the panel-to-metric matrix and pin tested stable Grafana, sidecar and Grafana Operator v5 releases using existing test dependency conventions; verify the selected GrafanaDashboard schema supports inline JSON, datasource resolution, instance selection and UID/folder handling, and document exact versions and unsupported dimensions.
  <!-- agent: tier=standard risk=medium -->
  Evidence (2026-12-13): pins in `scripts/runtime.env` (Grafana 13.4.0, k8s-sidecar 2.14.3, Grafana Operator v5.26.0, digests, Renovate-tracked, `task deps:check`); schema check `internal/charttest/grafanadashboard_schema_test.go` against the vendored CRD; versions, schema findings, unsupported dimensions, panel-to-metric matrix and open questions in `compatibility.md`.
- [x] 1.2 Implement canonical assessment-overview JSON with distinct current/latest-closed results, completeness and freshness; add executable tests for its actual queries covering mixed outcomes, missing/unknown/rejected evidence, no targets, never assessed and expiry, and document panel units and the absence of a compliance percentage.
  <!-- agent: tier=standard risk=medium -->
  Evidence (2026-12-13): `charts/konstapel/dashboards/assessment-overview.json` (18 query panels, instant queries only); `internal/observability/dashboard_queries_test.go` extracts the JSON queries and generates `testdata/observability/dashboard-assessment-overview.test.yml` (six Hub-backed scenarios, run by promtool in the existing `task test` promtool part); datasource decision, panel units and the no-percentage rule in `compatibility.md`.
- [x] 1.3 Implement canonical operational-health JSON for scrape/projection, binding/capability readiness, scheduling and storage; verify actual queries against disabled domains, failed scrapes, stale projections, failed publications and retention backlogs using existing promtool fixtures, and link runbooks.
  <!-- agent: tier=standard risk=medium -->
  Evidence (2026-12-13): `charts/konstapel/dashboards/operational-health.json` (instant queries only, runbook links to existing anchors); `internal/observability/dashboard_health_test.go` generates `testdata/observability/dashboard-operational-health.test.yml` (six scenarios: healthy with disabled domain, overdue, failed publications and retention backlog, failed scrape, stale projection, all disabled); the promtool line of `task test` now also runs the overview file; details in `compatibility.md`.
- [x] 1.4 Add datasource, scrape-target/binding and optional query-visible cluster selection; verify interpolation, multi-installation joins, replica transitions, counter resets and binding recreation, and document that scrape namespaces are not workload namespaces and filters provide no authorization.
  <!-- agent: tier=deep risk=medium reason="Replica/lifecycle correctness and data-boundary semantics" -->
  Evidence (2026-12-13): both dashboards scope every query by `job` and the scrape `namespace` (new `namespace` selector, variable descriptions, text panels); shared scope contract `queryScopeProblems`; cluster form (off in the canonical JSON, validated configurable label) by the reference renderer `clusterForm` with `TestClusterFormContract`; Grafana interpolation emulation `interpolate`/`TestInterpolate`; `internal/observability/dashboard_scope_test.go` generates `testdata/observability/dashboard-scope.test.yml` (seven promtool scenarios: two installations, leader change, counter resets, binding recreation, cluster label present and absent, metacharacters), run by the promtool line of `task test`; decisions, limits and open questions 5 and 6 in `compatibility.md`.

## 2. Helm delivery and manual import

- [x] 2.1 Add mutually exclusive default-off ConfigMap and GrafanaDashboard chart options, validated datasource/instance inputs, release-scoped names and stable configurable dashboard UIDs; add Helm tests for no-CRD defaults, missing APIs, missing values, dual enablement, two releases and upgrade stability, and document values in the chart guide.
  <!-- agent: tier=standard risk=medium -->
  Evidence (2026-12-13): values `dashboards.*` with schema, `templates/dashboards.yaml`, helpers `konstapel.validateDashboards`, `konstapel.dashboardUIDPrefix`, `konstapel.dashboardJSON`; `internal/charttest/dashboards_test.go` (defaults without CRDs, missing API, missing and invalid values, dual enablement, two and many releases, upgrade stability, CRD schema validation of rendered `GrafanaDashboard`); chart guide section "Grafana dashboards" and values contract; choices, minimal render, deferred cluster value and open questions 7 and 8 in `compatibility.md`.
- [x] 2.2 Render sidecar ConfigMaps and v1beta1 GrafanaDashboard resources from canonical JSON; verify size limits, selectors, all panel/variable datasource references and source equivalence, and document manual import, sidecar labels and operator watch/namespace prerequisites without adding CRDs or RBAC.
  <!-- agent: tier=standard risk=medium -->
  Evidence (2026-12-13): helper `konstapel.dashboardJSON` and value `dashboards.cluster` (schema, validation equal to `validClusterLabel`); `internal/observability/dashboard_delivery_test.go` compares the chart output with `clusterForm` for both dashboards with and without a cluster; `internal/charttest/dashboards_delivery_test.go` covers sizes, selectors, datasource references and source equivalence; chart guide section "Grafana dashboards" documents the cluster form, sidecar and operator prerequisites and manual import; decisions and open question 6 in `compatibility.md`. No CRD or RBAC added.
- [ ] 2.3 Add automated import/provisioning checks against the pinned Grafana and sidecar, including real datasource queries and a focused visual/browser smoke check for units, labels and no-data display; execute the manual-import and sidecar instructions and record evidence with no credentials retained.
  <!-- agent: tier=standard risk=medium -->
  Status (2026-12-13): implemented as a phase of `TestLiveHelmMonitoring`, not ticked. The `monitoring` run of the PR must pass first, and its evidence (versions, panel rows, escaping result, sidecar timings in `TestLiveHelmMonitoring.json`) must be recorded here. See `compatibility.md`, "Installed checks (task 2.3)".
- [ ] 2.4 Add installed Grafana Operator acceptance in the existing monitoring workflow; verify reconciliation, datasource resolution, representative panels, two installation identities, upgrade and disable/uninstall behavior, and document ownership/retention differences plus delivery-mode migration.
  <!-- agent: tier=deep risk=medium reason="Installed third-party integration and resource ownership across upgrades" -->

## 3. CI integration and final validation

- [ ] 3.1 Wire dashboard/query/chart checks into existing Task and CI paths and extend scope inputs/test inventory for dashboard sources, templates and dependency pins; verify those changes select the appropriate tests and installed acceptance, retain cleanup/logging conventions, and document any measured monitoring budget adjustment.
  <!-- agent: tier=standard risk=medium -->
- [ ] 3.2 Complete the administrator troubleshooting guide and metrics/docs links using the project glossary and published-documentation style; execute all three delivery walkthroughs, run task check and applicable monitoring/chart acceptance, and review spec scenarios with recorded versioned evidence before claiming support.
  <!-- agent: tier=standard risk=medium -->

## Workflow follow-up

- Sync/archive only after the dashboard, query and installed-delivery requirements pass. Implementation does not authorize a release or public documentation deployment.
