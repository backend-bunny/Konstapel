# Proposal

## Why

Konstapel exposes framework-neutral Prometheus metrics but has no shipped Grafana dashboards. Administrators need an honest view of assessment results, completeness, freshness and operational health without building a custom Kubernetes-facing application.

## What Changes

- Deliver canonical, version-controlled dashboard JSON for manual import and two optional runtime-chart delivery modes: sidecar ConfigMaps or Grafana Operator GrafanaDashboard resources. Both modes default off and cannot be enabled together.
- Provide assessment-overview and operational-health dashboards using existing metric contracts, with separate current and latest-closed views and explicit unavailable/empty/stale states.
- Configure the Prometheus datasource for manual and Helm delivery. Support binding and scrape-target selection, and optional cluster labels where the datasource supplies them.
- Preserve replica-safe aggregation and binding-lifecycle semantics. Keep workload findings, control mappings and protected evidence outside Prometheus/dashboard resources.
- Require real query tests, import/provisioning validation, installed operator acceptance and contributor/operator documentation.
- Defer target-namespace/provider filters, control-coverage percentages, dedicated scan-progress panels and team isolation: current metrics do not supply those dimensions or guarantees.

## Capabilities

### New Capabilities

None. Dashboards extend the existing monitoring integration.

### Modified Capabilities

- `prometheus-observability`: add administrator dashboard delivery, datasource/scoping, honest presentation and verification requirements without changing metric names, cardinality or assessment semantics.

## Impact

Implementation affects dashboard assets, charts/konstapel templates/values/schema, internal/charttest, observability query fixtures, existing monitoring acceptance and docs. No Grafana/Prometheus installations or upstream CRDs are bundled. No controller API, RBAC, runtime image, evaluation semantics, new metric labels, dashboard backend or public site deployment is introduced. Tests pin compatible Grafana, sidecar and Grafana Operator versions through existing dependency conventions.
