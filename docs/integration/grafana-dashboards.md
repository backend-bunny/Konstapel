# Grafana dashboards

This guide is for the platform administrator. It explains how to install the two Konstapel dashboards in Grafana. It also explains how to read them and how to find a fault. The dashboards read the Prometheus metrics of the [metrics guide](metrics.md). Konstapel does not install Grafana.

## What the dashboards show

The project ships two dashboards. They use only the built-in panels of Grafana. They need no plugin. They need no access to the Kubernetes API.

| Dashboard | Default UID | Question that it answers |
| --- | --- | --- |
| Assessment overview | `konstapel-assessment-overview` | What are the check results of each `ComplianceBinding`? How old is the evidence? |
| Operational health | `konstapel-operational-health` | Does Konstapel work? Is Prometheus data current? Is storage in a backlog? |

The canonical JSON files are in `charts/konstapel/dashboards/`. The manual import, the ConfigMaps and the `GrafanaDashboard` objects all use these files. Their queries are the same.

**Filters are navigation, not access control.** A selector does not hide data from a Grafana user. Allow only administrators to open the dashboards and the Prometheus datasource. The dashboards hold no evidence. They hold no workload names, no CVE identifiers and no run identifiers.

## Tested versions and limits

The project tested only these versions. It makes no claim for other versions.

| Component | Tested version | Where the pin is |
| --- | --- | --- |
| Grafana | 13.4.0 | `KONSTAPEL_GRAFANA_IMAGE` in `scripts/runtime.env` |
| Dashboard sidecar (k8s-sidecar) | 2.14.3 | `KONSTAPEL_GRAFANA_SIDECAR_IMAGE` in `scripts/runtime.env` |
| Grafana Operator | v5.26.0 | `KONSTAPEL_GRAFANA_OPERATOR_VERSION` in `scripts/runtime.env` |

Renovate proposes newer versions. The `monitoring` acceptance group runs again for each pin change. The [development guide](../development.md) describes the pins.

These limits apply:
- The checks used the default feature toggles of Grafana. They did not check pixels.
- The checks did not test a datasource UID that does not exist in Grafana. In this case Grafana may use another Prometheus datasource.
- The checks did not test a Grafana that the operator manages itself. They tested an external Grafana.
- The checks tested the change from the ConfigMap mode to the Grafana Operator mode. They did not test the reverse change. They did not test the change from a manual import.
- The dashboards use no panel from a plugin.

The dashboards do not show these items, because no metric carries them:
- a namespace filter or a provider filter
- a compliance percentage or a coverage of controls
- a scan progress
- a link to one run
- a count of warnings
- the findings of one workload

## Choose a delivery method

All methods give the same dashboards. Use one method for one UID.

| Method | Use it when | Details |
| --- | --- | --- |
| Manual import | You have no Kubernetes access from Grafana, or you want no Helm resource. | [Manual import](../charts.md#grafana-dashboards) |
| ConfigMap mode | A dashboard sidecar reads ConfigMaps. | [Sidecar prerequisites](../charts.md#grafana-dashboards) |
| Grafana Operator mode | The Grafana Operator v5 manages your Grafana. | [Grafana Operator prerequisites](../charts.md#grafana-dashboards) |

The section [Grafana dashboards](../charts.md#grafana-dashboards) of the chart guide has the values, the commands and the prerequisites of each method. This guide does not repeat them.

## Set up the datasource and the cluster

1. Add the Prometheus that scrapes Konstapel as a datasource in Grafana. See [Monitoring integration](../charts.md#monitoring-integration).
2. Find the UID of the datasource. Set it as `dashboards.datasource.uid` in a Helm mode. In a manual import, select the datasource in the `datasource` variable.
3. If the datasource holds more than one cluster, set `dashboards.cluster` to the label that tells the clusters apart. The label must exist in the datasource.

If you change the UID of the datasource, change `dashboards.datasource.uid` and upgrade the release. The dashboards do not follow the datasource by name. For two releases in one Grafana, set a different `dashboards.uidPrefix` for each release. A UID is unique in the whole Grafana.

## Upgrade, disable and change

- An upgrade with the same values changes nothing in Grafana.
- An upgrade with new dashboard content updates the dashboards. The UIDs stay the same.
- A disable or an uninstall deletes the objects of the release in the two Helm modes. The operator then deletes the dashboards. The sidecar deletes the files, and Grafana deletes the dashboards only if `disableDeletion` is `false`. The chart does not change a dashboard that you imported manually.
- To change the `instanceSelector`, the `uidPrefix` or the delivery mode, use this route only: disable, upgrade, check Grafana, enable and upgrade.

**The API server rejects a change of the `instanceSelector` or the `uidPrefix`.** The Grafana Operator API does not let you change these fields. The upgrade fails, and the dashboards in Grafana do not change. Upgrade again with the previous values. Then use the route "disable, upgrade, enable".

The route deletes the dashboards and their version history in Grafana. The dashboards are not available in Grafana until you enable the release again, so plan for downtime. The chart has no check or hook for this case. The API server is the guard.

The earlier hash-based object names never shipped in a release. The project fixed them before adoption. No user action is necessary for this.

The [chart guide](../charts.md#ownership-and-retention) has the table of owners and the steps.

## Read the dashboards

### What the numbers count

- A count is a number of **expected check instances** for each binding. It is not a number of workloads. It is not a number of satisfied controls.
- A total over bindings adds the check instances of the selected bindings. Two bindings that cover the same workload count that workload two times.
- Konstapel replicas expose the same series. A query takes the highest value of the replicas. It never adds the values of replicas.
- The dashboards show no percentage and no score. A count of checks is not a statement of compliance.
- The `namespace` selector is the namespace of the controller installation. It is not a namespace of a workload.

### What a missing value means

A panel with *No data* means that the series is absent. It never means zero. The dashboards never replace a missing series with a healthy zero.

| You see | It means | It does not mean |
| --- | --- | --- |
| *No data* in a binding panel | The scrape failed, the projection is not ready, or the binding has no value. | No failure |
| Status `no_targets` | The scope is empty. Konstapel knows this. | A pass |
| Status `no_assessment` | No full-binding run closed for this binding. | A pass |
| Status `unknown` | No usable summary exists. | A pass |
| `accepted_risk` | The check reports an accepted risk. | A pass |
| `missing`, `rejected`, `unresolved` | The evidence is not usable. | A pass |
| Expired current evidence | The current view is stale until a new evaluation. | A current pass |
| Rows in "Latest closed" | The result of the last finished run. It is history. | The current state |
| Completeness `0` | Some expected observation is not attributable. | A count of failures |

For the full list of states, see the [metric contract](metrics.md#binding-summaries).

## Troubleshooting walkthrough

Start at step 1. Stop at the first step that finds the fault.

1. **Check the scrape.** Open the operational health dashboard. Look at the panel "Metrics scrape". If it shows 0 or *No data*, no other panel is current. Use [KonstapelMetricsUnavailable](alert-runbooks.md#konstapelmetricsunavailable).
2. **Check the projections.** Look at the panels "Domain projection ready" and "Enabled domains not ready". A domain that is not ready exposes no summaries. Use [KonstapelObservationUnavailable](alert-runbooks.md#konstapelobservationunavailable).
3. **Check the bindings and the capabilities.** A binding with a false condition or an unknown condition can have no result. Use [KonstapelBindingUnresolved](alert-runbooks.md#konstapelbindingunresolved) and [KonstapelEngineUnavailable](alert-runbooks.md#konstapelengineunavailable).
4. **Check the schedule.** Look at the panel "Scheduled work overdue". Use [KonstapelAssessmentOverdue](alert-runbooks.md#konstapelassessmentoverdue).
5. **Check the storage.** Look at the panels for pending and failed publications and for blocked cleanup. Use [KonstapelPublicationFailing](alert-runbooks.md#konstapelpublicationfailing) and [KonstapelCleanupBlocked](alert-runbooks.md#konstapelcleanupblocked).

### A dashboard is not in Grafana

In the ConfigMap mode, list the ConfigMaps of the release. Use the label from `dashboards.configMap.labels`.

```sh
kubectl -n konstapel-system get configmap -l grafana_dashboard=1
```

The command must show two ConfigMaps for each release. If it shows none, check that `dashboards.configMap.enabled` is true. If the ConfigMaps exist, check the sidecar. It must use the same label. It must watch the release namespace. It must read ConfigMaps.

In the Grafana Operator mode, read the objects and their conditions.

```sh
kubectl -n konstapel-system get grafanadashboard
kubectl -n konstapel-system get grafanadashboard \
  -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.status.conditions[?(@.type=="DashboardSynchronized")].status}{"\n"}{end}'
```

The status must be `True` for each object. If no object exists, the operator does not watch the release namespace, or the `instanceSelector` matches no `Grafana` resource. Check the log of the operator.

A manual import has no Kubernetes object. Check the UID in Grafana.

### A panel shows an error or data from another source

Open the dashboard settings and look at the `datasource` variable. Its value must be the Prometheus that scrapes Konstapel. If a Helm mode wrote a UID that does not exist, Grafana can use another Prometheus. Set the right value of `dashboards.datasource.uid` and upgrade the release.

### A cluster selector is missing or empty

The `cluster` variable exists only when you set `dashboards.cluster`. Check that the datasource has this label. If you use one cluster, leave the value empty.

### An upgrade fails with "is immutable"

The upgrade changed `dashboards.uidPrefix` or `dashboards.grafanaOperator.instanceSelector`. The API server rejected the change, and Grafana still shows the dashboards. Upgrade the release again with the previous values. Then use the route "disable, upgrade, enable" for the change.

### A dashboard disappeared after an upgrade

Make sure that two methods do not own the same UID. When one owner deletes the dashboard, the other owner loses it too.

### A binding shows failures

The dashboards show counts only. They contain no detail. To find the detail, use the interfaces that already check access:
1. Read the status of the binding. See [Reading status](targeting-api.md#reading-status).
2. Find the latest run of the binding. See [Assessment workflows](assessment-workflows.md#reading-results).
3. Download the package of the run through the download service. A platform operator uses `GET /v1/assessmentruns/<run uid>/download`. See [Namespace download handoff](assessment-workflows.md#namespace-download-handoff).

The dashboards give no link to a run. No metric holds a run identifier.

## Related documents

- [Metrics guide](metrics.md): the metric contract and the query examples.
- [Alert runbooks](alert-runbooks.md): the runbook of each starter alert.
- [Helm charts](../charts.md#grafana-dashboards): values, prerequisites, manual import and retention.
- [Development](../development.md): the acceptance groups that run these dashboards.
