# Compatibility pins and panel-to-metric matrix (task 1.1)

Evidence date: 2026-12-13. Versions were checked as non-prerelease GitHub releases.

## Pinned versions

Pins live in `scripts/runtime.env`, next to the other test dependencies. Renovate tracks all of them (`renovate.json`: the generic digest-pinned image rule, and a new `github-releases` rule for the operator version). `task deps:check` validates image form, the vendored CRD, and the install manifest checksum.

| Component | Pin | Source and note |
| --- | --- | --- |
| Grafana | `docker.io/grafana/grafana:13.3.3@sha256:0446304a...61e64` | Release published 2026-12-08. Latest patch of the 13.3 line. 13.4.0 was released the same day and is only five days old, so it is not chosen. |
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

1. Grafana minor: 13.3.3 chosen because 13.4.0 is five days old. Accept, or pin the newest minor, or test also an older supported line (for example 12.4.17)? The design names one tested version only.
2. Operator install method for installed acceptance (task 2.4): the pinned `kustomize-namespace_scoped.yaml` release asset (matches the Prometheus Operator bundle pattern) or the upstream Helm chart. The asset is pinned now. Switching later means changing pins.
3. Datasource binding: the operator substitutes `${INPUT}` text, the sidecar does not. Should canonical JSON carry one placeholder form that a helper rewrites per mode (design decision 3 allows a helper), or should it use a datasource template variable with `spec.variables` for the operator? Left to task 1.2/2.2.
4. Immutable `uid` and `instanceSelector`: should a change recreate the GrafanaDashboard (delete, then create) or should the chart reject the change at upgrade? Affects 2.1/2.4.
