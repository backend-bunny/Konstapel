# prometheus-observability Specification

## Purpose
Let platform operators monitor Konstapel's health and assessment state through
standard Prometheus tooling without coupling the monitoring contract to a
particular compliance framework or confusing operational success with compliance.

## Requirements

### Requirement: Standard framework-neutral metrics

Konstapel SHALL expose documented Prometheus metric names, types, units, labels,
and meanings for controller operations and per-binding assessment summaries.
The contract SHALL be independent of catalog names, framework versions and
control identifiers. It SHALL NOT calculate framework compliance percentages
from check counts or equate an available OSCAL catalog with automated coverage.

#### Scenario: Observe different framework metadata

- **WHEN** equivalent assessment fixtures identify different OSCAL catalogs and mappings
- **THEN** the metric names, dimensions and outcome semantics remain identical
- **AND** the test does not claim that either fixture establishes runtime support for a new framework

### Requirement: Protected metrics access

The metrics endpoint SHALL use verified TLS and Kubernetes authentication and
authorization for a platform monitoring identity. Metrics access SHALL be
explicitly granted separately from namespace exception or assessment-request
permissions. Authentication/authorization caching and its revocation delay SHALL
be documented and bounded; TLS failures SHALL NOT cause plaintext fallback.

#### Scenario: Scrape as the monitoring service account

- **WHEN** the configured monitoring identity has metrics permission and valid trust
- **THEN** it can scrape the endpoint
- **AND** an unauthorized namespace identity cannot retrieve the same platform-wide summaries

#### Scenario: Rotate credentials or certificates

- **WHEN** serving certificates or monitoring credentials rotate or access is revoked
- **THEN** scraping follows the new trust and authorization within the documented bounds
- **AND** failure remains visible to monitoring without weakening access controls

### Requirement: Bounded dimensions and data exposure

Custom metric dimensions SHALL use bounded state vocabularies and centrally
managed binding names where needed. They SHALL NOT include workload identities,
run or resource UIDs, policy/control IDs, bundle digests, framework metadata,
exception reasons, raw errors, credentials, or storage object references. Metric
cardinality SHALL NOT grow with workloads, retained runs or policy versions.

#### Scenario: Increase workloads and retained history

- **WHEN** a fixed set of bindings acquires more workloads, policy revisions, exceptions and assessment runs
- **THEN** values change without creating a metric series per such object or revision
- **AND** detailed attribution remains in authorized status and evidence paths

### Requirement: Resolution and engine health are separate signals

Metrics SHALL distinguish binding resolution, engine capability readiness,
unknown or stale status, and controller operation outcomes. Observed generations
and effective revisions SHALL be checked before reporting current readiness.
Successful reconciliation or bundle verification SHALL NOT imply passing
workload checks or complete evidence.

#### Scenario: Evidence access fails while enforcement remains available

- **WHEN** reporting prerequisites fail but existing policy delivery remains available
- **THEN** monitoring distinguishes those capabilities and the affected bindings
- **AND** it does not report workload compliance from the healthy capability

### Requirement: Honest current assessment summaries

Per-binding current summaries SHALL derive from the assessment capability's
expected inventory and normalized dispositions without reclassifying engine
results, and SHALL count each expected check instance in exactly one of the
states `pass`, `fail`, `error`, `skip`, `accepted_risk`, `out_of_scope`,
`unknown`, `missing`, `rejected` and `unresolved`. Neither accepted risk nor
missing, rejected, unresolved or warning evidence SHALL count as a pass.

#### Scenario: State definitions

- **WHEN** a check instance is counted
- **THEN** `out_of_scope` means known non-applicability
- **AND** `unknown` means an attributable outcome the assessment capability does not distinguish, including an engine warning
- **AND** `missing` means no matching result
- **AND** `rejected` means matching results without usable evidence, including evidence older than the evidence-age limit
- **AND** `unresolved` means scope changed during collection or results conflict
- **AND** an accepted risk is counted once, as `accepted_risk`, whatever its raw outcome
- **AND** completeness and no-target scope remain separate from these counts

#### Scenario: Aggregate mixed evidence

- **WHEN** a binding has passing, violating, excepted, missing, age-rejected, unresolved and out-of-scope check instances
- **THEN** counts preserve those distinctions without multiplying subjects through duplicate reports or exception references
- **AND** the counts of a fully established inventory sum to its expected check instances

#### Scenario: An engine reports a warning

- **WHEN** the engine reports a warning result for an expected check
- **THEN** the check is counted exactly once, as `unknown`, never as a pass, failure or accepted risk
- **AND** the raw warning outcome remains distinguishable in the retained evidence and the OSCAL output
- **AND** `unknown` is documented to include unsupported warning outcomes, so it is not interpreted solely as missing evidence
- **AND** counts describe check instances rather than satisfied controls

#### Scenario: No targets or no reliable inventory

- **WHEN** a binding has zero targets or its expected inventory cannot be established
- **THEN** monitoring distinguishes known empty scope from unknown assessment state
- **AND** neither case implies a passing assessment
- **AND** a summary whose inventory cannot be fully established, or whose counts are inconsistent, omits these counts

### Requirement: Historical summaries do not replace current evidence

The latest closed full-binding assessment summary SHALL be distinct from current
evidence and publication state. Its times SHALL describe the actual source
evaluation and collection window; scrape, upload and report-update times SHALL
NOT refresh evidence age. Namespace-only requests SHALL NOT replace a
full-binding summary, and newer incomplete runs SHALL remain visible.

#### Scenario: Evidence ages after a complete snapshot

- **WHEN** previously usable observations exceed the binding's evidence-age limit
- **THEN** current monitoring exposes staleness independently of the snapshot interval: the current evidence expiry time stays queryable, the current summary becomes unknown at that time, and a later evaluation counts the aged observations as rejected
- **AND** previously passing observations are never counted as current passes once they are stale
- **AND** the historical snapshot remains identifiable as historical rather than refreshed by a scrape

#### Scenario: A newer run is incomplete or fails export

- **WHEN** a full-binding run closes with incomplete evidence or a diagnostic export failure
- **THEN** it is visible as the latest closed run with its limitations
- **AND** monitoring does not silently keep an older successful run as the latest assessment

### Requirement: Scheduling signals follow the binding's cadence

Assessment timing metrics and overdue alerts SHALL use the scheduler's recorded
interval, due times and outstanding scheduled work. They SHALL cover a binding
that has never completed a scheduled assessment. Manual requests, failed runs,
interval changes and missed-tick coalescing SHALL NOT fabricate successful
scheduled work or erase an outstanding overdue condition.

#### Scenario: Compare different cadences

- **WHEN** one binding uses an hourly interval and another uses the daily default
- **THEN** each overdue decision follows its own schedule and configured grace
- **AND** a recent namespace request cannot conceal overdue scheduled work

### Requirement: Publication and cleanup have independent health

Metrics SHALL distinguish assessment results from publication attempts, durable
publication failures and retention cleanup progress. Expired-but-retained
artifacts and blocked cleanup SHALL remain observable after their binding is
deleted. Metrics SHALL NOT expose object keys or imply that a successful upload
or delete request changed assessment meaning or proved complete cleanup.

#### Scenario: Publish an incomplete assessment

- **WHEN** incomplete evidence is successfully published
- **THEN** monitoring shows publication success and incomplete assessment independently

#### Scenario: Cleanup outlives a binding

- **WHEN** a binding is deleted while retained artifacts cannot be cleaned up
- **THEN** retention backlog and its age remain visible through aggregate operational metrics
- **AND** no metrics state is transferred to a newly created binding with the same name

### Requirement: Missing or outdated observations are not healthy zeroes

Metrics SHALL expose whether their source projection is initialized and usable.
Unsynchronized caches, expired projection validity or unavailable producers SHALL
NOT yield fabricated zero failures or ready state. Known zeroes SHALL be emitted
only for known state. Alert rules SHALL distinguish unavailable monitoring data
from healthy empty results.

#### Scenario: Restart before source state is reconstructed

- **WHEN** a serving controller has not rebuilt authoritative monitoring state
- **THEN** it exposes projection unavailability and omits misleading assessment values
- **AND** monitoring can detect that condition even when the HTTP scrape succeeds

### Requirement: Lifecycle and replica handling preserve meaning

Deleting a binding SHALL remove its current series; recreation SHALL reset them
using the new object identity internally. Durable gauges SHALL be reconstructed
from owning records after restart. Operation counters SHALL document process
resets and attempts as their unit. Supported replica aggregation SHALL NOT sum
duplicate binding summaries or expose a former leader's stale state as current.

#### Scenario: Recreate a binding during a leader transition

- **WHEN** the controller changes leader and a binding name is reused with a new UID
- **THEN** current metrics reflect the new instance after synchronization or explicitly remain unavailable
- **AND** old run summaries and replica duplicates do not inflate its counts

### Requirement: Optional standard monitoring resources

The controller Helm chart SHALL offer independently configurable ServiceMonitor
and PrometheusRule resources using `monitoring.coreos.com/v1`. It SHALL integrate
with an existing monitoring stack and SHALL NOT install Prometheus, its operator,
or their CRDs. Missing required monitoring APIs when an option is enabled SHALL
produce an explicit installation/rendering error instead of silently omitting it.

#### Scenario: Install with or without monitoring integrations

- **WHEN** both integrations are disabled
- **THEN** chart installation requires no Prometheus Operator APIs
- **AND** enabling either option with its prerequisites produces correctly selected, release-scoped resources

### Requirement: Configurable starter alerts and runbooks

Optional starter rules SHALL detect sustained unresolved bindings, unavailable
engine capabilities, overdue assessments, recurring publication failures and
blocked cleanup, with configurable thresholds and hold durations. They SHALL
also distinguish scrape/projection unavailability. Each alert SHALL explain its
meaning and link to a runbook; notification routing remains operator-controlled.

#### Scenario: Tune operational alerts

- **WHEN** an operator changes a rule's threshold, hold duration, severity or enablement
- **THEN** the rendered rule reflects that configuration and can be tested before deployment
- **AND** no metric or alert changes policy mode, exception eligibility or assessment cadence

#### Scenario: A transient failure recovers

- **WHEN** a failure resolves before its configured hold duration
- **THEN** the corresponding sustained-failure alert does not fire
- **AND** persistent failures and missing source data remain detectable by their appropriate rules

### Requirement: Monitoring is passive and verifiable

Scraping SHALL NOT trigger policy evaluation, content retrieval, assessment runs,
or evidence-storage operations. Slow or unavailable monitoring SHALL NOT block
controller work. Verification SHALL exercise exposition, normalization, time and
lifecycle edge cases, actual Prometheus rule evaluation and authenticated
ServiceMonitor discovery before claiming the integration works.

#### Scenario: Scrape repeatedly during a registry or storage outage

- **WHEN** Prometheus continues scraping while a dependency is unavailable
- **THEN** it observes the controller's recorded state without causing additional dependency operations
- **AND** normal bounded reconciliation and retry behavior remains unchanged

### Requirement: Administrator dashboard artifacts

Konstapel SHALL ship versioned Grafana dashboard JSON for assessment summaries and operational health. Manual import, sidecar ConfigMaps and GrafanaDashboard resources SHALL derive from one canonical source with equivalent queries and panel semantics. Dashboards SHALL target platform administrators, remain framework-neutral and require no custom plugins or direct Kubernetes API access.

#### Scenario: Import without Kubernetes integration

- **WHEN** an administrator imports the shipped JSON into a supported Grafana instance
- **THEN** the administrator can choose an existing Prometheus datasource
- **AND** the dashboards require neither Konstapel-specific backend code nor Kubernetes credentials

### Requirement: Optional exclusive chart delivery

The runtime chart SHALL offer ConfigMap and GrafanaDashboard delivery, both disabled by default and mutually exclusive. It SHALL NOT install Grafana, its operator or CRD definitions. Enabled operator delivery SHALL require the supported API and explicit instance selection. Enabled provisioned delivery SHALL require a datasource reference and provide configurable discovery labels or selectors.

#### Scenario: Default install has no dashboard prerequisites

- **WHEN** both delivery modes are disabled
- **THEN** no dashboard resources are rendered and no Grafana API is required

#### Scenario: Reject ambiguous or unsupported delivery

- **WHEN** both modes are enabled, a required datasource is absent, or operator delivery lacks its API or instance selector
- **THEN** rendering or installation fails with an actionable error
- **AND** the chart does not silently omit dashboards or select arbitrary Grafana instances

### Requirement: Dashboard identity and datasource isolation

Dashboard UIDs SHALL be stable across upgrades and configurable for distinct installations. Helm resources SHALL be release-scoped. All panel and variable queries SHALL use the selected Prometheus datasource. Dashboard selectors SHALL preserve deployment and optional cluster identity without conflating target namespaces with the controller scrape namespace.

#### Scenario: Install two releases in one Grafana instance

- **WHEN** two releases provision dashboards with distinct identities and datasource selections
- **THEN** neither replaces the other's dashboards or reads its data accidentally
- **AND** subsequent upgrades retain each dashboard's UID

#### Scenario: No cluster label is available

- **WHEN** a datasource supplies only local scrape labels and bindings
- **THEN** documented single-cluster selection works without a fabricated cluster identity
- **AND** namespace and provider filters are not advertised unless their actual dimensions exist

### Requirement: Dashboard states preserve assessment meaning

Dashboards SHALL separate current results, latest-closed history, completeness, freshness and operational health. They SHALL preserve the metric contract's dispositions and no-target, no-assessment, unknown and unavailable states. They SHALL NOT turn missing data into healthy zeroes, accepted risk into pass, or check counts into framework compliance percentages.

#### Scenario: Evidence expires after a passing assessment

- **WHEN** the current evidence expiry passes while a historical assessment passed
- **THEN** the current view shows stale or unavailable evidence, never a current pass
- **AND** the historical view remains explicitly historical

#### Scenario: Producer or scrape becomes unavailable

- **WHEN** scraping fails or an enabled projection is not ready
- **THEN** data unavailability is visible even if earlier samples were healthy
- **AND** a valid empty scope remains distinct from this condition

### Requirement: Dashboard aggregation preserves units and ownership

Dashboard counts SHALL use expected check instances per binding, not unique workloads or satisfied controls. Queries SHALL prevent replica duplication, respect binding recreation and distinguish process attempts from durable state. Unavailable series SHALL not be silently excluded from an apparently complete aggregate verdict.

#### Scenario: Overlapping bindings and replica transition

- **WHEN** two bindings cover the same workloads while leadership changes
- **THEN** each binding retains its own counts without duplicate replica contributions
- **AND** any cross-binding total is labelled as check instances across bindings, not deduplicated workload coverage

### Requirement: Dashboard access and detail boundaries

Dashboards SHALL document that filters are navigation, not authorization. They SHALL contain no protected evidence or detailed workload, CVE, digest or run identifiers in metric labels or provisioned assets. Links SHALL target public runbooks or documented authorized retrieval workflows, without credentials or bypasses of evidence access controls.

#### Scenario: Administrator investigates a failed binding

- **WHEN** a dashboard shows failures for a binding
- **THEN** its help links explain how to retrieve detailed assessments through existing authorized interfaces
- **AND** the dashboard does not imply namespace isolation or expose evidence through an unauthenticated link

### Requirement: Dashboard compatibility and executable validation

Dashboard support SHALL name tested Grafana, sidecar and Grafana Operator versions. CI SHALL validate the shipped queries against representative metric fixtures, all delivery renders and actual import/provisioning against supported versions. Changes to dashboard content, delivery or dependencies SHALL trigger those checks. Documentation SHALL state unsupported panels and version limits.

#### Scenario: Query and installed acceptance

- **WHEN** a dashboard or delivery template changes
- **THEN** tests cover absent and stale evidence, known empty scope, mixed outcomes, replica transitions and binding recreation
- **AND** installed acceptance confirms datasource resolution, dashboard reconciliation and representative panel data for manual, sidecar and operator delivery
- **AND** default-disabled rendering works without Grafana CRDs

### Requirement: Current summaries identify their evidence basis

Monitoring SHALL identify for each binding whether its current view comes from
continuous observation or from the last assessment, and for the latter the
basis run's closure time. A last-assessment current view SHALL be unknown, with
no counts, unless its basis is usable. The latest closed view SHALL keep the
run's own counts and times. Series SHALL be bounded and keyed by binding object.

#### Scenario: A usable last-assessment basis

- **WHEN** a reporting-only binding's current status is based on a usable last assessment
- **THEN** the current view reports the run's counts, the oldest source evaluation time and the evidence expiry time
- **AND** a basis series identifies the view as based on the last assessment, with the basis run's closure time

#### Scenario: The basis expires, changes or is not usable

- **WHEN** the basis of a reporting-only binding's current view is expired, changed, not usable, unknown or absent
- **THEN** the current view is unknown and omits counts
- **AND** the latest closed view still reports the run's own summary

#### Scenario: A policy-engine binding

- **WHEN** a binding's current status is evaluated continuously
- **THEN** the basis series identifies continuous observation and the current view series keep their existing values

#### Scenario: A binding is recreated

- **WHEN** a binding is deleted and created again with the same name
- **THEN** its basis series start from the new object without values of the earlier object

#### Scenario: API counters require zero-valued fields

- **WHEN** a non-usable current basis contains mandatory zero-valued count fields
- **THEN** consumers treat those fields as unavailable rather than known zeroes
- **AND** Prometheus omits current check-count and completeness samples

#### Scenario: Bounded basis metadata

- **WHEN** basis metadata is exposed through metrics
- **THEN** identity and state labels use bounded vocabularies and binding names only
- **AND** run UIDs, run names and timestamps are not label values
