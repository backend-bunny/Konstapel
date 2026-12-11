## ADDED Requirements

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
