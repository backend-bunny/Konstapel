## ADDED Requirements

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
