# continuous-assessments Specification

## Purpose

Keep assessment state current and produce scoped, traceable snapshots on a
binding's interval or an authorized request, with explicit evidence limitations.

## Requirements

### Requirement: Per-binding assessment configuration

Each ComplianceBinding SHALL support positive duration settings for interval,
maximum evidence age, collection timeout, and retention. Defaults SHALL be 24h,
2h, 5m, and 2160h respectively. Invalid, zero, negative, or overflowing durations
SHALL be rejected. Snapshot schedules SHALL use intervals rather than cron or
wall-clock expressions.

#### Scenario: Use defaults and override a cadence

- **WHEN** a binding omits assessment settings
- **THEN** the four defaults apply
- **AND** another binding can override its interval without changing the first binding

#### Scenario: Reject an invalid duration

- **WHEN** an administrator sets an invalid duration or cron expression
- **THEN** admission rejects the setting with a field-specific explanation

### Requirement: Reporting changes preserve enforcement identities

Changes only to assessment settings SHALL NOT replace engine policy instances,
alter workload enforcement, or invalidate otherwise valid exceptions. Status
SHALL observe the updated configuration while preserving the enforcement revision.
Changes to policy semantics SHALL still create distinct enforcement revisions,
including when previous policy settings are restored.

#### Scenario: Change reporting frequency and retention

- **WHEN** an administrator changes only interval or retention
- **THEN** the new reporting settings take effect without policy replacement or exception renewal
- **AND** observed configuration generation advances independently of enforcement revision

### Requirement: Continuous state and periodic snapshots

Relevant workload, namespace, policy, report, and exception changes SHALL trigger
assessment-state reconciliation independently of snapshot intervals. Freshness
expiry SHALL also invalidate current status without requiring an event. Status
SHALL distinguish current evidence state, historical snapshots, and policy-engine
readiness, and SHALL NOT infer a pass from zero targets.

#### Scenario: Evidence ages between daily snapshots

- **WHEN** the last usable observation exceeds a binding's maximum evidence age
- **THEN** current status identifies stale evidence before the next scheduled snapshot
- **AND** the previous immutable snapshot remains unchanged

### Requirement: Durable scheduling and bounded concurrency

Scheduled and on-demand runs SHALL share a limit of one active run per binding.
Runs SHALL have durable identities and lifecycle status. Retries or leader changes
SHALL NOT create duplicate snapshots for the same trigger. After missed intervals,
Konstapel SHALL create at most one catch-up assessment of current state and record
the gap rather than inventing historical evaluations.

#### Scenario: Restart after several missed intervals

- **WHEN** the controller resumes after missing three scheduled times
- **THEN** it records the missed interval range and schedules one current assessment
- **AND** it does not claim to have assessed each missed historical state

#### Scenario: A request arrives during an active run

- **WHEN** another scheduled or manual trigger targets the same binding
- **THEN** it remains pending or is explicitly coalesced according to its trigger type
- **AND** another binding can continue independently

### Requirement: Namespace-bounded on-demand requests

Application teams SHALL be able to create namespaced AssessmentRequest resources
under Kubernetes RBAC, referencing a binding that selects that namespace.
Platform operators SHALL be able to request full-binding runs. Namespace requests
SHALL assess only their namespace and SHALL NOT change binding settings, policy
enforcement, central exception eligibility, or the scheduled cadence.

#### Scenario: A team requests an assessment

- **WHEN** an authorized team requests a binding assessment in its selected namespace
- **THEN** the run and returned evidence are restricted to that namespace identity
- **AND** no platform approval queue is required

#### Scenario: A requested namespace is outside binding scope

- **WHEN** the binding does not select the request's namespace at execution
- **THEN** the request is rejected or terminated with an explicit scope reason
- **AND** no full-binding assessment is substituted

### Requirement: Snapshot scope and revision boundaries

Each run SHALL record its binding UID, configuration, enforcement revisions,
cluster identity, selected namespace UIDs, expected checks and resources, and
collection window. Inventory SHALL be derived independently of received reports.
Changes during collection SHALL remain visible and SHALL NOT silently broaden
scope, remove expected violations, or turn old resource state into current evidence.

#### Scenario: A workload changes during collection

- **WHEN** an expected workload is updated, removed, or replaced during the run
- **THEN** its original identity/state and the detected change are recorded
- **AND** unverifiable results remain incomplete rather than being dropped from the denominator

#### Scenario: A namespace joins while a run is active

- **WHEN** labels make a new namespace match after the run's scope was captured
- **THEN** current status reconciles the new membership and the snapshot records the scope change
- **AND** that namespace is not silently added to the frozen run scope

### Requirement: Freshness requires attributable evaluation

Usable evidence SHALL have a source evaluation time within maxEvidenceAge at
snapshot closure and attributable cluster, resource state, check, and policy
revision identities. Collection time or a recent report update SHALL NOT replace
evaluation time. Ambiguous correlation, missing timestamps, future timestamps,
or an unobserved state transition SHALL remain incomplete or unknown.

#### Scenario: A recent report describes an old workload state

- **WHEN** a report is collected recently but its evaluation cannot be linked to the expected workload state
- **THEN** it is retained as rejected or unresolved evidence and does not establish a current pass

#### Scenario: Restart loses observation continuity

- **WHEN** the collector cannot establish which state a historical result evaluated
- **THEN** it waits for attributable evidence within the collection deadline or marks the result incomplete
- **AND** relisting resources does not manufacture evaluation provenance

### Requirement: Bounded collection produces explicit incomplete snapshots

Each materialized run SHALL close collection by its configured timeout and
produce a snapshot for publication, including incomplete assessments. Missing, stale, malformed,
or unavailable evidence SHALL be explained. A run that cannot
produce valid OSCAL SHALL expose an export failure and diagnostic snapshot rather
than fabricated assessment output. Unavailable storage SHALL remain a publication
failure, never a successful published snapshot.

#### Scenario: Some observations never arrive

- **WHEN** collection reaches its deadline with missing evidence
- **THEN** the snapshot preserves available results and identifies missing observations
- **AND** it is eligible for publication with incomplete assessment status

#### Scenario: Export cannot produce a valid document

- **WHEN** input or conversion errors prevent valid OSCAL export
- **THEN** the run records that failure in a diagnostic snapshot
- **AND** it does not label invalid or absent OSCAL as a successful assessment export

#### Scenario: A run with a dispatched scan

- **WHEN** a run's scan is dispatched and ends, successfully or not
- **THEN** the run gets one collection timeout window from the end of the scan to collect and close, and it closes by its maximum deadline even when the controller was delayed

### Requirement: Completeness and results remain separate

Snapshots SHALL distinguish evidence completeness, individual check outcomes,
accepted-risk disposition, applicability, and publication state. Raw outcomes,
evaluation times, and available exception snapshots SHALL remain traceable.
Complete evidence with violations is not passing compliance; accepted risk,
out-of-scope subjects, and duplicate binding contributions SHALL NOT inflate
control or baseline satisfaction.

#### Scenario: A complete assessment contains a failure and an exception

- **WHEN** every expected check is attributable but results include failure and accepted risk
- **THEN** evidence completeness can be complete while outcomes retain those dispositions
- **AND** no full-control or Moderate-baseline satisfaction is inferred

### Requirement: Namespace packages preserve isolation and provenance

A namespace request's summary, raw-evidence extracts, diagnostics, OSCAL, and
packaged references SHALL contain only its authorized scope. Mixed-scope reports
SHALL NOT be copied wholesale into team packages. Extracts SHALL identify their
source and transformation; unresolvable scope SHALL prevent disclosure of the
affected content. Full-binding packages SHALL remain platform-scoped.

#### Scenario: A report includes another team's workload

- **WHEN** one source report contains results for two namespaces
- **THEN** a team package includes only safely attributable content for its namespace
- **AND** it preserves source-result traceability without exposing the sibling's evidence or diagnostics

### Requirement: Run recovery does not rewrite history

Run recovery SHALL resume the same frozen capture or explicitly record loss of
that capture. A new observation SHALL NOT replace an already closed snapshot.
Deleting a request or binding SHALL NOT delete retained published artifacts or
change their expiry. Binding or namespace recreation under the same name SHALL
NOT adopt prior request identities or grant access to prior evidence.

#### Scenario: Retry after publication response loss

- **WHEN** the publisher completed a snapshot but the controller did not receive confirmation
- **THEN** recovery reconciles the same run and publication identity
- **AND** it does not collect a different snapshot under the old identity

### Requirement: Status records source-evaluation and scheduling watermarks

Assessment status SHALL record the source evaluation time of the oldest
attributable observation in current evidence and in each closed run's summary,
never from collection, upload or report-update times. Binding schedule status
SHALL record the earliest scheduled time whose obligation has not yet been met
by a scheduled run that closed with an assessment export. Both fields SHALL be
additive and SHALL NOT change scheduling, enforcement or evidence semantics.

#### Scenario: Current evidence ages

- **WHEN** current evidence contains attributable observations evaluated at different times
- **THEN** status records the earliest of those source evaluation times
- **AND** the evidence expiry remains that time plus the evidence-age limit used at evaluation
- **AND** the field is absent when no observation is attributable, and is never taken from collection, upload or report-update times

#### Scenario: Which closures meet a scheduled obligation

- **WHEN** a diagnostic export, a lost capture, a deleted run, a manual run or a namespace request closes
- **THEN** none of them meets the outstanding scheduled obligation
- **AND** a later scheduled run that closes with an assessment export, complete or incomplete, meets every earlier obligation it caught up on, including missed times coalesced into it, while missed ranges remain recorded
- **AND** an interval change does not discard an outstanding obligation
- **AND** both fields are absent when they do not apply

#### Scenario: A scheduled run fails to export

- **WHEN** a scheduled run closes as a diagnostic or loses its capture
- **THEN** its scheduled time remains the earliest outstanding obligation
- **AND** the next scheduled run starts on the unchanged cadence

#### Scenario: A catch-up run closes with an incomplete assessment

- **WHEN** missed scheduled times were coalesced into one run that closes with an incomplete assessment export
- **THEN** no obligation up to that run's scheduled time remains outstanding
- **AND** the missed range stays recorded as not assessed

### Requirement: Bindings carry an optional scan authorization block

Each ComplianceBinding SHALL support an optional `spec.assessment.scan` block
with `mode` (`Enabled` or `Disabled`, required), `contract` as
`<name>/v<version>`, a `targets.namespaceSelector` intersected with the
binding's targets, `triggers`, `checks` and `limits`. An omitted block SHALL
mean scans are disabled, and existing bindings SHALL NOT scan after an
upgrade. `contract`, `targets` and `limits` SHALL be required when `mode` is
`Enabled`.

#### Scenario: Omit the scan block

- **WHEN** a binding has no `spec.assessment.scan`
- **THEN** its runs never scan and collect existing evidence as before

#### Scenario: Enable scans without a selector

- **WHEN** a binding sets `mode: Enabled` without a contract, selector or limits, or sets a bare contract name
- **THEN** admission rejects the binding with a field-specific explanation

### Requirement: Scan settings have bounded defaults

`triggers` SHALL be unique values from `Scheduled`, `Manual` and `Request`,
defaulting to `Scheduled`. `checks` SHALL be optional, with 1 to 64 unique
check names. `limits.timeout` SHALL default to 2h, be positive and at most
24h; `limits.minInterval` SHALL default to 24h and be at least 1h;
`limits.maxAttempts` SHALL default to 3 and be 1 to 5.

#### Scenario: Enable scans with defaults

- **WHEN** a compliance administrator enables scans with a contract, a namespace selector and empty limits
- **THEN** triggers default to `Scheduled`, timeout to 2h, minInterval to 24h and maxAttempts to 3

#### Scenario: Reject out-of-bounds settings

- **WHEN** a binding repeats a check, sets more than 64 checks, a timeout above 24h, a minInterval below 1h or maxAttempts outside 1 to 5
- **THEN** admission rejects the binding with a field-specific explanation

### Requirement: Scan blocks hold no execution configuration

The scan block SHALL NOT accept images, commands, arguments, environment,
credentials, role ARNs, service accounts, cloud accounts or regions, provider
parameters or free-form maps. Unknown fields SHALL be rejected under strict
field validation and SHALL never be stored or honored. AssessmentRequest SHALL
have no scan field.

#### Scenario: Reject execution configuration

- **WHEN** a binding's scan block carries an image, command, credential, service account, region or other unknown field
- **THEN** strict field validation rejects it and the stored binding never contains it

### Requirement: Only compliance administrators authorize scans

Only compliance administrators SHALL be able to set a binding's scan block.
Namespace users, assessment requesters, provider administrators and the
built-in namespace admin, edit and view roles SHALL NOT. Changes only to the
block SHALL NOT change enforcement revisions, engine policies or exception
eligibility.

#### Scenario: A non-compliance-administrator edits the scan block

- **WHEN** an assessment requester, provider administrator or user with the built-in namespace admin or edit role updates a binding's scan block
- **THEN** authorization denies the request

#### Scenario: Change only scan authorization

- **WHEN** an administrator changes only the scan block
- **THEN** the enforcement revision, engine policies and exceptions are unchanged

### Requirement: Runs freeze scan authorization once

When a run freezes its content, selection and inventory, Konstapel SHALL write
`status.scan` in the same step, exactly once: the authorization result and
reason, binding generation, trigger, contract, exact registration identity,
checks, limits, frozen namespace UIDs and workload identities as counts and a
digest, and the input digest. Later binding edits SHALL NOT change these
settings or widen the frozen scope.

#### Scenario: Freeze an authorized scan

- **WHEN** a scheduled run starts for a binding whose scan authorization applies
- **THEN** `status.scan` records the authorization, registration identity, contract version, checks, limits, frozen scope digest and input digest once

#### Scenario: An empty selector covers only binding targets

- **WHEN** the scan selector is `{}`
- **THEN** the frozen scan scope equals the binding's frozen target namespaces and nothing else

#### Scenario: The binding changes after freeze

- **WHEN** an administrator widens the scan selector or changes limits after a run froze
- **THEN** the run keeps its frozen settings and scope, and only later runs use the new settings

#### Scenario: Rewrite frozen scan settings

- **WHEN** any client tries to change a run's frozen scan settings
- **THEN** the API rejects the change

### Requirement: Authorized scans freeze their deadlines

When a run freezes an authorized scan, Konstapel SHALL also persist the
binding's collection timeout, the run's eligibility deadline and its maximum
deadline, once. Later binding edits SHALL NOT change them. A dispatched scan
closes collection one collection timeout after the scan ends, never after the
maximum deadline (start plus collection timeout plus scan timeout plus
collection timeout).

#### Scenario: The collection timeout changes during a scan

- **WHEN** an administrator changes the binding's `collectionTimeout` after a run froze an authorized scan
- **THEN** the run keeps its frozen collection timeout and deadlines, and only later runs use the new setting

### Requirement: Scan progress and reservations are controller-owned

Dispatch, operation, phase deadline, result and cancellation progress SHALL
be recorded in run status separately from the frozen settings, each deadline
written once. The binding status SHALL record the scan reservation that
enforces `minInterval` across runs and replicas, with its scan deadline, the
reserved scan's termination once it is established and the acknowledgement
the reservation relied on, each written once, and a `ScanReady` condition.
Only the controller SHALL write these fields.

#### Scenario: A user writes scan status

- **WHEN** any client other than the controller writes a run's scan status or a binding's scan reservation
- **THEN** the request is denied

### Requirement: Long scan runs keep one scan per binding

A run with a dispatched scan SHALL hold its binding's single active-run slot
until it closes, at the latest by its maximum deadline. Scheduled times that
pass meanwhile SHALL coalesce into one later run, whose scan SHALL wait for
`minInterval` and until the previous scan is known to have stopped or a
compliance administrator acknowledged it. Two scans of one binding SHALL NOT
run at once, and a long scan SHALL NOT cause a burst of catch-up scans.

#### Scenario: A scan outlasts the interval

- **WHEN** a binding's `interval` is shorter than its scan run, and several scheduled times pass while the run scans
- **THEN** no other run of the binding starts until it closes, one coalesced run follows, and its scan starts only when `minInterval` has passed and the previous scan's termination is confirmed or acknowledged

### Requirement: Only compliance administrators release an unconfirmed scan

A binding whose previous scan's termination is unconfirmed SHALL be released
only by `spec.assessment.scan.acknowledgedUnconfirmedScan`, which names that
scan's run UID and recorded operation identity exactly as the binding's
status reports them, and which only compliance administrators can write. It
SHALL release only the named scan, SHALL NOT confirm that the scan stopped
and SHALL NOT bypass `minInterval`.

#### Scenario: A non-compliance-administrator acknowledges a scan

- **WHEN** a requester, provider administrator, operator or a user of a built-in namespace role sets the acknowledgement
- **THEN** the request is denied
- **AND** AssessmentRequest, AssessmentRun and AssessmentProvider have no acknowledgement field

#### Scenario: The acknowledgement names another scan

- **WHEN** the acknowledgement names another run, omits a recorded operation identity or names another operation
- **THEN** the binding stays blocked
