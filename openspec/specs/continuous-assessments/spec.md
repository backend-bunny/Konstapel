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

### Requirement: Reporting-only current status derives from the last full-binding assessment

For a binding whose content selects a reporting-only provider, registered or
in-tree, current status SHALL use the latest closed full-binding run, subject to newer terminal-failure invalidation, of
the same binding object. Status SHALL identify it as based on the last
assessment, naming the run and its closure time. The latest closed run SHALL
stay an unchanged historical view. Bindings on the policy-engine path SHALL
keep continuous current evaluation unchanged.

#### Scenario: A reporting-only run closes complete

- **WHEN** a full-binding run of a reporting-only binding closes with an assessment export and its inputs still apply
- **THEN** current status reports that run's evidence and outcome counts and its oldest source evaluation time
- **AND** status identifies the current status as based on the last assessment, with the run reference and its closure time
- **AND** the run's own summary and the latest closed view are unchanged by the derivation

#### Scenario: No full-binding run has closed

- **WHEN** a reporting-only binding has no closed full-binding run, terminal failure or prior basis watermark
- **THEN** current status reports that no assessment exists and never reports a pass

#### Scenario: Registered and in-tree providers share the contract

- **WHEN** one binding selects a registered external provider and another selects an in-tree reporting provider
- **THEN** both derive current status through the same rules, states and fields

#### Scenario: A policy-engine binding

- **WHEN** a binding takes the policy-engine path
- **THEN** its current status is evaluated continuously as before, carries no last-assessment basis, and its values are unchanged by this requirement

### Requirement: Last-assessment current status applies only while its inputs apply

Each reporting-only run SHALL record at start, once, the applicability inputs it
froze: binding identity and assessment-relevant configuration, provider
contract identity, check and content revisions, and target inventory. Current
status SHALL be usable only while the binding's present inputs match. A
relevant change SHALL invalidate it until a newer full-binding run closes. When
applicability cannot be established, current status SHALL be unknown.

#### Scenario: Assessment-relevant configuration changes

- **WHEN** the binding's namespace selection, profile selection, check parameters or other assessment-relevant configuration changes after the run froze its inputs
- **THEN** current status reports the change and no longer reports the run's counts as current

#### Scenario: Configuration that does not affect the assessment changes

- **WHEN** only the schedule interval, collection timeout, retention or destination of the binding changes
- **THEN** current status stays usable

#### Scenario: Provider contract changes

- **WHEN** the selected provider identity differs from the frozen one, such as another registration UID, release digest or contract, payload or evaluator version
- **THEN** current status reports the change

#### Scenario: Content or check revision changes

- **WHEN** the selected bundle or a check revision differs from the frozen one
- **THEN** current status reports the change

#### Scenario: A workload is replaced or rolled out

- **WHEN** an inventoried workload is deleted and created again with another UID, a new workload enters the scope, or a workload's assessed state revision changes
- **THEN** current status reports the change

#### Scenario: The scope changes

- **WHEN** a namespace enters or leaves the binding's scope
- **THEN** current status reports the change

#### Scenario: Applicability cannot be established

- **WHEN** the basis run recorded no applicability inputs, the present inputs cannot be read, or the binding's selection no longer resolves a provider
- **THEN** current status is unknown and never reports the run's counts as current

#### Scenario: Only metadata changes

- **WHEN** only labels or annotations of the binding, its profile or the provider registration change
- **THEN** current status stays usable

#### Scenario: A spec edit changes the expected revision without changing its meaning

- **WHEN** a profile spec edit changes the expected check revision, such as a new policy order or an empty parameters object instead of none
- **THEN** current status reports the change
- **AND** reverting the edit does not make the earlier run usable again; only a new run that recorded the expected revision does

#### Scenario: A change is reverted

- **WHEN** the controller observed a relevant change and the inputs later return to the frozen values
- **THEN** current status stays invalidated until a newer full-binding run closes

#### Scenario: A newer run establishes evidence again

- **WHEN** a newer full-binding run closes with an assessment export after a change
- **THEN** current status derives from that run under these rules

### Requirement: Last-assessment evidence expires from recorded source evaluation times

Last-assessment current status SHALL expire when its oldest recorded attributable
source evaluation time exceeds the applicable evidence-age limit. Run closure,
publication, scraping, status writes and reconciliation SHALL NOT refresh that
age. Expiry SHALL change current status without an event or another run.

#### Scenario: Evidence expires without another run

- **WHEN** no run closes and the oldest recorded source evaluation time plus the applicable evidence-age limit passes
- **THEN** current status becomes expired at that time without a cluster event
- **AND** it never reports a pass after that time

#### Scenario: Later activity does not refresh age

- **WHEN** the basis run's package is published, a scrape reads the metrics, or the binding reconciles again before expiry
- **THEN** the expiry time stays the same

#### Scenario: The expiry time is queryable

- **WHEN** last-assessment current status has an attributable observation
- **THEN** status records the expiry time and the oldest source evaluation time, both from the run's recorded times

#### Scenario: No attributable observation

- **WHEN** the basis run has no attributable observation
- **THEN** current status has no evidence expiry and still never reports a pass

#### Scenario: The evidence-age limit changes

- **WHEN** the binding's evidence-age limit changes after the run froze its own
- **THEN** a shorter limit applies at once to the recorded source evaluation time, and a longer limit never extends the earliest expiry already established for that basis, including after restart

### Requirement: Newer non-usable assessments never fall back to older results

Current status SHALL follow the newest concluded full-binding run of the
binding object, using deterministic closure ordering and creation ordering for failures without closure. A newer run that closed as a diagnostic or a
lost capture, or that failed without closing, SHALL make current status
unknown. An incomplete assessment SHALL report its own incomplete counts.
Namespace request runs and runs still in progress SHALL NOT replace the basis.

#### Scenario: A newer run is incomplete

- **WHEN** an older run closed complete and a newer full-binding run closes with an incomplete assessment
- **THEN** current status reports the newer run's incomplete counts, never the older complete ones

#### Scenario: A newer run closes as a diagnostic or loses its capture

- **WHEN** an older run closed with passing evidence and a newer full-binding run closes as a diagnostic or a lost capture
- **THEN** current status is unknown, names the newer run, and never reports the older passes as current

#### Scenario: A newer run fails without closing

- **WHEN** a full-binding run started after the basis run closed and it ends failed without a closure
- **THEN** current status is unknown and names that run

#### Scenario: A namespace request closes

- **WHEN** a namespace request run closes after the basis run
- **THEN** current status keeps the full-binding basis unchanged

#### Scenario: A run is in progress

- **WHEN** a newer full-binding run has neither closed its assessment nor failed terminally
- **THEN** current status keeps the latest concluded basis until that run concludes

#### Scenario: The basis run is deleted

- **WHEN** the run recorded as the basis is deleted and only older runs remain
- **THEN** current status is unknown and never falls back to an older run

### Requirement: Last-assessment current status contacts no provider

Deriving last-assessment current status, checking its applicability and
expiring it SHALL read only Kubernetes objects and the controller's own
records. It SHALL NOT contact a provider endpoint, request or start a scan,
create an assessment run or request, or write outside Konstapel status.

#### Scenario: Current status is derived for a registered provider

- **WHEN** a registered provider's binding reconciles, changes applicability or expires
- **THEN** no call reaches the provider's source or evaluator endpoint and no scan, run or request is created

### Requirement: Last-assessment current status survives restarts and keeps binding identity

Current status, its basis state and its expiry timer SHALL be reconstructed after
a restart or leader change from durable records only. A binding deleted and
created again under the same name SHALL NOT use runs or status of the earlier
object.

#### Scenario: The controller restarts before expiry

- **WHEN** a new controller instance starts with a usable basis whose expiry has not passed
- **THEN** it reconstructs the durable basis and expiry, verifies applicability before showing usable counts, and schedules re-evaluation without extending expiry

#### Scenario: Expiry passes while the controller is down

- **WHEN** the expiry time passes while no controller runs
- **THEN** the first reconciliation after start reports the status as expired

#### Scenario: Invalidation is observed before a restart

- **WHEN** the controller recorded a relevant change and then restarts
- **THEN** current status stays invalidated after the restart

#### Scenario: A binding is recreated under the same name

- **WHEN** a binding is deleted and created again with the same name while runs of the earlier object remain
- **THEN** the new binding reports that no assessment exists until one of its own full-binding runs closes

### Requirement: Reporting applicability is checked periodically and preserves continuity

Reporting-only applicability SHALL be checked through watches and a periodic
recheck at most every five minutes during healthy controller operation. Lost
observation continuity SHALL produce unknown status until applicability can be
safely established. A digest match alone SHALL NOT prove no transient change
occurred during downtime. No recheck SHALL initiate collection or scans.

#### Scenario: An event is missed

- **WHEN** a relevant current input changes but its watch event is missed
- **THEN** the periodic recheck detects the changed input within five minutes under healthy operation
- **AND** no provider is contacted

#### Scenario: Observation continuity is lost

- **WHEN** a restart or watch gap prevents establishing that the old basis still applies
- **THEN** current status stays unknown until new evidence or a proven continuity mechanism establishes applicability
- **AND** returning input values alone do not prove that no intervening change occurred

### Requirement: Unreadable present inputs end continuity until a later run

A time window in which the controller cannot read a reporting-only binding's
present inputs SHALL be recorded durably in the binding's status. Only a
full-binding run that started after the inputs could be read again SHALL make
current status usable again, under the usual rules.

#### Scenario: Present inputs cannot be read for a time

- **WHEN** the controller cannot read a binding's present inputs for a time and then reads them again with the frozen values
- **THEN** current status stays unknown, also after a controller restart, until a full-binding run that started after the inputs could be read again concludes under the usual rules
- **AND** a run that started before or during that time never makes current status usable

### Requirement: Reporting freshness requires proven source times

Current attributable outcomes SHALL require source evaluation times whose
meaning is established by the provider contract and sufficient durable metadata
to apply the frozen evidence-age limit. Unproven report times SHALL NOT become
proven through closure or publication. Pre-upgrade runs lacking required inputs
SHALL remain historical and yield unknown current status.

#### Scenario: A report records only an upper bound

- **WHEN** a Trivy report supplies processedAt but no proven scan evaluation time
- **THEN** current status does not report its findings as fresh pass or fail outcomes
- **AND** historical reported findings and provenance limitations remain unchanged

#### Scenario: A usable basis has no attributable evidence

- **WHEN** the basis run still applies but none of its expected observations is attributable
- **THEN** status, metrics and the policy preview report the evidence as incomplete, with no pass, no fail and no expiry
- **AND** none of them presents the zero pass and fail counts as a clean assessment

### Requirement: Current projection preserves scan validity and publication independence

Current projection SHALL honor scan authorization revocation and changes that
invalidate scan-derived contributions under the existing scan contract.
Publication failure alone SHALL NOT invalidate a durable valid assessment
summary. Missing summaries and lost captures SHALL NOT become usable through
publication status.

#### Scenario: Scan contribution is revoked

- **WHEN** revocation or scope narrowing invalidates a scan-derived contribution
- **THEN** the current view cannot restore it by ignoring scan configuration or matching an older digest

#### Scenario: A valid assessment fails publication

- **WHEN** applicable fresh evidence has a durable valid summary but package publication fails
- **THEN** assessment results remain available and publication failure is reported separately

#### Scenario: A failed basis without closure is deleted

- **WHEN** a terminal failure superseded current status and is then deleted before a restart
- **THEN** the durable supersession watermark prevents fallback to older passing runs
