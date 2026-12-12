# external-assessment-providers Specification

## Purpose
Allow independently deployed assessment providers to supply bounded evidence and
optional scan execution through an authenticated, versioned contract.

## Requirements

### Requirement: Administrators register external providers

Konstapel SHALL select external providers only through administrator-owned
AssessmentProvider registrations. Registration SHALL bind its source and
evaluator endpoints, expected provider identity, compatible contracts, and
permitted capabilities. Bundles
SHALL NOT install providers, grant permissions, or choose arbitrary endpoints.
Built-in identities SHALL NOT be silently shadowed.

#### Scenario: Content names an unregistered provider

- **WHEN** a bundle requires an unknown external provider
- **THEN** resolution fails explicitly without downloading or executing code

#### Scenario: A namespace team edits provider registration

- **WHEN** a caller with only namespace assessment rights creates or changes registration
- **THEN** authorization denies the request

### Requirement: Provider communication authenticates both parties

Requests and responses SHALL use authenticated encrypted transport with explicit
peer identity checks. Invalid identity, unavailable trust, incompatible protocol,
or capability mismatch SHALL prevent execution. Provider availability SHALL be
reported separately from findings; failure SHALL NOT block unrelated providers.

#### Scenario: An endpoint impersonates the registered provider

- **WHEN** a service presents an untrusted certificate or wrong provider identity
- **THEN** Konstapel sends no assessment payload and records the availability failure

### Requirement: Providers are independently installed OCI workloads

External providers SHALL run in separate pods installed and upgraded by platform
operators. Reference distributions SHALL include Helm charts and signed,
digest-pinned OCI images with SBOMs and provenance. Installation instructions
SHALL verify artifact identity and publisher before use. Konstapel SHALL NOT
install workloads or extract executable plugins from OCI bundles.

#### Scenario: Upgrade a provider independently

- **WHEN** an operator upgrades a provider to an approved compatible image
- **THEN** new work can use it without rebuilding Konstapel
- **AND** incompatible existing work is not silently reinterpreted

### Requirement: Source authority stays with the provider

Providers SHALL use dedicated identities and explicitly approved targets.
Assessment input SHALL NOT choose arbitrary credentials, service accounts,
commands, or execution images. Konstapel SHALL authorize scope before dispatch
and validate returned attribution. Provider authority SHALL NOT grant namespace
users access to cloud-wide or sibling evidence.

#### Scenario: A result exceeds the authorized scope

- **WHEN** returned evidence includes subjects outside the request's scope
- **THEN** those subjects are rejected or safely projected before any disclosure
- **AND** unknown scope cannot establish a pass or expose raw findings

### Requirement: Collection is attributed against a host-frozen inventory

Konstapel SHALL send each collection a host-derived inventory, frozen before
dispatch: the scope's namespace identities and its workload instances, each
with a stable UID, the host revision of the state checks read, and the checks
expected for it. It SHALL project only those fields to the provider. The
expected subject-check pairs SHALL be the collection's denominator. Cloud
accounts and other non-Kubernetes targets SHALL require a separate target
contract.

#### Scenario: Evidence names a subject outside the inventory

- **WHEN** a result attributes evidence to a subject or check the frozen inventory does not expect
- **THEN** that item is withheld with a diagnostic, even when it also names in-scope subjects
- **AND** it never counts as evidence for any subject

#### Scenario: An expected subject has no evidence

- **WHEN** a result omits an expected subject or check
- **THEN** the expectation is recorded as missing and is never a pass

#### Scenario: The inventory exceeds the negotiated bounds

- **WHEN** the frozen inventory is larger than the host's or the provider's bounds
- **THEN** nothing is dispatched and the collection is explicitly incomplete, never truncated

### Requirement: Reports never define their own denominator

Returned evidence SHALL NOT define, narrow or replace the frozen expectations.
Provider-discovered subjects SHALL supplement an inventory workload only when
the inventory allows it and only under that workload, and SHALL NOT make a
frozen expectation complete or passing.

#### Scenario: A provider discovers parts of a workload

- **WHEN** a result reports containers of an inventory workload as supplements
- **THEN** they are accepted only if the inventory allows supplements, and only under that workload
- **AND** the workload's frozen expectations still need evidence attributed to the workload itself

#### Scenario: A supplement names no inventory workload

- **WHEN** a supplement's parent is not a frozen workload subject, or the inventory allows no supplements
- **THEN** the supplement and the evidence attributed to it are diagnostics, not evidence

### Requirement: Results carry a host-readable attribution envelope

A collection result SHALL be a protocol-defined document that attributes each
evidence item to inventory subjects and checks, with its source time. Only
source-specific details SHALL be opaque. Konstapel SHALL validate the document
and its attribution before it uses any evidence. A malformed, oversized,
digest-mismatched, expired or interrupted result, or one not read before the
deadline, SHALL become an explicit incomplete collection with a bounded
limitation and no evidence.

#### Scenario: The result is malformed

- **WHEN** the staged document has an unknown field, an invalid time or a duplicate item, or exceeds its bounds
- **THEN** no evidence is used and the collection records one bounded limitation

#### Scenario: The deadline passes during transfer

- **WHEN** the collection deadline ends before the result is read and verified
- **THEN** the collection is explicitly incomplete and partial bytes are never evidence

### Requirement: Protocol additions are negotiated, never silently ignored

A wire contract change that older peers would ignore SHALL be a new protocol
revision that both peers must speak. Konstapel and the authoring kit SHALL
reject a peer of another revision explicitly, in both directions, before any
assessment payload is sent.

#### Scenario: A revision 1 provider is registered

- **WHEN** the endpoint serves only protocol revision 1
- **THEN** Konstapel reports the registration incompatible and sends no collection

#### Scenario: A revision 1 host calls a revision 2 provider

- **WHEN** a request carries protocol revision 1
- **THEN** the provider rejects it as an unsupported protocol version before any handler runs

### Requirement: Captures record the frozen registration identity

A capture of a registered provider SHALL record the registration name, UID and
configuration revision, the release digest, the protocol and its revision, and
the provider contract, payload and evaluator versions. A reader without
registered-provider support SHALL reject such a capture, and a registered
provider's capture without that identity SHALL be rejected.

#### Scenario: A built-in reader reads a registered capture

- **WHEN** a reader that knows only built-in providers reads a capture carrying a registration identity
- **THEN** it rejects the capture explicitly instead of reading it as a built-in capture

#### Scenario: The capture names another registration

- **WHEN** a capture frozen to one registration UID, revision or release is read for another
- **THEN** it is rejected explicitly

### Requirement: Evaluation uses a separately authenticated evaluator endpoint

A registration that allows evaluation SHALL name an evaluator endpoint with its
own Service, server name and trust, distinct from the source endpoint.
Konstapel SHALL send evaluation only to that endpoint, and collection, scans
and result transfer only to the source endpoint, authenticating each
separately. The reference evaluator SHALL hold no source credentials and have
no source network access.

#### Scenario: Register evaluation without an evaluator endpoint

- **WHEN** a registration allows Evaluate without an evaluator endpoint, or reuses the source endpoint's Service or server name
- **THEN** the API rejects it

#### Scenario: The evaluator endpoint is unavailable

- **WHEN** the source endpoint is healthy but the evaluator endpoint fails authentication
- **THEN** the registration is not Ready, and no evaluation is sent to the source endpoint

### Requirement: Fresh evidence requests are optional and explicit

Scan initiation SHALL require a registration that allows Scan, whose endpoint
describes it, and a ComplianceBinding scan block that authorizes the run.
Collection and evaluation SHALL NOT initiate scans. Providers SHALL own scanner execution; Konstapel SHALL own
scheduling, scope, deadlines and evidence lifecycle. A scan that is authorized
but cannot be honored SHALL be refused explicitly, the run SHALL collect
existing evidence only, and enforcement SHALL NOT change.

#### Scenario: Collect reports from a reporting provider

- **WHEN** a run uses an existing-evidence provider without scan capability
- **THEN** collection reads existing evidence without creating a scanner Job

#### Scenario: The registration does not allow Scan

- **WHEN** the binding authorizes scans but the selected registration lacks Scan, is not Ready or has new requests disabled
- **THEN** the run records `Refused` with the reason, collects and assesses existing evidence without a limitation, and enforcement is unchanged
- **AND** its package records the scan not performed with that reason
- **AND** the binding reports `ScanReady=False`

### Requirement: Only the binding gates scan dispatch

The host SHALL NOT have a controller setting that turns scan dispatch on or
off (owner decision 2026-12-08, task 4.3.a). A binding's `Enabled` scan block
SHALL be the only authorization, and a binding without a block, or with mode
`Disabled`, SHALL NOT scan.

#### Scenario: A binding authorizes a scan

- **WHEN** a binding enables scans for its contract and the controller runs with its default configuration
- **THEN** the run's scan is dispatched after the authorization re-check and the reservation, with no further setting

#### Scenario: A binding does not authorize scans

- **WHEN** a binding has no scan block, or its block has mode `Disabled`, and a scheduled, manual or request run freezes against a Ready registration that allows Scan
- **THEN** the run stages no scan input, takes no reservation and sends no Start, and it assesses existing evidence as a run without scans does

### Requirement: Records of earlier gate-off builds stay readable

Run status, cancellation causes, binding conditions and packages that earlier
builds wrote with the reason `DispatchUnavailable` SHALL stay valid and
readable, and a scan recorded not performed SHALL NOT be dispatched later.

#### Scenario: A run frozen by an earlier gate-off build

- **WHEN** a controller continues a run whose scan an earlier build recorded not performed (`DispatchUnavailable`), or whose operation it stopped following with a cancellation caused by `DispatchUnavailable`
- **THEN** no Start is sent for that run, its cancellation advances to a confirmed or unconfirmed termination, and its package records the recorded reason

### Requirement: The removed dispatch flag does not break upgrades

For one release, the controller SHALL accept the removed
`--experimental-scan-dispatch` flag, ignore it and log a deprecation warning,
so a Deployment that still passes it starts. It SHALL refuse
`--experimental-scan-dispatch=false` at startup with an error that names
how to keep scans off, because ignoring it would start scans its operator
turned off.

#### Scenario: A Deployment still passes the flag

- **WHEN** the controller starts with `--experimental-scan-dispatch`
- **THEN** every replica becomes Ready, logs the deprecation warning and dispatches only binding-authorized scans

#### Scenario: A Deployment passes the flag as false

- **WHEN** the controller starts with `--experimental-scan-dispatch=false`
- **THEN** it exits with an error that tells the operator to remove the flag and to disable scans in the bindings or registrations

### Requirement: Started scans are never reported completed

A started scan whose result is not retrieved SHALL NOT be reported as
completed, and collecting earlier evidence after Start SHALL NOT be
presented as the scan's result. Waiting for eligibility SHALL be bounded by
the run's original collection deadline, and dispatch, retries, polling and
result retrieval by the scan deadline, which none of them SHALL extend.

#### Scenario: A dispatched scan whose result is not retrieved

- **WHEN** Start returns an operation and the scan ends without a retrieved result
- **THEN** the scan is reported started, not completed, and the run assesses the existing evidence it collects

### Requirement: Packages record scan dispositions informationally

A package of a run whose binding has a scan block SHALL record an
informational, versioned disposition: whether the scan was requested,
started, completed or not performed, with a stable reason and, when
available, the reservation's timing and the operation identity. Built-in
and registered provider packages SHALL use the same semantics, and a
built-in package SHALL NOT imply a scan its provider does not support.

#### Scenario: A started scan

- **WHEN** Start returned an operation whose result the host does not read
- **THEN** the package records the scan started with its operation identity and timing, never completed

#### Scenario: A built-in binding with a scan block

- **WHEN** a Kyverno binding carries an enabled scan block
- **THEN** its package records the scan not performed with the refusal reason, and its evidence and outcomes equal those of the same binding without the block

### Requirement: Scan dispositions never change the assessment

The disposition SHALL NOT change evidence completeness, outcomes or the
package kind. A scan that was not performed SHALL NOT make otherwise
attributable, fresh evidence incomplete, and the disposition SHALL NOT
conceal missing or stale evidence. Namespace packages SHALL NOT carry the
provider's operation identity.

#### Scenario: A scan that was not performed

- **WHEN** a run's scan is not performed and its existing evidence is attributable and fresh
- **THEN** the evidence is complete, and the package records the scan not performed beside the evidence summary

#### Scenario: A request run's package

- **WHEN** a request run's scan was started
- **THEN** its namespace package records the scan started with its timing and without the operation identity

### Requirement: Scan dispositions are read compatibly

Readers that predate the disposition SHALL read a package that carries one
with an unchanged meaning. Readers that know the disposition SHALL refuse a
version, member or disposition they do not know.

#### Scenario: An earlier reader

- **WHEN** a reader that predates the disposition reads a package that carries one
- **THEN** it verifies, reads and replays the package with the same evidence, outcomes and kind as without it

#### Scenario: An unknown disposition version

- **WHEN** a package carries a disposition version this reader does not know
- **THEN** storage validation refuses the package

### Requirement: Only the binding authorizes scans

Only a ComplianceBinding's `spec.assessment.scan` block, which only compliance
administrators can write, SHALL authorize scans. An omitted or `Disabled`
block SHALL mean no scan. AssessmentRequest, AssessmentRun spec, bundle or
profile content and the registration SHALL NOT enable, broaden or
parameterize a scan. Triggers SHALL default to `Scheduled`; manual and request
runs SHALL scan only when the binding lists `Manual` or `Request`.

#### Scenario: The binding authorizes a scan

- **WHEN** a binding enables scans for its contract and a scheduled run freezes against a Ready registration that allows Scan
- **THEN** the provider executes only the run's frozen target and check configuration

#### Scenario: A request cannot enable a scan

- **WHEN** a namespace user submits an AssessmentRequest carrying a scan field, or the binding does not list `Request`
- **THEN** the field is rejected or never stored, and the request run collects existing evidence only

### Requirement: Scans pin the exact registration and contract

The binding's contract pin (`<name>/v<version>`) SHALL NOT be a pin by name
alone. At freeze Konstapel SHALL resolve it to the exact registration identity
(name, UID, configuration revision, release digest, protocol revision) and
contract version and freeze both with the run. It SHALL refuse the scan when
the binding's frozen content selects another contract or version, or when no
Ready, compatible registration allows Scan with new requests enabled.

#### Scenario: The contract pin does not match the content

- **WHEN** the binding's pin names another contract or contract version than its frozen content selects
- **THEN** the scan is refused `ContractMismatch` and no scan starts on any provider

#### Scenario: A registration is replaced after freeze

- **WHEN** the registration's UID or revision changes after the run froze it
- **THEN** no Start is sent under the new identity

### Requirement: Scan scope is frozen within the binding's targets

The authorized scan scope SHALL be the binding's targets intersected with the
scan namespace selector, where an explicit empty selector means every
namespace within the targets; a request run SHALL be further limited to its
namespace. Konstapel SHALL freeze the resolved namespace UIDs and the
applicable workload identities, not only the selector. Namespace or workload
authorization SHALL NOT imply any cloud account, region or other
non-Kubernetes scope.

#### Scenario: A namespace outside the approved targets

- **WHEN** a request run's namespace is selected by the binding but not by its scan selector
- **THEN** the run records the scan as not authorized and collects existing evidence only

#### Scenario: Namespace selection never implies cloud scope

- **WHEN** a binding authorizes scans of its namespaces
- **THEN** the scan input carries no cloud account, region or ARN, and no cloud scan is authorized by it

### Requirement: Scan checks are a validated subset

Omitted checks SHALL mean every scan-capable check the binding's frozen
content selects for the pinned contract. An explicit check list SHALL be a
subset of those checks; an unknown or unauthorized check SHALL refuse the
scan, never be dropped silently.

#### Scenario: An explicit check is not authorized

- **WHEN** the binding lists a check its content does not select for that contract or that is not scan-capable
- **THEN** the scan is refused `UnknownCheck` and no subset scan is started

### Requirement: Dispatch re-checks authorization

Freezing SHALL NOT bypass later revocation or provider disablement. Before
every Start, Konstapel SHALL re-check that the binding still authorizes the
frozen trigger, contract and every frozen subject-check pair, and that the
frozen registration is still Ready, allows Scan and accepts new requests.
Otherwise it SHALL send no Start.

#### Scenario: Authorization is revoked before dispatch

- **WHEN** an administrator disables the binding's scan or the provider's new requests after the run froze but before Start
- **THEN** no Start is sent and the run records `ScanRevoked` without an operation

### Requirement: Minimum scan interval holds across runs and replicas

`minInterval` SHALL be enforced between scan starts of a binding across runs,
triggers and controller replicas through a durable reservation on the
binding, recorded with optimistic concurrency before the provider is
contacted for the first Start, and measured between persisted reservations on
the controller's wall clock for every trigger. A reservation SHALL count even
when the scan later fails, times out or is revoked, and retries SHALL reuse it.

#### Scenario: Two replicas race for one binding

- **WHEN** two controller replicas try to start scans for the same binding within `minInterval`
- **THEN** exactly one reservation succeeds and the other run records `MinIntervalNotElapsed` and collects existing evidence only

#### Scenario: Requests cannot raise scan frequency

- **WHEN** a request run, a manual run or a revoke-and-reenable arrives within `minInterval` of the previous scan reservation
- **THEN** no scan starts within `minInterval` of it

### Requirement: Scans of a binding never overlap

A new reservation SHALL also wait until the previous reservation's scan is
known to have stopped at the provider: no Start was sent, the provider
reported a terminal state for the operation while the run followed it, or
its cancellation was confirmed. A previous scan's deadline passing SHALL NOT
establish that it stopped. While its termination is unconfirmed, the binding
SHALL start no further scan, across restarts and replicas, until a
compliance administrator acknowledges exactly that scan.

#### Scenario: The previous scan may still run

- **WHEN** the previous scan's cancellation is unconfirmed and both its deadline and `minInterval` have passed
- **THEN** the next run sends no Start, records its scan not performed (`PreviousScanUnterminated`) and assesses existing evidence
- **AND** the binding reports `ScanReady=False` (`PreviousScanUnterminated`), also after a controller restart and on every replica

#### Scenario: The provider confirms termination

- **WHEN** the provider reported a terminal state for the previous operation, or confirmed its cancellation, and `minInterval` has passed
- **THEN** the next scan of the binding may start, also before the previous scan's deadline

#### Scenario: The previous cancellation is in progress

- **WHEN** the previous scan's cancellation is still requested when the next run would reserve
- **THEN** the next run's scan waits within its eligibility deadline and starts once the cancellation is confirmed

#### Scenario: A refused Start

- **WHEN** the provider refused the previous scan's Start and no operation identity was recorded
- **THEN** its termination is unconfirmed, because an earlier Start whose answer was lost may have created an operation

#### Scenario: An administrator acknowledges the unconfirmed scan

- **WHEN** a compliance administrator names the previous scan's run and recorded operation identity in the binding's acknowledgement
- **THEN** the next scan may start after `minInterval`, and the reservation and that run record the acknowledgement they relied on
- **AND** the previous run's cancellation stays unconfirmed, and a later unconfirmed scan blocks the binding again although the old acknowledgement remains

### Requirement: Polling and cancellation budgets survive restarts

Konstapel SHALL send Get for a running operation at most every 15 seconds,
within the scan deadline, and at most 5 Cancel or Get exchanges for one
cancellation, at least 10 seconds apart. Both budgets SHALL be held in run
status: each cancellation exchange SHALL be recorded before it is sent, and
controller restarts, leader changes and a stop between sending an exchange
and recording its answer SHALL NOT reset or exceed either budget or extend
a phase deadline.

#### Scenario: The controller restarts during cancellation

- **WHEN** the controller stops after sending the third Cancel and before recording its answer
- **THEN** its successor sends the next exchange no sooner than 10 seconds after the recorded one, and at most 5 exchanges are sent in all

### Requirement: Early scans wait within the run's deadline

An authorized run whose scan is not yet eligible under `minInterval` SHALL
wait, pending with the time its scan becomes eligible, within its existing
collection deadline, which waiting SHALL NOT extend; rate limiting SHALL NOT
mark the scan unauthorized. When the deadline comes first, the run SHALL
report the scan not performed due to the interval limit and SHALL assess
existing evidence under the normal freshness rules. Delayed scheduled runs
SHALL NOT produce a burst of catch-up scans.

#### Scenario: Daily scheduling jitter

- **WHEN** a scheduled run starts a few seconds earlier after its due time than the previous scan's run did, with `interval` and `minInterval` both 24h
- **THEN** its scan is pending with `nextEligibleAt`, its authorization is unchanged, and it is dispatched at that time within the run's collection deadline

#### Scenario: The run's deadline comes first

- **WHEN** a run's scan becomes eligible only after the run's collection deadline
- **THEN** the scan is recorded as not performed due to the interval limit, no Start is sent, and the run assesses existing evidence under the normal freshness rules without a limitation

#### Scenario: A long delay

- **WHEN** the controller misses several scheduled times
- **THEN** one coalesced run scans once, and a run within `minInterval` of that reservation does not scan

### Requirement: Scan timeout is a total budget and retries are bounded

`timeout` SHALL be the total budget of the scan operation, including every
attempt and retry, fixed as a deadline at reservation and separate from the
collection timeout. Dispatch, Start retries, the provider's execution,
polling and result retrieval SHALL share it; retries, restarts and leader
changes SHALL NOT reset it. Retries SHALL use the same ScanKey, input and
deadline, SHALL NOT take a new reservation and SHALL NOT exceed the frozen
`maxAttempts`. A run SHALL have at most one ScanKey.

#### Scenario: Retries exhaust the budget

- **WHEN** start responses are lost and attempts retry until the frozen deadline
- **THEN** every retry carries the same key, input and deadline, no second reservation or operation is created, and at the deadline the scan is cancelled as `ScanTimedOut`

#### Scenario: The provider exceeds the attempt bound

- **WHEN** an operation reports more attempts than the frozen `maxAttempts`
- **THEN** Konstapel treats it as a protocol violation and cancels the operation

#### Scenario: The result is not retrieved by the deadline

- **WHEN** the provider reports success but the result transfer has not completed and been verified by the scan deadline
- **THEN** the scan ends `ScanTimedOut` at the deadline, the result is neither assessed nor acknowledged, and the run collects existing evidence in its collection window

### Requirement: Scan runs follow phased deadlines

An authorized scan SHALL wait for eligibility at most until the run's start
plus its frozen `collectionTimeout`. The persisted reservation SHALL start
the scan deadline. After the scan's terminal disposition the run SHALL get
one `collectionTimeout` window to collect and freeze its inputs, never after
its maximum deadline (start plus twice `collectionTimeout` plus `timeout`).
A run that never dispatches SHALL keep its original collection deadline.

#### Scenario: Phase boundaries

- **WHEN** a run reserves its scan within its eligibility deadline and the scan ends
- **THEN** its scan deadline is the reservation plus `timeout`, and its collection deadline is the scan's end plus `collectionTimeout`, never after the maximum deadline

### Requirement: Phase deadlines are persisted once and never extended

The eligibility and maximum deadlines SHALL be persisted at the freeze, and
each later phase deadline once when the run enters the phase, capped by the
maximum deadline. Reconciliation delays SHALL NOT extend a deadline, and a
timeout transition SHALL use its deadline as the phase-end time.

#### Scenario: Delayed reconciliation

- **WHEN** the controller observes a timed-out scan well after its scan deadline
- **THEN** the scan phase ends at the scan deadline and the collection deadline is that deadline plus `collectionTimeout`, not the time of observation plus `collectionTimeout`

#### Scenario: Controller restart

- **WHEN** a controller restarts or another replica takes over during the scan phase
- **THEN** it continues the recorded operation with the persisted deadlines, and no deadline, reservation or attempt bound is reset

#### Scenario: A run that never dispatches

- **WHEN** a run's scan is not performed, refused, or revoked before its reservation
- **THEN** the run collects existing evidence by its original collection deadline and gets no second window

#### Scenario: Binding settings change during a scan

- **WHEN** an administrator changes the binding's `collectionTimeout` or scan `timeout` after a run froze its scan
- **THEN** the run keeps its persisted deadlines

### Requirement: A scan completes only when its result is captured

A scan SHALL be reported completed only when its result was retrieved,
verified and durably captured in the run's published package and assessed;
a provider's report of success alone SHALL NOT complete it. A retrieved
result SHALL be the run's collection result, attributed against the run's
frozen inventory. After any other end of the scan, the run SHALL collect
existing evidence and assess it under the normal freshness rules, and SHALL
NOT attribute it to the scan.

#### Scenario: A completed scan

- **WHEN** the provider reports success and the host retrieves and verifies the result within the scan deadline
- **THEN** the run captures, evaluates and publishes that result, its package records the scan `Completed`, and the result is acknowledged after publication

#### Scenario: A scan fails at the provider

- **WHEN** the operation ends failed, uncertain or cancelled by the provider, or its result is lost or fails verification
- **THEN** the run collects existing evidence in its collection window and its package records the scan started with that reason, never completed

### Requirement: Scan input is canonical and digest-bound

`StartRequest.input` SHALL be the RFC 8785 canonical JSON serialization, in
UTF-8, of a host-defined scan input version 1 with no free-form member.
`inputDigest` SHALL be `sha256:` and the lowercase hex SHA-256 of exactly
those bytes, and SHALL be the ScanKey's input digest. Providers SHALL reject
unknown members and other input versions. An input exceeding host or
negotiated bounds SHALL refuse the scan, never be truncated.

#### Scenario: Equal frozen inputs produce equal digests

- **WHEN** the same frozen scan input is serialized by two controller builds or after a restart with its staging
- **THEN** the bytes and `inputDigest` are identical

### Requirement: The input digest covers the frozen scan exactly

Scan input version 1 SHALL contain exactly: `version`; `provider` (contract
name and version); `content` (sorted unique manifest digests of the frozen
content bundles contributing scan checks); `checks` (sorted unique names);
`cluster`; `subjects` (frozen namespace and workload subjects sorted by UID,
each with UID, namespace UID, resource, name, state revision and sorted
checks); and `limits` (`maxAttempts`, `timeoutSeconds`).

#### Scenario: A changed workload revision changes the digest

- **WHEN** two runs freeze the same configuration but a workload's state revision differs
- **THEN** their inputs and digests differ

### Requirement: Namespace subjects carry the scan scope

Every frozen namespace SHALL be a namespace subject of the scan input whose
checks are the namespace-level checks expected for it, possibly none. Every
other subject SHALL expect at least one of the input's checks and SHALL be
in a namespace subject's namespace. Providers SHALL reject any other input.

#### Scenario: A workload-only scan

- **WHEN** a scan's checks all expect workload evidence
- **THEN** each frozen namespace is a namespace subject with no checks, it is part of the Start scope and the digest, and every workload subject expects at least one check

### Requirement: The input digest excludes only key and transport members

The input digest SHALL NOT cover the request header, the ScanKey's run and
registration members, the payload version, the deadline or the Start scope.
Every Start for a key SHALL carry the frozen deadline. The Start scope SHALL
equal the input's namespace subjects, and a provider SHALL reject a Start
whose scope differs from them.

#### Scenario: The scope disagrees with the input

- **WHEN** a Start's scope names a namespace that is not a namespace subject of its input
- **THEN** the provider rejects the request as invalid

### Requirement: Scans carry no provider parameters in v1

The scan block and scan input SHALL carry no provider-specific parameters,
images, commands, arguments, environment, credentials, role ARNs, service
accounts, cloud accounts or regions. Unknown fields SHALL be rejected under
strict field validation and never stored or honored. Provider operational
settings SHALL come from the provider's administrator-managed deployment
configuration.

#### Scenario: An administrator adds a scanner flag

- **WHEN** a binding's scan block carries an unknown field such as an image, region or scanner flag
- **THEN** strict field validation rejects it and no stored object or scan input contains it

### Requirement: Scan outcomes come from versioned content

Outcome-determining settings such as severity thresholds SHALL come from
versioned assessment or check content frozen with the run for replay, never
from hidden scanner flags. Anything that changes scan scope SHALL stay within
the binding's explicit authorization. Future scan parameters SHALL require a
separately reviewed typed and bounded schema, and cloud targets their own
scope contract.

#### Scenario: A provider needs a severity threshold

- **WHEN** a scan's outcome depends on a severity threshold
- **THEN** the threshold comes from the run's frozen check content and is replayed with it

### Requirement: A scan narrower than the run is an explicit limitation

Until narrow-scan evidence exists, a run whose retrieved scan covers only
part of its frozen inventory SHALL keep the inventory as its denominator,
SHALL leave the expectations outside the scan missing, and SHALL name this
limitation with the stable code `ScanScopeNarrower` in run status and in
its package. It SHALL NOT read and acknowledge a scan result without
assessing it.

#### Scenario: The scan selector selects fewer namespaces than the targets

- **WHEN** a scan of one of two target namespaces succeeds and its result is retrieved
- **THEN** the run's other namespace has no evidence, the run is incomplete, and its evidence message and package name `ScanScopeNarrower`
- **AND** the package records the scan completed with the reason `ScanScopeNarrower`

### Requirement: Revocation and narrowing cancel in-flight scans

Konstapel SHALL cancel an in-flight scan when its binding authorization is
disabled or removed, its contract pin or frozen trigger is removed, its
provider is disabled, loses Scan or is removed, or the binding's effective
authorized scope, not its selector text, no longer covers a frozen
subject-check pair. Unrelated edits, limit changes, expansion and deleted
subjects SHALL NOT cancel and SHALL NOT widen the frozen scope.

#### Scenario: Scan authorization is disabled during a scan

- **WHEN** an administrator sets the binding's scan mode to Disabled while its operation runs
- **THEN** `ScanRevoked` is recorded and Cancel is requested with the recorded operation identity

#### Scenario: Effective scope narrows

- **WHEN** a frozen namespace's labels change so the scan selector no longer selects it while the operation runs
- **THEN** the scan is revoked and cancelled

#### Scenario: Selector text changes without narrowing

- **WHEN** an administrator rewrites the scan selector, widens it or edits unrelated settings, and every frozen pair stays authorized
- **THEN** the operation continues with its frozen scope and no namespace is added to it

### Requirement: Revocation stops dispatch and cancels the whole operation

On observing revocation Konstapel SHALL immediately stop further dispatch,
retries and polling-driven reads of the scan's result, record `ScanRevoked`,
and request cancellation at the next reconcile with the existing operation
identity and at most 5 Cancel or Get exchanges, also against a disabled
provider. When the provider cannot cancel only the excluded part, the whole
operation SHALL be cancelled. Authorization SHALL be re-checked before every
Get and result read of the scan phase.

#### Scenario: Revocation during retries

- **WHEN** revocation is observed while a Start retry is pending
- **THEN** no further Start is sent and cancellation is requested

#### Scenario: The provider is disabled mid-scan

- **WHEN** the registration's new requests are disabled while an operation runs
- **THEN** Konstapel still sends Cancel and Get to it and records the cancellation state

#### Scenario: Narrowing excludes part of an operation

- **WHEN** narrowing excludes one frozen namespace of a running operation
- **THEN** the whole operation is cancelled

### Requirement: Cancellation states are never overstated

Cancellation SHALL be recorded as requested, confirmed or unconfirmed.
Confirmed SHALL require the provider to report a terminal state for the
operation. Unreachable providers, uncertain states, exhausted attempts and an
unrecorded operation identity SHALL be unconfirmed. Konstapel SHALL NOT report
a scan as stopped without the provider's confirmation. Scan timeouts,
protocol violations and run termination SHALL use the same states with their
own cause.

#### Scenario: Cancellation is not confirmed

- **WHEN** the provider is unreachable, reports uncertain, or the bounded cancel attempts are exhausted
- **THEN** the cancellation is recorded as unconfirmed and the scan is never reported as stopped
- **AND** the binding starts no further scan until termination is confirmed or acknowledged

### Requirement: Runs never wait for cancellation

A run SHALL enter its collection window when its scan ends, without waiting
for cancellation. An unconfirmed cancellation SHALL stay explicit in run
status and SHALL NOT keep the run open, and a cancellation that completes
after the run closed SHALL change only run status.

#### Scenario: The scan times out

- **WHEN** the scan deadline passes while the operation runs
- **THEN** cancellation is requested with the cause `ScanTimedOut`, the run enters its collection window at once, and the cancellation continues after the run closes without changing its package

### Requirement: A run failure does not end its operation

A run that fails during its scan phase, for example `CaptureLost` when a
successor controller has no staging, SHALL be reported as an assessment
failure separately from its external operation. The run SHALL keep the
operation identity, its dispatch and the binding's reservation, and SHALL
request cancellation. No later scan of the binding SHALL start before that
termination is confirmed or exactly acknowledged.

#### Scenario: The controller leader is lost mid-scan

- **WHEN** a successor without the run's staging fails the run `CaptureLost` while its operation runs
- **THEN** the run keeps `status.scan.operation` and `status.scan.dispatch`, its cancellation is requested with the cause `RunEnded`, and the binding's reservation stays the run's
- **AND** the next run of the binding waits while the cancellation is in progress, starts only after a confirmed termination, and is blocked after an unconfirmed one until an acknowledgement names that run and operation

### Requirement: A failed run is kept until its termination is recorded

A terminal run that holds its binding's scan reservation SHALL keep its
retention finalizer until the binding records the scan's termination, so
deleting it never loses the operation identity.

#### Scenario: The failed run is deleted during its cancellation

- **WHEN** an operator deletes the failed run before the binding records its scan's termination
- **THEN** the binding records the termination as unconfirmed (`RunDeleted`) with the operation identity before the run's finalizer is released

### Requirement: Revoked scans leave coverage incomplete

A scan revoked after its reservation SHALL leave its affected coverage
incomplete with a `ScanRevoked` limitation; evidence accepted earlier and its
attribution SHALL be kept. A late successful response SHALL NOT restore
authorization or complete the revoked scan. Reauthorization SHALL take effect
only in a new run, never by resuming the revoked operation. Documentation
SHALL state that revocation is asynchronous and cannot undo access or
scanning already done.

#### Scenario: Revocation before the reservation

- **WHEN** authorization is revoked before the run reserves its scan
- **THEN** the scan is recorded not performed without a limitation, and existing evidence is assessed under the normal freshness rules

#### Scenario: Revocation after the result was retrieved

- **WHEN** authorization is revoked after the scan's result was retrieved and verified
- **THEN** nothing is in flight, the retrieved result is kept as accepted evidence, and nothing is cancelled

#### Scenario: A late success after revocation

- **WHEN** the provider reports success after Konstapel observed the revocation
- **THEN** its result is neither read nor acknowledged, the scan stays revoked, and coverage stays incomplete

#### Scenario: Authorization is restored

- **WHEN** an administrator re-enables scanning after a revocation
- **THEN** the revoked run never resumes its operation and only a new run, subject to its own re-check and reservation, scans again

### Requirement: Scan requests survive retries without duplicate logical work

Scan operations SHALL bind the ScanKey (run UID, registration UID and
revision, `inputDigest`) to immutable inputs. Retries and leader changes SHALL
resume that operation; conflicting inputs SHALL be rejected. Attempts SHALL
remain attributable and bounded, cancellation idempotent, and uncertainty
explicit rather than an untracked replacement. A successor SHALL NOT send
Start without the frozen input.

#### Scenario: The start response is lost

- **WHEN** the provider accepted a scan but Konstapel retries after a timeout
- **THEN** the same identity returns the original operation instead of a second logical scan

#### Scenario: A successor lacks the staged input

- **WHEN** a successor replica takes over a run whose staged scan input it does not have
- **THEN** it sends no Start, continues Get and Cancel through a recorded operation identity, and otherwise records the scan lost and any cancellation unconfirmed

### Requirement: Scan completion does not imply complete evidence

Results SHALL preserve expected scope, check coverage, source times, scanner
identity, failures and truncation. Findings SHALL remain distinct from execution
errors. Deadlines SHALL bound collection without extending closed runs. Missing
permissions, regions, checks, or results SHALL NOT become passes.

#### Scenario: A scan exits successfully with denied API calls

- **WHEN** some expected resources could not be assessed
- **THEN** evidence records that limitation and the assessment remains incomplete

### Requirement: Capture acknowledgement precedes disposable result cleanup

Providers SHALL keep completed results available until Konstapel acknowledges
durable capture or a documented bounded handoff deadline expires. Checksums,
operation identity and attribution SHALL be verified before acknowledgement.
Late or lost results SHALL NOT replace a closed capture. Provider staging SHALL
NOT become a second authoritative publication or retention system.

#### Scenario: The controller fails while receiving results

- **WHEN** transfer stops before durable acknowledgement
- **THEN** retry can retrieve the same immutable result within the handoff window
- **AND** expiration is reported as evidence loss, not successful empty collection

### Requirement: Evaluation and replay preserve frozen semantics

External evaluation SHALL use only frozen evidence, configuration, exact verified
content and an explicit evaluation time. Replay SHALL require a compatible,
operator-installed evaluator and SHALL NOT access live sources or initiate scans.
Provider, implementation digest, protocol, evaluator and payload identities SHALL
be recorded. Unavailable compatibility SHALL produce an explicit diagnostic.

#### Scenario: Replay after source removal and provider upgrade

- **WHEN** a retained capture is replayed after its source disappears
- **THEN** a compatible evaluator produces equivalent normalized results
- **AND** an incompatible evaluator is rejected without fetching executable code

### Requirement: C2P export consumes the same evaluated evidence

The Konstapel adapter and C2P conversion SHALL preserve shared evaluator semantics,
raw outcomes, mappings, completeness and attribution. C2P SHALL receive projected
frozen inputs without source credentials. External execution SHALL NOT weaken
existing publication, signing, retention or download authorization.

#### Scenario: Compare current assessment with retained export

- **WHEN** both evaluate the same frozen inputs at the same boundary
- **THEN** normalized results agree and OSCAL preserves richer source outcomes

### Requirement: Provider authors have an executable integration guide

The authoring guide SHALL define protocol, registration, permissions, OCI
packaging, installation, upgrades, error handling, capture compatibility and C2P
integration. It SHALL include runnable reporting and synthetic scan examples.
A reusable conformance suite SHALL test independent implementations and negative
cases; example success SHALL NOT claim production scanner compatibility.

#### Scenario: Implement a provider outside the controller repository

- **WHEN** an author follows the published guide using the reference kit
- **THEN** the provider builds, installs and passes documented conformance commands
- **AND** it needs no imports from Konstapel's internal Go packages

### Requirement: Installed integration is exercised in CI

Required CI SHALL exercise authenticated external providers against the
Helm-installed controller, including registration, isolation, retries, failover,
capture, replay and export. Reference scan tests SHALL use disposable workloads.
Real Prowler or Trivy support SHALL require separate producer compatibility and
target authorization evidence.

#### Scenario: A provider violates the wire contract

- **WHEN** CI tests malformed results, incompatible versions or unauthorized calls
- **THEN** the gate fails on acceptance or disclosure of those inputs

### Requirement: Narrow scans combine the scan result with existing evidence

When an authorized scan's scope is narrower than its run, Konstapel SHALL keep
the run's full frozen inventory as the denominator, assess the retrieved scan
result for the expectations the scan was authorized to scan, and collect
existing evidence for the run's other expectations under the normal
attribution and freshness rules, within the scan's collection window.

#### Scenario: The scan selector selects one of two target namespaces

- **WHEN** a scan of namespace `a` succeeds, its result is retrieved, and the run's inventory also covers namespace `b`
- **THEN** the run assesses `a` from the scan result and `b` from existing evidence collected for `b` only
- **AND** the run counts the expectations of both namespaces in one denominator

#### Scenario: The scan checks are a subset of the run's checks

- **WHEN** the scan is authorized for check `image-posture` and the run also expects `owner-label` for the same workloads
- **THEN** `image-posture` is assessed from the scan result and `owner-label` from existing evidence

#### Scenario: Both results report both checks of one workload

- **WHEN** the scan result and the existing-evidence result each report `image-posture` and `owner-label` for a workload whose `image-posture` the scan is authorized for
- **THEN** `image-posture` is assessed from the scan result only and `owner-label` from the existing evidence only
- **AND** each result's item for the other source's check is withheld with a diagnostic

#### Scenario: The scan covers the whole inventory

- **WHEN** the scan's authorized expectations are all of the run's expectations
- **THEN** no existing evidence is collected and the package is a single-source package as before

### Requirement: Each expectation has exactly one evidence source

Konstapel SHALL partition a combined run's frozen expectations before
collection, by target and check identity: the scan's authorized expectations
use the scan, the rest existing evidence. An item SHALL be accepted only when
every attribution names an expectation of its own source; any other item SHALL
be withheld whole with a diagnostic, never moved to the other source or counted
twice.

#### Scenario: Both results report the same expectation

- **WHEN** the scan result and the existing-evidence result both carry evidence for an expectation inside the scan's authorized scope
- **THEN** only the scan's evidence is accepted for it, the existing evidence's item is withheld with a diagnostic, and the expectation counts once in the denominator

#### Scenario: Existing evidence also reports a scanned expectation

- **WHEN** the existing-evidence result carries an item attributed to an expectation inside the scan's authorized scope
- **THEN** the item is withheld with a diagnostic and the expectation keeps the scan's assessment

#### Scenario: The same supplement is reported by both sources

- **WHEN** both results report a supplement with the same id under the same workload
- **THEN** each source's supplement is kept separately with that source's checks and neither result's evidence completes the other's expectations

### Requirement: An item across both partitions is never split silently

An evidence item whose attributions name expectations of both sources SHALL be
projected into per-expectation observations only when the provider contract
explicitly defines that projection without changing the item's meaning, with
each observation's source provenance kept. Otherwise Konstapel SHALL withhold
the item whole in both sources with an actionable diagnostic, SHALL keep every
affected expectation in the denominator, and SHALL NOT mark any of them out of
scope.

#### Scenario: An item covers a scanned and a collected check

- **WHEN** an item of either result is attributed to `image-posture` (scanned) and `owner-label` (existing evidence) of the same workload, and the provider protocol defines no split of an item
- **THEN** the item is withheld whole with a diagnostic that says it crosses both sources
- **AND** both expectations stay in the denominator, incomplete unless their own source has other accepted evidence for them

### Requirement: Scan results are attributed only to the scan's authorized expectations

Konstapel SHALL attribute a retrieved scan result against the expectations the
frozen scan input authorized. Evidence the scan reports for any other
expectation of the run SHALL be withheld as out of the scan's scope, with a
diagnostic, and SHALL NOT be presented as scanned evidence.

#### Scenario: A scan reports a workload outside its selector

- **WHEN** a scan authorized for namespace `a` reports evidence for a workload of namespace `b` that the run inventory contains
- **THEN** the item is withheld as outside the scan's scope and `b`'s expectation is assessed from existing evidence or stays missing

### Requirement: Combined evidence keeps its provenance

Konstapel SHALL record for every assessed expectation of a combined run whether
its evidence came from the run's scan or from existing evidence, with the
source's operation or result identity and the evidence observation time, in
the package, and SHALL count each source in the run's evidence message.
Existing evidence SHALL NOT be attributed to the scan.

#### Scenario: An auditor reads a combined package

- **WHEN** an auditor reads a combined package's provider record or its OSCAL observations
- **THEN** each observation names its source as scanned or previously available, with the scan's operation or the collection's result identity

### Requirement: Combined runs never hide missing or stale evidence

In a combined run, an expectation without accepted evidence from its source,
with stale evidence, or with unattributable evidence SHALL stay incomplete,
with the source's limitation when one was given. Evidence from the other source
SHALL NOT complete it: missing, stale, invalid or revoked scan evidence SHALL
NOT fall back silently to existing evidence.

#### Scenario: The scan result lacks one of its expectations

- **WHEN** the scan result has no accepted evidence for an expectation inside the scan's authorized scope
- **THEN** that expectation is missing and the run is incomplete, even when existing evidence for it would have been available

#### Scenario: The scan's evidence is stale or rejected

- **WHEN** the evaluator reports the scan's evidence for an expectation inside the scan's authorized scope stale or rejected, and fresh existing evidence for it exists
- **THEN** the expectation stays incomplete with the scan's state and the existing evidence is not used for it

#### Scenario: Existing evidence is stale

- **WHEN** the evaluator reports a stale scope for the existing-evidence source
- **THEN** the run records the stale scope and is incomplete

### Requirement: Combined evidence never overrides revocation

A combined run SHALL NOT change revocation semantics, and no source SHALL
change the denominator or expand the scan's authorization. A scan whose result is
not used because of revocation SHALL contribute no evidence, existing
evidence SHALL then be collected and assessed as in a run without a completed
scan, and no source SHALL remove an expectation from the denominator.

#### Scenario: The scan is revoked after Start

- **WHEN** a narrower scan is revoked after its reservation
- **THEN** the run collects existing evidence for the whole inventory, records the scan as not completed with its revocation reason, and publishes a single-source package

### Requirement: A combined collection that cannot finish stays explicitly limited

When the existing-evidence collection of a combined run stops, is not
performed or its window ends, Konstapel SHALL still assess the scan result for
its expectations, SHALL leave the other expectations missing with the stop's
limitation and the stable code `ScanScopeNarrower`, and SHALL record the scan
`Completed`.

#### Scenario: Collect fails after the scan result was retrieved

- **WHEN** the scan result is retrieved and `Collect` for the other expectations fails
- **THEN** the package assesses the scanned expectations, the others are missing with the `Collect` limitation, and the package names `ScanScopeNarrower`

#### Scenario: A completed combined run

- **WHEN** both the scan result and the existing evidence are captured
- **THEN** the package records the scan `Completed` with the reason `ResultAssessedWithExistingEvidence` and no `ScanScopeNarrower` limitation

### Requirement: Combined packages record both sources in a versioned record

A combined package SHALL retain the scan result and the existing evidence as
two capture documents, each a version 3 envelope of exactly its provider's
result bytes or the host's projection of them, and a provider record of a
version that names both sources and their partition. Single-source packages
SHALL keep the provider record version they had.

#### Scenario: Validation of a combined package

- **WHEN** storage validation or replay reads a combined package
- **THEN** it reads both captures under the recorded registration, checks that the two partitions are disjoint and together equal the inventory, and checks the stored evaluation against both recorded evaluations

#### Scenario: Readers refuse an ambiguous assignment

- **WHEN** a combined package's partitions overlap or do not cover the inventory, a capture retains evidence its partition does not accept, a result is assessed twice or from the other source, or the stored evaluation is not the combination of both sources
- **THEN** storage validation and replay refuse the package and never choose a source by arrival order or freshness

#### Scenario: Replay after a live configuration change

- **WHEN** the binding's scan selector, its scan checks or the provider registration changed after the combined package was published, and an operator replays it with a compatible evaluator
- **THEN** each source is evaluated again with only the payload, partition, check definitions and evaluation time its record froze, and the result equals the stored evaluation

#### Scenario: A second capture beside a single-source record

- **WHEN** a package with provider record version 1 also retains a second capture
- **THEN** storage validation and replay refuse it instead of reading the first capture alone

### Requirement: Older readers refuse combined packages explicitly

A combined package SHALL be refused explicitly by every reader that cannot read
both sources, and SHALL NOT be readable as a single-source package. Readers of
earlier record versions SHALL refuse it by its record version.

#### Scenario: A 0.5.0 reader meets a combined package

- **WHEN** a 0.5.0 storage validation or replay reads a combined package
- **THEN** it refuses the package because its provider record is not a version 1 record, and never publishes or replays it as the scan result alone

### Requirement: Combined readers ship before combined writers

A release SHALL read combined packages before any release writes them. The
reading release SHALL write none, and the writing release SHALL keep combined
writing off by default, behind its own explicit writer setting, until a
release with the readers has shipped. (The scan dispatch gate this change
first named was removed by add-external-assessment-providers task 4.3.a,
owner decision 2026-12-08.)

#### Scenario: A rollback to the reading release

- **WHEN** a cluster rolls back from the writing release to the reading release
- **THEN** the reading release validates and replays every combined package the writing release published, and closes its own narrower scans with the interim limitation
