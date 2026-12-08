# Design

## Context

See proposal.md. The shared provider contract is already being implemented:
internal/provider defines descriptors, selection, bounded Sources and collection;
internal/provider/installed registers Kyverno, and conformance/reporttest provides
a nonproduction reporting shape. Its capture/evaluator migration is still active.
The C2P executable uses Configure/Generate/GetResults over its own plugin library.
Neither that protocol nor OCI distribution supplies remote scan orchestration.

OpenBao downloads OCI-distributed executables and runs local processes. Here,
external providers run in separate pods to keep their resources and source
credentials separate from the Konstapel controller. The platform installs them.

## Goals / Non-Goals

**Goals:** independently authored/released providers, a small stable wire contract,
optional fresh-evidence requests, and executable authoring/conformance guidance.

**Non-Goals:** general workflow orchestration, automatic plugin installation,
arbitrary local processes, replacing existing Kyverno delivery, production AWS
scanning, or moving publication/signing/retention into providers. No new release
gate for 0.3.0. This change proves the protocol with reference fixtures.

## Decisions

### 1. Extend the shared contract without rewriting its current migration

Complete the relevant shared capture, scope and evaluator seams first. Preserve
existing compiled providers. Add an explicit external-registration selection
path; do not disguise remote services as executable paths supplied by content.
Built-in name collisions fail. One provider per binding remains the rule.

The foundation's collection interface stays read-only. A separate optional scan
request capability precedes collection; it is not engine delivery, does not imply
Deny support and never appears as a side effect of Generate or GetResults.
Remote scan execution is new behavior owned here, not retroactively part of the
foundation's completed tasks. At implementation handoff reconcile the then-current
assessment-providers spec with this extension before enabling it; preserve every
existing read-only scenario and historical capture guarantee.

### 2. Registration and platform installation

Add cluster-scoped compliance.erenius.io/v1alpha1 AssessmentProvider using existing
generation and CRD chart conventions. Spec identifies a source endpoint and,
when evaluation is allowed, a separate evaluator endpoint (Decision 11), each a
Kubernetes Service (namespace/name/port) with its own server trust/name, the
expected provider name and immutable release digest, protocol/evaluator/payload compatibility, allowed capabilities,
and whether new requests are enabled. Status holds observed generation,
bounded Conditions and observed compatible identity. No credentials in status.

The Service reference avoids arbitrary URL fetching; authenticate the expected
server before sending evidence. Administrator-only registration roles are
non-aggregated. Controller permissions read registrations and explicitly named
transport credentials; providers have separate service accounts and source
permissions. No provider grants are copied onto the controller.

A provider Helm chart deploys its service or operator, TLS configuration, service
account and scoped RBAC. Platform operators verify and install signed OCI images
pinned by digest. Reuse the project's artifact verification conventions; the
controller does not act as Helm, a container runtime, or a plugin downloader.
Registration identity is a claim checked against administrator configuration,
not cryptographic proof of the running container: deployment/image verification
is the installation boundary. Do not claim endpoint self-reporting is attestation.

### 3. Wire protocol and credentials

Use a versioned protobuf/gRPC service over mutual TLS with explicit peer names
and configured trust. Certificate issuance remains platform-owned; document
cert-manager and operator-provided material using existing chart conventions.
Handle rotation and missing/expired credentials without insecure fallbacks.
Provider authorizes the controller identity; no cloud credentials travel in RPC.

Publish protocol definitions and a small Go client/server kit outside internal/
so independently maintained implementations can use it. Other languages can
generate clients from the protocol. Do not export internal controller types as
a stable SDK. Protocol major, provider descriptor, evaluation semantics and
capture payload versions are distinct compatibility dimensions.

Operations:
- Describe: identity, capabilities, schema/version compatibility and limits.
- Collect: bounded evidence for a host-frozen inventory, without source
  mutations; the result is an attribution envelope (Decision 9).
- Start/Get/Cancel: optional asynchronous scan operations.
- ReadResult/Acknowledge: bounded immutable result transfer and durable handoff.
- Evaluate: pure evaluation from a projected frozen input envelope, served at
  the registration's evaluator endpoint (Decision 11).

Use bounded streams/chunks, checksums, deadlines, request limits and cancellation;
never arbitrary provider-returned download URLs or local file paths. Share the
existing collection defaults where applicable, and negotiate only stricter limits.
Separate scan execution budgets from the existing collection window; the enclosing
assessment deadline is authoritative. This change does not silently lengthen runs.

### 4. Optional scans and distributed ownership

A logical scan key includes run UID, registration UID/revision and frozen input
digest. Provider durably records it before launching work; deterministic workload
identity and reconciliation adopt existing work after response loss. A repeated
key with different inputs conflicts. Retries can have bounded, explicitly recorded
attempts; do not promise exactly-once cloud API calls across crashes.

Konstapel schedules assessments, polls operation status and requests cancellation
on termination. Provider owns execution/retry mechanics, target credentials,
concurrency and rate limits. A controller leadership handover resumes the durable
operation rather than creating a replacement. A closed run rejects late results.
Cancellation uncertainty and orphaned execution remain observable and bounded.

Scan authorization follows the owner decisions of 2026-12-03 (placement
approved with changes; Q1 provider parameters; Q2 revocation). Those decisions
replace the earlier "frozen request that opts in". The subsections below are
normative for tasks 4.1.1, 4.1.2 and 4.3.

#### 4A. Availability, authorization and who sets them

- **Available:** an AssessmentProvider registration lists `Scan` in
  `capabilities` (provider administrator) and its endpoint describes
  `CAPABILITY_SCAN`.
- **Authorized:** a ComplianceBinding's `spec.assessment.scan` (compliance
  administrator, `konstapel-compliance-admin`) authorizes scans within its
  approved targets, triggers, checks and limits. Bindings are cluster-scoped,
  that role is not aggregated into the built-in admin, edit or view roles, and
  requesters and provider administrators cannot write bindings.
- **Never enabling:** AssessmentRequest, AssessmentRun spec, bundle or profile
  content, and the registration cannot enable, broaden or parameterize a scan.
  A request has no scan field. Whether a run scans depends only on the binding
  authorization frozen into it (4D) and on the dispatch re-check (4E).

Rejected alternatives: opt-in on AssessmentRequest (namespace users would
enable or broaden scans), on AssessmentProvider (mixes availability with
authorization across every binding), in content (the content author is not
the authorizer), a ConfigMap (writable through namespace RBAC, no schema), and
a new cluster-scoped CRD (a kind, controller and freeze path for a v1 with no
parameters; it stays possible later as an additive change).

#### 4B. The binding block

```yaml
spec:
  assessment:
    scan:
      mode: Enabled               # Enabled | Disabled; required in the block
      contract: example-scan/v1   # "<name>/v<version>"; a bare name is invalid
      targets:
        namespaceSelector: {}     # required; {} = every binding target
      triggers: [Scheduled]       # Scheduled | Manual | Request; default [Scheduled]
      checks: [check-a, check-b]  # optional; omitted = every scan-capable check
      limits:
        timeout: 2h               # total scan budget incl. retries; > 0, <= 24h
        minInterval: 24h          # between scan starts; >= 1h
        maxAttempts: 3            # 1..5
```

- **Absent or Disabled** means no scan. Existing bindings never scan after an
  upgrade. `contract`, `targets` and `limits` are required when `mode` is
  `Enabled`; defaults fill `triggers` and each limit.
- **Contract pin.** `contract` names the provider contract and its version,
  matching `compatibility.provider` in content. The name alone is not a pin:
  at freeze the controller resolves the exact registration (name, UID,
  configuration revision, release digest, protocol revision) and the contract
  version and freezes both (4D). A content selection of another contract or
  version, or a registration that is not Ready, incompatible, without `Scan`
  or with `newRequests: Disabled`, is refused.
- **Targets.** The effective scan namespaces are the binding's targets AND
  `targets.namespaceSelector`, evaluated together on live labels, so they are
  a subset of the binding's targets by construction. An explicit `{}` selects
  every namespace within the binding's targets and nothing outside them.
  `compliance-targeting` semantics are reused unchanged.
- **Triggers.** Values mirror the run trigger types. `Scheduled` is the
  default; `Manual` (operator-created binding runs) and `Request`
  (AssessmentRequest namespace runs) scan only when listed explicitly.
- **Checks.** Omitted means every scan-capable check the binding's frozen
  content selects for that contract. In protocol revision 2 a check is
  scan-capable when its kind is one the registration's endpoint describes and
  the registration allows `Scan`; per-kind scan capability would need a later
  protocol revision. An explicit list (1-64 unique check names) must be a
  subset of those checks; an unknown or unauthorized name refuses the scan.
  It is never dropped silently.
- **Limits.** `timeout` (default 2h, positive, at most 24h) is the total
  budget of the scan operation, including every attempt and retry.
  `minInterval` (default 24h, at least 1h) is the minimum time between two
  scan starts of the binding across runs, triggers and controller replicas.
  `maxAttempts` (default 3, 1-5) bounds the provider's attempts of one
  operation. No `maxConcurrent`: a binding has at most one active run and the
  provider owns global concurrency and rate limits.
- **Nothing else.** The block has no images, commands, arguments,
  environment, credentials, role ARNs, service accounts, cloud accounts or
  regions, provider parameters or free-form map. Unknown fields are rejected
  and never stored or honored (4G).
- **Enforcement.** Edits to `scan` are reporting-only: they never bump
  `enforcementEpoch`, replace engine policy or invalidate exceptions.

#### 4C. Effective authorized scope

The effective authorized scope of a binding is the set of subject-check pairs
it authorizes now:

- namespaces: namespaces that exist and that the binding's targets and the
  scan selector both select; for a `Request` run, only the request's
  namespace, and only if it is in that set;
- workloads: the listed instances, in those namespaces, of the resources the
  authorized checks' verified definitions declare, derived as the collection
  inventory is (Decision 9);
- checks: the authorized checks (4B), each paired with the subjects the
  inventory expects it for.

It authorizes namespace and workload scans only. Namespace selection never
implies a cloud account, region or ARN scope; that needs its own explicit
scope contract (Decision 7) before any cloud scan is authorized. An empty
effective scope refuses the scan.

#### 4D. Freezing a run's scan

When a run freezes its content, selection and inventory, the controller writes
`AssessmentRun.status.scan` in the same step. Its settings are written once
(CEL `self == oldSelf`, like `observedSelectionChange`):

- `authorization`: `Authorized`, `NotAuthorized` (the binding does not
  authorize this run: no block, `Disabled`, trigger not listed, request
  namespace outside the targets) or `Refused` (authorization applies but
  cannot be honored), with a bounded reason: `ContractMismatch`,
  `ProviderUnavailable`, `ScanNotAvailable`, `UnknownCheck`, `NoTargets` or
  `LimitExceeded`;
- `bindingGeneration`, `trigger`;
- `contract` (name and version) and `registration` (name, UID, configuration
  revision, release digest, protocol revision), the frozen provider
  selection;
- `checks` (sorted), `limits` (timeout, minInterval, maxAttempts);
- `scope`: the frozen namespace UIDs and workload identities, recorded as
  counts and the SHA-256 of their canonical list (the full list is in the
  input, 4F);
- `inputDigest` (4F).

The canonical input bytes are staged with the run (`scan/input.json`), as
frozen bundles are. `NotAuthorized` runs collect existing evidence as before,
with no limitation. `Refused` runs collect existing evidence and record
`ScanAuthorized=False` with the reason; enforcement does not change. Owner
decision 2026-12-04 (4J) replaces the package limitation a refusal first
recorded: a scan that is not performed adds no limitation, and the package's
informational scan disposition names the reason. The binding reports `ScanReady=False` with the same reasons
when its enabled authorization cannot currently be honored; admission cannot
see registrations, so this is a controller condition.

Later binding edits never change a frozen run's settings, and expansion never
widens its frozen scope. Revocation and narrowing still apply (4E, 4H).

**As implemented (task 4.1.2).** `status.scan` is written only for runs
whose binding has a `scan` block; a binding without one records nothing, so
its absence means the run never scans and collects as before. `NotAuthorized`
carries `ScanDisabled`, `TriggerNotAuthorized` or `NamespaceNotAuthorized`.
Once the authorization otherwise applies, the freeze Describes the frozen
registration's source endpoint once: the check kinds it describes make the
content's checks scan-capable, and the negotiated `max_subjects`, with the
host's collection object bound, bound the input; a Describe that fails refuses
the scan `ProviderUnavailable`. `scope.sha256` is the lowercase hex SHA-256
of the RFC 8785 serialization of the input's `subjects` member. The run
conditions are `ScanAuthorized` (True when `Authorized`, False with the
reason otherwise) and, for an `Authorized` scan, `ScanDispatched` (4E). A run
that takes the built-in path with an applicable block is `Refused`
(`ContractMismatch`, or `ScanNotAvailable` when the pin names the built-in
contract); like a registered provider's refusal it adds no limitation, and
its package records the scan not performed (4J).

#### 4E. Dispatch re-checks authorization; limits hold across replicas

Freezing never bypasses later revocation or provider disablement. Before the
first Start, and before every retried Start, the controller re-reads the
binding and the registration and dispatches only when:

- the binding has the frozen UID, `mode: Enabled`, the frozen contract and the
  frozen trigger, and every frozen subject-check pair is still in its
  effective authorized scope (4C);
- the registration still has the frozen UID and revision, is Ready, allows
  `Scan` and has `newRequests: Enabled`;
- the minInterval reservation is held (below).

If the binding or registration check fails, nothing is dispatched and the scan
ends `ScanRevoked` (4H) without an operation, or without a further Start when
one was already sent. The binding's effective targets and checks are derived
again from its namespaces, profile and content, independently of provider
selection, so another `Enabled` registration of the contract never revokes a
frozen scan; the registration is checked on its own.

**minInterval reservation** (owner decision 2026-12-04, 4I). `minInterval`
is measured between persisted dispatch reservations, on the controller's
wall clock, the same way for `Scheduled`, `Manual` and `Request` runs. Before
the first Start, and before the provider is contacted, the controller records
a reservation `{runUID, reservedAt}` in the binding's status
(`status.assessment.scanReservation`) with an optimistic-concurrency update
(resourceVersion precondition). It succeeds only when no other run holds a
reservation within the run's frozen `minInterval` of now, or the reservation
is already this run's. A controller replica or leader that loses the race
reads the binding again. The run then records `status.scan.dispatch`
(`reservedAt` and `deadline = reservedAt + timeout`) once, and only then
sends Start; a successor that finds its run's reservation on the binding
records the same `reservedAt`. A reservation counts even if Start fails, is
revoked or times out, so a retry, a revoke-and-reenable or another trigger
cannot start scans more often. Only the run controller writes the
reservation; the planner's status apply never owns, rewrites or removes it.

An authorized run that is too early is not refused, and `ScanAuthorized`
stays True: authorization is not rate limiting. Its scan stays `Pending` with
`status.scan.nextEligibleAt` (the other reservation's `reservedAt +
minInterval`) and `ScanDispatched=Unknown` (`MinIntervalNotElapsed`), and
the run is reconciled again at that time, before it collects. Waiting
respects the run's existing deadline, its collection deadline
(`window.started + collectionTimeout`), and never extends it. When
`nextEligibleAt` is not before that deadline the run would close before
dispatch is eligible, so the scan is recorded `NotPerformed`
(`ScanDispatched=False`, `MinIntervalNotElapsed`: scan not performed due to
the interval limit) at once, and the run collects and assesses existing
evidence under the normal freshness rules, with no limitation. Delayed
scheduled runs never produce a burst of catch-up scans: missed scheduled
times coalesce into one run, which takes one reservation, and a run within
`minInterval` of it waits or does not scan. With strict wall-clock
reservations, a scheduled run that starts earlier relative to its due time
than the previous scan's run waits the difference when that fits before its
collection deadline and otherwise does not scan; a `minInterval` below
`interval` avoids both.

**Budget.** `StartRequest.deadline` is the frozen `deadline` in every Start for
the key. Retries, polling and attempts never extend it, never take a new
reservation and never use another key: a run has at most one ScanKey. The
host accepts an operation whose `max_attempts` and `attempt` are within the
frozen `maxAttempts`; anything else is a protocol violation handled as a
cancellation (4H). At the deadline the host stops retries and cancels
(`ScanTimedOut`). The scan budget is separate from `collectionTimeout`;
collection starts after the scan ends or its deadline passes. 4K defines the
phases and their deadlines (owner decision 2026-12-04).

**Dispatch gate (owner decision 2026-12-04, 4J; removed 2026-12-08, 4L).**
Until task 4.3 existed, the controller dispatched only with the experimental
`--experimental-scan-dispatch` flag. Without it an `Authorized` scan was
`NotPerformed` from the freeze on, with `ScanDispatched=False`
(`DispatchUnavailable`), and nothing below happened. 4L removed the gate:
the binding's authorization alone decides.

**Dispatch progress (task 4.1.2).** `status.scan.state` is `Pending` until
dispatch ends as `Dispatched` (Start returned an operation), `NotPerformed`
(the minInterval wait would pass the run's collection deadline, or the run
ended before its reservation), `Revoked`, `Lost` (no staged input, or one
whose digest is not `inputDigest`), `Failed` (the provider refused Start, for
example `OPERATION_CONFLICT`, or returned an operation outside the frozen
bounds) or `TimedOut`. Start is sent again only after a lost response or an
unreachable provider, with the same key, input and deadline, on a later
reconcile and only while the run's collection deadline and the scan deadline
are both ahead; otherwise the scan ends `TimedOut` (`ScanTimedOut`) and no
further Start is sent. A refusal is never retried. Until task 4.3 adds
polling, a dispatched operation is not polled, cancelled or read: the run
collects existing evidence right after Start, and the scan's result expires
unacknowledged at the provider. Task 4.3 replaces the two bounds of Start
retries with the scan deadline alone, the budget that dispatch, retries,
polling and result retrieval share (4K).

**Operation identity.** The provider's operation ID is recorded in
`status.scan.operation` (bounded, pattern-checked, never copied into
diagnostics or namespace packages; platform packages record it in their
scan disposition, 4J) as soon as Start returns, so a successor replica can
Get and Cancel it (pattern `^[A-Za-z0-9]([A-Za-z0-9._:-]*[A-Za-z0-9])?$`,
at most 253 bytes; an identity that cannot be recorded, or an operation whose
`attempt` or `max_attempts` exceeds the frozen `maxAttempts`, ends the
dispatch `Failed`, `ProtocolViolation`). This is a deliberate exception to Decision 13's rule that
provider identifiers stay out of status: runs are not readable by namespace
users, and cancellation needs the identity across replicas. A successor
without the staged input never sends Start. With a recorded operation ID it
continues with Get and Cancel. Without one the scan ends `ScanLost`, and when
`status.scan.dispatch` shows that Start may have been sent, its cancellation
is `Unconfirmed`.

#### 4F. Canonical scan input and inputDigest

`StartRequest.input` is exactly the RFC 8785 (JCS) serialization, UTF-8, of
this host-defined JSON object, scan input version 1. `inputDigest` and
`ScanKey.input_digest` are `"sha256:"` and the lowercase hex SHA-256 of
exactly those bytes. Every member is required and no other member exists:

| Member | Content |
|---|---|
| `version` | `1` |
| `provider` | `{"name", "version"}`: the frozen contract |
| `content` | sorted unique `sha256:` manifest digests of the run's frozen content bundles that contribute the scan checks |
| `checks` | sorted unique names of the frozen scan checks |
| `cluster` | the frozen cluster ID |
| `subjects` | frozen scan subjects sorted by `uid`, each `{"uid", "namespaceUID", "resource", "name", "revision", "checks"}` as in `InventorySubject`, `checks` sorted; every frozen namespace is a namespace subject (below) |
| `limits` | `{"maxAttempts", "timeoutSeconds"}` from the frozen limits |

**Namespace subjects** (clarified 2026-12-03 for task 4.2, pending owner
review). Every frozen namespace is a subject with resource `/v1/namespaces`,
its own UID as `namespaceUID`, its name and its revision. Its `checks` are
the namespace-level checks expected for it and may be empty: a namespace in
a workload-only scan is scope, not an expectation. Every other subject
expects at least one check, each one of the input's `checks`, and is in a
namespace that is a namespace subject. An input with no subject-check pair
at all is an empty scope and is never sent (4C). Unlike the collection
inventory (Decision 9), whose scope travels beside its subjects, the scan
input carries its namespaces as subjects so the digest covers them. A
namespace subject's revision is the host's state revision of the Namespace
object (its spec, labels and annotations, as for a workload).

The digest therefore covers the contract, content, checks, cluster, every
frozen namespace and workload identity with its state revision, and the
limits. It does not cover the `RequestHeader`, the ScanKey's run and
registration fields (they are key members themselves), `payload_version`
(fixed by the frozen registration), `deadline` (frozen at reservation and
identical in every Start for the key) or `StartRequest.scope`, which the host
derives from the namespace subjects and which the provider must reject when it
differs from them. Sorting uses the UTF-16 code-unit order RFC 8785 uses for
member names. The public kit enforces version 1 on both sides: `Client.Start`
and `Server.Start` accept only an input `ParseScanInput` reads (canonical
bytes, version 1, no unknown member, within the negotiated subject bound)
whose scope is its namespace subjects (`CheckScanStart`), before any request
is sent or any handler sees it. An
input larger than the host's or the provider's negotiated bounds refuses the
scan (`LimitExceeded`); it is never truncated. Providers reject unknown
members and other versions (`INVALID_REQUEST`).

#### 4G. No provider parameters in v1

Owner decision Q1: no provider-specific scan parameters in v1. Unknown fields
in the binding block are rejected by strict field validation (the default of
`kubectl` and of every documented command) and are pruned, never stored or
honored, under other field-validation levels, where the API server warns. The
canonical input has no free-form member, and providers reject unknown members.
Provider operational settings belong in the provider's admin-managed
deployment configuration. Outcome-determining settings such as severity
thresholds belong in versioned assessment or check content, frozen with the
run for replay, never in hidden scanner flags. Anything that changes scan
scope stays within the binding's explicit authorization. Future parameters
need a separately reviewed, typed and bounded schema advertised by the
provider; cloud accounts and regions need their own scope contract.

#### 4H. Revocation, narrowing and cancellation

Owner decision Q2. A scan is revoked when, after freeze:

- the binding's scan authorization is disabled or removed, its contract pin
  changes, the frozen trigger is removed, or the binding is deleted;
- the provider is disabled: `newRequests: Disabled`, `Scan` removed from the
  registration, or the registration deleted or replaced;
- the effective authorized scope narrows to exclude any frozen subject-check
  pair: a frozen namespace that still exists is no longer selected by the
  binding's targets and scan selector, or a frozen check is no longer
  authorized.

Comparison uses the effective scope (4C), not selector text: an edit that
rewrites a selector without excluding a frozen namespace does not revoke.
Unrelated edits, limit changes, expansion and deleted namespaces or workloads
never revoke and never widen the frozen scope; deleted subjects end as missing
evidence. This narrows Decision 6 for scans:
disabling a provider cancels its in-flight scans, while collection result
handoff still proceeds.

On observing revocation the controller immediately stops further dispatch,
Start retries and polling-driven reads of the scan's result, and records
`ScanRevoked` with the cause. It requests Cancel at the next reconcile with
the recorded operation identity, with a bounded number of attempts (the
documented constant of 4K: at most 5 Cancel or Get exchanges, each
recorded before it is sent). The protocol cannot cancel part of an
operation, so narrowing cancels the whole operation. Cancel and Get are sent
even when the registration is disabled. `status.scan.cancellation` records:

- `Requested`: Cancel sent or being retried, no terminal answer yet;
- `Confirmed`: the provider reported a terminal state (canceled, failed or
  succeeded) for the operation; the reported state is recorded;
- `Unconfirmed`: attempts exhausted, the provider reported uncertain, the
  provider is unreachable, or no operation identity was recorded.

The host never reports a scan as stopped without the provider's confirmation,
and an unconfirmed termination blocks the binding's later scans until a
compliance administrator acknowledges it (4K, owner decision 2026-12-05).
The affected subject-check pairs (the whole scan, since the operation is
cancelled whole) carry a `ScanRevoked` limitation, so coverage is incomplete
and never a pass. Evidence the run accepted before the revocation and its
attribution are kept. A late successful operation never restores
authorization or completes the revoked scan: its result is neither read nor
acknowledged and expires at its handoff deadline. A cancellation that
completes after the run closed updates only run status, never the closed
capture or published package. Timeouts and run termination use the same
cancellation states with their own cause.

Reauthorization never resumes a revoked operation: the run stays revoked, and
only a new run, under its own freeze, re-check and reservation, scans again.
Revocation is asynchronous: it cannot undo source access or scanning that
already happened before the provider stopped, and the documentation says so.

#### 4I. API compatibility

All fields are additive and optional in v1alpha1: `spec.assessment.scan`,
`status.scan` on runs, and the binding status reservation and `ScanReady`.
After an upgrade no existing binding scans. A controller rolled back to one
without scan support ignores the block and runs collect-only, failing closed;
operations already started end at their frozen deadline or through provider
draining (task 4.3). A rolled-back CRD schema prunes the fields from responses
but leaves them in etcd until the object is rewritten, so they can reappear on
re-upgrade; release notes state this.

Owner decision 2026-12-04 (answers the open question of equal 24h
`interval` and `minInterval` defaults, where a scheduled run that reserves
with less delay after its due time than the previous scan's run did would be
refused):

- `minInterval` is measured between persisted dispatch reservations, on the
  controller's wall clock, consistently for Scheduled, Manual and Request
  runs; scheduled runs are not measured from their due times.
- An authorized run that is too early is pending with `nextEligibleAt` and is
  reconciled then. It never records `ScanAuthorized=False`: authorization is
  not rate limiting.
- Dispatch is reserved atomically on the binding (`scanReservation`,
  optimistic concurrency) before the provider is contacted.
- Retries reuse the same operation identity and reservation; duplicate scans
  are never launched.
- Delayed scheduled runs never produce a burst of catch-up scans.
- Waiting respects the run's existing deadline and never extends it. A run
  that closes before dispatch is eligible reports the scan not performed due
  to the interval limit and assesses existing evidence under the normal
  freshness rules.
- Tests cover daily scheduling jitter, long delays, mixed triggers,
  concurrent replicas and crash/retry.

4E records how task 4.1.2 implements it. The run's existing deadline is its
collection deadline, the only deadline a run has before its scan is
reserved, and waiting never extends it (owner decision 2026-12-04, 4J). A
run whose earliest permitted dispatch is not before that deadline records
the scan not performed (minimum interval) at once. With the phased deadlines
of 4K that deadline is the eligibility deadline, `start + collectionTimeout`
frozen at the run's freeze: the same instant, no longer read from the
binding as it is now.

#### 4J. Release boundary, deadline and package disposition

Owner decisions 2026-12-04, on the 4.1.2 pull request:

- **Release boundary.** Enabled scan support does not ship while task 4.3
  (polling, cancellation, retry and result retrieval) is missing. Starting a
  scan and then collecting older evidence is never presented as the scan's
  successful completion. Dispatch is behind a default-off controller flag,
  `--experimental-scan-dispatch`, which is not a chart value. With it off an
  enabled block is still frozen, so `ScanAuthorized` reports the
  authorization unchanged, and the scan is `NotPerformed`
  (`DispatchUnavailable`); the binding reports `ScanReady=False`
  (`DispatchUnavailable`) once nothing else is missing. Authorization stays
  distinct from availability and eligibility. Removing the gate is task 4.3
  work (done as 4.3.a, owner decision 2026-12-08, 4L). The API is accepted in the release; dispatch is unfinished.
- **Deadline.** Scans use the run's collection deadline, the existing phase
  contract, and never extend it. The 5m default `collectionTimeout` and the
  separate scan budget (`limits.timeout`, default 2h) must be reconciled in
  task 4.3, which defines which deadline bounds waiting, external execution
  and result retrieval, before it completes. Reconciled by the owner on
  2026-12-04 as phased deadlines (4K, task 4.3.b).
- **Minimum interval.** When the earliest permitted dispatch is not before
  the frozen deadline the scan is recorded not performed (minimum interval)
  at once. Authorization stays distinct from eligibility.
- **Package disposition.** A run whose binding has a scan block records in
  its package, informationally, whether the scan was requested, started,
  completed or not performed, and why, with the reservation's timing and the
  operation identity when available. A skipped scan alone never makes
  otherwise attributable, fresh evidence incomplete: completeness follows the
  assessment contract, and the disposition never conceals missing or stale
  evidence. Kyverno and registered providers use the same semantics, and a
  built-in package never implies a scan Kyverno does not support.

**As implemented.** The disposition is the `scan` member of the package's
`summary.json`, a versioned document
(`konstapel.io/scan-disposition/v1`, `publication.ScanDisposition`):
`disposition` (`Requested`, `Started`, `Completed`, `NotPerformed`),
`authorization`, a stable `reason` code, and `reservedAt`, `deadline` and
`operationID` when they exist; no free text. It is derived from
`status.scan` when the run closes and frozen with the closure. `Started`
means the provider confirmed an operation whose result was not read
(`ResultNotRetrieved`); `Requested` means `Start` was or may have been sent
without a confirmed operation; nothing writes `Completed` before 4.3.
Namespace packages omit `operationID`: it is a provider-supplied identifier
(Decision 13), which namespace users do not otherwise see; 4E's "never copied
into packages" now holds for namespace packages only.

The member needs no reader release first. Readers before writers was
checked against what reads a package: no release parses `summary.json`
(the descriptor inventories and checksums it), and the descriptor, capture,
evaluation, OSCAL, verification and replay are byte-identical or unchanged
in meaning with and without it, so 0.5.0 and earlier read such a package
exactly as before. A new descriptor field or file role would have been
refused by every earlier reader (strict decoding, closed role set). This
release's storage validation (`s3store.ValidatePackage`) reads the member
strictly and refuses an unknown version, member or disposition (fail
closed); a later shape needs a new version, which these readers refuse.
The disposition set and the reason grammar are open enough for 4.3's
`Completed` and its reasons without one.

#### 4K. Phased deadlines, polling, result retrieval and cancellation

Owner decision 2026-12-04 (task 4.3.b), reconciling the 5m default
`collectionTimeout` with the scan budget (`limits.timeout`, default 2h).
Task 4.3 implements this subsection; 4E's dispatch rules are unchanged
except where it says so.

**Phases.** Let `start` be the run's freeze (`status.window.started`),
`ct` the binding's `collectionTimeout` and `st` the scan's frozen
`limits.timeout`. An `Authorized` scan's run passes through up to three
phases, each with its own deadline:

1. **Eligibility**, from the freeze until the minInterval reservation, at
   most until `start + ct`. A run whose scan cannot become eligible before
   that boundary records the scan not performed (`MinIntervalNotElapsed`),
   as 4E describes. The eligibility deadline is the run's original
   collection deadline.
2. **Scan**, from the persisted reservation (`status.scan.dispatch`
   `reservedAt`) until the scan deadline `dispatch.deadline = min(reservedAt
   + st, maximum)`. Dispatch (Start and its retries), the provider's
   execution and attempts, polling (Get) and result retrieval (ReadResult)
   share this one budget. No retry, poll, restart, leader change or
   re-check resets it, and nothing takes a second reservation.
3. **Collection**, one `ct` window from the end of the scan phase:
   `collection = min(scanEnded + ct, maximum)`. In it the run collects and
   freezes its assessment inputs and closes (below).

A run that never dispatches (no reservation was recorded: not authorized,
refused, not eligible in time, revoked or lost before its reservation, or,
before 4L, dispatch off) keeps its original collection deadline, `start + ct`, and
gets no second window. Runs of a binding without a scan block are
unchanged.

**Persisted deadlines.** When the run freezes an `Authorized` scan it writes
`status.scan.deadlines` once: `collectionTimeout` (the frozen `ct`, so a
later binding edit changes no running scan's deadlines), `eligibility`
(`start + ct`) and `maximum` (`start + ct + st + ct`), the absolute end of
the run's scan and collection phases. Each later phase deadline is written
once, when the run enters that phase, and capped by `maximum`: the scan
deadline as `dispatch.deadline` (4E), `scanEnded` (the scan phase's end)
and `collection` (the collection deadline; for a run that never dispatches,
its original deadline). Reconciliation delays never extend a deadline. A
timeout transition uses its deadline as the phase-end time, not the time
the controller notices it: a scan that times out ends at
`dispatch.deadline`, so its collection deadline is `dispatch.deadline +
ct` however late the controller observes it. Any other transition ends the
phase when the controller records it, which is never after the phase
deadline: a terminal state first observed after the deadline is a timeout.
The CRD keeps every persisted deadline written once.

**Polling.** After Start returns an operation, the controller re-checks
authorization (below) and sends Get at most every 15 seconds (a documented
constant) until the operation is terminal or the scan deadline passes. Get
reaches a disabled provider: it uses `Frozen.Continue`, which only needs
the frozen registration UID and release, not new requests. An unreachable
provider is asked again within the deadline. An operation whose key is not
the run's, or whose `attempt` or `max_attempts` exceeds the frozen
`maxAttempts`, is a protocol violation (4E) and is cancelled.

**Result retrieval.** When the operation reports `SUCCEEDED`, its result
reference is checked (contract, payload version, size bound) and recorded
in the run's staging before a byte is read, and the result is read through
the durable transfer of Decision 13 (`scan/transfer`: resumable at the
recorded offset, at most three reads, verified size, SHA-256, a well-formed
`CollectionResult` and a capture that reads back for the frozen
registration), all before the scan deadline. Only then is the scan
`Retrieved`: verified bytes in staging, the end of the scan phase. Provider
completion alone is not success. A result that expired, is gone, fails
verification or is not read by the deadline ends the scan without one
(`ResultLost`, or `ScanTimedOut` at the deadline). `FAILED`, `CANCELED`
without a host request and `UNCERTAIN` end it too: they are execution
errors, never findings.

**Collection.** In the collection window a `Retrieved` result is the run's
collection result: no Collect is sent, and the result is attributed
against the run's frozen inventory exactly as a Collect result is
(Decision 9), captured in the version 3 envelope and evaluated (Decision 5).
The run's denominator never changes. Every other run collects existing
evidence with Collect, bounded by its collection deadline, and assesses it
under the normal freshness rules. That evidence is never attributed to the
scan: the scan disposition says what became of the scan beside it.

**Successful completion.** A scan is complete only when its result was
retrieved and durably captured, not when the provider reports completion.
Durable capture is the published package that retains it (Decision 13): the
package's disposition (frozen with the closure, before publication) says
`Completed` (`ResultAssessed`) exactly when the closure's capture is the
scan's result, so a package that says so exists only once that capture is
durable and assessed. The run's `status.scan.state` moves from `Retrieved`
to `Completed` when that package is published, and the result is then
acknowledged like any captured result. A run that fails before publication
keeps `Retrieved`, publishes nothing and acknowledges nothing; the result
expires at the provider.

**Revocation after dispatch.** Every reconcile of the scan phase re-reads the
binding and the registration before it sends Get or reads a result. The 4H
causes revoke an in-flight scan: the binding's authorization disabled,
removed, re-pinned or without the frozen trigger, the binding deleted, the
effective scope narrowed, or the registration with new requests disabled,
without Scan, deleted or replaced. A registration that is only not Ready,
or at a new revision that keeps the frozen release, does not revoke an
operation that is already running (Get and Cancel still reach it). The scan
ends `Revoked` at once, its result is never read, and the collection phase
begins. A result already `Retrieved` was accepted before the revocation and
is kept (4H): the scan phase is over and nothing is in flight. A scan
revoked after its reservation (Start was or may have been sent) adds the
`ScanRevoked` limitation, so the run's coverage is incomplete and never a
pass while the existing evidence it collects and its attribution are kept.
A scan revoked before its reservation was not performed and adds none
(4J).

**Cancellation.** A scan phase that ends while the operation may still run
(revoked, timed out, a protocol violation, an operation the provider no
longer finds or reports uncertain, the run ended, or, before 4L, dispatch
turned off on the controller that continues the run) records `status.scan.cancellation`
once with `state: Requested`, its `cause` and `requestedAt`, and sends
Cancel at the next reconcile, then Get until the operation is terminal: at
most 5 exchanges in all (the bounded constant of 4H), at least 10 seconds
apart, also to a disabled provider. The states are:

- `Requested`: Cancel sent or being retried, no terminal answer yet;
- `Confirmed`: the provider reported a terminal state (`CANCELED`, `FAILED`
  or `SUCCEEDED`), recorded in `operationState`. A late success confirms
  that work stopped; its result is never read or acknowledged and expires;
- `Unconfirmed`, with its reason: the attempts are exhausted
  (`AttemptsExhausted`), the provider reports `UNCERTAIN` (`Uncertain`) or
  does not know the operation (`NotFound`), the registration is gone or
  replaced so nothing can be sent (`Unreachable`), or no operation identity
  was recorded (`NoOperation`, at once, without a Cancel).

The host never reports a scan stopped without confirmation. The run does not
wait for cancellation: the collection phase starts when the scan phase
ends, and cancellation continues beside it and after the run closes. A
cancellation that completes after closure changes only run status, never
the closed capture or the published package, and an unconfirmed one stays
explicit in status without keeping the run open. A run deleted during its
scan phase sends one best-effort Cancel before its finalizer is released.
A successor without the run's staging fails the run `CaptureLost` (Decision
13) and cancels a recorded operation the same way (`RunEnded`).

**Dispositions.** `status.scan.state` adds `Retrieved` and `Completed` to
4E's states, and an unsuccessful end after dispatch reuses `Revoked`,
`TimedOut`, `Failed` or `Lost` with a reason in the new `ScanCompleted`
run condition (`Unknown` while the operation runs, `True` with
`ResultRetrieved`, `False` with the reason); the `ScanCanceled` condition
reports the cancellation (`Unknown` while requested, `True` confirmed,
`False` unconfirmed). The package disposition
(`konstapel.io/scan-disposition/v1`, unchanged in shape) maps them:
`Completed` (`ResultAssessed`) as above; `Started` for a confirmed
operation whose result was not used, with the reason `ScanFailed`,
`ScanCanceled`, `OperationUncertain`, `ScanTimedOut`, `ScanRevoked`,
`ProtocolViolation`, `ResultLost`, `ScanLost`, `RunEnded` or
`DispatchUnavailable` (written only before 4L); `Requested` and
`NotPerformed` as in 4J. The
cancellation state stays in run status only, because it can change after
the package is frozen.

**Scheduling.** A binding has one active run, so a long scan run holds the
binding's slot until it closes, at the latest by `maximum`. Scheduled times
that pass meanwhile coalesce into one later run (no catch-up burst), and
that run's scan is held by minInterval from the previous reservation. No two
scans of a binding run at once: a reservation also waits until the previous
reservation's scan is known to have stopped (below). The binding's
`scanReservation` records `deadline` with `reservedAt` for information; the
deadline passing does not release the next scan.

**Termination before the next scan (owner decision 2026-12-05).** The
earlier rule, that the next scan waits for the previous scan deadline
"which the provider enforces", is withdrawn. A previous operation's
deadline passing does not establish termination at the provider: the
protocol only carries the deadline in Start and requires no provider to
stop work at it (the reference worker's `activeDeadlineSeconds` is its own
behaviour, not a protocol guarantee), and a cancellation may stay
`Unconfirmed`. That uncertainty is preserved, never assumed away:

- The binding's reservation is replaced by a later run only when the
  reserved scan's termination is `Confirmed`: no Start was sent (no
  `status.scan.dispatch`), the provider reported `SUCCEEDED`, `FAILED` or
  `CANCELED` while the run followed the operation (a scan phase that ended
  with an operation and no cancellation request), or the run's
  cancellation is `Confirmed`. Nothing else, deadlines included, confirms
  it.
- The reserving run records the termination once on the binding,
  `status.assessment.scanReservation.termination` (`state`
  `Confirmed`/`Unconfirmed`, `reason`, `operationID` when one was recorded,
  `observedAt`), in the reconcile that establishes it, so the block holds
  across controller restarts and replicas and after the run is gone. An
  `Unconfirmed` reason is the run's cancellation reason
  (`AttemptsExhausted`, `Uncertain`, `NotFound`, `Unreachable`,
  `NoOperation`), `NotFollowed` (a run closed without following its
  operation, from a controller that did not poll) or `RunDeleted` (the run
  was deleted before termination was established; its one best-effort
  Cancel confirms termination only on a terminal answer). A Start the
  provider refused is `Unconfirmed` (`NoOperation`): an earlier Start whose
  answer was lost may have created an operation the run cannot name. A run
  that finds no record reads the reserving run's status itself (uncached),
  records an `Unconfirmed` result it finds, and treats a reserving run that
  no longer exists as `RunDeleted`.
- While the previous scan or its cancellation is still in progress, a new
  run's scan waits, `Pending` with `ScanDispatched=Unknown`
  (`PreviousScanUnterminated`), within its eligibility deadline, which
  waiting never extends. Once the termination is `Unconfirmed`, the new
  run's scan is `NotPerformed` (`PreviousScanUnterminated`) at once; the
  run assesses existing evidence under the normal freshness rules and its
  package's disposition names the reason. The binding reports
  `ScanReady=False` (`PreviousScanUnterminated`) before any other reason;
  the binding reconciler is triggered by reservation changes.
- **Administrative recovery.** Only a compliance administrator releases the
  block, by naming the exact scan in the binding's scan block,
  `spec.assessment.scan.acknowledgedUnconfirmedScan` (`runUID`, and
  `operationID` exactly when the termination records one). The field is the
  narrowest mechanism consistent with the existing API: the scan block is
  already the only scan authority, writable only by
  `konstapel-compliance-admin` (requesters, provider administrators,
  operators and the built-in roles are denied binding writes), CEL-validated
  under strict field validation, reporting-only for the enforcement epoch,
  and visible in GitOps history and the API audit log. An annotation was
  rejected (no schema or validation, not discoverable) and a dedicated
  request CRD (as for signing recovery) was not needed for one bounded
  acknowledgement. The acknowledgement never confirms that the scan stopped
  (the run's cancellation stays `Unconfirmed`), never bypasses minInterval,
  and releases only the named reservation: a later unconfirmed scan blocks
  again although an old acknowledgement remains in the spec. The
  reservation that relied on it records it
  (`scanReservation.acknowledgedUnconfirmedScan` and the run's
  `status.scan.dispatch.acknowledgedUnconfirmedScan`, with the binding
  generation), written once with the reservation.
- With the defaults (minInterval 24h, timeout 2h) a scan whose termination
  is confirmed releases the next one after minInterval as before; a
  confirmed termination may release it before the previous scan's deadline.

**Budgets across restarts (owner decision 2026-12-05).** The documented
constants stay: Get at most every 15 seconds within the scan deadline, and
at most 5 Cancel or Get exchanges of one cancellation, at least 10 seconds
apart. Both live in run status: the scan deadline is written once, and each
cancellation exchange is recorded (`attempts`, `lastAttemptAt`) before it
is sent, so a restart, a crash between sending an exchange and recording
its answer, or a new leader never resets or exceeds the bound. Until 4L
removed the gate, a controller with the dispatch gate off started no new
dispatch (no reservation, no Start, no Start retry) but kept reconciling
existing operations: a running operation was cancelled and followed with
Cancel and Get, and its termination recorded on the binding.

**A scan narrower than the run (owner decision 2026-12-04, on 4.3.c).** A
scan's effective scope is the binding's targets AND the scan selector, with
the scan checks (4C); the run's inventory is the binding's targets with
every check. With `{}` and no `checks` list they are equal, and the
retrieved result covers every expectation. When the scan is narrower, the
expectations outside it have no evidence in the scan's result.

- **Target** (separately tracked, task 4.5, not part of 4.3; planned as
  [add-narrow-scan-combined-evidence](../../add-narrow-scan-combined-evidence/proposal.md)): keep the full
  frozen run inventory as the denominator; assess the retrieved result for
  the namespaces and checks it was authorized to scan; collect existing
  evidence for the expectations outside that scope under the normal
  attribution and freshness rules; keep provenance so newly scanned and
  previously available evidence stay distinguishable; missing, stale or
  unattributable evidence stays incomplete; neither source may erase
  expectations or override revocation; overlapping observations need a
  deterministic rule (no silent overwrite, no double count). First
  establish whether the current capture envelope can represent both
  sources safely (two collection operations do not necessarily need two
  top-level payloads); a package-contract revision, if needed, is a
  separately tracked change with readers before writers.
- **Interim, for 4.3** (option (a)): the retrieved result is the run's only
  capture and the expectations outside the scan stay missing, so the run is
  incomplete. This is an explicit, documented limitation, never a quiet
  redefinition of the scope contract: status and package name it with the
  stable code `ScanScopeNarrower` (the closure's limitation, a package
  stale scope, and the disposition reason of the `Completed` scan), and the
  documentation says so. It is not the narrow-scan target, which stays
  open.
- **Rejected**: (b) reading and acknowledging the result without assessing
  it, leaving the disposition `Started`.

**Can one package carry both sources? (task 4.5 investigation,
2026-12-05).** Conclusion (B): a package-contract revision is needed. It is
planned as the separately tracked change
[add-narrow-scan-combined-evidence](../../add-narrow-scan-combined-evidence/proposal.md),
readers before writers. The version 3 capture envelope itself does not
change: each source stays one ordinary version 3 envelope.

What the contract represents today:

- *Capture envelope version 3* (`internal/collector/envelope.go`). Fixed,
  strictly decoded members (`version`, `provider`, `payloadVersion`,
  `evaluatorVersion`, `registration`, `payload`). For a registered provider
  the payload is exactly one provider result's bytes (their digest is the
  `ResultReference`'s), or the host's projection of them when attribution
  withheld items (3.3). 0.5.0 writes these envelopes (CHANGELOG 0.5.0,
  tasks 3.1 and 3.3), so the exception Decision 10 used (no release writes
  version 3) no longer holds: a new member needs a new envelope version.
  The Kyverno payloads 2 and 3 belong to the built-in provider, which
  serves no scans.
- *Provider result* (`CollectionResult`, protocol revision 2): evidence
  items (`id`, (subject, check) attributions, `observed`, opaque `details`),
  supplements and per-subject or per-check limitations. The kit parser
  refuses unknown members and repeated ids. Nothing records which operation
  produced an item.
- *Attribution and freshness*: the host attributes items per (subject,
  check) against a frozen inventory (Decision 9); freshness is the
  evaluator's (evaluation time not after the closure, its stale scopes);
  limitations stay per expectation.
- *Provider record version 1* (`provider-record.json`): one result identity
  (`resultSizeBytes`, `resultSha256`, `projected`), one attribution summary
  (`withheld`, `diagnostics`), one evaluator answer and assessment, one
  `uncaptured` reason. Strict, and version 1 only.
- *Scan disposition* (`konstapel.io/scan-disposition/v1`, `summary.json`):
  informational, open reason set, not parsed by 0.5.0 readers.

What released readers do (the 0.5.0 sources of `envelope.go`, `record.go`,
`attribution.go`, `evaluate.go` and the replay paths are unchanged on main):

- 0.3.0 refuses every registered package (`unsupported capture version 3`)
  and 0.4.0 too (`UnknownProvider`: only Kyverno is installed), both checked
  with their `s3store.ValidatePackage` on the retained package
  `testdata/providers/replay/package`.
- 0.5.0 and main validate and replay a registered package from
  `capture.json`, `provider-record.json` and `evaluation.json` only
  (`validateRegistered`, `external.ReplayPackage`, `c2p.ReplayPackage`).
  `publication.VerifyDir` accepts any inventoried file. No reader compares
  `resultSha256` with the captured payload.

Probes (tests that change no behavior; identical results on main and on a
v0.5.0 worktree):

- `TestRegisteredPackageReadersAndASecondSource`
  (`internal/controller`): a second inventoried capture beside a version 1
  record, even one that is not a capture at all, is validated and replayed
  without error and never read. A combined package with record version 1
  would be published and replayed as the scan result alone: unsafe. A
  record of version 2 is refused by storage validation and replay: a safe
  gate.
- `TestRecordReadersRefuseALaterRecordShape` (`internal/provider/external`):
  `ReadRecord` refuses version 2 and unknown members such as `sources`.
- `TestCollectionResultRefusesPerItemProvenance`: an evidence item with a
  `source` member is refused, so provenance inside a result needs protocol
  revision 3 on both sides.
- `TestMergedResultsReadAsOneResult`: one host-merged payload of the two
  results is attributed and assessed as a single result with no source, its
  digest is neither result's, and two results that reuse an item id cannot
  be merged without renaming the provider's items. Released readers would
  read it silently as one result: unsafe.

(Since add-narrow-scan-combined-evidence task 2.3 this build reads record
version 2 and refuses a second capture beside a version 1 record; the
first two probes now pin that, and the 0.5.0 behavior above was checked
again against a v0.5.0 worktree.)

So one envelope cannot carry both sources with per-observation provenance
without a new envelope version or protocol revision, and a second envelope
cannot be added without a record version that released readers refuse. Two
collection operations then need two capture documents, not two top-level
payloads in one document, and one new provider record version that binds
them: the plan in add-narrow-scan-combined-evidence (Decision 1).

Overlapping observations (owner product choice, recorded there as Decision
2 and its task 1.1): recommended, partition the expectations so the scan's
result is attributed only to the scan's authorized expectations and
`Collect` is sent only for the others, each expectation then having
exactly one source (no overwrite, no double count; crossing items withheld
whole with a diagnostic), and no fallback to existing evidence inside the
scan's scope. Alternatives: collect everything and prefer the scan with
superseded existing evidence recorded; freshest observation wins
(rejected for v1).

Found on the way: the interim collection attributes a retrieved scan
result against the run's whole inventory (`external.ScanCollection` is
given `p.Inventory`), not against the scan input's expectations. A provider
that reports evidence for a run expectation outside the scan's authorized
scope has it accepted as scan evidence, while the `ScanScopeNarrower`
message, computed from the scan input, says those expectations have no
evidence. The interim stayed as merged for this investigation (owner
instruction for this task); add-narrow-scan-combined-evidence task 2.1
fixes it without a package shape change: `ScanCollection` attributes
within the scan's partition of the inventory (`ScanPartition`,
`AttributeWithin`), the inventory stays the denominator, items outside
the partition are withheld with an `OutsideScanScope` diagnostic, and the
package retains the projection to the partition (`ProjectWithin`), so a
replay against the recorded inventory accepts the same evidence.

**As implemented (task 4.3, except 4.3.a).** `status.scan.deadlines`
(`collectionTimeout`, `eligibility`, `maximum`, then `scanEnded` and
`collection`) and `status.scan.cancellation` (`state`, `cause`,
`requestedAt`, `attempts`, `lastAttemptAt`, `operationState`, `reason`) with
CEL rules that keep each written once and a final cancellation state
unchanged; `Retrieved` and `Completed` states; the `ScanCompleted` and
`ScanCanceled` conditions; the binding's `scanReservation.deadline`, and
(owner decision 2026-12-05) its `runName`, `termination` and
`acknowledgedUnconfirmedScan`, each written once per reservation (CEL), the
spec's `acknowledgedUnconfirmedScan` and the run's
`status.scan.dispatch.acknowledgedUnconfirmedScan`. The termination rules
are `internal/controller/assessment_scan_termination.go`
(`runScanTermination`, `recordScanTermination`, `heldScanTermination`,
`acknowledgement`), used by `reserveScan`, the run reconciler and the
binding's `ScanReady`. The
scan phase is `internal/controller/assessment_scan_phase.go` (`pollScan`,
`retrieveScan`, `advanceCancellation`, `cancelOnDelete`); `Get`, `Cancel`,
the result transfer and its collection are `external.GetScan`,
`CancelScan`, `RetrieveScanResult` and `ScanCollection`, and in-flight
revocation is `Frozen.RevokesScan`. The constants are `scanPollInterval`
(15s), `scanCancelAttempts` (5) and `scanCancelRetry` (10s). A run whose
scan collection window passed before collection started closes at once
with an incomplete collection (`deadline`). The dispatch gate stayed until
4.3.a (4L).

#### 4L. Removing the dispatch gate (owner decision 2026-12-08)

The owner decided on 2026-12-08 to remove `--experimental-scan-dispatch`
(task 4.3.a) once the prerequisite changes were merged (#492, #494, #495,
#496, #497, #498, #501) and validated together without the flag.

- **Authorization only.** No controller setting turns dispatch on or off.
  A binding's `Enabled` block is the only authorization. An omitted block
  or `mode: Disabled` never scans: no staged input, no reservation, no
  Start, for every trigger. Removing the gate enables nothing a binding
  does not authorize. `ExternalProviders.ScanDispatch` and
  `ProviderCatalog.ScanDispatch` are removed, and with them the gate-off
  paths: `NotPerformed`/`DispatchUnavailable` at the freeze, `Lost`/
  `DispatchUnavailable` for a run continued with the gate off, and the
  binding's `ScanReady=False` (`DispatchUnavailable`).
- **Readers keep the old values.** `ReasonScanDispatchUnavailable` stays a
  constant, the cancellation cause enum keeps `DispatchUnavailable`, and
  the disposition reason grammar is open, so run status, cancellations and
  packages written by earlier builds stay valid and readable. A scan an
  earlier build recorded `NotPerformed` is never dispatched later; a
  cancellation it requested advances as any other. A binding condition with
  `DispatchUnavailable` is replaced at the next binding reconcile.
- **Upgrades with the removed flag.** Chosen: accept and ignore for one
  release (conservative). `--experimental-scan-dispatch` (or `=true`) is
  accepted, ignored and logged as deprecated; a later release refuses it
  as an unknown flag. `--experimental-scan-dispatch=false` fails startup
  with an error that names how to keep scans off (binding `mode: Disabled`,
  no block, or no `Scan` on the registration), because ignoring it would
  start scans the operator turned off. Rejected: failing fast for `true`
  too (a Deployment patched for a main build would crash loop on an
  upgrade that changes nothing for it), and treating `=false` as a
  remaining off switch (it would keep a gate-off path). Only builds of main
  had the flag; no release and no chart value.
- **Assessment failure and the operation are separate.** A run that fails
  during its scan phase, for example `CaptureLost` when a successor has no
  staging (Decision 13), is an assessment outcome: no package, no
  acknowledgement. Its operation keeps its own lifecycle: the run keeps
  `status.scan.operation`, `dispatch` and the binding's reservation, ends
  the scan `Lost` (`RunEnded`) and requests cancellation; the binding records
  the termination when the cancellation ends, and the next scan waits for a
  confirmed termination or the exact acknowledgement (4K). Verified on the
  way: a failed run released its retention finalizer at once, so an
  operator who deleted it during its cancellation ended the cancellation
  and left the binding to find the run gone, `Unconfirmed` (`RunDeleted`)
  without the operation identity. Fixed: a terminal run keeps its
  finalizer while it holds the binding's reservation without a recorded
  termination (`releaseDone`), so a deleted run records `RunDeleted` with
  the operation identity first.
- **Unchanged.** `ScanScopeNarrower` stays in status and packages until
  add-narrow-scan-combined-evidence: a narrow scan can leave otherwise
  covered expectations missing. The overlap block for an unconfirmed
  termination, the budgets and the phased deadlines are unchanged.

### 5. Frozen results, evaluation and C2P

Check content for a registered reporting contract uses the shared
reporting-only check definitions owned by `add-assessment-provider-contract`
group 6 (owner decision 2026-11-27): the same signed bundle payload, verification
and closure as every other provider, with compatibility judged against the
selectable contracts through the same `Registry.Select` gating the targeting
resolver uses, the external `Catalog` contributing registered contracts. This
change defines no content format or allowlist of its own. By owner decision
2026-11-28 (that change's Decision 8, option a), registered contracts are
validated during selection and are not part of any bundle acceptance key:
registration changes requeue the bindings whose content names that provider and
never cause a bundle to be verified again. A registered provider's check kinds
and parameter schemas come from its endpoint's description of the frozen
release; they are checked against the run's definitions when work is
dispatched (3.1), never reused for another release.

Transfer only authorized scope; source-specific extraction happens in the
provider, with host validation before summaries, package export or diagnostics.
Independent inventory and producer coverage metadata prevent empty/partial
results from becoming success. Preserve raw outcomes and source evaluation times.

Provider retains bounded staging until acknowledgement of durable host capture,
or explicit handoff expiry. A failed transfer can resume the same immutable bytes.
Persist enough digest/identity state to avoid acknowledging only an in-memory
buffer. Host RunContent, storage, signing and retention remain authoritative.

Evaluate shares semantics with the provider's C2P-facing adapter. The reference
deployment separates a source-reading worker from a credential-free evaluator
with denied source egress, rather than claiming an RPC method is a sandbox.
The host reaches that evaluator directly at the registration's evaluator
endpoint, never through the worker (Decision 11).
The C2P bridge uses prepared projected inputs and invokes the compatible evaluator;
it never starts scans or forwards source credentials. C2P does not acquire native
OCI discovery through this change.

Offline replay means no source or registry dependency: an operator must already
have installed a compatible evaluator, reachable locally within the deployment.
The external service is still an execution dependency; this is not an air-gapped
single-file executable promise. Record implementation digest and semantic versions.
Never download historical executables from a package. Keep compatible evaluator
deployments available for retained formats or return explicit replay-unavailable.
Previously published packages remain immutable.

**Implemented in 3.3.** A run evaluates the payload its package retains:
the captured result when attribution withheld nothing, otherwise the
host's projection of it to the accepted items, which is then not
acknowledged (its bytes were not captured) and expires. A run reads an
observation's subject as an inventory subject UID. Observations are
assessed against the frozen inventory and the payload's attribution and
never widen it. The package keeps the registered capture, the stored
evaluation and a provider record (frozen identity, inventory, scope view,
evaluation inputs, the evaluator's observations as received and their
assessment). Replay retrieves and checks the stored evaluation without an
evaluator (`Unavailable`) and recomputes only through an operator-installed
evaluator of the same contract and evaluator version, possibly of another
release (`Recomputed`); anything else is an explicit error.

### 6. Upgrade, disable and uninstallation

Freeze registration UID, configuration revision and implementation identity per
operation. Endpoint upgrades must retain advertised compatible behavior or reject
old operations explicitly. An incompatible release uses a separate registration/
endpoint; no in-flight migration by silently changing versions.

Disabling registration blocks new starts but permits bounded reconciliation,
cancellation and result handoff for existing work. In-flight scans of a
disabled provider are cancelled (Decision 4H); Cancel and Get still reach it. Drain before removing the
provider chart. Lost services yield explicit incomplete/unavailable evidence;
Konstapel does not recreate the service. Retained packages survive uninstall.
Rollback must preserve required capture readers and compatible evaluators.

**Exercised in 5.3.** Unit tests (`assessment_external_lifecycle_test.go`)
and the `providers` live group cover the upgrade recipe with a run in flight,
ambiguous registrations, drain after a disable, uninstall at each stage, and
retained replay against compatible and removed evaluators. Operator steps
and rollback limits are in `docs/integration/external-provider-chart.md`
(Upgrade, drain and uninstall). Evaluation and acknowledgement of a captured
result re-check the registration (`Frozen.Continue`), as collection does.
If it is removed or replaced after capture, no Evaluate is sent and the run
fails `EvaluationUnavailable` (`registration`) with nothing published or
acknowledged. If that happens after publication, the result is not
acknowledged and expires. Disabled still hands off.

### 7. Reference providers and future Prowler shape

Deliver a reporting service and a synthetic scan provider that creates temporary
Jobs. Examples exercise the same public protocol, use separate identities, and
are explicitly test/demo artifacts absent from default production registration.
They establish an authoring recipe, not support for any real scanner.

A future Prowler provider is a small operator plus temporary pinned CLI Jobs:
approved AWS target -> scan request -> Job -> machine-readable results -> durable
capture. It needs no Prowler UI, API database or queue stack. AWS workload identity
belongs to scan Jobs, with centrally approved roles/targets. Measure resource and
API usage before setting defaults. Model denied regions/checks and scan execution
errors separately from findings; clean Jobs only after capture acknowledgement.
Actual AWS target APIs, IAM policies, report-version correlation, OSCAL mappings
and live account acceptance belong to a separately proposed Prowler integration.

Kyverno/Trivy evidence adapters need not create Jobs or introduce another operator.
Their deployment can be a simple provider service; engine/scanner lifecycle stays
with its existing owner. Remote Kyverno enforcement is not included here.

### 8. Authoring documentation is a deliverable

Extend docs/assessment-providers.md with links to a dedicated external-provider
guide and versioned protocol reference. Include a quickstart from an independent
directory/module, capability tables, authentication setup, schemas, error taxonomy,
limits, idempotency/cancellation, results handoff, replay compatibility and C2P.
Provide OCI build/sign/SBOM/provenance instructions, chart installation and digest
verification, upgrade/drain/uninstall procedures, and permission troubleshooting.

Run the documented commands in CI against the reference examples. Conformance
must cover malformed inputs, scope leakage, incompatible versions, credential
rotation, canceled/duplicate operations, lost responses, partial results, bounded
transfer and deterministic replay. Required installed-image acceptance proves the
real controller consumes the protocol; a unit-only mock is insufficient.

### 9. Host-frozen inventory and attribution: protocol revision 2

Owner decisions 6b and 6c (2026-11-27). Revision 1 left inventory, attribution
and the result format to the provider: `CollectRequest.inventory` was opaque
provider input and a staged result an opaque JSON object, so the host could
not tell which subject or check evidence belonged to, or what was missing. An
earlier 3.1 attempt stopped on that gap.

**Inventory.** The host derives the inventory and freezes it before dispatch;
the provider never defines it. For the supported Kubernetes scope it lists the
scope's namespace identities and the workload instances in them. Each subject
has its stable UID, its namespace UID, its resource (`group/version/resource`,
empty group for core), its name, a host revision of the state checks can read
(the spec, labels and annotations digest, never `resourceVersion`) and the
names of the checks expected for it. The expected (subject, check) pairs are
the collection's denominator. Only these fields are projected: no labels,
specs, images or owners cross the boundary. A provider that needs more reads
its own source under its own authority. Namespaces alone are insufficient,
because a namespace-only scope can neither attribute workload evidence nor
detect a missing workload.

The host builds the inventory at run start from targeting, the listed
workloads and the reporting-only check definitions of the shared content
extension (provider-contract group 6). Which resources each check expects
evidence for must come from that content, never from provider reports: each
check definition declares them as `spec.resources` (that change's Decision 8,
reconciled 2026-11-28). The
derivation is wiring (task 3.1); the collection seam takes the inventory as
input. The inventory travels in the Collect request, so one
message bound applies. An inventory larger than the negotiated bounds is not
dispatched: the collection is explicitly incomplete, never truncated. A
chunked inventory upload would be a later additive revision. Cloud accounts,
regions and other non-Kubernetes targets need their own target contract and
are out of scope here.

**Supplements.** A provider may report subjects it discovers itself, such as
containers or images of a workload, only when the inventory allows
supplements, and only under a frozen workload subject (the scope rule). A
supplement never changes the denominator (the completeness rule). A frozen
expectation is attributable only through evidence attributed to that frozen
subject. A supplement's own expectations (its parent's checks) are reported
separately, and their evidence or gaps never make a frozen expectation
complete or passing. Reports never define their own denominator.

**Attribution envelope.** At revision 2 a staged result is a `CollectionResult`
document, the proto3 JSON mapping of that message. It lists evidence items and
the supplements and subject limitations the provider reports. Each evidence
item has an id, its (subject, check) attributions, the source observation time
and `details`. `details` is a JSON object (`google.protobuf.Struct`) and the
only opaque, source-specific part; the payload version versions it. The
document is the result's bytes, so its size and digest are verified and its
transfer resumes like any result, and the capture keeps exactly those bytes.
The kit checks its structure strictly on both sides: unknown fields, bounds,
unique ids and valid times.

The host validates attribution against its frozen inventory before anything
is used:

- evidence is accepted only when every attribution names an inventory subject
  (or an accepted supplement) and a check expected for it. An item that mixes
  in-scope and out-of-scope attributions is withheld whole, because its
  details can carry the other subject's data;
- out-of-scope subjects, unexpected checks, disallowed or orphaned supplements
  and malformed items become bounded diagnostics, never evidence;
- an expectation without accepted evidence is missing, with the provider's
  limitation when it gave one, and never a pass;
- diagnostics name item locations and reasons, never provider-supplied
  identifiers or details, because they reach operator status.

Collection computes no outcomes. Evaluation (3.3) receives the captured
document and the frozen inventory.

**Why revision 2.** The owner allowed additive revision-1 fields only if
negotiation made the new contract mandatory for this path and older peers
demonstrably rejected unsupported use. Tests against main's generated v1 code
and kit (0ddcaa5) as the old peer showed:

- unknown fields: a revision-1 `CollectRequest` carrying a new field 6 decodes
  without error, the kit server serves it, and the handler never sees the
  field. A revision-1 host accepts a `ResultReference` carrying a new field 8
  and drops it. Additive revision-1 fields are silently ignored;
- the revision check: a revision-1 kit server refuses a revision-2 request with
  `UNSUPPORTED_PROTOCOL_VERSION` before any handler runs;
- `CheckCompatibility`: a revision-1 host refuses a provider serving only
  revision 2. It accepts one serving revisions 1 and 2, at revision 1.

So the inventory and the envelope are revision 2 of `konstapel.provider.v1`:
additive messages in the same package, made mandatory by the revision. The kit
speaks and serves revision 2 only, and a kit server refuses a description that
lists another revision, so no revision-1 host can collect without an
inventory. Collect requires an inventory. Revision-1 peers fail explicitly as
`UnsupportedProtocolVersion` in both directions. No release speaks revision 1
(0.3.0 has no `pkg/providerkit`), so no dual-revision window is kept. The
opaque revision-1 `CollectRequest.inventory` field is removed and reserved.

### 10. Frozen registration identity in the capture envelope

Owner decision 6d. A capture of a registered provider records what is needed
to interpret it: the registration name, UID and configuration revision, the
release digest (the implementation), and the protocol and its revision. The
envelope already records the provider contract, payload version and evaluator
version. Evaluator endpoint configuration is configuration, not identity, and
is not recorded.

The identity is a `registration` member of the version 3 envelope, not a new
version 4, because:

- released readers reject every version 3 document. 0.1.0 to 0.3.0 have no
  envelope reader: `CaptureVersion` accepts 1 and 2, `CaptureV2.Validate`
  requires 2 and `assessment.Reconcile` requires 1. Running 0.3.0's readers on
  a version 3 document with the member confirmed it;
- no retained version 3 artifact depends on the current shape. No production
  code writes an envelope (Kyverno writes version 2; only tests build
  envelopes), and no saved testdata capture is version 3;
- unreleased readers reject the member. Main's envelope decoding is strict, so
  `ReadCapture` fails with `ErrUnsupportedCapture` (`unknown field
  "registration"`). The published main commit builds read it the same way and
  write no envelope.

Inside the member every field is required. Only readers that support
registered providers accept it: the built-in registry refuses any capture
carrying it, and a registered contract is never read without it. A capture
read against another registration UID, revision or release fails explicitly.

### 11. Separate evaluator endpoint

Owner decision 2026-11-27. Evaluation uses its own explicit endpoint with its
own authenticated identity, so evaluator isolation can be tested without
trusting a worker to forward evaluation.

- API: an additive `spec.evaluatorEndpoint` (a Service, `serverName` and
  `serverTrust`, shaped like `endpoint`) is required exactly when
  `capabilities` include Evaluate and is forbidden otherwise. `spec.endpoint`
  becomes the source endpoint, required exactly when Collect or Scan is
  allowed. An Evaluate-only registration, such as replay after the worker is
  gone, therefore names only an evaluator. The two endpoints must name
  different Services and different server names. Both follow 2.1's
  conventions: they are mutable, each change is a new revision that only new
  work uses, and work freezes the revision's endpoints.
- Probing describes each endpoint against its own expectation. The source
  endpoint serves the allowed Collect and Scan and writes the payload version.
  The evaluator serves Evaluate and reads the payload version. Both report the
  same provider contract, evaluator version and release digest. Either failing
  makes Available or Compatible False with the endpoint named. Ready and
  selection need both.
- The host sends Collect, Scan, ReadResult and Acknowledge only to the source
  endpoint, and Evaluate only to the evaluator endpoint.
- The evaluator workload holds no source credential and has no source network
  access; the worker keeps collection and scans. In the reference chart the
  worker stops serving and forwarding Evaluate. The evaluator authorizes the
  host identity directly, admits the host namespaces, and still has no token
  and no egress. Live acceptance calls the evaluator as the host.
- Registration checks identities, not isolation: two Services can select the
  same pods. The platform's separate deployment is the isolation boundary, as
  it is for release digests.

### 12. Self-contained collection seam

Owner decision 6d. `external.Collect(ctx, dialer, frozen, inventory, limits,
deadline)` is merged, tested, before it is wired into assessment runs:

1. `Frozen.Continue` checks the current registration before anything is
   dispatched.
2. Bounds: the deadline is the earlier of the argument and the limits'
   timeout. Result bytes, subjects and evidence items use the stricter of the
   host's limits and the provider's advertised ones; an inventory beyond them
   is not dispatched.
3. One authenticated connection: Describe (checking the frozen
   implementation), Collect, then ReadResult, within the same deadline. The
   returned collection is the single result seam that 3.2 extends with durable
   capture, Acknowledge and resume; the seam itself never acknowledges.
4. Every failure (registration gone, unavailable or incompatible endpoint,
   deadline, malformed or oversized result, digest mismatch, expired result,
   provider gone mid-transfer) is an explicit incomplete collection with one
   bounded limitation and no evidence. When the host context ends (leadership
   loss, shutdown) the seam returns an error, and nothing is recorded.
5. Attribution validation (Decision 9) yields accepted evidence, missing
   expectations and diagnostics.
6. The capture is the version 3 envelope with the registration (Decision 10)
   and the staged bytes verbatim, read back through the frozen identity before
   it is returned.

Task 3.1 wires the seam into assessment runs: a run whose binding resolves to
a registered reporting-only contract freezes the registration and the
inventory at start and calls `external.Collect` once while Collecting.

**Interim terminal state until 3.3** (owner decision 2026-12-02). Evaluation
and export of registered captures belong to 3.3, so a closed external run
cannot publish a package. Until then it ends `Failed` with `Published=False`
and reason `EvaluationUnavailable`, keeping its evidence summary and
conditions. Its staged capture is discarded with the staging and its result is
never acknowledged, so the provider keeps it until `expires_at` (durable
capture is 3.2). No new phase, condition or diagnostic-only package is added
for this; 3.3 replaces the end with evaluation and publication
(done: an evaluator that is not allowed, unavailable or incompatible keeps
`EvaluationUnavailable`).

**Runs without a capture** (owner decision 2026-12-03, option a). An
inventory without subjects has nothing to collect: it mirrors a built-in run
without targets exactly, an `Assessment` whose evidence is `NoTargets` (or
`Incomplete` with host limitations as stale scopes), with the provider record
(`uncaptured`, `NoSubjects`) and no capture. An incomplete collection
(malformed, deadline, provider gone, registration removed, incompatible)
closes without a capture and follows the incomplete/diagnostic package contract built-in runs use when
their evidence cannot be evaluated (as for unavailable content): the run is
packaged as a `Diagnostic` with reason `CollectionIncomplete`, every expected
observation missing, the stop reason and limitations recorded, and the
provider record kept with `uncaptured` set and no capture. It publishes like
any run and ends `Completed`, `Published=True`, `EvidenceComplete=False`,
export `Diagnostic`: publication succeeds while the assessment stays
`Incomplete`, never complete, compliant or evaluated. No evaluator is called
and nothing is acknowledged. Replay returns the stored evaluation
(`Unavailable`). `Failed` remains only for what fails built-in runs too
(`CaptureLost` staging loss, export failures).

**Reference provider subjects** (owner decision 2026-12-02). The reference
provider attests workload subjects: its worker reads each workload of the
inventory (a resource its check definitions declare, Deployments by default)
from the Kubernetes API with get, list and watch on exactly the chart's
`worker.workloadResources`, plus get on namespaces for the namespace subjects
of the quickstart and the host-driven reference flow. A workload resource it
may not read is a limitation, never evidence. Its evaluator keeps no token, no
permissions and no egress. Check definitions gain no namespace-subject
support.

### 13. Durable result transfer and acknowledgement

Task 3.2 makes the result seam of Decision 12 durable. A staged result is
immutable, so its transfer is resumable rather than repeated:

- **Recorded before reading.** When Collect returns a checked
  `ResultReference`, the host records it in the run's staging
  (`external-transfer/result.json`, synced) before it reads a byte. A run
  with a recorded transfer sends no second Collect: after Continue and a
  Describe against the frozen identity it resumes that result.
- **Offset.** Whenever a read is interrupted, the bytes received so far are
  recorded (`result.part`, synced); the resume offset is their length. An
  interrupted stream resumes on a new connection, at most three reads per
  collection attempt, within the collection deadline. A process killed
  mid-stream resumes at the last recorded offset; bytes after it are read
  again.
- **Verification.** Bytes are evidence only when the complete transfer has
  the recorded reference's size and SHA-256 and is a well-formed
  `CollectionResult`. A recorded prefix or provider bytes that do not
  complete that digest are `digest-mismatch`; more bytes than the size
  are refused. Nothing partial is ever used.
- **Expiry.** A recorded reference whose `expires_at` passed is not read:
  the collection is incomplete (`result-lost`), as it is when the provider
  answers `RESULT_EXPIRED` or `NOT_FOUND` (a provider that lost its
  staging). Lost evidence is never an empty result or a pass.
- **Restart and leader change.** Staging is per-Pod working storage
  (Kubernetes and the evidence destination hold durable state). A
  controller restarted with its staging resumes the recorded transfer. A
  successor without it (another Pod after a leader change) has no frozen
  plan and ends the run `CaptureLost`, as built-in runs do. It never
  collects again, and the provider's result expires unacknowledged.

**Acknowledge means durable capture.** The host acknowledges a result only
after its capture is durably recorded where a successor can read it (the
published package in the evidence destination), and only for captured bytes
whose size and digest match the reference (`external.Acknowledge` checks
them before sending; the provider checks them again). Per-Pod staging is
not durable capture. Acknowledge is idempotent: a result the provider
already released or let expire counts as released. Under the interim
terminal state of Decision 12 the capture is discarded, so the host does not
acknowledge it. The closure records the result's identity, size, digest and
expiry for acknowledgement once 3.3 publishes captures, and the run's status
states when the provider releases it; the result identifier itself stays out
of status, like every provider-supplied identifier.

**Provider cleanup contract.** A provider serves a staged result unchanged
until the host acknowledges it, which releases it, or until `expires_at`;
afterwards reading it is `RESULT_EXPIRED` or `NOT_FOUND`. The reference
provider releases on Acknowledge and drops expired results whenever its
staging is used, so an unacknowledged result never outlives its window by
more than the next call. Its staging is in memory (one replica): a worker
restart loses unacknowledged results, which the host reads as lost
evidence.

## Risks / Trade-offs

- More services and TLS configuration -> reference chart and diagnosed readiness.
- Provider compromise -> separate identities, source scope, transport authorization
  and output validation; signatures establish publisher identity, not correctness.
- In-flight upgrades -> immutable operation identities and compatible draining.
- Scanner creep -> binding-authorized, run-frozen scans with a canonical input
  that has no free-form member and no provider parameters (Decisions 4F, 4G);
  no general command runner.
- Revocation is asynchronous -> dispatch re-checks, cancellation with
  requested/confirmed/unconfirmed states and documentation that work already
  done cannot be undone (Decision 4H).
- Unknown fields under non-strict field validation are pruned with a warning,
  not rejected -> documented commands use strict validation; nothing pruned
  is stored or honored (Decision 4G).
- Premature cloud abstraction -> synthetic scan example; real cloud scope deferred.
- Replay depends on retained evaluator support -> documented compatibility matrix
  and explicit unavailable results, never silent reinterpretation.
- Inventory and attribution volume -> negotiated bounds and explicit incomplete
  collections; a larger scope needs a later chunked revision, never truncation.
- Endpoint separation is configuration -> live isolation acceptance on the
  reference deployment; registration claims no attestation.

## Migration Plan

1. Finish shared contract seams; add protocol and reference kit without changing
   the default Kyverno path.
   Protocol revision 2, the capture registration identity and the unwired
   collection seam land before run wiring; revision-1 peers fail explicitly.
2. Ship registration readers, client and authenticated reference charts.
3. Prove reporting capture/export and optional scan recovery in required CI.
4. Publish executable authoring documentation and compatibility matrix.
5. Enable external providers only through explicit administrator installation.
   Disabling the extension preserves existing built-in assessments and packages.

## References

- https://openbao.org/docs/plugins/plugin-installation/ (OCI binary distribution)
- https://github.com/prowler-cloud/prowler/blob/master/Dockerfile (standalone CLI)
- https://github.com/prowler-cloud/prowler/tree/master/contrib/k8s/helm/prowler-app
  (full application chart; not required by the proposed CLI Job architecture)
