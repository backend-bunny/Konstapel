# External provider protocol reference

This is the reference for `konstapel.provider.v1`, the wire contract between
Konstapel (the *host*) and an independently installed assessment provider
service. It comes from the
[`add-external-assessment-providers`](../../openspec/changes/archive/2026-12-08-add-external-assessment-providers/proposal.md)
change. To build a provider that speaks it, follow the
[reporting quickstart](external-provider-quickstart.md).

**Status.** The protocol definition, the public Go types and the Go
authoring kit are implemented and tested. The administrator-owned
`AssessmentProvider` registration API exists
([assessment providers](../assessment-providers.md#registration-is-code-not-data)),
and a controller configured for external providers probes registrations and
selects them ([registration, selection and status](#registration-selection-and-status)).
Assessment runs of a registered reporting-only contract collect through
the host's collection seam (`external.Collect`,
[collection seam](#host-collection-seam) and
[runs](#assessment-runs-of-registered-providers)), but nothing evaluates,
exports or publishes their captures yet: evaluation, export with the
acknowledgement of durably captured results, and replay are later tasks of
the change. Nothing on this page installs a provider. Konstapel's
only supported provider is still the in-tree Kyverno provider
([assessment providers](../assessment-providers.md)).

## Sources of truth

| Artifact | Role |
| --- | --- |
| [`proto/konstapel/provider/v1/provider.proto`](../../proto/konstapel/provider/v1/provider.proto) | The language-neutral contract. Generate a client or server for any language from it. Its comments are normative. |
| [`pkg/providerapi/v1`](../../pkg/providerapi/v1) | Go code generated from the proto (`providerv1`). |
| [`pkg/providerkit`](../../pkg/providerkit) | The Go authoring kit. `Server` enforces the protocol around a provider's handlers, `Client` is the host side, and `NewServerTLS`/`NewClientTLS`/`NewClientTLSFrom`, `ServerOptions`/`DialOptions` and `TransportLimits` configure the transport. |
| [`proto/konstapel/provider/v1/testdata/wire`](../../proto/konstapel/provider/v1/testdata/wire) | Wire fixtures. Each case is one message as protojson and as its binary encoding, plus the outcome a conforming implementation must reach. Use them to test an implementation in another language. |

The tables on this page marked *generated* are produced from the proto
descriptor, the proto comments and the kit's constants by
`TestProtocolReference` in `pkg/providerkit`, which `task test` runs. If the
protocol and this page disagree, that test fails. After a deliberate protocol
change, regenerate them with
`devbox run -- go test ./pkg/providerkit -run TestProtocolReference -update-protocol-doc`.

`pkg/providerapi/v1` and `pkg/providerkit` import nothing from Konstapel's
`internal/` or `api/` packages. They are the only Go surface a provider
builds on. The controller's internal provider types are not a stable SDK.

## Service

A provider serves the `AssessmentProvider` service. It implements `Describe`
plus the RPCs of each capability it declares. Every other RPC fails with
`ERROR_REASON_UNSUPPORTED_CAPABILITY`.

<!-- BEGIN GENERATED: rpcs -->
| RPC | Shape | Capability | Request | Response |
| --- | --- | --- | --- | --- |
| `Describe` | unary | none (always served) | `DescribeRequest` | `DescribeResponse` |
| `Collect` | unary | `CAPABILITY_COLLECT` | `CollectRequest` | `CollectResponse` |
| `Start` | unary | `CAPABILITY_SCAN` | `StartRequest` | `StartResponse` |
| `Get` | unary | `CAPABILITY_SCAN` | `GetRequest` | `GetResponse` |
| `Cancel` | unary | `CAPABILITY_SCAN` | `CancelRequest` | `CancelResponse` |
| `ReadResult` | server stream | `CAPABILITY_COLLECT` or `CAPABILITY_SCAN` | `ReadResultRequest` | `ReadResultResponse` |
| `Acknowledge` | unary | `CAPABILITY_COLLECT` or `CAPABILITY_SCAN` | `AcknowledgeRequest` | `AcknowledgeResponse` |
| `Evaluate` | bidirectional stream | `CAPABILITY_EVALUATE` | `EvaluateRequest` | `EvaluateResponse` |
<!-- END GENERATED: rpcs -->

### Capabilities

*Generated.* A provider declares at least one capability. The host uses one
only when the provider declares it and the host's expectation (later, the
provider registration) allows it. The kit's `Client` sends no request
outside both.

<!-- BEGIN GENERATED: capabilities -->
| Value | Number | Meaning |
| --- | --- | --- |
| `CAPABILITY_COLLECT` | 1 | Collect, ReadResult and Acknowledge: read-only collection of existing evidence. |
| `CAPABILITY_SCAN` | 2 | Start, Get, Cancel, ReadResult and Acknowledge: explicitly requested fresh evidence. A host uses it only when the provider registration allows it and the run's frozen scan authorization, from its binding, permits the scan. An AssessmentRequest never enables one. |
| `CAPABILITY_EVALUATE` | 3 | Evaluate: pure evaluation of frozen payloads. |
<!-- END GENERATED: capabilities -->

### Describe

`DescribeRequest` carries only the request header.
`DescribeResponse` returns:

- `provider`: the provider's name, a lowercase DNS label of at most 63
  characters, and its contract version (at least 1);
- `protocol_versions`: the revisions of major version 1 it serves;
- `evaluator_version`: its evaluation semantics (at least 1);
- `payload`: the payload version it writes, and the versions it reads.
  `read` always includes `write`, because readers ship before writers;
- `capabilities` (at least one) and `checks` (at least one check kind
  `<group>/<version>/<Kind>`, each with an optional self-contained JSON
  Schema of its parameters). External providers deliver no engine
  resources, so their checks accept only Audit mode;
- `limits`: its bounds ([Limits](#limits-and-negotiation));
- `implementation`: a self-reported build identity, such as an image
  digest, at most 1024 bytes. It is a diagnostic claim, not attestation.
  Artifact verification happens when the platform installs the provider.

Describe reads no evidence and has no side effect. The host describes an
endpoint before any other call, checks the description
([check order](#check-order)), and keeps the negotiated limits for
later calls. An incompatible description blocks every other call.

### Collect

`CollectRequest` names the host-frozen `scope`: the cluster and the
namespace instances (name and UID) that the expected inventory covers. It
carries the host-frozen `inventory` (required since revision 2), the
`payload_version` the host will store (which must be the provider's
`payload.write`), and the collection `deadline`.

#### Inventory

The host derives the inventory and freezes it before dispatch. The provider
never defines it. Each `InventorySubject` is one namespace or workload
instance of the scope:

| Field | Meaning |
| --- | --- |
| `uid` | The object's `metadata.uid`, its stable instance identity. Unique in the inventory. |
| `namespace_uid` | The UID of the scope namespace the subject is in. A namespace subject is its own namespace. |
| `resource` | `<group>/<version>/<resource>`, with an empty group for core: `/v1/namespaces` for a namespace subject, for example `apps/v1/deployments` for a workload. |
| `name` | The object's name, at most 253 bytes. A namespace subject has the scope's name for its UID. |
| `revision` | The host's revision of the state checks can read: for a workload, a digest of its spec, labels and annotations, never its `resourceVersion`. Evidence about another state is not this subject's. |
| `checks` | The names of the run's checks expected for the subject: at least one, at most 256, each once. |

The expected (subject, check) pairs are the collection's denominator. A
result can neither add to them, narrow them nor replace them. The inventory
projects identities, revisions and expectations only, never labels, specs,
images or other object data. A provider that needs more reads its own
source under its own authority.

`supplements` says whether the provider may report subjects it discovers
itself. It is never defaulted: `SUPPLEMENTS_UNSPECIFIED` is
`ERROR_REASON_INVALID_REQUEST`.

- `SUPPLEMENTS_NONE`: only inventory subjects.
- `SUPPLEMENTS_WITHIN_WORKLOADS`: parts of an inventory workload, such as
  its containers or images, may be reported as supplements of that
  workload. A supplement adds observations of its own (its parent's checks).
  It never changes the inventory's expectations, and evidence attributed to
  it never completes one.

The provider (`providerkit.CheckInventory`) refuses an inventory without
subjects, with a subject outside the scope's namespaces, a repeated UID or
check, a malformed resource, or a missing name, revision or check. More
subjects than the negotiated `max_subjects` is `ERROR_REASON_LIMIT_EXCEEDED`.
The kit's `Client` refuses such an inventory before sending it, and never
truncates one. Cloud accounts and other non-Kubernetes targets need their
own target contract and are not part of this protocol.

#### Result

The provider reads existing evidence for that inventory. It never mutates a
source and never starts a scan. It stages the result as one immutable
payload and returns its `ResultReference`:

- `result_id`: an opaque identifier of at most 1024 bytes;
- `provider` and `payload_version`: what wrote the payload. Both must match
  the request;
- `size_bytes` and `sha256` (`sha256:` plus 64 lowercase hex digits): the
  exact payload length and digest;
- `expires_at`: the end of the handoff window
  ([ReadResult and Acknowledge](#resumable-readresult-and-acknowledge));
- `limitations`: at most 64 strings of at most 1024 bytes, naming what could
  not be collected or assessed. A limitation is never a finding and never a
  pass.

The staged payload is a `CollectionResult`, the host-readable attribution
envelope, as its proto3 JSON mapping: one UTF-8 JSON object without
surrounding whitespace, so the host's capture keeps exactly the staged
bytes.

- `evidence`: the evidence items. Each has an `id` unique in the result, at
  least one `attributions` entry (a `subject`, the UID of an inventory
  subject or the id of a supplement, and a `check` expected for it, each pair
  once), the `observed` time at which the source evaluated or observed it,
  and `details`.
- `supplements`: the subjects the provider discovered, each with an `id`
  unique in the result, the `parent` inventory workload UID, a `kind` and a
  `name`. Allowed only when the inventory allows supplements.
- `limitations`: what the provider could not collect for a `subject`
  (optionally one `check`), with a `message`. Never a finding and never a
  pass.

`details` (a JSON object, `google.protobuf.Struct`) is the only
source-specific part. Its format is the provider's payload version, and the
host never interprets it. A reader rejects unknown fields, so a field added
later needs a new revision. `providerkit.ParseCollectionResult` checks the
structure and bounds: at most `max_evidence` items and limitations, at most
`max_subjects` supplements, at most 1024 attributions per item, and bounded
text.

Evidence must be attributable to the inventory only. The host validates
attribution before anything is used
([collection seam](#host-collection-seam)). The inventory and every other
input never select credentials, identities, commands or images. The
deadline is the enclosing assessment's, and a provider never extends it.

### Start, Get and Cancel

These RPCs make up the optional scan capability, for fresh evidence the host
explicitly requested. A host requests a scan only when the registration
allows `Scan` and a `ComplianceBinding`'s `spec.assessment.scan` authorizes
it ([scan authorization](assessment-contract.md#scan-authorization)); an
`AssessmentRequest` never enables one. No controller setting turns scan
dispatch on or off. The controller sends `Start` before a run's collection. Then it polls the operation with
`Get` and reads a succeeded operation's result with `ReadResult`. It sends
`Cancel` when the scan is revoked, times out or ends early
([scan phases](assessment-contract.md#scan-phases-and-deadlines)). It
acknowledges a scan result only after the package that captures it is
published.

- `Start` carries a `ScanKey`, the scope, the frozen administrator-approved
  `input` ([scan input version 1](#scan-input-version-1)), the
  `payload_version` and the deadline: the whole scan's budget, identical in
  every `Start` for the key. The key
  is the scan's idempotency identity: `run_uid`, `registration_uid`,
  `registration_revision` (at least 1) and `input_digest`, which must equal
  the SHA-256 of `input`. The client checks the digest before sending and the
  server checks it again (`ERROR_REASON_DIGEST_MISMATCH`). The provider
  durably records the key before it starts any work. A repeated key with the
  same digest returns the original operation, which is how a host recovers
  a lost start response. The same run and registration with another digest
  fails with `ERROR_REASON_OPERATION_CONFLICT`.
- `Get` returns an operation's current record.
- `Cancel` requests cancellation and returns the record after the request.
  It is idempotent.

An `Operation` has an `operation_id`, its `key`, a `state`, `attempt` and
`max_attempts` (1 ≤ attempt ≤ max_attempts), an optional bounded `message`
and timestamps. `result` is set exactly when the state is
`OPERATION_STATE_SUCCEEDED`, and is then read like a collection result.
Unknown operations fail with `ERROR_REASON_NOT_FOUND`.

<!-- BEGIN GENERATED: operation-states -->
| Value | Number | Meaning |
| --- | --- | --- |
| `OPERATION_STATE_PENDING` | 1 | Recorded under its key; work has not started yet. |
| `OPERATION_STATE_RUNNING` | 2 | Work is running in the current attempt. |
| `OPERATION_STATE_SUCCEEDED` | 3 | Completed with a result. Completion does not imply complete evidence: the result's limitations say what was not assessed. |
| `OPERATION_STATE_FAILED` | 4 | Failed without a result. An execution error, never a finding. |
| `OPERATION_STATE_CANCELING` | 5 | Cancellation was requested and work may still be stopping. |
| `OPERATION_STATE_CANCELED` | 6 | Cancellation completed without a result. |
| `OPERATION_STATE_UNCERTAIN` | 7 | The provider cannot establish whether work still runs. It stays explicit; the host never starts an untracked replacement. |
<!-- END GENERATED: operation-states -->

How the host polls, retries and cancels is in
[scan phases and deadlines](assessment-contract.md#scan-phases-and-deadlines)
and [revocation and cancellation](assessment-contract.md#revocation-and-cancellation).
The host sends `Get` at most every 15 seconds until the operation ends or
the scan deadline passes. It sends `Cancel`, then `Get`, at most 5 times,
also to a registration with `newRequests: Disabled`. A provider must keep
`Get` and `Cancel` available for every recorded operation, and must answer
`Cancel` of a terminal operation with that operation unchanged. A late
`SUCCEEDED` after a cancellation is never read: its result expires at the
end of its handoff window.

The host does not assume that an operation stopped at the deadline that
`Start` carries. A provider should stop its work at that deadline, but the
protocol does not prove it. The host starts no further scan of the binding
until the provider reports the operation `SUCCEEDED`, `FAILED` or
`CANCELED`. Without that answer, a compliance administrator must acknowledge
the operation ([unconfirmed termination](assessment-contract.md#unconfirmed-termination)).
Answer `Get` and `Cancel` with the terminal state, so that the scans of a
binding continue.

#### Scan input version 1

`StartRequest.input` is exactly the RFC 8785 (JCS) serialization, in UTF-8,
of this JSON object, and `ScanKey.input_digest` is `sha256:` and the
lowercase hex SHA-256 of those bytes. Every member is required and no other
member exists:

| Member | Content |
| --- | --- |
| `version` | `1` |
| `provider` | `{"name", "version"}`: the contract the binding pinned and the run froze |
| `content` | sorted unique `sha256:` manifest digests of the frozen content bundles that contribute the scan checks |
| `checks` | sorted unique names of the frozen scan checks |
| `cluster` | the frozen cluster ID |
| `subjects` | sorted by `uid`; each `{"uid", "namespaceUID", "resource", "name", "revision", "checks"}`, `checks` sorted |
| `limits` | `{"maxAttempts", "timeoutSeconds"}`: the frozen attempt bound and total time budget |

Every frozen namespace is a subject with resource `/v1/namespaces`, its own
UID as `namespaceUID`, its name and the host's state revision; its `checks`
are the namespace-level checks expected for it and may be empty. Every other
subject expects at least one of the input's checks and is in a namespace
subject's namespace. An input without any subject-check pair is never sent.
Lists sort by UTF-16 code units, as RFC 8785 sorts member names, and numbers
are integers. The input holds no provider parameter, image, command,
credential, service account, cloud account, region or free-form member: scan
outcomes come from the versioned check content, and scan scope only from the
binding's authorization.

`StartRequest.scope` is the input's cluster and its namespace subjects by
name and UID, and nothing else. The digest covers every member above. It
does not cover the request header, the key's run and registration members,
`payload_version`, the deadline or the scope.

The kit enforces this on both sides before any request is sent or any
`Scanner` sees it: another version, an unknown or missing member,
non-canonical bytes, unsorted or repeated entries, a subject outside a
namespace subject, an empty scope or a scope that differs from the input's
namespace subjects is `ERROR_REASON_INVALID_REQUEST`; more subjects than the
negotiated `max_subjects` is `ERROR_REASON_LIMIT_EXCEEDED`. Go providers read
it with `providerkit.ParseScanInput` and `CheckScanStart`; the wire fixtures
(`proto/konstapel/provider/v1/testdata/wire`, the `start-*` cases) pin it
for other languages.

### Resumable ReadResult and Acknowledge

`ReadResult` streams a staged result's bytes. The request names the
`result_id` and a byte `offset`. Each `ReadResultResponse` is one chunk with
its `offset` and non-empty `data` of at most the negotiated
`max_chunk_bytes`. Chunks are contiguous from the requested offset, and the
stream ends after the last byte. An offset beyond the result is
`ERROR_REASON_INVALID_REQUEST`.

Results are immutable, so an interrupted transfer resumes with the same
bytes. The kit's `Client.ResumeResult(ctx, ref, have)` asks for
`offset = len(have)`. On an interrupted stream it returns the bytes received
so far together with the error, so the caller can resume again. On any
protocol violation, such as a gap, an overlong or empty chunk, or more bytes
than `size_bytes`, it returns no bytes. A complete transfer is accepted
only when its length and SHA-256 match the reference and it is a
well-formed `CollectionResult`. `Client.ReadCollection` also returns the
decoded result. Before sending, the kit's `Server` also checks that the
staged bytes match their reference and are a well-formed `CollectionResult`.

`Acknowledge` sends the `result_id` with the `size_bytes` and `sha256` of
the bytes the host captured. The provider verifies them against the result
(`ERROR_REASON_DIGEST_MISMATCH` otherwise) and then may release its staging.
The host acknowledges only after its capture is durable. The provider keeps
the result until then, or until `expires_at`. After that, reading it fails
with `ERROR_REASON_RESULT_EXPIRED`, which means lost evidence and is never an
empty result. Provider staging is a bounded handoff, not a second
publication or retention system: Konstapel's capture, storage, signing and
retention stay authoritative.

### Evaluate streaming

`Evaluate` is a bidirectional stream with two phases:

1. The host sends one `EvaluateRequest.start` (an `EvaluateStart`), then the
   payload as contiguous `payload_chunk` messages of at most
   `max_chunk_bytes` each, then closes its side.
2. The provider verifies that the received payload matches the start's
   `payload_size_bytes` and `payload_sha256` and is one JSON object. It then
   evaluates and streams `ObservationBatch` messages, ending with exactly one
   `EvaluationSummary`.

`EvaluateStart` carries the request header, the capture's
`evaluator_version` (which must be the provider's) and `payload_version`
(which must be one it reads), the payload size and digest, an explicit
`evaluation_time`, the frozen `scope`, the run's frozen content set
(`ContentReference`: bundle and `sha256:` manifest digest) and its `checks`.
Each `CheckDefinition` has a kind the provider declared, a unique name, the
verified definition (one JSON object) and optional parameters (one JSON
object). The whole `EvaluateStart` must fit in one gRPC message
([limits](#limits-and-negotiation)). Content larger than the message bound
fails with gRPC code `ResourceExhausted` before it reaches the provider.

Evaluation reads only its input: no source, clock or registry. It starts no
scan. Each `Observation` has a provider-defined `subject` and `check`, a
pair unique within the evaluation, and an evidence `state`:

<!-- BEGIN GENERATED: evidence-states -->
| Value | Number | Meaning |
| --- | --- | --- |
| `EVIDENCE_STATE_ATTRIBUTABLE` | 1 | Usable evidence attributed to the observation: raw, outcome and evaluated are set. |
| `EVIDENCE_STATE_MISSING` | 2 | No evidence for the observation. |
| `EVIDENCE_STATE_REJECTED` | 3 | Evidence exists but none is usable (stale, untimed, after the evaluation time). |
| `EVIDENCE_STATE_UNRESOLVED` | 4 | Evidence cannot be attributed (ambiguous, conflicting, scope change). |
<!-- END GENERATED: evidence-states -->

Only attributable observations carry `raw` (the producer's own outcome,
verbatim, at most 1024 bytes), `outcome` (normalized: `OUTCOME_PASS`,
`OUTCOME_FAIL`, `OUTCOME_ERROR`, `OUTCOME_SKIP` or `OUTCOME_UNKNOWN`), the
optional `not_applicable` flag (which never counts as a pass) and the
source `evaluated` time. The summary repeats the provider identity and
evaluator version, which must match `Describe`. It also gives the
`observation_count`, which must equal the observations sent, and
`stale_scopes`, the number of scopes whose expected checks are unknown. Any
stale scope makes the evidence incomplete. Observations beyond
`max_observations`, or anything sent after the summary, fail the
evaluation.

## Request header and versions

Every request opens with a `RequestHeader`. It holds `protocol_version` (the
revision of major version 1 the caller speaks; this definition is revision
2, `providerkit.ProtocolVersion`) and `provider` (the contract the caller
expects to reach). For `Evaluate`, the header is in `EvaluateStart`.

### Revision 2

Revision 2 added the inventory, the `CollectionResult` envelope and the
`max_subjects` and `max_evidence` limits, and removed revision 1's opaque
`CollectRequest.inventory` bytes (field 3, now reserved). The messages are
additive, but a revision 1 peer would silently ignore them: protobuf keeps
unknown fields, and revision 1 readers never see them
(`TestRevision1ReadersSilentlyIgnoreRevision2Fields` decodes revision 2
messages with revision 1's saved descriptor). The revision is therefore what
makes them mandatory:

- the kit speaks and serves revision 2 only. `NewServer` refuses a
  description that lists any other revision, because it would accept that
  revision's requests: a revision 1 host would collect without an inventory;
- a revision 2 provider refuses a revision 1 request with
  `UNSUPPORTED_PROTOCOL_VERSION` before any handler runs, as a revision 1
  provider refuses a revision 2 request;
- a revision 2 host refuses a provider that does not serve revision 2.

No Konstapel release speaks revision 1, so no dual-revision window is kept
(`TestOtherRevisionsAreRejectedInBothDirections`).

Four versions are separate compatibility dimensions. None implies another,
and none is negotiated downward, defaulted or adapted:

| Dimension | Where | Meaning |
| --- | --- | --- |
| Protocol version | The package name is the major version (`konstapel.provider.v1`; a breaking change is a new package). `RequestHeader.protocol_version` and `DescribeResponse.protocol_versions` carry the revision | This wire contract |
| Provider contract version | `ProviderContract.version`, selected by bundles as `<name>/v<version>` | The provider's capability contract: the host's provider descriptor version |
| Payload version | `PayloadCompatibility`, `ResultReference.payload_version`, `*.payload_version` | The evidence payload format. The host records it as a capture's `payloadVersion` |
| Evaluator version | `DescribeResponse.evaluator_version`, `EvaluateStart.evaluator_version` | Evaluation semantics. The host records it as a capture's `evaluatorVersion` and replays a capture only with the same evaluator version |

These are the descriptor, `capture` and `evaluatorVersion` versions of the
[provider contract](../assessment-providers.md#versioned-contracts), not
parallel ones. The protocol revision is the fourth dimension.

### Check order

Each dimension fails with its own reason, and the first mismatch is
returned.

The provider checks each request in this order (`providerkit.CheckHeader`
and `Server`):

1. the header: protocol revision (`UNSUPPORTED_PROTOCOL_VERSION`), then
   provider name (`PROVIDER_MISMATCH`), then contract version
   (`UNSUPPORTED_CONTRACT_VERSION`);
2. the capability the RPC needs (`UNSUPPORTED_CAPABILITY`);
3. for `Collect` and `Start`, that `payload_version` is the written version
   (`UNSUPPORTED_PAYLOAD_VERSION`). For `Evaluate`, the evaluator version
   (`UNSUPPORTED_EVALUATOR_VERSION`), then that the payload version is one
   it reads (`UNSUPPORTED_PAYLOAD_VERSION`), then the payload size bound
   (`LIMIT_EXCEEDED`);
4. the remaining fields (`INVALID_REQUEST`, or `DIGEST_MISMATCH` for a scan
   key's input digest).

The host checks a description in this order (`providerkit.CheckCompatibility`):

1. its own expectation and the description's well-formedness
   (`INVALID_REQUEST`, `INVALID_RESPONSE`);
2. protocol revision, provider name, contract version and evaluator
   version, each with its reason;
3. payload version: with collection or scans allowed, the provider must
   write the stored version. In every case it must read that version;
4. every allowed capability must be served (`UNSUPPORTED_CAPABILITY`).

The kit's `Client.Evaluate` also refuses, before sending anything, a capture
whose evaluator version the endpoint does not serve or whose payload version
it does not read.

## Errors

A failed call returns a gRPC status whose details carry exactly one
`ErrorDetail` with an `ErrorReason`. Clients branch on the reason, never on
the message text. The gRPC code only keeps generic gRPC tooling meaningful
(`providerkit.Code`).

*Generated:*

<!-- BEGIN GENERATED: error-reasons -->
| Reason | Number | gRPC code | Meaning |
| --- | --- | --- | --- |
| `ERROR_REASON_UNSUPPORTED_PROTOCOL_VERSION` | 1 | `FailedPrecondition` | The request's protocol_version is not one the provider serves. |
| `ERROR_REASON_PROVIDER_MISMATCH` | 2 | `FailedPrecondition` | The request names another provider than the one serving it. |
| `ERROR_REASON_UNSUPPORTED_CONTRACT_VERSION` | 3 | `FailedPrecondition` | The request's provider contract version is not the provider's. |
| `ERROR_REASON_UNSUPPORTED_PAYLOAD_VERSION` | 4 | `FailedPrecondition` | The payload version is not one the provider writes (Collect, Start) or reads (Evaluate). |
| `ERROR_REASON_UNSUPPORTED_EVALUATOR_VERSION` | 5 | `FailedPrecondition` | The evaluator version is not the provider's evaluator version. |
| `ERROR_REASON_UNSUPPORTED_CAPABILITY` | 6 | `Unimplemented` | The provider does not declare the capability the operation needs. |
| `ERROR_REASON_INVALID_REQUEST` | 7 | `InvalidArgument` | The request is malformed: a missing or invalid field. |
| `ERROR_REASON_LIMIT_EXCEEDED` | 8 | `ResourceExhausted` | The request or response would exceed a negotiated limit. |
| `ERROR_REASON_OPERATION_CONFLICT` | 9 | `AlreadyExists` | A scan key was repeated with a different input digest. |
| `ERROR_REASON_NOT_FOUND` | 10 | `NotFound` | The operation or result is unknown to the provider. |
| `ERROR_REASON_RESULT_EXPIRED` | 11 | `FailedPrecondition` | The result's handoff window ended before it was acknowledged. The evidence is lost; it is never an empty result. |
| `ERROR_REASON_DIGEST_MISMATCH` | 12 | `InvalidArgument` | A size or SHA-256 digest does not match the bytes it describes. |
| `ERROR_REASON_UNAVAILABLE` | 13 | `Unavailable` | The provider failed for a reason of its own (source unavailable, internal error). Availability, not a finding. |
| `ERROR_REASON_INVALID_RESPONSE` | 14 | `Internal` | A provider response violates this protocol (detected by the host). |
<!-- END GENERATED: error-reasons -->

How the kit maps errors:

- A `Server` handler returns `providerkit.Errorf(reason, …)` to choose a
  reason. Any other error is the provider's own failure and is served as
  `ERROR_REASON_UNAVAILABLE`. A context cancellation or deadline keeps gRPC
  code `Canceled` or `DeadlineExceeded`, with no detail.
- `Client` returns a `*providerkit.Error` both for a provider's status and
  for checks it makes itself before or instead of sending, such as an
  incompatible description or a response that violates the protocol
  (`ERROR_REASON_INVALID_RESPONSE`). Test a reason with
  `providerkit.ReasonOf(err)` or
  `errors.Is(err, &providerkit.Error{Reason: r})`.
- A status without exactly one `ErrorDetail`, such as a transport failure, a
  failed handshake or gRPC's own message-size error, has reason
  `ERROR_REASON_UNSPECIFIED`. Its message keeps the gRPC code. If the
  caller's context ended, the context error is returned as is.

## Limits and negotiation

A provider advertises `Limits` in its description. Zero means the provider
sets no bound stricter than the host's. The host applies the stricter of
each of its own bounds and the provider's (`providerkit.NegotiateLimits`).
An advertised limit never raises a host bound. A provider's `Server` uses
the stricter of the kit defaults and its own limits (`Server.Limits`), and
its transport should carry the same (`TransportLimits{Protocol:
srv.Limits()}`). Exceeding a protocol bound is `ERROR_REASON_LIMIT_EXCEEDED`.

*Generated defaults:*

<!-- BEGIN GENERATED: limits -->
| Bound | Default | Configured by / applies to |
| --- | --- | --- |
| `Limits.max_result_bytes` | 512 MiB | `DefaultMaxResultBytes`: one staged result, and one evaluated payload |
| `Limits.max_chunk_bytes` | 1 MiB | `DefaultMaxChunkBytes`: the data of one `ReadResultResponse` or `EvaluateRequest.payload_chunk`, and the encoded observations of one `ObservationBatch` |
| `Limits.max_observations` | 100000 | `DefaultMaxObservations`: the observations of one evaluation |
| `Limits.max_subjects` | 100000 | `DefaultMaxSubjects`: the subjects of one inventory, and separately the supplements of one result |
| `Limits.max_evidence` | 100000 | `DefaultMaxEvidence`: the evidence items of one result, and separately its subject limitations |
| gRPC message, either direction | 4 MiB | `TransportLimits.MaxMessageBytes` (`DefaultMaxMessageBytes`); at least 64 KiB and one chunk plus its envelope |
| Received bytes of one call | largest bounded transfer plus one message | `TransportLimits.MaxStreamBytes`: a full result or payload in chunks, or a full evaluation's observations |
| Concurrent calls per connection | 100 | `TransportLimits.MaxConcurrentStreams` (`DefaultMaxConcurrentStreams`), server side |
| TLS handshake and HTTP/2 preface | 10s | `TransportLimits.HandshakeTimeout` (`DefaultHandshakeTimeout`) |
| Call metadata | 16 KiB | Fixed header-list bound, both sides |
| Limitations per result | 64 | `MaxLimitations` |
| Identifier, limitation, operation message or raw outcome | 1024 bytes | `MaxTextBytes` |
| Inventory subject name | 253 bytes | `MaxNameBytes`, a Kubernetes object name |
| Expected checks per inventory subject | 256 | `MaxSubjectChecks` |
| Attributions per evidence item | 1024 | `MaxAttributions` |
| One mounted TLS file | 1 MiB | Fixed; at most 512 certificates |
| TLS file reload interval | 10s | `DefaultReloadInterval` (`MutualTLS.Watch`) |
<!-- END GENERATED: limits -->

Size caps to keep in mind:

- Results and payloads travel in chunks, so their bound is
  `max_result_bytes`, not the message size.
- Unary requests and responses, `EvaluateStart` (with its content and check
  definitions), and each observation batch must each fit in one message of
  at most `MaxMessageBytes`. A larger message fails with gRPC code
  `ResourceExhausted` and no `ErrorDetail`. An oversized request never
  reaches a handler, and the client refuses to send one.
- The received bytes of a whole call are bounded by `MaxStreamBytes`.
  Exceeding it is `ERROR_REASON_LIMIT_EXCEEDED` and cancels the call.

## Transport and identity

Calls run over mutual TLS 1.3, configured with
`providerkit.NewServerTLS(files, authorizedHosts)` plus `ServerOptions` on
the provider, and `providerkit.NewClientTLS(files, serverName)` plus
`DialOptions` on the host. `providerkit.SecretFiles(dir)` names `tls.crt`,
`tls.key` and `ca.crt` in a mounted `kubernetes.io/tls` Secret, as
cert-manager writes them. Its `ca.crt` is the peer's trust only when one
issuer signs both sides. Otherwise set `TLSFiles.Trust` to the peer's CA
bundle. The platform issues certificates. No credential is ever carried in
a message.

A host whose trust bundle is not a mounted file uses
`providerkit.NewClientTLSFrom(source, serverName)`. A `TLSSource` returns
the certificate, key and trust bundle as bytes (`TLSMaterial`) at every
load. `TLSFiles` is itself a source. Material from any source passes exactly
the checks mounted files pass, including the 1 MiB bound per part, and a
failed or rejected load keeps the last valid material in use. The Konstapel
controller uses it to combine its own mounted client certificate with a
registration's `serverTrust` ConfigMap.

Identity rules:

- A peer is authorized only when its certificate chains to the configured
  trust bundle, is valid now, carries the extended key usage of its role
  (server or client authentication, or none) and names an authorized peer
  exactly as a DNS subject alternative name. Names compare case-insensitively.
  Wildcards, common names, URIs and IP addresses never match.
- The host authorizes exactly one name, the provider's server name, whatever
  address it dials. The dialed address never changes the expected name. The
  provider authorizes the host identities its deployment configures.
- The host sends no call and no client certificate before the server is
  authorized. No call reaches a provider handler before the host is
  authorized. Each call is authorized again against the current material.
  Plaintext and TLS below 1.3 are refused, and there is no session
  resumption.
- Mutual TLS and the identity check are transport authentication. They do
  not attest which image is running. That is checked when the platform
  verifies and installs the provider.

Rotation behavior:

- `MutualTLS.Reload`, or `Watch` every `DefaultReloadInterval`, re-reads the
  files or source. Changed material is used only after it passes the checks of the
  initial load. Until then, the last valid material stays in use and
  `MutualTLS.Ready()` reports the problem. There is no insecure fallback.
- New connections use the current material. An established connection is
  closed as soon as the current material no longer authorizes its peer,
  whether after a trust rotation or when a certificate in its chain expires.
  Its calls fail, and the client reconnects with the current material.

Deadlines:

- Every call carries a deadline. The client kit refuses a call without one
  (`ERROR_REASON_INVALID_REQUEST`) before sending anything, and the provider
  refuses one in its tap handle, before reading messages. The host's
  deadline and cancellation reach the handler's context.
- `Collect` and `Start` also carry an explicit `deadline` field, the
  enclosing assessment's. A provider never extends it.

Health and probes: the tap handle applies to every service on the protocol
port. A gRPC health service there would also require authenticated callers
with deadlines, which kubelet probes are not. Serve liveness and readiness
on a separate port, for example plain HTTP reporting `MutualTLS.Ready()`, as
the [quickstart](external-provider-quickstart.md) does.

## Registration, selection and status

This section describes how the Konstapel controller uses `AssessmentProvider`
registrations (`api/v1alpha1/assessmentprovider_types.go`,
`internal/provider/external`). It is host behavior, not part of the wire
contract.

External providers are off by default. The controller probes and selects
registrations only when `--external-provider-client-cert-dir` names a
directory with `tls.crt` and `tls.key`, the controller's own client
certificate, as a mounted `kubernetes.io/tls` Secret. The certificate must
allow client authentication and name the host identity providers authorize.
Without the flag, the controller neither watches nor contacts registrations,
and every contract that is not built in is `UnknownProvider`, exactly as
before. With the flag, invalid credentials fail startup. The runtime chart sets
the flag and mounts the Secret only with `externalProviders.enabled`.
[External assessment providers](../charts.md#external-assessment-providers)
covers the certificates, trust ConfigMaps, roles to bind and the platform
installation boundary. The controller never installs or downloads a
provider. Content and assessment runs do not use registrations yet.

### Endpoints

A registration names up to two endpoints, each its own Service with its own
`serverName` and `serverTrust`
([design Decision 11](../../openspec/changes/archive/2026-12-08-add-external-assessment-providers/design.md#11-separate-evaluator-endpoint)):

| Endpoint | Required | Serves | The host sends |
| --- | --- | --- | --- |
| `spec.endpoint` (source) | exactly when `Collect` or `Scan` is allowed | the allowed `Collect` and `Scan`, writing the payload version | Collect, Start, Get, Cancel, ReadResult, Acknowledge |
| `spec.evaluatorEndpoint` (evaluator) | exactly when `Evaluate` is allowed | `Evaluate`, reading the payload version | Evaluate |

The API refuses an evaluator endpoint with the source endpoint's Service or
`serverName`. The host's client for each endpoint allows only that
endpoint's capabilities, so evaluation never reaches the source endpoint
and collection never reaches the evaluator (`external.Dialer.Connect` and
`ConnectEvaluator`). An Evaluate-only registration, such as replay after the
worker is gone, names only an evaluator endpoint. Registration checks the
two identities, not that their workloads are separate: the provider's
deployment is that boundary
([reference chart](external-provider-chart.md#source-worker-and-evaluator)).

### Probing

Every registration is probed when it changes and then every minute. A probe
covers each endpoint of the current revision, the source endpoint first,
within one 10 second deadline. For each, it reads the `serverTrust`
ConfigMap key in the controller namespace and the controller's credentials,
dials `<service>.<namespace>.svc:<port>`, authenticates the server as that
endpoint's `serverName` over mutual TLS 1.3 and sends `Describe`. Nothing
else is sent. Each description must match the registration in every
dimension for that endpoint's capabilities, and its `implementation` must
equal `spec.provider.releaseDigest`. The first failing endpoint is the
condition's reason, and the message names it. A registration is Ready only
when every endpoint it names is available and compatible. A matching `implementation` is the
endpoint's own claim, not attestation. A rotated trust ConfigMap or client
certificate is used from the next probe, without a restart. Up to four
probes run at once, and each probe is bounded, so a slow endpoint never
delays another registration. A registration that names a built-in provider,
which the API rejects anyway, is never contacted.

The probe writes `status.observedGeneration`, three conditions and, only
while the endpoint is compatible, `status.identity`, whose `observedAt` is
refreshed on every probe. Condition messages name endpoints, server names,
versions and errors, never certificate contents or keys.

| Condition | `True` when | Reasons when not `True` |
| --- | --- | --- |
| `Available` | At each endpoint, the Service accepted a connection, the server authenticated as that endpoint's `serverName`, the controller was accepted, and `Describe` answered. | `TrustUnavailable`, `ClientCredentialsUnavailable`, `EndpointUnavailable`, `AuthenticationFailed`; `NotChecked` (`Unknown`) for a built-in name |
| `Compatible` | Each endpoint's description matches the registration: provider, release, protocol revision, contract, evaluator, payload and the allowed capabilities of that endpoint. | `ProviderMismatch`, `ReleaseMismatch`, `UnsupportedProtocolVersion`, `UnsupportedContractVersion`, `UnsupportedEvaluatorVersion`, `UnsupportedPayloadVersion`, `UnsupportedCapability`, `InvalidDescription`, `BuiltInProvider`; `NotChecked` (`Unknown`) while unavailable |
| `Ready` | New work may select the registration. | `Unavailable`, `Incompatible`, `NewRequestsDisabled`, `AmbiguousRegistration` |

The `True` reasons are `Available`, `Compatible` and `Ready`.

### Selection

New work resolves a provider contract (`name/vN`) in this order. No rule
falls back to another registration, release, version or provider.

1. An empty contract is the built-in default, and a malformed one is
   `InvalidSelection`.
2. A built-in provider name resolves only to the built-in provider. Its
   other versions are `IncompatibleVersion`. Registrations are not consulted,
   so a built-in provider is never shadowed.
3. With external providers off, or with no registration of the name, the
   contract is `UnknownProvider`. Registrations of the name at other contract
   versions only are `IncompatibleVersion`.
4. Registrations with `newRequests: Disabled`, or being deleted, are never
   selected. If none of the contract's registrations is enabled, the result
   is `ProviderDisabled`.
5. More than one enabled registration of the contract is
   `AmbiguousProvider`, whatever their order, age or health. Each of them
   reports `Ready=False` with `AmbiguousRegistration`.
6. The one enabled registration must allow every capability the work needs
   (`UnsupportedCapability`). Its status must show `Ready=True` for its
   current generation, with a compatible identity observed serving those
   capabilities within the last five minutes (`ProviderUnavailable`).

These are `SelectionError` reasons of the shared host
(`internal/provider`). A binding reports each of the four
registration-specific reasons as `ContentUnavailable`. One provider's
registrations never affect the selection of another provider or of a
built-in one.

A release upgrade is a new registration, because `releaseDigest` is
immutable. To avoid an ambiguous window, create the new registration with
`newRequests: Disabled`, wait for `Available` and `Compatible`, then disable
the old registration and enable the new one. New work selects the new
release once it is `Ready`. Draining, uninstalling and rollback limits are in
[Upgrade, drain and uninstall](external-provider-chart.md#upgrade-drain-and-uninstall).

### Exception eligibility of registered checks

A check of a registered provider is reporting-only. It accepts only `Audit`,
no parameters and no workload exceptions. Selection applies the same
exception rule as for compiled-in providers (`provider.ExceptionProblem`). A
check kind accepts `SelfService` only when its descriptor declares
`workloadExceptions`. The capability contract of a registered check kind
(`external.RegisteredCheckKind`) never declares it.

The capabilities that a registration allows (`Collect`, `Evaluate` and `Scan`) do not give exception
support. Risk acceptance for reporting checks needs its own contract, which
does not exist.

If a profile sets `exceptions.eligibility: SelfService` for a registered
check, the binding does not resolve that check. Its `Resolved` condition is
`False` with the reason `InvalidConfiguration`. The message names each
affected check, and it contains `exception-ineligible` and `workload
exceptions are unsupported`. The other checks of the binding resolve. The
controller does not change the profile, and it does not use `Forbidden` in
place of the setting. Admission refuses a `ComplianceException` that names a
registered check, whatever eligibility the profile sets.

The tests are `TestRegisteredChecksAreExceptionIneligible`,
`TestExceptionValidationIsTheSameForInstalledAndRegisteredKinds`,
`TestMixedProfilesRejectOnlyRegisteredSelfService`,
`TestRegisteredSelfServiceIsInvalidConfiguration` and
`TestRegisteredChecksRefuseWorkloadExceptions`.
`TestLiveHelmExternalProviders` (acceptance group `external-providers`)
checks the installed controller.

#### Upgrade impact

Releases 0.4.0 and 0.5.0 accept `SelfService` for a registered check. The
binding resolves, but admission refuses every exception for that check. The
`main` branch also accepted the setting until this rule. After the upgrade
to a release with this rule, such a binding has the effects below:

- The binding reports `Resolved=False` with `InvalidConfiguration`.
- A new run records each rejected check as a resolution error and does not
  assess it. If no check of the binding resolves, a new run ends `Failed`
  with `Scoped=False` (`ProviderUnavailable`). Its message names the check.
  The provider gets no request.
- A run that froze its checks before the upgrade continues with its frozen
  checks. Published packages and their replay do not change.
- Engine policies and other checks that resolve stay as they are.

The release has no warning-only step. Find and correct the affected
profiles before the upgrade, if possible.

#### Find the affected profiles

Before the upgrade, list the reporting-only bindings whose profile sets
`SelfService`. In releases 0.4.0 and 0.5.0, only registered providers have
reporting-only bindings:

```sh
kubectl get complianceprofiles -o json > profiles.json
kubectl get compliancebindings -o json | jq -r --slurpfile p profiles.json '
  ($p[0].items | map({key: .metadata.name, value: [.spec.policies[]
     | select(.exceptions.eligibility == "SelfService") | .name]}) | from_entries) as $ss
  | .items[]
  | select(any(.status.conditions[]?; .type == "EngineReady" and .reason == "ReportingOnly"))
  | select(($ss[.spec.profileRef.name] // []) | length > 0)
  | "\(.metadata.name)\tprofile=\(.spec.profileRef.name)\tchecks=\($ss[.spec.profileRef.name] | join(","))"'
```

This query finds only bindings that resolve while the engine API is
available. Thus, also examine each profile that pins a bundle with a
`compatibility.provider` other than `konstapel-kyverno/v1`.

After the upgrade, the status of each affected binding identifies the
checks:

```sh
kubectl get compliancebindings -o json | jq -r '.items[] | . as $b
  | .status.conditions[]?
  | select(.type == "Resolved" and .status == "False" and (.message | contains("exception-ineligible")))
  | "\($b.metadata.name)\tprofile=\($b.spec.profileRef.name)\t\(.message)"'
```

The condition message has a limit of 1024 characters. If a message ends
with `...`, read the profile to find all its `SelfService` checks.

#### Correct a profile

Do these steps for each check that the status names:

1. Edit the profile in its source, for example in your GitOps repository.
2. Remove the `exceptions` field of the check. The API default is
   `Forbidden`.
3. Alternatively, set `eligibility: Forbidden` and remove `maxLifetime`.
   The API does not accept `maxLifetime` with `Forbidden`.
4. Apply the profile and wait for `Resolved=True` on each binding.

The controller does not correct the profile for you.

### Frozen registration identity

A selection freezes the selected registration: its name, UID,
configuration revision (`metadata.generation`), provider contract, release
digest, protocol revision, evaluator and payload versions, allowed
capabilities, and that revision's endpoints (for each, the Service,
`serverName` and `serverTrust` ConfigMap name and key). The record contains
no credentials.
Work frozen to it keeps that configuration:

- A later revision, such as a moved Service or evaluator, other capabilities or
  `newRequests: Disabled`, is used only by new work. Disabled lets frozen
  work drain.
- The trust ConfigMap's contents are read at every connection, so trust
  rotation applies to frozen work too. The ConfigMap name and key stay
  frozen.
- Frozen work ends with an explicit reason when the registration is deleted
  (`RegistrationRemoved`) or replaced under the same name
  (`RegistrationReplaced`), or when an immutable field no longer matches
  (`RegistrationChanged`, which the API already prevents). It also ends when
  it needs a capability its revision did not allow (`CapabilityNotFrozen`),
  or when the endpoint no longer reports the frozen release or compatibility
  (`ImplementationChanged`). It is never reinterpreted.

A capture of frozen work records the identity needed to interpret it: the
envelope's `registration` (name, UID, revision, release digest, protocol and
protocol revision) beside its provider contract, payload version and
evaluator version
([captures](../assessment-providers.md#captures)).

## Host collection seam

`external.Collect(ctx, dialer, frozen, inventory, limits, deadline)` in
`internal/provider/external` is the host's whole read-only collection from
one registered provider
([design Decision 12](../../openspec/changes/archive/2026-12-08-add-external-assessment-providers/design.md#12-self-contained-collection-seam)).
It is tested over real mutual TLS endpoints (`externaltest`), and assessment
runs call it ([runs](#assessment-runs-of-registered-providers)). In order,
it:

1. calls `Frozen.Continue` with the registration as the dialer's
   `Registration` reader sees it now. Removed, replaced or changed
   registrations and capabilities the frozen revision does not allow end the
   collection before anything is dispatched;
2. bounds the collection by the earlier of `deadline` and the limits'
   timeout, and applies the stricter of the host's limits (result bytes from
   the byte budget; subjects, evidence items and supplements from the object
   budget) and the provider's advertised ones. An inventory beyond them is
   never dispatched or truncated;
3. on one authenticated connection, describes the endpoint (checked against
   the frozen identity and release, and required to describe every check
   kind of the run's check definitions), sends Collect with the inventory, and
   reads the result back. The transfer is durable in the caller's
   `external.Transfers` (a run's staging): the checked reference is recorded
   before a byte is read, and the bytes received whenever a read is
   interrupted. A recorded transfer is resumed at its offset, with no second
   Collect, after the registration and the endpoint's identity are checked
   again; an interrupted stream resumes on a new connection, at most
   `external.MaxTransferAttempts` reads in all. The bytes are used only once
   the complete result matches the reference's size and digest. A recorded
   reference whose `expires_at` passed is not read (`result-lost`). It never
   acknowledges: `external.Acknowledge` does, only after the capture is
   durably recorded, and only for captured bytes matching the reference;
   otherwise the provider keeps the result until `expires_at`;
4. attributes the result against the inventory (`external.Attribute`). An
   item is evidence only when every one of its attributions names an
   inventory subject, or an accepted supplement, and a check expected for it.
   An item that also names anything else is withheld whole. Supplements are
   accepted only when the inventory allows them and only under an inventory
   workload, and never complete a frozen expectation. Every expectation
   without accepted evidence is missing, with the provider's limitation for
   it when it gave one, and never a pass. Withheld items and limitations
   become at most 64 diagnostics. Each names the item's location and the
   reason, never a provider-supplied identifier or detail;
5. writes the capture: a version 3 envelope recording the frozen
   registration, with the staged bytes as its payload unchanged
   (`collector.EncodeEnvelope`). It reads the capture back through
   `Frozen.CaptureReaders`, which read only captures of that registration
   UID, revision and release.

Every other outcome is an incomplete collection with no payload, capture
or evidence: its one limitation names a stop reason (`registration`,
`unavailable`, `incompatible`, `deadline`, `limit`, `malformed`,
`digest-mismatch`, `result-lost` or `refused`) and a bounded message. When
the host's own context ends (leadership loss or shutdown), `Collect` returns
the context's error, and nothing but the transfer is recorded.

## Assessment runs of registered providers

With `--external-provider-client-cert-dir` set, a run whose binding resolves
to a registered reporting-only contract
(`internal/controller/assessment_external.go`) does not take the built-in
Kyverno path. Without the flag every run takes that path unchanged.

- **At start** the host selects the one `Ready` registration of the
  contract that allows `Collect` and freezes its identity. It derives the
  inventory: the scope is the binding's target namespaces (only the
  request's namespace for a namespace run), and every listed workload of a
  resource a check definition declares in `spec.resources` is a subject
  with its UID, namespace UID, resource, name, state revision (the digest of
  its spec, labels and annotations) and the checks that declare its
  resource. Nothing else of the workload is projected. A resource the
  controller does not list is a limitation. The frozen identity and the
  inventory are staged before anything is dispatched. A contract that
  cannot be selected ends the run with `Scoped=False`
  (`ProviderUnavailable`).
- **Collecting** calls `external.Collect` once, by the run's collection
  deadline (its start plus the binding's `collectionTimeout`) and within the
  controller's collection limits. An inventory without subjects is not
  dispatched (`NoTargets`).
- **Closure** stages the capture and its attribution and records the
  summary: expected observations (the inventory's subject-check pairs),
  attributable, missing and withheld (`rejected`) counts, every outcome
  `Unknown` and export `Diagnostic`. `EvidenceComplete` carries the counts,
  the capture's SHA-256, the diagnostics and the limitations. An incomplete
  collection has no evidence: every expectation is missing and its stop
  reason is the limitation.
- **Restart**: the transfer is recorded in the run's staging. A controller
  that restarts with it resumes the same result at the recorded offset and
  never collects again. A successor without it, such as another Pod after a
  leader change, ends the run `Failed` (`CaptureLost`).
- **Acknowledgement** means durable capture: the host acknowledges a result
  only once its capture is durably recorded in the evidence destination,
  never while it is only in per-Pod staging. The closure records the
  result's identity, size, digest and expiry for that (see below).
- **Evaluation (task 3.3)**: a closure with a capture is evaluated by the
  frozen registration's evaluator endpoint only, at the closure as its
  explicit `evaluation_time`, with the frozen scope, the run's frozen
  content reference (bundle and manifest digest) and the verified check
  definitions. The payload evaluated and packaged is the captured result
  when attribution withheld nothing, otherwise the host's projection of
  it to the accepted items (`external.Project`), so withheld data is never
  evaluated or packaged. A run reads an observation's `subject` as an
  inventory subject UID and its `check` as an expected check. The host
  assesses observations against the frozen inventory and the payload's
  attribution (`external.Assess`): an observation outside the inventory
  is a diagnostic (`ObservationOutOfScope`); an attributable observation
  of an expectation without accepted evidence is missing
  (`UnacceptedEvidence`); evidence evaluated after the evaluation time is
  rejected; an expectation without an observation is missing, with the
  provider's limitation as its reason. The host's limitations and the
  evaluator's stale scopes are stale scopes, so evidence with any of them
  is `Incomplete`. A registration that allows no evaluation, or an
  evaluator that is unavailable, incompatible or answers malformed, ends
  the run `Failed` with `Published=False` (`EvaluationUnavailable`):
  nothing is published or acknowledged, and the provider keeps its result
  until `expires_at`. An inventory without subjects is not collected and
  is packaged exactly as a built-in run without targets: an `Assessment`
  whose evidence is `NoTargets` (`Incomplete` with host limitations),
  `EvidenceComplete=False`, never a pass; its provider record is
  `uncaptured` (`NoSubjects`), its OSCAL links the record, and no capture
  is retained. An incomplete collection closes without a capture and
  follows the built-in incomplete/diagnostic
  package contract: nothing is evaluated, every expected observation is
  missing, and the run publishes a `Diagnostic` package (reason
  `CollectionIncomplete`, `assessment-results` missing) that records the
  stop reason and the limitations, retains the provider record
  (`uncaptured`) and no capture, and ends `Completed` with
  `Published=True`, `EvidenceComplete=False` and export `Diagnostic`.
  Successful publication never makes the assessment complete, compliant
  or evaluated; nothing is acknowledged. A namespace package records only
  the reason's fixed text.
- **Package**: the run is exported through the shared C2P bridge
  (`collector.Export`, the C2P provider named by the bundle's contract) from
  the run's frozen reporting-only selection: the desired bundle, never
  applied content (a content record with applied content is a
  `ContentMismatch` Diagnostic). `capture.json` is the registered capture
  document, `evaluation.json` the stored evaluation (each attributable
  observation keeps the provider's `raw` outcome beside the normalized one,
  and OSCAL subjects carry it as `source-raw-outcome`), and
  `provider-record.json` the provider record: the frozen registration
  identity, inventory and scope view, the evaluation inputs, the
  evaluator's observations as received and the host's assessment of them,
  whether the capture is a projection, the result's size and digest, the
  limitations, and (binding packages only) the attribution diagnostics. A
  namespace package's inventory, view and payload name only its namespace
  (`projection.Check`) and record no withheld counts. The publisher
  validates the package before staging (`s3store.ValidatePackage`).
- **Acknowledgement**: once the package is durably published, the result is
  acknowledged and the `Published` condition says so. A package that
  retains a projection did not capture the result's bytes, so its result
  is not acknowledged and expires; a failed acknowledgement is logged and
  the result expires too. Evaluation and acknowledgement first re-check the
  frozen registration: if it was removed or replaced after capture, nothing
  is evaluated (`EvaluationUnavailable`), or, after publication, nothing is
  acknowledged. Neither ever names the result identifier.
- **Replay** (`c2p.ReplayPackage`, `c2p.ReplayRegistered`): reads the
  package's files only. The stored evaluation is retrieved and checked: it
  must be one evaluation of the recorded view and exactly the host's
  assessment of the recorded observations. Without an evaluator the replay
  status is `Unavailable` and nothing is recomputed. With an
  operator-installed evaluator (`external.Replayer`: a registration's
  evaluator endpoint, possibly of an upgraded release, of the same contract
  and evaluator version, reading the capture's payload version) the
  retained payload is evaluated again at the recorded evaluation time and
  must assess to the stored evaluation (`Recomputed`). An incompatible or
  unavailable evaluator, or results that differ, are errors. No source,
  scan, registry or executable is reached.

## Evidence formats and offline replay

A registered provider's package is the shared continuous package
(`descriptor.json` inventories every file with its digest) plus the files
below. Verified by `TestExternalRunEvaluatesPublishesAndAcknowledges` and the
retained fixture `testdata/providers/replay/package`
(`internal/controller/external_replay_fixture_test.go`).

| File | Content |
| --- | --- |
| `capture.json` | Capture envelope version 3: `version`, `provider` (`<name>/v<contract>`), `payloadVersion`, `evaluatorVersion`, the frozen `registration` identity (name, UID, revision, release digest, protocol and revision) and the provider's `payload` object, byte for byte (or the host's projection of it to the accepted items, then recorded as `projected`). Absent for a run without a capture. |
| `evaluation.json` | The stored closure evaluation: one observation per expected subject and check, each with the normalized outcome and the provider's `raw` outcome. |
| `provider-record.json` | The registration identity, inventory and scope view, evaluation inputs, the evaluator's observations as received, the host's assessment of them, the result's size and digest, limitations, and `uncaptured` (reason `CollectionIncomplete` or `NoSubjects`) when nothing was captured. |
| `assessment-results.json` and the other OSCAL files | Generated by the C2P bridge from the stored evaluation; subjects carry `source-raw-outcome`. |

A run without a capture is a `Diagnostic` package (`CollectionIncomplete`) or
the `NoTargets` Assessment (zero subjects); both retain the record and no
`capture.json`, and replay reports their re-evaluation `Unavailable`.

Storage validation and replay refuse a provider record (version 1 or 2) whose
`registration` identity is incomplete or malformed, with or without a capture.
The error (`incomplete registration identity`) names the member. Each member
must have a value that the `AssessmentProvider` API gives a registration:

- `registration`: a DNS subdomain name.
- `uid`: not empty, and at most 128 bytes.
- `revision` and `protocolRevision`: at least 1.
- `provider`: a lowercase DNS label of at most 63 characters. It is not
  `konstapel` and does not start with `konstapel-`.
- `contractVersion`, `evaluatorVersion` and `payloadVersion`: at least 1.
- `releaseDigest`: `sha256:` and 64 lowercase hexadecimal digits.
- `protocol`: `konstapel.provider.v1`.

The record has no capabilities or endpoints. A retained capture must record
the same registration, contract, payload version and evaluator version as the
record. 0.5.0 did not do this check. Every package that 0.5.0 wrote passes it.

### Combined packages (provider record version 2)

A combined package holds two sources for one run: the retrieved result
of a scan narrower than the run, and existing evidence (`Collect`) for the
run's other expectations
([add-narrow-scan-combined-evidence](../../openspec/changes/archive/2026-12-12-add-narrow-scan-combined-evidence/design.md)).
Releases from 0.6.0 read combined packages. The controller writes them
only with `--combined-scan-evidence` (off by default, not a chart value).
Without the setting, a narrower scan keeps the interim
`ScanScopeNarrower` rule. Packages with one source keep provider record
version 1 and are unchanged.

| File | Content |
| --- | --- |
| `capture.json` | The scan source: the scan result's version 3 envelope, the result's bytes or the host's projection of them to the scan's partition. |
| `existing-capture.json` | The existing-evidence source: the `Collect` result's version 3 envelope, role `capture`, projected to its partition. Absent when the existing evidence was not captured. |
| `provider-record.json` | Version 2: the registration identity, the run's inventory, the scope view, the evaluation time, content and check definitions, the host's limitations, then `sources` (the scan, then the existing evidence) and the combined `assessed`, in which each result names its `source`. |
| `evaluation.json` | The stored evaluation of the combined assessment over the run's whole inventory. |

Each entry of `sources` records `source` (`Scan` or `Existing`),
`captureFile`, the source's partition `inventory`, the result identity
(`resultSizeBytes`, `resultSha256`, `projected`), its attribution
diagnostics (`withheld`, `diagnostics`; binding packages only),
`uncaptured` with its reason when the source has no capture, the
evaluator's answer for the source (`evaluation`) and the host's
assessment of it (`assessed`). The scan source of a binding package also
records `operationID`, the scan's operation identity. Namespace packages
and the existing evidence never record one.

Readers (`s3store.ValidatePackage`, `c2p.ReplayPackage`,
`konstapel replay`) check, before they use any evidence:

- the record has exactly the two sources, the scan first. The scan source
  is always captured;
- the partitions are not empty, do not overlap, and together are exactly
  the run's inventory. Each partition names the run's subjects with the
  same identity and revision, checks the run expects of them, and only
  their namespaces;
- the package's `capture`-role files are exactly the captured sources'
  capture documents. Each reads back under the recorded registration, is
  the result's bytes unless recorded as `projected`, and retains nothing
  its partition does not accept;
- each source's `assessed` is the host's assessment of its `evaluation`
  against its partition, the combined `assessed` takes each expectation
  from its own source, and `evaluation.json` is the combination's
  evaluation of the view. The view counts the evaluator stale scopes of
  both sources;
- `summary.json` records the scan `Completed`, with the scan source's
  operation identity in a binding package. The view names
  `ScanScopeNarrower` only when the existing evidence was not captured;
- a namespace package names only its namespace in every inventory and
  payload, and records no withheld items or operation identity.

A version 1 record beside a second capture, a record of any other version,
and every failure above are refused, never read as one source. Replay with
an operator evaluator (`external.Replayer`) evaluates each captured source
again with its recorded input only: its payload, its partition's scope
and the check definitions that its partition expects, at the recorded
evaluation time. Live bindings, scan selectors and registrations are never
read. 0.5.0 and earlier refuse combined packages: their strict record
reader does not read version 2.

### C2P setup

Nothing is configured per provider for C2P. Start the controller with
`--external-provider-client-cert-dir`, register the provider
(`AssessmentProvider`, see the chart guide), and bind a content bundle whose
contract names the provider and whose reporting-only check definitions the
shared content extension carries. The package is exported by the same
`collector.Export` bridge as built-in runs from the frozen desired content, so
no provider credential, endpoint or source access reaches C2P. A provider
needs no C2P code of its own.

### Offline replay dependencies

Replay (`c2p.ReplayPackage`, `c2p.ReplayRegistered`, `konstapel replay`)
needs only:

1. the package directory, exactly the files its descriptor inventories;
2. optionally, an operator-installed evaluator (`external.Replayer`) of the
   same contract (name and version) and evaluator version as the capture,
   whose endpoint reads the capture's payload version. Its release may be
   newer.

It never reads a cluster, kubeconfig, registry, source endpoint, scan or
clock. The `konstapel replay` command has no evaluator flag: it replays the
stored evaluation and exits 2 (`Unavailable`). Recomputing is the library
call `ReplayRegistered` with a `Replayer`, which needs a client certificate
directory, trust roots and an evaluator endpoint that `konstapel replay` does
not take, so a flag would not be minimal; it is not provided.

Explicit failures (never an equivalent-looking result):

- a file missing, altered or not inventoried (descriptor digest check);
- an envelope `version` other than 1, 2 or 3 or absent, a `payloadVersion`
  the recorded registration does not read, another or absent `provider`, a
  missing registration, or a registered capture read by built-in readers: each
  is `unsupported capture` (`TestExternalReplayRefusesUnsupportedVersions`);
- a stored evaluation that is not the host's assessment of the recorded
  observations;
- an evaluator of another contract or evaluator version (`replay
  unavailable`, refused before any call), an unreachable one, or one whose
  results are not equivalent to the stored evaluation;
- a combined package that fails a check of
  [Combined packages](#combined-packages-provider-record-version-2).

### Replay walkthrough

Runnable with no cluster: `scripts/examples/external-provider.sh` (part of
`task test`) executes these commands and fails when this guide stops quoting
them. The package is the retained fixture. Source access is denied: no
kubeconfig and a proxy that refuses every connection.

Build the command:

```sh
go build -mod=readonly -o "$work/konstapel" ./cmd/konstapel
```

Replay the stored evaluation. Its exit status is 2 and the re-evaluation is
`Unavailable`:

```sh
KUBECONFIG=/nonexistent HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 "$work/konstapel" replay --package testdata/providers/replay/package
```

Recompute it with a local evaluator of another release (a test server; the
source endpoint and original registration do not exist), and check that
unsupported versions are refused:

```sh
go test -mod=readonly -count=1 ./internal/controller -run 'TestExternalReplayFixture|TestExternalReplayRefusesUnsupportedVersions'
```

Replay the retained combined package
(`testdata/providers/replay/combined-package`: a scan of `team-a` and
existing evidence for `team-b`). Its exit status is 2, and the report
lists both sources under `sources`:

```sh
KUBECONFIG=/nonexistent HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 "$work/konstapel" replay --package testdata/providers/replay/combined-package
```

Recompute each source with a local evaluator of another release at a later
registration revision, and check that inconsistent combined packages are
refused:

```sh
go test -mod=readonly -count=1 ./internal/controller -run 'TestCombinedReplayFixture|TestCombinedPackageMutationsAreRefused'
```

## What is not specified here

- Permissions, chart configuration of the controller's client certificate
  and Helm installation of providers, which are later tasks of the change.
- Scan dispatch and the reference scan worker.
- Any real producer. No external provider is supported yet.
