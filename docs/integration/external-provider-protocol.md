# External provider protocol reference

This is the reference for `konstapel.provider.v1`. This is the wire contract
between Konstapel (the *host*) and an independently installed assessment
provider service. It comes from the
[`add-external-assessment-providers`](../../openspec/changes/archive/2026-12-08-add-external-assessment-providers/proposal.md)
change. To build a provider that uses it, follow the [reporting
quickstart](external-provider-quickstart.md).

**Status.** The protocol definition, the public Go types and the Go authoring
kit are implemented and tested. The administrator-owned `AssessmentProvider`
registration API exists ([assessment
providers](../assessment-providers.md#registration-is-code-not-data)). A
controller that is configured for external providers probes registrations and
selects them ([registration, selection and
status](#registration-selection-and-status)).

Assessment runs of a registered reporting-only contract collect through the
collection seam of the host (`external.Collect`, [collection
seam](#host-collection-seam) and
[runs](#assessment-runs-of-registered-providers)). But nothing evaluates,
exports or publishes their captures yet. Evaluation, export with the
acknowledgement of durably captured results, and replay are later tasks of the
change. Nothing on this page installs a provider. The in-tree Kyverno provider
is still the only supported provider of Konstapel ([assessment
providers](../assessment-providers.md)).

## Sources of truth

| Artifact | Role |
| --- | --- |
| [`proto/konstapel/provider/v1/provider.proto`](../../proto/konstapel/provider/v1/provider.proto) | The language-neutral contract. Generate a client or server for any language from it. Its comments are normative. |
| [`pkg/providerapi/v1`](../../pkg/providerapi/v1) | Go code generated from the proto (`providerv1`). |
| [`pkg/providerkit`](../../pkg/providerkit) | The Go authoring kit. `Server` enforces the protocol around a provider's handlers, `Client` is the host side, and `NewServerTLS`/`NewClientTLS`/`NewClientTLSFrom`, `ServerOptions`/`DialOptions` and `TransportLimits` configure the transport. |
| [`proto/konstapel/provider/v1/testdata/wire`](../../proto/konstapel/provider/v1/testdata/wire) | Wire fixtures. Each case is one message as protojson and as its binary encoding, plus the outcome a conforming implementation must reach. Use them to test an implementation in another language. |

`TestProtocolReference` in `pkg/providerkit` produces the tables on this page
that are marked *generated*. It uses the proto descriptor, the proto comments
and the constants of the kit. `task test` runs this test. If the protocol and
this page disagree, the test fails. After a deliberate protocol change,
regenerate the tables with
`devbox run -- go test ./pkg/providerkit -run TestProtocolReference -update-protocol-doc`.

`pkg/providerapi/v1` and `pkg/providerkit` import nothing from the `internal/`
or `api/` packages of Konstapel. They are the only Go surface that a provider
builds on. The internal provider types of the controller are not a stable SDK.

## Service

A provider serves the `AssessmentProvider` service. It implements `Describe`
and the RPCs of each capability that it declares. Every other RPC fails with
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

*Generated.* A provider declares at least one capability. The host uses a
capability only when the provider declares it and the expectation of the host
(later, the provider registration) allows it. The `Client` of the kit sends no
request outside both.

<!-- BEGIN GENERATED: capabilities -->
| Value | Number | Meaning |
| --- | --- | --- |
| `CAPABILITY_COLLECT` | 1 | Collect, ReadResult and Acknowledge: read-only collection of existing evidence. |
| `CAPABILITY_SCAN` | 2 | Start, Get, Cancel, ReadResult and Acknowledge: explicitly requested fresh evidence. A host uses it only when the provider registration allows it and the run's frozen scan authorization, from its binding, permits the scan. An AssessmentRequest never enables one. |
| `CAPABILITY_EVALUATE` | 3 | Evaluate: pure evaluation of frozen payloads. |
<!-- END GENERATED: capabilities -->

### Describe

`DescribeRequest` carries only the request header. `DescribeResponse` returns:

- `provider`: the name of the provider, a lowercase DNS label of at most 63
  characters, and its contract version (at least 1).
- `protocol_versions`: the revisions of major version 1 that it serves.
- `evaluator_version`: its evaluation semantics (at least 1).
- `payload`: the payload version that it writes, and the versions that it
  reads. `read` always includes `write`, because readers ship before writers.
- `capabilities` (at least one) and `checks` (at least one check kind
  `<group>/<version>/<Kind>`, each with an optional self-contained JSON Schema
  of its parameters). External providers deliver no engine resources, so their
  checks accept only Audit mode.
- `limits`: its bounds ([Limits](#limits-and-negotiation)).
- `implementation`: a self-reported build identity, such as an image digest,
  at most 1024 bytes. It is a diagnostic claim, not attestation. The platform
  verifies the artifact when it installs the provider.

Describe reads no evidence and has no side effect. The host describes an
endpoint before any other call. Then it checks the description ([check
order](#check-order)). It keeps the negotiated limits for later calls. An
incompatible description blocks every other call.

### Collect

`CollectRequest` names the host-frozen `scope`: the cluster and the namespace
instances (name and UID) that the expected inventory covers. It carries the
host-frozen `inventory` (required since revision 2), the `payload_version`
that the host will store (which must be the `payload.write` of the provider),
and the collection `deadline`.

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

The expected (subject, check) pairs are the denominator of the collection. A
result cannot extend them, narrow them or replace them. The inventory projects
identities, revisions and expectations only, never labels, specs, images or
other object data. A provider that needs more reads its own source under its
own authority.

`supplements` says whether the provider may report subjects that it discovers
itself. No default value is ever used for it. `SUPPLEMENTS_UNSPECIFIED` is
`ERROR_REASON_INVALID_REQUEST`.

- `SUPPLEMENTS_NONE`: only inventory subjects.
- `SUPPLEMENTS_WITHIN_WORKLOADS`: parts of an inventory workload, such as its
  containers or images, may be reported as supplements of that workload. A
  supplement adds observations of its own (the checks of its parent). It never
  changes the expectations of the inventory, and evidence attributed to it
  never completes one.

The provider (`providerkit.CheckInventory`) refuses an inventory in these
cases:

- The inventory has no subjects.
- A subject is outside the namespaces of the scope.
- A UID or a check is repeated.
- A resource is malformed.
- A name, a revision or a check is missing.

If the inventory has more subjects than the negotiated `max_subjects`, the
error is `ERROR_REASON_LIMIT_EXCEEDED`. The `Client` of the kit refuses such
an inventory before it sends it, and it never truncates one. Cloud accounts
and other non-Kubernetes targets need their own target contract. They are not
part of this protocol.

#### Result

The provider reads existing evidence for that inventory. It never changes a
source and never starts a scan. It stages the result as one immutable payload
and returns its `ResultReference`:

- `result_id`: an opaque identifier of at most 1024 bytes.
- `provider` and `payload_version`: what wrote the payload. Both must match
  the request.
- `size_bytes` and `sha256` (`sha256:` plus 64 lowercase hex digits): the
  exact payload length and digest.
- `expires_at`: the end of the handoff window ([ReadResult and
  Acknowledge](#resumable-readresult-and-acknowledge)).
- `limitations`: at most 64 strings of at most 1024 bytes, that name what
  could not be collected or assessed. A limitation is never a finding and
  never a pass.

The staged payload is a `CollectionResult`, the host-readable attribution
envelope. It uses its proto3 JSON mapping. This is one UTF-8 JSON object
without surrounding whitespace, so the capture of the host keeps exactly the
staged bytes.

- `evidence`: the evidence items. Each item has:
  - an `id` that is unique in the result
  - at least one `attributions` entry. An entry has a `subject` and a `check`
    expected for it. The `subject` is the UID of an inventory subject or the
    id of a supplement. Each pair of `subject` and `check` occurs once.
  - the `observed` time at which the source evaluated or observed the item
  - `details`
- `supplements`: the subjects that the provider discovered. Each supplement
  has an `id` that is unique in the result, the `parent` inventory workload
  UID, a `kind` and a `name`. The result allows supplements only when the
  inventory allows them.
- `limitations`: what the provider could not collect for a `subject`
  (optionally one `check`), with a `message`. A limitation is never a finding
  and never a pass.

`details` (a JSON object, `google.protobuf.Struct`) is the only
source-specific part. The payload version of the provider defines its format,
and the host never interprets it. A reader rejects unknown fields, so a field
that you add later needs a new revision. `providerkit.ParseCollectionResult`
checks the structure and the bounds. A result has at most `max_evidence` items
and limitations, at most `max_subjects` supplements, and at most 1024
attributions for each item. The text is bounded.

Evidence must be attributable to the inventory only. The host checks the
attribution before it uses anything ([collection
seam](#host-collection-seam)). The inventory and every other input never
select credentials, identities, commands or images. The deadline is the
deadline of the enclosing assessment. A provider never extends it.

### Start, Get and Cancel

These RPCs make up the optional scan capability. It is for fresh evidence that
the host explicitly requested. A host requests a scan only when the
registration allows `Scan` and the `spec.assessment.scan` of a
`ComplianceBinding` authorizes it ([scan
authorization](assessment-contract.md#scan-authorization)). An
`AssessmentRequest` never enables a scan. No controller setting turns scan
dispatch on or off.

The controller sends `Start` before the collection of a run. Then it polls the
operation with `Get`. It reads the result of a succeeded operation with
`ReadResult`. It sends `Cancel` when the scan is revoked, times out or ends
early ([scan phases](assessment-contract.md#scan-phases-and-deadlines)). It
acknowledges a scan result only after the package that captures it is
published.

- `Start` carries a `ScanKey`, the scope, the `input` ([scan input version
  1](#scan-input-version-1)), the `payload_version` and the deadline. The
  `input` is frozen and an administrator approved it. The deadline is the
  budget of the whole scan, and it is identical in every `Start` for the key.

  The key is the idempotency identity of the scan. It has `run_uid`,
  `registration_uid`, `registration_revision` (at least 1) and `input_digest`.
  The `input_digest` must equal the SHA-256 of `input`. The client checks the
  digest before it sends the request. The server checks it again
  (`ERROR_REASON_DIGEST_MISMATCH`). The provider durably records the key
  before it starts any work.

  A repeated key with the same digest returns the original operation. This is
  how a host recovers a lost start response. The same run and registration
  with another digest fails with `ERROR_REASON_OPERATION_CONFLICT`.
- `Get` returns the current record of an operation.
- `Cancel` requests cancellation and returns the record after the request. It
  is idempotent.

An `Operation` has an `operation_id`, its `key` and a `state`. It also has
`attempt` and `max_attempts` (1 ≤ attempt ≤ max_attempts), an optional bounded
`message` and timestamps. The `result` field is set exactly when the state is
`OPERATION_STATE_SUCCEEDED`. The host then reads it like a collection result.
A call for an unknown operation fails with `ERROR_REASON_NOT_FOUND`.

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

[Scan phases and deadlines](assessment-contract.md#scan-phases-and-deadlines)
and [revocation and
cancellation](assessment-contract.md#revocation-and-cancellation) describe how
the host polls, retries and cancels. The host sends `Get` at most every 15
seconds until the operation ends or the scan deadline passes. It sends
`Cancel`, then `Get`, at most 5 times. It sends them to a registration with
`newRequests: Disabled` too.

A provider must keep `Get` and `Cancel` available for every recorded
operation. A provider must answer `Cancel` of a terminal operation with that
operation unchanged. A late `SUCCEEDED` after a cancellation is never read.
Its result expires at the end of its handoff window.

The host does not assume that an operation stopped at the deadline that
`Start` carries. A provider should stop its work at that deadline. The
protocol does not prove that it does. The host starts no further scan of the
binding until the provider reports the operation `SUCCEEDED`, `FAILED` or
`CANCELED`. Without that answer, a compliance administrator must acknowledge
the operation ([unconfirmed
termination](assessment-contract.md#unconfirmed-termination)). Answer `Get`
and `Cancel` with the terminal state, so that the scans of a binding continue.

#### Scan input version 1

`StartRequest.input` is exactly the RFC 8785 (JCS) serialization of this JSON
object, in UTF-8. `ScanKey.input_digest` is `sha256:` and the lowercase hex
SHA-256 of those bytes. Every member is required, and no other member exists:

| Member | Content |
| --- | --- |
| `version` | `1` |
| `provider` | `{"name", "version"}`: the contract the binding pinned and the run froze |
| `content` | sorted unique `sha256:` manifest digests of the frozen content bundles that contribute the scan checks |
| `checks` | sorted unique names of the frozen scan checks |
| `cluster` | the frozen cluster ID |
| `subjects` | sorted by `uid`; each `{"uid", "namespaceUID", "resource", "name", "revision", "checks"}`, `checks` sorted |
| `limits` | `{"maxAttempts", "timeoutSeconds"}`: the frozen attempt bound and total time budget |

Every frozen namespace is a subject. Its resource is `/v1/namespaces`, its
`namespaceUID` is its own UID, and it has its name and the state revision of
the host. Its `checks` are the namespace-level checks that are expected for
it, and they may be empty. Every other subject expects at least one of the
checks of the input and is in the namespace of a namespace subject. The host
never sends an input without any subject-check pair.

Lists sort by UTF-16 code units, as RFC 8785 sorts member names, and numbers
are integers. The input holds no provider parameter, image, command,
credential, service account, cloud account, region or free-form member. Scan
outcomes come from the versioned check content. Scan scope comes only from the
authorization of the binding.

`StartRequest.scope` is the cluster of the input and its namespace subjects,
by name and UID, and nothing else. The digest covers every member above. The
digest does not cover the request header, the run and registration members of
the key, `payload_version`, the deadline or the scope.

The kit enforces these rules on both sides. It does so before it sends any
request and before any `Scanner` sees it. These cases are
`ERROR_REASON_INVALID_REQUEST`:

- another version
- an unknown or missing member
- non-canonical bytes
- unsorted or repeated entries
- a subject outside a namespace subject
- an empty scope
- a scope that differs from the namespace subjects of the input

If the input has more subjects than the negotiated `max_subjects`, the error
is `ERROR_REASON_LIMIT_EXCEEDED`. Go providers read the input with
`providerkit.ParseScanInput` and `CheckScanStart`. The wire fixtures
(`proto/konstapel/provider/v1/testdata/wire`, the `start-*` cases) pin it for
other languages.

### Resumable ReadResult and Acknowledge

`ReadResult` streams the bytes of a staged result. The request names the
`result_id` and a byte `offset`. Each `ReadResultResponse` is one chunk with
its `offset` and non-empty `data` of at most the negotiated `max_chunk_bytes`.
Chunks are contiguous from the requested offset, and the stream ends after the
last byte. An offset beyond the result is `ERROR_REASON_INVALID_REQUEST`.

Results are immutable, so an interrupted transfer resumes with the same bytes.
`Client.ResumeResult(ctx, ref, have)` of the kit asks for
`offset = len(have)`. When a stream is interrupted, it returns the bytes
received so far together with the error, so that the caller can resume again.
On any protocol violation, it returns no bytes. Such violations are a gap, an
overlong chunk, an empty chunk, or more bytes than `size_bytes`.

A complete transfer is accepted only when its length and SHA-256 match the
reference and it is a well-formed `CollectionResult`. `Client.ReadCollection`
also returns the decoded result. Before it sends, the `Server` of the kit also
checks that the staged bytes match their reference and are a well-formed
`CollectionResult`.

`Acknowledge` sends the `result_id` with the `size_bytes` and the `sha256` of
the bytes that the host captured. The provider verifies them against the
result (`ERROR_REASON_DIGEST_MISMATCH` otherwise). Then it may release its
staging. The host acknowledges only after its capture is durable. The provider
keeps the result until then, or until `expires_at`.

After that, reading it fails with `ERROR_REASON_RESULT_EXPIRED`. This means
lost evidence and is never an empty result. Provider staging is a bounded
handoff. It is not a second publication or retention system. The capture,
storage, signing and retention of Konstapel stay authoritative.

### Evaluate streaming

`Evaluate` is a bidirectional stream with two phases:

1. The host sends one `EvaluateRequest.start` (an `EvaluateStart`). Then it
   sends the payload as contiguous `payload_chunk` messages of at most
   `max_chunk_bytes` each. Then it closes its side.
2. The provider verifies that the received payload matches
   `payload_size_bytes` and `payload_sha256` of the start and is one JSON
   object. Then it evaluates and streams `ObservationBatch` messages. It ends
   with exactly one `EvaluationSummary`.

`EvaluateStart` carries:

- the request header
- the `evaluator_version` of the capture (which must be the evaluator version
  of the provider)
- the `payload_version` of the capture (which must be one that the provider
  reads)
- the payload size and digest
- an explicit `evaluation_time`
- the frozen `scope`
- the frozen content set of the run (`ContentReference`: bundle and `sha256:`
  manifest digest)
- the `checks` of the run

Each `CheckDefinition` has a kind that the provider declared, a unique name,
the verified definition (one JSON object) and optional parameters (one JSON
object). The whole `EvaluateStart` must fit in one gRPC message
([limits](#limits-and-negotiation)). Content larger than the message bound
fails with gRPC code `ResourceExhausted` before it reaches the provider.

Evaluation reads only its input. It reads no source, clock or registry. It
starts no scan. Each `Observation` has a provider-defined `subject` and
`check` (a pair that is unique within the evaluation) and an evidence `state`:

<!-- BEGIN GENERATED: evidence-states -->
| Value | Number | Meaning |
| --- | --- | --- |
| `EVIDENCE_STATE_ATTRIBUTABLE` | 1 | Usable evidence attributed to the observation: raw, outcome and evaluated are set. |
| `EVIDENCE_STATE_MISSING` | 2 | No evidence for the observation. |
| `EVIDENCE_STATE_REJECTED` | 3 | Evidence exists but none is usable (stale, untimed, after the evaluation time). |
| `EVIDENCE_STATE_UNRESOLVED` | 4 | Evidence cannot be attributed (ambiguous, conflicting, scope change). |
<!-- END GENERATED: evidence-states -->

Only attributable observations carry these fields:

- `raw`: the own outcome of the producer, verbatim, at most 1024 bytes
- `outcome`: the normalized outcome (`OUTCOME_PASS`, `OUTCOME_FAIL`,
  `OUTCOME_ERROR`, `OUTCOME_SKIP` or `OUTCOME_UNKNOWN`)
- the optional `not_applicable` flag, which never counts as a pass
- the `evaluated` time of the source

The summary repeats the provider identity and the evaluator version. They must
match `Describe`. The summary also gives the `observation_count`, which must
equal the number of observations sent. It gives `stale_scopes`, the number of
scopes whose expected checks are unknown.

Any stale scope makes the evidence incomplete. Observations beyond
`max_observations` fail the evaluation. Anything sent after the summary also
fails the evaluation.

## Request header and versions

Every request starts with a `RequestHeader`. It holds `protocol_version` and
`provider`. `protocol_version` is the revision of major version 1 that the
caller speaks. This definition is revision 2 (`providerkit.ProtocolVersion`).
`provider` is the contract that the caller expects to reach. For `Evaluate`,
the header is in `EvaluateStart`.

### Revision 2

Revision 2 added the inventory, the `CollectionResult` envelope and the
`max_subjects` and `max_evidence` limits. It removed the opaque
`CollectRequest.inventory` bytes of revision 1 (field 3, now reserved). The
messages are additive. But a revision 1 peer would silently ignore them.
Protobuf keeps unknown fields, and revision 1 readers never see them
(`TestRevision1ReadersSilentlyIgnoreRevision2Fields` decodes revision 2
messages with the saved descriptor of revision 1). The revision is therefore
what makes them mandatory:

- The kit speaks and serves revision 2 only. `NewServer` refuses a description
  that lists any other revision, because the server would accept the requests
  of that revision. A revision 1 host would collect without an inventory.
- A revision 2 provider refuses a revision 1 request with
  `UNSUPPORTED_PROTOCOL_VERSION` before any handler runs. A revision 1
  provider refuses a revision 2 request in the same way.
- A revision 2 host refuses a provider that does not serve revision 2.

No Konstapel release uses revision 1, so no dual-revision window is kept
(`TestOtherRevisionsAreRejectedInBothDirections`).

Four versions are separate compatibility dimensions. None implies another. No
version is negotiated downward, defaulted or adapted:

| Dimension | Where | Meaning |
| --- | --- | --- |
| Protocol version | The package name is the major version (`konstapel.provider.v1`; a breaking change is a new package). `RequestHeader.protocol_version` and `DescribeResponse.protocol_versions` carry the revision | This wire contract |
| Provider contract version | `ProviderContract.version`, selected by bundles as `<name>/v<version>` | The provider's capability contract: the host's provider descriptor version |
| Payload version | `PayloadCompatibility`, `ResultReference.payload_version`, `*.payload_version` | The evidence payload format. The host records it as a capture's `payloadVersion` |
| Evaluator version | `DescribeResponse.evaluator_version`, `EvaluateStart.evaluator_version` | Evaluation semantics. The host records it as a capture's `evaluatorVersion` and replays a capture only with the same evaluator version |

Three of them are the descriptor, `capture` and `evaluatorVersion` versions of
the [provider contract](../assessment-providers.md#versioned-contracts). They
are not parallel versions. The protocol revision is the fourth dimension.

### Check order

Each dimension fails with its own reason, and the first mismatch is returned.

The provider checks each request in this order (`providerkit.CheckHeader` and
`Server`):

1. the header: protocol revision (`UNSUPPORTED_PROTOCOL_VERSION`), then
   provider name (`PROVIDER_MISMATCH`), then contract version
   (`UNSUPPORTED_CONTRACT_VERSION`).
2. the capability the RPC needs (`UNSUPPORTED_CAPABILITY`).
3. for `Collect` and `Start`, that `payload_version` is the written version
   (`UNSUPPORTED_PAYLOAD_VERSION`). For `Evaluate`, the evaluator version
   (`UNSUPPORTED_EVALUATOR_VERSION`), then that the payload version is one
   that it reads (`UNSUPPORTED_PAYLOAD_VERSION`), then the payload size bound
   (`LIMIT_EXCEEDED`).
4. the remaining fields (`INVALID_REQUEST`, or `DIGEST_MISMATCH` for a scan
   key's input digest).

The host checks a description in this order
(`providerkit.CheckCompatibility`):

1. its own expectation and the well-formedness of the description
   (`INVALID_REQUEST`, `INVALID_RESPONSE`).
2. protocol revision, provider name, contract version and evaluator version,
   each with its reason.
3. payload version. With collection or scans allowed, the provider must write
   the stored version. In every case it must read that version.
4. every allowed capability must be served (`UNSUPPORTED_CAPABILITY`).

`Client.Evaluate` of the kit also refuses a capture before it sends anything.
It refuses a capture whose evaluator version the endpoint does not serve. It
also refuses a capture whose payload version the endpoint does not read.

## Errors

A failed call returns a gRPC status whose details carry exactly one
`ErrorDetail` with an `ErrorReason`. Clients act on the reason, never on the
message text. The gRPC code only keeps generic gRPC tooling meaningful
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
  reason. Any other error is a failure of the provider itself. The server
  serves it as `ERROR_REASON_UNAVAILABLE`. A context cancellation or deadline
  keeps gRPC code `Canceled` or `DeadlineExceeded`, with no detail.
- `Client` returns a `*providerkit.Error` for the status of a provider. It
  also returns one for the checks that it makes itself, before it sends or
  instead of a send. Examples are an incompatible description or a response
  that violates the protocol (`ERROR_REASON_INVALID_RESPONSE`). Test a reason
  with `providerkit.ReasonOf(err)` or
  `errors.Is(err, &providerkit.Error{Reason: r})`.
- A status without exactly one `ErrorDetail` has reason
  `ERROR_REASON_UNSPECIFIED`. Examples are a transport failure, a failed
  handshake or the own message-size error of gRPC. Its message keeps the gRPC
  code. If the context of the caller ended, the kit returns the context error
  as it is.

## Limits and negotiation

A provider advertises `Limits` in its description. Zero means that the
provider sets no bound stricter than the bound of the host. For each bound,
the host applies the stricter of its own bound and the bound of the provider
(`providerkit.NegotiateLimits`). An advertised limit never raises a host
bound.

The `Server` of a provider uses the stricter of the kit defaults and its own
limits (`Server.Limits`). Its transport should carry the same limits
(`TransportLimits{Protocol: srv.Limits()}`). If a call exceeds a protocol
bound, the error is `ERROR_REASON_LIMIT_EXCEEDED`.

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

- Results and payloads travel in chunks, so their bound is `max_result_bytes`,
  not the message size.
- Each unary request, each unary response, `EvaluateStart` (with its content
  and check definitions) and each observation batch must fit in one message of
  at most `MaxMessageBytes`. A larger message fails with gRPC code
  `ResourceExhausted` and no `ErrorDetail`. An oversized request never reaches
  a handler, and the client refuses to send one.
- `MaxStreamBytes` bounds the received bytes of a whole call. If a call
  exceeds it, the error is `ERROR_REASON_LIMIT_EXCEEDED` and the call is
  canceled.

## Transport and identity

Calls run over mutual TLS 1.3. The provider configures it with
`providerkit.NewServerTLS(files, authorizedHosts)` plus `ServerOptions`. The
host configures it with `providerkit.NewClientTLS(files, serverName)` plus
`DialOptions`.

`providerkit.SecretFiles(dir)` names `tls.crt`, `tls.key` and `ca.crt` in a
mounted `kubernetes.io/tls` Secret, as cert-manager writes them. The `ca.crt`
of the Secret is the trust of the peer only when one issuer signs both sides.
Otherwise, set `TLSFiles.Trust` to the CA bundle of the peer. The platform
issues certificates. No message ever carries a credential.

A host whose trust bundle is not a mounted file uses
`providerkit.NewClientTLSFrom(source, serverName)`. A `TLSSource` returns the
certificate, key and trust bundle as bytes (`TLSMaterial`) at every load.
`TLSFiles` is itself a source. Material from any source passes exactly the
checks that mounted files pass, including the 1 MiB bound per part. A failed
or rejected load keeps the last valid material in use. The Konstapel
controller uses `NewClientTLSFrom` to combine its own mounted client
certificate with the `serverTrust` ConfigMap of a registration.

Identity rules:

- A peer is authorized only when its certificate meets all of these
  conditions:
  - It chains to the configured trust bundle.
  - It is valid now.
  - It carries the extended key usage of its role (server or client
    authentication, or none).
  - It names an authorized peer exactly as a DNS subject alternative name.

  Names compare case-insensitively. Wildcards, common names, URIs and IP
  addresses never match.
- The host authorizes exactly one name, the server name of the provider,
  whatever address it dials. The dialed address never changes the expected
  name. The provider authorizes the host identities that its deployment
  configures.
- The host sends no call and no client certificate before the server is
  authorized. No call reaches a provider handler before the host is
  authorized. Each call is authorized again against the current material.
  Plaintext and TLS below 1.3 are refused, and there is no session resumption.
- Mutual TLS and the identity check are transport authentication. They do not
  attest which image is running. The platform checks this when it verifies and
  installs the provider.

Rotation behavior:

- `MutualTLS.Reload`, or `Watch` every `DefaultReloadInterval`, re-reads the
  files or source. Changed material is used only after it passes the checks of
  the initial load. Until then, the last valid material stays in use and
  `MutualTLS.Ready()` reports the problem. There is no insecure fallback.
- New connections use the current material. An established connection is
  closed as soon as the current material no longer authorizes its peer. This
  happens after a trust rotation, and when a certificate in its chain expires.
  Its calls fail, and the client connects again with the current material.

Deadlines:

- Every call carries a deadline. The client kit refuses a call without one
  (`ERROR_REASON_INVALID_REQUEST`) before it sends anything. The provider
  refuses one in its tap handle, before it reads messages. The deadline and
  the cancellation of the host reach the context of the handler.
- `Collect` and `Start` also carry an explicit `deadline` field, the deadline
  of the enclosing assessment. A provider never extends it.

Health and probes: the tap handle applies to every service on the protocol
port. A gRPC health service there would also require authenticated callers
with deadlines. Kubelet probes are not such callers. Serve liveness and
readiness on a separate port. For example, use plain HTTP that reports
`MutualTLS.Ready()`, as the [quickstart](external-provider-quickstart.md)
does.

## Registration, selection and status

This section describes how the Konstapel controller uses `AssessmentProvider`
registrations (`api/v1alpha1/assessmentprovider_types.go`,
`internal/provider/external`). It is host behavior, not part of the wire
contract.

External providers are off by default. The controller probes and selects
registrations only when `--external-provider-client-cert-dir` names a
directory with `tls.crt` and `tls.key`. These files are the client certificate
of the controller, as a mounted `kubernetes.io/tls` Secret. The certificate
must allow client authentication and name the host identity that providers
authorize. Without the flag, the controller neither watches nor contacts
registrations. Every contract that is not built in is then `UnknownProvider`,
exactly as before.

With the flag, invalid credentials fail startup. The runtime chart sets the
flag and mounts the Secret only with `externalProviders.enabled`. [External
assessment providers](../charts.md#external-assessment-providers) describes
the certificates, the trust ConfigMaps, the roles to bind and the platform
installation boundary. The controller never installs or downloads a provider.
Content and assessment runs do not use registrations yet.

### Endpoints

A registration names up to two endpoints. Each endpoint is its own Service
with its own `serverName` and `serverTrust` ([design Decision
11](../../openspec/changes/archive/2026-12-08-add-external-assessment-providers/design.md#11-separate-evaluator-endpoint)):

| Endpoint | Required | Serves | The host sends |
| --- | --- | --- | --- |
| `spec.endpoint` (source) | exactly when `Collect` or `Scan` is allowed | the allowed `Collect` and `Scan`, writing the payload version | Collect, Start, Get, Cancel, ReadResult, Acknowledge |
| `spec.evaluatorEndpoint` (evaluator) | exactly when `Evaluate` is allowed | `Evaluate`, reading the payload version | Evaluate |

The API refuses an evaluator endpoint that has the Service or the `serverName`
of the source endpoint. The client of the host for each endpoint allows only
the capabilities of that endpoint. So evaluation never reaches the source
endpoint, and collection never reaches the evaluator
(`external.Dialer.Connect` and `ConnectEvaluator`). An Evaluate-only
registration names only an evaluator endpoint. An example is replay after the
worker is gone.

Registration checks the two identities. Registration does not check that their
workloads are separate. The deployment of the provider is that boundary
([reference chart](external-provider-chart.md#source-worker-and-evaluator)).

### Probing

Every registration is probed when it changes and then every minute. A probe
covers each endpoint of the current revision, the source endpoint first,
within one 10 second deadline. For each endpoint, the probe:

- reads the `serverTrust` ConfigMap key in the controller namespace and the
  credentials of the controller
- dials `<service>.<namespace>.svc:<port>`
- authenticates the server as the `serverName` of that endpoint over mutual
  TLS 1.3
- sends `Describe`

Nothing else is sent. Each description must match the registration in every
dimension for the capabilities of that endpoint. Its `implementation` must
equal `spec.provider.releaseDigest`. The first failing endpoint is the reason
of the condition, and the message names it. A registration is Ready only when
every endpoint that it names is available and compatible. A matching
`implementation` is the own claim of the endpoint, not attestation.

A rotated trust ConfigMap or client certificate is used from the next probe,
without a restart. Up to four probes run at once, and each probe is bounded.
So a slow endpoint never delays another registration. A registration that
names a built-in provider is never contacted. The API rejects such a
registration anyway.

The probe writes `status.observedGeneration` and three conditions. It writes
`status.identity` only while the endpoint is compatible. The probe refreshes
`observedAt` of `status.identity` on every probe. Condition messages name
endpoints, server names, versions and errors. They never contain certificate
contents or keys.

| Condition | `True` when | Reasons when not `True` |
| --- | --- | --- |
| `Available` | At each endpoint, the Service accepted a connection, the server authenticated as that endpoint's `serverName`, the controller was accepted, and `Describe` answered. | `TrustUnavailable`, `ClientCredentialsUnavailable`, `EndpointUnavailable`, `AuthenticationFailed`; `NotChecked` (`Unknown`) for a built-in name |
| `Compatible` | Each endpoint's description matches the registration: provider, release, protocol revision, contract, evaluator, payload and the allowed capabilities of that endpoint. | `ProviderMismatch`, `ReleaseMismatch`, `UnsupportedProtocolVersion`, `UnsupportedContractVersion`, `UnsupportedEvaluatorVersion`, `UnsupportedPayloadVersion`, `UnsupportedCapability`, `InvalidDescription`, `BuiltInProvider`; `NotChecked` (`Unknown`) while unavailable |
| `Ready` | New work may select the registration. | `Unavailable`, `Incompatible`, `NewRequestsDisabled`, `AmbiguousRegistration` |

The `True` reasons are `Available`, `Compatible` and `Ready`.

### Selection

New work resolves a provider contract (`name/vN`) in this order. No rule falls
back to another registration, release, version or provider.

1. An empty contract is the built-in default, and a malformed one is
   `InvalidSelection`.
2. A built-in provider name resolves only to the built-in provider. Its other
   versions are `IncompatibleVersion`. Registrations are not consulted, so a
   built-in provider is never shadowed.
3. With external providers off, or with no registration of the name, the
   contract is `UnknownProvider`. If the registrations of the name have only
   other contract versions, the contract is `IncompatibleVersion`.
4. Registrations with `newRequests: Disabled`, or being deleted, are never
   selected. If none of the registrations of the contract is enabled, the
   result is `ProviderDisabled`.
5. If the contract has more than one enabled registration, the result is
   `AmbiguousProvider`. This is true whatever their order, age or health. Each
   of them reports `Ready=False` with `AmbiguousRegistration`.
6. The one enabled registration must allow every capability that the work
   needs (`UnsupportedCapability`). Its status must show `Ready=True` for its
   current generation. It must also show a compatible identity that was
   observed to serve those capabilities within the last five minutes
   (`ProviderUnavailable`).

These are `SelectionError` reasons of the shared host (`internal/provider`). A
binding reports each of the four registration-specific reasons as
`ContentUnavailable`. The registrations of one provider never affect the
selection of another provider or of a built-in one.

A release upgrade is a new registration, because `releaseDigest` is immutable.
To avoid an ambiguous window, create the new registration with
`newRequests: Disabled`. Wait for `Available` and `Compatible`. Then disable
the old registration and enable the new one. New work selects the new release
once it is `Ready`. [Upgrade, drain and
uninstall](external-provider-chart.md#upgrade-drain-and-uninstall) describes
draining, uninstalling and rollback limits.

### Exception eligibility of registered checks

A check of a registered provider is reporting-only. It accepts only `Audit`,
no parameters and no workload exceptions. Selection applies the same exception
rule that it applies for compiled-in providers (`provider.ExceptionProblem`).
A check kind accepts `SelfService` only when its descriptor declares
`workloadExceptions`. The capability contract of a registered check kind
(`external.RegisteredCheckKind`) never declares it.

The capabilities that a registration allows (`Collect`, `Evaluate` and `Scan`)
do not provide exception support. Risk acceptance for reporting checks needs
its own contract, which does not exist.

If a profile sets `exceptions.eligibility: SelfService` for a registered
check, the binding does not resolve that check. The `Resolved` condition of
the binding is `False` with the reason `InvalidConfiguration`. The message
names each affected check. The message contains `exception-ineligible` and
`workload exceptions are unsupported`. The other checks of the binding
resolve.

The controller does not change the profile, and it does not use `Forbidden` in
place of the setting. Admission refuses a `ComplianceException` that names a
registered check, whatever eligibility the profile sets.

The tests are `TestRegisteredChecksAreExceptionIneligible`,
`TestExceptionValidationIsTheSameForInstalledAndRegisteredKinds`,
`TestMixedProfilesRejectOnlyRegisteredSelfService`,
`TestRegisteredSelfServiceIsInvalidConfiguration` and
`TestRegisteredChecksRefuseWorkloadExceptions`.
`TestLiveHelmExternalProviders` (acceptance group `external-providers`) checks
the installed controller.

#### Upgrade impact

Releases 0.4.0 and 0.5.0 accept `SelfService` for a registered check. The
binding resolves, but admission refuses every exception for that check. The
`main` branch also accepted the setting until this rule. After the upgrade to
a release with this rule, such a binding has these effects:

- The binding reports `Resolved=False` with `InvalidConfiguration`.
- A new run records each rejected check as a resolution error and does not
  assess it. If no check of the binding resolves, a new run ends `Failed` with
  `Scoped=False` (`ProviderUnavailable`). The message names the check. The
  provider gets no request.
- A run that froze its checks before the upgrade continues with its frozen
  checks. Published packages and their replay do not change.
- Engine policies and other checks that resolve stay as they are.

The release has no warning-only step. Find and correct the affected profiles
before the upgrade, if possible.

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

This query finds only bindings that resolve while the engine API is available.
Therefore, also examine each profile that pins a bundle with a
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

A selection freezes the selected registration. The frozen data are:

- its name and UID
- its configuration revision (`metadata.generation`)
- its provider contract and release digest
- its protocol revision
- its evaluator and payload versions
- its allowed capabilities
- the endpoints of that revision (for each, the Service, `serverName` and
  `serverTrust` ConfigMap name and key)

The record contains no credentials. Work frozen to it keeps that
configuration:

- Only new work uses a later revision, such as a moved Service or evaluator,
  other capabilities or `newRequests: Disabled`. Disabled lets frozen work
  drain.
- The host reads the contents of the trust ConfigMap at every connection, so
  trust rotation applies to frozen work too. The ConfigMap name and key stay
  frozen.
- Frozen work ends with an explicit reason in these cases:
  - The registration is deleted (`RegistrationRemoved`).
  - The registration is replaced under the same name (`RegistrationReplaced`).
  - An immutable field no longer matches (`RegistrationChanged`, which the API
    already prevents).
  - The work needs a capability that its revision did not allow
    (`CapabilityNotFrozen`).
  - The endpoint no longer reports the frozen release or compatibility
    (`ImplementationChanged`).

  Frozen work is never reinterpreted.

A capture of frozen work records the identity that is needed to interpret it.
This is the `registration` of the envelope (name, UID, revision, release
digest, protocol and protocol revision) beside its provider contract, payload
version and evaluator version
([captures](../assessment-providers.md#captures)).

## Host collection seam

`external.Collect(ctx, dialer, frozen, inventory, limits, deadline)` in
`internal/provider/external` is the whole read-only collection of the host
from one registered provider ([design Decision
12](../../openspec/changes/archive/2026-12-08-add-external-assessment-providers/design.md#12-self-contained-collection-seam)).
It is tested over real mutual TLS endpoints (`externaltest`), and assessment
runs call it ([runs](#assessment-runs-of-registered-providers)). In order, it:

1. calls `Frozen.Continue` with the registration as the `Registration` reader
   of the dialer sees it now. Registrations that are removed, replaced or
   changed end the collection before anything is dispatched. A capability that
   the frozen revision does not allow ends it in the same way.
2. bounds the collection by the earlier of `deadline` and the timeout of the
   limits. It applies the stricter of the limits of the host and the limits
   that the provider advertises. The host limits are result bytes from the
   byte budget, and subjects, evidence items and supplements from the object
   budget. An inventory beyond them is never dispatched or truncated.
3. on one authenticated connection, describes the endpoint, sends Collect with
   the inventory, and reads the result back. The description is checked
   against the frozen identity and release. It must describe every check kind
   of the check definitions of the run.

   The transfer is durable in the `external.Transfers` of the caller (the
   staging of a run). The host records the checked reference before it reads a
   byte. It records the bytes received whenever a read is interrupted. A
   recorded transfer is resumed at its offset, with no second Collect, after
   the registration and the identity of the endpoint are checked again. An
   interrupted stream resumes on a new connection, at most
   `external.MaxTransferAttempts` reads in all.

   The bytes are used only once the complete result matches the size and
   digest of the reference. A recorded reference whose `expires_at` passed is
   not read (`result-lost`). The collection never acknowledges.
   `external.Acknowledge` does, only after the capture is durably recorded,
   and only for captured bytes that match the reference. Otherwise the
   provider keeps the result until `expires_at`.
4. attributes the result against the inventory (`external.Attribute`). An item
   is evidence only when each of its attributions names two things. They are
   an inventory subject (or an accepted supplement) and a check expected for
   it. An item that also names anything else is withheld whole.

   Supplements are accepted only when the inventory allows them and only under
   an inventory workload. They never complete a frozen expectation. Every
   expectation without accepted evidence is missing. It has the limitation of
   the provider for it when the provider gave one. It is never a pass.

   Withheld items and limitations become at most 64 diagnostics. Each
   diagnostic names the location of the item and the reason. It never contains
   an identifier or detail that the provider supplied.
5. writes the capture. The capture is a version 3 envelope that records the
   frozen registration, with the staged bytes as its payload unchanged
   (`collector.EncodeEnvelope`). It reads the capture back through
   `Frozen.CaptureReaders`. These readers read only captures of that
   registration UID, revision and release.

Every other outcome is an incomplete collection with no payload, capture or
evidence. Its one limitation names a stop reason (`registration`,
`unavailable`, `incompatible`, `deadline`, `limit`, `malformed`,
`digest-mismatch`, `result-lost` or `refused`) and a bounded message. When the
context of the host itself ends (leadership loss or shutdown), `Collect`
returns the error of the context. Nothing but the transfer is recorded.

## Assessment runs of registered providers

A run whose binding resolves to a registered reporting-only contract
(`internal/controller/assessment_external.go`) does not take the built-in
Kyverno path when `--external-provider-client-cert-dir` is set. Without the
flag, every run takes that path unchanged.

- **At start** the host selects the one `Ready` registration of the contract
  that allows `Collect`. The host freezes its identity. It derives the
  inventory.

  The scope is the target namespaces of the binding (only the namespace of the
  request for a namespace run). Every listed workload of a resource that a
  check definition declares in `spec.resources` is a subject. A subject has
  its UID, namespace UID, resource, name and state revision (the digest of its
  spec, labels and annotations). It also has the checks that declare its
  resource. Nothing else of the workload is projected.

  A resource that the controller does not list is a limitation. The frozen
  identity and the inventory are staged before anything is dispatched. A
  contract that cannot be selected ends the run with `Scoped=False`
  (`ProviderUnavailable`).
- **Collecting** calls `external.Collect` once. It calls it by the collection
  deadline of the run (its start plus the `collectionTimeout` of the binding)
  and within the collection limits of the controller. An inventory without
  subjects is not dispatched (`NoTargets`).
- **Closure** stages the capture and its attribution. It records the summary.
  The summary has the expected observations (the subject-check pairs of the
  inventory), the attributable, missing and withheld (`rejected`) counts,
  every outcome `Unknown` and export `Diagnostic`. `EvidenceComplete` carries
  the counts, the SHA-256 of the capture, the diagnostics and the limitations.
  An incomplete collection has no evidence. Every expectation is missing, and
  its stop reason is the limitation.
- **Restart**: the transfer is recorded in the staging of the run. A
  controller that restarts with it resumes the same result at the recorded
  offset and never collects again. A successor without it ends the run
  `Failed` (`CaptureLost`). An example is another Pod after a leader change.
- **Acknowledgement** means durable capture. The host acknowledges a result
  only once its capture is durably recorded in the evidence destination. It
  never acknowledges while the capture is only in per-Pod staging. The closure
  records the identity, size, digest and expiry of the result for that (see
  below).
- **Evaluation (task 3.3)**: the evaluator endpoint of the frozen registration
  evaluates a closure with a capture, and only that endpoint evaluates it. The
  explicit `evaluation_time` is the closure. The evaluation uses the frozen
  scope, the frozen content reference of the run (bundle and manifest digest)
  and the verified check definitions.

  The payload that is evaluated and packaged is the captured result when
  attribution withheld nothing. Otherwise, it is the projection by the host of
  the result to the accepted items (`external.Project`). So withheld data is
  never evaluated or packaged. A run reads the `subject` of an observation as
  an inventory subject UID and its `check` as an expected check.

  The host assesses observations against the frozen inventory and the
  attribution of the payload (`external.Assess`):
  - An observation outside the inventory is a diagnostic
    (`ObservationOutOfScope`).
  - An attributable observation of an expectation without accepted evidence is
    missing (`UnacceptedEvidence`).
  - Evidence evaluated after the evaluation time is rejected.
  - An expectation without an observation is missing, with the limitation of
    the provider as its reason.

  The limitations of the host and the stale scopes of the evaluator are stale
  scopes. So evidence with any of them is `Incomplete`. A registration that
  allows no evaluation ends the run `Failed` with `Published=False`
  (`EvaluationUnavailable`). An evaluator that is unavailable, incompatible or
  answers malformed has the same effect. Nothing is published or acknowledged,
  and the provider keeps its result until `expires_at`.

  An inventory without subjects is not collected. It is packaged exactly as a
  built-in run without targets. The package has an `Assessment` whose evidence
  is `NoTargets` (`Incomplete` with host limitations) and
  `EvidenceComplete=False`. The `Assessment` is never a pass.

  The provider record of the package is `uncaptured` (`NoSubjects`). The OSCAL
  of the package links the record. The package retains no capture.

  An incomplete collection closes without a capture. It follows the built-in
  incomplete/diagnostic package contract:
  - Nothing is evaluated.
  - Every expected observation is missing.
  - The run publishes a `Diagnostic` package (reason `CollectionIncomplete`,
    `assessment-results` missing). The package records the stop reason and the
    limitations. It retains the provider record (`uncaptured`) and no capture.
  - The run ends `Completed` with `Published=True`, `EvidenceComplete=False`
    and export `Diagnostic`.

  Successful publication never makes the assessment complete, compliant or
  evaluated. Nothing is acknowledged. A namespace package records only the
  fixed text of the reason.
- **Package**: the run is exported through the shared C2P bridge
  (`collector.Export`, the C2P provider named by the contract of the bundle).
  The export uses the frozen reporting-only selection of the run. This is the
  desired bundle, never applied content (a content record with applied content
  is a `ContentMismatch` Diagnostic).

  The package has these files:
  - `capture.json` is the registered capture document.
  - `evaluation.json` is the stored evaluation. Each attributable observation
    keeps the `raw` outcome of the provider beside the normalized outcome.
    OSCAL subjects carry the `raw` outcome as `source-raw-outcome`.
  - `provider-record.json` is the provider record. It holds:
    - the frozen registration identity
    - the inventory and scope view
    - the evaluation inputs
    - the observations of the evaluator as received
    - the assessment of them by the host
    - whether the capture is a projection
    - the size and digest of the result
    - the limitations
    - (binding packages only) the attribution diagnostics

  The inventory, the view and the payload of a namespace package name only its
  namespace (`projection.Check`). They record no withheld counts. The
  publisher checks the package before it stages it
  (`s3store.ValidatePackage`).
- **Acknowledgement**: once the package is durably published, the result is
  acknowledged and the `Published` condition says so. A package that retains a
  projection did not capture the bytes of the result. So its result is not
  acknowledged, and it expires. A failed acknowledgement is logged, and the
  result expires too. Evaluation and acknowledgement first check the frozen
  registration again. If the registration was removed or replaced after
  capture, nothing is evaluated (`EvaluationUnavailable`). If it was removed
  or replaced after publication, nothing is acknowledged. Neither ever names
  the result identifier.
- **Replay** (`c2p.ReplayPackage`, `c2p.ReplayRegistered`): reads the files of
  the package only. The stored evaluation is retrieved and checked. It must be
  one evaluation of the recorded view and exactly the assessment by the host
  of the recorded observations. Without an evaluator, the replay status is
  `Unavailable` and nothing is recomputed.

  With an operator-installed evaluator, the retained payload is evaluated
  again at the recorded evaluation time. It must assess to the stored
  evaluation (`Recomputed`).

  The evaluator is `external.Replayer`: the evaluator endpoint of a
  registration. It may be of an upgraded release. It is of the same contract
  and evaluator version, and it reads the payload version of the capture.

  These are errors: an incompatible evaluator, an unavailable evaluator, and
  results that differ. No source, scan, registry or executable is reached.

The current view of a reporting-only binding of a registered provider comes
from its last full-binding run. The
[status contract](assessment-contract.md#last-assessment-basis) defines it.

## Evidence formats and offline replay

The package of a registered provider is the shared continuous package
(`descriptor.json` inventories every file with its digest) plus the files
below. `TestExternalRunEvaluatesPublishesAndAcknowledges` and the retained
fixture `testdata/providers/replay/package` check it
(`internal/controller/external_replay_fixture_test.go`).

| File | Content |
| --- | --- |
| `capture.json` | Capture envelope version 3: `version`, `provider` (`<name>/v<contract>`), `payloadVersion`, `evaluatorVersion`, the frozen `registration` identity (name, UID, revision, release digest, protocol and revision) and the provider's `payload` object, byte for byte (or the host's projection of it to the accepted items, then recorded as `projected`). Absent for a run without a capture. |
| `evaluation.json` | The stored closure evaluation: one observation per expected subject and check, each with the normalized outcome and the provider's `raw` outcome. |
| `provider-record.json` | The registration identity, inventory and scope view, evaluation inputs, the evaluator's observations as received, the host's assessment of them, the result's size and digest, limitations, and `uncaptured` (reason `CollectionIncomplete` or `NoSubjects`) when nothing was captured. |
| `assessment-results.json` and the other OSCAL files | Generated by the C2P bridge from the stored evaluation; subjects carry `source-raw-outcome`. |

A run without a capture is a `Diagnostic` package (`CollectionIncomplete`) or
the `NoTargets` Assessment (zero subjects). Both retain the record and no
`capture.json`. Replay reports their re-evaluation `Unavailable`.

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

A combined package holds two sources for one run. One source is the retrieved
result of a scan narrower than the run. The other is existing evidence
(`Collect`) for the other expectations of the run
([add-narrow-scan-combined-evidence](../../openspec/changes/archive/2026-12-12-add-narrow-scan-combined-evidence/design.md)).

Releases from 0.6.0 read combined packages. The controller writes them only
with `--combined-scan-evidence` (off by default, not a chart value). Without
the setting, a narrower scan keeps the interim `ScanScopeNarrower` rule.
Packages with one source keep provider record version 1 and are unchanged.

| File | Content |
| --- | --- |
| `capture.json` | The scan source: the scan result's version 3 envelope, the result's bytes or the host's projection of them to the scan's partition. |
| `existing-capture.json` | The existing-evidence source: the `Collect` result's version 3 envelope, role `capture`, projected to its partition. Absent when the existing evidence was not captured. |
| `provider-record.json` | Version 2: the registration identity, the run's inventory, the scope view, the evaluation time, content and check definitions, the host's limitations, then `sources` (the scan, then the existing evidence) and the combined `assessed`, in which each result names its `source`. |
| `evaluation.json` | The stored evaluation of the combined assessment over the run's whole inventory. |

Each entry of `sources` records:

- `source` (`Scan` or `Existing`)
- `captureFile`
- the partition `inventory` of the source
- the result identity (`resultSizeBytes`, `resultSha256`, `projected`)
- its attribution diagnostics (`withheld`, `diagnostics`, for binding packages
  only)
- `uncaptured` with its reason when the source has no capture
- the answer of the evaluator for the source (`evaluation`)
- the assessment of it by the host (`assessed`)

The scan source of a binding package also records `operationID`, the operation
identity of the scan. Namespace packages and the existing evidence never
record one.

Readers (`s3store.ValidatePackage`, `c2p.ReplayPackage`, `konstapel replay`)
check, before they use any evidence:

- the record has exactly the two sources, the scan first. The scan source is
  always captured.
- the partitions are not empty, do not overlap, and together are exactly the
  inventory of the run. Each partition names the subjects of the run with the
  same identity and revision. It also names the checks that the run expects of
  them, and only their namespaces.
- the `capture`-role files of the package are exactly the capture documents of
  the captured sources. Each one reads back under the recorded registration.
  Each one is the bytes of the result unless it is recorded as `projected`.
  Each one retains nothing that its partition does not accept.
- the `assessed` of each source is the assessment by the host of its
  `evaluation` against its partition. The combined `assessed` takes each
  expectation from its own source. `evaluation.json` is the evaluation of the
  view for the combination. The view counts the evaluator stale scopes of both
  sources.
- `summary.json` records the scan `Completed`, with the operation identity of
  the scan source in a binding package. The view names `ScanScopeNarrower`
  only when the existing evidence was not captured.
- a namespace package names only its namespace in every inventory and payload,
  and records no withheld items or operation identity.

The readers refuse a version 1 record beside a second capture, a record of any
other version, and every failure above. They never read these as one source.

Replay with an operator evaluator (`external.Replayer`) evaluates each
captured source again at the recorded evaluation time. It uses its recorded
input only: its payload, the scope of its partition and the check definitions
that its partition expects. Live bindings, scan selectors and registrations
are never read. 0.5.0 and earlier refuse combined packages. Their strict
record reader does not read version 2.

### C2P setup

Nothing is configured per provider for C2P. Start the controller with
`--external-provider-client-cert-dir`. Register the provider
(`AssessmentProvider`, see the chart guide).

Bind a content bundle whose contract names the provider and whose
reporting-only check definitions the shared content extension carries. The
same `collector.Export` bridge as for built-in runs exports the package from
the frozen desired content. So no provider credential, endpoint or source
access reaches C2P. A provider needs no C2P code of its own.

### Offline replay dependencies

Replay (`c2p.ReplayPackage`, `c2p.ReplayRegistered`, `konstapel replay`) needs
only:

1. the package directory, exactly the files that its descriptor inventories.
2. optionally, an operator-installed evaluator (`external.Replayer`). It has
   the same contract (name and version) and evaluator version as the capture.
   Its endpoint reads the payload version of the capture. Its release may be
   newer.

Replay never reads a cluster, kubeconfig, registry, source endpoint, scan or
clock. The `konstapel replay` command has no evaluator flag. It replays the
stored evaluation and exits 2 (`Unavailable`). The library call
`ReplayRegistered` with a `Replayer` recomputes. It needs a client certificate
directory, trust roots and an evaluator endpoint. `konstapel replay` does not
take these inputs, so a flag would not be minimal. The project does not
provide such a flag.

Explicit failures (never an equivalent-looking result):

- a file that is missing, changed or not inventoried (descriptor digest
  check).
- each of these is `unsupported capture`
  (`TestExternalReplayRefusesUnsupportedVersions`):
  - an envelope `version` other than 1, 2 or 3, or an absent `version`
  - a `payloadVersion` that the recorded registration does not read
  - another `provider`, or an absent `provider`
  - a missing registration
  - a registered capture read by built-in readers
- a stored evaluation that is not the assessment by the host of the recorded
  observations.
- an evaluator of another contract or evaluator version (`replay unavailable`,
  refused before any call)
- an evaluator that is unreachable
- an evaluator whose results are not equivalent to the stored evaluation
- a combined package that fails a check of [Combined
  packages](#combined-packages-provider-record-version-2).

### Replay walkthrough

You can run it with no cluster. `scripts/examples/external-provider.sh` (part
of `task test`) executes these commands. It fails when this guide no longer
quotes them. The package is the retained fixture. Source access is denied.
There is no kubeconfig, and a proxy refuses every connection.

Build the command:

```sh
go build -mod=readonly -o "$work/konstapel" ./cmd/konstapel
```

Replay the stored evaluation. Its exit status is 2 and the re-evaluation is
`Unavailable`:

```sh
KUBECONFIG=/nonexistent HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 "$work/konstapel" replay --package testdata/providers/replay/package
```

Recompute it with a local evaluator of another release. The evaluator is a
test server. The source endpoint and the original registration do not exist.
Check that unsupported versions are refused:

```sh
go test -mod=readonly -count=1 ./internal/controller -run 'TestExternalReplayFixture|TestExternalReplayRefusesUnsupportedVersions'
```

Replay the retained combined package
(`testdata/providers/replay/combined-package`: a scan of `team-a` and existing
evidence for `team-b`). Its exit status is 2, and the report lists both
sources under `sources`:

```sh
KUBECONFIG=/nonexistent HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 "$work/konstapel" replay --package testdata/providers/replay/combined-package
```

Recompute each source with a local evaluator of another release at a later
registration revision. Check that inconsistent combined packages are refused:

```sh
go test -mod=readonly -count=1 ./internal/controller -run 'TestCombinedReplayFixture|TestCombinedPackageMutationsAreRefused'
```

## What is not specified here

- Permissions, chart configuration of the controller's client certificate
  and Helm installation of providers, which are later tasks of the change.
- Scan dispatch and the reference scan worker.
- Any real producer. No external provider is supported yet.
