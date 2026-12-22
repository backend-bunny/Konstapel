# Assessment providers

An assessment provider is the in-tree code that turns one kind of external
evidence into Konstapel check outcomes. Kyverno (ValidatingPolicy delivery
and PolicyReport evidence) is the only built-in provider. This guide covers
the provider contract from
[`add-assessment-provider-contract`](../openspec/specs/assessment-providers/spec.md).
The [provider detail and security views](https://backend-bunny.github.io/Konstapel/architecture/#providers)
show the steps of a run and the identities of an external provider.

**Status.** Group 1 of that change is implemented. It has the built-in
provider descriptor and registry, the selection checks, and the conformance
harness with its versioned fixtures. Task 2.1 is implemented too. The
Kyverno assessment path of the controller now reaches PolicyReports through a
narrow collection adapter ([Inventory and collection](#inventory-and-collection)).
Task 2.2 derives the availability of each built-in provider, and its evidence
watches, from its descriptor ([Availability](#availability)).

Task 2.3 bounds every collection with host-owned deadlines, cancellation and
resource limits ([Collection limits](#collection-limits)). An operator can
raise or lower them with controller flags. Task 2.4
documents the [capabilities and permissions](#capabilities-and-permissions)
of each provider. Task 3.1 adds the provider-discriminated capture
boundary and its version checks ([Captures](#captures)). The storage
backend reads every package capture through it. Nothing that the controller
writes changes.

Task 3.2 connects captures to the content set of the run
([Run content](#run-content)). The controller and the exporter derive the
applied content of a Kyverno capture through it. The results do not change.
Task 3.3 adds the shared namespace projection check and provider-specific
extraction ([Namespace projection](#namespace-projection)). The capture and
the evaluation of every namespace package pass that check before export,
summaries and archiving.

Task 4.1 routes evaluation through
[pure evaluators](#pure-evaluators). Task 4.2 connects continuous
export and the C2P plugin to one conversion of the frozen snapshot
([C2P conversion](#c2p-conversion)). The packages do not change.
Within the collection limits, nothing in this guide
changes how existing bindings, profiles, delivery, collection, evaluation
or export behave:

- The bundle compatibility check (`content.Compatibility`, allowlist
  `konstapel-kyverno/v1`) and the targeting resolver still make the
  production decisions.
- The registry encodes those decisions. Tests keep the two in
  agreement.
- The registry does not yet gate the resolver.

Task 4.4 adds the [worked authoring recipe](#authoring-a-provider). The
recipe has the commands that check each step. Task 4.4 also states which
parts are
[versioned contracts, internal Go interfaces and supported producers](#contracts-interfaces-and-producer-support).
No Trivy or other producer is supported. See
[What this contract does not establish](#what-this-contract-does-not-establish).

## Registration is code, not data

A provider is registered when its descriptor is compiled into the binary.
`internal/provider/installed.Registry()` is the production registry. It is a
fixed list that today contains only `kyverno.Descriptor()`. There is no
runtime registration API, plugin directory or configuration flag for
compiled-in providers.

Platform administrators register external providers separately, with a
cluster-scoped `AssessmentProvider` (the change
`add-external-assessment-providers` and the file
`api/v1alpha1/assessmentprovider_types.go`).
A registration names a Kubernetes Service. It also names the TLS server name
and the trust roots of the provider in the controller namespace. It names the
expected provider name and release digest. It names the protocol, contract,
evaluator and payload versions. It names the capabilities that it allows.

A registration that allows `Scan` makes scans available. It authorizes none.
Only the `spec.assessment.scan` of a `ComplianceBinding` authorizes scans. A
compliance administrator writes it
([scan authorization](integration/assessment-contract.md#scan-authorization)).
The provider name, the release digest and the versions
are immutable. A new release is registered as a new `AssessmentProvider`.

A registration carries no URL, command, image or credential.
A registration cannot use `konstapel` or a `konstapel-*` name. Those names are
reserved for compiled-in providers, so a registration never shadows one. Only
the non-aggregated `konstapel-assessment-provider-admin` ClusterRole writes
registrations. `konstapel-assessment-provider-viewer` reads them. Only
the controller writes their status.

A controller started with
`--external-provider-client-cert-dir` probes each registration over mutual
TLS and reports its `Available`, `Compatible` and `Ready` conditions.
Selection resolves a built-in name only to the built-in provider. For any
other contract it selects exactly one enabled, `Ready` registration and
freezes its identity. Selection rejects disabled, ambiguous and unavailable
registrations explicitly
([registration, selection and status](integration/external-provider-protocol.md#registration-selection-and-status)).

External providers are off by default. When enabled, runs of a registered
reporting-only contract collect through the registration. However, their
captures are not yet evaluated or published
([runs of registered providers](integration/external-provider-protocol.md#assessment-runs-of-registered-providers)).
The runtime chart enables the controller's client with `externalProviders.enabled`
([External assessment providers](charts.md#external-assessment-providers)).

The current view of a reporting-only binding of a registered provider comes
from its last full-binding run. The controller does not observe it
continuously. The
[status contract](integration/assessment-contract.md#last-assessment-basis)
defines the view and its states.

Verified bundle content can name only a provider contract
(`compatibility.provider` in `bundle.json`, for example
`konstapel-kyverno/v1`) and check definitions of kinds that a provider owns.
Selection looks those names up in the registry. Bundle content therefore
cannot:

- install, download or select an executable, Go module, command path or
  plugin manifest. A contract is `name/vN` and nothing else. A value such as
  `./konstapel-provider` is an `InvalidSelection`, never a path.
- add a provider, a check kind, a mode or a parameter contract.
- change a provider's declared reads or prerequisites, the controller's
  RBAC or its capability requirements. These come from the descriptor in
  code, the Helm chart and `internal/capability`.

The C2P plugin binary `konstapel-provider` and its manifests are build
outputs (`scripts/build.sh`). They are not bundle content. The pinned C2P-Go v2
packaging stays authoritative.

## The descriptor

`provider.Descriptor` is the versioned capability contract of one built-in
provider:


| Field | Meaning |
| --- | --- |
| `name`, `version` | Identity. The contract `name/v<version>` is what bundles select. A registry holds one version per name. Requesting another version of a built-in provider is `IncompatibleVersion`, never adapted. |
| `evaluatorVersion` | Version of the evaluation semantics. It is separate from the contract version and the capture version. |
| `checks[]` | Check kinds (`group/version/Kind` of the check definition in content). Each kind belongs to exactly one built-in provider. |
| `checks[].delivery` | `true` when the delivery owner renders engine resources for the kind (enforcement-capable). `false` is reporting-only: no engine policy, scanner job or workload write, and only `Audit`. |
| `checks[].modes` | Binding modes the kind accepts. `Deny` requires `delivery`. |
| `checks[].parameters` | `Content`: the bundle declares a schema per check and delivery decides whether it renders parameters. `Descriptor`: a schema in the descriptor. `None`: no parameters. |
| `checks[].workloadExceptions` | `true` when the kind accepts `SelfService` exception eligibility, realized as workload-selector ComplianceExceptions. It requires `delivery`: workload-selector exceptions are Kyverno-only. Without it the kind is exception-ineligible: a profile that sets `SelfService` for one of its checks is rejected for that check (`IneligibleExceptions`, binding reason `InvalidConfiguration`, naming the check), never ignored or treated as `Forbidden`. `Forbidden`, the default, still resolves. The same rule applies to registered external providers. Their check kinds never declare it ([exception eligibility of registered checks](integration/external-provider-protocol.md#exception-eligibility-of-registered-checks)). |
| `capture` | Capture payload versions it `write`s and `read`s. `write` must be in `read`, so readers ship before writers. A capture document's own format version is a separate number ([Captures](#captures)). |
| `reads[]` | External evidence-source operations its collection performs: the resource, its `kind` and whether it is `namespaced`, and read-only verbs (`get`, `list`, `watch`). A collection adapter can list only these ([readers](#narrow-readers)). Each read is also an availability prerequisite: served in that shape, and allowed ([Availability](#availability)). |
| `requires[]` | APIs the evidence source must serve, in the same shape and with read-only discovery verbs, that collection never reads. Discovery checks them. No access is reviewed and no reader is granted. |
| `inventory` | The host-frozen inventory shape the provider needs. Omitted (the default) is the workload-level inventory every provider receives. `Containers` also freezes the container and image inventory of the same listed workloads (`collector.FreezeContainers`): regular, init and ephemeral containers, requested and pinned images, the kubelet's `imageID` and resolved digest, each Pod's platform (from its spec, checked against or derived from its assigned Node, frozen with its source and the observed values), and the Pod/controller owner chain, with explicit reasons for every unresolved, excluded or unsupported use. It is opt-in, so workload-level captures, digests and packages are unchanged; the external protocol's inventory never carries it. Only the unregistered `konstapel-trivy/v1` declares it (`TestProductionProvidersKeepWorkloadInventory`, `TestContainerInventoryIsHostOnlyAndOptIn`, `TestFreezeScopeBytesUnchangedByContainerInventory`). |
| `testOnly` | A synthetic provider. Never in the production registry, and never a registry default. |

`provider.New` rejects these registries:

- an invalid descriptor
- a provider name registered twice
- a check kind claimed by two providers
- a write verb in `reads`, a read without its kind, or a read declared twice
- a prerequisite with a write verb or without its kind, or one declared
  twice or also declared as a read
- a reporting-only kind that accepts `Deny`
- a reporting-only kind that accepts workload-selector exceptions
- a descriptor schema that is not a self-contained object schema
- an unreadable capture writer
- a default that is missing or test-only

The built-in Kyverno descriptor, as `TestDocumentedExamples` checks it
against `kyverno.Descriptor()`:


<!-- verified: kyverno-descriptor -->
```json
{
  "name": "konstapel-kyverno",
  "version": 1,
  "evaluatorVersion": 1,
  "checks": [
    {
      "kind": "policies.kyverno.io/v1/ValidatingPolicy",
      "delivery": true,
      "modes": ["Audit", "Deny"],
      "parameters": {"source": "Content"},
      "workloadExceptions": true
    }
  ],
  "capture": {"write": 3, "read": [1, 2, 3, 4]},
  "reads": [
    {
      "group": "wgpolicyk8s.io",
      "version": "v1alpha2",
      "resource": "policyreports",
      "kind": "PolicyReport",
      "namespaced": true,
      "verbs": ["get", "list", "watch"]
    }
  ],
  "requires": [
    {
      "group": "wgpolicyk8s.io",
      "version": "v1alpha2",
      "resource": "clusterpolicyreports",
      "kind": "ClusterPolicyReport",
      "namespaced": false,
      "verbs": ["get", "list", "watch"]
    }
  ]
}
```

Notes on the Kyverno entry:

- `capture.read` covers the single-policy capture of the prototype (1),
  the CaptureV2 of the controller (2), payload 3 and payload 4. Payloads 1
  and 2 are exactly the versions that `collector.CaptureVersion` accepts.
  The controller writes 3. It writes 4 for a capture with parameters or a
  baseline ([Kyverno payload 4](#kyverno-payload-4-parameters-and-baselines)). The capture
  envelope (document version 3) is not a Kyverno payload version. It can hold
  payloads 2, 3 and 4.
- `reads` lists only the evidence source. The host owns namespace and
  workload listing for the expected inventory. ValidatingPolicy writes
  belong to delivery (`capability.Delivery`), not to evidence collection.
- `requires` names ClusterPolicyReports, which the same reports API serves
  and the collector never reads.
- Together they are the assessment capability.
  `capability.Requirements[Assessment]` is derived from them
  ([Availability](#availability)).
- `reads` document and bound the provider's own access. They are not a
  sandbox, because adapters are trusted in-tree code and the RBAC of the
  controller service account is shared and broader. Do not read a descriptor as
  per-provider security isolation.
- Parameters keep today's behavior. A policy's bundle schema validates them,
  and delivery rejects all non-empty parameters and never drops them. The one
  exception is a policy with a schema under the generic parameter contract.
  Delivery renders its effective parameters. Refer to
  [Effective parameters](integration/targeting-api.md#effective-parameters).

The production registry's contracts:

<!-- verified: installed-contracts -->
```json
["konstapel-kyverno/v1"]
```

## Selection

`Registry.Select` checks one binding's request: one provider, one mode and
the profile's checks. It returns a `Plan` or every reason why it rejects the
selection. A rejected selection has no plan, so nothing is applied in part. A
rejection never affects another binding's selection. The check is pure. It has
no cluster, registry or file access.

- **Implied provider.** An empty provider means the registry default,
  `konstapel-kyverno/v1`. Every existing bundle names that contract
  explicitly. Both forms resolve identically.
  `TestDefaultSelectionMatchesTheResolver` checks the default selection
  against the targeting resolver. It uses the resolver fixtures and an
  exhaustive mode × scope × parameter matrix.
- **One provider per binding.** Checks whose kinds belong to more than one
  provider, or to a provider other than the selected one, are
  `MixedProviders`. Overlapping bindings over the same namespace stay
  independent selections. For example, a reporting Audit binding never weakens
  a Kyverno Deny binding.

Each reason maps to an existing ComplianceBinding condition reason
(`SelectionReason.BindingReason`). Therefore no new API reason is necessary
to surface selection errors:

| Reason | Meaning | Binding reason |
| --- | --- | --- |
| `UnknownProvider` | No built-in provider has that name. | `ContentUnavailable` (content `Incompatible`, as today) |
| `IncompatibleVersion` | The provider is installed at another contract version, cannot read the capture version, or does not evaluate with the recorded evaluator version. | `ContentUnavailable` |
| `UnsupportedCheck` | No built-in provider evaluates the check kind. | `UnsupportedScope` (as for an unsupported policy type today) |
| `MixedProviders` | The checks span providers, or belong to another provider. | `InvalidConfiguration` |
| `UnsupportedMode` | The kind does not accept the mode (`Deny` for reporting-only). | `InvalidConfiguration` |
| `InvalidParameters` | The parameters violate the check's contract. | `InvalidConfiguration` |
| `IneligibleExceptions` | The profile sets `SelfService` exception eligibility for a check whose kind does not declare `workloadExceptions`. Every check of a registered external provider is such a check. | `InvalidConfiguration` |
| `InvalidSelection` | No checks, a repeated check, an invalid mode or a malformed contract. | `InvalidConfiguration` |

Example: a `Deny` selection for `konstapel-kyverno/v1` with two checks. The
first is `disallow-privileged-containers` (a ValidatingPolicy) with the
parameters `{"allowPrivileged":true}`. The second is `image-vulnerabilities`
of kind `scanner.example.io/v1/ImageReport`. The selection is rejected:

<!-- verified: rejected-selection -->
```json
[
  {
    "reason": "InvalidParameters",
    "check": "disallow-privileged-containers",
    "message": "policy \"disallow-privileged-containers\" does not accept parameters"
  },
  {
    "reason": "UnsupportedCheck",
    "check": "image-vulnerabilities",
    "message": "no installed provider evaluates \"scanner.example.io/v1/ImageReport\""
  }
]
```

A selection that names a provider this build does not contain:

<!-- verified: unknown-provider -->
```json
[
  {
    "reason": "UnknownProvider",
    "message": "provider example-scanner/v1 is not installed (installed: konstapel-kyverno/v1)"
  }
]
```

`Registry.CheckCapture(contract, version)` answers whether a retained capture
can be read. `Registry.CheckEvaluator(contract, version)` answers whether it
can be evaluated with the evaluator that it records. Neither falls back to another
provider or version. The capture boundary uses both ([Captures](#captures)).

## Inventory and collection

The host owns scope. A provider derives expected observations from what
the host froze, and reads its own evidence source inside that scope. It
never decides which namespaces, workloads or checks are expected. For a
Kyverno snapshot (`AssessmentReconciler.snapshotContent`, used by current
status and by every run poll), the steps are:

1. Targeting resolves the binding's subjects. The host reads the binding's
   delivered engine policies, verifies them against their content, and adds
   still-applied revisions. An undelivered or drifted policy is stale
   scope, not a subject.
2. `collectionScope` takes the subjects' namespace instances, in name
   order, and the resources they match. This is the `provider.Scope`.
3. `listWorkloads` lists each collected resource in each scope namespace.
   This is a host read, not a provider read. A resource the controller does
   not collect becomes the limitation `resource … is not collected`. Its
   subject is unsupported and gets no expected observation.
4. If the assessment capability is available, `kyverno.Collect` lists
   PolicyReports through the narrow readers described below, under the
   host's [collection limits](#collection-limits).
5. `kyverno.Inventory` derives the expected inventory from the host input
   alone (`collector.FreezeScope`, unchanged). Reports are attached
   afterwards and are evaluated unchanged by `kyverno.Evaluate` at an explicit
   time (see [pure evaluators](#pure-evaluators)).

What `kyverno.Collect` does:

- It lists each scope namespace, in scope order, page by page. It
  returns the reports unevaluated and unfiltered. The evaluator attributes
  results by workload UID, engine policy and validation index. A report about
  another workload, a replaced workload or an unsupported resource
  establishes nothing.
- A shared result that names several workloads credits each of them once.
- A failed list ends collection with the limitation
  `policy reports unavailable: <error>`. Reports from earlier namespaces are
  kept. Namespaces that were not read have missing evidence, never a pass.
  A host bound or a canceled reconcile is decided by the host instead,
  and then no report is kept ([Collection limits](#collection-limits)).
- An empty scope (no targets) reads nothing. ClusterPolicyReports are never
  read. Collection never triggers the engine and never writes.

The test-only reporting adapter (`reporttest.Collect`) is deliberately
different:

- Its source is cluster-scoped and shared across namespaces, so it lists
  the source once.
- It keeps only the reports for an image digest that some frozen subject
  runs. Other images' reports are never retained.
- An object with another layout becomes a limitation and is not used as
  evidence. It is never empty evidence.
- A tag-only image needs no report: that subject is unresolved.
- A subject outside the scope is an error before any read.

Behavior equivalence is pinned at three levels:

- `TestCollectionMatchesTheDirectPath` compares the adapter output with the
  pre-adapter listing path over shared, unsupported, replaced and
  out-of-scope fixtures: same capture, limitations and evaluation.
- Controller tests written against the pre-adapter code still pass,
  among them `TestSnapshotReadsReportsOnlyInScopeNamespacesAndWritesNothing`,
  `TestReportListFailureIsALimitationAndKeepsEarlierNamespaces` and
  `TestRunKeepsReplacedWorkloadUnresolved`.
- The Kyverno conformance goldens are unchanged.

### Narrow readers

`provider.Sources` gives an adapter one `provider.SourceReader` per
declared read. The host implementation, `provider.ClientSources(client,
descriptor, scope)`, enforces these rules:

- It grants only a read that the descriptor declares, with the same kind and
  scope and the `list` verb. Any other read is refused before any request is
  made (`TestSourcesGrantOnlyDeclaredListReads`).
- A namespaced reader lists only scope namespace names, one namespaced list
  each. It never lists cluster-wide (`TestNamespacedReaderStaysInScope`).
- A cluster-scoped reader lists once, without a namespace, and only for a
  non-empty scope. The adapter must keep only what its inventory can
  attribute (`TestClusterScopedReaderNeedsAScope`).
- A list is read in pages and returned complete, or not at all
  ([Collection limits](#collection-limits)).
- A refused read returns `provider.ErrOutOfScope` without making a request.
- A reader calls only `List` on a `client.Reader`, so it cannot write even
  when the underlying client can. Neither `Sources` nor a `SourceReader` is
  a client writer, status writer or subresource client
  (`TestCollectionCannotWrite`).

`conformance.RecordingClient` is the recording API fixture. Give it to
collection code as a fully capable client. Then check the requests that it
saw, including writes of every kind: create, update, patch, apply, delete,
deletecollection and their subresource forms. For a scope of namespaces
`a` and `b`, the Kyverno adapter makes exactly these requests under the
host's bounds (`TestDocumentedExamples` runs it):

<!-- verified: kyverno-collection-requests -->
```json
[
  {"verb": "list", "kind": "PolicyReportList", "namespace": "a"},
  {"verb": "list", "kind": "PolicyReportList", "namespace": "b"}
]
```

## Collection limits

The host bounds every collection. An adapter cannot widen or skip a
bound. The controller runs the Kyverno adapter through
`provider.Collect(ctx, client, descriptor, scope, limits, adapter)`. It
gives the adapter readers that share one budget, and a context that ends at
the collection deadline or when the reconcile's context ends. When the
adapter returns, the host decides what its result means:

| What happened | Result | What is recorded |
| --- | --- | --- |
| The reconcile's context ended (leadership loss, shutdown) | the context's error, no result | Nothing. Current status is not written, and a run poll freezes no capture and no closure. The next leader's poll collects again for the same run. |
| A bound stopped the collection, or its deadline passed before the adapter returned | no result, one limitation | The limitation `<contract> evidence is not used: collection stopped (<code>): <bound>`. Every expected observation lacks evidence, so the evidence is `Incomplete` (`NoTargets` when nothing is expected), never `Complete`. |
| Neither | the adapter's result, unchanged | As before, including the adapter's own limitations such as `policy reports unavailable: <error>`. |

A stopped collection uses nothing it read, not even the namespaces that
completed. The Kyverno adapter keeps earlier namespaces' reports after a
failed list, and a stopped list may have read only some pages. The
collection discards everything. This means that truncated input never looks
complete. Three tests check this: `TestBoundsStopTheWholeCollection` with an adapter that ignores every
error, and `TestStoppedCollectionUsesNoReports` and
`TestCollectionLimitIsExplicitlyIncomplete` with the Kyverno path.

The default limits, `provider.DefaultLimits` (`TestDefaultLimits`):

<!-- verified: collection-limits -->
```json
{
  "timeout": "5m0s",
  "pageSize": 500,
  "maxPages": 20000,
  "maxObjects": 100000,
  "maxBytes": 536870912
}
```

| Limit | Default | Why |
| --- | --- | --- |
| Deadline | the binding's `spec.assessment.collectionTimeout`; 5m when it is unset or invalid | It is the existing collection budget of a run. One collection pass cannot outlast it, so a run's closing poll ends at most one deadline after its window. `TestCollectionDeadlineIsTheCollectionTimeout` checks it. |
| Page size | 500 objects per list request | The page size of client-go's pager and of the preview observation. |
| Requests | 20,000 list requests per collection | One list for each namespace of a 10,000-namespace scope (Kubernetes' namespace scalability threshold), plus the 200 full pages that 100,000 objects need, with headroom for short pages. |
| Objects | 100,000 objects per collection | The preview observation's bound. Kyverno writes one PolicyReport per resource, so this is about 100,000 workload objects in one binding's scope. |
| Bytes | 512 MiB of object JSON per collection | The preview observation's bound. Decoded objects take about 2.4 times their JSON size (measured on the saved Kyverno 1.19.2 reports), so 512 MiB decodes to about 1.2 GiB. That is more than the chart's 1 GiB controller memory limit, so a collection that completes under the default chart stays below this bound. |

How the bounds apply:

- **Pages.** A reader sends `limit=500` and follows `continue` until the
  list ends. A list is one consistent snapshot. An adapter gets a complete
  list or no objects, never part of one (`TestPaginatedListIsComplete`).
- **Expired continuation.** If a continuation expires (`410 Gone`), the
  list restarts once from its first page. The discarded pages do not count
  against the object and byte limits. A second expiry stops the collection
  (`TestExpiredContinuationRestartsOnce`).
- **Objects and bytes** are counted per collection, across all namespaces
  and readers. Bytes are each object's JSON encoding, which is what a
  capture keeps. A page is decoded before it is counted, so at most one
  page is held beyond the bound.
- **Invalid lists.** An object returned twice in one list stops the
  collection.
- **After a stop**, every further read of that collection returns the same
  `*provider.LimitError` (`errors.Is(err, provider.ErrCollectionStopped)`)
  and makes no request (`TestStoppedCollectionRefusesLaterReads`).
- **Deadline.** A request after the deadline, or one that client-side rate
  limiting cannot send before it, is refused and stops the collection. An
  adapter still running at the deadline gets no result, even when its
  reads completed (`TestDeadlineStopsTheCollection`).
- **Cancellation.** A request refused because the reconcile's context ended
  stops the collection, and `Collect` returns the context's error
  (`TestCancellationIsAnError`).
- **Source failures are not bounds.** A forbidden or failed request is
  returned to the adapter unchanged, as before, and the adapter decides
  what it means (`TestSourceFailuresAreTheAdapters`).

The stop codes are `timeout`, `canceled`, `object-limit`, `byte-limit`,
`page-limit`, `pagination-expired` and `invalid-list`.

`conformance.PagingClient` serves lists in pages as the API server does.
The fake client, in contrast, returns every object at once. For namespace `a` with 1,001
reports and `b` with one, the Kyverno adapter reads these pages:

<!-- verified: kyverno-collection-pages -->
```json
[
  {"kind": "PolicyReport", "namespace": "a", "page": 0},
  {"kind": "PolicyReport", "namespace": "a", "page": 1},
  {"kind": "PolicyReport", "namespace": "a", "page": 2},
  {"kind": "PolicyReport", "namespace": "b", "page": 0}
]
```

Behavior within the limits is unchanged:

- `TestBoundedCollectionMatchesTheDirectPath` reads 1,104 reports in pages
  and gets the same reports, limitations and evaluation as the direct path.
- `TestCollectionLimitIsExplicitlyIncomplete` checks that a binding at
  exactly the object limit gets the same status as an unbounded one.
- The collection characterization tests of task 2.1 are unchanged.

Leadership loss: `TestCanceledCollectionIsAnError`,
`TestLeadershipLossDuringCollectionRecordsNothing` (no status write) and
`TestLeadershipLossAtRunClosureFreezesNothing`. In the last test, a poll
after the window closes writes no closure. In the same test, the next poll
closes the same run from a complete collection. A run whose closing collection meets a bound closes with
missing evidence (`TestRunClosesIncompleteWhenACollectionLimitIsMet`).
The reporting adapter meets every bound the same way
(`TestReportingCollectionUnderHostBounds`).

What the bounds do not cover:

- Host reads: workload and engine policy listing, the binding's profile and
  content resolution. They run on the reconcile context, as before.
- Availability checks. They have their own bound of 10 seconds for each
  discovery or access review request.
- Watches. The host's report informer lists and watches with client-go's
  own pager. Collection never reads the informer cache.
- The reason in a run's package. The package records the missing
  observations, not the limitation text, which current status shows.
  The capture boundary (task 3.1) does not record limitations either.
  The v2 capture's `collectionErrors` field, which the controller leaves
  empty, is the candidate place. The owner has not yet decided which task
  records them.

### Configuring the limits

The page size and the request, object and byte limits are host
configuration. They are controller flags, and the runtime chart's
`controller.collection` values set them ([values contract](charts.md#values-contract)).
They apply to every collection of every binding. No bundle, profile or
binding field changes them. An adapter cannot change them either.

The
deadline is not a flag. It stays the `spec.assessment.collectionTimeout` of
each binding.

| Flag | Chart value | Default | Accepted |
| --- | --- | --- | --- |
| `--collection-page-size` | `controller.collection.pageSize` | 500 | 1 to 10,000, and at most the object limit |
| `--collection-max-requests` | `controller.collection.maxRequests` | 20,000 | 1 to 1,000,000, and at least the pages the object limit takes (objects / page size, rounded up) |
| `--collection-max-objects` | `controller.collection.maxObjects` | 100,000 | 1 to 10,000,000 |
| `--collection-max-bytes` | `controller.collection.maxBytes` | 536,870,912 (512 MiB) | 1,572,864 (1.5 MiB) to 68,719,476,736 (64 GiB), and at least page size × 4,096 |

Unset flags keep the defaults, so behavior is unchanged without them. The
controller checks the values at startup
(`provider.Limits.ValidateConfiguration`) and refuses to start with one out
of range. It names the flag. It never clamps a value. The ranges:

- Each ceiling keeps a configured collection bounded. The ceiling for requests
  is 50 times the default. The ceiling for objects is 100 times the default.
  The ceiling for bytes is 128 times the default. A page has at most 10,000
  objects.
- A page larger than the object limit could pass it in one response.
- Fewer requests than the object limit's pages would make the object limit
  unreachable. Therefore a higher object limit, or a lower page size, can
  need more requests too.
- 1.5 MiB is etcd's default request size limit, about the largest object an
  API server stores, so a smaller budget could refuse one legitimate
  report. 4,096 bytes per object of a full page is above the 2.4 to 2.9 KiB
  of the saved Kyverno 1.19.2 reports.

The chart's schema checks each range and its render checks the
combinations, with the same rules, so an install the controller would
refuse fails at `helm install` (`TestRuntimeChartCollectionLimits`). The
flags' parsing and checks are `TestCollectionFlags` and
`TestValidateConfiguration`. `TestConfiguredCollectionLimitsReachTheCollection`
checks that the configured limits are the ones that the collection enforces.
In this test, a namespace with 100,001 reports is `Incomplete` under the
defaults. It is `Complete` with `maxObjects` raised to 200,000. A lowered
limit makes a three-report collection `Incomplete`.

**When to raise them.** Consider a binding whose scope has more reports than
the object limit, or more report JSON than the byte budget. It always gets the
`object-limit` or `byte-limit` limitation and `Incomplete` evidence. Raise
the limit that its limitation names. A `page-limit` stop means more
namespaces than requests: raise `maxRequests`.

**Memory.** A collection holds the objects that it reads in controller
memory, and decoded objects take about 2.4 times their JSON size. The default
512 MiB budget therefore decodes to about 1.2 GiB. This is above the chart's
1 GiB controller memory limit. With the default chart, memory runs out before
the byte budget does for a collection of large reports. Size the byte budget
with the memory limit.

Raise `controller.resources.limits.memory` (and its request) together with
`maxBytes` or `maxObjects`. Raise the memory limit to about 2.4 times
`maxBytes` plus the controller's baseline. Otherwise a collection that the limits allow can get
the controller OOM-killed before the byte limit stops it. To keep a controller
with less memory from reading more than it can hold, lower the limits. The
affected bindings then report `Incomplete` evidence instead.

For example, for bindings of up to about 300,000 reports of about 3 KiB:

```yaml
controller:
  collection:
    maxObjects: 300000
    maxRequests: 20000      # 600 pages at 500 per page, plus one per namespace
    maxBytes: 1073741824    # 1 GiB of JSON, about 2.4 GiB decoded
  resources:
    requests: {cpu: 100m, memory: 3Gi}
    limits: {memory: 3Gi}
```

`AssessmentReconciler.CollectionLimits` carries the configured limits
(`controller.Options.CollectionLimits`). Tests also set it directly.

## Capabilities and permissions

Three things are easy to confuse:

- **The narrow reader** is what an adapter can request through its Go
  interface. It is the `list` of its declared reads, inside the host-frozen
  scope and bounded by the [collection limits](#collection-limits).
- **The availability checks** are what the host asks before it collects. They
  are discovery of every read and prerequisite, and an access review of each
  read's verbs ([Availability](#availability)).
- **The controller's effective RBAC** is what its service account may do.
  Every feature of the controller shares that service account, so its RBAC
  is broader than any provider's reads. A narrow reader does not reduce it
  and does not isolate one provider from another. Adapters are trusted
  in-tree code.

The matrix for each provider, as `TestDocumentedExamples` computes it. It
uses the descriptors, `capability.ForProvider`, the requests recorded
during collection and the shipped ClusterRole `konstapel-controller`
(`config/rbac/controller/role.yaml`, rendered by the chart as
`generated-controller-role.yaml`):

<!-- verified: capability-matrix -->
```json
[
  {
    "provider": "konstapel-kyverno/v1",
    "evidenceCapability": "Assessment",
    "enforcement": "PolicyDelivery",
    "collection": [
      {"resource": "policyreports.wgpolicyk8s.io/v1alpha2", "scope": "namespaced", "verbs": ["list"]}
    ],
    "hostWatches": ["policyreports.wgpolicyk8s.io/v1alpha2"],
    "discovery": [
      {"resource": "policyreports.wgpolicyk8s.io/v1alpha2", "verbs": ["get", "list", "watch"]},
      {"resource": "clusterpolicyreports.wgpolicyk8s.io/v1alpha2", "verbs": ["get", "list", "watch"]}
    ],
    "accessReview": [
      {"resource": "policyreports.wgpolicyk8s.io/v1alpha2", "verbs": ["get", "list", "watch"]}
    ],
    "controllerRole": [
      {"resource": "policyreports.wgpolicyk8s.io", "verbs": ["get", "list", "watch"]},
      {"resource": "clusterpolicyreports.wgpolicyk8s.io", "verbs": []}
    ]
  },
  {
    "provider": "konstapel-reporttest/v1",
    "evidenceCapability": "Assessment(konstapel-reporttest/v1)",
    "enforcement": "NotApplicable",
    "collection": [
      {"resource": "postures.reporttest.konstapel.io/v1", "scope": "cluster", "verbs": ["list"]}
    ],
    "hostWatches": [],
    "discovery": [
      {"resource": "postures.reporttest.konstapel.io/v1", "verbs": ["get", "list"]}
    ],
    "accessReview": [
      {"resource": "postures.reporttest.konstapel.io/v1", "verbs": ["get", "list"]}
    ],
    "controllerRole": [
      {"resource": "postures.reporttest.konstapel.io", "verbs": []}
    ]
  }
]
```

Reading the matrix:

- `collection` lists the requests that the recording fixture saw. Kyverno
  makes one `list` per scope namespace and page, as in
  `kyverno-collection-requests` above. The reporting provider makes one
  cluster-wide `list` per page, as in `reporttest-collection-requests`
  below.
- `hostWatches` are the host's cluster-wide watches
  ([Availability](#availability)). The reporting provider has none, because its
  source is read only during collection.
- `controllerRole` is what the shipped ClusterRole grants on each resource
  in every namespace. It grants Kyverno's reads in full: `get`, `list` and
  `watch` on policyreports cluster-wide, far more than one list for each
  scope namespace. It grants nothing on ClusterPolicyReports, which are
  only discovered.
- The role grants nothing on the test-only source. The reporting provider
  is never shipped, and its availability is tested only against fake
  discovery and access reviews. A new provider adds its reads to the role
  in its own change. `TestReadersAreNarrowerThanTheControllerRole` then
  requires every reviewed verb to be granted.

The test-only reporting adapter, for subjects in two namespaces, makes this
one request:

<!-- verified: reporttest-collection-requests -->
```json
[
  {"verb": "list", "kind": "PostureList"}
]
```

The other reads of a snapshot are the host's, not a provider's:

| Reader | Operations | Scope | Owner |
| --- | --- | --- | --- |
| Expected inventory | `list` namespaces and `get` the binding's ComplianceProfile; `list` the binding's managed `validatingpolicies`; `list` pods, replicationcontrollers, deployments, daemonsets, statefulsets, replicasets, jobs and cronjobs | workloads in scope namespaces only | host (`snapshotContent`, `listWorkloads`) |
| Container inventory (providers declaring `inventory: Containers` only) | `list` pods, replicasets and jobs, the same cached reads and RBAC as the expected inventory; `get` each Node an in-scope Pod is assigned to (`spec.nodeName`), by name and uncached, to resolve that Pod's platform | scope namespaces only for workloads; Nodes are cluster-scoped and read by name, never listed or watched; never a report | host (`listContainerInventory`, `collector.FreezeContainers`) |
| Engine delivery (not collection) | create, update, patch, delete `validatingpolicies` | cluster | delivery (`capability.Delivery`) |

The ClusterRole also grants these writes. No reader can reach them, and
every feature of the controller shares them:

<!-- verified: controller-role-writes -->
```json
[
  {"resource": "assessmentproviders.compliance.erenius.io/status", "verbs": ["patch", "update"]},
  {"resource": "assessmentrequests.compliance.erenius.io/status", "verbs": ["patch", "update"]},
  {"resource": "assessmentruns.compliance.erenius.io", "verbs": ["create", "patch", "update"]},
  {"resource": "assessmentruns.compliance.erenius.io/status", "verbs": ["patch", "update"]},
  {"resource": "compliancebindings.compliance.erenius.io/status", "verbs": ["patch", "update"]},
  {"resource": "complianceexceptions.compliance.erenius.io/status", "verbs": ["patch", "update"]},
  {"resource": "complianceprofiles.compliance.erenius.io/status", "verbs": ["patch", "update"]},
  {"resource": "evidenceattachments.compliance.erenius.io", "verbs": ["patch", "update"]},
  {"resource": "evidenceattachments.compliance.erenius.io/finalizers", "verbs": ["update"]},
  {"resource": "evidenceattachments.compliance.erenius.io/status", "verbs": ["patch", "update"]},
  {"resource": "evidencedestinations.compliance.erenius.io", "verbs": ["patch", "update"]},
  {"resource": "evidencedestinations.compliance.erenius.io/finalizers", "verbs": ["update"]},
  {"resource": "evidencedestinations.compliance.erenius.io/status", "verbs": ["patch", "update"]},
  {"resource": "evidencesigningrequests.compliance.erenius.io/status", "verbs": ["patch", "update"]},
  {"resource": "selfsubjectaccessreviews.authorization.k8s.io", "verbs": ["create"]},
  {"resource": "validatingpolicies.policies.kyverno.io", "verbs": ["create", "delete", "patch", "update"]}
]
```

The ClusterRole's only grant on Nodes is `get`, for the container
inventory's platform read above. It has no `list` or `watch` on Nodes.
Therefore the controller starts no Node informer and keeps no Node cache. It
also cannot write a Node or its status:

<!-- verified: controller-role-node-reads -->
```json
[
  {"resource": "nodes", "verbs": ["get"]}
]
```

RBAC cannot limit `get` on a cluster-scoped resource to some Nodes. Therefore
the controller can read any Node whose name it knows. Node names are visible in
the `spec.nodeName` of every Pod that the controller already lists. Therefore,
in effect, this is cluster-wide Node visibility, one object at a time.

The
grant is in every installation. This includes the installations where no
provider declares `inventory: Containers`. No shipped provider does yet. The
controller reads Nodes only while it freezes a container inventory. A Node object also
carries addresses, conditions and versions. The inventory keeps only the
Node's name, UID, `kubernetes.io/os` and `kubernetes.io/arch` labels and
`status.nodeInfo.operatingSystem` and `architecture`.

The same file holds a namespaced Role `konstapel-controller` in the
controller namespace (ConfigMaps, Events, Secrets reads and the
leader-election Lease). When exception revocation processing is enabled,
`config/rbac/controller/exception-revocation.yaml` adds a gated grant.
None of them is a provider read.

## Availability

The host decides whether a provider can be used, from the provider's
descriptor alone. `capability.ForProvider` turns the descriptor into
capability requirements:

- Each `reads[]` entry must be served in its declared group, version,
  resource, kind and scope, and advertise its verbs. The controller service
  account must be allowed those verbs in every namespace
  (SelfSubjectAccessReview).
- Each `requires[]` entry must be served in its shape and advertise its
  verbs. No access is reviewed.
- Reads are checked first, in declaration order, then prerequisites. The
  first unmet requirement is the result.

`capability.Providers` checks every provider in the registry through the one
capability monitor, so the existing bounds apply. Each discovery or review
request is bounded at 10 seconds, and a result is reused for one poll
interval. Each provider has its own result:

| Provider | Evidence capability | Enforcement |
| --- | --- | --- |
| `konstapel-kyverno/v1` | `Assessment`, with its existing name, messages, Conditions, limitations and metrics label | `PolicyDelivery`, the delivery owner's capability |
| any other provider (tests only) | `Assessment(<contract>)` | `NotApplicable` (reporting-only) |

`capability.Requirements[Assessment]` is `ForProvider(kyverno.Descriptor())`,
not a second list. `TestAssessmentIsTheKyvernoDescriptorsPrerequisites`
pins it to the requirements that were hard-coded before.
`TestKyvernoAvailabilityIsTheExistingCapabilities` checks that the Kyverno
provider's evidence and enforcement checks give the same result, reason and
message as the existing capabilities. It does so in every discovery and access state.
`capability.NewProviders` refuses to start with a Kyverno descriptor whose
prerequisites differ from the Assessment capability. It also refuses any
other provider that delivers engine resources, because only the Kyverno engine
has a delivery capability.

A result's reason says what is wrong. It is never a check outcome or an
evidence-completeness state:

| Reason | Meaning |
| --- | --- |
| `Available` | Every prerequisite is met. |
| `APINotServed` | The group/version is not served. |
| `ResourceMissing` | The group/version is served without the resource. |
| `UnsupportedResource` | The resource has another kind or scope, or lacks a verb. |
| `AccessDenied` | Discovery or a reviewed verb is forbidden to the service account. |
| `DependencyUnavailable` | Discovery or the access review could not be completed. |
| `NotApplicable` | Enforcement by a reporting-only provider. It is never `Available`. |

Messages name the capability, for example
`Assessment(konstapel-reporttest/v1): reporttest.konstapel.io/v1 is not served`,
so a diagnostic is attributable to its provider.

**Independence.** One provider's missing API, denied read or unreachable
dependency never makes another provider unavailable. A reporting-only
provider's checks never consult the delivery capability. Delivery never
depends on any provider's evidence source.
`TestProviderAvailabilityIsIndependent` covers each failure for each
provider. `TestUnavailableProviderDoesNotDegradeKyverno` checks the
controller path: the Kyverno assessment keeps delivering and assessing,
with a complete pass, while the reporting source is absent or denied.

**Recovery without restart.** Nothing is decided once. Every check is
repeated after one poll interval, so a source that is installed, removed,
denied or allowed again appears in the next result
(`TestProviderAvailabilityRecoversWithoutRestart`).

**Watches.** Each read that declares `watch` gets one cluster-wide host
watch (`providerWatches`). The watch starts once its own provider's
evidence capability is available, and never because another provider's is.
It starts at most once, without a restart. After that, the informer
re-lists and re-watches by itself. For the production registry this is
exactly the existing `assessment-policy-reports` PolicyReport watch
(`TestProviderWatchesKeepTheKyvernoReportWatch`).
`TestProviderWatchesStartIndependentlyAndRecover` covers absent and denied
sources for both providers.

A provider without a watchable read, such as
the reporting provider, gets no informer. Its source is read only during
collection. The capability trigger re-reconciles every binding when any
provider's result changes (`TestCapabilityTriggerFollowsEachProvider`).

**Enforcement.** A reporting-only provider reports enforcement as
`NotApplicable`, never as ready or satisfied
(`TestReportingOnlyEnforcementIsNotApplicable`). Its readiness never claims
enforcement, and it renders no engine resources.

Connected to binding status and metrics (provider-neutral, driven by the
descriptor):

- A binding whose selection resolved to a reporting-only provider in the
  registry other than Kyverno reports `ProviderReady` and EngineReady
  `NotApplicable`. `ProviderReady` is that provider's evidence
  capability, with distinct reasons for a missing API, an unsupported shape
  and denied access. Kyverno bindings
  report neither. Delivery is never consulted for such a binding.
- `konstapel_capability_condition` has a fixed label value per in-tree
  provider that is not Kyverno (`providerCapabilityLabels`). Today the only
  value is `assessment_trivy`. A provider without an entry adds no series, and
  a provider that is not in the registry emits none. Production installs no
  provider besides Kyverno.

### Reading a reporting-only binding's status

> **Trivy is not available.** The `konstapel-trivy/v1` provider is only
> partly implemented and is not in `installed.Registry()`. No binding can
> select it. This project claims no Trivy support. Tests use Trivy's
> descriptor in a test registry to show the shapes below.
>
> Registration is also blocked upstream. The pinned Trivy Operator (0.36.1,
> chart 0.38.1, scanner 0.76.1) gives no verifiable link from a
> VulnerabilityReport to the scan that produced it. It also gives no
> verifiable link to the configuration that the scan used. Reports name no
> scan Job, and the Job is deleted after the
> operator processes it. The scan Pod reads its filtering settings when it
> starts, and nothing records the values it read. Settings can also reach the
> scanner from outside the operator's scanner ConfigMap.
>
> The report's scanner
> version is the configured tag at processing time, not the image that ran. So
> a report shows that an image has reported scan evidence (coverage), but not
> that its findings are complete. A finding at or above the threshold can fail
> exposure. No findings stays incomplete, never a pass.
>
> A watch on the
> configuration can invalidate evidence or diagnose unsupported settings. It
> cannot prove which settings a scan used. An administrator's statement about
> the configuration is not technical proof either. See the change design's
> [scan attribution investigation](../openspec/changes/add-trivy-vulnerability-assessment/design.md#scan-attribution-investigation-owner-2026-12-11).

#### Trivy evidence fields (partly implemented)

This text describes the fields of the Trivy capture payload version 1. The provider is not registered. No release writes this payload. The release after 0.6.0 reads it ([Trivy package reader](#trivy-package-reader)). The fields show what the producer does not prove. They are not a support claim.

The examples below are parts of the golden capture `internal/provider/trivy/testdata/capture-v1-mixed.json`. The reports in the golden are test reports with test values. The test `TestDocumentedTrivyExamples` compares each example with the golden. The example and the golden cannot differ.

The payload keeps two frozen values of the run:

- `maxEvidenceAge` is the age limit that the binding gave when the run started. The provider record keeps the same value in `inputs.maxEvidenceAge`.
- `freshnessAssessedAt` is the reference time for the age of the evidence. It is the closure of the run, when Konstapel assessed the freshness. The provider record keeps the same time in `evaluatedAt`.

<!-- trivy-example:frozen-inputs -->
```json
{
  "payloadVersion": 1,
  "maxEvidenceAge": "2h0m0s",
  "freshnessAssessedAt": "2026-12-15T12:00:00.000000000Z"
}
```

Read the values in this way:

- The two copies of each value must be equal. Konstapel refuses a payload without one of the values.
- `maxEvidenceAge` must be a positive duration in the canonical Go form, for example `2h0m0s`.
- `freshnessAssessedAt` must be an RFC 3339 time in UTC with exactly nine fractional digits. The two copies are equal when they show the same instant to the nanosecond. A time with an offset or with another number of digits is not valid.
- The run writes `freshnessAssessedAt` one time, at its closure. Nothing changes it later.
- Storage validation and replay compare the two copies. They refuse a package in which only one copy is different. This is a package consistency check.
- The consistency check does not prove the source of a package. A person can change the two copies to one new value. Only the signature and the receipt of the run show that change.
- `freshnessAssessedAt` is not the scan time. It does not show when Trivy scanned an image, and it does not make a report usable evidence.
- Evaluation and replay use only these frozen values. They do not use the clock or the current binding.

Konstapel added this value to payload version 1 before a release wrote or read the payload. Thus no payload version 1 without the value exists. If a later payload version adds a frozen value, Konstapel will read older payloads with a weaker consistency check. It will not add a missing value from the current state.

The `provenance` of one report states four things.

| Field | Meaning | Value in payload version 1 |
| --- | --- | --- |
| `processedAt` | The time that the operator wrote in `updateTimestamp`. It is the operator clock when it processed the scan output. | Copied without change. It is not the scan time. |
| `scanTime` | The time of the real scan. | `Unknown` with `ScanTimeNotRecorded`. The operator does not keep it. |
| `database` | The vulnerability database that the scan used. | `Unknown` with `DatabaseProvenanceNotRecorded`. |
| `scanner` and `configuration` | What the report shows of the scanner and its settings. | `Unattributed` observations. They are not scan provenance. |

<!-- trivy-example:provenance -->
```json
{
  "processedAt": "2026-12-14T10:00:00Z",
  "reportWriters": [
    {
      "manager": "trivy-operator",
      "operation": "Update",
      "time": "2026-12-14T10:00:00Z"
    }
  ],
  "scanTime": {
    "state": "Unknown",
    "reason": "ScanTimeNotRecorded"
  },
  "scanner": {
    "name": "Trivy",
    "vendor": "Aqua Security",
    "version": "0.76.1",
    "attribution": "Unattributed",
    "reason": "ScannerIdentityIsConfiguration"
  },
  "configuration": {
    "reportTTL": "24h0m0s",
    "attribution": "Unattributed",
    "reason": "ScannerConfigurationUnknown"
  },
  "database": {
    "state": "Unknown",
    "reason": "DatabaseProvenanceNotRecorded"
  }
}
```

Read the example in this way:

- Three times are different. The scan time is unknown. The `processedAt` time is a time of the operator. The collection time is the time when Konstapel reads the reports. It is not a field of the report.
- The `processedAt` time is an upper bound of the scan time. It does not show when the scan ran.
- The scanner `version` is the configured tag at processing time. It does not name the image that ran.
- The `reportTTL` value is an observation. It does not show the setting that the scan used.
- An `Unknown` member is a missing fact. It does not state a good or a bad result.

The `uses` list holds the inventory. Each entry is one container use in a scope namespace. It holds the identity of the container, the resolved image `digest`, the scan `subject` and the `status` of the correlation. A `Correlated` use names its reports.

<!-- trivy-example:use-correlated -->
```json
{
  "namespace": "shop",
  "namespaceUID": "ns-shop",
  "podUID": "shop-pod",
  "container": {
    "kind": "Regular",
    "name": "app"
  },
  "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "subject": {
    "kind": "ReplicaSet",
    "name": "web-1",
    "uid": "shop-rs"
  },
  "status": "Correlated",
  "reports": [
    {
      "namespace": "shop",
      "name": "replicaset-web-1-app",
      "uid": "uid-replicaset-web-1-app"
    }
  ]
}
```

A `Correlated` status means that a report names the same owner, container and digest. It does not prove which scan made the report.

The payload also shows scope limitations. A namespace that Konstapel could not read has `"unavailable": true`. Its uses are `Unresolved` with the reason `SourceUnavailable`. A namespace with reports that Konstapel cannot identify has a count in `unidentified`.

<!-- trivy-example:use-unavailable -->
```json
{
  "namespace": "gone",
  "namespaceUID": "ns-gone",
  "podUID": "gone-pod",
  "container": {
    "kind": "Regular",
    "name": "app"
  },
  "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "subject": {
    "kind": "ReplicaSet",
    "name": "web-1",
    "uid": "gone-rs"
  },
  "status": "Unresolved",
  "reasons": [
    "SourceUnavailable"
  ]
}
```

<!-- trivy-example:namespaces -->
```json
[
  {"name": "shop", "uid": "ns-shop"},
  {"name": "cart", "uid": "ns-cart"},
  {"name": "edge", "uid": "ns-edge"},
  {"name": "noisy", "uid": "ns-noisy", "unidentified": 1},
  {"name": "gone", "uid": "ns-gone", "unavailable": true}
]
```

Two other limitations come from the container inventory. The golden has no example of them. A Windows workload has the reason `WindowsWorkload` and the scope `Excluded`. An ephemeral container has the reason `UnsupportedContainerKind` and the scope `Unsupported`. Both uses stay outside the evidence.

Konstapel does not guess a result for them. A namespace outside the scope has no entry in the payload.

##### Trivy outcomes, completeness and scan cadence (partly implemented)

This text describes what `trivy.Evaluate` returns today. The provider is not registered. From the release after 0.6.0, the evaluator runs only when storage validation, offline replay or the plugin reads a retained package ([Trivy package reader](#trivy-package-reader)). It never runs for a new assessment. The text is not a support claim.

Under the current contract the evaluator never gives an outcome. It never gives an exposure pass, and it never gives an exposure failure. It never gives `Attributable` coverage.

Only usable evidence can give an outcome. Usable evidence is evidence that is fresh, and a proven evaluation time must show that it is fresh. The `processedAt` time of a report shows only the latest possible scan time. It can show that a report is stale. It cannot show that a report is fresh.

Payload version 1 records no other time, so no Trivy report is usable evidence (design open point O1). A finding at or above `minimumSeverity` stays in the reasons, but it does not fail the check. The scan time, the database and the scan settings are not recorded, so a clean report also cannot prove a clean result. Fresh coverage is blocked upstream. See the [owner decisions of 2026-12-15](../openspec/changes/add-trivy-vulnerability-assessment/design.md#owner-decisions-2026-12-15) and the [scan attribution investigation](../openspec/changes/add-trivy-vulnerability-assessment/design.md#scan-attribution-investigation-owner-2026-12-11).

Three questions stay separate.

| Question | Answer in the evidence | Meaning |
| --- | --- | --- |
| What is the outcome of a check? | `Attributable` with `fail` | Usable evidence shows a finding at or above `minimumSeverity`. Under payload version 1 no evidence is usable, so this answer does not occur. |
| Is the evidence complete? | `Missing`, `Rejected` or `Unresolved` | At least one expected container has no usable evidence. The check has no outcome. Stale evidence is `Rejected`, also when it has a finding. |
| Does the check apply? | `Excluded` or `Unsupported` use | A Windows container or an ephemeral container is outside the evidence. The use stays visible as a limitation. |

The evaluator makes one observation for each workload and check. A failure in the usable evidence of one container fails the exposure check of the workload. A container without evidence does not hide that failure. A clean report is never a pass. A failure does not state the compliance of a control or of a workload.

When evidence is older than `maxEvidenceAge`, both checks are `Rejected`. This is also true when the evidence has a finding at or above `minimumSeverity`. The evaluator does not keep a stale finding as a failure until a new scan clears it.

The capture keeps each finding, its attribution and its original times. The evaluator does not change or remove them, and it does not make their times newer. The reasons show a stale finding with the label `previously reported; current evidence stale`. A report with an unproven scan time keeps its finding in the reasons with the label `reported; freshness unverified`. The blocking reason shows why. The label does not say that the scan is old, because its age is unknown.

The examples below are outputs of `trivy.Evaluate` for the Pod `shop/web-1-x`. The reports are test reports with test values. The test `TestDocumentedTrivyOutcomes` runs the evaluator and compares each example with its output. The example and the evaluator cannot differ. The evaluation time is one hour after the report time, or two hours and one second after it for the stale examples.

The first example is vulnerable but unproven. Every container has a report, and the `app` report has a High finding. The report is younger than `maxEvidenceAge`, but no proven evaluation time shows that it is fresh. Exposure stays `Unresolved`. The reasons keep the finding with the label `reported; freshness unverified` and with `OperatorConfigurationUnknown`.

<!-- trivy-outcome:vulnerable-but-unproven -->
```json
[
  {
    "check": "exposure",
    "state": "Unresolved",
    "reasons": [
      "init container init of Pod shop/web-1-x (Correlated): OperatorConfigurationUnknown, ScannerConfigurationUnknown",
      "regular container app of Pod shop/web-1-x (Correlated): reported; freshness unverified: 1 findings at or above High (CVE-1): OperatorConfigurationUnknown, ScannerConfigurationUnknown"
    ]
  },
  {
    "check": "coverage",
    "state": "Unresolved",
    "reasons": [
      "init container init of Pod shop/web-1-x (Correlated): OperatorConfigurationUnknown",
      "regular container app of Pod shop/web-1-x (Correlated): OperatorConfigurationUnknown"
    ]
  }
]
```

The second example is stale and previously vulnerable. These are the same reports, but they are older than the default `maxEvidenceAge` of 2 hours. Both checks are `Rejected` with `OlderThanMaxEvidenceAge`. Exposure does not fail. The reasons keep the finding with the label `previously reported; current evidence stale`.

<!-- trivy-outcome:stale-and-previously-vulnerable -->
```json
[
  {
    "check": "exposure",
    "state": "Rejected",
    "reasons": [
      "init container init of Pod shop/web-1-x (Correlated): OlderThanMaxEvidenceAge, ScannerConfigurationUnknown",
      "regular container app of Pod shop/web-1-x (Correlated): previously reported; current evidence stale: 1 findings at or above High (CVE-1): OlderThanMaxEvidenceAge, ScannerConfigurationUnknown"
    ]
  },
  {
    "check": "coverage",
    "state": "Rejected",
    "reasons": [
      "init container init of Pod shop/web-1-x (Correlated): OlderThanMaxEvidenceAge",
      "regular container app of Pod shop/web-1-x (Correlated): OlderThanMaxEvidenceAge"
    ]
  }
]
```

The third example is stale but previously clean. The reports have no finding, but they are older than the default `maxEvidenceAge` of 2 hours. Both checks are `Rejected` with `OlderThanMaxEvidenceAge`. An old clean report does not show the present state of the image.

<!-- trivy-outcome:stale-but-previously-clean -->
```json
[
  {
    "check": "exposure",
    "state": "Rejected",
    "reasons": [
      "init container init of Pod shop/web-1-x (Correlated): OlderThanMaxEvidenceAge, ScannerConfigurationUnknown",
      "regular container app of Pod shop/web-1-x (Correlated): OlderThanMaxEvidenceAge, ScannerConfigurationUnknown"
    ]
  },
  {
    "check": "coverage",
    "state": "Rejected",
    "reasons": [
      "init container init of Pod shop/web-1-x (Correlated): OlderThanMaxEvidenceAge",
      "regular container app of Pod shop/web-1-x (Correlated): OlderThanMaxEvidenceAge"
    ]
  }
]
```

The fourth example is a recent clean report. It is not a pass. The report is younger than `maxEvidenceAge`, but the operator settings of the scan are unknown. Both checks stay `Unresolved` with `OperatorConfigurationUnknown`.

<!-- trivy-outcome:clean-but-unproven -->
```json
[
  {
    "check": "exposure",
    "state": "Unresolved",
    "reasons": [
      "init container init of Pod shop/web-1-x (Correlated): OperatorConfigurationUnknown, ScannerConfigurationUnknown",
      "regular container app of Pod shop/web-1-x (Correlated): OperatorConfigurationUnknown, ScannerConfigurationUnknown"
    ]
  },
  {
    "check": "coverage",
    "state": "Unresolved",
    "reasons": [
      "init container init of Pod shop/web-1-x (Correlated): OperatorConfigurationUnknown",
      "regular container app of Pod shop/web-1-x (Correlated): OperatorConfigurationUnknown"
    ]
  }
]
```

The fifth example is synthetic. No payload version 1 input gives this result. The test gives the evaluator a proven evaluation time for each report, equal to its `processedAt` time. No producer contract proves this time today. The example shows the rule for usable evidence, and it does not show that Trivy assessments are ready.

The `app` report has a High finding, and the `init` container has no report. Exposure fails at the proven evaluation time. Coverage is `Missing` and names the `init` container. The missing evidence does not hide the failure.

<!-- trivy-outcome:synthetic-vulnerable-beside-missing -->
```json
[
  {
    "check": "exposure",
    "state": "Attributable",
    "outcome": "fail",
    "evaluated": "2026-12-14T10:00:00Z",
    "reasons": [
      "init container init of Pod shop/web-1-x (Missing): ReportMissing",
      "regular container app of Pod shop/web-1-x (Correlated): fails: 1 findings at or above High (CVE-1): ScannerConfigurationUnknown"
    ]
  },
  {
    "check": "coverage",
    "state": "Missing",
    "reasons": [
      "init container init of Pod shop/web-1-x (Missing): ReportMissing",
      "regular container app of Pod shop/web-1-x (Correlated)"
    ]
  }
]
```

No example comes from a live cluster. Examples of a clean or a fresh live result stay blocked upstream.

###### Scan cadence and the maximum evidence age

The binding has a `maxEvidenceAge` limit. The default is 2 hours. The evaluator compares the `processedAt` time of each report with the evaluation time. The evaluation time is the frozen `freshnessAssessedAt` of the payload, which is equal to `evaluatedAt` of the provider record.

- A report older than `maxEvidenceAge` gives `OlderThanMaxEvidenceAge`. The state is `Rejected`, also when the report has a finding.
- A report newer than the evaluation time gives `EvaluationTimeInFuture`.
- A report that is not stale gives `OperatorConfigurationUnknown`. The evaluator cannot compute the earliest scan time without the settings of the scan. No report records them. So the evaluator cannot show that the report is fresh, and the report is not usable evidence.
- When no container lacks evidence, the evaluator adds `ScanProvenanceUnavailable`. Nothing can pass.

Konstapel never requests a rescan. It reads the reports that the Trivy Operator wrote. The Trivy Operator settings must keep the reports younger than `maxEvidenceAge`.

The operator decides when it makes a report again, for example when the report time to live (TTL) ends. A `reportTTL` longer than `maxEvidenceAge` can leave a report stale before the operator replaces it. Set the TTL and the rescan settings of the operator. A new report must exist before the old report is older than `maxEvidenceAge`.

The binding schedule and the operator rescan are independent. A frequent Konstapel run does not make a report newer.

Today the settings in the report are observations only. Konstapel cannot prove that a cadence meets `maxEvidenceAge`. A fresh result stays blocked upstream.

A reporting-only binding answers three questions in three places. The
answers stay separate. None of them is a compliance verdict.

| Question | Where | Values |
| --- | --- | --- |
| Can the provider read its evidence source? (**provider readiness**) | Condition `ProviderReady` on the binding. Metric `konstapel_capability_condition{capability="assessment_trivy"}` | `True` with `Ready`. Or `False` with `ProviderAPINotServed`, `ProviderResourceMissing`, `ProviderResourceUnsupported`, `ProviderAccessDenied` or `ProviderDependencyUnavailable`. The message names `Assessment(<contract>)`. Kyverno bindings have no such condition |
| Does enforcement apply? (**nonapplicable enforcement**) | Condition `EngineReady` on the binding | `False` with reason `NotApplicable`. The checks deliver no engine policies and never consult Kyverno delivery. `ReportingOnly` states the same fact before the controller reads capabilities. It is never `True`. A conflict or a pending replacement replaces it |
| Does every expected check have attributable evidence? (**evidence gaps**) | `status.assessment.current.evidence` and condition `EvidenceComplete` | `completeness` is `Complete`, `Incomplete` or `NoTargets`. The counts `expected`, `attributable`, `missing`, `rejected`, `unresolved` and `staleScopes` show where the gap is. Outcome counts such as `pass`, `fail` and `notApplicable` stay separate. They have no total pass |

The current view of a Trivy binding would come from its last
full-binding run. Trivy is reader-only in production. It gives no fresh
pass or fail result. The
[status contract](integration/assessment-contract.md#last-assessment-basis)
defines the view.

The three signals combine as follows:

- `ProviderReady=False` means the controller cannot read the source now.
  The evidence cannot be `Complete`.
- `ProviderReady=True` with `Incomplete` evidence means the source works but
  some workloads have no attributable report. An image that nobody scanned
  is an example. This is a gap and not a failure.
- `EngineReady` is `NotApplicable` in both states. It says nothing about
  readiness or evidence.
- A workload is compliant only when its evidence is `Complete` and its
  outcomes pass. No single condition states this.

A reporting-only contribution carries `Contribution.Check`. It holds the
provider, the evaluator version, the check kind and the validated
parameters in canonical JSON. Its `revision` is the `CheckRevision` of that
check. The revision never comes from engine resources.

A semantic change rotates the revision. Examples are a new
`minimumSeverity`, a different check kind and a new evaluator version. Old
evidence is then not current. A change in timing only does not rotate it.
Delivered Kyverno contributions carry no `Check` and keep their
`EnforcementRevision`. A Trivy Audit binding never changes an overlapping
Kyverno Deny binding.

Trivy checks are exception-ineligible. A `SelfService` setting in the
profile is `InvalidConfiguration` (`IneligibleExceptions`). The default is
`Forbidden`. The controller refuses a workload-selector `ComplianceException`
that names one.

Two examples show the shapes. Tests validate them against the generated
CRDs and resolve them through the shared resolver
(`TestTrivyAuditExample` and
`TestOverlappingKyvernoDenyAndTrivyAuditExample`).
[`audit.yaml`](examples/trivy/audit.yaml) holds a Trivy profile and an Audit
binding.
[`overlapping-kyverno-deny.yaml`](examples/trivy/overlapping-kyverno-deny.yaml)
holds a Kyverno Deny binding and a Trivy Audit binding over the same
namespaces. Each profile selects the named baseline
`nist-800-53-rev5-moderate`. The bundle digests are placeholders. Do not use the manifests
until the controller registers Trivy.

## Captures

A capture is the frozen evidence of one run, `capture.json` in a package
(role `capture`). Its top-level `version` is the document format. Three
compatibility dimensions are separate from it, and from the C2P protocol
version of the pinned plugin:

- the provider contract (`name/vN`)
- the provider's payload version (the descriptor's `capture.read`)
- the evaluator version (the descriptor's `evaluatorVersion`)

| `version` | Document | Provider, payload, evaluator |
| --- | --- | --- |
| 1 | The prototype's single-policy `assessment.Capture` | Implied: `konstapel-kyverno/v1`, payload 1, evaluator 1 |
| 2 | The controller's `collector.CaptureV2` | Implied: `konstapel-kyverno/v1`, payload 2, evaluator 1 |
| 3 | The envelope `collector.CaptureEnvelope` | Recorded in the envelope |

Evaluator 1 is the 0.3.0 Kyverno semantics: `assessment.Reconcile` for
payload 1 and `CaptureV2.Evaluate` for payloads 2 and 3. Versions 1 and 2
predate provider discrimination, so their identity is implied by the version
and never read from the document.

The Kyverno provider's payload versions:

| Payload | Holds | Document |
| --- | --- | --- |
| 1 | The prototype's `assessment.Capture` | Version 1 only |
| 2 | `collector.CaptureV2` | Version 2, or a version 3 envelope |
| 3 | `collector.CaptureV3`: a CaptureV2 and the evaluation inputs frozen at the run's closure ([Kyverno payload 3](#kyverno-payload-3-frozen-evaluation-inputs)) | A version 3 envelope only |
| 4 | The fields of payload 3. The contributions can record parameters and a baseline, and the subjects a baseline ([Kyverno payload 4](#kyverno-payload-4-parameters-and-baselines)) | A version 3 envelope only |

The envelope names its provider, payload and evaluator, and carries the
provider's payload:

```json
{
  "version": 3,
  "provider": "konstapel-kyverno/v1",
  "payloadVersion": 2,
  "evaluatorVersion": 1,
  "payload": {"version": 2, "cluster": "...", "expected": ["..."]}
}
```

Every field is required, and no other field is accepted. Therefore a field
that is added later needs a new version. It is never ignored. The one
exception is `registration`. It was added within version 3 before any release
wrote or read an envelope (below).

A Kyverno envelope holds
payload 2 only: a complete CaptureV2 document, decoded strictly and
validated with `CaptureV2.Validate`. Kyverno payload 1 exists only as a
version 1 document. Another provider's payload is that provider's to decode
and validate. The reporting adapter, for example, decodes its payload
strictly and checks the payload's own version.

A registered external provider's envelope also records its frozen
registration: what interpreting the capture needs beyond the provider
contract, payload and evaluator versions.

```json
{
  "version": 3,
  "provider": "example-reporting/v1",
  "payloadVersion": 1,
  "evaluatorVersion": 1,
  "registration": {"name": "example-reporting", "uid": "...", "revision": 3,
    "releaseDigest": "sha256:...", "protocol": "konstapel.provider.v1", "protocolRevision": 2},
  "payload": {"evidence": ["..."]}
}
```

Every field of `registration` is required. It holds identities only, never
endpoint configuration or credentials. It is required exactly for a
registered provider. The built-in registry refuses any capture that records
one. The readers of a registered provider (`external.Frozen.CaptureReaders`)
refuse a capture without it. They also refuse a capture that is frozen to
another registration UID, revision or release (`TestRegisteredCaptureIdentity`).

The `registration` field was added to
version 3 and not as a version 4
([external providers design Decision 10](../openspec/changes/archive/2026-12-08-add-external-assessment-providers/design.md#10-frozen-registration-identity-in-the-capture-envelope)).
The reason is that no retained capture can depend on the earlier shape:

- 0.3.0 and earlier read versions 1 and 2 only, so they refuse every version
  3 document, with or without the field.
- Nothing writes an envelope, and no saved capture is version 3.
- The builds before the field decode the envelope strictly, so they refuse
  it as an unknown field (`TestEarlierReadersRefuseRegisteredCaptures`).

`collector.EncodeEnvelope` writes an envelope that keeps the payload's bytes
exactly. An external provider's staged result therefore keeps its digest
in the capture.

### Kyverno payload 3: frozen evaluation inputs

`kyverno.Evaluate(EvaluationInput{Capture, Boundaries, MaxEvidenceAge}, at)`
needs two inputs that a CaptureV2 does not hold: the host's continuity
boundaries for the frozen workload states, and the binding's effective
evidence-age limit. Payload 3 records both next to the capture they were
used with, so a package alone re-evaluates to its closure evaluation
([Replay: retrieval and re-evaluation](#replay-retrieval-and-re-evaluation)):

```json
{
  "version": 3,
  "provider": "konstapel-kyverno/v1",
  "payloadVersion": 3,
  "evaluatorVersion": 1,
  "payload": {
    "version": 3,
    "capture": {"version": 2, "cluster": "...", "window": {"started": "...", "closed": "..."}, "expected": ["..."]},
    "evaluationInputs": {
      "maxEvidenceAge": "2h0m0s",
      "boundaries": [{"workloadUID": "...", "stateSha256": "...", "since": "..."}]
    }
  }
}
```

- `capture` is a complete CaptureV2 document, unchanged and closed. The
  evaluation time is its `window.closed`, as before.
- The inputs are frozen at the run's closure. The closing run
  evaluates its capture and writes `closed.json`. In that file, it records the
  limit that it read from the binding and the boundaries that it passed.
  Export reads them from that file. This includes an export that is repeated
  after a crash. A binding edited later, a restarted controller with an empty
  continuity tracker, or the clock cannot change them. A `closed.json` staged without
  inputs is exported as payload 2, never completed from current state.
- `maxEvidenceAge` is the effective limit the closure used, in the
  canonical `time.Duration` form. Another spelling, zero or a negative
  value is refused.
- `boundaries` are exactly the boundaries that the closure evaluation was
  given. There is at most one per frozen workload, only for the state that the
  capture froze, and each has a time. The value is `[]` when the host had none,
  never absent. A boundary for another workload or state is refused, so a
  namespace package cannot disclose a sibling workload through it.
- The payload is decoded strictly at both levels. The stored
  `evaluation.json` must be exactly the re-evaluation of these inputs
  (`collector.ReadSnapshot`). Export refuses to record inputs that do not
  reproduce the evaluation that it writes.

The inputs live in the capture's payload, not in the package descriptor.
They are inputs of the Kyverno evaluator, and only a capture reader can
interpret them. The reporting payload already carries its own
`maxEvidenceAge` the same way. A payload version is the boundary that the
readers that interpret a capture already check.

The package descriptor is read by
every package reader, including retention, downloads and signing. These
readers need none of this. A descriptor change would break those readers on
rollback for no gain. The `registration` of an external provider's envelope
is unaffected. Payload 3 is the Kyverno provider's, and an envelope of
another provider never carries it.

It is a new payload version, not optional fields, because a reader that
ignored the inputs would evaluate the capture with others:

- 0.3.0 and earlier read capture documents 1 and 2 only, so they refuse
  the version 3 envelope that carries payload 3.
- The unreleased builds that read envelopes check the payload version
  against the Kyverno descriptor's `capture.read` (`[1 2]`), so they refuse
  payload 3 as `IncompatibleVersion`.
- In this build, `CaptureDocument.V2()` refuses a payload 3. Structural
  readers (package verification, content use, namespace projection) read
  its CaptureV2 with `KyvernoCapture()`, and re-evaluation reads its inputs
  with `Frozen()`.

Given a payload 3 of the saved CaptureV2 with the chart's 2h limit and no
boundaries, they report (`TestDocumentedExamples`,
`TestEarlierReadersRefuseEvaluationInputs`):

<!-- verified: earlier-readers-of-frozen-inputs -->
```json
[
  {"reader": "collector.CaptureVersion (0.3.0)", "error": "unsupported capture version 3"},
  {"reader": "CaptureV2.Validate (0.3.0)", "error": "capture version 3 is not 2"},
  {
    "reader": "collector.ReadCapture with Kyverno capture.read [1 2] (builds before payload 3)",
    "error": "unsupported capture: capture version 3 (konstapel-kyverno/v1 payload 3, evaluator 1): IncompatibleVersion: konstapel-kyverno/v1 reads capture versions [1 2], not 3"
  },
  {
    "reader": "CaptureDocument.V2 (this build)",
    "error": "unsupported capture: capture version 3 (konstapel-kyverno/v1 payload 3, evaluator 1) records frozen evaluation inputs; it is not read as a konstapel-kyverno/v1 payload 2 (CaptureV2), which would ignore them"
  }
]
```

### Kyverno payload 4: parameters and baselines

A delivered contribution records its parameters in `parameters`. Under the
generic parameter contract, these are the effective parameters: the profile
values with the defaults of the pinned schema
([effective parameters](integration/targeting-api.md#effective-parameters)).
Konstapel does not render typed parameters now
([Image-registry allowlist](integration/targeting-api.md#image-registry-allowlist)).
The readers of this build still read payload 4 and older captures. A
contribution of format v2 content records the selected `baseline`
([Contract version 2](integration/targeting-api.md#contract-version-2)).
Each subject records the baseline of its contribution.

A capture freezes its contributions and its subjects. Payload 4 is the
payload of a capture that records parameters or a baseline. It has the
fields of payload 3:

```json
{
  "version": 3,
  "provider": "konstapel-kyverno/v1",
  "payloadVersion": 4,
  "evaluatorVersion": 1,
  "payload": {
    "version": 4,
    "capture": {"version": 2, "subjects": [{"logicalPolicy": "require-team-label", "baseline": "custom"}], "contributions": [{"policy": "require-team-label", "baseline": "custom", "parameters": {"team": "payments"}}], "expected": ["..."]},
    "evaluationInputs": {"maxEvidenceAge": "2h0m0s", "boundaries": []}
  }
}
```

> **Status.** Implemented in its final shape (task 4.3 of the
> `enable-independent-bundle-authoring` change). No release reads or writes
> payload 4. Release-please PR #559 (0.7.0) stays blocked until the change
> passes its acceptance gates.

Payload 4 does not record a copy of the parameter schemas or of the baseline
closure. The frozen copy of the bundle in the package holds them
(`frozenVersion` 2 for format v2 content). Package verification
(`collector.VerifyPackage`) renders each engine policy again from that copy.
It checks the capture against the copy (`TestNamedBaselinePackageRefusesMismatchedCopies`):

- The bundle must declare the baseline of a contribution, and that baseline
  must map the policy of the contribution. A contribution of content without
  named baselines records no baseline. Otherwise verification refuses the
  package with the reason `ContentMismatch`.
- The recorded parameters must be the effective parameters of the frozen
  schema.
- The captured engine policy must be the render of the frozen source with
  the recorded parameters and the recorded baseline. The render records them
  in the `compliance.erenius.io/parameters` and
  `compliance.erenius.io/baseline` annotations.
- The frozen copy must have the bytes of the bundle. This includes the
  baseline closure and the parameter schemas.

A vendored run has no frozen copy. Its package holds the vendored `content/`
tree. Verification reads the named baselines of that tree with the shared
vendored reader (`internal/bundle/vendored`). Since task 6.1, a contribution
of the vendored tree must record the baseline `nist-800-53-rev5-moderate`. A
package of a vendored tree before task 6.1 records no baseline, and it
verifies and replays as before.

The rules for payload 4 are these (`TestTypedParameterCaptureVersions`,
`TestTypedParameterCaptureWriter`, `TestBaselineCaptureVersions`,
`TestPayload4Joins`):

- The writer uses payload 4 for each capture that records parameters or a
  baseline. It never writes these fields into payload 3. Each other capture
  stays payload 3, as before.
- The `version` of the payload must be equal to the `payloadVersion` of the
  envelope.
- Payloads 1, 2 and 3 do not record parameters or baselines. This build
  refuses a version 2 document, a payload 2 or a payload 3 that records
  them. No release wrote such a capture.
- A capture with parameters or a baseline is never a version 2 document.
  Export refuses such a capture without frozen evaluation inputs.
- In payload 4, a baseline is a DNS label, and recorded parameters are a JSON
  object. A subject records the baseline of its contribution. A contribution
  has one baseline.
- A namespace projection of a payload 4 stays payload 4. This is also true
  when no contribution of the namespace records parameters or a baseline.

It is a new payload version, not an optional field. The readers of 0.4.0,
0.5.0 and 0.6.0 decode payload 3 strictly. On 2026-12-20, the code of these
three releases read a package that `main` at `a555fcf` wrote before this
change. Its payload 3 recorded typed parameters.

Each reader refused that package with `json: unknown field "parameters"`.
That refusal is safe, but it does not tell the reason. A reader that meets
payload 4 names the payload versions that it reads. On the same day, the code
of `v0.6.0` refused a payload 4 package of this change in storage validation
and replay. The message was
`konstapel-kyverno/v1 reads capture versions [1 2 3], not 4`.

The owner allows the readers and the writer of payload 4 in the same
release, 0.7.0, one time only. This exception does not remove the version or
its validation:

| Release | Payload 4 |
| --- | --- |
| 0.3.0 and earlier | Refuse it, because they refuse each version 3 envelope |
| 0.4.0 to 0.6.0 | Refuse it as `IncompatibleVersion`: their Kyverno `capture.read` is `[1 2 3]` |
| 0.7.0 | Reads it in storage validation, replay, conversion and the plugin. Writes it for each capture with parameters or a baseline |

After 0.7.0 writes payload 4, you can roll back only to a release that
reads it. The earlier releases refuse such a package explicitly.
They never read its parameters or its baselines as absent. On 2026-12-22,
`v0.6.0` also refused a package of format v2 content in the final shape
([The 0.7.0 exception and rollback](policy-bundles.md#the-070-exception-and-rollback)). Given the saved CaptureV2
with typed parameters on its first contribution, the readers report
(`TestReleasedReadersRefusePayload4`):

<!-- verified: earlier-readers-of-typed-parameters -->
```json
[
  {
    "reader": "collector.CaptureVersion (0.3.0 and earlier), payload 4",
    "error": "unsupported capture version 3"
  },
  {
    "reader": "collector.ReadCapture with Kyverno capture.read [1 2 3] (0.4.0 to 0.6.0), payload 4",
    "error": "unsupported capture: capture version 3 (konstapel-kyverno/v1 payload 4, evaluator 1): IncompatibleVersion: konstapel-kyverno/v1 reads capture versions [1 2 3], not 4"
  },
  {
    "reader": "collector.ReadCapture (this build), payload 3 with typed parameters",
    "error": "unsupported capture: capture version 3 (konstapel-kyverno/v1 payload 3, evaluator 1): capture: the contribution of policy \"disallow-capabilities-strict\" (revision sha256:49f9b756cd1876e8162e3fa8f8216bd23f79e703aa0a9f3935fbdd47272acc5f) records typed parameters, which only konstapel-kyverno/v1 payload 4 records, not payload 3"
  },
  {
    "reader": "CaptureDocument.V2 (this build), version 2 document with typed parameters",
    "error": "unsupported capture: capture version 2 (konstapel-kyverno/v1 payload 2, evaluator 1): the contribution of policy \"disallow-capabilities-strict\" (revision sha256:49f9b756cd1876e8162e3fa8f8216bd23f79e703aa0a9f3935fbdd47272acc5f) records typed parameters, which only konstapel-kyverno/v1 payload 4 records, not payload 2"
  }
]
```

### Reading a capture

`collector.ReadCapture(raw, registry)` is the boundary. It returns the
header and the payload as read, or an error that wraps
`collector.ErrUnsupportedCapture`. A rejection by the registry also carries
its [selection reason](#selection). `ReadCapture` rejects:

- a document without a version, or with a version other than 1, 2 or 3
- a version 1 or 2 document with an envelope field (`provider`,
  `payloadVersion`, `evaluatorVersion`, `registration` or `payload`). Older readers would
  ignore the field and read the document as Kyverno's
- an envelope with a missing or unknown field
- an envelope with an empty provider (never the registry default)
- an envelope with a version below 1
- an envelope with a payload that is not a JSON object
- a provider that is not installed, or a payload version it does not read
- a `registration` that is incomplete
- a `registration` that is read by readers of built-in providers only
- for readers of registered providers, a registered provider's capture
  without one or with another registration
- a Kyverno envelope payload that is not exactly a valid CaptureV2
  (payload 2) or CaptureV3 (payload 3)

`ReadCapture` does not decode a legacy document. `CaptureDocument.V2()`
decodes it exactly as every earlier reader did, with `encoding/json`, which
ignores unknown fields. Retained captures therefore keep both their bytes
and their interpretation.

`ReadCapture` does not check the evaluator.
`CaptureDocument.CheckEvaluator(registry)` does, and a reader that
evaluates, replays or vouches for a retained capture calls it as well. A
capture recorded under an evaluator this build does not have is refused. It
is never evaluated with this build's semantics.

With the production registry, the saved legacy captures and a Kyverno
envelope of the saved CaptureV2 read as (`TestDocumentedExamples`):

<!-- verified: capture-headers -->
```json
[
  {
    "capture": "testdata/capture.json",
    "header": {"version": 1, "provider": "konstapel-kyverno/v1", "payloadVersion": 1, "evaluatorVersion": 1}
  },
  {
    "capture": "testdata/assessments/kyverno-1.19.2-background/capture.json",
    "header": {"version": 2, "provider": "konstapel-kyverno/v1", "payloadVersion": 2, "evaluatorVersion": 1}
  },
  {
    "capture": "Kyverno envelope of testdata/assessments/kyverno-1.19.2-background/capture.json",
    "header": {"version": 3, "provider": "konstapel-kyverno/v1", "payloadVersion": 2, "evaluatorVersion": 1}
  },
  {
    "capture": "Kyverno payload 3 of testdata/assessments/kyverno-1.19.2-background/capture.json and its frozen inputs",
    "header": {"version": 3, "provider": "konstapel-kyverno/v1", "payloadVersion": 3, "evaluatorVersion": 1}
  }
]
```

These are refused:

<!-- verified: capture-rejections -->
```json
[
  {
    "capture": "version 4",
    "error": "unsupported capture: capture version 4 is not supported (this build reads 1, 2 and 3)"
  },
  {
    "capture": "version 2 with an evaluatorVersion",
    "error": "unsupported capture: a version 2 capture has no provider, payload, evaluator or registration fields; a provider-discriminated capture is version 3"
  },
  {
    "capture": "envelope of konstapel-reporttest/v1",
    "error": "unsupported capture: capture version 3 (konstapel-reporttest/v1 payload 1, evaluator 1): UnknownProvider: provider konstapel-reporttest/v1 is not installed (installed: konstapel-kyverno/v1)"
  },
  {
    "capture": "envelope of Kyverno payload 5",
    "error": "unsupported capture: capture version 3 (konstapel-kyverno/v1 payload 5, evaluator 1): IncompatibleVersion: konstapel-kyverno/v1 reads capture versions [1 2 3 4], not 5"
  },
  {
    "capture": "envelope of Kyverno payload 3 holding a CaptureV2",
    "error": "unsupported capture: capture version 3 (konstapel-kyverno/v1 payload 3, evaluator 1): json: unknown field \"cluster\""
  },
  {
    "capture": "envelope of Kyverno payload 4 holding a CaptureV2",
    "error": "unsupported capture: capture version 3 (konstapel-kyverno/v1 payload 4, evaluator 1): json: unknown field \"cluster\""
  },
  {
    "capture": "envelope of Kyverno evaluator 2",
    "error": "unsupported capture: capture version 3 (konstapel-kyverno/v1 payload 2, evaluator 2): IncompatibleVersion: konstapel-kyverno/v1 evaluates with evaluator version 1, not 2"
  }
]
```

The guarantees and their tests:

- The saved captures are pinned by digest and never rewritten. Through the
  boundary, the saved CaptureV2 decodes and evaluates exactly as on the
  direct path (`TestLegacyCapturesReadUnchanged`). The result is 30 expected,
  28 attributable, 2 missing, 24 pass and 4 fail. Legacy decoding is not
  tightened (`TestLegacyDecodingIsNotTightened`). The one exception is a
  version 2 document whose contributions record typed parameters. This
  build refuses it, because earlier readers would read it without them. No
  release wrote such a document (`TestTypedParameterCaptureVersions`). The production
  registry reads and evaluates both captures
  (`TestProductionRegistryReadsLegacyCaptures`).
- A Kyverno envelope reads and evaluates like the document it holds
  (`TestKyvernoEnvelopeReadsLikeTheLegacyDocument`).
- Every rejection above, and more, is an explicit error that returns no
  capture (`TestCaptureBoundaryRejectsWhatItDoesNotSupport`,
  `TestProductionRegistryRejectsUnsupportedCaptures`).
- Another provider's payload is returned as written, is never read as a
  CaptureV2, and evaluates to its conformance golden
  (`TestOtherProvidersPayloadsStayTheirs`,
  `TestReportingCaptureCrossesTheBoundary`).
- An evaluator that is not installed is refused
  (`TestEvaluatorCompatibility`, `TestCheckEvaluator`).

### Readers of captures

| Reader | Reads |
| --- | --- |
| Storage backend validation before archiving (`s3store.ValidatePackage`) | Through `ReadCapture` and `CheckEvaluator` with the production registry. Only Kyverno captures have package verification, so the capture of another provider in the registry is refused, not archived unverified. A version 1 capture is accepted as before: only in a binding-scope package, without engine-policy verification. Payload 2, legacy or envelope, gets engine-policy verification and, in a namespace package, projection checks, exactly as before. Payload 3 gets the same checks on its CaptureV2, and its frozen inputs must re-evaluate to the stored `evaluation.json`. |
| Engine-policy verification (`collector.VerifyPackage`) | Kyverno payload 2, legacy or envelope, or payload 3 (its CaptureV2). Anything else is an explicit error. It used to decode any capture as a CaptureV2. |
| Controller staging (`capture.json` and `closed.json` of a run in progress) | Unchanged: CaptureV2 only. `CaptureV2.Validate` refuses any other version. Staging is an `emptyDir`, so with the chart a staged capture never outlives the controller version that wrote it. |
| Prototype `konstapel convert` | Version 1 only. It refuses any other version before converting, and `assessment.Reconcile` refuses it too. |
| C2P plugin (`konstapel-provider`) | Through `ReadCapture` and `CheckEvaluator` with the production registry ([C2P conversion](#c2p-conversion)). Version 1 goes to the prototype provider. Kyverno payload 2, legacy or envelope, or payload 3 is converted with the package's `evaluation.json`; a payload 3's must be the re-evaluation of its inputs. Anything else is an explicit error. |
| Package replay (`c2p.ReplayPackage`, `konstapel replay`) | The package's own files, through `ReadCapture` and `ReadSnapshot` with the production registry ([Replay](#replay-retrieval-and-re-evaluation)). Payload 3 is re-evaluated from its inputs. Payload 2 returns the stored evaluation with re-evaluation `Unavailable`. Anything else is an explicit error. |

`TestStorageValidationOfCapturePackages` validates binding and namespace
packages. It validates legacy packages unchanged, with their bytes kept. It
validates Kyverno envelope packages with the same descriptor meaning. It
refuses unknown providers, payloads, evaluators and versions.
`TestStorageValidationOfFrozenInputPackages` validates binding and
namespace payload 3 packages, and refuses one whose recorded inputs do not
reproduce its stored evaluation.

`TestPackageVerificationReadsBothForms` checks that an envelope's payload
is verified against the packaged content like a legacy capture.
`TestPackageCaptureRefusesProvidersWithoutVerification` covers a
provider in the registry without package verification.

### Run content

A run's content set (`collector.RunContent`) stays owned by the collector
and the controller that freezes it (see
[policy bundles](policy-bundles.md)). A provider never resolves, fetches or
caches content. A capture uses the set in one of two roles, decided by its
provider in the registry (`CaptureDocument.ContentUse(registry)`):

| Capture | Role | Content it is evaluated and exported from |
| --- | --- | --- |
| Kyverno payload 2, legacy or envelope | `Applied` | The bundles its subjects and contributions name (`KyvernoContentUse`), each by name and manifest digest. When nothing was applied, the desired bundle the plan names. |
| A provider whose check kinds all have `delivery: false` (`Registry.ReportingOnly`) | `Selected` | The run's frozen selection: the one bundle the binding selected when the run started, frozen then. The capture names no bundle and has no engine-applied state. |
| Kyverno payload 1 (the prototype capture) | refused | It predates content sets and is read only against its package's vendored content. |
| Any other provider | refused | Only the Kyverno payload names the content its checks were applied from. |

`RunContent.Resolve(use)` returns the members a capture reads, or an
explicit content failure that makes the package a Diagnostic:

- A run-level or member failure (`ContentUnavailable`, `ContentLost`) is
  returned unchanged. Desired, vendored or another provider's content is
  never substituted.
- `Applied`: every reference must name an applied member, and every applied
  member must be referenced. An enforcing contribution still applied from
  bundle A while the profile desires B reads A, and B stays desired intent.
  Overlapping applied revisions keep their own members.
- `Selected`: the run must have frozen exactly one member, not applied, and
  that member must be the selection it recorded when it started. Applied
  content is never read as a selection, and no selection is invented. A
  binding that changes after the freeze affects the next run. This run keeps
  its frozen copy. Its descriptor records the selection as the frozen
  desired bundle (`DesiredNotApplied`), with no applied identity.
- The controller reports a selection change that it observes after the
  freeze only on the run, as `status.observedSelectionChange`. The field holds
  the frozen bundle reference and the observed bundle reference. `observed` is
  absent when the binding's profile was not found. The field also holds
  `observedTime`. This is the observation at which the controller first read a
  selection other than the frozen one. Observations happen at each collection
  poll until the window closes. The field is written once and never updated
  or removed. It reports only what was observed. Its absence does not mean
  nothing changed. A change that is reverted between two observations is not
  reported. A run that is started by a controller that did not stage its
  frozen bundle records nothing. The frozen content, capture and package
  descriptor are unchanged
  (`TestOCIRunObservedSelectionChangeKeepsFrozenDescriptor`).
- Identity is the bundle name and manifest digest, never the digest alone.
  Another name for a frozen digest is a `ContentMismatch`.

Replay reads a retained package alone. It retrieves and validates the
evaluation stored at closure, and re-evaluates only a package that records
its evaluation inputs
([Replay: retrieval and re-evaluation](#replay-retrieval-and-re-evaluation)).
`collector.PackageContent(dir,
descriptor)` returns the members packaged under their recorded paths,
verified against the descriptor's record (`VerifyContent`). It never reads
the cache, a registry or this image's vendored content. A packaged vendored
member is the copy the run packaged.

A missing, altered or renamed member is
`ContentLost`. A bundle that a Diagnostic package did not carry is
`ContentUnavailable`. A vendored run has no content record, so its content
is its own `content/` tree. The tests are `TestResolve*`,
`TestPackageContent*`, `TestCaptureContentUseByProvider`,
`TestReportingCaptureUsesFrozenSelection` and
`TestOCIRunReplaysFromPackageAfterEviction`.

The wire format does not change. The controller still writes CaptureV2 and the same
content record, and the descriptor's `revisions.content` is unchanged. A
reporting-only capture is not exported or collected yet. No provider other
than Kyverno has a C2P conversion, so the plugin refuses such a capture
explicitly ([C2P conversion](#c2p-conversion)). The registry does not gate
the targeting resolver.

## Namespace projection

A namespace package discloses one namespace instance's evidence to the team
that requested it. It must never contain a sibling namespace's subjects or
findings, private source metadata, credentials, or anything whose scope
cannot be established. Two parts keep every provider's payload safe to
disclose:

- **Provider-specific safe extraction.** Only a provider can read its own
  payload, so it extracts the payload for one namespace
  (`projection.Extractor.Extract`). It rebuilds each item it keeps
  from allowlisted fields, records the item's provenance, and withholds
  what it cannot attribute. A source object shared with other namespaces
  contributes only its attributable part.
- **Shared validation.** The host checks the scope of every
  namespace-attributable item (`projection.Check`). The provider reads that
  scope back from the extract alone (`projection.Extractor.Disclosures`),
  never from the source, and lists
  every item, including one it cannot attribute. Each item must name the
  authorized namespace instance by UID, by name, or by both. An item that
  names neither has unknown scope, and an extract with such an item is
  refused. A refusal locates the offending items. It never repeats their
  content or another namespace's name or UID.

Package `internal/provider/projection` holds the scope, the shared check and
the extractor interface. It imports no provider or Kyverno package
(`TestHarnessHasNoKyvernoDependencies`), so any provider can implement an
extractor. `collector.CaptureDocument.ProjectNamespace(scope, extractors)`
and `ValidateNamespace(scope, extractors)` are the shared entry points. They
dispatch by the capture's provider and payload version:

| Capture | Extraction | Validation |
| --- | --- | --- |
| Kyverno payload 2, legacy or envelope | `collector.Project` and `ProjectReports` | `collector.ValidateProjection`: Kyverno's field allowlist, then `projection.Check` |
| Kyverno payload 1 (the prototype capture) | refused | refused: it predates namespace projection |
| Any other payload | its installed extractor | its extractor's `Disclosures`, then `projection.Check` |
| A payload without an installed extractor | refused (`ErrNamespaceProjection`) | refused: it is never disclosed unprojected |

The production build installs no extractor besides Kyverno's, so only a
Kyverno projection can be a namespace package. The storage backend also
refuses every non-Kyverno package capture
([Readers of captures](#readers-of-captures)).

`ValidateProjection` accepts exactly what the Kyverno extraction produces:

- A report extract keeps only `apiVersion`, `kind`, `metadata.uid`,
  `metadata.namespace` and at least one result. It has no `summary`,
  `scope`, labels or annotations.
- A result keeps only its policy, result, source, rule, timestamp,
  `cel.validationIndex` and in-scope resource references, with their source
  types. Only an exact extract keeps its message. A resource-filtered result
  of a mixed-namespace report loses its message, because the message may
  describe the sibling.
- Every resource reference names a workload that the capture froze in the
  namespace instance, under the namespace's name.
- Provenance (`konstapelSource`) names only what the namespace may see. An
  extract of a PolicyReport in the namespace itself names that report's UID,
  digest and result index, and the transformation. An extract of any other
  report names it only by its sealed reference (`sealed-sha256:<hex>`, the
  extract's `metadata.uid`) and the transformation. It has no digest of the
  report and no index into it.
- Stale scopes keep their reasons, and their messages are redacted. The
  capture keeps no collection errors.
- A binding-wide scope change is a configuration change or a watch
  discontinuity. It names no namespace or workload, and its detail is empty,
  the controller's fixed restart text, or a stale reason with its message
  redacted.
- Checks, engine policies and contributions belong to a projected subject.
- The projection counts only its own extracts. It has no `sourceReports`,
  `withheld` or `withheldTotal`. Releases up to 0.3.0 wrote them, so they
  still decode, but they counted and named sibling namespaces' reports.
- Subjects, workloads, expected observations, scope changes (with their
  workloads), report extracts and resource references all name the
  projection's namespace instance.

`collector.ValidateProjectedEvaluation` checks the evaluation that a
package or summary reports from a projection. Every observation must be
one of the projection's expected observations, evaluated once. Every
report an observation references must be one of its extracts, and the
summary must count exactly those observations. Three readers run it before
anything is disclosed:

- `collector.Export` runs it, and requires the scope's namespace UID and
  name to be the projection's, before it writes a namespace package.
- The namespace coverage projection (`coverage.Build`) runs it before it
  reports any technical evidence.
- The storage backend's `ValidatePackage` runs it before archiving, together
  with `ValidateNamespace` against the descriptor's scope.

### Attribution, provenance and diagnostics

These rules follow the owner decisions of 2026-11-27.

**Per-result attribution.** `ProjectReports` attributes every report
result on its own. It reads the result's resource references, or the
report's `scope` when the result has none. It never uses the report's
namespace or a live lookup. It decides against the frozen authorized
namespace (name and UID) and the workloads the capture froze in it:

| Reference | In the namespace's view |
| --- | --- |
| a frozen workload of the namespace, under its name | the namespace's |
| another name, and no frozen workload of the namespace | another namespace's |
| no namespace or no UID | unresolved |
| the namespace's name, but an identity it never froze | unresolved |
| a frozen workload of the namespace, under another name | unresolved |

A result with an unresolved reference stays unresolved. It is disclosed in
no namespace view, and nothing about it is recorded there. It stays in the
binding package. A result whose references are all the namespace's is
copied exactly. A result that also names another namespace keeps only the
namespace's references, and it loses its message (`resource-filtered/v1`).
Evaluation matches results to frozen workloads by UID, so an unresolved
result was never evidence of a namespace's expected observation.

**Provenance.** A namespace may see a PolicyReport in its own namespace.
Its extract keeps that report's UID, digest and result index.

A sealed reference names any other source, a sibling's report or a
cluster-scoped one. The sealed reference is `sealed-sha256:` and the
SHA-256 of a fixed label, the report UID and the namespace UID. The
platform recomputes the sealed reference from the binding package to trace
the extract. The namespace learns nothing about the report. The same report
seals differently in each namespace. No extract copies its source report.

**Diagnostics.** A namespace Diagnostic package records a stable reason
(`ContentUnavailable`, `ContentLost`, `ContentIncompatible`,
`ContentMismatch`, or `ExportFailed` for anything else) and that reason's
fixed text (`collector.NamespaceDiagnostic`), in `diagnostic.json` and in
the descriptor. A content failure's own message names the binding's bundles,
digests and subjects. It also wraps raw registry, engine and schema errors.
Therefore the message stays on the platform-scoped run and the binding
package.

The storage backend refuses a namespace package whose diagnostic is not its reason's
fixed text (`collector.ValidateNamespaceDiagnostic`). The fixed texts need
no sanitizer. The controller's display sanitizer only normalizes
characters, and it cannot remove names.

The shared conformance harness adds two projection regressions:
`extract re-adds sibling counts` and `extract copies the source report`.
Each provider encodes them in its payload (`conformance.Leaker`), and the
suite must report `projection` for each.

Protected supporting evidence keeps its existing boundary. Only a
binding-scope package carries it, and a namespace package's coverage shows
only sanitized supporting context. A provider payload can reference a
supporting document, for example with a result property that holds a
document link. The extraction drops that reference. The host refuses an
extract that keeps it.

The synthetic `reporttest` provider proves the seam with a shape unlike
Kyverno's. Its posture reports are cluster-wide, are shared by every
namespace that runs an image, and name no namespace. Its
`reporttest.Extractor` keeps the team's subjects and only the reports for
images they run, each with the frozen checks' verdicts only. It attributes
a kept report to the subjects that run its image.

The tests are `TestCheck`,
`TestOwnersProjectionsPassTheSharedCheck`,
`TestValidateProjectionRefusesEveryLeak`,
`TestProjectedEvaluationIsChecked`,
`TestNamespaceExportChecksEvaluationAndScope`,
`TestNamespaceProjectionDispatch`,
`TestStorageRefusesTamperedNamespacePackages`,
`TestStorageRefusesNamespacePackageOfAnotherScope`,
`TestNamespaceExtractOfSharedSource`,
`TestNamespaceExtractUnknownScopeFailsClosed`,
`TestTamperedNamespaceExtractsAreRefused`,
`TestFaultyExtractorIsCaughtByTheSharedCheck`,
`TestMixedNamespaceReportSplitsPerResult`,
`TestAmbiguousResultsAppearInNoNamespaceView`,
`TestSerializedProjectionHasNoSiblingCounts`,
`TestProvenanceDoesNotEmbedTheReport`,
`TestNamespaceDiagnosticIsSanitized` and
`TestStorageRefusesUnsanitizedNamespaceDiagnostics`.

Namespace packages differ from those of 0.3.0 and earlier in four ways.
The projection no longer records `sourceReports`, `withheld` or
`withheldTotal`. A diagnostic carries its fixed text. A result the frozen
identities cannot resolve is left out. An extract of another namespace's
report is sealed.

A per-resource PolicyReport in the namespace about one of its frozen
workloads projects exactly as before. A namespace run that closed under an
earlier release and is exported after the upgrade fails closed
(`ExportFailed`) when its projection still carries the old counts.

## Compatibility, retention and rollback

A package outlives the release that wrote it. Retention keeps it for the
configured period, and replay reads it alone. Every build therefore keeps
the readers that its retained packages need, and a rollback is safe only to
a release that reads everything written since. This section covers the
capture and package formats only. Other rollback constraints, such as those
for signing destinations, are in
[release readiness](release-readiness.md).

### Retained formats

| Retained form | Written by | This build | 0.3.0 and earlier |
| --- | --- | --- | --- |
| Capture version 1 | The prototype `konstapel convert` only | Read with evaluator 1, only in a binding-scope package. The C2P plugin converts it with the prototype provider | Read by the prototype and the C2P plugin |
| Capture version 2 | The controller through 0.4.0, and every package written before this release | Read with evaluator 1, unchanged | Read |
| Capture version 3 (envelope) | The controller, for every new Kyverno run (it holds payload 3). Runs of registered providers stage one with a `registration` and publish it with the package | Read: in production, Kyverno payloads 2 and 3 only. A registered provider's capture only through its frozen registration's readers | Refused explicitly |
| Kyverno payload 3 (frozen evaluation inputs, in an envelope) | The controller, from this release: the built-in descriptor's `capture.write` is 3 (readers shipped in 0.4.0) | Read, validated, converted and re-evaluated from its inputs | Refused explicitly: 0.3.0 refuses the envelope (0.4.0 reads it); the unreleased builds before it refuse payload 3 as `IncompatibleVersion` |
| Kyverno payload 4 (parameters and baselines, in an envelope) | No release yet. The controller of this build, for each capture with parameters or a baseline | Read, validated, converted and re-evaluated from its inputs | Refused explicitly: 0.3.0 refuses the envelope. 0.4.0 to 0.6.0 refuse payload 4 as `IncompatibleVersion` |
| Frozen bundle copy `frozenVersion` 2 (format v2 content) | No release yet. The controller of this build, for each run of format v2 content | Read. The reader verifies the baseline closure and the parameter schemas again | Refused explicitly: 0.6.0 refuses `frozenVersion` 2 |
| Descriptor, file roles and content record | Unchanged since 0.3.0 | Read | 0.3.0 reads them. 0.2.0 refuses the `coverage-summary`, `coverage-summary-text` and `supporting-*` roles 0.3.0 added as unknown roles |
| Provider record version 2 (combined package: `capture.json` and `existing-capture.json`) | No release yet: a later release writes it for a scan narrower than its run | Read: storage validation, replay and namespace validation of both sources ([combined packages](integration/external-provider-protocol.md#combined-packages-provider-record-version-2)) | Refused explicitly, as by 0.4.0 and 0.5.0: their record reader reads version 1 only |

The file roles are a closed set, so a descriptor reader that predates a role
refuses the package instead of ignoring the file (`TestDescriptorValidation`).
This change adds no role, no descriptor field and no change to the content
record.

### Retained interpretation

The saved captures keep their bytes and their interpretation. The
production registry reads them through the boundary. Each capture is
evaluated with the evaluator that its version implies. This is
`assessment.Reconcile` for version 1 and `CaptureV2.Evaluate` for version 2,
with the chart's 2h maximum evidence age and no continuity boundaries.

The reader supplies the age and the boundaries. These captures do not record
them ([Replay](#replay-retrieval-and-re-evaluation)). The captures give
these results (`TestDocumentedExamples`):

<!-- verified: retained-interpretations -->
```json
[
  {
    "capture": "testdata/capture.json",
    "sha256": "d7bb94aa5dc968ae6951e4a806ddb7349d163ba0700fcd5613ec03ae505546e8",
    "evidence": {"complete": true, "missing": 0, "rejected": 0},
    "outcomes": {"pass": 1, "fail": 1}
  },
  {
    "capture": "testdata/assessments/kyverno-1.19.2-background/capture.json",
    "sha256": "b6dfee9fba0d6f1f7f9a847e8d7fb822c890f90a8e6d7a2ee24565a0b5364a5f",
    "evidence": {"completeness": "Incomplete", "expected": 30, "attributable": 28, "missing": 2, "rejected": 0, "unresolved": 0},
    "outcomes": {"pass": 24, "fail": 4, "error": 0, "skip": 0, "acceptedRisk": 0, "notApplicable": 0, "unknown": 0}
  }
]
```

These retained captures record no evaluation inputs, so the chart default
above is the reader's choice, not theirs. Their packages are never
re-evaluated: replay reports re-evaluation as `Unavailable` and keeps their
stored evaluation ([Replay](#replay-retrieval-and-re-evaluation)).

The digests are the same pins that `TestLegacyCapturesReadUnchanged` checks.
A change to the Kyverno evaluation that changes these results needs a new
evaluator version. Evaluator 1 must stay installed for the captures that
record it. `TestProductionRegistryReadsLegacyCaptures` fails if the
built-in Kyverno provider stops reading payload 1 or 2 or evaluator 1.

### Content retention

A package carries the content its capture was evaluated from, under the
paths and digests its descriptor records ([Run content](#run-content)). The
content is retained, and retired, with the package. Replay never reads the
bundle cache, a registry or the image's vendored content. Therefore cache
eviction or a removed bundle does not change a retained package's
interpretation
(`TestOCIRunReplaysFromPackageAfterEviction`). A missing or altered member
is an explicit `ContentLost`, never a substitute.

Package validation, including the namespace projection checks, runs when a
package is staged for publication (`s3store.ValidatePackage` in
`Publisher.Stage`). It never rewrites a package. It does not revalidate an archived package.
The projection checks refuse only what the Kyverno extraction never
produces. The extraction is unchanged. Therefore packages written by earlier
releases would pass them too.

### Rollback

- **This build writes payload 3.** The controller writes capture payload 3
  (`kyverno.Descriptor().capture.write`, in an envelope) for every new run,
  with the same descriptor, roles and content record as 0.3.0. Packages
  written after this change need 0.4.0 or later to read. Rolling back to
  0.4.0 is fine. Rolling back to 0.3.0 cannot read them and fails
  explicitly, never silently (`TestVersion030ReadersRefusePayload3`).
  Packages written earlier (payload 2) are unchanged and read by every
  release.
- **Payload 3 is read and written.** A closing run
  freezes its evaluation inputs in `closed.json` at closure and writes them
  into its package (`capture.write` is 3). The readers shipped first in
  0.4.0. A rollback is supported only to a release that
  reads payload 3 (0.4.0 or later). 0.3.0 and the builds between refuse such packages
  explicitly ([Kyverno payload 3](#kyverno-payload-3-frozen-evaluation-inputs)).
  They never re-evaluate such packages with other inputs, and they never drop
  them. Packages written earlier are never rewritten to add inputs.
- **This build reads and writes payload 4 and `frozenVersion` 2.** It
  writes payload 4 for each capture with parameters or a baseline. It writes
  `frozenVersion` 2 for each frozen copy of format v2 content. After a
  release writes them, you can roll back only to a release that reads them.
  0.6.0 and earlier refuse such packages explicitly
  ([Kyverno payload 4](#kyverno-payload-4-parameters-and-baselines),
  [The 0.7.0 exception and rollback](policy-bundles.md#the-070-exception-and-rollback)).
- **The envelope is read here and written nowhere.** A later release may
  write it only after a release with these readers has shipped (readers
  before writers). A rollback from that release is supported only to a
  release with these readers. The earlier releases (up to 0.3.0) refuse an
  envelope package explicitly. Their capture readers are
  `CaptureVersion`, `CaptureV2.Validate` and `assessment.Reconcile`,
  unchanged in this build, and none reads an envelope as an empty Kyverno
  capture (`TestReadersBeforeWriters`). Given a Kyverno envelope of the
  saved CaptureV2, they report:

<!-- verified: earlier-release-readers -->
```json
[
  {"reader": "collector.CaptureVersion", "error": "unsupported capture version 3"},
  {"reader": "CaptureV2.Validate", "error": "capture version 3 is not 2"},
  {"reader": "CaptureV2.Evaluate", "error": "capture version 3 is not 2"},
  {"reader": "assessment.Reconcile", "error": "invalid capture identity, time boundary, or empty expected inventory"}
]
```

- **Combined packages.** Provider record version 2 binds two captures of
  a registered provider's run (add-narrow-scan-combined-evidence). Releases
  from 0.6.0 read it. This build writes it only when the controller runs
  with `--combined-scan-evidence` (off by default). A rollback from a
  build that wrote one is supported only to a release with these readers. 0.5.0 and earlier refuse such a package explicitly,
  never as the scan result alone
  (`TestRegisteredPackageReadersAndASecondSource`). This build also refuses
  a second capture beside a version 1 record, which 0.5.0 ignored.
- **Version 2 never grows envelope fields.** An earlier reader ignores an
  appended `evaluatorVersion`, and would read the capture as evaluator 1
  whatever it says (`TestReadersBeforeWriters`). So version 2 captures
  record their evaluator only implicitly, and this build refuses a version
  2 capture with an envelope field. A capture records `evaluatorVersion`
  explicitly once a release writes the envelope.
- **Readers stay while their packages are retained.** A rollback, or a
  later release, can disable selecting a provider. It must not remove the
  provider's capture or evaluator readers while packages that need them
  are retained. A build without them refuses those packages explicitly
  (`TestCaptureBoundaryRejectsWhatItDoesNotSupport`,
  `TestProductionRegistryRejectsUnsupportedCaptures`,
  `TestEvaluatorCompatibility`). It never evaluates them with other
  semantics or drops them.
- **Older package readers fail closed.** A role a reader does not know
  refuses the package. 0.2.0 cannot read packages with coverage or
  supporting evidence, as recorded in the 0.3.0 rollback constraints.
- **Trivy packages.** The release after 0.6.0 is the oldest release that
  reads Trivy packages (payload version 1, evaluator version 1). 0.6.0 and
  earlier refuse them explicitly. A package that a release can read does not
  make a rollback of the controller or the CRDs safe. Check the controller
  and CRD compatibility of each rollback separately
  ([Trivy package reader](#trivy-package-reader)).

## Conformance

`internal/provider/conformance` is the shared harness. It imports no
Kyverno package. `TestHarnessHasNoKyvernoDependencies` checks this with
`go list -deps`. A case is a directory with two files:

- `case.json`, format `konstapel.provider-conformance/v1`. It holds the
  provider contract, an explicit `evaluationTime` and an opaque
  provider-specific `input`.
- `expected.json`. It holds the golden inventory and observations, plus the
  existing `EvidenceSummary` and `OutcomeCounts`.

The harness rejects unknown case versions and unknown fields. A provider
supplies a `conformance.Provider`: its `Adapter` (`Inventory`, `Evaluate`,
`WithoutEvidence`, `MaxEvidenceAge`, `Versions`, `Declarations`), its
`Lifecycle` (`Cluster`, `Collect`,
`Retain`, `Replay`) and its `Projector` (`Namespaces`, `Extract`,
`Validate`). `conformance.Run` requires all three, so no provider passes on
evaluation alone. Besides the golden comparison, every case must satisfy
these rules:

- The expected inventory comes from the frozen scope alone. It is unchanged
  when all evidence is removed. Without evidence, every observation is
  `Missing`, or `Unresolved` for scope it cannot attribute. Nothing passes.
- Every expected observation is evaluated exactly once. None is dropped,
  invented or duplicated.
- Only `Attributable` evidence has a raw outcome, a normalized outcome
  (`pass`, `fail`, `error`, `skip`, `unknown`) and an evaluation time. That
  time is no later than the evaluation time and no older than the input's
  evidence-age limit. `Missing`, `Rejected` and `Unresolved` carry no
  outcome.
- Evaluated again once all of it is older than the evidence-age limit,
  attributable evidence is stale. It is `Rejected`. It is never still
  attributable from the same source time and never `Missing`.
- A raw outcome always normalizes the same way. Raw values without a summary
  field, such as a warning, count once as `unknown`, and the raw value is
  kept. `NotApplicable` is never a pass.
- Evaluation is deterministic for the same input and time.
- Each evaluation stays in the provider's outcome-capability declaration
  for the payload and evaluator version of the input
  ([Outcome-capability declarations](#outcome-capability-declarations)).

`CheckLifecycle` drives the provider through the host's own paths for the
same case. The Kyverno and reporting suites use `provider.Collect` over
their collection adapters with the default limits, `collector.ReadCapture`,
the capture's content role and `RunContent.Resolve`:

- Collected from a cluster serving the case's evidence, the evidence
  evaluates exactly as the case's own, and collection writes nothing.
- A collection canceled before it starts or at its first request returns
  only the cancellation: no result and no limitation.
- A source whose every request fails is a limitation, and nothing is
  attributable.
- After the source objects are removed, collection finds no evidence and
  evaluates as the case without evidence.
- The retained capture, replayed after that removal and without a
  cluster, evaluates exactly as the collection it retained. The harness
  supplies the case's evidence-age limit to that evaluation. A conformance
  capture does not record it. A Kyverno payload 3 package does record it
  ([Replay: retrieval and re-evaluation](#replay-retrieval-and-re-evaluation)).
- Replayed with the run's content unavailable, it fails as unavailable
  content (`conformance.ErrContentUnavailable` wrapping the
  `ContentUnavailable` failure) and returns nothing.

`CheckProjection` projects the case to each namespace instance of its frozen
scope through `CaptureDocument.ProjectNamespace` and checks it with
`ValidateNamespace`. Each extract passes the shared check for its namespace
and is refused for every other one. No two namespaces disclose the same
expected observation. Projection never changes an observation's result. A
scope without a namespace instance is refused.

Each violation is a `conformance.Violation` whose `Kind` names the broken
rule. `conformance.RunMutations` applies the harness's catalog of 30
deliberate regressions to every case that can expose them. The suite must
report each regression's own kind. Some case must expose every applicable
regression. A regression is not applicable only when the provider's
declaration states all of its required capabilities as unsupported
([Outcome-capability declarations](#outcome-capability-declarations)). The
catalog covers evaluation, lifecycle and projection:

- The evaluation regressions are missing evidence that passes, an inventory
  derived from evidence, a warning counted as a pass and an outcome on
  rejected evidence. They also include a report update time used as
  freshness, an ignored evaluation time, duplicate credit, inconsistent
  normalization, nondeterminism and others.
- The lifecycle regressions are a collection that ignores cancellation,
  writes, drops evidence, reuses the input's evidence or hides a failed
  source. They also include a retention that drops evidence and a replay that
  substitutes unavailable content.
- The projection regressions are an extract that discloses the whole payload
  or drops evidence, and a projected unknown scope.

`TestKyvernoConformanceCatchesRegressions` and
`TestReportingConformanceCatchesRegressions` run the catalog for both
providers.
`TestMutationsCoverEveryRule` checks that every rule has a regression,
except a malformed case, which `TestHarnessRejectsMalformedCases` covers by
kind, an adapter error and an invalid summary. The declaration rules have
their own tests (`declaration_test.go` and
`TestDeclarationIsEnforcedOnEveryEvaluation`).

### Outcome-capability declarations

Each provider gives a reviewed outcome-capability declaration
(`conformance.Declaration`) for each payload and evaluator version that its
cases use. `Versions` returns the versions of an input. `Declarations`
returns the declarations. The declaration states each of ten capabilities
once, as supported or as unsupported with a reviewed reason:

- The four observation states: `state:Attributable`, `state:Missing`,
  `state:Rejected` and `state:Unresolved`.
- The six outcomes of attributable evidence: `outcome:pass`, `outcome:fail`,
  `outcome:error`, `outcome:skip`, `outcome:unknown` and
  `outcome:not-applicable`.

An attributable `unknown` outcome, an unknown evidence state and incomplete
evidence are three different things. `outcome:unknown` is only the first.
Completeness is not a capability: it follows from the states.

The harness refuses a declaration in these conditions (`KindDeclaration`):

- It is for another contract, or it has no positive payload or evaluator
  version.
- It states a capability twice, in both lists, or not at all, or it names a
  capability that the harness does not know.
- It gives no reason for an unsupported capability.
- It supports `state:Attributable` without an outcome, or an outcome without
  `state:Attributable`.
- A mutation that is not applicable has no justification of its own, or a
  justification names an applicable or unknown mutation.
- Two declarations are for the same versions, or no declaration is for the
  versions of a case.

The harness checks each evaluation that `Check`, `CheckLifecycle` and
`CheckProjection` make against the declaration. A state or outcome that the
declaration does not support fails as `KindUndeclared`. The shared rules
above apply to every provider, whatever its declaration.

Each mutation names the capabilities that it requires. 17 mutations require
none and always apply. `conformance.Mutate` skips a mutation only when the
declaration states each required capability as unsupported. `RunMutations`
then reports the mutation as skipped with the prefix `NOT APPLICABLE`, the
reasons of the declaration and the justification of the mutation. A skipped
mutation is never caught and never passes. Each applicable mutation is
mandatory. If no case of the declared versions exposes it, it fails as
`not exposed`. A declaration that adds a supported outcome without a case
for it fails.

A declaration is a reviewed claim. Tests and the output checks of each
evaluation enforce it. A finite set of fixtures does not prove that an
undeclared outcome can never occur. Declare an outcome as unsupported only
when no valid production input of the versions can produce it.
Production decoding, evaluation and replay must refuse a test-only input of
the evaluator.

The declarations in this repository:

- `konstapel-kyverno/v1`, payload version 2 and evaluator version 1:
  every capability.
- `konstapel-reporttest/v1`, payload version 1 and evaluator version 1:
  every capability except `outcome:skip`.
- `konstapel-trivy/v1`, payload version 1 and evaluator version 1
  (`trivyV1Declaration`): `state:Missing`, `state:Rejected` and
  `state:Unresolved` only. Payload version 1 proves no evaluation time, so
  no report is usable and no observation is attributable. Seven mutations
  are not applicable, each with its own justification. The other 23 are
  caught. This is contract conformance for payload version 1. It is not
  Trivy assessment support. A later version that proves an evaluation time
  must declare the outcomes that it can produce. Its cases must catch the
  mutations that then apply before a writer of that version is enabled.

This harness tests providers compiled into the repository. Remote
providers of the `konstapel.provider.v1` protocol have their own public
suite, `pkg/providerkit/conformance`, which a provider outside the
repository runs from its own tests.

The suite covers credentials, malformed requests and responses, negative
scope, bounded transfer, duplicate operations and deterministic evaluation.
For scan providers, it also covers scan input, idempotent Start,
conflicting input, operation state, cancellation and budget. Mutation
catalogues run against the reference provider, the reference scan worker and
in-package kit fixtures. See
[Run the conformance suite](integration/external-provider-quickstart.md#run-the-conformance-suite).

Cases live under `testdata/providers/conformance/v1/<provider>/`:

- `konstapel-kyverno/background-1.19.2`: the saved live Kyverno 1.19.2
  background evidence, evaluated unchanged by `kyverno.Evaluate` at its closure.
  The result is 30 expected, 28 attributable, 2 missing, 24 pass and 4 fail.
- `konstapel-kyverno/synthetic-unknowns`: synthetic reports over that frozen
  scope, with a warn, conflicting results, untimed and future results, and a
  skip.
- `konstapel-kyverno/windows-not-applicable`: the same saved evidence with
  one workload declaring Windows in its frozen scope. Its six Linux checks
  keep their raw results and are not applicable.
- `konstapel-reporttest/*`: the synthetic reporting shape described below.

`TestKyvernoHarnessSummaryMatchesCollector` checks that the harness summary
equals the controller's `collector.Tally` result for the Kyverno cases.

## Pure evaluators

Evaluation takes frozen inputs and an explicit evaluation time, and nothing
else: no clock, cluster, registry or engine access. Callers differ only in
the time they pass.

- `kyverno.Evaluate(EvaluationInput{Capture, Boundaries, MaxEvidenceAge}, at)`
  is the Kyverno evaluator. It is `collector.CaptureV2.EvaluateAt`, the
  unchanged freshness and attribution rules with the capture closed at
  `at`, summarized by `collector.Tally`. The current projection passes the
  current assessment boundary. A closing run passes the closure it freezes.
  Re-evaluating a retained capture passes its frozen closure
  (`CaptureV2.Evaluate`). Package replay converts the evaluation stored at
  closure. It re-evaluates only a package that records the boundaries and
  the evidence-age limit, with exactly those
  ([Replay: retrieval and re-evaluation](#replay-retrieval-and-re-evaluation)). A zero time,
  a time before the window started or one before a recorded scope change is
  refused, never replaced by another time.
- `reporttest.Evaluate(Input, at)` is the test-only reporting evaluator.
  Its conformance adapter only decodes the payload strictly first.

Both evaluators apply the same rules:

- Evidence exactly `maxEvidenceAge` old at `at` is still current. Older
  evidence, or evidence evaluated after `at`, is `Rejected`.
- Conflicting results evaluated at the same time are `Unresolved`, as is
  evidence that cannot name its subject (a Kyverno scope change, a
  tag-only image). An unindexed Kyverno non-pass of a multi-validation
  policy names no validation and establishes nothing.
- Repeated or shared evidence attributes each expected observation once.
  A reporting payload that lists a subject or check twice is refused.
- Out-of-scope checks are `NotApplicable`, keep their raw result and never
  count as a pass.
- A raw warning (Kyverno `warn`) stays on the observation and counts once
  as `unknown`. No new outcome field or accepted risk is introduced.

`internal/provider/kyverno/evaluate_test.go` and
`internal/provider/reporttest/evaluate_test.go` test these boundaries.
`TestEvaluatorsReadNoClockAndCallersPassTime` checks that neither evaluator
calls a `time` clock function. It also checks that non-test code reaches
Kyverno evaluation only through `kyverno.Evaluate`.
`TestKyvernoHonorsTheExplicitEvaluationTime` checks that the conformance
adapter uses the case's time: three hours after closure the saved evidence
is all rejected.

The cases run in the normal test entry points (`task test`, `task check`).
After an intended semantic change, rewrite the golden results and review the
diff with the fixture commands of the [authoring recipe](#8-run-the-checks).

## C2P conversion

Continuous export and the C2P plugin share one conversion. The pinned C2P-Go
v2 `Configure`/`Generate`/`GetResults` contract and plugin packaging are
unchanged: same plugin ID, manifest options and build. The conversion's input
is a frozen snapshot (`collector.Snapshot`). It is a closed capture plus the
evaluation `kyverno.Evaluate` made of it at the closure boundary. The
controller freezes both before export. A package retains them as
`capture.json` and `evaluation.json`.

- **Continuous export.** `collector.Export` dispatches each part of the
  package through the C2P framework (`actions.AggregateResults`) to the
  in-tree `collector.SnapshotProvider`. Each part is one applied bundle's
  share of the snapshot, or the whole snapshot for a vendored run. Before writing anything, `Export` checks that the evaluation belongs to its
  capture (`Snapshot.Validate`). The check requires one observation per
  expected observation and no other. It also requires only reports that the
  capture holds, and a summary that counts exactly its observations. A failed check returns an error and writes no
  package. A failure in the conversion makes the package a typed
  Diagnostic, with no OSCAL. The conversion also fails when a result names
  a check that is not in the mapping's policy, or when the framework
  skips the provider.
- **The plugin.** `konstapel-provider` serves `c2p.Provider`. `Configure`
  reads the configured capture through the capture boundary with the
  production registry and checks the recorded evaluator. It then selects
  one of three paths:
  - No capture (`generate`, `deliver`, `acceptance`), or a version 1
    capture, goes to the prototype `assessment.Provider`, unchanged.
  - Kyverno payload 2, legacy or envelope, or payload 3 goes to
    `SnapshotProvider`. It reads the `evaluation.json` beside the capture,
    decodes it strictly and validates it as `Export` does
    (`collector.ReadSnapshot`). For payload 3 that evaluation must also be
    the re-evaluation of the recorded inputs.
  - The `capture.json` of a provider record version 3 package also goes to
    `SnapshotProvider`, after in-tree replay recomputes the stored
    evaluation. The production registry reads only Trivy packages of this
    type ([Trivy package reader](#trivy-package-reader)).
  - Any other capture is an `ErrUnsupportedCapture` that names the
    capture. This includes the capture of another provider in the registry, an
    evaluator that is not installed and an unknown version. No OSCAL is
    guessed, and nothing is read as Kyverno's.

  A failed `Configure` leaves the plugin unconfigured. It never keeps an
  earlier configuration.
- **Generate.** The prototype renders the vendored policy into the output
  directory from local files. A frozen snapshot refuses `Generate`,
  because its engine policies were applied before its capture froze.
  Generation never delivers anything. Only `konstapel deliver` and
  `acceptance` reach a cluster, through their own client.
- **Local only.** Every path reads local files only. It uses no cluster,
  registry, content cache, scanner or clock. Conversion reads the frozen
  evaluation. A payload 3 is re-evaluated at its recorded closure with its
  recorded inputs only, so the replay's wall clock changes nothing.

### Provider record versions

A package of a provider's run holds a `provider-record.json`. Its `version`
says which provider type wrote the package. The reader depends on that
number alone and decodes strictly.

| Record version | Provider type | Written by | Read by this build |
| --- | --- | --- | --- |
| 1 | Registered provider, one capture (or none) | The controller, for a registered provider's run | Yes |
| 2 | Registered provider, combined package (`capture.json` and `existing-capture.json`) | The controller, for a registered provider's run whose retrieved scan is narrower than the run, only with `--combined-scan-evidence` (off by default). No release yet ([combined packages](integration/external-provider-protocol.md#combined-packages-provider-record-version-2)) | Yes |
| 3 | In-tree reporting-only provider | The shared in-tree run, only for a registry that installs an in-tree implementation of the contract. Production installs none, so no production run writes one | Yes |

Kyverno packages hold no provider record. Their capture is the
[envelope](#retained-formats) above. No release writes a registered
provider's package as version 3, or an in-tree provider's as version 1 or
2. The reader refuses any other version, a missing one and a non-number.

The identity checks differ by type. Both types share these rules:

- The descriptor inventories every file.
- The stored evaluation is one evaluation of the record's view, and equals
  the derivation from its results.
- The uncaptured rules hold.
- The OSCAL checks pass.
- A namespace package discloses only its namespace.

| Check | Registered (1 and 2) | In-tree (3) |
| --- | --- | --- |
| Identity in the record | The frozen registration: UID, revision, release digest, protocol and capabilities | None. The reader refuses a record or capture with a registration, UID, revision, release digest, protocol, capabilities, endpoint or implementation (`ErrRemoteIdentity`) |
| Capture header | Carries the record's registration | Equals the record's `provider` (contract, payload version, evaluator version, inventory shape) and has no registration |
| Who must know the provider | Nobody. The record carries the registration. Recomputation needs an operator-installed `Replayer` of the same contract and evaluator version | The reading build installs the contract as reporting-only, with the same inventory shape and the recorded check kinds. It reads the payload and evaluator versions and has the in-tree implementation |
| Evaluation | The provider records it. The host does not recompute it | The installed pure evaluator recomputes it. It must equal the record's results and the stored evaluation |
| Namespace disclosure | `external.Disclosures` | The provider's namespace extractor, before anything evaluates the payload |

The production registry registers Kyverno only. Its only reader of version
3 packages is the Trivy package reader of the release after 0.6.0
([Trivy package reader](#trivy-package-reader)). It refuses every other
version 3 package as an unsupported provider
(`TestInTreePackagesRequireTheInstalledProvider`,
`TestProductionRefusesTestOnlyInTreePackages`). Trivy is not registered and
is not supported. Its upstream attribution question is open.

Readers ship before writers:

| Release | Version 3 |
| --- | --- |
| 0.5.0 and earlier | Refuse it explicitly. Storage validation, replay and the plugin fail with `provider-record.json: json: unknown field "provider"`. Nothing reads it as a registered, Kyverno or empty package |
| 0.6.0 | Reads it in storage validation, `c2p.ReplayPackage`, `konstapel replay` and the plugin. It writes none |
| The release after 0.6.0 | Is the first to contain the shared in-tree run, the version 3 writer. It still writes none in production, because production registers no in-tree reporting provider. It reads Trivy version 3 packages with the Trivy package reader only. A release that registers a writer needs a later, separate decision |

Rolling back to 0.6.0 or later reads every package this project could have
written. Rolling back to 0.5.0 or earlier refuses version 3 packages and
never misreads them. Versions 1 and 2 keep their readers and bytes in every
release.

### Replay: retrieval and re-evaluation

Replaying a continuous package gives two separate results:

1. **The stored evaluation.** Retrieve the evaluation made at closure
   (`evaluation.json`) and the capture it was made of (`capture.json`).
   Read the capture through the capture boundary with the recorded
   evaluator. Validate that the evaluation is one evaluation of that capture
   (`collector.ReadSnapshot`, `Snapshot.Validate`). Validate also that the
   package content verifies. Conversion converts this evaluation, unchanged.
   Every continuous package supports it.
2. **The re-evaluation.** Evaluate the frozen inputs again:
   `kyverno.Evaluate(EvaluationInput{Capture, Boundaries, MaxEvidenceAge}, at)`
   with the capture, the boundaries and the limit the package records and
   `at` its `window.closed`. Only a package with a Kyverno payload 3
   capture records every input
   ([Kyverno payload 3](#kyverno-payload-3-frozen-evaluation-inputs)). Its
   re-evaluation must equal the stored evaluation exactly: the same
   observations, states, outcomes, attribution, evaluation times, summaries
   and next expiry. A package where it does not is refused.

Replay never substitutes the current binding configuration, the current
time or reconstructed continuity for an input the package does not record.
A package without the inputs, which is every package written before payload
3, is **not re-evaluated**. Its re-evaluation is reported as `Unavailable`
(`collector.ErrReevaluationUnavailable`), and its stored evaluation is still
retrieved, validated and converted as before.

What `kyverno.Evaluate` needs, and where a package holds it:

| Input | Payload 2 package (every earlier package) | Payload 3 package |
| --- | --- | --- |
| `Capture`: frozen scope, expected inventory, workload states, scope changes and watch discontinuities, reports, engine policies | `capture.json` | `capture.json` `payload.capture` |
| `at`, the closure boundary | `window.closed` (also the descriptor `window`) | `payload.capture.window.closed` |
| Evaluator version | Implied (evaluator 1) for a legacy document; recorded by an envelope | Recorded by the envelope |
| Content the evaluator reads | The capture's `enginePolicies`, plus the packaged content and its record | The same |
| `Boundaries`, the host's continuity boundaries for each workload state | **Not recorded.** The controller read them from its in-memory tracker (`AssessmentRunReconciler.boundaries`) | `payload.evaluationInputs.boundaries` |
| `MaxEvidenceAge`, the binding's effective evidence-age limit | **Not recorded.** Read from the binding at closure (`bindingMaxEvidenceAge`); `revisions.bindingConfiguration` is an opaque revision | `payload.evaluationInputs.maxEvidenceAge` |

`evaluation.json`'s `nextExpiry` is the earliest attributable evaluation plus
the limit, so the limit can sometimes be inferred from it. That is an output,
absent when nothing is attributable, and never read as an input.

The API keeps the two results apart. `c2p.ReplayPackage(dir)` returns a
`c2p.Replay` with `Stored` (always) and, separately, a `Status`
(`Recomputed` or `Unavailable`) with either `Recomputed` and the `Inputs`
used, or the `Reason` re-evaluation is unavailable. It verifies the
descriptor inventory first and reads only the package's files.

`konstapel replay --package DIR` prints the same as JSON, and its exit
status says which result it has:

| Exit | Meaning |
| --- | --- |
| 0 | Re-evaluated: the frozen inputs reproduce the stored evaluation |
| 2 | Re-evaluation unavailable: the package records no inputs. Its stored evaluation was retrieved and validated |
| 1 | Invalid flags, or a package that cannot be read, validated or re-evaluated, or whose re-evaluation differs |

For a package written by this build (payload 2), abridged:

```json
{
  "capture": {"version": 2, "provider": "konstapel-kyverno/v1", "payloadVersion": 2, "evaluatorVersion": 1},
  "evaluatedAt": "...",
  "stored": {"source": "evaluation.json", "evidence": {"completeness": "Incomplete", "expected": 30, "attributable": 28}, "outcomes": {"pass": 24, "fail": 4}},
  "reevaluation": {
    "status": "Unavailable",
    "reason": "re-evaluation unavailable: capture version 2 (konstapel-kyverno/v1 payload 2, evaluator 1) records no frozen evaluation inputs (continuity boundaries and maxEvidenceAge); its stored evaluation can be retrieved, not recomputed"
  }
}
```

A payload 3 package reports `"status": "Recomputed"` with its
`maxEvidenceAge`, the number of `boundaries`, `"equivalent": true` and the
recomputed `evidence` and `outcomes`.

Byte-identical output is not the goal. Payload 3 exists to carry the missing
inputs for semantic re-evaluation, not to regenerate identical serialized
OSCAL.

The tests:

- `TestDispatchedConversionEqualsTheDirectOne` checks that dispatch adds
  nothing to the direct conversion. It covers failures, warnings,
  missing, rejected and zero-target evidence and stale scopes.
- `TestExportRefusesAnEvaluationThatIsNotOfItsCapture`,
  `TestSnapshotProviderConvertsOnlyForItsChecks` and
  `TestConvertRefusesASkippedProvider` cover the refusals above.
- `TestDispatchConvertsTheExportedSnapshot` checks that the plugin's
  dispatch, given a package's files, converts exactly what export
  converted. The normalized subjects of the package's
  `assessment-results.json` match those results, and an envelope converts
  identically.
- `TestReplayKeepsTheRetainedInterpretation` re-evaluates a payload 2
  package's capture at its closure, with a limit the test supplies, and
  gets the retained evaluation. A later time changes freshness, but not the
  conversion.
- `TestPackageRecordsReevaluationInputs` checks that a payload 3 package
  records both inputs. It also checks that the package re-evaluates from its
  files alone to its closure evaluation, observation by observation, and
  that conversion is unchanged.
  Without the boundaries, the same capture's reports would be rejected.
- `TestEarlierPackagesReevaluationUnavailable` checks that a package
  without the inputs records none, reports re-evaluation `Unavailable`,
  and still retrieves and converts its stored evaluation.
- `TestReplayUsesTheFrozenEvidenceAge` covers freshness and a binding
  changed after the run. Evidence older than the frozen limit is rejected
  at closure and on replay. The binding's new limit would give
  another result.
- `TestReplayUsesTheFrozenContinuity` covers a workload
  changed during the window, a workload first observed at the window start
  and continuously observed ones. Reconstructed continuity would give
  another result.
- `TestReplayNeedsOnlyThePackage` replays a package moved
  away from its content root, with every cluster and proxy request
  trapped.
- `TestRunFreezesEvaluationInputsAtClosure` closes a controller run whose
  report is attributable only through its continuity boundary. The test
  crashes the run after export, edits the binding's limit and restarts the
  controller without its tracker. The repeated export records the inputs frozen at
  closure and re-evaluates to the closure evaluation.
  Since task 6.1, content without named baselines does not resolve. Thus a
  new run does not write payload 3.
  `TestHistoricalVendoredTreeDoesNotResolve` shows that a profile of the
  vendored tree before task 6.1 delivers no policy.
- `TestRunWritesPayload4ForTheVendoredBaseline` covers a run of a profile
  that selects the vendored named baseline. The capture records the
  baseline, so the package is payload 4 with the frozen inputs.
  `TestNamedClosureWithoutInputsIsNotCompletedFromCurrentState` covers such
  a closure staged without inputs. The export refuses it, and the run
  fails. The controller never completes it from current state.
- `TestCaptureV3Validation`, `TestStoredEvaluationMustBeTheReevaluation`,
  `TestEarlierReadersRefuseEvaluationInputs` and
  `TestReplayCommandExitStatuses` cover the payload's rules, the
  reproduction check on read and on export, the earlier readers' refusals
  and the command.
- `TestDispatchKeepsThePrototype` and `TestDispatchRefusesWhatItCannotConvert`
  cover the other two dispatch paths.
- `TestPluginBinaryIsLocalAndConvertsLikeTheDispatch` builds the plugin
  binary and runs `Configure`, `GetResults` and `Generate` through gRPC.
  `KUBECONFIG` and the HTTP proxies point at a trap that must stay
  unused. `TestConversionPathImportsNoClusterOrRegistryClient` checks that
  the conversion files import no network, Kubernetes or registry client.
- `TestOCIRunConvertsAndReExportsFromPackageAfterEviction` replays a
  published OCI run after cache eviction with the registry down. The
  plugin's dispatch converts it, and a fresh export from the packaged
  content gives the same normalized assessment plan and results. Nothing
  is fetched.
- `TestConvertRefusesAContinuousCapture` checks that `konstapel convert`
  refuses a continuous capture before converting.

### Replay of an in-tree package (record version 3)

`c2p.ReplayPackage(dir)` reads only the record's version. It sends version 3
to the in-tree replay and every other record to the registered replay as
before. The registered replay refuses version 3 and says it is an in-tree
provider's record. In-tree replay reads the package alone. It uses no
cluster, binding, profile, content cache, registry, scanner or clock. Unlike
storage validation, it does not require the evaluator version.

| Reading build | Status | Exit of `konstapel replay` |
| --- | --- | --- |
| Installs the contract as recorded, has the in-tree implementation and evaluates with the recorded evaluator version | `Recomputed`. The pure evaluator runs on the record's frozen inputs at the record's evaluation time. It reproduces the recorded results and the stored evaluation exactly. The report names the recorded `maxEvidenceAge` | 0 |
| The same, but without the recorded evaluator version, or the package has no capture | `Unavailable`. The report holds the verified stored evaluation and a reason. The reason names both versions or says nothing can be evaluated. Replay still compares the frozen values that the payload repeats from the record | 2 |
| Does not install the contract or its version, cannot read the payload version, is not reporting-only, or has another inventory shape or check kind | Error (`ErrUnsupportedCapture`) | 1 |
| Lacks the in-tree implementation for a captured package | Error (`ErrUnsupportedCapture`) | 1 |
| Finds a remote identity, a header that is not the record's provider, another stored evaluation or an undisclosed namespace | Error, never `Unavailable` | 1 |
| Cannot reproduce the recorded results | Error, never `Unavailable` | 1 |
| Finds a payload value that is not equal to the record's value, for example the Trivy `maxEvidenceAge` or `freshnessAssessedAt` | Error, never `Unavailable`. This is a package consistency check, not a signature check | 1 |

`konstapel replay` uses the production registry. Its only in-tree reader is
the Trivy package reader ([Trivy package reader](#trivy-package-reader)).
The command therefore replays supported Trivy packages. It exits 1 for
every other version 3 package ("provider ... is not installed").

The tests check the statuses with test-only packages and a test registry. They are
`TestReplayCommandReadsInTreePackages` in `internal/usercmd` and
`TestInTreePackagesReplay` in `internal/provider/c2p`. The plugin converts a
version 3 package's `capture.json` only under the conditions of
`Recomputed`, and never generates.

In a version 3 package, each converted subject has one `evaluator-reason`
property for each reason of its observation. Export and the plugin give
the same properties. They keep the order of the stored evaluation, and the
conversion does not shorten them. The `reason` of an attributable subject
also contains these reasons, up to 512 characters. Thus a Trivy exposure
failure names the containers that caused it.

Kyverno and registered packages do not get these properties. The test
`TestKyvernoConversionIsUnchanged` compares their conversion with a golden
file.

The shared-path matrix runs in `task check` with the other Go tests:

```sh
devbox run -- go test ./internal/provider/external ./internal/s3store ./internal/provider/c2p ./cmd/konstapel \
  -run 'InTree|UnknownRecordVersions|RegisteredReaders|ReplayCommand'
devbox run -- go test ./internal/controller -run 'RegisteredReadersAreUnchanged|InTree|ProductionRunsWriteNoInTreeRecord'
devbox run -- go test ./internal/provider/installed
```

### Trivy package reader

The release after 0.6.0 installs a Trivy package reader. It does not install
Trivy as a provider. Trivy is not supported. The release gives reader-only
support. It does not support live integration with the Trivy Operator, and
no live Trivy acceptance group runs. The reader is release R of the
[owner decisions of 2026-12-15](../openspec/changes/add-trivy-vulnerability-assessment/design.md#b-the-package-reader-is-separate-from-runtime-registration).

The reader is `trivy.ReaderCapability()` in `installed.Registry()`. Only the
reader set of the registry (`Registry.Readers()`) contains it. It holds the
descriptor's capture compatibility, the payload version 1 decoder, the pure
evaluator `trivy.Evaluate` (evaluator version 1) and the namespace
extractor. It reads only the frozen inputs of a package. It never reads a
cluster, an operator, a binding or the current configuration. It has no
`Collect` method.

These readers use it:

- Storage validation (`s3store.ValidatePackage`), also in the publisher
  before an upload.
- Offline replay (`c2p.ReplayPackage` and `konstapel replay`).
- The plugin conversion (`c2p.Provider`). The image ships the manifest
  `c2p-konstapel-trivy-manifest.json` for the `konstapel-trivy` component.
  It names the same `konstapel-provider` executable. Its only option is the
  required `capture`, so it converts a retained package and cannot render
  policy.

The reader does not make Trivy available for new assessments:

- A binding that selects `konstapel-trivy/v1` content does not resolve. The
  provider is unknown (`UnknownProvider`).
- The bundle compatibility check refuses Trivy content.
- No readiness condition, metric series, watch, RBAC rule, collection, run,
  capture or provider record exists for Trivy.

The reader refuses other versions explicitly. A package of payload version 2
or of contract `konstapel-trivy/v2` fails with `ErrUnsupportedCapture`.
Storage validation also refuses a package of evaluator version 2. Replay
returns its verified stored evaluation as `Unavailable` and recomputes
nothing. No result is empty or passes by default.

The reader checks package consistency. The payload and the provider record
must contain the same frozen `maxEvidenceAge` and the same reference time
(`freshnessAssessedAt` and `evaluatedAt`). This check is not
cryptographic verification. Only the signature of the package and the
receipt of the run detect a change of both copies.

**Rollback.** The release after 0.6.0 is the oldest release that reads Trivy
packages. Obey these constraints:

- A rollback to 0.6.0 or earlier refuses Trivy packages explicitly.
- A later release can register Trivy and write Trivy packages. A rollback
  from that release to the release after 0.6.0 removes the registration.
  Trivy bindings then do not resolve, and no new Trivy assessment runs.
- A package that a release can read does not make a rollback of the
  controller or the CRDs safe. Check the controller and CRD compatibility of
  each rollback separately.

**Tests.** The tests use synthetic packages that test registries write. They
validate the reader. They do not show that real Trivy assessments are ready.

| Claim | Tests |
| --- | --- |
| Production installs the reader and no runtime registration. The reader cannot collect and keeps the consistency check | `TestProductionInstallsOnlyTheTrivyReader`, `TestProductionTrivyReaderKeepsConsistencyAndCannotCollect`, `TestProductionRegistryIsKyvernoOnly`, `TestNoProductionWriterOfTrivyCaptures` |
| The reader reads the payload golden and the conformance captures, and refuses other versions | `TestProductionReaderReadsTheGoldenAndConformanceCaptures` |
| Production validation, replay, the publisher and the plugin read Trivy packages | `TestProductionReadsTrivyPackages`, `TestTrivyPackagesPublishThroughTheSharedPath`, `TestTrivyPackageConvertsThroughTheSharedRecordPath`, `TestTrivyMaxEvidenceAgeCopiesMustAgree` |
| The plugin manifest serves conversion only | `TestTrivyPluginManifestServesConversionOnly`, `TestTrivyPluginManifestConvertsOnly`, `task image:test` |
| Trivy is not available for new assessments | `TestOnlyTheTrivyReaderIsInstalled`, `TestProductionRunsNoTrivy`, `TestProductionRegistryProducesNoTrivyRevision` |

### Deferred live Trivy coverage

No live Trivy acceptance group exists. The owner deferred it on
2026-12-15 (decision E of the
[design](../openspec/changes/add-trivy-vulnerability-assessment/design.md#e-the-live-trivy-group-is-deferred-while-registration-is-blocked)).
The reason is that registration is blocked. A mandatory live group would
run 20 to 30 minutes and would test nothing that production can use.

The coverage is as follows:

- `task check` runs the cluster-free evaluator, reader, replay and
  conformance tests. These tests use no cluster.
- Reader-only support is not live integration support. The reader tests
  use synthetic packages. They do not show that the Trivy Operator and
  Konstapel work together.
- The saved real operator output in `testdata/trivy-operator` is evidence
  of the producer. It is not a live test of Konstapel.

The project keeps the pinned live reproduction tooling runnable:

- The pins in `scripts/runtime.env`. `task deps:check` checks them.
- `scripts/capture-trivy-fixtures.sh` and its `rollout`, `correlation`,
  `scanner-behavior`, `evaluation-time` and `attribution` scenarios.
- `testdata/trivy-operator/attribution/reproduce.sh`.

Run a targeted producer or provenance investigation with this tooling when
a change requires it. Two changes require it:

- A bump of a Trivy Operator chart, operator or scanner pin, or of a Trivy
  fixture image.
- A change of the upstream provenance of a report. Examples are a new
  source of the scan time, the scan owner or the image digest.

Serialize each live run with `flock /tmp/konstapel-live-cluster.lock`.
Compare the new output with the saved evidence. Do not change a fixture
until you know the reason for the difference.

Before registration or production writing is enabled, the live Trivy group
must be implemented, must pass and must be one of the release acceptance
gates. It lands before the registration or with it. It never lands after
it.

### Use of Trivy packages

Status: reader-only. No supported way exists to run a Trivy assessment.
This section shows the one workflow that works today, which is the offline
reading of a retained package. The reader release is release R of the
[Trivy package reader](#trivy-package-reader). Reader-only support is not
live integration support.

**Provider usage.** Do not try to create a Trivy binding. The controller does
not resolve it (`UnknownProvider`), and the bundle compatibility check
refuses the content. The example manifests in
[Trivy examples](examples/trivy/audit.yaml) show the future shape only.
The producer support table keeps Trivy at "Not supported".

No version of the
Trivy Operator passes the producer compatibility gate (task 6.2). The
project therefore adds no producer support entry.

**External scanner ownership.** The Trivy Operator stays operator-owned
software. The cluster owner installs, configures, upgrades and monitors it.
Konstapel does not install, start or configure a scanner.

It does not own a
scanner database or a scan schedule. The Trivy bundle carries no scanner. A
future writer reads the reports of the operator and does not change them.

The operator decides when it makes a new report. Compare the report time to
live with `maxEvidenceAge` ([Scan cadence](#scan-cadence-and-the-maximum-evidence-age)).

**Package validation and offline replay.** Run these commands on a package
directory. The commands read only the files of the package. They use no
cluster, no registry and no clock.

```sh
konstapel replay --package PACKAGE_DIR
echo "exit=$?"
```

For a Trivy package, the status `Recomputed` and exit status 0 mean that the
frozen inputs reproduce the stored evaluation.

Exit status 2 means the
stored evaluation is valid and replay recomputed nothing. Exit status 1
means that the package cannot be read, or that it is inconsistent. See
[Replay of an in-tree package](#replay-of-an-in-tree-package-record-version-3)
for every case.

A replay never reads the current binding, the current time
or the current scanner state.

A stale report stays `Rejected`, also when it
holds a finding. The reasons carry the label `previously reported; current
evidence stale`. A report with an unproven scan time carries the label
`reported; freshness unverified`. The label does not say that the scan is
old ([Trivy outcomes](#trivy-outcomes-completeness-and-scan-cadence-partly-implemented)).

**Validation compared with verification.** Storage validation and replay
check that the package is consistent.

They compare the checksums of the
package and the values that the payload repeats from the provider record.
Examples are `maxEvidenceAge` and the reference time.

This check is not
cryptographic verification. A person who changes both copies and the
checksums passes it. Only the signature of the package and the receipt of
the run detect such a change. Check the signature and the receipt with the
workflow in [Evidence signing](integration/evidence-signing.md) before you
trust a downloaded package.

**Bundle verification.** The Trivy check bundle is unreleased. Nobody
publishes or signs it. A controller refuses it as incompatible.

The reproducible build and the verification through the production stack run
only in tests (`TestTrivyBundleThroughTheStack`). See the
[Trivy check bundle](policy-bundles.md#trivy-check-bundle-unreleased). Do not
use a bundle with the `konstapel-trivy/v1` provider in a cluster.

**Exceptions.** Exceptions do not apply to Trivy checks. A `SelfService`
setting for a Trivy check is `InvalidConfiguration`, and the controller
refuses a workload-selector `ComplianceException` for it. Risk acceptance
for vulnerabilities is the work of the change
`add-vulnerability-risk-governance`. See
[Namespace projection](#namespace-projection) and
[Self-service policy exceptions](integration/policy-exceptions.md).

**Compatibility, deployment order and rollback.**

- Release R is the first release that installs the reader. It is the oldest
  compatible reader. A release before R refuses Trivy packages explicitly.
- The writer is release R+1 or later. Deploy the reader release first. Deploy
  a writer only after the project tests its packages against the released
  reader.
- A retained package stays readable by release R and later. The reader
  refuses payload version 2, evaluator version 2 and contract
  `konstapel-trivy/v2` explicitly ([Trivy package reader](#trivy-package-reader)).
- A rollback from a writer release to release R removes the registration.
  Trivy bindings then do not resolve.
- Package readability does not make a rollback of the controller or the CRDs
  safe. Check the compatibility of the controller and of the CRDs for each
  rollback ([Rollback](#rollback)).

**Executed workflow.** The project ran the replay command on real packages.
Test code wrote the packages through the production publication path
(`trivyBindingAndNamespacePackages`). The change tasks record the commands
and the outputs. They are evidence of the reader only. They are not evidence
of the Trivy Operator.

## Test-only boundary

`internal/provider/reporttest` (`konstapel-reporttest/v1`) is a synthetic
reporting-only provider. It checks that the shared contract does not depend
on Kyverno:

- Its subjects are workload containers and the images they run.
- One posture report per image digest is shared evidence for every
  workload that runs that image.
- Its checks are named verdicts.
- Freshness comes from the report's evaluation time, never from its update
  time.
- Tag-only images are `Unresolved`.

It has no engine policy, validation index or PolicyReport. The following
guards keep it out of production builds:

- The production registry is a closed list and never contains a `testOnly`
  descriptor. A test-only descriptor cannot be a registry default.
- `TestTestOnlyProvidersAreNotLinkedIntoShippedBinaries` runs `go list -deps`
  over every main package under `cmd/` and over the registry packages. It
  fails if any of them links `reporttest` or the conformance harness.
- Linking `reporttest` into a non-test binary panics at startup
  (`testing.Testing()`). `TestLinkingIntoABinaryPanics` builds such a binary
  and checks the panic.

The shipped artifacts are checked too, for the provider's package paths
and identities (its contract name, source group and check kind):

- `TestShippedBinariesCarryNoTestOnlyProvider` builds both binaries as
  `scripts/build.sh` does and scans them. A binary that links `reporttest`
  must show the markers, so the scan is real.
- `TestImagePayloadCarriesNoTestOnlyProvider` scans the rest of the image
  payload. The rest is the content tree, the notices, and the script that
  writes the C2P plugin manifests: the Kyverno provider and the Trivy
  package reader.
- `TestShippedBundlesNameNoTestOnlyProvider` builds every bundle under
  `bundles/` as it is published. Each one must name a built-in production
  provider, and no file in it may carry the markers.
- `TestChartsShipNoTestOnlyProvider` renders both charts, with the defaults
  and with every documented values example, and scans the output.
- `task image:test` scans every Konstapel file of the built image, including
  the plugin manifest.

Build tags were not used: the cases must run in the plain `go test ./...`
behind `task check`.

The reporting provider and its fixtures prove plumbing only. They are not a
model of Trivy or of any real producer, and they are not producer
compatibility evidence.

## Authoring a provider

This recipe builds an in-tree provider against the contract above. The
worked example is the test-only reporting provider
`internal/provider/reporttest` (`konstapel-reporttest/v1`): every step
names the file that implements it. Following the recipe gives a provider
that passes shared conformance in tests. It does not make the provider
supported or installable. See
[what a production provider still needs](#what-a-production-provider-still-needs).

Providers that run as separately installed services, with a versioned
remote protocol, are planned in the separate
`add-external-assessment-providers` change. Nothing in this recipe is that
protocol. Every provider here is Go code compiled into the repository.

The
[external provider protocol reference](integration/external-provider-protocol.md)
describes the remote protocol. The
[reporting quickstart](integration/external-provider-quickstart.md)
runs a synthetic provider from an independent module. The
[reference provider chart](integration/external-provider-chart.md) installs
that module as a source worker and a credential-free evaluator. No assessment run uses
an external provider yet.

### 1. Declare the descriptor

Write a `Descriptor()` function returning a `provider.Descriptor`
([The descriptor](#the-descriptor)). Choose:

- a name and contract version, which bundles will select as
  `compatibility.provider`
- one check kind per kind of check definition the provider evaluates. A
  provider that does not render engine resources sets `delivery: false`
  and accepts only `Audit`.
- the parameter contract of each kind
- the capture payload version it writes and the versions it reads
- its evaluator version
- its evidence-source `reads` (read-only verbs only) and any `requires`

The reporting provider (`reporttest.Descriptor` in
`internal/provider/reporttest/reporttest.go`, its read in `collect.go`):

<!-- verified: reporttest-descriptor -->
```json
{
  "name": "konstapel-reporttest",
  "version": 1,
  "evaluatorVersion": 1,
  "checks": [
    {
      "kind": "reporttest.konstapel.io/v1/ImagePosture",
      "delivery": false,
      "modes": ["Audit"],
      "parameters": {
        "source": "Descriptor",
        "schema": {"type": "object", "additionalProperties": false, "properties": {"maxEvidenceAge": {"type": "string", "pattern": "^[0-9]+(s|m|h)$"}}}
      }
    }
  ],
  "capture": {"write": 1, "read": [1]},
  "reads": [
    {
      "group": "reporttest.konstapel.io",
      "version": "v1",
      "resource": "postures",
      "kind": "Posture",
      "namespaced": false,
      "verbs": ["get", "list"]
    }
  ],
  "testOnly": true
}
```

A provider written only to exercise the contract sets `testOnly` and, like
`reporttest`, panics in `init` when `testing.Testing()` is false.

### 2. Register it in a test registry

Register the descriptor next to Kyverno's with `provider.New`, which
rejects every inconsistency listed under [The descriptor](#the-descriptor).
The reporting provider's conformance suite does this in `testRegistry`
(`internal/provider/reporttest/conformance_test.go`):

```go
r, err := provider.New(kyverno.Contract, kyverno.Descriptor(), reporttest.Descriptor())
```

Use that registry for `Registry.Select`, `collector.ReadCapture`,
`CheckEvaluator` and `ContentUse` in the provider's tests. Do not add the
descriptor to `installed.Registry()`. That is the production registry.
Adding to it is a production-support decision. The provider's own change
makes this decision (step 9). The production registry refuses a `testOnly`
descriptor at startup.

### 3. Collect inside the host's scope

Write a collection function. It takes the host-frozen `provider.Scope`
and a `provider.Sources`. It asks `Sources.Source` for a reader of each
declared read. It calls only `SourceReader.List`
([Narrow readers](#narrow-readers)).

The host runs the function through
`provider.Collect(ctx, client, descriptor, scope, limits, adapter)`.
`provider.Collect` applies the [collection limits](#collection-limits) and
decides what a stopped or canceled collection means. The function:

- never decides what is expected. The host owns scope.
- returns a failed list as a limitation, never as empty evidence
- keeps only the evidence that the frozen scope can attribute. A
  cluster-scoped source is read once and filtered.

Example: `reporttest.Collect` in `internal/provider/reporttest/collect.go`,
which lists postures once and keeps only those for image digests that a
frozen subject runs.

### 4. Evaluate purely, at an explicit time

Write an evaluator over the frozen payload and an evaluation time, with no
clock, cluster or registry access ([Pure evaluators](#pure-evaluators)).
Keep each producer outcome verbatim as the observation's raw outcome and
map it to a normalized outcome (`pass`, `fail`, `error`, `skip`,
`unknown`). Anything unrecognized normalizes to `unknown`, never `pass`.
Not-applicable evidence keeps its raw value and is never a pass. The
reporting provider maps `Passed` to `pass`, `Violated` to `fail`, `Errored`
to `error`, `NotApplicable` to not applicable, and anything else to
`unknown` (`reporttest.Evaluate` and `normalized` in `reporttest.go`).

Then implement `conformance.Adapter` over the provider's case input:
`Inventory` from the frozen scope alone, `Evaluate`, `WithoutEvidence`,
`MaxEvidenceAge`, `Versions` and `Declarations` (`reporttest.Adapter`).
Write one outcome-capability declaration for each payload and evaluator
version. Declare each state and outcome that the evaluator can produce.
Give a reviewed reason for each capability that it never produces, and a
justification for each mutation that is then not applicable
([Outcome-capability declarations](#outcome-capability-declarations)).
A reviewer examines the declaration together with the evaluator.

### 5. Write a capture payload

The provider owns its payload format and version. It is retained inside
the capture envelope (document version 3), which records the provider
contract, payload version and evaluator version ([Captures](#captures)).
Decode the payload strictly and check its own version. Bump the payload
version for any format change, and the evaluator version for any change in
results. Keep every version a retained package records readable
([Compatibility, retention and rollback](#compatibility-retention-and-rollback)).
The reporting suite's `Retain` wraps the payload in a
`collector.CaptureEnvelope`, and its `Replay` reads it back through
`collector.ReadCapture` and `CheckEvaluator`.

A reporting-only provider's capture reads the run's frozen selection
(`Selected` content). The capture never resolves or fetches content itself
([Run content](#run-content)).

### 6. Project to a namespace

Implement `projection.Extractor` for the payload. `Extract` rebuilds each
kept item from allowlisted fields for one namespace instance.
`Disclosures` reads every item's scope back from the extract
([Namespace projection](#namespace-projection)). The host's
`CaptureDocument.ProjectNamespace` and `ValidateNamespace` dispatch to it
through a `collector.NamespaceExtractors` entry keyed by contract and
payload version. Example: `reporttest.Extractor` in `project.go`, wired in
the tests' `extractors`.

### 7. Add conformance cases

Create `testdata/providers/conformance/v1/<name>/<case>/case.json` in the
`konstapel.provider-conformance/v1` format ([Conformance](#conformance)),
with the contract, an explicit `evaluationTime` and the provider's input.
Add a README to the provider's directory saying whether its cases are
saved real producer output or synthetic, as
`testdata/providers/conformance/v1/konstapel-reporttest/README.md` does.

In a `_test.go` file, implement `conformance.Lifecycle` (`Cluster`,
`Collect`, `Retain`, `Replay`) and `conformance.Projector` (`Namespaces`,
`Extract`, `Validate`) through the host's own paths, then run the suite and
the regression catalog. The reporting provider's
`internal/provider/reporttest/conformance_test.go` is the complete example:

```go
func TestReportingConformance(t *testing.T) {
	conformance.Run(t, suite{}, cases(t), *update)
}

func TestReportingConformanceCatchesRegressions(t *testing.T) {
	conformance.RunMutations(t, suite{}, cases(t))
}
```

A new case has no `expected.json`, and the suite fails until one is
written. Generate it with `-update` (below). A case is written only when
all its invariants and the lifecycle and projection suites pass. Review
the generated result by hand before committing it: the golden is the
provider's claimed interpretation.

### 8. Run the checks

Run every command in the pinned Devbox environment from the repository
root. The first four run individual Go test packages directly. There is no
separate Task for them: they all run in `task test`, which `task check`
runs.

```sh
# Registration: registry validation, selection, the production registry's
# closed list, the test-only absence checks and this guide's verified
# examples.
devbox run -- go test ./internal/provider ./internal/provider/installed

# Fixtures: the conformance cases and the regression catalog of both
# providers.
devbox run -- go test ./internal/provider/kyverno ./internal/provider/reporttest -run Conformance

# Fixture goldens, for a new case or after an intended semantic change.
devbox run -- go test ./internal/provider/kyverno ./internal/provider/reporttest -run Conformance -update
git diff -- testdata/providers

# Replay: the capture boundary, C2P dispatch and plugin replay, and package
# replay after cache eviction.
devbox run -- go test ./internal/provider/c2p ./internal/provider/reporttest ./internal/bundle/stack \
  -run 'Replay|Dispatch|PluginBinary|CrossesTheBoundary|AfterEviction'

# Everything CI checks without a cluster.
devbox run -- task check
```

With the providers in this repository, the `-update` run writes no change
to `testdata/providers`. The replay tests reach no cluster or registry:
`TestPluginBinaryIsLocalAndConvertsLikeTheDispatch` builds the plugin and
points `KUBECONFIG` and the proxies at a trap, and
`TestOCIRunConvertsAndReExportsFromPackageAfterEviction` replays with the
registry down.

### What a production provider still needs

Conformance in tests is necessary, not sufficient. These connections are
Kyverno-only today, and a real provider adds each in its own change:

- **Registration.** Add the descriptor to `installed.Registry()`. Selection
  by bindings is connected. `Registry.Select` judges bundle content at
  selection, not at bundle verification, and a provider's check definitions
  are [reporting-only check
  content](policy-bundles.md#reporting-only-check-content). Registering a
  provider never reverifies an unrelated bundle. Assessment runs evaluate
  registered external providers
  ([runs of registered providers](integration/external-provider-protocol.md#assessment-runs-of-registered-providers)).
  No real Trivy, Prowler or cloud-scope provider is supported yet.
- **Permissions.** Add its reads to the controller ClusterRole
  (`config/rbac/controller/role.yaml`) and the charts.
  `TestReadersAreNarrowerThanTheControllerRole` then requires every
  reviewed verb to be granted.
- **Availability and metrics.** `capability.Providers` already checks any
  descriptor in the registry. A provider that delivers engine resources is
  refused, because only Kyverno has a delivery capability. Metrics need a
  label for its capability.
- **Captures and export.** The controller writes only Kyverno capture
  version 2. Package validation, the storage backend, namespace packages
  and C2P conversion accept only Kyverno payloads, and production installs
  no other namespace extractor.
- **Producer evidence.** Live compatibility tests against the real
  producer and its saved real output, proving attribution, evaluation
  time, filtering and missing evidence. Synthetic fixtures never count.

## Contracts, interfaces and producer support

### Versioned contracts

These are recorded in bundles or retained packages, or are fixture formats
other changes depend on. A change to one needs a new version, and readers
of every retained version stay installed:

- the bundle descriptor's `compatibility.provider` value (`name/vN`)
- the capture versions recorded in packages:
  - the document versions 1, 2 and 3
  - the identity that versions 1 and 2 imply
  - the envelope's fields
  - each provider's payload versions (Kyverno 1, 2 and 3) and evaluator
    versions
- the package descriptor, its closed set of file roles and its content
  record, unchanged by this change
- the conformance case format `konstapel.provider-conformance/v1`
- the pinned C2P-Go v2 `Configure`/`Generate`/`GetResults` plugin contract
  and the `konstapel-provider` plugin manifest, owned upstream and by the
  build, not by this change
- the external provider protocol `konstapel.provider.v1`
  ([`provider.proto`](../proto/konstapel/provider/v1/provider.proto),
  [protocol reference](integration/external-provider-protocol.md), from
  [`add-external-assessment-providers`](../openspec/changes/archive/2026-12-08-add-external-assessment-providers/proposal.md))
  and its wire fixtures. Its provider contract, payload and evaluator
  versions are this guide's descriptor version, `capture` versions and
  `evaluatorVersion`. They are not parallel ones. Its protocol revision is a
  fourth, separate dimension. Its public Go types (`pkg/providerapi/v1`) and
  authoring kit (`pkg/providerkit`) import nothing internal. The kit's
  transport has these features:
  - mutual TLS 1.3 with configured trust and exact DNS-name peer
    authorization in both directions
  - material reloaded from mounted files without a restart (connections the
    rotated trust no longer authorizes are closed)
  - required call deadlines
  - bounded messages and streams

  External providers can be registered ([Registration is code, not data](#registration-is-code-not-data))
  but not yet selected.

### Internal Go interfaces

The Go types (`provider.Descriptor`, `Registry`, `Selection`, `Scope`,
`Sources`, `SourceReader`, `Limits`, `Collect`, `LimitError`,
`collector.ReadCapture`, `CaptureDocument`, `CaptureReaders`,
`ContentRoles`, `ContentUse`, `RunContent.Resolve`, `PackageContent`,
`NamespaceExtractors`, `ProjectNamespace`, `ValidateNamespace`,
`ValidateProjectedEvaluation`, `projection.Scope`, `Disclosure`, `Check`,
`Extractor`, `collector.Snapshot`, `ReadSnapshot`, `SnapshotProvider`,
`c2p.Provider`,
`conformance.Adapter`, `Lifecycle`, `Projector`, `Provider`, `Violation`,
`Declaration`, `Versions`, `Mutate`, `RunMutations`, `RecordingClient`, `PagingClient`, and the provider
adapters) are internal to this repository. They are not a stable
third-party SDK, Go module API or plugin interface, and may change in any
commit. The descriptor's Go fields and its JSON form in this guide document the in-tree contract. They are not a file format anyone loads. The
collection limits are host configuration
([Configuring the limits](#configuring-the-limits)), not part of a
provider's contract.

### Producer support

| Provider | Status | Evidence |
| --- | --- | --- |
| `konstapel-kyverno/v1` (Kyverno 1.19.2 ValidatingPolicy and PolicyReport) | Installed and supported: the only provider in the production registry | The saved live Kyverno 1.19.2 reports, the Kyverno conformance cases, and the live acceptance groups |
| `konstapel-reporttest/v1` | Test-only. Never registered, shipped or selectable | Synthetic fixtures. They prove the shared plumbing only |
| Trivy Operator 0.36.1 (chart 0.38.1, scanner 0.76.1) | Not supported, not registered. Blocked upstream: reports cannot be attributed to their scan execution and effective configuration. From the release after 0.6.0, a package reader only: it reads retained packages and makes no new assessment ([Trivy package reader](#trivy-package-reader)) | The retained live evidence under `testdata/trivy-operator` (tasks 1.1 to 1.4 and the 2026-12-11 attribution investigation). It records what the producer does and does not prove; it is not a support claim. The reader tests use synthetic packages. They are not producer evidence |
| Any other producer | Not supported | None. Each needs its own change with live producer compatibility tests |

## What this contract does not establish

- No new production provider. A provider is supported only after it passes
  shared conformance and its own live compatibility tests against the real
  producer, through its own change. Trivy integration is deferred by the
  owner and must prove digest/owner correlation, evaluation time, filtering
  and missing evidence against real reports.
- No semantic re-evaluation of a package written before Kyverno payload 3,
  and no production writer of payload 3 yet. Those packages do not record
  the continuity boundaries or the evidence-age limit. Replay converts their
  stored evaluation and reports re-evaluation as unavailable
  ([Replay: retrieval and re-evaluation](#replay-retrieval-and-re-evaluation)).
- No runtime plugin loading, provider CRD, marketplace, scanner
  orchestration, mixed-provider binding, or new outcome or exception API.
