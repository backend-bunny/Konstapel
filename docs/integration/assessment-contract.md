# Continuous assessment contract (v1alpha1)

This guide documents the implemented shared request, run, and package contract.
Application teams create namespaced
`AssessmentRequest` resources. The controller and platform operators create
protected, cluster-scoped `AssessmentRun` resources. Each run freezes a scope
and produces one package, which a storage backend publishes.

This is an alpha API. The scheduler, collector, scoped export, and binding
`spec.assessment` settings are implemented. Scheduling requires the running
controller, admission setup, and a usable evidence destination. Installing CRDs
alone does not start assessments. The capability spec is
[continuous-assessments](../../openspec/specs/continuous-assessments/spec.md).

For operator and team workflows (schedules, on-demand runs, reading results,
namespace download handoff), see [assessment workflows](assessment-workflows.md).

## Ownership

| Path | Owner | Contents |
| --- | --- | --- |
| `api/v1alpha1/assessment*_types.go` | continuous assessments | AssessmentRequest, AssessmentRun, shared summary and publication status types |
| `config/crd/bases/compliance.erenius.io_assessment*.yaml` | continuous assessments | Generated CRDs. Do not edit by hand. |
| `config/rbac/assessment-*.yaml`, `config/rbac/controller-assessments.yaml` | continuous assessments | Team, platform, and controller ClusterRoles |
| `config/admission/` | continuous assessments | Requester attribution and run-scope admission policies |
| `internal/publication/` | continuous assessments | Package descriptor, publication status/receipt, `Publisher` interface, API converters |
| `internal/publication/fake/` | continuous assessments | In-memory publisher for scheduler/collector tests |
| `testdata/publication/` | continuous assessments | Frozen package fixtures |
| `testdata/assessments/examples/` | continuous assessments | Valid request/run examples |
| S3 adapter, archive/commit logic, download service, retention execution | `add-s3-evidence-publishing` | Implements `publication.Publisher`. Does not edit the files above. |

API changes that the S3 work needs go through this change after a rebase. There
is no second schema generator. Regenerate after you edit `api/`:

```sh
devbox run -- scripts/generate.sh
```

## Resources

### AssessmentRequest (namespaced)

```yaml
apiVersion: compliance.erenius.io/v1alpha1
kind: AssessmentRequest
metadata: {name: nightly-check, namespace: team-a}
spec:
  bindingRef: {name: baseline-audit}
```

- The namespace of the request is its maximum scope. The spec is immutable.
- `spec.requester` is set at admission from the authenticated user (see
  [Admission](#admission)). The admission policy overwrites any value that the
  creator supplies.
- The controller resolves the binding UID and namespace UID. When execution
  starts, it checks again that the binding selects the namespace. Otherwise, it
  sets `Rejected` with reason `NamespaceNotInScope`. It never substitutes a
  full-binding run.
- Status holds only a sanitized summary, the internal run reference, and an
  opaque `artifactRef`. The summary has evidence completeness, outcome counts,
  export state, and the bounded summary of the control coverage report of the
  package. Status holds no inventory, storage location, credential, or download
  token.
- Deleting a request stops future team downloads through it. It does not
  delete the run record or cancel retention cleanup.

### AssessmentRun (cluster-scoped, protected)

| Field | Platform operator | Controller |
| --- | --- | --- |
| `spec.bindingRef` | yes | yes |
| `spec.scope` | `Binding` only | `Binding` or `Namespace` |
| `spec.request` | no | `Namespace` scope only, required |
| `spec.trigger.type` | absent or `Manual` | `Manual`, `Scheduled` (with `scheduledTime`), `Request` |
| `status` | read | read/write |

CRD rules enforce four conditions. The spec is immutable. A `request` is
present exactly for `Namespace` scope. `Namespace` scope pairs with a `Request`
trigger. A `scheduledTime` appears only on `Scheduled` triggers. Admission
policy enforces the operator/controller column split.

A run has no owner reference to its binding or request. A namespaced request
cannot own a cluster-scoped run, and retained runs must outlive both. The
retention finalizer of the publisher owns run finalization.

Run status records these items:

- the frozen scope summary (cluster ID, namespace UID for namespace runs,
  namespace count, scope revision and SHA-256)
- the binding configuration and enforcement revisions
- the applicability basis (`applicability`) of a reporting-only run
- the capture window
- the summary
- the package descriptor digest
- the publication record

The full inventory is in the package, never in status. The `coverage` of the
summary is the bounded summary of the `coverage.json` of the package. It has
counts by automation state, the sha256 of the report, an inputs digest and
`validUntil`. It is set at closure only when the package carries that exact
report, and it is never changed afterwards
([inspecting coverage](../control-coverage.md#inspecting-coverage)).

A reporting-only run, registered or in-tree, records `status.applicability`
once, at its start. The controller writes it from the frozen plan of the run,
before the run collects evidence from its provider. It has these fields:

| Field | Value |
| --- | --- |
| `version` | The version of the canonical applicability inputs, now `1` |
| `sha256` | The hex SHA-256 of the canonical inputs |
| `maxEvidenceAge` | The effective `maxEvidenceAge` of the binding at the start of the run |

The canonical inputs are the binding UID, the scope namespace UIDs, the profile
selection and the scan authorization with its effective namespace scope. They
also include the provider identity, the bundle, the revision and canonical
parameters of each check, and the frozen target inventory. The schedule
interval, the collection timeout, the retention, the destination, the scan
limits and `maxEvidenceAge` are not inputs. The API server rejects a change or
a removal of `applicability`. Runs of the Kyverno path and runs that started
before this field existed do not have it.

## Access control

| Role | Bind with | Grants |
| --- | --- | --- |
| `konstapel-assessment-requester` | RoleBinding in the team namespace | get/list/watch/create/delete `assessmentrequests`; get `assessmentrequests/status` and `assessmentrequests/download` |
| `konstapel-assessment-operator` | ClusterRoleBinding to platform subjects | get/list/watch/create/delete `assessmentruns`; read runs/status, requests, request status; get `assessmentruns/download` |
| `konstapel-controller-assessments` | ClusterRoleBinding to the controller service account (the one configured for admission) | Create and manage runs; the only writer of request and run status; read bindings, profiles, namespaces |

None of these roles aggregates into the built-in `admin`, `edit`, or `view`
roles. Teams have no access to `AssessmentRun` objects. To recover a run that
ended `SigningFailed`, you need the separate
`konstapel-evidence-signing-recoverer` role
([signing recovery](evidence-signing.md#signing-recovery)).

### Download authorization attributes

`assessmentrequests/download` and `assessmentruns/download` are authorization
attributes. The evidence download service checks them with SubjectAccessReview,
together with read permission on the object. They are not CRD subresources.

- Namespace downloads are addressed by request namespace, name, and UID. The
  service verifies the request UID and the namespace UID recorded at resolution.
  A recreated namespace or request with the same name therefore cannot reach
  earlier evidence.
- Platform downloads are addressed by run UID. They stay platform-scoped even
  when a run selected only one namespace.

### Admission

`config/admission/` contains in-tree admission policies (no webhook):

- `assessment-requester.yaml`: a MutatingAdmissionPolicy replaces
  `spec.requester` as a whole with `request.userInfo` on create. A
  ValidatingAdmissionPolicy then rejects a request whose requester does not
  match the authenticated user. Both fail closed.
- `assessment-run-scope.yaml`: rejects `Namespace`-scope runs and
  `Scheduled`/`Request` triggers from any identity other than the controller
  service account. The policy reads that identity from the
  `konstapel-system/konstapel-assessment-admission` ConfigMap
  (`controllerServiceAccountNamespace`, `controllerServiceAccountName`,
  default `konstapel-system`/`konstapel-controller`). To run the controller
  under another service account, edit the ConfigMap, not the policy. Anyone who
  can write that ConfigMap can grant controller rights, so only platform
  administrators should have write access. Missing configuration fails closed.
  Without the ConfigMap, every AssessmentRun create is denied. With an empty
  key, no identity counts as the controller.

Both use `admissionregistration.k8s.io/v1`. MutatingAdmissionPolicy at v1 needs
Kubernetes 1.36 or later. The pinned acceptance node image is in
[`scripts/runtime.env`](../../scripts/runtime.env).

## Package and publication contract

`internal/publication` is plain Go, apart from converters to the API types.

**Descriptor.** Each package directory contains `descriptor.json`
(`compliance.erenius.io/v1alpha1`, kind `PackageDescriptor`). It records:

- the run reference (cluster ID, binding UID, run UID)
- the package kind: `Assessment` or `Diagnostic`
- the frozen scope and its SHA-256
- the binding configuration, enforcement, and mapping revisions, and, unless
  the content of the run was only the vendored bundle of the image (applied and
  desired), `revisions.content`:
  - `applied`: every bundle that a contribution assessed by the run was applied
    from (the bundle and bundle-digest annotations of its engine policies),
    sorted by manifest digest. Each entry has the bundle name and manifest
    digest (for the vendored bundle the sha256 of its `content/SHA256SUMS`,
    with `vendored: true`). It also states whether its content is packaged
    (`frozen`, with its package `path` `bundles/<hex digest>`). Packaged
    content is required for every applied bundle of an assessment package. For
    frozen OCI content, the entry has its version, content and archive digests,
    and source revision. It also has the source rule and trust revisions and the
    time of the verification that resolved it.
  - `desired`: the bundle that the profile of the binding selected when the run
    started. It is packaged only when nothing was applied (the bundle that the
    plan names).
  - `differences`: `DesiredNotApplied` for a desired bundle that no assessed
    contribution was applied from, and `AppliedNotDesired` for every applied
    bundle that is not the desired one. They are derived from `applied` and
    `desired`, and `Validate` rejects any other value.

  Vendored runs omit `revisions.content`, so their descriptors are unchanged
- the capture window
- evidence counts, and outcome counts kept separately
- the producer and its validation checks
- a sorted file inventory with roles, SHA-256 digests, and sizes

`Descriptor.Validate` and `VerifyDir` enforce these rules:

- A namespace scope contains exactly the namespace UID of its request. A
  binding scope carries no request.
- Paths are clean and relative, with no symlinks, special files, or
  uninventoried files.
- `Complete` requires every expected check to be attributable. `NoTargets` means
  zero expected checks. Missing, rejected, and unresolved checks stay in the
  denominator.
- Assessment packages contain OSCAL assessment results. Diagnostic packages
  declare a reason and the missing exports, and contain no OSCAL assessment
  documents.
- File roles are a closed set. The control coverage summary roles
  `coverage-summary` and `coverage-summary-text` are valid only for
  `coverage.json` and `coverage.txt`, in either package kind, and only
  together. A reader that does not know a role rejects the descriptor
  (fail closed). Verifiers that predate the coverage roles therefore refuse
  packages with coverage. Packages without coverage are unchanged.

**Scope projection.** The producer, not the publisher, projects evidence to the
frozen scope before export. A namespace package contains only safely
attributable content for its namespace. Extracts from mixed-scope reports keep
their source report UID and digest, the original result index, and a named
transformation. Content whose scope cannot be established is excluded and
counted as unresolved.

A source digest is provenance, not a download capability
for the original report. The publisher independently validates descriptor scope
and file inventory, and it never re-labels a binding package as a namespace
package.

**Publisher.** A backend implements:

| Method | Contract |
| --- | --- |
| `Stage` | Verify the directory against its descriptor and stage it durably. Identical bytes for the same run return the existing staging. Different bytes return `ErrConflict`. |
| `Recover` | Return the durable staging, or `ErrCaptureLost` if the bytes were lost before durable staging. The run then records `CaptureLost`. A newer assessment gets a new run identity. |
| `Publish` | Commit once. A retry after a lost response returns the original receipt, including its original retention and dates. |
| `Inspect` | Report `Status`. Only `Committed` is published output. |
| `Delete` | Remove owned objects after expiry, or return `ErrRetentionActive`. |

`RunRef.PublicationID()` is deterministic, so retries and new leaders converge
on one identity. `Receipt.ExpiresAt` must equal `PublishedAt` plus the retention
recorded at the first commit. `Status` holds only bounded references (at most
32 owned objects and 512-byte messages), and a Secret reference rather than
credentials. `ToAPI`/`FromAPI` convert it losslessly to
`AssessmentRun.status.publication`. A test keeps the two field sets identical.
Storage errors are publication state only, and they never change evidence or
outcomes.

## Fixtures

| Fixture | Scope | Kind | Evidence | Outcomes |
| --- | --- | --- | --- | --- |
| `namespace-complete` | Namespace `team-a` | Assessment | Complete 3/3 | pass, fail, accepted risk |
| `namespace-incomplete` | Namespace `team-b` | Assessment | Incomplete: 1 attributable, 1 missing, 1 rejected | pass |
| `binding-diagnostic` | Binding, 2 namespaces | Diagnostic (`ExportFailed`) | Incomplete: 2 unresolved | pass, fail |
| `binding-no-targets` | Binding | Assessment | NoTargets | none |

After you change fixture files, regenerate their descriptors with
`devbox run -- go test ./internal/publication -run TestFixturesRoundTrip -update`.

These static fixtures are contract fixtures. Their assessment results are
schema-valid OSCAL 1.1.3, but their `import-ap` is a `urn:` reference. They
therefore do not pass full package validation (reference closure).

For a complete package, call
`publicationtest.FullAssessmentPackage(root, dir, run)` from
`internal/publication/publicationtest`. It exports the saved prototype capture
(`testdata/capture.json`) through the export path of the prototype, with no
plugin or cluster, and writes a descriptor. The result passes
`assessment.ValidatePackage`:

- OSCAL schemas for the plan, results, and SSP
- policy provenance and content checksums
- reference closure through the plan, SSP, and NIST catalog

It is a complete Binding-scope package with failing outcomes. Every reference
chain ends at the pinned NIST catalog (about 10 MB). The package is therefore
generated on demand and not committed as a second copy. OSCAL UUIDs differ on
every call, so compare these packages by descriptor, not bytes.

## Binding assessment settings and the enforcement epoch

`ComplianceBinding.spec.assessment` configures continuous assessment:

| Setting | Default | Meaning |
| --- | --- | --- |
| `interval` | `24h` | Time between scheduled snapshots, measured from a persisted anchor. |
| `maxEvidenceAge` | `2h` | Oldest source evaluation accepted as current evidence at closure. |
| `collectionTimeout` | `5m` | Upper bound on how long a run waits for evidence. |
| `retention` | `2160h` | How long published packages are kept, fixed at publication (90 days). |

Values are positive Kubernetes/Go duration strings with the units `h`, `m`,
`s`, `ms`, `us` or `ns`, for example `90m`, `1h30m` or `8760h`. The API server
rejects days (`90d`), cron expressions, signs, zero, and values that overflow a
duration. Omitted settings default. An explicit `null` behaves like omission.
The API server prunes it and applies the default, so a null is never stored.

Short intervals do not make Kyverno re-evaluate unchanged resources faster.
With the hourly background scan of the starting chart, a `maxEvidenceAge` below
about an hour repeatedly yields stale evidence.

A change to `spec.assessment` is a reporting-only edit. It advances
`metadata.generation` and `status.observedGeneration`, but not
`spec.enforcementEpoch`. Engine policy names, specs, and the contribution
revisions that exceptions bind to stay the same, so enforcement and accepted
exceptions are unaffected. The controller may still update provenance
annotations on the engine policies.

The MutatingAdmissionPolicy in `config/admission/binding-enforcement-epoch.yaml`
maintains `spec.enforcementEpoch`:

| Write | Epoch |
| --- | --- |
| create | 1 |
| update without a change to `profileRef`, `namespaceSelector` or `mode` | unchanged (carried forward even when the request omits it, as server-side apply and GitOps tools do) |
| update that changes any of them, including a rollback to earlier values | previous + 1 |

The policy overwrites user-supplied values. A CRD transition rule independently
rejects an epoch that disappears, decreases, or does not follow these rules.
`targeting.BindingEpoch` feeds the epoch into `EnforcementRevision`. The epoch,
not the generation, identifies enforcement. An A→B→A change therefore gets a
new revision even if the controller missed the intermediate state.

**Migration.** Bindings created before the policy existed have no epoch.
`BindingEpoch` falls back to `metadata.generation`, which is the value that
computed their current revisions. On their next write, the policy
initializes the epoch from the old generation (+1 if enforcement changed).
Unchanged bindings therefore keep their engine policies, and a later rollback
cannot reuse an old revision.

**Prerequisite.** The policy needs MutatingAdmissionPolicy at
`admissionregistration.k8s.io/v1`, which requires Kubernetes 1.36 or later. The
pinned 1.36.1 kind node serves it and enables it by default. Install it
before the controller:

```sh
kubectl apply --server-side -f config/crd/bases -f config/admission
```

Without the policy:

- Updates to bindings that already have an epoch fail with
  `enforcementEpoch is maintained by admission`. They fail closed instead of
  silently rotating policies.
- Bindings created without it keep the generation fallback. Every edit,
  including reporting-only edits, rotates their policies, as before this
  change. The assessment controller will surface this as a run limitation when
  it is wired into the manager.

Verification: `scripts/targeting-live.sh` runs `TestLiveEnforcementEpoch` on a
disposable cluster with Kyverno. It checks these cases:

- migration
- creation
- a reporting-only server-side apply that omits the epoch
- a scan-only apply
- a forged epoch
- an A→B→A change while the manager is stopped
- the fail-closed behavior without the policy

### Scan authorization

`spec.assessment.scan` authorizes scans for fresh evidence through a
registered external provider
([design 4A-4I](../../openspec/changes/archive/2026-12-08-add-external-assessment-providers/design.md#4-optional-scans-and-distributed-ownership)).
An `AssessmentProvider` that lists `Scan` makes scans available. Only this
block authorizes one, within the targets of the binding.

> **Status.** The controller has no scan dispatch gate (owner decision
> 2026-12-08). An `Enabled` block alone authorizes a scan, and a controller
> with registered providers dispatches it. An omitted block or
> `mode: Disabled` authorizes no scan. No Konstapel release has scans yet.
> The [synthetic scan walkthrough](scan-walkthrough.md) shows a completed
> scan and a revocation with the example provider.

```yaml
spec:
  assessment:
    scan:
      mode: Enabled               # Enabled | Disabled; required, no default
      contract: example-scan/v1   # "<name>/v<version>"; a bare name is invalid
      targets:
        namespaceSelector: {}     # required; ANDed with the binding's targets
      triggers: [Scheduled]       # Scheduled | Manual | Request
      checks: [check-a, check-b]  # optional; omitted = every scan-capable check
      limits: {}                  # required when Enabled; {} takes the defaults
      acknowledgedUnconfirmedScan: # optional; administrative recovery only
        runUID: <status.assessment.scanReservation.runUID>
        operationID: <status.assessment.scanReservation.termination.operationID>
```

| Field | Default | Rule |
| --- | --- | --- |
| `mode` | none | `Enabled` or `Disabled`. An omitted block or `Disabled` authorizes no scan, so existing bindings never scan after an upgrade. |
| `contract` | none | `<name>/v<version>`: a lowercase provider name of at most 63 characters, as content names it in `compatibility.provider`, and a version of at least 1. Required when `Enabled`. |
| `targets.namespaceSelector` | none | Required whenever `targets` is set, and `targets` is required when `Enabled`. Standard label selector semantics, evaluated together with the binding's own selector, so the scan namespaces are always a subset of the binding's targets. `{}` selects every binding target and nothing else. Namespace selection never implies a cloud account or region. |
| `triggers` | `[Scheduled]` | 1 to 3 unique run trigger types. Manual (operator-created binding runs) and Request (`AssessmentRequest` runs) scan only when listed. |
| `checks` | omitted | 1 to 64 unique check names (the profile policy name grammar). Omitted means every scan-capable check of the binding's content for the contract. |
| `limits.timeout` | `2h` | Total budget of one scan operation, including every attempt and retry. Positive, at most `24h`. Separate from `collectionTimeout`. |
| `limits.minInterval` | `24h` | Minimum time between two scan starts of the binding, across runs, triggers and controller replicas. At least `1h`. |
| `limits.maxAttempts` | `3` | Provider attempts of one operation, 1 to 5. |
| `acknowledgedUnconfirmedScan` | omitted | `runUID` (1 to 128 characters) and `operationID` (an operation identity). It names one previous scan whose termination is `Unconfirmed`. See [unconfirmed termination](#unconfirmed-termination). |

`contract`, `targets` and `limits` are required when `mode` is `Enabled`. A
`Disabled` block may keep its settings for later. Durations use the same
grammar as the settings above. The API server reports each violation on its own
field, for example `spec.assessment.scan.contract: Required value: contract is
required when mode is Enabled`.

The block holds no execution configuration: no images, commands, arguments,
environment, credentials, role ARNs, service accounts, cloud accounts,
regions, provider parameters or free-form maps. Such a field is an unknown
field. Strict field validation rejects the request (`unknown field
"spec.assessment.scan.image"`). Strict field validation is the default of
`kubectl` and of every documented command. Under `Warn` or `Ignore`, the API
server prunes the field, so it is never stored or honored.

Provider
operational settings belong in the own deployment configuration of the
provider. Outcome-determining settings, such as a severity threshold, belong in
versioned content. `AssessmentRequest` has no scan field, and the
`AssessmentRun` spec has none. The API server rejects or prunes a submitted
`spec.scan` in the same way, so a namespace user can neither enable nor broaden
a scan.

Only `konstapel-compliance-admin` writes bindings, so only compliance
administrators set the block. These roles are denied create, update and patch:

- the assessment requester
- the provider administrator and viewer
- the assessment operator
- the exception editor
- the compliance viewer
- the built-in namespace `admin`, `edit` and `view` roles

A scan edit is reporting-only. It keeps `spec.enforcementEpoch`, the engine
policies and the revisions that accepted exceptions bind to.

The binding status has two controller-owned scan fields. The first is
`status.assessment.scanReservation`, the reservation that enforces
`minInterval` and keeps scans from overlapping. It has `runUID`, `runName`,
`reservedAt`, `deadline`, `termination` and `acknowledgedUnconfirmedScan`
([unconfirmed termination](#unconfirmed-termination)). The second is the
`ScanReady` condition.

`ScanReady` is `False` with `PreviousScanUnterminated` while it is not known
that the previous scan stopped. It is `False` with a reason when the controller
cannot honor an enabled authorization. The reason is `ContractMismatch`,
`ProviderUnavailable`, `ScanNotAvailable`, `UnknownCheck`, `NoTargets` or
`LimitExceeded`. `ScanReady` is `True`
(`Ready`) when the controller can honor the authorization without
contacting the provider. The freeze of each run also checks the check kinds
and bounds of the endpoint. `ScanReady` is absent while the block is missing or
`Disabled`.

Only the controller holds `compliancebindings/status` and
`assessmentruns/status` write access. The controller ignores status that
someone sends through the main resource.

#### Freeze and dispatch

When a run of a binding with a scan block freezes its content and inventory,
it writes `status.scan` in the same step. Its settings are written once (CRD
transition rules):

- `authorization` (`Authorized`, `NotAuthorized` with `ScanDisabled`,
  `TriggerNotAuthorized` or `NamespaceNotAuthorized`, or `Refused` with a
  `ScanReady` reason)
- `bindingGeneration`
- `trigger`
- `contract`
- the exact `registration` the pin resolved to (name, UID, revision, release
  digest, protocol revision)
- `checks`
- `limits`
- `scope` (namespace and workload counts and the SHA-256 of the input's
  subjects)
- `inputDigest`

The canonical
[scan input version 1](external-provider-protocol.md#scan-input-version-1)
is staged with the run. The effective scope has three parts. The first is the
targets of the binding that the scan selector selects on their live labels.
The second is only the namespace of the request for a request run. The third
is the listed workloads in them that the scan checks expect.

`NotAuthorized` and `Refused` scans add nothing to the evidence. The
run collects and assesses existing evidence exactly as without a block.
This is because a scan that is not performed never makes attributable, fresh
evidence incomplete (owner decision 2026-12-04). The package records what became of
the scan instead ([scan disposition](#scan-disposition)). A binding without
a block writes no `status.scan`.

A built-in (Kyverno) provider serves no scans. Its runs record `Refused`
(`ContractMismatch`, or `ScanNotAvailable` when the pin names the built-in
contract) or `NotAuthorized`. Its packages say the scan was not performed.

The controller dispatches an `Authorized` scan before collection. No
controller setting turns dispatch on or off. Before each `Start`, the
controller reads the binding and the registration again. These changes end
the scan `Revoked` with no `Start`:

- The block is disabled or removed, the contract pin changes, or the
  trigger is removed.
- A frozen namespace left the effective scope, or a frozen check is no
  longer authorized.
- The registration is gone, replaced, revised, disabled, without `Scan` or
  not Ready.

Expansion, selector rewrites
that keep every frozen namespace, limit and unrelated edits and deleted
namespaces do not revoke and never widen the frozen scope.

`minInterval` is measured between persisted reservations on the controller's
clock, the same way for every trigger (owner decision 2026-12-04). Before the
controller contacts the provider, it writes
`status.assessment.scanReservation` with a resourceVersion precondition, so
of two replicas only one reserves. It also records `status.scan.dispatch`
(`reservedAt`, `deadline = reservedAt + timeout`).

The controller does not refuse a run that is too early. Its scan stays
`Pending` with `status.scan.nextEligibleAt` and `ScanDispatched=Unknown`
(`MinIntervalNotElapsed`). The controller dispatches the scan then, within
the collection deadline of the run, which waiting never extends. If the
scan would become eligible only after that deadline, it is `NotPerformed`
(`MinIntervalNotElapsed`) and the run assesses existing evidence under the
normal freshness rules.

Missed scheduled times coalesce into one run, so a long outage never causes a
burst of scans. With `interval` and `minInterval` both `24h`, a scheduled run
that starts earlier after its due time than the run of the previous scan waits
the difference. Choose a `minInterval` below `interval` to avoid that.

`Start` carries these items:

- the one key of the run (run UID, registration UID and revision,
  `inputDigest`)
- the staged bytes
- the namespaces of the input as the scope
- the scan deadline

After a lost response or an unreachable provider, the controller sends `Start`
again with the same key, input and deadline. It stops at the scan deadline
(`TimedOut`). A refusal such as `OPERATION_CONFLICT` ends the scan `Failed`.
The controller records the operation ID in `status.scan.operation` when `Start`
returns (`Dispatched`). An operation above the frozen `maxAttempts` is a
protocol violation, and the controller cancels it. A successor without the
staged input never sends `Start` (`Lost`).

The reservation also records the scan deadline on the binding
(`scanReservation.deadline`). The deadline does not
prove that the scan stopped. The next scan of the binding starts after
`reservedAt + minInterval`, and only when the termination of the previous scan
is known ([unconfirmed termination](#unconfirmed-termination)). Thus two scans
of one binding never run at the same time.

#### Scan phases and deadlines

The owner decided phased deadlines on 2026-12-04
([design 4K](../../openspec/changes/archive/2026-12-08-add-external-assessment-providers/design.md#4k-phased-deadlines-polling-result-retrieval-and-cancellation)).
They reconcile the `5m` default `collectionTimeout` with the `2h` default
scan budget. A run with an `Authorized` scan has three phases:

| Phase | Starts | Ends at the latest |
| --- | --- | --- |
| Eligibility | the freeze (`window.started`) | `deadlines.eligibility`: start + `collectionTimeout` |
| Scan | the reservation (`dispatch.reservedAt`) | `dispatch.deadline`: `reservedAt` + `limits.timeout` |
| Collection | the end of the scan phase (`deadlines.scanEnded`) | `deadlines.collection`: `scanEnded` + `collectionTimeout` |

At the freeze, the run records `status.scan.deadlines`: the frozen
`collectionTimeout`, `eligibility` and `maximum` (start +
`collectionTimeout` + `limits.timeout` + `collectionTimeout`). It records
each later phase deadline one time, when the phase starts. No deadline is
after `maximum`. A later binding edit changes no deadline of a running run.

- **Eligibility.** The run waits for the minimum interval until the
  eligibility deadline. If the scan cannot become eligible before it, the
  scan is `NotPerformed`.
- **Scan.** Dispatch, `Start` retries, the execution of the provider, polling
  and result retrieval use one budget, the scan deadline. Retries,
  restarts and a new leader do not reset it. The controller sends `Get` at
  most every 15 seconds. When the operation reports `SUCCEEDED`, the
  controller reads the result through the durable transfer and verifies
  its size, digest and format. Only then is the scan `Retrieved`. A
  result that expired or does not verify ends the scan `Failed`
  (`ResultLost`). A result that the controller does not read by the deadline
  ends the scan `TimedOut`.
- **Collection.** The run gets one `collectionTimeout` window after the
  scan phase. A `Retrieved` result is the collection result of the run. The
  controller sends no `Collect`. Every other run sends `Collect` and
  assesses the existing evidence under the normal freshness rules. That
  evidence is never attributed to the scan.

A run that never reserved its scan keeps its original collection deadline,
start + `collectionTimeout`, and gets no second window. Reconciliation
delays never extend a deadline. A timeout ends its phase at its deadline,
not at the time the controller sees it. For example, a scan that times out
at 12:00 gets a collection deadline of 12:05, even if the controller sees
the timeout at 12:03. A collection window that ended while the controller
was away closes the run at once, with incomplete evidence.

A scan is complete only when its result is retrieved and captured in the
published package. The report of success from the provider alone does not
complete it. When the package is published, `status.scan.state` becomes
`Completed` and the controller acknowledges the result.

The `ScanCompleted` condition reports the operation. It is `Unknown`
(`Running`) while the operation runs, `True` (`ResultRetrieved`) after
retrieval, and `False` with the reason otherwise
(`ScanFailed`, `ScanCanceled`, `OperationUncertain`, `ResultLost`,
`ScanTimedOut`, `ScanRevoked`, `ScanLost`, `RunEnded`,
`ProtocolViolation`, or `DispatchUnavailable` from an earlier build).
`ScanCanceled` is described below.

**A scan narrower than the run.** The scope of the scan is the targets of the
binding that the scan selector selects, with the scan checks. The inventory of
the run has every target and every check. When the scan is narrower, its result
has no evidence for the other expectations.

The interim rule (owner decision 2026-12-04) is: the retrieved result is
the only capture of the run, and the inventory stays the denominator. The
result counts only for the expectations that the scan was authorized for. The
host withholds anything that the provider reports for another expectation:
evidence items, limitations, and supplements of workloads outside the
scan. Each one gets the diagnostic `OutsideScanScope`, and the package
keeps only the projection of the result by the host (so the result is not
acknowledged).

The other expectations stay missing, and the run is
incomplete. The run records the limitation `ScanScopeNarrower` in its
evidence message and in its package (a stale scope, and the disposition
reason). To get complete evidence, use
the selector `{}` and no `checks` list, or a separate binding. A later
change,
[add-narrow-scan-combined-evidence](../../openspec/changes/archive/2026-12-12-add-narrow-scan-combined-evidence/proposal.md),
collects existing evidence for these expectations when the controller flag
`--combined-scan-evidence` is on (see below). The flag is off by default.
Packages that combine both sources need a newer provider record, which 0.5.0
and earlier readers refuse.

**Combined packages.** Releases from 0.6.0 read combined packages. The
controller writes them only with `--combined-scan-evidence`, which is off
by default and is not a chart value. Without it, narrower scans keep the
interim rule above.

With the flag, a run whose retrieved scan is narrower than the run sends
`Collect` for the other expectations within the collection window of the scan.
It then publishes one combined package. The scan is `Completed` with the reason
`ResultAssessedWithExistingEvidence`. When that `Collect` stops or the window
ends first, the other expectations are missing and the run names
`ScanScopeNarrower`. Readers ship first, so a rollback to 0.6.0 still reads
these packages. The contract that they follow (owner decision 2026-12-08):

- **Partition.** The frozen inventory of the run is divided before collection.
  The partition of the scan is the expectations that the frozen scan input
  authorized, by target and by check. A workload can have scanned checks
  and other checks. The partition of the existing evidence is the rest. Each
  expectation has exactly one source, and the whole inventory stays the
  denominator.
- **No fallback.** An expectation in the partition of the scan uses the scan
  result only. When that evidence is missing, stale, rejected or not
  accepted, the expectation stays incomplete, also when fresh existing
  evidence for it exists. A revoked scan contributes nothing, and the run
  keeps the explicit `ScanRevoked` limitation.
- **No double count.** The result of each source is attributed against its own
  partition. The host withholds, whole, two kinds of item, each with a
  diagnostic. The first kind is an item for the expectations of the other
  source. The second kind is an item whose attributions cross both partitions.
  The diagnostic is `OutsideScanScope` in the scan result, `InsideScanScope` in
  the existing evidence, and `CrossesSourcePartition` for an item of both
  partitions. The provider protocol does not define how to split an
  item without changing its meaning, so the host never splits one. The
  affected expectations stay in the denominator. They are never out of
  scope.
- **Provenance.** `capture.json` retains the scan result and
  `existing-capture.json` the existing evidence. Provider record version 2
  records the partition, result identity, attribution diagnostics, evaluator
  answer and assessment of each source, and names the source of each result.
  A binding package records the operation identity of the scan. A namespace
  package and the existing evidence never record one. The record holds every
  input of both evaluations, so replay never reads live configuration. Each
  OSCAL subject names its source (`evidence-source`: `Scan` or `Existing`) with
  the result digest. In a binding package, it also names the operation identity
  of the scan.
- **Readers refuse ambiguity.** Storage validation and replay refuse these
  cases:
  - overlapping or incomplete partitions
  - a capture that retains anything its partition does not accept
  - a result assessed from the wrong source or twice
  - a stored evaluation that is not the combination
  - a second capture beside a version 1 record

  They never choose a source by order or freshness. The
  [protocol reference](external-provider-protocol.md#combined-packages-provider-record-version-2)
  lists the checks.
- **Older releases.** 0.5.0 and earlier refuse combined packages
  explicitly: their record reader reads version 1 only. They never read
  one as the scan result alone.

#### Revocation and cancellation

The controller checks the authorization again before each `Get` and each
result read. The causes that revoke a running scan are:

- The binding's scan is disabled or removed, its contract pin changes, its
  trigger is removed, or the binding is deleted.
- A frozen namespace leaves the scan's effective scope, or a frozen check
  is no longer authorized.
- The registration has `newRequests: Disabled`, no longer allows `Scan`, or
  is deleted or replaced.

A registration that is only not Ready, or at a new revision with the same
release, does not revoke a running scan. Selector rewrites that keep every
frozen namespace, expansion, limit changes and deleted namespaces do not
revoke.

On revocation, the controller stops `Get` and result reads at once and
records `ScanRevoked`. It never reads the result. It cancels the whole
operation, also when the provider is disabled. The run then collects
existing evidence, but the scan's coverage gets the `ScanRevoked`
limitation, so the run is incomplete.

A scan revoked before its reservation was not performed and gets no
limitation. A result retrieved before the revocation is kept. A run never
resumes a revoked operation: only a new run scans again.

A scan that ends while its operation can still run requests cancellation.
This includes a revocation, a timeout, a protocol violation, an uncertain
operation and a run that ends. The
controller sends `Cancel`, then `Get`, at most 5 times and at least 10
seconds apart. `status.scan.cancellation` records the result:

| `state` | Meaning |
| --- | --- |
| `Requested` | `Cancel` was sent or is retried. No terminal answer yet. |
| `Confirmed` | The provider reported `CANCELED`, `FAILED` or `SUCCEEDED` (`operationState`). A late success is never read or acknowledged. |
| `Unconfirmed` | `reason`: `AttemptsExhausted`, `Uncertain`, `NotFound`, `Unreachable` (for example, the registration is gone), or `NoOperation` (no operation identity was recorded). |

The `ScanCanceled` condition is `True` only when the provider confirmed
the cancellation. The controller never reports a scan as stopped without
that confirmation. The run does not wait for cancellation. Cancellation
continues after the run closes and changes only run status, never the
published package. A run that is deleted during its scan sends one
`Cancel` before its finalizer is removed.

Revocation is asynchronous. It cannot undo source access or scanning that
the provider did before it stopped.

#### Run failures and the operation

A run and its scan operation have two separate lifecycles. A failure of the
run does not stop the operation at the provider.

**The assessment.** A run can fail during its scan phase. For example, a
new leader on another pod has no staging of the old leader, so the run ends
`Failed` with `CaptureLost`. The run publishes no package and acknowledges
no result. A later run assesses the current state.

**The operation.** The operation can still run at the provider after the
run failed. Thus the run keeps `status.scan.operation`,
`status.scan.dispatch` and its reservation on the binding. The scan ends
`Lost` (`RunEnded`), and the controller requests cancellation. It sends
`Cancel` and `Get` within the [budgets](#polling-and-cancellation-budgets),
also after the run closed. The binding records the
[termination](#unconfirmed-termination) when the cancellation ends:

- `Confirmed`: the next scan of the binding can start after `minInterval`.
- `Unconfirmed`: the binding starts no further scan until a compliance
  administrator acknowledges that run and operation.

While the cancellation is in progress, the next run of the binding waits
and sends no `Start`. Thus no replacement scan overlaps the operation.

The controller keeps the finalizer of a failed run until the binding
records the termination. If you delete the run during its cancellation, the
cancellation stops. The binding then records the termination as
`Unconfirmed` (`RunDeleted`), with the operation identity.

#### Polling and cancellation budgets

| Budget | Value | Bound |
| --- | --- | --- |
| `Get` while the operation runs | at most one every 15 seconds | the scan deadline (`dispatch.deadline`) |
| `Cancel`, then `Get`, of one cancellation | at most 5 exchanges, at least 10 seconds apart | none: it continues after the run closes |
| One `Start`, `Get` or `Cancel` call | at most 30 seconds | the scan deadline for `Start` and polling |

The budgets are in run status, so a controller restart or a new leader
does not reset them. The scan deadline and the phase deadlines are written
one time. The controller records each cancellation exchange
(`cancellation.attempts`, `lastAttemptAt`) before it sends it. A successor
sends the next exchange 10 seconds after the recorded one at the earliest,
and it never sends a sixth.

Polling has no counter. A successor polls at once, then every 15 seconds,
until the persisted scan deadline. Polling and result reads never extend
the scan deadline. Cancellation never keeps a run open and never moves its
collection deadline.

#### Unconfirmed termination

The owner decided on 2026-12-05 that the deadline of a scan does not prove
that it stopped. The protocol does not make a provider stop its work at the
deadline that `Start` carries. A cancellation can also stay `Unconfirmed`.
Thus a later scan of the binding starts only when the previous scan's
termination is `Confirmed`:

- The run never sent `Start`.
- The provider reported the operation `SUCCEEDED`, `FAILED` or `CANCELED`
  while the run followed it.
- The cancellation of the run is `Confirmed`.

The run that holds the reservation records the result one time in
`status.assessment.scanReservation.termination`. It has `state`
(`Confirmed` or `Unconfirmed`), `reason`, `operationID` (when the run
recorded one) and `observedAt`. An `Unconfirmed` termination keeps the
reason of the cancellation (`AttemptsExhausted`, `Uncertain`, `NotFound`,
`Unreachable` or `NoOperation`). The reason can also be `NotFollowed` (a
run of a controller that did not poll) or `RunDeleted` (the run was deleted
first). A refused `Start` is `Unconfirmed` (`NoOperation`). An earlier
`Start` without an answer can have created an operation that the run cannot
name.

While the previous scan or its cancellation is in progress, a new run waits.
Its scan is `Pending` with `ScanDispatched=Unknown`
(`PreviousScanUnterminated`), until its eligibility deadline at the latest.
When the termination is `Unconfirmed`, the scan of the new run is
`NotPerformed` (`PreviousScanUnterminated`) at once. The run assesses
existing evidence under the normal freshness rules. The binding reports
`ScanReady=False` (`PreviousScanUnterminated`). The record is on the
binding, so the block stays after controller restarts and on every replica.

**Recovery.** Only a compliance administrator can release the block. Before
you do, make sure at the provider that the operation stopped, or accept the
risk of two scans at the same time. Then name the scan in the binding:

```sh
kubectl get compliancebinding <binding> -o jsonpath='{.status.assessment.scanReservation}'
kubectl patch compliancebinding <binding> --type merge -p \
  '{"spec":{"assessment":{"scan":{"acknowledgedUnconfirmedScan":{"runUID":"<runUID>","operationID":"<operationID>"}}}}}'
```

Copy `runUID` and `termination.operationID` exactly. Omit `operationID`
when the termination has none. An acknowledgement that names another run or
another operation releases nothing.

The acknowledgement does not confirm that the scan stopped: the old run
keeps its `Unconfirmed` cancellation. It does not bypass `minInterval`. The
next reservation records the acknowledgement that it used, with the binding
generation, in `scanReservation.acknowledgedUnconfirmedScan` and in the
run's `status.scan.dispatch.acknowledgedUnconfirmedScan`. The Kubernetes
audit log records who changed the binding.

The acknowledgement releases only the named scan. If a later scan is also
`Unconfirmed`, the binding blocks again until an acknowledgement names that
scan. Requesters, provider administrators and namespace roles cannot write
bindings, so they cannot release a block.

#### Scan disposition

The run's package records, informationally, what became of its scan, as the
`scan` member of `summary.json`
([package export](#package-export), `publication.ScanDisposition`):

```json
"scan": {
  "version": "konstapel.io/scan-disposition/v1",
  "disposition": "NotPerformed",
  "authorization": "Authorized",
  "reason": "MinIntervalNotElapsed"
}
```

| `disposition` | Meaning |
| --- | --- |
| `NotPerformed` | No `Start` was sent. `reason` is the `NotAuthorized` or `Refused` reason, or why an authorized scan was not dispatched: `MinIntervalNotElapsed`, `PreviousScanUnterminated` (the previous scan of the binding is not known to have stopped), `ScanRevoked`, `ScanLost`, `StartFailed` (the provider refused it) or `RunEnded`. Packages of earlier builds can also have `DispatchUnavailable`. |
| `Requested` | `Start` was, or may have been, sent and no operation was confirmed (`ScanTimedOut`, `ScanLost`, `ScanRevoked` after the reservation, `ProtocolViolation` without a usable identity). The provider may hold an operation the run does not track. |
| `Started` | The provider confirmed an operation, but its result is not the package's capture. `reason` says why the scan ended: `ScanFailed`, `ScanCanceled`, `OperationUncertain`, `ResultLost`, `ScanTimedOut`, `ScanRevoked`, `ScanLost`, `RunEnded` or `ProtocolViolation`. Packages of earlier builds can also have `DispatchUnavailable`. The assessment uses existing evidence. |
| `Completed` | The scan's result was retrieved and is the package's capture, assessed in it. `reason` is `ResultAssessed`, `ResultAssessedWithExistingEvidence` (combined package, flag `--combined-scan-evidence` on), or `ScanScopeNarrower` when the scan covered only part of the run's expectations and no existing evidence covers the rest. |

`reservedAt` and `deadline` record the reservation taken before the first
`Start`, and `operationID` the operation of the provider, when they exist. A
namespace package never carries `operationID`. It is a provider-supplied
identifier, which namespace users do not otherwise see.

The disposition has
stable codes and times only, no free text. It is frozen with the closure,
so a re-export after a crash writes the same bytes. The package does not
record the cancellation state, because it can change after the package is
frozen. Run status records it.

The disposition never changes evidence completeness, outcomes or the
package kind, which follow the assessment contract alone. Missing or stale
evidence stays in the evidence summary beside it. Built-in (Kyverno) and
registered provider packages use the same semantics. A binding without a
scan block writes no `scan` member, as every earlier package.

Readers before writers: no release before this one parses `summary.json`.
The inventory and checksums of the descriptor cover it. The member does not
change the descriptor, capture, evaluation, OSCAL, verification or replay, so
earlier readers read these packages with the same meaning. The `ValidatePackage`
of the storage backend reads the member. It refuses these cases (fail closed):

- an unknown version
- an unknown member or disposition
- a reservation or operation where none can exist
- an operation identity in a namespace package

A package without the member has none.

If you downgrade the CRD to a release without the block, the CRD prunes the
block from responses. The API server keeps it in etcd until the binding is
rewritten, so it can reappear after a later upgrade. A controller without scan
support ignores it and collects existing evidence only.

Verification:

- `TestScanAuthorizationDefaults`,
  `TestScanAuthorizationRejectsInvalidBlocks`,
  `TestScanAuthorizationHoldsNoExecutionConfiguration`,
  `TestRequestsAndRunsCannotCarryScans`, `TestScanEditsKeepTheEnforcementEpoch`,
  `TestOnlyComplianceAdministratorsAuthorizeScans` and
  `TestRunScanStatusIsWrittenOnce` (`api/v1alpha1`, against the generated CRDs,
  the shipped epoch policy and roles).
- `TestLiveBindingScanAPI` (acceptance group `admission`) runs against a real
  API server, with real requests and SubjectAccessReviews.
- Freeze and dispatch: the `TestScan*`,
  `TestFrozenScanIgnoresLaterWideningAndUnrelatedEdits`,
  `TestRequestRunScanScope`, `TestConcurrentReplicasDispatchOneScan`,
  `TestBuiltInRunsRefuseScans` and `TestBindingScanReady` tests of
  `internal/controller` (`assessment_scan_test.go`), with
  `TestScanNeedsTheBindingsAuthorization`,
  `TestScanRecordsOfEarlierGateOffBuilds` and
  `TestScanDispositionOfEachRunScan` for binding-only authorization, the
  records of earlier builds and the package disposition.
- `TestScanDispositionValidation`, `TestParseScanDisposition` and
  `TestScanDispositionAbsentFromEarlierPackages` (`internal/publication`).
- `TestScanDispositionReadersBeforeWriters` (`internal/collector`, storage
  validation and replay of the same capture with and without the member).
- Scan phases and cancellation (task 4.3): `TestScanPhaseBoundaries`,
  `TestScanCollectionDeadlineIsCapped`, `TestScanDelayedReconciliation`,
  `TestScanControllerRestart`, `TestScanResultRetrieval`,
  `TestScanProviderOutcomes`, `TestScanRevocationCancelsTheRunningOperation`,
  `TestScanCancellationStates`,
  `TestScanNarrowerThanTheRunIsAnExplicitLimitation`,
  `TestScanNoDispatchKeepsTheOriginalDeadline`,
  `TestLongScanRunsNeitherOverlapNorBurst` and
  `TestScanRunEndsWhileTheOperationRuns` (`internal/controller`,
  `assessment_scan_phase_test.go`), `TestRunScanDeadlinesAndCancellation`
  (`api/v1alpha1`),
  `TestUnconfirmedScanTerminationBlocksTheBinding`,
  `TestConfirmedScanTerminationReleasesTheBinding`,
  `TestScanWaitsForTheCancellationInProgress`,
  `TestRefusedStartLeavesTerminationUnconfirmed`,
  `TestDeletedReservingRunsLeaveTheirTermination`,
  `TestScanTerminationRecordRaceBetweenReplicas`,
  `TestRunScanTerminationOfEachStatus`,
  `TestBindingScanReadyReportsAnUnconfirmedPreviousScan`,
  `TestScanBudgetsSurviveRestarts` and
  `TestLeaderLossKeepsTheOperationAndBlocksOverlap` (`internal/controller`,
  `assessment_scan_termination_test.go`),
  `TestScanReservationRecordsTerminationOnce` (`api/v1alpha1`), and
  `TestRetrieveScanResult*`,
  `TestScanCollectionAttributesAgainstTheInventory` and `TestRevokesScan`
  (`internal/provider/external`).
- Live: `TestLiveReferenceProviderScans` (acceptance group `providers`) and
  `TestLiveHelmExternalProviders` (acceptance group `external-providers`).

## Scheduling and run execution

**Prerequisite.** Scheduling runs only when you configure an evidence
publisher, a staging directory, and a content root through
`controller.ConfigureAssessments`. `add-s3-evidence-publishing` supplies the
production publisher. Until you configure one, the
`status.assessment.current.limitations` of every binding says
`scheduled snapshots are disabled: no evidence publisher is configured`, and no
runs are created. Current evidence status (above) works without a publisher.

**Planning.** On every reconcile, the assessment controller runs
`schedule.Plan` for the binding. It persists the result in
`status.assessment.schedule` and `latestRun`, applied together with `current`:

- The first plan starts an initial scheduled run. Later runs are due at
  `anchor + k × interval`. If you change the interval, the controller
  re-anchors at the last scheduled time.
- Runs are created only from the current version of the binding, read again
  without the cache. A plan from a stale cached binding conflicts and replans,
  so a scheduled run (named from its due time) is never created twice.
- Missed due times coalesce into one run at the latest due time. The skipped
  times are recorded in `gaps` and `missedTotal` and never claimed as
  assessed.
- `schedule.outstandingSince` is the earliest scheduled time, including missed
  times, that no scheduled run has yet met. A scheduled run meets it when it
  closes with an assessment export, complete or incomplete, even if
  publication fails afterwards. It clears every earlier obligation that it
  caught up on. Diagnostic exports, lost captures, deleted runs, manual runs and
  namespace requests do not meet it, and an interval edit keeps it. The field
  only records obligations: no scheduling decision reads it. It is absent when
  nothing is outstanding.
- `oldestEvaluation`, on `current` and on run and request summaries,
  is the source evaluation time of the oldest attributable observation. It is
  never a collection or report-update time. `current.nextExpiry` is that time
  plus the evidence-age limit used at evaluation. A closed run records it at
  closure and keeps it after publication. The frozen package descriptor does
  not carry it. It is absent without attributable evidence and on summaries
  recorded by earlier controllers.
- `current.coverage` names the newest committed full-binding run and copies
  the `coverage` of its summary, with a `state` of `Current`, `ScopeChanged`,
  `Expired` or `NoReport`. The controller judges it on every reconcile
  against the current namespaces and profile selection of the binding and the
  `validUntil` of the summary. It requeues the binding at `validUntil`, like
  `nextExpiry`. It never changes the run, its package, or the evidence and
  outcomes of `current`
  ([inspecting coverage](../control-coverage.md#inspecting-coverage)).
- `current.basis` identifies current evidence that comes from the last
  full-binding run of a reporting-only binding. Refer to
  [last-assessment basis](#last-assessment-basis).
- Each binding has at most one active run (`schedule.activeRun`). When the slot
  frees, an overdue scheduled run starts before queued platform manual runs,
  which wait as `Pending` in creation order. Manual runs never move the
  schedule.
- Scheduled runs are named `<binding>-s-<hash(binding UID, scheduled time)>`.
  A retry or a new leader finds the existing run instead of creating a
  duplicate snapshot.
- The first anchor is the planning clock. Assume that the status write of the
  first plan is lost after its run was created (another writer changed the
  binding). In this case, the next plan reads the runs of the binding without
  the cache. It adopts the earliest unfinished scheduled run of the same
  binding UID as the anchor and active run, however much later it replans. It
  never creates a second first run. Bindings hit by the earlier behavior already have
  a persisted anchor, so adoption does not apply to them. A `Pending`
  scheduled run that is not `status.assessment.schedule.activeRun` is that
  orphan. It is safe to delete, because the run controller releases the
  finalizer of a run deleted before `Publishing`.

**Execution.** The run controller (bounded concurrency, default 4) executes
only the run its binding's schedule admitted:

| Phase | What happens |
| --- | --- |
| `Pending` | Not yet admitted, or admitted with nothing frozen yet. Starting waits while a current engine policy of the binding is not delivered (or not yet seen by the controller's cache) and nothing of that policy is applied in its namespace. This happens right after a binding is created or a policy is added. An update whose previous revision is still applied does not wait: the applied revision is assessed. The wait ends once they are delivered, or at the binding's `collectionTimeout` after the run's creation (or scheduled time, if later). After that bound the run freezes what is delivered and records the rest as stale scope (`EngineNotDelivered`), so a policy that never arrives still produces an honest incomplete snapshot. |
| `Collecting` | Scope frozen into `<staging>/<run UID>/capture.json`. Each poll records workload, namespace, and configuration changes against the frozen scope and attaches the current reports. Collection closes at `collectionTimeout`, or earlier once evidence is `Complete`. |
| `Publishing` | The capture is evaluated and exported (Assessment or Diagnostic package). The summary, descriptor digest, and `EvidenceComplete` condition are recorded, then the frozen package is staged and published with the binding's retention. Failures retry until `PublishTimeout` after closure. |
| `Completed` | `status.publication` holds the commit receipt. Staging is removed. |
| `Failed` | An explicit condition reason, then the slot is released. Recorded evidence is kept. |

Failure reasons:

- `PublicationFailed`: the publisher was still failing at the timeout.
- `CaptureLost`: the staged capture or package disappeared, for example after
  a restart without durable staging. The run is never reconstructed from the
  changed cluster, and a later run assesses current state.
- `BindingNotFound`: the binding is missing or was replaced. A run that did not
  start when the deletion of its binding starts also fails with this reason.
- `NamespaceNotInScope`: the binding no longer selects the request's
  namespace when the run starts, or the namespace was recreated.
- `RequestNotFound`: the request was deleted or recreated before the run
  started.
- `DestinationUnavailable`: the evidence destination of the binding was not
  available when the run started. For example, it did not exist, it was
  replaced, it was retiring or it was not ready. The run made no storage
  writes.

**Recovery and frozen snapshots.** A run's staging directory holds:

- `capture.json`: the frozen scope plus the observations so far
- `closed.json`: written at closure, before export. It holds the closed
  capture and its evaluation. It also holds the evaluation inputs that were
  given to that evaluation (the binding's effective `maxEvidenceAge` and the continuity
  boundaries at closure). A retried export uses these, never the binding,
  the continuity tracker or the clock again.
- `package/`: the exported package.

Recovery follows from these:

- **Restart during collection.** The run resumes the same frozen capture:
  window, scope, and expected inventory are unchanged. Each capture records the
  controller instance observing it. A different instance (restart or leader
  change) records a `WatchDiscontinuity`, so evaluations from before the gap no
  longer count as current evidence.
- **Crash after closure.** If export or the status update did not complete, the
  retry exports the same `closed.json` snapshot, with the same closing time and
  evaluation. It never collects newer observations under the run's identity.
- **After the descriptor digest is recorded.** Publication uses only package
  bytes with that digest. A changed staged package fails the run as
  `CaptureLost`. If the local package is gone, the publisher's durable staging
  is recovered (`Publisher.Recover`). If that is gone too, the run fails as
  `CaptureLost`, with export state `CaptureLost`.
- **Lost responses.** Stage and publish are idempotent per run, so a lost
  response converges on the original commit receipt.

`AssessmentRuntime.StagingDir` must be on a persistent volume for runs to
survive a controller restart. On ephemeral storage, a restart turns in-flight
runs into explicit `CaptureLost` failures, and a later run assesses current
state.

**Team requests.** A team creates an `AssessmentRequest` in its namespace:

1. The controller resolves the binding UID and namespace UID into the
   request's status. If the binding's selector does not match the namespace,
   the request becomes `Rejected` with reason `NamespaceNotInScope`, and no
   broader run is substituted.
2. In-scope requests queue behind the binding's single slot, in creation
   order, after any overdue scheduled run. Each binding queues at most
   `AssessmentRuntime.MaxQueue` (default 100) pending requests. Newer ones are
   `Rejected` with reason `QueueFull`. Bound each team with a ResourceQuota on
   `count/assessmentrequests.compliance.erenius.io` in its namespace.
3. An admitted request gets a namespace run named
   `<binding>-r-<hash(binding UID, request UID)>`, and the request becomes
   `Running` with a reference to it. When the run starts, it checks again that
   the request and namespace UIDs are unchanged. It also checks that the
   binding still selects the namespace. The run projects its capture to the
   namespace at freeze and on every poll. It exports the package with
   namespace scope.
4. When the run ends, the request becomes `Completed`, `Failed`, or
   `Rejected`. Its status is sanitized. It holds evidence and outcome counts,
   the run reference, and `artifactRef` (the opaque publication ID). Condition
   messages are fixed, team-safe texts. Operator detail such as storage
   errors stays on the platform-scoped run.

A request whose run fails with `DestinationUnavailable` gets the same
reason and the fixed message `the evidence destination is unavailable`. The
message does not name the destination, because the requester role cannot
read destinations or bindings. It does not show an endpoint, a credential or
a storage error. The request keeps its run reference.

Deleting a request does not cancel a run that started. The controller retains
its publication record. A recreated request or namespace is never adopted.
Requests never change the binding's schedule, settings, or enforcement.

### Last-assessment basis

Status of implementation: implemented. The controller writes `basis` for
reporting-only bindings. It derives the state again at each trigger and at each
periodic recheck.

The current status of a binding whose content selects a reporting-only
provider comes from the last concluded full-binding run of that binding. It is
not continuously observed. The optional `status.assessment.current.basis`
identifies this source. When `basis` is absent, the current status comes from
continuous observation, as on the Kyverno path.

| Field | Value |
| --- | --- |
| `source` | `LastAssessment`, the only value |
| `state` | The basis state (next table) |
| `run` | The name and UID of the basis run. Absent for `NoAssessment` |
| `closed` | The closure time of the basis run. Absent when the run did not close |
| `changedAt` | The time of the first observed change of the inputs for the basis run |
| `reason` | Why the state is not `Usable`, at most 256 characters |
| `watermark` | The ordering key of the newest concluded full-binding run that the controller observed |
| `earliestExpiry` | The earliest evidence expiry for the watermark run |
| `continuityLost` | The most recent time window in which the controller could not read the present inputs of the binding. It has `since` and, after the window, `restored` |

The `closed` time is historical data about the basis run. It does not show
that the evidence is fresh. Only `oldestEvaluation`, `nextExpiry` and
`earliestExpiry` show the age of the evidence.

| State | Meaning |
| --- | --- |
| `Usable` | The inputs of the basis run apply, the controller observed them without a gap, and the evidence is not too old |
| `Expired` | The evidence-age limit passed for the oldest recorded source evaluation time |
| `Changed` | The controller observed inputs that are different from the frozen inputs of the basis run |
| `Unusable` | The basis run closed as a diagnostic or a lost capture, has no summary, or failed without a closure |
| `Unknown` | The controller cannot establish applicability |
| `NoAssessment` | No full-binding run concluded, and no watermark exists |

`Usable` is a state of the basis. It does not show that the evidence is
complete. Read `current.evidence.completeness` for that.

A `Usable` basis without attributable evidence has no pass, no fail and no
expiry. Its zero counts are not a clean result, and `current.limitations`
states this. Trivy evidence of payload version 1 is an example. Each
observation is `unresolved`, and the package of the run gives the reasons.

The controller derives the state again from these triggers:

- A change of the binding, its profile, its namespaces or its runs.
- A change of an `AssessmentProvider` registration. The controller watches
  registrations only when you enable registered external providers.
- A change of a bundle revision that a profile selects.
- A change of the Pods in a namespace of the binding. The controller watches
  Pods only when an installed in-tree provider declares the Containers shape.
- The periodic recheck.

The periodic recheck runs for each reporting-only binding. Its delay is between
4 minutes 30 seconds and 5 minutes. The delay depends on the binding UID, so
bindings do not recheck at the same time. The recheck reads cached objects. It
does not call a provider and does not start a run.

A missed event is therefore visible in the state after at most five minutes.
An expiry earlier than the recheck sets the delay to the expiry time.

A state other than `Usable` makes the counts of `current.evidence` and
`current.outcomes` unavailable. The API requires these fields, so they contain
zero values. A zero value is then not a known zero. Read `basis.state` before
you use the counts.

The controller uses a basis run only if the same controller process started
that run. After a restart or a change of the leader, the state is `Unknown`.
Equal inputs do not show that the inputs did not change while no controller
observed them. The state stays `Unknown` until a run that the new process
starts closes.

A restart, a rollout or a change of the leader can make many reporting-only
bindings `Unknown` at the same time. The historical results stay visible. The
`latest_closed` view and the run records do not change.

Edits of a binding or its profile have a similar operating effect. The basis
uses the strict revision of each check:

- An edit of labels or annotations only does not change the state.
- A spec edit that changes the expected revision of a check gives `Changed`.
  This also applies when the edit has the same meaning. Examples are a new
  order of `spec.policies`, or `parameters: {}` for a policy without
  parameters.
- An edit back to the earlier values does not make the old basis usable again.
  Each spec edit gives a new revision.
- Only a new run whose evidence has the expected revision makes the state
  `Usable` again. The other rules also apply to that run.

The controller never shows unavailable current counts as healthy zeroes. Each
consumer marks them in its own way:

- The API gives the state in `basis.state`. The counts are not available.
- Prometheus gives `konstapel_binding_assessment_status{view="current"}` the
  value `unknown`. It omits the series with the counts.
- The policy preview marks the current view as unavailable.

The recovery time has two parts. The first part is the wait for the next
eligible run, which follows the schedule of the binding. The second part is
the execution time of that run. The recovery is longer if that run fails. A
failed run or a diagnostic run gives `Unusable`, not `Usable`.

A platform operator can request an earlier run. The operator creates an
`AssessmentRun` with `spec.scope` `Binding` and a `spec.trigger` that is absent
or `Manual`. The run waits for the active run of the binding. It then follows
the same rules as a scheduled run. It does not move the schedule.

If a run that the new process starts concludes with a usable result, the state
is `Usable` again. An `AssessmentRequest` does not do this, because it is a
namespace run.

The controller also loses continuity when it cannot read the present inputs
of a binding. For example, the registration of the provider does not resolve,
or the content of the binding cannot be read. The controller then records
`continuityLost.since`. When it can read the inputs again, it records
`continuityLost.restored`. The record stays in the status, also for later basis
runs. A newer time window replaces it.

A basis run is `Usable` only if its collection started in a later second than
`continuityLost.restored`. A run that started before or during the time window
stays `Unknown`. This rule also applies when the inputs return to the frozen
values, when the digests are equal again, and after a restart.

The API records times to the second. Thus a run that started in the same
second as the restoration also stays `Unknown`. The usual rules for
completeness, expiry and applicability also apply to the new run. The
historical results stay visible.

A future mechanism for continuity must prove that the inputs did not change.
It must not only keep the previous status.

But the durable records and the present inputs can show a change or an expiry
without continuous observation. Then the state is `Changed` or `Expired`, also
after a restart. An observed change stays `Changed` when the inputs return to
the frozen values.

The expiry is the oldest recorded source evaluation time plus the smaller of
the `maxEvidenceAge` that the run recorded and the present `maxEvidenceAge` of
the binding. The controller keeps the earliest expiry for the basis run in
`earliestExpiry`. A shorter `maxEvidenceAge` moves the expiry earlier
immediately. A longer `maxEvidenceAge`, the publication of the package, a
status write or a reconciliation does not move it later. A new basis run has
its own expiry. A basis run without attributable evidence has no expiry, and
its counts include no pass and no fail.

The counts are current only when the summary of the basis run proves the
source evaluation times. The state is `Unknown` in these conditions:

- The summary has attributable evidence without `oldestEvaluation`.
- The summary has `oldestEvaluation` without attributable evidence.
- The `oldestEvaluation` of the summary is after the closure.
- The outcome counts are not equal to the attributable evidence.
- The run recorded no valid `maxEvidenceAge`.

A Trivy `processedAt` time is not a source
evaluation time. Trivy evidence with only that time is not attributable, so it
gives no pass and no fail.

After an upgrade, the runs that closed before the upgrade have no
`applicability`. The basis state of a reporting-only binding is then `Unknown`
until a new run supplies usable evidence. A closure alone does not make the
state `Usable`. If you go back to an earlier controller, it does not write
`basis` and drops it at its next status write. The `applicability` of a run
stays on the run, and earlier controllers ignore it.

## Collector evidence rules

`internal/collector` implements the controller's capture path (prototype v1
captures stay in `internal/assessment`).

- **Expected inventory.** `FreezeScope` builds the frozen inventory when a run
  starts. It uses three inputs: `targeting.ExpectedEvidence` subjects, one check
  per CEL sub-validation of each rendered engine policy, and the listed
  workloads. Reports are never an input, so a missing report stays missing.
  Overlapping bindings remain separate contributions. An observation's
  identity covers:
  - cluster
  - namespace UID
  - workload UID and state digest (spec, labels, annotations)
  - check
  - binding and revision
  - source and mapping digests
- **Scope changes.** The `Tracker` records changes during collection without
  changing the frozen scope:
  - workloads updated, removed, replaced, or added
  - namespaces joined, left, or recreated
  - revision changes and stale scope
  - watch discontinuities
- **Attributable evidence.** `CaptureV2.Evaluate` counts an expected
  observation as attributable only if a report result meets all of these:
  - it names the engine policy of the observation (whose name binds the
    binding, policy, and revision) and the workload UID. It also names either
    the sub-validation index of the observation or no index at all. Kyverno reports a policy whose
    validations all pass as one `pass` without `cel.validationIndex`. That
    result attests every validation of the policy for that workload. An
    unindexed result with another outcome cannot name its validation, so it
    counts only for a single-validation policy. When a validation fails,
    Kyverno reports only that indexed failure. The policy's other validations
    on that workload get no result and stay Missing. They are never assumed to
    pass (see `testdata/assessments/kyverno-1.19.2-background`).
  - it has a valid source evaluation time, no later than closure
  - it was evaluated strictly after the workload's continuity boundary and
    after the last watch discontinuity
  - it is at most `maxEvidenceAge` old at closure
  - its subject is unchanged during collection
  - it does not conflict with another result evaluated at the same time

  A result timestamp alone never proves which state was evaluated, and
  relisting after a restart does not create history.
- **Completeness.** Each observation is `Attributable`, `Missing` (no
  matching result), `Rejected` (results exist but none qualifies, with
  reasons), or `Unresolved` (scope changed or results conflict). Evidence
  completeness is:
  - `Complete`: every expected observation is attributable and no binding or
    policy scope is stale
  - `NoTargets`: nothing is expected and nothing is stale
  - `Incomplete`: everything else

  A stale scope (`staleScopes`) always makes evidence `Incomplete`. Outcome
  counts are reported separately and never aggregate into a pass.
  `NextExpiry` gives the time current status must be re-evaluated, without
  waiting for an event.

Engine-provided state correlation remains unsupported for the tested Kyverno
contract. The [engine-correlation findings](#capture-revisions-correlation-and-engine-limits)
below explain why the conservative continuity boundary is required.

**Engine policy verification.** Every capture records its subjects'
contributions and the engine policies observed at freeze (name, labels,
annotations, spec). `collector.VerifyEnginePolicies` re-renders each policy
with targeting's `Render`, from the contribution and the source manifest
named by the subject's source digest. It then requires:

- the same name, which binds binding, policy, and revision
- an identical spec
- the rendered labels and annotations
- checks enumerated from that spec

This is the comparison delivery uses to decide a policy is current.

- At runtime, a live engine policy that differs from the render of the
  verified content (drift, for example a hand edit) yields no evidence. It
  counts as stale scope `EnginePolicyDrift` until delivery repairs it.
- **Applied contributions.** Subjects are the desired contributions whose
  engine policies are delivered and verify. They also include every other
  engine policy of the binding that is still applied. This covers a previous
  revision that enforces while an update rolls out, or after a failed update or
  revocation.
  `targeting.AppliedEvidence` reads the contribution of such a policy from its
  labels, annotations and namespace selector. The binding generation and the
  exception settings are not recorded on engine policies and stay empty. The
  subjects of such a policy are the namespaces that its own selector matches
  now.

  The collector verifies it like any other policy against the content of the
  bundle that it names. A policy that does not verify, or does not identify its
  contribution, is `EnginePolicyDrift`. When that bundle does not resolve under
  current trust, its subjects stay unverified with a limitation. A run cannot
  freeze the bundle, so its package is a `ContentUnavailable` diagnostic.

  The existing attribution rules are unchanged. Any stale scope of the binding
  observed during collection (for example a desired policy not yet delivered)
  still records a configuration change. Its observations are therefore
  `Unresolved` rather than attributed.
- In packages, `collector.VerifyPackage` rebuilds the sources from the
  packaged `content/`: `content/SHA256SUMS` must hash to every contribution's
  pinned bundle digest, and every listed file must match its sum. Export runs
  it before accepting an assessment package, and a failure becomes a
  `Diagnostic` package. A changed policy expression or source digest
  therefore cannot be legitimized by recomputing the capture's or the
  descriptor's own hashes.
- A package with a content set carries one directory per bundle instead,
  `bundles/<hex of the manifest digest>/`. The directory holds one of two
  things. The first is the frozen copy of an OCI bundle. Its
  `bundle/manifest.json` must hash to the digest of the directory. The layer
  that it names must unpack to exactly the packaged `content/` files
  (`bundle.ReadFrozen`). The
  second is the vendored `content/` tree, whose `SHA256SUMS` must hash to the
  digest of the directory. Every subject and contribution must name a packaged
  bundle. One of them must name every packaged bundle (except the desired
  bundle alone when nothing was applied). The policy sources come from those
  bundles. `collector.VerifyContent` (run by export and by
  `s3store.ValidatePackage`) checks that exactly the packaged entries of the
  descriptor are present and that each frozen identity is the recorded one.
- Limitation: a verifier cannot recompute `EnforcementRevision` from a
  recorded contribution, because the contribution does not carry the binding
  enforcement epoch. The revision is bound through the engine policy name and
  its revision annotation, not recomputed. The prototype v1 capture keeps its
  own `assessment.VerifyPolicy` provenance checks unchanged.

## Package export

`collector.Export` packages one frozen, evaluated capture.

- **Assessment package.** When the mapping and content allow it, the package
  holds the OSCAL 1.1.3 assessment plan, results, and a generated context SSP.
  It also holds the content that they reference. Schemas and reference closure are checked
  before the package is accepted. This applies to incomplete evidence too.
  - Each logical policy is one C2P check, with one subject per expected
    observation. Overlapping binding contributions are therefore distinct
    subjects of one control mapping and never add coverage.
  - Each subject records its evidence state and full identity props. Only
    attributable subjects carry an evaluation time and source report
    reference.
  - A not-satisfied finding is emitted only for an attributable failure.
    Missing, rejected, or unresolved evidence and zero targets make no control
    determination. No result ever claims a control is satisfied.
- **Diagnostic package.** If plan, report, schema, or reference validation
  fails, every OSCAL document and the copied content are removed. The package
  becomes `Diagnostic` with reason `ExportFailed` and the error message.
  Evidence completeness and outcome counts are recorded unchanged: export
  state is separate from evidence.
- **Runs with a content set.** The run's content is the set of bundles its
  contributions were applied from, keyed by manifest digest. The desired
  bundle is recorded beside it and is the content only when nothing was
  applied. The run freezes each OCI bundle of the set when it starts (and
  retries once at closure). Export (and any replay) uses only those copies.
  Each bundle yields its own OSCAL result. The result derives from the
  component definitions, policies, catalog and profile of that bundle, for the
  observations of the contributions applied from it. The result properties
  `bundle-name`, `bundle-digest` (and for OCI content `bundle-version`,
  `bundle-content-digest`) and `mapping-sha256` name the bundle.

  The plan joins the plans of the bundles, and the context SSP imports the
  profile of the first bundle. Overlapping old and new revisions of a policy
  therefore stay attributed to their own bundles and are never collapsed.
  Within a bundle, overlapping contributions keep the rule above. With one
  bundle the metadata of the results also names it, as before. The controller
  validates every document against its own OSCAL schemas. Every frozen bundle
  must carry these schemas byte-identical, and the package carries them at
  `content/schemas/`.

  The package holds the content of each bundle (and `bundle/` proofs with
  `identity.json` and the verification receipt) under its directory. A package
  therefore grows by one copy of content per applied bundle. These cases produce a `Diagnostic`
  with reason `ContentUnavailable`, `ContentLost`, `ContentMismatch`, or
  `ContentIncompatible`:
  - content that could not be frozen
  - a lost or changed frozen copy
  - vendored content of another image
  - a capture naming a bundle that the run did not freeze
  - an incompatible bundle

  One unavailable applied bundle makes the whole package a Diagnostic. Desired
  or vendored content is never substituted for applied content. See
  [policy bundles](../policy-bundles.md#assessment-runs-freeze-their-bundle).
- **Always present:** `capture.json`, `evaluation.json` (per-observation states
  and reasons), `summary.json` (scope, evidence, outcomes and export state,
  and for a binding with a scan block the informational
  [scan disposition](#scan-disposition)), and `descriptor.json`. The descriptor is
  verified against the directory before `Export` returns. `evaluation.json`
  is the evaluation made at closure.

  A package whose capture is a Kyverno payload 3 records the continuity
  boundaries of the host and the `maxEvidenceAge` of the binding, as frozen in
  `closed.json`. Every new run from this release has a payload 3 capture. The
  controller writes it, and a reader needs 0.4.0 or later to read it. A package
  written earlier (payload 2) does not record these values. Thus replay
  retrieves and validates its evaluation and reports re-evaluation as
  unavailable. Replay of a payload 3 package also re-evaluates it from its
  files alone (`konstapel replay`, see
  [replay: retrieval and re-evaluation](../assessment-providers.md#replay-retrieval-and-re-evaluation)).
- **Control coverage summary.** With an `ExportRequest.Coverage` producer
  (the assessment controller always sets one), the package also carries
  `coverage.json` and `coverage.txt` with the roles above. The producer checks
  list `coverage-references`. Export calls the producer once the package kind
  and its packaged content are known. Coverage is therefore built from the
  own frozen content of the package, never from other content
  ([control coverage](../control-coverage.md#reports-in-assessment-packages)).

  `collector.VerifyCoverage` requires these items:
  - a known report version (`konstapel.io/coverage/v1`)
  - a text that names the sha256 of the JSON
  - `sources` that are clean relative paths to inventoried, non-coverage files
    with matching checksums, including `capture.json` and `evaluation.json`

  `s3store.ValidatePackage` also requires the text to be exactly the rendering
  of the JSON (`coverage.VerifyFiles`). Coverage is a summary. It adds no OSCAL
  finding, and it never changes the package kind, evidence or outcome counts.
  A producer that fails, or returns files that do not verify, leaves the
  package without coverage instead of failing the export.
  `ExportRequest.CoverageOmitted` receives the reason. A Diagnostic package
  carries a coverage diagnostic (no controls). Without a producer, the package
  and descriptor are exactly as before.

**Namespace packages.** A namespace package is exported only from
`collector.Project(capture, namespaceUID)`, and `Export` re-checks the
projection with `ValidateProjection`. It refuses an unprojected capture with
namespace scope, and a projection relabelled as a binding package. The
projection:

- keeps only the namespace's subjects, checks, workloads, expected
  observations, and scope changes.
- keeps stale-scope reasons and policies, but drops their messages and
  configuration-change details, which may name other namespaces.
- rebuilds every report result from allowlisted fields (policy, outcome,
  rule, validation index, timestamp, in-scope resource references).
  Report-level labels, summaries, annotations, and any other fields are
  dropped.
- attributes every result on its own. It uses the resource references of the
  result against the frozen name, UID and workloads of the namespace. It never
  uses the namespace of the report or a live lookup.
- copies a result's message only when all of its resources are the
  namespace's (`exact`). A mixed-scope result keeps only the namespace's
  references and loses its message (`resource-filtered/v1`).
- leaves out, in every namespace view, a result that has one of these
  references:
  - a reference that lacks a namespace or UID
  - a reference that names the namespace with an identity it never froze
  - a reference that names a frozen workload under another name

  The projection records nothing about it and counts no source reports.
- records provenance under `konstapelSource` that names only what the
  namespace may see. An extract of a report in the namespace keeps its UID,
  SHA-256 and original result index, which evaluation and OSCAL subjects
  reference. Any other report is named only by a sealed reference
  (`sealed-sha256:`), which the platform recomputes from the binding
  package. See [attribution, provenance and
  diagnostics](../assessment-providers.md#attribution-provenance-and-diagnostics).

## Capture revisions, correlation, and engine limits

**Capture revisions.** Prototype captures are version 1 (`internal/assessment`,
unchanged). Controller captures are version 2 (`internal/collector`).
`CaptureVersion` dispatches between them, and neither path accepts the
other's format. A v2 capture records:

- its frozen scope: subjects, stale scopes, checks, workloads, and the derived
  expected inventory
- the contributions and engine policies needed to re-verify
- reports, scope changes, and the observing controller instance
- for namespace packages, the projection

**Supported correlation.** Evidence from the pinned engine (Kyverno 1.19.2,
see [versions.json](versions.json)) cannot be attributed to a workload state by
the engine's own data. `TestLiveEngineCorrelation` recorded a pod before and
after an in-place label update. The raw reports are in
[engine-correlation.json](engine-correlation.json):

- A PolicyReport's `scope` names the resource by apiVersion, kind, namespace,
  name, and UID only. It has no `resourceVersion`, generation, or state
  digest.
- Results carry outcome, timestamp, and `properties` (`process: background
  scan`, and `cel.validationIndex` on failing validations only). An all-pass
  policy is one unindexed `pass`. Report metadata has only a `managed-by` label.
- An in-place label change keeps the pod's `metadata.generation` at 1.
- The background scan (15s in the test environment) rewrites the report with a
  new timestamp whether or not anything changed.

Engine-provided correlation is therefore unsupported, and Konstapel uses only
the conservative rule:

- a result counts for a workload state only if it was evaluated strictly after
  the controller observed that state
- no watch discontinuity may lie between that observation and the evaluation
- the state must be unchanged at closure

In the recorded run, current evidence went `Incomplete` within a second of the
update. It became `Complete` again only with the first background evaluation
after the update. `TestSavedEngineCorrelationEvidence` replays the recorded
reports without a cluster: the pre-update result is rejected for the new state,
and the next evaluation is attributable.

**Scope windows.** A run's snapshot is a bounded observation window from
freeze to closure (at most `collectionTimeout`), not an atomic transaction
across the cluster. Changes inside the window are recorded against the frozen
scope and never broaden or shrink it.

**Remaining engine limits.**

- Kyverno's background scan evaluates from its own informer cache. A result
  stamped after the controller's observation could, in principle, describe a
  cached object older than the object that the controller observed. No report
  field can rule this out. The rule above therefore bounds the risk by ordering
  and the state recheck. It does not prove it absent.
- After a controller start, restart, or leader change, earlier evaluations no
  longer count. Evidence becomes attributable again only after the next
  engine evaluation (one background scan interval).
- Admission results (`process` other than background scan) describe the
  admitted object. They follow the same rule and get no special trust.

## Metrics

The assessment domain (`domain="assessment"`) publishes binding status and run
records as Prometheus metrics. The [metrics guide](metrics.md) has the full
contract, the state table and query examples.

| Owner state | Metric |
| --- | --- |
| `status.assessment.current` counts | `konstapel_binding_assessment_checks{view="current", state}` and `konstapel_binding_assessment_complete{view="current"}`, with `konstapel_binding_assessment_status{view="current"}` = `known` or `no_targets` |
| No current evaluation yet, stale scope, lost inventory, or counts that do not add up | `konstapel_binding_assessment_status{status="unknown"}` and no counts |
| `current.oldestEvaluation` / `current.nextExpiry` | `konstapel_binding_oldest_evaluation_timestamp_seconds{view="current"}` / `konstapel_binding_current_evidence_expiry_timestamp_seconds`; at the expiry the current view becomes `unknown` until the owner evaluates again |
| `status.assessment.current` with no `basis` (continuous observation) | `konstapel_binding_current_basis{basis="continuous"}` = 1 |
| `current.basis.state` | `konstapel_binding_current_basis{basis="last_assessment"}` = 1 and the one-hot `konstapel_binding_current_basis_state{state}`. If the state is not `Usable`, `konstapel_binding_assessment_status{view="current"}` is `unknown` and the current view has no counts |
| `current.basis.closed` | `konstapel_binding_current_basis_closed_timestamp_seconds` in all basis states. It is absent when the basis run did not close |
| Latest closed full-binding run of this binding object, including incomplete and diagnostic closures | `view="latest_closed"` series, `konstapel_binding_snapshot_collection_started_timestamp_seconds`, `konstapel_binding_last_closed_timestamp_seconds`; with no closed run, `status="no_assessment"` |
| Namespace-scope request runs | never the `latest_closed` view |
| `schedule.outstandingSince`, else the first scheduled time after `lastScheduled` | `konstapel_binding_scheduled_due_timestamp_seconds` (absent while never planned) |
| Effective `interval`, `maxEvidenceAge`, `collectionTimeout` | `konstapel_binding_assessment_interval_seconds`, `konstapel_binding_max_evidence_age_seconds`, `konstapel_binding_collection_timeout_seconds` |

A Kyverno `warn` result is counted once, as `unknown`, never as a pass or a
failure. Its raw outcome stays in the run's `evaluation.json` and in OSCAL.

Limits on availability:

- Only the elected leader publishes, after its cache syncs. It refreshes on
  binding and run changes and every 30 seconds.
- A binding whose assessment settings do not parse exposes no assessment series.
- Status recorded by earlier controllers has no `oldestEvaluation` or
  `outstandingSince`. Those series stay absent until the owner records them.

Producer tests: `TestOwnerRecordsOldestSourceEvaluation`,
`TestScheduledObligationsAreRecorded`, `TestLostCaptureLeavesObligationOutstanding`,
`TestPublicationFailureAfterExportMeetsObligation`, `TestLatestClosedSelection`,
`TestCurrentEvidenceExpiresAtOwnerDeadline`, `TestStalePassNeverCountsAsCurrentPass`,
`TestPolicyEngineSeriesGainOnlyContinuousBasis`, `TestLastAssessmentBasisStatesProject`,
`TestWarnCountsOnceAsUnknown` and the live `TestLiveObservability`.

## Integration sequence

1. This contract merges first. It needs no scheduler.
2. `add-s3-evidence-publishing` implements `publication.Publisher`. It uses the
   fixtures and the behavior of the fake. It can merge its adapter before the
   scheduler is complete. `internal/publication/fake` already consumes this
   contract through exported API only. This is the same position as the S3
   adapter.
3. The scheduler and collector (groups 3–5) use the fake publisher until the
   S3 adapter lands. They then write `publication.ToAPI(status)` into run
   status.
4. Full acceptance (group 6) joins both implementations with the targeting and
   exception contracts.

## Acceptance evidence

[assessment-acceptance.json](assessment-acceptance.json) records the final
`task acceptance` run from clean state. It includes the prototype regressions,
Chainsaw, offline replay, every live assessment, targeting and storage test,
and exception admission. It also has versions, results, per-test evidence steps
and package digests. `scripts/check-assessment-access.sh` was run on its own
disposable cluster. All task-owned clusters and containers were removed
afterwards.

## Validation

- `devbox run -- task check` runs the cluster-free checks:
  - CRD create and update validation through `internal/crdtest`, including CEL
    transition rules
  - static RBAC rules
  - descriptor and status validation
  - fixture round-trips
  - fake-publisher idempotence, conflict, outage, capture-loss, and retention
    cases
- `devbox run -- scripts/check-assessment-access.sh KUBECONFIG OUTPUT` checks
  RBAC, admission policies, and CRD validation on a disposable cluster that you
  create and delete. On 2026-11-05 it passed 24/24 checks on kind with
  Kubernetes 1.36.1:
  - requester identity is recorded, and a forged requester is overwritten
  - cross-namespace reads and creates are denied
  - teams cannot create or read runs, and cannot write status
  - platform operators cannot create Namespace-scope runs or forge Scheduled
    triggers
  - the controller can create runs and write status
  - specs are immutable for every identity
