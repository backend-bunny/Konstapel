# Bounded Kyverno v1 assessment loop

This prototype uses Go and the pinned C2P v2 library/plugin protocol. It
delivers one `policies.kyverno.io/v1` ValidatingPolicy and exports partial AC-6
evidence. These standalone commands are distinct from the
[controller and targeting API](targeting-api.md). The emitted SSP is test
context. The results do not establish full-control or baseline compliance.

[Linux hardening](linux-hardening.md) documents the additional shipped checks.
[Assessment workflows](assessment-workflows.md) cover scheduled and
team-requested assessments.

## Prerequisites and pinned inputs

Use Linux amd64 and the [Devbox environment](../development.md). Direnv or
`devbox shell` activates it. Live tests need Docker with a running daemon.
`devbox.json` and `devbox.lock` pin the current tool versions.
`scripts/runtime.env` holds the current chart and test-image pins.
[versions.json](versions.json) records the original C2P pseudo-version/revision,
Kubernetes 1.36.1 node digest, Kyverno/CLI 1.19.2, chart 3.9.2 and checksum,
and the generated/source OSCAL versions. [runtime-images.json](runtime-images.json)
records observed Kyverno image digests from the original environment setup.
`scripts/runtime.env` fixes the current chart version and digest. That chart
supplies the runtime image versions. The acceptance package records the
resolved image IDs for comparison with this file.
go.mod and go.sum pin the Go dependencies. The prototype uses no C2P internal
packages and no legacy policy objects.

Build and run the offline checks from the repository root:

```sh
devbox run -- task check
```

The Devbox lock includes the matching Kyverno CLI. Run its fixtures alone:

```sh
devbox run -- task policies:test
```

`scripts/fetch-chart.sh` verifies the checksum of the chart archive. A recorded
checksum or the Devbox lock does not imply release signature verification.

## Disposable environment and full acceptance

The complete workflow creates a uniquely named `konstapel-assessment-*` kind
cluster and records its name/context in `target.json`. Set
`KONSTAPEL_CLUSTER_NAME` to choose a specific name. The workflow refuses to
reuse an existing cluster with that name.

It verifies the kube-system UID of
the cluster before teardown. It sets an explicit
kubeconfig/context on all calls and exports failure logs. It tears down the
cluster that it created.

It does not change the ambient kubeconfig. Never point
it at production. Its output directory must be new. Choose an absolute path:

```sh
task acceptance OUTPUT=/tmp/konstapel-acceptance-1
task acceptance OUTPUT=/tmp/konstapel-acceptance-2
```

Both commands run the full suite in sequence. CI runs four isolated groups in
parallel. To reproduce one group, run `task acceptance GROUP=storage OUTPUT=/tmp/konstapel-storage-1`.
The available groups are `admission`, `assessments`, `storage`, and `recovery`.
If you omit `GROUP`, the task selects `all`. The success of a single group does
not prove full acceptance. `acceptance-result.json` records the selected group.

Both runs start from a clean disposable environment. Command stdout and stderr
stream to the terminal and to per-stage files. `progress.log` records
timestamped stage markers. `targeting/targeting-live.log` includes verbose Go
test progress during the longer expiry/recovery cases. Read `result.txt`,
`runner.log`, `chainsaw.log`, `environment/`, `package/`, `version-matrix.json`,
`diagnostics/` and `kind-logs/`. `diagnostics/` holds events, Conditions, Pod
states and logs that the run collects before teardown. The run records the
final result after teardown.

A teardown failure also fails the run. The exit status is authoritative. A missing observation or an unexpected
admission outcome fails acceptance. Failure artifacts remain available. The
kubeconfig is an operational input in the run directory. It is not evidence
and you should not publish it.

To inspect the prerequisites interactively, use these explicit commands instead:

```sh
scripts/environment.sh create /tmp/konstapel.kubeconfig /tmp/konstapel-environment
scripts/environment.sh smoke /tmp/konstapel.kubeconfig /tmp/konstapel-environment
scripts/environment.sh delete /tmp/konstapel.kubeconfig /tmp/konstapel-environment
```

Environment setup installs Kyverno with a 15-second background scan interval.
It enables v1 exceptions only for `policy-exceptions` and reduces log
verbosity to zero. It applies the upstream admission/reporting
ephemeral-container RBAC fixture and checks API discovery. It waits for the
controllers and verifies RBAC aggregation.

These are isolated test settings.
They are not production recommendations. The declared minimum of the source is
Kyverno 1.19.1 / Kubernetes 1.30+. The tested combination is recorded
separately. The stale `kyverno.io/kyverno-version: 1.14.0` annotation does not
override the minimum. The selected policy readiness conditions are under
`status.conditionStatus.conditions`. `WebhookConfigured` and
`RBACPermissionsGranted` must both be true.

The Go acceptance runner creates an owned namespace that permits controlled
privileged fixtures. It waits for the default ServiceAccount of the namespace.
It seeds a privileged Pod **before** policy delivery. It checks that repeated
delivery retains the policy UID. It checks that the policy admits compliant
Pod/Deployment requests.

It checks that the policy rejects privileged Pod and
Deployment creates, Deployment template updates, init containers, and ephemeral
updates. Each rejection has the exact denial reason of this policy.

Audit must admit an
otherwise-valid privileged Pod. The runner then restores Deny and establishes a
new evaluation boundary. Background results must include the original
violation, which still exists, and passes for compliant fixtures. The
expected-report inventory does not include rejected creates.

Acceptance then runs the upstream Chainsaw suite on a disposable copy. The sole
fixture overlay replaces `ghcr.io/kyverno/test-busybox:1.35` with the digest-pinned
BusyBox image in `scripts/runtime.env`. The upstream image returned `exec format error`
in the initial local test. The vendored originals, including their tests, stay
unchanged. Chainsaw exercises controller/init/ephemeral behavior and a scoped
image exception with sibling rejection. The disposable cluster is the only
place that uses these cluster-wide fixtures and their RBAC.

## Generation, delivery and ownership

The upstream policy and test files are unchanged under
`content/upstream/kyverno/disallow-privileged-containers/`, with Apache-2.0
LICENSE. `content/provenance.json` identifies the upstream revisions and the
local rendering. `content/SHA256SUMS` covers the source/schema bytes.
Generation writes a copy under `generated/upstream/` and a separate rendered
policy and manifest.

```sh
bin/konstapel generate --output artifacts/generated
bin/konstapel generate --action Audit --output artifacts/audit
bin/konstapel deliver --kubeconfig /tmp/konstapel.kubeconfig --context kind-konstapel-assessment --output artifacts/delivery
```

Deny is the default and Audit is the only alternative. Unknown actions fail.
Rendering keeps v1, enables background evaluation, and adds an owner label and
a namespace selector (default `konstapel-acceptance`). For standalone delivery,
create that namespace first. `--namespace` and `--owner` are explicit rendering
options.

Only Kyverno enforces admission. Application, readiness, admission
decisions, and completeness are separate phases. A pre-existing policy without
the expected owner label causes a conflict.

The prototype installs no legacy
fallback. Cleanup checks ownership and removes only the namespace/policy
resources that the run created. Standalone delivery leaves its managed policy
for explicit inspection/removal.

The policy matches core/v1 Pods and ReplicationControllers, apps/v1 Deployments,
DaemonSets, StatefulSets and ReplicaSets, batch/v1 Jobs and CronJobs, and UPDATE
of the ephemeralcontainers subresource of Pods. It checks regular, init and
ephemeral containers in direct Pod specs and workload templates. Privileged
true fails. Privileged false or omitted passes.

There is no Windows exemption.
Exact images in matching v1 exceptions can waive only matching containers.

Whole-policy exceptions may skip evaluation. The prototype ships no sample
exception into the acceptance namespace. Exceptions are deviations. They are
not equivalent compliance evidence.

This policy does not prove nonroot execution, absence of capabilities, seccomp,
RBAC least privilege, host isolation, or organizational authorization. It does
not cover arbitrary custom controller templates, node processes, static Pod
execution, or all admission subresources. PSA or other webhooks can reject
fixtures independently. Only the denial of the selected policy counts as its
test.

To update the sources, follow these steps:

1. Select immutable revisions.
2. Copy only the directory of this policy and the required license/notices.
3. Preserve the originals.
4. Update the provenance and checksums.
5. Inspect the expression/exception/API changes.
6. Run the CLI/Go tests.
7. Run clean acceptance twice.

Record the new toolchain/chart/image/schema selections with the update. Never
substitute moving main-branch install URLs.

## Evidence format, freshness and offline conversion

`capture.json` version 1 holds these items:

- the explicit context and cluster identity
- the policy snapshot/UID/spec digest
- the mapping digest
- the independent expected resource inventory
- the raw reports
- the source evaluation boundary
- the collection time
- the collection errors

The cluster identifier is `kube-system:<namespace-UID>`. The C2P subject
identity combines that cluster ID, API version, kind, namespace, name and
resource UID. Identical names across namespaces or clusters remain distinct.

The supported report schema is `wgpolicyk8s.io/v1alpha2` PolicyReport and
ClusterPolicyReport. A result can identify resources through report-level `scope`
or result-level `resources`. Matching results must carry a timestamp with
numeric `seconds` and optional `nanos`, a resource UID, a policy name and the
source `KyvernoValidatingPolicy`. Raw reports
remain available, including messages, rule identifiers and original result
states. Unsupported layouts and malformed matching results fail. They do not
disappear.

The pass/fail/warn/ warning/error states map to their corresponding C2P
outcomes. Skip and unknown outcomes normalize to error and retain their source
state. A missing or ambiguous current result produces explicit error subjects
and incomplete evidence. The exported subject properties keep the report-level
resources, report UID, result index, original reason and evaluation time
traceable. The export never replaces an evaluation time with the collection
time. A missing result has no source evaluation time (the C2P intermediate
representation uses its zero value).

Completeness reconciles the reports against the admitted fixtures,
independently of report presence. These conditions cannot establish a current
passing assessment:

- results before the evaluation boundary or after collection
- replaced UIDs
- conflicting simultaneous results
- collection errors
- independently rechecked admitted-resource UIDs
- changed policy identity/revision

Polling is bounded. A fresh fail is complete evidence of a failing technical
check. Complete does not mean compliant. A missing or error result is never a
pass.

Freshness is intentionally bounded to a controlled, quiescent test run. Kyverno
reports do not supply a cryptographic policy-spec revision attestation.

The
runner captures the policy UID/spec and checks that they remain stable. It waits
for readiness and checks the source timestamps after the boundary. This does not
solve continuous report-to-policy revision correlation in production. Outside
these assumptions, the association remains unknown. Remote-cluster
management is not implemented.

Replay a saved capture without cluster access:

```sh
bin/konstapel convert --capture /tmp/konstapel-acceptance-1/package/capture.json --output artifacts/replayed
bin/konstapel validate --output artifacts/replayed
jq '."assessment-results".metadata.props' artifacts/replayed/assessment-results.json
jq '{complete,missing,rejected,evaluations}' artifacts/replayed/evidence.json
```

For incomplete evidence, conversion writes diagnostic artifacts and exits
nonzero. Malformed captures fail before assessment export. The caller must
retain the original capture. Do not equate a conversion failure with a passing
check.

## OSCAL mapping and artifact inspection

The authored Component Definition maps the stable rule/check
`disallow-privileged-containers` to `ac-6` / `ac-6_smt`. Its validation component
is `konstapel-kyverno`, which exactly matches the plugin manifest ID. A missing
provider, a wrong checksum, an invalid configuration, an unsupported action or
an unresolved mapping fails visibly. The plugin implements the public C2P v2
gRPC Provider interface. The runner invokes the C2P generation, aggregation and
Assessment Results actions. It also invokes the Component Definition-to-Assessment
Plan transformation of the SDK.

The official NIST catalog/Moderate profile bytes remain OSCAL 1.2.3. The
mapping and the generated Assessment Plan, the supporting test-context SSP and
the Assessment Results use OSCAL 1.1.3, which C2P supports. Both source
documents and the mapping are valid against their own vendored official schemas.
The runner independently checks the control/statement identity, the explicit
Moderate inclusion and the catalog reference of the profile. It does not
round-trip NIST through older structs.

The export adds source/content links, digests and completeness at the boundary.
It retains the source timestamps and omits the invalid empty optional property
lists of C2P. The included SSP describes only the disposable test context. It is
not an approved system security plan.

Assessment results describe partial
technical evidence. Passing checks never assert that the whole AC-6 statement or
the Moderate baseline is satisfied. This documented scope limits the C2P
negative findings.

`assessment-results.json` imports the packaged `assessment-plan.json`, which
imports `system-security-plan.json`. The package contains the source mapping,
the NIST content and provenance, `capture.json`, `evidence.json`, and
`run-manifest.json`. `rendered-policy.json` and `content-manifest.json` retain
the reconstructed policy and the source/render checksums. Provider conversion
and export compare the entire captured policy spec to that render. Even a
recomputed capture hash cannot make changed expressions, matching, or
evaluation settings valid. The comparison ignores JSON key order, metadata and status.

The pinned runtime adds no spec defaults. Additional spec fields fail closed
until a reviewer explicitly reviews them.

Source result references use the captured report UID and the result index. The
validator checks the declared schemas, the UUID references and all local
evidence hrefs.

See [validation-results.md](validation-results.md) for executed checks and limits.

A synthetic saved fixture under `testdata/capture.json` exercises both report
scopes and both resource-reference layouts. It is an offline conversion fixture.
It does not claim that anyone observed those records in a cluster. To inspect it:

```sh
bin/konstapel convert --capture testdata/capture.json --output artifacts/example
bin/konstapel validate --output artifacts/example
```

## Failure-path probes

```sh
scripts/test-failures.sh artifacts/failure-probes
```

This command runs two fresh disposable clusters. Missing-evidence injection
requires an independently inventoried nonexistent Pod and limits collection to
three seconds. The admission probe deliberately expects Audit behavior while
Deny is installed.

Both probes must fail. They preserve the policy/report/workload
snapshots and the admission responses. They remove only their own clusters. The
`KONSTAPEL_TEST_MISSING_EVIDENCE` and `KONSTAPEL_TEST_EXPECT_ACTION`
environment variables are failure probes. They are not options that relax
acceptance. `acceptance-result.json` records the final exit status after
teardown. All-missing exports remain incomplete and omit fabricated
control-violation findings.
