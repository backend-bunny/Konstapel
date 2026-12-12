# Synthetic scan walkthrough and the future Prowler shape

> **Status.** Scan dispatch is on `main`, but no Konstapel release has it
> yet. Release 0.5.0 has no scans. Combined scan evidence is a controller
> flag that is off by default. Only a binding authorizes a scan. A
> binding without `spec.assessment.scan`, or with `mode: Disabled`, never
> scans.

The provider on this page is the example provider, a test/demo provider.
Nothing on this page makes a provider or a scanner supported. A scan that
is narrower than the run leaves some expectations missing, unless the
controller flag `--combined-scan-evidence` is on (see step 5). The flag is
off by default.

This page follows one scan of the
[reference scan worker](../../examples/external-provider/reporting/scan)
from the authorization to the package. Then it describes the planned shape
of a Prowler provider and the work that must come before it. The rules are
in [scan authorization](assessment-contract.md#scan-authorization) and in
the [protocol reference](external-provider-protocol.md#start-get-and-cancel).
The design is
[design 4](../../openspec/changes/archive/2026-12-08-add-external-assessment-providers/design.md#4-optional-scans-and-distributed-ownership)
and
[design 7](../../openspec/changes/archive/2026-12-08-add-external-assessment-providers/design.md#7-reference-providers-and-future-prowler-shape).

## What the check runs

Acceptance group `providers` runs this walkthrough in
`TestLiveReferenceProviderScans`
([`scan_walkthrough_live_test.go`](../../internal/controller/scan_walkthrough_live_test.go)).
The test runs each command block that has a `scan-walkthrough` marker as
written, with `bash`, from the repository root. It compares each output
block with the real output. It uses a disposable kind cluster, a real API
server and the reference chart with `scan.enabled=true`. The assessment
reconcilers of the controller run in the test process, with the default
configuration. Only the last run of step 5 sets the controller flag
`--combined-scan-evidence` in the test process, because no chart value sets
it. Acceptance group `external-providers` runs scans through the
Helm-installed controller.

```sh
task acceptance GROUP=providers OUTPUT=/absolute/fresh/path
```

The check does not run these parts:

- The `ScanReady` condition of the binding. The binding reconciler does not
  run in this test. `TestBindingScanReady` and
  `TestBindingScanReadyReportsAnUnconfirmedPreviousScan` test the condition.
- The package download. The test reads each package from its publisher and
  checks the scan disposition of the package.
- The recovery of an unconfirmed termination. A separate step of
  `TestLiveReferenceProviderScans` runs it.

## Before you start

You need these items:

- A cluster with the Konstapel CRDs and roles, and a controller with the
  [external provider client](../charts.md#external-assessment-providers).
  The controller needs no other setting for scans. Step 5 shows one
  optional setting, the flag `--combined-scan-evidence`.
- The [reference provider chart](external-provider-chart.md#install),
  installed with `--set scan.enabled=true`. The worker then serves `Start`,
  `Get` and `Cancel`, and it runs each scan as one disposable Job.
- An `AssessmentProvider` for the worker that lists `Scan`. A provider
  administrator writes it. `Scan` makes scans available. It does not
  authorize a scan.

  ```yaml
  spec:
    capabilities: [Collect, Evaluate, Scan]
  ```

- A `ComplianceProfile` with the name `scan-walkthrough`. Its bundle must
  have the reporting check `workload-owner` for the contract
  `example-reporting/v1`. The test makes this bundle with
  `bundletest.Reporting`.

Make the namespace to scan, with one Deployment. The Deployment has zero
replicas, so the cluster pulls no image:

<!-- scan-walkthrough: namespace -->
```sh
kubectl create namespace team-a
kubectl label namespace team-a scan-walkthrough=selected
kubectl create deployment web --namespace team-a --image=registry.k8s.io/pause:3.10 --replicas=0
kubectl label deployment web --namespace team-a owner=team-a
```

## 1. Authorize the scan in the binding

Only a compliance administrator (`konstapel-compliance-admin`) writes
bindings. Thus only that role can authorize a scan. The binding
[`docs/examples/scan-walkthrough/binding.yaml`](../examples/scan-walkthrough/binding.yaml)
is:

```yaml
# The synthetic scan walkthrough (docs/integration/scan-walkthrough.md).
# Only a compliance administrator applies it. This block alone authorizes
# the scans: manual runs only, of the selected namespaces, for one check.
# Without the block, or with mode: Disabled, no run of the binding scans.
apiVersion: compliance.erenius.io/v1alpha1
kind: ComplianceBinding
metadata:
  name: scan-walkthrough
spec:
  profileRef:
    name: scan-walkthrough
  mode: Audit
  namespaceSelector:
    matchLabels:
      scan-walkthrough: selected
  assessment:
    scan:
      mode: Enabled
      contract: example-reporting/v1
      targets:
        namespaceSelector: {}
      triggers: [Manual]
      checks: [workload-owner]
      limits:
        timeout: 30m
        minInterval: 1h
        maxAttempts: 2
```

| Field | In this example |
| --- | --- |
| `contract` | The contract pin. Each run resolves it to the exact registration and contract version, and freezes them. |
| `targets.namespaceSelector` | `{}` selects every namespace that the binding selects, and nothing more. The scan namespaces are always a subset of the binding targets. |
| `triggers` | Only manual runs can scan. `Scheduled` and `Request` are not in the list, so a scheduled run and a run of an `AssessmentRequest` cannot scan. If you omit the list, only scheduled runs can scan. |
| `checks` | The scan checks. Omit the list to scan every scan-capable check of the content. |
| `limits` | The total budget of one scan (`timeout`), the minimum time between two scan starts of the binding (`minInterval`), and the provider attempts (`maxAttempts`). |

The scan block takes no provider parameters. It has no image, command,
argument, environment, credential, service account, role ARN, cloud
account, region or free-form map. Strict field validation rejects such a
field. Provider settings go in the deployment configuration of the
provider. Settings that change an outcome, for example a severity
threshold, go in the versioned check content. The run freezes that content,
and replay uses the same content.

Namespace selection never implies a cloud scope. The selector selects
Kubernetes namespaces from the binding targets. It never selects a cloud
account, a region or another target.

Apply the binding:

<!-- scan-walkthrough: apply -->
```sh
kubectl apply -f docs/examples/scan-walkthrough/binding.yaml
```

## 2. Scheduled runs do not scan

The controller starts the first scheduled run of the binding at once. The
binding does not list the `Scheduled` trigger, so this run does not scan.
Its scan is `NotAuthorized` with the reason `TriggerNotAuthorized`. The run
sends no `Start` and reserves nothing:

<!-- scan-walkthrough: scheduled -->
```sh
kubectl get assessmentruns -l compliance.erenius.io/binding-uid="$(kubectl get compliancebinding scan-walkthrough -o jsonpath='{.metadata.uid}')" \
  -o jsonpath='{range .items[*]}{.spec.trigger.type} {.status.scan.authorization} {.status.scan.reason}{"\n"}{end}'
```

<!-- scan-walkthrough-output: scheduled -->
```text
Scheduled NotAuthorized TriggerNotAuthorized
```

The run assesses the existing evidence, as a run without a scan block does.
A scan that is not performed never makes fresh evidence incomplete. The
package records the scan as `NotPerformed` (`TriggerNotAuthorized`).

The binding reports `ScanReady=True` when the controller can honor the
authorization. The reason is `Ready`:

```sh
kubectl get compliancebinding scan-walkthrough -o jsonpath='{.status.conditions[?(@.type=="ScanReady")].reason}'
```

No controller setting enables a scan. A binding without
`spec.assessment.scan`, or with `mode: Disabled`, never scans. Its runs
send no `Start` and reserve nothing.

## 3. A request cannot enable a scan

A namespace user asks for a run with an `AssessmentRequest`. A request has
no scan field. Strict field validation rejects a request that has one, with
`unknown field "spec.scan"`:

<!-- scan-walkthrough: request-scan-field fails -->
```sh
kubectl create -f - <<'EOF'
apiVersion: compliance.erenius.io/v1alpha1
kind: AssessmentRequest
metadata:
  name: scan-walkthrough-scan
  namespace: team-a
spec:
  bindingRef: {name: scan-walkthrough}
  scan: {mode: Enabled}
EOF
```

The API server accepts a request without the field:

<!-- scan-walkthrough: request -->
```sh
kubectl create -f - <<'EOF'
apiVersion: compliance.erenius.io/v1alpha1
kind: AssessmentRequest
metadata:
  name: scan-walkthrough
  namespace: team-a
spec:
  bindingRef: {name: scan-walkthrough}
EOF
```

The binding does not list the `Request` trigger. Thus the request run does
not scan. When the run is complete, its scan is `NotAuthorized`
(`TriggerNotAuthorized`):

<!-- scan-walkthrough: request-run -->
```sh
run=$(kubectl get assessmentrequest scan-walkthrough --namespace team-a -o jsonpath='{.status.run.name}')
kubectl get assessmentrun "$run" -o jsonpath='{.spec.trigger.type} {.status.scan.authorization} {.status.scan.reason}{"\n"}'
```

<!-- scan-walkthrough-output: request-run -->
```text
Request NotAuthorized TriggerNotAuthorized
```

## 4. Run a scan

An assessment operator starts a manual run:

<!-- scan-walkthrough: scan-run -->
```sh
kubectl create -f - <<'EOF'
apiVersion: compliance.erenius.io/v1alpha1
kind: AssessmentRun
metadata:
  name: scan-walkthrough-1
spec:
  bindingRef: {name: scan-walkthrough}
  scope: Binding
EOF
```

The run freezes `status.scan` one time, when it freezes its content and
inventory. Then it does these steps:

1. It reserves the scan on the binding and records the dispatch.
2. It sends `Start` before collection, with the frozen input.
3. It polls the operation with `Get`, at most every 15 seconds.
4. It reads and verifies the result when the operation succeeds.
5. It uses the result as its collection result and publishes the package.

When the run is complete:

<!-- scan-walkthrough: scan-status -->
```sh
kubectl get assessmentrun scan-walkthrough-1 -o jsonpath='{.status.scan.authorization} {.status.scan.state} {.status.scan.scope.namespaces} {.status.scan.scope.workloads}{"\n"}'
```

<!-- scan-walkthrough-output: scan-status -->
```text
Authorized Completed 1 1
```

The full `status.scan` has the frozen settings and the progress of the
scan. The values of identities, digests and times are different in each
cluster:

```sh
kubectl get assessmentrun scan-walkthrough-1 -o jsonpath='{.status.scan}' | jq .
```

```json
{
  "authorization": "Authorized",
  "bindingGeneration": 1,
  "trigger": "Manual",
  "contract": {"name": "example-reporting", "version": 1},
  "registration": {"name": "example-reporting", "uid": "<uid>", "revision": 1,
    "releaseDigest": "sha256:<digest>", "protocolRevision": 2},
  "checks": ["workload-owner"],
  "limits": {"timeout": "30m", "minInterval": "1h", "maxAttempts": 2},
  "scope": {"namespaces": 1, "workloads": 1, "sha256": "<digest>"},
  "inputDigest": "sha256:<digest>",
  "state": "Completed",
  "dispatch": {"reservedAt": "<time>", "deadline": "<reservedAt + 30m>"},
  "operation": {"id": "<operation>"},
  "deadlines": {"collectionTimeout": "5m0s", "eligibility": "<time>", "maximum": "<time>",
    "scanEnded": "<time>", "collection": "<time>"}
}
```

The settings, the dispatch and the operation are written one time. A later
edit of the binding does not change them. The reservation on the binding
names the run. The provider reported the end of the operation, so the
termination of the scan is `Confirmed`:

<!-- scan-walkthrough: reservation -->
```sh
kubectl get compliancebinding scan-walkthrough -o jsonpath='{.status.assessment.scanReservation.runName} {.status.assessment.scanReservation.termination.state}{"\n"}'
```

<!-- scan-walkthrough-output: reservation -->
```text
scan-walkthrough-1 Confirmed
```

The package records the scan as `Completed` with the reason
`ResultAssessed`, in the `scan` member of `summary.json`. A platform
package also has the operation identity. A namespace package does not have
it:

```json
"scan": {
  "version": "konstapel.io/scan-disposition/v1",
  "disposition": "Completed",
  "authorization": "Authorized",
  "reason": "ResultAssessed",
  "reservedAt": "<time>",
  "deadline": "<time>",
  "operationID": "<operation>"
}
```

**A scan narrower than the run.** This binding scans every target
namespace and the only check. Step 5 shows a narrower scan.

## 5. A scan narrower than the run

A scan is narrower than the run when the scan selector or the `checks`
list selects less than the binding targets and checks. The run inventory
has every expectation. The scan result has evidence for the scan
expectations only. The controller flag `--combined-scan-evidence` decides
what happens to the other expectations. The flag is off by default, and it
is not a chart value.

Add a second namespace that the binding selects. Label `team-a` as the
only namespace to scan:

<!-- scan-walkthrough: narrow-namespace -->
```sh
kubectl create namespace team-b
kubectl label namespace team-b scan-walkthrough=selected
kubectl create deployment web --namespace team-b --image=registry.k8s.io/pause:3.10 --replicas=0
kubectl label deployment web --namespace team-b owner=team-b
kubectl label namespace team-a scan-walkthrough-scan=yes
```

A compliance administrator narrows the scan selector of the binding:

<!-- scan-walkthrough: narrow-binding -->
```sh
kubectl patch compliancebinding scan-walkthrough --type merge \
  -p '{"spec":{"assessment":{"scan":{"targets":{"namespaceSelector":{"matchLabels":{"scan-walkthrough-scan":"yes"}}}}}}}'
```

The minimum interval is one hour. At least one hour after the last
reservation, start a manual run:

<!-- scan-walkthrough: narrow-run -->
```sh
kubectl create -f - <<'EOF'
apiVersion: compliance.erenius.io/v1alpha1
kind: AssessmentRun
metadata:
  name: scan-walkthrough-narrow
spec:
  bindingRef: {name: scan-walkthrough}
  scope: Binding
EOF
```

**Flag off (the default).** This is the behavior of release 0.6.0. The
scan result is the only capture of the run. It counts for the scan
expectations only. The other expectation stays missing, and the run is
incomplete. The package records the scan as `Completed` with the reason
`ScanScopeNarrower`. The status shows the completeness, then the expected,
attributable and missing counts:

<!-- scan-walkthrough: narrow-status -->
```sh
kubectl get assessmentrun scan-walkthrough-narrow -o jsonpath='{.status.summary.evidence.completeness} {.status.summary.evidence.expected} {.status.summary.evidence.attributable} {.status.summary.evidence.missing}{"\n"}'
```

<!-- scan-walkthrough-output: narrow-status -->
```text
Incomplete 2 1 1
```

**Flag on.** An administrator of the controller sets
`--combined-scan-evidence`. The flag needs `--external-provider-client-cert-dir`.
The controller divides the run inventory before it collects more. This is
the partition rule:

- The scan partition is the expectations that the frozen scan input
  authorized, by target and by check. A workload can have scanned checks
  and other checks.
- The existing evidence partition is every other expectation.
- Each expectation has exactly one source. The whole inventory stays the
  denominator.
- An expectation of the scan partition never falls back to existing
  evidence. Missing, stale, invalid or revoked scan evidence leaves it
  incomplete.
- A provider item that names expectations of both partitions is withheld
  whole, with the diagnostic `CrossesSourcePartition`. Its expectations
  stay missing.

After the scan, the controller sends `Collect` for the existing evidence
partition only. It sends `Collect` inside the collection window of the scan,
and it never extends that window. It evaluates each source with the frozen
evaluator. It publishes one combined package (provider record version 2),
and it acknowledges both results after the package is durable. The scan is
`Completed` with the reason `ResultAssessedWithExistingEvidence`.

When `Collect` stops, or the window ends first, the scan expectations are
still assessed. The other expectations are missing, and the run names
`ScanScopeNarrower`, as with the flag off.

Release 0.5.0 and earlier refuse a combined package. Release 0.6.0 reads
it. The project has not decided to turn the flag on by default.

The test sets the flag in its process. Then it starts a second manual run:

<!-- scan-walkthrough: combined-run -->
```sh
kubectl create -f - <<'EOF'
apiVersion: compliance.erenius.io/v1alpha1
kind: AssessmentRun
metadata:
  name: scan-walkthrough-combined
spec:
  bindingRef: {name: scan-walkthrough}
  scope: Binding
EOF
```

The scan assesses `team-a`. The existing evidence assesses `team-b`. The
run is complete:

<!-- scan-walkthrough: combined-status -->
```sh
kubectl get assessmentrun scan-walkthrough-combined -o jsonpath='{.status.summary.evidence.completeness} {.status.summary.evidence.expected} {.status.summary.evidence.attributable} {.status.summary.evidence.missing}{"\n"}'
```

<!-- scan-walkthrough-output: combined-status -->
```text
Complete 2 2 0
```

`ScanScopeNarrower` still means that some expectations have no evidence
from the scan, and no other source gave evidence for them. With the flag
off, it appears for every narrower scan. With the flag on, it appears only
when `Collect` did not give the existing evidence.

## 6. Revoke a scan

The minimum interval of this binding is one hour. At least one hour after
the last reservation, start another manual run:

<!-- scan-walkthrough: second-run -->
```sh
kubectl create -f - <<'EOF'
apiVersion: compliance.erenius.io/v1alpha1
kind: AssessmentRun
metadata:
  name: scan-walkthrough-2
spec:
  bindingRef: {name: scan-walkthrough}
  scope: Binding
EOF
```

While the provider runs the scan, the run is `Dispatched`:

<!-- scan-walkthrough: second-run-state -->
```sh
kubectl get assessmentrun scan-walkthrough-2 -o jsonpath='{.status.scan.state}{"\n"}'
```

<!-- scan-walkthrough-output: second-run-state -->
```text
Dispatched
```

The compliance administrator disables the scan:

<!-- scan-walkthrough: revoke -->
```sh
kubectl patch compliancebinding scan-walkthrough --type merge -p '{"spec":{"assessment":{"scan":{"mode":"Disabled"}}}}'
```

On the next reconcile, the controller stops `Get` and result reads, and
records `ScanRevoked`. It never reads the result. It cancels the whole
operation: it sends `Cancel`, then `Get`, at most 5 times and at least 10
seconds apart. The run does not wait for the cancellation. It collects the
existing evidence, but the coverage of the scan gets the `ScanRevoked`
limitation. Thus the evidence of the run is incomplete:

<!-- scan-walkthrough: revoked-status -->
```sh
kubectl get assessmentrun scan-walkthrough-2 -o jsonpath='{.status.scan.state} {.status.scan.cancellation.cause} {.status.scan.cancellation.state} {.status.summary.evidence.completeness}{"\n"}'
```

<!-- scan-walkthrough-output: revoked-status -->
```text
Revoked ScanRevoked Confirmed Incomplete
```

`status.scan.cancellation.state` is one of these states:

| State | Meaning |
| --- | --- |
| `Requested` | `Cancel` was sent or is retried. The provider did not report a terminal state yet. |
| `Confirmed` | The provider reported `CANCELED`, `FAILED` or `SUCCEEDED` (`operationState`). The controller never reads or acknowledges a late success. |
| `Unconfirmed` | The controller does not know if the scan stopped (`reason`: `AttemptsExhausted`, `Uncertain`, `NotFound`, `Unreachable` or `NoOperation`). |

The package records the scan as `Started` with the reason `ScanRevoked`.
The package does not record the cancellation state, because that state can
change after the package is frozen.

**Revocation is asynchronous.** It cannot undo source access or scanning
that the provider did before it stopped. The controller never reports a
scan as stopped without the confirmation of the provider. Evidence that the
run accepted before the revocation stays, with its attribution. If you
enable the scan again, the revoked operation does not continue. Only a new
run scans again.

**Unconfirmed termination.** When the cancellation is `Unconfirmed`, the
binding reservation records the termination as `Unconfirmed`. The next scan
of the binding is then `NotPerformed` with the reason
`PreviousScanUnterminated`, and the binding reports `ScanReady=False` with
the same reason. Only a compliance administrator can release the block. The
administrator sets `spec.assessment.scan.acknowledgedUnconfirmedScan` to
the exact scan. Follow the
[unconfirmed termination runbook](assessment-contract.md#unconfirmed-termination)
first.

## 7. Clean up

<!-- scan-walkthrough: cleanup -->
```sh
kubectl delete assessmentrequest scan-walkthrough --namespace team-a
kubectl delete compliancebinding scan-walkthrough
kubectl delete namespace team-a team-b
```

The runs stay until their retention ends, as other runs do.

## Dispositions in this walkthrough

| Run | Package disposition | Reason |
| --- | --- | --- |
| Scheduled (step 2) | `NotPerformed` | `TriggerNotAuthorized` |
| Request (step 3) | `NotPerformed` | `TriggerNotAuthorized` |
| `scan-walkthrough-1` (step 4) | `Completed` | `ResultAssessed` |
| `scan-walkthrough-narrow` (step 5, flag off) | `Completed` | `ScanScopeNarrower` |
| `scan-walkthrough-combined` (step 5, flag on) | `Completed` | `ResultAssessedWithExistingEvidence` |
| `scan-walkthrough-2` (step 6) | `Started` | `ScanRevoked` |

Other dispositions are `Requested` (a `Start` was or can have been sent,
and the provider reported no operation) and the other reasons in the
[scan disposition](assessment-contract.md#scan-disposition) table.

## Future Prowler CLI Job architecture

> **Design only. Not implemented. Not supported.** This change has no
> Prowler provider, no AWS target API and no AWS acceptance. The section
> records the planned shape (design 7) and the prerequisites that must come
> first. A separate change must propose each prerequisite.

A future Prowler provider is a small operator with temporary Jobs. Each Job
runs the Prowler command-line tool from a pinned image. The provider does
not need the Prowler user interface, its API, its database or its queue.
The flow is:

1. A compliance administrator authorizes an approved AWS target, through a
   cloud scope contract that does not exist yet.
2. The controller sends `Start` with the frozen input.
3. The operator records the operation durably, then starts one Job.
4. The Job runs the pinned Prowler image and writes a machine-readable
   report.
5. The operator converts the report to a result and stages it.
6. The controller reads, verifies and captures the result, then sends
   `Acknowledge`.
7. The operator removes the Job and the staged report.

The reference scan worker already has most of this shape:

| Reference scan worker | Future Prowler provider |
| --- | --- |
| One durable record (a ConfigMap) for each logical scan. The first writer wins, and each update has a resourceVersion precondition. | The same. |
| One suspended Job for each logical scan, with `backoffLimit` of `maxAttempts - 1` and `activeDeadlineSeconds` at most the frozen deadline. | The same. The Job runs a pinned Prowler image by digest, with fixed arguments from the provider configuration and the frozen input only. |
| The scan Pod reads the Kubernetes source with its own ServiceAccount. | Only the scan Job has the cloud workload identity. The operator and its worker never have cloud credentials. |
| The scan Pod writes a result from Deployment labels. | The operator converts the Prowler report. Denied regions, denied checks and execution errors stay separate from findings. |
| The worker removes the Job and the staged result after `Acknowledge`. | The same: no cleanup before the host acknowledges the captured result. |

Measure the resource use and the AWS API use before you set defaults.

### Follow-up prerequisites

Each item is a separate prerequisite. Each needs its own proposal, review
and evidence. None of them is part of this change, and none of them follows
from the synthetic walkthrough.

| Prerequisite | What it must establish | Why the namespace scan does not cover it |
| --- | --- | --- |
| **AWS scope** | A typed and bounded scope contract for AWS accounts and regions that a compliance administrator authorizes. It must include a scan input version with cloud subjects, and narrowing and revocation rules for cloud targets. | Scan input version 1 has only cluster and namespace subjects. Namespace selection never implies a cloud scope. The scan block takes no provider parameters. |
| **IAM** | A workload identity for the scan Jobs only, with no static keys. Read-only roles, approved centrally for each target. A trust policy that only the scan ServiceAccount satisfies. Least privilege for the pinned Prowler version, and an audit trail. | The reference worker reads the cluster with Kubernetes RBAC only. Revocation cannot undo cloud access that a Job already used. |
| **Report compatibility** | A pinned Prowler version and report format. A versioned map from its checks and report fields to the check content, the payload version and OSCAL. Report-version correlation. Severity thresholds and similar settings in versioned content, not in scanner flags. | The reference result comes from Deployment labels. Conformance shows protocol behavior only. It does not show that the findings of a report are true. |
| **Live Prowler acceptance** | Acceptance against a dedicated, disposable AWS account, with measured resource use and API use. | The `providers` group uses a kind cluster and the synthetic worker only. |
