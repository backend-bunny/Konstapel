# Assessment workflows

This page explains how platform operators and application teams run
assessments, read results and hand off namespace evidence. The
[assessment contract](assessment-contract.md) has the contract and its rules.
[S3 evidence](s3-evidence.md) describes storage, retention and the download
service.

Every YAML example on this page is a file in
`testdata/assessments/examples/valid/`. `TestWorkflowExamplesArePublishedFiles`
keeps them identical. `TestAssessmentExamplesAreAccepted` validates them
against the CRDs. `scripts/check-assessment-access.sh` applies them as the
identities named here on a disposable cluster.

## Who does what

| Step | Identity | Role |
| --- | --- | --- |
| Configure schedule and retention | platform administrator | writes `ComplianceBinding` (central, cluster-scoped) |
| Request a full-binding run, read and download any run | platform operator | `konstapel-assessment-operator` (ClusterRoleBinding) |
| Request an assessment of the own namespace, read and download it | application team | `konstapel-assessment-requester` (RoleBinding in that namespace only) |
| Create scheduled and team runs, write all status | controller | `konstapel-controller-assessments` |

Teams never see `AssessmentRun` objects, requests of other namespaces or
full-binding packages.

## Scheduled assessments

The `spec.assessment` field of the binding sets the cadence
(`testdata/assessments/examples/valid/binding-assessment.yaml`):

```yaml
# A binding with hourly snapshots and 30-day retention. enforcementEpoch is
# omitted: the konstapel-binding-enforcement-epoch policy maintains it.
apiVersion: compliance.erenius.io/v1alpha1
kind: ComplianceBinding
metadata:
  name: baseline-audit
spec:
  profileRef: {name: baseline}
  namespaceSelector: {}
  mode: Audit
  assessment:
    interval: 1h
    maxEvidenceAge: 2h
    collectionTimeout: 10m
    retention: 720h
```

Every `interval` the controller freezes the scope of the binding. It collects
evidence until the evidence is complete or `collectionTimeout` passes. Then it
exports the package and publishes it with the current `retention` of the
binding. Only one run for each binding is active at a time.

Missed due times coalesce into one run. The controller records the skipped
times as `gaps`. It never claims them as assessed.

To check progress, run:

```sh
kubectl get compliancebinding baseline-audit -o jsonpath='{.status.assessment.schedule}'
kubectl get compliancebinding baseline-audit -o jsonpath='{.status.assessment.current}'
```

`current` is the live evidence view. It shows completeness, outcome counts
and the next expiry. It is not a published snapshot. When no evidence backend
is configured or ready, scheduling is explicitly disabled (a limitation on
`current`).

## On-demand runs

A platform operator requests a full-binding snapshot
(`testdata/assessments/examples/valid/run-platform-binding.yaml`):

```yaml
# A platform operator requests a full-binding run. The trigger defaults to Manual.
apiVersion: compliance.erenius.io/v1alpha1
kind: AssessmentRun
metadata:
  generateName: baseline-audit-manual-
spec:
  bindingRef: {name: baseline-audit}
  scope: Binding
```

An application team requests its own namespace
(`testdata/assessments/examples/valid/request-team-a.yaml`):

```yaml
# An application team asks for an assessment of its own namespace.
apiVersion: compliance.erenius.io/v1alpha1
kind: AssessmentRequest
metadata:
  name: nightly-check
  namespace: team-a
spec:
  bindingRef: {name: baseline-audit}
```

Admission sets the requester from the authenticated user. It overwrites a
value that the client writes. The request waits in a queue behind the active
run of the binding. Then it resolves to a `Namespace`-scope run that the
controller creates. The scope of the run is frozen to the UID of that
namespace. To follow the request, run:

```sh
kubectl -n team-a get assessmentrequest nightly-check -o jsonpath='{.status.phase} {.status.artifactRef}{"\n"}'
```

`Completed` with an `artifactRef` means that the package is published.
`Rejected` (binding missing or the namespace not selected) and `Failed` give
the reason in the status conditions.

## Reading results

The `status.summary` of a run and the `status.summary` of the request report
what the package means:

| `summary.export` | `summary.evidence.completeness` | Meaning |
| --- | --- | --- |
| `Assessment` | `Complete` | Every expected check was attributable. Outcomes cover the frozen technical-check scope. Completeness does not establish a pass or whole-control compliance. |
| `Assessment` | `Incomplete` | A valid, published assessment. It records what it could not establish: missing, rejected or stale evidence, and limitations. The controller never upgrades it later. |
| `Assessment` | `NoTargets` | Nothing was in scope. This is not a pass. |
| `Diagnostic` | any | The system could not produce valid OSCAL, for example because the engine policy did not match pinned content. The package holds `diagnostic.json` with the reason and evidence counts. It holds no OSCAL. |
| `CaptureLost` | any | The system lost the frozen bytes before durable storage. Nothing is published under the identity of that run. A new run is necessary. |

The readiness of the engine (`EngineReady` on the binding) is never a
compliance result. Mapped checks provide bounded technical evidence. They do
not show whole-control or baseline compliance.

## Status from the command line

Status of implementation: partial. The `status` command reads the recorded
status and checks the identity of each run. The output shows the resources
that the command read and each read error. The project plans a text and JSON
report of the recorded evidence.

The `konstapel status` and `kubectl konstapel status` commands are the same
command. They read the recorded status with the kubeconfig credentials of the
caller. They have three views:

| Command | Requests |
| --- | --- |
| `status` | `list` of `compliancebindings`, in pages of 500 objects |
| `status binding NAME` | `get` of the binding `NAME`, then `get` of each run that the binding status references |
| `status run NAME` | `get` of the run `NAME` |

The binding view reads only the runs in `status.assessment.latestRun` and
`status.assessment.current.basis.run`. When the two references are equal, the
command reads the run one time. The command does not read other runs. It does
not use a newer or an older run in place of a referenced run.

The command makes sure that each run is the referenced run. The UID of the
run must be the UID of the reference. The run must name the binding. If the
run records a binding UID, that UID must be the UID of the binding. If a check
fails, the command does not show the run. It shows an error.

Each request has the time limit of `--request-timeout`. The default is 30
seconds. The command sends only `get` and `list` requests, and no discovery
request. It does not write a resource, start an assessment or read a Secret.
It does not send a request to a provider and does not download evidence.

| View | Permission in the group `compliance.erenius.io` |
| --- | --- |
| `status` | `list` on `compliancebindings` |
| `status binding NAME` | `get` on `compliancebindings` for `NAME`, and `get` on `assessmentruns` |
| `status run NAME` | `get` on `assessmentruns` |

The two resources are cluster-scoped. Bind the permissions with a
ClusterRoleBinding. A RoleBinding in a namespace does not give access to
them. The command has no namespace flag, and the namespace of the kubeconfig
context has no effect.

A named view does not need the `list` permission. A ClusterRole with
`resourceNames` can give access to some bindings only. The
[status reader roles](../examples/status/reader-rbac.yaml) are examples of
these permissions. The `konstapel-compliance-viewer` role gives the binding
permissions, but not the run permission. The `konstapel-assessment-operator`
role gives the run permission. It also gives the `create` and `delete`
permissions on runs.

If a read fails, the output keeps the information that the command read. The
output shows the error, and the command exits with status 1. The error is one
of these: `Forbidden`, `NotFound`, `Unauthorized`, `Timeout`, `Replaced`,
`OtherBinding`, `Unverifiable` or `Failed`. `Replaced` shows that the run name
now has a different UID. `OtherBinding` shows that the run is a run of a
different binding. `Unverifiable` shows that the reference has no name or no
UID.

A failed read is never an empty or a healthy result. The command does not try
the read again with different credentials. Exit status 0 shows that the
command read all the resources of the view. It is not a compliance result.
Each read shows a resource at the time of that read. The output is not an
atomic snapshot of the cluster.

## Namespace download handoff

1. **The platform gives the team access, once for each namespace:**

   ```sh
   kubectl -n team-a create rolebinding assessment-requester \
     --clusterrole=konstapel-assessment-requester --group=team-a-developers
   ```

2. **The team requests an assessment** with the example above. The team
   waits for `Completed`.

3. **The team downloads its package** from the download service. The token is
   for the `konstapel-download` audience:

   ```sh
   REQUEST_UID=$(kubectl -n team-a get assessmentrequest nightly-check -o jsonpath='{.metadata.uid}')
   DOWNLOAD_TOKEN=$(kubectl -n team-a create token ci-reader --audience konstapel-download)
   curl --cacert ca.crt -H "Authorization: Bearer $DOWNLOAD_TOKEN" -D headers.txt -o package.tar.gz \
     "https://<download-service>/v1/namespaces/team-a/assessmentrequests/nightly-check/download?uid=$REQUEST_UID"
   ```

   Here `ci-reader` is any service account in `team-a` whose subject the
   RoleBinding covers. People use a token with that audience from their
   identity provider.

4. **The team checks the bytes.** `headers.txt` carries
   `Repr-Digest: sha-256=:…:`. This value equals the published package digest
   of the request. `headers.txt` also carries `X-Konstapel-Published-At` and
   `X-Konstapel-Expires-At`. The archive unpacks to `descriptor.json` (scope
   `Namespace`, the namespace UID, completeness and outcomes). It also unpacks
   to the OSCAL documents and the evidence that `descriptor.json` inventories.

The same token cannot fetch the request of another namespace, the
full-binding run or a run by UID. Platform operators download any run with
`GET /v1/assessmentruns/<run uid>/download`.
If the package of a run carries
supporting documents, the operator also needs the document-read grant (see
[supporting evidence](../supporting-evidence.md#downloading-a-protected-package)).

A namespace package never carries supporting documents. If you remove the
RoleBinding, new downloads stop. The service serves a package until its
`expiresAt`. After that the run keeps a cleanup record until storage is
deleted (see [Retention](s3-evidence.md#retention)).
