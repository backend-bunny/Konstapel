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

## Namespace download handoff

1. **The platform gives the team access, once for each namespace:**

   ```sh
   kubectl -n team-a create rolebinding assessment-requester \
     --clusterrole=konstapel-assessment-requester --group=team-a-developers
   ```

2. **The team requests an assessment** with the example above. The team
   waits for `Completed`.

3. **The team downloads its package** from the download service. It uses a
   token that the identity provider issues for the `konstapel-download`
   audience:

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
