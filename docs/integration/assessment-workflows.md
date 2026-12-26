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

If the evidence destination of the binding is not available, the request
ends `Failed`. The `Published` condition has the reason
`DestinationUnavailable` and the message
`the evidence destination is unavailable`. The message does not name the
destination or show a storage error. The request keeps the reference to its
run. Ask the platform team to examine the run.

A run of content that the controller does not assess ends `Failed` with the
reason `UnsupportedContent`. Examples are a profile without `spec.baseline`
and content without named baselines. Nothing is frozen or published, and the
run is not tried again. After you migrate the profile, start a new
assessment
([Upgrade procedure for 0.7.0](../policy-bundles.md#upgrade-procedure-for-070)).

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

Status of implementation: implemented. The `status` command reads the recorded
status, checks the identity of each run and writes a text report or a JSON
report. The project plans the acceptance test with the real kubectl and a
recorded assessment.

The `konstapel status` and `kubectl konstapel status` commands are the same
command. They read the recorded status with the kubeconfig credentials of the
caller. They have three views:

| Command | Requests |
| --- | --- |
| `status` | `list` of `compliancebindings`, in pages of at most 500 objects |
| `status binding NAME` | `get` of the binding `NAME`, then `get` of each run that the binding status references |
| `status run NAME` | `get` of the run `NAME` |

Use `konstapel status` for the standalone program. Use `kubectl konstapel
status` for the plugin. The two commands have the same flags, output and exit
status. The flags are `--kubeconfig`, `--context`, `--request-timeout`,
`--query-timeout`, `--limit`, `--format` and `--verbose`.

The `--format` flag has the value `text` (default) or `json`. The `--verbose`
flag shows the full diagnostic text. It controls the text only. The JSON report and the exit status are the same with and
without `--verbose`.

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

The `status` overview has two more limits. The `--limit` flag is the maximum
number of bindings to read. The value must be positive. The default is 5000.

The `--query-timeout` flag is the total time limit for the full overview
query. The limit includes all pages and each retry of the Kubernetes client.
The default is 2 minutes. The `--request-timeout` flag is the limit for one
request. Each request can use only the time that remains of the total time
limit. The two limits do not apply to the named
views.

If the limit or the total time limit stops the command before the last
page, the report keeps the bindings that the command read. The report is
incomplete and the exit status is 1. The error is `LimitReached` or
`Timeout`.

If the command reads exactly `--limit` bindings and the API server has no next
page, the report is complete. The command never truncates the list without an
error.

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
`resourceNames` can give access to some bindings only.

Unless `resourceNames`
restricts `get` on `assessmentruns`, the permission lets the caller read any
named run. Knowing a name is not an authorization boundary. The
[status reader roles](../examples/status/reader-rbac.yaml) are examples of
these permissions. The `konstapel-compliance-viewer` role gives the binding
permissions, but not the run permission. The `konstapel-assessment-operator`
role gives the run permission. It also gives the `create` and `delete`
permissions on runs.

If a read fails, the output keeps the information that the command read. The
output shows the error, and the command exits with status 1. The error is one
of these: `Forbidden`, `NotFound`, `Unauthorized`, `Timeout`, `LimitReached`, `Replaced`,
`OtherBinding`, `Unverifiable` or `Failed`. `LimitReached` shows that the
overview stopped at `--limit` and more bindings exist. `Replaced` shows that the run name
now has a different UID. `OtherBinding` shows that the run is a run of a
different binding. `Unverifiable` shows that the reference has no name or no
UID.

A failed read is never an empty or a healthy result. The command does not try
the read again with different credentials. Each read shows a resource at the
time of that read. The output is not an atomic snapshot of the cluster.

Shell completion can give the `NAME` of `status binding NAME` and `status run
NAME`. It sends one `list` request with the credentials of the command line.

Completion of run names needs `list` on `assessmentruns`, cluster-wide. The
default status reader role does not give it. An administrator can grant it
with the optional role `konstapel-status-run-lister` in the same file. The `list` permission also lets the caller discover and read all
run objects in bulk, with their specs and statuses.

When the API server refuses the
request, completion gives no names. Type the name, and the named view works
with `get` only. See
[Shell completion](../policy-preview.md#shell-completion).

### Exit status and query completeness

Exit status 0 shows that the command completed the query. Every required read
succeeded and the command verified each run. Exit status 0 is not a compliance
result. The report can show failed checks, expired evidence or no evidence, and
the exit status is still 0. The command has no mode that uses the exit status
as a compliance gate.

Exit status 1 shows invalid input, a failed or unverified read, a timeout or a
failed write of the report. The report of an incomplete query has the line
`Query: INCOMPLETE` in text and `"complete": false` in JSON. A complete query
has no success line in the compact text. It lists each
error. It keeps the information that the command read.

### What the report shows

The report shows these parts apart from each other:

- **Recorded configuration.** The conditions `Resolved` and `EngineReady` of
  the binding. They show if the setup is ready. They never show evidence or
  compliance. A condition of an older observed generation has the mark `STALE`.
- **Current evidence.** The field `status.assessment.current` of the binding.
  It is the current view of the controller.
- **Historical record.** The summary of an `AssessmentRun`. It shows the run
  at its own time. The report labels each run as historical.
- **Scan and publication.** Each run shows the scan state and the publication
  state as two separate states. A successful publication does not show that the
  evidence is complete.

The current evidence follows these rules:

- If `current.basis.state` is `Expired`, `Changed`, `Unusable`, `Unknown` or
  `NoAssessment`, the counts are `unavailable`. The report never shows them as
  zero. It does not use an older successful run in their place.
- If the binding has no `status.assessment.current`, the report shows
  `unavailable`. An older controller does not write the field.
- If the basis is `Usable` and no evidence is attributable, the report shows
  `INCOMPLETE, NOT A CLEAN ASSESSMENT` and no outcome counts.
- A recorded expiry that is before the time of the query gives a `WARNING` line.
  The command shows the recorded value and the warning apart from each other.
  It does not change the state and does not evaluate the findings again.
- The report shows a recorded observation gap (`continuityLost`).

A run without `status.binding` shows `binding UID not recorded`. A run view
does not show if the run is the current basis of its binding. Use the binding
view for this. The report does not show the names of credential references.
It shows the ID of the publication destination only.

### Text examples

The default text is compact. It does not show identities, read time or
generations, and it has no footer when the query is complete. Use `--verbose`
for the full diagnostic text. The text has no color and no terminal control
code. It is the same on a terminal, in a file and in a pipe.

The overview shows one table of bindings. The column `CONFIG` is the
readiness of the setup. It is not evidence. The column `HISTORICAL RUN` is
the latest run, and it is not the current evidence. The notes show each
reason one time.

The binding `dev` has no current evidence. The binding `prod`
has usable evidence with two failed checks. The binding `staging` has an
expired basis:

```text
NAME     CONFIG        BASIS          EVIDENCE                       OUTCOMES        HISTORICAL RUN
dev      not recorded  none recorded  unavailable                    unavailable     -
prod     ready         Usable         Complete, 6 of 6 attributable  pass 4, fail 2  run-7
staging  not ready     Expired        unavailable                    unavailable     run-5

Notes:
  dev: Resolved: not recorded
  dev: EngineReady: not recorded
  dev: the binding status records no current evidence (no assessment.current): an older controller, or no evaluation yet
  staging: EngineReady: False, PolicyNotReady (1 policy is not ready) [STALE: observed generation 2, current generation 3]
  staging: Basis Expired: the counts are not known and are not zero: the evidence is older than maxEvidenceAge
```

The binding view shows short fields for the binding and a table of the runs
that its status references:

```text
ComplianceBinding prod
  Configuration:      ready (Resolved and EngineReady, not evidence)
  Current evidence (assessment.current, the controller view):
    Basis:     Usable (source LastAssessment, run run-7)
    Evidence:  Complete, 6 of 6 attributable
    Outcomes:  pass 4, fail 2
    Expires:   2026-12-18T11:30:00Z (recorded)
  Historical runs (each run at its own time, not the current evidence):
    RUN    ROLE                    PHASE      EVIDENCE                       OUTCOMES        SCAN           PUBLICATION
    run-7  latestRun,currentBasis  Completed  Complete, 6 of 6 attributable  pass 4, fail 2  NotAuthorized  Committed, Available
```

The run view shows one run:

```text
AssessmentRun run-7 (historical record, not the current evidence)
  Binding:      prod
  Phase:        Completed
  Scope:        Binding, trigger Scheduled
  Evidence:     Complete, 6 of 6 attributable
  Outcomes:     pass 4, fail 2
  Scan:         NotAuthorized
  Publication:  Committed, Available
This view does not show whether a run is the current basis of its binding. Use the binding view for that.
```

The option `--verbose` shows the read time, the UIDs, the generations, the
revisions, the capture windows, all conditions and the publication details.
The binding view with `--verbose` is:

```text
Read at: 2026-12-18T10:00:00Z (recorded status, not an atomic snapshot)
ComplianceBinding prod (uid b-prod, generation 3)
  Recorded configuration (readiness of the setup, not evidence):
    Resolved: True, Resolved
    EngineReady: True, AllReady
  Current evidence (assessment.current, the current view of the controller):
    Evaluated at: 2026-12-18T09:59:00Z
    Basis: Usable (source LastAssessment, run run-7)
    Evidence: Complete. Expected 6, attributable 6, missing 0, rejected 0, unresolved 0, stale scopes 0
    Outcomes: pass 4, fail 2, error 0, skip 0, accepted risk 0, not applicable 0, unknown 0
    Oldest source evaluation: 2026-12-18T09:30:00Z
    Next expiry (recorded): 2026-12-18T11:30:00Z
  Latest run: run-7 (historical)
AssessmentRun run-7 (uid r-7, latestRun, currentBasis)
  Historical record (this run at its own time, not the current evidence):
    Phase: Completed
    Binding: prod (uid b-prod)
    Scope: Binding, trigger Scheduled
    Frozen scope: 4 namespaces, revision rev-12
    Capture window: started 2026-12-18T07:00:00Z, closed 2026-12-18T08:00:00Z
    Evidence: Complete. Expected 6, attributable 6, missing 0, rejected 0, unresolved 0, stale scopes 0
    Outcomes: pass 4, fail 2, error 0, skip 0, accepted risk 0, not applicable 0, unknown 0
    Export: Assessment
    Oldest source evaluation: 2026-12-18T07:30:00Z
    Conditions: none recorded
    Scan: authorization NotAuthorized (ScanDisabled), trigger Scheduled, binding generation 3, 0 checks
    Publication: phase Committed, availability Available, cleanup NotDue, destination central, published 2026-12-18T08:00:00Z, expires 2027-03-11T18:00:00Z
    Publication is the storage state of the package. It does not show complete evidence.
Query: complete. Every required read succeeded. This is not a compliance verdict.
```

The test `TestStatusExamples` in `internal/usercmd` compares these examples
with the output of the command. The files are in
[`docs/examples/status`](../examples/status).

### Examples from a live cluster

The test `TestLiveStatusCLI` makes these examples on a live cluster. The
binding `status-cli-audit` selects one namespace. The latest run of the
binding started when the namespace had a privileged workload. After the run,
a workload that is not privileged replaced it. The current evidence shows
`pass 1`, and the historical run shows `fail 1`.

The test cluster does not have the admission policy
`konstapel-binding-enforcement-epoch`. Because of this, the notes show a
limitation. The run has no scan record, so the scan is `not recorded`. The
test replaces each time with `<time>`. It compares the output with the files
in [`docs/examples/status/live`](../examples/status/live).

The overview, for a caller with the role `konstapel-status-reader`:

```text
NAME              CONFIG  BASIS       EVIDENCE                       OUTCOMES        HISTORICAL RUN
status-cli-audit  ready   continuous  Complete, 1 of 1 attributable  pass 1, fail 0  status-cli-manual

Notes:
  status-cli-audit: Limitation: binding has no enforcementEpoch: install the konstapel-binding-enforcement-epoch admission policy, or every edit rotates engine policies
```

The binding view, for the same caller:

```text
ComplianceBinding status-cli-audit
  Target namespaces:  1
  Configuration:      ready (Resolved and EngineReady, not evidence)
  Current evidence (assessment.current, the controller view):
    Basis:     none recorded (continuous observation)
    Evidence:  Complete, 1 of 1 attributable
    Outcomes:  pass 1, fail 0
    Expires:   <time> (recorded)
  Notes:
    - Limitation: binding has no enforcementEpoch: install the konstapel-binding-enforcement-epoch admission policy, or every edit rotates engine policies
  Historical runs (each run at its own time, not the current evidence):
    RUN                ROLE       PHASE      EVIDENCE                       OUTCOMES        SCAN          PUBLICATION
    status-cli-manual  latestRun  Completed  Complete, 1 of 1 attributable  pass 0, fail 1  not recorded  Committed, Available
```

The run view, for the same caller:

```text
AssessmentRun status-cli-manual (historical record, not the current evidence)
  Binding:      status-cli-audit
  Phase:        Completed
  Scope:        Binding
  Evidence:     Complete, 1 of 1 attributable
  Outcomes:     pass 0, fail 1
  Scan:         not recorded
  Publication:  Committed, Available
This view does not show whether a run is the current basis of its binding. Use the binding view for that.
```

The binding view, for a caller with only the role
`konstapel-status-binding-reader`. The caller can read the binding, but not
the run. The command keeps the binding data and shows the error. It exits
with status 1:

```text
ComplianceBinding status-cli-audit
  Target namespaces:  1
  Configuration:      ready (Resolved and EngineReady, not evidence)
  Current evidence (assessment.current, the controller view):
    Basis:     none recorded (continuous observation)
    Evidence:  Complete, 1 of 1 attributable
    Outcomes:  pass 1, fail 0
    Expires:   <time> (recorded)
  Notes:
    - Limitation: binding has no enforcementEpoch: install the konstapel-binding-enforcement-epoch admission policy, or every edit rotates engine policies
AssessmentRun status-cli-manual (latestRun): not shown, see the error below
Error: Forbidden: get AssessmentRun status-cli-manual (latestRun): this needs get on assessmentruns (group compliance.erenius.io, cluster scope): assessmentruns.compliance.erenius.io "status-cli-manual" is forbidden: User "system:serviceaccount:status-cli-ci:status-cli-partial" cannot get resource "assessmentruns" in API group "compliance.erenius.io" at the cluster scope
Query: INCOMPLETE. 1 required reads failed or were not verified.
```

### JSON report

The option `--format json` writes one JSON document and nothing else to the
standard output. The command writes diagnostics to the standard error. The
document has these fields at the top level:

| Field | Meaning |
| --- | --- |
| `kind` | Always `KonstapelStatusReport`. |
| `schemaVersion` | The version of the schema. The value is `1`. |
| `view` | `overview`, `binding` or `run`. |
| `name` | The requested binding or run. The field is absent in the overview. |
| `readAt` | The time of the query, in UTC (RFC 3339). |
| `complete` | `true` if every required read succeeded. It is not a compliance result. |
| `bindings` | The bindings, in name order. |
| `runs` | The referenced runs, in field order. Each entry has `roles`, `ref`, `resolved` and `run`. The value of `run` is `null` if the read failed. |
| `errors` | The read errors with `reason`, `kind`, `name`, `verb`, `roles` and `message`. |

Each list is an array, also when it is empty. Identical observations give
identical output. The sample [`binding.json`](../examples/status/binding.json)
is a complete document.

Evidence and outcome blocks have the field
`availability` with the value `available` or `unavailable`. The field `counts`
is present only when the value is `available`. The field `reason` gives the
cause when the value is `unavailable`. The field `historical` of a run is
always `true`.

A change that removes or renames a field, or changes its meaning, increases
`schemaVersion`. A new field does not. Read only the fields that you need and
ignore the others.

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
