# Kyverno permissions for official bundles

Konstapel delivers its policies to a Kyverno installation that you install and
manage. On the pinned Kyverno release, the policies in the official bundles
need one grant that the Kyverno chart does not include. You apply the grant as
the Kyverno administrator. Konstapel never installs, changes or checks the
RBAC of Kyverno. Its own charts contain no Kyverno grant
(`TestPermissionMatrixGrantsAreKyvernoOwned`).

Without the grant, Kyverno continues to enforce and report. But every
delivered policy reports `RBACPermissionsGranted=False`. The binding then
stays `EngineReady=False` `ReplacementPending`. Its message names the missing
verbs (see [readiness diagnostics](targeting-api.md#readiness-diagnostics)).
This happens in `Audit` mode and in `Deny` mode. Audit is not
permission-free.

## What to grant

The project verified this grant for Kyverno chart 3.9.2 (Kyverno v1.19.2)
only. The [permission matrix](kyverno-permission-matrix.json) has the live
evidence and the reasons.

| Controller | Resource | Verbs | Why |
| --- | --- | --- | --- |
| reports controller | `pods/ephemeralcontainers` | `get`, `list`, `watch` | The readiness check of Kyverno (`RBACPermissionsGranted`) asks for these verbs on every resource that a policy with background evaluation matches. Konstapel always enables background evaluation. The delivered policies match the ephemeral-containers subresource. |
| admission controller | none | | Admission reads the object from the request. With no grant on the subresource, Deny still rejected privileged ephemeral containers. Audit still recorded them. |

The chart already binds the `view` role of Kubernetes to the reports
controller. This role covers Pods and workload controllers. Keep that
binding. Without it, the reports controller cannot scan, and readiness fails
on Pods too.

The example is
[`docs/examples/kyverno/reports-controller-ephemeralcontainers.yaml`](../examples/kyverno/reports-controller-ephemeralcontainers.yaml).
It is one ClusterRole with exactly those verbs. It carries the aggregation
label of the chart, `rbac.kyverno.io/aggregate-to-reports-controller: "true"`.
The reports-controller ClusterRole of the chart aggregates every role with
that label. Thus the example needs no binding.

The example has no `update`,
`patch` or wildcard. It has no role for the admission controller or for
Konstapel.
`TestKyvernoRBACExampleMatchesMatrix` keeps the example equal to
the matrix.

The upstream Kyverno test fixture that the acceptance environment applies
(`scripts/environment.sh`) grants more than this. It also gives the admission
controller `get`, `list`, `watch` and `update`. The matrix found that none of
these grants is required.

## Your installation's identities

The identities depend on how the administrator installed Kyverno. With the
3.9.2 chart:

| What | Chart default | Changes with |
| --- | --- | --- |
| Namespace | `kyverno` | the Helm release namespace |
| Reports-controller service account | `kyverno-reports-controller` | `nameOverride` (`<nameOverride>-reports-controller`) or `reportsController.rbac.serviceAccount.name`, but not the release name |
| Aggregating ClusterRole | `kyverno:reports-controller` | the release name and `fullnameOverride` (`<fullname>:reports-controller`, for example `policy-kyverno:reports-controller` for release `policy`) |
| Aggregation label | `rbac.kyverno.io/aggregate-to-reports-controller: "true"` | nothing in the chart. The second selector of the role includes the release name, so do not rely on it |

The project observed the defaults on a cluster. The variations come from
`helm template` of the pinned chart with another release name, namespace and
`nameOverride`.

With `reportsController.rbac.create=false`, the chart creates no service
account, no aggregating ClusterRole and no `view` binding. You manage the RBAC
of the reports controller yourself. Bind the ClusterRole of the example (the
aggregation label is then inert) to the service account that
`reportsController.rbac.serviceAccount.name` names. Do this in addition to
your `view` grant. The project checked this variant with `helm template`
only. It did not check it on a cluster.

Look up the identities. Do not assume them. Set `NS` to the namespace of
Kyverno:

```sh
NS=kyverno
# The reports controller's service account
SA=$(kubectl get deployment -n "$NS" -l app.kubernetes.io/component=reports-controller \
  -o jsonpath='{.items[0].spec.template.spec.serviceAccountName}')
echo "$SA"
# The aggregating ClusterRole and its selectors
kubectl get clusterrole -o json | jq -r '.items[] | select(.aggregationRule != null and (.metadata.name | endswith(":reports-controller")))
  | "\(.metadata.name) \(.aggregationRule.clusterRoleSelectors | map(.matchLabels) | tojson)"'
```

On the pinned chart, installed as `scripts/environment.sh` installs it:

```text
kyverno-reports-controller
kyverno:reports-controller [{"rbac.kyverno.io/aggregate-to-reports-controller":"true"},{"app.kubernetes.io/component":"reports-controller","app.kubernetes.io/instance":"kyverno","app.kubernetes.io/part-of":"kyverno"}]
```

If the first selector differs, change the label of the example to match it.

## Apply and verify

```sh
kubectl apply -f docs/examples/kyverno/reports-controller-ephemeralcontainers.yaml
for verb in get list watch update patch; do
  echo "$verb $(kubectl auth can-i "$verb" pods --subresource=ephemeralcontainers --as="system:serviceaccount:$NS:$SA")"
done
```

Aggregation takes a moment. When it is complete, the output is:

```text
get yes
list yes
watch yes
update no
patch no
```

`kubectl auth can-i` exits with a non-zero code for `no`. This is expected
here. Before the grant (chart RBAC only), all five are `no`. The same loop
with `--as=system:serviceaccount:$NS:kyverno-admission-controller` prints `no`
for every verb after the grant. The example does not change the admission
controller.

The project observed these outputs on a disposable kind cluster with the
pinned chart. It started from the own RBAC of the chart (the acceptance
fixture removed). See [Recorded verification](#recorded-verification).

To remove the grant, delete the same file. Kyverno reports the delivered
policies as not ready again only when it next recomputes their conditions. See
[remaining limitations](#remaining-limitations).

## After applying the grant

Kyverno 1.19.2 does not recompute `RBACPermissionsGranted` when RBAC changes.
It computes the condition when a user creates or updates a policy. The
informer resync does not help, because the policy-status handlers skip
updates with an unchanged `resourceVersion`. In the `resyncRepair` probe of
the matrix, every policy still reported `False` 20 minutes after the grant.
Earlier Kyverno releases ran the check again every 10 seconds through the
webhook watchdog. Kyverno removed it because it caused a SubjectAccessReview
storm ([kyverno/kyverno#17058](https://github.com/kyverno/kyverno/issues/17058)).

Nothing else triggers the check.

Thus Konstapel rechecks its own policies. While a current policy reports
`RBACPermissionsGranted` `False` or `Unknown`, the controller writes one
annotation on it:

```yaml
compliance.erenius.io/readiness-recheck: "3@2026-11-27T13:17:08Z" # attempt@time
```

Kyverno recomputes the conditions on that metadata-only update. When the
grant is in place, the next recheck makes the policy ready. The binding then
becomes `EngineReady=True` through ordinary reconciliation. You do not need to
restart Konstapel or Kyverno.

The recheck is bounded:

- **Schedule.** The first recheck comes 30 seconds after the controller
  creates the policy. The next rechecks follow 1, 2, 4 and 8 minutes after
  the previous recheck. After that, a recheck comes every 15 minutes while
  the failure continues. After you apply the grant, recovery waits for the
  next recheck. This is under a minute shortly after delivery. It is at most
  15 minutes for a policy that failed for a longer time. If the previous
  recheck is more than 30 minutes old, the schedule starts again. This
  happens when the policy was ready in between, or when the controller did
  not run.
- **Scope.** The controller rechecks only the current policies of the
  binding. They carry the ownership labels of Konstapel and a controller
  reference to the binding. They have the desired revision. The controller
  never writes ready policies, policies of other owners, retained earlier
  revisions or held policies. It also never writes for other readiness
  failures: `WebhookConfigured`, or a condition that Kyverno did not report.
- **Metadata only.** The write is a merge patch of that one annotation. It is
  conditional on the `resourceVersion` that the controller just read. The
  spec, generation, revision, enforcement epoch, labels, owner reference and
  other annotations do not change. The policy keeps its name and UID and
  enforces throughout. After an update conflict, the controller reads the
  policy again and decides again (at most three times for each reconcile).
  Thus it never overwrites a newer write.
- **Stops when ready.** The controller never rechecks a ready policy. Thus a
  working installation gets no writes.
- **Cost of a grant that never comes.** Each failing policy gets one
  annotation write every 15 minutes. Each write makes Kyverno run its
  permission check again. This check makes three SubjectAccessReviews (`get`,
  `list`, `watch`) for each resource that the policy matches.
- The controller logs each recheck at info level ("asked the engine to
  recheck policy readiness after a permission failure", with the policy and
  attempt).

To recheck at once and not wait, remove the annotation. That update alone
makes Kyverno recompute the conditions, and the schedule starts again:

```sh
kubectl annotate validatingpolicies -l compliance.erenius.io/binding-uid=<binding UID> \
  compliance.erenius.io/readiness-recheck-
```

Konstapel still never changes RBAC. It cannot know whether a grant is
present until Kyverno reports it.

`EngineReady=True` means only that Kyverno accepted the policies. Whether the
evidence is complete is a separate question (`status.assessment.current`,
see [Helm charts](../charts.md#external-engine-capabilities)).

### Remaining limitations

- **Konstapel does not notice the removal of a grant.** The controller never
  rechecks a ready policy. Kyverno continues to report
  `RBACPermissionsGranted=True` until the policy changes for another reason,
  such as a new revision. The binding then stays `EngineReady=True` while the
  grant is missing. Kyverno continues to enforce and report in both cases (see
  `enforcementWhileNotReady` in the matrix). The acceptance case records this
  as `removalVisible: false`.
- **One condition.** The controller rechecks only `RBACPermissionsGranted`.
- **One version.** The project verified only on Kyverno 1.19.2 that a
  metadata-only update makes Kyverno recompute the condition. By source
  inspection, Kyverno 1.20.0 has the same handlers. The project did not test
  it.
- **Upstream report pending.** An issue report to Kyverno about
  `RBACPermissionsGranted` that is not recomputed after RBAC changes is
  pending. There is no link yet.

## Other Kyverno versions

The matrix and these commands hold for chart 3.9.2 only. After a Kyverno
upgrade, or for a bundle that matches another subresource, run the probe
again (`flock /tmp/konstapel-live-cluster.lock devbox run --
scripts/kyverno-permission-matrix.sh OUTPUT`). The tests fail when the
subresources that the delivered policies match change.

The project verified the readiness recheck for Kyverno v1.19.2 (chart 3.9.2)
only. `TestLiveKyvernoPermissionRecovery` runs against the pinned chart. Thus
the `capabilities` acceptance group checks a Kyverno upgrade. It fails when a
recheck does not make a repaired policy ready. It also fails when Kyverno
notices the grant by itself. The second case means that the recheck may be
unnecessary.

## Recorded verification

On 2026-11-26, the project ran the commands on this page on a disposable kind
cluster (`scripts/environment.sh`, kind node `v1.37.0`, Kyverno chart 3.9.2).
It deleted the acceptance fixture, so only the RBAC of the chart remained. The
commands printed the outputs shown. These are the reports-controller service
account `kyverno-reports-controller` and the `kyverno:reports-controller`
selectors.

All five verbs were `no` before the grant. After the grant,
`get`, `list` and `watch` were `yes` and `update` and `patch` were `no`. The
admission controller had `no` for every verb. The aggregated
`kyverno:reports-controller` ClusterRole then contained exactly the rule of
the example.

When the project deleted the example, all five verbs returned to
`no`.

No CI workflow repeats this run.
`TestKyvernoRBACExampleMatchesMatrix` keeps the example and this page tied to
the matrix. The `reports-read-only` scenario of the matrix shows that the
grant makes the delivered policies ready. It applied an identical aggregated
role.

On 2026-11-27, the project verified the readiness recheck on the same setup
(kind node `v1.37.0`, Kyverno chart 3.9.2, chart RBAC only):

- **Before any product change**, Audit and Deny copies of the bundle policy
  reported `RBACPermissionsGranted=False`. An annotation-only patch while the
  grant was still missing left them `False`. After the project applied the
  example and `auth can-i` printed `yes`, they stayed `False` for 120 seconds
  without a change. A patch of only `compliance.erenius.io/readiness-recheck`
  made them `True` within two seconds. The spec, UID and generation stayed the
  same, and Deny still rejected a privileged Pod. When the project removed the
  grant again, the policies stayed `True` for the next 60 seconds. In a
  separate run, the remove-the-annotation command above made the one policy
  that it selected `True` at once. It left an unselected policy `False`.
- **Acceptance**: `TestLiveKyvernoPermissionRecovery` (the `capabilities`
  group, which CI runs for every pull request). An Audit binding and a Deny
  binding reported the missing `get`, `list` and `watch` on
  `pods/ephemeralcontainers` with their policy names. Deny continued to
  enforce. After a profile change, the earlier revisions stayed applied. The
  first recheck came 30 seconds after the controller created the replacements.
  It left them `False` because the grant was missing. 54 seconds after the
  project applied the example, the second recheck made both bindings ready.
  No restart was necessary, and the policy UIDs, revisions and owners stayed
  the same. Only then did the controller remove the earlier revisions. The
  controller wrote no further recheck in the next two minutes. The evidence of
  the Audit binding was `Complete` with one attributable failure. After the
  project removed the grant again, both bindings stayed ready
  (`removalVisible: false`).

