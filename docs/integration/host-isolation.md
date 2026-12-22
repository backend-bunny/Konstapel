# Linux host-isolation checks

This page tracks the host-isolation part (track 2) of the OpenSpec change
`expand-workload-policy-bundles`. The status is partial. Task 2.1 adds the
vendored upstream sources, five local checks and their Kyverno CLI tests.
Task 2.2 packages the checks as the bundle `konstapel-host-isolation` and adds
the partial OSCAL mappings.

Task 2.3 adds the live Audit and Deny tests. Task 2.4 adds the
[Audit-to-Deny walkthrough](host-isolation-walkthrough.md) and the release
rehearsal. The release has the status planned. Nobody published the bundle,
so no profile can pin a released digest yet. See the
[implementation tasks](../../openspec/changes/expand-workload-policy-bundles/tasks.md).

Task 6.1 of `enable-independent-bundle-authoring` changed the bundle to
format v2 content with the named baseline `nist-800-53-rev5-moderate`. The
bundle now needs controller 0.7.0 or later. The checks and their OSCAL
mappings do not change. The checks stay Linux only.

## Checks

| Check | Setting | Result `fail` when |
| --- | --- | --- |
| `disallow-host-network` | `spec.hostNetwork` | The value is `true`. |
| `disallow-host-pid` | `spec.hostPID` | The value is `true`. |
| `disallow-host-ipc` | `spec.hostIPC` | The value is `true`. |
| `disallow-host-path` | `spec.volumes[*].hostPath` | A volume has a `hostPath` source, with any path and any type. |
| `disallow-host-ports` | `ports[*].hostPort` of regular, init and ephemeral containers | A port has a `hostPort` value that is not `0`. |

An omitted or `false` host namespace setting passes. An omitted or `0`
`hostPort` passes. The content does not allow a `hostPath` path or a nonzero
host port. `content/host-isolation/variants.json` records these strict
defaults for each check.

Each check is one `ValidatingPolicy` with one validation. Thus the engine
reports the outcome of each check independently.

The upstream policy
`disallow-host-namespaces` has one validation for three settings. Konstapel
divides it into three checks. Each check keeps one part of the upstream
expression without change. A failure of one host namespace check therefore
does not remove the results of the other two. Issue #362 shows that problem
for policies with more than one validation.

## Scope

**Workload forms.** The checks apply to Pod, ReplicationController,
Deployment, StatefulSet, DaemonSet, ReplicaSet, Job and CronJob. They read the
Pod spec or the Pod template of the workload.

**Operations.** The checks match CREATE and UPDATE of these kinds, and UPDATE
of `pods/ephemeralcontainers`. The engine evaluates an update of the ephemeral
containers against the full Pod. In Deny mode, the engine therefore rejects
that update for a Pod with a prohibited host setting.

**Engine filters.** Kyverno does not evaluate the admission of a kind or a
namespace that its `resourceFilters` configuration excludes. This is a
configuration of Kyverno, not of the content.

The default values of the Kyverno chart exclude `ReplicaSet` in all
namespaces. Thus `Deny` does not reject a ReplicaSet that you create directly.
This is a limitation, not a pass. Kyverno still evaluates the admission of
each Pod of that ReplicaSet. In the live test, `Deny` rejected each Pod, and
the ReplicaSet reported `FailedCreate`. The background results show the
ReplicaSet as `fail`, but they do not show admission enforcement.

The default values also exclude the namespaces `kube-system`, `kube-public`,
`kube-node-lease` and the Kyverno namespace. The selector of a binding does
not override these filters. The live tests do not examine these namespaces.
Konstapel does not change the configuration of Kyverno. For the verified
results, the risks and an optional, tested configuration that enables
ReplicaSet admission, see
[Kyverno resource filters](../charts.md#kyverno-resource-filters).

**Containers.** `disallow-host-ports` reads all regular, init and ephemeral
containers. The Kubernetes API does not accept ports on an ephemeral
container, but the check also reads them. The other four checks read only
fields of the Pod. Pod templates cannot have ephemeral containers.

**Linux and Windows.** A Pod or template with `spec.os.name: windows` is
outside the Linux scope. Each check then gives a raw `pass`. Assessment
records this result as not applicable, not as Linux coverage.

The collector reads the rule from the captured policy. A validation that uses
`variables.isWindowsPod` is Linux only, and all five checks do so. A test in
`internal/collector` keeps this true. The bundle registers no other rule for
Windows.

A Pod or template without
`spec.os.name` gets the Linux rules. This is a configuration convention. It
does not attest the operating system of the node.

**Namespaces.** The content has no namespace exclusion. No check has a
`namespaceSelector`, an `objectSelector`, `matchConditions` or a namespace
test in an expression. Only the selector of a `ComplianceBinding` selects the
targets.

A platform namespace, for example `kube-system`, gets the same
checks when a binding selects it. The engine filters of Kyverno can still
prevent the evaluation in that namespace (see the engine filters above). To remove a platform workload from scope,
change the selector of the binding. Alternatively, use the
[exception governance](policy-exceptions.md) when it supports these checks.

**Evidence and enforcement.** The OSCAL result of a check comes from the
Kyverno background policy report in the frozen capture of an assessment run.
Only the namespaces that the binding selects are in scope.

The mode `Deny`
enforces the binding at admission, but a rejection is not evidence. A
background result does not show that admission rejected a workload or will
reject it. The engine filters above apply to admission. The live tests do not
examine the namespaces that the default filters exclude.

**Exception references.** The upstream expressions keep their
`exceptions.allowedValues` and `exceptions.allowedImages` references without
change. Only a Kyverno `PolicyException` that an administrator creates
outside Konstapel can supply values for them. The content itself allows no
path, port, image or namespace.

Konstapel does not render these references
and does not create a `PolicyException`. The native exception grants of
Konstapel are not available for these checks. They wait for upstream Kyverno,
as for the [Linux hardening checks](linux-hardening.md), and each check keeps
the eligibility `Forbidden`.

The table gives the results that tests observed for these references.

| Level | Observed result |
| --- | --- |
| Kyverno CLI evaluation | The upstream CLI suites (`task policies:test`) run the upstream policies, which have the same exception expressions. An exception that lists `control:hostNetwork`, a `hostPath` path or a host port gave the result `pass` for that value. A value that the exception does not list gave `fail`. An exception without values for the whole resource gave `skip`. |
| Values without a test | No test uses the values `control:hostPID` or `control:hostIPC`. No test uses `exceptions.allowedImages`. |
| Admission | No test examined admission with a `PolicyException`. |
| Policy report | No test examined the policy report of a cluster with a `PolicyException`. |
| Konstapel assessment | No test examined an assessment with a `PolicyException`. The assessment counts the result that the policy report gives. No test examined if an assessment can identify a result that an exception changed. |

## Source layout

| Path | Content |
| --- | --- |
| `content/upstream/kyverno/disallow-host-namespaces/`, `.../disallow-host-path/`, `.../disallow-host-ports/` | The upstream directories, byte for byte: the policy, `artifacthub-pkg.yml`, the hidden `.kyverno-test*` CLI suites and the `.chainsaw-test` fixtures. |
| `content/upstream/kyverno/LICENSE` | The Apache-2.0 license. The file at the host-isolation revision has the same bytes as the file at the hardening revision. There is no upstream NOTICE file. |
| `content/host-isolation/sources.json` | The source repository, revision, URLs, license, policy checksums and the checks that come from each source. |
| `content/host-isolation/variants.json` | The local changes to each source, with the changed paths, the scope conventions and the strict defaults. |
| `content/host-isolation/variants/` | The five checks. The annotations `compliance.erenius.io/variant-of` and `compliance.erenius.io/source-sha256` identify the source of each check. |
| `content/host-isolation/component-definition.json` | The OSCAL component definition with the partial mappings. |
| `content/host-isolation/provenance.json` | The provenance record of the bundle. |
| `content/host-isolation/SHA256SUMS` | The checksums of all the preceding files. |

The sources come from
[`kyverno/policies` at `39ad3cebdfcd9da4cd8129f36ae9b0f4016d5d27`](https://github.com/kyverno/policies/tree/39ad3cebdfcd9da4cd8129f36ae9b0f4016d5d27/pod-security-vpol/baseline),
path `pod-security-vpol/baseline`.

`content/SHA256SUMS` does not list the host-isolation files. Its sha256 is
the identity of the vendored bundle, and that bundle does not include these
checks. Thus the vendored bundle identity does not change.

Each local check differs from its source only at the paths that
`variants.json` declares. The local changes are the Windows guard, the
division of the host namespace validation and the policy names. Some titles,
descriptions and messages also change.

### Update the sources

1. Get the new revision of `kyverno/policies` with `git fetch`.
2. Copy the three directories from `pod-security-vpol/baseline` without change.
3. Update the revision, URLs and checksums in `sources.json`.
4. Apply the declared changes to the five checks again.
5. Update the checksums in `variants.json`.
6. Make the checksum list again with the command that follows.
7. Run the tests in the next section.

```sh
{ echo content/upstream/kyverno/LICENSE
  find content/upstream/kyverno/disallow-host-namespaces \
    content/upstream/kyverno/disallow-host-path \
    content/upstream/kyverno/disallow-host-ports -type f | LC_ALL=C sort
  echo content/host-isolation/sources.json
  echo content/host-isolation/variants.json
  echo content/host-isolation/component-definition.json
  echo content/host-isolation/provenance.json
  find content/host-isolation/variants -type f | LC_ALL=C sort
} | xargs sha256sum > content/host-isolation/SHA256SUMS
sha256sum -c content/host-isolation/SHA256SUMS
```

## Bundle

`bundles/konstapel-host-isolation/definition.json` is the source
definition of the bundle `konstapel-host-isolation`, version `0.1.0`. It uses
the provider contract `konstapel-kyverno/v1` and the minimum controller
version `0.7.0`. The bundle has five
policies with one check each. The rule ID and the check ID of a policy are
the name of the policy. The bundle has no parameter schema. The bundle
carries the unchanged upstream sources, the licenses, the local CLI suites,
the OSCAL component definition and the pinned NIST catalog and Moderate
profile.

The definition is format v2 content (`konstapel.policy.bundle/v2`). It
declares one named baseline, `nist-800-53-rev5-moderate`. The payload puts
the OSCAL documents below `content/oscal/`, for example
`content/oscal/host-isolation/component-definition.json`. The component
definition has no `Framework_Short_Name` property, because the baseline name
is the C2P framework. A profile that pins this bundle must set
`spec.baseline: nist-800-53-rev5-moderate`.

A keyless rule in `bundles/official-sources.yaml` names the bundle. The
[permission matrix](kyverno-permission-matrix.json) covers its five policies.
A live run of `scripts/kyverno-permission-matrix.sh` on 2026-12-18 made that
matrix. A test pins this state.

The probe Pods in that run set no host setting. Thus the matrix shows the
permission and readiness behavior of the policies. It does not show the
result of each check.

**The bundle has no release.** Nobody published, tagged or signed it. A
release needs a separate dispatch of the release workflow after the owner
authorizes it.

### Release preparation

`TestReleaseRehearsalHostIsolation` (`cmd/bundlerelease`) runs the steps of
the release workflow for version `0.1.0` with disposable items only. See
[Release rehearsal](../policy-bundles.md#release-rehearsal-konstapel-host-isolation-010).
The manifest digest depends on the release commit. Thus the release input
is the content digest:
`konstapel-host-isolation` 0.1.0 release input: content digest `sha256:21b352c5cae2e4a0e1c33d0e8de93ce983fd53b21173058e9ce26dab7aca5790`.
The real release must report this content digest. Change it only together
with a reviewed change to the files that the bundle ships.

The superseded content digest of the format v1 candidate is
`sha256:057ba88d46413ba0c3d3340feaa0effc032d586dd9b357acbef00f04c36d8749`.

The [release candidate](../policy-bundles.md#host-isolation-release-candidate-010) gives the release
manifest, the freeze results, the checklist and the verification commands.
Publication is pending until the owner authorizes it.

**Minimum controller.** The bundle declares the minimum controller version
`0.7.0`. 0.7.0 is the first release that reads format v2 content. The earlier
format v1 candidate declared `0.2.0`. No release `0.7.0` exists yet. Thus no
released controller can use the format v2 content.

On 2026-12-18 the code of the released controller `v0.2.0`
(commit `9515d61`) read a layer of the format v1 candidate. That
code verified the layer and its content and accepted the compatibility. It
found each of the five policies in the namespaced workload scope. It
rendered each policy in `Audit` and `Deny` with a namespace selector.

The same code refused the layer for a controller version `0.1.0`. A person
ran this check one time. No CI workflow repeats it. That check does not apply
to the format v2 content. The rehearsal checks the compatibility decision of
the current code for `0.2.0`, `0.6.0`, `0.7.0-rc.1`, `0.7.0` and `0.8.0`.

**Exceptions.** The release does not enable native exceptions. The
upstream `PolicyException` files are only test input of the Kyverno CLI
suites. The bundle delivers only the five policies, and the policies have no
parameters. A profile keeps the default eligibility `Forbidden`. The
[walkthrough](host-isolation-walkthrough.md) does not change it.

The vendored bundle does not change. `content/SHA256SUMS` and the files that
the released `konstapel-linux-hardening` versions pin keep their bytes.

## OSCAL mappings

The component definition maps each check to statements of the pinned NIST
SP 800-53 Rev 5.2.0 catalog. Each control is in the Moderate baseline that
the bundle selects. A check never maps to a whole control. Each mapping is
partial, configuration level evidence.

On 2026-12-20 the owner accepted
each mapping after a review of the exact statement text. Refer to the
[OSCAL mapping review](../../openspec/changes/expand-workload-policy-bundles/oscal-mapping-review.md).
A test compares each mapped statement with the reviewed catalog text.

| Check | `ac-6_smt` | `cm-6_smt.b` | `cm-7_smt.b` |
| --- | --- | --- | --- |
| `disallow-host-network` | yes | yes | yes, with a condition |
| `disallow-host-pid` | yes | yes |  |
| `disallow-host-ipc` | yes | yes |  |
| `disallow-host-path` | yes | yes |  |
| `disallow-host-ports` |  | yes | yes, with a condition |

The reasons for the mappings are:

- `ac-6_smt` (least privilege): a shared host process namespace gives a
  process more access to the node than the Pod needs. A shared host IPC
  namespace and a `hostPath` volume do the same. A prohibition of the host network namespace
  decreases the access of the workload to the network facilities of the host.
  Each check removes one access path. The mapping does not prove least
  privilege. `disallow-host-network` does not prevent the capture of network
  traffic, and it does not give network isolation.
- `cm-6_smt.b` (implement the configuration settings): each check observes
  one selected configuration setting of the workload. This is evidence that
  the workload implements the setting. It does not prove that the
  organization established an adequate baseline (`cm-6_smt.a`).
- `cm-7_smt.b` (prohibit or restrict functions and ports): the mapping
  applies only when the organization lists the use in its value of the
  parameter `cm-7_prm_2`. The checks do not read that value, and they do
  not show that the organization assigned it.
  `disallow-host-ports` covers only the `hostPort` field. A workload with
  `hostNetwork: true` can use node ports without a `hostPort` field.
  `disallow-host-network` supports a prohibition of the host network
  namespace that the organization defines. It does not restrict all exposure
  of node ports, for example through `NodePort` or `LoadBalancer` Services.

The component definition sets no organization-defined parameter. The
component definition does not map a check to AC-4, SC-7, SC-7(5), SC-39, SC-4,
AC-3 or AC-6(10). The checks read fields of a workload. They do not observe
information flow, network traffic, interfaces, boundary devices or the
execution domains of the kernel. The review found no supported reason for
these mappings.

Each rationale in the component definition states these limits:

- The check reads the configuration of the workload. It does not observe the
  state of the node or the runtime.
- The evidence is the result of the background policy report for the
  namespaces that the binding selects. Kyverno `resourceFilters` can exclude
  kinds and namespaces from admission. A background result does not show
  admission enforcement (see [Scope](#scope)).
- The check keeps an upstream exception reference. Konstapel creates no
  `PolicyException`, and no test observed one in admission, a policy report
  or an assessment.
- An explicit Windows workload is not applicable.
- The check does not establish a full control or the Moderate baseline.

The number of checks is not control credit. Each check keeps its own result.
A mapping that several checks share does not multiply the credit of a
control.

## Tests

`go test ./internal/hostisolation` does these static checks:

- The checksum list covers exactly the host-isolation files, and each
  checksum is correct.
- `content/SHA256SUMS` lists no host-isolation file.
- The source records agree with the vendored files and the pinned revision.
- Each check is a `policies.kyverno.io/v1` `ValidatingPolicy` with one
  validation.
- Each check differs from its source only as declared. Its expression is the
  source expression, or one part of it, after the Windows guard.
- Each check reads only its own host setting.
- The match rules are the same as in the source. No check has a namespace,
  object or condition filter.
- The bundle builds again to the same digests. It passes the shared content
  validation, which resolves each control and statement in the packaged
  catalog and Moderate profile.
- Each mapped statement ID is a part of the pinned catalog. It belongs to
  the mapped control and has the text that the owner accepted. Each mapped
  control is in the Moderate profile. The mapping set equals the approved
  set. The rationales state the limits of the evidence.
- The mappings equal the reviewed table. The shared validation rejects six
  broken documents. Each one has a statement that is not in the catalog, a
  statement of another control, or a control that is not in the catalog. The
  others have a control outside the Moderate baseline, a check without a
  `Check_Id`, or an undeclared rule.
- The packaged checksum list matches the payload. The bundle carries the
  files that `content/host-isolation/SHA256SUMS` pins with the same bytes.
- The digest of the vendored bundle does not change.
- The official sources name the bundle, and the permission matrix covers its policies.
- The generated CLI fixtures are current. Each subject has one expected
  result for each check.

`task policies:test` runs the upstream CLI suites and the generated suites in
`testdata/host-isolation`:

- `forms`: all eight workload forms, with an omitted, a Linux and a Windows
  OS. The cases have no host settings, explicit `false` and `0` values, each
  check as the only failure, two mixed failures and all five failures. The
  suite also runs the unchanged upstream `disallow-host-namespaces` policy.
  For a Linux workload, the upstream policy fails only when one or more of
  the three host namespace checks fail.
- `values`: `hostPath` volumes with different paths, types and positions.
  `hostPort` values `0`, `1`, `80` and `65535` in regular, init and ephemeral
  containers. Pods with ephemeral containers. Subjects in `kube-system`.

Go models in `internal/hostisolation/fixtures_test.go` give the expected
results. To make the fixtures again after a change, run this command:

```sh
go test ./internal/hostisolation -run TestCLIFixtures -update
```

`TestLiveBundlesHostIsolationMatrix` in the `bundles` acceptance group runs
the checks with Kyverno in a disposable cluster:

- The test builds and signs the bundle and serves it from a disposable
  registry. One profile selects the five checks. A Deny binding selects one
  namespace. An Audit binding with assessments selects another namespace.
- The cases are no host access, each check as the only failure, and a host
  port on an init container. Other cases are two mixed failures, all five
  failures, and a Windows workload with a `hostPath` volume and a host port.
  No node matches the node selector of the Pods, so no host setting gets to a
  node.
- Deny: the API server rejects a Pod, a Deployment and a CronJob of a case
  when a check fails. The rejection names exactly the failing checks. An
  update of the ephemeral containers of an existing Pod gets the same result.
- Audit: the API server accepts all cases and all ephemeral container
  updates. A Pod, a Deployment and its ReplicaSet of each case exist before
  the policies. The test makes sure that Audit does not remove or change
  them.
- The scheduled run attributes each check on each subject to its own report
  result, policy, binding and revision. The result of a Windows subject is not
  applicable. The run is complete, and the counts are exact.
- The package replays to the same evaluation. Its OSCAL subjects and findings
  agree with the results. Each mapped statement has one finding.
- The test removes a sibling result, a report or fresh evidence from the
  frozen capture of the run. The affected results then become missing or
  rejected, and the run becomes incomplete. A missing result is never a pass.

`TestLiveBundlesHostIsolationWalkthrough` in the `bundles` acceptance group
runs each command block of the
[Audit-to-Deny walkthrough](host-isolation-walkthrough.md) as written and
compares the output. `TestHostIsolationWalkthroughDocumentIsRunnable` keeps
the page and the live test in step without a cluster.

`TestReleaseRehearsalHostIsolation` runs the release steps with a
disposable registry and a key for one run only. It checks the provenance,
the signatures, a second build, the content pin, the sources, the licenses,
the controller compatibility and the absence of exception settings.

`go test ./internal/collector -run HostIsolation` exports the same matrix
without a cluster. The packages record their evaluation inputs and replay to
the same evaluation. Missing and stale results stay in the OSCAL subjects
without an outcome. When all checks pass, no finding claims a statement.

## Limits

- A `pass` result means that the workload spec does not request the host
  access. It does not show the isolation of the running container.
- Sysctls, `procMount`, volume types other than `hostPath` and Windows
  `hostProcess` containers are not in scope. Follow-up changes cover them.
- The checks do not give full control coverage. The OSCAL mappings are
  partial.
- A `pass` result is configuration evidence. It is not evidence of the node
  or the runtime. A missing, stale or ambiguous result stays incomplete. It is
  never an inferred pass.
