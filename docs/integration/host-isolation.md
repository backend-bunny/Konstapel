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

**Exception references.** The upstream expressions keep their
`exceptions.allowedValues` and `exceptions.allowedImages` references without
change. Only a Kyverno `PolicyException` can use them. The content itself
allows no path, port, image or namespace. Konstapel does not render these
references. Konstapel does not create native exception grants yet, as for
the [Linux hardening checks](linux-hardening.md).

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
the provider contract `konstapel-kyverno/v1` and the same minimum controller
version as `konstapel-linux-hardening`, `0.2.0`. The bundle has five
policies with one check each. The rule ID and the check ID of a policy are
the name of the policy. The bundle has no parameter schema. The bundle
carries the unchanged upstream sources, the licenses, the local CLI suites,
the OSCAL component definition and the pinned NIST catalog and Moderate
profile.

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
`konstapel-host-isolation` 0.1.0 release input: content digest `sha256:0879ce710f8eb9a8ce45e38fefd9811088aed1ee569b634114397fe51b84e67a`.
The real release must report this content digest. Change it only together
with a reviewed change to the files that the bundle ships.

The [release candidate](../policy-bundles.md#host-isolation-release-candidate-010) gives the release
manifest, the freeze results, the checklist and the verification commands.
Publication is pending until the owner authorizes it.

**Minimum controller.** The bundle declares the minimum controller version
`0.2.0`. On 2026-12-18 the code of the released controller `v0.2.0`
(commit `9515d61`) read a layer that the current release tool built. That
code verified the layer and its content and accepted the compatibility. It
found each of the five policies in the namespaced workload scope. It
rendered each policy in `Audit` and `Deny` with a namespace selector.

The same code refused the layer for a controller version `0.1.0`. A person
ran this check one time. No CI workflow repeats it. The rehearsal checks the
compatibility decision of the current code for `0.1.0`, `0.2.0-rc.1`,
`0.2.0` and `0.6.0`.

**Exceptions.** The release does not enable native exceptions. The
upstream `PolicyException` files are only test input of the Kyverno CLI
suites. The bundle delivers only the five policies, and the policies have no
parameters. A profile keeps the default eligibility `Forbidden`. The
[walkthrough](host-isolation-walkthrough.md) does not change it.

The vendored bundle does not change. `content/SHA256SUMS` and the files that
the released `konstapel-linux-hardening` versions pin keep their bytes.

## OSCAL mappings

The component definition maps each check to statements of the pinned NIST
SP 800-53 Rev 5 catalog. Each control is in the Moderate baseline. A
check never maps to a whole control. Each mapping is partial, configuration
level evidence.

| Check | `ac-6_smt` | `cm-6_smt.b` | `cm-7_smt.b` |
| --- | --- | --- | --- |
| `disallow-host-network` |  | yes |  |
| `disallow-host-pid` | yes | yes |  |
| `disallow-host-ipc` | yes | yes |  |
| `disallow-host-path` | yes | yes |  |
| `disallow-host-ports` |  | yes | yes |

The reasons for the mappings are:

- `ac-6_smt` (least privilege): a shared host process namespace, a shared
  host IPC namespace or a `hostPath` volume gives a process more access than
  the Pod needs.
- `cm-6_smt.b` (implement the configuration settings): each check observes
  one configuration setting of the workload.
- `cm-7_smt.b` (restrict the use of ports): `disallow-host-ports` restricts
  the use of ports of the node.

The component definition does not map `disallow-host-network` to `ac-6_smt`
or `cm-7_smt.b`. It does not map any check to `sc-7` or `sc-39`. The design
names only least privilege, configuration and functionality restrictions as
candidates. A later change can add other mappings after a review of the
control text.

Each rationale in the component definition states these limits:

- The check reads the configuration of the workload. It does not observe the
  state of the node or the runtime.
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
