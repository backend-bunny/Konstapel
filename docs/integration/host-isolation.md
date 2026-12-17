# Linux host-isolation checks

This page tracks the host-isolation part (track 2) of the OpenSpec change
`expand-workload-policy-bundles`. The status is partial. Task 2.1 adds the
vendored upstream sources, five local checks and their Kyverno CLI tests.
Packaging, OSCAL mappings, live Audit and Deny tests and the release have
the status planned (tasks 2.2 to 2.4). No bundle, profile or binding can select these
checks yet. See the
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

**Containers.** `disallow-host-ports` reads all regular, init and ephemeral
containers. The Kubernetes API does not accept ports on an ephemeral
container, but the check also reads them. The other four checks read only
fields of the Pod. Pod templates cannot have ephemeral containers.

**Linux and Windows.** A Pod or template with `spec.os.name: windows` is
outside the Linux scope. Each check then gives a raw `pass`. An assessment must
record this result as not applicable, not as Linux coverage. The registration
of the checks (task 2.2) must apply this rule.

A Pod or template without
`spec.os.name` gets the Linux rules. This is a configuration convention. It
does not attest the operating system of the node.

**Namespaces.** The content has no namespace exclusion. No check has a
`namespaceSelector`, an `objectSelector`, `matchConditions` or a namespace
test in an expression. Only the selector of a `ComplianceBinding` selects the
targets.

A platform namespace, for example `kube-system`, gets the same
checks when a binding selects it. To remove a platform workload from scope,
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
  find content/host-isolation/variants -type f | LC_ALL=C sort
} | xargs sha256sum > content/host-isolation/SHA256SUMS
sha256sum -c content/host-isolation/SHA256SUMS
```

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

The live Audit and Deny tests and the background reports have the status
planned (task 2.3).

## Limits

- A `pass` result means that the workload spec does not request the host
  access. It does not show the isolation of the running container.
- Sysctls, `procMount`, volume types other than `hostPath` and Windows
  `hostProcess` containers are not in scope. Follow-up changes cover them.
- The checks do not give full control coverage. The OSCAL mappings (task 2.2)
  are partial.
