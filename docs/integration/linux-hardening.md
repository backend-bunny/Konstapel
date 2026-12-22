# Linux workload hardening bundle

This page tracks `add-linux-workload-hardening-bundle`. The four upstream
policies and Konstapel variants are vendored and tested. The controller serves
them together with the original privileged-container check. The work includes
bounded NIST mappings, saved-evidence conversion and rendered targeting tests.
It also includes live admission coverage, with the user-namespace case, and
background assessment with Windows applicability.

Exception integration (group 5) stays disabled behind the
[policy-exception compatibility gates](policy-exceptions.md). The final
combined acceptance (group 6) depends on it. See the
[implementation tasks](../../openspec/changes/add-linux-workload-hardening-bundle/tasks.md).

**Policy families.** Every claim on this page applies to the vendored bundle
and OCI 0.1.0 (two-validation checks, one outcome per check), unless it says
OCI 0.2.0. OCI 0.2.0 ships the single-validation split, and you must select it
explicitly
([Independently reported revision](#independently-reported-revision-oci-020)).
OCI 0.1.0 is format v1 content, and it does not resolve on controller 0.7.0
and later.

The historical acceptance recorded in the original change (groups 1-4) ran on
the original family. Its exception requirements (group 5) and combined
acceptance (group 6) remain open and blocked on upstream Kyverno for both
families. Old policy IDs on a 0.2.0 pin fail with `UnknownPolicy`
(`TestHardeningPinEditInPlace`). They never resolve to part of the split.

## Source layout

| Path | Content |
| --- | --- |
| `content/upstream/kyverno/<check>/` | The upstream directory, byte for byte: the policy, `artifacthub-pkg.yml`, and the hidden `.kyverno-test*` CLI suites and `.chainsaw-test` fixtures. |
| `content/upstream/kyverno/LICENSE` | The Apache-2.0 license, shared with the first loop's check (same upstream revision, identical bytes). There is no upstream NOTICE file. |
| `content/linux-hardening/sources.json` | Source URL, path, license, checksums (each also matching the research table), stable check and sub-validation identities, and declared test aids. |
| `content/SHA256SUMS` | Covers every vendored file and `sources.json`. `task content:check` verifies it. |
| `docs/integration/hardening-upstream-cli.json` | The upstream CLI results (task 1.3). |

The four checks come from [`kyverno/policies` at
`fac1ccda72ab53594921ca1c040ac90b80afadcd`](https://github.com/kyverno/policies/tree/fac1ccda72ab53594921ca1c040ac90b80afadcd/pod-security-vpol/restricted),
the revision pinned by the [research](../research/next-policy-bundle.md):

| Check (logical identity) | Sub-validations (`cel.validationIndex`) |
| --- | --- |
| `disallow-privilege-escalation` | 0 `no-escalation` |
| `disallow-capabilities-strict` | 0 `drop-all`, 1 `add-net-bind-service-only` |
| `require-run-as-nonroot` | 0 `run-as-non-root` |
| `restrict-seccomp-strict` | 0 `pod-profile-type`, 1 `container-profile-type` |

The identity of a check is its policy name, as for
`disallow-privileged-containers` of the first loop. A sub-validation ID is
`<check>.<name>`. Its key is the index of the validation, which Kyverno
reports as `cel.validationIndex`. Binding instance names and enforcement
revisions are separate identities. The bundle composes
`disallow-privileged-containers` by reference and does not vendor it again.

`disallow-capabilities-strict/.kyverno-test/adding-capabilities-strict.yaml`
is an upstream **test aid**: a Pod-only policy that checks added capabilities
only. `sources.json` records it as a fixture aid. It is never shipped, and
its CLI results are counted separately.

All shipped policies, the test aid and the fixture exceptions are new-group
`policies.kyverno.io/v1`. `internal/hardening` tests enforce this.

### Runtime annotations

Every source policy carries these upstream annotations:
- `policies.kyverno.io/minversion: 1.19.1`
- `kyverno.io/kyverno-version: 1.14.0`
- `kyverno.io/kubernetes-version: "1.30+"`
- category `Pod Security Standards (Restricted) in ValidatingPolicy`, severity `medium`, subject `Pod`

They also set `validationActions: [Audit]` and enable background evaluation.

These annotations are upstream descriptions, not the tested matrix of
Konstapel. The current runtime pins of Konstapel are in `scripts/runtime.env`.
`docs/integration/versions.json` records the original validation environment.
Rendering sets the enforcement mode (Audit or Deny) for each binding.

## Upstream CLI suites (task 1.3)

```sh
for c in disallow-privilege-escalation require-run-as-nonroot disallow-capabilities-strict restrict-seccomp-strict; do
  devbox run -- kyverno test content/upstream/kyverno/$c --require-tests --remove-color
done
```

`task policies:test` runs every vendored suite, including these.
[hardening-upstream-cli.json](hardening-upstream-cli.json) records the
2026-11-06 run with the pinned Devbox Kyverno CLI v1.19.2, one row per
result:

| Check | Matched | Failed | Suites |
| --- | ---: | ---: | --- |
| `disallow-privilege-escalation` | 50 | 0 | `.kyverno-test`, `-controllers`, `-exceptions` |
| `require-run-as-nonroot` | 113 | 0 | those three plus `.kyverno-test-regressions` |
| `disallow-capabilities-strict` | 156 (80 shipped policy, 76 helper) | 0 | `.kyverno-test`, `-controllers`, `-exceptions` |
| `restrict-seccomp-strict` | 78 | 0 | `.kyverno-test`, `-controllers`, `-exceptions` |

The totals match the independent run of the research.

The capabilities total is **not deterministic** between CLI runs. Repeated
runs report 152–159 results, always with 0 failures. The shipped policy
always contributes exactly 80.

The variation is only in extra
`Pass / Excluded` rows. The CLI emits these rows for the Pod-only
`adding-capabilities-strict` test aid on controller resources. The 72
ordinary results of the test aid are stable. Compare the per-policy counts of
the shipped policy, not the suite total.

## Local variants

Konstapel ships its own variant of each check: `content/linux-hardening/variants/<check>.yaml`.
The vendored originals stay byte for byte under `content/upstream/kyverno/`.
`content/linux-hardening/variants.json` records the checksum of each variant,
its source and the source checksum. It also records every intentional change,
with the policy paths that the change touches.

Each variant carries two provenance annotations:
`compliance.erenius.io/variant-of` and `compliance.erenius.io/source-sha256`.
The `internal/hardening` tests fail if a variant differs from its source in a
place that `variants.json` does not declare. They also fail if a checksum
drifts. The logical check identity (`metadata.name`) does not change.

| Check | Expression changes |
| --- | --- |
| `disallow-privilege-escalation` | none |
| `disallow-capabilities-strict` | none |
| `restrict-seccomp-strict` | none |
| `require-run-as-nonroot` | **removes the `spec.hostUsers: false` bypass** and **adds the Windows guard**. The description and message say so. |

### OS convention

- **Explicit Windows is out of scope.** A Pod or template with
  `spec.os.name: windows` short-circuits every validation of all four checks,
  through the same `isWindowsPod` variable. The upstream non-root policy had
  no such guard. The engine then reports a raw `pass`. Assessment must record
  such a workload as outside Linux scope, never as passing Linux coverage or
  as accepted risk (task 4.5).
- **An omitted OS gets the Linux rules.** This is a convention about
  configuration. It does not attest which OS the node actually runs.
- **Templates:** `variables.podSpec` extracts the Pod spec from Pods,
  controller templates and CronJob job templates, so the convention applies
  to every matched form.

### Non-root without a user-namespace bypass

Every container must set `runAsNonRoot: true` or inherit it from the Pod.
Explicit `false` fails at either level. `hostUsers: false` no longer exempts
a Pod: a workload that cannot run as non-root needs a recorded,
centrally permitted exception. The variant treats null `initContainers` and
`ephemeralContainers` lists as empty, as upstream does.

### CLI fixtures

| Fixture | Covers |
| --- | --- |
| `testdata/linux-hardening/forms/` (generated by `go test ./internal/hardening -run TestWorkloadFormsFixtures -update`) | All four variants against Pod, Deployment, DaemonSet, StatefulSet, ReplicaSet, ReplicationController, Job and CronJob forms. Each form has a compliant spec and one violation per check, each with an omitted, Linux and Windows OS. 448 results. Each check fails only its own violation, and never on Windows. |
| `testdata/linux-hardening/nonroot/variant/` | The non-root variant on 26 cases. The cases cover regular, init and ephemeral containers, Pod-level and container inheritance, and explicit false at each level. They also cover null lists, `hostUsers` true and false with and without the flag, and Linux and Windows OS. They also cover Deployment, StatefulSet and CronJob templates. |
| `testdata/linux-hardening/nonroot/upstream/` | The **unmodified upstream** policy on the same resources, with the results of upstream. It shows the 8 intentional differences. In 5 `hostUsers: false` cases, upstream passes and the variant fails. In 3 Windows cases, upstream fails and the variant leaves the case out of scope. |

| `testdata/linux-hardening/escalation/` | `allowPrivilegeEscalation` `false`, `true`, missing, and no securityContext, on regular, init and ephemeral containers in Pod, Deployment and CronJob forms (ephemeral on Pods only). Also a Pod-level value, which is not inherited, and Windows. 42 cases. |
| `testdata/linux-hardening/capabilities/` | The combined shipped policy on the full cross-product of `drop` {`ALL`, `all`, `NET_RAW`, `NET_RAW`+`ALL`, empty, unset} × `add` {unset, empty, `NET_BIND_SERVICE`, `net_bind_service`, `SYS_ADMIN`, `NET_BIND_SERVICE`+`SYS_ADMIN`} for every container class and form, plus no securityContext and Windows. 266 cases. |
| `testdata/linux-hardening/seccomp/` | Pod-level × container `seccompProfile.type` in {unset, `RuntimeDefault`, `Localhost`, `Unconfined`} for every container class and form, plus Windows. 119 cases. |

`go test ./internal/hardening -run TestCheckMatrices -update` generates the
escalation, capabilities and seccomp fixtures. Their expected results come
from a small Go model of the intended semantics in `matrices_test.go`. The
model was written independently of the policy expressions. It states:
- escalation: only an explicit `false` passes.
- capabilities: `drop` must contain the exact string `ALL`, and every addition
  must be exactly `NET_BIND_SERVICE`.
- seccomp: a Pod-level type must be allowed if set, and each container must
  set or inherit `RuntimeDefault` or `Localhost`.

The CLI must agree with the model on every case. A single flipped
expectation fails the suite.

`task policies:test` runs all of these.
[hardening-variant-cli.json](hardening-variant-cli.json) records the result
of each suite together with the **sha256 of every variant tested**. If a
variant changes, a test fails until the suites run again and the evidence is
recorded again.

## Coverage and limits

The CLI evidence above shows how the **variant sources** evaluate submitted
configuration. It does not show:

- **Rendered behavior.**
  [Background assessment and rollout](#background-assessment-and-rollout-tasks-4446)
  covers binding instances (Audit or Deny mode, namespace selector,
  provenance), live admission, `UPDATE` and ephemeral-container requests, and
  background reports.
- **Runtime behavior.** No check observes the effective UID, the effective
  capability set, privilege transitions, or the contents of a `Localhost`
  seccomp profile and the filtering it applies. A pass means the workload
  *requested* the setting.
- **Node OS.** An omitted `spec.os.name` gets the Linux rules by convention.
  This does not attest the OS of the node that runs the Pod. Explicit Windows
  workloads produce a raw `pass`, which assessment records as not applicable,
  never as passing coverage (see below).
- **Fine-grained waivers.** (This applies to the vendored bundle and 0.1.0.
  Version 0.2.0 splits each pair, so a waiver covers one validation. See its
  section.) Exceptions are whole-policy: an exception for
  `disallow-capabilities-strict` waives both its `drop-all` and
  `add-net-bind-service-only` validations for the selected workloads. The
  upstream `images` and `allowedValues` hooks remain in the expressions, but
  Konstapel never renders them in native exceptions (design §3–4).
- **Full controls.** The NIST mappings (group 3) describe partial,
  configuration-level evidence. No pass, alone or combined, establishes full
  control or Moderate-baseline satisfaction.

The only local *semantic* change is in `require-run-as-nonroot`: it removes
the `hostUsers: false` bypass and adds the Windows guard. The other three
variants keep the upstream expressions unchanged and add provenance
annotations only. `variants.json` and its test pin this.

## Serving

The vendored bundle of the controller (`konstapel-vendored`, pinned by the
sha256 of `content/SHA256SUMS`) serves the checks in
`assessment.ShippedPolicies`:

| Logical policy (profile `policies[].name`) | Served source |
| --- | --- |
| `disallow-privileged-containers` | the first loop's upstream policy, unchanged and referenced, not copied |
| `disallow-privilege-escalation`, `disallow-capabilities-strict`, `require-run-as-nonroot`, `restrict-seccomp-strict` | the Konstapel variant in `content/linux-hardening/variants/` |

A profile selects any of them by name. Each binding renders one engine
policy per selected check. Each rendered instance carries:
- the logical policy name, `compliance.erenius.io/source-digest` (the sha256
  of the variant), the bundle digest and its own revision.
- the Audit or Deny mode of the binding, background evaluation, and the
  unchanged workload rules, variables and validations of the source.

`internal/hardening/serve_test.go` checks this for a whole-bundle profile
under an Audit and a Deny binding.

### Rendered bundle instances (task 4.1)

`testdata/linux-hardening/rendered/` holds the four checks rendered through a
`linux-hardening` profile with two bindings: `audit-all` (empty selector:
every namespace, Audit) and `deny-production` (`environment: production`,
Deny). These eight golden policies are the input of a generated Kyverno CLI
test. The workloads in each namespace are one compliant Pod, one Pod for each
violated check, and a CronJob template that violates all four checks. This
gives 96 expected results. In each namespace that a binding selects, each
check fails only the workloads that violate it. In other namespaces, the
check is skipped.

`TestRenderedBundleInstances` checks every instance in Go:
- it is a `policies.kyverno.io/v1` `ValidatingPolicy` with background
  evaluation and exactly the mode of the binding.
- it carries revision, logical-policy and source-digest provenance.
- its resource rules are the same as in the variant.
- `matchConstraints` holds only those rules and the namespace selector.
  Rendering adds no `matchConditions`. Thus there are no hidden exclusions.
- its namespace selector selects exactly the namespaces of the binding. This
  covers a limitation of the Kyverno 1.19 CLI: a resource that the selector
  excludes passes any expected result.

The rendered names and annotations derive from the bundle digest. After any
`content/` change, regenerate them with
`go test ./internal/hardening -run TestRenderedBundleFixtures -update`,
together with the targeting goldens.

### Live admission (task 4.2)

`TestLiveHardeningAdmission` (`internal/controller`, `live` tag) is part of
`scripts/targeting-live.sh`, so `task acceptance` runs it. The in-process
controller serves the vendored bundle. The test binds a profile of the four
checks in Deny mode to `hz-deny` and in Audit mode to `hz-audit`. Then it
waits until both bindings are engine-ready.

In `hz-deny`, the test violates each check on its own in:
- a Pod, a Deployment template and a CronJob template.
- an init container.
- an UPDATE that turns an existing compliant Deployment non-compliant.
- an ephemeral container added through the `pods/ephemeralcontainers`
  subresource to a running compliant Pod.

Every one of the 24 attempts is denied. The denial names the rendered engine
policy of that check and no other. Compliant Pods, Deployments, CronJobs and
ephemeral containers are admitted. In `hz-audit`, a Pod that violates all
four checks is admitted. The test removes its bindings and profile and waits
until their policies are withdrawn. Its evidence goes to `<output>/live/TestLiveHardeningAdmission.json`.

**Kyverno engine filters.** Kyverno does not evaluate the admission of a kind
or a namespace that its `resourceFilters` configuration excludes. The default
values of the Kyverno chart exclude `ReplicaSet` in all namespaces, and the
namespaces `kube-system`, `kube-public`, `kube-node-lease` and the Kyverno
namespace. Thus `Deny` does not reject a ReplicaSet that you create directly.
This is a limitation, not a pass. The selector of a binding does not override
these filters, and Konstapel does not change them.

`TestLiveBundlesKyvernoResourceFilters` shows with 0.2.0 that `Deny` rejects
each Pod of that ReplicaSet. The background results show the ReplicaSet as
`fail`, but they do not show admission enforcement. For the risks and an
optional, tested configuration, see
[Kyverno resource filters](../charts.md#kyverno-resource-filters).

### User namespaces (task 4.3)

`TestLiveHardeningUserNamespaces` (in `scripts/targeting-live.sh`) binds the
non-root check in Deny mode and keeps two kinds of evidence apart.

**Admission (policy evidence)** passes. The `require-run-as-nonroot` instance
denies a Pod with `hostUsers: false` in each of these cases:
- `runAsNonRoot` is not set.
- it is set to `false` at the Pod level.
- it is set to `false` at the container level.

With `runAsNonRoot: true` the Pod is admitted. User namespaces are no
exemption.

**Runtime (container evidence, separate)** was **unvalidated** in the recorded
environment. See [hardening-userns.json](hardening-userns.json): kind on
Kubernetes 1.37.0, containerd 2.3.4, kernel 6.18.60. A `hostUsers: false`
Pod in an unbound namespace never starts, because runc cannot mount `sysfs`
inside the user-namespaced sandbox of a nested kind node ("operation not
permitted"). No isolation is claimed.

Current full/admission acceptance prepares its disposable kind node with an
additional unmasked sysfs mount, as [kind #3436](https://github.com/kubernetes-sigs/kind/issues/3436) describes.
It sets `KONSTAPEL_LIVE_REQUIRE_USERNS=true`. If the probe does not start, or
if its UID mapping cannot be read, acceptance fails instead of a pass with
unvalidated runtime evidence. CI also enables and smoke-tests host user
namespaces as described in the [development guide](../development.md).
Historical evidence above stays unchanged. Each new run records its own
result.

To validate the runtime side, run the test on a node that can start
`hostUsers: false` Pods. This needs Kubernetes user namespaces, and a
containerd 2.x runtime with idmapped-mount support on a non-nested node.
There the test reads `/proc/self/uid_map` and fails if container UID 0 maps
to host UID 0. Even then, this is runtime evidence about one Pod, not about
policy coverage.

## Background assessment and rollout (tasks 4.4–4.6)

This section and its acceptance evidence describe the vendored and 0.1.0
family. For 0.2.0, the same rollout applies to each split policy. Use the
[migration](#migrating-to-020). Do not edit an enforcing profile.

**Supported workload forms.** Each check reads one Pod spec
(`variables.podSpec`). It finds that spec in:
- a Pod (including its ephemeral containers).
- the template of a Deployment, DaemonSet, StatefulSet, ReplicaSet,
  ReplicationController or Job.
- the job template of a CronJob.

Admission covers `CREATE` and `UPDATE` of these forms, and ephemeral
containers added to a running Pod. Background evaluation covers every
existing object of these forms in the bound namespaces.

**Background evidence.** Kyverno evaluates existing workloads again in the
background and writes PolicyReports. The assessment of the controller
collects them.
- Some workloads existed before a Deny binding, and so were never admitted
  under it. These workloads are reported with their raw outcome, source time
  and workload UID, and with the cluster and engine-policy identities.
- A create denied under Deny mode never becomes a report subject: there is
  no object to assess.

`TestLiveHardeningBackground` (`admission` group) runs this end to end. It
seeds the following before the binding exists:
- a compliant Pod.
- for each check, one Pod that violates it.
- a zero-replica Deployment whose template declares Windows and violates
  every setting.

The test then binds the four checks in Deny mode and requires all of these:
- a violating create is denied.
- the first scheduled run publishes a package that validates.
- the inventory is exactly the seeded workloads.
- each violating Pod fails only its own check.
- the validations of the Windows Deployment, and those of the ReplicaSet that
  it owns, are not applicable.
- the counts are exact: 42 expected, 24 pass, 4 fail, 12 not applicable and
  2 missing, so the evidence is `Incomplete`.

The two missing results are expected. They are the reason that the run is
not `Complete`. Kyverno stops the evaluation of a ValidatingPolicy at its
first failing validation and reports only that failure. A workload that fails
one validation of a two-validation check (`disallow-capabilities-strict`,
`restrict-seccomp-strict`) therefore has no result for the other one. That
check is recorded as missing evidence, never as a pass, and makes the run
`Incomplete`. When the failure is fixed, the next background scan gives
evidence for both validations again.

These missing results remain for the vendored bundle and for
`konstapel-linux-hardening` 0.1.0. To get an independent result for every
validation, select the OCI revision 0.2.0, which splits both checks
([Independently reported revision](#independently-reported-revision-oci-020)).

**Applicability: explicit Windows and an omitted OS.**

| Workload declares | The four Linux checks | Counted as |
| --- | --- | --- |
| `spec.os.name: windows` (Pod or template) | short-circuit to a raw `pass` through `variables.isWindowsPod`, so a Windows workload is never denied | **not applicable**: `outcomes.notApplicable`, never `pass` or accepted risk. The OSCAL results for those checks leave the subject out and name it in the observation description ("out of scope (declares Windows)"). The raw outcome stays in `evaluation.json` with `applicability: NotApplicable`. |
| no `spec.os` | evaluated with the Linux rules | ordinary pass or fail |
| `spec.os.name: linux` | evaluated with the Linux rules | ordinary pass or fail |

The capture records the declared OS of each workload (`os` in
`capture.json`). A check is Linux-only when its validation short-circuits
through `variables.isWindowsPod`. The collector reads this from the captured
engine policy, so it cannot be asserted separately. The original
privileged-container check has no Windows guard, and it still assesses
Windows workloads.
`TestWindowsWorkloadIsOutOfScopeNotPassing` and `TestOmittedOSIsAssessedAsLinux`
(`internal/hardening`) cover the export.

**What the evidence is, and is not.** Admission decisions and background
reports both evaluate **configuration**: the settings that a workload
requests in its spec. Neither observes a running container. Runtime evidence,
such as the effective UID mapping in [User namespaces](#user-namespaces-task-43),
is a separate, explicitly executed check. It is recorded apart from policy
outcomes. Neither kind substitutes for the other.

**Live environment.** The acceptance groups run on:
- kind with the node image pinned in `scripts/runtime.env` (Kubernetes 1.37).
- Kyverno chart 3.9.2 (Kyverno 1.19.2), with a 15-second background-scan
  interval to keep tests short. The default interval of Kyverno is one hour.
  Evidence is only as fresh as the last background scan, and a run records
  the source time of each result.

**Rollout from Audit to Deny.**
1. **Bind in Audit.** Create the `ComplianceBinding` for the target
   namespaces with `mode: Audit` and an `assessment` schedule. Nothing is
   denied. Violations appear in PolicyReports and assessment runs.
2. **Read the first assessment.** Wait for a run with `Complete` evidence
   (`kubectl get assessmentrun`). An `Incomplete` run lists missing or stale
   checks. Do not treat it as clean.
3. **Remediate.** Fix the workloads that fail. Windows workloads appear as
   not applicable and need no change. Some workloads genuinely cannot comply.
   When exception support is enabled, they need an exception. Until then,
   they block Deny for their namespaces.
4. **Switch to Deny.** Set `mode: Deny` on the binding. This changes the
   enforcement epoch, so new engine policies are rendered. The previous ones
   stay until the replacement is ready, so there is no window without
   enforcement.
5. **Watch admissions and continue the assessment.** The workload owners see
   denied creates and updates. Existing workloads are not evicted. They
   continue to appear in background evidence until they are fixed or
   replaced.

To roll back, set `mode: Audit` again. Assessment history stays unchanged.

## Independently reported revision (OCI 0.2.0)

`konstapel-linux-hardening` 0.2.0 replaces each two-validation check with two
single-validation policies, so Kyverno reports every validation on its own
(change `split-hardening-policy-validations`). The new policies keep the
original expressions, variables, matching, operations and Windows guard.
`testdata/linux-hardening/split/` shows that each original result is the
conjunction of its pair. Version 0.2.0 is the next version of
`bundles/konstapel-linux-hardening/definition.json`
([Policy bundles](../policy-bundles.md#next-version-020-independently-reported-checks)).
It is not published yet. Its publication needs separate release
authorization.

Task 6.1 of `enable-independent-bundle-authoring` changed 0.2.0 to format v2
content with the named baseline `nist-800-53-rev5-moderate`. Thus 0.2.0 needs
controller 0.7.0 or later. A profile that pins 0.2.0 must set
`spec.baseline: nist-800-53-rev5-moderate`. Task 6.1 also gave this named
baseline to the vendored bundle. A profile that pins the vendored bundle must
set `spec.baseline: nist-800-53-rev5-moderate`.

0.1.0 is format v1 content without named baselines. A profile that pins 0.1.0
does not resolve on 0.7.0 and later
([Profile migration for 0.7.0](../policy-bundles.md#profile-migration-for-070)).

**You get independent outcomes only if you select it.** The owner decided on
2026-11-27 to keep the vendored policies stable. The vendored content still
ships the original five policies.

Task 6.1 added only the named baseline
`nist-800-53-rev5-moderate` to it. Thus the vendored digest changed from
`sha256:39dcd9f643a36ab2302f1959c8fa5089e91c11977f427359aa315606354bba71` to
`sha256:7fa297e74fad6a49ea4f638ea4be7437c2d6984cd0184b8985fcce6f354fd245`. The published 0.1.0 artifact does not
change.

A profile that pins the vendored content keeps the original identities and
the missing sibling results described above. To get independent outcomes, pin a
profile to the verified 0.2.0 digest after it is published. `internal/bundle`
tests that only the four files of the named baseline changed the vendored
digest. It also tests that the content digest of the released 0.1.0 is
byte-unchanged.

**Identity mapping.** The 0.2.0 check IDs map to the old ones as follows.
`content/linux-hardening/split/variants.json` (`identities`) is the
machine-readable source, and `internal/hardening` tests it against the
policies.

| 0.1.0 / vendored check | validation | 0.2.0 check (validation index 0) |
| --- | --- | --- |
| `disallow-privileged-containers` | 0 | `disallow-privileged-containers` (unchanged) |
| `disallow-privilege-escalation` | 0 | `disallow-privilege-escalation` (unchanged) |
| `disallow-capabilities-strict` | 0 `drop-all` | `require-drop-all-capabilities` |
| `disallow-capabilities-strict` | 1 `add-net-bind-service-only` | `restrict-added-capabilities` |
| `require-run-as-nonroot` | 0 | `require-run-as-nonroot` (unchanged) |
| `restrict-seccomp-strict` | 0 `pod-profile-type` | `restrict-pod-seccomp-profile` |
| `restrict-seccomp-strict` | 1 `container-profile-type` | `require-container-seccomp-profile` |

The full bundle still has seven validations, now in seven policies instead of
five. Each new check keeps all statements of its original check
(`content/linux-hardening/split/component-definition.json`, partial evidence
only). A mapping of both checks of a pair to a control does not add control
credit. The old IDs do not exist in 0.2.0. A profile that names
`disallow-capabilities-strict` or `restrict-seccomp-strict` must name both
replacements instead, or it covers only part of the original check.
Acceptances recorded against an old identity do not transfer to the new ones.

**Example.** `docs/examples/bundles/linux-hardening-0.2.0.yaml` is a profile
that selects all seven 0.2.0 checks, with an Audit binding. Its digest is a
placeholder until 0.2.0 is published and verified. A test keeps its policy
list equal to the 0.2.0 definition. Do not use it to replace an enforcing
binding in place: new identities do not inherit the old readiness. Use the
[staged migration](#migrating-to-020) instead. After the release, the
[consumer walkthrough](../policy-bundles.md#hardening-020-consumer-walkthrough)
uses the profile of this example with the published digest.

**Retained runs are unchanged.** A retained package replays only against its
own frozen content, which is the frozen OCI member or the vendored content
that its capture records. Current vendored or OCI content is never
substituted for it. Saved captures still name the earlier vendored digest and
keep their original identities and missing observations.

### Migrating to 0.2.0

> **Warning: `Forbidden` on an old check ID does not protect the new IDs.**
> Exception settings belong to one logical check ID and are never inherited
> across a rename. An existing `Forbidden` setting on `disallow-capabilities-strict`
> or `restrict-seccomp-strict` does **not** forbid exceptions to
> `require-drop-all-capabilities`, `restrict-added-capabilities`,
> `restrict-pod-seccomp-profile` or `require-container-seccomp-profile`. If
> you stage a permissive 0.2.0 binding before the 0.2.0 counterpart of a
> restricting binding, or retire a restricting old binding first, those checks
> become self-service where they were `Forbidden`. Put the replacement
> restriction in place first and remove the old one last (steps 2 and 5).

An OCI 0.1.0 pin does not resolve on 0.7.0 and later. Move it to the
vendored content first
([Profile migration for 0.7.0](../policy-bundles.md#profile-migration-for-070)).

Move from a vendored pin to the 0.2.0 digest with overlapping bindings. Do
not edit the profile or binding that currently enforces.
Readiness retention keeps a superseded engine policy only until the
replacement *of the same logical ID* is ready. The 0.2.0 IDs are new, so
they are not replacements for `disallow-capabilities-strict` or
`restrict-seccomp-strict`. If the enforcing profile is repinned in place:

- If the profile keeps the old IDs, resolution fails with `UnknownPolicy`,
  and the applied policies are kept. Nothing resolves silently to part of a
  check.
- If the profile names the new IDs, this withdraws both combined checks at
  once, before their replacements are ready. That is an enforcement gap.

The procedure:

1. **Keep the old binding.** Do not change it, its profile, or any other
   binding that shares that profile.
2. **Stage the replacement.** Create a new profile that pins the 0.2.0
   digest, sets `spec.baseline: nist-800-53-rev5-moderate` and selects the
   replacement checks. Create a new binding for it
   with the same `mode` and `namespaceSelector` as the old binding. Use the
   [identity mapping](#independently-reported-revision-oci-020) for each old
   ID that the old profile selects. Select every check that it lists for that
   ID. `disallow-capabilities-strict` needs both
   `require-drop-all-capabilities` and `restrict-added-capabilities`.
   `restrict-seccomp-strict` needs both `restrict-pod-seccomp-profile` and
   `require-container-seccomp-profile`. Copy the exception settings
   to every replacement. Acceptances do not transfer (see
   [Exceptions across the split](#exceptions-across-the-split)). Bindings are
   cumulative. Thus the old binding continues to enforce, whatever the new
   binding does.

   **Restrictions first.** A binding restricts exceptions when its profile
   leaves a check `Forbidden`, in `Audit` or `Deny`. Stage the 0.2.0
   counterpart of every such binding *before* any permissive 0.2.0 binding
   that covers the same namespaces. Verify that each replacement is
   `Forbidden` there: a dry-run `ComplianceException` for it is rejected
   with `Forbidden` and names the new restricting binding. Only then stage
   the permissive 0.2.0 bindings.
3. **Wait until the new binding is ready.** It must be `Resolved=True` and
   `EngineReady=True` for the current `metadata.generation`, with
   `status.profile.bundleDigest` set to the 0.2.0 digest and
   `status.targetCount` equal to the old binding's. While any replacement is
   not ready, `EngineReady` is `False` with reason `ReplacementPending` and
   names the policy. If the content cannot be verified or retrieved, the
   reason is `ContentUnavailable` and nothing is delivered. In both cases,
   do not continue.
4. **Verify mode and scope.** List the engine policies of the new binding:

   ```sh
   kubectl get validatingpolicies -l compliance.erenius.io/binding-uid=<new binding UID> \
     -o custom-columns=NAME:.metadata.name,ACTIONS:.spec.validationActions
   ```

   You should see one policy per selected check. Each policy has the mode of
   the binding.
5. **Retire the old binding.** Delete it. The garbage collector removes its
   engine policies through their owner reference. Keep the old profile for
   rollback. Delete it only when no binding uses it. Retire the permissive
   old bindings first and the restricting old bindings last. The 0.2.0
   restriction does not cover the old IDs either. Thus, if you delete an old
   restricting binding while an old permissive binding remains, the old checks
   become self-service again.

**Rollback.** Before step 5, delete the new binding. The procedure did not
change the old binding. After step 5, create the old binding again, wait
until it is ready (step 3), and only then delete the new one. Never edit,
create or delete generated `ValidatingPolicy` objects. Every step changes
only `ComplianceProfile` and `ComplianceBinding` objects.

**During the overlap.** Both bindings enforce, and in `Deny` either one can
reject a request. Each contribution keeps its own policy identity, bundle
digest and revision in evidence. An assessment over the overlap keeps
them separate and does not add their control credit together
([control coverage](../control-coverage.md)).

**Exceptions.** Acceptances never transfer automatically. See
[Exceptions across the split](#exceptions-across-the-split).

**Verification.** Both tests stage the 0.2.0 binding beside a vendored
binding. A 0.1.0 pin does not resolve, and `TestHardeningReleased010DoesNotResolve`
checks this:

- `TestHardeningStagedMigration`, `TestHardeningMigrationAbandonedBeforeCutover`
  and `TestHardeningPinEditInPlace` (`internal/controller`) build both
  revisions as digest fixtures. They cover one replacement not ready, the
  complete cutover, rollback before and after the cutover, and the
  in-place edits above. After every step they check that each original
  validation is enforced by its old check or its replacement. They also
  check that an unrelated binding, which shares the old profile, is
  unchanged.
- `TestLiveBundlesHardeningMigration` (bundles acceptance) serves both
  revisions, signed with a per-run key, from a disposable registry. It also
  stages the replacement before 0.2.0 is in the registry. Throughout, a
  probe sends Kyverno one violating Pod per original validation and one
  compliant Pod. Any admitted violation fails the test.
- `TestReleaseRehearsalLinuxHardening` (`cmd/bundlerelease`, run by `task
  test`) runs the bundle release steps for 0.1.0 and then 0.2.0 against a
  disposable registry with a per-run key. Nothing is published. It checks
  provenance, signatures and digests, and that the pinned 0.2.0 content digest
  matches the build. It also checks that a retained 0.1.0 package replays
  unchanged after 0.2.0 is published
  ([Policy bundles](../policy-bundles.md#release-rehearsal-konstapel-linux-hardening-010-and-020)).

### Exceptions across the split

[Self-service exceptions](policy-exceptions.md) are keyed by logical check
and contribution revision. The split changes both, so nothing transfers
automatically. Native exception grants are not enabled (see
[the blocked cases](#blocked-native-grant-cases)), so these rules govern
acceptance records only.

**Eligibility and lifetime are copied, not inherited.** Central settings
(`spec.policies[].exceptions` in a `ComplianceProfile`) belong to one
logical check. When you stage the 0.2.0 profiles, copy the `eligibility` and
`maxLifetime` of each original check to every replacement that the
[identity mapping](#independently-reported-revision-oci-020) lists for it.
Do this in every profile whose bindings apply the original check, including
`Forbidden`-only and `Audit` bindings.

With the settings copied, each
replacement has exactly the original's effective eligibility, shortest
lifetime, contributing bindings and restricting bindings in every
namespace. A setting that you omit defaults to `Forbidden`. Thus a copy to
only one half never widens the other half.

**Forbidden precedence is per check.** Any `Forbidden` contribution to a
replacement, in `Audit` or `Deny`, forbids its exceptions beside a
permissive binding, and the denial names the restricting binding.

> **Warning: existing `Forbidden` settings on old check IDs do not
> automatically protect the new split IDs.** The owner decided on
> 2026-12-03 that no exception setting is inherited across a renamed check
> ID. A `Forbidden` contribution to `disallow-capabilities-strict` or
> `restrict-seccomp-strict` does not constrain their replacements. If a
> restricting binding stays on the old pin while a permissive 0.2.0 binding
> covers the same namespace, the replacements are self-service there. An
> unchanged ID, such as `disallow-privilege-escalation`, is the same logical
> check on both pins, so an old-pin `Forbidden` still applies to it.

Follow the [staged order](#migrating-to-020):
1. Stage the 0.2.0 restricting bindings.
2. Verify that the replacements are `Forbidden`.
3. Stage the permissive 0.2.0 bindings.
4. Retire the permissive old bindings.
5. Retire the old restricting bindings last.

At no step does any check, old or new, become self-service where it or its
original was `Forbidden`.

**Acceptances need explicit reacceptance.** A `ComplianceException` accepts
one policy (`spec.policy`, immutable) and the contribution revisions that
applied at acceptance. Its frozen snapshot never changes.

- An acceptance of `disallow-capabilities-strict` or `restrict-seccomp-strict`
  never covers a replacement, during the overlap or after it. After the old
  bindings are retired, a renewal of it, or a new exception for an original
  check, is rejected with `UnknownPolicy`. It never resolves to one or both
  halves.
- An acceptance of an unchanged check (for example
  `disallow-privilege-escalation`) covers only the revisions that it
  accepted. The 0.2.0 contribution is a new revision that the acceptance did
  not accept. It needs an explicit renewal, and the renewal records the
  contributions that apply at that time.
- Each replacement needs its own `ComplianceException`, admitted under the
  current rules: eligibility, Forbidden precedence and the shortest
  copied `maxLifetime`, measured from the new acceptance.

A replacement waives less than the original. An exception for
`restrict-added-capabilities` leaves `require-drop-all-capabilities`
enforced, and the old whole-policy waiver covered both. Review old waivers
under the current acceptance contract. Do not recreate them by rote.

**Exception expressions.** Each replacement keeps exactly the
`exceptions.allowedImages` and `exceptions.allowedValues` references of the
validation that it carries. `require-drop-all-capabilities` has none, and
`restrict-pod-seccomp-profile` has only `allowedValues`. No reference is
added. Konstapel renders neither hook. The design uses whole-policy native
exceptions only, and those are blocked. The Kyverno CLI suites in
`testdata/linux-hardening/split/exceptions` record the engine semantics for
anyone who writes upstream-style `PolicyException`s:

- An exception rewritten for the replacements, in which only `policyRefs`
  changes to name every replacement, reproduces each original result as the
  conjunction of the pair. `allowedValues` and `images` waive only the half
  whose expression uses them, so a sibling violation still fails. A
  whole-policy exception skips both halves.
- An exception that is unchanged and still names the original check waives
  nothing on 0.2.0. Its policy does not exist there, and it is never widened
  to a replacement.

#### Blocked native grant cases

Konstapel does not create native Kyverno `PolicyException` grants yet. These
cases are therefore documented, not exercised, for the split checks:

- Grant rendering for the replacement `ValidatingPolicy` instances, its
  bounds, bypass rejection, and grant withdrawal when a contribution
  changes. These are the `native` and grant-withdrawal cases in
  `testdata/exceptions/lifecycle-matrix.yaml`.
- Engine expiry: Kyverno 1.19.2 continues to honour an expired exception in
  compiled policies ([kyverno#18150](https://github.com/kyverno/kyverno/issues/18150),
  fix [kyverno#18152](https://github.com/kyverno/kyverno/pull/18152)). See
  the [engine expiry gate](policy-exceptions.md#engine-expiry-gate-kyverno-1192).
- Namespace identity: exception conditions cannot match the namespace UID.
  See the [namespace-identity gate](policy-exceptions.md#engine-namespace-identity-gate-kyverno-1192).

The owner decided to wait for upstream Kyverno on both gates. When the gates
lift, the live native cases must run against the 0.2.0 checks as well.

**Verification.** `TestSplitHardeningEligibilityMatchesTheOriginal`,
`TestSplitHardeningAcceptancesDoNotTransfer` and
`TestSplitHardeningForbiddenPrecedence` (`internal/exception`) run the
acceptance webhooks against the vendored and 0.2.0 content built as digest
fixtures. `TestSplitHardeningReleased010DoesNotResolve` checks that the
released 0.1.0 gives no eligibility, because it does not resolve.
`TestSplitHardeningStagedRestrictionOrder` runs the staged order from the
vendored pin with overlapping bindings. After every step, it
submits a self-service acceptance of every old and new check in every
namespace. It fails if any of them is admitted where the check, or its
original, was `Forbidden` before the migration.

`TestSplitHardeningRestrictionRemovedTooEarly` is the negative case. A
permissive 0.2.0 binding staged before the restricting one opens the four
renamed checks. If the old restriction is retired before its replacement
exists, this also opens the old checks. Thus the order is important.
`TestSplitChecksKeepTheirExceptionHooks` and
`TestSplitExceptionSuites` (`internal/hardening`) check the hooks and the
CLI suites, and `task policies:test` runs the suites.

## NIST Moderate mappings

`content/linux-hardening/component-definition.json` (OSCAL 1.1.3, trestle
shape) maps each check to statements in the pinned NIST SP 800-53 rev5
catalog. It is next to `content/component-definition.json` of the first loop
and does not copy it. The expanded demonstration composes the two, and each
check is mapped in exactly one document.

| Check | Statements | Evidence boundary |
| --- | --- | --- |
| `disallow-privilege-escalation` | `ac-6_smt`, `cm-6_smt.b` | One declared privilege and configuration restriction; no observed privilege transitions |
| `disallow-capabilities-strict` | `ac-6_smt`, `cm-7_smt.b`, `cm-6_smt.b` | Declared capability lists, not effective capability sets |
| `require-run-as-nonroot` | `ac-6_smt`, `cm-6_smt.b` | Requested non-root execution, not the observed UID |
| `restrict-seccomp-strict` | `cm-7_smt.b`, `cm-6_smt.b` | Selected profile type, not profile contents or observed filtering |

Each check is a separate `Rule_Id` on a shared statement. Thus
`ac-6_smt` collects three independent, bounded pieces of evidence for one
control, and multiple checks or binding instances never multiply satisfied
controls. The `Rule_Description` of each rule states its rationale and
partial-coverage limit. No check establishes full control or Moderate-baseline
satisfaction.

`internal/assessment` validates every shipped component definition
(`ValidateDefinition`, and `Mappings` returns the per-check result):
- it is valid OSCAL 1.1.3, and its control source resolves to the shipped
  catalog.
- every control is in the catalog, and the Moderate profile includes it
  explicitly.
- every statement exists and belongs to its control.
- every statement names a rule. Every rule is declared with a description and
  is mapped. It has a `Check_Id` in the `konstapel-kyverno` provider, and it
  is a shipped policy.
- no rule appears in two documents.

The NIST catalog and profile are read as raw JSON at their declared OSCAL
1.2.3 schema and are never round-tripped through the older 1.1.3 model.
`SHA256SUMS` keeps them unchanged. `TestInvalidMappingsAreRejected` covers
these failing references:
- an unknown statement.
- a statement from another control.
- an unknown control.
- a control outside Moderate.
- an undeclared rule.
- a missing provider check.
- a wrong catalog source.
- a rule that is not a shipped policy.
- a check mapped twice.

## Exported assessment OSCAL (tasks 3.3 and 3.4)

`internal/hardening/export_test.go` exports a bundle capture end to end
through the public API of the collector (`FreezeScope`, `Evaluate`, `Export`,
`VerifyPackage`). The capture comes from the served bundle. It has all five
checks, an Audit binding over two namespaces and a Deny binding over
production. It also has a compliant development Pod, and a production Pod
that violates privilege escalation and added capabilities. That gives 21
expected observations, all attributable: 17 pass and 4 fail.

- **Schema (3.3).** The package is an Assessment, not a Diagnostic, and it
  re-verifies. The plan, results and SSP each validate against the OSCAL
  1.1.3 schema that they declare. The package holds the official NIST
  catalog and Moderate profile (OSCAL 1.2.3) and both component definitions,
  byte for byte. Moderate membership is established from the raw 1.2.3 JSON,
  never through the older model.
- **Distinct checks (3.4).** There is one observation per logical check
  (five), and each has one subject per expected evaluation. Every subject
  carries its `binding-uid` and `engine-policy`, so the Audit and Deny
  instances of a check stay distinct subjects of the same check.
- **No multiplied controls (3.4).** There is one finding per control
  statement (`ac-6_smt`, `cm-6_smt`, `cm-7_smt`), however many checks or
  binding instances feed it. Each finding relates only to the checks that
  actually failed. The SSP lists AC-6, CM-6 and CM-7 once each.
- **No satisfaction claims (3.4).** The results state partial coverage. No
  finding is ever `satisfied`, and an all-passing capture produces no findings
  at all.

C2P builds finding targets at the statement root (`cm-6_smt`). The export
narrows each one to the single statement part that its mapping claims
(`cm-6_smt.b`, `cm-7_smt.b`). This matches the mapping and SSP. Thus a
finding never names more of a control than was assessed. `ac-6_smt` is
itself the mapped statement and does not change. The results also link every
component definition that maps an assessed check.

## Packaging and inspecting a saved assessment (task 3.5)

An assessment package of the bundle is self-contained. It holds:
- `descriptor.json`, `capture.json` and `evaluation.json`.
- the OSCAL plan, results and SSP.
- the verified `content/` tree: the vendored sources and variants, both
  component definitions, the NIST catalog and profile, and the schemas.

Every reference in the OSCAL documents is either a fragment (`#uuid`) that
resolves inside the package, or a relative path to a file in the package.
The results link every component definition that maps an assessed check.
Thus, for the bundle, the results link both `content/component-definition.json`
and `content/linux-hardening/component-definition.json`. Every
engine policy in the capture re-renders from the packaged, digest-pinned
source (`collector.VerifyPackage`). A package therefore stays interpretable
after it is copied elsewhere, with no cluster or repository access.

Inspect a saved package with these commands. `$PKG` is the package
directory, and `jq` is in the Devbox environment:

```sh
# Package kind, evidence completeness and outcome counts
jq '{packageKind, evidence, outcomes}' "$PKG/descriptor.json"
# One observation per logical check
jq -r '.["assessment-results"].results[0].observations[].title' "$PKG/assessment-results.json"
# Control findings: statement and state (absent when nothing failed)
jq -r '.["assessment-results"].results[0].findings[]? | .target["target-id"] + " " + .target.status.state' "$PKG/assessment-results.json"
# Each check's subjects with binding, engine policy and result
jq -r '.["assessment-results"].results[0].observations[] | .title as $c | .subjects[] | [$c, (.props[] | select(.name == "binding-uid" or .name == "engine-policy" or .name == "result") | .value)] | @tsv' "$PKG/assessment-results.json"
# The authored mappings the results rely on
jq -r '.["assessment-results"].metadata.links[] | select(.text == "Authored partial mapping") | .href' "$PKG/assessment-results.json"
# Mapped controls in the context SSP
jq -r '.["system-security-plan"]["control-implementation"]["implemented-requirements"][]["control-id"]' "$PKG/system-security-plan.json"
```

`internal/hardening/export_test.go` exports a bundle capture, copies the
package to a new location and checks that location. All references must
resolve and the package must re-verify. The test also runs every command
above against the copy and requires each to succeed with output.

## Research results versus implementation acceptance

The research and this run show that the **unmodified upstream** policies
agree with **upstream's own expectations** in the CLI. A matched check can be
an expected failure or skip. These runs do not test:
- the local variants: Windows scope, the removed `hostUsers: false` bypass,
  and the full capabilities matrix (group 2).
- rendered binding instances, live admission or background reports (group 4).
- exceptions or OSCAL export (groups 3 and 5).

Coverage claims come only from those later tests, run against rendered
policies with recorded digests.

## Updating the sources

1. Choose a new immutable `kyverno/policies` revision. Never follow a moving
   branch or Artifact Hub install URL.
2. Fetch the four `pod-security-vpol/restricted/<check>` directories and
   `LICENSE` at that revision into a scratch directory. Check for a NOTICE
   file.
3. Replace all of `content/upstream/kyverno/<check>/`. Update `sourceRevision`,
   the URLs and checksums in `content/linux-hardening/sources.json`, and the
   checksums in `content/SHA256SUMS`. Record new validations as new
   sub-validation identities. Never renumber existing ones.
4. Run the CLI suites again and regenerate `hardening-upstream-cli.json`.
   Review the upstream changes before you update any local variant.
5. `devbox run -- task check`. The vendored bundle digest is the sha256 of
   `content/SHA256SUMS`, so fixtures that pin it change as well. Regenerate
   them with `go test ./internal/targeting -run 'TestRenderMatchesGoldenCLIFixtures|TestExpectedEvidenceMatchesGolden' -update`
   and `go test ./internal/hardening -run TestRenderedBundleFixtures -update`.
   Then refresh the engine policy names in `testdata/targeting/rendered/kyverno-test.yaml`.
