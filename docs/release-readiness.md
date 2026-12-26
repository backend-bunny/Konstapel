# v0.6.0 readiness

This page covers the release after 0.5.0: what it ships, the test behind
each claim, and what it leaves out. It is meant to be read on its own. You
do not need the OpenSpec task history to interpret it.

**Version.** Release-please PR #472 proposes version 0.6.0, so this page
calls the release 0.6.0. If release-please proposes another version, the
content still describes the first release after 0.5.0.

**Pinned commit.** This page describes `main` at `64a587c` (#505), with
every commit in `git log v0.5.0..64a587c`. An earlier version of this page
described `main` at `b0701af` (#553). This version adds #554 (the previous version of this page), #556 and #505.

This page covers everything that 0.6.0 contains if `main` is still at
`64a587c` when #472 is merged. Release-please cuts the release from the
`main` commit at merge time. A commit merged after `64a587c` is not described here, and a
maintainer must review it before publication.

Each claim names the test that backs it. "Release" means the check runs in
the release workflow itself, against the frozen release artifacts
([Releases](releases.md)). Every other test is part of the required `checks`
and `acceptance` gates. Every main push runs all of them. A pull request
runs the steps and Go tests that its diff can affect
([PR test scoping](development.md#pr-test-scoping)). Live tests run in the
acceptance group named in brackets
([`scripts/acceptance-groups.json`](../scripts/acceptance-groups.json)).
A test named without a group runs cluster-free in `checks`.

Each feature falls into one of three states:

- **Supported** features are implemented, documented and covered by the named
  tests.
- **Partial** features ship with the explicit limits listed beside them.
  Partial provider support is not complete provider support, and this page
  does not advertise it as such.
- **Disabled** features have code or API present, but it is off and cannot
  be turned on through the chart, or turning it on does nothing a user can
  use yet.

For the previous checklist, see the
[v0.5.0 tag's copy](https://github.com/backend-bunny/Konstapel/blob/v0.5.0/docs/release-readiness.md).
The ones before it are the
[v0.4.0 tag's copy](https://github.com/backend-bunny/Konstapel/blob/v0.4.0/docs/release-readiness.md),
the [v0.3.0 tag's copy](https://github.com/backend-bunny/Konstapel/blob/v0.3.0/docs/release-readiness.md)
and, written for 0.1.0 and still current at 0.2.0, the
[v0.2.0 tag's copy](https://github.com/backend-bunny/Konstapel/blob/v0.2.0/docs/release-readiness.md).
Every claim from them that still applies is carried forward below.

**Corrections to the 0.5.0 page.** Some work merged before the v0.5.0 tag,
but the 0.5.0 page still listed it as open: external provider tasks 3.4
(evidence formats and offline replay, #438), 5.3 (provider upgrade, drain
and uninstall, #439), 6.1.1 (reporting conformance suite, #440) and 6.3.1
(runnable authoring guide, #443), and the split-hardening final validation
and archive (4.1, #437). 0.5.0 contains them, and this page records them as
shipped in 0.5.0. The two "After 0.5.0" sections of the 0.5.0 page are
folded into this page. So are the "After 0.6.0" notes of the earlier version
of this page: the SelfService rejection (#546) ships in 0.6.0 (owner
decision 2026-12-11).

## After 0.6.0: the 0.7.0 blocker

Release-please PR #559 proposes 0.7.0. Do not merge #559 and do not publish
0.7.0 until the `enable-independent-bundle-authoring` change passes its
acceptance gates (tasks 7.1 and 7.2). This page must then record the tested
commit and the evidence. The owner made this decision on 2026-12-20. This
blocker does not authorize publication, production signing or tags.

Owner decision 2026-12-25: task 7.1 uses a real redistributable catalog and a
different custom catalog, not real CCM content. The license of the CCM does
not clearly allow a changed copy or its distribution. 0.7.0 does not claim
verified CCM v4.1 support. A test with real CCM content is a follow-up
(issue #818) that needs permission. It does not block 0.7.0.

Tasks 7.1 and 7.2 are complete for `main` at `20a747a1`. Refer to
[Acceptance of the candidate (task 7.2)](#acceptance-of-the-candidate-task-72).

The status at `main` `20a747a1`:

- Task 1.1 allocates the new bundle, authoring and evidence format versions
  ([Format versions](policy-bundles.md#format-versions)). All tasks of the
  change are complete. The runtime reads format v2 content.
- 0.7.0 will contain the readers and the writers of the new formats. The
  owner allows this one time, for this transition only. 0.6.0 and earlier
  cannot read the new packages and bundles. A rollback to 0.6.0 is not
  supported while new-format configuration is active.
- Task 3.2 makes the runtime read format v2 content and adds
  `ComplianceProfile.spec.baseline` in `compliance.erenius.io/v1alpha1`.
  Task 6.1 makes `spec.baseline` necessary in the CRD schema and in the
  preview. It migrates the official and vendored content, the examples and
  the tests, and it removes the targeting of format v1 content. Content
  without named baselines gives `InvalidConfiguration`, and a binding of it
  applies no new policy. A reporting-only run exports the baseline that the
  profile of the run selected when the run started. 0.7.0 must document the
  required profile migration and the limits of an older reader and of a
  rollback
  ([Profile migration for 0.7.0](policy-bundles.md#profile-migration-for-070)).
  The acceptance checks of this change are complete. The merge of #559
  needs the separate authorization of the owner. The reading and the replay
  of historical packages are a separate subject.
- `main` at `ba24f66` writes the typed image-source parameters of #695 into
  Kyverno capture payload 3. After #733, `main` writes them into payload 4
  and never into payload 3. Task 4.3 sets the final shape of payload 4 and
  its writer condition. Payload 4 records the parameters and the baseline of
  each contribution. It also records the baseline of each subject. The
  controller writes it for each capture that records one of them. An
  assessment of format v2 content freezes the bundle as `frozenVersion` 2,
  and its package carries coverage report v2. The readers and the writers of these versions are in
  0.7.0 together (the one-time exception). 0.6.0 refuses each of them, so a
  rollback from 0.7.0 cannot read such packages
  ([The 0.7.0 exception and rollback](policy-bundles.md#the-070-exception-and-rollback)).
- Task 6.1 changes the four official bundle definitions to format v2 with
  the named baseline `nist-800-53-rev5-moderate` and the minimum controller
  0.7.0. It removes the typed parameters. The registry check of
  `konstapel-image-sources` uses the generic parameter contract, and the two
  image-source checks apply to Windows workloads. The released format v1
  definitions do not change. Nobody released, tagged or signed the
  candidates. Refer to
  [Official definitions in format v2](policy-bundles.md#official-definitions-in-format-v2).
- The owner decided on 2026-12-24 how to upgrade to 0.7.0 (decisions 11
  and 12). A run of content without a named baseline ends `Failed` with
  `UnsupportedContent` before it freezes or publishes anything. A binding of a
  0.6.0 profile keeps its delivered engine policies, but the controller does
  not maintain them. Konstapel has no control that pauses scheduled or
  requested runs. The upgrade does not keep continuous enforcement
  ([Upgrade procedure for 0.7.0](policy-bundles.md#upgrade-procedure-for-070)).
- The owner decided on 2026-12-25 on two limits of the 0.7.0 upgrade. First,
  step 1 of the upgrade procedure does not give a guaranteed pause. The
  removal of RBAC permissions is also not a complete pause, and it does not
  stop the scheduler. A run that starts
  during the transition ends `UnsupportedContent`, and 0.7.0 does not try it
  again. Issue [#820](https://github.com/backend-bunny/Konstapel/issues/820)
  records a suspension control for scheduled and requested runs as later
  work.
- Second, an old binding that you do not migrate gets one scheduled run in
  each assessment interval until you migrate or remove it. Each run ends
  `UnsupportedContent`. This is repeated scheduling, not a retry of one run.
  The binding keeps its `Resolved` reason (`ContentUnavailable` or
  `InvalidConfiguration`), and the failed runs are not fresh or passing
  evidence. The migration is the remedy. Issue
  [#821](https://github.com/backend-bunny/Konstapel/issues/821) records the
  suppression of these scheduled runs as later work.
- The owner decided on 2026-12-26 on the provenance of a project bundle
  (#822 and #796). The provenance binds the OSCAL import closure
  transitively, through the resolution records and the content digest. The
  format of the provenance does not change
  ([Transitive binding of the OSCAL closure](policy-bundles.md#transitive-binding-of-the-oscal-closure)).
  A build with more than 1024 provenance materials fails. The live test of
  an external project uses the in-process build of the checkout, and the
  label 0.7.0 selects no release.
- The cluster accepts keyless proofs from the own GitHub Actions workflow
  of an author with an explicit rule. This follows the owner decision of
  2026-12-26. The rule names the GitHub Actions issuer, the exact identity
  of the workflow and the builder ID of `konstapel bundle build`
  ([Sign a pushed bundle](policy-bundles.md#sign-a-pushed-bundle)). Unit
  tests with a virtual Sigstore instance examine the rule. No real Cosign
  keyless run and no live test examine it.
- The owner decided on 2026-12-24 to change the output of a new namespace
  coverage report v1. Such a report does not show supporting entries that
  are not attributed to its baseline. One `SupportingWithheld` notice tells
  this. Existing signed packages and historical reports do not change
  ([Supporting evidence](control-coverage.md#supporting-evidence)).
- The owner decided on 2026-12-24 to accept a limit of binding deletion for
  0.7.0. A ComplianceBinding has no finalizer. After a deletion, a policy of
  the binding can exist until Kubernetes garbage collection removes it. 0.7.0
  does not make sure that enforcement stops immediately, and it does not set
  a time limit for the garbage collection
  ([deletion limit](integration/targeting-api.md#ownership-readiness-and-transitions)).
  #801 adds a check before each policy create. Issue #802 records the
  coordinated deletion with a finalizer as later work.
- A run applies a `Valid` supporting association only when the association
  applies to the baseline that the run freezes (owner decision of
  2026-12-24). Otherwise the report shows the association as `pending`, and
  the package includes no copy of the document. Before this change, the
  package included a copy, and the coverage attribution was `otherCatalog`
  or `notInBaseline`. Existing signed packages and historical reports do not
  change ([What a run freezes](supporting-evidence.md#what-a-run-freezes)).
- The owner answered three questions about supporting documents on
  2026-12-25. A run that cannot read its baseline freezes a `Valid`
  association as `Pending` with the reason `RunBaselineUnavailable`. It
  copies no document, and it keeps this decision when the baseline becomes
  readable. The supporting context changes to
  `konstapel.io/supporting-evidence-context/v2` with the new field
  `associationReason` (owner decision of 2026-12-26). 0.7.0 reads versions 1
  and 2, and 0.6.0 refuses version 2. Coverage report v2 has the field.
  Coverage report v1 does not have it. An attributed entry with an
  association that is not `valid` gets a `SupportingAssociationNotValid`
  notice. Existing signed packages and historical reports do not change
  ([What a run freezes](supporting-evidence.md#what-a-run-freezes)). The
  scope checks and the registrar authority do not change. The documentation
  now describes them ([Associations](supporting-evidence.md#associations),
  [Revoked registrar access](supporting-evidence.md#revoked-registrar-access)).

### Acceptance of the candidate (task 7.2)

Tasks 7.1 and 7.2 are complete. The acceptance gates of the
`enable-independent-bundle-authoring` change passed for the commit below.
This record does not authorize the merge of #559. It also does not
authorize publication, production signing or tags. The owner must authorize
each of these steps separately.

**Tested commit.** The checks ran on `main` at
`20a747a1c4a0f3031ed5b0ae4aef292326d0621c` (#823) on 2026-12-25. This page
does not describe a commit that merges after `20a747a1`. A maintainer must
examine each such commit before the release.

**Open PR #824.** PR #824 records the reason when a run does not apply a
supporting association. It writes the supporting context as
`konstapel.io/supporting-evidence-context/v2`. The tested commit does not
contain #824. If #824 merges before the release, do a targeted check again:

1. Run `task check` on the new `main`.
2. Run the live groups `admission`, `assessments`, `storage`, `recovery`,
   `chart-integrations` and `assessment-faults`.
3. Make sure that 0.6.0 refuses a new package with a version 2 supporting
   context.

**The 0.7.0 test build.** `main` reports the version 0.6.0, and a 0.6.0
controller refuses content with `compatibility.konstapel: 0.7.0`. Thus the
transition checks used a local test build. This build is `20a747a1` with
only the version change of #559. The change sets `VERSION`, `melange.yaml`
and the two `Chart.yaml` files to 0.7.0. Nobody committed or pushed this
change. The image `sha256:980ff20b…c13d` and the archives stayed on the test
host.

| Check | Result |
| --- | --- |
| `task check` | Passed on the test host. This includes the lint, all Go tests, the Python tests of `scripts/ci` and the policy tests. |
| Live groups `admission`, `assessments`, `bundles` and `charts` | Passed on the test host, each on a disposable kind cluster. The first run of `admission` and the first two runs of `bundles` failed. In these runs, etcd did not answer requests in time, and the Kyverno controllers restarted. The host had a high IO load at that time. CI passed the same tests on `20a747a1`. |
| All 16 live groups and `checks` on the push of `20a747a1` | Passed in CI (`test` run 51834461224). |
| `task image:build`, `task image:test` and `task image:publish-dry-run` | Passed on the test host for the 0.7.0 test build. For `20a747a1`, the `charts` group ran the same build script (`scripts/image/build.sh`). Then `task image:test` and `task image:publish-dry-run` passed. The dry runs published nothing. |
| Native archives, `scripts/native-smoke.sh check` with the authoring workflow, and `scripts/ci/test_cli_release.py` | Passed on the test host (linux/amd64, with OpenJDK 21 for the OSCAL CLI). |
| Native smoke checks on linux/arm64, darwin/amd64 and darwin/arm64 | Not run on the test host. The `native-smoke` workflow passed on the four runners (run 51834461376). |
| Nix package and its authoring workflow (x86_64 Linux) | Passed on the test host and in CI (`nix` run 51834461289). |
| Upgrade from the released 0.6.0 to the 0.7.0 test build | Passed on the test host. |
| Readers of 0.6.0 and the new formats | Passed on the test host. Each reader refused the new formats as documented. |
| Change of the parameters and of the baseline of a binding | Passed on the test host. |

**Upgrade from 0.6.0.** The test installed the released 0.6.0 charts and
image on a disposable kind cluster. The SHA-256 of each chart archive agreed
with the `publication.json` of v0.6.0. Then the test did the steps of the
[Upgrade procedure for 0.7.0](policy-bundles.md#upgrade-procedure-for-070)
with the test build. These are the results:

- Before the upgrade, a Deny binding of the vendored content and an Audit
  binding of the released `konstapel-privileged-containers` 0.1.0 were
  ready. A run of 0.6.0 published a package with payload 3 and coverage
  report v1.
- 0.6.0 refused a profile of a format v2 bundle with `ContentUnavailable`
  (`unexpected OCI content`). The code of `v0.6.0` refuses the manifest of
  that bundle by its artifact type.
- After the upgrade, each object showed the documented reason and message.
  The vendored profile showed `ContentUnavailable`, and the profile of the
  format v1 bundle showed `InvalidConfiguration`. Each old binding showed
  `EngineReady=False` with `StaleRevision`.
- The kept engine policies did not change. The kept Deny policy continued to
  deny a privileged Pod. A run of an old binding ended `Failed` with
  `UnsupportedContent`, and it had no summary.
- The API server refused a profile without `spec.baseline`. A profile of a
  format v1 bundle with a baseline gave `InvalidConfiguration`.
- The new profile of the vendored content
  (`sha256:7fa297e74fad6a49ea4f638ea4be7437c2d6984cd0184b8985fcce6f354fd245`,
  baseline `nist-800-53-rev5-moderate`) became ready. After the removal of
  the old binding, the garbage collector removed its policies.
- A format v2 bundle from a new repository became ready in Deny mode. The
  bundle `acme-labels` has the baselines `custom` and `nist`. Each check
  denied a bad Pod, and the API server admitted a good Pod. Its run wrote
  payload 4, `frozenVersion` 2 and coverage report v2.

**Change of a parameter and of a baseline.** Task 7.1 did not do this check
of the release gate. The test changed the parameters in the profile of a
Deny binding. Then it changed the baseline of the profile from `custom` to
`nist`. These are the results:

- Each change gave new revisions on the same binding. The engine policies
  used the new values, and admission followed them.
- The run after each change recorded the new parameters or the new baseline
  in payload 4 and in coverage report v2. The `nist` report shows the
  controls `cm-2`, `cm-6`, `cm-8` and `pe-3`.
- An unknown baseline gave `InvalidConfiguration`. The delivered policies
  did not change.
- A return to the first values gave the first configuration digest and new
  revisions. A revision includes the generation of the profile, so new
  revisions are the designed result.
- The packages of the earlier runs did not change. The test build replayed
  each of the five packages offline with `Recomputed` and `equivalent: true`.

**Readers of 0.6.0.** The `replay` command of the released 0.6.0 image read
the package of 0.6.0. It refused each new package with `IncompatibleVersion`.
The four readers of `v0.6.0` in
[The 0.7.0 exception and rollback](policy-bundles.md#the-070-exception-and-rollback)
gave the documented messages for a package of format v2 content.

**Checks that did not run.** These checks did not run for the tested commit:

- The other 12 live groups did not run on the test host. CI ran them on the
  push of `20a747a1`.
- The native smoke checks of linux/arm64, darwin/amd64 and darwin/arm64 did
  not run on the test host. CI ran them.
- A scheduled run of an old binding after the upgrade did not run. The
  interval of the test was 24 hours. Unit tests cover this behavior.
- The publication-time gates did not run. They run only after the owner
  merges #559.
- No test used real CCM content (issue #818).

**Open limitations.** These limitations are not part of the blocker.
They stay open in 0.7.0:

- Konstapel does not claim verified CCM v4.1 support (issue #818).
- Konstapel has no control that suspends scheduled or requested runs (issue
  #820).
- An old binding gets one failed scheduled run in each interval until you
  migrate it (issue #821).
- After the deletion of a binding, its policies can stay until garbage
  collection removes them (issue #802).
- The native smoke check uses Azul Zulu 25 for now (issue #804). A darwin
  job can stop with "not acquired by Runner". This is a problem of runner
  capacity, not a test result.
- The limit of 253 characters for an image-sources registry entry includes
  the port.
- The message of a stale fixture result has an incorrect line about the
  path order. This problem is cosmetic.

## What changed since 0.5.0

Every change in `git log v0.5.0..64a587c`, in summary. Documentation-only
records of OpenSpec decisions and evidence (for example #499 and #500) and
the earlier version of this page (#513) are not listed. The sections below
give the evidence.

| Change | PRs | State in 0.6.0 |
| --- | --- | --- |
| Binding scan authorization API (`spec.assessment.scan`, `status.assessment.scanReservation`, `ScanReady`, run `status.scan`) | #448 | Partial (scans) |
| Scan freeze, dispatch, durable reference operations and the synthetic Job worker | #469, #451 | Partial (scans) |
| Polling, result retrieval and cancellation in phased deadlines. No overlap until the previous scan's termination is confirmed. Scan worker deadline fixes | #490, #494, #493, #495 | Partial (scans) |
| A narrow scan's result counts only within its authorized scope (`ScanScopeNarrower`) | #501 | Partial (scans), explicit limitation |
| Scan conformance suite, installed scan acceptance, scan walkthrough and authoring guide | #492, #498, #496, #497 | Test and documentation evidence |
| Removal of the scan dispatch gate (`--experimental-scan-dispatch`) | #510 | Done. The deprecated flag is accepted for one release |
| Combined narrow-scan package readers (provider record version 2) | #509 | Supported for reading. No writer ships |
| Security hardening: registered package readers refuse a provider record with an incomplete registration identity, and bind the capture's evaluator version | #543 | Done. No release writes such a record |
| **Breaking.** `SelfService` eligibility for a check of a registered external provider is rejected with `InvalidConfiguration` | #546 | Done. Profiles that set it need a change before or after the upgrade ([upgrading](#upgrading-from-050)) |
| The controller ClusterRole gains `get` on `nodes` (no `list` or `watch`), for the opt-in container inventory | #544 | RBAC addition in every installation. No shipped provider uses it, and no run path reads a Node in 0.6.0 |
| Release fixture runner for reporting-only bundles (`bundlerelease freeze`) | #545 | Release tooling. It supports no reporting contract yet, so it releases no reporting-only bundle |
| Trivy groundwork: operator fixtures and investigations (1.1 to 1.6). Descriptor, check revisions, readiness plumbing and exception ineligibility (2.1 to 2.5). Container inventory (3.1). Check definitions and an unreleased bundle source (5.3, 5.4) | #516, #517, #518, #520, #521, #542, #523, #525, #531, #533, #527, #534, #544, #535, #536, #540 | **Not supported.** Trivy is not registered and no binding can select it ([Trivy](#trivy-is-not-supported-in-060)) |
| Provider record version 3 readers and storage validation for in-tree reporting-only providers (Trivy 3.6, 3.7) | #551 | Groundwork: readers before writers. Nothing writes record version 3, and no user-visible feature ships ([record version 3](#new-in-060-provider-record-version-3-readers-groundwork)) |
| Offline replay and plugin conversion of provider record version 3 (Trivy 3.8) | #553 | Groundwork, readers only. A version 3 package replays offline under a test registry. Production installs no in-tree reporting provider, so it refuses every test-only package and no real version 3 package exists ([record version 3](#new-in-060-provider-record-version-3-readers-groundwork)) |
| Architecture views, documentation site guides, glossary, documentation lint | #465, #468, #470, #471, #473, #476, #482, #483, #486 | Development and documentation only |
| Archive of add-external-assessment-providers (6.4), plans for the shared Trivy record path and for Grafana dashboards | #515, #537, #541 | Documentation and OpenSpec only |
| Task tick for the bundle release fixture runner (6.6), with evidence from #545 | #550 | OpenSpec only |
| PR test scoping in CI | #467, #474, #487, #489 | Development only |
| Dependencies: Go modules in the image, Node.js 26, lock refreshes, test images, CI actions and tools | #506, #511, #514, #519, #522, #526, #528, #539, #548, #450, #503, #504, #502, #507, #508, #524, #529, #530, #512, #532, #538, #547, #556, #505 | See [upgrading](#upgrading-from-050) |

## What ships

| Artifact | Reference | Contents |
| --- | --- | --- |
| Controller image | `ghcr.io/backend-bunny/konstapel@sha256:…` (digest in the release notes) | `konstapel controller`, `konstapel download-server`, `konstapel evidence` and `konstapel preview`, the C2P provider and vendored content; signed, with SPDX SBOMs, source/notice attestations and build provenance ([Images](images.md)) |
| CRD chart | `oci://ghcr.io/backend-bunny/charts/konstapel-crds@sha256:…` | the nine `compliance.erenius.io/v1alpha1` CRDs, kept on uninstall. `ComplianceBinding` and `AssessmentRun` gain optional scan fields. The `AssessmentProvider` schema changes only in a field description ([upgrading](#upgrading-from-050)) |
| Runtime chart | `oci://ghcr.io/backend-bunny/charts/konstapel@sha256:…` | controller and download server (two replicas each), RBAC, admission policies, TLS (cert-manager or operator Secret), optional metrics, ServiceMonitor and PrometheusRule, and opt-in exception webhooks and external provider client; defaults to the released image digest. Unchanged from 0.5.0 apart from the version, the image digest and one controller ClusterRole rule, `get` on `nodes` ([Node reads](#new-in-060-the-controller-can-read-nodes-by-name)). Scans have no chart value |

Both charts carry version `0.6.0`, the same as `VERSION` and the image. Each
chart subject is signed, with a chart-inputs attestation and GitHub
provenance. The digests exist only after publication. Until then this page
describes a candidate.

Not in these artifacts:

- The reference provider chart and image
  (`examples/external-provider/reporting`). It is a test/demo artifact that
  no Konstapel chart refers to. It now has an optional scan Job worker
  (`scan.enabled`, default `false`).
- Policy bundles. Bundles are released separately from a dispatch-only
  workflow ([Release a bundle](policy-bundles.md#release-a-bundle)). The
  vendored bundle ships in the image. `konstapel-linux-hardening` 0.2.0
  exists as a definition in the repository but is not published, and 0.6.0
  does not publish it. The Trivy check bundle source
  (`bundles/konstapel-trivy-image-checks/definition.unreleased.json`) is
  also not released. It is format v2 content. `bundlerelease` cannot freeze
  it, and no binding of 0.6.0 can select its content
  ([Trivy check bundle](policy-bundles.md#trivy-check-bundle-unreleased)).
- The documentation site. It deploys from `main`, not from a release
  ([architecture guide](architecture/README.md)).

## Feature status

| Feature | State | Default | Limits and guide |
| --- | --- | --- | --- |
| Profiles, bindings, namespace targeting, Kyverno Audit/Deny delivery | Supported | on | [Targeting API](integration/targeting-api.md) |
| Kyverno readiness diagnostics and bounded readiness recheck | Supported | on | Kyverno 1.19.2 (chart 3.9.2) is the only supported engine. The recheck writes one annotation on policies Konstapel owns ([readiness](integration/targeting-api.md#readiness-diagnostics)) |
| Operator-applied Kyverno RBAC example | Supported | applied by the Kyverno administrator | Konstapel never installs or checks Kyverno RBAC ([Kyverno permissions](integration/kyverno-rbac.md)) |
| Continuous and on-demand assessments, OSCAL through C2P | Supported | on | Evidence is requested configuration, not runtime state ([limitations](#known-limitations)) |
| Namespace packages: per-result attribution, sanitized diagnostics | Supported | on | Namespace runs closed under 0.3.0 and exported after an upgrade fail closed ([upgrading](#upgrading-from-030)) |
| S3 publication, authorized downloads, retention | Supported | on (download service) | RustFS 1.0.3 is the only tested backend ([S3 evidence](integration/s3-evidence.md)) |
| Evidence signing (Cosign key, `EvidenceDestination.spec.signing`) | Supported | off per destination | Key Secrets only. `kms` and `keyless` are rejected ([evidence signing](integration/evidence-signing.md)) |
| Administrator signing recovery (`EvidenceSigningRequest`) | Supported | on; roles bound by you | Platform administrators only. Bounded by the run's recorded expiry. Emits no Kubernetes Events ([signing recovery](integration/evidence-signing.md#signing-recovery)) |
| Supporting-evidence attachments (`EvidenceAttachment`, `konstapel evidence`) | Supported, with limits | API on; uploads need the download service | Platform-registered only. No application-team attachments. Packages carry documents only while every download replica runs this release ([supporting evidence](supporting-evidence.md)) |
| Prometheus metrics, ServiceMonitor, PrometheusRule | Supported | off (`metrics.enabled`) | Authenticated TLS endpoint ([metrics](integration/metrics.md), [alert runbooks](integration/alert-runbooks.md)) |
| Control coverage (`coverage.json`/`coverage.txt`, status summaries) | Partial | on | Accepted risk is never reported, because no exception projection exists yet. Coverage describes partial, configuration-level evidence ([control coverage](control-coverage.md)) |
| Controller high availability (two replicas, Lease, per-replica serving) | Supported | on | Tested with two replicas and short failure windows, not sustained load ([availability](integration/availability.md)). A scan does not complete across a leader change ([limitations](#known-limitations)) |
| Verified OCI policy bundles | Supported | off (`bundles.sourcesConfigMap`) | [Policy bundles](policy-bundles.md) |
| Policy-change preview (`konstapel preview`) | Partial | client command | Read-only, with the caller's kubeconfig. It does not analyze exception consequences: a change that could affect an observed exception makes the report incomplete (exit 1) ([policy preview](policy-preview.md)) |
| Assessment provider contract (registry, conformance, shared C2P conversion, replay) | Supported for the Kyverno provider; internal | on | Selection validates provider contracts: the targeting resolver judges registered contracts on every binding resolution (reporting-only bindings report `EngineReady=ReportingOnly`). The production registry holds only Kyverno. External providers are the rows below ([assessment providers](assessment-providers.md), [requirements](../openspec/specs/assessment-providers/spec.md)) |
| Frozen evaluation inputs (Kyverno capture payload 3) | Supported, with limits | on: new runs write payload 3 | Packages need 0.4.0 or later to read. 0.3.0 refuses them explicitly. Earlier packages report re-evaluation `Unavailable` ([compatibility](assessment-providers.md#compatibility-retention-and-rollback), [upgrading](#upgrading-from-040)) |
| External assessment providers, reporting: protocol v1 rev 2, providerkit mutual TLS, `AssessmentProvider` API, selection, chart client, run collection, durable transfer, evaluation, publication, offline replay | Partial | off (`externalProviders.enabled`; no `--external-provider-client-cert-dir`) | Unchanged in 0.6.0, apart from stricter package readers ([combined package readers](#new-in-060-combined-package-readers), [registration identity](#new-in-060-registered-packages-need-a-complete-registration-identity)) and the rejection of `SelfService` for registered checks, a breaking change ([exception eligibility](#new-in-060-registered-checks-are-exception-ineligible-breaking)). The reporting conformance suite and the runnable authoring guide shipped in 0.5.0. Only the test/demo reference provider is exercised. Not complete provider support. No Trivy or other provider ([protocol](integration/external-provider-protocol.md), [chart](charts.md#external-assessment-providers), [authoring guide](integration/external-provider-authoring.md)) |
| Binding-authorized scans: `spec.assessment.scan`, Start/Get/Cancel, phased deadlines, polling and cancellation budgets, unconfirmed-termination block, package scan disposition | Partial | off: needs `externalProviders.enabled`, a provider that serves Scan, a registration that allows `Scan`, and an `Enabled` block, which only `konstapel-compliance-admin` can set | A binding without the block, or with `mode: Disabled`, never scans. No chart value or controller flag turns scans on or off. Only the test/demo reference worker serves scans. A scan narrower than its run leaves the other expectations missing (`ScanScopeNarrower`). Leader loss mid-scan ends the run `CaptureLost`. An unconfirmed termination blocks the binding's scans until a compliance administrator acknowledges it. Namespace and workload scope only: no cloud scope, no Trivy or Prowler. Not complete provider support ([scan authorization](integration/assessment-contract.md#scan-authorization), [walkthrough](integration/scan-walkthrough.md), [limitations](#known-limitations)) |
| Combined narrow-scan packages (provider record version 2) | Supported for reading only | readers on; no writer | Storage validation and replay read them. 0.6.0 writes none. Its narrower scans keep `ScanScopeNarrower`. 0.5.0 and earlier refuse such packages explicitly ([combined packages](integration/external-provider-protocol.md#combined-packages-provider-record-version-2), [rollback](#upgrading-from-050)) |
| Reference external provider chart and image, scan Job worker, signing fixtures | Supported as a test/demo artifact only | not installed by any Konstapel chart; scan worker off (`scan.enabled`) | An authoring recipe, not a supported provider ([reference chart](integration/external-provider-chart.md)) |
| Self-service exceptions: `ComplianceException` admission webhooks | Partial | off (`exceptions.webhooks.enabled`) | Opt-in. While on, every exception create and update fails closed unless a ready replica admits it ([charts](charts.md#exception-admission-webhooks)) |
| Exception revocation processing (revocation records, finalizer release) | Partial | off (`exceptions.revocationProcessing.enabled`) | Needs the webhooks. The render refuses it alone ([charts](charts.md#exception-revocation-processing)) |
| Native Kyverno exception grants (`PolicyException`) | Disabled | off; the chart cannot enable them | Waiting for an upstream Kyverno release ([policy exceptions](integration/policy-exceptions.md)) |
| Linux hardening bundle (vendored, 0.1.0 content) | Supported for admission and background assessment | profile-selected | Unchanged in 0.6.0. Exception-dependent cases are not available ([Linux hardening](integration/linux-hardening.md)) |
| Linux hardening 0.2.0 (single-validation OCI revision) | Disabled: not released | not published | Definition version `0.2.0`. Content digest `sha256:9a56a6b48708b7308057681550cda23d15b3ea600e11bae0c592be310c9082f0` is pinned by the release rehearsal. After 0.6.0, task 6.1 of `enable-independent-bundle-authoring` changed 0.2.0 to format v2 content with the minimum controller 0.7.0. The new content digest `sha256:c1335ac6fd80684b10198a5baff300ea039365b83cf7e360334351f338290805` replaces the earlier digest. Verification, final validation and archive (4.1, #437) merged before the 0.5.0 tag. Publication needs separate authorization from the dispatch-only `bundle-release` workflow ([Linux hardening](integration/linux-hardening.md#independently-reported-revision-oci-020)) |
| Provider record version 3 (in-tree reporting-only providers) | Supported for reading only: groundwork | readers on, no writer | Storage validation reads and validates version 3 packages, and offline replay (`konstapel replay`, C2P, the conversion plugin) reads them with the replay statuses (`Recomputed`, `Unavailable`). 0.6.0 writes none. The production registry has no in-tree reporting provider, so real version 3 packages do not exist yet and nothing is user-visible. 0.5.0 refuses such packages ([record version 3](#new-in-060-provider-record-version-3-readers-groundwork)) |
| Host container and image inventory (`inventory: Containers`, Node platform reads) | Disabled | no shipped provider declares it | Code and the Node `get` grant ship. No run path calls the inventory in 0.6.0, so the controller reads no Node and persists no container inventory ([Node reads](#new-in-060-the-controller-can-read-nodes-by-name)) |
| Release fixtures for reporting-only bundles (`bundlerelease freeze`) | Disabled | release tooling. No reporting contract is supported | Freeze refuses every reporting-only bundle until an owner adds a supported evaluator for its contract ([release fixture runner](#new-in-060-release-fixture-runner-for-reporting-only-bundles)) |
| Trivy vulnerability assessment | Not supported: not registered, not selectable | | Descriptor, status plumbing, check definitions and an unreleased bundle source exist in the code. The production registry refuses `konstapel-trivy/v1`. Registration is blocked upstream ([Trivy](#trivy-is-not-supported-in-060), [proposal](../openspec/changes/add-trivy-vulnerability-assessment/proposal.md)) |
| Prowler, cloud (AWS) scan scope | Not in 0.6.0 | | Design only, with separate prerequisites ([future Prowler shape](integration/scan-walkthrough.md#future-prowler-cli-job-architecture)) |

## Checklist

### Clean installation

| Claim | Evidence |
| --- | --- |
| The CRD chart installs every shipped CRD, and the runtime chart installs on Kubernetes ≥ 1.36 into `konstapel-system` | `TestLiveHelmInstall`, `TestLiveCRDChartLifecycle` (`charts`); release: `charts:acceptance` on the frozen archives |
| Every shipped CRD's defaults, validation (including the documented examples), status subresource, immutable fields and status RBAC hold through the installed release's roles and admission policies | `TestLiveHelmLateKyverno` (`charts`) |
| The runtime chart refuses another namespace, a missing digest, unsafe timing or PDB values, and enabling exception revocation processing without the exception webhooks, at render time | `internal/charttest` (including `TestRuntimeChartExceptionRevocationGated`), `scripts/charts/check.sh` fixtures |
| Two hardened replicas (non-root, read-only root, no capabilities) become ready, and one holds the Lease | `TestLiveHelmInstall`, `TestLiveHelmAvailability` (`availability`) |
| Both TLS modes work: cert-manager (chart CA or platform issuer) and an operator Secret | `TestLiveHelmInstall` steps 4–8 |
| Leaf and CA rotation reach every replica without a restart. Invalid or expired TLS makes a replica not ready, but never opens an unauthenticated download or bypasses fail-closed admission | `TestLiveHelmInstall` (download), `TestLiveReplicaAdmission` (webhook against the API server), `TestCertificatesReloadRotation`, `TestWebhookCARotation` |
| The documented examples render and install | `TestDocumentedExamples`; `TestLiveHelmInstall` uses `operator-tls.yaml` and `platform-issuer.yaml`, and `TestLiveHelmAvailability` uses `development.yaml` |

### Assessment, publication and download

| Claim | Evidence |
| --- | --- |
| Profiles and bindings deliver Kyverno policies in Audit or Deny, scoped by namespace selector | `TestLiveDelivery`, `TestLiveTargetingWorkflow`, `TestLiveEnforcementEpoch` (`admission`) |
| Scheduled and team-requested runs collect attributable evidence and export OSCAL through C2P | `TestLiveAssessmentRuns`, `TestLiveIntegratedAssessments` (`assessments`), `TestLiveEvidenceDownload` (`storage`) |
| Missing, stale or unattributable evidence makes a run `Incomplete`, never a pass | `TestLiveHardeningBackground` (Kyverno first-failure gap reported as missing), collector unit tests |
| The Linux hardening bundle assesses pre-existing workloads. Explicit Windows workloads are not applicable rather than passing | `TestLiveHardeningBackground`, `TestWindowsWorkloadIsOutOfScopeNotPassing` |
| Packages are published write-once to S3 with receipts, retention and expiry | `TestLiveDestinationPins`, `TestLiveRetentionLifecycle` (`storage`), `TestPublisherRoundTrip` |
| Downloads are authorized per request (TokenReview and SubjectAccessReview) and served by any replica, with no leader needed | `TestLiveEvidenceDownload`, `TestLiveHelmInstall` (follower downloads, revocation, credential rotation, namespace-UID isolation) |

### New in 0.6.0: scan authorization API (Partial)

Task 4.1.1 of
[add-external-assessment-providers](../openspec/changes/archive/2026-12-08-add-external-assessment-providers/tasks.md).
The rules are in [scan authorization](integration/assessment-contract.md#scan-authorization).

| Claim | Evidence |
| --- | --- |
| **The block.** `spec.assessment.scan` has `mode`, a `contract` pin `<name>/v<version>`, a required `targets.namespaceSelector` (ANDed with the binding's targets), `triggers` (default `[Scheduled]`), optional `checks` (1 to 64) and `limits` (defaults: `timeout` 2h, at most 24h; `minInterval` 24h, at least 1h; `maxAttempts` 3, 1 to 5). Each violation is reported on its own field | `TestScanAuthorizationDefaults`, `TestScanAuthorizationRejectsInvalidBlocks` (`api/v1alpha1`, against the generated CRDs) |
| **Off unless set.** An omitted block or `mode: Disabled` authorizes no scan, so existing bindings do not scan after the upgrade. A scan-only edit keeps `enforcementEpoch`, the engine policies and the revisions that exceptions bind to | `TestScanAuthorizationIsAbsentUnlessSet`, `TestScanEditsKeepTheEnforcementEpoch` |
| **No execution configuration.** The block has no image, command, credential, cloud account, region or provider parameter. Such a field is unknown: strict field validation rejects it, and other modes prune it. `AssessmentRequest` and the `AssessmentRun` spec have no scan field, so a namespace user cannot enable or broaden a scan | `TestScanAuthorizationHoldsNoExecutionConfiguration`, `TestRequestsAndRunsCannotCarryScans` |
| **Compliance administrators only.** Only `konstapel-compliance-admin` writes bindings. The requester, provider administrator and viewer, assessment operator, exception editor, compliance viewer and the built-in namespace `admin`, `edit` and `view` roles are denied. Only the controller writes run `status.scan` and the binding's `scanReservation` | `TestOnlyComplianceAdministratorsAuthorizeScans`; `TestLiveBindingScanAPI` (`admission`, real requests and SubjectAccessReviews) |
| **Written once.** Run `status.scan` settings, the deadlines, the final cancellation states and the reservation's termination are written once (CEL transition rules), and `status.scan` is never removed | `TestRunScanStatusIsWrittenOnce`, `TestRunScanDeadlinesAndCancellation`, `TestScanReservationRecordsTerminationOnce` |

### New in 0.6.0: scan dispatch, phases and cancellation (Partial)

Tasks 4.1.2, 4.2 and 4.3 (with 4.3.b and 4.3.c). The rules are in
[freeze and dispatch](integration/assessment-contract.md#freeze-and-dispatch),
[scan phases and deadlines](integration/assessment-contract.md#scan-phases-and-deadlines)
and [revocation and cancellation](integration/assessment-contract.md#revocation-and-cancellation).

| Claim | Evidence |
| --- | --- |
| **Freeze.** A run freezes the scan once: the exact registration the pin resolves to, the effective scope (namespace UIDs and workload identities), the checks, the limits and the canonical scan input version 1 with its `inputDigest`. Later widening and unrelated edits do not change it. A request run scans only its namespace. A refused or unauthorized scan adds nothing: the run assesses existing evidence as without a block. Built-in Kyverno runs refuse scans | `TestFrozenScanIgnoresLaterWideningAndUnrelatedEdits`, `TestRequestRunScanScope`, `TestBuiltInRunsRefuseScans`, the `TestScan*` tests of `assessment_scan_test.go` |
| **One scan per reservation.** `minInterval` holds across runs, triggers and replicas through a reservation on binding status with optimistic concurrency. Of two replicas, one dispatches. Retries reuse the run's one key, input and deadline | `TestConcurrentReplicasDispatchOneScan`, `TestLongScanRunsNeitherOverlapNorBurst` |
| **Phased deadlines (owner decision 2026-12-04).** Eligibility ends at start + `collectionTimeout`. The scan phase has one budget, `limits.timeout`, for dispatch, retries, execution, polling and retrieval. The run then gets one collection window. Deadlines are recorded once, capped by `maximum`, and never extended by delays or restarts. A run that never dispatches keeps its original deadline | `TestScanPhaseBoundaries`, `TestScanCollectionDeadlineIsCapped`, `TestScanDelayedReconciliation`, `TestScanControllerRestart`, `TestScanNoDispatchKeepsTheOriginalDeadline` |
| **Completed means captured.** A scan is `Completed` only when its result is retrieved through the durable transfer, verified, captured and published. Then the controller acknowledges it. An expired or invalid result is `ResultLost`. The provider's report of success alone completes nothing | `TestScanResultRetrieval`, `TestScanProviderOutcomes`, `TestRetrieveScanResult*` (`internal/provider/external`) |
| **Revocation cancels the whole operation.** These changes revoke a running scan: the block disabled or removed, the pin or trigger changed, the binding deleted, the frozen scope narrowed, and the registration deleted, replaced, without `Scan` or with new requests disabled. The controller stops polling and result reads, records `ScanRevoked`, never reads the result, and cancels the operation, also at a disabled provider. The affected coverage stays incomplete. A revoked operation is never resumed | `TestScanRevocationCancelsTheRunningOperation`, `TestRevokesScan` |
| **Cancellation is never overstated.** `Cancel`, then `Get`, at most 5 exchanges at least 10 seconds apart. `ScanCanceled` is `True` only when the provider confirms. `Unconfirmed` keeps its reason. Cancellation continues after the run closes and changes only run status | `TestScanCancellationStates`, `TestScanRunEndsWhileTheOperationRuns` |
| **Budgets survive restarts.** `Get` at most every 15 seconds within the scan deadline. Each cancellation exchange is recorded before it is sent, so a successor never sends a sixth | `TestScanBudgetsSurviveRestarts` |
| **Package scan disposition.** `summary.json` records `NotPerformed`, `Requested`, `Started` or `Completed` with a stable reason, the reservation and, in binding packages only, the operation identity. It never changes completeness, outcomes or the package kind. Storage validation refuses unknown versions or members and an operation identity in a namespace package. Earlier packages have no member | `TestScanDispositionOfEachRunScan`, `TestScanDispositionValidation`, `TestParseScanDisposition`, `TestScanDispositionAbsentFromEarlierPackages` (`internal/publication`), `TestScanDispositionReadersBeforeWriters` (`internal/collector`) |
| **Narrower scans are an explicit limitation (#501).** The result counts only for the expectations the scan was authorized for, by namespace and check. Items outside are withheld with `OutsideScanScope`. The run's full inventory stays the denominator. The other expectations stay missing, the run is incomplete, and status and package record `ScanScopeNarrower`. The result is not acknowledged | `TestScanNarrowerThanTheRunIsAnExplicitLimitation`, `TestNarrowScanCountsOnlyItsAuthorizedScope`, `TestFullScanCountsItsWholeResult`, `TestScanResultWithoutItsInputIsNotAttributed`, `TestScanCollectionCountsOnlyTheAuthorizedNamespaces`, `TestScanCollectionCountsOnlyTheAuthorizedChecks` |

### New in 0.6.0: overlap, unconfirmed termination and leader loss

Task 4.3.d (owner decision 2026-12-05) and the leader-loss part of 4.3.a.
The rules are in
[unconfirmed termination](integration/assessment-contract.md#unconfirmed-termination),
[run failures and the operation](integration/assessment-contract.md#run-failures-and-the-operation)
and [scans across restarts](integration/availability.md#scans-across-restarts-and-leader-changes).

| Claim | Evidence |
| --- | --- |
| **No overlap.** A deadline does not prove that a scan stopped. The next scan of a binding starts only after the previous scan's termination is `Confirmed`: no `Start`, a terminal state from the provider, or a confirmed cancellation. While a cancellation is in progress, the next run waits | `TestConfirmedScanTerminationReleasesTheBinding`, `TestScanWaitsForTheCancellationInProgress`, `TestRunScanTerminationOfEachStatus`, `TestScanTerminationRecordRaceBetweenReplicas` |
| **Unconfirmed blocks the binding.** An `Unconfirmed` termination (also a refused `Start`, or a reserving run deleted first) makes later scans `NotPerformed` (`PreviousScanUnterminated`) and `ScanReady=False`, on every replica and after restarts. The run still assesses existing evidence | `TestUnconfirmedScanTerminationBlocksTheBinding`, `TestRefusedStartLeavesTerminationUnconfirmed`, `TestDeletedReservingRunsLeaveTheirTermination`, `TestBindingScanReadyReportsAnUnconfirmedPreviousScan` |
| **Administrator recovery.** Only a compliance administrator releases the block, with `spec.assessment.scan.acknowledgedUnconfirmedScan` naming the exact run UID and operation ID. Another run or operation releases nothing. The acknowledgement is recorded on the reservation and the next run. It does not bypass `minInterval`, and a later unconfirmed scan blocks again | `TestUnconfirmedScanTerminationBlocksTheBinding`; `TestLiveBindingScanAPI` (`admission`); `TestLiveReferenceProviderScans` (`providers`) |
| **Leader loss mid-scan.** Staging is per pod, so the new leader ends the run `Failed` with `CaptureLost`. It sends no second `Start`. The run keeps the operation identity and the reservation, the scan ends `Lost` (`RunEnded`), and the controller cancels the operation. A failed run keeps its finalizer until the binding records the termination | `TestLeaderLossKeepsTheOperationAndBlocksOverlap`; `TestLiveHelmExternalProviders` (`external-providers`, release) |

### New in 0.6.0: reference scan worker, conformance and installed acceptance

Tasks 4.2, 6.1.2, 6.2.2, 4.4 and 6.3.2. The reference worker is a test/demo
artifact. These tests show protocol behavior, not that a real scanner's
findings are true.

| Claim | Evidence |
| --- | --- |
| **Reference worker.** One durable ConfigMap record and one suspended Job for each logical scan. A lost `Start` response returns the original operation. Another input under the same key is `OPERATION_CONFLICT`. Concurrent starts on several replicas start one scan. Cancel is idempotent and never reported before the Job and its Pods are gone. A Job removed outside the provider is `Uncertain`. The Job's runtime never exceeds the frozen deadline (#493, #495) | `TestLostStartResponseReturnsTheOriginalOperation`, `TestConflictingInputIsRejected`, `TestConcurrentStartsOnSeveralReplicasStartOneScan`, `TestProviderReplicaChangeAdoptsTheJob`, `TestControllerLeaderChangeResumesTheOperation`, `TestCancelIsIdempotentAndNeverOverstated`, `TestJobRemovedOutsideTheProviderIsUncertain`, `TestDeadlineIsTheTotalBudget`, `TestResumeLatencyNeverExtendsTheBound`, `TestReferenceProviderChartScans` |
| **Scan conformance suite.** `pkg/providerkit/conformance` checks Start, Get and Cancel: strict input, idempotent keys, conflicting inputs, operation states, cancellation and the scan budget. Each of 22 mutations fails with its kind. The suite documents what the protocol does not require | `TestScanFixtureConforms`, `TestScanSuiteCatchesEveryMutation`, `TestEveryScanKindHasAMutation`, `TestReferenceScanWorkerConforms`, `TestScanConformanceCatchesBrokenReferenceWorkers` |
| **Installed acceptance (6.2.2).** With the Helm-installed controller image and chart defaults, only a compliance administrator sets the block. A scheduled run that the block does not authorize starts no Job. A manual run reserves, starts and polls one Job, which survives a worker Pod replacement. The run retrieves, captures, evaluates, exports to OSCAL and publishes (`Completed`, `ResultAssessed`). The download server authorizes the package. Controller leader loss ends `CaptureLost`, with the operation cancelled and the cancellation confirmed. A Job deleted outside the provider blocks the binding until the exact acknowledgement | `TestLiveHelmExternalProviders` (`external-providers`, release) |
| **Walkthrough and guide run as written.** The synthetic scan walkthrough runs its command blocks and compares their output. The scan steps of the authoring guide run from an independent copy of the example module | `TestLiveReferenceProviderScans` (`providers`), `TestScanWalkthroughDocumentIsRunnable`, `scripts/examples/external-provider.sh` (run by `task test`) |

### New in 0.6.0: the scan dispatch gate is removed

Task 4.3.a (owner decision 2026-12-08, #510). Builds of `main` between #469
and #510 had a default-off controller flag, `--experimental-scan-dispatch`.
No release had it, and no chart passed it.

| Claim | Evidence |
| --- | --- |
| **The binding alone authorizes.** An `Enabled` block authorizes a scan. A binding without a block, or with `mode: Disabled`, stages no input, takes no reservation and sends no `Start`, for every trigger | `TestScanNeedsTheBindingsAuthorization`, `TestBindingScanReady`; `TestLiveReferenceProviderScans` (`providers`) |
| **The removed flag.** In this release, `--experimental-scan-dispatch` (or `=true`) is accepted, ignored and logged as deprecated. `--experimental-scan-dispatch=false` fails startup and says how to keep scans off. A later release refuses the flag as unknown | `TestRemovedScanDispatchFlag` (`internal/servicecmd`); `TestLiveHelmExternalProviders` (`external-providers`: the flag patched onto the installed Deployment, two Ready replicas, the warning, a leader) |
| **Records of earlier builds stay readable.** A scan recorded `NotPerformed` (`DispatchUnavailable`) by a gated build is never dispatched later. The reason stays valid in run status and packages | `TestScanRecordsOfEarlierGateOffBuilds`, `TestRunScanStatusIsWrittenOnce` |

### New in 0.6.0: combined package readers

[add-narrow-scan-combined-evidence](../openspec/changes/archive/2026-12-12-add-narrow-scan-combined-evidence/proposal.md)
group 2 (#509, owner decision 2026-12-08). This release reads combined
packages and writes none. Writers (group 3) and the cross-release check
(4.1) are open. The contract is in
[combined packages](integration/external-provider-protocol.md#combined-packages-provider-record-version-2).

| Claim | Evidence |
| --- | --- |
| **Record version 2.** A combined package keeps the scan result in `capture.json` and existing evidence in `existing-capture.json`. Provider record version 2 records each source's partition, result identity, diagnostics, evaluation and assessment. Each expectation has exactly one source, and the whole inventory stays the denominator | `TestCombinedRecordAssessesEachExpectationFromItsSource`, `TestCombinedRecordCountsOverlappingReportsOnce`, `TestCombinedRecordWithholdsAnItemAcrossBothPartitions` and the other `TestCombinedRecord*` tests (`internal/provider/external`) |
| **No fallback, no ambiguity.** Missing or stale scan evidence is never replaced by existing evidence. Readers refuse overlapping or incomplete partitions, a result from the wrong source, a stored evaluation of one source only, and other ambiguous assignments | `TestCombinedRecordNeverFallsBackInsideTheScan`, `TestCombinedRecordRefusesAmbiguousAssignments`, `TestCombinedPackageMutationsAreRefused` |
| **Validation and replay.** A retained combined fixture (`testdata/providers/replay/combined-package`) validates and replays, with and without an operator evaluator. Namespace packages carry no operation identity | `TestCombinedReplayFixture`, `TestCombinedPackageWithoutExistingCapture`, `TestCombinedNamespacePackage` |
| **Stricter single-source packages.** A version 1 record beside a second capture is now refused. 0.5.0 read such a package as its first capture alone. No release writes one | `TestRegisteredPackageReadersAndASecondSource` |
| **0.5.0 refuses combined packages.** Its strict version 1 record reader refuses version 2 explicitly and never reads it as the scan result alone | `TestRegisteredPackageReadersAndASecondSource`, `TestRecordReadersRefuseALaterRecordShape`; a manual run against a v0.5.0 worktree, recorded in #509: its storage validation and replay refused the fixture (`unknown field "sources"`), and `konstapel replay` exited 1 |

### New in 0.6.0: provider record version 3 readers (groundwork)

[add-trivy-vulnerability-assessment](../openspec/changes/add-trivy-vulnerability-assessment/proposal.md)
tasks 3.6 to 3.8 (#551, #553). This release reads package record
version 3, the record of an in-tree reporting-only provider, and writes none.
It is readers-before-writers groundwork. It adds no user-visible feature, and
Trivy stays unsupported ([Trivy](#trivy-is-not-supported-in-060)). The production registry installs no in-tree
reporting implementation, so production refuses every test-only version 3
package (`provider konstapel-reporttest/v1 is not installed`) and no real
version 3 package exists yet. Versions 1 and 2 and Kyverno replay keep their readers.

| Claim | Evidence |
| --- | --- |
| **Validation reads version 3.** Storage validation checks an in-tree package against the installed contract and recomputes its evaluation. A test-only provider supplies the fixtures | `TestInTreePackagesValidate`, `TestProductionRefusesTestOnlyInTreePackages` (`internal/s3store`) |
| **Replay reads version 3 offline.** `c2p.ReplayPackage` routes version 3 to `external.ReplayInTree`, so C2P replay, `konstapel replay` and the conversion plugin support it. It reports `Recomputed`, or `Unavailable` when the run captured nothing or the evaluator version is missing, and refuses anything else (`ErrUnsupportedCapture` or an error). Only a test registry installs an in-tree provider, so only test-only packages replay. Production refuses them | `TestInTreePackagesReplay`, `TestInTreeReplayWithoutTheRecordedEvaluator`, `TestInTreeReplayRefusesWhatItCannotRead`, `TestRegisteredReplayRefusesAnInTreePackage`, `TestDispatchConvertsAnInTreePackage` (`internal/provider/c2p`), `TestReplayCommandReadsInTreePackages` (`cmd/konstapel`) |
| **Nothing writes version 3.** The production registry installs no reporting implementation, so no 0.6.0 run produces a version 3 record | `TestProductionWritesNoInTreeRecord` (`internal/provider/installed`) |
| **Version 1 and 2 readers do not change.** Storage validation dispatches on the record version. Versions 1 and 2 keep the registered-provider path with its messages | `TestRegisteredReadersAreUnchanged` (`internal/controller`, golden) |
| **0.5.0 refuses version 3.** Its strict record reader fails on the new member with `provider-record.json: json: unknown field "provider"`. It never reads the package as a registered, Kyverno or empty one. Recorded in #551, not a test in this repository | none |

### New in 0.6.0: registered packages need a complete registration identity

Security hardening (#543,
[add-trivy-vulnerability-assessment](../openspec/changes/add-trivy-vulnerability-assessment/design.md)
Decision 5, task 3.6.1). 0.5.0's readers checked only the provider record's
version and unknown members. A package without a capture takes its identity
from the record alone. So 0.5.0 accepted such a package with an empty or
made-up registration as the package of a registered provider. This release refuses
it. No release writes such a record.

| Claim | Evidence |
| --- | --- |
| **Complete identity.** Storage validation and replay (`konstapel replay`, the C2P plugin) refuse a provider record of version 1 or 2 with an incomplete registration identity. They refuse a missing, empty or malformed member, with or without a capture. The error (`incomplete registration identity`) names the member. A complete identity has every member that the `AssessmentProvider` API gives a registration, and no endpoint configuration. The [evidence formats](integration/external-provider-protocol.md#evidence-formats-and-offline-replay) list the rules | `TestRecordReadersRefuseAnIncompleteRegistration`, `TestRecordedIdentityAtTheAPIBounds` (`internal/provider/external`), `TestRegisteredPackagesRefuseAnIncompleteRegistration` |
| **The capture binds the evaluator version.** A retained capture must also record the record's evaluator version. 0.5.0 compared only the registration, contract and payload version | `TestRegisteredPackagesBindTheCapturesEvaluatorVersion` |
| **Released packages stay readable.** Every record that the 0.5.0 writer or this release writes has a complete identity, with or without a capture. The retained 0.5.0-written package, published Diagnostic and NoSubjects packages without a capture, and the retained combined package validate and replay unchanged | `TestWrittenIdentityIsComplete`, `TestExternalReplayFixture`, `TestCombinedReplayFixture`, `TestRegisteredPackagesRefuseAnIncompleteRegistration`, and a manual run recorded in #543: this release validates and replays packages that a v0.5.0 worktree wrote |
| **Limit.** Readers cannot detect a well-formed but made-up identity offline. Package signing and storage access control give that assurance ([evidence signing](integration/evidence-signing.md)) | |

### New in 0.6.0: registered checks are exception-ineligible (breaking)

Owner decision 2026-12-11 (#546, task 2.6 of
[add-trivy-vulnerability-assessment](../openspec/changes/add-trivy-vulnerability-assessment/tasks.md)).
This is a breaking change. The upgrade note is in
[upgrading from 0.5.0](#upgrading-from-050). The rule is in
[exception eligibility of registered checks](integration/external-provider-protocol.md#exception-eligibility-of-registered-checks).

| Claim | Evidence |
| --- | --- |
| **One rule.** Selection applies the same exception rule (`provider.ExceptionProblem`) to compiled-in and registered check kinds. A registered check kind (`external.RegisteredCheckKind`) never declares workload exceptions, whatever capabilities (`Collect`, `Evaluate`, `Scan`) its registration allows. `SelfService` makes the binding report `Resolved=False` with `InvalidConfiguration`. The message names each check and says that workload exceptions are unsupported. `Forbidden`, set or by default, resolves. The controller never uses `Forbidden` in place of the setting | `TestRegisteredChecksAreExceptionIneligible`, `TestExceptionValidationIsTheSameForInstalledAndRegisteredKinds` |
| **Only the affected check.** In a mixed profile, only the registered check with `SelfService` is rejected. Its sibling checks resolve. A Kyverno Deny binding with `SelfService` keeps its result and eligibility, and its applied engine policy keeps its name, resourceVersion and conditions. The controller does not rewrite the profile | `TestMixedProfilesRejectOnlyRegisteredSelfService`, `TestRegisteredSelfServiceIsInvalidConfiguration` |
| **Runs.** A new run records each rejected check as a resolution error and does not assess it. If no check of the binding resolves, the run ends `Failed` with `Scoped=False` (`ProviderUnavailable`), and the provider gets no request. A run frozen before the profile change keeps its frozen selection, completes, publishes and replays | `TestExternalRunRefusesRegisteredSelfServiceBeforeDispatch`, `TestExternalRunFrozenBeforeSelfServiceKeepsItsSelection` |
| **Admission is unchanged.** Admission refuses a `ComplianceException` that names a registered check, for every eligibility setting, as in 0.5.0. A Kyverno exception beside it is admitted | `TestRegisteredChecksRefuseWorkloadExceptions` |
| **Installed.** The Helm-installed controller reports `InvalidConfiguration`, keeps the profile and the sibling binding, ends a run `Failed` with `Scoped=ProviderUnavailable`, and replays an earlier package unchanged. After the change to `Forbidden`, a run publishes, downloads and replays | `TestLiveHelmExternalProviders` (`external-providers`, release) |

### New in 0.6.0: the controller can read Nodes by name

Owner decision 2026-12-11 (#544, the platform part of task 3.1 of
add-trivy-vulnerability-assessment). The container inventory itself merged
in #534. The rules are in
[controller ServiceAccount boundary](charts.md#controller-serviceaccount-boundary)
and [capabilities and permissions](assessment-providers.md#capabilities-and-permissions).

| Claim | Evidence |
| --- | --- |
| **The grant.** The generated controller ClusterRole gains `get` on `nodes`. It has no `list`, `watch`, write or subresource grant on Nodes, in every chart configuration. The grant is present also when no provider uses it | `TestRuntimeChartControllerNodeAccess`, `TestControllerRoleReadsNodesByNameOnly`, and live `TestLiveContainerInventoryNodePlatform` (`assessments`: allowed and denied Node requests against a real API server) |
| **Its effective scope.** RBAC cannot narrow `get` on a cluster-scoped resource to some Nodes. The controller already lists Pods, and each Pod's `spec.nodeName` names its Node. So the ServiceAccount can, in effect, read every Node, one at a time. A Node object also carries addresses, conditions and versions | documentation ([Node reads](charts.md#controller-serviceaccount-boundary)) |
| **Only for an opt-in inventory.** The controller reads Nodes only when it freezes a container inventory for a provider that declares `inventory: Containers`, by name and uncached. It starts no Node informer or cache. Only the unregistered `konstapel-trivy/v1` declares the inventory. The inventory keeps only the Node's name, UID, `kubernetes.io/os` and `kubernetes.io/arch` labels and `status.nodeInfo` operating system and architecture | `TestContainerInventoryIsHostOnlyAndOptIn`, `TestContainerInventoryNodeReadsAndReplay`, `TestProductionProvidersKeepWorkloadInventory` |
| **No Node read in 0.6.0.** No production run path calls the container inventory. Only tests call it. So a 0.6.0 controller reads no Node and persists no container inventory, of version 1 or 2. This comes from the source, not from a test | none |
| **Platform rules.** Each Pod's platform comes from its own spec and its assigned Node, frozen with its source and the observed values (`ContainerInventoryVersion` 2). Missing, unsupported and conflicting values stay included and unresolved. Linux is never inferred, and only a resolved Windows platform is excluded. Validation derives the platform again offline and never reads a Node | `TestPodPlatformFromSpecAndAssignedNode`, `TestEachPodResolvesItsOwnNode`, `TestWorkloadReplacementAndOfflineReplay`, `TestUsesOfOnePodShareTheirObservation` |
| **Existing outputs do not change.** The workload inventory (`collector.FreezeScope`), Kyverno and registered-provider captures, digests, packages and the external protocol's inventory are unchanged. The inventory does not depend on any report | `TestFreezeScopeBytesUnchangedByContainerInventory`, `TestContainerInventoryIsDeterministicAndIndependentOfReports` |

### New in 0.6.0: release fixture runner for reporting-only bundles

Owner decision 2026-12-11 (#545, task 6.6 of
[add-policy-bundle-distribution](../openspec/changes/add-policy-bundle-distribution/tasks.md),
which its tasks file does not yet mark done). This is release tooling for
the dispatch-only `bundle-release` workflow. It is not in the image or the
charts. The rules are in
[reporting-only content](policy-bundles.md#reporting-only-content-pinned-evaluator-fixtures).

| Claim | Evidence |
| --- | --- |
| **No reporting contract is supported.** `bundlerelease` supports no reporting evaluator. Freeze refuses every reporting-only bundle, including the Trivy bundle source | `TestReleaseSupportsNoReportingContractYet` (`cmd/bundlerelease`), `TestTrivyBundleCannotBeFrozenWithoutItsEvaluatorAndFixtures` |
| **Engine bundles are unchanged.** A `konstapel-kyverno/v1` bundle runs its Kyverno fixtures as before, and its record has no `reporting` field. A reporting fixture in an engine bundle is refused, not skipped | `TestFreezeEngineBundleRefusesReportingFixtures`, `TestFreezeRecordsTheFixturesThatRan`, `TestReleaseRehearsalLinuxHardening` (`cmd/bundlerelease`) |
| **The mechanism.** Another contract is tested only by the evaluator supported for exactly that `name/vN` contract, with no default or fallback. Fixtures are strict, data-only documents. Freeze refuses missing or partial fixtures, mismatches, incompatible inputs and incomplete case coverage. The record binds the evaluator identity and the results to the frozen payload | `TestSetSupportsOnlyExactPinnedContracts`, `TestRunComparesFindingsAndCompleteness`, `TestParseRefusesNonDataFixtures`, `TestCoverageNeedsEveryCaseForEveryCheck`, `TestFreezeRunsReportingFixturesThroughTheirEvaluator`, `TestFreezeRefusesUntrustworthyReportingFixtures`, `TestLoadRejectsUnboundReportingRecords` |
| **Test-only evaluators never release.** The mechanism is tested with the test-only reporting provider and synthetic fixtures. They prove evaluator behavior, not what a real producer reports. A record of a test-only evaluator is refused by publication, provenance, release verification and `bundlerelease` | `TestTestOnlyEvaluatorNeverValidatesARelease`, `TestReleaseRefusesRecordsOfUnsupportedOrTestOnlyEvaluators`, `TestReleaseFixturesPassThroughTheFixtureEvaluator` |

### Trivy is not supported in 0.6.0

0.6.0 contains code and evidence for a future Trivy provider. **Trivy is not
registered, not supported and not selectable.** The production registry
holds only Kyverno and refuses `konstapel-trivy/v1`, so no binding can
select Trivy content. Nothing below is a support claim. The proposal is
[add-trivy-vulnerability-assessment](../openspec/changes/add-trivy-vulnerability-assessment/proposal.md),
and the user-facing statement is in
[producer support](assessment-providers.md#producer-support).

| Claim | Evidence |
| --- | --- |
| **Not registered.** The production providers have no Trivy capability, condition, metric series, VulnerabilityReport watch or check revision. The production compatibility check refuses Trivy content | `TestProductionRegistryIsKyvernoOnly`, `TestTrivyIsNotInProduction`, `TestProductionRegistryProducesNoTrivyRevision`, `TestTrivyBundleCompatibilityIsTheSharedCheck` |
| **Blocked upstream (1.6, #542).** A live investigation on a disposable kind cluster used the pinned Trivy Operator 0.36.1 (chart 0.38.1, scanner 0.76.1). It found no verifiable chain from a VulnerabilityReport to the scan that produced it and the configuration that scan used. Reports name no scan Job or Pod. The scanner version is the configured tag at processing time. Filtering settings reach the scan Pod at start without a recorded value. Settings from a namespace ConfigMap, a workload annotation, a custom volume or a cached SBOM filter findings silently. So Trivy stays unregistered. This is a limit of the upstream operator. The reproduction is `testdata/trivy-operator/attribution/reproduce.sh`. No upstream issue is filed (owner decision) | `TestReportsNameNoScanExecution`, `TestScanPodsReferenceConfigurationWithoutValues`, `TestLateFinishReportPostdatesChangeWithOldConfiguration`, `TestPendingPodConsumesNeitherConfiguration`, `TestConfigurationPathsFilterSilently`, `TestReportsChangeWithoutScan`, `TestWatchingCannotEstablishProvenance`, `TestObservedDisallowedFindingFailsWithoutProvenance` |
| **Producer evidence (1.1 to 1.5).** Retained real operator fixtures under `testdata/trivy-operator` record digest and owner correlation, evaluation time, filtering, suppression and failed scans. They record what the producer does and does not prove. The two Trivy checks fit the shared reporting-only content format | `TestOwnerKindsCorrelateByUID`, `TestMutableTagRetag`, `TestMetadataUpdateDoesNotRenew`, `TestRestoredReportCannotRenew`, `TestFilteringAndSuppressionRemoveFindingsSilently`, `TestIncompleteOutputNeverEstablishesCleanExposure`, `TestTrivyChecksAreSharedReportingContent` |
| **Code that ships but has no effect (2.1 to 2.5, 3.1, 5.3).** `trivy.Descriptor()` declares two reporting-only Audit check kinds. `targeting.CheckRevision` identifies reporting-only checks. The `ProviderReady` condition and the `assessment_trivy` value of `konstapel_capability_condition` report provider readiness. Trivy checks are exception-ineligible. The container inventory and the two check definitions also ship. Production installs no provider besides Kyverno, so none of them has an effect. Kyverno resolver results and revisions are unchanged. Registered external providers keep `EnforcementRevision`, so their revisions do not change on upgrade | `TestDescriptorDeclaresTheTrivyContract`, `TestTrivyBindingsResolveThroughSelection`, `TestSelectionKeepsKyvernoResolverResults`, `TestOverlappingKyvernoRevisionsUnchanged`, `TestResolverIdentifiesReportingChecksByCheckRevision`, `TestKyvernoOnlyBindingStatusIsUnchanged`, `TestTrivyCapabilityMetricIsBounded`, `TestTrivyChecksAreNeverEligibleInAnyResolver`, `TestTrivyDefinitionFilesAreTheTwoChecks` |
| **Unreleased bundle source (5.4, open, #536, #540).** `konstapel-trivy-image-checks` 0.1.0 maps both checks partially, and only, to RA-5 statement `ra-5_smt.a`. It names no minimum controller release. Its file name keeps the release scripts from releasing it, and `bundlerelease` cannot freeze it | `TestTrivyBundleRA5MappingsArePinnedAndPartial`, `TestTrivyBundleHasNoMinimumControllerYet`, `TestTrivyBundleIsNotReleasable`, `TestTrivyBundleCannotBeFrozenWithoutItsEvaluatorAndFixtures` |
| **Examples are marked unavailable.** `docs/examples/trivy/` validate against the generated CRDs. Their bundle digests are placeholders. Do not use them until a release registers Trivy | `TestTrivyAuditExample`, `TestOverlappingKyvernoDenyAndTrivyAuditExample` |
| **Open work.** Collection, the capture, evaluation, the shared record path, publication, conformance and live acceptance (the rest of groups 3 to 6) are open | the [tasks file](../openspec/changes/add-trivy-vulnerability-assessment/tasks.md) |

### New in 0.6.0: development and documentation

These changes do not change the release artifacts.

| Claim | Evidence |
| --- | --- |
| **PR test scoping.** A pull request runs the steps, Go tests and live acceptance that its diff can affect. The classifier fails closed: an unknown path, incomplete history or an empty diff runs everything. Main pushes run everything | `scripts/ci/test_scope.py`, `scripts/ci/test_acceptance.py` ([PR test scoping](development.md#pr-test-scoping)) |
| **Architecture views and site.** The C4 model has system context, container, provider detail and security views. The documentation site builds them, and an invalid model fails the build | `scripts/docs-site.sh build` in the `test` workflow ([architecture guide](architecture/README.md)) |
| **Documentation style.** The published documentation follows the project's ASD-STE100 rule. A vendored structural linter and the project lint report findings, with a per-file ratchet. A report with no findings does not show conformance. A glossary defines the project terms | `scripts/ci/test_docs_lint.py`, `scripts/ci/test_docs_lint_vendor.py` ([glossary](glossary.md)) |
| **OpenSpec.** add-external-assessment-providers is verified and archived (6.4, #515). Plans for the shared Trivy record path (#537) and for Grafana dashboards (#541) are design documents only. No code implements them | documentation only, no test |

### Carried forward from 0.3.0

| Claim | Evidence |
| --- | --- |
| **Signing.** A destination with `signing.mode: Required` signs every package with its ECDSA P-256 Cosign key and never publishes unsigned. A signing failure keeps the evidence and ends the run `SigningFailed` | `TestLiveDestinationSigning`, `TestLiveSignedPublicationWorkflow` (`storage`), `publication_signing_test.go`, `publication_signing_lifecycle_test.go` |
| **Signing.** Signatures verify offline with the pinned Cosign (`cosign verify-blob`), and a signature is served beside its archive only after the pair verifies | `TestCosignInteroperability`, `TestDocumentedVersionsArePinned`; `TestLiveSignedEvidenceDownload` (`storage`) |
| **Signing.** A leader lost mid-signature recovers the same run and publication identity | `TestLiveHelmDurableRecovery` (`availability`, release) |
| **Attachments.** Platform registrants register documents against binding catalogs and baselines, upload and download them through the download service, and see them withdrawn and cleaned up only after retention | `TestLiveEvidenceAttachmentAPI` (`admission`); `TestLiveAttachmentStorage`, `TestLiveAttachmentTransfer`, `TestLiveAttachmentLifecycle` (`storage`); `TestLiveHelmSupportingEvidence` (`charts`) |
| **Attachments.** Packages carry the documents valid at closure, and protected packages are served only to callers with the document-read grant | `TestLiveSupportingEvidencePackages` (`storage`), `TestLiveSupportingEvidenceAcceptance` (`assessments`), `TestLiveSupportingEvidenceRecovery` (`recovery`) |
| **Metrics.** The metrics endpoint authenticates (TokenReview and SAR) and serves only to `metrics.readers`. A cut-off leader serves no metrics | `TestLiveObservability`, `TestLiveLeaderObservability` (`admission`), `TestLiveHelmMetrics` (`charts`) |
| **Metrics.** The ServiceMonitor and PrometheusRule work against a real Prometheus Operator, and every alert has a runbook | `TestLiveHelmMonitoring` (`monitoring`, release), promtool rule tests, `TestOwningGuidesDocumentSignals` |
| **Coverage.** Every package carries `coverage.json` and `coverage.txt`, listing every baseline control with its authored checks and attributed technical evidence. Run, request and binding status carry a bounded summary, and a tampered coverage file fails package validation | `internal/coverage` tests, `TestRunPackageCarriesCoverage`, `TestValidatePackageRejectsTamperedCoverage`, `TestLiveIntegratedAssessments` |
| **High availability.** Every replica serves admission and readiness on its own, independent of leadership | `TestServingRunnablesNeedNoLeadership`, `TestInformerSyncGatesReadiness`, `TestWebhookReadinessFollowsTLS`; `TestLiveReplicaAdmission`, `TestLiveHelmAvailability` |
| **Bundles.** Content is resolved by bundle name and digest, so an unavailable reference affects only its own consumers | bundle resolution unit tests; `TestLiveBundlesOfficial`, `TestLiveBundlesOrganization` (`bundles`), `TestLiveHelmBundles` (`charts`) |
| **Preview.** `konstapel preview` sends only GET requests under the caller's kubeconfig, with no watch, dry-run, impersonation or access-review probe, and reads only the Secrets that bundle sources reference | `TestReadOnlyTransportRefusesBeforeSending`, `TestReadOnlyTransportAllowsOnlyReferencedSecretGets`, `TestRESTConfigUsesOnlyKubeconfig`; `TestLivePolicyPreviewObservation` (`admission`, wire-recorded as the documented get/list-only reader), `TestLivePolicyPreviewPrivateBundle`, `TestLivePolicyPreviewCLI` (`bundles`: the built binary under a reader ServiceAccount token, every request recorded through a proxy, and resourceVersions of profiles, bindings, exceptions, engine policies and controller-namespace ConfigMaps/Secrets unchanged after each of 18 invocations) |
| **Preview.** Inaccessible inputs, persistent drift during observation, untrusted or unavailable content, and a change that could affect an observed exception make the report incomplete (exit 1). Evidence gaps are informational and never change the exit status | `TestObserveIncompleteWhenDriftPersists`, `TestObserveRequiredInputsFailClosed`, `TestObserveRecapturesOnRevocationChange`, `TestBundleContentRejectsUntrustedAndUnavailableContent`, `TestEvidenceGapsAreInformational`, `TestPreviewExitMatrix`, `TestPreviewProcessBoundary`; live through the binary in `TestLivePolicyPreviewCLI` (selector, mode, shared-profile pin and removal impacts exit 0, or 2 with `--fail-on-impact`; a denied snapshot read, denied bundle Secrets, persistent drift, a rotated publisher key and an exception in a changed namespace exit 1; stale applied policies and missing or unattributable evidence stay informational) |
| **Exceptions.** The controller refuses revocation processing without the webhooks and stops when it cannot verify them. With processing off, nobody can release the revocation finalizer. No chart configuration grants any subject native `PolicyException` access | `TestRevocationProcessingDisabled`, `TestRevocationProcessingNeedsTheWebhooks`, `TestRevocationProcessingWaitsForAdmissionProtection`, `TestVerifyProtection`, `TestRuntimeChartCannotActivateNativeExceptions`; `TestLiveRevocationHistory` (`assessments`, exception harness) |

### Carried forward from 0.4.0: signing recovery

| Claim | Evidence |
| --- | --- |
| **Recovery API.** `EvidenceSigningRequest` (cluster-scoped, `esreq`) has an immutable spec, validated phases and reasons, and write-once run recovery state. Requests are created only through the two shipped roles (`konstapel-evidence-signing-recoverer`, `-recovery-reader`), which you bind and which grant nothing else | `TestEvidenceSigningRequestCreateValidation`, `TestEvidenceSigningRequestSpecIsImmutable`, `TestEvidenceSigningRequestStatusTransitions`, `TestSigningRecoveryRolesGrantOnlyRequests`, `TestSigningRecoveryAuthorityMatrix`, `TestRuntimeChartSigningRecovery`; `TestLiveEvidenceSigningRequestAPI`, `TestLiveSigningRecoveryCredentials` (`admission`, denials by real credentials) |
| **Outcomes.** A retained `SigningFailed` run is signed with its own key and committed once, verifiable offline. Every failure outcome (`RunNotFound`, `NotRecoverable`, `Expired`, `Orphaned`, `EvidenceLost`, `KeyConfirmationRequired`, `KeyMismatch`, `SigningFailed`, `Conflict`) changes nothing on the run. The guide's table matches the API vocabulary | `TestLiveSigningRecoveryWorkflow` (`storage`, offline verification), `TestRecoveryVocabularyMatchesTheAPI`, `TestEvidenceSigningRequestReasonVocabulary`, `TestSigningRecoveryGuideOutcomesMatchTheAPI`, `TestSigningRecoveryEvidenceLost`, `TestSigningRecoveryPinnedKeyMismatch`, `TestSigningRecoveryConflict`, `TestSigningRecoveryOrphaned` |
| **Concurrency and faults.** One request holds a run's claim, including across a leader change. Injected storage and controller faults never double-commit or sign with another key | `TestLiveSigningRecoveryClaim`, `TestLiveSigningRecoveryFaults` (`recovery`), `TestSigningRecoveryClaimOneHolder`, `TestSigningRecoveryClaimSurvivesLeaderChange`, `TestSigningRecoveryConcurrentRequestsConverge`, `TestSigningRecoveryLostCommitAdopts` |
| **Expiry.** Recovery never extends retention: a recovered commit keeps the run's recorded expiry, and a commit at or after it is never served | `TestSigningRecoveryExpired`, `TestRecoveredCommitKeepsRecordedExpiry`, `TestSigningRecoveryCommitClock` |
| **Network boundary.** A recovery reaches only the S3 fixture and stores one key-based Sigstore bundle with no certificate, log entry or timestamp, even with ambient Sigstore and GitHub tokens set | `TestSigningRecoveryNetworkBoundary` (cluster-free) |
| **Observability.** `konstapel_evidence_signing_recovery_requests` reports requests by phase and reason. Retained `SigningFailed` runs count in `konstapel_publication_failed` (and `konstapel_publication_retained_signing_failures`) until recovery or expiry, and `KonstapelPublicationFailing` fires only for retrying runs. Recovery emits **no Kubernetes Events**, an owner decision about the controller's Event recorder and permissions | `TestRecoveryRequestGauge`, `TestSigningRecoveryObservability`, `TestRetainedSigningFailureCleanupBacklog`, promtool rule tests, `TestOwningGuidesDocumentSignals` |
| **Requester attribution.** Requester policies overwrite `requestedBy` with the authenticated user instead of denying a forged value | `TestRequesterPoliciesRecordTheAuthenticatedUser`, `TestLiveRequesterAttribution` (`admission`) |

### Carried forward from 0.4.0: Kyverno readiness

| Claim | Evidence |
| --- | --- |
| **Diagnostics.** A binding names the missing engine permission, verbs and policy, with bounded, deduplicated, sanitized engine text. Detail changes do not restart readiness | `TestBindingExposesMissingEnginePermission`, `TestPendingMessageSanitizesHostileEngineText`, `TestPendingMessageWorstCaseFits`, `TestPendingMessageManyPoliciesIsBoundedAndDeterministic`, `TestKyvernoReadinessPinsReadyRule`, `TestEngineConditionIgnoresReadinessDetails` |
| **Recheck.** Kyverno 1.19 does not recompute readiness after a grant. The controller asks again by writing only the `compliance.erenius.io/readiness-recheck` annotation on owned policies with a permission failure, on a bounded backoff | `TestRecheckBackoffIsBounded`, `TestRecheckWritesOnlyTheAnnotationWithinTheBackoff`, `TestRecheckNeverWritesPoliciesItShouldNot`, `TestRecheckConfirmsTheSnapshotBeforeWriting`, `TestBindingRechecksPermissionFailureWithinBackoff`; `TestLiveKyvernoPermissionRecovery` (`capabilities`) |
| **RBAC example.** The documented least-privilege grant matches the verified permission matrix for the delivered policies, and no Konstapel chart carries a Kyverno grant | `TestKyvernoRBACExampleMatchesMatrix`, `TestPermissionMatrixCoversDeliveredPolicies`, `TestPermissionMatrixGrantsAreKyvernoOwned` |
| **Installed migration.** The installed image's package still validates offline and keeps the version 2 capture that earlier releases read | `TestLiveHelmInstall` (`charts`) |

### Carried forward from 0.4.0: assessment provider contract

| Claim | Evidence |
| --- | --- |
| **Registry and conformance.** The production registry holds only Kyverno. A conformance harness with versioned fixtures checks it and catches regressions | `TestProductionRegistryIsKyvernoOnly`, `TestKyvernoConformance`, `TestKyvernoConformanceCatchesRegressions`, `TestDefaultSelectionMatchesTheResolver` |
| **Shared C2P and replay.** Continuous export and the C2P plugin share one conversion of a frozen snapshot, and a package alone replays after cache eviction | `TestConversionPathImportsNoClusterOrRegistryClient`, `TestOCIRunReplaysFromPackageAfterEviction`, `TestReplayNeedsOnlyThePackage` |
| **Namespace projection.** A namespace view is split per result. Results that cannot be attributed appear in no view, and diagnostics carry fixed text, so no sibling namespace's data leaks | `TestMixedNamespaceReportSplitsPerResult`, `TestAmbiguousResultsAppearInNoNamespaceView`, `TestSerializedProjectionHasNoSiblingCounts`, `TestNamespaceDiagnosticIsSanitized`, `TestStorageRefusesUnsanitizedNamespaceDiagnostics`, `TestNamespaceProjectionErrorPathsDoNotLeak` |
| **Observed selection change.** A selection change seen after freeze is recorded once on the run (`status.observedSelectionChange`) and never changes frozen content. Absence does not prove nothing changed | `TestObservedSelectionChangeIsRecordedOnce`, `TestObservedSelectionChangeIsWrittenOnce`, `TestSelectionChangeRevertedBetweenObservationsIsNotClaimed`, `TestOCIRunObservedSelectionChangeKeepsFrozenDescriptor` |
| **Selection-time contract validation.** Registered provider contracts are judged at selection, not in the bundle-verification revision. Registrations never re-verify bundles, `AssessmentProvider` changes requeue only the bindings whose content names that provider, a reporting-only binding reports `EngineReady=ReportingOnly` and follows its registration, and unknown contracts are rejected. Registered-provider profile parameters are rejected, not dropped. Toggling the extension forces one re-acceptance ([requirements](../openspec/specs/assessment-providers/spec.md)) | `TestRegisteredContractsAreJudgedDuringSelection`, `TestCompatibilityRevisionUnchangedWithoutRegisteredProviders`, `TestRegistrationChangesDoNotReverifyBundles`, `TestRegisteredReportingBindingFollowsItsRegistration`, `TestBindingsForProviderMapsOnlyItsContent`, `TestProviderSelectionChangedPredicate`, `TestSelectionRejectsUnknownContracts`, `TestReportingBindingsResolveThroughSelection` |
| **Reporting-only check content.** Shared payload content for reporting-only checks validates, is closed over its checksums, and is rejected when malformed (test-only provider) | `TestReportingCheckContentValidates`, `TestReportingCheckContentRejections`, `TestReportingCheckContentClosure`, `TestReportingContentThroughTheStack`, `TestReportingConformance` |

### Carried forward from 0.4.0: external provider transport and registration (Partial)

These claims cover transport, registration and the client. Runs use them
from 0.5.0 on, as the 0.5.0 section below describes.

| Claim | Evidence |
| --- | --- |
| **Protocol and mutual TLS.** Protocol v1 revision 2 (inventory, capture identity, bounded collection) runs over TLS 1.3 mutual TLS. Neither side sends data to an unauthorized or plaintext peer, and rotated material is used without a restart | `TestProtocolReference`, `TestCollectBounds`, `TestRegisteredCaptureIdentity`, `TestMutualTLSServesAuthorizedPeers`, `TestProviderRequiresTLS13`, `TestClientSendsNothingToPlaintextOrLegacyServers`, `TestRotatedCertificateIsServedWithoutRestart` |
| **Evaluator endpoint.** A registration can name a separate evaluator endpoint with its own identity. Each endpoint serves only its own operations, and a bad evaluator fails the probe | `TestFrozenEvaluatorEndpoint`, `TestEachEndpointCarriesOnlyItsOperations`, `TestProbeFailsOnTheEvaluatorEndpoint`, `TestEvaluatorServesEvaluateOnly` |
| **Registration API.** `AssessmentProvider` is platform-registered only, carries no URL or credential, and its roles grant only registrations | `TestAssessmentProviderAuthorityMatrix`, `TestAssessmentProviderRolesGrantOnlyRegistrations`, `TestAssessmentProviderCarriesNoURLsOrCredentials`, `TestNamespaceRolesCannotRegisterProviders`; `TestLiveAssessmentProviderAPI` (`admission`) |
| **Selection and probing.** Only healthy, unambiguous registrations are selected, and built-in names are never contacted. Selection is off without `--external-provider-client-cert-dir`, and unknown contracts then resolve to `UnknownProvider` | `TestAssessmentProviderProbeSelectsHealthyRegistrations`, `TestAssessmentProviderAmbiguousRegistrations`, `TestAssessmentProviderNeverContactsBuiltInNames`, `TestExternalProvidersAreOffByDefault`, `TestCatalogWithoutExternalProvidersIsTheInstalledRegistry` |
| **Chart.** With `externalProviders.enabled` false the render has no client. Enabled, it adds exactly the flag, mount and Secret volume. No provider, registration or role binding is installed | `TestRuntimeChartExternalProvidersOffByDefault`, `TestRuntimeChartExternalProvidersEnabled`, `TestRuntimeChartAssessmentProviderRegistration` |
| **Reference provider.** The example chart has separate worker and evaluator identities and refuses unsafe values. Nothing Konstapel ships refers to it. Its image, SBOM, provenance and signature are produced and verified against disposable local registries only | `TestReferenceProviderChartLints`, `TestReferenceProviderChartPermissions`, `TestReferenceProviderChartPeerNames`, `TestReferenceProviderChartRefusesUnsafeValues`, `TestChartsRegisterNoReferenceProvider`, `TestReferenceProviderIsNotInstalled`, `TestImagePayloadCarriesNoTestOnlyProvider`; `TestLiveReferenceProviderChart` (`providers`, with the signing fixtures) |

### Carried forward from 0.4.0: exceptions, hardening and supply chain

| Claim | Evidence |
| --- | --- |
| **Exception webhooks are opt-in.** By default no webhook Service or configuration is rendered. Enabled, the chart serves the two acceptance webhooks with `failurePolicy: Fail` and adds no controller permission. Revocation processing needs them and stays gated | `TestRuntimeChartExceptionWebhooksOffByDefault`, `TestRuntimeChartExceptionWebhooks`, `TestRuntimeChartExceptionRevocationGated`, `TestRevocationDisabledSendsNoExceptionWrite`; `TestLiveHelmExceptionWebhooks` (`charts`) |
| **Hardening is split but not released.** The vendored bundle's content and digest are byte-unchanged. The 0.2.0 OCI revision maps each old check to its new ones and round-trips through the bundle stack | `TestHardeningRevisionLeavesVendoredContentUnchanged`, `TestHardeningReleasedContentIsUnchanged`, `TestHardeningIdentityMappingIsDocumented`, `TestHardeningBundleRoundTrip`, `TestLinuxHardeningRevisionExample`, `TestSplitRevisionCoverage` |
| **Cosign verification needs the signature payload.** An attestation alone is not accepted as a signature, and verification requires the subject digest, for images, charts and bundles (the Go bundle verifier was already strict) | `test_image_signature_payload.py`, `test_chart_publish.py`; `TestSignatureRequiresTheCosignSignStatement`, `TestAttestationOnlyIsNotASignature`, `TestKeylessAttestationIsNotASignature`; release: image publish and `charts` workflows |

### Carried forward from 0.5.0: Kyverno capture payload 3 writer

| Claim | Evidence |
| --- | --- |
| **Writer.** The installed Kyverno descriptor writes payload 3 (`capture.write` is 3) and a run freezes its evaluation inputs at closure. A closure staged without inputs is not completed from current state | `TestExportWritesPayload3OnlyWithInputs`; `TestLiveHelmInstall` (`charts`) asserts the installed controller writes frozen inputs. Since task 6.1 its profile selects the vendored named baseline, so it asserts payload 4 with that baseline (`TestRunWritesPayload4ForTheVendoredBaseline`, `TestNamedClosureWithoutInputsIsNotCompletedFromCurrentState`). Task 6.1 removed the controller tests of payload 3 runs, because content without named baselines does not resolve (`TestHistoricalVendoredTreeDoesNotResolve`) |
| **0.4.0 reads it.** Payload 3 is validated and re-evaluated from its frozen inputs. Payload 2 packages read unchanged | `TestCaptureV3ReevaluatesFromItsFrozenInputs`, `TestPayload3IsReadOnlyByItsReaders` (it is read through the provider readers); 0.4.0 shipped these readers |
| **0.3.0 refuses it, explicitly.** A reader with the 0.3.0 read list (1, 2) rejects payload 3 with `ErrUnsupportedCapture` ("not 3"), never re-evaluates it with other inputs | `TestVersion030ReadersRefusePayload3`, `TestEarlierReadersRefuseEvaluationInputs`, `TestEarlierReadersRefuseRegisteredCaptures` |
| **Earlier packages.** Packages written before the 0.5.0 upgrade are never rewritten and report re-evaluation `Unavailable` | `TestEarlierPackagesReevaluationUnavailable`, `TestEarlierCapturesReevaluationUnavailable` |
| **Rollback matrix.** The [rollback section](assessment-providers.md#rollback) states the same: 0.4.0 is a supported rollback target, and 0.3.0 and earlier fail explicitly on payload 3 packages. This page's [rollback list](#upgrading-from-040) agrees with it | `TestVersion030ReadersRefusePayload3` (the doc's own cited test) |

### Carried forward from 0.5.0: split hardening verification (bundle 0.2.0 stays unreleased)

| Claim | Evidence |
| --- | --- |
| **Staged migration (#422).** A profile moves from the 0.1.0 pin to the 0.2.0 pin through a second binding. Since task 6.1 of `enable-independent-bundle-authoring`, the tests start from the vendored pin, because 0.1.0 does not resolve. An abandoned migration and an in-place pin edit are covered | `TestHardeningStagedMigration`, `TestHardeningMigrationAbandonedBeforeCutover`, `TestHardeningPinEditInPlace`; `TestLiveBundlesHardeningMigration` (`bundles`) |
| **Live outcome matrix (#425).** The seven split policies deliver and report each validation independently under real Kyverno admission and background scan | `TestLiveBundlesHardeningSplitMatrix` (`bundles`) |
| **C2P export (#426).** Mixed and incomplete outcomes from a frozen 0.2.0 member export through C2P | `TestExportSplitHardeningMixedOutcomes`, `TestExportSplitHardeningIncompleteEvidence` |
| **Release rehearsal (#429).** The `bundle-release` steps for 0.1.0 and then 0.2.0 run against a disposable registry with a per-run key. Nothing is published. The release must report content digest `sha256:9a56a6b48708b7308057681550cda23d15b3ea600e11bae0c592be310c9082f0`. After 0.6.0, the format v2 candidate superseded this digest ([Official definitions in format v2](policy-bundles.md#official-definitions-in-format-v2)) | `TestReleaseRehearsalLinuxHardening` (`cmd/bundlerelease`) |
| **Docs reconcile (#427).** Original hardening tasks are mapped to the versioned policy families | documentation only; no test |
| **Exception compatibility (2.2, #430).** Eligibility of the split checks matches the original, and acceptances do not transfer across renamed check IDs: there is no implicit inheritance, and the documented warnings apply (owner decision 2026-12-03). `Forbidden` precedence holds, and the staged restriction order (0.2.0 restrictions before any permissive 0.2.0 binding, old restrictions retired last) is covered, including removal too early | `TestSplitHardeningEligibilityMatchesTheOriginal`, `TestSplitHardeningAcceptancesDoNotTransfer`, `TestSplitHardeningForbiddenPrecedence`, `TestSplitHardeningStagedRestrictionOrder`, `TestSplitHardeningRestrictionRemovedTooEarly`, `TestSplitChecksKeepTheirExceptionHooks`, `TestSplitExceptionSuites` |
| **Final validation and archive (4.1, #437).** Merged before the 0.5.0 tag. The change is archived as `2026-12-03-split-hardening-policy-validations` | the archived change's validation record |
| **Not released.** Bundle publication needs separate authorization. 0.2.0 stays Disabled and unreleased | none |

### Carried forward from 0.5.0: external providers evaluate and publish (Partial)

| Claim | Evidence |
| --- | --- |
| **Run collection (3.1).** A run whose binding resolves to a registered reporting-only contract freezes the selected registration and an inventory from targeting, then collects remotely and read-only. Missing subjects and provider failures make the run incomplete, never a pass | `TestExternalRunCollectsAgainstTheFrozenInventory`, `TestExternalRunCompletenessAndMissingSubjects`, `TestExternalRunFailuresAreIncomplete` |
| **Off by default.** Without `externalProviders.enabled`, such a run takes the built-in path, no provider is contacted, and built-in bindings are unchanged with it on | `TestExternalCollectionIsOffByDefault` |
| **Durable transfer and acknowledgement (3.2).** The result streams in resumable, checksummed chunks, survives a host restart, expires, and the provider releases staging only after the host acknowledges a captured result. Staging lost is `CaptureLost` | `TestTransferResumesAnInterruptedStream`, `TestTransferResumesAfterHostRestart`, `TestTransferChecksumMismatch`, `TestTransferResultExpiry`, `TestAcknowledgeReleasesOnlyACapturedResult`, `TestExternalRunResumesItsTransferAcrossRestart`, `TestExternalRunWithoutItsStagingIsCaptureLost`, `TestStagingReleasesOnAcknowledgementAndExpiresOtherwise` |
| **Evaluate, publish, acknowledge (3.3).** A clean capture is evaluated by the frozen registration's evaluator endpoint, packaged with its provider record and stored evaluation, exported through C2P, published as an Assessment of the frozen selected content, and only then acknowledged. The provider's limitation is kept as the missing expectation's reason | `TestExternalRunEvaluatesPublishesAndAcknowledges`, `TestExternalRunExportsOnlyTheSelectedContent`, `TestAssessAndProject` |
| **Namespace runs.** An external namespace run packages its own namespace | `TestExternalNamespaceRunPackagesItsNamespace` |
| **No capture.** A run without a capture completes, publishes a Diagnostic package with reason `CollectionIncomplete`, evidence `Incomplete`, nothing evaluated or acknowledged | `TestExternalNamespaceRunWithoutACaptureIsADiagnostic`; `TestLiveReferenceProviderChart` (`providers`) |
| **No subjects.** A zero-subject run publishes an Assessment whose evidence is `NoTargets`, as built-in runs do. The provider is not contacted | `TestExternalRunWithoutSubjectsIsNoTargets` |
| **Replay.** Without source access, replay reports `Unavailable` unless an operator evaluator recomputes equivalently. An incompatible evaluator is refused without a call and a changed stored evaluation is refused | `TestExternalPackageReplaysWithoutSourceAccess`; `TestLiveReferenceProviderChart` (`providers`) |
| **Never widened.** Evaluation never widens the collection. A result with withheld items is packaged as the host's projection, evaluated, and not acknowledged | `TestExternalEvaluationNeverWidensTheCollection` |
| **Evaluator unavailable.** `EvaluationUnavailable` is only for an unavailable, disallowed or incompatible evaluator: the run ends `Failed`, nothing is published or acknowledged | `TestExternalRunUnavailableEvaluatorFailsExplicitly`; `TestLiveReferenceProviderChart` (`providers`, mixed-scope payload) |
| **Installed acceptance (6.2.1).** The Helm-installed controller image, with the documented OCI bundle and external provider values, collects, evaluates, exports, publishes and acknowledges through the Helm-installed reference chart from a signed OCI reporting bundle. The installed download server authorizes the package. Controller leader loss, a replaced worker, the evaluator gone and the worker gone end as a completed run or an explicit failure or Diagnostic, never a pass. OCI-delivered reporting content keeps its provider contract on every read | `TestLiveHelmExternalProviders` (`external-providers`, release-required), `TestReportingContentThroughTheStack` |
| **Evidence formats and offline replay (3.4, #438).** The retained package replays by the documented walkthrough with no kubeconfig and a refusing proxy. Unsupported historical versions fail explicitly | `TestExternalReplayFixture`, `TestExternalReplayRefusesUnsupportedVersions`, `scripts/examples/external-provider.sh` |
| **Upgrade, drain and uninstall (5.3, #439).** A provider upgrade goes through a new registration. Ambiguous registrations refuse new runs. Disabling drains frozen work. Uninstalling leaves explicit incomplete evidence, and retained packages stay readable | `TestExternalUpgradeThroughANewRegistration`, `TestExternalAmbiguousRegistrationsRefuseNewRuns`, `TestExternalDisableDrainsFrozenWork`, `TestExternalUninstallLeavesExplicitIncompleteEvidence`, `TestExternalRetainedPackagesAfterUninstall`, `TestExternalRegistrationIsRecheckedAfterCapture` |
| **Reporting conformance suite (6.1.1, #440).** `pkg/providerkit/conformance` checks remote reporting providers, and each mutation fails with its kind | `TestReferenceProviderConforms`, `TestConformanceCatchesBrokenReferenceProviders`, `TestFixtureConforms`, `TestSuiteCatchesEveryMutation`, `TestEveryKindHasAMutation`, `TestVacuousCasesAreRefused` |

### Recovery

| Claim | Evidence |
| --- | --- |
| Leader pod loss and node loss: another replica leads within about 20 s and reconciles | `TestLiveHelmAvailability` |
| Under admission and download traffic, graceful follower or leader replacement, an abrupt leader kill, leader API loss and node loss never admit a privileged pod, never serve a wrong package, and keep the engine policies' UIDs. A revoked download operator is refused by every replica at once | `TestLiveHelmFailoverTraffic` (`availability`; [measurements](integration/availability.md#failover-under-traffic)) |
| A bundle registry outage or trust rotation during a handover delivers from verified caches only, keeps the applied policies, and otherwise reports `ContentUnavailable` | `TestLiveHelmBundles` (`charts`) |
| Kyverno keeps enforcing, and downloads keep serving, while no controller runs | `TestLiveHelmAvailability`, `TestLiveHelmInstall` |
| A run staged in S3 is committed by another replica after the Lease holder's pod is removed, with the same run and publication identity and the exact staged bytes. Nothing is committed twice | `TestLiveHelmDurableRecovery` (`availability`), `TestLiveLeaderHandoverRecovery`, `TestLiveLeaderHandoverLoss` |
| A capture lost before durable staging is reported as `CaptureLost`, never published. An S3 outage alone never causes it | `TestLiveHelmAvailability`, `TestLiveHelmDurableRecovery`, `TestLiveLeaderHandoverLoss` |
| A run in its scan phase on a lost leader ends `CaptureLost`. Its scan operation is cancelled and followed separately ([leader loss](#new-in-060-overlap-unconfirmed-termination-and-leader-loss)) | `TestLeaderLossKeepsTheOperationAndBlocksOverlap`; `TestLiveHelmExternalProviders` (`external-providers`) |
| Installed before Kyverno, both charts become ready, report the missing engine and establish no evidence. Kyverno installed later is used without a restart | `TestLiveHelmLateKyverno` (`charts`) |
| Kyverno API or permission loss is reported and recovers without a restart. Unavailable policy reports never establish compliance | `TestLiveEngineCapabilityRecovery` (`capabilities`), `TestUnavailableReportsCannotEstablishCompliance`, `TestAssessmentCapabilityGate`, `TestDeliveryCapabilityReasons` |
| A Kyverno installation without the ephemeral-container grant is reported at the binding with the missing verbs and policy. After the documented grant, the same controller recovers readiness and attributable evidence, keeping policy UIDs, ownership, revisions and enforcement | `TestLiveKyvernoPermissionRecovery` (`capabilities`), `TestBindingRechecksPermissionFailureWithinBackoff`, `TestRecheckWritesOnlyTheAnnotationWithinTheBackoff` |

### Upgrade and uninstall

| Claim | Evidence |
| --- | --- |
| CRD chart upgrades (same-schema and additive) keep objects, UIDs and finalizers. Uninstall keeps the CRDs and their objects. A same-identity reinstall takes them back. A different release is refused | `TestLiveCRDChartLifecycle` |
| Runtime upgrades roll without dropping below two ready controllers, and a blocked surge keeps serving | `TestLiveHelmAvailability` |
| Uninstalling the runtime chart leaves an operator-supplied TLS Secret, delivered policies and published packages in place, and a reinstall resumes on the same revisions | `TestLiveHelmInstall` |

### Artifact verification

| Claim | Evidence |
| --- | --- |
| The image is signed and attested, and is verified before release | the image publish workflow ([Images](images.md#verify)) |
| Chart archives are frozen (source commit, checksums, CRD content, image digest) before acceptance, and only accepted bytes are published, write-once | `test_chart_manifest.py`, `test_chart_publish.py`, `test_chart_release_inputs.py`; release: the `charts` workflow |
| Each chart subject is signed, with a chart-inputs attestation binding source, image, archive and acceptance. Verification pulls the subject by digest and compares bytes | `test_chart_publish.py` (key pairs); release: keyless verification in the `charts` workflow |
| Release acceptance runs every release-required group (`charts`, `monitoring`, `availability`, `external-providers`) on the frozen archives and the released image digest. A missing, failed, skipped, stale or mismatched record is refused before any registry write | `test_chart_evidence.py`, `test_chart_publish.py`, `test_acceptance.py`; release: `task charts:acceptance` in the `charts` workflow |
| A partial publication resumes from the frozen release assets without re-packaging, and never overwrites an existing chart version | `test_chart_publish.py`; release: `charts` workflow dispatched with the tag ([Chart publication](releases.md#chart-publication)) |
| The release notes' install commands install exactly the verified bytes | `test_documented_install_commands_pull_the_frozen_archives` |

## Supported versions

These are the versions the acceptance suites run against
([`scripts/runtime.env`](../scripts/runtime.env), [`devbox.json`](../devbox.json)).
Other versions are untested, not known to be broken.

| Component | Tested |
| --- | --- |
| Kubernetes | 1.37.0 (kind node). The chart requires ≥ 1.36 for MutatingAdmissionPolicy |
| Kyverno | 1.19.2 (chart 3.9.2), `policies.kyverno.io/v1` ValidatingPolicy and `wgpolicyk8s.io/v1alpha2` reports |
| cert-manager (optional) | v1.21.3 |
| Prometheus Operator (optional) | v0.96.0, rules checked with Prometheus v3.17.0 promtool |
| Helm | 4.3.1 |
| Development tools (`devbox.json`) | Devbox 0.23.0, Go 1.27.3, git 2.56.1, ripgrep 16.0.0, Node.js 26.14.0 (documentation site only) |
| Test OIDC issuer image | nginx 1.31.11-alpine |
| Cosign (signature verification) | v3.1.6 pinned (plain `cosign verify` requires the `sign/v1` predicate). The Devbox binary reports GitVersion v3.1.3 ([known limitations](#known-limitations)) |
| S3 | RustFS 1.0.3, all three versioning modes. AWS S3 and other services are untested ([S3 evidence](integration/s3-evidence.md#tested-compatibility)) |
| OCI registries (bundles) | distribution `registry` 3.1.4 (tag-schema fallback) and zot v2.1.24 (referrers API). Official bundles are published to ghcr.io |

`scripts/runtime.env` also pins Trivy Operator 0.36.1 (chart 0.38.1,
scanner 0.76.1). These pins only reproduce the retained Trivy test fixtures.
They are not a support statement ([Trivy](#trivy-is-not-supported-in-060)).

## Upgrading from 0.5.0

**Before the upgrade (breaking change, #546).** 0.6.0 rejects
`exceptions.eligibility: SelfService` for a check of a registered external
provider. 0.4.0 and 0.5.0 accept the setting, and the binding resolves,
although admission refuses every exception for that check. There is no
warning-only release. Do these steps before the upgrade, if possible:

1. Find the affected profiles with the documented query
   ([find the affected profiles](integration/external-provider-protocol.md#find-the-affected-profiles)).
2. Also examine each profile that pins a bundle with a
   `compatibility.provider` other than `konstapel-kyverno/v1`. The query
   finds only bindings that resolve while the engine API is available.
3. For each affected check, edit the profile in its source, for example
   your GitOps repository. Remove the `exceptions` field of the check. The
   API default is `Forbidden`.
4. Alternatively, set `eligibility: Forbidden` and remove `maxLifetime`.
5. Apply the profile.

The controller never rewrites a profile. A Kyverno check with `SelfService`
is not affected. If you upgrade first, each affected binding reports
`Resolved=False` with `InvalidConfiguration`, and the message names the
checks. Change the profiles as above, and wait for `Resolved=True` on each
binding. The status query in
[find the affected profiles](integration/external-provider-protocol.md#find-the-affected-profiles)
lists the affected bindings after the upgrade.

Upgrade the CRD chart first, then the runtime chart
([Helm charts](charts.md#crd-chart)). Run the runtime upgrade with
`--reset-then-reuse-values`, not `--reuse-values`, which keeps the 0.5.0
image digest ([upgrade command](charts.md#runtime-chart)). The CRD chart keeps nine CRDs and the
storage version `v1alpha1`. Every change is an optional field. No existing
field is removed or narrowed:

- `ComplianceBinding`: `spec.assessment.scan` (with
  `acknowledgedUnconfirmedScan`), `status.assessment.scanReservation` and
  the `ScanReady` condition.
- `AssessmentRun`: `status.scan` (frozen settings, `dispatch`, `operation`,
  `deadlines`, `cancellation`). Once written, it is never removed (CEL).
- `AssessmentProvider`: only the description of the `Scan` capability. It
  makes scans available. Only a binding authorizes one.

The CRDs did not change after `c5cb0e4`. #543, #544, #545 and #546 change no
CRD. The `ProviderReady` condition type (#531) is a Go constant, not a
schema change.

The runtime chart has no new values.

Its controller ClusterRole gains one rule, `get` on `nodes` (#544). Review it if your platform approves RBAC
changes ([Node reads](#new-in-060-the-controller-can-read-nodes-by-name)).
**Manual upgrade probe (2026-12-12).** This is one manual run, not a CI
test. We upgraded a 0.5.0 install on kind to `main` (release-PR head `beb4c8b`,
image built locally) following the steps above. Results:

- CRD changes were additions only. The controller ClusterRole gained only
  `get` on `nodes`.
- The rollout kept at least two ready controllers throughout.
- A `SelfService` binding on a registered check became
  `InvalidConfiguration` and named the check. Enforcement did not change.
  The documented queries found it, the remediation worked, and valid
  bindings published.
- Packages written by 0.5.0 validated and replayed byte-identical.
- A runtime rollback to 0.5.0 worked. 0.5.0 read 0.6.0 packages, including
  the package with the scan member. Rolling forward again worked.
- **Documentation bug found and fixed.** The documented upgrade command used
  `--reuse-values`. With Helm 4.3.1 it keeps the old chart's pinned
  `image.digest`. Helm then reported 0.6.0, but the pods kept the 0.5.0
  image. Use `--reset-then-reuse-values`
  ([upgrade command](charts.md#runtime-chart)).

Not exercised: a mixed registered profile, a run frozen before the upgrade
and completing after it, the Node-read audit, the image digest built by CI,
and the #505 commit.

Behavior changes to expect:

- **SelfService on registered checks is rejected.** After the upgrade, a
  binding with an affected check reports `Resolved=False` with
  `InvalidConfiguration`. New runs do not assess the rejected checks. If
  no check of the binding resolves, a new run ends `Failed` with
  `Scoped=False` (`ProviderUnavailable`), and the provider gets no request.
  Runs frozen before the upgrade keep their frozen checks. Published
  packages and their replay do not change. Engine policies and the other
  checks stay as they are
  ([registered checks](#new-in-060-registered-checks-are-exception-ineligible-breaking)).
- **No scan without a block.** Existing bindings have no scan block after
  the upgrade, so nothing scans until a compliance administrator adds an
  `Enabled` block (`TestScanAuthorizationIsAbsentUnlessSet`). A scan also
  needs `externalProviders.enabled` and a Ready registration that allows
  `Scan`. A registration that already listed `Scan` under 0.5.0 makes scans
  available. It does not authorize one.
- **Scan disposition in packages.** A run of a binding with a scan block
  adds a `scan` member to `summary.json`, also for a Kyverno binding (the
  scan is then `NotPerformed`). A binding without a block writes no member,
  as before.
- **Stricter package reader.** A package with a version 1 provider record
  beside a second capture is refused. 0.5.0 read it as its first capture
  alone. No release writes such a package.
- **Incomplete registration identity refused (security hardening).**
  Storage validation and replay refuse a registered package whose provider
  record has an incomplete or malformed registration identity. They also
  refuse a capture that records another evaluator version than the record.
  0.5.0 accepted both.
  This change does not affect packages that 0.5.0 wrote
  ([registration identity](#new-in-060-registered-packages-need-a-complete-registration-identity)).
- **Node reads.** The controller ServiceAccount can get any Node by name.
  A 0.6.0 controller reads no Node, because no run path uses the container
  inventory yet.
- **The removed flag.** 0.5.0 never had `--experimental-scan-dispatch`, so
  an upgrade from 0.5.0 is not affected. A Deployment that you patched to
  pass the flag on a build of `main` still starts: `=true` or no value logs
  a deprecation warning, and `=false` fails startup. Remove the flag before
  a later release refuses it
  ([the removed scan dispatch flag](charts.md#external-assessment-providers)).
- **Trivy.** Nothing changes. Trivy is not registered, and no binding can
  select Trivy content ([Trivy](#trivy-is-not-supported-in-060)).
- **Dependencies in the image.** Go modules (#506, #511, #514, #522, #526,
  #539, #548, and `k8s.io/utils` in #519 and #528): the AWS SDK for Go v2
  (S3 1.118.1, `config` 1.33.30, `credentials` 1.21.11, smithy-go 1.30.0, #556),
  the Kubernetes libraries 0.37.4, ORAS 2.7.1, gRPC 1.86.0 and
  `golang.org/x` modules. None of them changes documented behavior.
- **Development, test and CI only.** Node.js 26 for the documentation site
  (#450). Devbox and site lock refreshes (#503, #504). Renovate 44.262.1
  (#524) and release-please-action 5.0.1 and 5.0.2 (#512, #530). Test
  images: zot v2.1.24 (#502), `registry` 3.1.4 (#529), nginx 1.31.11
  (#532) and Prometheus 3.17.0 for promtool (#547). The PostgreSQL digest
  of the test Sigstore stack (#507, #508, #538). #505 refreshes the image
  runtime lock: ca-certificates-bundle 20261020-r1 to 20261118-r0.

**Rollback constraints:**

- **Packages to 0.5.0.** 0.6.0 writes no combined package. Kyverno packages
  keep payload 3, which 0.5.0 reads. 0.5.0 does not parse `summary.json`
  (it only records the file's role), so the `scan` member does not change
  how it reads a package. This comes from the v0.5.0 source, not from a
  cross-version test. The manual upgrade probe of 2026-12-12 confirmed that
  0.5.0 validates and replays a 0.6.0 package that has the scan member.
- **Provider record version 3.** No release writes it, so a rollback to
  0.5.0 meets no such package. 0.5.0 refuses one explicitly
  (`provider-record.json: json: unknown field "provider"`). A later release
  that writes version 3 will need 0.6.0 or later to read it.
- **Combined packages from a later release.** A later release writes
  combined packages. A rollback from it is supported to 0.6.0, which reads
  them. 0.5.0 and earlier refuse them explicitly
  ([rollback](assessment-providers.md#rollback)).
- **Scans in use.** A runtime rollback to 0.5.0 while scans are in use is
  not tested. Treat it as unsupported. 0.5.0 has no scan code: it does not
  poll, cancel or record the termination of an operation, so a running
  operation can continue without cancellation. Its status types have no
  scan fields. Before such a rollback, set `mode: Disabled` on each scan
  block, or remove it. This revokes and cancels running scans. Then wait
  until each binding's `status.assessment.scanReservation.termination` is
  recorded
  ([revocation and cancellation](integration/assessment-contract.md#revocation-and-cancellation)).
- **CRD chart.** Do not use `helm rollback` of the CRD release as routine
  recovery. The 0.5.0 schema prunes the scan block from responses, but the
  API server keeps it in etcd until the binding is rewritten, so it can come
  back after a later upgrade
  ([scan disposition](integration/assessment-contract.md#scan-disposition)).
- **SelfService on registered checks.** 0.5.0 accepts the setting again, so
  a binding that 0.6.0 rejected resolves again after a rollback. Admission
  still refuses every exception for that check. A profile that you
  changed (no `exceptions` field, or `Forbidden`) is valid in 0.5.0.
- **Node reads.** The 0.5.0 runtime chart removes the `get` rule on
  `nodes`. 0.5.0 has no container inventory and reads no Node.
- **Registration identity.** 0.5.0 accepts the packages with an incomplete
  registration identity that 0.6.0 refuses. No release writes such a
  package, so a rollback changes nothing for packages that Konstapel wrote.
- **Container inventory.** No production writer persists a container
  inventory of version 1 or 2, so no package, capture or status of 0.6.0
  contains one. A rollback has nothing to read or convert.
- 0.5.0's constraints (payload 3, signing recovery, the CRD chart, exception
  webhooks) still apply. See [upgrading from 0.4.0](#upgrading-from-040).

## Upgrading from 0.4.0

Carried forward from the 0.5.0 page. It describes that release.

No CRD or chart change shipped in 0.5.0 (the charts differ only by version
and image digest), so there was no CRD step beyond the usual order: CRD
chart first, then the runtime chart. No operator action was required. This
upgrade was not probed by hand on a cluster. The automated tests above
cover it.

Behavior changes to expect:

- **New packages are payload 3.** Every run closed after the upgrade writes
  Kyverno capture payload 3. Packages written earlier stay payload 2 and are
  not rewritten.
- **External providers.** Nothing changes unless `externalProviders.enabled`
  is on (and `--external-provider-client-cert-dir` is set). If it is, runs for
  registered reporting-only bindings evaluate through the provider's
  evaluator endpoint, export through C2P, publish, and acknowledge after
  publish. 0.4.0 ended them `Failed` with `EvaluationUnavailable`. A run with
  no capture publishes a Diagnostic package (`CollectionIncomplete`) and a
  zero-subject run publishes `NoTargets`. `EvaluationUnavailable` means
  only an unavailable or incompatible evaluator. Replay of these packages
  reports `Unavailable` without source access.
- **Dependencies.** AWS SDK modules (#424, #435). Nothing else.

**Rollback constraints:**

- **To 0.4.0.** Supported. 0.4.0 reads payload 3 and payload 2. Like 0.5.0,
  it refuses combined packages (provider record version 2).
- **To 0.3.0 or earlier.** Not supported for packages written by 0.5.0 or
  later. They are unreadable there, but rejected explicitly with an
  unsupported-capture error, never silently re-evaluated or dropped
  (`TestVersion030ReadersRefusePayload3`). Packages written before the
  upgrade still read. Roll forward to 0.4.0 or later to read the rest.
- 0.4.0's constraints (signing recovery, the CRD chart, exception webhooks)
  still apply.

## Upgrading from 0.3.0

Carried forward from the 0.4.0 page.

Upgrade the CRD chart first, then the runtime chart
([Helm charts](charts.md#crd-chart)). The CRD chart gains two CRDs
(`AssessmentProvider` and `EvidenceSigningRequest`, nine in all) and new
optional fields (`status.observedSelectionChange` and the run's signing
recovery state). The storage version stays `v1alpha1`, and no existing field
is removed or narrowed. Unlike 0.3.0's, this upgrade has not been probed by
hand on a cluster. Rolling and additive-CRD behavior within one version is
covered by the automated tests above.

Behavior changes to expect:

- **Namespace runs closed before the upgrade.** A namespace run that closed
  under 0.3.0 and is exported after the upgrade fails closed with
  `ExportFailed` when its projection still carries the old `sourceReports`,
  `withheld` or `withheldTotal` counts. Namespace packages no longer record
  them ([namespace projection](assessment-providers.md#namespace-projection)).
- **Requester fields.** Requester policies overwrite the requester field with
  the authenticated user instead of denying a forged value. A client that
  relied on the denial now has its value replaced.
- **Alert semantics.** `konstapel_publication_failed` now includes retained
  `SigningFailed` runs until recovery or expiry. `KonstapelPublicationFailing`
  considers only retrying runs (`konstapel_publication_failed` minus
  `konstapel_publication_retained_signing_failures`). Update any dashboard or
  alert of your own that used the old gauge
  ([metrics](integration/metrics.md), [runbooks](integration/alert-runbooks.md)).
- **Recovery.** Create `EvidenceSigningRequest` objects only after every
  controller and download replica runs 0.4.0. Retained `SigningFailed` runs
  from 0.3.0 then become recoverable until their recorded expiry.
- **Dependencies.** Go modules (#210, #369, after the Renovate fix #418),
  lock-file refreshes (#295, #415), go-licenses built with Go 1.27 (#353),
  the nginx 1.31.10 image tag (#342), ripgrep 16 (#414), Devbox 0.23.0
  (#343), create-github-app-token v3.4.0 (#351), and git 2.56.1 with Cosign
  3.1.6 (#413) are merged. Plain `cosign verify` now requires the `sign/v1`
  predicate (Cosign 3.1.6, sigstore/cosign#5253). The repository's payload
  check stays as defense in depth for older Cosign versions. None of the
  others changes documented behavior.

**Packages.** 0.4.0 wrote packages in the formats 0.3.0 reads. It reads
Kyverno capture payload 3. 0.5.0 is the first release that writes it.
Packages written by 0.3.0 and earlier report re-evaluation `Unavailable`.
Nothing rewrites them.

**Rollback constraints:**

- **To 0.3.0.** Safe for packages written by 0.4.0 (payload 2). Packages
  written by 0.5.0 and later are payload 3, and 0.3.0 refuses them
  explicitly ([upgrading from 0.4.0](#upgrading-from-040)).
- **Signing recovery.** Do not roll back while recovered publications are
  retained: 0.3.0 reads a recovered commit as an unsupported record and
  cannot serve or retire it. Wait until no request is `Pending` or `Running`
  ([recovery rollback](integration/evidence-signing.md#recovery-upgrade-mixed-versions-and-rollback)).
- **CRD chart.** Do not use `helm rollback` of the CRD release as routine
  recovery. The 0.3.0 schema has no `EvidenceSigningRequest` and would prune
  `signingRecovery` and `retention.notAfter` from stored runs.
- **Exception webhooks.** If you enabled them, turn revocation processing off
  before turning the webhooks off.
- 0.3.0's constraints (signing destinations, protected packages, download
  rollout) still apply to 0.2.0.

## Upgrading from 0.2.0

Carried forward from the 0.3.0 page. It describes that release and its
constraints, which later releases keep.

Upgrade the CRD chart first, then the runtime chart
([Helm charts](charts.md#crd-chart)). Every CRD change in 0.3.0 is additive:
the new `EvidenceAttachment` CRD, plus new optional spec and status fields
for signing, coverage, supporting evidence and `ComplianceException.spec.revoked`.
The storage version stays `v1alpha1`, and no existing field is removed or
narrowed.

**Upgrade probe.** The upgrade from the published 0.2.0 charts was run by
hand on a disposable kind cluster, not as an automated test. The 0.3.0
candidate was built from main `ab4d3df`: image
`sha256:c0ea8d948893cd1ec05ec3e50be84d65f8d60a71c5ebae416f78d3576b3b4809`,
with charts packaged by `scripts/charts/package.sh`. The setup was Kyverno
3.9.2, cert-manager TLS, two replicas each, and a Deny binding on the vendored
privileged-containers policy. The release commit changes only version
strings, so the released archives' bytes differ from the tested ones.

The upgrade ran CRD chart first, then runtime chart. Results:
- every existing CRD, profile, binding and destination kept its UID,
  generation and finalizers, with `storedVersions` still `v1alpha1`;
- the binding kept its enforcement epoch and configuration revision;
- the delivered Kyverno policy was not recreated (same UID and resourceVersion);
- both Deployments stayed at two ready replicas;
- no privileged pod was admitted during the rollout (0 of 324 samples);
- the logs showed no decode or conversion errors;
- the controller gained no exception-write grant.

Within one version, the rolling-upgrade and additive-CRD behavior above is
also covered by the automated tests.

On a single small node, Kyverno's reports controller at its chart-default
128Mi memory limit caused API-server pressure during the first attempt.
Size Kyverno for your cluster.

**Retained packages.** 0.3.0 extends the package and record formats rather
than replacing them. Packages it writes add `coverage.json`/`coverage.txt`,
a supporting-evidence context and, on signing destinations, a signed commit.
Unsigned commits keep the shape 0.2.0 writes and reads. Nothing rewrites a
closed run: runs that closed before the upgrade keep their original package
and status.

**Rollback constraints:**

- **Signing destinations.** Once a destination has signed history, do not
  roll the controller back to 0.2.0. The older release reports signed runs as
  conflicts and cannot serve or retire them
  ([mixed versions and rollback](integration/evidence-signing.md#mixed-versions-and-rollback)).
- **Protected packages.** Do not roll the download service back below 0.3.0
  while packages with supporting documents are retained. An older download
  service does not read package protection and would serve those packages to
  anyone with run access ([protected-package readers](charts.md#protected-package-readers)).
- **Download rollout.** A platform run that closes while download replicas
  are mixed permanently lacks supporting documents (`ProtectedReadersUnverified`).
  Its technical evidence is unaffected. Time upgrades accordingly, or re-run
  ([supporting evidence](supporting-evidence.md)).
- **CRD chart.** Do not use `helm rollback` of the CRD release as routine
  recovery. A 0.2.0 schema would prune the new fields from stored objects.
- A runtime rollback to 0.2.0 with neither signing nor documents in use
  is not tested across versions. The CRD changes are additive and unsigned
  records keep 0.2.0's shape, but treat it as an unsupported recovery path
  and keep the 0.3.0 CRDs.

## Known limitations

- **External providers are Partial and off by default.** Runs collect,
  evaluate, publish and acknowledge only when `externalProviders.enabled` is
  set and the controller has `--external-provider-client-cert-dir`. The
  reference provider and its scan worker are test/demo artifacts, not
  supported providers. No Trivy, Prowler or other provider is supported.
  This is not complete provider support.
- **Registered checks accept no workload exceptions.** `SelfService` on a
  registered check is `InvalidConfiguration`, and admission refuses
  exceptions that name one. Risk acceptance for reporting checks needs its
  own contract, which does not exist.
- **Trivy is not supported.** It is not registered and not selectable.
  Registration is blocked upstream: the pinned Trivy Operator gives no
  verifiable link from a report to its scan and that scan's configuration
  ([Trivy](#trivy-is-not-supported-in-060)).
- **Node visibility.** The controller ServiceAccount can get any Node by
  name in every installation. RBAC cannot narrow this grant. No 0.6.0 run
  path reads a Node.
- **Scans are Partial.** Only a binding's `Enabled` block authorizes a
  scan. Scans cover namespaces and workloads in the binding's targets only.
  Namespace selection never implies a cloud account or region, and AWS or
  other cloud scope is not supported. The block takes no provider
  parameters. The change's final validation (task 6.4) is done and the
  change is archived.
- **Narrower scans leave expectations missing.** A scan narrower than its
  run (a selector narrower than the binding's targets, or a `checks` list)
  counts only for its authorized expectations. The other expectations stay
  missing, and the run is incomplete with `ScanScopeNarrower`. This stays so
  until a release writes combined packages
  (add-narrow-scan-combined-evidence group 3). For complete evidence, use
  the selector `{}` and no `checks` list, or a separate binding.
- **Combined packages are read, not written.** 0.6.0 reads provider record
  version 2 and writes none. 0.5.0 and earlier refuse it explicitly. The
  cross-release check of a writing release (task 4.1 of that change) is
  open.
- **A scan does not complete across a leader change.** Controller staging
  is per pod. A run in its scan phase on a lost leader ends `Failed` with
  `CaptureLost`. The operation at the provider has its own lifecycle: the
  new leader cancels it, and the binding starts no new scan until the
  termination is known.
- **An unconfirmed termination blocks the binding.** When the provider
  does not confirm that a scan stopped, later scans of the binding are
  `NotPerformed` (`PreviousScanUnterminated`) until a compliance
  administrator acknowledges the exact run and operation. A deadline that
  passes does not release the block. Make sure at the provider that the
  operation stopped before you acknowledge it.
- **Revocation is asynchronous.** It cannot undo source access or scanning
  that the provider did before it stopped.
- **Scan timing.** `minInterval` (default `24h`) is measured between
  reservations for every trigger. With `interval` and `minInterval` both
  `24h`, a scheduled run can wait, or not scan, within its eligibility
  window. Choose a `minInterval` below `interval` to avoid that
  ([freeze and dispatch](integration/assessment-contract.md#freeze-and-dispatch)).
- **Payload 3 packages need 0.4.0 or later.** See
  [upgrading from 0.4.0](#upgrading-from-040).
- **Linux hardening 0.2.0 is not released.** The vendored bundle still has
  the Kyverno first-failure gap below. The split revision is verified and
  its change is archived (#437), but publication needs separate
  authorization from the dispatch-only bundle workflow.
- **Native exceptions are disabled.** The exception webhooks and revocation
  processing are opt-in, but native Kyverno `PolicyException` grants wait for
  an upstream Kyverno release that enforces expiry during cached evaluation
  and supports namespace-UID matching
  ([policy exceptions](integration/policy-exceptions.md)). As a result:
  - coverage never reports accepted risk;
  - preview never analyzes exception consequences;
  - the hardening bundle has no exception workflow;
  - HA has no native-grant failover case.
- **Signing recovery is bounded.** It works only until the run's recorded
  expiry, never extends retention or renews evidence freshness, and
  emits no Kubernetes Events (observe it through status and the recovery
  gauge). Key Secrets only.
- **Kyverno 1.19.2 is the only supported engine.** The readiness recheck and
  the RBAC grant are verified against it. Other versions are untested.
- **Preview limits.** The preview analyzes configuration, content and
  applied state. Exception consequences are `analysis: not-available`.
  Evidence context is informational. Exception consequences and acceptance
  renewal are not acceptance-tested, because that integration does not exist
  yet. Revocation observation through admission-recorded state is
  unit-tested only.
- **Evidence is configuration, not runtime.** Checks evaluate requested pod
  settings. They do not observe effective UIDs, capabilities or seccomp
  filtering.
- **Kyverno first-failure gap.** When one validation of a multi-validation
  check fails, Kyverno does not report the others. Those checks are recorded
  as missing and the run is `Incomplete`.
- **Partial NIST coverage.** Mappings describe partial, configuration-level
  evidence for NIST SP 800-53 Rev. 5 Moderate controls. No result claims
  full control satisfaction.
- **S3 backends.** Only RustFS 1.0.3 is tested. Archives are capped at
  512 MiB, and conditional create (`If-None-Match: *`) is required.
- **Staging is per pod.** Captures not yet staged in S3 are lost with their
  pod and reported as `CaptureLost`.
- **Failover measurements are not service levels.** Only two replicas, the
  listed failure cases and short windows are covered
  ([availability](integration/availability.md#failover-under-traffic)). The
  three-node `availability` and `failover` groups starve on a shared small host. CI and the
  release workflow are the gate.
- **Upgrade probed once by hand.** The 0.5.0 to 0.6.0 upgrade was run once
  by hand on kind ([upgrading from 0.5.0](#upgrading-from-050)). It is not
  a CI test, and the cases listed there as not exercised are untested.
- **Cosign version mismatch in Devbox.** `devbox.json` pins `cosign@3.1.6`,
  but the Devbox binary reports GitVersion v3.1.3. Verification still
  passes, because the repository's payload check does not depend on the
  version.
- **Changelog wording.** The 0.6.0 changelog lists #469 as "dispatch gated
  off". #510 removes that gate before the release, so 0.6.0 has no gate.
  The changelog also lists Trivy entries as features (#523, #525, #527,
  #531, #534, #536, #544). Apart from the Node `get` rule of #544, they add
  code that has no effect in production.
  Trivy is not supported in 0.6.0. "Unreleased" in #536 means that the
  bundle is not published. The changelog lists #545 as a feature, but no
  reporting contract is supported for release.
  The 0.4.0 changelog entry for the signing recovery gauge (#374) says
  "gauge and events", but no Kubernetes Events are emitted. This page is
  correct.
- **CI hygiene, not product limits.** Intermittent HTTP 618 download
  failures in live acceptance and `TestConcurrentCapacity` have caused CI
  reruns. They are test-infrastructure flakes, not behavior of the release.

## Publication-time gates

These checks can only pass during the real publication, after the
release-please PR is merged. 0.6.0 must not be announced until each one has
succeeded:

1. Image publication waits for full main-branch acceptance of the tagged
   commit, then signs and attests the image and verifies its evidence.
2. The `charts` workflow freezes both archives and the image digest, attaches
   them to the GitHub Release, and runs release acceptance (`charts`,
   `monitoring`, `availability`, `external-providers`) on exactly those inputs.
3. Each chart subject gets keyless Cosign signing under the `charts` /
   `release-please` workflow identity, its chart-inputs attestation and
   GitHub provenance, and remote verification by digest with byte comparison,
   now requiring the signature payload. Cosign 3.1.6 requires it in plain
   `cosign verify`. Our payload check remains for older versions.
4. The release notes list the image digest and both chart subjects, and their
   install commands pull the frozen archives.

Until the automation App is configured, release-please PR runs are held at
approval required. The dispatched `test` run then reports the required `checks`
and `acceptance` checks on the PR head
([Releases](releases.md#bot-pull-requests)); a maintainer can still approve the
held runs ([Releases](releases.md#automation-app)).

If any step fails, the workflow stops before reporting the charts released.
Resume it with the tag, as described in [Releases](releases.md). The
write-once and resume logic is covered by the tests above, and it has run in
production. v0.1.0's chart signing failed after both charts were pushed
(release-please run 42606999424). Its `charts` retry (run 42641526296)
reused the frozen inputs, kept the existing subjects, and only then signed,
verified and recorded them.

0.6.0's gates have not run: they run only after release-please PR #472 is
merged. The 0.5.0 gates passed in release-please run 47295436452 (jobs
`publish-release`, `publish-charts` freeze, acceptance and publish, and
`release-notes`).
