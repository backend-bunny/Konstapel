# v0.5.0 readiness

This page covers release 0.5.0: what it ships, the test behind each claim, and
what it leaves out. It is meant to be read on its own; you don't need the
OpenSpec task history to interpret it.

Each claim names the test that backs it. "Release" means the check runs in
the release workflow itself, against the frozen release artifacts
([Releases](releases.md)). Every other test is part of the required `checks`
and `acceptance` gates on every pull request and main push. Live tests run in
the acceptance group named in brackets ([`scripts/acceptance-groups.json`](../scripts/acceptance-groups.json)).
A test named without a group runs cluster-free in `checks`.

Each feature falls into one of three states:

- **Supported** features are implemented, documented and covered by the named
  tests.
- **Partial** features ship with the explicit limits listed beside them.
- **Disabled** features have code or API present, but it is off and can't be
  turned on through the chart, or turning it on does nothing a user can use yet.

For the previous checklist, see the
[v0.4.0 tag's copy](https://github.com/backend-bunny/Konstapel/blob/v0.4.0/docs/release-readiness.md);
the one before it is the
[v0.3.0 tag's copy](https://github.com/backend-bunny/Konstapel/blob/v0.3.0/docs/release-readiness.md);
the checklist before that, written for 0.1.0 and still current at 0.2.0, is
the [v0.2.0 tag's copy](https://github.com/backend-bunny/Konstapel/blob/v0.2.0/docs/release-readiness.md).
Every claim from them that still applies is carried forward below.

## After 0.5.0: unreleased changes on main

> **Not part of 0.5.0.** This section records changes on `main` after the
> 0.5.0 release, for the next release's readiness review. No release has
> them yet. Everything else on this page describes 0.5.0 and stays correct
> for it. The next release's readiness page replaces this section.

- **Scan dispatch has no controller gate**
  (add-external-assessment-providers task 4.3.a, owner decision
  2026-12-08). A binding's `spec.assessment.scan` alone authorizes a scan.
  A binding without the block, or with `mode: Disabled`, never scans. The
  scan API and dispatch arrived on `main` after 0.5.0. 0.5.0 has neither
  ([scan authorization](integration/assessment-contract.md#scan-authorization)).
- **Upgrade note: the removed `--experimental-scan-dispatch` flag.** Only
  builds of `main` had the flag, and no chart passed it. The next release
  accepts it, ignores it and logs a deprecation warning. It refuses
  `--experimental-scan-dispatch=false` at startup. A later release refuses
  the flag as unknown
  ([the removed scan dispatch flag](charts.md#external-assessment-providers)).
- **Limits that stay.** The example provider is a test/demo provider. A scan
  narrower than its run leaves expectations missing (`ScanScopeNarrower`)
  until add-narrow-scan-combined-evidence is complete. No Prowler or cloud
  provider exists. The final validation of the change (task 6.4) is still
  open. Thus the next readiness review must classify scans.

## What ships

| Artifact | Reference | Contents |
| --- | --- | --- |
| Controller image | `ghcr.io/backend-bunny/konstapel@sha256:…` (digest in the release notes) | `konstapel controller`, `konstapel download-server`, `konstapel evidence` and `konstapel preview`, the C2P provider and vendored content; signed, with SPDX SBOMs, source/notice attestations and build provenance ([Images](images.md)) |
| CRD chart | `oci://ghcr.io/backend-bunny/charts/konstapel-crds@sha256:…` | the nine `compliance.erenius.io/v1alpha1` CRDs (unchanged from 0.4.0), kept on uninstall |
| Runtime chart | `oci://ghcr.io/backend-bunny/charts/konstapel@sha256:…` | controller and download server (two replicas each), RBAC, admission policies, TLS (cert-manager or operator Secret), optional metrics, ServiceMonitor and PrometheusRule, and opt-in exception webhooks and external provider client; defaults to the released image digest |

Both charts carry version `0.5.0`, the same as `VERSION` and the image. Each
chart subject is signed, with a chart-inputs attestation and GitHub
provenance. The digests exist only after publication; until then this page
describes a candidate.

Not in these artifacts: the reference provider chart and image
(`examples/external-provider/reporting`, a test/demo artifact that no
Konstapel chart refers to), and policy bundles. Bundles are released
separately from a dispatch-only workflow
([Release a bundle](policy-bundles.md#release-a-bundle)). The vendored
bundle ships in the image; `konstapel-linux-hardening` 0.2.0 exists as a
definition in the repository but is not published, and 0.5.0 does not publish it.

## Feature status

| Feature | State | Default | Limits and guide |
| --- | --- | --- | --- |
| Profiles, bindings, namespace targeting, Kyverno Audit/Deny delivery | Supported | on | [Targeting API](integration/targeting-api.md) |
| Kyverno readiness diagnostics and bounded readiness recheck | Supported | on | Kyverno 1.19.2 (chart 3.9.2) is the only supported engine. The recheck writes one annotation on policies Konstapel owns ([readiness](integration/targeting-api.md#readiness-diagnostics)) |
| Operator-applied Kyverno RBAC example | Supported | applied by the Kyverno administrator | Konstapel never installs or checks Kyverno RBAC ([Kyverno permissions](integration/kyverno-rbac.md)) |
| Continuous and on-demand assessments, OSCAL through C2P | Supported | on | Evidence is requested configuration, not runtime state ([limitations](#known-limitations)) |
| Namespace packages: per-result attribution, sanitized diagnostics | Supported | on | Namespace runs closed before the upgrade and exported after fail closed ([upgrading](#upgrading-from-030)) |
| S3 publication, authorized downloads, retention | Supported | on (download service) | RustFS 1.0.3 is the only tested backend ([S3 evidence](integration/s3-evidence.md)) |
| Evidence signing (Cosign key, `EvidenceDestination.spec.signing`) | Supported | off per destination | Key Secrets only; `kms` and `keyless` are rejected ([evidence signing](integration/evidence-signing.md)) |
| Administrator signing recovery (`EvidenceSigningRequest`) | Supported | on; roles bound by you | Platform administrators only; bounded by the run's recorded expiry; emits no Kubernetes Events ([signing recovery](integration/evidence-signing.md#signing-recovery)) |
| Supporting-evidence attachments (`EvidenceAttachment`, `konstapel evidence`) | Supported, with limits | API on; uploads need the download service | Platform-registered only; no application-team attachments. Packages carry documents only while every download replica runs this release ([supporting evidence](supporting-evidence.md)) |
| Prometheus metrics, ServiceMonitor, PrometheusRule | Supported | off (`metrics.enabled`) | Authenticated TLS endpoint ([metrics](integration/metrics.md), [alert runbooks](integration/alert-runbooks.md)) |
| Control coverage (`coverage.json`/`coverage.txt`, status summaries) | Partial | on | Accepted risk is never reported, because no exception projection exists yet. Coverage describes partial, configuration-level evidence ([control coverage](control-coverage.md)) |
| Controller high availability (two replicas, Lease, per-replica serving) | Supported | on | Tested with two replicas and short failure windows, not sustained load ([availability](integration/availability.md)) |
| Verified OCI policy bundles | Supported | off (`bundles.sourcesConfigMap`) | [Policy bundles](policy-bundles.md) |
| Policy-change preview (`konstapel preview`) | Partial | client command | Read-only, using the caller's kubeconfig. It does not analyze exception consequences: a change that could affect an observed exception makes the report incomplete (exit 1) ([policy preview](policy-preview.md)) |
| Assessment provider contract (registry, conformance, shared C2P conversion, replay) | Supported for the Kyverno provider; internal | on | Selection validates provider contracts: the targeting resolver judges registered contracts on every binding resolution (reporting-only bindings report `EngineReady=ReportingOnly`). Installed providers are in-tree only; external ones are not usable by runs ([assessment providers](assessment-providers.md), [requirements](../openspec/specs/assessment-providers/spec.md)) |
| Frozen evaluation inputs (Kyverno capture payload 3) | Supported, with limits | on: new runs write payload 3 | Packages need 0.4.0 or later to read; 0.3.0 refuses them explicitly. Earlier packages report re-evaluation `Unavailable` ([compatibility](assessment-providers.md#compatibility-retention-and-rollback), [upgrading](#upgrading-from-040)) |
| External assessment providers: protocol v1 rev 2, providerkit mutual TLS, `AssessmentProvider` API, selection, chart client, run collection, evaluation and publication | Partial | off (`externalProviders.enabled`; no `--external-provider-client-cert-dir`) | With the client enabled, a run whose binding resolves to a registered reporting-only contract collects from the provider (3.1), transfers its result durably (3.2), is evaluated by the provider's separate evaluator endpoint, exported through C2P and published, and only then acknowledged (3.3). **Not supported: scans (group 4, blocked on a scan-configuration design awaiting owner approval), the remaining docs (3.4), 5.3 and group 6.** Not complete provider support; no Trivy or other provider ([protocol](integration/external-provider-protocol.md), [chart](charts.md#external-assessment-providers)) |
| Reference external provider chart and image, signing fixtures | Supported as a test/demo artifact only; follows collection, transfer and evaluation | not installed by any Konstapel chart | An authoring recipe, not a supported provider ([reference chart](integration/external-provider-chart.md)) |
| Self-service exceptions: `ComplianceException` admission webhooks | Partial | off (`exceptions.webhooks.enabled`) | Opt-in. While on, every exception create and update fails closed unless a ready replica admits it ([charts](charts.md#exception-admission-webhooks)) |
| Exception revocation processing (revocation records, finalizer release) | Partial | off (`exceptions.revocationProcessing.enabled`) | Needs the webhooks; the render refuses it alone ([charts](charts.md#exception-revocation-processing)) |
| Native Kyverno exception grants (`PolicyException`) | Disabled | off; the chart can't enable them | Waiting for an upstream Kyverno release ([policy exceptions](integration/policy-exceptions.md)) |
| Linux hardening bundle (vendored, 0.1.0 content) | Supported for admission and background assessment | profile-selected | Unchanged in 0.5.0. Exception-dependent cases are not available ([Linux hardening](integration/linux-hardening.md)) |
| Linux hardening 0.2.0 (single-validation OCI revision) | Disabled: not released | not published | Definition version `0.2.0`; content digest `sha256:9a56a6b48708b7308057681550cda23d15b3ea600e11bae0c592be310c9082f0` is pinned by the release rehearsal. Migration, live outcome matrix, C2P export, rehearsal and exception compatibility are verified; exception re-acceptance (2.2, #430) is now verified, but the change's final validation and archive (4.1, #437) are not merged and publication needs separate authorization, so it stays unreleased. Bundles publish separately from the dispatch-only `bundle-release` workflow ([Linux hardening](integration/linux-hardening.md#independently-reported-revision-oci-020)) |
| Scan dispatch and Trivy vulnerability assessment | Not in 0.5.0 (4.1 blocked on a design decision) | | [proposal](../openspec/changes/add-trivy-vulnerability-assessment/proposal.md) |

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
| The Linux hardening bundle assesses pre-existing workloads; explicit Windows workloads are not applicable rather than passing | `TestLiveHardeningBackground`, `TestWindowsWorkloadIsOutOfScopeNotPassing` |
| Packages are published write-once to S3 with receipts, retention and expiry | `TestLiveDestinationPins`, `TestLiveRetentionLifecycle` (`storage`), `TestPublisherRoundTrip` |
| Downloads are authorized per request (TokenReview and SubjectAccessReview) and served by any replica, with no leader needed | `TestLiveEvidenceDownload`, `TestLiveHelmInstall` (follower downloads, revocation, credential rotation, namespace-UID isolation) |

### Carried forward from 0.3.0

| Claim | Evidence |
| --- | --- |
| **Signing.** A destination with `signing.mode: Required` signs every package with its ECDSA P-256 Cosign key and never publishes unsigned. A signing failure keeps the evidence and ends the run `SigningFailed` | `TestLiveDestinationSigning`, `TestLiveSignedPublicationWorkflow` (`storage`), `publication_signing_test.go`, `publication_signing_lifecycle_test.go` |
| **Signing.** Signatures verify offline with the pinned Cosign (`cosign verify-blob`), and a signature is served beside its archive only after the pair verifies | `TestCosignInteroperability`, `TestDocumentedVersionsArePinned`; `TestLiveSignedEvidenceDownload` (`storage`) |
| **Signing.** A leader lost mid-signature recovers the same run and publication identity | `TestLiveHelmDurableRecovery` (`availability`, release) |
| **Attachments.** Platform registrants register documents against binding catalogs and baselines, upload and download them through the download service, and see them withdrawn and cleaned up only after retention | `TestLiveEvidenceAttachmentAPI` (`admission`); `TestLiveAttachmentStorage`, `TestLiveAttachmentTransfer`, `TestLiveAttachmentLifecycle` (`storage`); `TestLiveHelmSupportingEvidence` (`charts`) |
| **Attachments.** Packages carry the documents valid at closure, and protected packages are served only to callers with the document-read grant | `TestLiveSupportingEvidencePackages` (`storage`), `TestLiveSupportingEvidenceAcceptance` (`assessments`), `TestLiveSupportingEvidenceRecovery` (`recovery`) |
| **Metrics.** The metrics endpoint authenticates (TokenReview and SAR) and serves only to `metrics.readers`; a cut-off leader serves no metrics | `TestLiveObservability`, `TestLiveLeaderObservability` (`admission`), `TestLiveHelmMetrics` (`charts`) |
| **Metrics.** The ServiceMonitor and PrometheusRule work against a real Prometheus Operator, and every alert has a runbook | `TestLiveHelmMonitoring` (`monitoring`, release), promtool rule tests, `TestOwningGuidesDocumentSignals` |
| **Coverage.** Every package carries `coverage.json` and `coverage.txt`, listing every baseline control with its authored checks and attributed technical evidence. Run, request and binding status carry a bounded summary, and a tampered coverage file fails package validation | `internal/coverage` tests, `TestRunPackageCarriesCoverage`, `TestValidatePackageRejectsTamperedCoverage`, `TestLiveIntegratedAssessments` |
| **High availability.** Every replica serves admission and readiness on its own, independent of leadership | `TestServingRunnablesNeedNoLeadership`, `TestInformerSyncGatesReadiness`, `TestWebhookReadinessFollowsTLS`; `TestLiveReplicaAdmission`, `TestLiveHelmAvailability` |
| **Bundles.** Content is resolved by bundle name and digest, so an unavailable reference affects only its own consumers | bundle resolution unit tests; `TestLiveBundlesOfficial`, `TestLiveBundlesOrganization` (`bundles`), `TestLiveHelmBundles` (`charts`) |
| **Preview.** `konstapel preview` sends only GET requests under the caller's kubeconfig, with no watch, dry-run, impersonation or access-review probe, and reads only the Secrets that bundle sources reference | `TestReadOnlyTransportRefusesBeforeSending`, `TestReadOnlyTransportAllowsOnlyReferencedSecretGets`, `TestRESTConfigUsesOnlyKubeconfig`; `TestLivePolicyPreviewObservation` (`admission`, wire-recorded as the documented get/list-only reader), `TestLivePolicyPreviewPrivateBundle`, `TestLivePolicyPreviewCLI` (`bundles`: the built binary under a reader ServiceAccount token, every request recorded through a proxy, and resourceVersions of profiles, bindings, exceptions, engine policies and controller-namespace ConfigMaps/Secrets unchanged after each of 18 invocations) |
| **Preview.** Inaccessible inputs, persistent drift during observation, untrusted or unavailable content, and a change that could affect an observed exception make the report incomplete (exit 1). Evidence gaps are informational and never change the exit status | `TestObserveIncompleteWhenDriftPersists`, `TestObserveRequiredInputsFailClosed`, `TestObserveRecapturesOnRevocationChange`, `TestBundleContentRejectsUntrustedAndUnavailableContent`, `TestEvidenceGapsAreInformational`, `TestPreviewExitMatrix`, `TestPreviewProcessBoundary`; live through the binary in `TestLivePolicyPreviewCLI` (selector, mode, shared-profile pin and removal impacts exit 0, or 2 with `--fail-on-impact`; a denied snapshot read, denied bundle Secrets, persistent drift, a rotated publisher key and an exception in a changed namespace exit 1; stale applied policies and missing or unattributable evidence stay informational) |
| **Exceptions.** The controller refuses revocation processing without the webhooks and stops when it can't verify them; with processing off, nobody can release the revocation finalizer. No chart configuration grants any subject native `PolicyException` access | `TestRevocationProcessingDisabled`, `TestRevocationProcessingNeedsTheWebhooks`, `TestRevocationProcessingWaitsForAdmissionProtection`, `TestVerifyProtection`, `TestRuntimeChartCannotActivateNativeExceptions`; `TestLiveRevocationHistory` (`assessments`, exception harness) |

### New in 0.4.0: signing recovery

| Claim | Evidence |
| --- | --- |
| **Recovery API.** `EvidenceSigningRequest` (cluster-scoped, `esreq`) has an immutable spec, validated phases and reasons, and write-once run recovery state. Requests are created only through the two shipped roles (`konstapel-evidence-signing-recoverer`, `-recovery-reader`), which you bind and which grant nothing else | `TestEvidenceSigningRequestCreateValidation`, `TestEvidenceSigningRequestSpecIsImmutable`, `TestEvidenceSigningRequestStatusTransitions`, `TestSigningRecoveryRolesGrantOnlyRequests`, `TestSigningRecoveryAuthorityMatrix`, `TestRuntimeChartSigningRecovery`; `TestLiveEvidenceSigningRequestAPI`, `TestLiveSigningRecoveryCredentials` (`admission`, denials by real credentials) |
| **Outcomes.** A retained `SigningFailed` run is signed with its own key and committed once, verifiable offline. Every failure outcome (`RunNotFound`, `NotRecoverable`, `Expired`, `Orphaned`, `EvidenceLost`, `KeyConfirmationRequired`, `KeyMismatch`, `SigningFailed`, `Conflict`) changes nothing on the run. The guide's table matches the API vocabulary | `TestLiveSigningRecoveryWorkflow` (`storage`, offline verification), `TestRecoveryVocabularyMatchesTheAPI`, `TestEvidenceSigningRequestReasonVocabulary`, `TestSigningRecoveryGuideOutcomesMatchTheAPI`, `TestSigningRecoveryEvidenceLost`, `TestSigningRecoveryPinnedKeyMismatch`, `TestSigningRecoveryConflict`, `TestSigningRecoveryOrphaned` |
| **Concurrency and faults.** One request holds a run's claim, including across a leader change. Injected storage and controller faults never double-commit or sign with another key | `TestLiveSigningRecoveryClaim`, `TestLiveSigningRecoveryFaults` (`recovery`), `TestSigningRecoveryClaimOneHolder`, `TestSigningRecoveryClaimSurvivesLeaderChange`, `TestSigningRecoveryConcurrentRequestsConverge`, `TestSigningRecoveryLostCommitAdopts` |
| **Expiry.** Recovery never extends retention: a recovered commit keeps the run's recorded expiry, and a commit at or after it is never served | `TestSigningRecoveryExpired`, `TestRecoveredCommitKeepsRecordedExpiry`, `TestSigningRecoveryCommitClock` |
| **Network boundary.** A recovery reaches only the S3 fixture and stores one key-based Sigstore bundle with no certificate, log entry or timestamp, even with ambient Sigstore and GitHub tokens set | `TestSigningRecoveryNetworkBoundary` (cluster-free) |
| **Observability.** `konstapel_evidence_signing_recovery_requests` reports requests by phase and reason. Retained `SigningFailed` runs count in `konstapel_publication_failed` (and `konstapel_publication_retained_signing_failures`) until recovery or expiry, and `KonstapelPublicationFailing` fires only for retrying runs. Recovery emits **no Kubernetes Events**, an owner decision about the controller's Event recorder and permissions | `TestRecoveryRequestGauge`, `TestSigningRecoveryObservability`, `TestRetainedSigningFailureCleanupBacklog`, promtool rule tests, `TestOwningGuidesDocumentSignals` |
| **Requester attribution.** Requester policies overwrite `requestedBy` with the authenticated user instead of denying a forged value | `TestRequesterPoliciesRecordTheAuthenticatedUser`, `TestLiveRequesterAttribution` (`admission`) |

### New in 0.4.0: Kyverno readiness

| Claim | Evidence |
| --- | --- |
| **Diagnostics.** A binding names the missing engine permission, verbs and policy, with bounded, deduplicated, sanitized engine text. Detail changes don't restart readiness | `TestBindingExposesMissingEnginePermission`, `TestPendingMessageSanitizesHostileEngineText`, `TestPendingMessageWorstCaseFits`, `TestPendingMessageManyPoliciesIsBoundedAndDeterministic`, `TestKyvernoReadinessPinsReadyRule`, `TestEngineConditionIgnoresReadinessDetails` |
| **Recheck.** Kyverno 1.19 doesn't recompute readiness after a grant. The controller asks again by writing only the `compliance.erenius.io/readiness-recheck` annotation on owned policies with a permission failure, on a bounded backoff | `TestRecheckBackoffIsBounded`, `TestRecheckWritesOnlyTheAnnotationWithinTheBackoff`, `TestRecheckNeverWritesPoliciesItShouldNot`, `TestRecheckConfirmsTheSnapshotBeforeWriting`, `TestBindingRechecksPermissionFailureWithinBackoff`; `TestLiveKyvernoPermissionRecovery` (`capabilities`) |
| **RBAC example.** The documented least-privilege grant matches the verified permission matrix for the delivered policies, and no Konstapel chart carries a Kyverno grant | `TestKyvernoRBACExampleMatchesMatrix`, `TestPermissionMatrixCoversDeliveredPolicies`, `TestPermissionMatrixGrantsAreKyvernoOwned` |
| **Installed migration.** The installed image's package still validates offline and keeps the version 2 capture that earlier releases read | `TestLiveHelmInstall` (`charts`) |

### New in 0.4.0: assessment provider contract

| Claim | Evidence |
| --- | --- |
| **Registry and conformance.** The production registry holds only Kyverno. A conformance harness with versioned fixtures checks it and catches regressions | `TestProductionRegistryIsKyvernoOnly`, `TestKyvernoConformance`, `TestKyvernoConformanceCatchesRegressions`, `TestDefaultSelectionMatchesTheResolver` |
| **Shared C2P and replay.** Continuous export and the C2P plugin share one conversion of a frozen snapshot, and a package alone replays after cache eviction | `TestConversionPathImportsNoClusterOrRegistryClient`, `TestOCIRunReplaysFromPackageAfterEviction`, `TestReplayNeedsOnlyThePackage` |
| **Namespace projection.** A namespace view is split per result. Results that can't be attributed appear in no view, and diagnostics carry fixed text, so no sibling namespace's data leaks | `TestMixedNamespaceReportSplitsPerResult`, `TestAmbiguousResultsAppearInNoNamespaceView`, `TestSerializedProjectionHasNoSiblingCounts`, `TestNamespaceDiagnosticIsSanitized`, `TestStorageRefusesUnsanitizedNamespaceDiagnostics`, `TestNamespaceProjectionErrorPathsDoNotLeak` |
| **Observed selection change.** A selection change seen after freeze is recorded once on the run (`status.observedSelectionChange`) and never changes frozen content. Absence doesn't prove nothing changed | `TestObservedSelectionChangeIsRecordedOnce`, `TestObservedSelectionChangeIsWrittenOnce`, `TestSelectionChangeRevertedBetweenObservationsIsNotClaimed`, `TestOCIRunObservedSelectionChangeKeepsFrozenDescriptor` |
| **Selection-time contract validation.** Registered provider contracts are judged at selection, not in the bundle-verification revision. Registrations never re-verify bundles, `AssessmentProvider` changes requeue only the bindings whose content names that provider, a reporting-only binding reports `EngineReady=ReportingOnly` and follows its registration, and unknown contracts are rejected. Registered-provider profile parameters are rejected, not dropped. Toggling the extension forces one re-acceptance ([requirements](../openspec/specs/assessment-providers/spec.md)) | `TestRegisteredContractsAreJudgedDuringSelection`, `TestCompatibilityRevisionUnchangedWithoutRegisteredProviders`, `TestRegistrationChangesDoNotReverifyBundles`, `TestRegisteredReportingBindingFollowsItsRegistration`, `TestBindingsForProviderMapsOnlyItsContent`, `TestProviderSelectionChangedPredicate`, `TestSelectionRejectsUnknownContracts`, `TestReportingBindingsResolveThroughSelection` |
| **Reporting-only check content.** Shared payload content for reporting-only checks validates, is closed over its checksums, and is rejected when malformed (test-only provider) | `TestReportingCheckContentValidates`, `TestReportingCheckContentRejections`, `TestReportingCheckContentClosure`, `TestReportingContentThroughTheStack`, `TestReportingConformance` |
| **Payload 3 is read, not written.** Readers validate and re-evaluate a payload 3 package from its frozen inputs. The installed descriptor writes payload 2, and the writer is gated until a release with readers has shipped. Earlier captures and packages report re-evaluation `Unavailable` | `TestCaptureV3ReevaluatesFromItsFrozenInputs`, `TestPayload3IsReadOnlyByItsReaders`, `TestRunWritesPayload2UntilTheWriterIsEnabled`, `TestExportWritesPayload3OnlyWithInputs`, `TestEarlierPackagesReevaluationUnavailable`, `TestEarlierCapturesReevaluationUnavailable`, `TestEarlierReadersRefuseRegisteredCaptures` |

### New in 0.4.0: external assessment providers (Partial)

These claims cover transport, registration and the client. None of them makes an assessment run use an external provider.

| Claim | Evidence |
| --- | --- |
| **Protocol and mutual TLS.** Protocol v1 revision 2 (inventory, capture identity, bounded collection) runs over TLS 1.3 mutual TLS. Neither side sends data to an unauthorized or plaintext peer, and rotated material is used without a restart | `TestProtocolReference`, `TestCollectBounds`, `TestRegisteredCaptureIdentity`, `TestMutualTLSServesAuthorizedPeers`, `TestProviderRequiresTLS13`, `TestClientSendsNothingToPlaintextOrLegacyServers`, `TestRotatedCertificateIsServedWithoutRestart` |
| **Evaluator endpoint.** A registration can name a separate evaluator endpoint with its own identity. Each endpoint serves only its own operations, and a bad evaluator fails the probe | `TestFrozenEvaluatorEndpoint`, `TestEachEndpointCarriesOnlyItsOperations`, `TestProbeFailsOnTheEvaluatorEndpoint`, `TestEvaluatorServesEvaluateOnly` |
| **Registration API.** `AssessmentProvider` is platform-registered only, carries no URL or credential, and its roles grant only registrations | `TestAssessmentProviderAuthorityMatrix`, `TestAssessmentProviderRolesGrantOnlyRegistrations`, `TestAssessmentProviderCarriesNoURLsOrCredentials`, `TestNamespaceRolesCannotRegisterProviders`; `TestLiveAssessmentProviderAPI` (`admission`) |
| **Selection and probing.** Only healthy, unambiguous registrations are selected, and built-in names are never contacted. Selection is off without `--external-provider-client-cert-dir`, and unknown contracts then resolve to `UnknownProvider` | `TestAssessmentProviderProbeSelectsHealthyRegistrations`, `TestAssessmentProviderAmbiguousRegistrations`, `TestAssessmentProviderNeverContactsBuiltInNames`, `TestExternalProvidersAreOffByDefault`, `TestCatalogWithoutExternalProvidersIsTheInstalledRegistry` |
| **Chart.** With `externalProviders.enabled` false the render has no client. Enabled, it adds exactly the flag, mount and Secret volume. No provider, registration or role binding is installed | `TestRuntimeChartExternalProvidersOffByDefault`, `TestRuntimeChartExternalProvidersEnabled`, `TestRuntimeChartAssessmentProviderRegistration` |
| **Reference provider.** The example chart has separate worker and evaluator identities and refuses unsafe values. Nothing Konstapel ships refers to it. Its image, SBOM, provenance and signature are produced and verified against disposable local registries only | `TestReferenceProviderChartLints`, `TestReferenceProviderChartPermissions`, `TestReferenceProviderChartPeerNames`, `TestReferenceProviderChartRefusesUnsafeValues`, `TestChartsRegisterNoReferenceProvider`, `TestReferenceProviderIsNotInstalled`, `TestImagePayloadCarriesNoTestOnlyProvider`; `TestLiveReferenceProviderChart` (`providers`, with the signing fixtures) |

### New in 0.4.0: exceptions, hardening and supply chain

| Claim | Evidence |
| --- | --- |
| **Exception webhooks are opt-in.** By default no webhook Service or configuration is rendered. Enabled, the chart serves the two acceptance webhooks with `failurePolicy: Fail` and adds no controller permission. Revocation processing needs them and stays gated | `TestRuntimeChartExceptionWebhooksOffByDefault`, `TestRuntimeChartExceptionWebhooks`, `TestRuntimeChartExceptionRevocationGated`, `TestRevocationDisabledSendsNoExceptionWrite`; `TestLiveHelmExceptionWebhooks` (`charts`) |
| **Hardening is split but not released.** The vendored bundle's content and digest are byte-unchanged. The 0.2.0 OCI revision maps each old check to its new ones and round-trips through the bundle stack | `TestHardeningRevisionLeavesVendoredContentUnchanged`, `TestHardeningReleasedContentIsUnchanged`, `TestHardeningIdentityMappingIsDocumented`, `TestHardeningBundleRoundTrip`, `TestLinuxHardeningRevisionExample`, `TestSplitRevisionCoverage` |
| **Cosign verification needs the signature payload.** An attestation alone is not accepted as a signature, and verification requires the subject digest, for images, charts and bundles (the Go bundle verifier was already strict) | `test_image_signature_payload.py`, `test_chart_publish.py`; `TestSignatureRequiresTheCosignSignStatement`, `TestAttestationOnlyIsNotASignature`, `TestKeylessAttestationIsNotASignature`; release: image publish and `charts` workflows |

### New in 0.5.0: Kyverno capture payload 3 writer

| Claim | Evidence |
| --- | --- |
| **Writer.** The installed Kyverno descriptor writes payload 3 (`capture.write` is 3) and a run freezes its evaluation inputs at closure. A closure staged without inputs is not completed from current state | `TestRunWritesPayload3WithFrozenInputs`, `TestClosureWithoutInputsIsNotCompletedFromCurrentState`, `TestExportWritesPayload3OnlyWithInputs`; `TestLiveHelmInstall` (`charts`) asserts the installed controller writes payload 3 with frozen inputs |
| **0.4.0 reads it.** Payload 3 is validated and re-evaluated from its frozen inputs; payload 2 packages read unchanged | `TestCaptureV3ReevaluatesFromItsFrozenInputs`, `TestPayload3IsReadOnlyByItsReaders` (it is read through the provider readers); 0.4.0 shipped these readers |
| **0.3.0 refuses it, explicitly.** A reader with the 0.3.0 read list (1, 2) rejects payload 3 with `ErrUnsupportedCapture` ("not 3"), never re-evaluates it with other inputs | `TestVersion030ReadersRefusePayload3`, `TestEarlierReadersRefuseEvaluationInputs`, `TestEarlierReadersRefuseRegisteredCaptures` |
| **Earlier packages.** Packages written before the upgrade are never rewritten and report re-evaluation `Unavailable` | `TestEarlierPackagesReevaluationUnavailable`, `TestEarlierCapturesReevaluationUnavailable` |
| **Rollback matrix.** The [rollback section](assessment-providers.md#rollback) states the same: 0.4.0 is a supported rollback target, 0.3.0 and earlier fail explicitly on new packages. This page's [rollback list](#upgrading-from-040) agrees with it | `TestVersion030ReadersRefusePayload3` (the doc's own cited test) |

### New in 0.5.0: split hardening verification (bundle 0.2.0 stays unreleased)

| Claim | Evidence |
| --- | --- |
| **Staged migration (#422).** A profile moves from the 0.1.0 pin to the 0.2.0 pin through a second binding; an abandoned migration and an in-place pin edit are covered | `TestHardeningStagedMigration`, `TestHardeningMigrationAbandonedBeforeCutover`, `TestHardeningPinEditInPlace`; `TestLiveBundlesHardeningMigration` (`bundles`) |
| **Live outcome matrix (#425).** The seven split policies deliver and report each validation independently under real Kyverno admission and background scan | `TestLiveBundlesHardeningSplitMatrix` (`bundles`) |
| **C2P export (#426).** Mixed and incomplete outcomes from a frozen 0.2.0 member export through C2P | `TestExportSplitHardeningMixedOutcomes`, `TestExportSplitHardeningIncompleteEvidence` |
| **Release rehearsal (#429).** The `bundle-release` steps for 0.1.0 and then 0.2.0 run against a disposable registry with a per-run key; nothing is published. The release must report content digest `sha256:9a56a6b48708b7308057681550cda23d15b3ea600e11bae0c592be310c9082f0` | `TestReleaseRehearsalLinuxHardening` (`cmd/bundlerelease`) |
| **Docs reconcile (#427).** Original hardening tasks are mapped to the versioned policy families | documentation only; no test |
| **Exception compatibility (2.2, #430).** Eligibility of the split checks matches the original, and acceptances do not transfer across renamed check IDs: there is no implicit inheritance, and the documented warnings apply (owner decision 2026-12-03). `Forbidden` precedence holds, and the staged restriction order (0.2.0 restrictions before any permissive 0.2.0 binding, old restrictions retired last) is covered, including removal too early | `TestSplitHardeningEligibilityMatchesTheOriginal`, `TestSplitHardeningAcceptancesDoNotTransfer`, `TestSplitHardeningForbiddenPrecedence`, `TestSplitHardeningStagedRestrictionOrder`, `TestSplitHardeningRestrictionRemovedTooEarly`, `TestSplitChecksKeepTheirExceptionHooks`, `TestSplitExceptionSuites` |
| **Not released.** Final validation and archive of the change (4.1, #437) are open, and bundle publication needs separate authorization. 0.2.0 stays Disabled and unreleased | none |

### New in 0.5.0: external providers evaluate and publish (Partial)

| Claim | Evidence |
| --- | --- |
| **Run collection (3.1).** A run whose binding resolves to a registered reporting-only contract freezes the selected registration and an inventory from targeting, then collects remotely and read-only. Missing subjects and provider failures make the run incomplete, never a pass | `TestExternalRunCollectsAgainstTheFrozenInventory`, `TestExternalRunCompletenessAndMissingSubjects`, `TestExternalRunFailuresAreIncomplete` |
| **Off by default.** Without `externalProviders.enabled`, such a run takes the built-in path, no provider is contacted, and built-in bindings are unchanged with it on | `TestExternalCollectionIsOffByDefault` |
| **Durable transfer and acknowledgement (3.2).** The result streams in resumable, checksummed chunks, survives a host restart, expires, and the provider releases staging only after the host acknowledges a captured result. Staging lost is `CaptureLost` | `TestTransferResumesAnInterruptedStream`, `TestTransferResumesAfterHostRestart`, `TestTransferChecksumMismatch`, `TestTransferResultExpiry`, `TestAcknowledgeReleasesOnlyACapturedResult`, `TestExternalRunResumesItsTransferAcrossRestart`, `TestExternalRunWithoutItsStagingIsCaptureLost`, `TestStagingReleasesOnAcknowledgementAndExpiresOtherwise` |
| **Evaluate, publish, acknowledge (3.3).** A clean capture is evaluated by the frozen registration's evaluator endpoint, packaged with its provider record and stored evaluation, exported through C2P, published as an Assessment of the frozen selected content, and only then acknowledged. The provider's limitation is kept as the missing expectation's reason | `TestExternalRunEvaluatesPublishesAndAcknowledges`, `TestExternalRunExportsOnlyTheSelectedContent`, `TestAssessAndProject` |
| **Namespace runs.** An external namespace run packages its own namespace | `TestExternalNamespaceRunPackagesItsNamespace` |
| **No capture.** A run without a capture completes, publishes a Diagnostic package with reason `CollectionIncomplete`, evidence `Incomplete`, nothing evaluated or acknowledged | `TestExternalNamespaceRunWithoutACaptureIsADiagnostic`; `TestLiveReferenceProviderChart` (`providers`) |
| **No subjects.** A zero-subject run publishes an Assessment whose evidence is `NoTargets`, as built-in runs do; the provider is not contacted | `TestExternalRunWithoutSubjectsIsNoTargets` |
| **Replay.** Without source access, replay reports `Unavailable` unless an operator evaluator recomputes equivalently; an incompatible evaluator is refused without a call and a changed stored evaluation is refused | `TestExternalPackageReplaysWithoutSourceAccess`; `TestLiveReferenceProviderChart` (`providers`) |
| **Never widened.** Evaluation never widens the collection; a result with withheld items is packaged as the host's projection, evaluated, and not acknowledged | `TestExternalEvaluationNeverWidensTheCollection` |
| **Evaluator unavailable.** `EvaluationUnavailable` is now only for an unavailable, disallowed or incompatible evaluator: the run ends `Failed`, nothing is published or acknowledged | `TestExternalRunUnavailableEvaluatorFailsExplicitly`; `TestLiveReferenceProviderChart` (`providers`, mixed-scope payload) |
| **Installed acceptance (6.2.1).** The Helm-installed controller image, with the documented OCI bundle and external provider values, collects, evaluates, exports, publishes and acknowledges through the Helm-installed reference chart from a signed OCI reporting bundle; the installed download server authorizes the package; controller leader loss, a replaced worker, the evaluator gone and the worker gone end as a completed run or an explicit failure or Diagnostic, never a pass. OCI-delivered reporting content keeps its provider contract on every read (before the fix, every read after the first lost it, so the binding no longer resolved) | `TestLiveHelmExternalProviders` (`external-providers`, release-required), `TestReportingContentThroughTheStack` |

### Recovery

| Claim | Evidence |
| --- | --- |
| Leader pod loss and node loss: another replica leads within about 20 s and reconciles | `TestLiveHelmAvailability` |
| Under admission and download traffic, graceful follower or leader replacement, an abrupt leader kill, leader API loss and node loss never admit a privileged pod, never serve a wrong package, and keep the engine policies' UIDs. A revoked download operator is refused by every replica at once | `TestLiveHelmFailoverTraffic` (`availability`; [measurements](integration/availability.md#failover-under-traffic)) |
| A bundle registry outage or trust rotation during a handover delivers from verified caches only, keeps the applied policies, and otherwise reports `ContentUnavailable` | `TestLiveHelmBundles` (`charts`) |
| Kyverno keeps enforcing, and downloads keep serving, while no controller runs | `TestLiveHelmAvailability`, `TestLiveHelmInstall` |
| A run staged in S3 is committed by another replica after the Lease holder's pod is removed, with the same run and publication identity and the exact staged bytes; nothing is committed twice | `TestLiveHelmDurableRecovery` (`availability`), `TestLiveLeaderHandoverRecovery`, `TestLiveLeaderHandoverLoss` |
| A capture lost before durable staging is reported as `CaptureLost`, never published; an S3 outage alone never causes it | `TestLiveHelmAvailability`, `TestLiveHelmDurableRecovery`, `TestLiveLeaderHandoverLoss` |
| Installed before Kyverno, both charts become ready, report the missing engine and establish no evidence; Kyverno installed later is used without a restart | `TestLiveHelmLateKyverno` (`charts`) |
| Kyverno API or permission loss is reported and recovers without a restart; unavailable policy reports never establish compliance | `TestLiveEngineCapabilityRecovery` (`capabilities`), `TestUnavailableReportsCannotEstablishCompliance`, `TestAssessmentCapabilityGate`, `TestDeliveryCapabilityReasons` |
| A Kyverno installation without the ephemeral-container grant is reported at the binding with the missing verbs and policy; after the documented grant, the same controller recovers readiness and attributable evidence, keeping policy UIDs, ownership, revisions and enforcement | `TestLiveKyvernoPermissionRecovery` (`capabilities`), `TestBindingRechecksPermissionFailureWithinBackoff`, `TestRecheckWritesOnlyTheAnnotationWithinTheBackoff` |

### Upgrade and uninstall

| Claim | Evidence |
| --- | --- |
| CRD chart upgrades (same-schema and additive) keep objects, UIDs and finalizers; uninstall keeps the CRDs and their objects; a same-identity reinstall takes them back; a different release is refused | `TestLiveCRDChartLifecycle` |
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
| Prometheus Operator (optional) | v0.95.2, rules checked with Prometheus v3.16.0 promtool |
| Helm | 4.3.1 |
| Development tools (`devbox.json`) | Devbox 0.23.0, Go 1.27.3, git 2.56.1, ripgrep 16.0.0 |
| Test OIDC issuer image | nginx 1.31.10-alpine |
| Cosign (signature verification) | v3.1.6 (plain `cosign verify` requires the `sign/v1` predicate) |
| S3 | RustFS 1.0.3, all three versioning modes. AWS S3 and other services are untested ([S3 evidence](integration/s3-evidence.md#tested-compatibility)) |
| OCI registries (bundles) | distribution `registry` 3.1.2 (tag-schema fallback) and zot v2.1.23 (referrers API); official bundles are published to ghcr.io |

## After 0.5.0: combined package readers

This section is for the next release. It changes nothing in 0.5.0.

The next release reads combined packages: provider record version 2,
with the scan result in `capture.json` and existing evidence in
`existing-capture.json`
([add-narrow-scan-combined-evidence](../openspec/changes/add-narrow-scan-combined-evidence/proposal.md)).
It writes none, and its narrower scans keep the `ScanScopeNarrower`
limitation. A later release writes combined packages.

- **Rollback.** Combined packages need a release with these readers. 0.5.0
  and earlier refuse them explicitly, because their record reader reads
  version 1 only. They never read one as the scan result alone.
- **Stricter single-source packages.** A version 1 record beside a second
  capture is now refused. 0.5.0 read such a package as its first capture
  alone. No release writes one.
- **Tests.** `TestCombinedReplayFixture`,
  `TestCombinedPackageMutationsAreRefused`, `TestCombinedNamespacePackage`,
  `TestRegisteredPackageReadersAndASecondSource` and the `TestCombinedRecord*`
  tests in `internal/provider/external`.

## Upgrading from 0.4.0

No CRD or chart change ships in 0.5.0 (the charts differ only by version and
image digest), so there is no CRD step beyond the usual order: CRD chart
first, then the runtime chart. No operator action is required. This upgrade
has not been probed by hand on a cluster; the automated tests above cover it.

Behavior changes to expect:

- **New packages are payload 3.** Every run closed after the upgrade writes
  Kyverno capture payload 3. Packages written earlier stay payload 2 and are
  not rewritten.
- **External providers.** Nothing changes unless `externalProviders.enabled`
  is on (and `--external-provider-client-cert-dir` is set). If it is, runs for
  registered reporting-only bindings now evaluate through the provider's
  evaluator endpoint, export through C2P, publish, and acknowledge after
  publish; 0.4.0 ended them `Failed` with `EvaluationUnavailable`. A run with
  no capture publishes a Diagnostic package (`CollectionIncomplete`) and a
  zero-subject run publishes `NoTargets`. `EvaluationUnavailable` now means
  only an unavailable or incompatible evaluator. Replay of these packages
  reports `Unavailable` without source access.
- **Dependencies.** AWS SDK modules (#424, #435). Nothing else.

**Rollback constraints:**

- **To 0.4.0.** Supported. 0.4.0 reads payload 3 and payload 2.
- **To 0.3.0 or earlier.** Not supported for packages written by 0.5.0. They
  are unreadable there, but rejected explicitly with an unsupported-capture
  error, never silently re-evaluated or dropped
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
hand on a cluster; rolling and additive-CRD behavior within one version is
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
  predicate (Cosign 3.1.6, sigstore/cosign#5253); the repository's payload
  check stays as defense in depth for older Cosign versions. None of the
  others changes documented behavior.

**Packages.** 0.4.0 wrote packages in the formats 0.3.0 reads. It reads
Kyverno capture payload 3; 0.5.0 is the first release that writes it. Packages written by 0.3.0 and earlier
report re-evaluation `Unavailable`; nothing rewrites them.

**Rollback constraints:**

- **To 0.3.0.** Safe for packages written by 0.4.0 (payload 2). Packages written by 0.5.0 are payload 3 and 0.3.0 refuses them explicitly ([upgrading from 0.4.0](#upgrading-from-040)).
- **Signing recovery.** Don't roll back while recovered publications are
  retained: 0.3.0 reads a recovered commit as an unsupported record and can't
  serve or retire it. Wait until no request is `Pending` or `Running`
  ([recovery rollback](integration/evidence-signing.md#recovery-upgrade-mixed-versions-and-rollback)).
- **CRD chart.** Don't use `helm rollback` of the CRD release as routine
  recovery. The 0.3.0 schema has no `EvidenceSigningRequest` and would prune
  `signingRecovery` and `retention.notAfter` from stored runs.
- **Exception webhooks.** If you enabled them, turn revocation processing off
  before turning the webhooks off.
- 0.3.0's constraints (signing destinations, protected packages, download
  rollout) still apply to 0.2.0.

## Upgrading from 0.2.0

Carried forward from the 0.3.0 page. It describes that release and its constraints, which 0.4.0 keeps.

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

- **Signing destinations.** Once a destination has signed history, don't
  roll the controller back to 0.2.0. The older release reports signed runs as
  conflicts and can't serve or retire them
  ([mixed versions and rollback](integration/evidence-signing.md#mixed-versions-and-rollback)).
- **Protected packages.** Don't roll the download service back below 0.3.0
  while packages with supporting documents are retained. An older download
  service doesn't read package protection and would serve those packages to
  anyone with run access ([protected-package readers](charts.md#protected-package-readers)).
- **Download rollout.** A platform run that closes while download replicas
  are mixed permanently lacks supporting documents (`ProtectedReadersUnverified`).
  Its technical evidence is unaffected. Time upgrades accordingly, or re-run
  ([supporting evidence](supporting-evidence.md)).
- **CRD chart.** Don't use `helm rollback` of the CRD release as routine
  recovery. A 0.2.0 schema would prune the new fields from stored objects.
- A runtime rollback to 0.2.0 with neither signing nor documents in use
  isn't tested across versions. The CRD changes are additive and unsigned
  records keep 0.2.0's shape, but treat it as an unsupported recovery path
  and keep the 0.3.0 CRDs.

## Known limitations

- **External providers are Partial and off by default.** Runs evaluate,
  publish and acknowledge only when `externalProviders.enabled` is set and
  the controller has `--external-provider-client-cert-dir`. Scans (group 4,
  blocked on a scan-configuration design awaiting owner approval, draft #432),
  the remaining docs (3.4), 5.3 and group 6 (apart from the installed
  reporting acceptance, 6.2.1) are not in this release. The
  reference provider is a demo artifact. No Trivy or other provider is
  supported. This is not complete provider support.
- **Payload 3 packages need 0.4.0 or later.** See
  [upgrading from 0.4.0](#upgrading-from-040).
- **Linux hardening 0.2.0 is not released.** The vendored bundle still has
  the Kyverno first-failure gap below. The live Kyverno matrix, migration, C2P export and rehearsal pass, but
  exception compatibility (2.2) is verified, but the change's final validation (4.1, #437) is open, and publication needs separate authorization
  from the dispatch-only bundle workflow.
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
  renewal are not acceptance-tested, because that integration doesn't exist
  yet. Revocation observation through admission-recorded state is
  unit-tested only.
- **Evidence is configuration, not runtime.** Checks evaluate requested pod
  settings. They don't observe effective UIDs, capabilities or seccomp
  filtering.
- **Kyverno first-failure gap.** When one validation of a multi-validation
  check fails, Kyverno doesn't report the others. Those checks are recorded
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
  three-node `availability` group starves on a shared small host. CI and the
  release workflow are the gate.
- **Dependency updates.** None is deferred: the Renovate updates listed under
  [upgrading](#upgrading-from-030) are merged, pinned in `devbox.json` and
  the lock, and exercised by the gates above.
- **Upgrade not hand-probed.** The 0.4.0 to 0.5.0 upgrade has not been run by
  hand on a cluster; only the automated tests cover it.
- **Changelog wording.** The 0.4.0 changelog entry for the signing recovery
  gauge (#374) says "gauge and events", but no Kubernetes Events are
  emitted. This page is correct.
- **CI hygiene, not product limits.** Intermittent HTTP 618 download
  failures in live acceptance and `TestConcurrentCapacity` have caused CI
  reruns. They are test-infrastructure flakes, not behavior of the release.

## Publication-time gates

These checks can only pass during the real publication, after the
release-please PR is merged. 0.5.0 must not be announced until each one has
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
   `cosign verify`; our payload check remains for older versions.
4. The release notes list the image digest and both chart subjects, and their
   install commands pull the frozen archives.

Until the automation App is configured, release-please PR runs are held at
approval required, so a maintainer must approve them before the PR's checks
start ([Releases](releases.md#automation-app)).

If any step fails, the workflow stops before reporting the charts released.
Resume it with the tag, as described in [Releases](releases.md). The
write-once and resume logic is covered by the tests above, and it has run in
production. v0.1.0's chart signing failed after both charts were pushed
(release-please run 42606999424). Its `charts` retry (run 42641526296)
reused the frozen inputs, kept the existing subjects, and only then signed,
verified and recorded them.

0.5.0's gates have not run: they run only after release-please PR #428 is
merged. The 0.4.0 gates passed in release-please run 46474970986
(`add-helm-oci-distribution` 5.4 and 6.3 record the evidence).
