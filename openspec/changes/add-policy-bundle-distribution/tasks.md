# Tasks

Groups 1-4 can start from the merged prototype and targeting API contract.
Group 5 integrates after the targeting resolver/manager lands. Group 6 can build
on groups 1-3 independently of that manager. Group 7 requires the named owning
changes; prepare fixtures earlier without replacing their implementations.
All work follows the ownership boundaries in [design.md](design.md).

## 1. Bundle schema, content contract and packaging

- [x] 1.1 Add the versioned bundle descriptor schema and OCI layout documentation; verify valid official/organization fixtures and rejection of unsupported formats, duplicate identities/keys, unexpected layers, and name/inventory mismatches.
  <!-- agent: tier=standard risk=medium reason="Bounded implementation or validation against explicit criteria" -->
- [x] 1.2 Generalize content validation around the existing OSCAL/C2P conventions; test local reference closure, parameter validation, Moderate mappings and mixed declared OSCAL versions with external content access disabled, preserving the prototype regression suite.
  <!-- agent: tier=deep risk=medium reason="Cross-owner content resolution and bounded registry access" -->
- [x] 1.3 Publish the resolved-content handle and verification-receipt contract, including cache leases and separate source/rendered/OCI digests; verify serialization fixtures and compatibility with the existing targeting contribution fields without changing its revision algorithm.
  <!-- agent: tier=deep risk=medium reason="Cross-owner content resolution and bounded registry access" -->
- [x] 1.4 Implement deterministic archive and OCI-manifest construction from a bundle definition; verify repeated builds from identical source/tool inputs produce identical digests, with no circular descriptor checksum or runtime dependency downloads.
  <!-- agent: tier=standard risk=medium reason="Bounded implementation or validation against explicit criteria" -->
- [x] 1.5 Package the existing privileged-container policy with its source, tests, licenses, provenance and NIST content; verify checksums, fixtures and the existing bounded AC-6 mapping against the unpacked release payload.
  <!-- agent: tier=standard risk=medium reason="Bounded implementation or validation against explicit criteria" -->
- [x] 1.6 Add the documented `bundles:package` workflow and integrate format/content checks into existing checks; verify the documented Devbox commands and confirm Taskfile exposes no individual signing, checksum or summary helper tasks.
  <!-- agent: tier=standard risk=low reason="Document or check an established contract" -->

## 2. Central source configuration and registry transport

- [x] 2.1 Define and document the versioned name-to-source configuration and its credential/CA/publisher references; test duplicate or missing sources, invalid repositories, invalid trust rules and payload-name mismatches while preserving the profile name/digest schema.
  <!-- agent: tier=standard risk=medium reason="Bounded implementation or validation against explicit criteria" -->
- [x] 2.2 Add pinned ORAS Go dependencies and a bounded digest/referrer retrieval adapter; test exact-subject selection, moved tags, unexpected descriptors, missing proofs, timeout/cancellation, referrer limits and concurrent request deduplication.
  <!-- agent: tier=deep risk=medium reason="Cross-owner content resolution and bounded registry access" -->
- [x] 2.3 Implement namespace-local dockerconfigjson Secret credentials and custom CA handling; test rotation/token invalidation, missing configured Secrets, malformed credentials, helper rejection and prevention of credential disclosure or forwarding to unrelated origins.
  <!-- agent: tier=deep risk=high reason="Content trust, isolation, cache races, and release integrity" -->
- [x] 2.4 Add a disposable authenticated TLS OCI registry fixture supporting the chosen referrer layout; verify real anonymous/authenticated subject and proof retrieval, authentication failure, custom-CA trust and task-owned teardown with recorded versions.
  <!-- agent: tier=standard risk=medium reason="Bounded implementation or validation against explicit criteria" -->
- [x] 2.5 Document private registry setup, least-privilege Secret access and registry compatibility requirements; verify the setup against the fixture and state explicitly that Konstapel does not inherit node pull credentials.
  <!-- agent: tier=standard risk=low reason="Document or check an established contract" -->
- [x] 2.6 Add an explicit per-source HTTPS token-realm allowlist (`tokenRealms`) for token services on another origin; validate it at configuration load and in the adapter, and test allowed and denied realms, redirects of token and registry requests, malformed and multiple challenges, scope tampering, failures without anonymous fallback, credential confinement on recorded requests, and the Docker Hub/GitLab.com challenges observed without credentials.
  <!-- agent: tier=deep risk=high reason="Credential forwarding and registry authorization boundary" -->

## 3. Signature and provenance verification

- [x] 3.1 Add pinned Cosign/Sigstore Go verification dependencies and public-key rules; verify valid signatures and rejection of unsigned content, wrong keys, tampering, wrong subjects and bundle-provided trust settings using independently signed fixtures.
  <!-- agent: tier=deep risk=high reason="Content trust, isolation, cache races, and release integrity" -->
- [x] 3.2 Implement keyless verification with exact issuer/identity, trusted roots and signing-time evidence; test wrong identities/issuers, invalid or missing proofs, root changes and expired leaf certificates with valid versus invalid authenticated signing times.
  <!-- agent: tier=deep risk=high reason="Content trust, isolation, cache races, and release integrity" -->
- [x] 3.3 Verify required SLSA provenance against the OCI subject and configured publisher/builder/source constraints; test wrong digests, mixed unauthorized signer rules, missing attestations, source-revision/version/material mismatches and correct organization-key provenance.
  <!-- agent: tier=deep risk=high reason="Content trust, isolation, cache races, and release integrity" -->
- [x] 3.4 Persist bounded verification receipts and the material needed for rechecking under current trust; test reconstruction without accepting a receipt as its own authority and validate that credentials are excluded from the serialized result.
  <!-- agent: tier=deep risk=high reason="Content trust, isolation, cache races, and release integrity" -->
- [x] 3.5 Document both signing methods, official trust-root maintenance and publisher rotation; verify pinned Cosign CLI output is accepted by the Go verifier for both methods using isolated test roots/keys and no disabled verification checks.
  <!-- agent: tier=standard risk=medium reason="Bounded implementation or validation against explicit criteria" -->

## 4. Safe materialization and bounded caching

- [x] 4.1 Implement isolated extraction and file-inventory checks; test traversal, symlinks/hardlinks, special files, duplicate normalized paths, truncated blobs and decompression limits, proving existing verified entries and unrelated files stay unchanged.
  <!-- agent: tier=deep risk=high reason="Content trust, isolation, cache races, and release integrity" -->
- [x] 4.2 Implement atomic digest-cache promotion, capacity reservation and configurable limits; test concurrent staging, disk exhaustion, interruption and recovery within the documented payload/proof/cache defaults.
  <!-- agent: tier=deep risk=high reason="Content trust, isolation, cache races, and release integrity" -->
- [x] 4.3 Separate cached bytes from source/trust/compatibility acceptance revisions; test reuse during registry outages, invalidation after trust/key/source changes and rejection of a result invalidated concurrently with its verification.
  <!-- agent: tier=deep risk=high reason="Content trust, isolation, cache races, and release integrity" -->
- [x] 4.4 Implement leases for desired/applied content and active assessments, plus eviction of unreferenced entries; test exhausted capacity with active pins, lease release, corrupted reuse and safe restoration from persistent cache.
  <!-- agent: tier=deep risk=high reason="Content trust, isolation, cache races, and release integrity" -->
- [x] 4.5 Document cache lifetime and outage behavior; verify process restart and Pod/cache-loss cases distinguish usable proofs, missing content and stale applied policies without claiming default durable storage.
  <!-- agent: tier=standard risk=low reason="Document or check an established contract" -->

## 5. Targeting and provider integration

- [x] 5.1 After the targeting resolver/manager merges, connect central ConfigMap and referenced Secret/CA watches to affected profiles with appropriate namespace-local RBAC; test atomic invalid configuration, deletion, rotation, requeue and observed-generation status.
  <!-- agent: tier=deep risk=medium reason="Cross-owner content resolution and bounded registry access" -->
- [x] 5.2 Connect resolved bundle content to the existing provider and contribution resolver; test unknown policies/parameters, provider allowlisting, unsupported workload scope/APIs, engine recovery and preservation of profile/binding governance without installing fixture resources.
  <!-- agent: tier=deep risk=high reason="Content trust, isolation, cache races, and release integrity" -->
- [x] 5.3 Integrate bundle failures with detailed profile conditions and the existing ContentUnavailable boundary; test initial failure, failed update, trust revocation and recovery while preserving applied ownership and prohibiting new use of rejected content.
  <!-- agent: tier=deep risk=high reason="Content trust, isolation, cache races, and release integrity" -->
- [x] 5.4 Verify profile digest upgrades and rollbacks through the existing replacement-readiness and revision contracts; test that semantic changes advance revisions while mirrors/credential rotation do not, and that an earlier exception cannot authorize a new revision when exception integration is available.
  <!-- agent: tier=deep risk=high reason="Content trust, isolation, cache races, and release integrity" -->
  Evidence: #241 (aa5ee62) and #PRNUM. `internal/bundle/stack/upgrade_test.go` runs the real verifier, Watcher, resolver, cache and Router under the real profile and binding reconcilers with three bundles signed at test time: `TestOCIProfileDigestUpgradeAndRollback` (a semantic digest upgrade advances the revision, the old policy enforces until the new one is engine-ready; the rollback is a fresh revision with the original rules and no orphans), `TestOCISourceChangesKeepRevisions` (mirror move, credential add/rotate/replace and, added here, a publisher key rotation re-signing the same digest keep the revision, engine policies and the admission eligibility an acceptance would freeze, warm and cold cache), `TestOCIPublisherRotation`, and, added here, `TestOCIDigestChangesNeedAFreshExceptionAcceptance` (exception admission's `ClusterResolver` over the same Router: an untrusted upgrade resolves Forbidden; the upgrade and the rollback each resolve only a revision no earlier acceptance names). Deliberate breaks caught: `EnforcementRevision` ignoring the profile generation (rollback reuses the accepted revision) and unresolved admission eligibility made SelfService; #241 lists seven more. Exception clause: not yet applicable. No code path grants native exceptions (`TestRuntimeChartCannotActivateNativeExceptions`; `PolicyException` appears only in capability discovery), so no acceptance can authorize any revision today; the grant-side test belongs to add-self-service-policy-exceptions 4.1/4.3 (compare accepted contributions by `Contribution.Revision`) and live coverage to 8.2. No live run: digest upgrade/rollback on a cluster with exceptions and evidence is 8.2.
- [x] 5.5 Update targeting/provider documentation with configured official and organization sources; run the documented Audit example and retain existing local CLI/capture regression results without rewriting historical hashes.
  <!-- agent: tier=standard risk=low reason="Document or check an established contract" -->
- [x] 5.6 Audit the controller ServiceAccount's effective Secret/ConfigMap access across every Role and ClusterRole the chart and `config/rbac` bind to it; remove grants no implemented feature uses (the unused ConfigMap `list`), keep and document the by-any-name `get` that CR-named S3 credentials, CA trust, legacy configuration, snapshots and inventories need, and state what the bundle Role adds; assert the exact rendered union and allowed/denied requests against a real API server.
  <!-- agent: tier=deep risk=high reason="Authorization boundary shared by every controller feature" -->
- [x] 5.7 Make the bundle name and digest the resolution identity of the targeting resolver, exception admission resolution and expected-evidence content lookup (previously keyed by digest alone, so a profile pinning a digest under an unresolvable name made every profile with that digest unresolved); keep acceptance scoped to each name's source rule, trust and compatibility revisions and share only cached bytes by digest; prove with unit regressions (targeting, exceptions, router memo, resolver acceptance) that an unavailable reference affects only its consumers and a verified name never satisfies another, and with the live replica admission test using the same digest under an unconfigured name.
  <!-- agent: tier=deep risk=high reason="Content trust scope and exception eligibility across resolution consumers" -->

## 6. Independent release publication

- [x] 6.1 Add bundle-specific versions, Git release-tag validation and a dedicated dispatch workflow using reviewed main-ancestor commits; test invalid names/versions/source commits and demonstrate that it requires no application or chart release.
  <!-- agent: tier=deep risk=high reason="Content trust, isolation, cache races, and release integrity" -->
- [x] 6.2 Freeze tested archives/manifests and implement serialized write-once publication with recoverable inputs; use registry failure injection to verify missing-upload recovery, conflicting version refusal and completion of missing proofs without replacing original bytes.
  <!-- agent: tier=deep risk=high reason="Content trust, isolation, cache races, and release integrity" -->
- [x] 6.3 Sign and attest the exact remote OCI digest through GitHub OIDC; validate provenance identifies actual content source, bundle inputs and tests separately from dispatch/workflow revision, and verify the resulting subject through the consumer's trust contract.
  <!-- agent: tier=deep risk=high reason="Content trust, isolation, cache races, and release integrity" -->
- [x] 6.4 Add bundle release notes and CI summaries with version, digest, compatibility, policies, licenses and verification instructions; test rendering/idempotent updates and ensure publication is not reported complete while required remote verification is missing.
  <!-- agent: tier=standard risk=medium reason="Bounded implementation or validation against explicit criteria" -->
- [x] 6.5 Document organization publication and mirroring with the same format and verifier; test copying a subject plus referrers to the private fixture registry, preserving its digest and original provenance, and rejection when required evidence is omitted.
  <!-- agent: tier=standard risk=medium reason="Bounded implementation or validation against explicit criteria" -->
- [x] 6.6 Add the shared release fixture runner for reporting-only content (owner decision 2026-12-11; design Decision 8): keep the Kyverno fixtures unchanged, route other contracts only through an explicitly supported pinned evaluator over declarative fixtures bound to the frozen layer, and record the evaluator identity, version and fixture results. Validate with the test-only reporting provider covering passing, failing and incomplete evidence plus attribution and provenance cases. Prove that unsupported or unpinned contracts, missing or partial fixtures, incompatible inputs, mismatches, skipped fixtures, a fallback evaluator and a test-only evaluator in a real release are refused, and that existing release-integrity checks are unchanged. This task does not support a production reporting contract or release Trivy's bundle.
  <!-- agent: tier=deep risk=high reason="Release integrity: what a frozen record proves about tested content" -->
  Evidence: #545 (8bf6315). `internal/bundle/reportfixture` (data-only `reporting-fixture.json`, exact `name/vN` evaluator lookup, no fallback, deterministic double run, Coverage requires pass/fail/incomplete per check plus Complete and Incomplete fixtures); `publish.Freeze` dispatches by provider contract (Kyverno records byte-identical; reporting fixture in a Kyverno bundle refused); publication record `reporting` section (contract, evaluator name/version, fixture path/sha256/completeness/outcomes) required for non-Kyverno and refused for Kyverno; test-only evaluators only with `AllowTestOnly`, records marked `testOnly` and refused by `Publish`, `BuildProvenance`, `VerifyRelease` and `bundlerelease` (which enables no reporting evaluator); tests in `internal/bundle/stack/release_fixtures_test.go` with `reporttest.FixtureEvaluator` fixtures; 10/10 deliberate breaks caught (missing fixtures, skipped file, fallback evaluator, mismatch, unpinned contract, test-only at freeze and in release, unsupported evaluator record, partial coverage, Kyverno skipping a reporting fixture); `task check` and release rehearsal tests (test keys) pass. No production reporting contract is supported and Trivy's bundle stays unreleasable (its task 5.4 stays open).

## 7. Integrate independently owned content, evidence and deployment

- [x] 7.1 After Linux hardening content merges, assemble its complete bundle by build-time reference to owned sources; verify all shipped variants, tests and bounded mappings against that change's accepted inputs without copying source ownership or adding policies here.
  <!-- agent: tier=standard risk=medium reason="Bounded implementation or validation against explicit criteria" -->
  Release readiness: the definition's minimum controller release is 0.2.0, the first release that consumes OCI bundles (0.1.0 predates it); the bundle stays unreleased until its release is dispatched. Live delivery and admission through the OCI path are in the `bundles` group (`TestLiveBundlesHardening`, with the controller version set to that minimum because `VERSION` is 0.1.0 until release-please releases 0.2.0); the packaged image with this bundle and the hardening change's exception and combined acceptance (its 5.x and 6.x) remain open. See docs/policy-bundles.md "Second bundle".
- [x] 7.2 After the continuous-assessment descriptor contract merges, include applied bundle identity, content and verification context in frozen packages through its owner; verify evidence remains complete after runtime cache eviction and registry loss, with desired/applied differences preserved.
  <!-- agent: tier=deep risk=high reason="Content trust, isolation, cache races, and release integrity" -->
- [x] 7.3 After the Helm chart implementation merges, expose central configuration, Secret/CA references and bounded cache mounts through existing chart conventions; verify schema/render tests and installed runtime configuration without generating competing CRDs or exposing trust bypasses.
  <!-- agent: tier=standard risk=medium reason="Bounded implementation or validation against explicit criteria" -->

- [x] 7.4 Freeze each OCI-bundle assessment run's verified bundle (bytes, identities and verification receipt) at start and export, replay and package only that copy; prove with a bundle whose catalog and mapping differ from the vendored content, after eviction, registry loss and trust revocation, and with explicit diagnostics for unfrozen, lost, mismatched and incompatible content.
  <!-- agent: tier=deep risk=high reason="Content trust and evidence integrity across cache, registry and trust changes" -->

## 8. End-to-end acceptance

- [x] 8.1 Add the documented `bundles:acceptance` workflow over the existing registry and disposable Kyverno fixtures; verify official/organization content in Audit and Deny, valid/invalid signatures, credential rotation, warm-cache outage, cold-cache failure, trust revocation and recovery, cleaning up all task-owned resources.
  <!-- agent: tier=deep risk=high reason="Content trust, isolation, cache races, and release integrity" -->
  Implemented as the `bundles` acceptance group (`task acceptance GROUP=bundles`; no separate Task task, see design §9), `internal/controller/bundles_live_test.go`, on an in-process controller; the packaged-image path stays `TestLiveHelmBundles` (charts group). Scenarios and limits: docs/policy-bundles.md "Bundle acceptance".
- [ ] 8.2 Exercise full upgrade/rollback with the merged targeting/exception/evidence integrations; retain evidence proving replacement readiness, fresh exception revisions, stable logical checks and OSCAL provenance for the exact applied bundle.
  <!-- agent: tier=deep risk=high reason="Content trust, isolation, cache races, and release integrity" -->
- [x] 8.3 Verify one official independently released OIDC-signed subject and its private mirror through the production verifier; retain release/registry/runtime versions, digest-based commands and results, and run the repository's applicable checks without treating unimplemented dependency integrations as complete.
  <!-- agent: tier=deep risk=high reason="Content trust, isolation, cache races, and release integrity" -->
