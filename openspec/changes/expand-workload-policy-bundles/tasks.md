# Tasks

Tracks 1, 2 and 3 can progress independently. Track 1 must not wait for new bundles. Publication is a separate authorization boundary; this plan does not authorize a tag, registry push or issue closure.

## 1. Corrected hardening release readiness (#362)

- [ ] 1.1 Reconcile the existing hardening 0.2.0 definition with the archived split-hardening evidence and current release tooling; verify unchanged intended content, source/licenses/mappings, old-ID migration and checksums, and produce a concrete candidate/release checklist without reimplementing the split.
  <!-- agent: tier=deep risk=high reason="Immutable bundle release and historical evidence integrity" -->
- [ ] 1.2 Rerun the existing split-pair live matrix, migration/rollback and frozen OSCAL/replay acceptance on the candidate through shared workflows; retain exact versions/digests and independent outcomes, and document blocked native-exception cases without claiming them tested.
  <!-- agent: tier=deep risk=high reason="Release evidence and enforcement-preserving migration" -->
- [ ] 1.3 Prepare the signed publication/remote-verification and consumer walkthrough commands plus a draft #362 closure report; verify local/disposable rehearsal and release-input completeness, with production authorization explicitly pending and independently executable from tracks 2 and 3.
  <!-- agent: tier=deep risk=high reason="Reviewable release preparation without production authorization" -->

## 2. Host-isolation bundle

- [x] 2.1 Vendor immutable modern upstream candidates and create five separate single-validation host checks with provenance/licenses and strict scope; add CLI/static tests for omitted/false/zero values, violations, supported templates and applicable container forms, and document Linux/Windows conventions and no hidden namespace exclusions.
  <!-- agent: tier=deep risk=high reason="Admission boundaries and policy source integrity" -->
- [x] 2.2 Register and package host checks through existing provider/content seams, author precise partial OSCAL mappings and validate catalog statements/Moderate membership; verify generated schemas, checksums, digest identity and that existing bundle/vendored output is unchanged, and document configuration-evidence limits.
  <!-- agent: tier=standard risk=medium -->
  Registration (2026-12-18, owner-approved): `bundles/konstapel-host-isolation/definition.json` and a keyless rule in `bundles/official-sources.yaml`; no release, tag, signing or publication. The Kyverno permission matrix was rerun with the five host policies on a task-owned disposable kind cluster (run 3, evidence /tmp/kpm-hostiso-20261218-r3); runs 1 and 2 failed on host overload (the kind API server restarted), not on a matrix finding. All nine scenario outcomes and the resync result equal the earlier matrix. The probe Pods set no host settings, so the matrix proves only RBAC and readiness behaviour; the live per-check outcomes and the #362 missing-sibling-report regression stay required in 2.3.
- [x] 2.3 Add required live Audit/background and Deny matrices: all-pass, each sole failure, all-fail and mixed failures; assert exact independently attributable outcomes for every selected check on stable subjects and applicable ephemeral updates, export/replay frozen OSCAL, and retain missing/stale negative cases. Any #362-style sibling gap blocks completion.
  <!-- agent: tier=deep risk=high reason="Independent producer evidence and admission behavior" -->
  Evidence: `TestLiveBundlesHostIsolationMatrix` passed in CI run 50309596091 (job `acceptance-live (bundles)` 155186148675) on PR #705: 11 cases x Pod/Deployment/CronJob Deny plus ephemeral updates, background run 165 expected = 102 pass + 48 fail + 15 not applicable, nothing missing, replay Recomputed, missing-sibling/report and stale negatives Incomplete. Cluster-free export: `internal/collector/hostisolation_export_test.go`.
- [x] 2.4 Write and execute the host-bundle Audit-to-Deny walkthrough with explicit namespace targeting and rollback; prepare shared signed-bundle release fixtures and verify source/provenance/licenses and version compatibility without enabling native exceptions or publishing production artifacts.
  <!-- agent: tier=deep risk=medium reason="Versioned integration and operator rollout evidence" -->
  Evidence: `docs/integration/host-isolation-walkthrough.md` ran as written in `TestLiveBundlesHostIsolationWalkthrough`, which passed in CI run 50351932181 (job `acceptance-live (bundles)` 155331797639, 107.5 s) on PR #710. The run covered Audit on one labelled namespace (10 expected, 9 pass, 1 fail, complete), a platform namespace reported only while selected, remediation and a clean manual run, then Deny (only `disallow-host-ports` denied, unselected namespace admitted, existing Pods kept), rollback to Audit, removal and cleanup. Every check kept `Forbidden`. Shared fixture `cmd/bundlerelease/rehearsal_fixture_test.go`: `TestReleaseRehearsalHostIsolation` (disposable registry, per-run key) checks provenance, signatures, reproducibility, the content pin `sha256:0879ce71…`, sources and licenses, compatibility (0.1.0 refused, 0.2.0 accepted) and that no exception content ships. The released v0.2.0 code (9515d61) read, validated and rendered the layer in a one-time manual check on 2026-12-18. Nothing was published; publication stays pending separate authorization.

## 3. Image-source bundle

- [x] 3.1 Define bounded registry-authority parameter schema and implement safe typed rendering through existing Kyverno/content/targeting seams; test required/empty/malformed/unknown inputs, expression injection, canonicalization, changed revision identity, unchanged no-parameter bundles and frozen replay, and document exact normalization and ports/aliases.
  <!-- agent: tier=deep risk=high reason="New parameter rendering crosses admission and revision boundaries" -->
- [x] 3.2 Implement separate single-validation registry and sha256 digest checks with immutable upstream/variant provenance; test deceptive hosts, unqualified Docker Hub references, explicit ports, tag-only and tag-plus-digest, malformed digests, independent selection and all applicable container/template forms, and document that neither verifies signatures or vulnerabilities.
  <!-- agent: tier=deep risk=high reason="Image-reference parsing and enforcement correctness" -->
- [x] 3.3 Package image checks and partial OSCAL mappings through shared tooling; verify exact statement references, complete license/catalog content, required allowlist errors and compatibility pins based on actual parameter support, and document explicit binding/profile examples without usable example-registry defaults. (Packaged as `definition.unreleased.json`; registration with `definition.json` is pending a Kyverno permission-matrix rerun.)
  <!-- agent: tier=standard risk=medium -->
  Registration (2026-12-18, owner-approved, same workflow as 2.2): `bundles/konstapel-image-sources/definition.json` and a keyless rule in `bundles/official-sources.yaml`; no release, tag, signing or publication. The Kyverno permission matrix was rerun with the two image policies on a task-owned disposable kind cluster (evidence /tmp/kpm-imgsrc-20261218); the probe rendered `allowedRegistries` as `["index.docker.io"]` like Konstapel does, and its workload image is digest-pinned, so the image checks pass on the probe Pods. All nine scenario outcomes and the resync result equal the earlier matrix. The matrix proves only RBAC and readiness behaviour; per-check outcomes stay required in 3.4.
- [ ] 3.4 Add live both-pass, each mixed outcome and both-fail matrices under Audit/background and Deny; assert full expected inventory and independent report identities, include init/ephemeral and supported templates, and verify frozen parameters, applied revisions, OSCAL and offline replay. A missing sibling blocks release rather than becoming pass.
  <!-- agent: tier=deep risk=high reason="Producer outcomes, parameter revisions and immutable evidence" -->
- [ ] 3.5 Execute the image-source walkthrough and parameter-change/rollback cases, verifying replacement readiness and revision isolation with existing exception-owner fixtures; prepare disposable signed-release fixtures and state native-grant limitations, preserving historical and vendored content.
  <!-- agent: tier=deep risk=high reason="Policy changes and release integrity" -->

## 4. Integrated checks and handoff

- [ ] 4.1 Wire new live cases into existing acceptance inventories and CI scope, run pinned task check and applicable admission/capabilities/bundles/chart groups, and verify mixed-bundle bindings, no hidden targeting exclusions, original regressions and cleanup; record evidence for each candidate separately.
  <!-- agent: tier=deep risk=high reason="Cross-bundle enforcement and CI acceptance coverage" -->
- [ ] 4.2 Prepare independently reviewable release manifests, freeze results and verification commands for the two new bundles; validate documentation and examples under project style, list unsupported follow-up coverage, and mark publication pending until separately authorized.
  <!-- agent: tier=deep risk=high reason="Independently versioned signed artifacts" -->

## Workflow follow-up

- After separate authorization, publish and remotely verify hardening 0.2.0 using the existing write-once workflow. Run the published-digest consumer migration and close #362 with that evidence. Do not close it when this planning PR merges.
- Request separate publication authorization for each new bundle with reviewed source commits, versions and digests. Record results without overwriting released artifacts.
- Archive implementation only when tracked requirements pass; retain publication status explicitly if authorization is pending.
- Follow-up scopes: safe sysctls/procMount/volume types; image signatures and registry-attached vulnerability evidence; optional filesystem/identity/resource/network controls.
