# Design

## Context

See proposal.md. The current hardening definition is OCI 0.2.0 with seven independent policies. `split-hardening-policy-validations` is archived; its source, live pair matrices and migration contract already address #362. The issue remains a publication/consumption follow-up. The vendored family and released OCI 0.1.0 retain their original semantics. Native exception grants still require the owning exception change's runtime expiry and governance gates.

The current Kyverno descriptor (`internal/provider/kyverno/kyverno.go`) explicitly states that delivery does not render parameters; undeclared parameters are rejected. A usable registry allowlist therefore needs bounded parameter rendering through existing profile/provider/content seams, not just a new YAML file. Bundle release, target selection, frozen content and OSCAL replay already exist and must be reused.

Upstream candidates were inspected at kyverno/policies revision `39ad3cebdfcd9da4cd8129f36ae9b0f4016d5d27`: baseline disallow-host-namespaces/path/ports and best-practices-vpol/restrict-image-registries. These use modern ValidatingPolicy resources. The host namespace sample combines three settings in one expression, and the registry sample hardcodes example registries. Neither should be copied unchanged. This is source inspection, not evidence of compatibility with the pinned runtime.

## Goals / Non-Goals

Goals: publish the corrected hardening revision independently, add two bounded new bundles, and make #362's missing-sibling failure a mandatory regression gate.

Non-goals: full NIST/PSS compliance, image signature verification, registry-attached SBOM/vulnerability analysis, node/runtime attestation, scanners, network controls, sysctls/procMount/volume-type expansion, automatic targeting, a new exception implementation or a mutable vendored upgrade.

## Decisions

### 1. Three independently deliverable tracks

A: Prepare hardening 0.2.0 for separately authorized publication, preserving the already-tested content. Rerun the archived migration and independent-report regressions at the release candidate. This track must not wait for the new bundles. Close #362 only after remote verification and a consumer walkthrough of the published digest demonstrate the fix.

B: `konstapel-host-isolation` contains five logical checks: disallow-host-network, disallow-host-pid, disallow-host-ipc, disallow-host-path and disallow-host-ports. Strict defaults: absent/false host flags allowed; hostPath prohibited; absent/zero hostPort allowed and any nonzero hostPort prohibited. No path/port exemptions are hidden in content. Bindings select namespaces; platform namespaces are not implicitly excluded.

C: `konstapel-image-sources` contains restrict-image-registries and require-image-digest. They can be selected independently. The registry check requires a nonempty typed allowlist; the digest check has no registry parameter. A profile may select either or both. Bundle versions are independent; determine minimum controller versions from implemented registration/rendering compatibility, never guess a future release number.

### 2. Prevent #362 by construction and live proof

One logical check equals one ValidatingPolicy with exactly one validation. Do not place the host flags into separate validations of one policy or combine registry/digest into one policy. One validation may quantify all applicable containers or volumes for that logical workload check; it does not imply per-container outcome granularity.

Static tests assert policy/check/validation mapping. Live tests prove explicit producer outcomes on stable subjects: host all-pass, each check failing alone, all-fail and representative multiple failures; images both-pass, registry-only fail, digest-only fail and both-fail. Assert exact expected cardinality and identity, not merely that a failing result exists. Admission rejection is not a substitute for background evidence: seed fixtures under Audit, observe reports, then prove Deny with separately attributable requests. Test supported controller templates, regular/init containers and applicable ephemeral updates.

Inspect frozen packages and final OSCAL, then replay without live policies. Keep missing/stale/wrong-revision negative cases to prove absent evidence is still incomplete. A real missing-sibling outcome blocks release even if static single-validation checks pass. Do not reduce the denominator or infer passing siblings to repair the test.

### 3. Registry and digest semantics

Allowlist entries are registry authorities (hostname with optional port), not URLs, repository prefixes, globs or arbitrary CEL. Reject invalid/empty entries and bound list and string sizes in the parameter schema. Normalize according to the pinned image-reference implementation and document exact handling of implicit Docker Hub/library references, case, explicit ports and supported aliases. Match parsed authorities exactly; do not accept `trusted.example.evil` for `trusted.example`. Explicit ports are part of the authority; do not silently broaden an allowlist to arbitrary ports.

Use supported engine image-reference facilities where possible and test their normalization against the controller-side validator. No registry queries, credentials or network calls are needed to check reference syntax. Digest v1 requires a valid sha256 digest (64 hexadecimal characters) in a parsed reference; tags alone fail, and tag-plus-digest is accepted. Other digest algorithms are unsupported in this first bundle and fail explicitly. Do not use a substring search for `@sha256:`.

Integrate the typed registry list through the existing parameter contract. Serialize values as data in a controlled policy variable; never interpolate user strings into CEL source without safe literal encoding. Keep unsupported parameters rejected for existing content. Canonical parameter ordering/deduplication must preserve meaning and stable revisions. Changed effective allowlists advance check/contribution revisions and are frozen with applied content; old acceptances cannot transfer. Shared changes must preserve legacy no-parameter bundle rendering and historical replay.

**Superseded in part (2026-12-20).** `enable-independent-bundle-authoring` (design §4, tasks 2.x and 6.1) replaces the controller-side `RegistryAuthorities` typed parameter path with the generic `konstapel.policy.parameters/v1` contract rendered as `variables.params`. Registry validation moves into the image-sources schema and authored CEL; its alias, case and port behavior stays tested. The migration gives image-sources new content and digests; the minimum controller version follows the release that actually contains the implementation. Captures with frozen effective parameters use Kyverno payload 4, never payload 3 (task 1.1 allocation, "Format versions" in `docs/policy-bundles.md`). Completed tasks here record what was verified at the time; they are not reopened.

### 4. Scope, exceptions and evidence limits

Reuse supported Pod/controller forms from hardening (Pod, ReplicationController, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, CronJob) and applicable CREATE/UPDATE/ephemeral-container operations. Cover all regular/init/ephemeral containers where the field is applicable; do not promise a field on a Kubernetes subresource that cannot carry it. Explicit Windows is out of Linux scope, not passing. Omitted OS follows the existing Linux policy convention; this is not Trivy's node-derived platform evidence and does not change it.

**Superseded in part for image sources (owner decision 2026-12-20, implemented by `enable-independent-bundle-authoring` task 6.1).** The registry and digest checks do not depend on the operating system: an image reference is the same on a Windows Pod. Both image-source checks therefore drop the `isWindowsPod` guard and apply to explicit Windows Pods exactly as to Linux Pods; Windows subjects are applicable, counted and listed as OSCAL subjects, and the rule descriptions state that the tests evaluate Windows Pod manifests and do not validate a Windows node at runtime. Manifest tests (Kyverno CLI suites with passing and failing Windows cases, unit tests and live admission/background cases in a Linux cluster) are not Windows-node runtime validation. Host isolation is unchanged: explicit Windows stays out of its Linux scope. `scope.os` of every bundle stays `["linux"]`, because the descriptor scope check accepts only that value; widening it is a separate contract change.

No automatic namespace exclusions or exception authority. Until native grants are supported, do not promise working self-service exceptions. Existing central Forbidden/SelfService rules and revision isolation remain authoritative when integration becomes available. Source policy exception expressions must not introduce a bypass outside that governance.

Map each check to precise statements in the pinned NIST Rev5 catalog and verify Moderate membership where claimed. Candidate rationales include least privilege/configuration/functionality restrictions, but exact statements must follow reviewed control text rather than assigning broad families automatically. Registry allowlisting is approved-source configuration, digest pinning is immutable reference intent, and neither proves authenticity, vulnerability safety or full software inventory. Check count is not control credit.

### 5. Artifacts and validation

Vendor immutable upstream originals with licenses and provenance; distinguish local variants. Carry component definitions, catalog/profile inputs, checksums, original/rendered identities and partial-evidence limitations through the shared self-contained OCI bundle format. No edits to historical evidence, published versions or vendored digests.

Use pinned Devbox and existing Task workflows, not a task per script. Extend the relevant policy CLI and live admission/capabilities/bundles/chart tests as ownership requires; CI must execute new live report matrices for affected changes. Test parameter errors, boundary values and attempted expression injection, workload/template matching, missing reports, Audit/Deny and immutable export/replay. Release preparation uses existing freeze/sign/verify tooling; disposable signing fixtures and local rehearsals do not authorize production publication.

## Risks / Trade-offs

- Host checks deny legitimate infrastructure → explicit admin target selection and Audit-first walkthrough, no concealed bypass.
- Multi-check producer gaps recur → mandatory mixed-outcome tests and exact inventory accounting before publication.
- Registry parsing differs between validator and engine → shared documented normalization fixtures and adversarial hostname/port/reference cases.
- Parameter rendering broadens shared surface → typed bounded values, safe data rendering, revision and backward-compatibility tests.
- Exception expiry remains blocked → keep native enablement with its owning change, and explicitly retain unvalidated integration claims there.

## Migration Plan

Existing profiles remain unchanged. Hardening users follow the existing staged overlapping-binding migration to a verified 0.2.0 digest; do not rewrite old IDs or mutate pins automatically. New bundles begin under explicit Audit bindings, with operator-approved scope and registry settings, then switch to Deny after reviewing evidence. Track each bundle's publication separately. Reverting pins uses existing readiness/rollback contracts and never rewrites historical packages.

## Follow-ups

Separate future changes cover safe sysctls, procMount and allowed volume types; image authenticity and registry-attached evidence; and optional filesystem, identity, availability and network checks. They are not prerequisites for these two bundles or #362 closure. Production publication and issue closure require explicit authorization at the reviewable release-candidate stage.
