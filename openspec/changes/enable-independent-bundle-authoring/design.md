# Design

## Context

See proposal.md for the owner-approved scope and 0.7.0 blocker. Investigation used main at `655ba60`.

- `cmd/bundlepack` selects `bundles/<name>/definition.json` beneath a repository root. Shared `internal/bundle` build, inventory, OCI layout, verification and publishing code already exist and should be reused.
- The descriptor is `konstapel.policy.bundle/v1`, with one list of OSCAL entry points and no named baseline selection. ComplianceProfile has bundle name/digest and selected policy parameters, but no baseline field.
- `internal/targeting/parameters.go` implements RegistryAuthorities in Go and renders declared variables individually. The generic schema validator does not remove this specialized runtime requirement.
- `internal/assessment/mapping.go` requires fixed NIST catalog/Moderate paths; `export.go` selects `nist_800_53` through C2P. `internal/attachments/baseline.go` also supplies fixed NIST paths. `internal/coverage` has alternate-catalog tests, but its profile resolver only supports one catalog and rejects all modify operations.
- Captures currently have version 2 and serialized targeting contributions. Adding fields without a format change is unsafe for strict readers. Exact next version numbers must be allocated against the implementation base, including concurrent capture-format work, before writing fixtures.
- The plugin work separates service and native CLI builds. Its reviewed Kubernetes transitive Cobra exception remains unchanged; authoring and external resolver/test executables stay in native distributions only.

## Goals / Non-Goals

The administrator can create an independently maintained bundle using installed tools, adopt it explicitly and obtain attributable, replayable evidence without modifying Go code. Policy logic, schemas and mappings belong to content. Targeting, mode, ownership, trust and evidence semantics belong to Konstapel.

Only namespaced workload ValidatingPolicy content is in this authoring version. Administrators manage ordinary mutation policies separately. No arbitrary template language, supplied code, engine extension, implicit control equivalence, cloud scope, secret-valued parameter channel or automatic remediation is added. Reporting-only provider authoring is not generalized by this change; existing provider contracts retain their restrictions.

## Decisions

### 1. One native authoring workflow

Expose `konstapel bundle init`, `lock`, `validate`, `test`, `build`, `push` and `profile`. These command names are proposed interface defaults. Paths and diagnostics must work from an independent project root, not assume files relative to Konstapel source. Source mode uses a versioned `bundle.yaml` definition, `policies/`, `schemas/`, `tests/`, `oscal/` and a dependency lock with cached imported files. Reuse existing deterministic archive/OCI layout building rather than inventing another transport.

Init creates editable boilerplate, refuses overwrites and identifies unresolved mapping placeholders. Authors may supply complete existing component definitions/catalogs/profiles. Scaffolding never claims a control is met or fabricates a production publisher identity. Document which IDs are authored and which UUIDs the tool generates and retains; repeated builds never regenerate identities randomly.

Validate checks definition/schema/OSCAL/mapping consistency. Test renders policies through the same parameter and ownership contract as the controller before invoking Kyverno fixtures. Build invokes the fixture gate or checks a result bound to all source, schema, fixture and toolchain inputs; changed bytes invalidate it. Each independently assessed check has its own single-validation ValidatingPolicy and stable Rule_Id/Check_Id. Validate that shape rather than allowing a new bundle to reproduce Kyverno's missing-sibling result behavior. At least one pass and one failure are required for every logical check. Include named configurations for structured parameters and invalid-value fixtures. Local tests do not claim to establish admission permissions or background reporting.

Build emits the existing OCI-layout directory shape plus versioned build/test metadata. Clean organization Git commits provide source identity and commit time; reject an uncommitted distributable source tree rather than invent provenance. Development validate/test can operate on uncommitted files. Fix ordering and timestamps and exclude wall-clock test durations from deterministic artifact bytes.

Push accepts the verified built layout, reuses scoped registry authentication and immutable-version conflict handling, and prints the manifest digest. It does not rebuild or sign. Document the separate Cosign signing command against that digest and source/trust configuration on the cluster. Do not inherit official GitHub workflow identities, credentials or assumptions. Local disposable signing in acceptance does not authorize production publication.

Profile generation takes the bundle digest, baseline and supplied values, defaults to enumerating that baseline's mapped checks, and emits an explicit selection with effective values. Missing required values fail with paths; no fake registry defaults. It writes reviewable YAML only, never applies. Audit/Deny and namespace selection remain separate binding settings. No permanent all-checks selector is stored.

### 2. Explicit dependency and toolchain locking

`bundle lock` explicitly obtains remote OSCAL imports, stores source URLs and byte digests and writes local copies; `--refresh` is required to replace pins. Traverse imports with limits, reject cycles and path escape, and preserve original documents plus a resolution map so URL rewriting does not falsify source digests. Do not forward credentials across redirect origins. Lock only requested document dependencies, never executables. Local documents need no fetch. Include applicable licenses/notices and do not assume every third-party catalog can be redistributed publicly.

Build/validate/test use the locked closure offline. Toolchain dependencies are explicitly installed and version-checked; no silent tool downloads. Reuse pinned Kyverno. Adopt a pinned standalone OSCAL profile resolver behind a narrow CLI adapter (NIST OSCAL CLI is the preferred candidate); select and record an exact tested version in task 1.2 before fixtures depend on it. This is a tool selection, not permission to reduce the agreed resolution semantics. Test profile imports, include/exclude, merge, set-parameters and alters against reference fixtures. If the candidate cannot meet them, select another resolver without moving resolution into reconciliation. Reuse Devbox for repository validation and provide installation/CI instructions to external authors.

### 3. Generic, bounded schema and defaulting contract

Define a named Konstapel subset of JSON Schema 2020-12 rather than accepting every keyword opportunistically. Initial supported types: object, homogeneous array, string, boolean and signed 64-bit integer. No nulls or floating-point numbers. Support properties, required, additionalProperties=false, items, enum, const, defaults, minimum/maximum, min/max length, min/max items and uniqueItems. Support bounded RE2-compatible patterns and document the restriction relative to arbitrary JSON Schema regexes. Title/description and examples are annotations. Local acyclic `$defs`/`$ref` are allowed after bounded expansion; remote/recursive refs, combinators, conditionals and unknown validation keywords fail rather than being ignored. Reject duplicate JSON/YAML keys.

Proposed initial hard limits: 64 KiB schema and raw/effective parameter JSON per policy, nesting depth 8, 128 declared properties per object, 256 items per array, 4096 UTF-8 bytes per string, and a 4096-node expanded schema budget. Schema limits may narrow these, never widen them. Bound regex size and reference expansion; reject overflow before large allocation. Freeze limits and numeric/canonical semantics in the contract documentation and boundary tests. These are implementation defaults, not additional author approvals.

Apply defaults only at missing properties of present objects. An absent optional object is not synthesized from child defaults unless the object itself has a default. An explicit object default is deep-copied and recursively defaulted; then validate the whole effective object. Present array elements receive their declared missing-property defaults, but arrays are never appended or merged. Explicit false, zero and empty values remain supplied values, and explicit null fails. Validate defaults themselves and enforce the effective-size budget after expansion.

Canonical JSON sorts object keys, encodes integers exactly and preserves array order and duplicates. uniqueItems rejects duplicates; it does not deduplicate. Required values without defaults fail. OSCAL set-parameters and executable defaults remain separate even when names match.

### 4. Safe single-object injection

New parameterized policies declare a schema and exactly one reserved `spec.variables` entry named `params`; the renderer replaces its placeholder expression with a typed CEL object literal. Policies access `variables.params`. Validate literals recursively and do not interpolate values into source strings. Preserve all unrelated variables and validation expressions. A non-parameterized policy accepts no supplied parameters. Refuse ambiguous reserved variable declarations and arbitrary policy-field injection.

Use the same library for CLI tests, profile generation, preview, controller rendering and frozen replay. Effective parameters and the schema/defaulting contract participate in configuration identity, drift validation and recorded evidence. Retain existing conservative profile generation/enforcement epoch semantics; reverting a change does not revive old applicability.

Migrate the unreleased image-sources content to this contract. Move registry-specific validation constraints into its schema and parser-compatible comparisons into authored CEL. Preserve current alias/case acceptance semantics through explicit policy logic and tests, not a hidden generic normalizer. Do not retain RegistryAuthorities as the model for new bundles. Add conformance cases for host aliases, ports, malformed values and expression-injection attempts.

### 5. Named baselines and build-time resolution

Introduce a new descriptor version containing `baselines[]` with name, profile entry point, resolved catalog entry point, applicable component-definition/mapping entry points and resolver-contract metadata. All referenced documents belong to the inventoried closure. Require `ComplianceProfile.spec.baseline` alongside its bundle pin and explicit policies. One profile selects one baseline; separate profiles/bindings assess other baselines using the same policy content.

The build resolves imported catalogs/profiles into a catalog for each baseline. Preserve source bytes, source digests, the resolver version and source-to-resolved identities. Validate mappings against the selected resolved inventory and statements. Multiple source catalogs are supported, but conflicting IDs with different source identities require author disambiguation; never silently combine them because their ID strings match. Reject unsupported resolution constructs explicitly instead of approximating a baseline. No crosswalk interpretation or automatic NIST-to-CCM outcome transfer.

The native validator reruns deterministic resolution to verify the source/result relationship. Runtime validation verifies authenticated inventories, digests, declared baseline references and mapping consistency; it does not execute the resolver. Digests prove byte identity, not that an authored mapping is substantively correct. Publisher trust and the reviewed build remain responsible for authorship. Preserve that limitation in documentation.

All baseline controls form the coverage denominator, even when they have no check or their checks were not selected. Only checks mapped to the selected baseline can be selected. One observation mapped to several controls remains one observation. Resolved catalog digest plus control/statement ID identifies the baseline target, with original source identities retained for provenance. The mapping author states partial coverage and rationale. CCM is ordinary OSCAL input, not a special built-in framework branch.

### 6. End-to-end baseline and evidence propagation

Remove hardcoded catalog paths and `nist_800_53` selection from production generic paths. Derive C2P framework/source selection from validated baseline metadata without permitting metadata to select executable plugins. Keep provider identity independent of framework identity. Adapt C2P transforms and SSP/plan/result references to the chosen baseline rather than relabelling a NIST export.

Thread selected baseline and exact source/resolved/mapping digests through targeting, preview, collection, coverage, package validation and replay. Baseline edits invalidate applicability and must not reuse results across mismatched identities. Preserve controller-owned fields and current exception/revision rules. Supporting attachments use the selected resolved catalog identity; old/different catalog associations stay mismatched or unavailable rather than transferring by control ID. Namespace projections retain access boundaries.

Freeze effective policy parameters and the baseline closure in the package. Validate the joins among record, capture, mappings and resolved catalog; reject contradictory copies. Offline replay uses frozen bytes, not the current cluster, clock, registry or installed bundle defaults. Allocate explicit new bundle, capture and affected envelope versions. Change coverage/descriptor versions wherever their meanings or fields change; do not rely on strict-reader unknown-field errors as the version boundary. Maintain old read paths where they already exist and can remain correct, but no legacy NIST-only authoring/runtime selection is required. Unsupported old inputs must fail explicitly. Do not rewrite historical evidence.

### 7. Release exception, existing changes and acceptance

The owner explicitly waived migration compatibility for the only deployment (a disposable homelab) and readers-before-writers for this 0.7.0 transition. Readers and writers for these new formats may ship together; this is not a standing waiver for later releases. Document that older releases cannot read new packages and rollback is unsupported for active new-format configuration. Provide explicit export/backup and test-deployment reconfiguration steps; never erase cluster data automatically.

This design supersedes the NIST-only wording in the active `policy-bundle-distribution` requirement "Traceable policy sources and bounded mappings" and the registry-specific parameter path in `expand-workload-policy-bundles`. It extends coverage's limited resolver semantics by consuming build-resolved catalogs, without weakening its framework-neutral inventory or access contracts. During implementation update those active artifacts (or their main specs if archived meanwhile) and package-version references coherently before archiving this change. Do not create competing `policy-bundle-distribution` or `control-coverage-reporting` capabilities here. Keep their unrelated blocked tasks open. The targeting delta records the new baseline API now.

For official bundles, create new versioned definitions and new digests under the same shared authoring contract, retaining released content. Earlier release-candidate freeze results no longer prove the rebuilt content. Regenerate fixture, matrix and freeze evidence where changed inputs require it, and update minimum versions to actual supported releases. No production tags, signing or publication follows from this proposal.

Release gate: from a clean external repository using candidate installed native binaries and documented tools, scaffold a custom required-label policy with an array of objects and nested defaults. Supply two named baselines (a redistributable custom catalog and CCM v4 supplied under its license), with at least one unmapped baseline control. Lock imports, run tests, build twice identically, push to a disposable registry, sign with a disposable identity, configure explicit trust, generate/review profiles and bind to isolated namespaces. Verify rendered defaults, distinct baseline exports, missing/invalid values, unselected/unmapped controls, Audit/background and Deny mixed outcomes, #362 independent sibling reports, parameter/baseline changes, rejection of untrusted content, scoped attachment attribution and offline replay with network disabled. Use redistributable synthetic catalogs in ordinary CI if CCM redistribution is restricted, but record a real CCM authoring/resolution/export acceptance before release; do not label synthetic-only testing as CCM verification.

Finish before merging #559. Update `docs/release-readiness.md` for the candidate SHA and this blocker before final release review. Put the permanent content-vs-controller guideline in the bundle-authoring guide and ARCHITECTURE.md, with a short AGENTS.md link. Record native CLI/toolchain versions, test evidence and known engine limitations. A cluster-free fixture pass never substitutes for installed independent-report acceptance. Only after these gates pass can the maintainer separately authorize 0.7.0 and later bundle publication.

### 8. Format allocation (task 1.1)

The authoritative table is "Format versions" in `docs/policy-bundles.md`; `internal/bundle/formats_test.go` keeps it equal to the identifiers in `internal/bundle`. Allocated against main `ba24f66`, including the concurrent capture work of #733:

- Descriptor `konstapel.policy.bundle/v2` with `baselines[]` (`name`, `profile`, `catalog`, `resolution`, `mappings[]`) and `parameterContract`; new inventory roles `catalog`, `profile`, `resolved-catalog`, `resolution`; every OSCAL document listed in `oscal`; one check per `konstapel-kyverno/v1` policy. Manifest artifact type `application/vnd.konstapel.policy.bundle.v2+json`, so released v1 readers refuse it by artifact type. `ParseDescriptorV2` is the strict parser; runtime `ParseDescriptor` (RuntimeFormats) refuses v2 by name until task 3.2 threads baselines, so no intermediate build reads a v2 bundle without its baselines.
- Source definition `bundle.yaml` `konstapel.policy.bundle.project/v1` (`ParseProject`): plain single-document YAML (no anchors, aliases, merge keys or explicit tags; no repeated or unknown keys; 1 MiB limit), references fixed under `policies/`, `schemas/`, `oscal/`. No revision, resolved catalog or inventory: the build derives them.
- Parameter contract `konstapel.policy.parameters/v1` (identifier only; semantics are tasks 2.1–2.3). Lock `…lock/v1` (1.4), resolution record `…resolution/v1` (3.1), fixture result `…test-result/v1` (5.1), build metadata `…build/v1` (5.2): identifiers only; their tasks define the shapes.
- Evidence: targeting `contractVersion` 2 (3.3); Kyverno capture payload 4 in the unchanged envelope version 3 (4.3); `frozenVersion` 2 for packages freezing a v2 bundle (4.3); coverage `konstapel.io/coverage/v2` (4.2). Conditional successors, used only if their task changes fields or meaning: in-tree provider record 4, PackageDescriptor `compliance.erenius.io/v1alpha2`, supporting context v2, OSCAL profile-selection semantics v2, preview report 2.
- Payload 4 reuses the number of #733. It is the only payload that records frozen effective parameters and baseline identity; payloads 2 and 3 never do and readers refuse them if they do. Its final shape and writer condition are set by task 4.3 after the 2.x and 3.x contracts; until 0.7.0 ships no reader or writer of an intermediate payload 4 shape is released. The #733 rework keeps explicit payload 4 reading and unsupported-version rejection, retargets the payload 4 predicate from RegistryAuthorities typed parameters to the generic contract, and drops the release writer gate and the image-sources 0.8.0 minimum (owner 2026-12-20). Main at `ba24f66` still records #695 typed parameters in payload 3; that rework must stop it before 0.7.0.

## Risks / Trade-offs

- A generic schema can become a programming language or consume unbounded resources → closed keyword set, literal-only injection, expansion budgets and adversarial tests.
- Build resolver output can drift → pinned tools, offline closure, semantic fixtures, deterministic source/result checks and preserved provenance.
- Catalog collisions or baseline changes can misattribute evidence → qualified identities and explicit changes across export, coverage, attachments and replay.
- Broader scope delays 0.7.0 → the owner explicitly made independent authoring a blocker; complete this bounded workflow without adding mutation, crosswalks or new engines.
- CI can accidentally use repository files → external-directory acceptance uses installed artifacts with source paths unavailable.
- New artifacts invalidate prior bundle rehearsal evidence → fresh freezes and separate publication approval, never rewrite released versions.

## Migration Plan

Land contracts and read support first within main, then CLI/build/rendering and baseline integration, then new writers and migrated official content. This is implementation ordering, not a required intervening release. Run full end-to-end acceptance on the final candidate and document the homelab transition. Keep 0.7.0 held until all gates pass. This planning change does not start implementation, modify the homelab or publish releases.
