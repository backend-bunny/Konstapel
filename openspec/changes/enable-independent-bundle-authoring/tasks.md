# Tasks

**Release gate:** all tasks below block 0.7.0 / release-please #559. The owner permits a breaking homelab transition and readers/writers together only for these formats in 0.7.0. This checklist does not authorize publication. Existing plugin completion and other release gates still apply.

## 1. Contracts and authoring foundations

- [x] 1.1 Define versioned source definition, descriptor baselines, parameter contract and evidence-format allocation against the current implementation base. Add strict parse/compatibility fixtures and a documented format table; reconcile the active distribution/coverage/workload-bundle artifacts' superseded NIST and registry assumptions without closing unrelated tasks. Record this blocker in release readiness.
  <!-- agent: tier=deep risk=high reason="Cross-format identity and release compatibility" -->
  Evidence (2026-12-20, base `ba24f66`): descriptor `konstapel.policy.bundle/v2` (baselines, parameterContract, v2 roles; `ParseDescriptorV2`; runtime `ParseDescriptor` refuses v2 by name until 3.2), source definition `konstapel.policy.bundle.project/v1` (`ParseProject`), identifiers in `internal/bundle/formats.go`; fixtures `internal/bundle/testdata/formats` and `formats_test.go` (released v1 still parses and encodes unchanged; v2/v3/project v2 refused by name; strict YAML/JSON rejections; doc table test). Table: `docs/policy-bundles.md` "Format versions" (payload 4 = #733 number, envelope 3, frozenVersion 2, coverage v2, targeting contract 2, conditional successors); design §8. Supersession notes in add-policy-bundle-distribution (spec + design), add-control-coverage-reporting and expand-workload-policy-bundles designs; no tasks closed. Blocker in `docs/release-readiness.md` "After 0.6.0: the 0.7.0 blocker".
- [ ] 1.2 Add the explicitly installed OSCAL resolver adapter and version checks, selecting an exact tested resolver pin. Verify imports, multiple catalogs, selection, merge, tailoring, deterministic output and no-network execution against reference fixtures. Document the supported toolchain and use Devbox for repository-owned tools without another bootstrap path.
  <!-- agent: tier=deep risk=high reason="OSCAL resolution determines authoritative control inventory" -->
- [ ] 1.3 Add standalone-only bundle init and source-project loading with stable generated identities and OSCAL scaffolding. Verify independent-directory operation, existing-document input, refusal to overwrite and unresolved-mapping errors. Document the generated tree and ensure plugin/service builds expose no authoring commands.
  <!-- agent: tier=standard risk=medium -->
- [ ] 1.4 Implement explicit import lock/refresh and local closure loading. Test changed remote bytes, cycles, missing files, path escape, bounded fetches, redirects and credential isolation; verify offline rebuilds and document lock updates, source provenance and licensing responsibilities.
  <!-- agent: tier=deep risk=high reason="External content pinning and credential boundaries" -->

## 2. Generic parameter contract

- [x] 2.1 Implement the closed JSON Schema subset and resource budgets. Test nested objects/arrays, integer boundaries, patterns, local reference expansion, unknown keywords/properties, duplicate keys, recursion and size limits. Publish the supported subset and actionable error examples.
  <!-- agent: tier=deep risk=high reason="Untrusted schema execution and resource bounds" -->
  Evidence (2026-12-21, base `515367f`): `internal/bundle/parameters` (`CompileSchema`, `DecodeParameters`, `Schema.Validate`/`ValidateJSON`, `ContractV1` = `bundle.ParameterContractV1`); frozen limits in `limits.go` (design §3 values plus pattern 512 bytes/1024 RE2 instructions, schema JSON nesting 32, 16 reported problems); `ValidateContent` compiles v2-contract parameter schemas with the subset. Tests: `parameters_test.go` (structured-label fixture with path-specific nested errors, every refused keyword family, int64 boundaries and non-integer forms, RE2 patterns and bounds, `#/$defs` expansion with site annotations, direct/indirect recursion, node budget fan-out, depth after expansion, 64 KiB/128/256/4096 boundaries, duplicates, null, UTF-8/surrogates, deterministic ordering, issue cap, `FuzzCompileSchema`), `docs_test.go` (published example schema, limits and every documented error equal to the implementation), `content_test.go` `TestContentParameterContractV1`. Docs: `docs/policy-bundles.md` "Parameter contract v1". Defaults are parsed only; 2.2 validates/applies them.
- [x] 2.2 Implement deterministic defaults and canonical values. Test missing parent objects, array-element defaults, explicit false/zero/empty values, null rejection, invalid defaults, array order/duplicates and effective-size limits. Document examples and verify repeated processing is idempotent without mutating source values.
  <!-- agent: tier=standard risk=medium -->
  Evidence (2026-12-21, base `7e89255`): `internal/bundle/parameters` `Schema.Effective`/`EffectiveJSON` (defaults at missing properties of present objects, deep copies, then validation and the 64 KiB canonical budget, early abort before materialization) and `Canonical` (sorted members by UTF-8 bytes, exact int64, array order/duplicates kept, minimal string escapes); `CompileSchema` expands, validates and size-limits every default (unreferenced `$defs` included) and refuses `default` on the root and on `items` schemas. Tests: `defaults_test.go` (spec nested-default scenario, absent vs present `{}` parents, array-element and nested-array defaults, explicit false/0/""/[], null via decode and in-memory, invalid defaults by type/range/enum/const/pattern/closed object/required/minItems/uniqueItems incl. duplicates created by element defaults, `$defs`/unreferenced/reference-site defaults, single report of an invalid inner default, exact 65536-byte boundary and early budget abort, idempotence, no input/schema mutation or aliasing, canonical escapes/ordering/round trip, deterministic errors), `FuzzCompileSchema` (idempotence, purity, budget, round trip), `docs_test.go` `TestDocumentedDefaults` (guide examples equal implementation) and the new documented errors. Docs: `docs/policy-bundles.md` "Defaults" and "Canonical values"; design §3 records the choices.
- [ ] 2.3 Render variables.params through the shared bounded literal encoder. Verify injection resistance, reserved-variable errors, preservation of non-owned fields and existing controller-owned scope/mode/provenance. Add rendered-policy fixtures and document the single-object convention.
  <!-- agent: tier=deep risk=high reason="Safe executable-policy rendering and ownership" -->

## 3. Named baselines and profile selection

- [ ] 3.1 Implement build-time baseline resolution, source/result metadata and mapping validation using the pinned adapter. Test custom and multi-source profiles, tailoring, statement references, catalog ID conflicts and tampered resolved output. Document multiple named baselines and direct mappings without crosswalk inference.
  <!-- agent: tier=deep risk=high reason="Baseline and mapping integrity" -->
- [ ] 3.2 Add explicit ComplianceProfile.spec.baseline and generated CRD/deepcopy updates. Thread selection through content resolution and targeting; test missing/unknown baselines, unmapped selected checks, unchanged admin authority and baseline-change invalidation. Update CRD examples and migration instructions.
  <!-- agent: tier=deep risk=high reason="Assessment scope and revision identity" -->
- [ ] 3.3 Integrate effective parameters and baseline identity into preview and contribution/drift revisions. Verify preview/runtime parity, defaults, parameter edits, baseline edits and change-then-revert with existing epoch rules. Document that OSCAL control parameters do not drive policy parameters.
  <!-- agent: tier=deep risk=high reason="Revision continuity and assessment applicability" -->
- [ ] 3.4 Implement standalone bundle profile generation with explicit check lists and effective values. Test required-value errors, subset selection, no implicit all-checks expansion and no cluster writes. Document reviewed profile application separately from binding mode/scope.
  <!-- agent: tier=standard risk=medium -->

## 4. Assessment and offline evidence

- [ ] 4.1 Remove fixed NIST catalog/framework assumptions from production mapping validation and C2P plan/result export. Add custom and CCM-shaped catalog tests with no NIST IDs, correct source/SSP references and partial-coverage rationale. Document supported OSCAL versions and conversion boundaries without silently dropping fields.
  <!-- agent: tier=deep risk=high reason="OSCAL evidence semantics across frameworks" -->
- [ ] 4.2 Consume selected resolved baselines in coverage and attachment association. Test unmapped and unselected controls, identical IDs from different catalogs, baseline switching and namespace projection confidentiality. Document resolved catalog identity for document associations and preserve unknown/incomplete states.
  <!-- agent: tier=deep risk=high reason="Evidence attribution and document access boundaries" -->
- [ ] 4.3 Implement new versioned capture/package readers and writers for frozen effective parameters and baseline closures. Add offline replay, mismatched-copy rejection, unsupported-version, immutable-history and current-status applicability tests. Document the one-time 0.7.0 compatibility exception and older-reader/rollback limits.
  <!-- agent: tier=deep risk=high reason="Evidence integrity and release compatibility" -->

## 5. Test, build and distribution workflow

- [ ] 5.1 Add bundle validate/test over the shared renderer and explicit Kyverno toolchain. Enforce single-validation policy identities, per-check pass/fail fixtures and named parameter configurations; reject missing/stale fixture evidence and invalid parameters. Test offline and missing-tool behavior and document local tests versus live engine guarantees.
  <!-- agent: tier=deep risk=high reason="Validation gate must exercise the actual rendered policy contract" -->
- [ ] 5.2 Add external-root deterministic bundle build using existing archive/layout code and the fixture gate. Test clean source provenance, complete inventory, two identical builds, tampering and source-tree independence. Document artifact layout and keep CI behind existing shared workflows.
  <!-- agent: tier=deep risk=high reason="Distributable artifact integrity and provenance" -->
- [ ] 5.3 Add explicit bundle push with existing scoped registry transport. Test disposable-registry readback, immutable conflicts, retries and exact returned digest. Document separate Cosign signing and private-registry trust setup; verify no implicit signing, cluster writes or credential exposure.
  <!-- agent: tier=deep risk=high reason="Registry credentials and immutable publication" -->
- [ ] 5.4 Package authoring commands in native CLI/Nix distributions and keep them out of kubectl/service builds. Verify installed help and offline workflow on supported native platforms, service dependency/image boundaries and documented external tool installation.
  <!-- agent: tier=standard risk=medium -->

## 6. Content migration and operating guidance

- [ ] 6.1 Migrate official and vendored bundle sources to explicit baselines and the shared contract without modifying released bytes. Convert image-source parameters to schema/CEL semantics and verify registry alias/case/port behavior, all existing fixtures and #362 regressions. Refresh candidate digests, minimum versions and affected freeze/permission evidence; document superseded candidates. Windows image-source coverage (owner decision 2026-12-20, folded in here): remove both Windows guards from the image-source checks; test the registry and digest checks on Windows Pod manifests with passing and failing cases; update design §4, scope, OSCAL subjects and docs; leave host-isolation unchanged. Generate fresh pins and validation evidence for the combined migration and Windows changes. Do not describe manifest tests as Windows-node runtime validation.
  <!-- agent: tier=deep risk=high reason="Policy behavior, content identity and release integrity" -->
- [ ] 6.2 Write the external-repository walkthrough and lasting authoring guideline in the bundle guide and ARCHITECTURE.md, with an AGENTS.md link. Include independent mutation-policy advice, parameter/control separation, trust setup and homelab migration. Verify all documented commands using installed artifacts and run documentation lint; preserve the unreleased status.
  <!-- agent: tier=standard risk=medium -->

## 7. Release acceptance

- [ ] 7.1 Run the documented workflow in an independent repository without Konstapel source access using a custom structured-label check and two baselines. Verify offline reproducibility, real CCM profile resolution/export (license permitting local use), disposable OCI push/sign/trust, explicit profile generation and installed Audit/background/Deny mixed outcomes. Assert complete independent sibling evidence, scoped attachments and offline replay; retain evidence and clean task-owned infrastructure.
  <!-- agent: tier=deep risk=high reason="End-to-end independent authoring, trust and evidence acceptance" -->
- [ ] 7.2 Run task check, applicable live groups, image build/smoke and supported native distribution checks on the final candidate. Verify the new-format 0.7.0 transition and documented old-reader rejection. Update release readiness with the tested SHA, completed blocker and remaining unrelated limitations; reconcile affected OpenSpec artifacts before archive and keep publication separately authorized.
  <!-- agent: tier=deep risk=high reason="Final release integrity and compatibility gate" -->

## Workflow follow-up

- Archive only after implementation, required reviews and acceptance complete; synchronize the named capability deltas and reconciled related specs without undoing other changes.
- The maintainer may then authorize release-please #559. Verify actual 0.7.0 artifacts before separately authorizing compatible bundle releases. Proposal approval never triggers these actions.
