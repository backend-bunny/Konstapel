# Proposal

## Why

Administrators must author and distribute custom policy bundles from their own repositories, using released Konstapel tooling without changing Go code. Repository-bound packaging, specialized parameter rendering and NIST-only assessment paths currently prevent that workflow.

**0.7.0 release blocker:** do not merge release-please #559 or publish 0.7.0 until this change's acceptance gates pass and release readiness records the evidence. This owner decision is dated 2026-12-20. Proposal approval does not authorize implementation or publication.

## What Changes

- Ship standalone-only `konstapel bundle` commands for scaffolding, explicit dependency locking, validation, rendered-policy fixtures, reproducible build with an unsigned provenance predicate, OCI push and explicit profile generation. No Konstapel source checkout, controller or cluster is required for authoring/building. Keep these commands out of the kubectl plugin and service images.
- Define a bounded, self-contained JSON Schema parameter contract with nested objects, homogeneous arrays, strings, booleans and integers. Apply explicit defaults, validate effective values and inject them as data through `variables.params`.
- Support administrator-provided OSCAL catalogs/profiles of any framework, for example NIST SP 800-53, CCM v4 or custom controls. Resolve profiles at build time, retain pinned source documents and resolved catalogs, and provide multiple named baselines per bundle. Release acceptance verified a real NIST catalog and a custom catalog; real CCM content was not validated and no verified CCM support is claimed (owner revision 2026-12-25, follow-up #818).
- **BREAKING:** require one explicit baseline per ComplianceProfile. Restrict selected checks to that baseline's authored mappings, while retaining all baseline controls in coverage. No automatic cross-catalog inference or binding between OSCAL parameters and policy parameters. Content without named baselines (released format v1 bundles and the 0.6.0 vendored content) no longer resolves: it reports InvalidConfiguration (ContentUnavailable for a vendored digest that 0.7.0 does not serve), its bindings deliver nothing new and keep their earlier engine policies unmaintained, and its runs end UnsupportedContent (task 6.1; upgrade behaviour by owner decisions of 2026-12-24 and 2026-12-25; a run suspension control and the suppression of these scheduled runs are follow-ups #820 and #821).
- **BREAKING:** introduce versioned bundle/evidence contracts and migrate official content and examples to them. Document the test-deployment migration; the owner performs it. The owner permits readers and writers to ship together in 0.7.0 for this transition; older readers must reject new versions clearly. Do not maintain a legacy NIST-only authoring path or rewrite released artifacts.
- Require rendered fixtures, a complete external-repository walkthrough and live independent-check reporting acceptance that prevents recurrence of #362.

## Capabilities

### New Capabilities

- `bundle-authoring`: Standalone external-repository authoring, toolchain, validation, tests and build/push workflow over existing OCI distribution.
- `bundle-parameters`: Generic declarative parameter schemas, deterministic defaults and safe rendering/evidence semantics.
- `bundle-baselines`: Framework-neutral named baselines, build-time OSCAL resolution and exact mapping/evidence identity.

### Modified Capabilities

- `compliance-targeting`: Explicit baseline selection and schema-backed policy parameters in centrally administered profiles.

## Impact

Touches the native CLI, CRD/schema generation, `internal/bundle`, targeting/rendering, preview, coverage, attachment association, collection, C2P export, replay and package validation. Extends existing build/OCI/trust libraries rather than replacing distribution. Coordinates with active distribution, coverage, preview, plugin and workload-bundle changes; design.md identifies superseded assumptions and archive ordering.

Out of scope: mutation/generation policy ownership, new policy engines, runtime remote imports, arbitrary policy patches or supplied CEL, crosswalk interpretation, automatic policy/control parameter binding, automatic trust installation, publication authorization, Trivy registration, and completion of unrelated exception work. Administrators may deploy plain Kyverno mutation policies separately; Konstapel asserts the resulting configuration.
