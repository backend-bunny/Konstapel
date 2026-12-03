# Tasks

## 1. LikeC4 feasibility and pinned tooling

- [ ] 1.1 Pin a supported LikeC4 rendering toolchain using Devbox conventions and generate SVG plus a standalone interactive site from one small Konstapel model; document versions, dependency/license ownership and exact commands, and verify readable SVG, interactive navigation and assets under a non-root site base path. Stop adoption if either output cannot meet the design.
  <!-- agent: tier=standard risk=medium -->
- [ ] 1.2 Add the bounded generation/check helper and document its inputs/output directories; verify two pinned renders agree, check mode leaves tracked files untouched, and missing, extra or stale SVGs fail with actionable diagnostics. Document any narrowly scoped nonsemantic normalization.
  <!-- agent: tier=standard risk=medium -->

## 2. Shared model and initial views

- [ ] 2.1 Author shared elements/relationships and system-context/container views under docs/architecture; render both and review against current architecture, executable boundaries and deployment docs, with stable IDs, labelled relationships and explicit implemented/planned status.
  <!-- agent: tier=standard risk=medium -->
- [ ] 2.2 Add provider-detail and deployment/security views using the shared model; review credential ownership, worker/evaluator separation, C2P process boundaries, registration trust and collection/scan distinctions against implementation and owning contracts, linking references and clearly marking partial or future paths.
  <!-- agent: tier=deep risk=medium reason="Cross-component authorization and trust-boundary accuracy" -->
- [ ] 2.3 Commit the generated SVGs, embed relative links with alt text and explanatory prose in ARCHITECTURE.md, and link from the docs index/provider guide; visually verify all views at useful sizes against light/dark surroundings and verify links resolve from a detached source revision without a live site.
  <!-- agent: tier=standard risk=low -->

## 3. Shared checks and contributor workflow

- [ ] 3.1 Wire model/export validation into the existing local check workflow and CI, with at most one justified public architecture task; document the workflow in docs/development.md and the architecture guide, and verify local/CI commands detect a deliberately stale output and build the interactive site for affected changes.
  <!-- agent: tier=standard risk=medium -->
- [ ] 3.2 Extend existing scope classification only where necessary for documentation/model-only changes; add focused classifier cases proving these skip live acceptance while mixed runtime changes still require it, and verify rendering/helper/dependency changes always receive the documentation checks.
  <!-- agent: tier=standard risk=medium -->
- [ ] 3.3 Complete the authoring guide with shared-model editing, maturity labels, source references, regeneration, local preview and future site/base-path integration; execute the documented commands in a clean pinned environment, confirm ignored site output and no runtime-image dependency changes, and record visual review plus CI evidence against the design's acceptance criteria.
  <!-- agent: tier=standard risk=low -->

## Workflow follow-up

- Archive after implementation and review satisfy the design's acceptance criteria. This planning PR does not implement diagrams or publish a site.
