# Tasks

## 1. Toolchain (delivered by deploy-architecture-wiki)

- [x] 1.1 Pin a supported LikeC4 toolchain using Devbox conventions and build an interactive site from one small Konstapel model; versions, ownership, commands and licences are recorded in docs/architecture/README.md, and navigation and assets work under the `/Konstapel/` base path. Static SVG export was part of the original gate and failed: LikeC4 1.61.1 has no SVG export, so SVG and committed exports are dropped (see design decision 1). Delivered by `deploy-architecture-wiki` tasks 1.1 and 1.2.
  <!-- agent: tier=standard risk=medium -->
- [x] 1.2 Verify that the shared check fails on an invalid model: a syntax error, an unresolved relationship and a view that references a missing element each fail `scripts/docs-site.sh build` with an actionable diagnostic, and a valid model passes; document the behavior in docs/architecture/README.md.
  <!-- agent: tier=standard risk=low -->

## 2. Shared model and initial views

- [ ] 2.1 Author shared elements/relationships and system-context/container views under docs/architecture, replacing the placeholder model; build the site and review both views against current architecture, executable boundaries and deployment docs, with stable IDs, labelled relationships and explicit implemented/planned status.
  <!-- agent: tier=standard risk=medium -->
- [ ] 2.2 Add provider-detail and deployment/security views using the shared model; review credential ownership, worker/evaluator separation, C2P process boundaries, registration trust and collection/scan distinctions against implementation and owning contracts, linking references and clearly marking partial or future paths.
  <!-- agent: tier=deep risk=medium reason="Cross-component authorization and trust-boundary accuracy" -->
- [ ] 2.3 Add explanatory prose for each view and relative links to the model and the site's architecture page in ARCHITECTURE.md (keeping its existing Mermaid diagram), and link from the docs index/provider guide; visually verify all views in the built site in light and dark and verify the links resolve in the repository and in the built site.
  <!-- agent: tier=standard risk=low -->

## 3. Contributor workflow

- [ ] 3.1 Complete the architecture authoring guide with shared-model editing, status labels, source references, local preview (`task docs:preview`) and how views are published through `deploy-architecture-wiki`; execute the documented commands in a clean pinned environment and record visual review against the design's acceptance criteria, including that the views clearly distinguish implemented, partial and planned capabilities. Pipeline wiring and scope classification are owned by `deploy-architecture-wiki` (3.1 and 3.3).
  <!-- agent: tier=standard risk=low -->

## Workflow follow-up

- Archive after implementation and review satisfy the design's acceptance criteria. Publishing the site and its first-deployment approval are owned by `deploy-architecture-wiki`; building the views does not authorize public deployment.
