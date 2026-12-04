# Design

## Context

See proposal.md for motivation. ARCHITECTURE.md currently uses a Mermaid flowchart. docs/README.md indexes implemented and planned integrations; docs/assessment-providers.md and docs/integration/external-provider-protocol.md describe provider boundaries. The external-provider change is still in progress, so a desired-state diagram cannot stand in for shipped behavior.

The rendering toolchain now exists: `deploy-architecture-wiki` pinned Node in Devbox, added the Docusaurus site under `site/` with a frozen lockfile and a placeholder model at `docs/architecture/model.c4`, and built `scripts/docs-site.sh`, which validates the model and builds the site. LikeC4 1.61.1 has no SVG export, so this change does not produce static images. The site is not deployed until the maintainer approves it. This documentation change must not add tools to the controller image or require a Kubernetes cluster.

## Goals / Non-Goals

**Goals:** Maintain one architecture model for consistent static and interactive views; make actual process and security boundaries understandable; preserve version-specific diagrams in GitHub tags; allow a later documentation site to consume the same sources.

**Non-Goals:** Deploy a documentation site, select a wiki framework, document every internal Go package, generate the architecture from source code, change provider contracts, or implement planned integrations. Existing Mermaid sequence/flow diagrams can remain where they explain behavior better than C4.

## Decisions

### 1. LikeC4 for interactive views (spike outcome)

LikeC4 is adopted. The spike in `deploy-architecture-wiki` (1.1 and 1.2) pinned LikeC4 1.61.1 with Docusaurus 3.10.2, React 19.3.1 and Node 24.22.3 through Devbox and a locked npm manifest, and verified interactive views with navigation, light and dark themes and assets under `/Konstapel/`. Versions, commands, licences and findings are recorded in `docs/architecture/README.md`.

The original gate also required readable static SVG export. It failed: `likec4 export` in 1.61.1 supports png, jpg, json, drawio and markdown only. Per the gate's own rule, this was recorded and not worked around silently: static SVG, committed exports and the stale-output check are dropped. LikeC4's PNG export needs a Playwright browser and committed binaries would need their own review, so it is not adopted here; if GitHub-rendered images are wanted later, that is a separate decision.

Structurizr DSL, C4-PlantUML, Mermaid C4 and D2 were considered earlier and rejected for the reasons in the original analysis (the user prefers LikeC4's interactive presentation).

### 2. One model with stable identities and focused views

Keep authored sources under docs/architecture/. Define shared elements and relationships once, split source files by concern where useful, and give views stable IDs/filenames. Use C4 terminology: a container is an executable application or data store, not automatically a Pod or Docker container. Embedded C2P library responsibilities are components; a separately executing C2P plugin is a process. Do not depict every controller responsibility as a microservice.

Initial views:

1. System context: platform/compliance admins, application teams, evidence consumers, Konstapel and external systems.
2. Container view: controller, C2P plugin process, Kubernetes API, policy engine, OCI registry and evidence storage, with external-provider services where their implementation status is explicit.
3. Provider detail: host resolution/collection/evaluation responsibilities, worker and isolated evaluator, C2P conversion, evidence handoff, and separately managed tools. Show collection versus optional scan initiation and indicate incomplete integration paths.
4. Provider deployment/security view: identities, credential ownership and permitted connections; distinguish source-connected worker from source-isolated evaluator, and platform registration from bundle content.

Current behavior is the default view. Future/partial paths use textual status labels and a legend, not color alone; keep future-only views separate when mixing them would imply end-to-end availability. Trivy and Prowler must not appear as supported integrations until implementation evidence supports that claim. Tie important relationships to source/docs/spec references in model descriptions or the adjacent guide. The model describes contracts; it does not define new authorization rules.

### 3. Site first, repository-readable prose

The interactive site published by `deploy-architecture-wiki` is the primary presentation. ARCHITECTURE.md keeps its existing Mermaid diagram where it explains behavior better than C4, and gains prose describing each view plus relative links to `docs/architecture/model.c4` and the architecture page on the site (using that change's source-revision link handling). Link the model/guide from docs/README.md and provider documentation where relevant. The model sources are version-controlled in every tag, so any tagged version can rebuild its views; no committed images or live site are required to read the source.

The site must be servable as static files with navigation and assets intact and must work from a repository base path; the base-path and deployment mechanics, the publication allowlist and the approval gate are owned by `deploy-architecture-wiki`. Do not enable Pages, publish a wiki, require accounts or commit built output or dependency trees.

### 4. Shared validation path

Model validation (`likec4 validate`) and the site build run through `scripts/docs-site.sh` and the check/CI wiring owned by `deploy-architecture-wiki` (tasks 3.1 and 3.3), with at most the one public task that change allows. A model that fails to parse, or a relationship or view that does not resolve, fails the check. No credentials, cluster or production publishing are needed.

Review the visual layout of changed views in light and dark in the pull request, because automatic layout can change when the model changes.

## Acceptance criteria

- One source model produces all four views, rendered as interactive views on the site; repeated elements have consistent identity and descriptions.
- A locally served site supports view navigation and the repository base path without a hosted diagram service.
- The current view is reviewed against implementation and provider docs; planned and partial behavior is labelled textually and with a legend, trust boundaries do not invent permissions, and the views clearly distinguish implemented, partial and planned capabilities before any publication.
- Model validation and the site build fail on an invalid model in the local check and in CI; diagram-only changes do not launch live acceptance (classification owned by `deploy-architecture-wiki`).
- ARCHITECTURE.md explains the views in prose, links to the model and site, and remains readable without the site.
- Contributor instructions explain editing the shared model, status labels, preview and reviewing architectural changes. No runtime tests are required solely for diagram content.

## Risks / Trade-offs

- Renderer dependencies increase development setup cost → already proven and pinned by `deploy-architecture-wiki`; kept outside runtime images.
- Automatic layout can change when the model changes → small focused views, stable identities, pinned rendering and visual review of changed views.
- Diagrams drift or overstate readiness → source references, explicit maturity labels and model review alongside architectural changes.
- GitHub readers see no rendered diagram from the model → existing Mermaid diagram, prose and links to the site; revisit committed PNG exports only if wanted.
- CI integration may accidentally broaden acceptance scope → exercise the existing classifier with docs-only and mixed changes.

## Migration Plan

The toolchain landed with `deploy-architecture-wiki`. Replace the placeholder model with the real views, integrate them with ARCHITECTURE.md prose and links, then finish contributor guidance. Retain useful existing flow diagrams rather than removing them mechanically. Rollback removes the model and prose integration and restores previous documentation; no runtime migration or release is needed. Site deployment, including its approval, belongs to `deploy-architecture-wiki`.
