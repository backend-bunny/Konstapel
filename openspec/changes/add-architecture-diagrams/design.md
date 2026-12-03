# Design

## Context

See proposal.md for motivation. ARCHITECTURE.md currently uses a Mermaid flowchart. docs/README.md indexes implemented and planned integrations; docs/assessment-providers.md and docs/integration/external-provider-protocol.md describe provider boundaries. The external-provider change is still in progress, so a desired-state diagram cannot stand in for shipped behavior.

Devbox pins development tools, Taskfile.yml composes common workflows, and test.yml performs checks and classifies whether live acceptance is needed. There is no architecture-model renderer in the current tool declarations. This documentation change must not add tools to the controller image or require a Kubernetes cluster.

## Goals / Non-Goals

**Goals:** Maintain one architecture model for consistent static and interactive views; make actual process and security boundaries understandable; preserve version-specific diagrams in GitHub tags; allow a later documentation site to consume the same sources.

**Non-Goals:** Deploy a documentation site, select a wiki framework, document every internal Go package, generate the architecture from source code, change provider contracts, or implement planned integrations. Existing Mermaid sequence/flow diagrams can remain where they explain behavior better than C4.

## Decisions

### 1. Validate LikeC4 before expanding the model

Use LikeC4 as the selected candidate, with a bounded feasibility gate: one small Konstapel model must export readable SVG and build a standalone static interactive site from the same source. Exercise the site locally, including navigation, assets and a non-root base path suitable for a repository site. Record exact renderer/runtime versions, commands, output limitations and licenses in the contributor guide.

Select a concrete supported release during implementation and pin its full rendering toolchain through the repository's Devbox conventions. Prefer a directly pinned package when available; if a locked package-manager dependency is necessary, document ownership and use a Devbox-managed runtime with a frozen dependency lock. Do not fetch an unpinned CLI using npx/latest or install a second host/CI bootstrap. Account for browser/font dependencies if export needs them. A failed gate blocks adoption; record the issue rather than silently switching tools or dropping static export.

Structurizr DSL was the main alternative: stricter C4 modeling, but the user prefers LikeC4's interactive presentation. C4-PlantUML and Mermaid C4 emphasize individual diagrams; D2 would require more project-defined C4 conventions. No current renderer behavior is assumed proven by this plan.

### 2. One model with stable identities and focused views

Keep authored sources under docs/architecture/ and committed SVGs under docs/assets/architecture/. Define shared elements and relationships once, split source files by concern where useful, and give views stable IDs/filenames. Use C4 terminology: a container is an executable application or data store, not automatically a Pod or Docker container. Embedded C2P library responsibilities are components; a separately executing C2P plugin is a process. Do not depict every controller responsibility as a microservice.

Initial views:

1. System context: platform/compliance admins, application teams, evidence consumers, Konstapel and external systems.
2. Container view: controller, C2P plugin process, Kubernetes API, policy engine, OCI registry and evidence storage, with external-provider services where their implementation status is explicit.
3. Provider detail: host resolution/collection/evaluation responsibilities, worker and isolated evaluator, C2P conversion, evidence handoff, and separately managed tools. Show collection versus optional scan initiation and indicate incomplete integration paths.
4. Provider deployment/security view: identities, credential ownership and permitted connections; distinguish source-connected worker from source-isolated evaluator, and platform registration from bundle content.

Current behavior is the default view. Future/partial paths use textual status labels and a legend, not color alone; keep future-only views separate when mixing them would imply end-to-end availability. Trivy and Prowler must not appear as supported integrations until implementation evidence supports that claim. Tie important relationships to source/docs/spec references in model descriptions or the adjacent guide. The model describes contracts; it does not define new authorization rules.

### 3. GitHub first, portable site output

Embed generated SVGs through relative paths in ARCHITECTURE.md with useful alt text, captions and a prose explanation. Link the model/guide from docs/README.md and provider documentation where relevant. Static images must not depend on interactive JavaScript, remote fonts, mutable main-branch assets or a diagram SaaS. Inspect text contrast and label readability against GitHub light/dark surroundings; a deliberate background is acceptable.

Generate the interactive site into an ignored build directory. It must be servable as static files with navigation and assets intact. Document the command and base-path configuration needed for future hosting; do not enable Pages, publish a wiki, require accounts, or commit the built site's dependency tree. Preserve model and SVG files in each source revision so tag browsing needs no renderer or live site.

### 4. Local and CI use the same generation/check path

Use a bounded helper for model validation, export and stale-output checks. Integrate validation with existing check/lint composition; add at most one public architecture workflow only if needed for recurring preview/export use, with documented inputs. Do not add a task per helper.

Check mode generates into a temporary directory, compares against the committed SVG set, catches missing/extra outputs, and leaves the checkout unchanged. Verify two renders with pinned inputs agree; if the renderer introduces nonsemantic metadata, narrowly normalize it and document why. Never mask model, label, relationship or layout changes to force equality. Changing a model relationship without regenerating must fail the check.

CI must execute the shared check for model, asset, rendering dependency and helper changes, and validate site generation for affected changes. Update existing scope classification only as necessary to avoid live acceptance for documentation/model-only edits without reducing coverage for mixed runtime changes. No credentials, cluster, production publishing or PR write permissions are needed.

## Acceptance criteria

- One source model produces all four views and both SVG and interactive outputs; repeated elements have consistent identity and descriptions.
- GitHub Markdown references resolve from a detached source revision, with readable static images and prose equivalents.
- A locally served site supports view navigation and a repository-style base path without a hosted diagram service.
- The current view is reviewed against implementation and provider docs; planned/partial behavior is labelled and trust boundaries do not invent permissions.
- Pinned clean-environment generation succeeds; consecutive exports agree; stale, missing and extra generated assets fail check mode without changing tracked files.
- CI uses the same checks, detects a deliberate stale-output failure, and diagram-only changes do not launch live acceptance.
- Contributor instructions explain updating model and outputs together, regeneration, preview, status labels and reviewing architectural changes. No runtime tests are required solely for diagram content.

## Risks / Trade-offs

- Renderer/browser dependencies increase development setup cost → prove the gate first, pin dependencies and keep them outside runtime images.
- Automatic layout can create noisy diffs → small focused views, stable identities and pinned rendering; inspect SVG changes visually.
- Diagrams drift or overstate readiness → source references, explicit maturity labels and model review alongside architectural changes.
- Committed exports add repository size → commit only compact SVG views; ignore the interactive build.
- CI integration may accidentally broaden acceptance scope → exercise the existing classifier with docs-only and mixed changes.

## Migration Plan

Land the validated toolchain and model, integrate generated views with prose, then add generation checks and contributor guidance. Retain useful existing flow diagrams rather than removing them mechanically. Rollback removes the documentation tooling/model integration and restores previous documentation; no runtime migration or release is needed. Site deployment remains a separate future decision.
