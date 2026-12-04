# Proposal

## Why

Konstapel's architecture flowchart mixes logical responsibilities and deployed processes, while provider integration adds boundaries that are hard to explain in prose alone. A shared architecture model should produce navigable, interactive architecture views on the documentation site (`deploy-architecture-wiki`) and stay readable in the repository without maintaining two sources.

## What Changes

- Adopt LikeC4 for interactive views. The feasibility spike (`deploy-architecture-wiki` 1.1) showed that the pinned release, 1.61.1, builds the interactive site and embeds in Docusaurus under the repository base path, but has **no SVG export** (`likec4 export` offers only png, jpg, json, drawio and markdown). Static SVG export is therefore out of scope.
- Define one version-controlled model with system context, container, and focused provider/security views; distinguish implemented behavior from planned capabilities.
- Publish the views through the documentation site and keep ARCHITECTURE.md readable in the repository with its existing Mermaid diagram, explanatory prose and links to the model and site. No generated images are committed; tagged versions retain the model sources, from which the site is built.
- Validate the model (`likec4 validate`) and the site build through the shared Devbox/Task path and CI owned by `deploy-architecture-wiki`. There are no exported assets to keep in sync, so no stale-output check.
- Document model ownership, editing, status labels, preview and review. Publishing the site, including its deployment approval, belongs to `deploy-architecture-wiki`; building the views does not authorize public deployment.

## Capabilities

### New Capabilities

None. This change is documentation and development tooling; acceptance criteria live in design.md and tasks.md. Set `skip_specs: true` rather than introduce a runtime capability.

### Modified Capabilities

None. Provider, assessment, scan authorization, and deployment contracts remain owned by their existing specifications.

## Impact

Future implementation affects docs/architecture sources, ARCHITECTURE.md, docs indexes/development guidance, Devbox tool declarations and generated locks, and existing check/CI wiring. A bounded helper may handle rendering; Taskfile remains a small workflow interface. No runtime, CRD, chart, provider protocol, production publishing, or release changes are included.
