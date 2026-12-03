# Proposal

## Why

Konstapel's architecture flowchart mixes logical responsibilities and deployed processes, while provider integration adds boundaries that are hard to explain in prose alone. A shared architecture model should produce readable GitHub diagrams now and navigable documentation for a future site without maintaining two sources.

## What Changes

- Validate LikeC4 static SVG export and standalone interactive site generation before adopting it.
- Define one version-controlled model with system context, container, and focused provider/security views; distinguish implemented behavior from planned capabilities.
- Commit generated SVGs and embed them through relative links in architecture documentation so tagged versions remain self-contained.
- Provide pinned local generation and CI validation through existing Devbox/Task conventions, including stale-output detection.
- Document model ownership, editing, rendering, and future site integration. Generate a standalone site locally; publishing a wiki/site is deferred.

## Capabilities

### New Capabilities

None. This change is documentation and development tooling; acceptance criteria live in design.md and tasks.md. Set `skip_specs: true` rather than introduce a runtime capability.

### Modified Capabilities

None. Provider, assessment, scan authorization, and deployment contracts remain owned by their existing specifications.

## Impact

Future implementation affects docs/architecture sources and generated assets, ARCHITECTURE.md, docs indexes/development guidance, Devbox tool declarations and generated locks, and existing check/CI wiring. A bounded helper may handle rendering; Taskfile remains a small workflow interface. No runtime, CRD, chart, provider protocol, production publishing, or release changes are included.
