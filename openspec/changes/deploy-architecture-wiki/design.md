# Design

## Context

See proposal.md for motivation. LikeC4 1.61.1 builds a standalone site and generates React/web-component code, but has no SVG export (`likec4 export` offers png, jpg, json, drawio, markdown). Node 24 is already pinned in Devbox for the spike. `docs/` contains Markdown with relative links, some pointing outside `docs/` (for example ARCHITECTURE.md). The team knows Docusaurus from other work. `add-architecture-diagrams` owns the model content; this change owns publishing.

## Goals / Non-Goals

**Goals:** A published, navigable docs site with live architecture views from one model; reproducible pinned builds; deployment with minimal privileges; docs stay GitHub-readable.

**Non-Goals:** Versioned per-release sites, search services, custom domain, i18n, blog, rewriting existing documentation, a GitHub Wiki, or changing runtime images and releases.

## Decisions

### 1. Feasibility gate for embedding

Before building the site, prove in a minimal Docusaurus page that a LikeC4 view renders interactively (React components via `likec4 codegen react`, or web components via `codegen webcomponent`), supports navigation, and loads assets under base URL `/Konstapel/` served as static files. Compare both embedding forms and pick the simpler one. Record versions, commands and limitations. If neither works, stop and report; fallbacks (LikeC4 site as a sub-path, Docusaurus without live views) are a user decision.

Alternatives: plain `likec4 build` site (simplest, no prose navigation); MkDocs/Starlight (weaker LikeC4 story, unfamiliar to the team).

### 2. Layout and source of truth

Place the Docusaurus project in a dedicated directory (for example `site/`) with its own `package.json` and lockfile. Configure the docs plugin to read the repository `docs/` directory in place rather than copying. The LikeC4 model stays under `docs/architecture/`. Generated components and the build output are ignored, not committed. Pages outside `docs/` (ARCHITECTURE.md, README) are surfaced through a minimal wrapper or a documented link strategy chosen in the spike. Do not publish `docs/research` or other material not intended as public unless reviewed.

Broken-link checking uses Docusaurus's own `onBrokenLinks: throw`; links must also keep working on GitHub. Where both cannot hold, prefer GitHub-correct relative Markdown links and fix on the site side, not the reverse.

### 3. Pinned, frozen dependencies

Use the Devbox Node runtime and `npm ci` from a committed lockfile. No `npx`/latest, no second bootstrap in CI. Record Docusaurus and LikeC4 versions, license ownership and the excluded-from-runtime-images statement in the contributor guide. Dependency updates flow through the existing Renovate setup if it can manage the lockfile; otherwise document the manual process and extend `scripts/check-dependencies.sh` only if needed.

### 4. Build and deploy workflow

A workflow builds the site on pull requests and pushes affecting docs, model or site files, and deploys only from `main` using `actions/upload-pages-artifact` and `actions/deploy-pages`, with pinned action versions following existing repository conventions. Permissions: read-only by default, `pages: write` and `id-token: write` on the deploy job only, using the `github-pages` environment. No secrets or tokens beyond the built-in. The build runs through the shared Devbox/Task path used locally; add at most one public task (for example a docs site build/preview) with a table entry in docs/development.md. Existing scope classification must treat site/model/doc-only changes as not requiring live acceptance without weakening mixed-change coverage.

Pages must be enabled by a maintainer with "GitHub Actions" as source; the change documents this and the deploy job fails visibly if not enabled. Rollback: disable Pages or revert the workflow.

### 5. Public exposure review

Because the site is public, review published docs and the model for sensitive content before first deploy, and publish an allowlist of docs sections rather than everything by default.

## Risks / Trade-offs

- LikeC4 embedding in Docusaurus may not work or be fragile → feasibility gate first; stop on failure.
- Large dependency tree and slow builds → keep it out of runtime images; cache npm by lockfile in CI.
- Link rot between GitHub and site rendering → strict broken-link build plus GitHub-first link style.
- Accidental publication of internal material → allowlist and pre-deploy review.
- Pages requires a maintainer setting → documented prerequisite; fail clearly.
- Version drift between site and tagged releases → only `main` is published; sources remain per tag.

## Migration Plan

Land the spike and site scaffold, then the deploy workflow behind a successful PR build, then enable Pages and verify the live URL. Rollback removes the workflow and site directory; no runtime migration or release is involved.

## Acceptance criteria

- A LikeC4 view renders and navigates inside the built site, served under `/Konstapel/` as static files.
- Site builds from a clean Devbox environment with a frozen lockfile; broken links fail the build.
- Pull requests build without deploying; `main` deploys with only the documented permissions.
- Published pages match an explicit allowlist; README, ARCHITECTURE.md and docs index link to the site while remaining readable without it.
- Docs-, model- and site-only changes do not launch live acceptance; mixed runtime changes still do.
- Contributor docs cover authoring, preview, base path, enabling Pages, rollback and dependency ownership.
- `add-architecture-diagrams` is updated to match (no SVG export requirement).
