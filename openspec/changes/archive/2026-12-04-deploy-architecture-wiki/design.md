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

### 2. Layout, source of truth and published content

Place the Docusaurus project in `site/` with its own `package.json` and lockfile. Configure the docs plugin to read the repository `docs/` directory in place rather than copying. The LikeC4 model stays under `docs/architecture/`. Generated components and the build output are ignored, not committed.

**Explicit allowlist.** Only listed pages are published: operator and integration guides, architecture, provider authoring and protocol documentation, development, charts, images and releases, plus ARCHITECTURE.md and vision.md. Research, historical validation records and release-readiness are excluded from site navigation initially, and nothing is published by default. Implementation-status notices stay visible on published pages, especially for planned or partial capabilities, so the site never reads as more complete than the code.

**Root documents and OpenSpec.** ARCHITECTURE.md and vision.md are surfaced through a defined mechanism chosen in implementation (a wrapper or build-time staging, not a hand-maintained copy). OpenSpec specs and changes are not duplicated; links to them are rewritten to GitHub, pinned to the source revision the site is built from where practical, so published documentation does not silently reference different content on main. Links are validated after this transformation, and Docusaurus `onBrokenLinks: throw` plus a link-check report are produced for the review package. Links must also keep working on GitHub: prefer GitHub-correct relative Markdown and transform at build time.

### 3. Pinned, frozen dependencies

Use the Devbox Node runtime and `npm ci` from a committed lockfile. No `npx`/latest, no second bootstrap in CI. Record Docusaurus and LikeC4 versions, license ownership and the excluded-from-runtime-images statement in the contributor guide. Dependency updates are automated through Renovate as described in decision 6; extend `scripts/check-dependencies.sh` only if needed.

### 4. Build and deploy workflow with an approval gate

A workflow builds the site on pull requests and on pushes affecting docs, model or site files, and uploads the built site as a downloadable artifact. Deployment uses `actions/upload-pages-artifact` and `actions/deploy-pages` with pinned action versions following repository conventions, and the deploy job runs only from `main` and only when the repository variable `DOCS_DEPLOY_APPROVED` is `true`. The variable is set only by the maintainer after reviewing the package in decision 5; until then the deploy job is skipped even after the preparation work merges. Once approved, ordinary documentation updates deploy automatically through the reviewed workflow. Permissions are read-only by default, with `pages: write` and `id-token: write` on the deploy job only, using the `github-pages` environment. No secrets beyond the built-in token.

The build runs through the shared Devbox path used locally (`scripts/docs-site.sh`, `task docs:preview` already exists). Site, model and documentation changes run the site build and link check in the existing check/CI composition. Existing scope classification must treat docs/model/site-only changes as not requiring live acceptance without weakening mixed-change coverage. Pages is enabled with the GitHub Actions source; rollback is disabling the variable or Pages, or reverting the workflow.

### 5. Public exposure review and approval package

Because the site is public, a building site does not authorize deployment. The preparation work delivers a review package: a locally reviewable build (`task docs:preview`) or downloadable CI artifact, the exact publication allowlist, and the link-check results. The maintainer reviews it and approves the first public deployment by setting `DOCS_DEPLOY_APPROVED`. Before that review the C4 views must clearly distinguish implemented, partial and planned capabilities with textual labels, not colour alone.

### 6. Dependency maintenance

Extend `renovate.json` so `site/package.json` and `site/package-lock.json` update together (including `likec4`, Docusaurus and React), and verify, for example with a Renovate dry run or a representative update, that update PRs run the site build and documentation checks. Automated maintenance is preferred over a manual exception. Node itself stays an exact Devbox pin.

### 7. Logos from the branding source

`docs/assets/branding` is the source of truth. The build copies the light and dark logos into ignored static inputs of the site (generated at build time), so there are no committed duplicates and no cross-directory symlinks. Alt text is preserved on the navbar logo. The previously committed `site/static/img` copies are removed.

## Risks / Trade-offs

- LikeC4 embedding in Docusaurus may not work or be fragile → feasibility gate first; stop on failure.
- Large dependency tree and slow builds → keep it out of runtime images; cache npm by lockfile in CI.
- Link rot between GitHub and site rendering → strict broken-link build plus GitHub-first link style.
- Accidental publication of internal material → explicit allowlist, review package and a maintainer-controlled deploy gate.
- Pages and the approval variable are maintainer settings → documented; the deploy job is skipped, not failing, until approved.
- Version drift between site and tagged releases → only `main` is published; sources remain per tag.

## Migration Plan

Land the spike and site scaffold, then the content allowlist and review package, then the deploy workflow with the gate off. After the maintainer reviews the package and sets `DOCS_DEPLOY_APPROVED`, verify the live URL. Rollback removes the workflow and site directory; no runtime migration or release is involved.

## Acceptance criteria

- A LikeC4 view renders and navigates inside the built site, served under `/Konstapel/` as static files.
- Site builds from a clean Devbox environment with a frozen lockfile; broken links fail the build.
- Pull requests build without deploying; `main` deploys with only the documented permissions.
- Published pages match an explicit allowlist; README, ARCHITECTURE.md and docs index link to the site while remaining readable without it.
- Docs-, model- and site-only changes do not launch live acceptance; mixed runtime changes still do.
- Contributor docs cover authoring, preview, base path, the approval gate, rollback and dependency ownership.
- Only allowlisted pages are published; excluded sections do not appear in navigation; status notices for planned or partial capabilities remain visible; OpenSpec links point to GitHub (at the source revision where practical) and pass the post-transformation link check.
- The deploy job does not run until the maintainer sets `DOCS_DEPLOY_APPROVED`; a review package (build or CI artifact, allowlist, link-check results) exists before approval; after approval documentation updates deploy automatically.
- Renovate updates the site manifest and lockfile together and those updates run the site build and documentation checks.
- Logos are copied from `docs/assets/branding` at build time with no committed duplicates, and alt text is preserved.
- The C4 views clearly distinguish implemented, partial and planned capabilities before publication.
- `add-architecture-diagrams` is updated to match (no SVG export requirement).
