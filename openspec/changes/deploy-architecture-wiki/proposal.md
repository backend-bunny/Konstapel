# Proposal

## Why

`add-architecture-diagrams` planned committed SVG exports, but the pinned LikeC4 release (1.61.1) has no SVG export: `likec4 export` supports only png, jpg, json, drawio and markdown. LikeC4's strength is interactive views, which GitHub Markdown cannot host. A Docusaurus site on GitHub Pages gives readers a navigable documentation site, familiar to the team from other work, with live architecture diagrams rendered from the same LikeC4 model and no second diagram source.

## What Changes

- Add a Docusaurus site that publishes selected repository documentation and embeds interactive LikeC4 views (React or web components generated from the shared model).
- Gate adoption on a feasibility spike: a LikeC4 view must render, navigate and load assets inside a Docusaurus page under the `/Konstapel/` base path. If it cannot, stop and record the failure rather than switching tools silently.
- Build the site with the Devbox-pinned Node runtime and a frozen npm lockfile; deploy to GitHub Pages from CI on merge to `main` using the official Pages actions with least-privilege permissions. Pull requests build but never deploy.
- Keep `docs/` Markdown as the source of truth. The site consumes it without duplicating files, and the docs remain readable on GitHub.
- Link the published site from README, ARCHITECTURE.md and `docs/README.md`. ARCHITECTURE.md stays readable without the site.
- Revise `add-architecture-diagrams`: drop committed SVG export and its stale-output check, and keep the shared model, views, status labels and review criteria. Validation becomes `likec4 validate` plus a successful site build.
- Document authoring, local preview, base path, deployment, rollback (unpublish) and the one-time maintainer action of enabling Pages with the "GitHub Actions" source.

A GitHub Wiki, per-release versioned sites, search services and custom domains are out of scope.

## Capabilities

### New Capabilities

None. This is documentation tooling and CI; no runtime or controller behavior changes. `skip_specs: true` is set.

### Modified Capabilities

None. Provider, assessment and deployment contracts remain owned by their existing specifications.

## Impact

- `.github/workflows`: Pages build/deploy workflow; `pages: write` and `id-token: write` only on the deploy job.
- `devbox.json`/`devbox.lock` (Node pin) and a site directory with an npm lockfile (Docusaurus, LikeC4). These stay out of runtime images and the release process.
- Documentation: README, ARCHITECTURE.md, docs index, `docs/development.md`; relative links in published docs must resolve on both GitHub and the site.
- `add-architecture-diagrams` artifacts need updating, and its task 1.1 outcome (no SVG export) is recorded there.
- The site is public: reviewing that published pages and the model contain nothing sensitive is a precondition for the first deploy.
- Only the latest `main` is published. Tagged versions keep the sources in the repository.
