# Tasks

## 1. Feasibility and pinned tooling

- [x] 1.1 In a spike, render a LikeC4 view inside a minimal Docusaurus page using both React and web-component embedding; verify interactive navigation and assets under base URL `/Konstapel/` served as static files, choose one form and record versions, commands and limits in the PR. Stop adoption and report if neither works.
  <!-- agent: tier=standard risk=medium -->
- [x] 1.2 Create the site directory with a locked `package.json`/lockfile on the Devbox Node pin, ignore generated output, and verify `npm ci` plus the build succeed from a clean checkout without touching runtime image inputs.
  <!-- agent: tier=standard risk=medium -->

## 2. Site content

- [x] 2.1 Configure the docs plugin to read `docs/` in place with the explicit publish allowlist (operator and integration guides, architecture, provider authoring and protocol documentation, development, charts, images, releases, plus ARCHITECTURE.md and vision.md; research, historical validation records and release-readiness excluded from navigation), rewrite OpenSpec links to GitHub pinned to the source revision where practical, keep implementation-status notices visible, and enable strict link checking after transformation; verify a deliberately broken link fails the build, excluded pages are absent from navigation and allowlisted pages render.
  <!-- agent: tier=standard risk=medium -->
- [x] 2.2 Embed the architecture views from the shared model (coordinated with `add-architecture-diagrams`) on an architecture page; verify the views render and navigate in the built site and that GitHub-readable prose remains in ARCHITECTURE.md.
  <!-- agent: tier=standard risk=medium -->
- [ ] 2.3 Prepare the review package for the maintainer's approval: a locally reviewable build or downloadable CI artifact, the exact publication allowlist and the post-transformation link-check results, after reviewing published pages and the model for sensitive or unreviewed internal content and verifying that the C4 views distinguish implemented, partial and planned capabilities; record the review in the PR and stop for the maintainer's approval. Do not enable deployment.
  <!-- agent: tier=deep risk=medium reason="Public exposure of repository documentation" -->
- [x] 2.4 Make the build copy `docs/assets/branding` logos into ignored site static inputs, remove the committed `site/static/img` copies, keep the navbar alt text, and verify a clean-clone build shows both logos in light and dark with no tracked duplicates or symlinks.
  <!-- agent: tier=standard risk=low -->

## 3. Build, CI and deployment

- [x] 3.1 Wire the site build and link check into the existing check workflow and CI through the shared Devbox path (`task docs:preview` and `scripts/docs-site.sh` already exist; add no further public task unless justified; the build runs as its own `checks`-job step and not inside `task check`, which the release publication job also runs), update docs/development.md, and verify the documented commands work from a clean pinned environment and that a deliberately broken link fails the check.
  <!-- agent: tier=standard risk=medium -->
- [x] 3.2 Add the Pages workflow: build and upload a downloadable artifact on PRs and pushes, deploy only from `main` and only when the repository variable `DOCS_DEPLOY_APPROVED` is `true` (set only by the maintainer), pinned actions, deploy-job-only `pages: write`/`id-token: write`; verify a PR build runs without deploying, that the deploy job is skipped while the variable is unset, and review permissions against repository conventions.
  <!-- agent: tier=deep risk=medium reason="CI permissions and publication boundary" -->
- [x] 3.3 Extend scope classification only as needed so docs/model/site-only changes skip live acceptance; add classifier cases for docs-only and mixed runtime changes and verify they pass.
  <!-- agent: tier=standard risk=medium -->
- [x] 3.4 Extend Renovate so `site/package.json` and `site/package-lock.json` update together, and verify with a dry run or representative update PR that the site build and documentation checks run for them; confirm Node major bumps of the Devbox pin also run the site build.
  <!-- agent: tier=standard risk=medium -->

## 4. Documentation and rollout

- [x] 4.1 Write the contributor guide (authoring, local preview, base path, dependency ownership and licenses, the approval gate and `DOCS_DEPLOY_APPROVED`, the Pages setup (GitHub Actions source, already enabled), rollback) and link the site from README, ARCHITECTURE.md and docs/README.md; verify links resolve on GitHub and in the built site.
  <!-- agent: tier=standard risk=low -->
- [x] 4.2 Update `add-architecture-diagrams` artifacts to remove the SVG export and stale-output requirements and record the 1.61.1 finding; verify `openspec validate add-architecture-diagrams` passes.
  <!-- agent: tier=standard risk=low -->
- [ ] 4.3 After the maintainer reviews the package from 2.3 and sets `DOCS_DEPLOY_APPROVED`, verify the live URL serves the allowlisted pages and interactive views and that ordinary documentation updates deploy automatically; record evidence against the acceptance criteria. This task is the maintainer's to start; automation must not enable the gate.
  <!-- agent: tier=standard risk=low -->

## Workflow follow-up

- Archive after implementation and review satisfy the design's acceptance criteria.
