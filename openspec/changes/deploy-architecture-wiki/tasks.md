# Tasks

## 1. Feasibility and pinned tooling

- [x] 1.1 In a spike, render a LikeC4 view inside a minimal Docusaurus page using both React and web-component embedding; verify interactive navigation and assets under base URL `/Konstapel/` served as static files, choose one form and record versions, commands and limits in the PR. Stop adoption and report if neither works.
  <!-- agent: tier=standard risk=medium -->
- [ ] 1.2 Create the site directory with a locked `package.json`/lockfile on the Devbox Node pin, ignore generated output, and verify `npm ci` plus the build succeed from a clean checkout without touching runtime image inputs.
  <!-- agent: tier=standard risk=medium -->

## 2. Site content

- [ ] 2.1 Configure the docs plugin to read `docs/` in place with a reviewed publish allowlist, strict broken-link checking and a defined handling for ARCHITECTURE.md/README; verify a deliberately broken link fails the build and allowlisted pages render.
  <!-- agent: tier=standard risk=medium -->
- [ ] 2.2 Embed the architecture views from the shared model (coordinated with `add-architecture-diagrams`) on an architecture page; verify the views render and navigate in the built site and that GitHub-readable prose remains in ARCHITECTURE.md.
  <!-- agent: tier=standard risk=medium -->
- [ ] 2.3 Review published pages and model for sensitive or unreviewed internal content; verify the allowlist matches the reviewed set and record the review in the PR.
  <!-- agent: tier=deep risk=medium reason="Public exposure of repository documentation" -->

## 3. Build, CI and deployment

- [ ] 3.1 Add the Task workflow (at most one public task) that builds and previews the site through Devbox, update the docs/development.md table, and verify the documented command works from a clean pinned environment.
  <!-- agent: tier=standard risk=medium -->
- [ ] 3.2 Add the Pages workflow: build on PRs, deploy only from `main`, pinned actions, deploy-job-only `pages: write`/`id-token: write`; verify a PR build runs without deploying and review permissions against repository conventions.
  <!-- agent: tier=deep risk=medium reason="CI permissions and publication boundary" -->
- [ ] 3.3 Extend scope classification only as needed so docs/model/site-only changes skip live acceptance; add classifier cases for docs-only and mixed runtime changes and verify they pass.
  <!-- agent: tier=standard risk=medium -->

## 4. Documentation and rollout

- [ ] 4.1 Write the contributor guide (authoring, local preview, base path, dependency ownership and licenses, enabling Pages with the GitHub Actions source, rollback) and link the site from README, ARCHITECTURE.md and docs/README.md; verify links resolve on GitHub and in the built site.
  <!-- agent: tier=standard risk=low -->
- [ ] 4.2 Update `add-architecture-diagrams` artifacts to remove the SVG export and stale-output requirements and record the 1.61.1 finding; verify `openspec validate add-architecture-diagrams` passes.
  <!-- agent: tier=standard risk=low -->
- [ ] 4.3 After a maintainer enables Pages, merge and verify the live URL serves pages and interactive views; record evidence against the acceptance criteria.
  <!-- agent: tier=standard risk=low -->

## Workflow follow-up

- Archive after implementation and review satisfy the design's acceptance criteria.
