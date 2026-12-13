# Architecture model and documentation site

This guide explains how the documentation site and the architecture model work. It is for people who write or change documents. The site uses [Docusaurus](https://docusaurus.io). The architecture views use [LikeC4](https://likec4.dev).

The file `model.c4` in this directory is the single source of the architecture views. The site shows these views as interactive diagrams. The plan and the evidence for this work are in the archived OpenSpec change `openspec/changes/archive/2026-12-04-deploy-architecture-wiki`.

**Status:** the site is public at <https://backend-bunny.github.io/Konstapel/>. Every relevant pull request builds and checks it. After a merge to `main`, the `docs` workflow deploys it. See [Publication gate and deployment](#publication-gate-and-deployment). The four architecture views are at <https://backend-bunny.github.io/Konstapel/architecture/>.

## Tools and versions

| Component | Version | Owner and licence |
| --- | --- | --- |
| Node.js | 24.22.3 (`nodejs@24.22.3` in `devbox.json`, locked in `devbox.lock`) | Devbox |
| Docusaurus (`@docusaurus/core`, `preset-classic`) | 3.10.2 | `site/package-lock.json`, MIT |
| LikeC4 (`likec4`) | 1.61.1 | `site/package-lock.json`, MIT |
| React and React DOM | 19.3.1 | `site/package-lock.json`, MIT |

The lockfile has about 1,370 packages. Most licences are MIT, ISC, BSD or Apache-2.0. Twelve packages use MPL-2.0. One package uses CC-BY-4.0 and one uses Python-2.0. These packages are build tools and client libraries. None of them enter a runtime image or a release artifact.

Renovate keeps `site/package.json` and the lockfile in step. It uses three groups: Docusaurus, LikeC4 with React, and other updates. The [development guide](../development.md#dependency-ownership-and-renovate) has the details. The command `task deps:check` fails if a pin and the lockfile differ.

## Write and change documents

Follow these rules when you write or change a document:

1. Write in ASD-STE100 Simplified Technical English. The section "Documentation style" in [AGENTS.md](../../AGENTS.md) has the rule. Use the terms of the [glossary](../glossary.md).
2. Keep the files in the repository. The site reads the Markdown files in place. Do not copy them.
3. Use relative links between documents. They work on GitHub and on the site.
4. Do not rename a heading without a reason. Other documents and the site link to heading anchors. If you rename a heading, change all links to it in the same pull request.
5. Keep the implementation-status words, such as "implemented", "partial" and "planned". They show the reader what is real.
6. Do not edit a generated block by hand. A generated block starts with a comment such as `<!-- BEGIN GENERATED: rpcs -->`.
7. Change logos only in `docs/assets/branding`. The build copies them to the site. The repository has no copies.

To change the architecture views, edit `model.c4` and follow the section [Change the model](#change-the-model).

## Read the views

The model has four views:

- `index` is the system context. It shows the people, Konstapel and the systems around it.
- `containers` shows the executables of Konstapel. A container is an executable program or a data store. It is not always one Pod.
- `providers` shows the inside of the controller. It shows how the controller selects a provider, collects evidence in the scope that the host froze, evaluates it and publishes the package.
- `security` shows who owns each identity and credential of the external providers, and which connections are allowed. The source worker and the evaluator have separate identities. No line joins them. Only the controller calls both.

Each box states its status in its text:

- **Implemented:** the code exists and tests cover it.
- **Partial:** part of the capability exists. The text says which part. A dashed border marks a partial box.
- **Planned:** the capability does not exist. A dashed, lighter border marks a planned box. Trivy is the only planned system.

An arrow with the mark `[...]` stands for more than one relationship. Open the view in the viewer to see each one. Each element and relationship names its source document in its description.

The model describes the contracts of the documents. It does not set new rules.

## Change the model

The model describes the contracts of the documents and the code. It does not set new rules. Follow these rules when you change `model.c4`:

1. **Read the source first.** Read the owning document and the code. Do not guess. An element or a relationship that the code does not support is not implemented.
2. **Define each element and relationship one time.** Use the same name for the same thing in all views. Keep the names and the view identifiers (`index`, `containers`, `providers`, `security`) stable. Other documents link to them.
3. **State the status in the text.** Write `Status: implemented.`, `Status: partial.` or `Status: planned.` in the summary and in the description. Add the tag with the same word. Give a partial or planned box a dashed border. Never use color alone. If only a part is implemented, write which part.
4. **Name the source.** Name the source document or the code package in the description. A reader can then check the claim.
5. **Show only what exists as implemented.** Trivy is the only planned system. Do not show Prowler or another scanner as a supported system.
6. **Do not invent permissions or connections.** A line between two elements means that the documents or the code allow that connection. If two elements have no line, no connection is allowed. For example, no line joins the source worker and the evaluator of an external provider.
7. **Use the C4 words in this way.** A container is an executable program or a data store. It is not always one Pod. The code of the C2P library that the controller runs is a component. The C2P plugin is a separate process.
8. **Keep text short.** Use a short summary in the box. Put the details in the description. A relationship label has a few words. The details panel holds the protocol.

Before you open a pull request:

1. Run `scripts/docs-site.sh build`. The model must pass `likec4 validate`.
2. Run `task docs:preview` and open `/Konstapel/architecture/`. Look at each changed view in the light mode and in the dark mode.
3. Check that each box and each line states its status in the text. Check that a partial or planned part has a dashed border.
4. Ask an owner of the changed area to review the statements about that area. Describe the review in the pull request.

## Preview the site

Run the commands in the Devbox environment. Use `devbox run -- ...` or direnv.

```sh
task docs:preview            # validate, build and serve http://127.0.0.1:3000/Konstapel/
PORT=4000 task docs:preview  # use another port
scripts/docs-site.sh build   # build only, output in site/build (ignored by Git)
```

The script `scripts/docs-site.sh` does these steps:

1. It runs `npm ci` from the lockfile.
2. It copies the logos from `docs/assets/branding` to `site/static/img`.
3. It runs the unit tests of the link plugin.
4. It copies the published documents to `site/.staged`.
5. It runs `likec4 validate` on the model.
6. It runs `likec4 codegen react` to make the view components in `site/src/generated`.
7. It runs `docusaurus build`.

The script stops if a parent directory has an empty or invalid `package.json`. The LikeC4 bundler fails on such a file with an unclear JSON error.

## What happens when the model is not valid

The step `likec4 validate` stops the build with exit code 1. The message names the file, the line and the problem. These cases are tested:

| Problem | Example message |
| --- | --- |
| A syntax error, such as a brace that is not closed | `Line 29: Expecting token of type '}' but found ...` |
| A relationship with a target that does not exist | `Line 16: Could not resolve reference to Referenceable named 'nosuchelement'.` |
| A view that includes an element that does not exist | `Line 21: Validation failed: Element "nosuchelement" is not resolved` |

A valid model passes. To check the model alone, run `scripts/docs-site.sh build` or `task docs:preview`. Fix the line in `model.c4` that the message names, then run the command again.

## What the CI checks

The `checks` job of every pull request runs `scripts/docs-site.sh build`. The job does not run it inside `task check`. The publish workflow runs `task check` in the job that builds and signs the release image. That job must not install the npm packages of the site.

The build fails for each of these problems:

- a broken link, a broken heading anchor or an unknown route.
- an invalid model.
- a link to a file that does not exist.
- a change to `site/package-lock.json` during the build.

## Which documents are published

Only the files in [`site/publish-allowlist.txt`](../../site/publish-allowlist.txt) are published. A change to this list is a publication decision. A reviewer must approve it. These documents are not in the list: research notes, historical validation records, the release-readiness record, agent routing and the changelog.

The script `site/scripts/stage-docs.mjs` copies the listed files to `site/.staged`. It keeps the layout of the repository, so relative links continue to work. The script stops the build if an entry is missing, appears two times, or is not a Markdown file.

## How links are handled

The plugin `site/plugins/remark-repo-links.js` checks each relative link:

- A link to a published page stays as it is. Docusaurus resolves it.
- A link to another file or directory in the repository becomes a GitHub link. Examples are OpenSpec specifications, scripts and source code. The link points to a fixed revision of the repository.
- A link to something that does not exist stops the build. The message names the file and the link.

The revision is the current commit. In CI, the variable `DOCS_SOURCE_REF` holds the commit of the pull request. The commit must exist on GitHub. Without this, a preview of an unpushed commit links to missing content.

The plugin writes each decision to `site/link-report.json`. Git ignores this file. It is the link-check result in the review package.

## Publication gate and deployment

The workflow `.github/workflows/docs.yml` builds the site for each pull request and each `main` push that changes the documents, the site, the helper script or the Devbox pins. It uploads the artifact `docs-review-package` with three items:

- the built site (`build/`).
- the exact publication list (`publish-allowlist.txt`).
- the link-check report (`link-report.json`).

The build job has read-only permissions.

**The site is not deployed until the maintainer approves.** The `deploy` job runs only for `main`. It also needs the repository variable `DOCS_DEPLOY_APPROVED` to be `true`. If the variable has another value or does not exist, GitHub skips the job. The build and the artifact upload still run.

The `deploy` job is the only job with `pages: write` and `id-token: write`. It uses the `github-pages` environment, which accepts only `main`. A pull request cannot deploy. No file in the repository sets the variable. Tests in `scripts/ci/test_acceptance.py` check the gate, the permission scope and this rule.

To approve the first deployment, follow these steps:

1. Download `docs-review-package` from a workflow run on `main`.
2. Review the site, the publication list and the link report.
3. Open *Settings → Secrets and variables → Actions → Variables*. Set `DOCS_DEPLOY_APPROVED` to `true`.
4. Run the workflow, or push a change to the documents.

After the approval, each change to the documents on `main` deploys without more steps. The Pages source is *GitHub Actions*. The site address is `https://backend-bunny.github.io/Konstapel/`.

## Stop publishing or roll back

- To stop new deployments, set `DOCS_DEPLOY_APPROVED` to any other value, or delete it. The deployed site stays online.
- To remove the site, also disable Pages in the repository settings.
- To roll back one change, revert the pull request that made it. The next deployment replaces the site.

## Base path

GitHub serves a project site under the name of the repository. For this reason, `site/docusaurus.config.js` sets `baseUrl: '/Konstapel/'`. We keep this setting for now.

**Planned improvement:** when the project has a custom domain, GitHub serves the site from the root. Then make these changes:

1. Set `baseUrl` to `/`.
2. Set `url` to the new address.
3. Add the domain in the Pages settings of the repository.

At that time, consider reading `baseUrl` from an environment variable. A preview and a deployment can then use different values. No other part of the model or of the documents depends on the base path.

## Findings from the first feasibility test

- **No SVG export.** The command `likec4 export` in LikeC4 1.61.1 can make PNG, JPEG, JSON, DrawIO and Markdown. It cannot make SVG. The plan for committed SVG files is therefore not possible. The interactive site is the main output.
- **React embedding works.** The command `likec4 codegen react` makes a component. The component `LikeC4View` renders in a Docusaurus page under `/Konstapel/`. The page loads the component in the browser only (`BrowserOnly`). The `browser` property opens the full LikeC4 viewer. The viewer has navigation, back and forward, search and a diagram or graph switch. The reader can go from the landscape view to the `containers` view.
- **Brand colors.** The site theme (`site/src/css/custom.css`) and the element colors in the model use the palette of the logo: navy `#172D45`, gold `#D8AB59` and warm white `#FFF9EF`. The navbar shows the light or the dark logo. The view follows the color mode of the site. The test covered both modes.
- **Web components were not tested.** React met the requirements, so we did not compare the web-component form.
- **Dependency audit.** The command `npm audit` reports 23 findings, and 16 are critical. All findings are in build-time or development-server packages: `tinypool`, `websocket-driver`, `serialize-javascript` and the packages that use them. They affect the build and `docusaurus serve` on a trusted machine. They do not affect the published static pages. Fix them with normal dependency updates. Do not run `npm audit fix --force`, because it installs an older Docusaurus.
