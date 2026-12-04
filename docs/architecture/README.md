# Architecture model and documentation site

`model.c4` is the single [LikeC4](https://likec4.dev) source for Konstapel's
architecture views. The documentation site under `site/` renders those views
interactively inside a [Docusaurus](https://docusaurus.io) site. Planning:
`openspec/changes/deploy-architecture-wiki`.

## Toolchain (pinned)

| Component | Version | Owner and licence |
| --- | --- | --- |
| Node.js | 24.22.3 (`nodejs@24.22.3` in `devbox.json`, locked in `devbox.lock`) | Devbox |
| Docusaurus (`@docusaurus/core`, `preset-classic`) | 3.10.2 | `site/package-lock.json`, MIT |
| LikeC4 (`likec4`) | 1.61.1 | `site/package-lock.json`, MIT |
| React / React DOM | 19.3.1 | `site/package-lock.json`, MIT |

The lockfile resolves about 1,370 packages; their licences are mostly MIT, ISC,
BSD and Apache-2.0, with 12 MPL-2.0 packages and single CC-BY-4.0 and
Python-2.0 packages. They are build tooling and bundled client libraries; none
enter a runtime image or release artifact.

## Commands

Run inside Devbox (`devbox run -- ...` or with direnv):

```sh
task docs:preview            # validate, generate, build and serve http://127.0.0.1:3000/Konstapel/
PORT=4000 task docs:preview  # another port
scripts/docs-site.sh build   # build only; output in site/build (ignored)
```

`scripts/docs-site.sh` runs `npm ci` from the lockfile, `likec4 validate`,
`likec4 codegen react` into `site/src/generated` (ignored), then
`docusaurus build`. It refuses to run if any parent directory contains an empty
or invalid `package.json`, because LikeC4's bundler fails on it with an obscure
JSON error.

## Findings from the feasibility spike

- **No SVG export.** LikeC4 1.61.1's `likec4 export` supports only png, jpg,
  json, drawio and markdown, so the original plan of committed SVGs is not
  possible with the pinned release. The interactive site is the primary output.
- **React embedding works.** `likec4 codegen react` emits a component whose
  `LikeC4View` renders inside a Docusaurus page (client-only, via
  `BrowserOnly`) under the base URL `/Konstapel/`. Pages and assets load as
  static files; unknown paths return 404. The `browser` prop opens LikeC4's
  full viewer with view navigation, back/forward, search and diagram/graph
  toggle, and drilling from the landscape view into the `containers` view works.
- **Brand colours.** The site theme (`site/src/css/custom.css`) and the model's
  element colours use the logo palette from
  [`docs/assets/branding`](../assets/branding/README.md): navy `#172D45`, gold
  `#D8AB59`, warm white `#FFF9EF`. The navbar swaps the light and dark logo
  files (copied from `docs/assets/branding` into the ignored `site/static/img` on every
  build by `scripts/docs-site.sh`; there are no committed copies, so change logos only
  in `docs/assets/branding`), and the view follows the site's colour mode. Reviewed in light and dark.
- **Web components not evaluated.** React embedding met the gate, so the
  web-component form was not compared.
- **Dependency audit.** `npm audit` reports 23 findings (16 critical), all in
  build-time or dev-server packages (`tinypool`, `websocket-driver`,
  `serialize-javascript` and their dependents). They affect the build and
  `docusaurus serve` on a developer machine or CI runner processing trusted
  repository content, not the published static pages. Track them through
  dependency updates rather than `npm audit fix --force`, which would downgrade
  Docusaurus.

## Base path

The site is served at `https://backend-bunny.github.io/Konstapel/`, so
`site/docusaurus.config.js` sets `baseUrl: '/Konstapel/'`; a project repository's
GitHub Pages site always lives under its repository name. This is kept for now.

**Improvement once a custom domain exists:** the site would be served from the
root, so change `baseUrl` to `/`, set `url` to the new origin, and configure the
domain in the repository's Pages settings. Consider reading `baseUrl` from an
environment variable at that point so preview and deployment can differ.
Nothing else in the model or documents depends on the base path.
