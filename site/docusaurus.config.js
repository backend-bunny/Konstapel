// @ts-check
const path = require('node:path');
const {execSync} = require('node:child_process');

const repoRoot = path.resolve(__dirname, '..');
const stagedRoot = path.join(__dirname, '.staged');

// Links to unpublished repository content point at this revision on GitHub so the
// site never silently references different content on main. Override in CI with
// DOCS_SOURCE_REF (a commit SHA that exists on GitHub); falls back to main.
function sourceRef() {
  if (process.env.DOCS_SOURCE_REF) return process.env.DOCS_SOURCE_REF;
  try {
    return execSync('git rev-parse HEAD', {cwd: repoRoot, stdio: ['ignore', 'pipe', 'ignore']}).toString().trim();
  } catch {
    return 'main';
  }
}

/** @type {import('@docusaurus/types').Config} */
module.exports = {
  title: 'Konstapel',
  url: 'https://backend-bunny.github.io',
  baseUrl: '/Konstapel/',
  onBrokenLinks: 'throw',
  onBrokenAnchors: 'throw',
  // The repository documents are plain CommonMark, not MDX.
  markdown: {format: 'detect', hooks: {onBrokenMarkdownLinks: 'throw'}},
  presets: [
    [
      'classic',
      {
        // Only the allowlisted documents staged by scripts/stage-docs.mjs are published.
        docs: {
          path: '.staged',
          routeBasePath: 'docs',
          beforeDefaultRemarkPlugins: [
            [
              require('./plugins/remark-repo-links'),
              {stagedRoot, repoRoot, ref: sourceRef(), reportFile: path.join(__dirname, 'link-report.json')},
            ],
          ],
        },
        blog: false,
        theme: {customCss: './src/css/custom.css'},
      },
    ],
  ],
  themeConfig: {
    colorMode: {respectPrefersColorScheme: true},
    navbar: {
      title: 'Konstapel',
      logo: {alt: 'Konstapel', src: 'img/logo-light.svg', srcDark: 'img/logo-dark.svg'},
      items: [
        {to: '/docs/ARCHITECTURE', label: 'Documentation', position: 'left'},
        {to: '/architecture/', label: 'Architecture views', position: 'left'},
      ],
    },
  },
};
