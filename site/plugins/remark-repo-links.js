// Remark plugin for the documentation site.
//
// Relative links in a published document are handled by where they point:
//   - a published (staged) document: left alone, Docusaurus resolves it;
//   - any other file or directory that exists in the repository: rewritten to a
//     GitHub URL pinned to the source revision (options.ref);
//   - something that does not exist: the build fails with the file and link.
// Every decision is recorded in options.reportFile for the review package.
const fs = require('node:fs');
const path = require('node:path');

const SCHEME = /^[a-z][a-z0-9+.-]*:/i;

function classify({href, repoPath, stagedRoot, repoRoot}) {
  if (!href || href.startsWith('#') || href.startsWith('/') || href.startsWith('//') || SCHEME.test(href)) {
    return {kind: 'external-or-anchor'};
  }
  const m = href.match(/^([^#?]*)([?#].*)?$/);
  const rel = decodeURI(m[1]);
  const suffix = m[2] || '';
  const target = path.posix.normalize(path.posix.join(path.posix.dirname(repoPath), rel)).replace(/\/$/, '');
  if (target.startsWith('..') || path.posix.isAbsolute(target)) {
    return {kind: 'broken', target, reason: 'escapes the repository'};
  }
  const stagedFile = path.join(stagedRoot, target);
  if (fs.existsSync(stagedFile) && fs.statSync(stagedFile).isFile()) return {kind: 'published', target};
  const repoFile = path.join(repoRoot, target);
  if (!fs.existsSync(repoFile)) return {kind: 'broken', target, reason: 'target does not exist in the repository'};
  return {kind: 'github', target, suffix, isDir: fs.statSync(repoFile).isDirectory()};
}

module.exports = function remarkRepoLinks(options) {
  const {stagedRoot, repoRoot, ref, repo = 'backend-bunny/Konstapel', reportFile} = options;
  const entries = [];
  const report = () => {
    if (!reportFile) return;
    fs.mkdirSync(path.dirname(reportFile), {recursive: true});
    fs.writeFileSync(reportFile, JSON.stringify({ref, repo, links: entries}, null, 2) + '\n');
  };
  return (tree, file) => {
    const repoPath = path.relative(stagedRoot, file.path).split(path.sep).join('/');
    const definitions = [];
    const walk = (node) => {
      if ((node.type === 'link' || node.type === 'definition') && typeof node.url === 'string') {
        const res = classify({href: node.url, repoPath, stagedRoot, repoRoot});
        if (res.kind === 'broken') {
          throw new Error(`${repoPath}: broken link "${node.url}" (${res.reason}: ${res.target})`);
        }
        if (res.kind === 'github') {
          const url = `https://github.com/${repo}/${res.isDir ? 'tree' : 'blob'}/${ref}/${res.target}${res.suffix}`;
          entries.push({file: repoPath, href: node.url, kind: 'github', url});
          node.url = url;
        } else if (res.kind === 'published') {
          entries.push({file: repoPath, href: node.url, kind: 'published', target: res.target});
        }
      }
      if (node.type === 'image' && typeof node.url === 'string' && !SCHEME.test(node.url) && !node.url.startsWith('/')) {
        throw new Error(`${repoPath}: relative image "${node.url}" is not supported by the publication allowlist`);
      }
      if (node.children) node.children.forEach(walk);
    };
    walk(tree);
    report();
  };
};

module.exports.classify = classify;
