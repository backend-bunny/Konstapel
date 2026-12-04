// Run with: node --test site/plugins/remark-repo-links.test.js
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {classify} = require('./remark-repo-links.js');

const repoRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'repo-'));
const stagedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'staged-'));
for (const f of ['docs/a.md', 'docs/secret.md', 'openspec/specs/x/spec.md', 'vision.md']) {
  fs.mkdirSync(path.dirname(path.join(repoRoot, f)), {recursive: true});
  fs.writeFileSync(path.join(repoRoot, f), 'x');
}
fs.mkdirSync(path.join(repoRoot, 'scripts'));
for (const f of ['docs/a.md', 'vision.md']) {
  fs.mkdirSync(path.dirname(path.join(stagedRoot, f)), {recursive: true});
  fs.writeFileSync(path.join(stagedRoot, f), 'x');
}
const c = (href, repoPath = 'docs/a.md') => classify({href, repoPath, stagedRoot, repoRoot});

test('published document and anchor', () => {
  assert.strictEqual(c('../vision.md#top').kind, 'published');
  assert.strictEqual(c('a.md').kind, 'published');
});
test('unpublished file and directory become GitHub links with suffix', () => {
  assert.deepStrictEqual(c('secret.md#s'), {kind: 'github', target: 'docs/secret.md', suffix: '#s', isDir: false});
  assert.strictEqual(c('../openspec/specs/x/spec.md').kind, 'github');
  assert.strictEqual(c('../scripts/').isDir, true);
});
test('missing target and escape are broken', () => {
  assert.strictEqual(c('nope.md').kind, 'broken');
  assert.strictEqual(c('../../outside.md').kind, 'broken');
});
test('external, root-absolute and anchors are untouched', () => {
  for (const h of ['https://x.y/z', 'mailto:a@b.c', '#frag', '/abs', '//cdn/x']) {
    assert.strictEqual(c(h).kind, 'external-or-anchor');
  }
});
