// Copy the allowlisted documentation into the ignored site/.staged directory,
// preserving the repository layout so relative links keep resolving. Fails if an
// allowlist entry is missing or not Markdown. Nothing outside the allowlist is staged.
import {cpSync, existsSync, mkdirSync, readFileSync, rmSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const site = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const root = resolve(site, '..');
const staged = join(site, '.staged');

export function readAllowlist(file = join(site, 'publish-allowlist.txt')) {
  return readFileSync(file, 'utf8')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'));
}

export function stage() {
  const entries = readAllowlist();
  const problems = [];
  const seen = new Set();
  for (const e of entries) {
    if (seen.has(e)) problems.push(`duplicate allowlist entry: ${e}`);
    seen.add(e);
    if (!e.endsWith('.md')) problems.push(`not a Markdown file: ${e}`);
    else if (e.startsWith('/') || e.includes('..')) problems.push(`not a repo-relative path: ${e}`);
    else if (!existsSync(join(root, e))) problems.push(`missing file: ${e}`);
  }
  if (problems.length) {
    console.error('publish-allowlist.txt problems:\n  ' + problems.join('\n  '));
    process.exit(1);
  }
  rmSync(staged, {recursive: true, force: true});
  for (const e of entries) {
    mkdirSync(dirname(join(staged, e)), {recursive: true});
    cpSync(join(root, e), join(staged, e));
  }
  console.log(`staged ${entries.length} allowlisted documents into site/.staged`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) stage();
