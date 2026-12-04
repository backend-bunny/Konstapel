#!/usr/bin/env bash
# Build or preview the documentation site (Docusaurus + LikeC4 architecture views).
# Usage: scripts/docs-site.sh build|preview   (PORT=3000 for preview)
# Run inside the Devbox environment so the pinned Node runtime is used.
set -euo pipefail
cd "$(dirname "$0")/.."
mode=${1:-}
case "$mode" in build | preview) ;; *)
  echo "usage: $0 build|preview" >&2
  exit 2
  ;;
esac

# LikeC4's bundler (rolldown) reads every package.json above the installed
# dependencies, so an empty or invalid one in any parent directory fails codegen
# with an obscure JSON error. Fail early with a clear message instead.
dir=$PWD
while [ "$dir" != "/" ]; do
  if [ -f "$dir/package.json" ] && ! jq -e . "$dir/package.json" >/dev/null 2>&1; then
    echo "error: $dir/package.json is empty or invalid JSON; LikeC4 codegen cannot resolve it." >&2
    echo "Remove or fix that file (for example make it {}), then re-run." >&2
    exit 1
  fi
  dir=$(dirname "$dir")
done

cd site
npm ci --ignore-scripts --no-audit --no-fund
export PATH="$PWD/node_modules/.bin:$PATH"
# Logos: docs/assets/branding is the source of truth. Copy them into the ignored
# site static inputs on every build (no committed duplicates, no symlinks).
mkdir -p static/img
cp ../docs/assets/branding/konstapel-logo-light.svg static/img/logo-light.svg
cp ../docs/assets/branding/konstapel-logo-dark.svg static/img/logo-dark.svg
node --test plugins/remark-repo-links.test.js
node scripts/stage-docs.mjs
likec4 validate ../docs/architecture
mkdir -p src/generated
likec4 codegen react ../docs/architecture -o src/generated/likec4.jsx
docusaurus build
if [ "$mode" = preview ]; then
  exec docusaurus serve --no-open --host 127.0.0.1 --port "${PORT:-3000}"
fi
