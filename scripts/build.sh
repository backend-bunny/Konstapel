#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# `scripts/build.sh archives [DIR]` builds the four native archives instead
# (scripts/package-archives.sh).
if [ "${1:-}" = archives ]; then
  exec bash scripts/package-archives.sh "${2:-bin/archives}"
fi
sh scripts/check-version.sh
version=$(cat VERSION)
mkdir -p bin
go build -ldflags "-X main.version=$version" -o bin/konstapel ./cmd/konstapel
go build -ldflags "-X main.version=$version" -o bin/kubectl-konstapel ./cmd/kubectl-konstapel
go build -o bin/konstapel-provider ./cmd/konstapel-provider
hash=$(sha256sum bin/konstapel-provider | cut -d ' ' -f1)
jq -n --arg version "$version" --arg hash "$hash" '{metadata:{id:"konstapel-kyverno",description:"Bounded modern Kyverno evidence provider",version:$version,types:["pvp"]},executablePath:"konstapel-provider",sha256:$hash,configuration:((["root","output","namespace","owner"] | map({name:.,required:true})) + (["action","capture"]|map({name:.,required:false})))}' > bin/c2p-konstapel-kyverno-manifest.json
# The konstapel-trivy/v1 package reader (add-trivy-vulnerability-assessment
# 3.14): the same executable converts retained Trivy packages offline. The
# only option is the package's capture, so this entry cannot render policy
# or run an assessment. It is not Trivy support.
jq -n --arg version "$version" --arg hash "$hash" '{metadata:{id:"konstapel-trivy",description:"Offline conversion of retained konstapel-trivy/v1 packages only; Trivy assessment is not supported",version:$version,types:["pvp"]},executablePath:"konstapel-provider",sha256:$hash,configuration:[{name:"capture",required:true}]}' > bin/c2p-konstapel-trivy-manifest.json
