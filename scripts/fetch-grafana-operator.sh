#!/usr/bin/env bash
# Verify the vendored Grafana Operator GrafanaDashboard CRD
# (testdata/charts/grafana-operator) that chart tests validate rendered
# GrafanaDashboard objects against. Default: check the file against the pins in
# scripts/runtime.env.
# With --refresh: download crds.yaml of KONSTAPEL_GRAFANA_OPERATOR_VERSION from
# the release, replace the vendored file and print the new checksums to put in
# runtime.env (Renovate bumps the version; this refreshes what goes with it).
# With --install: download the release's kustomize-namespace_scoped.yaml, verify
# KONSTAPEL_GRAFANA_OPERATOR_INSTALL_SHA256 and print its path (cached in tools/).
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/runtime.env
dir=testdata/charts/grafana-operator
file=$dir/grafana.integreatly.org_grafanadashboards.yaml
release="https://github.com/grafana/grafana-operator/releases/download/${KONSTAPEL_GRAFANA_OPERATOR_VERSION}"
# The one CRD document of crds.yaml that defines GrafanaDashboard.
extract() { awk 'BEGIN{RS="\n---\n"} /name: grafanadashboards\.grafana\.integreatly\.org/{printf "%s\n",$0}' "$1"; }
sha() { sha256sum "$1" | cut -d' ' -f1; }
if [[ ${1:-} == --refresh ]]; then
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  curl -fLsS --retry 3 "$release/crds.yaml" -o "$tmp/crds.yaml"
  extract "$tmp/crds.yaml" > "$file"
  echo "KONSTAPEL_GRAFANA_OPERATOR_CRDS_SHA256=$(sha "$tmp/crds.yaml")"
  echo "KONSTAPEL_GRAFANA_OPERATOR_DASHBOARD_CRD_SHA256=$(sha "$file")"
  exit 0
fi
if [[ ${1:-} == --install ]]; then
  mkdir -p tools
  manifest="tools/grafana-operator-install-${KONSTAPEL_GRAFANA_OPERATOR_VERSION}-${KONSTAPEL_GRAFANA_OPERATOR_INSTALL_SHA256}.yaml"
  if [[ ! -f $manifest ]]; then
    download=$(mktemp tools/grafana-operator-install-download.XXXXXX)
    trap 'rm -f "$download"' EXIT
    curl -fLsS --retry 3 "$release/kustomize-namespace_scoped.yaml" -o "$download"
    printf '%s  %s\n' "$KONSTAPEL_GRAFANA_OPERATOR_INSTALL_SHA256" "$download" | sha256sum --check --status
    mv "$download" "$manifest"
  fi
  printf '%s  %s\n' "$KONSTAPEL_GRAFANA_OPERATOR_INSTALL_SHA256" "$manifest" | sha256sum --check --status
  # The manifest names the operator image by tag; the digest pin must be that release.
  [[ $(grep -c -F -- "image: ${KONSTAPEL_GRAFANA_OPERATOR_IMAGE%@*}" "$manifest") == 1 ]] || {
    echo "$KONSTAPEL_GRAFANA_OPERATOR_IMAGE is not the single operator image of $manifest" >&2; exit 1; }
  printf '%s\n' "$manifest"
  exit 0
fi
if [[ $(sha "$file") != "$KONSTAPEL_GRAFANA_OPERATOR_DASHBOARD_CRD_SHA256" ]]; then
  echo "GrafanaDashboard CRD in $dir does not match KONSTAPEL_GRAFANA_OPERATOR_VERSION=$KONSTAPEL_GRAFANA_OPERATOR_VERSION; run scripts/fetch-grafana-operator.sh --refresh" >&2
  exit 1
fi
if [[ ${KONSTAPEL_GRAFANA_OPERATOR_IMAGE%@*} != *":${KONSTAPEL_GRAFANA_OPERATOR_VERSION}" ]]; then
  echo "$KONSTAPEL_GRAFANA_OPERATOR_IMAGE is not Operator $KONSTAPEL_GRAFANA_OPERATOR_VERSION" >&2; exit 1
fi
# The vendored file must be exactly the dashboard document of the pinned release asset.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fLsS --retry 3 "$release/crds.yaml" -o "$tmp/crds.yaml"
if [[ $(sha "$tmp/crds.yaml") != "$KONSTAPEL_GRAFANA_OPERATOR_CRDS_SHA256" || $(extract "$tmp/crds.yaml" | sha256sum | cut -d' ' -f1) != "$KONSTAPEL_GRAFANA_OPERATOR_DASHBOARD_CRD_SHA256" ]]; then
  echo "Release crds.yaml of $KONSTAPEL_GRAFANA_OPERATOR_VERSION does not match the pinned checksums" >&2; exit 1
fi
