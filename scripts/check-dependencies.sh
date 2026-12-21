#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/runtime.env

sigstore_images=("$KONSTAPEL_SIGSTORE_FULCIO_IMAGE" "$KONSTAPEL_SIGSTORE_REKOR_IMAGE" "$KONSTAPEL_SIGSTORE_TRILLIAN_SERVER_IMAGE"
  "$KONSTAPEL_SIGSTORE_TRILLIAN_SIGNER_IMAGE" "$KONSTAPEL_SIGSTORE_DB_IMAGE" "$KONSTAPEL_SIGSTORE_TSA_IMAGE" "$KONSTAPEL_SIGSTORE_OIDC_IMAGE")
for image in "$KONSTAPEL_NODE_IMAGE" "$KONSTAPEL_WORKLOAD_IMAGE" "$KONSTAPEL_S3_IMAGE" "$KONSTAPEL_REGISTRY_IMAGE" "$KONSTAPEL_REGISTRY_API_IMAGE" "$KONSTAPEL_PROMTOOL_IMAGE" "$KONSTAPEL_PROMETHEUS_OPERATOR_IMAGE" "$KONSTAPEL_PROMETHEUS_CONFIG_RELOADER_IMAGE" "$KONSTAPEL_GRAFANA_IMAGE" "$KONSTAPEL_GRAFANA_SIDECAR_IMAGE" "$KONSTAPEL_BROWSER_IMAGE" "$KONSTAPEL_GRAFANA_OPERATOR_IMAGE" "$KONSTAPEL_TRIVY_OPERATOR_IMAGE" "$KONSTAPEL_TRIVY_IMAGE" "$KONSTAPEL_TRIVY_FIXTURE_REGULAR_FROM_IMAGE" "$KONSTAPEL_TRIVY_FIXTURE_REGULAR_TO_IMAGE" "$KONSTAPEL_TRIVY_FIXTURE_INIT_IMAGE" "$KONSTAPEL_TRIVY_FIXTURE_INIT_OS_IMAGE" "$KONSTAPEL_TRIVY_FIXTURE_UNFIXED_IMAGE" "${sigstore_images[@]}"; do
  if [[ ! $image =~ ^[^[:space:]@]+:[^[:space:]@]+@sha256:[a-f0-9]{64}$ ]]; then
    echo "Runtime image must include a tag and complete SHA-256 digest: $image" >&2
    exit 1
  fi
done

# The isolated Sigstore suite loads the PostgreSQL schema of the Trillian
# module go.sum pins; both Trillian images must run that same version.
trillian=$(go list -mod=readonly -m -f '{{.Version}}' github.com/google/trillian)
for image in "$KONSTAPEL_SIGSTORE_TRILLIAN_SERVER_IMAGE" "$KONSTAPEL_SIGSTORE_TRILLIAN_SIGNER_IMAGE"; do
  if [[ $image != *":$trillian@sha256:"* ]]; then
    echo "Trillian image $image must match github.com/google/trillian $trillian (go.sum)" >&2
    exit 1
  fi
done

# Fail when an update drifts the development toolchain away from go.mod.
expected_go=$(jq -r '.packages[] | select(startswith("go@")) | ltrimstr("go@")' devbox.json)
module_go=$(go mod edit -json | jq -r '.Go')
actual_go=$(go env GOVERSION)
if [[ $expected_go != "$module_go" || $actual_go != "go$expected_go" ]]; then
  echo "Go versions differ: Devbox=$expected_go go.mod=$module_go running=$actual_go" >&2
  exit 1
fi
# Devbox does not lock a repository flake (path:./nix/<name>#<attr>). Its own
# flake.lock pins it: every input must be locked to a revision and a narHash.
for pkg in $(jq -r '.packages[] | select(startswith("path:"))' devbox.json); do
  if [[ ! $pkg =~ ^path:\./nix/([a-z0-9-]+)#[a-z0-9-]+$ ]]; then
    echo "Devbox flake package must be path:./nix/<name>#<attr>: $pkg" >&2
    exit 1
  fi
  flake_lock="nix/${BASH_REMATCH[1]}/flake.lock"
  if ! jq -e '[.nodes | to_entries[] | select(.key != "root") | .value.locked]
      | length > 0 and all(.[]; (.rev | test("^[0-9a-f]{40}$")) and (.narHash | startswith("sha256-")))' \
      "$flake_lock" >/dev/null 2>&1; then
    echo "$flake_lock must lock every input of $pkg to a revision and narHash" >&2
    exit 1
  fi
done
jq -e --slurpfile config devbox.json '
  . as $lock | all($config[0].packages[] | select(startswith("path:") | not);
    . as $pkg | (if ($pkg | startswith("github:"))
      then ($pkg | test("^github:[^/]+/[^/]+/[0-9a-f]{40}#[^#]+$"))
        and $lock.packages[$pkg].resolved == $pkg
      else $lock.packages[$pkg].version == ($pkg | split("@") | last) end)
      and ($lock.packages[$pkg].resolved | type == "string"))
' devbox.lock >/dev/null

# Generated protocol code (pkg/providerapi) must come from the protoc-gen-go
# release of the protobuf runtime go.mod pins.
expected_protobuf=$(go list -mod=readonly -m -f '{{.Version}}' google.golang.org/protobuf)
devbox_protoc_gen_go=$(jq -r '.packages[] | select(startswith("protoc-gen-go@")) | ltrimstr("protoc-gen-go@")' devbox.json)
if [[ v$devbox_protoc_gen_go != "$expected_protobuf" ]]; then
  echo "protoc-gen-go versions differ: Devbox=$devbox_protoc_gen_go go.mod google.golang.org/protobuf=$expected_protobuf" >&2
  exit 1
fi

# The documentation site's exact pins must agree with its lockfile, so a manifest
# edit without a regenerated lockfile (or the reverse) fails. Renovate updates both
# together; a range or a stale pin is rejected here.
if ! jq -e --slurpfile lock site/package-lock.json '
  ((.dependencies // {}) + (.devDependencies // {})) | to_entries
  | all(.[]; $lock[0].packages["node_modules/" + .key].version == .value)
' site/package.json >/dev/null; then
  echo "site/package.json pins differ from site/package-lock.json; run npm install --save-exact in site/ and commit both" >&2
  exit 1
fi

# The chart supplies the engine version; the CLI must evaluate that same version.
chart=$(scripts/fetch-chart.sh)
expected_kyverno=$(jq -r '.packages[] | select(startswith("kyverno@")) | ltrimstr("kyverno@")' devbox.json)
chart_kyverno=$(helm show chart "$chart" | sed -n 's/^appVersion: *//p')
chart_kyverno=${chart_kyverno//\"/}
chart_kyverno=${chart_kyverno//\'/}
if [[ ${chart_kyverno#v} != "$expected_kyverno" ]]; then
  echo "Kyverno versions differ: Devbox CLI=$expected_kyverno chart=$chart_kyverno" >&2
  exit 1
fi
# The vendored Prometheus Operator CRDs must match their pin.
scripts/fetch-operator-crds.sh
# The Operator bundle, operator and config-reloader images must be that same release.
scripts/fetch-operator-crds.sh --bundle >/dev/null
# The vendored GrafanaDashboard CRD and install manifest must match the Grafana Operator pin.
scripts/fetch-grafana-operator.sh
scripts/fetch-grafana-operator.sh --install >/dev/null
# The cert-manager pin must resolve to the checksummed archive.
scripts/fetch-chart.sh cert-manager >/dev/null
# The Trivy Operator chart supplies the operator and scanner versions the fixtures are
# captured with; the pinned images must be exactly those releases.
trivy_chart=$(scripts/fetch-chart.sh trivy-operator)
chart_operator=$(helm show chart "$trivy_chart" | sed -n 's/^appVersion: *//p' | tr -d "\"'")
chart_scanner=$(tar -xzOf "$trivy_chart" trivy-operator/values.yaml | awk '/^trivy:/{t=1} t&&/^  image:/{i=1} t&&i&&/^    tag:/{print $2; exit}' | tr -d "\"'")
operator_ref=${KONSTAPEL_TRIVY_OPERATOR_IMAGE%@*}
scanner_ref=${KONSTAPEL_TRIVY_IMAGE%@*}
if [[ ${operator_ref##*:} != "$chart_operator" || ${scanner_ref##*:} != "$chart_scanner" ]]; then
  echo "Trivy pins differ: chart operator=$chart_operator scanner=$chart_scanner; runtime.env $KONSTAPEL_TRIVY_OPERATOR_IMAGE $KONSTAPEL_TRIVY_IMAGE" >&2
  exit 1
fi
printf 'Dependency pins agree: Go %s, Kyverno %s, chart %s\n' "$expected_go" "$expected_kyverno" "$KONSTAPEL_KYVERNO_CHART_VERSION"
