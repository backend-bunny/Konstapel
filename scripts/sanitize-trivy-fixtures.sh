#!/usr/bin/env bash
# Turn the raw output of scripts/capture-trivy-fixtures.sh into the retained,
# sanitized Trivy Operator fixtures: scripts/sanitize-trivy-fixtures.sh WORKDIR FIXTUREDIR
# Drops server-side noise (managedFields, resourceVersion, last-applied annotations,
# node and pod addressing) and sorts items; keeps UIDs, owner references, labels,
# scanner output and timestamps exactly as observed. Secrets are never read.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/runtime.env
work=${1:?work directory required}
out=${2:?fixture directory required}
# Source revisions of the pinned releases (git tags resolved on GitHub on 2026-12-09).
operator_commit=b40091af2bfba4c90b109fc0817d6c3f49bfc9a4  # aquasecurity/trivy-operator v0.36.1
chart_commit=da992dff0d1ae3822af65959f485211580e5473b     # aquasecurity/helm-charts trivy-operator-0.38.1

clean='del(.metadata.managedFields, .metadata.resourceVersion, .metadata.selfLink, .metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"])
  | if (.metadata.annotations // {}) == {} then del(.metadata.annotations) else . end'
reports() { jq --sort-keys "[.items[] | $clean] | sort_by(.metadata.name)" "$1"; }
reports "$work/vulnerabilityreports.raw.json" > "$out/vulnerabilityreports.json"
reports "$work/vulnerabilityreports-before-rollout.raw.json" > "$out/vulnerabilityreports-before-rollout.json"

# Deployment -> ReplicaSet -> Pod owner chain: identity, owner references, revision
# annotations, and the image the kubelet resolved per container; not spec noise.
jq --sort-keys '
  def meta: {kind, name: .metadata.name, namespace: .metadata.namespace, uid: .metadata.uid,
    creationTimestamp: .metadata.creationTimestamp, labels: .metadata.labels,
    annotations: ((.metadata.annotations // {}) | del(.["kubectl.kubernetes.io/last-applied-configuration"])),
    ownerReferences: ((.metadata.ownerReferences // []) | map({kind, name, uid, controller}))};
  def spec: {containers: (.spec.template.spec // .spec | .containers | map({name, image})),
    initContainers: ((.spec.template.spec // .spec) | (.initContainers // []) | map({name, image}))};
  def status: if .kind == "Pod" then {containerStatuses: (.status.containerStatuses | map({name, image, imageID})),
    initContainerStatuses: (.status.initContainerStatuses | map({name, image, imageID}))} else {} end;
  [.items[] | meta + spec + status] | sort_by(.kind, .name)' "$work/workloads.raw.json" > "$out/workloads.json"

# Scanner configuration as the operator reads it (ConfigMaps only; Secrets are not retained).
jq --sort-keys '[.items[] | select(.metadata.name != "kube-root-ca.crt")
  | {name: .metadata.name, namespace: .metadata.namespace, labels: .metadata.labels, data}] | sort_by(.name)' "$work/configmaps.raw.json" > "$out/configmaps.json"

node_digest() { jq -r --arg ref "${1%@*}" '[.images[] | .repoDigests[] | select(startswith(($ref|sub(":[^:]*$";""))+"@"))][0]' "$work/node-images.json"; }
operator_log_commit=$(grep -h "^{" "$work/operator.log" | jq -r 'select(.msg=="Starting operator") | .buildInfo.Commit' | head -n 1)
[[ $operator_log_commit == "$operator_commit" ]] || { echo "operator build commit $operator_log_commit differs from pinned $operator_commit" >&2; exit 1; }
jq -n --sort-keys \
  --arg chartVersion "$KONSTAPEL_TRIVY_OPERATOR_CHART_VERSION" --arg chartSHA "$KONSTAPEL_TRIVY_OPERATOR_CHART_SHA256" \
  --arg chartCommit "$chart_commit" --arg operatorCommit "$operator_commit" \
  --arg operatorImage "$KONSTAPEL_TRIVY_OPERATOR_IMAGE" --arg scannerImage "$KONSTAPEL_TRIVY_IMAGE" \
  --arg operatorNode "$(node_digest "$KONSTAPEL_TRIVY_OPERATOR_IMAGE")" --arg scannerNode "$(node_digest "$KONSTAPEL_TRIVY_IMAGE")" \
  --arg dbDigest "$(cat "$work/trivy-db-digest")" --arg node "$KONSTAPEL_NODE_IMAGE" \
  --arg regularFrom "$KONSTAPEL_TRIVY_FIXTURE_REGULAR_FROM_IMAGE" --arg regularTo "$KONSTAPEL_TRIVY_FIXTURE_REGULAR_TO_IMAGE" \
  --arg initPlain "$KONSTAPEL_TRIVY_FIXTURE_INIT_IMAGE" --arg initOS "$KONSTAPEL_TRIVY_FIXTURE_INIT_OS_IMAGE" \
  --slurpfile k8s "$work/kubernetes-version.json" --slurpfile helmValues "$work/helm-values.json" '{
  schema: "konstapel.trivy-operator-fixtures/v1",
  chart: {name: "trivy-operator", version: $chartVersion, archiveSHA256: $chartSHA,
    repository: "https://aquasecurity.github.io/helm-charts", sourceRepository: "https://github.com/aquasecurity/helm-charts", sourceCommit: $chartCommit},
  operator: {version: ($operatorImage | sub("@.*";"") | sub(".*:";"")), image: $operatorImage, pulledRepoDigest: $operatorNode,
    sourceRepository: "https://github.com/aquasecurity/trivy-operator", sourceCommit: $operatorCommit},
  scanner: {version: ($scannerImage | sub("@.*";"") | sub(".*:";"")), image: $scannerImage, pulledRepoDigest: $scannerNode},
  vulnerabilityDatabase: {repository: "mirror.gcr.io/aquasec/trivy-db:2", manifestDigestAtCapture: $dbDigest,
    note: "The VulnerabilityReport carries no database version or timestamp; the digest is the mutable tag resolved at capture time and is informational only."},
  cluster: {nodeImage: $node, kubernetesServerVersion: $k8s[0].serverVersion.gitVersion},
  helmValuesOverrides: $helmValues[0],
  workloads: {namespace: "fixtures", deployment: "web",
    rollout: {fromRegularImage: $regularFrom, toRegularImage: $regularTo},
    initContainers: {"init-wait": $initPlain, "init-os": $initOS}}
}' > "$out/provenance.json"
