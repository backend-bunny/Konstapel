#!/usr/bin/env bash
# Recapture the retained Trivy Operator evidence (testdata/trivy-operator) on a
# disposable kind cluster: install the pinned chart, roll a Deployment with a
# regular and an init container from one image revision to the next, wait for the
# operator's VulnerabilityReports, and write sanitized fixtures.
#   devbox run -- bash scripts/capture-trivy-fixtures.sh KUBECONFIG WORKDIR [SCENARIO]
# SCENARIO is "rollout" (default, these fixtures), "correlation" (task 1.2 digest
# and owner correlation evidence, scripts/capture-trivy-correlation.sh) or
# "scanner-behavior" (task 1.4 filtering, suppression and failed-scan evidence,
# scripts/capture-trivy-scanner-behavior.sh), "evaluation-time" (task 1.3,
# scripts/capture-trivy-evaluation-time.sh) or "attribution" (the owner's
# 2026-12-11 scan-attribution investigation, scripts/capture-trivy-attribution.sh).
# Serialize with other live runs: flock /tmp/konstapel-live-cluster.lock ...
# Only the cluster this run created (kube-system UID recorded at creation) is deleted.
set -euo pipefail
cd "$(dirname "$0")/.."
case ${3:-rollout} in
  rollout) ;;
  correlation) exec scripts/capture-trivy-correlation.sh "$1" "$2" ;;
  scanner-behavior) exec scripts/capture-trivy-scanner-behavior.sh "$1" "$2" ;;
  evaluation-time) exec scripts/capture-trivy-evaluation-time.sh "$1" "$2" ;;
  attribution) exec scripts/capture-trivy-attribution.sh "$1" "$2" ;;
  *) echo "unknown scenario ${3}" >&2; exit 1 ;;
esac
source scripts/runtime.env
kubeconfig=${1:?explicit kubeconfig path required}
work=${2:?work directory required}
fixtures=${KONSTAPEL_TRIVY_FIXTURE_DIR:-testdata/trivy-operator}
name=${KONSTAPEL_CLUSTER_NAME:-konstapel-assessment-trivy}
[[ "$name" =~ ^konstapel-assessment(-[a-z0-9-]+)?$ ]] || { echo "Invalid disposable cluster name" >&2; exit 1; }
context=kind-$name
k=(kubectl --request-timeout=30s --kubeconfig "$kubeconfig" --context "$context")
mkdir -p "$work" "$fixtures"

if kind get clusters 2>/dev/null | grep -qx "$name"; then
  echo "Refusing to reuse or delete existing cluster $name" >&2; exit 1
fi
created=false
cleanup() {
  status=$?
  if [[ $created == true ]]; then
    current=$("${k[@]}" get namespace kube-system -o jsonpath='{.metadata.uid}' 2>/dev/null || true)
    if [[ -n $current && $current == "$(cat "$work/cluster-uid")" ]]; then
      kind delete cluster --name "$name" --kubeconfig "$kubeconfig" || echo "cluster $name could not be deleted" >&2
    else
      echo "Cluster identity changed or unreadable; not deleting $name" >&2
    fi
  fi
  exit "$status"
}
trap cleanup EXIT

chart=$(scripts/fetch-chart.sh trivy-operator)
kind create cluster --name "$name" --kubeconfig "$kubeconfig" --image "$KONSTAPEL_NODE_IMAGE" --wait 180s
created=true
"${k[@]}" get namespace kube-system -o jsonpath='{.metadata.uid}' > "$work/cluster-uid"

# image reference -> registry, repository, tag for the chart's image values. The
# plain tag is installed because the scanner reports its image tag as its version
# (a tag@digest would be reported as the digest); the pinned digests are verified
# against the images the node actually pulled below.
split() { ref=${1%%@*}; tag=${ref##*:}; path=${ref%:*}; echo "${path%%/*} ${path#*/} $tag"; }
read -r op_registry op_repository op_tag <<<"$(split "$KONSTAPEL_TRIVY_OPERATOR_IMAGE")"
read -r sc_registry sc_repository sc_tag <<<"$(split "$KONSTAPEL_TRIVY_IMAGE")"
helm upgrade --install trivy-operator "$chart" --kubeconfig "$kubeconfig" --kube-context "$context" -n trivy-system --create-namespace \
  -f "$fixtures/values.yaml" \
  --set image.registry="$op_registry" --set image.repository="$op_repository" --set image.tag="$op_tag" \
  --set trivy.image.registry="$sc_registry" --set trivy.image.repository="$sc_repository" --set trivy.image.tag="$sc_tag" \
  --wait --timeout 10m 2>&1 | tee "$work/helm-install.log"

"${k[@]}" create namespace fixtures
deployment() { # regular image, init images (no-OS, OS)
  cat <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: fixtures, labels: {app: web}}
spec:
  replicas: 1
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      initContainers:
      - {name: init-wait, image: "$2", command: [sh, -c, "true"]}
      - {name: init-os, image: "$3", command: [sh, -c, "true"]}
      containers:
      - {name: app, image: "$1", command: [sh, -c, "sleep 86400"]}
YAML
}
current_rs() { # replicaset that owns a running pod of the current revision
  "${k[@]}" get rs -n fixtures -l app=web -o json | jq -r '[.items[] | select(.spec.replicas>0)][0].metadata.name'
}
wait_reports() { # replicaset name; every container must have a report
  for _ in $(seq 1 120); do
    n=$("${k[@]}" get vulnerabilityreports -n fixtures -o json | jq --arg rs "$1" '[.items[] | select(.metadata.labels["trivy-operator.resource.name"]==$rs)] | length')
    [[ $n -ge 3 ]] && return 0
    sleep 10
  done
  echo "timed out waiting for reports of $1" >&2; "${k[@]}" get vulnerabilityreports,jobs,pods -A >&2; return 1
}
deployment "$KONSTAPEL_TRIVY_FIXTURE_REGULAR_FROM_IMAGE" "$KONSTAPEL_TRIVY_FIXTURE_INIT_IMAGE" "$KONSTAPEL_TRIVY_FIXTURE_INIT_OS_IMAGE" | "${k[@]}" apply -f -
"${k[@]}" rollout status deployment/web -n fixtures --timeout=300s
wait_reports "$(current_rs)"
"${k[@]}" get vulnerabilityreports -n fixtures -o json > "$work/vulnerabilityreports-before-rollout.raw.json"
"${k[@]}" get replicasets -n fixtures -o json > "$work/replicasets-before-rollout.raw.json"
deployment "$KONSTAPEL_TRIVY_FIXTURE_REGULAR_TO_IMAGE" "$KONSTAPEL_TRIVY_FIXTURE_INIT_IMAGE" "$KONSTAPEL_TRIVY_FIXTURE_INIT_OS_IMAGE" | "${k[@]}" apply -f -
"${k[@]}" rollout status deployment/web -n fixtures --timeout=300s
wait_reports "$(current_rs)"

"${k[@]}" get vulnerabilityreports -n fixtures -o json > "$work/vulnerabilityreports.raw.json"
"${k[@]}" get deployments,replicasets,pods -n fixtures -o json > "$work/workloads.raw.json"
"${k[@]}" get configmaps -n trivy-system -o json > "$work/configmaps.raw.json"
"${k[@]}" version -o json > "$work/kubernetes-version.json"
"${k[@]}" get pods -n trivy-system -o json > "$work/operator-pods.raw.json"
"${k[@]}" logs -n trivy-system deploy/trivy-operator --tail=-1 > "$work/operator.log" 2>&1 || true
# Digests of the images the node pulled, to prove the plain tags resolved to the pins.
docker exec "$name-control-plane" crictl images --digests -o json > "$work/node-images.json"
for pin in "$KONSTAPEL_TRIVY_OPERATOR_IMAGE" "$KONSTAPEL_TRIVY_IMAGE"; do
  jq -e --arg ref "${pin%@*}" --arg digest "${pin#*@}" 'any(.images[]; (.repoDigests|index(($ref|sub(":[^:]*$";""))+"@"+$digest)) != null)' "$work/node-images.json" >/dev/null \
    || { echo "node did not pull $pin by that digest" >&2; exit 1; }
done
# Trivy DB image the scan jobs download (mutable tag; recorded as capture-time provenance).
curl -fsSI -H 'Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json' \
  https://mirror.gcr.io/v2/aquasec/trivy-db/manifests/2 | tr -d '\r' | sed -n 's/^[Dd]ocker-[Cc]ontent-[Dd]igest: //p' > "$work/trivy-db-digest"
helm get values trivy-operator -n trivy-system --kubeconfig "$kubeconfig" --kube-context "$context" -o json > "$work/helm-values.json"

scripts/sanitize-trivy-fixtures.sh "$work" "$fixtures"
echo "fixtures written to $fixtures"
