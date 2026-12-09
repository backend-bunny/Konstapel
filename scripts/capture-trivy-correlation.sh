#!/usr/bin/env bash
# Capture the digest and container/owner correlation evidence of task 1.2
# (testdata/trivy-operator/correlation) on a disposable kind cluster with a
# test-owned registry. Run as the "correlation" scenario of the fixture capture:
#   devbox run -- bash scripts/capture-trivy-fixtures.sh KUBECONFIG WORKDIR correlation
# Serialize with other live runs: flock /tmp/konstapel-live-cluster.lock ...
# Scenarios, each in its own namespace:
#   owners    one container per built-in owner kind, and a Deployment whose init and
#             regular container run the same image;
#   platform  the same multi-platform image pinned by index digest, by platform
#             manifest digest and by tag, and an image pinned only by platform digest;
#   recreate  a namespace deleted and recreated with identical workload names;
#   retag     a mutable tag moved to a different image after the scan, then a Pod
#             replaced under the same ReplicaSet and a new Deployment started from
#             the node's cached image.
# Only the cluster (kube-system UID) and registry container (ID) this run created
# are deleted.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/runtime.env
kubeconfig=${1:?explicit kubeconfig path required}
work=${2:?work directory required}
fixtures=${KONSTAPEL_TRIVY_CORRELATION_FIXTURE_DIR:-testdata/trivy-operator/correlation}
name=${KONSTAPEL_CLUSTER_NAME:-konstapel-assessment-trivy-correlation}
[[ "$name" =~ ^konstapel-assessment(-[a-z0-9-]+)?$ ]] || { echo "Invalid disposable cluster name" >&2; exit 1; }
# The registry container's name is also the registry host the node and the scan
# jobs resolve on the kind network, so the image references stay identical.
registry_container=konstapel-trivy-correlation-registry
registry=$registry_container:5000
context=kind-$name
node=$name-control-plane
k=(kubectl --request-timeout=60s --kubeconfig "$kubeconfig" --context "$context")
mkdir -p "$work" "$fixtures"

if kind get clusters 2>/dev/null | grep -qx "$name"; then
  echo "Refusing to reuse or delete existing cluster $name" >&2; exit 1
fi
if docker container inspect "$registry_container" >/dev/null 2>&1; then
  echo "Refusing to reuse or delete existing container $registry_container" >&2; exit 1
fi
created=false
registry_id=
cleanup() {
  status=$?
  if [[ -n $registry_id ]]; then
    if [[ $(docker container inspect -f '{{.Id}}' "$registry_container" 2>/dev/null) == "$registry_id" ]]; then
      docker rm -f "$registry_id" >/dev/null || echo "registry container could not be removed" >&2
    fi
  fi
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

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
declare -A timeline

chart=$(scripts/fetch-chart.sh trivy-operator)
# containerd reads per-registry hosts files, so the node can pull the plain-HTTP test registry.
cat > "$work/kind.yaml" <<'YAML'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
- |-
  [plugins."io.containerd.grpc.v1.cri".registry]
    config_path = "/etc/containerd/certs.d"
YAML
kind create cluster --name "$name" --kubeconfig "$kubeconfig" --image "$KONSTAPEL_NODE_IMAGE" --config "$work/kind.yaml" --wait 180s
created=true
"${k[@]}" get namespace kube-system -o jsonpath='{.metadata.uid}' > "$work/cluster-uid"
arch=$("${k[@]}" get node "$node" -o jsonpath='{.status.nodeInfo.architecture}')

# Plain-HTTP registry on the kind network; the node pulls through a containerd
# hosts entry, the scan jobs through the chart's nonSslRegistries setting.
registry_id=$(docker run -d --name "$registry_container" --network kind -p 127.0.0.1::5000 "$KONSTAPEL_REGISTRY_IMAGE")
push=127.0.0.1:$(docker port "$registry_id" 5000/tcp | head -n 1 | sed 's/.*://')
docker exec "$node" grep -q '/etc/containerd/certs.d' /etc/containerd/config.toml \
  || { echo "node containerd does not read /etc/containerd/certs.d" >&2; exit 1; }
docker exec "$node" mkdir -p "/etc/containerd/certs.d/$registry"
printf 'server = "http://%s"\n[host."http://%s"]\n  capabilities = ["pull", "resolve"]\n' "$registry" "$registry" \
  | docker exec -i "$node" tee "/etc/containerd/certs.d/$registry/hosts.toml" >/dev/null
for _ in $(seq 1 30); do curl -fsS "http://$push/v2/" >/dev/null && break; sleep 1; done

# Copy a whole image index (every platform) to the test registry under a tag, and
# print the digest the tag then resolves to.
copy_index() { # source@digest repository:tag
  cosign copy -f "$1" "$push/$2" >&2
  curl -fsSI -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json' \
    "http://$push/v2/${2%%:*}/manifests/${2##*:}" | tr -d '\r' | sed -n 's/^[Dd]ocker-[Cc]ontent-[Dd]igest: //p'
}
# Retain the raw index bytes of a Docker Hub image and print the digest of the
# node architecture's manifest; the bytes must hash to the pinned index digest.
platform_manifest() { # docker.io/library/repo:tag@digest
  local ref=$1 repo index token
  repo=${ref#docker.io/}; repo=${repo%%[:@]*}; index=${ref#*@}
  token=$(curl -fsSL "https://auth.docker.io/token?service=registry.docker.io&scope=repository:$repo:pull" | jq -r .token)
  curl -fsSL -H "Authorization: Bearer $token" \
    -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json' \
    "https://registry-1.docker.io/v2/$repo/manifests/$index" > "$work/index-${index#sha256:}.json"
  [[ sha256:$(sha256sum "$work/index-${index#sha256:}.json" | cut -d' ' -f1) == "$index" ]] || { echo "index bytes of $ref do not match its digest" >&2; return 1; }
  jq -r --arg arch "$arch" '[.manifests[] | select(.platform.os=="linux" and .platform.architecture==$arch and (.platform.variant // "")=="")][0].digest' \
    "$work/index-${index#sha256:}.json" | grep -x 'sha256:[a-f0-9]\{64\}'
}

split() { ref=${1%%@*}; tag=${ref##*:}; path=${ref%:*}; echo "${path%%/*} ${path#*/} $tag"; }
read -r op_registry op_repository op_tag <<<"$(split "$KONSTAPEL_TRIVY_OPERATOR_IMAGE")"
read -r sc_registry sc_repository sc_tag <<<"$(split "$KONSTAPEL_TRIVY_IMAGE")"
# Only the scenario namespaces are scanned, a few jobs at a time, so a loaded host
# does not starve the API server (an earlier attempt timed out).
helm upgrade --install trivy-operator "$chart" --kubeconfig "$kubeconfig" --kube-context "$context" -n trivy-system --create-namespace \
  -f testdata/trivy-operator/values.yaml --set-string "trivy.nonSslRegistries.correlation=$registry" \
  --set-string excludeNamespaces='kube-system\,local-path-storage\,trivy-system' --set operator.scanJobsConcurrentLimit=4 \
  --set image.registry="$op_registry" --set image.repository="$op_repository" --set image.tag="$op_tag" \
  --set trivy.image.registry="$sc_registry" --set trivy.image.repository="$sc_repository" --set trivy.image.tag="$sc_tag" \
  --wait --timeout 10m 2>&1 | tee "$work/helm-install.log"

busybox=$KONSTAPEL_TRIVY_FIXTURE_INIT_IMAGE
alpine_index=$KONSTAPEL_TRIVY_FIXTURE_REGULAR_FROM_IMAGE      # alpine 3.17.0 by index digest
alpine_platform=${alpine_index%@*}@$(platform_manifest "$alpine_index")
alpine_tag=${alpine_index%@*}
only_platform_index=$KONSTAPEL_TRIVY_FIXTURE_INIT_OS_IMAGE    # alpine 3.16.0, pulled only by platform digest
only_platform=${only_platform_index%@*}@$(platform_manifest "$only_platform_index")
retag_ref=$registry/retag:stable
retag_from=$(copy_index "$KONSTAPEL_TRIVY_FIXTURE_REGULAR_FROM_IMAGE" retag:stable)
[[ $retag_from == "${KONSTAPEL_TRIVY_FIXTURE_REGULAR_FROM_IMAGE#*@}" ]] || { echo "registry tag resolves to $retag_from" >&2; exit 1; }

sleeper='command: [sh, -c, "sleep 86400"]'
deployment() { # namespace name replicas pullPolicy initImage(or -) regular containers as name=image...
  local ns=$1 n=$2 replicas=$3 policy=$4 init=$5; shift 5
  echo "{apiVersion: apps/v1, kind: Deployment, metadata: {name: $n, namespace: $ns},"
  echo " spec: {replicas: $replicas, selector: {matchLabels: {app: $n}}, template: {metadata: {labels: {app: $n}}, spec: {"
  [[ $init == - ]] || echo "  initContainers: [{name: init, image: \"$init\", imagePullPolicy: $policy, command: [sh, -c, \"true\"]}],"
  echo "  containers: ["
  local sep=
  for c in "$@"; do echo "   $sep{name: ${c%%=*}, image: \"${c#*=}\", imagePullPolicy: $policy, $sleeper}"; sep=,; done
  echo "]}}}}"
}
apply() { "${k[@]}" apply -f -; }
for ns in owners platform recreate retag; do "${k[@]}" create namespace "$ns"; done

deployment owners same-image 1 IfNotPresent "$busybox" "app=$busybox" | apply
apply <<YAML
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: sts, namespace: owners}
spec:
  serviceName: sts
  replicas: 1
  selector: {matchLabels: {app: sts}}
  template:
    metadata: {labels: {app: sts}}
    spec: {containers: [{name: app, image: "$busybox", $sleeper}]}
---
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: ds, namespace: owners}
spec:
  selector: {matchLabels: {app: ds}}
  template:
    metadata: {labels: {app: ds}}
    spec: {containers: [{name: app, image: "$busybox", $sleeper}]}
---
apiVersion: batch/v1
kind: Job
metadata: {name: job, namespace: owners}
spec:
  backoffLimit: 0
  template:
    spec: {restartPolicy: Never, containers: [{name: app, image: "$busybox", $sleeper}]}
---
apiVersion: batch/v1
kind: CronJob
metadata: {name: cron, namespace: owners}
spec:
  schedule: "0 0 1 1 *"
  suspend: true
  jobTemplate:
    spec:
      template:
        spec: {restartPolicy: Never, containers: [{name: app, image: "$busybox", $sleeper}]}
---
apiVersion: v1
kind: Pod
metadata: {name: bare, namespace: owners}
spec: {containers: [{name: app, image: "$busybox", $sleeper}]}
YAML
deployment platform index-and-platform 1 IfNotPresent - "by-index=$alpine_index" "by-platform=$alpine_platform" "by-tag=$alpine_tag" | apply
deployment platform platform-only 1 IfNotPresent - "app=$only_platform" | apply
deployment recreate web 1 IfNotPresent - "app=$busybox" | apply
deployment retag retag-always 2 Always - "app=$retag_ref" | apply

rollout() { "${k[@]}" rollout status "$1" -n "$2" --timeout=300s; }
rollout deployment/same-image owners; rollout statefulset/sts owners; rollout daemonset/ds owners
"${k[@]}" wait --for=condition=Ready pod/bare -n owners --timeout=300s
"${k[@]}" wait --for=jsonpath='{.status.active}'=1 job/job -n owners --timeout=300s
rollout deployment/index-and-platform platform; rollout deployment/platform-only platform
rollout deployment/web recreate; rollout deployment/retag-always retag

current_rs() { # namespace deployment
  "${k[@]}" get rs -n "$1" -l "app=$2" -o json | jq -r '[.items[] | select(.spec.replicas>0)][0].metadata.name'
}
wait_reports() { # namespace kind/name/container...; every listed report must exist (tries x 10s)
  local ns=$1; shift
  for _ in $(seq 1 "${tries:-120}"); do
    local have missing=0
    have=$("${k[@]}" get vulnerabilityreports -n "$ns" -o json 2>/dev/null | jq -r '.items[].metadata.labels | "\(.["trivy-operator.resource.kind"])/\(.["trivy-operator.resource.name"])/\(.["trivy-operator.container.name"])"') || have=
    [[ -n $have ]] || { sleep 10; continue; }
    for want in "$@"; do grep -qxF "$want" <<<"$have" || missing=1; done
    [[ $missing == 0 ]] && return 0
    sleep 10
  done
  echo "timed out waiting for reports in $ns: $*" >&2; "${k[@]}" get vulnerabilityreports,jobs,pods -A >&2; return 1
}
snapshot() { # namespace phase
  "${k[@]}" get namespace "$1" -o json > "$work/$1-$2.namespace.raw.json"
  "${k[@]}" get vulnerabilityreports -n "$1" -o json > "$work/$1-$2.reports.raw.json"
  "${k[@]}" get deployments,replicasets,statefulsets,daemonsets,jobs,cronjobs,pods -n "$1" -o json > "$work/$1-$2.workloads.raw.json"
}

rs=$(current_rs owners same-image)
wait_reports owners "ReplicaSet/$rs/init" "ReplicaSet/$rs/app" StatefulSet/sts/app DaemonSet/ds/app Job/job/app Pod/bare/app
# A suspended CronJob has no Pod; record whether it is scanned without blocking on it.
tries=30 wait_reports owners CronJob/cron/app || echo "no report for the suspended CronJob" >&2
rs=$(current_rs platform index-and-platform)
wait_reports platform "ReplicaSet/$rs/by-index" "ReplicaSet/$rs/by-platform" "ReplicaSet/$rs/by-tag" "ReplicaSet/$(current_rs platform platform-only)/app"
wait_reports recreate "ReplicaSet/$(current_rs recreate web)/app"
retag_rs=$(current_rs retag retag-always)
wait_reports retag "ReplicaSet/$retag_rs/app"
snapshot owners scanned; snapshot platform scanned; snapshot recreate generation-1; snapshot retag before-retag

# Namespace recreation: same namespace, workload and therefore ReplicaSet names, new UIDs.
timeline[recreateNamespaceDeleted]=$(now)
"${k[@]}" delete namespace recreate --wait --timeout=300s
"${k[@]}" create namespace recreate
timeline[recreateNamespaceCreated]=$(now)
deployment recreate web 1 IfNotPresent - "app=$busybox" | apply
rollout deployment/web recreate
wait_reports recreate "ReplicaSet/$(current_rs recreate web)/app"
snapshot recreate generation-2

# Mutable tag: move retag:stable to another image after the scan.
retag_to=$(copy_index "$KONSTAPEL_TRIVY_FIXTURE_REGULAR_TO_IMAGE" retag:stable)
[[ $retag_to == "${KONSTAPEL_TRIVY_FIXTURE_REGULAR_TO_IMAGE#*@}" ]] || { echo "registry tag resolves to $retag_to" >&2; exit 1; }
timeline[retagMoved]=$(now)
# A new Deployment with IfNotPresent starts from the node's cached (old) image,
# while its scan resolves the tag in the registry.
deployment retag retag-cached 1 IfNotPresent - "app=$retag_ref" | apply
rollout deployment/retag-cached retag
wait_reports retag "ReplicaSet/$(current_rs retag retag-cached)/app"
# Replace one Pod of the scanned ReplicaSet: with Always it pulls the moved tag,
# while the ReplicaSet, its pod template hash and its report stay unchanged.
victim=$("${k[@]}" get pods -n retag -l app=retag-always -o jsonpath='{.items[0].metadata.name}')
timeline[retagPodReplaced]=$(now)
"${k[@]}" delete pod "$victim" -n retag --wait --timeout=120s
rollout deployment/retag-always retag
# Give the operator time to rescan if it would; the evidence records whether it did.
sleep 180
timeline[retagObserved]=$(now)
snapshot retag after-retag

"${k[@]}" get configmaps -n trivy-system -o json > "$work/configmaps.raw.json"
"${k[@]}" version -o json > "$work/kubernetes-version.json"
"${k[@]}" logs -n trivy-system deploy/trivy-operator --tail=-1 > "$work/operator.log" 2>&1 || true
docker exec "$node" crictl images --digests -o json > "$work/node-images.json"
helm get values trivy-operator -n trivy-system --kubeconfig "$kubeconfig" --kube-context "$context" -o json > "$work/helm-values.json"
for key in "${!timeline[@]}"; do jq -n --arg k "$key" --arg v "${timeline[$key]}" '{($k): $v}'; done | jq -s 'add' > "$work/timeline.json"
jq -n --arg arch "$arch" --arg registry "$registry" --arg retagRef "$retag_ref" --arg retagFrom "$retag_from" --arg retagTo "$retag_to" \
  --arg busybox "$busybox" --arg alpineIndex "$alpine_index" --arg alpinePlatform "$alpine_platform" --arg alpineTag "$alpine_tag" \
  --arg onlyPlatformIndex "$only_platform_index" --arg onlyPlatform "$only_platform" '{
  nodeArchitecture: $arch, registry: $registry,
  retag: {reference: $retagRef, fromIndexDigest: $retagFrom, toIndexDigest: $retagTo},
  images: {busybox: $busybox, alpineIndex: $alpineIndex, alpinePlatform: $alpinePlatform, alpineTag: $alpineTag,
    onlyPlatformIndex: $onlyPlatformIndex, onlyPlatform: $onlyPlatform}}' > "$work/scenario.json"

scripts/sanitize-trivy-correlation.sh "$work" "$fixtures"
echo "fixtures written to $fixtures"
