#!/usr/bin/env bash
# Capture the evaluation-time evidence of task 1.3
# (testdata/trivy-operator/evaluation-time) on a disposable kind cluster: when
# Trivy Operator rescans and when it reuses a report, and which timestamps change.
# Run as the "evaluation-time" scenario of the fixture capture:
#   devbox run -- bash scripts/capture-trivy-fixtures.sh KUBECONFIG WORKDIR evaluation-time
# Serialize with other live runs: flock /tmp/konstapel-live-cluster.lock ...
# The vulnerability database is served from a test-owned registry so the run can
# move its tag and see which database each scan job downloaded (registry access
# log); a scan-job recorder polls the operator's Jobs as the ground truth of when a
# scan actually ran. Scenarios, each in its own namespace:
#   reuse    a Pod replaced, the operator restarted, the database tag moved, the
#            report annotated by another client, a second Deployment with the same
#            digest, then expiry of the report TTL;
#   inplace  a StatefulSet whose image changes, so its report is updated in place;
#   restore  a report deleted and re-created with its old content (backup restore);
#   lag      a scan job that completes while the operator is down, without and
#            then with a scan-job TTL;
#   sbom     the cluster SBOM cache with a second workload of the same image, for a
#            digest-pinned and a tag-only reference.
# Only the cluster (kube-system UID) and registry container (ID) this run created
# are deleted, and only the recorder process it started is stopped.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/runtime.env
kubeconfig=${1:?explicit kubeconfig path required}
work=${2:?work directory required}
fixtures=${KONSTAPEL_TRIVY_EVALUATION_FIXTURE_DIR:-testdata/trivy-operator/evaluation-time}
name=${KONSTAPEL_CLUSTER_NAME:-konstapel-assessment-trivy-evaluation}
[[ "$name" =~ ^konstapel-assessment(-[a-z0-9-]+)?$ ]] || { echo "Invalid disposable cluster name" >&2; exit 1; }
# Long enough for every reuse step to finish inside it, short enough to observe expiry.
report_ttl=20m
registry_container=konstapel-trivy-evaluation-registry
registry=$registry_container:5000
db_repo=aquasec/trivy-db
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
recorder=
cleanup() {
  status=$?
  if [[ -n $recorder ]]; then kill "$recorder" 2>/dev/null || true; wait "$recorder" 2>/dev/null || true; fi
  if [[ -n $registry_id ]]; then
    docker logs "$registry_id" > "$work/registry.log" 2>&1 || true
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
mark() { timeline[$1]=$(now); echo "$1 ${timeline[$1]}" >&2; }

chart=$(scripts/fetch-chart.sh trivy-operator)
kind create cluster --name "$name" --kubeconfig "$kubeconfig" --image "$KONSTAPEL_NODE_IMAGE" --wait 180s
created=true
"${k[@]}" get namespace kube-system -o jsonpath='{.metadata.uid}' > "$work/cluster-uid"

# Plain-HTTP registry on the kind network serving the vulnerability database; the
# scan jobs reach it by container name with trivy.dbRepositoryInsecure.
registry_id=$(docker run -d --name "$registry_container" --network kind -p 127.0.0.1::5000 "$KONSTAPEL_REGISTRY_IMAGE")
push=http://127.0.0.1:$(docker port "$registry_id" 5000/tcp | head -n 1 | sed 's/.*://')
for _ in $(seq 1 30); do curl -fsS "$push/v2/" >/dev/null && break; sleep 1; done

manifest_type=application/vnd.oci.image.manifest.v1+json
sha() { echo "sha256:$(sha256sum "$1" | cut -d' ' -f1)"; }
push_blob() { # file
  local loc
  loc=$(curl -fsS -X POST -D - -o /dev/null "$push/v2/$db_repo/blobs/uploads/" | tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
  [[ $loc == http* ]] || loc=$push$loc
  curl -fsS -T "$1" "$loc&digest=$(sha "$1")" -o /dev/null
}
tag_db() { # manifest file; moves the database tag
  curl -fsS -X PUT -H "Content-Type: $manifest_type" --data-binary "@$1" "$push/v2/$db_repo/manifests/2" -o /dev/null
  local served
  served=$(curl -fsSI -H "Accept: $manifest_type" "$push/v2/$db_repo/manifests/2" | tr -d '\r' | sed -n 's/^[Dd]ocker-[Cc]ontent-[Dd]igest: //p')
  [[ $served == "$(sha "$1")" ]] || { echo "database tag serves $served" >&2; return 1; }
}
# Database A: the current upstream database, byte for byte, from its origin
# registry (the mirror can list a new manifest before it serves the layer).
upstream=https://ghcr.io/v2/aquasecurity/trivy-db
token=$(curl -fsS "https://ghcr.io/token?scope=repository:aquasecurity/trivy-db:pull" | jq -r .token)
curl -fsSL -H "Authorization: Bearer $token" -H "Accept: $manifest_type" "$upstream/manifests/2" > "$work/db-a.manifest.json"
printf '{}' > "$work/db.config"
[[ $(sha "$work/db.config") == $(jq -r .config.digest "$work/db-a.manifest.json") ]] || { echo "unexpected database config" >&2; exit 1; }
curl -fsSL -H "Authorization: Bearer $token" "$upstream/blobs/$(jq -r '.layers[0].digest' "$work/db-a.manifest.json")" -o "$work/db-a.layer"
[[ $(sha "$work/db-a.layer") == $(jq -r '.layers[0].digest' "$work/db-a.manifest.json") ]] || { echo "database layer digest mismatch" >&2; exit 1; }
push_blob "$work/db.config"; push_blob "$work/db-a.layer"; tag_db "$work/db-a.manifest.json"
# Database B: the same trivy.db with a later UpdatedAt in its metadata, i.e. a
# database update whose findings are identical.
mkdir -p "$work/db-b"
tar -xzf "$work/db-a.layer" -C "$work/db-b"
tar -xzOf "$work/db-a.layer" metadata.json > "$work/db-a.metadata.json"
jq -c --arg t "$(now)" '.UpdatedAt = $t' "$work/db-a.metadata.json" > "$work/db-b/metadata.json"
cp "$work/db-b/metadata.json" "$work/db-b.metadata.json"
tar -C "$work/db-b" -cf - $(tar -tzf "$work/db-a.layer") | gzip -n -1 > "$work/db-b.layer"
rm -rf "$work/db-b"
jq --arg d "$(sha "$work/db-b.layer")" --argjson s "$(stat -c %s "$work/db-b.layer")" --arg t "$(now)" \
  '.layers[0].digest = $d | .layers[0].size = $s | .annotations["org.opencontainers.image.created"] = $t' \
  "$work/db-a.manifest.json" > "$work/db-b.manifest.json"
push_blob "$work/db-b.layer"

split() { ref=${1%%@*}; tag=${ref##*:}; path=${ref%:*}; echo "${path%%/*} ${path#*/} $tag"; }
read -r op_registry op_repository op_tag <<<"$(split "$KONSTAPEL_TRIVY_OPERATOR_IMAGE")"
read -r sc_registry sc_repository sc_tag <<<"$(split "$KONSTAPEL_TRIVY_IMAGE")"
helm_values=(-f testdata/trivy-operator/values.yaml
  --set-string excludeNamespaces='kube-system\,local-path-storage\,trivy-system' --set operator.scanJobsConcurrentLimit=4
  --set-string operator.scannerReportTTL="$report_ttl"
  --set-string trivy.dbRegistry="$registry" --set-string trivy.dbRepositoryInsecure=true
  --set image.registry="$op_registry" --set image.repository="$op_repository" --set image.tag="$op_tag"
  --set trivy.image.registry="$sc_registry" --set trivy.image.repository="$sc_repository" --set trivy.image.tag="$sc_tag")
helm_install() { # phase extra-values...
  local phase=$1; shift
  helm_values+=("$@")
  helm upgrade --install trivy-operator "$chart" --kubeconfig "$kubeconfig" --kube-context "$context" -n trivy-system --create-namespace \
    "${helm_values[@]}" --wait --timeout 10m 2>&1 | tee -a "$work/helm-install.log"
  "${k[@]}" rollout status deployment/trivy-operator -n trivy-system --timeout=300s
  helm get values trivy-operator -n trivy-system --kubeconfig "$kubeconfig" --kube-context "$context" -o json > "$work/helm-values-$phase.json"
  "${k[@]}" get configmap trivy-operator-config -n trivy-system -o json > "$work/operator-config-$phase.raw.json"
}
helm_install initial

# Fail fast if a scan job could not download the database from the test registry.
"${k[@]}" run db-probe -n trivy-system --restart=Never --image="$KONSTAPEL_TRIVY_IMAGE" --env=TRIVY_INSECURE=true \
  -- --cache-dir /tmp/trivy image --download-db-only --db-repository "$registry/$db_repo"
"${k[@]}" wait pod/db-probe -n trivy-system --for=jsonpath='{.status.phase}'=Succeeded --timeout=300s \
  || { "${k[@]}" logs db-probe -n trivy-system >&2 || true; exit 1; }
"${k[@]}" delete pod db-probe -n trivy-system --wait=false

# Scan-job recorder: every Job the operator creates, as observed every 2s.
record_jobs() {
  while :; do
    "${k[@]}" get jobs -n trivy-system -o json 2>/dev/null | jq -c --arg at "$(now)" '.items[] | {observedAt: $at,
      uid: .metadata.uid, name: .metadata.name, creationTimestamp: .metadata.creationTimestamp,
      labels: (.metadata.labels // {}), annotations: (.metadata.annotations // {}),
      startTime: .status.startTime, completionTime: .status.completionTime,
      conditions: ((.status.conditions // []) | map({type, status, lastTransitionTime})),
      ttlSecondsAfterFinished: .spec.ttlSecondsAfterFinished, activeDeadlineSeconds: .spec.activeDeadlineSeconds,
      initContainers: (.spec.template.spec.initContainers // [] | map({command, args})),
      containers: (.spec.template.spec.containers | map({name, command, args}))}' >> "$work/jobs.ndjson" || true
    sleep 2
  done
}
record_jobs &
recorder=$!

alpine317=$KONSTAPEL_TRIVY_FIXTURE_REGULAR_FROM_IMAGE
alpine318=$KONSTAPEL_TRIVY_FIXTURE_REGULAR_TO_IMAGE
alpine316=$KONSTAPEL_TRIVY_FIXTURE_INIT_OS_IMAGE
sleeper='command: [sh, -c, "sleep 86400"]'
deployment() { # namespace name image
  echo "{apiVersion: apps/v1, kind: Deployment, metadata: {name: $2, namespace: $1}, spec: {replicas: 1,
    selector: {matchLabels: {app: $2}}, template: {metadata: {labels: {app: $2}}, spec: {containers: [{name: app, image: \"$3\", $sleeper}]}}}}"
}
statefulset() { # namespace name image
  echo "{apiVersion: apps/v1, kind: StatefulSet, metadata: {name: $2, namespace: $1}, spec: {replicas: 1, serviceName: $2,
    selector: {matchLabels: {app: $2}}, template: {metadata: {labels: {app: $2}}, spec: {containers: [{name: app, image: \"$3\", $sleeper}]}}}}"
}
apply() { "${k[@]}" apply -f -; }
rollout() { "${k[@]}" rollout status "$1" -n "$2" --timeout=300s; }
current_rs() { # namespace deployment
  "${k[@]}" get rs -n "$1" -l "app=$2" -o json | jq -r '[.items[] | select(.spec.replicas>0)][0].metadata.name'
}
report() { # namespace kind name; the single report of container "app", or nothing
  "${k[@]}" get vulnerabilityreports -n "$1" -o json | jq -c --arg k "$2" --arg n "$3" '[.items[] | select(
    .metadata.labels["trivy-operator.resource.kind"]==$k and .metadata.labels["trivy-operator.resource.name"]==$n
    and .metadata.labels["trivy-operator.container.name"]=="app")] | if length==1 then .[0] else empty end'
}
wait_report() { # namespace kind name [jq condition]; prints the report (tries x 10s)
  local cond=${4:-true} r
  for _ in $(seq 1 "${tries:-60}"); do
    r=$(report "$1" "$2" "$3" 2>/dev/null) || r=
    if [[ -n $r ]] && jq -e "$cond" <<<"$r" >/dev/null; then echo "$r"; return 0; fi
    sleep 10
  done
  echo "timed out waiting for the report of $1/$2/$3 ($cond)" >&2; "${k[@]}" get vulnerabilityreports,jobs,pods -A >&2; return 1
}
phases=()
snapshot() { # phase
  mark "snapshot:$1"; phases+=("$1")
  "${k[@]}" get vulnerabilityreports -A -o json --show-managed-fields > "$work/reports-$1.raw.json"
}
# Every reuse step must finish before the first report reaches its TTL.
within_ttl() {
  local created; created=$(date -d "$(jq -r .metadata.creationTimestamp <<<"$web0")" +%s)
  (( $(date +%s) < created + ${report_ttl%m} * 60 - 60 )) || { echo "reuse steps overran the ${report_ttl} report TTL; rerun" >&2; exit 1; }
}
operator_down() { # stop the operator now: no grace period, so a running scan job is not processed
  "${k[@]}" scale deployment/trivy-operator -n trivy-system --replicas=0
  "${k[@]}" delete pod -n trivy-system -l app.kubernetes.io/name=trivy-operator --grace-period=0 --force --wait=true 2>/dev/null || true
  "${k[@]}" wait --for=delete pod -n trivy-system -l app.kubernetes.io/name=trivy-operator --timeout=120s
}
operator_up() {
  "${k[@]}" scale deployment/trivy-operator -n trivy-system --replicas=1
  rollout deployment/trivy-operator trivy-system
}
job_of() { # namespace name; the current scan job of a workload's ReplicaSet, as JSON
  "${k[@]}" get jobs -n trivy-system -o json | jq -c --arg ns "$1" --arg n "$2" '[.items[] | select(
    .metadata.labels["trivy-operator.resource.namespace"]==$ns and (.metadata.labels["trivy-operator.resource.name"] | startswith($n+"-")))][0] // empty'
}
wait_job() { # namespace name jq-condition; prints the job (tries x 2s)
  local j
  for _ in $(seq 1 300); do
    j=$(job_of "$1" "$2" 2>/dev/null) || j=
    if [[ -n $j ]] && jq -e "$3" <<<"$j" >/dev/null; then echo "$j"; return 0; fi
    sleep 2
  done
  echo "timed out waiting for the scan job of $1/$2 ($3)" >&2; return 1
}
job_complete='any(.status.conditions[]?; .type=="Complete" and .status=="True")'

for ns in reuse inplace restore lag sbom; do "${k[@]}" create namespace "$ns"; done
deployment reuse web "$alpine317" | apply
statefulset inplace db "$alpine317" | apply
deployment restore web "$alpine316" | apply
rollout deployment/web reuse; rollout statefulset/db inplace; rollout deployment/web restore
web_rs=$(current_rs reuse web)
web0=$(wait_report reuse ReplicaSet "$web_rs")
db0=$(wait_report inplace StatefulSet db)
restore_rs=$(current_rs restore web)
restore0=$(wait_report restore ReplicaSet "$restore_rs")
snapshot initial

# Pod replaced under the same ReplicaSet: the pod template hash is unchanged.
mark podReplaced
"${k[@]}" delete pod -n reuse -l app=web --wait=true
rollout deployment/web reuse
sleep 60; within_ttl; snapshot after-pod-replaced

# Operator restart: every workload is reconciled again.
mark operatorRestarted
"${k[@]}" rollout restart deployment/trivy-operator -n trivy-system
rollout deployment/trivy-operator trivy-system
sleep 90; within_ttl; snapshot after-operator-restart

# Database update: the tag the scan jobs download moves to database B.
tag_db "$work/db-b.manifest.json"
mark databaseMoved
sleep 90; within_ttl; snapshot after-database-moved

# Another client writes the report's metadata.
mark reportAnnotated
"${k[@]}" annotate vulnerabilityreport -n reuse "$(jq -r .metadata.name <<<"$web0")" konstapel.test/reviewed=true
within_ttl; snapshot after-report-annotated

# A second Deployment with the same image digest: a new scan subject.
mark copyWorkloadCreated
deployment reuse web-copy "$alpine317" | apply
rollout deployment/web-copy reuse
wait_report reuse ReplicaSet "$(current_rs reuse web-copy)" >/dev/null
within_ttl; snapshot after-copy-workload

# StatefulSet image change: same owner and report name, new pod template hash.
mark inplaceUpdated
statefulset inplace db "$alpine318" | apply
rollout statefulset/db inplace
wait_report inplace StatefulSet db ".metadata.labels[\"resource-spec-hash\"] != $(jq '.metadata.labels["resource-spec-hash"]' <<<"$db0")" >/dev/null
within_ttl; snapshot after-inplace-update

# Backup restore: the report is deleted and re-created with its old content while
# the operator is stopped (so no scan races the re-creation), then the operator
# returns and finds a report for the current pod template hash.
operator_down
restore_name=$(jq -r .metadata.name <<<"$restore0")
"${k[@]}" get vulnerabilityreport -n restore "$restore_name" -o json \
  | jq 'del(.metadata.uid, .metadata.resourceVersion, .metadata.creationTimestamp, .metadata.generation, .metadata.managedFields)' > "$work/restore-backup.json"
"${k[@]}" delete vulnerabilityreport -n restore "$restore_name" --wait=true
"${k[@]}" create -f "$work/restore-backup.json"
mark reportRestored
operator_up
sleep 60; within_ttl; snapshot after-restore

# Report TTL: the first reports expire; the restored one is younger by creation time.
tries=120 wait_report reuse ReplicaSet "$web_rs" ".metadata.uid != $(jq .metadata.uid <<<"$web0")" >/dev/null
tries=60 wait_report inplace StatefulSet db ".metadata.uid != $(jq .metadata.uid <<<"$db0")" >/dev/null
snapshot after-report-ttl

# Processing lag, no scan-job TTL: a scan job completes while the operator is
# down; the operator processes the finished job when it returns.
deployment lag unbounded "$alpine318" | apply
rollout deployment/unbounded lag
wait_job lag unbounded true >/dev/null
operator_down
mark lagUnboundedOperatorStopped
wait_job lag unbounded "$job_complete" >/dev/null
[[ -z $(report lag ReplicaSet "$(current_rs lag unbounded)") ]] || { echo "the scan finished before the operator stopped; rerun" >&2; exit 1; }
mark lagUnboundedJobCompleted
sleep 180
mark lagUnboundedOperatorStarted
operator_up
wait_report lag ReplicaSet "$(current_rs lag unbounded)" >/dev/null
snapshot lag-unbounded

# Processing lag with a scan-job TTL: Kubernetes deletes the finished job before the
# operator returns, so the operator scans again instead of processing it.
helm_install bounded --set-string operator.scanJobTTL=1m
deployment lag bounded "$alpine316" | apply
rollout deployment/bounded lag
wait_job lag bounded true >/dev/null
operator_down
mark lagBoundedOperatorStopped
wait_job lag bounded "$job_complete" >/dev/null
[[ -z $(report lag ReplicaSet "$(current_rs lag bounded)") ]] || { echo "the scan finished before the operator stopped; rerun" >&2; exit 1; }
mark lagBoundedJobCompleted
for _ in $(seq 1 90); do [[ -z $(job_of lag bounded) ]] && break; sleep 2; done
[[ -z $(job_of lag bounded) ]] || { echo "the finished scan job was not deleted by its TTL" >&2; exit 1; }
mark lagBoundedJobDeleted
sleep 60
mark lagBoundedOperatorStarted
operator_up
wait_report lag ReplicaSet "$(current_rs lag bounded)" >/dev/null
snapshot lag-bounded

# Cluster SBOM cache: a second workload with an already-scanned image may reuse
# the cached SBOM instead of analysing the image. Digest-pinned (first, second)
# and tag-only (third, fourth) references are looked up differently upstream.
helm_install sbom --set operator.sbomGenerationEnabled=true --set operator.clusterSbomCacheEnabled=true
cached_sbom() { # artifact tag as the report records it
  for _ in $(seq 1 60); do
    "${k[@]}" get clustersbomreports -o json | jq -e --arg t "$1" 'any(.items[]; .report.artifact.tag == $t)' >/dev/null && return 0
    sleep 5
  done
  echo "no cluster SBOM for $1" >&2; return 1
}
sbom_pair() { # first second image recorded-tag mark
  deployment sbom "$1" "$3" | apply
  rollout "deployment/$1" sbom
  wait_report sbom ReplicaSet "$(current_rs sbom "$1")" >/dev/null
  cached_sbom "$4"
  mark "$5"
  deployment sbom "$2" "$3" | apply
  rollout "deployment/$2" sbom
  wait_report sbom ReplicaSet "$(current_rs sbom "$2")" >/dev/null
}
sbom_pair first second "$alpine317" "${alpine317%@*}" sbomDigestCached
sbom_pair third fourth "${alpine318%@*}" 3.18.0 sbomTagCached
snapshot sbom
"${k[@]}" get clustersbomreports -o json > "$work/clustersbomreports.raw.json"
"${k[@]}" get sbomreports -n sbom -o json > "$work/sbomreports.raw.json"

kill "$recorder" 2>/dev/null || true; wait "$recorder" 2>/dev/null || true; recorder=
"${k[@]}" get deployments,replicasets,statefulsets,pods -A -o json > "$work/workloads.raw.json"
"${k[@]}" get configmaps -n trivy-system -o json > "$work/configmaps.raw.json"
"${k[@]}" version -o json > "$work/kubernetes-version.json"
"${k[@]}" logs -n trivy-system deploy/trivy-operator --tail=-1 > "$work/operator.log" 2>&1 || true
docker logs "$registry_id" > "$work/registry.log" 2>&1
printf '%s\n' "${phases[@]}" > "$work/phases.txt"
for key in "${!timeline[@]}"; do jq -n --arg k "$key" --arg v "${timeline[$key]}" '{($k): $v}'; done | jq -s 'add' > "$work/timeline.json"
jq -n --arg registry "$registry" --arg ttl "$report_ttl" \
  --arg alpine317 "$alpine317" --arg alpine318 "$alpine318" --arg alpine316 "$alpine316" \
  --arg dbA "$(sha "$work/db-a.manifest.json")" --arg dbB "$(sha "$work/db-b.manifest.json")" \
  --slurpfile dbAManifest "$work/db-a.manifest.json" --slurpfile dbBManifest "$work/db-b.manifest.json" \
  --slurpfile dbAMeta "$work/db-a.metadata.json" --slurpfile dbBMeta "$work/db-b.metadata.json" '{
  registry: $registry, scannerReportTTL: $ttl,
  images: {alpine317: $alpine317, alpine318: $alpine318, alpine316: $alpine316},
  database: {repository: ($registry + "/aquasec/trivy-db:2"),
    a: {manifestDigest: $dbA, layerDigest: $dbAManifest[0].layers[0].digest, metadata: $dbAMeta[0]},
    b: {manifestDigest: $dbB, layerDigest: $dbBManifest[0].layers[0].digest, metadata: $dbBMeta[0]}}}' > "$work/scenario.json"

scripts/sanitize-trivy-evaluation-time.sh "$work" "$fixtures"
echo "fixtures written to $fixtures"
