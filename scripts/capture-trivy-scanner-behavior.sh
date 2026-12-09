#!/usr/bin/env bash
# Capture the scanner-behavior evidence of task 1.4
# (testdata/trivy-operator/scanner-behavior) on a disposable kind cluster. Run as
# the "scanner-behavior" scenario of the fixture capture:
#   devbox run -- bash scripts/capture-trivy-fixtures.sh KUBECONFIG WORKDIR scanner-behavior
# Serialize with other live runs: flock /tmp/konstapel-live-cluster.lock ...
#
# One pinned operator/scanner install; each scenario changes the operator's scanner
# configuration (the trivy-operator-trivy-config ConfigMap the scan jobs read, or
# the operator's own settings), starts a fresh Deployment of the pinned image with
# unfixed findings, records the report or, for failures, every scan attempt the
# operator made, and restores the baseline configuration:
#   baseline, severity-high-critical, ignore-unfixed, ignorefile-yaml,
#   ignorefile-chart-list, ignore-policy, configfile-ignore-unfixed, vex-configfile
#     (successful scans under filtering or suppression);
#   oversized, unpullable, scanner-timeout, oom, job-timeout, db-unavailable
#     (failed scans);
#   ttl-expiry-db-unavailable (the baseline report expires while the database is
#     unavailable).
# etcd runs with --max-request-bytes lowered to 512 KiB so the oversized scenario
# reaches the store-size rejection with a small image; every other report is far
# below it, and the default limit (1.5 MiB) takes the same code path.
# Only the cluster this run created (kube-system UID recorded at creation) is deleted.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/runtime.env
kubeconfig=${1:?explicit kubeconfig path required}
work=${2:?work directory required}
fixtures=${KONSTAPEL_TRIVY_SCANNER_FIXTURE_DIR:-testdata/trivy-operator/scanner-behavior}
name=${KONSTAPEL_CLUSTER_NAME:-konstapel-assessment-trivy-scanner}
[[ "$name" =~ ^konstapel-assessment(-[a-z0-9-]+)?$ ]] || { echo "Invalid disposable cluster name" >&2; exit 1; }
context=kind-$name
ns=scanner-behavior
etcd_max_request_bytes=524288
k=(kubectl --request-timeout=30s --kubeconfig "$kubeconfig" --context "$context")
mkdir -p "$work/scenarios" "$fixtures"

if kind get clusters 2>/dev/null | grep -qx "$name"; then
  echo "Refusing to reuse or delete existing cluster $name" >&2; exit 1
fi
created=false
cleanup() {
  status=$?
  if [[ $created == true && $status -ne 0 ]]; then
    for pod in $("${k[@]}" get pods -n trivy-system -l app.kubernetes.io/name=trivy-operator -o jsonpath='{.items[*].metadata.name}' 2>/dev/null); do
      "${k[@]}" logs -n trivy-system "$pod" --tail=-1 > "$work/failed-run-operator-$pod.log" 2>&1 || true
    done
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

chart=$(scripts/fetch-chart.sh trivy-operator)
cat > "$work/kind.yaml" <<YAML
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
kubeadmConfigPatches:
- |
  apiVersion: kubeadm.k8s.io/v1beta4
  kind: ClusterConfiguration
  etcd:
    local:
      extraArgs:
      - {name: max-request-bytes, value: "$etcd_max_request_bytes"}
YAML
kind create cluster --name "$name" --kubeconfig "$kubeconfig" --image "$KONSTAPEL_NODE_IMAGE" --config "$work/kind.yaml" --wait 180s
created=true
"${k[@]}" get namespace kube-system -o jsonpath='{.metadata.uid}' > "$work/cluster-uid"
"${k[@]}" get pods -n kube-system -l component=etcd -o json > "$work/etcd-pod.json"
jq -e --arg arg "--max-request-bytes=$etcd_max_request_bytes" 'any(.items[0].spec.containers[0].command[]; . == $arg)' "$work/etcd-pod.json" >/dev/null \
  || { echo "etcd did not start with $etcd_max_request_bytes max request bytes" >&2; exit 1; }

split() { ref=${1%%@*}; tag=${ref##*:}; path=${ref%:*}; echo "${path%%/*} ${path#*/} $tag"; }
read -r op_registry op_repository op_tag <<<"$(split "$KONSTAPEL_TRIVY_OPERATOR_IMAGE")"
read -r sc_registry sc_repository sc_tag <<<"$(split "$KONSTAPEL_TRIVY_IMAGE")"
helm upgrade --install trivy-operator "$chart" --kubeconfig "$kubeconfig" --kube-context "$context" -n trivy-system --create-namespace \
  -f "$fixtures/values.yaml" \
  --set image.registry="$op_registry" --set image.repository="$op_repository" --set image.tag="$op_tag" \
  --set trivy.image.registry="$sc_registry" --set trivy.image.repository="$sc_repository" --set trivy.image.tag="$sc_tag" \
  --wait --timeout 10m 2>&1 | tee "$work/helm-install.log"
"${k[@]}" create namespace "$ns"

cm=trivy-operator-trivy-config
"${k[@]}" get configmap -n trivy-system "$cm" -o json | jq '.data' > "$work/baseline-trivy-config.json"
"${k[@]}" get configmap -n trivy-system trivy-operator-config -o json | jq '.data' > "$work/baseline-operator-config.json"
set_data() { # configmap, full data object (JSON): replace the data exactly
  "${k[@]}" get configmap -n trivy-system "$1" -o json | jq --argjson data "$2" '.data = $data' | "${k[@]}" replace -f - >/dev/null
}
operator_logs() { # every current operator Pod's log; a restart replaces the Pod
  for pod in $("${k[@]}" get pods -n trivy-system -l app.kubernetes.io/name=trivy-operator -o jsonpath='{.items[*].metadata.name}'); do
    "${k[@]}" logs -n trivy-system "$pod" --tail=-1 > "$work/operator-$pod.log" 2>&1 || true
  done
}
restart_operator() {
  operator_logs
  "${k[@]}" rollout restart deployment/trivy-operator -n trivy-system >/dev/null
  "${k[@]}" rollout status deployment/trivy-operator -n trivy-system --timeout=300s
}
deployment() { # name image
  cat <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: {name: $1, namespace: $ns, labels: {app: $1}}
spec:
  replicas: 1
  selector: {matchLabels: {app: $1}}
  template:
    metadata: {labels: {app: $1}}
    spec:
      containers:
      - {name: app, image: "$2", command: [sleep, "86400"]}
YAML
}
replicaset_of() { # deployment
  for _ in $(seq 1 60); do
    rs=$("${k[@]}" get rs -n "$ns" -l app="$1" -o json | jq -r '.items[0].metadata.name // empty')
    [[ -n $rs ]] && { echo "$rs"; return 0; }
    sleep 2
  done
  echo "no ReplicaSet for $1" >&2; return 1
}
report_count() { # replicaset
  "${k[@]}" get vulnerabilityreports -n "$ns" -l trivy-operator.resource.name="$1" -o json | jq '.items | length'
}
# observe SCENARIO RS EXPECT SECONDS: poll the scan jobs and pods for the ReplicaSet
# (they are deleted by the operator once processed) and the reports. EXPECT=report
# returns once a report exists; EXPECT=none watches the full window and records
# whether a scan attempt failed.
observe() {
  local scenario=$1 rs=$2 expect=$3 seconds=$4 out=$work/scenarios/$1
  local start=$SECONDS failed_seen=false
  : > "$out/attempts.jsonl"
  while (( SECONDS - start < seconds )); do
    # Scenarios run one at a time, so every scan Job/Pod in the window is this scenario's
    # (or a rescan the operator started on its own, which is recorded too).
    snapshot=$("${k[@]}" get jobs,pods -n trivy-system -l app.kubernetes.io/managed-by=trivy-operator -o json 2>/dev/null || echo '{"items":[]}')
    if [[ $(jq '.items | length' <<<"$snapshot") -gt 0 ]]; then
      jq -c --arg at "$(date -u +%FT%TZ)" '{at: $at, items}' <<<"$snapshot" >> "$out/attempts.jsonl"
      for pod in $(jq -r '.items[] | select(.kind=="Pod") | select(any((.status.initContainerStatuses // []) + (.status.containerStatuses // []) | .[]; .state.terminated.exitCode != null and .state.terminated.exitCode != 0)) | .metadata.name' <<<"$snapshot"); do
        failed_seen=true
        [[ -s $out/scan-$pod.log ]] || "${k[@]}" logs -n trivy-system "$pod" --all-containers > "$out/scan-$pod.log" 2>&1 || true
      done
      # The init container downloads the vulnerability database: keep its log (the
      # only place database provenance could appear) before the Job is deleted.
      for pod in $(jq -r '.items[] | select(.kind=="Pod") | select(any(.status.initContainerStatuses[]?; .state.terminated != null)) | .metadata.name' <<<"$snapshot"); do
        [[ -s $out/init-$pod.log ]] || "${k[@]}" logs -n trivy-system "$pod" -c "$(jq -r --arg p "$pod" '.items[] | select(.metadata.name==$p) | .spec.initContainers[0].name' <<<"$snapshot")" > "$out/init-$pod.log" 2>&1 || true
      done
      if jq -e 'any(.items[]; .kind=="Job" and any(.status.conditions[]?; .type=="Failed" and .status=="True"))' <<<"$snapshot" >/dev/null; then failed_seen=true; fi
    fi
    if [[ $expect == report && $(report_count "$rs") -gt 0 ]]; then
      sleep 5; return 0
    fi
    sleep 2
  done
  if [[ $expect == report ]]; then
    echo "timed out waiting for the $scenario report" >&2; "${k[@]}" get vulnerabilityreports,jobs,pods -A >&2; return 1
  fi
  # Recorded, not enforced: a scan can succeed and its report still be rejected.
  echo "$failed_seen" > "$out/failed-attempt-seen"
}
# scenario NAME IMAGE EXPECT SECONDS TRIVY-DELTA [OPERATOR-DELTA]
scenario() {
  local scenario=$1 image=$2 expect=$3 seconds=$4 delta=$5 opdelta=${6:-'{}'} out=$work/scenarios/$1
  mkdir -p "$out"
  echo "== scenario $scenario"
  set_data "$cm" "$(jq -c --argjson d "$delta" '. + $d | with_entries(select(.value != null))' "$work/baseline-trivy-config.json")"
  if [[ $opdelta != '{}' ]]; then
    set_data trivy-operator-config "$(jq -c --argjson d "$opdelta" '. + $d' "$work/baseline-operator-config.json")"
    restart_operator
  fi
  sleep 5 # the operator reads the scanner ConfigMap through its cache when it builds a scan job
  "${k[@]}" get configmap -n trivy-system "$cm" -o json | jq '.data' > "$out/trivy-config.json"
  "${k[@]}" get configmap -n trivy-system trivy-operator-config -o json | jq '.data' > "$out/operator-config.json"
  jq -n --arg scenario "$scenario" --arg image "$image" --arg expect "$expect" --argjson delta "$delta" --argjson opdelta "$opdelta" \
    --arg started "$(date -u +%FT%TZ)" '{scenario: $scenario, image: $image, expect: $expect, trivyConfigDelta: $delta, operatorConfigDelta: $opdelta, started: $started}' > "$out/scenario.json"
  deployment "$scenario" "$image" | "${k[@]}" apply -f - >/dev/null
  rs=$(replicaset_of "$scenario")
  echo "$rs" > "$out/replicaset"
  observe "$scenario" "$rs" "$expect" "$seconds"
  "${k[@]}" get vulnerabilityreports -n "$ns" -l trivy-operator.resource.name="$rs" -o json > "$out/vulnerabilityreports.raw.json"
  "${k[@]}" get deployment,replicaset,pods -n "$ns" -l app="$scenario" -o json > "$out/workload.raw.json"
  jq --arg ended "$(date -u +%FT%TZ)" '. + {ended: $ended}' "$out/scenario.json" > "$out/scenario.tmp" && mv "$out/scenario.tmp" "$out/scenario.json"
  # Stop the workload so later configuration changes cannot rescan it: a failed
  # scenario's Deployment is deleted (the operator would retry it), a successful one
  # is scaled to zero so its ReplicaSet, and thus its report, remains.
  if [[ $expect == none ]]; then
    "${k[@]}" delete deployment "$scenario" -n "$ns" --wait=true >/dev/null
  else
    "${k[@]}" scale deployment "$scenario" -n "$ns" --replicas=0 >/dev/null
  fi
  if [[ $opdelta != '{}' ]]; then
    set_data trivy-operator-config "$(cat "$work/baseline-operator-config.json")"
    restart_operator
  fi
  set_data "$cm" "$(cat "$work/baseline-trivy-config.json")"
}

unfixed=$KONSTAPEL_TRIVY_FIXTURE_UNFIXED_IMAGE
# A well-formed reference to a digest that does not exist in the repository.
unpullable="${unfixed%@*}@sha256:$(printf '0%.0s' $(seq 1 63))1"
ignore_yaml=$(cat <<'YAML'
vulnerabilities:
- id: CVE-2023-45853
  statement: Konstapel fixture suppression (zlib1g, will_not_fix)
- id: CVE-2025-69720
  statement: Konstapel fixture suppression (ncurses, affected)
YAML
)
# The chart renders a list-valued trivy.ignoreFile (its documented example) as a
# YAML list into the plain .trivyignore file.
ignore_list='- CVE-2023-45853
'
policy=$(cat <<'REGO'
package trivy

import rego.v1

default ignore := false

ignore if input.Severity == "CRITICAL"
REGO
)
openvex=$(jq -c -n '{"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://konstapel.invalid/vex/scanner-behavior-1",
  author: "Konstapel fixture", timestamp: "2026-12-09T00:00:00Z", version: 1,
  statements: [{vulnerability: {name: "CVE-2023-45853"},
    products: [{"@id": "pkg:deb/debian/zlib1g@1.2.13.dfsg-1?arch=amd64&distro=debian-12.0&epoch=1"}],
    status: "not_affected", justification: "vulnerable_code_not_in_execute_path"}]}')

scenario baseline "$unfixed" report 900 '{}'
"${k[@]}" get vulnerabilityreports -n "$ns" -o json > "$work/baseline-report-before-failures.raw.json"
scenario severity-high-critical "$unfixed" report 900 '{"trivy.severity": "HIGH,CRITICAL"}'
scenario ignore-unfixed "$unfixed" report 900 '{"trivy.ignoreUnfixed": "true"}'
scenario ignorefile-yaml "$unfixed" report 900 "$(jq -n --arg f "$ignore_yaml" '{"trivy.ignoreFileName": ".trivyignore.yaml", "trivy.ignoreFile": $f}')"
scenario ignorefile-chart-list "$unfixed" report 900 "$(jq -n --arg f "$ignore_list" '{"trivy.ignoreFile": $f}')"
# Trivy evaluates the Rego policy per finding, which takes minutes for this image;
# the scanner timeout and CPU limit are raised so the scan completes.
scenario ignore-policy "$unfixed" report 1500 "$(jq -n --arg p "$policy" --arg key "trivy.ignorePolicy.$ns" '{($key): $p, "trivy.timeout": "18m0s", "trivy.resources.limits.cpu": "2"}')"
scenario configfile-ignore-unfixed "$unfixed" report 900 "$(jq -n '{"trivy.configFile": "vulnerability:\n  ignore-unfixed: true\n"}')"
# The operator mounts no VEX document; its ignore-file mount is the only way to put
# one into the scan container, where Trivy also reads it as an inert plain ignore file.
scenario vex-configfile "$unfixed" report 900 "$(jq -n --arg vex "$openvex" '{"trivy.ignoreFileName": "konstapel.openvex.json", "trivy.ignoreFile": $vex,
  "trivy.configFile": "vulnerability:\n  vex:\n  - /etc/trivy/konstapel.openvex.json\n"}')"
scenario oversized "$unfixed" none 300 '{"trivy.additionalVulnerabilityReportFields": "Description,Links,CVSS,Target,Class,PackagePath,PackageType"}'
scenario unpullable "$unpullable" none 240 '{}'
scenario scanner-timeout "$unfixed" none 240 '{"trivy.timeout": "2s"}'
scenario oom "$unfixed" none 240 '{"trivy.resources.requests.memory": "24M", "trivy.resources.limits.memory": "24M"}'
scenario job-timeout "$unfixed" none 240 '{}' '{"OPERATOR_SCAN_JOB_TIMEOUT": "20s"}'
scenario db-unavailable "$unfixed" none 240 '{"trivy.dbRepository": "konstapel-db.invalid/aquasec/trivy-db"}'

# The baseline report is untouched by the failures above. Expire it (report TTL
# annotation) while the database is unavailable and watch whether anything replaces it.
out=$work/scenarios/ttl-expiry-db-unavailable
mkdir -p "$out"
"${k[@]}" get vulnerabilityreports -n "$ns" -o json > "$work/baseline-report-after-failures.raw.json"
set_data "$cm" "$(jq -c '. + {"trivy.dbRepository": "konstapel-db.invalid/aquasec/trivy-db"}' "$work/baseline-trivy-config.json")"
sleep 5
"${k[@]}" get configmap -n trivy-system "$cm" -o json | jq '.data' > "$out/trivy-config.json"
baseline_rs=$(cat "$work/scenarios/baseline/replicaset")
"${k[@]}" scale deployment baseline -n "$ns" --replicas=1 >/dev/null
jq -n --arg started "$(date -u +%FT%TZ)" --arg rs "$baseline_rs" --arg image "$unfixed" '{scenario: "ttl-expiry-db-unavailable", image: $image, expect: "none", replicaSet: $rs,
  trivyConfigDelta: {"trivy.dbRepository": "konstapel-db.invalid/aquasec/trivy-db"}, operatorConfigDelta: {}, started: $started}' > "$out/scenario.json"
echo "$baseline_rs" > "$out/replicaset"
report=$("${k[@]}" get vulnerabilityreports -n "$ns" -l trivy-operator.resource.name="$baseline_rs" -o jsonpath='{.items[0].metadata.name}')
"${k[@]}" annotate vulnerabilityreport -n "$ns" "$report" --overwrite trivy-operator.aquasecurity.github.io/report-ttl=1s >/dev/null
observe ttl-expiry-db-unavailable "$baseline_rs" none 300
"${k[@]}" get vulnerabilityreports -n "$ns" -l trivy-operator.resource.name="$baseline_rs" -o json > "$out/vulnerabilityreports.raw.json"
jq --arg ended "$(date -u +%FT%TZ)" '. + {ended: $ended}' "$out/scenario.json" > "$out/scenario.tmp" && mv "$out/scenario.tmp" "$out/scenario.json"
set_data "$cm" "$(cat "$work/baseline-trivy-config.json")"

"${k[@]}" get events -n trivy-system -o json > "$work/events-trivy-system.raw.json"
"${k[@]}" get events -n "$ns" -o json > "$work/events-workloads.raw.json"
"${k[@]}" get configmaps -n trivy-system -o json > "$work/configmaps.raw.json"
"${k[@]}" get deployment trivy-operator -n trivy-system -o json > "$work/operator-deployment.raw.json"
"${k[@]}" get vulnerabilityreports -A -o json > "$work/vulnerabilityreports-final.raw.json"
"${k[@]}" version -o json > "$work/kubernetes-version.json"
operator_logs
docker exec "$name-control-plane" crictl images --digests -o json > "$work/node-images.json"
for pin in "$KONSTAPEL_TRIVY_OPERATOR_IMAGE" "$KONSTAPEL_TRIVY_IMAGE"; do
  jq -e --arg ref "${pin%@*}" --arg digest "${pin#*@}" 'any(.images[]; (.repoDigests|index(($ref|sub(":[^:]*$";""))+"@"+$digest)) != null)' "$work/node-images.json" >/dev/null \
    || { echo "node did not pull $pin by that digest" >&2; exit 1; }
done
curl -fsSI -H 'Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json' \
  https://mirror.gcr.io/v2/aquasec/trivy-db/manifests/2 | tr -d '\r' | sed -n 's/^[Dd]ocker-[Cc]ontent-[Dd]igest: //p' > "$work/trivy-db-digest"
helm get values trivy-operator -n trivy-system --kubeconfig "$kubeconfig" --kube-context "$context" -o json > "$work/helm-values.json"

KONSTAPEL_CLUSTER_NAME=$name scripts/sanitize-trivy-scanner-behavior.sh "$work" "$fixtures"
echo "fixtures written to $fixtures"
