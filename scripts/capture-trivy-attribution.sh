#!/usr/bin/env bash
# Capture the scan-attribution evidence (owner decision 2026-12-11; design
# "Scan attribution investigation") under testdata/trivy-operator/attribution on a
# disposable kind cluster. Run as the "attribution" scenario of the fixture capture:
#   devbox run -- bash scripts/capture-trivy-fixtures.sh KUBECONFIG WORKDIR attribution
# Serialize with other live runs: flock /tmp/konstapel-live-cluster.lock ...
#
# Question: can a VulnerabilityReport of the pinned operator be tied, verifiably,
# to the scan that produced it and to the configuration that scan consumed? A
# recorder polls every scan Job and scan Pod (all namespaces) and every
# trivy-operator-trivy-config/trivy-operator ConfigMap every 2 s: it is the best
# external observer Konstapel could be (it needs far more access than Konstapel
# has). Scenarios, one alpine 3.16.0 image (one Critical, High and Medium findings):
#   baseline           chart-default configuration;
#   no-rescan          the configuration changes and the operator restarts: no scan,
#                      report unchanged; then a client writing as field manager
#                      "trivy-operator" rewrites the report body without any scan;
#   late-finish        the scan completes while the operator is down, then the
#                      severity filter and scanner tag change; the operator returns
#                      and writes the report after the change;
#   pending-pod        the scan Job is created, its Pod cannot be scheduled (node
#                      cordoned), the configuration changes (severity filter and
#                      ignore file), then the Pod runs;
#   downtime-revert    the severity filter is set and reverted through chart values
#                      (helm upgrade) while an observer is "down", with a scan between;
#   sbom-cache         the cluster SBOM cache: a second tag-only workload reuses the
#                      first one's SBOM after the severity filter changes;
#   policy-namespace,
#   policy-workload    namespace- and workload-scoped Rego ignore policies;
#   skip-files         a workload annotation that removes package metadata, under
#                      the chart-default scanner configuration;
#   hidden-config      a trivy.yaml with a VEX document mounted into the scan
#                      container's working directory through the operator's
#                      scanJob.customVolumes (no trivy-operator-trivy-config key),
#                      scanned before and after the operator restart that applies it;
#   tenant-override    scan jobs in the workload namespace, where a namespace-owned
#                      ConfigMap of the operator's name sets the severity filter.
# Chart values are also rendered (helm template, no cluster) to show which keys each
# filtering value produces. Only the cluster this run created (kube-system UID) is
# deleted and only the recorder process it started is stopped.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/runtime.env
kubeconfig=${1:?explicit kubeconfig path required}
work=${2:?work directory required}
fixtures=${KONSTAPEL_TRIVY_ATTRIBUTION_FIXTURE_DIR:-testdata/trivy-operator/attribution}
name=${KONSTAPEL_CLUSTER_NAME:-konstapel-assessment-trivy-attribution}
[[ "$name" =~ ^konstapel-assessment(-[a-z0-9-]+)?$ ]] || { echo "Invalid disposable cluster name" >&2; exit 1; }
context=kind-$name
node=$name-control-plane
k=(kubectl --request-timeout=60s --kubeconfig "$kubeconfig" --context "$context")
mkdir -p "$work/scenarios" "$fixtures"

if kind get clusters 2>/dev/null | grep -qx "$name"; then
  echo "Refusing to reuse or delete existing cluster $name" >&2; exit 1
fi
created=false
recorder=
cleanup() {
  status=$?
  if [[ -n $recorder ]]; then kill "$recorder" 2>/dev/null || true; wait "$recorder" 2>/dev/null || true; fi
  if [[ $created == true && $status -ne 0 ]]; then
    "${k[@]}" logs -n trivy-system deploy/trivy-operator --tail=-1 > "$work/failed-run-operator.log" 2>&1 || true
    "${k[@]}" get vulnerabilityreports,jobs,pods -A > "$work/failed-run-state.txt" 2>&1 || true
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
split() { ref=${1%%@*}; tag=${ref##*:}; path=${ref%:*}; echo "${path%%/*} ${path#*/} $tag"; }
read -r op_registry op_repository op_tag <<<"$(split "$KONSTAPEL_TRIVY_OPERATOR_IMAGE")"
read -r sc_registry sc_repository sc_tag <<<"$(split "$KONSTAPEL_TRIVY_IMAGE")"
pins=(--set image.registry="$op_registry" --set image.repository="$op_repository" --set image.tag="$op_tag"
  --set trivy.image.registry="$sc_registry" --set trivy.image.repository="$sc_repository" --set trivy.image.tag="$sc_tag")

kind create cluster --name "$name" --kubeconfig "$kubeconfig" --image "$KONSTAPEL_NODE_IMAGE" --wait 180s
created=true
"${k[@]}" get namespace kube-system -o jsonpath='{.metadata.uid}' > "$work/cluster-uid"



helm_values=(-f "$fixtures/values.yaml" "${pins[@]}")
helm_upgrade() { # phase extra-values...
  local phase=$1; shift
  helm_values+=("$@")
  # --force-conflicts: the scenarios edit the scanner ConfigMap with kubectl, which
  # owns those fields until the next chart upgrade takes them back.
  helm upgrade --install trivy-operator "$chart" --kubeconfig "$kubeconfig" --kube-context "$context" -n trivy-system --create-namespace --force-conflicts \
    "${helm_values[@]}" --wait --timeout 10m 2>&1 | tee -a "$work/helm-install.log"
  "${k[@]}" rollout status deployment/trivy-operator -n trivy-system --timeout=300s
  helm get values trivy-operator -n trivy-system --kubeconfig "$kubeconfig" --kube-context "$context" -o json > "$work/helm-values-$phase.json"
}
helm_upgrade initial

# Chart values that filter findings, rendered (client-side dry run, nothing is
# created; after the install so the chart CRDs resolve): which ConfigMap keys and
# operator environment each one produces.
render() { # label values...
  helm template trivy-operator "$chart" -n trivy-system -f "$fixtures/values.yaml" "${pins[@]}" "${@:2}" \
    | "${k[@]}" create --dry-run=client -o json -f - \
    | jq -s --arg label "$1" '{label: $label, objects: map(.items? // . | if type == "array" then .[] else . end
        | select(.kind == "ConfigMap" or .kind == "Deployment") | {kind, name: .metadata.name,
        data: (.data // null), envFrom: (if .kind == "Deployment" then .spec.template.spec.containers[0].envFrom else null end)})}'
}
{
  render default
  render severity --set-string 'trivy.severity=HIGH\,CRITICAL'
  render ignoreUnfixed --set-string trivy.ignoreUnfixed=true
  render ignoreFile --set 'trivy.ignoreFile[0]=CVE-2022-37434'
  render ignorePolicyNamespace --set-string 'trivy.ignorePolicy\.attr-paths=package trivy'
  render configFile --set-string 'trivy.configFile=vulnerability:'
  render skipFiles --set-string trivy.skipFiles=/lib/apk/db/installed
  render vulnType --set-string trivy.vulnType=library
  render createConfigFalse --set trivy.createConfig=false
  render valuesFromConfigMap --set-string operator.valuesFromConfigMap=extra-operator-settings
  render customVolumes --set-json 'trivyOperator.scanJobCustomVolumes=[{"name":"hidden","configMap":{"name":"hidden"}}]' \
    --set-json 'trivyOperator.scanJobCustomVolumesMount=[{"name":"hidden","mountPath":"/trivy.yaml","subPath":"trivy.yaml"}]'
  render scanJobsInSameNamespace --set trivyOperator.scanJobsInSameNamespace=true
} | jq -s . > "$work/chart-values.json"

for ns in attr attr-paths attr-tenant; do "${k[@]}" create namespace "$ns"; done

cm=trivy-operator-trivy-config
"${k[@]}" get configmap -n trivy-system "$cm" -o json | jq '.data' > "$work/baseline-trivy-config.json"
set_cm() { # delta (JSON; null removes a key): applied to the baseline scanner configuration
  "${k[@]}" get configmap -n trivy-system "$cm" -o json \
    | jq --argjson d "$(jq -c --argjson d "$1" '. + $d | with_entries(select(.value != null))' "$work/baseline-trivy-config.json")" '.data = $d' \
    | "${k[@]}" replace -f - >/dev/null
}
restore_cm() { set_cm '{}'; }
restart_operator() {
  "${k[@]}" rollout restart deployment/trivy-operator -n trivy-system >/dev/null
  "${k[@]}" rollout status deployment/trivy-operator -n trivy-system --timeout=300s
}
operator_down() { # no grace period: a finished scan job is not processed
  "${k[@]}" scale deployment/trivy-operator -n trivy-system --replicas=0
  "${k[@]}" delete pod -n trivy-system -l app.kubernetes.io/name=trivy-operator --grace-period=0 --force --wait=true 2>/dev/null || true
  "${k[@]}" wait --for=delete pod -n trivy-system -l app.kubernetes.io/name=trivy-operator --timeout=120s
}
operator_up() {
  "${k[@]}" scale deployment/trivy-operator -n trivy-system --replicas=1
  "${k[@]}" rollout status deployment/trivy-operator -n trivy-system --timeout=300s
}

# Recorder: every scan Job and Pod the operator owns (any namespace), as observed
# every 2 s, and each new resourceVersion of the operator's ConfigMaps.
record() {
  while :; do
    local at; at=$(now)
    "${k[@]}" get jobs,pods -A -l app.kubernetes.io/managed-by=trivy-operator -o json 2>/dev/null \
      | jq -c --arg at "$at" '.items[] | {observedAt: $at, kind, namespace: .metadata.namespace, name: .metadata.name, uid: .metadata.uid,
          creationTimestamp: .metadata.creationTimestamp, labels: (.metadata.labels // {}), annotations: (.metadata.annotations // {}),
          ownerReferences: ((.metadata.ownerReferences // []) | map({kind, name, uid})),
          activeDeadlineSeconds: .spec.activeDeadlineSeconds, ttlSecondsAfterFinished: .spec.ttlSecondsAfterFinished,
          podSpec: (if .kind == "Job" then .spec.template.spec else .spec end | {volumes: (.volumes // []),
            initContainers: ((.initContainers // []) | map({name, image, command, args, env: (.env // []), volumeMounts: (.volumeMounts // [])})),
            containers: (.containers | map({name, image, command, args, env: (.env // []), volumeMounts: (.volumeMounts // [])}))}),
          status: (if .kind == "Job" then {startTime: .status.startTime, completionTime: .status.completionTime,
              conditions: ((.status.conditions // []) | map({type, status, reason, lastTransitionTime}))}
            else {phase: .status.phase, startTime: .status.startTime, scheduled: ((.status.conditions // []) | map(select(.type == "PodScheduled")) | first | {status, reason, lastTransitionTime}),
              containerStatuses: (((.status.initContainerStatuses // []) | map(. + {init: true})) + (.status.containerStatuses // [])
                | map({name, init: (.init // false), imageID, startedAt: (.state.terminated.startedAt // .state.running.startedAt),
                       finishedAt: .state.terminated.finishedAt, exitCode: .state.terminated.exitCode}))} end)}' >> "$work/scans.ndjson" 2>/dev/null || true
    "${k[@]}" get configmaps -A -o json 2>/dev/null | jq -c --arg at "$at" '.items[]
        | select(.metadata.name == "trivy-operator-trivy-config" or (.metadata.name == "trivy-operator" and .metadata.namespace == "trivy-system"))
        | {observedAt: $at, namespace: .metadata.namespace, name: .metadata.name, uid: .metadata.uid,
           resourceVersion: .metadata.resourceVersion, data: (.data // {}),
           managedFields: ((.metadata.managedFields // []) | map({manager, operation, time}))}' >> "$work/configmaps.ndjson" 2>/dev/null || true
    sleep 2
  done
}
record &
recorder=$!

image=$KONSTAPEL_TRIVY_FIXTURE_INIT_OS_IMAGE # alpine 3.16.0, digest-pinned
tag_only=${image%@*}
deployment() { # namespace name image [deployment annotations JSON]
  local annotations=${4:-'{}'}
  echo "{apiVersion: apps/v1, kind: Deployment, metadata: {name: $2, namespace: $1, annotations: $annotations}, spec: {replicas: 1,
    selector: {matchLabels: {app: $2}}, template: {metadata: {labels: {app: $2}}, spec: {containers: [{name: app, image: \"$3\", command: [sleep, \"86400\"]}]}}}}" \
    | "${k[@]}" apply -f - >/dev/null
}
replicaset_of() { # namespace deployment
  local rs
  for _ in $(seq 1 60); do
    rs=$("${k[@]}" get rs -n "$1" -l "app=$2" -o json | jq -r '[.items[] | select(.spec.replicas > 0)][0].metadata.name // empty')
    [[ -n $rs ]] && { echo "$rs"; return 0; }
    sleep 2
  done
  echo "no ReplicaSet for $1/$2" >&2; return 1
}
report_of() { # namespace replicaset
  "${k[@]}" get vulnerabilityreports -n "$1" -l "trivy-operator.resource.name=$2" -o json | jq -c '.items[0] // empty'
}
wait_report() { # namespace replicaset [jq condition]
  local r cond=${3:-true}
  for _ in $(seq 1 120); do
    r=$(report_of "$1" "$2" 2>/dev/null) || r=
    if [[ -n $r ]] && jq -e "$cond" <<<"$r" >/dev/null; then return 0; fi
    sleep 5
  done
  echo "timed out waiting for the report of $1/$2" >&2; "${k[@]}" get vulnerabilityreports,jobs,pods -A >&2; return 1
}
job_of() { # replicaset; the scan Job for it in any namespace, as JSON
  "${k[@]}" get jobs -A -l app.kubernetes.io/managed-by=trivy-operator -o json \
    | jq -c --arg rs "$1" '[.items[] | select(.metadata.labels["trivy-operator.resource.name"] == $rs)][0] // empty'
}
wait_job() { # replicaset jq-condition
  local j
  for _ in $(seq 1 300); do
    j=$(job_of "$1" 2>/dev/null) || j=
    if [[ -n $j ]] && jq -e "$2" <<<"$j" >/dev/null; then return 0; fi
    sleep 2
  done
  echo "timed out waiting for the scan job of $1 ($2)" >&2; return 1
}
job_complete='any(.status.conditions[]?; .type == "Complete" and .status == "True")'
declare -A subjects # scenario -> namespace/replicaset
capture() { # scenario namespace replicaset
  local out=$work/scenarios/$1
  mkdir -p "$out"
  subjects[$1]="$2/$3"
  mark "captured:$1"
  "${k[@]}" get vulnerabilityreports -n "$2" -l "trivy-operator.resource.name=$3" -o json --show-managed-fields > "$out/reports.raw.json"
  "${k[@]}" get configmap -n trivy-system "$cm" -o json | jq '{resourceVersion: .metadata.resourceVersion, data}' > "$out/trivy-config.json"
  # The scanner's own output, read from the finished scan Pod while the scan-job
  # TTL keeps it (the operator parses the same log, then drops these fields).
  local pod
  pod=$("${k[@]}" get pods -A -l "app.kubernetes.io/managed-by=trivy-operator,trivy-operator.resource.name=$3" -o json \
    | jq -c '[.items[] | select(.status.phase == "Succeeded")] | sort_by(.metadata.creationTimestamp) | last // empty | {ns: .metadata.namespace, name: .metadata.name, uid: .metadata.uid}')
  if [[ -n $pod ]]; then
    "${k[@]}" logs -n "$(jq -r .ns <<<"$pod")" "$(jq -r .name <<<"$pod")" -c app > "$out/scan-output.raw" 2>/dev/null || true
    jq -c . <<<"$pod" > "$out/scan-pod.json"
  fi
}
scan() { # scenario namespace deployment image [annotations]
  deployment "$2" "$3" "$4" "${5:-}"
  local rs; rs=$(replicaset_of "$2" "$3")
  wait_report "$2" "$rs"
  capture "$1" "$2" "$rs"
}

# Baseline: the chart-default configuration.
mark baselineStarted
scan baseline attr baseline "$image"
baseline_rs=${subjects[baseline]#*/}

# No rescan: the configuration changes and the operator restarts; nothing rescans.
mark noRescanConfigChanged
set_cm '{"trivy.severity": "CRITICAL"}'
sleep 60
mark noRescanOperatorRestarted
restart_operator
sleep 60
capture no-rescan-config attr "$baseline_rs"
restore_cm
# A client writing as field manager "trivy-operator" rewrites the body: only the
# Critical finding, a recomputed summary and a new updateTimestamp. No scan runs.
mark reportRewritten
"${k[@]}" get vulnerabilityreport -n attr "$(report_of attr "$baseline_rs" | jq -r .metadata.name)" -o json \
  | jq --arg t "$(now)" 'del(.metadata.managedFields)
      | .report.vulnerabilities |= map(select(.severity == "CRITICAL"))
      | .report.summary = {criticalCount: (.report.vulnerabilities | length), highCount: 0, mediumCount: 0, lowCount: 0, unknownCount: 0, noneCount: 0}
      | .report.updateTimestamp = $t' \
  | "${k[@]}" replace --field-manager=trivy-operator -f - >/dev/null
sleep 30
capture no-rescan-rewrite attr "$baseline_rs"

# Late finish: the scan completes while the operator is down; then the severity
# filter and the scanner tag change; the operator writes the report afterwards.
deployment attr late "$image"
late_rs=$(replicaset_of attr late)
wait_job "$late_rs" true
operator_down
mark lateOperatorStopped
wait_job "$late_rs" "$job_complete"
mark lateJobCompleted
[[ -z $(report_of attr "$late_rs") ]] || { echo "the late scan was processed before the operator stopped; rerun" >&2; exit 1; }
set_cm '{"trivy.severity": "HIGH,CRITICAL", "trivy.tag": "0.0.0-konstapel-attribution"}'
mark lateConfigChanged
sleep 5
operator_up
mark lateOperatorStarted
wait_report attr "$late_rs"
capture late-finish attr "$late_rs"
restore_cm

# Pending Pod: the Job exists, its Pod cannot be scheduled; the configuration
# changes (severity filter and an ignore file naming the Critical finding); then
# the Pod runs.
"${k[@]}" cordon "$node" >/dev/null
mark pendingNodeCordoned
deployment attr pending "$image"
pending_rs=$(replicaset_of attr pending)
wait_job "$pending_rs" true
for _ in $(seq 1 60); do
  "${k[@]}" get pods -n trivy-system -l app.kubernetes.io/managed-by=trivy-operator -o json \
    | jq -e 'any(.items[]; .status.phase == "Pending")' >/dev/null && break
  sleep 2
done
mark pendingJobCreated
sleep 5
set_cm '{"trivy.severity": "HIGH,CRITICAL", "trivy.ignoreFile": "CVE-2022-37434\n"}'
mark pendingConfigChanged
sleep 5
"${k[@]}" uncordon "$node" >/dev/null
mark pendingNodeUncordoned
wait_report attr "$pending_rs"
capture pending-pod attr "$pending_rs"
restore_cm

# Downtime revert through chart values: an observer records the configuration,
# goes away, the severity filter is set by helm, a workload is scanned, the value
# is reverted by helm, and the observer returns.
"${k[@]}" get configmap -n trivy-system "$cm" -o json | jq --arg at "$(now)" '{at: $at, resourceVersion: .metadata.resourceVersion, data}' > "$work/observer-before.json"
mark revertObserverDown
helm_upgrade revert-filtered --set-string trivy.severity=CRITICAL
mark revertFilterSet
scan downtime-revert attr revert "$image"
helm_upgrade revert-restored --set-string 'trivy.severity=UNKNOWN\,LOW\,MEDIUM\,HIGH\,CRITICAL'
mark revertFilterReverted
"${k[@]}" get configmap -n trivy-system "$cm" -o json | jq --arg at "$(now)" '{at: $at, resourceVersion: .metadata.resourceVersion, data}' > "$work/observer-after.json"
"${k[@]}" get configmap -n trivy-system "$cm" -o json | jq '.data' > "$work/baseline-trivy-config.json"

# Scoped ignore policies, scanned together under one configuration: the
# namespace policy ignores Critical findings, the policy for workloads named
# policy-wl-* ignores High findings.
set_cm "$(jq -n '{"trivy.ignorePolicy.attr-paths": "package trivy\n\nimport rego.v1\n\ndefault ignore := false\n\nignore if input.Severity == \"CRITICAL\"\n",
  "trivy.ignorePolicy.attr-paths.policy-wl-.": "package trivy\n\nimport rego.v1\n\ndefault ignore := false\n\nignore if input.Severity == \"HIGH\"\n"}')"
mark scopedPoliciesSet
sleep 5
deployment attr-paths policy-ns "$image"
deployment attr-paths policy-wl "$image"
for s in policy-ns:policy-namespace policy-wl:policy-workload; do
  rs=$(replicaset_of attr-paths "${s%%:*}")
  wait_report attr-paths "$rs"
  capture "${s#*:}" attr-paths "$rs"
done
restore_cm
mark scopedPoliciesRemoved

# A workload annotation, under the chart-default scanner configuration.
scan skip-files attr skip-files "$image" '{"trivy-operator.aquasecurity.github.io/skip-files": "/lib/apk/db/installed"}'
"${k[@]}" get deployments,replicasets -n attr -o json | jq '{items: [.items[] | select(.metadata.name | startswith("skip-files"))]}' > "$work/paths-workloads.raw.json"

# Hidden configuration: a trivy.yaml (VEX not_affected for the Critical finding)
# mounted at the scanner's working directory through scanJob.customVolumes. The
# helm upgrade changes the trivy-operator ConfigMap, which the operator reads only
# at start, so one workload is scanned before and one after the restart.
purl=$(report_of attr "$baseline_rs" | jq -r '[.report.vulnerabilities[] | select(.vulnerabilityID == "CVE-2022-37434")][0].packagePURL')
[[ $purl == pkg:apk/* ]] || { echo "no package URL for CVE-2022-37434 in the baseline report" >&2; exit 1; }
vex=$(jq -c -n --arg purl "$purl" '{"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://konstapel.invalid/vex/attribution-1",
  author: "Konstapel fixture", timestamp: "2026-12-11T00:00:00Z", version: 1,
  statements: [{vulnerability: {name: "CVE-2022-37434"}, products: [{"@id": $purl}], status: "not_affected", justification: "vulnerable_code_not_in_execute_path"}]}')
"${k[@]}" create configmap konstapel-hidden-scan-config -n trivy-system \
  --from-literal=trivy.yaml="$(printf 'vulnerability:\n  vex:\n  - /konstapel/vex.json\n')" --from-literal=vex.json="$vex" >/dev/null
helm_upgrade hidden \
  --set-json 'trivyOperator.scanJobCustomVolumes=[{"name":"konstapel-hidden","configMap":{"name":"konstapel-hidden-scan-config"}}]' \
  --set-json 'trivyOperator.scanJobCustomVolumesMount=[{"name":"konstapel-hidden","mountPath":"/trivy.yaml","subPath":"trivy.yaml"},{"name":"konstapel-hidden","mountPath":"/konstapel/vex.json","subPath":"vex.json"}]'
mark hiddenConfigInstalled
"${k[@]}" get configmap -n trivy-system trivy-operator -o json | jq '{resourceVersion: .metadata.resourceVersion, data}' > "$work/operator-configmap-hidden.json"
scan hidden-before-restart attr hidden-before "$image"
restart_operator
mark hiddenOperatorRestarted
scan hidden-config attr hidden "$image"
"${k[@]}" get configmap konstapel-hidden-scan-config -n trivy-system -o json | jq '{name: .metadata.name, data}' > "$work/hidden-scan-config.json"
helm_upgrade hidden-removed --set-json 'trivyOperator.scanJobCustomVolumes=[]' --set-json 'trivyOperator.scanJobCustomVolumesMount=[]'
restart_operator

# Cluster SBOM cache: the first tag-only workload is analysed under the baseline,
# the second reuses its SBOM after the severity filter changes.
helm_upgrade sbom --set operator.sbomGenerationEnabled=true --set operator.clusterSbomCacheEnabled=true
"${k[@]}" get configmap -n trivy-system "$cm" -o json | jq '.data' > "$work/baseline-trivy-config.json"
scan sbom-first attr sbom-first "$tag_only"
for _ in $(seq 1 60); do
  "${k[@]}" get clustersbomreports -o json | jq -e --arg t "$tag_only" 'any(.items[]; .report.artifact.tag == $t or (.report.artifact.repository + ":" + .report.artifact.tag) == ($t | sub("^docker.io/"; "")))' >/dev/null && break
  sleep 5
done
set_cm '{"trivy.severity": "CRITICAL"}'
mark sbomConfigChanged
sleep 5
scan sbom-second attr sbom-second "$tag_only"
restore_cm
"${k[@]}" get clustersbomreports -o json | jq '[.items[] | {name: .metadata.name, creationTimestamp: .metadata.creationTimestamp, labels: .metadata.labels, artifact: .report.artifact, updateTimestamp: .report.updateTimestamp}]' > "$work/clustersbomreports.json"
helm_upgrade sbom-off --set operator.sbomGenerationEnabled=false --set operator.clusterSbomCacheEnabled=false

# Tenant override: scan jobs run in the workload namespace, whose owner created a
# ConfigMap of the operator's scanner-configuration name.
"${k[@]}" create configmap "$cm" -n attr-tenant --from-literal=trivy.severity=CRITICAL >/dev/null
mark tenantConfigCreated
helm_upgrade tenant --set trivyOperator.scanJobsInSameNamespace=true
restart_operator
mark tenantOperatorRestarted
scan tenant-override attr-tenant tenant "$image"

kill "$recorder" 2>/dev/null || true; wait "$recorder" 2>/dev/null || true; recorder=
"${k[@]}" get configmaps -n trivy-system -o json > "$work/configmaps.raw.json"
"${k[@]}" get deployment trivy-operator -n trivy-system -o json > "$work/operator-deployment.raw.json"
"${k[@]}" get vulnerabilityreports -A -o json --show-managed-fields > "$work/vulnerabilityreports-final.raw.json"
"${k[@]}" get events -A -o json > "$work/events.raw.json"
"${k[@]}" version -o json > "$work/kubernetes-version.json"
"${k[@]}" logs -n trivy-system deploy/trivy-operator --tail=-1 > "$work/operator.log" 2>&1 || true
docker exec "$node" crictl images --digests -o json > "$work/node-images.json"
for pin in "$KONSTAPEL_TRIVY_OPERATOR_IMAGE" "$KONSTAPEL_TRIVY_IMAGE" "$image"; do
  jq -e --arg ref "${pin%@*}" --arg digest "${pin#*@}" 'any(.images[]; (.repoDigests | index(($ref | sub(":[^:]*$"; "")) + "@" + $digest)) != null)' "$work/node-images.json" >/dev/null \
    || { echo "node did not pull $pin by that digest" >&2; exit 1; }
done
curl -fsSI -H 'Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json' \
  https://mirror.gcr.io/v2/aquasec/trivy-db/manifests/2 | tr -d '\r' | sed -n 's/^[Dd]ocker-[Cc]ontent-[Dd]igest: //p' > "$work/trivy-db-digest"
for key in "${!timeline[@]}"; do jq -n --arg k "$key" --arg v "${timeline[$key]}" '{($k): $v}'; done | jq -s 'add' > "$work/timeline.json"
for s in "${!subjects[@]}"; do jq -n --arg s "$s" --arg v "${subjects[$s]}" '{($s): $v}'; done | jq -s 'add' > "$work/subjects.json"

KONSTAPEL_CLUSTER_NAME=$name scripts/sanitize-trivy-attribution.sh "$work" "$fixtures"
echo "fixtures written to $fixtures"
