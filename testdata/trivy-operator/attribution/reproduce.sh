#!/usr/bin/env bash
# Self-contained reproduction: a Trivy Operator VulnerabilityReport cannot be tied
# to the scan that produced it or to the configuration that scan consumed.
#
# Needs only kind, helm, kubectl and jq, and creates its own kind cluster (the
# current KIND/kubectl configuration is used as kind uses it). It never deletes
# a cluster it did not create:
#   bash reproduce.sh [CLUSTER_NAME]        (default trivy-attribution-repro)
# Versions default to the pinned combination and can be overridden through
# CHART_VERSION, OPERATOR_TAG, TRIVY_TAG and IMAGE.
#
# Case 1 (late finish): a scan Job completes while the operator is stopped; the
#   scanner severity filter and scanner tag are then changed; the returning
#   operator writes the report. The report is stamped after the change, carries
#   the findings of the old configuration and names the new scanner tag, which
#   never ran.
# Case 2 (pending Pod): the scan Job is created while its Pod cannot be scheduled;
#   the severity filter and an ignore file are then added; the Pod runs. The Pod
#   resolves the severity filter from the changed ConfigMap (environment
#   reference) but not the ignore file (the Job was built without its mount), so
#   the report follows neither configuration.
# Case 3 (no link): neither report names its scan Job, the Job is deleted after
#   processing, and the reports differ from the unfiltered baseline in content
#   only: no label, annotation, owner or field identifies the configuration.
set -euo pipefail
name=${1:-trivy-attribution-repro}
chart_version=${CHART_VERSION:-0.38.1}
operator_tag=${OPERATOR_TAG:-0.36.1}
trivy_tag=${TRIVY_TAG:-0.76.1}
# alpine 3.16.0: one Critical (CVE-2022-37434, zlib), High and Medium findings.
image=${IMAGE:-docker.io/library/alpine:3.16.0@sha256:686d8c9dfa6f3ccfc8230bc3178d23f84eeaf7e457f36f271ab1acc53015037c}
ctx=kind-$name
k=(kubectl --context "$ctx" --request-timeout=60s)
work=$(mktemp -d)

if kind get clusters 2>/dev/null | grep -qx "$name"; then echo "cluster $name exists; refusing to reuse it" >&2; exit 1; fi
created=false
cleanup() {
  status=$?
  if [[ $created == true && $("${k[@]}" get ns kube-system -o jsonpath='{.metadata.uid}' 2>/dev/null) == "$(cat "$work/uid" 2>/dev/null)" ]]; then
    kind delete cluster --name "$name" >/dev/null || echo "could not delete $name" >&2
  fi
  rm -rf "$work"
  exit "$status"
}
trap cleanup EXIT
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

kind create cluster --name "$name" --wait 180s >&2
created=true
"${k[@]}" get ns kube-system -o jsonpath='{.metadata.uid}' > "$work/uid"
node=$("${k[@]}" get nodes -o jsonpath='{.items[0].metadata.name}')
helm install trivy-operator "https://github.com/aquasecurity/helm-charts/releases/download/trivy-operator-$chart_version/trivy-operator-$chart_version.tgz" \
  --kube-context "$ctx" -n trivy-system --create-namespace \
  --set image.tag="$operator_tag" --set trivy.image.tag="$trivy_tag" --set targetNamespaces=repro \
  --set operator.scanJobTTL=10m --set operator.configAuditScannerEnabled=false --set operator.rbacAssessmentScannerEnabled=false \
  --set operator.infraAssessmentScannerEnabled=false --set operator.clusterComplianceEnabled=false --wait --timeout 10m >&2
"${k[@]}" create namespace repro >/dev/null
cm=trivy-operator-trivy-config
"${k[@]}" get cm -n trivy-system "$cm" -o json | jq -c .data > "$work/baseline"
set_cm() { "${k[@]}" get cm -n trivy-system "$cm" -o json | jq --argjson d "$(jq -c --argjson d "$1" '. + $d' "$work/baseline")" '.data = $d' | "${k[@]}" replace -f - >/dev/null; }
deploy() { echo "{apiVersion: apps/v1, kind: Deployment, metadata: {name: $1, namespace: repro}, spec: {replicas: 1, selector: {matchLabels: {app: $1}},
  template: {metadata: {labels: {app: $1}}, spec: {containers: [{name: app, image: \"$image\", command: [sleep, \"86400\"]}]}}}}" | "${k[@]}" apply -f - >/dev/null; }
rs_of() { for _ in $(seq 60); do r=$("${k[@]}" get rs -n repro -l "app=$1" -o jsonpath='{.items[0].metadata.name}'); [[ -n $r ]] && { echo "$r"; return; }; sleep 2; done; return 1; }
report() { "${k[@]}" get vulnerabilityreports -n repro -l "trivy-operator.resource.name=$1" -o json --show-managed-fields | jq -c '.items[0] // empty'; }
wait_report() { for _ in $(seq 120); do [[ -n $(report "$1") ]] && return; sleep 5; done; echo "no report for $1" >&2; return 1; }
job() { "${k[@]}" get jobs -n trivy-system -o json | jq -c --arg rs "$1" '[.items[] | select(.metadata.labels["trivy-operator.resource.name"] == $rs)][0] // empty'; }
wait_job() { for _ in $(seq 300); do j=$(job "$1"); [[ -n $j ]] && jq -e "$2" <<<"$j" >/dev/null && return; sleep 2; done; echo "no job for $1 ($2)" >&2; return 1; }
summary() { # case report-json
  jq -c --arg case "$1" --argjson config "$("${k[@]}" get cm -n trivy-system "$cm" -o json | jq -c '.data | {severity: .["trivy.severity"], tag: .["trivy.tag"], ignoreFile: .["trivy.ignoreFile"]}')" '{case: $case,
    report: {name: .metadata.name, updateTimestamp: .report.updateTimestamp, scannerVersion: .report.scanner.version,
      severities: ([.report.vulnerabilities[].severity] | group_by(.) | map({(.[0]): length}) | add),
      hasCVE_2022_37434: any(.report.vulnerabilities[]; .vulnerabilityID == "CVE-2022-37434"),
      labels: .metadata.labels, annotations: .metadata.annotations, ownerReferences: [.metadata.ownerReferences[] | {kind, name}],
      fieldManagers: [(.metadata.managedFields // [])[] | {manager, operation, time}]},
    scannerConfigNow: $config}' <<<"$2"
}

# Baseline.
deploy baseline; b=$(rs_of baseline); wait_report "$b"; summary baseline "$(report "$b")"

# Case 1: late finish.
deploy late; l=$(rs_of late); wait_job "$l" true
"${k[@]}" scale deploy/trivy-operator -n trivy-system --replicas=0 >/dev/null
"${k[@]}" delete pod -n trivy-system -l app.kubernetes.io/name=trivy-operator --grace-period=0 --force >/dev/null 2>&1 || true
wait_job "$l" 'any(.status.conditions[]?; .type == "Complete" and .status == "True")'
job_done=$(job "$l" | jq -r .status.completionTime)
set_cm '{"trivy.severity": "HIGH,CRITICAL", "trivy.tag": "0.0.0-repro"}'; changed=$(now)
"${k[@]}" scale deploy/trivy-operator -n trivy-system --replicas=1 >/dev/null
wait_report "$l"
summary late-finish "$(report "$l")" | jq -c --arg done "$job_done" --arg changed "$changed" '. + {scanJobCompletedAt: $done, configurationChangedAt: $changed}'
set_cm '{}'

# Case 2: pending Pod.
"${k[@]}" cordon "$node" >/dev/null
deploy pending; p=$(rs_of pending); wait_job "$p" true; sleep 10
set_cm '{"trivy.severity": "HIGH,CRITICAL", "trivy.ignoreFile": "CVE-2022-37434\n"}'
pod_env=$("${k[@]}" get pods -n trivy-system -l "trivy-operator.resource.name=$p" -o json \
  | jq -c '[.items[0].spec.containers[] | select(.name == "app") | .env[] | select(.name | test("^TRIVY_(SEVERITY|IGNOREFILE)$"))]')
"${k[@]}" uncordon "$node" >/dev/null
wait_report "$p"
summary pending-pod "$(report "$p")" | jq -c --argjson env "$pod_env" '. + {scanPodEnvironment: $env}'
set_cm '{}'
echo "case 3: compare the labels, annotations, owners and field managers above; no report names its scan Job." >&2
echo "Scan Jobs still present (kept only until scanJobTTL, then deleted with their Pods and logs):" >&2
"${k[@]}" get jobs -n trivy-system -l app.kubernetes.io/managed-by=trivy-operator -o json \
  | jq -r '.items[] | [.metadata.name, .metadata.uid, .metadata.labels["trivy-operator.resource.name"]] | @tsv' >&2
