#!/usr/bin/env bash
# Turn the raw output of scripts/capture-trivy-scanner-behavior.sh into the
# retained, sanitized task 1.4 fixtures:
#   scripts/sanitize-trivy-scanner-behavior.sh WORKDIR FIXTUREDIR
# Reports keep scanner output, labels, owner references and timestamps exactly as
# observed (server-side noise dropped, items sorted). Scan attempts, events and
# operator log lines are reduced to the fields that show what the operator emitted
# for a failed scan. The disposable cluster and node names are replaced. Secrets
# are never read.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/runtime.env
work=${1:?work directory required}
out=${2:?fixture directory required}
name=${KONSTAPEL_CLUSTER_NAME:-konstapel-assessment-trivy-scanner}
rm -rf "$out/reports" && mkdir -p "$out/reports"
operator_commit=b40091af2bfba4c90b109fc0817d6c3f49bfc9a4  # aquasecurity/trivy-operator v0.36.1
chart_commit=da992dff0d1ae3822af65959f485211580e5473b     # aquasecurity/helm-charts trivy-operator-0.38.1

clean='del(.metadata.managedFields, .metadata.resourceVersion, .metadata.selfLink, .metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"])
  | if (.metadata.annotations // {}) == {} then del(.metadata.annotations) else . end'
trim='def trim($n): if type == "string" and length > $n then .[:$n] + "...(truncated)" else . end;'

scenarios=()
for dir in "$work"/scenarios/*/; do scenarios+=("$(basename "$dir")"); done

for s in "${scenarios[@]}"; do
  dir=$work/scenarios/$s
  jq --sort-keys "[.items[] | $clean] | sort_by(.metadata.name)" "$dir/vulnerabilityreports.raw.json" > "$out/reports/$s.json"
  [[ $(jq length "$out/reports/$s.json") -gt 0 ]] || rm "$out/reports/$s.json"
done
# Reports other than the baseline are retained with each finding reduced to its
# identity, severity and fix fields (titles, links, dates and scores repeat the
# baseline) to keep the fixtures small. Reduction refuses a finding field the
# baseline does not have, so a per-finding suppression marker could not be lost.
for s in "${scenarios[@]}"; do
  [[ $s != baseline && -f $out/reports/$s.json ]] || continue
  jq -e --slurpfile base "$out/reports/baseline.json" '
    ([$base[0][].report.vulnerabilities[] | keys[]] | unique) as $known
    | all(.[].report.vulnerabilities[]; keys - $known == [])' "$out/reports/$s.json" >/dev/null \
    || { echo "$s: findings carry fields the baseline lacks; retain them in full" >&2; exit 1; }
  jq --sort-keys 'map(.report.vulnerabilities |= map({vulnerabilityID, resource, installedVersion, fixedVersion, severity, packagePURL}))' \
    "$out/reports/$s.json" > "$out/reports/$s.tmp" && mv "$out/reports/$s.tmp" "$out/reports/$s.json"
done
for s in "${scenarios[@]}"; do
  dir=$work/scenarios/$s
  # Distinct scan Jobs and Pods seen while polling, with their last observed state.
  logs=$(for f in "$dir"/scan-*.log "$dir"/init-*.log; do if [[ -f $f ]]; then
    jq -Rs --arg pod "$(basename "$f" .log | sed 's/^scan-//; s/^init-//')" --arg kind "$(basename "$f" | cut -d- -f1)" \
      '{pod: $pod, kind: $kind, lines: (gsub("[0-9.]+ [KMG]?i?B / [0-9.]+ [KMG]iB \\[.*?(?=[0-9]{4}-[0-9]{2}-[0-9]{2}T|$)"; "") | split("\n") | map(select(length > 0)))}' "$f"; fi; done | jq -s '.')
  # (Download progress bars are dropped from the logs.)
  jq -s --sort-keys --argjson logs "$logs" "$trim"'
    [.[] | .at as $at | .items[] | . + {at: $at}] | group_by(.metadata.uid) | map(last as $l | {
      kind: $l.kind, name: $l.metadata.name, firstSeen: (map(.at) | min), lastSeen: (map(.at) | max)}
      + {resource: ($l.metadata.labels["trivy-operator.resource.name"] // $l.metadata.annotations["trivy-operator.resource.name"])}
      + if $l.kind == "Job" then {
          activeDeadlineSeconds: $l.spec.activeDeadlineSeconds, backoffLimit: $l.spec.backoffLimit,
          conditions: ([.[] | .status.conditions // [] | .[] | {type, status, reason, message: (.message | trim(500))}] | unique)}
        else {
          phase: $l.status.phase, reason: $l.status.reason,
          initContainers: [$l.status.initContainerStatuses[]? | {name, state: (.state | map_values(del(.containerID, .startedAt, .finishedAt) | if .message then .message |= trim(4000) else . end))}],
          initCommands: [$l.spec.initContainers[]? | {name, args: ((.command // []) + (.args // []) | join(" ") | trim(600))}],
          containers: [$l.status.containerStatuses[]? | {name, ready, state: (.state | map_values(del(.containerID, .startedAt, .finishedAt) | if .message then .message |= trim(4000) else . end))}],
          memoryLimits: [$l.spec.containers[] | {name, limits: .resources.limits}],
          initLog: ([$logs[] | select(.pod == $l.metadata.name and .kind == "init") | .lines[] | trim(600)] | .[:40]),
          log: ([$logs[] | select(.pod == $l.metadata.name and .kind == "scan") | .lines[] | trim(600)] | .[:60])}
        end)
    | sort_by(.firstSeen, .kind, .name)' "$dir/attempts.jsonl" > "$dir/attempts.json"
  jq -n --sort-keys --slurpfile meta "$dir/scenario.json" --slurpfile config "$dir/trivy-config.json" \
    --slurpfile attempts "$dir/attempts.json" --arg rs "$(cat "$dir/replicaset")" \
    --arg failedSeen "$(cat "$dir/failed-attempt-seen" 2>/dev/null || true)" \
    --slurpfile reports "$dir/vulnerabilityreports.raw.json" \
    --slurpfile opconfig <(if [[ -f $dir/operator-config.json ]]; then cat "$dir/operator-config.json"; else echo null; fi) '
    $meta[0] + {replicaSet: $rs, scannerConfig: $config[0],
      operatorScanJobTimeout: ($opconfig[0] // {} | .OPERATOR_SCAN_JOB_TIMEOUT),
      reportNames: [$reports[0].items[].metadata.name] | sort,
      reportBytes: [$reports[0].items[] | tojson | length],
      scanJobs: ([$attempts[0][] | select(.kind == "Job")] | length),
      failedScanAttemptSeen: (if $failedSeen == "" then null else $failedSeen == "true" end),
      scanAttempts: $attempts[0]}' > "$dir/scenario.sanitized.json"
done
jq -s --sort-keys 'sort_by(.started)' "$work"/scenarios/*/scenario.sanitized.json > "$out/scenarios.json"

# The baseline report before the failure scenarios, after them, and its absence
# after its TTL expired while the database was unavailable.
jq -n --sort-keys --slurpfile before "$work/baseline-report-before-failures.raw.json" --slurpfile after "$work/baseline-report-after-failures.raw.json" \
  --slurpfile final "$work/vulnerabilityreports-final.raw.json" --arg rs "$(cat "$work/scenarios/baseline/replicaset")" '
  def ident: [.items[] | select(.metadata.labels["trivy-operator.resource.name"] == $rs)
    | {name: .metadata.name, uid: .metadata.uid, creationTimestamp: .metadata.creationTimestamp,
       updateTimestamp: .report.updateTimestamp, summary: .report.summary, findings: (.report.vulnerabilities | length)}];
  {replicaSet: $rs, beforeFailureScenarios: ($before[0] | ident), afterFailureScenarios: ($after[0] | ident), afterTTLExpiry: ($final[0] | ident)}' > "$out/baseline-report-continuity.json"

# Scan Job events, and warnings about scan Pods and the scenario workloads.
jq -s --sort-keys "$trim"'[.[].items[] | select(.involvedObject.kind == "Job" or .type == "Warning")
  | {namespace: .metadata.namespace, involvedObject: {kind: .involvedObject.kind, name: .involvedObject.name},
     type, reason, message: (.message | trim(600)), count}]
  | map(select(.involvedObject.kind != "Pod" or (.involvedObject.name | test("^scan-vulnerabilityreport-") or test("-[a-z0-9]{5}$"))))
  | sort_by(.namespace, .involvedObject.kind, .involvedObject.name, .reason)' \
  "$work/events-trivy-system.raw.json" "$work/events-workloads.raw.json" > "$out/events.json"

# Operator log lines about scan failures and report writes, grouped by message.
cat "$work"/operator-*.log | grep -h '^{' | jq -s --sort-keys "$trim"'
  [.[] | select(.level == "error" or (.msg | test("Scan job container|too large|report"; "i")))
   | {level, msg, logger, controller, job: (.job // .Job.name), container, statusReason: .["status.reason"], statusMessage: (.["status.message"] | trim(800)), error: (.error | trim(800)), ts}]
  | group_by([.msg, .job, .statusReason, (.error // "" | .[:120])])
  | map(first + {count: length, firstTs: (map(.ts) | min), lastTs: (map(.ts) | max)} | del(.ts))
  | sort_by(.firstTs)' > "$out/operator-log.json"

jq --sort-keys '[.items[] | select(.metadata.name != "kube-root-ca.crt")
  | {name: .metadata.name, namespace: .metadata.namespace, labels: .metadata.labels, data}] | sort_by(.name)' "$work/configmaps.raw.json" > "$out/configmaps.json"

node_digest() { jq -r --arg ref "${1%@*}" '[.images[] | .repoDigests[] | select(startswith(($ref|sub(":[^:]*$";""))+"@"))][0]' "$work/node-images.json"; }
operator_log_commit=$(cat "$work"/operator-*.log | grep -h "^{" | jq -r 'select(.msg=="Starting operator") | .buildInfo.Commit' | head -n 1)
[[ $operator_log_commit == "$operator_commit" ]] || { echo "operator build commit $operator_log_commit differs from pinned $operator_commit" >&2; exit 1; }
jq -n --sort-keys \
  --arg chartVersion "$KONSTAPEL_TRIVY_OPERATOR_CHART_VERSION" --arg chartSHA "$KONSTAPEL_TRIVY_OPERATOR_CHART_SHA256" \
  --arg chartCommit "$chart_commit" --arg operatorCommit "$operator_commit" \
  --arg operatorImage "$KONSTAPEL_TRIVY_OPERATOR_IMAGE" --arg scannerImage "$KONSTAPEL_TRIVY_IMAGE" \
  --arg operatorNode "$(node_digest "$KONSTAPEL_TRIVY_OPERATOR_IMAGE")" --arg scannerNode "$(node_digest "$KONSTAPEL_TRIVY_IMAGE")" \
  --arg dbDigest "$(cat "$work/trivy-db-digest")" --arg node "$KONSTAPEL_NODE_IMAGE" --arg unfixed "$KONSTAPEL_TRIVY_FIXTURE_UNFIXED_IMAGE" \
  --slurpfile etcd "$work/etcd-pod.json" --slurpfile k8s "$work/kubernetes-version.json" --slurpfile helmValues "$work/helm-values.json" '{
  schema: "konstapel.trivy-operator-fixtures/v1",
  chart: {name: "trivy-operator", version: $chartVersion, archiveSHA256: $chartSHA,
    repository: "https://aquasecurity.github.io/helm-charts", sourceRepository: "https://github.com/aquasecurity/helm-charts", sourceCommit: $chartCommit},
  operator: {version: ($operatorImage | sub("@.*";"") | sub(".*:";"")), image: $operatorImage, pulledRepoDigest: $operatorNode,
    sourceRepository: "https://github.com/aquasecurity/trivy-operator", sourceCommit: $operatorCommit},
  scanner: {version: ($scannerImage | sub("@.*";"") | sub(".*:";"")), image: $scannerImage, pulledRepoDigest: $scannerNode},
  vulnerabilityDatabase: {repository: "mirror.gcr.io/aquasec/trivy-db:2", manifestDigestAtCapture: $dbDigest,
    note: "Neither the VulnerabilityReport nor any other retained object carries a database version or timestamp; the digest is the mutable tag resolved at capture time and is informational only."},
  cluster: {nodeImage: $node, kubernetesServerVersion: $k8s[0].serverVersion.gitVersion,
    etcdArgs: [$etcd[0].items[0].spec.containers[0].command[] | select(startswith("--max-request-bytes"))]},
  helmValuesOverrides: $helmValues[0],
  workloads: {namespace: "scanner-behavior", unfixedImage: $unfixed}
}' > "$out/provenance.json"

# The disposable cluster's name (and its node's) never enters the fixtures.
for f in "$out"/*.json "$out"/reports/*.json; do
  sed -i -e "s/$name-control-plane/kind-control-plane/g" -e "s/kind-$name/kind-cluster/g" -e "s/$name/kind-cluster/g" "$f"
done
