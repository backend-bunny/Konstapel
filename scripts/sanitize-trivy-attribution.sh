#!/usr/bin/env bash
# Turn the raw output of scripts/capture-trivy-attribution.sh into the retained
# scan-attribution fixtures: scripts/sanitize-trivy-attribution.sh WORKDIR FIXTUREDIR
# Keeps every report's metadata (UIDs, resourceVersions, timestamps, labels,
# annotations, owner references, field managers with their write time and
# top-level fields) and each finding's identity, severity and fix as observed,
# because they are the evidence. Scan Jobs and Pods keep their identity, labels,
# annotations, owners, the scan containers' images, commands, environment
# (literal values and references) and volume mounts, and the observed status;
# node names and scheduling are dropped. Each ConfigMap version the recorder saw
# is kept once with its data. Secrets are never read.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/runtime.env
work=${1:?work directory required}
out=${2:?fixture directory required}
mkdir -p "$out"

report='{metadata: (.metadata | {name, namespace, uid, resourceVersion, creationTimestamp,
    labels: (.labels // {}),
    annotations: ((.annotations // {}) | del(.["kubectl.kubernetes.io/last-applied-configuration"])),
    ownerReferences: ((.ownerReferences // []) | map({kind, name, uid, controller})),
    managedFields: ((.managedFields // []) | map({manager, operation, time, fields: ((.fieldsV1 // {}) | keys)}))}),
  report: ((.report | del(.vulnerabilities)) + {findings: ([.report.vulnerabilities[]? |
    {id: .vulnerabilityID, package: .resource, installed: .installedVersion, severity, fixed: .fixedVersion}] | sort_by(.id, .package))})}'

for dir in "$work"/scenarios/*/; do
  s=$(basename "$dir")
  jq -n --sort-keys --arg s "$s" --slurpfile reports "$dir/reports.raw.json" --slurpfile config "$dir/trivy-config.json" \
    --slurpfile tl "$work/timeline.json" --slurpfile subjects "$work/subjects.json" "
    {(\$s): {subject: \$subjects[0][\$s], capturedAt: \$tl[0][\"captured:\" + \$s],
      scannerConfigAtCapture: \$config[0], reports: [\$reports[0].items[] | $report]}}"
done | jq -s --sort-keys 'add' > "$out/scenarios.json"

# The scanner's own JSON output for each scenario's producing scan Pod (bzip2 and
# base64 when the operator compresses scan logs): its scan identity and timing,
# image identity and finding identities, never descriptions.
for dir in "$work"/scenarios/*/; do
  s=$(basename "$dir")
  [[ -s $dir/scan-output.raw ]] || continue
  python3 -I -c 'import base64, bz2, sys
data = open(sys.argv[1], "rb").read().strip()
try:
    data = bz2.decompress(base64.b64decode(data))
except Exception:
    pass
sys.stdout.buffer.write(data)' "$dir/scan-output.raw" \
    | jq -c --sort-keys --arg s "$s" --slurpfile pod "$dir/scan-pod.json" '{($s): {scanPod: $pod[0],
        SchemaVersion, Trivy, ReportID, CreatedAt, ArtifactName, ArtifactType, ArtifactID,
        imageID: .Metadata.ImageID, repoDigests: .Metadata.RepoDigests,
        topLevelFields: keys,
        findings: ([.Results[]?.Vulnerabilities[]? | {id: .VulnerabilityID, package: .PkgName, installed: .InstalledVersion, severity: .Severity}] | sort_by(.id, .package))}}'
done | jq -s --sort-keys 'add // {}' > "$out/scan-outputs.json"

# Scan Jobs and Pods: the last observation of each object, with when the recorder
# first and last saw it.
jq -s --sort-keys '[group_by(.uid)[] | sort_by(.observedAt) as $o | $o[-1] | {
    kind, namespace, name, uid, creationTimestamp, ownerReferences,
    firstObservedAt: $o[0].observedAt, lastObservedAt: $o[-1].observedAt,
    labels: (.labels | with_entries(select(.key | test("^(trivy-operator\\.resource\\..*|resource-spec-hash|reused-report|vulnerabilityReport\\.scanner)$")))),
    containerImages: .annotations["trivy-operator.container-images"],
    activeDeadlineSeconds, ttlSecondsAfterFinished,
    volumes: (.podSpec.volumes | map({name, configMap: (.configMap // null | if . then {name, items, optional} else null end),
      secret: (.secret // null | if . then {secretName, items: ((.items // []) | map({key, path}))} else null end),
      emptyDir: (.emptyDir != null)})),
    initContainers: .podSpec.initContainers, containers: .podSpec.containers,
    status,
    pendingObserved: (if .kind == "Pod" then any($o[]; .status.phase == "Pending" and .status.scheduled.status == "False") else null end)}]
  | sort_by(.creationTimestamp, .kind, .name)' "$work/scans.ndjson" > "$out/scans.json"

# Each ConfigMap version, first observation only, with a digest of its data.
jq -s -c 'group_by(.namespace, .name, .resourceVersion)[] | sort_by(.observedAt)[0]' "$work/configmaps.ndjson" \
  | while read -r line; do
      sha=$(jq -cS '.data' <<<"$line" | tr -d '\n' | sha256sum | cut -d' ' -f1)
      jq -c --arg sha "sha256:$sha" '. + {dataSha256: $sha}' <<<"$line"
    done | jq -s --sort-keys 'sort_by(.observedAt, .namespace, .name, (.resourceVersion | tonumber))
      | map(if .name == "trivy-operator" then .data |= with_entries(select(.key | test("^(scanJob\\.|vulnerabilityReports\\.)"))) else . end)' > "$out/configmaps.json"

# Chart values: for each filtering value, the scanner-configuration keys that
# differ from the default rendering, and the operator ConfigMap and environment.
jq --sort-keys '(.[] | select(.label == "default")) as $d
  | def obj($r; $k; $n): [$r.objects[] | select(.kind == $k and .name == $n)][0];
  map(. as $r | {label,
    scannerConfigChanges: ((obj($r; "ConfigMap"; "trivy-operator-trivy-config").data // {}) as $c
      | (obj($d; "ConfigMap"; "trivy-operator-trivy-config").data // {}) as $b
      | {set: ($c | with_entries(select($b[.key] != .value))), removed: ([$b | keys[] | select($c[.] == null)])}),
    scannerConfigRendered: (obj($r; "ConfigMap"; "trivy-operator-trivy-config") != null),
    operatorConfigChanges: ((obj($r; "ConfigMap"; "trivy-operator").data // {}) as $c
      | (obj($d; "ConfigMap"; "trivy-operator").data // {}) as $b | $c | with_entries(select($b[.key] != .value))),
    operatorEnvFrom: obj($r; "Deployment"; "trivy-operator").envFrom})' "$work/chart-values.json" > "$out/chart-values.json"

jq -n --sort-keys --slurpfile before "$work/observer-before.json" --slurpfile after "$work/observer-after.json" \
  '{before: $before[0], after: $after[0]}' > "$out/observer.json"
jq -n --sort-keys --slurpfile hidden "$work/hidden-scan-config.json" --slurpfile operator "$work/operator-configmap-hidden.json" \
  '{hiddenScanConfig: $hidden[0], operatorConfigMapAfterHelmUpgrade: {resourceVersion: $operator[0].resourceVersion,
     data: ($operator[0].data | with_entries(select(.key | test("^scanJob\\."))))}}' > "$out/hidden-config.json"
jq --sort-keys 'sort_by(.name)' "$work/clustersbomreports.json" > "$out/sbom-cache.json"
jq --sort-keys '[.items[] | {kind, name: .metadata.name, uid: .metadata.uid,
    annotations: ((.metadata.annotations // {}) | with_entries(select(.key | startswith("trivy-operator.")))),
    ownerReferences: ((.metadata.ownerReferences // []) | map({kind, name, uid}))}] | sort_by(.kind, .name)' \
  "$work/paths-workloads.raw.json" > "$out/workloads.json"
jq --sort-keys '.' "$work/timeline.json" > "$out/timeline.json"

jq -n --sort-keys \
  --arg chart "$KONSTAPEL_TRIVY_OPERATOR_CHART_VERSION" --arg chartSha "$KONSTAPEL_TRIVY_OPERATOR_CHART_SHA256" \
  --arg operator "$KONSTAPEL_TRIVY_OPERATOR_IMAGE" --arg scanner "$KONSTAPEL_TRIVY_IMAGE" --arg node "$KONSTAPEL_NODE_IMAGE" \
  --arg image "$KONSTAPEL_TRIVY_FIXTURE_INIT_OS_IMAGE" --arg db "$(cat "$work/trivy-db-digest")" \
  --slurpfile version "$work/kubernetes-version.json" --slurpfile deployment "$work/operator-deployment.raw.json" '{
  chart: {name: "trivy-operator", version: $chart, sha256: $chartSha},
  operatorImage: $operator, scannerImage: $scanner, nodeImage: $node, scannedImage: $image,
  kubernetes: $version[0].serverVersion.gitVersion,
  operatorDeploymentEnvFrom: $deployment[0].spec.template.spec.containers[0].envFrom,
  trivyDatabase: {repository: "mirror.gcr.io/aquasec/trivy-db:2", digestAtCapture: $db, note: "mutable tag; informational only"}}' > "$out/provenance.json"
echo "sanitized attribution fixtures in $out"
