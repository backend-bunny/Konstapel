#!/usr/bin/env bash
# Turn the raw output of scripts/capture-trivy-evaluation-time.sh into the retained
# evaluation-time fixtures: scripts/sanitize-trivy-evaluation-time.sh WORKDIR FIXTUREDIR
# Keeps every timestamp, UID, resourceVersion, label, annotation, owner reference
# and field manager (with its write time and top-level fields) exactly as
# observed, because they are the evidence. Each report's findings list is reduced
# to its sorted finding keys (ID, package, installed version), enough to show
# whether two reports carry the same findings. SBOM contents, Pod addressing and
# registry client addresses are dropped. Secrets are never read.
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
  report: ((.report | del(.vulnerabilities)) + {findings: ([.report.vulnerabilities[]? | "\(.vulnerabilityID) \(.resource) \(.installedVersion)"] | sort)})}'

mapfile -t phases < "$work/phases.txt"
scenario() { # namespace
  for p in "${phases[@]}"; do
    jq --sort-keys --arg ns "$1" --arg phase "$p" --slurpfile tl "$work/timeline.json" "
      {name: \$phase, at: \$tl[0][\"snapshot:\" + \$phase],
       reports: ([.items[] | select(.metadata.namespace == \$ns) | $report] | sort_by(.metadata.name))}" "$work/reports-$p.raw.json"
  done | jq -s --sort-keys --arg s "$1" '{scenario: $s, phases: map(select(.reports | length > 0))}' > "$out/$1.json"
}
for ns in reuse inplace restore lag sbom; do scenario "$ns"; done

# Scan jobs: the last observation of each Job, with when the recorder first and
# last saw it. The database repository and scan commands show what each job did.
jq -s --sort-keys '[group_by(.uid)[] | (sort_by(.observedAt)) as $o | $o[-1] | {
    name, uid, creationTimestamp, startTime, completionTime, conditions,
    ttlSecondsAfterFinished, activeDeadlineSeconds,
    firstObservedAt: $o[0].observedAt, lastObservedAt: $o[-1].observedAt,
    labels: (.labels | with_entries(select(.key | test("^(trivy-operator\\.resource\\..*|resource-spec-hash|reused-report)$")))),
    containerImages: .annotations["trivy-operator.container-images"],
    databaseRepository: ([.initContainers[].args // [] | . as $a | range(length) | select($a[.] == "--db-repository") | $a[. + 1]] | first),
    scans: (.containers | map({name, command, args}))}] | sort_by(.creationTimestamp, .name)' "$work/jobs.ndjson" > "$out/jobs.json"

# Database downloads served by the test registry (logfmt access log).
grep 'msg="response completed"' "$work/registry.log" | jq -R -s --sort-keys '[split("\n")[] | select(length > 0)
  | capture("time=\"(?<time>[^\"]+)\".*http\\.request\\.method=(?<method>[A-Z]+) .*http\\.request\\.uri=\"(?<uri>[^\"]+)\" http\\.request\\.useragent=\"?(?<agent>[^ \"/]+)[^ ]* .*http\\.response\\.status=(?<status>[0-9]+)")
  | select(.uri | test("^/v2/aquasec/trivy-db/(manifests|blobs)/"))
  | .status |= tonumber] | sort_by(.time)' > "$out/registry.json"

# SBOM reports: identity and timestamps only, never the SBOM.
sbom='{kind, metadata: (.metadata | {name, namespace, uid, creationTimestamp,
    labels: (.labels // {}), annotations: (.annotations // {}),
    ownerReferences: ((.ownerReferences // []) | map({kind, name, uid, controller}))}),
  report: (.report | {updateTimestamp, scanner, registry, artifact, summary})}'
jq -n --sort-keys --slurpfile cluster "$work/clustersbomreports.raw.json" --slurpfile ns "$work/sbomreports.raw.json" "
  {clusterSbomReports: ([\$cluster[0].items[] | $sbom] | sort_by(.metadata.name)),
   sbomReports: ([\$ns[0].items[] | $sbom] | sort_by(.metadata.name))}" > "$out/sbom-cache.json"

jq --sort-keys '[.items[] | select(.metadata.namespace | IN("reuse", "inplace", "restore", "lag", "sbom")) | {kind,
    name: .metadata.name, namespace: .metadata.namespace, uid: .metadata.uid, creationTimestamp: .metadata.creationTimestamp,
    labels: (.metadata.labels // {}),
    ownerReferences: ((.metadata.ownerReferences // []) | map({kind, name, uid, controller})),
    images: ([(.spec.template.spec // .spec).containers[].image])}] | sort_by(.namespace, .kind, .name)' \
  "$work/workloads.raw.json" > "$out/workloads.json"

operator_commit=b40091af2bfba4c90b109fc0817d6c3f49bfc9a4  # aquasecurity/trivy-operator v0.36.1
operator_log_commit=$(grep -h "^{" "$work/operator.log" | jq -r 'select(.msg=="Starting operator") | .buildInfo.Commit' | head -n 1)
[[ $operator_log_commit == "$operator_commit" ]] || { echo "operator build commit $operator_log_commit differs from pinned $operator_commit" >&2; exit 1; }
settings='.data | with_entries(select(.key | test("^OPERATOR_(SCANNER_REPORT_TTL|SCAN_JOB_TTL|SCAN_JOB_TIMEOUT|SBOM_GENERATION_ENABLED|CLUSTER_SBOM_CACHE_ENABLED|CACHE_REPORT_TTL|VULNERABILITY_SCANNER_.*|EXPOSED_SECRET_SCANNER_ENABLED)$")))'
jq -n --sort-keys \
  --arg chartVersion "$KONSTAPEL_TRIVY_OPERATOR_CHART_VERSION" --arg chartSHA "$KONSTAPEL_TRIVY_OPERATOR_CHART_SHA256" \
  --arg operatorImage "$KONSTAPEL_TRIVY_OPERATOR_IMAGE" --arg scannerImage "$KONSTAPEL_TRIVY_IMAGE" \
  --arg operatorCommit "$operator_commit" --arg node "$KONSTAPEL_NODE_IMAGE" --arg registryImage "$KONSTAPEL_REGISTRY_IMAGE" \
  --slurpfile k8s "$work/kubernetes-version.json" \
  --slurpfile hvInitial "$work/helm-values-initial.json" --slurpfile hvBounded "$work/helm-values-bounded.json" --slurpfile hvSbom "$work/helm-values-sbom.json" \
  --slurpfile ocInitial "$work/operator-config-initial.raw.json" --slurpfile ocBounded "$work/operator-config-bounded.raw.json" --slurpfile ocSbom "$work/operator-config-sbom.raw.json" \
  --slurpfile scenario "$work/scenario.json" --slurpfile timeline "$work/timeline.json" \
  --slurpfile configmaps "$work/configmaps.raw.json" "{
  schema: \"konstapel.trivy-operator-evaluation-time-fixtures/v1\",
  chart: {name: \"trivy-operator\", version: \$chartVersion, archiveSHA256: \$chartSHA},
  operator: {version: (\$operatorImage | sub(\"@.*\";\"\") | sub(\".*:\";\"\")), image: \$operatorImage, sourceCommit: \$operatorCommit},
  scanner: {version: (\$scannerImage | sub(\"@.*\";\"\") | sub(\".*:\";\"\")), image: \$scannerImage},
  cluster: {nodeImage: \$node, kubernetesServerVersion: \$k8s[0].serverVersion.gitVersion},
  testRegistryImage: \$registryImage,
  configurations: {
    initial: {helmValuesOverrides: \$hvInitial[0], operatorSettings: (\$ocInitial[0] | $settings)},
    bounded: {helmValuesOverrides: \$hvBounded[0], operatorSettings: (\$ocBounded[0] | $settings)},
    sbom: {helmValuesOverrides: \$hvSbom[0], operatorSettings: (\$ocSbom[0] | $settings)}},
  scannerSettings: (\$configmaps[0].items[] | select(.metadata.name == \"trivy-operator-trivy-config\") | .data
    | with_entries(select(.key | test(\"^trivy\\\\.(mode|severity|ignoreUnfixed|dbRepository|dbRepositoryInsecure|tag)$\")))),
  scenario: \$scenario[0],
  timeline: \$timeline[0]
}" > "$out/provenance.json"
