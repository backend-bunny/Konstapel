#!/usr/bin/env bash
# Turn the raw output of scripts/capture-trivy-correlation.sh into the retained
# correlation fixtures: scripts/sanitize-trivy-correlation.sh WORKDIR FIXTUREDIR
# Keeps UIDs, owner references, labels, image references, digests and timestamps
# exactly as observed. Drops server-side noise and node addressing, and drops each
# report's findings list (report.vulnerabilities): correlation does not depend on
# findings, the summary counts stay, and testdata/trivy-operator retains complete
# reports. The image index manifests are retained byte for byte so a test can hash
# them to their pinned digests. Secrets are never read.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/runtime.env
work=${1:?work directory required}
out=${2:?fixture directory required}
mkdir -p "$out"

clean='del(.metadata.managedFields, .metadata.resourceVersion, .metadata.selfLink, .metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"])
  | if (.metadata.annotations // {}) == {} then del(.metadata.annotations) else . end'
# Owner chain, revision annotations, requested images and pull policies, and the
# image the kubelet resolved per container of each Pod.
workloads='
  def meta: {kind, name: .metadata.name, namespace: .metadata.namespace, uid: .metadata.uid,
    creationTimestamp: .metadata.creationTimestamp, labels: (.metadata.labels // {}),
    annotations: ((.metadata.annotations // {}) | del(.["kubectl.kubernetes.io/last-applied-configuration"])),
    ownerReferences: ((.metadata.ownerReferences // []) | map({kind, name, uid, controller}))};
  def podspec: .spec.jobTemplate.spec.template.spec // .spec.template.spec // .spec;
  def spec: {containers: (podspec | .containers | map({name, image, imagePullPolicy})),
    initContainers: (podspec | (.initContainers // []) | map({name, image, imagePullPolicy}))};
  def status: if .kind == "Pod" then {phase: .status.phase,
    containerStatuses: ((.status.containerStatuses // []) | map({name, image, imageID})),
    initContainerStatuses: ((.status.initContainerStatuses // []) | map({name, image, imageID}))} else {} end;
  [.items[] | meta + spec + status] | sort_by(.kind, .name)'

phase() { # namespace phase
  jq -n --sort-keys --arg phase "$2" \
    --slurpfile ns "$work/$1-$2.namespace.raw.json" \
    --slurpfile reports "$work/$1-$2.reports.raw.json" \
    --slurpfile workloads "$work/$1-$2.workloads.raw.json" "
    {name: \$phase,
     namespace: (\$ns[0] | {name: .metadata.name, uid: .metadata.uid, creationTimestamp: .metadata.creationTimestamp}),
     workloads: (\$workloads[0] | $workloads),
     reports: ([\$reports[0].items[] | $clean | del(.report.vulnerabilities)] | sort_by(.metadata.name))}"
}
scenario() { # scenario namespace phase...
  local name=$1 ns=$2; shift 2
  for p in "$@"; do phase "$ns" "$p"; done | jq -s --sort-keys --arg s "$name" '{scenario: $s, phases: .}' > "$out/$name.json"
}
scenario owners owners scanned
scenario platform platform scanned
scenario recreate recreate generation-1 generation-2
scenario retag retag before-retag after-retag

cp "$work"/index-*.json "$out/"

# The node's image records for the scenario images: which repository digests
# containerd associated with each pulled image.
jq --sort-keys '[.images[] | select(any(.repoDigests[]?, .repoTags[]?; test("library/(alpine|busybox)|/retag[:@]")))
  | {id, repoTags: (.repoTags | sort), repoDigests: (.repoDigests | sort)}] | sort_by(.id)' "$work/node-images.json" > "$out/node-images.json"

operator_commit=b40091af2bfba4c90b109fc0817d6c3f49bfc9a4  # aquasecurity/trivy-operator v0.36.1
operator_log_commit=$(grep -h "^{" "$work/operator.log" | jq -r 'select(.msg=="Starting operator") | .buildInfo.Commit' | head -n 1)
[[ $operator_log_commit == "$operator_commit" ]] || { echo "operator build commit $operator_log_commit differs from pinned $operator_commit" >&2; exit 1; }
jq -n --sort-keys \
  --arg chartVersion "$KONSTAPEL_TRIVY_OPERATOR_CHART_VERSION" --arg chartSHA "$KONSTAPEL_TRIVY_OPERATOR_CHART_SHA256" \
  --arg operatorImage "$KONSTAPEL_TRIVY_OPERATOR_IMAGE" --arg scannerImage "$KONSTAPEL_TRIVY_IMAGE" \
  --arg operatorCommit "$operator_commit" --arg node "$KONSTAPEL_NODE_IMAGE" --arg registryImage "$KONSTAPEL_REGISTRY_IMAGE" \
  --slurpfile k8s "$work/kubernetes-version.json" --slurpfile helmValues "$work/helm-values.json" \
  --slurpfile scenario "$work/scenario.json" --slurpfile timeline "$work/timeline.json" \
  --slurpfile configmaps "$work/configmaps.raw.json" '{
  schema: "konstapel.trivy-operator-correlation-fixtures/v1",
  chart: {name: "trivy-operator", version: $chartVersion, archiveSHA256: $chartSHA},
  operator: {version: ($operatorImage | sub("@.*";"") | sub(".*:";"")), image: $operatorImage, sourceCommit: $operatorCommit},
  scanner: {version: ($scannerImage | sub("@.*";"") | sub(".*:";"")), image: $scannerImage},
  cluster: {nodeImage: $node, kubernetesServerVersion: $k8s[0].serverVersion.gitVersion},
  testRegistryImage: $registryImage,
  helmValuesOverrides: $helmValues[0],
  scannerSettings: ($configmaps[0].items[] | select(.metadata.name == "trivy-operator-trivy-config") | .data
    | with_entries(select(.key | test("^trivy\\.(mode|severity|ignoreUnfixed|nonSslRegistry\\..*|tag)$")))),
  operatorSettings: ($configmaps[0].items[] | select(.metadata.name == "trivy-operator-config") | .data
    | with_entries(select(.key | test("^OPERATOR_(VULNERABILITY_SCANNER_.*|SCANNER_REPORT_TTL)$")))),
  scenario: $scenario[0],
  timeline: $timeline[0]
}' > "$out/provenance.json"
