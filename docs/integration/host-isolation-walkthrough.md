# Walkthrough: host-isolation checks from Audit to Deny

> **Status.** The bundle `konstapel-host-isolation` has no release. Nobody
> published, tagged or signed it. Thus no verified digest exists yet. The
> commands on this page use the variable `DIGEST` for the manifest digest.
> After a release, set `DIGEST` to the verified digest of that release.

This page shows one rollout of the five
[host-isolation checks](host-isolation.md). The rollout has these steps:

1. Prepare two namespaces with example workloads.
2. Apply the checks in `Audit` mode to one namespace that a label selects.
3. Read the assessment and the reports, and correct a failed workload.
4. Make sure that a platform namespace gets the checks only when the
   binding selects it.
5. Change the binding to `Deny` mode.
6. Roll back to `Audit` mode, and then remove the binding.

The binding selects the namespaces explicitly. The bundle has no namespace
exclusion, and Konstapel adds none. This page does not enable exceptions.
Konstapel does not create native exception grants for these checks.

## What the test runs

Acceptance group `bundles` runs this page in
`TestLiveBundlesHostIsolationWalkthrough`
([`bundles_hostisolation_walkthrough_live_test.go`](../../internal/controller/bundles_hostisolation_walkthrough_live_test.go)).
The test runs each command block that has a `host-isolation-walkthrough`
marker as written, with `bash`, from the repository root. It runs the
`variables` block before each block. It compares each output block with the
real output.

The test uses these items:

- A disposable kind cluster and the pinned Kyverno. Kyverno scans the
  existing workloads every 15 seconds.
- A build of the bundle from this checkout. The test signs it with a key
  for one run only. A disposable registry serves it.
- The controller in the test process, with the production bundle verifier.
  The controller publishes the packages to a test S3 store.

```sh
task acceptance GROUP=bundles OUTPUT=/absolute/fresh/path
```

The test does not run these parts:

- The Helm installation of the controller. See the
  [Audit walkthrough](bundle-audit-walkthrough.md) for that part.
- The keyless signature and `ghcr.io`. The release does not exist yet.
- The default background scan interval of Kyverno, which is one hour. With
  that interval, a report of an existing workload can come up to one hour
  later.

## Before you start

You need these items:

- A cluster with Kyverno and the Konstapel controller `0.7.0` or later, with
  bundle sources enabled. Use `bundles/official-sources.yaml` for the sources
  ConfigMap
  ([Central source configuration](../policy-bundles.md#central-source-configuration)).
- A central default evidence destination for the assessment packages.
- The Kyverno permissions in [Kyverno permissions](kyverno-rbac.md).
- The verified manifest digest of the release. See
  [the release verification](../policy-bundles.md#verifying-a-release).
- `kubectl` and `jq`.

Run all the blocks in one `bash` session, from the repository root. First,
set the variables and the helper functions:

<!-- host-isolation-walkthrough: variables -->
```sh
BUNDLE=konstapel-host-isolation
: "${DIGEST:?Set DIGEST to the verified manifest digest of konstapel-host-isolation}"
LABEL=walkthrough.konstapel.dev/host-isolation
TEAM=hostiso-team
PLATFORM=hostiso-platform

# ready waits until the binding is ready for its current generation.
ready() {
  for _ in $(seq 150); do
    kubectl get compliancebinding host-isolation -o json | jq -e '.metadata.generation as $g
      | any(.status.conditions[]?; .type == "EngineReady" and .status == "True" and .observedGeneration == $g)' >/dev/null && return 0
    sleep 2
  done
  echo "the binding is not ready" >&2
  return 1
}

# targets waits until the binding selects $1 namespaces. Then it prints the count.
targets() {
  for _ in $(seq 60); do
    [ "$(kubectl get compliancebinding host-isolation -o jsonpath='{.status.targetCount}')" = "$1" ] && break
    sleep 2
  done
  kubectl get compliancebinding host-isolation -o jsonpath='targets={.status.targetCount}{"\n"}'
}

# policies prints the check and the action of each engine policy of the binding.
policies() {
  local sel
  sel=compliance.erenius.io/binding-uid=$(kubectl get compliancebinding host-isolation -o jsonpath='{.metadata.uid}')
  for _ in $(seq 60); do
    [ "$(kubectl get validatingpolicies -l "$sel" -o name | wc -l)" -eq 5 ] && break
    sleep 2
  done
  kubectl get validatingpolicies -l "$sel" -o json |
    jq -r '.items[] | "\(.metadata.annotations["compliance.erenius.io/policy"]) \(.spec.validationActions | join(","))"' | sort
}

# summary prints the result of the assessment run $1.
summary() {
  kubectl get assessmentrun "$1" -o json | jq -c '.status | {phase, completeness: .summary.evidence.completeness,
    expected: .summary.evidence.expected, missing: .summary.evidence.missing, pass: .summary.outcomes.pass, fail: .summary.outcomes.fail}'
}

# failures prints the Pod and the check of each failed host-isolation result in namespace $1.
failures() {
  kubectl -n "$1" get policyreports -o json | jq -r '.items[] | .scope.name as $pod | .results[]?
    | select(.result == "fail" and (.policy | startswith("konstapel-disallow-host-"))) | "\($pod) \(.policy)"' |
    sed -E 's/ konstapel-(.*)-[0-9a-f]{16}$/ \1/' | sort -u
}

# try makes a server dry run of the manifest on stdin. It prints "admitted",
# or the checks of the policies that deny the request.
try() {
  local out
  if out=$(kubectl create --dry-run=server -f - "$@" 2>&1); then
    echo admitted
  else
    echo "denied: $(grep -o 'disallow-host-[a-z]*' <<<"$out" | sort -u | paste -sd ' ' -)"
  fi
}

# host_port_pod prints a Pod that asks for the host port 8080.
host_port_pod() {
  cat <<'EOF'
apiVersion: v1
kind: Pod
metadata: {name: debug}
spec:
  nodeSelector: {walkthrough.konstapel.dev/no-node: "true"}
  containers:
    - name: debug
      image: registry.k8s.io/pause:3.10
      ports: [{containerPort: 8080, hostPort: 8080}]
EOF
}
```

## 1. Prepare the namespaces

Make the namespace of an application team and a platform namespace. Only
the team namespace gets the label that the binding selects. The team
namespace has a compliant Pod `web` and a Pod `log-agent` with a `hostPath`
volume. The platform namespace has a node agent that uses the host network,
the host process namespace and a `hostPath` volume.

The example Pods have a node selector that no node matches. Thus the Pods
do not start, and no host setting gets to a node. Use your own workloads in
a real rollout.

<!-- host-isolation-walkthrough: namespaces -->
```sh
kubectl create namespace "$TEAM"
kubectl create namespace "$PLATFORM"
kubectl label namespace "$TEAM" "$LABEL=enforce"
kubectl -n "$TEAM" apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata: {name: web}
spec:
  nodeSelector: {walkthrough.konstapel.dev/no-node: "true"}
  containers:
    - name: web
      image: registry.k8s.io/pause:3.10
      ports: [{containerPort: 8080}]
---
apiVersion: v1
kind: Pod
metadata: {name: log-agent}
spec:
  nodeSelector: {walkthrough.konstapel.dev/no-node: "true"}
  containers:
    - name: agent
      image: registry.k8s.io/pause:3.10
      volumeMounts: [{name: logs, mountPath: /logs, readOnly: true}]
  volumes:
    - name: logs
      hostPath: {path: /var/log}
EOF
kubectl -n "$PLATFORM" apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata: {name: node-agent}
spec:
  hostNetwork: true
  hostPID: true
  nodeSelector: {walkthrough.konstapel.dev/no-node: "true"}
  containers:
    - name: agent
      image: registry.k8s.io/pause:3.10
      volumeMounts: [{name: proc, mountPath: /host/proc, readOnly: true}]
  volumes:
    - name: proc
      hostPath: {path: /proc}
EOF
```

<!-- host-isolation-walkthrough-output: namespaces -->
```text
namespace/hostiso-team created
namespace/hostiso-platform created
namespace/hostiso-team labeled
pod/web created
pod/log-agent created
pod/node-agent created
```

## 2. Apply the checks in Audit mode

The profile pins the bundle by its digest and selects the five checks. The
bundle declares one named baseline, `nist-800-53-rev5-moderate`. The profile
must select it in `spec.baseline` ([Targeting API](targeting-api.md)).

The profile does not set `exceptions`, so each check keeps the default
eligibility `Forbidden`. Do not change it. The binding applies the profile in
`Audit` mode to the namespaces with the label. It also schedules assessments.

<!-- host-isolation-walkthrough: audit -->
```sh
kubectl apply -f - <<EOF
apiVersion: compliance.erenius.io/v1alpha1
kind: ComplianceProfile
metadata: {name: host-isolation}
spec:
  bundle: {name: $BUNDLE, digest: $DIGEST}
  baseline: nist-800-53-rev5-moderate
  policies:
    - name: disallow-host-network
    - name: disallow-host-pid
    - name: disallow-host-ipc
    - name: disallow-host-path
    - name: disallow-host-ports
---
apiVersion: compliance.erenius.io/v1alpha1
kind: ComplianceBinding
metadata: {name: host-isolation}
spec:
  profileRef: {name: host-isolation}
  mode: Audit
  namespaceSelector:
    matchLabels: {$LABEL: enforce}
  assessment: {interval: 24h, collectionTimeout: 3m}
EOF
kubectl wait complianceprofile/host-isolation --for=condition=Resolved --timeout=5m
ready
targets 1
policies
kubectl get complianceprofile host-isolation -o jsonpath='{range .spec.policies[*]}{.name} {.exceptions.eligibility}{"\n"}{end}'
```

<!-- host-isolation-walkthrough-output: audit -->
```text
complianceprofile.compliance.erenius.io/host-isolation created
compliancebinding.compliance.erenius.io/host-isolation created
complianceprofile.compliance.erenius.io/host-isolation condition met
targets=1
disallow-host-ipc Audit
disallow-host-network Audit
disallow-host-path Audit
disallow-host-pid Audit
disallow-host-ports Audit
disallow-host-network Forbidden
disallow-host-pid Forbidden
disallow-host-ipc Forbidden
disallow-host-path Forbidden
disallow-host-ports Forbidden
```

The profile resolves only after the controller verifies the signature, the
provenance and the content of the bundle. In `Audit` mode, the API server
admits a Pod that asks for a host port:

<!-- host-isolation-walkthrough: audit-admits -->
```sh
host_port_pod | try -n "$TEAM"
```

<!-- host-isolation-walkthrough-output: audit-admits -->
```text
admitted
```

## 3. Read the first assessment

The first scheduled run starts when the binding gets the assessment. It
waits for the background reports of the existing Pods. The run expects one
result for each check on each Pod: 10 results. A missing result keeps the
run incomplete. It is never a pass.

<!-- host-isolation-walkthrough: audit-run -->
```sh
until RUN=$(kubectl get compliancebinding host-isolation -o jsonpath='{.status.assessment.latestRun.name}') && [ -n "$RUN" ]; do sleep 3; done
kubectl wait assessmentrun/"$RUN" --for=jsonpath='{.status.publication.phase}'=Committed --timeout=5m >/dev/null
summary "$RUN"
failures "$TEAM"
```

<!-- host-isolation-walkthrough-output: audit-run -->
```text
{"phase":"Completed","completeness":"Complete","expected":10,"missing":0,"pass":9,"fail":1}
log-agent disallow-host-path
```

Only `log-agent` fails, and only the check `disallow-host-path` fails. The
other four checks of `log-agent` keep their own `pass` results. `Audit`
does not remove or change the existing Pods.

## 4. Select a platform namespace only explicitly

The bundle does not exclude system or platform namespaces. When the binding
selects a platform namespace, the checks apply there too. Add the label to
the platform namespace and read its reports:

<!-- host-isolation-walkthrough: platform -->
```sh
kubectl label namespace "$PLATFORM" "$LABEL=enforce"
targets 2
until [ "$(failures "$PLATFORM" | wc -l)" -eq 3 ]; do sleep 5; done
failures "$PLATFORM"
```

<!-- host-isolation-walkthrough-output: platform -->
```text
namespace/hostiso-platform labeled
targets=2
node-agent disallow-host-network
node-agent disallow-host-path
node-agent disallow-host-pid
```

The node agent needs the host access. Thus do not select its namespace in
`Deny` mode. Remove the label. The change of the label is the only scope
control. A later exception governance can be an alternative when it
supports these checks.

<!-- host-isolation-walkthrough: platform-remove -->
```sh
kubectl label namespace "$PLATFORM" "$LABEL-"
targets 1
```

<!-- host-isolation-walkthrough-output: platform-remove -->
```text
namespace/hostiso-platform unlabeled
targets=1
```

## 5. Correct the failed workload

Replace `log-agent` with a version that uses an `emptyDir` volume. Then
request a new run, and make sure that no check fails before you change to
`Deny` mode.

<!-- host-isolation-walkthrough: remediate -->
```sh
kubectl -n "$TEAM" delete pod log-agent >/dev/null
kubectl -n "$TEAM" apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata: {name: log-agent}
spec:
  nodeSelector: {walkthrough.konstapel.dev/no-node: "true"}
  containers:
    - name: agent
      image: registry.k8s.io/pause:3.10
      volumeMounts: [{name: logs, mountPath: /logs}]
  volumes:
    - name: logs
      emptyDir: {}
EOF
RUN=$(kubectl create -o name -f - <<'EOF' | cut -d/ -f2
{"apiVersion": "compliance.erenius.io/v1alpha1", "kind": "AssessmentRun",
 "metadata": {"generateName": "host-isolation-review-"},
 "spec": {"bindingRef": {"name": "host-isolation"}, "scope": "Binding"}}
EOF
)
kubectl wait assessmentrun/"$RUN" --for=jsonpath='{.status.publication.phase}'=Committed --timeout=5m >/dev/null
summary "$RUN"
```

<!-- host-isolation-walkthrough-output: remediate -->
```text
pod/log-agent created
{"phase":"Completed","completeness":"Complete","expected":10,"missing":0,"pass":10,"fail":0}
```

Do not change to `Deny` mode while a run is incomplete or a check fails.
An incomplete run does not show that the workloads comply.

## 6. Change to Deny mode

Set `mode: Deny` on the binding. The controller makes new engine policies.
It keeps the previous policies until the new policies are ready. Thus no
time without enforcement occurs.

<!-- host-isolation-walkthrough: deny -->
```sh
kubectl patch compliancebinding host-isolation --type merge -p '{"spec":{"mode":"Deny"}}'
ready
policies
```

<!-- host-isolation-walkthrough-output: deny -->
```text
compliancebinding.compliance.erenius.io/host-isolation patched
disallow-host-ipc Deny
disallow-host-network Deny
disallow-host-path Deny
disallow-host-pid Deny
disallow-host-ports Deny
```

Kyverno can need some seconds to apply a new policy. If the API server
admits the first Pod below, wait some seconds and do the step again.

<!-- host-isolation-walkthrough: deny-check -->
```sh
host_port_pod | try -n "$TEAM"
try -n "$TEAM" <<'EOF'
apiVersion: v1
kind: Pod
metadata: {name: compliant}
spec:
  nodeSelector: {walkthrough.konstapel.dev/no-node: "true"}
  containers: [{name: app, image: registry.k8s.io/pause:3.10}]
EOF
try -n "$PLATFORM" <<'EOF'
apiVersion: v1
kind: Pod
metadata: {name: host-network}
spec:
  hostNetwork: true
  nodeSelector: {walkthrough.konstapel.dev/no-node: "true"}
  containers: [{name: app, image: registry.k8s.io/pause:3.10}]
EOF
kubectl -n "$TEAM" get pods -o name
```

<!-- host-isolation-walkthrough-output: deny-check -->
```text
denied: disallow-host-ports
admitted
admitted
pod/log-agent
pod/web
```

The API server denies the host port in the team namespace. The rejection
names only the failed check. It admits the compliant Pod. The binding does
not select the platform namespace, so the API server admits the host
network Pod there. `Deny` mode does not remove the existing Pods.

## 7. Roll back

To roll back, set `mode: Audit` again. The controller keeps the `Deny`
policies until the `Audit` policies are ready. The assessment history does
not change.

<!-- host-isolation-walkthrough: rollback -->
```sh
kubectl patch compliancebinding host-isolation --type merge -p '{"spec":{"mode":"Audit"}}'
ready
policies
```

<!-- host-isolation-walkthrough-output: rollback -->
```text
compliancebinding.compliance.erenius.io/host-isolation patched
disallow-host-ipc Audit
disallow-host-network Audit
disallow-host-path Audit
disallow-host-pid Audit
disallow-host-ports Audit
```

If the API server denies the Pod below, Kyverno did not apply the change
yet. Wait some seconds and do the step again.

<!-- host-isolation-walkthrough: rollback-check -->
```sh
host_port_pod | try -n "$TEAM"
```

<!-- host-isolation-walkthrough-output: rollback-check -->
```text
admitted
```

To remove the checks fully, remove the binding. Kubernetes garbage collection
then removes its engine policies. A policy can exist for some time after the
deletion. Thus the step waits until no policy of the binding remains. Refer to
the deletion limit in
[Ownership, readiness and transitions](targeting-api.md#ownership-readiness-and-transitions).

<!-- host-isolation-walkthrough: remove -->
```sh
sel=compliance.erenius.io/binding-uid=$(kubectl get compliancebinding host-isolation -o jsonpath='{.metadata.uid}')
kubectl delete compliancebinding host-isolation >/dev/null
until [ -z "$(kubectl get validatingpolicies -l "$sel" -o name)" ]; do sleep 2; done
echo "policies=$(kubectl get validatingpolicies -l "$sel" -o name | wc -l)"
host_port_pod | try -n "$TEAM"
```

<!-- host-isolation-walkthrough-output: remove -->
```text
policies=0
admitted
```

This bundle has one version. Thus this page has no rollback to an earlier
digest. For a later version, keep the old binding until the binding of the
new digest is ready. The
[migration of the hardening bundle](linux-hardening.md#migrating-to-020)
shows that procedure.

## 8. Remove the example

<!-- host-isolation-walkthrough: cleanup -->
```sh
kubectl delete complianceprofile host-isolation >/dev/null
kubectl delete namespace "$TEAM" "$PLATFORM" >/dev/null
```

## Limits

- The page does not use exceptions. Konstapel does not create native
  exception grants for these checks. The default eligibility `Forbidden`
  stays on each check.
- A `pass` result shows that the workload spec does not ask for the host
  access. It is configuration evidence, not evidence of the node.
- The page does not install the controller, and it does not use a release
  digest. Nobody published the bundle.
