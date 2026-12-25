# Walkthrough: image-source checks and allowlist changes

> **Status.** The bundle `konstapel-image-sources` has no release. Nobody
> published, tagged or signed it. Thus no verified digest exists yet. The
> commands on this page use the variable `DIGEST` for the manifest digest.
> After a release, set `DIGEST` to the verified digest of that release.

This page shows one rollout of the two
[image-source checks](image-sources.md). It also shows a change of the
registry allowlist and a rollback of that change. The rollout has these
steps:

1. Prepare a namespace with example Pods.
2. Apply the checks in `Audit` mode with an allowlist of one registry.
3. Read the first assessment, and correct a failed Pod.
4. Add a second registry to the allowlist, and assess again.
5. Change the binding to `Deny` mode.
6. Remove the second registry from the allowlist again, and assess again.
7. Remove the binding.

The binding selects the namespace explicitly. The bundle has no namespace
exclusion, and Konstapel adds none. The bundle has no default registry. This
page does not enable exceptions. Konstapel does not create native exception
grants for these checks.

## What the test runs

Acceptance group `bundles` runs this page in
`TestLiveBundlesImageSourcesWalkthrough`
([`bundles_imagesources_walkthrough_live_test.go`](../../internal/controller/bundles_imagesources_walkthrough_live_test.go)).
The test runs each command block that has an `image-sources-walkthrough`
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

The test also examines items that the page does not show:

- While the allowlist changes in `Deny` mode, the test sends a request
  that fails both checks again and again. The API server must deny each
  request with both checks.
- The test watches the engine policies. Each old policy stays until the
  new policy of its check is ready.
- The test reads the packages of the runs. Each package keeps the allowlist
  and the revision of its own run.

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

<!-- image-sources-walkthrough: variables -->
```sh
BUNDLE=konstapel-image-sources
: "${DIGEST:?Set DIGEST to the verified manifest digest of konstapel-image-sources}"
LABEL=walkthrough.konstapel.dev/image-sources
TEAM=imgsrc-team
# PIN is an example image digest. No node pulls the example images.
PIN=@sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945

# ready waits until the binding is ready for the current binding and profile.
ready() {
  local gen
  for _ in $(seq 150); do
    gen=$(kubectl get complianceprofile image-sources -o jsonpath='{.metadata.generation}')
    kubectl get compliancebinding image-sources -o json | jq -e --argjson p "$gen" '.metadata.generation as $g
      | .status.profile.generation == $p
      and any(.status.conditions[]?; .type == "EngineReady" and .status == "True" and .observedGeneration == $g)' >/dev/null && return 0
    sleep 2
  done
  echo "the binding is not ready" >&2
  return 1
}

# policies waits until the binding has one engine policy for each check.
# Then it prints the check, the action and the allowlist of each policy.
policies() {
  local sel
  sel=compliance.erenius.io/binding-uid=$(kubectl get compliancebinding image-sources -o jsonpath='{.metadata.uid}')
  for _ in $(seq 60); do
    [ "$(kubectl get validatingpolicies -l "$sel" -o name | wc -l)" -eq 2 ] && break
    sleep 2
  done
  kubectl get validatingpolicies -l "$sel" -o json | jq -r '.items[] | .metadata.annotations as $a
    | "\($a["compliance.erenius.io/policy"]) \(.spec.validationActions | join(",")) \($a["compliance.erenius.io/parameters"] // "-")"' | sort
}

# run_name prints the name of a run of the current binding after the
# controller starts it. The value "first" selects the first scheduled run.
# Another value selects the manual run with that label.
run_name() {
  local uid
  uid=$(kubectl get compliancebinding image-sources -o jsonpath='{.metadata.uid}')
  kubectl get assessmentruns -o json | jq -r --arg uid "$uid" --arg step "$1" '[.items[]
    | select(.status.binding.uid == $uid)
    | select(if $step == "first" then .spec.trigger.type == "Scheduled"
             else .metadata.labels["walkthrough.konstapel.dev/run"] == $step end)]
    | sort_by(.metadata.creationTimestamp) | .[0].metadata.name // empty'
}

# summary prints the result of the run $1.
summary() {
  kubectl get assessmentrun "$(run_name "$1")" -o json | jq -c '.status | {phase, completeness: .summary.evidence.completeness,
    expected: .summary.evidence.expected, missing: .summary.evidence.missing, pass: .summary.outcomes.pass, fail: .summary.outcomes.fail}'
}

# assess makes a manual run with the label $1. It waits until the
# controller publishes the package. Then it prints the result.
assess() {
  local run
  run=$(kubectl create -o name -f - <<EOF | cut -d/ -f2
{"apiVersion": "compliance.erenius.io/v1alpha1", "kind": "AssessmentRun",
 "metadata": {"generateName": "image-sources-$1-", "labels": {"walkthrough.konstapel.dev/run": "$1"}},
 "spec": {"bindingRef": {"name": "image-sources"}, "scope": "Binding"}}
EOF
)
  kubectl wait assessmentrun/"$run" --for=jsonpath='{.status.publication.phase}'=Committed --timeout=5m >/dev/null
  summary "$1"
}

# shared prints the number of enforcement revisions that the runs $1 and $2 share.
shared() {
  { kubectl get assessmentrun "$(run_name "$1")" -o json; kubectl get assessmentrun "$(run_name "$2")" -o json; } |
    jq -s '.[0].status.enforcementRevisions as $a | .[1].status.enforcementRevisions as $b | $a - ($a - $b) | length'
}

# failures prints the Pod and the check of each failed result of the
# current engine policies of the binding.
failures() {
  local sel names
  sel=compliance.erenius.io/binding-uid=$(kubectl get compliancebinding image-sources -o jsonpath='{.metadata.uid}')
  names=$(kubectl get validatingpolicies -l "$sel" -o json | jq -c '[.items[].metadata.name]')
  kubectl -n "$TEAM" get policyreports -o json | jq -r --argjson n "$names" '.items[] | .scope.name as $pod | .results[]?
    | select(.result == "fail" and (.policy as $p | $n | index($p))) | "\($pod) \(.policy)"' |
    sed -E 's/ konstapel-(.*)-[0-9a-f]{16}$/ \1/' | sort -u
}

# pod prints a Pod with the name $1 and the image $2.
pod() {
  cat <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1}
spec:
  nodeSelector: {walkthrough.konstapel.dev/no-node: "true"}
  containers: [{name: app, image: "$2"}]
EOF
}

# try makes a server dry run of a Pod with the image $1 in the team
# namespace. It prints "admitted", or the checks that deny the request.
try() {
  local out
  if out=$(pod probe "$1" | kubectl -n "$TEAM" create --dry-run=server -f - 2>&1); then
    echo admitted
  else
    echo "denied: $(grep -o 'restrict-image-registries\|require-image-digest' <<<"$out" | sort -u | paste -sd ' ' -)"
  fi
}
```

## 1. Prepare the namespace

Make the namespace of an application team, and give it the label that the
binding selects. The namespace has three Pods:

- `web` uses an image from `registry.example` with a digest.
- `cache` uses an image from `mirror.example` with a digest.
- `worker` uses an image from `registry.example` with only a tag.

The example Pods have a node selector that no node matches. Thus the Pods
do not start, and no node pulls an image. Use your own workloads in a real
rollout.

<!-- image-sources-walkthrough: namespaces -->
```sh
kubectl create namespace "$TEAM"
kubectl label namespace "$TEAM" "$LABEL=enforce"
{ pod web "registry.example/team/web$PIN"; echo ---
  pod cache "mirror.example/team/cache$PIN"; echo ---
  pod worker registry.example/team/worker:1.0; } | kubectl -n "$TEAM" apply -f -
```

<!-- image-sources-walkthrough-output: namespaces -->
```text
namespace/imgsrc-team created
namespace/imgsrc-team labeled
pod/web created
pod/cache created
pod/worker created
```

## 2. Apply the checks in Audit mode

The profile pins the bundle by its digest and selects the two checks. The
bundle declares one named baseline, `nist-800-53-rev5-moderate`. The profile
must select it in `spec.baseline` ([Targeting API](targeting-api.md)).

The registry check gets the allowlist `registry.example`. The digest check
has no parameter. The profile does not set `exceptions`, so each check keeps
the default eligibility `Forbidden`. Do not change it.

The binding applies the
profile in `Audit` mode to the namespaces with the label. It also schedules
assessments.

<!-- image-sources-walkthrough: audit -->
```sh
kubectl apply -f - <<EOF
apiVersion: compliance.erenius.io/v1alpha1
kind: ComplianceProfile
metadata: {name: image-sources}
spec:
  bundle: {name: $BUNDLE, digest: $DIGEST}
  baseline: nist-800-53-rev5-moderate
  policies:
    - name: restrict-image-registries
      parameters:
        allowedRegistries: [registry.example]
    - name: require-image-digest
---
apiVersion: compliance.erenius.io/v1alpha1
kind: ComplianceBinding
metadata: {name: image-sources}
spec:
  profileRef: {name: image-sources}
  mode: Audit
  namespaceSelector:
    matchLabels: {$LABEL: enforce}
  assessment: {interval: 24h, collectionTimeout: 3m}
EOF
kubectl wait complianceprofile/image-sources --for=condition=Resolved --timeout=5m
ready
kubectl get compliancebinding image-sources -o jsonpath='targets={.status.targetCount}{"\n"}'
policies
kubectl get complianceprofile image-sources -o jsonpath='{range .spec.policies[*]}{.name} {.exceptions.eligibility}{"\n"}{end}'
```

<!-- image-sources-walkthrough-output: audit -->
```text
complianceprofile.compliance.erenius.io/image-sources created
compliancebinding.compliance.erenius.io/image-sources created
complianceprofile.compliance.erenius.io/image-sources condition met
targets=1
require-image-digest Audit -
restrict-image-registries Audit {"allowedRegistries":["registry.example"]}
restrict-image-registries Forbidden
require-image-digest Forbidden
```

The profile resolves only after the controller verifies the signature, the
provenance and the content of the bundle. Each engine policy records the
allowlist that it uses. The digest check records no allowlist.

## 3. Read the first assessment

The first scheduled run starts when the binding gets the assessment. It
waits for the background reports of the existing Pods. The run expects one
result for each check on each Pod: 6 results. A missing result keeps the run
incomplete. It is never a pass.

<!-- image-sources-walkthrough: audit-run -->
```sh
until [ -n "$(run_name first)" ]; do sleep 3; done
kubectl wait assessmentrun/"$(run_name first)" --for=jsonpath='{.status.publication.phase}'=Committed --timeout=5m >/dev/null
summary first
failures
```

<!-- image-sources-walkthrough-output: audit-run -->
```text
{"phase":"Completed","completeness":"Complete","expected":6,"missing":0,"pass":4,"fail":2}
cache restrict-image-registries
worker require-image-digest
```

Each check has its own result. `cache` fails only the registry check, and
`worker` fails only the digest check. `Audit` does not remove or change the
existing Pods.

## 4. Correct the image reference

Replace `worker` with a version that pins its image by digest. Then request
a new run.

<!-- image-sources-walkthrough: remediate -->
```sh
kubectl -n "$TEAM" delete pod worker >/dev/null
pod worker "registry.example/team/worker:1.0$PIN" | kubectl -n "$TEAM" apply -f -
assess pinned
failures
```

<!-- image-sources-walkthrough-output: remediate -->
```text
pod/worker created
{"phase":"Completed","completeness":"Complete","expected":6,"missing":0,"pass":5,"fail":1}
cache restrict-image-registries
```

A tag with a digest passes the digest check. The check does not examine the
tag.

## 5. Change the allowlist

The team uses `mirror.example` for `cache`. If you approve that registry,
add it to the allowlist. A change of the profile gives a new revision of each
check of the profile. Thus the digest check also gets a new revision,
although its configuration does not change. The controller keeps the
previous policies until the new policies are ready.

<!-- image-sources-walkthrough: allowlist -->
```sh
kubectl patch complianceprofile image-sources --type json \
  -p '[{"op": "replace", "path": "/spec/policies/0/parameters/allowedRegistries", "value": ["registry.example", "mirror.example"]}]'
ready
policies
assess approved
echo "revisions shared with the first run: $(shared first approved)"
```

<!-- image-sources-walkthrough-output: allowlist -->
```text
complianceprofile.compliance.erenius.io/image-sources patched
require-image-digest Audit -
restrict-image-registries Audit {"allowedRegistries":["registry.example","mirror.example"]}
{"phase":"Completed","completeness":"Complete","expected":6,"missing":0,"pass":6,"fail":0}
revisions shared with the first run: 0
```

The policy records the allowlist in the order of the profile. Konstapel
does not sort the entries. The schema rejects exact duplicate entries. Thus
a different order is a different configuration, and it gives new revisions.
The new run uses only the new revisions. The earlier runs keep
their revisions and their allowlist. Exception acceptances of an earlier
revision do not apply to a new revision.

Do not change to `Deny` mode while a run is incomplete or a check fails.
An incomplete run does not show that the workloads comply.

## 6. Change to Deny mode

Set `mode: Deny` on the binding. The controller makes new engine policies.
It keeps the previous policies until the new policies are ready. Thus no
time without enforcement occurs.

<!-- image-sources-walkthrough: deny -->
```sh
kubectl patch compliancebinding image-sources --type merge -p '{"spec":{"mode":"Deny"}}'
ready
policies
```

<!-- image-sources-walkthrough-output: deny -->
```text
compliancebinding.compliance.erenius.io/image-sources patched
require-image-digest Deny -
restrict-image-registries Deny {"allowedRegistries":["registry.example","mirror.example"]}
```

Kyverno can need some seconds to apply a new policy. If the API server
admits the first Pod below, wait some seconds and do the step again.

<!-- image-sources-walkthrough: deny-check -->
```sh
try untrusted.example/team/app"$PIN"
try registry.example/team/app:1.0
try untrusted.example/team/app:1.0
try mirror.example/team/app"$PIN"
kubectl -n "$TEAM" get pods -o name
```

<!-- image-sources-walkthrough-output: deny-check -->
```text
denied: restrict-image-registries
denied: require-image-digest
denied: require-image-digest restrict-image-registries
admitted
pod/cache
pod/web
pod/worker
```

The API server denies an image from a registry that is not in the
allowlist. It denies an image without a digest. Each rejection names only
the failed checks. `Deny` mode does not remove the existing Pods.

## 7. Roll back the allowlist

Assume that `mirror.example` must not be used. To roll back the allowlist,
restore the earlier value. The rollback is a new change of the profile. Thus
it gives new revisions again. It does not use the revisions of the first run
again, and no exception acceptance of an earlier revision applies again.

The controller keeps the current policies until the new policies are ready.
During this time Kyverno applies the policies of both revisions. Thus the
stricter allowlist applies.

<!-- image-sources-walkthrough: rollback -->
```sh
kubectl patch complianceprofile image-sources --type json \
  -p '[{"op": "replace", "path": "/spec/policies/0/parameters/allowedRegistries", "value": ["registry.example"]}]'
ready
policies
```

<!-- image-sources-walkthrough-output: rollback -->
```text
complianceprofile.compliance.erenius.io/image-sources patched
require-image-digest Deny -
restrict-image-registries Deny {"allowedRegistries":["registry.example"]}
```

If the API server admits the first Pod below, Kyverno did not apply the
change yet. Wait some seconds and do the step again.

<!-- image-sources-walkthrough: rollback-check -->
```sh
try mirror.example/team/app"$PIN"
try registry.example/team/app"$PIN"
kubectl -n "$TEAM" get pods -o name
```

<!-- image-sources-walkthrough-output: rollback-check -->
```text
denied: restrict-image-registries
admitted
pod/cache
pod/web
pod/worker
```

The existing Pod `cache` stays. `Deny` mode does not remove it. The next
run shows its failure. Then read the earlier runs again:

<!-- image-sources-walkthrough: rollback-run -->
```sh
assess rolled-back
failures
echo "revisions shared with the first run: $(shared first rolled-back)"
echo "revisions shared with the approved run: $(shared approved rolled-back)"
summary first
summary approved
```

<!-- image-sources-walkthrough-output: rollback-run -->
```text
{"phase":"Completed","completeness":"Complete","expected":6,"missing":0,"pass":5,"fail":1}
cache restrict-image-registries
revisions shared with the first run: 0
revisions shared with the approved run: 0
{"phase":"Completed","completeness":"Complete","expected":6,"missing":0,"pass":4,"fail":2}
{"phase":"Completed","completeness":"Complete","expected":6,"missing":0,"pass":6,"fail":0}
```

The rollback does not change the earlier runs. Each run keeps its own
revisions, its allowlist and its results.

## 8. Remove the checks

To remove the checks fully, remove the binding. Kubernetes garbage collection
then removes its engine policies. A policy can exist for some time after the
deletion. Thus the step waits until no policy of the binding remains. Refer to
the deletion limit in
[Ownership, readiness and transitions](targeting-api.md#ownership-readiness-and-transitions).

<!-- image-sources-walkthrough: remove -->
```sh
sel=compliance.erenius.io/binding-uid=$(kubectl get compliancebinding image-sources -o jsonpath='{.metadata.uid}')
kubectl delete compliancebinding image-sources >/dev/null
until [ -z "$(kubectl get validatingpolicies -l "$sel" -o name)" ]; do sleep 2; done
echo "policies=$(kubectl get validatingpolicies -l "$sel" -o name | wc -l)"
try untrusted.example/team/app:1.0
```

<!-- image-sources-walkthrough-output: remove -->
```text
policies=0
admitted
```

This bundle has one version. Thus this page has no rollback to an earlier
digest. For a later version, keep the old binding until the binding of the
new digest is ready. The
[migration of the hardening bundle](linux-hardening.md#migrating-to-020)
shows that procedure.

## 9. Remove the example

<!-- image-sources-walkthrough: cleanup -->
```sh
kubectl delete complianceprofile image-sources >/dev/null
kubectl delete namespace "$TEAM" >/dev/null
```

The assessment runs and their packages stay. They are the history of the
rollout.

## Limits

- The page does not use exceptions. Konstapel does not create native
  exception grants for these checks. The default eligibility `Forbidden`
  stays on each check. The bundle does not ship a `PolicyException`. The
  upstream `exceptions.allowedImages` reference in the policies has an
  effect only through a Kyverno `PolicyException` that an administrator
  makes. Konstapel does not govern such a resource.
- A `pass` result shows the image reference in the Pod spec. It does not
  show that the registry serves the image, that the digest exists, or that
  the image is safe. Refer to [Limits](image-sources.md#limits).
- The page uses Pods in its own namespace. The default `resourceFilters`
  of the Kyverno chart exclude some kinds and namespaces from admission.
  Refer to the engine filters in [Scope](image-sources.md#scope).
- The page does not install the controller, and it does not use a release
  digest. Nobody published the bundle.
