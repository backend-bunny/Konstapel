# Walkthrough: audit with the official signed bundle

This page gives one complete, reproducible path through OCI policy bundles on
a disposable cluster. The path has these steps:

- Configure the registry and trust.
- Resolve the released `konstapel-privileged-containers` 0.1.0 bundle by digest.
- Pin the bundle in a `ComplianceProfile`.
- Apply the profile to selected namespaces with an `Audit` `ComplianceBinding`.
- Admit a privileged Pod.
- Read the finding in an assessment package.

The bundle and content identity of the package match the release.

> **Status.** This page applies only to a controller before 0.7.0. On
> controller 0.7.0 and later, each `ComplianceProfile` must set
> `spec.baseline`. The released 0.1.0 is bundle format v1 content without
> named baselines, and it does not resolve. The profile and the binding of
> step 8 then report `InvalidConfiguration`, and the binding delivers
> nothing
> ([Profile migration for 0.7.0](../policy-bundles.md#profile-migration-for-070)).

This page stays as the record of the run on 2026-11-12. A release of a
format v2 version of the bundle needs a new run of this page. Steps 2 to 7
do not pin the bundle, and they apply to each version.

> **How this is checked.** A person runs this page by hand. No CI workflow runs
> it. The commands and outputs below come from a run on the date in
> [Recorded run](#recorded-run), against the image and charts built from `main`
> of this repository. Output that varies between runs (UIDs, times, generated
> names and policy names, the controller image digest) is shown as that run
> observed it. The run installed the charts from this checkout because they are
> not published yet ([Helm charts](../charts.md)).

The page uses these items:

| | |
| --- | --- |
| Bundle | `ghcr.io/backend-bunny/bundles/konstapel-privileged-containers@sha256:1a2ca25a4856868170fc0059e0e1c8721c6543d9c28c5f07520ba8cdd91f88f8` ([first official release](../policy-bundles.md#first-official-release-konstapel-privileged-containers-010)) |
| Content digest | `sha256:791b6e4a006101c5dd676e3c005bd4452d14892554d7c7f336171eace33457c8` |
| Trust | [`bundles/official-sources.yaml`](../../bundles/official-sources.yaml): anonymous pulls, keyless signature by this repository's `bundle-release` workflow on `main` |
| Cluster | kind and Kyverno as pinned in [`scripts/runtime.env`](../../scripts/runtime.env), created by `scripts/environment.sh` (the acceptance environment) |
| Controller | the image built from the checkout (`task image:build`), loaded into the kind node and pinned by digest, one replica ([development values](../examples/charts/development.yaml)), download server off |
| Evidence storage | the pinned RustFS test service (`KONSTAPEL_S3_IMAGE`) on the kind network, as an `EvidenceDestination` with `developmentFixture: true` (plain HTTP, test-only) |

## Prerequisites

You need Docker, network access to `ghcr.io` and Docker Hub, and the Devbox
environment of the repository. Run every command from the repository root
inside `devbox shell` (or with direnv). Use one `bash` session, because later
steps use variables that earlier steps set. `$W` must not exist yet. It
collects the logs of the run, the verification output and the downloaded
package. Stop at the first command that fails.

```sh
source scripts/runtime.env
export KONSTAPEL_CLUSTER_NAME=konstapel-assessment-walkthrough
W=$PWD/out/walkthrough
mkdir "$W"
BUNDLE=konstapel-privileged-containers
REF=ghcr.io/backend-bunny/bundles/$BUNDLE
DIGEST=sha256:1a2ca25a4856868170fc0059e0e1c8721c6543d9c28c5f07520ba8cdd91f88f8
CONTENT=sha256:791b6e4a006101c5dd676e3c005bd4452d14892554d7c7f336171eace33457c8
```

## 1. Verify the release independently

Before you trust the digest in a cluster, check it as the
[release notes](../policy-bundles.md#verifying-a-release) describe. Use Cosign
against the exact keyless identity. Also use the production verifier under the
checked-in official rule. Both tools read anonymously.

```sh
ID=https://github.com/backend-bunny/Konstapel/.github/workflows/bundle-release.yml@refs/heads/main
ISS=https://token.actions.githubusercontent.com
cosign verify "$REF@$DIGEST" --certificate-identity "$ID" --certificate-oidc-issuer "$ISS" > "$W/cosign-verify.json"
ref="$REF@$DIGEST"
jq -e --arg digest "${ref#*@}" 'type == "array" and any(.[]; .critical.type == "https://sigstore.dev/cosign/sign/v1" and .critical.image."docker-manifest-digest" == $digest)' "$W/cosign-verify.json" > /dev/null
cosign verify-attestation "$REF@$DIGEST" --type slsaprovenance1 \
  --certificate-identity "$ID" --certificate-oidc-issuer "$ISS" > "$W/cosign-attestation.json"
go run ./cmd/bundlerelease verify-release -name "$BUNDLE" -digest "$DIGEST" | tee "$W/verify-release.txt"
```

Expected output follows. For each command, the stderr of Cosign ends with `The code-signing certificate was verified
using trusted certificate authority certificates`:

```text
name=konstapel-privileged-containers
version=0.1.0
repository=ghcr.io/backend-bunny/bundles/konstapel-privileged-containers
digest=sha256:1a2ca25a4856868170fc0059e0e1c8721c6543d9c28c5f07520ba8cdd91f88f8
signer=https://github.com/backend-bunny/Konstapel/.github/workflows/bundle-release.yml@refs/heads/main (issuer https://token.actions.githubusercontent.com)
signingTime=2026-11-12T15:23:03Z
trustRoot=embedded:sigstore-public-good
trustRevision=sha256:6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66
sourceRule=sha256:0812f19fc13d0ff42bba7420c2111c81ca9a87dbe11740be79c7e56f5184dcd8
sourceRepository=https://github.com/backend-bunny/Konstapel
sourceCommit=863f4853151bb342a46eefa57c31cb2d46e17cff
workflowCommit=863f4853151bb342a46eefa57c31cb2d46e17cff
builder=https://github.com/backend-bunny/Konstapel/.github/workflows/bundle-release.yml@refs/heads/main
content=sha256:791b6e4a006101c5dd676e3c005bd4452d14892554d7c7f336171eace33457c8
signature=sha256:0d2484523fc82bec88b3e5c3cf35b0aaa3d4a3b764134a8bb14559fcc776a2c5
attestation=sha256:5141de7e7f35faf2fe54c8fa0c5f43514a534fc18c2a07053d842aa054961190
status=complete
```

`digest` and `content` are the two identities that the assessment package must
carry at the end.

## 2. Create the disposable cluster

`scripts/environment.sh` creates the kind cluster from the pinned node image
and installs the pinned Kyverno chart (background scans every 15 seconds). It
refuses to reuse an existing cluster of the same name.

```sh
scripts/environment.sh create "$W/kubeconfig" "$W/environment" > "$W/environment.log" 2>&1
export KUBECONFIG=$W/kubeconfig
kubectl get --raw /apis/policies.kyverno.io/v1 | jq -r '.resources[].name' | grep -x validatingpolicies
```

```text
validatingpolicies
```

`scripts/environment.sh` also applies the upstream Kyverno test fixture. The
fixture grants the controllers of Kyverno access to `pods/ephemeralcontainers`.
On your own Kyverno installation, nothing applies the fixture. Audit is not
permission-free. Without the reports-controller grant, the binding in step 8
stays `EngineReady=False` `ReplacementPending`.

Apply the least-privilege example from
[Kyverno permissions for official bundles](kyverno-rbac.md). Check it with the
`kubectl auth can-i` commands in that document before step 8.

## 3. Build and load the controller image

Build the image from the checkout. Load it into the node. kind records a
digest only for its import alias. Tag the image by that manifest digest
under its real repository. The chart then runs the image by `repository@digest`
with `pullPolicy: Never`, as the live acceptance does.

```sh
task image:build > "$W/image-build.log" 2>&1
kind load image-archive out/image/image.tar --name "$KONSTAPEL_CLUSTER_NAME"
NODE=$KONSTAPEL_CLUSTER_NAME-control-plane
for _ in $(seq 30); do
  IMAGE_DIGEST=$(docker exec "$NODE" crictl inspecti -o json ghcr.io/backend-bunny/konstapel:build-amd64 2>/dev/null \
    | jq -r '.status.repoDigests[0] // empty' | sed 's/.*@//') && [ -n "$IMAGE_DIGEST" ] && break
  sleep 2
done
docker exec "$NODE" ctr -n k8s.io images tag ghcr.io/backend-bunny/konstapel:build-amd64 \
  "ghcr.io/backend-bunny/konstapel@$IMAGE_DIGEST" >/dev/null
echo "$IMAGE_DIGEST"
```

```text
sha256:a76245895fd5536e4e4d92a91420153b4b3ff111c7b9aaddad07da77915c9eec
```

Your digest differs. It identifies your local build. Later output that
names the controller image shows the same value.

## 4. Start the test evidence store

The system publishes assessment packages to S3. This step starts the pinned
S3-compatible test service on the kind network. Pods can reach it by container
name, and this shell can reach it on a loopback port. The step also creates the
bucket. Konstapel never creates buckets.

```sh
S3=konstapel-walkthrough-s3
S3_KEY=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
S3_SECRET=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
docker run -d --name "$S3" --network kind -p 127.0.0.1::9000 \
  -e RUSTFS_ACCESS_KEY="$S3_KEY" -e RUSTFS_SECRET_KEY="$S3_SECRET" "$KONSTAPEL_S3_IMAGE" /data >/dev/null
S3_LOCAL=http://$(docker port "$S3" 9000/tcp | head -1)
s3() { curl -fsS --aws-sigv4 aws:amz:us-east-1:s3 --user "$S3_KEY:$S3_SECRET" "$@"; }
# The service needs a few seconds to start; retry until the bucket exists.
until s3 -X PUT "$S3_LOCAL/konstapel-evidence" -o /dev/null 2>/dev/null; do sleep 2; done
```

## 5. Configure the registry source and trust

The sources ConfigMap holds the central registry and trust configuration
([Central source configuration](../policy-bundles.md#central-source-configuration)).
For official bundles, use the checked-in `bundles/official-sources.yaml`
unchanged. It allows anonymous pulls, so it references no credential Secret,
CA or key. The chart never creates this ConfigMap.

```sh
kubectl create namespace konstapel-system
kubectl -n konstapel-system create configmap konstapel-bundle-sources \
  --from-file=sources.yaml=bundles/official-sources.yaml
```

## 6. Install the charts with bundles enabled

`bundles.sourcesConfigMap` enables OCI bundle sources. This includes the
`--bundle-*` flags, the per-pod cache and the bundle Role
([OCI policy bundles](../charts.md#oci-policy-bundles)). This walkthrough reads
the package from the test bucket, so it disables the download server. See
[Downloads](s3-evidence.md#downloads) for the authorized download path.

```sh
helm install konstapel-crds charts/konstapel-crds --namespace konstapel-system --wait
kubectl wait --for=condition=Established crd --all --timeout=60s >/dev/null
helm install konstapel charts/konstapel --namespace konstapel-system --wait --timeout 5m \
  -f docs/examples/charts/development.yaml \
  --set download.enabled=false \
  --set bundles.sourcesConfigMap=konstapel-bundle-sources \
  --set image.digest="$IMAGE_DIGEST" --set image.pullPolicy=Never > "$W/helm-install.log"
kubectl -n konstapel-system get deploy konstapel-controller \
  -o jsonpath='{.spec.template.spec.containers[0].image}{"\n"}{.spec.template.spec.containers[0].args}{"\n"}'
```

```text
ghcr.io/backend-bunny/konstapel@sha256:a76245895fd5536e4e4d92a91420153b4b3ff111c7b9aaddad07da77915c9eec
["controller","--leader-elect=true","--health-probe-bind-address=:8081","--metrics-bind-address=0","--evidence-staging-dir=/var/lib/konstapel/staging","--shutdown-timeout=45s","--bundle-sources-configmap=konstapel-bundle-sources","--bundle-cache-dir=/var/lib/konstapel/bundles","--bundle-cache-capacity=1Gi","--bundle-refresh-interval=30s"]
```

## 7. Create the evidence destination

```sh
kubectl -n konstapel-system create secret generic walkthrough-s3 \
  --from-literal=accessKeyID="$S3_KEY" --from-literal=secretAccessKey="$S3_SECRET"
kubectl apply -f - <<EOF
apiVersion: compliance.erenius.io/v1alpha1
kind: EvidenceDestination
metadata: {name: walkthrough}
spec:
  s3:
    endpoint: http://$S3:9000
    bucket: konstapel-evidence
    region: us-east-1
    prefix: walkthrough
    addressing: path
    developmentFixture: true
    credentialSecret: {name: walkthrough-s3}
EOF
kubectl wait evidencedestination/walkthrough --for=condition=Ready --timeout=3m
DEST_UID=$(kubectl get evidencedestination walkthrough -o jsonpath='{.metadata.uid}')
```

## 8. Pin the bundle and bind it in Audit mode

> **Note.** The profile below has no `spec.baseline`, because the recorded
> run used a controller before 0.7.0. On controller 0.7.0 and later, the API
> server rejects this profile. A profile of the released 0.1.0 with
> `spec.baseline` gives `InvalidConfiguration`.

The profile pins the bundle by name and manifest digest. It selects the one
policy of the bundle. The binding applies the profile, in `Audit`, to namespaces
that have the label `walkthrough.konstapel.dev/audit: "true"`. The binding also
publishes its scheduled assessments to the destination above.

```sh
kubectl apply -f - <<EOF
apiVersion: compliance.erenius.io/v1alpha1
kind: ComplianceProfile
metadata: {name: official-privileged}
spec:
  bundle:
    name: $BUNDLE
    digest: $DIGEST
  policies:
    - name: disallow-privileged-containers
---
apiVersion: compliance.erenius.io/v1alpha1
kind: ComplianceBinding
metadata: {name: official-privileged-audit}
spec:
  profileRef: {name: official-privileged}
  namespaceSelector:
    matchLabels: {walkthrough.konstapel.dev/audit: "true"}
  mode: Audit
EOF
kubectl wait complianceprofile/official-privileged --for=condition=Resolved --timeout=5m
kubectl wait compliancebinding/official-privileged-audit --for=condition=EngineReady --timeout=5m
kubectl get compliancebinding official-privileged-audit \
  -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}{"\n"}{end}'
kubectl get validatingpolicies -l compliance.erenius.io/binding-uid="$(kubectl get compliancebinding official-privileged-audit -o jsonpath='{.metadata.uid}')" \
  -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}  bundle={.metadata.annotations.compliance\.erenius\.io/bundle}{"\n"}  digest={.metadata.annotations.compliance\.erenius\.io/bundle-digest}{"\n"}  actions={.spec.validationActions}{"\n"}{end}'
```

```text
complianceprofile.compliance.erenius.io/official-privileged created
compliancebinding.compliance.erenius.io/official-privileged-audit created
complianceprofile.compliance.erenius.io/official-privileged condition met
compliancebinding.compliance.erenius.io/official-privileged-audit condition met
Resolved=True Resolved
EngineReady=True Ready
konstapel-disallow-privileged-containers-377207027577b0fd
  bundle=konstapel-privileged-containers
  digest=sha256:1a2ca25a4856868170fc0059e0e1c8721c6543d9c28c5f07520ba8cdd91f88f8
  actions=["Audit"]
```

The profile resolved only after the controller completed three actions. The
controller fetched the digest from `ghcr.io`. It verified the keyless signature
and provenance under the official rule. It verified that the content is valid. The engine
policy names the bundle and digest that the controller rendered it from.

## 9. Submit a violating workload

Create a namespace that the binding selects, and a privileged Pod in it.
`Audit` admits the Pod. It records the violation and does not block it.

```sh
kubectl create namespace walkthrough-team
kubectl label namespace walkthrough-team walkthrough.konstapel.dev/audit=true
kubectl -n walkthrough-team run privileged --image="$KONSTAPEL_WORKLOAD_IMAGE" --restart=Never \
  --overrides='{"apiVersion":"v1","spec":{"containers":[{"name":"privileged","image":"'"$KONSTAPEL_WORKLOAD_IMAGE"'","command":["sleep","3600"],"securityContext":{"privileged":true}}]}}'
kubectl -n walkthrough-team wait pod/privileged --for=condition=Ready --timeout=3m
```

```text
namespace/walkthrough-team created
namespace/walkthrough-team labeled
pod/privileged created
pod/privileged condition met
```

## 10. Run the assessment

When you enable the assessment of the binding, the system schedules its first
run immediately. The run freezes the scope of the binding and the verified
bundle. It collects the reports of Kyverno until the evidence is complete (or
`collectionTimeout`). It exports OSCAL from the frozen bundle and publishes the
package.

```sh
kubectl patch compliancebinding official-privileged-audit --type merge -p \
  '{"spec":{"assessment":{"interval":"24h","collectionTimeout":"3m","destinationRef":{"name":"walkthrough","uid":"'"$DEST_UID"'"}}}}'
until RUN=$(kubectl get compliancebinding official-privileged-audit -o jsonpath='{.status.assessment.latestRun.name}') && [ -n "$RUN" ]; do sleep 3; done
kubectl wait assessmentrun/"$RUN" --for=jsonpath='{.status.publication.phase}'=Committed --timeout=10m
kubectl get assessmentrun "$RUN"
kubectl get assessmentrun "$RUN" -o jsonpath='{.status.summary}' | jq .
kubectl -n konstapel-system get pods -l app.kubernetes.io/component=controller \
  -o jsonpath='{range .items[*]}{.metadata.name} restarts={.status.containerStatuses[0].restartCount}{"\n"}{end}'
```

```text
compliancebinding.compliance.erenius.io/official-privileged-audit patched
assessmentrun.compliance.erenius.io/official-privileged-audit-s-396360a16ba7882c condition met
NAME                                           BINDING                     SCOPE     PHASE       EVIDENCE   PUBLICATION
official-privileged-audit-s-396360a16ba7882c   official-privileged-audit   Binding   Completed   Complete   Committed
{
  "evidence": {
    "attributable": 1,
    "completeness": "Complete",
    "expected": 1,
    "missing": 0,
    "rejected": 0,
    "unresolved": 0
  },
  "export": "Assessment",
  "outcomes": {
    "acceptedRisk": 0,
    "error": 0,
    "fail": 1,
    "notApplicable": 0,
    "pass": 0,
    "skip": 0,
    "unknown": 0
  }
}
konstapel-controller-797957476b-sdxqz restarts=0
```

**If the run is `Incomplete`.** Expect `Complete` with one attributable
`fail`. A controller restart or leader change during collection makes earlier
observations non-continuous. `scopeChanges` in the `capture.json` of the
package records a `WatchDiscontinuity`. The report of the Pod was evaluated
before that point. It is then `rejected` with the reason
`not after the observed-state boundary` in `evaluation.json`.

In the run where we saw this, Kyverno had not re-stamped the report of the
unchanged Pod by the end of collection. Fresh evidence therefore needs a fresh
evaluation. Check the restart count of the controller above. To repeat the
step, do these actions:

1. Recreate the Pod (step 9, after `kubectl -n walkthrough-team delete pod privileged`).
2. Wait for its report (`kubectl -n walkthrough-team get policyreports`).
3. Request a run: `kubectl create -f - <<<'{"apiVersion":"compliance.erenius.io/v1alpha1","kind":"AssessmentRun","metadata":{"generateName":"official-privileged-audit-manual-"},"spec":{"bindingRef":{"name":"official-privileged-audit"},"scope":"Binding"}}'`.

We saw this once, on a host that also ran the full `task check` suite at that
time. We did not retain the logs of the controller.

## 11. Read the finding and the bundle identity

Fetch the committed archive. Check it against the receipt of the run. Read the
descriptor and the OSCAL assessment results.

```sh
KEY=$(kubectl get assessmentrun "$RUN" -o jsonpath='{.status.publication.commit.archiveKey}')
s3 "$S3_LOCAL/konstapel-evidence/$KEY" -o "$W/package.tar.gz"
echo "$(kubectl get assessmentrun "$RUN" -o jsonpath='{.status.publication.packageSha256}')  $W/package.tar.gz" | sha256sum -c
mkdir "$W/package" && tar -xzf "$W/package.tar.gz" -C "$W/package"
jq '.revisions.content' "$W/package/descriptor.json"
jq -e --arg d "$DIGEST" --arg c "$CONTENT" --arg b "$BUNDLE" \
  '.revisions.content | (.applied | length) == 1 and (.applied[0] | .bundle == $b and .manifestDigest == $d and .contentDigest == $c and .frozen)
   and .desired.manifestDigest == $d and (.differences // [] | length) == 0' "$W/package/descriptor.json"
echo "sha256:$(sha256sum < "$W/package/bundles/${DIGEST#sha256:}/bundle/manifest.json" | cut -d' ' -f1)"
```

The run assessed the policy that the system applied from the bundle that the
profile selects. Therefore `applied` holds that one bundle. The package keeps
it under `bundles/<hex digest>/`. `desired` names the same bundle. There are no
`differences`. (The output below was recorded before `revisions.content` gained
`applied`, `desired` and `differences`. It is shown in the current shape with
the recorded values.)

```text
/…/out/walkthrough/package.tar.gz: OK
{
  "applied": [
    {
      "bundle": "konstapel-privileged-containers",
      "manifestDigest": "sha256:1a2ca25a4856868170fc0059e0e1c8721c6543d9c28c5f07520ba8cdd91f88f8",
      "frozen": true,
      "path": "bundles/1a2ca25a4856868170fc0059e0e1c8721c6543d9c28c5f07520ba8cdd91f88f8",
      "version": "0.1.0",
      "contentDigest": "sha256:791b6e4a006101c5dd676e3c005bd4452d14892554d7c7f336171eace33457c8",
      "archiveDigest": "sha256:82a3f787a42544e3f84f38b008d84880db59881b5721302653872741ee2e1da5",
      "sourceRevision": "863f4853151bb342a46eefa57c31cb2d46e17cff",
      "sourceRule": "sha256:0812f19fc13d0ff42bba7420c2111c81ca9a87dbe11740be79c7e56f5184dcd8",
      "trustRevision": "sha256:6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66",
      "verifiedAt": "2026-11-12T19:08:25.382557553Z"
    }
  ],
  "desired": {
    "bundle": "konstapel-privileged-containers",
    "manifestDigest": "sha256:1a2ca25a4856868170fc0059e0e1c8721c6543d9c28c5f07520ba8cdd91f88f8",
    "frozen": false
  }
}
true
sha256:1a2ca25a4856868170fc0059e0e1c8721c6543d9c28c5f07520ba8cdd91f88f8
```

```sh
jq '.["assessment-results"] | {
  bundle: ([.metadata.props[] | select(.name | startswith("bundle-")) | {(.name): .value}] | add),
  finding: .results[0].findings[0].target,
  observation: (.results[0].observations[0].props | map({(.name): .value}) | add)}' "$W/package/assessment-results.json"
# Each evaluated observation's outcome and its resource's UID (the key's fourth field)
jq -r '.observations[] | "\(.outcome) \(.key | split("\u0000")[3])"' "$W/package/evaluation.json"
kubectl -n walkthrough-team get pod privileged -o jsonpath='{.metadata.uid}{"\n"}'
```

```text
{
  "bundle": {
    "bundle-name": "konstapel-privileged-containers",
    "bundle-version": "0.1.0",
    "bundle-digest": "sha256:1a2ca25a4856868170fc0059e0e1c8721c6543d9c28c5f07520ba8cdd91f88f8",
    "bundle-content-digest": "sha256:791b6e4a006101c5dd676e3c005bd4452d14892554d7c7f336171eace33457c8"
  },
  "finding": {
    "status": {
      "state": "not-satisfied"
    },
    "target-id": "ac-6_smt",
    "type": "statement-id"
  },
  "observation": {
    "assessment-rule-id": "disallow-privileged-containers",
    "assessment-check-id": "disallow-privileged-containers"
  }
}
fail a0a53315-dd92-4fea-a920-8b782caf74ae
a0a53315-dd92-4fea-a920-8b782caf74ae
```

The package names the bundle by the same manifest digest and content digest
that `verify-release` reported in step 1. The finding is for the privileged Pod
that the cluster admitted in step 9. The run evaluated it against that frozen
bundle.

## 12. Tear down

```sh
scripts/environment.sh delete "$W/kubeconfig" "$W/environment"
docker rm -f "$S3"
```

`$W` keeps the logs, verification output and the downloaded package.

## Recorded run

2026-11-12, on Linux with Docker, from `main` at `566c831` plus this page.
The project extracted every command block on this page from the Markdown. It ran
the blocks in order, unmodified, in one `bash -euo pipefail` session from a
fresh `$W` (Kyverno chart 3.9.2, kind node `v1.37.0`, Cosign 3.1.3, Helm
4.3.1). The outputs above are from that run.

The run also ran the manual `AssessmentRun` from the troubleshooting note. That
run completed with `Complete` evidence. An earlier run, on a host that also ran
`task check`, ended `Incomplete` for the reason that step 10 describes.

This page does not cover these items:

- `Deny` mode
- a private or mirrored organization source (see
  [Private registry setup](../policy-bundles.md#private-registry-setup))
- credential or trust rotation
- digest upgrades or rollbacks

`TestLiveHelmBundles` covers mirrors, credential rotation, trust revocation
and rollback against a test registry
([Helm installation and live acceptance](../policy-bundles.md#helm-installation-and-live-acceptance)).
Live tests do not yet exercise `Deny` with an OCI bundle and digest upgrades.
