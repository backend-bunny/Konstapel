# Reference provider chart: the example reporting provider

[`examples/external-provider/reporting/chart`](../../examples/external-provider/reporting/chart)
installs the synthetic `example-reporting` provider of the
[quickstart](external-provider-quickstart.md) as a platform operator would
install an external provider. The chart has two deployments under separate
identities, mutual TLS from Secrets that you rotate, and an image pinned by
digest (`add-external-assessment-providers` 5.1).

**Scope.** It is a test/demo artifact and an authoring recipe. It is not a
supported provider. Its source is the labels of the workloads of the inventory
(Deployments by default) and the Namespaces in the cluster that it runs in. Its
one check is `reporting.example.test/v1/RequiredLabel`.

No default Konstapel installation refers to it. These items carry no reference
to it:

- the runtime and CRD charts and their values examples
- the bundles
- the compiled-in provider registry
- the controller binaries and the controller image

Installing it registers nothing. Content and assessment runs cannot use any
external provider yet ([charts](../charts.md#external-assessment-providers)).

The inventory and attribution format is protocol revision 2
([inventory](external-provider-protocol.md#inventory)). Run wiring and
bundle check content are `add-external-assessment-providers` group 3.

[Release proofs](#release-proofs) explain how a publisher signs a provider
release, with SBOMs and provenance. [Verify and install](#verify-and-install)
explains how operators verify the release before they install it. The project
signs the reference image and chart only in disposable local registries.
[Upgrade, drain and uninstall](#upgrade-drain-and-uninstall) explains how to
upgrade, drain and uninstall the chart. It also explains what a rollback can
and cannot undo.

## Layout

| Object | Name (release `ref`) | What it is |
| --- | --- | --- |
| ServiceAccount | `ref-example-reporting-worker` | The identity of the source worker. Its token is mounted. |
| ClusterRole and ClusterRoleBinding | `ref-example-reporting-worker-<namespace>-source` | `get`, `list` and `watch` on each `worker.workloadResources` entry (default `apps` `deployments`) and `get` on `namespaces`, bound to the worker only. The only permissions of the chart. |
| Deployment and Service | `ref-example-reporting-worker` | `reporting-provider -role worker -source kubernetes`: Collect only, the source endpoint that you register (`spec.endpoint`). One replica, because staged results live in its memory. |
| ServiceAccount | `ref-example-reporting-evaluator` | The identity of the evaluator: `automountServiceAccountToken: false`, bound to no role. |
| Deployment and Service | `ref-example-reporting-evaluator` | `reporting-provider -role evaluator`: Evaluate only, the evaluator endpoint that you register (`spec.evaluatorEndpoint`). |
| NetworkPolicy | `ref-example-reporting-evaluator` | Ingress to the protocol port from `evaluator.hostNamespaces` (default `konstapel-system`) only, not from the worker. No egress at all. |
| NetworkPolicy | `ref-example-reporting-worker` | Ingress to the protocol port from `worker.hostNamespaces` (default `konstapel-system`). |

The chart renders no `AssessmentProvider`, no TLS Secret, no hook and no
Job. Both deployments run the same image as UID 65532 with a read-only root
filesystem, no privilege escalation, all capabilities dropped and the
`RuntimeDefault` seccomp profile. Probes are plain HTTP `/healthz` and
`/readyz` on `ports.health` (8081), never on the protocol port (8443). The
protocol port admits only authenticated calls with a deadline. Neither Service
exposes the probe port.

## Source worker and evaluator

The worker is the only process with source access. For each Collect, it reads
each inventory subject from the Kubernetes API. It uses its own ServiceAccount
token and the API server CA. It re-reads the token for each request, so the
token rotation of the kubelet applies. It reads a workload subject (for example
a Deployment that a check definition declares in `spec.resources`) from its
scope namespace. It reads a namespace subject as a Namespace.

A matching object (name, namespace and UID) is one evidence item. The evidence
item carries the labels of the object. The worker attributes it to the subject
and its checks. These cases are limitations and never evidence:

- an object that does not exist or has another UID
- a workload outside the namespaces of the scope
- a workload resource that the worker is not granted (`worker.workloadResources`,
  which refuses Secrets)

Any other failure fails the collection and stages nothing. Set
`worker.workloadResources` to every resource that the check definitions you
bind declare.

The worker never evaluates, and it forwards nothing. It serves only
`CAPABILITY_COLLECT` (with ReadResult and Acknowledge). It has no client
identity for the evaluator.

The evaluator evaluates `RequiredLabel` checks over the captured payload only.
A check requires the label that its definition names. This label is the `label`
member of the definition (the literal definition of the quickstart), otherwise
its `metadata.name`. The check definition of a bundle carries no other data, and
registered checks accept no parameters.

A definition that declares `spec.resources` expects workload evidence only. The
subject of each workload observation is the inventory UID that the worker
attributes its evidence to. This is the key that the host uses to assess
observations. A definition without `spec.resources` expects every scope
namespace, by name, as the quickstart does.

The evaluator is a separate endpoint with its own authenticated identity
(design Decision 11). The host calls it directly at the
`spec.evaluatorEndpoint` of the registration, never through the worker.
Therefore the isolation of the evaluator does not depend on trust in the worker
to forward evaluation.

The evaluator serves only `CAPABILITY_EVALUATE` and holds
no source handler. It has no Kubernetes API token and no RBAC, and its
NetworkPolicy denies all egress. Therefore the separation does not rest on an
RPC method. The process that evaluates cannot reach a source.

The evaluator authorizes exactly `evaluator.authorizedHosts` (required, the
identity of the controller). It admits only `evaluator.hostNamespaces` (default
`konstapel-system`). It describes the same provider, versions and release as the
worker. Replay after the worker is gone uses the same endpoint. An
`Evaluate`-only registration names only `spec.evaluatorEndpoint`.

NetworkPolicy needs a CNI that enforces it. The live acceptance proves the
policy on the default CNI of kind. The chart does not restrict the egress of the
worker (API server and DNS), because the address of the API server is
cluster-specific.

## Install

1. **Image.** Build it from this checkout with
   `devbox run -- scripts/examples/reference-provider-image.sh /absolute/fresh/dir`.
   The script builds it like the controller image ([images](../images.md)).
   The script does these actions:
   - It exports the working tree.
   - It verifies and vendors the Go modules of the example module.
   - It compiles in the sandbox of melange without module network access.
   - It tests the package.
   - It assembles a non-root apko image. The image holds the one static binary,
     with no shell, package manager or Wolfi runtime package.

   It writes `image.tar` (tag `localhost/konstapel-example-reporting:build-amd64`)
   and its SBOMs.

   Load it into the nodes of your cluster or a registry that you control, and
   take its manifest digest. The project does not publish the reference image.
   If someone else published the provider, verify it first. Follow
   [Verify and install](#verify-and-install) instead of steps 1 and 3.
2. **Certificates.** Create two `kubernetes.io/tls` Secrets in the release
   namespace, each with `tls.crt`, `tls.key` and `ca.crt`. Each leaf has one
   exact DNS SAN ([transport and identity](external-provider-protocol.md#transport-and-identity)):

   | Value (default name) | Certificate | Its `ca.crt` verifies |
   | --- | --- | --- |
   | `tls.workerSecretName` (`<fullname>-worker-tls`) | worker serving (server auth), SAN = the `spec.endpoint.serverName` that you register, for example `ref-example-reporting-worker.<namespace>.svc` | the host's client certificate |
   | `tls.evaluatorSecretName` (`<fullname>-evaluator-tls`) | evaluator serving (server auth), SAN = `evaluator.serverName` (default `<fullname>-evaluator.<namespace>.svc`), the `spec.evaluatorEndpoint.serverName` that you register | the host's client certificate |

   For example, with cert-manager and a platform issuer:

   ```yaml
   apiVersion: cert-manager.io/v1
   kind: Certificate
   metadata: {name: ref-example-reporting-evaluator, namespace: providers}
   spec:
     secretName: ref-example-reporting-evaluator-tls
     dnsNames: [ref-example-reporting-evaluator.providers.svc]
     usages: [server auth, digital signature]
     issuerRef: {name: platform-ca, kind: ClusterIssuer}
   ```

   cert-manager writes `ca.crt` for CA issuers. The chart mounts each Secret
   read-only as a whole volume (never `subPath`). Each process re-reads its
   files every 10 seconds. Therefore a process uses a renewed certificate or a
   rotated trust without a restart, after the kubelet updates the volume. The
   process closes connections that the new trust no longer authorizes.
3. **Install** the chart into its own namespace:

   ```sh
   helm install ref examples/external-provider/reporting/chart --namespace providers \
     --set image.repository=<repository> --set image.digest=sha256:<digest> \
     --set 'worker.authorizedHosts[0]=konstapel-controller.konstapel-system.svc' \
     --set 'evaluator.authorizedHosts[0]=konstapel-controller.konstapel-system.svc'
   ```

   `image.digest`, `worker.authorizedHosts` and `evaluator.authorizedHosts`
   are required. The schema and the chart reject these values:
   - tags
   - other digest algorithms
   - wildcard names
   - unknown values
   - an evaluator without host namespaces
   - an evaluator `serverName` that equals the `serverName` of the worker

   Both deployments report `image.digest` as their implementation.
4. **Register** an `AssessmentProvider` that names the two endpoints
   separately. A Konstapel administrator does this, with the non-aggregated
   `konstapel-assessment-provider-admin` role
   ([registration, selection and status](external-provider-protocol.md#registration-selection-and-status)):

   ```yaml
   apiVersion: compliance.erenius.io/v1alpha1
   kind: AssessmentProvider
   metadata: {name: example-reporting}
   spec:
     provider: {name: example-reporting, releaseDigest: "sha256:<image.digest>"}
     endpoint:            # the worker: Collect
       service: {namespace: providers, name: ref-example-reporting-worker, port: 8443}
       serverName: ref-example-reporting-worker.providers.svc
       serverTrust: {name: example-reporting-ca}
     evaluatorEndpoint:   # the evaluator: Evaluate
       service: {namespace: providers, name: ref-example-reporting-evaluator, port: 8443}
       serverName: ref-example-reporting-evaluator.providers.svc
       serverTrust: {name: example-reporting-ca}
     compatibility: {protocol: konstapel.provider.v1, contractVersion: 1, evaluatorVersion: 1, payloadVersion: 1}
     capabilities: [Collect, Evaluate]
   ```

   Each `serverTrust` ConfigMap in the controller namespace holds the CA of
   the serving certificate of that endpoint.
   The registration is a claim that the system checks against what the endpoint
   reports. The installation boundary is the step where you verify and install
   the digest-pinned image. It is not proof from the endpoint.

## Upgrade, drain and uninstall

Every run freezes, at its start, the one registration that it selected. This
includes the name, UID, configuration revision and release digest of the
registration, with the endpoints of that revision
([frozen registration identity](external-provider-protocol.md#frozen-registration-identity)).
The capture and the package record the same identity. Nothing below moves
frozen work to another registration or release.

**Upgrade to another image.** `releaseDigest` is immutable, so a new
image is a new release and needs a new registration. Install the new
release as a second chart release (another release name gives it its own
Services and server names). Then:

1. Create its `AssessmentProvider` with `newRequests: Disabled`.
2. Wait until it reports `Available=True` and `Compatible=True` for its
   generation. While it is Disabled, `Ready` stays `False`
   (`NewRequestsDisabled`).
3. Set the old registration to `newRequests: Disabled`, then the new one to
   `Enabled`.

Runs that started before step 3 keep their frozen registration. They
collect from the old worker. The old evaluator evaluates them. They
acknowledge the result of the old worker, and they record the old release.

Runs
that start after step 3 use only the new release. If both registrations are
Enabled at once, new runs fail `ProviderUnavailable` (`AmbiguousProvider`)
and contact neither release. The system picks no registration by order, age or
health.

Do not `helm upgrade` the old release to another image in place. Its
endpoints would report an implementation that its registration does not
name. Frozen runs that have not collected yet would then close incomplete
(`incompatible`) and publish a Diagnostic. The registration would
become `Compatible=False`. The same applies if someone deletes a registration
and creates it again under the same name (another UID). Frozen work never
adopts the new registration (`registration`).

**Drain.** `newRequests: Disabled` stops new runs (`ProviderDisabled`, and
nothing is dispatched). Runs that already started continue, within the
collection timeout of their binding. Each one collects and resumes an
interrupted result transfer. The evaluator evaluates it. The run then publishes
and acknowledges its result once.

Before you uninstall a chart, disable its
registration. Wait until no `AssessmentRun` that started on it is still
`Collecting` or `Publishing`. A result that nobody acknowledges is released when
its handoff window (`expires_at`) ends.

**Uninstall.** Run `helm uninstall` after the drain. Then delete the
registration. Konstapel never recreates a provider. If the chart is lost
while a run that started on it is still in flight, the run never passes:

| When the chart is lost | The run |
| --- | --- |
| before or during collection | closes incomplete (`unavailable`, `deadline`, or `registration` if the registration was deleted). It publishes a Diagnostic (`CollectionIncomplete`) with every expected observation missing. |
| after capture, before evaluation | fails `EvaluationUnavailable`. Nothing is published or acknowledged, and the result of the provider expires. If someone deletes or replaces the registration at this point, the effect is the same (`registration`). The system sends no Evaluate. |
| after publication, before acknowledgement | the package stays published. The result is not acknowledged and expires. The cause is that the endpoint is gone, or that someone deleted or replaced the registration. |

Retained packages survive the uninstall, because they need no provider.
Their validation succeeds, and replay returns their stored evaluation
(`Unavailable`: not recomputed). Only an evaluator that the operator installs
can recompute a package.

That evaluator must serve the same contract and evaluator version, read the
payload version of the capture, and report the release of its registration. It
may belong to another release, such as the upgrade. Any other evaluator fails
explicitly, without fetching or running code from the package:

- an evaluator that is gone (`replay unavailable: evaluation unavailable`)
- another evaluator version (refused before any call)
- a release that stopped reading the payload version
  (`UNSUPPORTED_PAYLOAD_VERSION`, refused before Evaluate is sent)
- a registration without Evaluate
- an endpoint that reports another release (`ReleaseMismatch`)

To keep the ability to recompute retained packages, keep a compatible
evaluator installed, for example as an Evaluate-only registration
([separate evaluator endpoint](external-provider-protocol.md#registration-selection-and-status)).

### Rollback limits

- **Provider release.** To roll back, use the upgrade recipe in reverse:
  re-enable the old registration and disable the new one. This works only
  while the chart of the old release is still installed at its digest. Runs
  frozen to the new release stay on it. If you uninstall the new chart before
  they drain, they end as the uninstall table describes.

  If you reinstall the old image under the old registration, the system accepts
  it because the digest matches. If you reinstall it under a new registration,
  that is a new identity. Earlier captures still name the old one. A
  `helm rollback` of a chart to another image in place is the same as the
  in-place upgrade above. It ends frozen work as incompatible.
- **Evaluator compatibility.** Two rollbacks remove recomputation
  for retained packages. The first is a rollback to a release with another
  evaluator version. The second is a rollback to a release that no longer reads
  a payload version that those packages use. Their
  stored evaluations still replay. Keep a compatible evaluator for as long
  as you must be able to recompute retained packages.
- **Controller.** Registered runs (`add-external-assessment-providers`
  3.1–3.3) are not in 0.4.0. Before you roll the controller back to 0.4.0
  or earlier, drain every registered run. Disable the registrations and
  wait for their runs to end. Runs in flight during a rollback are not
  supported. An earlier controller does not read the staging of a registered
  run and does not resume its transfer.

  The built-in capture readers of 0.4.0 refuse a capture that carries a
  registration ([captures](../assessment-providers.md#captures)). Therefore they
  do not validate or replay packages with a registered capture. They never
  reinterpret them as built-in captures. Roll forward to read them again.
  If you run without `--external-provider-client-cert-dir`, the extension is off
  but the readers stay. In-flight runs fail `ProviderUnavailable` (if
  not yet collected) or `EvaluationUnavailable` (if collected), and
  retained packages still replay.

## Release proofs

A provider release is two OCI subjects, each named by its manifest digest:
the image and the chart. The publisher signs and attests both by digest,
never by tag. The publisher uses the tools and formats of the release of
Konstapel itself ([images](../images.md#published-evidence), [releases](../releases.md#chart-publication)):

| Subject | Proofs (Cosign v3 Sigstore bundles, attached as OCI referrers) |
| --- | --- |
| image | a `cosign sign` signature. Two SBOMs as `cosign attest --type spdxjson`: the SPDX SBOM of apko (`sbom-x86_64.spdx.json`) and the image scan of Syft (`sbom-complete.spdx.json`, which lists the Go modules of the binary). SLSA provenance v1 |
| chart | a `cosign sign` signature and SLSA provenance v1. Its default `image.repository` and `image.digest` are the signed image. The publisher sets them at packaging, as the release of Konstapel pins the image of its runtime chart |

`scripts/examples/reference-provider-image.sh` writes both SBOMs. A real
publisher signs keylessly from its release workflow, as the publishing workflow
of Konstapel does. It runs `cosign sign --yes "$IMAGE"` and
`cosign attest --yes --type spdxjson --predicate <sbom> "$IMAGE"` with the
GitHub OIDC identity of the workflow. Then it attests provenance for the digest
(Konstapel uses `actions/attest-build-provenance` with `push-to-registry`).

The publisher packages the chart with `image.digest` set to the published image
digest. It pushes the chart with `helm push`, and it signs and attests the chart
digest the same way. It documents three things for operators:

- the exact signing identity and OIDC issuer
- the provenance builder ID
- the chart digest of each release

A signature establishes who published a digest. It does not establish that the
provider is correct or safe. Konstapel does not check these proofs, because it
is not Helm, a container runtime or a plugin downloader. The installation
boundary is the step where you verify the proofs before you install. The
`releaseDigest` of an `AssessmentProvider` is a claim that the system compares
with what the endpoint reports. It is not attestation.

### Reference provenance v1

The provenance that the [signing fixture](#signing-fixture) attests is SLSA
provenance v1 (`https://slsa.dev/provenance/v1`, `cosign attest --type
slsaprovenance1`) with this build type
(`https://github.com/backend-bunny/Konstapel/blob/main/docs/integration/external-provider-chart.md#reference-provenance-v1`):

- `buildDefinition.externalParameters`: `artifact` (`image` or `chart`) and
  `source` (repository and commit). For the image, it also has `recipe` (the
  melange/apko directory). For the chart, it also has `chart` (path, name,
  version) and `image` (the repository and digest that the chart pins).
- `buildDefinition.resolvedDependencies`: the source commit (`gitCommit`),
  and the SHA-256 of `melange.yaml` and `apko.yaml` at that commit. For the
  chart, it has the digest of the pinned image.
- `runDetails.builder.id`: the builder, which the verification compares.
  `metadata.invocationId` is the run. `byproducts` are the SHA-256 of the
  two SBOMs and the build-environment log, or of the chart archive.

The builder of the fixture is the test name
`https://ci.example.test/konstapel/reference-provider-signing`. Provenance
that the attestation action of GitHub generates has its own GitHub build type
and fields. Only the builder comparison below applies to both.

## Verify and install

Run this in Bash (`set -euo pipefail`) in a fresh directory with the pinned
Cosign, Helm and jq. Stop at the first failure. Set the documented trust of the
publisher, its builder ID and the chart digest of the release. For a
keyless publisher that releases from GitHub Actions:

```sh
TRUST=(--certificate-identity https://github.com/<owner>/<repository>/.github/workflows/<release>.yml@refs/heads/main
  --certificate-oidc-issuer https://token.actions.githubusercontent.com)
PULL=()
BUILDER=<the provenance builder ID the publisher documents>
CHART=<registry>/<path>/example-reporting-provider@sha256:<chart digest>
```

Use the exact identity, not a pattern that admits other workflows. Then
verify the chart, find the image that it runs, and verify that image:

```sh
cosign verify "${TRUST[@]}" "$CHART" > chart-signature.json
jq -e --arg digest "${CHART#*@}" 'type == "array" and any(.[]; .critical.type == "https://sigstore.dev/cosign/sign/v1" and .critical.image."docker-manifest-digest" == $digest)' chart-signature.json
cosign verify-attestation "${TRUST[@]}" --type slsaprovenance1 "$CHART" > chart-provenance.jsonl
jq -se --arg builder "$BUILDER" 'any(.[].payload | @base64d | fromjson; .predicate.runDetails.builder.id == $builder)' chart-provenance.jsonl
mkdir chart
helm pull "oci://$CHART" "${PULL[@]}" --destination chart
IMAGE=$(helm template ref chart/*.tgz --set 'worker.authorizedHosts[0]=probe.example.test' --set 'evaluator.authorizedHosts[0]=probe.example.test' | sed -n 's/^ *image: //p' | sort -u)
[[ $IMAGE =~ ^[^@[:space:]]+@sha256:[0-9a-f]{64}$ ]]
cosign verify "${TRUST[@]}" "$IMAGE" > image-signature.json
jq -e --arg digest "${IMAGE#*@}" 'type == "array" and any(.[]; .critical.type == "https://sigstore.dev/cosign/sign/v1" and .critical.image."docker-manifest-digest" == $digest)' image-signature.json
cosign verify-attestation "${TRUST[@]}" --type spdxjson "$IMAGE" > image-sbom.jsonl
cosign verify-attestation "${TRUST[@]}" --type slsaprovenance1 "$IMAGE" > image-provenance.jsonl
jq -se --arg builder "$BUILDER" 'any(.[].payload | @base64d | fromjson; .predicate.runDetails.builder.id == $builder)' image-provenance.jsonl
```

What each step establishes:

- `cosign verify` accepts only proofs signed under `TRUST` whose signed
  statement names exactly that digest, so proofs copied from another digest
  fail. Cosign up to 3.1.3 also counted the attestations of the publisher as
  signatures (the pinned 3.1.6 does not). `jq` still requires the `cosign sign` signature itself.
  This is a verified
  payload of type `https://sigstore.dev/cosign/sign/v1` whose subject is
  exactly the verified digest (the [check](../images.md#verify) of the
  controller image uses the same filter).
- `cosign verify-attestation` requires an SBOM and a provenance attestation
  under the same trust, again for exactly that digest. `jq` requires the
  documented builder.
- The procedure pulls the chart by its verified digest. `helm template` reports
  the one image that both deployments run. It must be a digest reference, and
  the next step verifies that digest. A signed chart that pins an unsigned or
  foreign image fails there.

If the publisher attests provenance with GitHub artifact attestations, as
the controller of Konstapel does, also run `gh attestation verify "oci://$IMAGE"
--repo <owner>/<repository>`. This is the documented check of the controller
([images](../images.md#verify)). The project did not run this procedure against
GitHub-generated provenance.

Install the verified archive with the verified image, and register that
digest:

```sh
helm install ref chart/*.tgz --namespace providers \
  --set image.repository="${IMAGE%@*}" --set image.digest="${IMAGE#*@}" \
  --set 'worker.authorizedHosts[0]=konstapel-controller.konstapel-system.svc' \
  --set 'evaluator.authorizedHosts[0]=konstapel-controller.konstapel-system.svc'
echo "releaseDigest: ${IMAGE#*@}"
```

Create the TLS Secrets of [Install](#install) step 2 first. Then register as
in step 4, with `releaseDigest` set to the printed digest. A mirror is
acceptable if it serves the same digests. Verify against the references of the
mirror.

### Signing fixture

`scripts/examples/reference-provider-signing.sh IMAGE_DIR OUTPUT_DIR` signs
the image that `reference-provider-image.sh` built, unchanged, and a chart
that pins it. It then runs the procedure above. It quotes every line of that
procedure from this page. It fails if this page no longer quotes one. The
acceptance group `providers` runs it after it builds the image.

The fixture publishes nothing. It uses two disposable registries: the pinned
distribution registry and Zot. The distribution registry has no referrers API,
so Cosign keeps the OCI tag schema index, as on `ghcr.io`. Zot has the OCI 1.1
referrers API. Each registry runs on a loopback port over plain HTTP. The run
labels each registry and removes it afterwards.

Cosign signs in key mode with two key pairs that the run generates in a private
temporary directory. The run deletes the directory. The fixture uploads nothing
to a transparency log and uses no OIDC token. Outbound HTTP(S) other than
loopback goes to a closed port. The keyed trust and plain-HTTP pull of the
fixture are:

```sh
TRUST=(--key publisher.pub --insecure-ignore-tlog=true --allow-http-registry)
PULL=(--plain-http)
```

These flags are for the disposable fixture only. A publisher that signs with a
key of its own should also upload to a transparency log, so that verifiers
need no `--insecure-ignore-tlog`.

On each registry the run must end exactly as listed, at the listed step:

| Case | Fixture | Outcome |
| --- | --- | --- |
| `valid-release` | the chart, the image it pins, both SBOMs and both provenances, by the publisher | accepted. The image that it reports is the digest of the tested image |
| `image-other-publisher` | an image signed and attested only by another key | rejected at the image signature |
| `image-untrusted-key` | the valid image, verified under a key the publisher does not use | rejected at the image signature |
| `image-unsigned` | an image digest with no proofs | rejected at the image signature |
| `image-attestations-only` | the publisher's attestations, no signature | rejected at the image signature (Cosign 3.1.6. Up to 3.1.3 the signature kind check rejected it) |
| `image-signature-only` | a signature, no SBOM or provenance | rejected at the SBOM |
| `image-other-builder` | signed and attested by the publisher, provenance from another builder | rejected at the builder check |
| `image-copied-proofs` | the valid image's signature and attestations attached to another digest | rejected at the image signature |
| `image-copied-attestations` | its own signature, the valid image's attestations | rejected at the SBOM |
| `chart-pins-unsigned-image` | a signed chart with provenance whose default image is an unsigned digest | rejected at the image signature |
| `chart-unsigned` | a chart with no proofs | rejected at the chart signature |
| `chart-signature-only` | a signed chart without provenance | rejected at the chart provenance |
| `chart-other-publisher` | a chart signed and attested by another key | rejected at the chart signature |
| `controller-check-valid` | the valid image, through the controller image's signature check ([images](../images.md#verify), `scripts/image/verify-signature-payload.sh`) | accepted |
| `controller-check-attestations-only` | the attestation-only image, through that check | rejected at `cosign verify` (Cosign 3.1.6. Up to 3.1.3 `cosign verify` accepted it and the payload check rejected it) |
| `controller-check-other-subject` | the valid image's verified payloads, required to name another digest | rejected at the payload check |

Each fixture is another digest of the same image (one more manifest
annotation) or another chart version. `OUTPUT_DIR/reference-provider-signing.json`
records every case, its outcome, the step it ended at and the tool and
registry versions. For each registry, it records the signatures and provenance
statements of the accepted release, a summary of its SBOM statements and the
release digests. It also records the predicates and the SHA-256 of both public
keys. The run writes no private key there. To run it outside acceptance (Docker
required):

```sh
devbox run -- scripts/examples/reference-provider-image.sh /absolute/fresh/image
devbox run -- scripts/examples/reference-provider-signing.sh /absolute/fresh/image /absolute/fresh/signing
```

This fixture does not exercise keyless signing. The policy bundle suite of
Konstapel runs a disposable Sigstore instance for that
([isolated keyless Sigstore stack](../policy-bundles.md#isolated-keyless-sigstore-stack)).
The identity flags above are the documented keyless verification of Cosign.

## Tests

- `internal/charttest` (`task test`) renders the chart in several
  configurations and checks these items:
  - the permissions above: exactly `get`, `list` and `watch` on `apps`
    `deployments` and `get` on `namespaces`, bound only to the worker
  - refusal of unsafe `worker.workloadResources` (Secrets, wildcards, none)
  - no token, binding or source flag for the evaluator
  - the digest-pinned image, reported as the implementation
  - probes on the health port
  - whole read-only Secret mounts
  - the deny-all egress and host-only ingress of the evaluator
  - no worker-to-evaluator client
  - no `AssessmentProvider` or `compliance.erenius.io` object

  It also checks strict lint and that unsafe values fail.
  `TestChartsRegisterNoReferenceProvider`, `internal/provider/installed` and
  `scripts/image/test.sh` check that no Konstapel chart, values example, bundle,
  binary or controller image names the example provider. They also check that
  its contract resolves to no installed provider.
- The tests of the example module (`scripts/examples/external-provider.sh`,
  `task test`) run the worker and evaluator in process. They check these items:
  - the split assessment (collection at the worker, evaluation at the
    evaluator, each called by the host)
  - the refusal of collection by the evaluator
  - the refusal of evaluation by the worker
  - the Kubernetes source against a fake API server
- The [signing fixture](#signing-fixture) (acceptance group `providers`)
  signs the built image and a chart that pins it in two disposable registries.
  It runs the documented verification on the valid release and on twelve
  fixtures that it must reject. It also runs the signature check of the
  controller image on the valid image and on two fixtures that it must reject.
- `TestLiveReferenceProviderChart` (acceptance group `providers`,
  `task acceptance GROUP=providers OUTPUT=/absolute/fresh/path`) builds the
  image, loads it by digest into the disposable kind cluster, installs the
  chart and checks these items:
  - no registration exists
  - SubjectAccessReview and real requests with tokens issued for each
    ServiceAccount (the worker may only get Namespaces and read Deployments,
    the evaluator nothing)
  - the evaluator Pod has no API token
  - an ephemeral probe in the network namespace of the evaluator cannot connect
    to the API server, while the same probe from the worker can
  - a Describe, Collect over live Namespaces, ReadResult and Acknowledge at the
    worker and Evaluate at the evaluator, both called as the host
  - the refusal of evaluation by the worker and the refusal of collection by
    the evaluator
  - without a restart:
    - a rotated worker serving certificate
    - host trust rotated to another CA (the old identity and its established
      connection refused, the new one accepted)
    - a rotated evaluator certificate served to the host

  Registered runs then go through the chart. One run is in flight across the
  upgrade recipe (a second registration created Disabled, probed Compatible,
  then flipped). It completes, publishes and acknowledges at the reference chart
  under its frozen registration. The next runs use the new registration.

  A run is in flight across `helm uninstall`. It ends as a Diagnostic. The
  package of step 1 is retained. It still replays its stored evaluation. The
  recomputation of it with the uninstalled evaluator fails explicitly.
- `TestLiveHelmExternalProviders` (acceptance group `external-providers`,
  release-required) runs nothing in process. The Helm-installed controller
  image, with `docs/examples/charts/oci-bundles.yaml` and
  `docs/examples/charts/external-providers.yaml`, collects and evaluates
  through this chart as an `AssessmentProvider` registers it. A disposable TLS
  registry serves a reporting-only bundle of the `example-reporting/v1`
  contract, signed with a per-run key. The test checks these items:
  - A scheduled run is published to the test S3 service and acknowledged. A
    platform operator downloads it through the installed download server (a
    ServiceAccount without the role is refused). The test validates it offline
    and replays it without source access.
  - Failover: after controller leader loss and after a replaced worker pod the
    next run completes. With the evaluator gone, a run ends `Failed` and
    publishes nothing. With the worker gone, a run is a `CollectionIncomplete`
    Diagnostic or, once the installed probe reports the worker unavailable, the
    system refuses it at selection. After the worker returns, a run completes
    again.
  - Scans (task 6.2.2), with `scan.enabled=true`: only a compliance
    administrator authorizes them, and the controller has no scan flag.
    - A scheduled run of a binding that authorizes only manual scans records the
      scan `NotPerformed` (`TriggerNotAuthorized`) and starts no Job.
    - The chart defaults then run a manual scan as one disposable Job, across a
      replaced worker Pod. The run captures, evaluates, exports, publishes and
      downloads it as `Completed`.
    - After controller leader loss mid-scan, the run is `CaptureLost`. The
      operation is cancelled and confirmed.
    - A Job deleted outside the provider leaves the operation `Uncertain`.
      Later scans of that binding are blocked until the exact acknowledgement.
  - Last, the test adds the removed `--experimental-scan-dispatch` flag to the
    controller Deployment. Both replicas start, log the deprecation warning and
    elect a leader.
- `internal/controller/assessment_external_lifecycle_test.go` (`task test`)
  covers the same lifecycle over mutual TLS with two releases served
  behind separate Services:
  - the upgrade recipe with a run in flight
  - ambiguous registrations refused
  - disable with an interrupted transfer that resumes and drains
  - uninstall before collection, uninstall together with the registration,
    an in-place image upgrade, a recreated registration, and an evaluator
    lost after capture
  - a registration deleted or replaced after capture (no Evaluate), deleted
    after evaluation (no acknowledgement), or disabled after capture (still
    completes)
  - retained replay after uninstall, with a compatible evaluator and with
    each incompatible or removed one.
