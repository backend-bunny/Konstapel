# Policy bundles

A policy bundle is the versioned, signed unit in which Konstapel distributes
policy content. The content is Kyverno policies, their tests, and the OSCAL/C2P
mappings to NIST controls. A profile references a bundle by name and digest.
The controller resolves the bundle centrally and verifies it before use.

> **Status.** Two official bundles are released, signed and verifiable:
> [`konstapel-privileged-containers` 0.1.0](#first-official-release-konstapel-privileged-containers-010)
> and `konstapel-linux-hardening` 0.1.0. The second bundle requires Konstapel
> 0.2.0 or later (see [Second bundle](#second-bundle-konstapel-linux-hardening)).
> The next version of `konstapel-linux-hardening`, 0.2.0, reports each
> hardening validation independently. It is prepared but not published
> ([Next version 0.2.0](#next-version-020-independently-reported-checks)).

> The current definitions of the four official bundles are format v2
> candidates. They need Konstapel 0.7.0 or later, and nobody released them
> ([Official definitions in format v2](#official-definitions-in-format-v2)).

> The controller resolves, verifies and caches bundles by digest. It serves
> them to profiles when central bundle sources are enabled. Central bundle
> sources are off by default (see [charts](charts.md)). Assessment runs export
> from the frozen content of the bundles that their policies were applied from.
> The runs also record the desired bundle and any difference.

> A reproducible end-to-end example is the
> [Audit walkthrough](integration/bundle-audit-walkthrough.md). The
> `add-policy-bundle-distribution` OpenSpec change tracks the remaining work.
> The `bundles` acceptance group covers live acceptance of the official and
> organization matrix ([bundle acceptance](#bundle-acceptance)).

> **Kyverno prerequisite.** On Kyverno chart 3.9.2, the policies of both
> official bundles need a `get`/`list`/`watch` grant on
> `pods/ephemeralcontainers` for the reports controller of Kyverno, in `Audit`
> as well as `Deny`. Konstapel never grants it. The Kyverno administrator
> applies it. See
> [Kyverno permissions for official bundles](integration/kyverno-rbac.md).

## OCI layout

A bundle is one OCI 1.1 **image manifest** (never an index):

| Field | Value |
| --- | --- |
| `artifactType` | `application/vnd.konstapel.policy.bundle.v1+json` |
| `config` | the OCI empty descriptor (`application/vnd.oci.empty.v1+json`, `sha256:44136f…aff8a`, size 2) |
| `layers` | exactly one layer, `application/vnd.oci.image.layer.v1.tar+gzip` |

A format v2 bundle has the artifact type
`application/vnd.konstapel.policy.bundle.v2+json` and the same other fields
(refer to [Build a bundle](#build-a-bundle)). The artifact type of the
manifest and the format of the descriptor must agree. Format v1 rejects any
other manifest shape, extra layer or different layer type. Signatures and
attestations are separate OCI referrers on the manifest digest. They are
never layers.

## Archive layout

```text
bundle.json                  # descriptor (below)
content/
  component-definition.json  # OSCAL component definition
  upstream/                  # preserved policy and NIST source material
  policies/                  # locally authored policy variants, if any
  schemas/                   # OSCAL and parameter schemas
  provenance.json
  SHA256SUMS
tests/                       # declarative policy cases
LICENSE
NOTICE
licenses/                    # third-party terms and notices
```

Only `content/`, `tests/`, `licenses/`, `LICENSE` and `NOTICE` are valid payload
locations. Paths are clean and relative. The descriptor records the policy
paths. They are never inferred from filenames.

## Descriptor (`bundle.json`)

```json
{
  "format": "konstapel.policy.bundle/v1",
  "name": "acme-baseline",
  "version": "1.2.3",
  "source": {"repository": "https://github.com/acme/policies", "revision": "<40-hex commit>"},
  "policies": [{
    "name": "disallow-privileged",
    "path": "content/policies/disallow-privileged.yaml",
    "parameterSchema": "content/schemas/disallow-privileged.json",
    "checks": [{"ruleID": "no-privileged", "checkID": "check-no-privileged"}]
  }],
  "scope": {"workloads": ["Pod", "Deployment"], "os": ["linux"]},
  "compatibility": {"provider": "kyverno/v1", "konstapel": "0.1.0"},
  "oscal": [{"path": "content/component-definition.json", "version": "1.1.3"}],
  "files": [
    {"path": "content/policies/disallow-privileged.yaml", "role": "policy", "size": 812, "sha256": "<hex>"}
  ]
}
```

- `name` is a DNS label and `version` is SemVer. The release is immutable.
- `source.revision` is the full commit the content was built from.
- `scope.os` is a non-empty list of distinct names. Konstapel supports Linux
  workloads only: `["linux"]` is the only compatible scope. Konstapel
  recognizes `windows` only for this reason: content that names it, alone or
  with `linux`, is then reported Incompatible and never adopted (see
  [Compatibility](#compatibility)). An empty, repeated or other value is an
  invalid descriptor.
- `policies[].checks` carry the C2P `Rule_Id`/`Check_Id` pairs unchanged. Rule
  and check IDs are unique across the bundle.
- `files` inventories **every** regular payload file except `bundle.json` with
  role, size and SHA-256. Roles: `component-definition`, `upstream`, `policy`,
  `schema`, `provenance`, `checksums`, `test`, `license`. Exactly one
  `provenance` and one `checksums` file and a `LICENSE` are required.
- The descriptor has no checksum of itself, because the OCI digest
  authenticates it.
- Policy, schema and OSCAL entry-point paths must appear in `files` with the
  matching role, and the payload must match the inventory exactly. Unknown
  fields, unsupported formats, duplicate identities or keys, missing or extra
  files and digest mismatches are all rejected.

An organization bundle uses the same format and the same verifier as an
official one. It differs only in who publishes and signs it.

## Format versions

> **Status.** Planned. The `enable-independent-bundle-authoring` change
> allocates the new versions in this table. Konstapel implements the strict
> parsers of the descriptor format v2 and the source definition. It also
> implements the schema subset, the defaults and the rendering of the
> parameter contract ([Parameter contract v1](#parameter-contract-v1)) and
> the dependency lock ([OSCAL import lock](#oscal-import-lock)).

> **Fixtures.** Konstapel also implements the fixture manifest and the fixture result
> ([Examine and test a project](#examine-and-test-a-project)). No release
> reads or writes a new format.

> **Resolution record.** Konstapel implements the baseline resolution record
> ([Named baselines](#named-baselines)). No release writes it.

> **Build.** The standalone `konstapel bundle build` command writes format v2
> bundles with the v2 artifact type and the build metadata
> ([Build a bundle](#build-a-bundle)). No release writes them.

> **Push.** The standalone `konstapel bundle push` command sends a built
> bundle to a registry ([Push a bundle](#push-a-bundle)). No release contains
> this command.

> **Capture payload 4.** Konstapel reads and writes Kyverno capture payload 4
> in its final shape (task 4.3). No release reads or writes it.

> **Runtime.** The runtime reads a format v2 descriptor with its manifest
> artifact type, and it verifies the named baselines
> ([Baseline selection at runtime](#baseline-selection-at-runtime)). Each
> profile selects one baseline (task 3.2), and content without named
> baselines does not resolve (task 6.1). An assessment run
> freezes format v2 content as `frozenVersion` 2. It exports the OSCAL of the
> selected baseline (task 4.3). No release contains this function.

> **Coverage.** Konstapel writes and reads coverage report v2 with the
> profile selection semantics v2 for a named baseline (task 4.2). The package
> of an assessment of format v2 content carries a v2 report (task 4.3). The
> supporting evidence context keeps
> version 1. For a named baseline, its catalog digest is the digest of the
> resolved catalog.

> **Official content.** The four official bundle definitions in `bundles/`
> use the descriptor format `konstapel.policy.bundle/v2` (task 6.1). No
> release contains them. The released definitions stay format v1
> ([Official definitions in format v2](#official-definitions-in-format-v2)).

> **0.7.0 blocker.** The owner holds 0.7.0 until the change passes its
> acceptance gates.

Each format has its own version. A reader names the versions that it reads.
It refuses each other version with an error that names that version. A reader
does not use an unknown-field error as the version boundary. A format keeps
its meaning after a release. A change of meaning or fields gets a new version.

| Format | Location | Released version | New version | Task |
| --- | --- | --- | --- | --- |
| Bundle descriptor | `bundle.json` `format` | `konstapel.policy.bundle/v1` | `konstapel.policy.bundle/v2` | 1.1, 3.2, 5.2 |
| Bundle manifest | OCI `artifactType` | `application/vnd.konstapel.policy.bundle.v1+json` | `application/vnd.konstapel.policy.bundle.v2+json` | 3.2, 5.2 |
| Source definition | `bundle.yaml` `format` | none | `konstapel.policy.bundle.project/v1` | 1.1, 1.3 |
| Parameter contract | `parameterContract` | none | `konstapel.policy.parameters/v1` | 2.1, 2.2, 2.3 |
| Dependency lock | lock file `format` | none | `konstapel.policy.bundle.lock/v1` | 1.4 |
| Baseline resolution record | file with role `resolution` | none | `konstapel.policy.bundle.resolution/v1` | 3.1 |
| Fixture manifest | `tests/<policy>/tests.yaml` `format` | none | `konstapel.policy.bundle.tests/v1` | 5.1 |
| Fixture result | `test-result.json` `format` (build input) | none | `konstapel.policy.bundle.test-result/v1` | 5.1 |
| Build metadata | `content/build.json` in a built bundle (role `provenance`) | none | `konstapel.policy.bundle.build/v1` | 5.2 |
| Targeting contract | `contractVersion` | 1 | 2 | 3.3 |
| Kyverno capture payload | envelope `payloadVersion` | 3 | 4 | 4.3 |
| Capture envelope | envelope `version` | 3 | 3 (no change) | 4.3 |
| Frozen bundle | `bundle/identity.json` `frozenVersion` | 1 | 2 | 4.3 |
| Coverage report | `coverage.json` `schemaVersion` | `konstapel.io/coverage/v1` | `konstapel.io/coverage/v2` | 4.2 |

These rules apply to the new versions:

- A format v2 descriptor declares one or more named `baselines`. Each
  baseline names its source `profile`, its build-resolved `catalog`, its
  `resolution` record and its `mappings`. Each path has its own role in
  `files`. Each OSCAL document is in `oscal` with its OSCAL version.
- A format v2 descriptor declares `parameterContract` when a policy declares
  a `parameterSchema`. Under `konstapel-kyverno/v1`, a policy has exactly one
  check. Each policy of format v2 content has exactly one entry in
  `spec.validations`.
- Kyverno capture payload 4 records the frozen effective parameters and the
  selected baseline. It has the fields of payload 3. Only payload 4 records
  `contributions[].parameters`, `contributions[].baseline` and
  `subjects[].baseline`
  ([Kyverno payload 4](assessment-providers.md#kyverno-payload-4-parameters-and-baselines)).
  Payload 3 never records them. A reader refuses a payload 2 or 3 that
  records them.
- The controller writes payload 4 for each capture that records parameters
  or a baseline. It writes payload 3 for each other capture.
- A package that freezes a format v2 bundle records `frozenVersion` 2. The
  identity of `frozenVersion` 2 has the fields of `frozenVersion` 1. A frozen
  copy of `frozenVersion` 2 holds only format v2 content. A frozen copy of
  `frozenVersion` 1 holds only format v1 content. The reader of a
  `frozenVersion` 2 copy verifies the baseline closure and the parameter
  schemas again.
- Task 4.3 does not change the capture envelope, the in-tree provider record
  or the package descriptor.
- The owner allows the readers and the writers of these formats in the same
  release, 0.7.0, one time only. This exception does not remove a version or
  a validation. Releases before 0.7.0 do not read the new formats. 0.6.0
  refuses capture payload 4 by its version. It refuses a format v2 manifest
  by its artifact type.

Some formats change only if a task changes their fields or their meaning.
Each of them then uses the version below. It does not add a field to the
released version.

| Format | Location | Released version | Version if it changes | Task |
| --- | --- | --- | --- | --- |
| In-tree provider record | provider record `version` | 3 | 4 | 4.3 |
| Package descriptor | `descriptor.json` `apiVersion` | `compliance.erenius.io/v1alpha1` | `compliance.erenius.io/v1alpha2` | 4.3 |
| Supporting evidence context | `supporting-evidence/context.json` `version` | `konstapel.io/supporting-evidence-context/v1` | `konstapel.io/supporting-evidence-context/v2` | 4.2 |
| OSCAL profile selection semantics | coverage baseline `semantics` | `konstapel.io/oscal-profile-selection/v1` | `konstapel.io/oscal-profile-selection/v2` | 4.2 |
| Preview report | preview `schemaVersion` | 1 | 2 | 3.3 |

The supporting evidence context changes to
`konstapel.io/supporting-evidence-context/v2` (owner decision of
2026-12-26). Version 2 adds `associationReason` to an entry
([The consumer contract](control-coverage.md#the-consumer-contract)). 0.7.0
writes version 2 and reads versions 1 and 2. 0.6.0 refuses version 2.

### The 0.7.0 exception and rollback

The owner allows one exception for 0.7.0. The readers and the writers of
Kyverno capture payload 4, `frozenVersion` 2, coverage report v2 and the
supporting evidence context v2 are in the same release. Usually a reader is in a release before its writer. The
exception removes only that intermediate release. Each format keeps its
version, and each reader keeps its validation.

This build writes a new version only when the content or the capture needs
it:

- A frozen copy of format v1 content is `frozenVersion` 1.
- A capture without parameters and without a baseline is payload 3.
- A coverage report of content without named baselines is coverage report
  v1.

Content without named baselines does not resolve (task 6.1). The earlier
versions stay readable for retained packages.

Releases before 0.7.0 do not read the new versions. They refuse each new
version explicitly. On 2026-12-22, the code of `v0.6.0` read a package that
this build wrote for an assessment of format v2 content. These are the
results:

| Reader in `v0.6.0` | Result |
| --- | --- |
| `bundle.ReadFrozen` | `frozen bundle: frozenVersion 2: want 1` |
| Package verification (`collector.VerifyPackage`) | `unsupported capture: capture version 3 (konstapel-kyverno/v1 payload 4, evaluator 1): konstapel-kyverno/v1 payload 4 is read only as a legacy version 4 document` |
| Storage validation (`s3store.ValidatePackage`) | `coverage: unsupported report version "konstapel.io/coverage/v2"` |
| Replay (`c2p.ReplayPackage`) | `unsupported capture: capture version 3 (konstapel-kyverno/v1 payload 4, evaluator 1): IncompatibleVersion: konstapel-kyverno/v1 reads capture versions [1 2 3], not 4` |

These are the limits of a rollback:

- After 0.7.0 writes one of the new versions, you can roll back only to a
  release that reads that version. Each reader of 0.6.0 and earlier releases
  in the table above refuses such a package. These readers do not read it as
  an earlier format.
- Do not roll back while a run of format v2 content is in progress. The run
  keeps a `frozenVersion` 2 copy in its staging directory, and 0.6.0 cannot
  read this copy.
- 0.6.0 refuses a format v2 manifest by its artifact type. Thus 0.6.0 cannot
  resolve format v2 content. A rollback to 0.6.0 is not supported while a
  profile pins format v2 content.
- A retained package does not change. 0.7.0 reads each earlier version as
  before, and it does not write a retained package again in a new version.

## Walkthrough: a bundle in your own repository

> **Status.** Partial. Konstapel implements the `bundle` commands. No release
> contains them. On 2026-12-25, the project did steps 1 to 10 with the
> installed programs in a new repository outside the Konstapel source.

> For step 10, the project installed the charts and a local controller image in a
> disposable kind cluster. The image came from the source with the version
> 0.7.0, because no 0.7.0 release exists. A controller with the version
> 0.6.0 refused the bundle as `Incompatible`.

> The acceptance test `TestLiveBundlesExternalProject` does steps 2 to 10
> with Cosign 3.1.6 and a controller in the test process. The project did
> not do keyless signing in this walkthrough.

This walkthrough makes a bundle with one check in a new Git repository. It
uses only the installed `konstapel` program and the external tools. You do
not need the Konstapel source, a cluster or the controller for steps 2 to 8.
These steps do not use the network. The names `acme-labels`,
`https://git.example.com/acme/policies` and `registry.example.org` are
examples. Replace them with your values.

Read the [Authoring guideline](#authoring-guideline) before you write your
own checks.

### Step 1: install the programs

1. Install the `konstapel` program from a native archive or from the Nix
   package (refer to [Native installation](#native-installation)).
2. Install the Kyverno CLI 1.19.2 (refer to [Test toolchain](#test-toolchain)).
3. Install a Java runtime and the OSCAL CLI 3.2.0 (refer to
   [Install the resolver](#install-the-resolver)).
4. Install Git, jq and Cosign. The project tested this walkthrough with
   Cosign 3.1.6.
5. Examine the versions:

   ```sh
   konstapel version
   kyverno version
   oscal-cli --version
   ```

The output of `kyverno version` must show `Version: 1.19.2`. The first line
of `oscal-cli --version` must show `oscal-cli 3.2.0`.

### Step 2: create the repository and the project

```sh
git init --object-format=sha1 policies
cd policies
konstapel bundle init --repository https://git.example.com/acme/policies acme-labels
```

A build needs a repository with SHA-1 object names. The flag
`--object-format=sha1` makes sure of this. The command `bundle init` lists
the files that it wrote. It also lists one unresolved mapping placeholder.
Step 4 resolves it.

### Step 3: write the check

The generated project has one example check, `require-labels`. It is a
structured-label check. Its parameter `labels` is an array of objects. Each
object has a `key` and an optional list `allowedValues`. The default of
`allowedValues` is `[]`. Keep the example for this walkthrough.

For your own checks, edit these files:

- `policies/require-labels.yaml`: the `ValidatingPolicy` with one validation
- `schemas/require-labels.json`: the parameter schema
- `tests/require-labels/`: the fixtures, with resources that pass and fail
- `bundle.yaml`: the policies, the checks, the scope and the baselines

Write one policy for each check. Each policy needs fixtures that pass and
fixtures that fail (refer to [Fixture manifest](#fixture-manifest)).

### Step 4: map the check to a control

Open `acme-labels/oscal/component-definition.json`. Find the implemented
requirement with the control ID `replace-with-a-control-id`. Change it to
this object:

```json
{
  "control-id": "example-1",
  "description": "The check requires the labels that the example control names. The check covers the control completely.",
  "props": [
    {
      "name": "Rule_Id",
      "ns": "https://oscal-compass.github.io/compliance-trestle/schemas/oscal/cd/kubernetes",
      "value": "require-labels"
    }
  ],
  "uuid": "c45d8ec6-64e7-56d1-a167-bef6ed11aac4"
}
```

You make three changes:

1. Set `control-id` to `example-1`. This is the control of the example
   catalog. With your catalog, use your control and its statements.
2. Write the rationale of the mapping in `description`. State if the
   coverage is partial.
3. Remove the `mapping-placeholder` property.

Keep the `uuid` and the `Rule_Id` property. The UUID comes from the
repository and the bundle name (refer to [Identities](#identities)). Refer
to [Mappings](#mappings) for the rules of a mapping.

### Step 5: lock, examine and test

```sh
konstapel bundle lock acme-labels
konstapel bundle validate acme-labels
konstapel bundle test acme-labels
```

The example profile imports only a local catalog. Thus `bundle lock` shows
`The project needs no bundle.lock.` and writes no file. A profile with a
remote import needs `bundle.lock` (refer to
[OSCAL import lock](#oscal-import-lock)). `bundle validate` resolves the
baseline with the OSCAL CLI and examines the mappings. `bundle test` runs
the fixtures with the Kyverno CLI and writes `test-result.json`. A local
test does not show the result of Kyverno in a cluster (refer to
[Local tests and the live engine](#local-tests-and-the-live-engine)).
Step 10 examines the admission result in a cluster.

### Step 6: commit the project

Add the license of your content as `acme-labels/LICENSE`. Konstapel does
not write a license for you. Then commit the project:

```sh
cp /path/to/your/LICENSE acme-labels/LICENSE
printf 'test-result.json\n' > .gitignore
git add .gitignore acme-labels
git commit -m "Add the acme-labels bundle"
```

The build reads only the committed files. It refuses a changed or
untracked file below the project directory. The file `.gitignore` is
outside the project directory, and it keeps `test-result.json` out of Git.
You can also commit `test-result.json` (refer to
[Source of a build](#source-of-a-build)).

### Step 7: build the bundle two times

```sh
konstapel bundle build --out /tmp/acme-labels-0.1.0 acme-labels
konstapel bundle build --out /tmp/acme-labels-0.1.0-check acme-labels
```

The two commands must show the same `Manifest digest:`. The second build
shows that the commit gives the same bytes again. Record the digest. Then
remove `/tmp/acme-labels-0.1.0-check`.

The build does not push or sign the bundle. It writes the provenance
predicate `/tmp/acme-labels-0.1.0/provenance.json` of the build. The
predicate is not signed (refer to
[Provenance of a format v2 bundle](#provenance-of-a-format-v2-bundle)).

### Step 8: generate a profile proposal

Write the parameter values into `values.yaml`:

```yaml
require-labels:
  labels:
    - key: team
```

Then generate the proposal:

```sh
konstapel bundle profile --digest sha256:<digest> --baseline custom \
  --values values.yaml --out acme-labels-custom.yaml /tmp/acme-labels-0.1.0
```

The proposal pins the digest and selects the baseline `custom`. It holds
the effective values. Thus it also holds the default `allowedValues: []`.
The command does not apply the proposal (refer to
[Generate a profile](#generate-a-profile)).

### Step 9: push, sign and attest the bundle

1. Put the push credential in the environment, and push the layout:

   ```sh
   export BUNDLE_REGISTRY_USERNAME=...
   export BUNDLE_REGISTRY_PASSWORD=...
   konstapel bundle push --repository registry.example.org/acme/labels /tmp/acme-labels-0.1.0
   ```

2. Make sure that the command shows the digest of step 7.
3. Make a Cosign key pair. Keep the private key outside the repository:

   ```sh
   cosign generate-key-pair
   ```

4. Give Cosign access to the registry:

   ```sh
   printf '%s\n' "$BUNDLE_REGISTRY_PASSWORD" | cosign login registry.example.org -u "$BUNDLE_REGISTRY_USERNAME" --password-stdin
   ```

5. Sign the digest and examine the signature:

   ```sh
   ref=registry.example.org/acme/labels@sha256:<digest>
   cosign sign --key cosign.key --tlog-upload=false --use-signing-config=false "$ref"
   cosign verify --key cosign.pub --insecure-ignore-tlog=true "$ref" > signature.json
   jq -e --arg digest "${ref#*@}" 'type == "array" and any(.[]; .critical.type == "https://sigstore.dev/cosign/sign/v1" and .critical.image."docker-manifest-digest" == $digest)' signature.json > /dev/null
   ```

6. Attest the provenance predicate of step 7 for the same digest:

   ```sh
   cosign attest --key cosign.key --tlog-upload=false --use-signing-config=false \
     --type slsaprovenance1 --predicate /tmp/acme-labels-0.1.0/provenance.json "$ref"
   ```

`cosign login` writes the credential into the Docker configuration file of
your user. Cosign 3.1.6 shows a deprecation warning for the two flags of
`cosign sign` and `cosign attest`. The signature and the attestation are
Sigstore bundle v0.3 referrers of the digest. The cluster requires the two
proofs from the same key. `cosign verify` and `jq` examine the signature and its digest. This is
only a local check. The verifier of the cluster does not use it (refer to [Signature verification](#signature-verification)).

For a registry with a private CA, set `SSL_CERT_DIR` to a directory that
holds the CA certificate. `konstapel` and `cosign` read it. Keyless signing
is also possible (refer to [Sign a pushed bundle](#sign-a-pushed-bundle)).

### Step 10: trust the bundle in a cluster

A platform administrator configures the cluster. The cluster must run
Konstapel 0.7.0 or a later release. The generated `bundle.yaml` sets
`compatibility.konstapel: 0.7.0`. An earlier controller refuses the bundle,
and the profile reports `ContentUnavailable` with the class `Incompatible`.
The controller is in the namespace `konstapel-system`. Do these steps:

1. Calculate the fingerprint of your public key:

   ```sh
   sed '/-----/d' cosign.pub | base64 -d | sha256sum
   ```

2. Store the public key and a read-only pull credential in the namespace of
   the controller (refer to
   [Private registry setup](#private-registry-setup)). Do not use the push
   credential:

   ```sh
   kubectl -n konstapel-system create secret generic acme-bundle-signing-key --from-file=cosign.pub
   kubectl -n konstapel-system create secret docker-registry acme-registry \
     --docker-server=registry.example.org --docker-username=<reader> --docker-password=<password>
   ```

3. Write the source of the bundle into `sources.yaml` (refer to
   [Trust a pushed bundle in a cluster](#trust-a-pushed-bundle-in-a-cluster)).
   The source of this walkthrough is:

   ```yaml
   version: 1
   sources:
     - name: acme-labels
       repository: registry.example.org/acme/labels
       credentialSecret:
         name: acme-registry
       publisher:
         type: public-key
         publicKey:
           kind: Secret
           name: acme-bundle-signing-key
           key: cosign.pub
         keyFingerprint: sha256:<fingerprint>
         provenance:
           sourceRepository: https://git.example.com/acme/policies
           builder: https://github.com/backend-bunny/Konstapel/blob/main/docs/policy-bundles.md#build-a-bundle
   ```

4. Store the source configuration. Then give its name and its references to
   the runtime chart:

   ```sh
   kubectl -n konstapel-system create configmap konstapel-bundle-sources --from-file=sources.yaml
   helm upgrade konstapel oci://ghcr.io/backend-bunny/charts/konstapel --version <version> \
     --namespace konstapel-system --reset-then-reuse-values \
     --set bundles.sourcesConfigMap=konstapel-bundle-sources \
     --set 'bundles.referencedSecrets={acme-registry,acme-bundle-signing-key}'
   ```

5. Examine the proposal of step 8. Then apply it, and make sure that the
   profile reports `Resolved=True` (refer to
   [Apply a reviewed profile](#apply-a-reviewed-profile)):

   ```sh
   kubectl apply -f acme-labels-custom.yaml
   kubectl wait complianceprofile/acme-labels-custom --for=condition=Resolved --timeout=5m
   ```

6. Write a ComplianceBinding with the mode and the namespaces, and apply it.
   This binding denies a workload without the label `team` in the namespace
   `acme-test`:

   ```sh
   kubectl create namespace acme-test
   kubectl label namespace acme-test acme.example.com/labels=true
   kubectl apply -f - <<EOF
   apiVersion: compliance.erenius.io/v1alpha1
   kind: ComplianceBinding
   metadata:
     name: acme-labels-deny
   spec:
     profileRef:
       name: acme-labels-custom
     namespaceSelector:
       matchLabels:
         acme.example.com/labels: "true"
     mode: Deny
   EOF
   ```

7. Make sure that the binding reports `Resolved=True` and
   `EngineReady=True`:

   ```sh
   kubectl wait compliancebinding/acme-labels-deny --for=condition=Resolved --timeout=5m
   kubectl wait compliancebinding/acme-labels-deny --for=condition=EngineReady --timeout=5m
   ```

8. Examine the admission result with two server-side dry runs:

   ```sh
   kubectl -n acme-test run probe --image=registry.k8s.io/pause:3.10 --dry-run=server
   kubectl -n acme-test run probe --image=registry.k8s.io/pause:3.10 --labels=team=platform --dry-run=server
   ```

The first dry run must fail with the message of the check. The second dry
run must show `pod/probe created (server dry run)`. To see the results
before you deny workloads, set `mode: Audit`. Then Kyverno admits the
workload and reports the result.

For a registry with a private CA, add `ca` to the source. Also add the
ConfigMap of the CA to `bundles.referencedConfigMaps` (refer to
[Private registry setup](#private-registry-setup)).

`builder` is the builder ID that `konstapel bundle build` writes. The
builder ID identifies the build program. It does not identify you as the
publisher, and it does not give trust. Your key gives the trust.

The cluster refuses the bundle when the signature or the attestation is
not from your key. It also refuses the bundle when the attestation names
another digest, another source or another `bundle.yaml`. Then the profile
reports `ContentUnavailable`, and the binding gets no policy.

### Change a bundle later

A version of a bundle is immutable. To change a bundle, do these steps:

1. Edit the files and increase `version` in `bundle.yaml`.
2. Do steps 5 to 9 again. The new version gives a new digest.
3. Generate a new profile proposal for the new digest. A profile does not
   select a new check automatically.

`bundle push` refuses a different manifest under a version tag that exists.

### Move a test deployment to 0.7.0

0.7.0 breaks compatibility one time (refer to
[Profile migration for 0.7.0](#profile-migration-for-070)). The owner
allows this break because the only deployment is a test deployment.
Konstapel does not change the resources of the cluster, and it does not
remove data. Do the steps of
[Upgrade procedure for 0.7.0](#upgrade-procedure-for-070) on the test
deployment. Also export the source configuration before the upgrade:

```sh
kubectl -n konstapel-system get configmap <sources-configmap> -o yaml > sources-backup.yaml
```

Use the vendored content with the baseline `nist-800-53-rev5-moderate`
until your own format v2 bundle is ready. When your bundle is ready, do
step 10. Then create a new profile and a new binding beside the old ones.
Remove the old binding and the old profile after the new binding reports
`Resolved=True` and `EngineReady=True`.

Do not export a Secret into a file in a repository. A rollback to a
release before 0.7.0 has limits (refer to
[The 0.7.0 exception and rollback](#the-070-exception-and-rollback)).

## Authoring guideline

This guideline is permanent. It applies to each bundle, official or
independent. [ARCHITECTURE.md](../ARCHITECTURE.md#bundle-content-and-the-controller)
gives the same division of responsibility.

### Content and controller

The content of a bundle holds the policy logic, the parameter schemas, the
fixtures and the mappings. The controller holds the targeting, the mode,
the ownership, the trust and the evidence. Keep each item on its side:

| Item | Owner | Where |
| --- | --- | --- |
| Policy logic and its CEL expressions | Content | `policies/` |
| Parameter types, limits and defaults | Content | `schemas/` |
| Resources that pass and fail | Content | `tests/` |
| Controls, baselines and mappings | Content | `oscal/` and `bundle.yaml` |
| Namespaces and workloads in scope | Controller | ComplianceBinding |
| Audit or Deny | Controller | ComplianceBinding |
| Parameter values | Administrator | ComplianceProfile |
| Selected baseline and checks | Administrator | ComplianceProfile |
| Trust of the publisher | Administrator | Source configuration of the cluster |
| Evidence, packages and replay | Controller | Assessment runs |

A new check needs no change of Go code. If a check needs new controller
code, the check is not content. Do not write a namespace selector, a mode,
an owner label or a credential into a policy. The controller writes the
scope and the mode into the delivered policy.

### Checks and parameters

- Write one `ValidatingPolicy` for each check. Each policy has exactly one
  entry in `spec.validations`. Then Kyverno reports each check
  independently.
- Give each parameterized policy one schema and one `params` variable.
  Read values only from `variables.params` (refer to
  [Rendering in a policy](#rendering-in-a-policy)).
- Put each constraint of a value into the schema. Put each comparison into
  the CEL expression of the policy. Konstapel does not normalize a value
  for you.
- Do not put a secret into a parameter. A parameter value is in the
  profile, in the delivered policy and in the evidence.
- Write a pass fixture and a fail fixture for each check. Write a named
  configuration for each important parameter combination, and an invalid
  value for each schema.

### Parameters and controls

An OSCAL control parameter and a policy parameter are two different things.
Konstapel does not copy a value from one to the other, also when the names
are the same. Explain a relation in the rationale of the mapping (refer to
[OSCAL control parameters and policy parameters](#oscal-control-parameters-and-policy-parameters)).

- Map a check only to the controls and the statements that it supports.
  State partial coverage in the rationale.
- Use one baseline for each catalog or profile that an administrator
  selects. Konstapel does not translate between catalogs.
- A control without a mapped check stays in the coverage of its baseline.
  Do not map a check to a control only to fill a gap.

### Mutation policies

A bundle holds only validation policies. Konstapel does not deliver a
mutation policy, and it does not change a resource. To set a value
automatically, an administrator installs a Kyverno mutation policy
separately. Konstapel then examines the result. These rules apply:

- Keep the mutation policy outside the bundle. Manage it with the other
  configuration of the Kyverno installation.
- Write the check so that it examines the result of the mutation. Do not
  write a check that only passes because a mutation exists.
- Add a fail fixture without the mutated value. A resource from before the
  mutation policy does not have the value, and the background scan reports
  it.
- In the mapping, write that the check examines the configuration. Do not
  write that the check makes the change.

### Publication and trust

- Sign the digest, not the tag. Use your own key or identity. Do not use
  the identity of the official release workflow.
- Attest the `provenance.json` of the build for the same digest, with the
  same key or identity. Do not write or edit the predicate yourself.
- Give the cluster a read-only pull credential. Keep the push credential
  out of the cluster.
- Include the license and the notices of each imported document (refer to
  [Licenses of imported documents](#licenses-of-imported-documents)).
- Do not change a released version. Build a new version.

## Bundle projects

> **Status.** Partial. Tasks 1.3, 3.4, 5.1, 5.2 and 5.3 of
> `enable-independent-bundle-authoring` add the commands
> `konstapel bundle init`, `konstapel bundle lock` (see
> [OSCAL import lock](#oscal-import-lock)), `konstapel bundle validate`,
> `konstapel bundle test`, `konstapel bundle build`,
> `konstapel bundle push` and `konstapel bundle profile` to the standalone
> `konstapel` program. They also add the load of a bundle project from a
> directory (`bundle.LoadProject`). Task 5.4 adds the checks of the native
> installation. No release contains a `bundle` command.

A bundle project is a directory in your own repository. It holds the source
of one bundle. The
[walkthrough](#walkthrough-a-bundle-in-your-own-repository) shows all steps
in order. You do not need the Konstapel source, a cluster or the
controller to create it. The `bundle` commands are only in the standalone
`konstapel` program. The kubectl plugin and the runtime image do not have
them.

### Native installation

The `bundle` commands are in the native command-line archives and in the
Nix package. Each of them installs the `konstapel` program. Refer to
[Native archives](development.md#native-archives) and
[Nix package](development.md#nix-package). The supported native platforms
are Linux and macOS, each on amd64 and arm64. Windows is not a supported
platform.

The native smoke check tests the native archives on these four platforms.
It does not test the Nix package. The project tests the Nix package only on
x86_64 Linux. The flake declares macOS outputs, but no CI job builds or tests
them. Thus the Nix package on macOS is not verified.

The `nix/oscal-cli`
flake has no x86_64-darwin output. On macOS, install the native archive and
the external tools manually.

The authoring workflow also needs these external tools. Install them
yourself. Konstapel does not download them, and the runtime image does not
contain them.

| Tool | Version | Used by | Installation |
| --- | --- | --- | --- |
| Kyverno CLI (`kyverno`) | 1.19.2, exactly | `bundle test` | [Test toolchain](#test-toolchain) |
| OSCAL CLI (`oscal-cli`) | 3.2.0, exactly | `bundle validate`, `bundle build` | [Install the resolver](#install-the-resolver) |
| Java runtime | Tested with Azul Zulu 25 and OpenJDK 21. Tested with Eclipse Temurin 25 before 2026-12-24 | `oscal-cli` | Your operating system, a Java distribution or Nix |
| Git | Your version | `bundle build` | Your operating system |

Download the tools in a setup step. After this step, the workflow from
`bundle init` to `bundle profile` does not need network access. Only
`bundle lock` with remote imports and `bundle push` use the network.

The `native-smoke` workflow examines each supported platform on a runner of
that platform. It installs the archive and the tools with the documented
steps. Then it runs the help of each `bundle` command and this workflow in
a new directory: `init`, `lock`, `validate`, `test`, `build` two times and
`profile`. The two builds must give the same digest. The check also makes
sure that the kubectl plugin has no `bundle` command. Refer to
[Native smoke checks](development.md#native-smoke-checks).

### Create a project

Run `konstapel bundle init` with the URL of your repository and a directory:

```sh
konstapel bundle init --repository https://git.example.com/acme/policies acme-labels
```

The directory can exist and can contain other files. The bundle name is the
base name of the directory. Use `--name` to set a different name. The other
flags are these:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--repository URL` | none (required) | The https URL of the repository of the project. It becomes `source.repository`. |
| `--name NAME` | The base name of the directory | The bundle name, a DNS label |
| `--version VERSION` | `0.1.0` | The SemVer of the first bundle version |
| `--baseline NAME` | `custom` | The name of the baseline, a DNS label |
| `--catalog FILE` | none | An OSCAL catalog to copy into `oscal/`. You can use the flag more than one time. |
| `--profile FILE` | none | An OSCAL profile to copy into `oscal/`. It becomes the profile of the baseline. |
| `--component-definition FILE` | none | An OSCAL component definition with your mappings to copy into `oscal/`. You can use the flag more than one time. |

The command does not replace a file. If one of its files exists, the command
writes no file. It names each file that exists and exits with status 1. A
symbolic link, also a link to a missing file, is a file that exists.

### Generated tree

Without the OSCAL flags, `konstapel bundle init` writes this tree:

```text
acme-labels/
  bundle.yaml                            source definition (konstapel.policy.bundle.project/v1)
  policies/require-labels.yaml           example check: one ValidatingPolicy with one validation
  schemas/require-labels.json            parameter schema (konstapel.policy.parameters/v1)
  tests/require-labels/tests.yaml        fixture manifest (konstapel.policy.bundle.tests/v1)
  tests/require-labels/parameters.json   parameter values of the configuration team-and-owner
  tests/require-labels/pass.yaml         resource that must pass the check
  tests/require-labels/fail.yaml         resource that must fail the check
  tests/require-labels/invalid-undeclared-member.json
                                         parameter values that the schema must refuse
  oscal/catalog.json                     example catalog with one example control
  oscal/profile.json                     profile of the baseline: all controls of the catalog
  oscal/component-definition.json        mappings, with an unresolved mapping placeholder
```

All files are examples. Edit them or replace them. These rules apply to the
example check:

- Each policy is one check that Kyverno reports independently. A policy has
  exactly one entry in `spec.validations`. Write one policy for each check.
- The policy reads its parameters from `variables.params`. Konstapel replaces
  the expression of the `params` variable with the effective parameter values
  (task 2.3). Do not declare another variable for parameters.
- The fixtures of the check are in `tests/require-labels/`. Refer to
  [Examine and test a project](#examine-and-test-a-project).

The command writes no license, signing key or publisher identity. Add a
`LICENSE` file before a distributable build.

### Supplied OSCAL documents

You can use your existing OSCAL documents. The command copies each supplied
document into `oscal/` with its file name. It does not change the bytes. Each
document must be OSCAL JSON of the applicable model, and its file name must end
in `.json`. A document with a repeated JSON key fails. Two documents with the
same file name fail.

The command generates only the documents that you do not supply:

| You supply | The command generates |
| --- | --- |
| No OSCAL document | `oscal/catalog.json`, `oscal/profile.json` and `oscal/component-definition.json` |
| `--catalog` only | `oscal/profile.json`, which imports all controls of each supplied catalog, and `oscal/component-definition.json` |
| `--profile` | No catalog and no profile. The supplied profile is the profile of the baseline. |
| `--component-definition` | No component definition. The supplied documents are the mappings of the baseline. |

The command copies a supplied profile without its imports. Supply each
imported local document with `--catalog`. A relative reference in the profile
must then name the file name of the copy. Lock a remote import with the
import lock (refer to [OSCAL import lock](#oscal-import-lock)).

### Identities

The author writes some identities. The command generates others one time and
writes them into the files. Later operations read them from the files and do
not generate them again.

| Identity | Who sets it | Where |
| --- | --- | --- |
| Bundle name, version and source repository | The author (`init` flags give the first values) | `bundle.yaml` |
| Policy names, `ruleID` and `checkID` | The author | `bundle.yaml` and the policies |
| Baseline names | The author | `bundle.yaml` |
| Control IDs and statement IDs | The author of the catalog | The catalogs |
| UUIDs of supplied documents | The author of the document | The supplied documents (copied unchanged) |
| UUIDs of generated documents | `konstapel bundle init` | The generated OSCAL documents |

A generated UUID is a UUID version 5. Its namespace is
`5c0f3d7e-8a52-4d0b-9a8e-2f6b1e4c7d31`. Its name is the text
`konstapel.policy.bundle.project/v1`, the source repository, the bundle name
and a role, with a NUL byte between them. The roles are `catalog`, `profile`,
`component-definition`, `component/software`, `component/validation`,
`control-implementation` and `implemented-requirement/require-labels`.

Thus the same repository and name give the same UUIDs. Konstapel does not
use a random value. A different repository or name gives different UUIDs.

The `last-modified` time of a generated document is the time of `init`. It
is not part of an identity. OSCAL recommends a new document UUID for a
changed document. When you change a generated document, you can change its
UUID. Konstapel does not change it for you.

### Unresolved mapping placeholders

A generated component definition maps the example check to no control. Its
implemented requirement has the control ID `replace-with-a-control-id` and
this property:

```json
{"name": "mapping-placeholder", "ns": "https://konstapel.dev/ns", "value": "unresolved"}
```

The property is an unresolved mapping placeholder. Konstapel does not make a
compliance claim for you. To resolve the placeholder, do these steps:

1. Set the control ID and the statements that the check supports.
2. Write the rationale in the description. State if the coverage is partial.
3. Remove the `mapping-placeholder` property.

Konstapel finds each property with this name and this namespace in the
mappings of each baseline. The value of the property has no effect.
`konstapel bundle init` lists the placeholders.
A project with a placeholder can load for development. A distributable build
refuses it with an `unresolved mapping placeholder` error. The error gives the
file and the JSON pointer of each placeholder.

### Load a project

`bundle.LoadProject` reads a project from its directory. The working directory
has no effect. It reads only files below the project directory. It refuses
these conditions:

- A missing or not valid `bundle.yaml`
  ([Format versions](#format-versions) gives its rules)
- A missing policy, parameter schema, profile or mapping
- A symbolic link in the path of one of these files, or a file that is not a
  regular file
- An OSCAL document of more than 64 MiB, JSON that is not valid or a repeated JSON key
- A baseline profile that is not an OSCAL profile, or a mapping that is not an
  OSCAL component definition

The load does not resolve a profile, read the import lock or compile a
parameter schema. The operations that need these steps do them.

## Examine and test a project

> **Status.** Partial. Task 5.1 of `enable-independent-bundle-authoring`
> adds `konstapel bundle validate` and `konstapel bundle test`. The build
> (task 5.2) uses the fixture result as its fixture gate. No release
> contains these commands.

Use two commands while you write the checks of a project:

```sh
konstapel bundle validate acme-labels
konstapel bundle test acme-labels
```

Without a directory, each command uses the current directory. The
commands use no cluster and no network. They work on files that you did
not commit.

### Command `bundle validate`

`konstapel bundle validate` loads the project and examines it. It does
not run Kyverno. It refuses the project for these conditions:

- A problem that `bundle.LoadProject` finds (refer to
  [Load a project](#load-a-project)).
- A `compatibility.provider` other than `konstapel-kyverno/v1`.
- A policy file that is not one `policies.kyverno.io/v1`
  `ValidatingPolicy` YAML document, or that has a repeated key.
- A `metadata.name` that is not the policy name in `bundle.yaml`.
- A policy with more or less than one entry in `spec.validations`.
- A `checkID` that is not equal to its `ruleID`.
- A reserved `params` variable that does not obey
  [Rendering in a policy](#rendering-in-a-policy).
- A policy that matches a resource that is not a namespaced workload
  resource, or that sets `spec.matchConstraints.namespaceSelector`.
  Konstapel sets the namespace scope.
- A parameter schema that does not compile.
- A missing or incorrect fixture manifest, or a fixture problem (refer to
  [Fixture manifest](#fixture-manifest)).
- An unresolved mapping placeholder (refer to
  [Unresolved mapping placeholders](#unresolved-mapping-placeholders)).
- An import lock that does not agree with the baseline profiles and the
  local copies (refer to [Offline use of the lock](#offline-use-of-the-lock)).
- A baseline profile that the pinned resolver cannot resolve offline, or a
  mapping that the resolved catalog does not support (refer to
  [Named baselines](#named-baselines)). Install the resolver (refer to
  [Install the resolver](#install-the-resolver)).
- A component definition that the C2P conversion of the export refuses. For
  example, it is not OSCAL 1.1.3, or it does not agree with the OSCAL 1.1.3
  schema. It can also state a different `Framework_Short_Name` for a
  baseline. Refer to
  [OSCAL versions and the C2P conversion](#oscal-versions-and-the-c2p-conversion).

The command also shows the state of `test-result.json`. This state does
not change the exit status.

| Exit status | Meaning |
| --- | --- |
| 0 | The project is valid. |
| 1 | A flag is incorrect, or the project is not valid. |

### One check in each policy

Each policy is one check that Konstapel assesses independently. Kyverno
reports all validations of one `ValidatingPolicy` as one result. When one
validation fails, Kyverno does not report the other validations of the
same policy. Thus a project does not use sibling validations. Write one
policy with one validation for each check. Give each policy its own
`ruleID` and `checkID`.

This error shows a policy with two validations:

```text
policy is not a single-validation check: spec.validations has 2 entries; Kyverno reports the validations of one policy as one result, so a failing validation hides the results of the others. Write one policy with one validation for each independently assessed check, each with its own ruleID and checkID
```

Move the second validation into a new policy, and add the policy to
`bundle.yaml`. A format v2 descriptor has the same rule.

### Fixture manifest

Each policy has a fixture manifest, `tests/<policy>/tests.yaml`. The
policy name is the directory name. This is the manifest of the example
check:

```yaml
format: konstapel.policy.bundle.tests/v1
configurations:
  - name: team-and-owner
    parameters: parameters.json
    pass: [pass.yaml]
    fail: [fail.yaml]
invalidParameters:
  - name: undeclared-member
    parameters: invalid-undeclared-member.json
    error: property "values" is not declared
```

| Field | Meaning |
| --- | --- |
| `format` | `konstapel.policy.bundle.tests/v1` |
| `configurations` | One or more named configurations. Each name is a DNS label. |
| `configurations[].parameters` | A JSON file with the parameter values of a profile. A policy with a parameter schema must have it. A policy without a schema must not have it. |
| `configurations[].pass` | YAML files of resources that must pass the check |
| `configurations[].fail` | YAML files of resources that must fail the check |
| `invalidParameters` | Parameter values that Konstapel must refuse. Only a policy with a parameter schema has them. |
| `invalidParameters[].error` | Optional. Text that the error must contain. |

These rules apply:

- The manifest is one plain YAML document. Konstapel refuses anchors,
  aliases, merge keys, explicit tags, repeated keys and unknown fields.
- A file name is a clean relative path below the directory of the manifest.
- Each check has at least one resource that must pass and one resource that
  must fail. Each configuration has at least one resource.
- A policy with a parameter schema has at least one `invalidParameters`
  entry. Konstapel calculates the effective parameters of the entry and
  renders the policy. One of these steps must fail. If the entry has an
  `error` text, the error must contain it.
- Each file below `tests/` is a file of a manifest. Konstapel refuses each
  other file. It also refuses symbolic links.
- A resource file contains one or more YAML documents. Each document is one
  resource with `apiVersion`, `kind` and `metadata.name`. A list kind is
  not allowed. Kyverno uses the namespace `default` for a resource without
  a namespace, and Konstapel does the same.
- In one configuration, each resource has a different namespace or name.
  This rule also applies to two resources of different kinds. The Kyverno
  CLI does not use the kind to find the result of a resource.

| Limit | Value |
| --- | --- |
| Manifest | 65536 bytes |
| Policy file or resource file | 1 MiB |
| Files below `policies/`, `schemas/` and `tests/` | 1024 files and 64 MiB |
| Configurations of one policy | 32 |
| `invalidParameters` of one policy | 32 |
| Resources of one configuration | 256 |
| `error` text | 512 bytes |

### Command `bundle test`

`konstapel bundle test` makes the checks of `validate` for the policies and
the fixtures. Then it does these steps for each configuration:

1. It calculates the effective parameters from the parameter file and the
   schema (refer to [Defaults](#defaults)).
2. It renders the policy with the renderer of the controller. The policy
   gets the effective parameters in `variables.params` and the fields that
   Konstapel owns. The test rendering uses the mode `Audit`, all namespaces
   and a fixed test identity.
3. It gives the rendered policy and the resources to `kyverno test`. A
   resource passes the test only when Kyverno reports its expected result.

The command shows the result of each resource. It writes `test-result.json`
in the project directory. It also writes the file when a resource does not
have its expected result.

| Exit status | Meaning |
| --- | --- |
| 0 | Each resource has its expected result. The result passed. |
| 1 | A flag is incorrect, or the project is not valid. Or the Kyverno CLI is missing, not supported or failed. Or a resource does not have its expected result. |

When the project is not valid, or Kyverno is missing or fails, the command
writes no result. The message then shows `test-result.json was not
changed.`.

Kyverno reports these results for a resource:

| Result | Meaning |
| --- | --- |
| `pass` or `fail` | Kyverno evaluated the resource with the policy. |
| `excluded` | The policy does not apply to the resource. This result is never an expected result. |
| `error` | The evaluation failed, for example with a CEL error. |

### Test toolchain

The test command needs the Kyverno CLI 1.19.2. This is the CLI of the
Kyverno release v1.19.2. Install it in `PATH`. Konstapel does not download
it.

Before a test, the command runs `kyverno version`. It refuses each other
version. This error shows a missing tool:

```text
Kyverno CLI toolchain: kyverno not found: install exactly the Kyverno CLI 1.19.2 (the kyverno program of the Kyverno release v1.19.2) in PATH; see docs/policy-bundles.md#test-toolchain. Konstapel does not download it
```

In the Konstapel repository, Devbox installs this version. The Devbox
environment also sets `KONSTAPEL_REQUIRE_KYVERNO`. With this variable, a
missing Kyverno CLI fails the Go tests that run it.

In an independent repository, install the Kyverno CLI manually:

1. Find the archive for your platform in the table below.
2. Download the archive from the Kyverno release v1.19.2:

   ```sh
   curl -fLO https://github.com/kyverno/kyverno/releases/download/v1.19.2/kyverno-cli_v1.19.2_linux_x86_64.tar.gz
   ```

3. Compare the SHA-256 of the archive with the value in the table:

   ```sh
   echo '357eaf1df8bc24ddd5a73979fadeaae6a032e8710f11af264229756e4956bf4a  kyverno-cli_v1.19.2_linux_x86_64.tar.gz' | sha256sum -c -
   ```

4. Extract the `kyverno` program into a directory in `PATH`, for example
   `/usr/local/bin`.
5. Run `kyverno version`. The output must show `Version: 1.19.2`.

| Archive | SHA-256 |
| --- | --- |
| `kyverno-cli_v1.19.2_linux_x86_64.tar.gz` | `357eaf1df8bc24ddd5a73979fadeaae6a032e8710f11af264229756e4956bf4a` |
| `kyverno-cli_v1.19.2_linux_arm64.tar.gz` | `250f2a02f143d5c6425e686b13c130d3a3ba7372dba6a7210d599d1b0dd12e92` |
| `kyverno-cli_v1.19.2_darwin_x86_64.tar.gz` | `b645654ab8e65bd4aa64de9228e274b388bab19b3404a4e9af70174b3d5ad230` |
| `kyverno-cli_v1.19.2_darwin_arm64.tar.gz` | `7915c03c613c22363a100adb3da8d06f2e2626d9d21a98b97f921795ffdc536f` |

On macOS, use `shasum -a 256 -c -` in place of `sha256sum -c -`. The
SHA-256 values come from the GitHub release of Kyverno v1.19.2. The
`native-smoke` workflow installs the CLI with these steps on each supported
platform (refer to [Native installation](#native-installation)).

The command runs Kyverno with these limits:

- Kyverno gets a new empty `HOME`. Konstapel removes `KUBECONFIG`,
  `DOCKER_CONFIG` and the proxy variables of your environment.
- Konstapel sets each proxy variable to a local address that refuses each
  request. A policy that sends an HTTP request makes the test fail with a
  network error. Kyverno can look up a host name before it refuses the
  request. To prevent all network access, run the test in an environment
  without a network.
- Each `kyverno test` run must stop in 5 minutes.

### Fixture result

`test-result.json` has the format `konstapel.policy.bundle.test-result/v1`.
Konstapel writes it as JSON with indentation and a fixed member order. It contains no time, no
duration, no host name and no absolute path. Thus the same inputs and the
same results give the same bytes. Do not edit the file. Konstapel refuses a
result that is not in this form.

| Member | Meaning |
| --- | --- |
| `bundle` | The name and the version of the bundle |
| `parameterContract` | The parameter contract of the rendering, `konstapel.policy.parameters/v1` |
| `kyverno` | The Kyverno CLI version, `1.19.2` |
| `inputs` | The path and the SHA-256 of `bundle.yaml` and of each file below `policies/`, `schemas/` and `tests/`, in path order |
| `policies[].source` | The SHA-256 of the policy file |
| `policies[].configurations[].effective` | The SHA-256 of the canonical JSON of the effective parameters |
| `policies[].configurations[].policy` and `rendered` | The name of the rendered policy, and the SHA-256 of its JSON |
| `policies[].configurations[].cases` | The file, the document index, the resource, the expected result and the result of each resource. `reason` gives the Kyverno report when the result is not the expected result. |
| `policies[].invalidParameters` | The error with which Konstapel refused each invalid-parameter fixture |
| `passed` | `true` when each resource has its expected result |

The OSCAL documents, `bundle.lock` and the license files are not inputs.
No OSCAL document changes the selection of the fixtures, the rendered
policies, the expected results or the results. This applies to the profile,
each local import, each locked copy and each mapping. Thus a change of an
OSCAL document does not make the fixture result stale. `bundle test` loads
the profile and the mappings before it runs the fixtures. A document that
does not load stops the command. Its content is not part of the result.
`validate` and the build examine the OSCAL documents (refer to
[Fixture evidence and build validation](#fixture-evidence-and-build-validation)).

### Stale and failed results

A distributable build accepts only a current result that passed. The
build (refer to [Build a bundle](#build-a-bundle)) does not run Kyverno for
this check. It prepares the
project again and compares the result with these items:

- The SHA-256 of each input file, and the list of the input files
- The effective parameters and the rendered policy of each configuration,
  and the refusal of each invalid-parameter fixture
- The parameter contract and the supported Kyverno CLI version

A difference makes the result stale. Thus a changed policy, schema,
fixture, effective configuration or renderer makes the result stale. A
new Konstapel build that renders a policy in a different way also makes
the result stale. Run `konstapel bundle test` again.

This error shows a stale result:

```text
stale fixture result: test-result.json is not for the current project; run konstapel bundle test again:
  tests/require-labels/parameters.json changed
```

A result that records a resource without its expected result is a failed
result. The build refuses it. A missing result also stops the build.

### Fixture evidence and build validation

The fixture result and the build give different evidence:

- The policy fixture evidence covers the policy behavior. This is the
  fixture result of `konstapel bundle test`.
- The fresh build validation covers the OSCAL resolution, the mappings and
  the compatibility of the export.

Each build resolves the complete import closure again from the commit and
examines it. It does not use the resolution of an earlier build. The
resolution record of each baseline gives the size and the SHA-256 of each
document of the closure. The build record check binds these values to the
bundle. The provenance names the content digest of the bundle, and this
digest includes these values. Thus the provenance binds the closure
transitively (refer to
[Transitive binding of the OSCAL closure](#transitive-binding-of-the-oscal-closure)).

A build can use a fixture result again after a change of an OSCAL
document. That fixture result does not test the changed OSCAL content. A
change of a local OSCAL file needs a fresh validation. The change makes the
fixture result stale only when it changes an input of the fixtures (refer
to [Fixture result](#fixture-result)). No OSCAL document is such an input.
A change of `bundle.yaml`, for example a new `version`, makes the result
stale.

### Local tests and the live engine

A local test shows how the pinned Kyverno CLI evaluates the rendered
policies with your resources. It does not show these items:

- The admission behavior of a Kyverno installation in a cluster, for
  example `Deny`
- The permissions of Kyverno, for example the permissions of its reports
  controller (refer to
  [Kyverno permissions for official bundles](integration/kyverno-rbac.md))
- The background reports and the policy reports of Kyverno
- The namespace selection of a binding
- The evidence that Konstapel collects from the reports

The release acceptance of a bundle examines these items in a cluster.

## Build a bundle

> **Status.** Partial. Task 5.2 of `enable-independent-bundle-authoring`
> adds `konstapel bundle build` to the standalone `konstapel` program.
> Task 5.3 adds the push of a built bundle (see
> [Push a bundle](#push-a-bundle)). Task 5.5 adds the provenance predicate
> of a build. No release contains these commands.

`konstapel bundle build` makes the distributable bundle of a project. The
result is a format v2 bundle in an OCI image layout. The command uses no
cluster and no network. It does not push, sign or attest the bundle. It
writes the unsigned provenance predicate `provenance.json` of the build
next to the layout (refer to
[Provenance of a format v2 bundle](#provenance-of-a-format-v2-bundle)).

Do these steps:

1. Run `konstapel bundle test` in the project.
2. Commit the project in your Git repository.
3. Build the bundle into a new directory:

   ```sh
   konstapel bundle build --out /tmp/acme-labels-0.1.0 acme-labels
   ```

Without a project directory, the command uses the current directory. The
output directory must not exist. The command writes the layout into a
temporary directory and verifies it. Then it writes the provenance
predicate and moves the directory to the output directory. Thus the output
directory exists only with a verified layout and its predicate. The command
shows the manifest digest and the path of the predicate.

| Exit status | Meaning |
| --- | --- |
| 0 | The command built and verified the bundle. |
| 1 | A flag is incorrect, or the command did not build a bundle. The message then shows `No bundle was built.`. |

### Source of a build

A distributable build takes its source identity from a Git commit. It does
not make a source identity for files that you did not commit. These rules
apply:

- The project directory must be in a Git work tree. Git must be in `PATH`.
- The repository must use SHA-1 object names, because `source.revision` is
  a commit of 40 characters.
- The commit `HEAD` must contain the project directory.
- No file below the project directory can be different from `HEAD`. The
  command refuses a changed, staged, removed or untracked file, and it
  names each file. Git does not show an ignored file. The build does not
  read it.
- The command reads the project files from the Git objects of `HEAD`. It
  does not read them from the work tree.
- The command reads `test-result.json` from the project directory. It does
  not examine the Git state of this file. The fixture gate examines its
  content. Thus you can commit the file, or you can add it to `.gitignore`.
- `source.revision` is the commit `HEAD`. The time of each archive entry is
  the committer time of this commit.
- Files outside the project directory have no effect. A change outside the
  project directory does not stop the build.

The build reads only these files of the commit: `bundle.yaml`,
`bundle.lock`, `LICENSE`, `NOTICE` and the files below `policies/`,
`schemas/`, `oscal/`, `tests/` and `licenses/`. A symbolic link or a
submodule in these files stops the build.

The path of the project directory in the repository can contain only
letters, digits, `.`, `_`, `-` and `/`. The provenance names this path in a
URI without escapes. This rule does not replace the other path checks. The
build also refuses a path that is not clean, a symbolic link and a
submodule. The verifier also refuses a definition path with a `..` or `.`
element and an absolute definition path.

### Gate of a build

The command refuses the build for these conditions:

- A problem that `bundle.LoadProject` finds in the commit (refer to
  [Load a project](#load-a-project)).
- An unresolved mapping placeholder (refer to
  [Unresolved mapping placeholders](#unresolved-mapping-placeholders)).
- No `LICENSE` file. Konstapel does not write a license for you.
- A missing, stale or failed `test-result.json` (refer to
  [Stale and failed results](#stale-and-failed-results)). The command
  compares the result with the committed inputs. It does not run Kyverno.
- An import lock that does not agree with the profiles and the local copies
  (refer to [Offline use of the lock](#offline-use-of-the-lock)).
- A baseline profile that the pinned resolver cannot resolve offline, or a
  mapping that the resolved catalog does not support (refer to
  [Named baselines](#named-baselines)).
- A component definition that the C2P conversion of the export refuses. For
  example, it is not OSCAL 1.1.3, or it does not agree with the OSCAL 1.1.3
  schema. It can also state a different `Framework_Short_Name` for a
  baseline. Refer to
  [OSCAL versions and the C2P conversion](#oscal-versions-and-the-c2p-conversion).

The command needs the pinned OSCAL resolver (refer to
[Install the resolver](#install-the-resolver)). It does not need the
Kyverno CLI.

### Artifact layout

The output directory is an OCI image layout:

```text
/tmp/acme-labels-0.1.0/
  oci-layout
  index.json        one manifest with the artifact type application/vnd.konstapel.policy.bundle.v2+json
  blobs/sha256/     the manifest, the empty config and the layer
  provenance.json   the unsigned provenance predicate (not a blob, not pushed)
```

The manifest has the shape of [OCI layout](#oci-layout). Its artifact type
is `application/vnd.konstapel.policy.bundle.v2+json`. The layer contains
this tree:

```text
bundle.json                         descriptor (format konstapel.policy.bundle/v2)
content/                            the project directory
  policies/                         each file below policies/ (role policy)
  schemas/                          each file below schemas/ (role schema)
  tests/                            each file below tests/ (role test)
  oscal/                            the OSCAL documents of the baselines
  baseline-<name>.catalog.json      resolved catalog of each baseline (role resolved-catalog)
  baseline-<name>.resolution.json   resolution record of each baseline (role resolution)
  test-result.json                  fixture result (role test)
  build.json                        build record (role provenance)
  SHA256SUMS                        SHA-256 of each other content/ file (role checksums)
LICENSE                             role license
NOTICE                              if the project has it (role license)
licenses/                           each file below licenses/ (role license)
```

These rules apply:

- The project file `<path>` is at `content/<path>`. Thus relative
  references between the files stay valid. The paths of a resolution
  record and the `source-profile` link of a resolved catalog are relative
  to `content/`.
- The OSCAL documents are the documents of the profile closure of each
  baseline and the component definitions of its mappings. A document in
  `oscal/` that no baseline uses is not in the bundle.
- Each OSCAL document has the role `profile`, `catalog`,
  `component-definition` or `resolved-catalog`. The descriptor lists each
  OSCAL document in `oscal` with its OSCAL version.
- The locked copies in `oscal/imports/` are in the bundle. `bundle.lock` is
  not in the bundle. Each resolution record gives the URL of each locked
  copy.
- `bundle.yaml` is not in the bundle. The descriptor contains its data. The
  build record contains its SHA-256.
- The descriptor takes `name`, `version`, `source.repository`, `scope`,
  `compatibility`, `parameterContract`, the policies and the baselines from
  `bundle.yaml`. `source.revision` is the commit.

### Build record

The build record `content/build.json` has the format
`konstapel.policy.bundle.build/v1`. Example:

```json
{
  "format": "konstapel.policy.bundle.build/v1",
  "bundle": {
    "name": "acme-labels",
    "version": "0.1.0"
  },
  "source": {
    "repository": "https://git.example.com/acme/policies",
    "revision": "<40-hex commit>",
    "path": "acme-labels",
    "time": "2026-01-02T03:04:05Z",
    "definition": "<sha256 of bundle.yaml>"
  },
  "tools": {
    "konstapel": "0.7.0",
    "resolver": {
      "name": "oscal-cli",
      "version": "3.2.0",
      "library": "7.2.0"
    },
    "kyverno": "1.19.2"
  }
}
```

| Member | Meaning |
| --- | --- |
| `bundle` | The name and the version of the bundle |
| `source.repository` and `source.revision` | The values of the descriptor |
| `source.path` | The project directory, relative to the top of the repository. `.` is the top. |
| `source.time` | The committer time of the commit, RFC 3339 in UTC |
| `source.definition` | The SHA-256 of `bundle.yaml` in the commit |
| `tools.konstapel` | The version of the `konstapel` program |
| `tools.resolver` | The OSCAL profile resolver of all baselines |
| `tools.kyverno` | The Kyverno CLI version of the fixture result |

The record is JSON with the members in the order of the example, an indent
of two spaces and a final newline. It contains no host name, user name,
absolute path or build time. A reader refuses another format by its name.
It also refuses unknown members, repeated keys, a different encoding and
incorrect values.

### Deterministic output

The same commit, the same fixture result and the same tools give the same
bytes. Thus they also give the same manifest digest. The location of the
checkout, the working directory, ignored files and files outside the
project directory have no effect. A different version of `konstapel`, of
the resolver or of the Kyverno CLI can give different bytes.

### Verification of a built layout

The command verifies the archive before it writes the layout. It verifies
the written layout again. This verification does not use the resolver,
Kyverno or Git. It checks these items:

- The OCI layout, the manifest, its artifact type and the archive. Each
  file of the archive is in the inventory with its size and SHA-256. The
  inventory has no file that is not in the archive.
- The build record names the bundle and the source of the descriptor.
- The fixture result passed for this bundle. Its inputs are the files below
  `content/policies/`, `content/schemas/` and `content/tests/`, and
  `bundle.yaml` with the SHA-256 of the build record. No other file is
  below these directories.
- The resolution record of each baseline agrees with its resolved catalog,
  its source documents and the resolver of the build record.
- The content validation of the controller accepts the bundle. It verifies
  the policies and, without the resolver, the baselines (refer to
  [Baseline selection at runtime](#baseline-selection-at-runtime)).

### Verification of the build function

The tests in `internal/bundle/projectbuild` and `internal/authorcmd` use
Git, the pinned resolver and the Kyverno CLI. They check these items:

- Two builds of one commit give the same bytes. A clone in a different
  directory also gives the same bytes. The clone has ignored files in the
  project and untracked files outside the project. Its build uses a
  different working directory.
- The complete inventory with the roles, and the descriptor. Also the
  artifact type in the manifest and in the index, the archive entries, the
  build record and `SHA256SUMS`.
- A changed local import of the profile closure. A change that is not
  committed stops the build. A committed change gives a new manifest digest,
  a resolution record with the new SHA-256 and a provenance of the new
  commit.
- The refusal of a directory outside Git and of a repository without a
  commit. Also the refusal of a SHA-256 repository, a commit without the
  project, a committed symbolic link and a missing Git program.
- A changed profile, a changed locked copy with its lock entry and a
  changed mapping with the same fixture result. Each build resolves the
  closure again. It gives the new SHA-256 in the resolution record, a new
  content digest in the provenance and the same test materials. A locked
  copy with other bytes than its lock entry stops the build.
- The refusal of a changed, staged, removed or untracked file. A change
  outside the project directory and an ignored file do not stop the build.
  The build reads the committed bytes when the Git index hides a change.
- A fixture result in Git, a fixture result that Git ignores and an
  untracked fixture result.
- The refusal of an unresolved placeholder and of a missing `LICENSE`.
  Also the refusal of a missing, stale, failed or edited fixture result, an
  incorrect lock and an incorrect mapping.
- An output directory that exists. The command does not change it.
- A changed layer blob, and a format v1 artifact type on a format v2
  layout.
- Archives that a person packed again with a changed file. The file is the
  resolved catalog, a source catalog, the policy, a fixture, the build
  record, the fixture result or a mapping. Also an archive with an added
  file.
- The strict reader of the build record.
- The runtime readers accept a built bundle: the layout verification, the
  content validation, the baseline reader and the content cache.
- The provenance predicate: the documented project form and the same bytes
  for the same payload. The verifier of the cluster accepts the predicate.
  Also the refusal of a build record or a fixture result that does not
  agree with the payload. Also the refusal of a project path with other
  characters.

The tests of the kubectl plugin and of the runtime image make sure that
they do not have the `bundle build` command or
`internal/bundle/projectbuild`.

[Push a bundle](#push-a-bundle) describes the push of the layout. Not
verified: a real organization repository and real CCM content. Task 7.1 used
an independent test repository, a NIST catalog and a custom catalog. A test
with real CCM content needs a license that allows it (issue #818).

## Push a bundle

> **Status.** Partial. Task 5.3 of `enable-independent-bundle-authoring`
> adds `konstapel bundle push` to the standalone `konstapel` program. No
> release contains this command. After the push, sign the digest and attest
> the provenance of the build (refer to
> [Sign a pushed bundle](#sign-a-pushed-bundle)).

`konstapel bundle push` sends a built bundle to an OCI registry. It does not
sign the bundle. It does not configure trust in a cluster. It does not apply
a profile. These are separate steps.

Do these steps:

1. Build the bundle (refer to [Build a bundle](#build-a-bundle)).
2. Put the registry credential in the environment:

   ```sh
   export BUNDLE_REGISTRY_USERNAME=...
   export BUNDLE_REGISTRY_PASSWORD=...
   ```

3. Push the layout:

   ```sh
   konstapel bundle push --repository registry.example.org/acme/labels /tmp/acme-labels-0.1.0
   ```

4. Record the manifest digest that the command shows. Sign this digest, not
   the tag (refer to [Sign a pushed bundle](#sign-a-pushed-bundle)).

| Exit status | Meaning |
| --- | --- |
| 0 | The tag names the bundle, and the bundle reads back with the same bytes. |
| 1 | A flag is incorrect, the push failed, or the command or the registry refused the push. |

### Order of the push

The tag is the version of the bundle. The command does these steps in this
order:

1. It verifies the layout with the checks of the build (`projectbuild.Verify`).
   It keeps the bytes that it verified and sends only these bytes. It does not
   build the bundle again and it does not change a byte.
2. It reads the version tag. If the tag names a different manifest, the
   command stops. It writes nothing.
3. It pushes the empty config blob and the layer blob. It pushes each blob
   only if the registry does not have it.
4. It pushes the manifest by digest, only if the registry does not have it.
5. It pushes the version tag last. It reads the tag again immediately before
   this push.
6. It reads the tag again. The tag must name the manifest digest.
7. It reads the bundle back by digest through `registry.Client.Fetch`, the
   adapter that the controller also uses. The manifest and the layer must be
   equal to the bytes that it verified.

The command does not push a publication record, a signature, an attestation
or another referrer. It does not remove a tag or move a tag. `publish.Push`
holds this function. It uses the registry session and the helper functions
of the official publication (refer to
[Write-once publication](#write-once-publication)).

| Registry state | Result |
| --- | --- |
| The tag does not exist | The command pushes all missing parts and then the tag. It shows `Pushed bundle NAME VERSION to REPOSITORY:VERSION.` |
| The tag names the same manifest | The command pushes only missing parts. It shows `was already pushed` or `The missing parts were pushed.` A new run after a failure is therefore safe. |
| The tag names a different manifest | The command refuses the push and writes nothing. It shows both digests. Build the change as a new version. |
| A different client writes the tag at the same time | The command refuses the push. It does not move the tag back. Examine the repository manually. |

### Retries

The command runs the full sequence again after a temporary failure. A
temporary failure is a server error, a rate limit, a network error, or a
bundle that the registry does not show yet. The command makes at most three
attempts. It waits 2 seconds before the second attempt, and two times as
long before the next one. Each attempt pushes only the missing parts.

These failures stop the command immediately:

- A different manifest under the tag
- A credential that the registry refuses, or a missing credential
- A TLS trust error or a credential scope error
- Different bytes at the read back

After a failure, run the command again with the same layout.

### Credential and TLS

The command reads the registry credential only from the environment
variables `BUNDLE_REGISTRY_USERNAME` and `BUNDLE_REGISTRY_PASSWORD`. The
official publication and `bundlerelease` use the same variables. These rules
apply:

- Both variables must be set. The command does not push without a
  credential.
- No flag holds the credential.
- The command removes the two variables from its environment after it reads
  them.
- The command sends the credential only to the registry host of
  `--repository`. It refuses a token service on a different origin
  (`ErrCredentialScope`).
- The command removes the credential from each error message. This also
  applies to a message that the registry sends back.
- The read back uses the same credential, because a private registry can
  refuse an anonymous read. The command does not examine anonymous access.

The command uses TLS with the system trust store. To trust a private CA for
one run, set `SSL_CERT_DIR` to a directory that holds the CA certificate.
Plain HTTP and TLS without verification are not possible.

The command does not read a kubeconfig file. It does not send a request to a
Kubernetes API server.

### Sign a pushed bundle

Signing is a separate step. `konstapel bundle push` never signs. Sign the
reference that the command shows. Then attest the provenance predicate of
the build for the same reference. This reference holds the digest. Never
sign the tag. Use the pinned Cosign (refer to
[The two signing methods](#the-two-signing-methods)):

```sh
ref=registry.example.org/acme/labels@sha256:<manifest digest>
# Public key
cosign sign --key cosign.key --tlog-upload=false --use-signing-config=false "$ref"
cosign attest --key cosign.key --tlog-upload=false --use-signing-config=false \
  --type slsaprovenance1 --predicate /tmp/acme-labels-0.1.0/provenance.json "$ref"
# Keyless, with your own OIDC identity
cosign sign --yes "$ref"
cosign attest --yes --type slsaprovenance1 --predicate /tmp/acme-labels-0.1.0/provenance.json "$ref"
```

Cosign stores the signature and the attestation as Sigstore bundle v0.3
referrers of the digest. The registry must support the OCI referrers API or
the referrers tag schema (refer to [What the registry must provide](#what-the-registry-must-provide)).
The cluster requires the two proofs from the same key or the same identity.
Do not use the identity of the official release workflow or its
credentials.

Konstapel does not sign a project bundle. You can sign it keyless with
your own OIDC identity. The cluster rule then names your issuer and your
identity. You can also sign keyless in your own GitHub Actions workflow.
The job needs the `id-token: write` permission. For this workflow, write
the rule with these values:

- `issuer` is `https://token.actions.githubusercontent.com`.
- `identity` is the exact identity of your workflow, for example
  `https://github.com/<owner>/<repo>/.github/workflows/bundle.yml@refs/heads/main`.
  It is the subject alternative name of the signing certificate. For a
  reusable workflow, it is the identity of the reusable workflow.
- `provenance.builder` is the builder ID of `konstapel bundle build`. The
  provenance of the build does not change.

These conditions apply:

- The cluster accepts the proofs only from this issuer, this workflow file,
  this repository and this ref. A pattern or a wildcard is not possible.
  The rule has no default identity.
- The source configuration refuses a rule with this issuer and the builder
  ID of the build if the identity names no GitHub Actions workflow. It also
  refuses a rule with this issuer and another builder that is not a
  workflow. The validation is atomic, so the complete revision of the
  configuration becomes invalid.
- A rule for a project bundle never needs the identity of the official
  release workflow. A rule of the official release workflow names that
  workflow as the builder. Thus it refuses the provenance of
  `konstapel bundle build`.
- Unit tests examine these rules with a virtual Sigstore instance
  (`TestProjectProvenanceGitHubActionsKeyless`,
  `TestProjectProvenanceMixedRules`, `TestGitHubActionsProjectPublisher`).
  No test examines them with a real GitHub Actions run, the Cosign CLI or a
  live cluster.
- The cluster also accepts keyless proofs of an issuer other than GitHub
  Actions. A unit test examines them (`TestProjectProvenanceKeyless`). No
  test examines them with the Cosign CLI or in a live cluster.

### Provenance of a format v2 bundle

`konstapel bundle build` writes `provenance.json` next to the layout. The
file is the SLSA provenance predicate of the build in the project form of
[Bundle provenance v1](#bundle-provenance-v1). The command makes it only
from the verified payload:

- The source repository and the commit come from the descriptor and the
  build record.
- The path and the SHA-256 of `bundle.yaml` come from the build record.
- The test materials are the fixture result and each fixture file that the
  test run read. They do not state a test of the OSCAL documents.
- The content material covers each OSCAL document of the bundle and each
  resolution record. The predicate does not name the documents of the
  import closure as materials. It binds them transitively (refer to
  [Transitive binding of the OSCAL closure](#transitive-binding-of-the-oscal-closure)).
- The tool materials are the `konstapel` program, the Kyverno CLI and the
  OSCAL CLI with the versions of the build record. Cosign is not a tool
  material, because the signature is a separate step after the build.
- The builder ID is
  `https://github.com/backend-bunny/Konstapel/blob/main/docs/policy-bundles.md#build-a-bundle`.
  This ID identifies the build program `konstapel bundle build`. It does
  not identify a publisher or a trusted signer. Each author who uses the
  command writes the same builder ID.

The contract allows at most 1024 materials. A build that needs more
materials fails with `too many provenance materials`, and it writes no
layout. The build does not omit a material. Use fewer fixture files.

The command refuses the build when the build record or the fixture result
does not agree with the payload. For example, it refuses another commit,
another `bundle.yaml` digest, another test file or a failed result. Then it
writes no layout. Before it writes the file, the command examines the
predicate with the verifier of the cluster.

The file is not a blob of the layout. A push does not send it, and it does
not change the manifest digest. The command does not sign the file. Attest
it for the pushed digest with `cosign attest` (refer to
[Sign a pushed bundle](#sign-a-pushed-bundle)). The predicate contains no
time, host or person. Thus the same payload gives the same file.

The predicate does not name a subject. `cosign attest` binds it to the
digest of the reference. The cluster requires that this subject is the
pinned digest. It also requires that the content digest of the predicate
is the content digest of the payload. Thus the cluster refuses a predicate
that you attest for another bundle.

### Transitive binding of the OSCAL closure

The provenance does not list each document of the OSCAL import closure as
a material. It binds the closure transitively. Each link of this chain
binds the next link:

1. The resolution record of each baseline gives the path, the size and the
   SHA-256 of each document of the closure. The closure contains the
   profile, each local import and each locked copy.
2. The inventory of the descriptor gives the size and the SHA-256 of each
   payload file. The closure documents and the resolution records are
   payload files.
3. The content digest is the SHA-256 of the canonical inventory. The
   `bundle-content` material of the provenance names this digest.
4. The layer contains the payload. The manifest names the layer by its
   digest. The manifest digest is the digest of the pushed artifact.
5. The signature and the attestation name the manifest digest as their
   subject.

`konstapel bundle build` makes the chain and examines it:

- The resolver reads each closure document from the private export of the
  commit. The resolution record gives the SHA-256 of the bytes that the
  resolver read.
- The build reads each closure document again and compares it with the
  resolution record. The payload gets these bytes. A document that changed
  after the resolver read it stops the build.
- The build examines the payload with the build record check. Before it
  writes `provenance.json`, it examines the predicate with the verifier of
  the cluster.

The cluster examines the same chain before it accepts the bundle. It
refuses each change that does not also change the next link:

| Changed | Not changed | Refusal |
| --- | --- | --- |
| A closure document | Its resolution record | `ErrProvenanceMaterial`: the source "does not match its resolution record" |
| A closure document or a resolution record in the layer | The inventory | `ErrContent`: the file "does not match inventory" |
| A closure document and its resolution record | The content digest of the provenance | `ErrProvenanceMaterial`: the "attested content digest" is not the content digest of the payload |
| The layer, after the build | The manifest | `ErrContent`: the "layer is not" the layer of the manifest |
| The content, after the build | The proofs for the digest of the build | `ErrNoValidProof` and `ErrSubject` |
| The content and the proofs, after the build | The predicate of the build | `ErrProvenanceMaterial`: the "attested content digest" is not the content digest of the payload |
| The subject of the attestation | The pinned manifest digest | `ErrNoValidProof` and `ErrSubject` |

`TestProjectTransitiveBinding` in `internal/bundle/verify` examines each
link. `TestBuildBindsTheResolvedBytes` in `internal/bundle/projectbuild`
examines the comparison of the build. The owner accepted this transitive
binding for 0.7.0 on 2026-12-26. The format of the provenance did not
change for it.

### Trust a pushed bundle in a cluster

A platform administrator configures the cluster. `konstapel bundle push`
does not change the cluster. Use the steps of
[Private registry setup](#private-registry-setup) with these values:

- `name` is the bundle name from `bundle.yaml`.
- `repository` is the value of `--repository`.
- `credentialSecret` holds a read-only pull credential. Do not use the push
  credential.
- `ca` holds the private CA of the registry, if necessary.
- `publisher` names your public key and its fingerprint, or your keyless
  issuer and identity. For the GitHub Actions issuer, the identity is the
  exact identity of your workflow (refer to
  [Sign a pushed bundle](#sign-a-pushed-bundle)).
- `publisher.provenance.sourceRepository` is `source.repository` of
  `bundle.yaml`.
- `publisher.provenance.builder` is the builder ID of
  `konstapel bundle build`:
  `https://github.com/backend-bunny/Konstapel/blob/main/docs/policy-bundles.md#build-a-bundle`.

The cluster accepts the bundle only when the signature and the attestation
name the pinned digest and come from the key or the identity of
`publisher`. The builder ID identifies the build program, not a publisher
or a signer. It does not give trust. The rule of an official
bundle does not accept a project bundle. A project rule does not accept the
identity of the official release workflow.

A profile then pins the manifest digest that the push showed. To write the
profile, refer to [Generate a profile](#generate-a-profile).

### Verification of the push function

The tests in `internal/bundle/publish` (`push_test.go`) use an in-process
fault registry. They check these items:

- The order of the writes and the tag as the last write. The command writes
  only the config, the layer, the manifest and the tag. There is no referrer
  and no other tag. The returned digest is the SHA-256 of the manifest bytes.
- A second push of the same bytes writes nothing. A push after a partial
  push writes only the missing parts.
- The command refuses a different manifest under the tag before a write. It
  also refuses a tag that a different client creates or moves during the
  push. It never pushes the tag over this tag.
- The command tries again after one temporary failure, and the second
  attempt finds the parts of the first attempt. The number of attempts has a
  limit. The command tries again when the registry does not show the bundle
  yet. It does not try again after a refused credential or different bytes
  at the read back.
- A missing credential sends no request. The error does not show a
  credential that the registry sends back. The command refuses tampered
  bytes before a request.

The tests in `internal/authorcmd` (`push_test.go`) build a bundle with the
pinned tools and push it to an in-process go-containerregistry registry
over TLS with Basic credentials. They check these items:

- The output: the digest, the reference and the read back. The tag serves
  the manifest bytes of the layout, and their SHA-256 is the shown digest.
  The layer blob is the layer of the layout.
- The tag list has only the version. The referrers list is empty.
- The layout does not change.
- The second push, a conflict with a different manifest, a refused
  credential, a missing credential and a tampered layout. A missing
  credential and a tampered layout send no request.
- The output never holds the credential. The variables are not in the
  environment after the push.
- A kubeconfig that points to a test API server receives no request.

The tests of the kubectl plugin and of the runtime image make sure that
they do not have the `bundle push` command or `internal/bundle/publish`.

`TestExternalProjectProvenance` in `internal/authorcmd` builds a project
and pushes it to the same registry. Then it adds a signature and an
attestation of `provenance.json` with a test key, in the layout of Cosign.
The retrieval and the verifier of the controller accept the bundle. They
refuse an attestation of another digest, an untrusted key, a changed
`bundle.yaml` digest and the rule of the official release workflow. The
test `TestLiveBundlesExternalProject` of the `bundles` acceptance group
signs and attests with the pinned Cosign CLI. A controller in the test
process then delivers the bundle (refer to
[Bundle acceptance](#bundle-acceptance)).

Not verified: a real registry product other than the Distribution registry
of the acceptance tests, and an installed controller release (task 7.1).

## Generate a profile

> **Status.** Partial. Task 3.4 of `enable-independent-bundle-authoring`
> adds `konstapel bundle profile` to the standalone `konstapel` program.
> The command reads only a local OCI image layout. It does not read a
> pushed bundle from a registry. No release contains this command.

`konstapel bundle profile` writes a ComplianceProfile proposal for a built
bundle. The proposal is a YAML file for review. The command uses no cluster
and no network. It does not apply the profile, and it does not write a
ComplianceBinding.

Do these steps:

1. Build the bundle (refer to [Build a bundle](#build-a-bundle)). Record
   the manifest digest. A push of this layout shows the same digest.
2. Write the parameter values of the checks into a values file:

   ```yaml
   require-labels:
     labels:
       - key: team
   ```

3. Generate the proposal:

   ```sh
   konstapel bundle profile --digest sha256:<digest> --baseline custom \
     --values values.yaml --out acme-labels-custom.yaml /tmp/acme-labels-0.1.0
   ```

4. Examine the proposal. Then apply it (refer to
   [Apply a reviewed profile](#apply-a-reviewed-profile)).

| Flag | Meaning |
| --- | --- |
| `--digest` | Necessary. The manifest digest of the layout. The proposal pins it in `spec.bundle.digest`. A different digest stops the command. |
| `--baseline` | Necessary. One named baseline of the bundle. The proposal records it in `spec.baseline`. |
| `--policy` | Optional. Select only this check. You can use the flag more than one time. |
| `--values` | Optional. A YAML or JSON file with one object of parameter values for each selected check. |
| `--name` | Optional. The `metadata.name` of the profile. The default is `<bundle>-<baseline>`. |
| `--out` | Optional. A new file for the proposal. The command does not replace a file. The default is standard output. |

| Exit status | Meaning |
| --- | --- |
| 0 | The command wrote the proposal. |
| 1 | A flag is incorrect, or the command did not write a proposal. The message then shows `No profile was generated.`. |

### Contents of a proposal

The command verifies the layout before it reads it. It uses the
verification of the content cache: the OCI layout, the inventory, the
content validation and the named baselines. Then it writes these items:

- `spec.bundle.name` is the bundle name, and `spec.bundle.digest` is the
  manifest digest.
- `spec.baseline` is the baseline of `--baseline`. Konstapel does not
  select a baseline for you.
- `spec.policies` lists each selected check by name. Without `--policy`,
  the command selects each check that the baseline maps. With `--policy`,
  it selects only the named checks.
- Each check with a parameter schema gets its effective values in
  `parameters`. The effective values are the supplied values and the
  defaults of the schema (refer to [Defaults](#defaults)). The controller
  uses the same function. Thus the written defaults give the same
  configuration as the supplied values alone.
- The exception eligibility of each check is `Forbidden`. Change it in the
  review if necessary.

The proposal has no selector for all checks. A later bundle version can map
more checks. A profile that pins the later digest still selects only the
listed checks. Generate a new proposal to select the new checks.

The summary names the checks that the baseline maps and that you did not
select. It also names the checks that the baseline does not map. A profile
with this baseline cannot select those checks.

### Problems that stop the command

The command writes no proposal for these problems. It reports all of them
together:

- A required value without a default is not supplied. The message names the
  check and the path of the value. The command does not write a registry, a
  credential, a permission or other value for you.
- A value does not agree with the schema. The message names the path.
- An unknown baseline. The message names the baselines of the bundle.
- A selected check that the bundle does not have, or that the baseline does
  not map. Also a check that you select two times.
- Values for a check that you do not select, or for a check without a
  parameter schema.
- A check that a binding cannot apply to namespaces, for example a check of
  cluster-scoped resources.
- A layout that fails the verification, a format v1 layout, or a layout
  with a different manifest digest.

### Apply a reviewed profile

The proposal is only a profile. The mode and the namespaces are settings of
a ComplianceBinding, and the command does not write them. Do these steps:

1. Examine the proposal: the digest, the baseline, the checks, the values
   and the exception eligibility.
2. Apply the profile: `kubectl apply -f acme-labels-custom.yaml`.
3. Make sure that the profile reports `Resolved=True`.
4. Write a ComplianceBinding separately. Set `spec.profileRef`,
   `spec.namespaceSelector` and `spec.mode` (`Audit` or `Deny`). Refer to
   [Targeting API](integration/targeting-api.md).
5. Apply the binding. Make sure that the binding reports `Resolved=True`.

To examine the effect before you apply it, use the policy-change preview
(refer to [Policy preview](policy-preview.md)).

These tests show the profile generation without a cluster:

- `internal/bundle/profilegen/profilegen_test.go`: the default selection
  and its effective values, and the same result in the targeting resolver.
  Also a subset, a baseline that does not map a check, required values
  without a default and invalid values. Also no expansion after an upgrade
  to a bundle with more checks, refused layouts, and no client or network
  import.
- `internal/authorcmd/profile_test.go`: the command output, a new output
  file, no request to the cluster of `KUBECONFIG` or of the in-cluster
  environment, and no changed file.
- `internal/authorcmd/build_test.go`: a proposal from a real build of the
  scaffold project.

## Parameter contract v1

> **Status.** Partial. Konstapel implements the schema subset, the limits,
> the defaults, the canonical values and the `variables.params` rendering of
> `konstapel.policy.parameters/v1` in `internal/bundle/parameters` (tasks 2.1
> to 2.3). Content validation and the controller use them for a format v2
> bundle, which the runtime reads (task 3.2). The resolver calculates the
> effective parameters of a profile with this library (task 3.3, refer to
> [Effective parameters](integration/targeting-api.md#effective-parameters)).
> No release reads or writes this contract.

A bundle declares the parameters of a policy in a JSON Schema document. The
contract accepts only a closed subset of JSON Schema 2020-12. A schema that
uses a keyword outside the subset fails validation. Konstapel does not ignore
an unknown keyword. Konstapel does not load a schema from a different file or
from the network.

### Example schema

This schema declares an array of label requirements. Each requirement has a
label key and a list of allowed values. The `settings` object shows nested
defaults.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "Required workload labels",
  "type": "object",
  "additionalProperties": false,
  "required": ["labels"],
  "properties": {
    "labels": {
      "description": "Each entry names a label key and the values that it may have.",
      "type": "array",
      "minItems": 1,
      "maxItems": 32,
      "uniqueItems": true,
      "items": { "$ref": "#/$defs/labelRequirement" }
    },
    "settings": {
      "$ref": "#/$defs/settings",
      "default": {}
    }
  },
  "$defs": {
    "labelKey": {
      "type": "string",
      "minLength": 1,
      "maxLength": 63,
      "pattern": "^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$"
    },
    "labelRequirement": {
      "type": "object",
      "additionalProperties": false,
      "required": ["key", "allowedValues"],
      "properties": {
        "key": { "$ref": "#/$defs/labelKey" },
        "allowedValues": {
          "type": "array",
          "minItems": 1,
          "maxItems": 64,
          "uniqueItems": true,
          "items": { "type": "string", "maxLength": 63 }
        }
      }
    },
    "settings": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "minimumReplicas": { "type": "integer", "minimum": 1, "maximum": 100, "default": 2 },
        "allowedTeams": {
          "type": "array",
          "items": { "type": "string", "enum": ["platform", "payments", "search"] },
          "default": ["platform"]
        },
        "enforce": { "type": "boolean", "default": true }
      }
    }
  }
}
```

### Supported subset

| Keyword | Schema | Rule |
| --- | --- | --- |
| `type` | all | Required. One of `object`, `array`, `string`, `integer` and `boolean`. |
| `$schema` | root | Optional. The value must be `https://json-schema.org/draft/2020-12/schema`. |
| `$defs` | root | Named schemas. A name matches `^[A-Za-z][A-Za-z0-9_.-]*$` and has at most 64 bytes. |
| `$ref` | property, `items` | Only `#/$defs/<name>`. Only `title`, `description`, `default` and `examples` can be next to it. |
| `properties` | object | Required. A property name must not be empty. |
| `additionalProperties` | object | Required. The value must be `false`. |
| `required` | object | Names from `properties`, each name one time. |
| `items` | array | Required. One schema for all items. |
| `minItems`, `maxItems` | array | 0 to 256. |
| `uniqueItems` | array | A duplicate item fails. Konstapel does not remove duplicates. |
| `minLength`, `maxLength` | string | 0 to 4096 Unicode code points. |
| `pattern` | string | Go RE2 syntax. Refer to the pattern rules below. |
| `minimum`, `maximum` | integer | Signed 64-bit integers. The limit value is valid. |
| `enum`, `const` | string, integer, boolean | Use one of the two. Each value must obey the other keywords of the schema. |
| `default` | all except the root and `items` | Refer to the default rules below. |
| `title`, `description`, `examples` | all | Annotations. Konstapel does not check `examples`. |

These rules also apply:

- The root schema is an object schema. It cannot be a `$ref`.
- An object accepts only the properties that its schema declares. A
  parameter object with a different property fails.
- The contract has no null value and no floating-point number. A number with
  a fraction or an exponent fails. This rule includes `1.0`.
- A keyword applies only to its type. For example, `pattern` in an integer
  schema fails.
- These keywords fail: `allOf`, `anyOf`, `oneOf`, `not`, `if`, `then`,
  `else`, `format`, `patternProperties`, `propertyNames`, `prefixItems`,
  `contains`, `exclusiveMinimum`, `exclusiveMaximum`, `multipleOf`, `$id`,
  `$anchor` and `$comment`. Each other unknown keyword also fails.
- A reference must not make a cycle. Konstapel expands each reference in
  place. Then it applies the limits to the expanded schema.
- A constraint must have a valid value. For example, a `minItems` value that
  is more than the `maxItems` value fails.
- A schema and a parameter document must not repeat a member name. Invalid
  UTF-8 fails. An escaped UTF-16 surrogate without its pair also fails.

Konstapel compiles a pattern with the Go `regexp` package (RE2). This syntax
is not the ECMA-262 syntax that JSON Schema specifies. Lookaround and
backreferences fail.

A pattern is not anchored. Use `^` and `$` to match the full string. In RE2, `\d`, `\s` and `\w` match only ASCII characters. The
dot does not match a newline.

### Defaults

A `default` gives a value for a property that a parameter object does not
contain. Konstapel uses only the defaults of the pinned bundle. Konstapel
applies the defaults before it checks the parameters. The result is the
effective parameters.

These rules apply:

- Konstapel adds a default only in an object that is present. Konstapel does
  not make an absent object from the defaults of its properties. The object
  must have a default of its own.
- Konstapel adds a copy of an object default or an array default. Then it
  applies the defaults of the properties in the copy, also in array items.
- Konstapel does not replace or merge a value that is present. An explicit
  `false`, `0`, `""` or `[]` stays as you supply it. An explicit `{}` stays,
  but it gets the defaults of its missing properties.
- Konstapel does not add items to an array. Each item that is present gets
  the defaults of its missing properties.
- `null` fails. Konstapel does not replace `null` with a default.
- A missing required property gets its default. A missing required property
  without a default fails.
- The root schema and an `items` schema cannot have a default. An array item
  is never missing, thus a default for an item has no effect.

Konstapel checks each default when it compiles the schema. It applies the
defaults in the default and checks the result against the schema of the
property. The canonical JSON of the result must have at most 65536 bytes. An
invalid default makes the schema fail, also when no profile uses it.

Konstapel checks the effective parameters, not the supplied parameters.
For example, `uniqueItems` can fail after Konstapel adds the same default to
two array items. The canonical JSON of the effective parameters must have at
most 65536 bytes.

Konstapel does not change the supplied parameters or the schema. When
Konstapel processes the effective parameters again, the result is the same.

The examples that follow use the example schema. The effective parameters
show the canonical JSON.

| Supplied parameters | Effective parameters |
| --- | --- |
| `{"labels":[{"key":"app","allowedValues":["web"]}]}` | `{"labels":[{"allowedValues":["web"],"key":"app"}],"settings":{"allowedTeams":["platform"],"enforce":true,"minimumReplicas":2}}` |
| `{"labels":[{"key":"app","allowedValues":["web"]}],"settings":{"allowedTeams":["search"]}}` | `{"labels":[{"allowedValues":["web"],"key":"app"}],"settings":{"allowedTeams":["search"],"enforce":true,"minimumReplicas":2}}` |
| `{"labels":[{"key":"app","allowedValues":["web"]}],"settings":{"allowedTeams":[],"enforce":false}}` | `{"labels":[{"allowedValues":["web"],"key":"app"}],"settings":{"allowedTeams":[],"enforce":false,"minimumReplicas":2}}` |

In the first example, `settings` is absent. Konstapel adds its default `{}`.
Then it adds the defaults of the three properties of `settings`. In the
second example, `allowedTeams` keeps only the supplied value. In the third
example, the empty array and `false` stay as supplied.

### Canonical values

Konstapel encodes the effective parameters as canonical JSON. The same
effective parameters always give the same bytes. Canonical JSON has these
properties:

- It has no whitespace.
- The members of an object are in the order of the bytes of their UTF-8
  names. This order is the Unicode code point order. It is not the UTF-16
  order of RFC 8785.
- The items of an array stay in their order. Duplicate items stay. A
  different order gives different canonical JSON.
- An integer is a decimal number. It has no fraction, no exponent, no plus
  sign and no leading zeros.
- A string has an escape only for `"`, `\` and the control characters U+0000
  to U+001F. These characters use `\b`, `\t`, `\n`, `\f`, `\r` or
  `\u00xx` with lowercase hexadecimal digits.

Konstapel does not change the case of a value. Konstapel does not replace an
alias with a different name. Konstapel does not remove duplicate items. Use
`uniqueItems` to refuse duplicate items.

### Rendering in a policy

A policy uses one object for all its parameters. This is the single-object
convention. These rules apply:

- A policy with a parameter schema declares exactly one `spec.variables`
  entry with the name `params`. The entry has only a `name` and an
  `expression`. Write the expression `"{}"`. Konstapel replaces it.
- The policy reads its parameters from `variables.params`. For example,
  `variables.params.settings.enforce` is the `enforce` member of the
  `settings` object.
- Put the `params` entry first in `spec.variables`. Then the other
  variables can use it.
- Konstapel reserves the name `params`. A policy without a parameter schema must
  not declare a variable with this name.
- A policy under this contract must not have the annotation
  `compliance.erenius.io/parameter-types` or
  `compliance.erenius.io/parameters`. Konstapel does not support typed
  parameters. A source with one of these annotations makes the content
  unavailable, in format v1 and in format v2.
- Only a `policies.kyverno.io/v1` `ValidatingPolicy` can have parameters.

```yaml
spec:
  variables:
    - name: params
      expression: "{}"
    - name: labels
      expression: "object.metadata.?labels.orValue({})"
  validations:
    - expression: >-
        variables.params.labels.all(required,
        required.key in variables.labels &&
        variables.labels[required.key] in required.allowedValues)
      message: A required label is missing, or its value is not allowed.
```

Konstapel writes the effective parameters as a CEL literal in the expression
of `params`. It does not change a different part of the policy, but it sets
the fields that it owns. It sets these fields after it writes the
parameters. Thus a parameter value cannot change the name, the labels, the
Konstapel annotations, the owner, the validation action, the background
evaluation or the namespace selector. The annotation
`compliance.erenius.io/parameters` of the rendered policy records the
canonical JSON of the effective parameters.

The literal is data. Konstapel does not put a parameter value into CEL source
text. These rules apply:

- An object becomes a CEL map. Konstapel puts each member value in
  `dyn(...)`. Kyverno refuses a map literal with values of different types.
  The `dyn` conversion gives all the values one type. The members are in the
  order of the canonical JSON.
- An array becomes a CEL list. The items stay in their order. Duplicate items
  stay.
- A string becomes a CEL string literal in double quotes. Konstapel writes a
  backslash before `"` and `\`. Each character that is not printable ASCII
  becomes a `\u` or `\U` escape. Thus the literal contains only printable
  ASCII.
- An integer becomes a CEL `int`. `true` and `false` stay the same.

Konstapel does not render a string or a member name that is not valid UTF-8.
The error gives the parameter path and the byte offset of the first byte
sequence that is not valid. It does not show the value.

The first example in [Defaults](#defaults) gives this literal:

```cel
{"labels": dyn([{"allowedValues": dyn(["web"]), "key": dyn("app")}]), "settings": dyn({"allowedTeams": dyn(["platform"]), "enforce": dyn(true), "minimumReplicas": dyn(2)})}
```

The effective parameters must satisfy two limits:

- The canonical JSON of the effective parameters is at most 65536 bytes.
- The rendered expression of `params` is at most 100000 characters.

Kyverno compiles each `spec.variables` expression separately. The CEL parser
of Kyverno 1.19.2 refuses an expression with more than 100000 characters
(Unicode code points). The literal is the full expression of `params`.
Konstapel counts all of the literal, with each escape and each `dyn(...)`.
The literal contains only ASCII, thus one character is one byte.

Escapes and `dyn` make the literal longer than the canonical JSON. A
character that is not printable ASCII becomes 6 or 10 characters. A `"` or
a `\` becomes 2 characters. Each object member adds `dyn(` and `)`. Thus
parameters in the 65536-byte limit can fail the 100000-character limit.

For example, look at a member `v` with an array of 256 strings. Each string
has 120 `é` characters. The canonical JSON has 62215 bytes, but the literal
has 185356 characters. Thus the parameters fail. Parameters with more than
65536 bytes fail also when their literal is short.

Konstapel uses the same renderer for this check in all tools.
`konstapel bundle validate`, `konstapel bundle test`, `konstapel bundle
build`, `konstapel bundle profile`, the policy-change preview and the
controller refuse the same parameters with the same error. The controller
sets the `Resolved` condition of the ComplianceProfile and of the
ComplianceBinding to `False` with the reason `InvalidConfiguration`. It
keeps the policy that it applied before for this check. The preview shows
the error in a diagnostic of the proposed configuration. Konstapel does not
truncate a parameter value, and it does not render a part of the
parameters.

The error gives the policy, the variable `params`, the number of characters
of the rendered expression and the limit. It does not show a parameter
value. If you get this error, supply fewer items or shorter strings. Use
fewer characters that are not printable ASCII.

A successful build examines only the parameter configurations of its test
fixtures. It does not show that all configurations that the schema accepts
in the future will render. Konstapel examines the parameters of each
profile again when it generates the profile, in the preview and in the
controller.

The rendering errors that follow are examples. Each example shows the error
first and then the correction.

```text
reserved variable: the policy declares a parameter schema but no spec.variables entry named "params"; add the entry {name: params, expression: "{}"} and read the parameters from variables.params
```

Add the `params` entry to `spec.variables`.

```text
reserved variable: spec.variables[0] is named "params", which is reserved for parameters, but the policy declares no parameter schema: rename the variable, or declare a schema
```

Give the variable a different name, or declare a parameter schema.

```text
policy "require-labels": CEL expression too large: the rendered expression of the spec.variables entry "params" has 185356 characters, more than the limit of 100000 characters of the Kyverno CEL parser; Konstapel does not truncate parameters: supply smaller parameters
```

Supply fewer items or shorter strings. The example error is for the
example above.

### Limits

| Limit | Value |
| --- | --- |
| Schema document | 65536 bytes |
| Parameter document of one policy | 65536 bytes |
| Nesting of objects and arrays in a value | 8 levels (the root object is level 1) |
| Members of an object | 128 (properties, `$defs` names and parameter members) |
| Items of an array | 256 (parameter arrays, `enum` and `examples`) |
| String | 4096 UTF-8 bytes, member names included |
| Expanded schema | 4096 schema nodes after `$ref` expansion |
| Pattern | 512 bytes and 1024 compiled RE2 instructions |
| JSON nesting of a schema document | 32 levels |
| Problems in one error | 16 |
| Rendered expression of `params` | 100000 characters (CEL parser of Kyverno) |

A schema can make a limit smaller with `maxItems`, `maxLength`, `minimum` or
`maximum`. A schema cannot make a limit larger. The 65536-byte limit also
applies to the canonical JSON of each default and of the effective
parameters. A different limit needs a new contract version.

Konstapel checks each limit before the work that the limit controls. It
checks the size before it decodes a document. It checks the nesting and the
member counts while it decodes. It checks the pattern size before it compiles
the pattern. It stops the reference expansion at the node limit.

### Errors

Each error gives the location of each problem as a JSON Pointer. `(root)` is
the root. A schema error gives a location in the schema document. A
parameter error gives a location in the parameter value. Konstapel reports
at most 16 problems in a fixed order. The same input always gives the same
error.

The schema errors that follow are examples. Each example shows the error
first and then the correction.

```text
parameter schema /properties/mode/oneOf: keyword "oneOf" is not supported by konstapel.policy.parameters/v1; keywords for type string are const, default, description, enum, examples, maxLength, minLength, pattern, title, type
```

Use `enum` for a list of allowed values.

```text
parameter schema /properties/settings: an object schema must declare "additionalProperties": false; objects are closed in konstapel.policy.parameters/v1
```

Add `"additionalProperties": false` and declare each property.

```text
parameter schema /properties/ratio/type: type "number" is not supported; use "integer": konstapel.policy.parameters/v1 has no floating-point numbers
```

Use an integer, for example a percentage.

```text
parameter schema /properties/labels/items/$ref: remote reference "https://example.com/label.json" is not allowed; copy the schema into $defs and use "#/$defs/<name>"
```

Copy the schema into `$defs` and reference it with `#/$defs/<name>`.

```text
parameter schema /$defs/node: recursive reference #/$defs/node -> #/$defs/node; konstapel.policy.parameters/v1 refuses recursive schemas
```

Remove the cycle. Declare each nesting level as a separate schema.

```text
parameter schema /properties/labels/maxItems: maxItems 1000 is more than the limit of 256 in konstapel.policy.parameters/v1; a schema can only narrow a limit
```

Use a value of 256 or less.

```text
parameter schema /properties/key/pattern: the pattern is not valid Go RE2 syntax (lookaround and backreferences are not supported): error parsing regexp: invalid or unsupported Perl syntax: `(?!`
```

Write the pattern without lookaround.

The parameter errors that follow use the example schema.

```text
parameters /labels/0: property "values" is not declared; declared properties: "allowedValues", "key"
parameters /labels/1/key: "Bad Key" does not match the pattern "^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$"
parameters /settings/minimumReplicas: null is not allowed; omit an optional property instead
parameters /settings/minimumReplicas: number 1.5 is not an integer; konstapel.policy.parameters/v1 supports only integers
parameters /settings: duplicate member "enforce"
parameters (root): required property "labels" is missing
```

The default errors that follow are examples. Each example shows the error
first and then the correction.

```text
parameter schema /properties/replicas/default: 0 is less than the minimum 1
```

Change the default to a value that the schema accepts.

```text
parameter schema /properties/names/items: an items schema cannot declare a default (declared at /properties/names/items/default): a default applies only to a missing property, and an array item is never missing
```

Remove the default from the `items` schema. If necessary, give the array
property a default.

```text
parameters (root): with their defaults, the effective parameters are more than 65536 bytes in canonical JSON
```

Supply fewer items, or make the defaults smaller.

## Deterministic builds

`bundle.Build` turns a definition into the archive layer and OCI manifest. A
definition is descriptor fields plus a list of `from`/`to`/`role` includes. The
includes are read from a source tree. Building is reproducible. An identical
definition, identical source bytes and an identical source-commit time give
byte-identical output and therefore identical digests.

The builder sorts the entries. They are owned by uid/gid 0 with mode `0644` and
stamped with the source commit time. Gzip headers carry no name or time.
Nothing is downloaded at build time. The descriptor never records the layer or
manifest digest. Before it returns, the builder re-reads its own output and
verifies the manifest shape, the descriptor and every inventoried file.

`bundle.Unpack` is the matching reader for untrusted archives. It accepts only
regular files in valid payload locations. It rejects duplicates. It enforces
file count and size limits before the descriptor and inventory are verified.

`bundle.BuildDescriptor` is the same builder for a descriptor that the caller
makes, also in format v2. The standalone `konstapel bundle build` command
uses it (refer to [Build a bundle](#build-a-bundle)). The manifest gets the
artifact type of the descriptor format.

`bundles:package` (below) drives this. The release workflow freezes and
publishes the result (see [Release a bundle](#release-a-bundle)).

## OSCAL profile resolver

> **Status.** Partial. Konstapel implements the resolver adapter and its
> version check in `internal/bundle/oscalresolve` (task 1.2 of
> `enable-independent-bundle-authoring`). It also implements the resolution
> of each named baseline in `internal/bundle/baseline` (task 3.1, refer to
> [Named baselines](#named-baselines)).

> **Commands.** The `bundle validate` command (task 5.1) and the
> `bundle build` command (task 5.2) use the resolver. No release command runs
> the resolver.

A bundle build resolves each OSCAL profile into a catalog. An external tool
does the resolution. You install the tool. Konstapel does not download it.
The controller does not run the resolver. It uses only the resolved catalog
in the verified bundle.

### Supported toolchain

| Item | Version | Source |
| --- | --- | --- |
| OSCAL CLI (`oscal-cli`) | 3.2.0, exactly | Maven Central `dev.metaschema.oscal:oscal-cli-enhanced:3.2.0`, file `oscal-cli-enhanced-3.2.0-oscal-cli.zip` |
| Archive SHA-256 | `e001b353ee245da6f4ff0ad930c4dfaa88083c63243ca004bd5f5bcef44e8ec8` | |
| liboscal-java | 7.2.0, in the archive | |
| Java runtime | Tested with Azul Zulu 25 (native smoke check) and OpenJDK 21.0.13 headless (Nix package). The native smoke check used Eclipse Temurin 25 before 2026-12-24 | Your operating system, a Java distribution or Nix |

The README of the OSCAL CLI archive states that the tool needs Java 11 or
newer. Konstapel did not test Java 11. Thus Konstapel does not state a minimum
Java version. Earlier documentation named OpenJDK 21 as the tested runtime.
The Nix package continues to use OpenJDK 21, and the `nix` workflow tests it.
You can use a different Java distribution.

The OSCAL CLI comes from the metaschema-framework project. The maintainers
of the NIST OSCAL CLI continue the tool in that project. The tool is in the
public domain (CC0 1.0). Its archive includes `LICENSE-THIRD-PARTY.txt` for
the bundled libraries.

The NIST repository (`usnistgov/oscal-cli`) has no
release after 1.0.3. That release reads the OSCAL 1.1.2 model and writes
absolute file paths into the resolved catalog. Konstapel does not accept it.

Konstapel accepts only the versions in the table. A different version is not
a supported toolchain, also when it is newer. Konstapel runs
`oscal-cli --version` before it resolves a profile. It stops with an error in
these conditions:

- `oscal-cli` is not in `PATH`. The error names the version, the Maven
  Central file and this section.
- `oscal-cli --version` fails, for example without a Java runtime. The error
  includes the output of the tool.
- The tool or its liboscal-java library has a different version. The error
  names the installed version and the required version.

### Install the resolver

In this repository, Devbox installs the resolver. The `nix/oscal-cli` flake
pins the archive by its hash and adds the Java runtime. Refer to
[Development](development.md).

In an independent repository, install the resolver manually:

1. Install a Java runtime. Konstapel tests Azul Zulu 25 and OpenJDK 21. It tested Eclipse Temurin 25 before 2026-12-24.
2. Download the archive and check its SHA-256:

   ```sh
   curl -fLO https://repo1.maven.org/maven2/dev/metaschema/oscal/oscal-cli-enhanced/3.2.0/oscal-cli-enhanced-3.2.0-oscal-cli.zip
   echo 'e001b353ee245da6f4ff0ad930c4dfaa88083c63243ca004bd5f5bcef44e8ec8  oscal-cli-enhanced-3.2.0-oscal-cli.zip' | sha256sum -c -
   ```

3. Extract the archive into a new directory, for example `/opt/oscal-cli`.
4. Add `/opt/oscal-cli/bin` to `PATH`.
5. Run `oscal-cli --version`. The first line must show `oscal-cli 3.2.0`.

In CI, do the same steps or use a Nix package that pins the same archive.
Download the archive in a separate setup step. The resolution step does not
need network access.

### What the adapter resolves

The adapter reads a local closure. The closure is a directory with the entry
profile and every document that it imports. These rules apply:

- Each document is an OSCAL JSON profile or catalog. XML and YAML documents
  fail. Each document has a maximum size of 64 MiB. A closure has a maximum
  of 256 documents. A repeated JSON member name fails.
- A relative import must point to a file below the closure directory. A path
  or a symbolic link that goes out of the directory fails.
- An import with a back-matter reference (`#uuid`) uses the first `rlinks`
  entry that has a local copy. For example, the NIST Moderate profile names
  an XML catalog first. The adapter then uses the JSON catalog.
- A remote or absolute reference needs a local copy. The import lock
  gives the adapter a map from each reference to its local copy (refer to
  [OSCAL import lock](#oscal-import-lock)). Without a local copy, the import
  fails before the resolver starts.
- A reference in a locked copy is relative to the URL of that copy. The
  adapter finds the local copy of the resulting URL in the lock. It does not
  use a local file with the same relative name.
- An import cycle, a missing document and embedded back-matter content fail.

The adapter supports these OSCAL resolution steps:

| Step | Supported |
| --- | --- |
| Import of catalogs and profiles, also through back-matter | Yes |
| More than one source catalog | Yes |
| `include-all`, `include-controls` (`with-ids`, `matching`), `exclude-controls` | Yes |
| `merge` `as-is` and `flat` | Yes |
| `modify` `set-parameters` and `alters` (`adds`, `removes`) | Yes |
| `merge` `custom` | No. The profile fails. |
| `merge` `combine` | No. The profile fails. The resolver ignores it. |

The adapter also refuses some results that the resolver accepts:

- A profile selects a control by `with-ids`, and its source does not contain
  that control. The adapter resolves each profile of the closure separately,
  so it also finds this error in an imported profile.
- The resolved catalog contains one group, control, parameter or part
  identifier more than one time. Two source catalogs with the same control
  identifier cause this error. Give each control a distinct identifier.
- The resolved catalog contains a local working path.

### Offline and deterministic output

The adapter starts a network sentinel on the loopback interface. It sets the
sentinel as the HTTP, HTTPS, FTP and SOCKS proxy of the Java runtime. It
removes `JAVA_OPTS`, `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`
and `CLASSPATH` from the environment of the tool. Each connection to the
sentinel makes the resolution fail. Each invocation of the tool stops after
five minutes. A resolved catalog has a maximum size of 128 MiB.

The resolver writes the time of resolution and a random UUID into each
catalog. The adapter replaces them:

- `metadata.last-modified` is the `last-modified` value of the profile.
- `uuid` is a UUID version 5 of the SHA-256 of the remaining catalog.

References to source documents are relative to the closure directory. The
adapter writes the catalog as JSON with sorted member names, an indent of
two spaces and a final newline. The same closure gives the same bytes in each
directory and at each time.

### Verification

The tests in `internal/bundle/oscalresolve` run the pinned resolver. They
compare the results of the reference profiles in `testdata/reference` with
reviewed expected catalogs. The references include profile import through
back-matter, two catalogs, selection by identifier and by pattern, exclusion,
`as-is` and `flat` merge, `set-parameters`, and `alters`.

A test resolves the pinned NIST SP 800-53 Rev. 5 Moderate profile in
`content/upstream/nist`. It checks the 287 selected controls and the SHA-256
of the catalog. Two runs give the same bytes. Other tests check the version
errors and each refusal above. One test points the Java resolver at a remote
import and checks that the sentinel stops it.

The resolver tests also passed in a separate network namespace without
network access. Not verified: other Java runtimes, macOS, real CCM v4
content and XML or YAML documents. Task 7.1 resolved a real NIST catalog and
a custom catalog. The license of the CCM does not clearly allow a changed
copy or its distribution, so Konstapel did not test real CCM content
(issue #818).

### Update the pin

1. Change `version` and `hash` in `nix/oscal-cli/flake.nix`.
2. Change `SupportedVersion` and `SupportedLibraryVersion` in
   `internal/bundle/oscalresolve`.
3. Run the package tests with `-update`, then examine each changed
   expected catalog.
4. Update the table in this section.

## OSCAL import lock

> **Status.** Partial. Konstapel implements the lock operation, the lock file
> and the offline closure load in `internal/bundle/importlock` (task 1.4 of
> `enable-independent-bundle-authoring`). The standalone `konstapel` program
> runs the lock operation with the command `konstapel bundle lock` and its
> `--refresh` option. The command uses no source credentials (refer to
> [Imports from an authenticated source](#imports-from-an-authenticated-source)).
> No release contains the lock operation.

An OSCAL profile can import a catalog or a profile from an https URL. A
build does not download such an import. You lock the import first. The lock
operation downloads the remote documents and stores their bytes in the
project. It records each source URL and SHA-256 in the lock file.

After the lock operation, validation, tests and builds use only the local
copies. They do not use the network.

### Lock command

Run `konstapel bundle lock` with the project directory:

```sh
konstapel bundle lock acme-labels
konstapel bundle lock --refresh acme-labels
```

Without a directory, the command uses the current directory. The command
loads the project. Then it runs the lock operation for the profile of each
baseline in `bundle.yaml`. Without `--refresh`, the command keeps each pin.
With `--refresh`, it downloads each remote import again.

The command shows each import with its action, its URL, its local copy and
its SHA-256. The action is `added`, `updated`, `restored`, `unchanged` or
`removed`. For an `updated` import, the command shows the old and the new
SHA-256. If the profiles import no remote document and `bundle.lock` does
not exist, the command writes no file. It shows that the project needs no
lock file.

| Exit status | Meaning |
| --- | --- |
| 0 | The lock is up to date, or the project needs no lock file. |
| 1 | A flag is incorrect, the project does not load, or the lock operation failed. |

If the lock operation fails before the writes, the command writes no file.
The message then shows `bundle.lock was not changed.`.

The command sends no credentials to a source. It supports only public https
sources. If a server refuses a download with HTTP 401 or 403, the command
stops. The command also stops if an import URL contains user information or
a query. The message then gives the procedure for a local import (refer to
[Imports from an authenticated source](#imports-from-an-authenticated-source)).
The command can use a proxy (refer to [Proxy settings](#proxy-settings)).

### Imports from an authenticated source

The command `konstapel bundle lock` uses no credentials for the
authentication at a source. It does not read source credentials from the
environment, a `.netrc` file, the Docker configuration or a credential
helper. It does not use `BUNDLE_REGISTRY_USERNAME` and
`BUNDLE_REGISTRY_PASSWORD`. It refuses a URL with user information, for
example `https://user:password@host/catalog.json`. It also refuses a URL
with a query, for example `https://host/catalog.json?token=value` (refer to
[Download limits](#download-limits)). A proxy credential is a different
item (refer to [Proxy settings](#proxy-settings)).

To use a document from a source that needs authorization, or from a URL
with a query, do these steps:

1. Download the document with your own tools and your own credentials.
2. Make sure that the license of the document permits the copy.
3. Put the file in `oscal/`. Do not put it in `oscal/imports/`.
4. In the profile, import the file with a relative path, for example
   `"href": "catalogs/catalog.json"`.
5. Make sure that each import of the file is a local file or a public https
   URL.
6. Run `konstapel bundle lock`. The command locks the public https imports.
7. Commit the file with the project.

A relative import of a local file goes to a local file. It does not cause a
download. The build records the SHA-256 of each document of the profile
closure in the resolution record. This includes the local file and each
locked copy. Konstapel does not download the local file again. To update
it, download the new version, examine the changes and commit the file.

A change to the local file changes the bundle. Do these steps after the
change:

1. Run `konstapel bundle validate` again.
2. Commit the file.
3. Build, push, sign and attest the bundle again.

The build resolves and examines the closure again. The local file is not
an input of the fixture result. Thus the change of the file alone does not
make `test-result.json` stale, and the fixture result does not test the
changed file. If you also change `bundle.yaml`, for example its `version`,
run `konstapel bundle test` again (refer to
[Fixture evidence and build validation](#fixture-evidence-and-build-validation)).

The build refuses a local file with a change that is not committed. The new
build has a new manifest digest. Its provenance names the new commit. Its
resolution record gives the SHA-256 of the new file.

Konstapel 0.7.0 does not download from an authenticated source. Such
downloads are a possible future enhancement.

### Proxy settings

The credential rule of the lock command applies to the authentication at a
source. The command uses the standard proxy settings of the environment. A
proxy can require authentication.

The command reads these environment variables for the proxy:

| Variable | Use |
| --- | --- |
| `HTTPS_PROXY`, `https_proxy` | The proxy URL for https requests. If the two variables have a value, `HTTPS_PROXY` has priority. |
| `NO_PROXY`, `no_proxy` | The hosts and domains that the command connects to without the proxy. If the two variables have a value, `NO_PROXY` has priority. |

The command downloads only https URLs. Thus `HTTP_PROXY` and `http_proxy`
have no effect on the downloads. The command does not read `ALL_PROXY`. A
connection to `localhost` or to a loopback address does not use the proxy.
The command reads the variables one time in each run.

The proxy URL can use the scheme `http`, `https`, `socks5` or `socks5h`. A
value without a scheme uses `http`, for example `proxy.example.com:3128` or
`user:password@proxy.example.com:3128`.

Before each request, the command examines the variable that applies to the
URL of the request. This includes each redirect target. If the value is not
a valid proxy URL, the command stops before it connects. It does not
connect to the source without the proxy. The command also stops when
`NO_PROXY` excludes the host of the request.

The error message gives the name of the variable. It does not show the
value, because the value can contain a credential.

A value is not valid if it does not parse as a URL, if it has no host or if
it uses a different scheme. The command does not add `http://` to a value
that contains `://`. If this error occurs, change the value or remove the
variable.

This check has a limit. It makes sure that a proxy value that is not valid
does not cause a direct connection without an error. It does not make a
proxy necessary. If the variables have no value, the command connects
directly. The command also connects directly to a host that `NO_PROXY`
excludes and to `localhost` and loopback addresses.

The proxy URL can contain a user and a password, for example
`http://user:password@proxy.example.com:3128`. Konstapel sends them only to
the proxy:

- For an `http` or `https` proxy, Konstapel sends them in the
  `Proxy-Authorization` header of the `CONNECT` request.
- For a SOCKS5 proxy, Konstapel sends them in the SOCKS5 authentication.

The requests to the source do not contain the proxy credential. The lock
file, the copies, the resolution record of the build and the messages of
the command do not contain it.

The proxy does not change the rules for import URLs and redirects. The
command refuses a URL with user information or a query also when it uses a
proxy. The proxy variables are not the only environment settings that the
command uses. For example, on Linux, `SSL_CERT_FILE` and `SSL_CERT_DIR`
change the trusted root certificates.

### Lock file and local copies

The lock file is `bundle.lock`, next to `bundle.yaml`. It is JSON with the
format `konstapel.policy.bundle.lock/v1`. Example:

```json
{
  "format": "konstapel.policy.bundle.lock/v1",
  "imports": [
    {
      "url": "https://oscal.example.com/catalogs/v1.2.0/catalog.json",
      "path": "oscal/imports/oscal.example.com/catalog-0ac87c07c2e4b451.json",
      "model": "catalog",
      "size": 1048576,
      "sha256": "<SHA-256 of the copy, 64 hexadecimal digits>"
    }
  ]
}
```

These rules apply to the lock file:

- `url` is the absolute https URL that a project document imports. It is
  the source of the copy. The lock does not record a redirect target.
- `path` is the local copy. The name comes only from the URL:
  `oscal/imports/<host>/<name>-<hash>.json`. `<hash>` is the first 16
  hexadecimal digits of the SHA-256 of the URL.
- `model` is `profile` or `catalog`. `size` and `sha256` identify the
  unchanged bytes of the copy.
- The entries are in the order of their URL. Each URL occurs one time. The
  file has no time stamp. The same imports give the same bytes.
- A reader refuses another format by its name. It also refuses unknown
  members, repeated JSON keys, a file of more than 1 MiB and each incorrect
  entry.

The local copy contains the unchanged source bytes. Thus its SHA-256 is the
SHA-256 of the source. A locked profile can import other documents with
references relative to its own URL. The lock operation locks these
documents too. The adapter uses the lock to find them. It does not change
the copy.

The lock operation owns `oscal/imports/`. Do not put your own documents in
this directory. Commit `bundle.lock` and `oscal/imports/` with the project.
Without the local copies, a build in a clean checkout fails.

A project without remote imports needs no lock file. The lock operation
then does not write one.

### Lock file and resolution record

The lock file and the resolution record of a build have different
functions:

- `bundle.lock` pins the downloaded imports. It records the URL and the
  SHA-256 of each copy in `oscal/imports/`. A local import does not need an
  entry in `bundle.lock`.
- The resolution record binds the local inputs to the built bundle. It
  records the path, the size and the SHA-256 of each document of the import
  closure. This includes each local file, and also a local file that
  another local file imports.

The SHA-256 in the resolution record is for the bytes that the resolution
reads. The build includes the same bytes in the bundle.

You can change a local file. The build does not refuse a local file
because it is different from an earlier build. A changed local file gives
a different resolution record and a different bundle digest.

A change of a local file needs a fresh validation. Run
`konstapel bundle validate` before you build the bundle. The build also
resolves and examines the closure again. The change makes the fixture
result stale only when it changes an input of the fixtures. A local OSCAL
file is not such an input (refer to
[Fixture evidence and build validation](#fixture-evidence-and-build-validation)).

### Review of existing lock files

The lock operation of an earlier development build of Konstapel did not
refuse a URL with a query. Thus an existing lock file can contain such a
URL. Konstapel now refuses this lock file. The lock operation, the
validation and the build stop. The message does not show the query.

Examine each `bundle.lock` and the profiles of your projects. For each URL
with a query, do these steps:

1. Change the import in the profile. Use a public https URL without a
   query, or use a local import.
2. Remove the entry from `bundle.lock`.
3. Remove the copy of the entry from `oscal/imports/`.
4. Run `konstapel bundle lock`.
5. Commit the changes.

If a URL contained a credential, revoke or rotate the credential at its
source. It is not sufficient to remove the credential from the current
files. The history of the repository and other copies of the files keep the
credential.

### Lock and refresh

The lock operation reads the source profile of each baseline and every
document that it imports. It downloads only the remote documents that the
lock does not contain:

| Condition | Result without `--refresh` | Result with `--refresh` |
| --- | --- | --- |
| A new remote import | Konstapel downloads and locks the document. | Konstapel downloads and locks the document. |
| A locked import, and the local copy has the locked bytes | Konstapel keeps the copy. It does not download the document. | Konstapel downloads the document again and locks the new bytes. |
| A locked import, and the local copy is missing | Konstapel downloads the document. The bytes must have the locked SHA-256. Other bytes stop the operation. | Konstapel downloads the document and locks the new bytes. |
| A locked import, and the local copy has other bytes | The operation stops. | Konstapel downloads the document and replaces the copy. |
| No profile imports a locked document | Konstapel removes the entry and the copy. | Konstapel removes the entry and the copy. |

Thus a change of an upstream document has no effect until you refresh the
lock. The report of the operation names each added, updated, restored,
unchanged and removed import. For an updated import, it shows the old and
the new SHA-256.

To update a locked import, do these steps:

1. Run `konstapel bundle lock --refresh`.
2. Examine the report and the changes of `bundle.lock` and `oscal/imports/`.
3. Examine the changes of the upstream documents. Compare the old and the
   new copy.
4. Run `konstapel bundle validate`. The fixtures do not use the imports.
   Thus the fixture result does not test the new copies.
5. Commit `bundle.lock` and `oscal/imports/` together.

The lock operation does not write anything when it finds an error before
the writes. It writes the copies first, then the lock file, then it removes
unused copies. If the operation stops during the writes, the offline check
reports the difference. Run the lock operation again.

### Offline use of the lock

A validation, a test or a build checks the lock before it resolves a
profile. It does not use the network. The check fails in these conditions:

- The lock file has an error.
- A local copy is missing or has other bytes than the lock records.
- A document imports a remote URL that the lock does not contain.
- The lock contains a URL that no profile imports.
- A document of a closure is not in `oscal/`.
- A file in `oscal/imports/` is not the locked copy of an imported URL.
- A relative import goes out of the project. Also a symbolic link that goes
  out of the project fails.

A remote URL without a lock entry and a lock entry without an import show
that the lock is out of date. Run the lock operation again.

### Download limits

The lock operation downloads only these documents:

- The URL must use https. Konstapel does not lock `http`, `file` or other
  references, or an absolute path.
- The URL must not contain user information, a query or a fragment. It has
  a maximum length of 2048 bytes.
- A back-matter import uses its `rlinks` in their order. Konstapel downloads
  only an rlink with a JSON media type. An rlink without a media type must
  not end in `.xml`, `.yaml` or `.yml`. Thus Konstapel does not download the
  XML catalog of the NIST profiles.
- A document must be an OSCAL JSON profile or catalog.

Konstapel refuses a URL with a query before a request to that URL. This
also applies to an empty query, for example
`https://oscal.example.com/catalog.json?`. A query can contain a credential,
for example the signature of a signed URL. A query can also change the
document that the server sends. Thus Konstapel does not remove the query.

The rule applies to an import, to an import of a downloaded document and to
a redirect target. The message does not show the query. It gives the
procedure for a local import (refer to
[Imports from an authenticated source](#imports-from-an-authenticated-source)).

The operation has these limits. Each limit stops the operation with an
error. Konstapel does not truncate a document.

| Limit | Default |
| --- | --- |
| One document, after content decoding | 64 MiB |
| All downloaded documents of one operation | 256 MiB |
| Downloaded documents of one operation | 256 |
| Redirects of one document | 5 |
| One document, with its redirects and its body | 1 minute |
| One operation | 10 minutes |

Konstapel examines the declared size before it reads a body. It stops to
read one byte after the limit. The closure of one profile has a maximum of
256 documents, as in the resolver adapter.

### Redirects and credentials

Konstapel follows only https redirects. A redirect to `http`, to a URL with
user information or to a URL with a query stops the operation. Konstapel also follows a
redirect to another origin. The origin is the scheme, the host and the port. The lock records
the imported URL and the SHA-256 of the bytes, not the redirect target.

A credential is an `Authorization` value for one origin. The command
`konstapel bundle lock` does not send a credential. The rules that follow
apply to the lock operation in `internal/bundle/importlock`. Konstapel sends
a credential only in these conditions:

- The credential is for the origin of the imported URL.
- The request goes to that origin.
- No earlier redirect of the same document went to another origin.

Thus a redirect to another origin gets no credential. This is also true if
you configure a credential for that origin. A redirect back to the first
origin also gets no credential.

Do not put a credential in a URL. The lock file and the documents record
the URLs. Konstapel refuses a URL with user information or a query before a
request to that URL. This applies to an import, to an import of a
downloaded document and to a redirect target.

A credential does not occur in an error message or in the lock file. An
error message shows only the scheme, the host and the path of a URL. It
does not show user information, a query or a fragment.

Konstapel does not use cookies. It uses the system TLS roots and the proxy
settings of the environment (refer to [Proxy settings](#proxy-settings)). It
refuses a transport without TLS certificate checks.

### Source provenance

The lock records the source URL and the SHA-256 of each remote document.
The local copy keeps the source bytes. The bundle build includes the copies
in the bundle (task 5.2). The SHA-256 shows that the bundle contains the
locked bytes.

The SHA-256 does not show that the server of the URL is the author of the
document. It also does not show that the statements of the document are
true. You are responsible for the selection of a trusted source. Examine the
documents before you lock or refresh them.

If the source supplies a URL for a fixed version, use that URL. A release
tag or a commit can identify a fixed version.

### Licenses of imported documents

The lock operation copies third-party documents into your project. A
distributable bundle then contains these copies. You are responsible for
the licenses:

- Make sure that the license of each document permits the copy and the
  distribution of the bundle. Do not assume that each catalog permits
  public distribution.
- Put the license and the notices of each third-party document in the
  `LICENSE`, `NOTICE` or `licenses/` files of the project.
- If the license does not permit distribution, do not publish the bundle.
  Use the document only in a private registry, if the license permits that.

Konstapel does not examine licenses. The lock file does not record a
license.

### Verification of the lock

The tests in `internal/bundle/importlock` use local https test servers.
They do not use the internet. The tests check these items:

- The lock of a remote profile with a relative back-matter catalog. The
  operation does not download XML or YAML rlinks.
- A second operation without a download, and the offline check after the
  test server stops.
- A changed upstream document: the pin stays, the restore of a missing copy
  fails, and only a refresh adopts the change.
- A changed local copy, import cycles, and missing local and remote
  documents.
- Path and symbolic link escapes, a symbolic link of `oscal/imports/` and
  references that are not https.
- The size, count, redirect and time limits.
- Credentials on the same origin, after a redirect to another origin and
  after a redirect back to the first origin. Also a credential for each of
  two origins, a credential in an error and the lock file.
- The strict reader of the lock file.
- HTTP 401 and 403 responses. The error identifies a refused download.
- User information in an import, in an import of a downloaded document and
  in a redirect target. Konstapel sends no request to such a URL, and the
  error does not show the user information, the query or the fragment.
- A query in an import, in a relative and an absolute import of a
  downloaded document and in a redirect target. This includes an empty
  query. Konstapel sends no request to such a URL and writes no file. The
  error does not show the query. A lock file with a query stops each
  operation, and the operation does not change a file.
- A proxy with a user and a password. Only the `CONNECT` request to the
  proxy contains the proxy credential. The source gets no
  `Proxy-Authorization` value, and only its own source credential. The
  lock file, the copies and the errors do not contain the proxy credential.
  This includes a refused proxy credential, a proxy that is not available
  and an error of the proxy selection.
- The proxy values without a scheme. They give the same proxy URL as the
  Go standard library.
- Proxy values that are not valid. These include a value that does not
  parse, a value without a host and a value with a different scheme. Konstapel sends no request to the proxy or to the source. This
  is also true when `NO_PROXY` excludes the host. The error gives the name
  of the variable and does not show the value.
- The priority of the uppercase variables, the `NO_PROXY` exclusions and
  the loopback hosts.
- The proxy selection for each redirect target. A target that `NO_PROXY`
  excludes gets a direct connection. The other targets use the proxy.
- A local profile with a relative local import and a public https import.
  The closure records the SHA-256 of each document.

The tests in `internal/authorcmd` run `konstapel bundle lock` with a local
https test server. They check these items:

- A project without remote imports. The command writes no file.
- The lock of a new import, a second run without a download, an upstream
  change without `--refresh` and the change with `--refresh`. Also a run in
  the current directory.
- HTTP 401 and 403 responses: the procedure for a local import, and no
  change of the project. An HTTP 404 response does not show this procedure.
  A refresh that fails keeps the lock and the copies.
- A URL with user information: the procedure for a local import, no
  request and no secret part of the URL in the message.
- A URL with a query and a lock file with a query. The message gives the
  procedure for a local import and does not show the query. The command
  sends no request and does not change the project.
- A proxy from `HTTPS_PROXY` and from `https_proxy` with a user and a
  password, in a separate process with the standard transport. The source
  gets no `Authorization` and no `Proxy-Authorization` value. The command
  does not use `HTTP_PROXY`. The messages, `bundle.lock`, the copies and the
  built bundle with its resolution record do not contain the proxy
  credential. A refused proxy credential and a proxy that is not available
  also do not show it. A proxy value without a scheme uses `http`.
- An `HTTPS_PROXY` value that is not valid. The command stops before a
  request to the proxy or to the source, and the message does not show the
  value.
- The command sends no `Authorization` value. This is also true when
  registry credentials, a `.netrc` file and a Docker configuration for the
  source host are present. It is also true after an HTTP 401 response with
  a challenge.

The tests of the kubectl plugin and of the runtime image make sure that
they do not have the `bundle lock` command or `internal/bundle/importlock`.

A test locks the NIST SP 800-53 Moderate profile from a test server with the
layout of `usnistgov/oscal-content`. It resolves the locked closure two
times with the pinned resolver after the server stops. The two catalogs are
the same. Not verified: real internet servers, proxies, and HTTP
authentication schemes other than an `Authorization` value.

## Named baselines

> **Status.** Partial. Konstapel implements the resolution of each named
> baseline in `internal/bundle/baseline` (task 3.1 of
> `enable-independent-bundle-authoring`). It implements the resolution
> record and the validation of the mappings in
> `internal/bundle/baselinecheck`. The runtime uses only
> `internal/bundle/baselinecheck`.

> **Commands.** The `bundle validate` command (task 5.1) and the
> `bundle build` command (task 5.2) resolve each baseline and examine its
> mappings. A ComplianceProfile selects a baseline (task 3.2,
> [Baseline selection at runtime](#baseline-selection-at-runtime)).
> Partial: the C2P export has no fixed framework (task 4.1, refer to
> [OSCAL versions and the C2P conversion](#oscal-versions-and-the-c2p-conversion)).

> **Coverage.** Partial: coverage and the association of supporting documents
> use the selected baseline (task 4.2, refer to
> [Named baselines](control-coverage.md#named-baselines)). An assessment
> exports the evidence of format v2 content for the selected baseline (task
> 4.3). No release contains this function.

A bundle can have more than one named baseline. A baseline is a set of
controls from one OSCAL profile. Each baseline in `bundle.yaml` has a name,
the source profile and the component definitions with its mappings. The
policies are the same for all baselines. For example, one bundle can have a
custom baseline and a CCM v4 baseline:

```yaml
baselines:
  - name: custom
    profile: oscal/custom/profile.json
    mappings: [oscal/custom/component-definition.json]
  - name: ccm
    profile: oscal/ccm/profile.json
    mappings: [oscal/ccm/component-definition.json]
```

Konstapel has no built-in framework. A NIST, CCM or custom catalog is
ordinary OSCAL input. A ComplianceProfile selects exactly one baseline
(`spec.baseline`). To assess a second baseline, use a second
ComplianceProfile.

### Resolution at build time

For each baseline, the build does these steps:

1. It checks the import lock offline (refer to
   [OSCAL import lock](#oscal-import-lock)).
2. It resolves the profile with the pinned resolver (refer to
   [OSCAL profile resolver](#oscal-profile-resolver)).
3. It finds the source catalog of each control of the resolved catalog.
4. It writes the resolution record.
5. It checks the mappings of the baseline against the resolved catalog.

The result is two files for each baseline: the resolved catalog (role
`resolved-catalog`) and the resolution record (role `resolution`). The bundle
descriptor names them in `baselines[].catalog` and
`baselines[].resolution`. The bundle build puts them at
`content/baseline-<name>.catalog.json` and
`content/baseline-<name>.resolution.json` (refer to
[Artifact layout](#artifact-layout)). The controller does not resolve a
profile. It uses only the resolved catalog in the verified bundle.

### Resolution record

The resolution record has the format
`konstapel.policy.bundle.resolution/v1`. Example:

```json
{
  "format": "konstapel.policy.bundle.resolution/v1",
  "baseline": "org",
  "profile": "oscal/profile-org.json",
  "resolver": {"name": "oscal-cli", "version": "3.2.0", "library": "7.2.0"},
  "sources": [
    {"path": "oscal/catalog-a.json", "model": "catalog", "size": 2157, "sha256": "<hex>"},
    {"path": "oscal/imports/oscal.example.com/catalog-b-0ac87c07c2e4b451.json", "model": "catalog", "size": 1234, "sha256": "<hex>",
     "url": "https://oscal.example.com/catalog-b.json"},
    {"path": "oscal/profile-org.json", "model": "profile", "size": 1820, "sha256": "<hex>"}
  ],
  "catalog": {"uuid": "<uuid>", "size": 2950, "sha256": "<hex>"},
  "controls": [
    {"id": "org-1", "source": "<sha256 of oscal/catalog-a.json>"},
    {"id": "iam-01", "source": "<sha256 of the catalog-b copy>"}
  ]
}
```

These rules apply to the record:

- The paths are relative to the project root. The resolved catalog uses the
  same paths in its `source-profile` link.
- `resolver` identifies the resolver that made the catalog.
- `sources` lists each document of the profile closure in the order of its
  path, with its model, size and SHA-256. A locked copy in `oscal/imports/`
  also has its `url` from the lock file. An authored document has no `url`.
- `catalog` gives the `uuid`, the size and the SHA-256 of the resolved
  catalog.
- `controls` lists each control of the resolved catalog in the order of the
  catalog, also the controls in other controls. `source` is the SHA-256 of
  the source catalog that has a control with this identifier. This is the
  original source identity of the control.
- The record is JSON with the members in the order of the example, an
  indent of two spaces and a final newline. It has no time stamp. The same
  sources give the same bytes.
- A reader refuses another format by its name. It also refuses unknown
  members, repeated JSON keys, a record of more than 16 MiB and each
  incorrect value.

The resolved catalog digest and the control or statement identifier
identify the target of a mapping in the baseline.

### Catalog identifier conflicts

A control identifier must identify one control in a baseline. The build
stops with an error in these conditions:

- The resolver adds two controls with the same identifier to the resolved
  catalog. For example, a profile selects `ac-1` from two catalogs.
- Two source catalogs with different bytes have a control with the same
  identifier as a control of the resolved catalog. This is also an error
  when the profile selects the control from one catalog only. Konstapel does
  not know which control the identifier means.

Konstapel does not merge or equate two controls because their identifiers
are the same. To remove the conflict, give each control a distinct
identifier, or remove one catalog from the closure. Two copies with the same
bytes are one source identity. They do not cause a conflict.

### Mappings

A component definition of a baseline maps checks to controls or statements.
It uses the C2P conventions of the existing bundles:

- A `software` component declares each rule with a `Rule_Id` property and a
  `Rule_Description` property. Both have the same `remarks` value, the rule
  set. The description must not be empty.
- A `validation` component gives each rule its `Check_Id`, also by rule set.
  Its title is the provider name of `compatibility.provider`, for example
  `konstapel-kyverno` for `konstapel-kyverno/v1`.
- A `Rule_Id` property on an implemented requirement maps the check to the
  control. A `Rule_Id` property on a statement maps the check to the
  statement.
- The description of the statement, or else of the implemented requirement,
  is the rationale. Write what the check covers and its limits. State if the
  coverage is partial. The rationale must not be empty.

The `source` of a control implementation selects the baseline. It is one of
these documents:

- The source profile of the baseline. The mappings can then use each control
  of the resolved catalog.
- A source catalog of the baseline closure. The mappings can then use only
  the controls of the resolved catalog that come from this catalog.

Write `source` as a path relative to the component definition, or as the
locked https URL of an import. A control implementation applies to each
baseline that lists its component definition and has this source. Thus one
component definition can have control implementations for more than one
baseline.

The validation fails in these conditions:

- A mapped control is not a control of the resolved catalog of the baseline.
  For example, the profile excludes the control, or only another baseline
  has it.
- A control implementation with a catalog source maps a control from another
  catalog.
- A mapped statement is not a statement part of the control in the resolved
  catalog, or a part in a statement part. Thus tailoring applies: a mapping
  to a part that an `alters` step removed fails. A part that an `alters` step
  added to the statement is valid. A guidance part and a part of a nested
  control are not statements of the control.
- An implemented requirement or a statement maps no rule, or a mapping has
  no rationale.
- The software component does not declare a mapped rule. A rule has no
  `Rule_Description`, or it has no `Check_Id` or more than one.
- A rule is not a check of the bundle with the same `checkID`. A declared
  rule has no mapping.
- A control implementation applies to no baseline that lists its component
  definition. A component definition of a baseline has no control
  implementation for that baseline. No baseline lists a component
  definition.
- In one baseline, two component definitions map the same rule, or a rule
  maps the same control or statement two times.
- A check of the bundle has no mapping in any baseline.
- The `source` is not a relative path in the project or an https URL, or it
  has a query or a fragment.
- A component definition does not state OSCAL `1.1.3`, or the C2P model does
  not keep one of its members. Refer to
  [OSCAL versions and the C2P conversion](#oscal-versions-and-the-c2p-conversion).
- A component definition does not agree with the OSCAL 1.1.3 schema.
- A control implementation of a baseline states a `Framework_Short_Name`
  that is not the baseline name.

The mapping placeholder of `konstapel bundle init` names a control that does
not exist. Thus the validation also fails for it.

### No crosswalk inference

A mapping applies only to the baseline of its source. Konstapel does not
transfer a mapping or a result from one catalog to another catalog. It does
not use a crosswalk between frameworks. A NIST mapping does not give a CCM
result. A control with the same identifier in a different catalog is a
different control. To assess the same check for two frameworks, write a
mapping for each baseline.

OSCAL control parameters, for example `set-parameters`, are part of the
resolved catalog. They do not set policy parameters. Refer to
[OSCAL control parameters and policy parameters](#oscal-control-parameters-and-policy-parameters).

### OSCAL versions and the C2P conversion

> **Status.** Implemented for the mapping validation and the C2P export in
> `internal/assessment` and `internal/collector` (tasks 4.1 and 4.3 of
> `enable-independent-bundle-authoring`). Format v1 bundles and historical
> trees of the vendored content use this function. The export of a frozen copy
> of format v2 content uses the rules for a named baseline below (task 4.3).
> The export of the vendored content also uses these rules (task 6.1). No
> release contains the export of format v2 content.

> **Validation.** Implemented: the mapping validation of format v2 content in
> `internal/bundle/baselinecheck` applies the C2P checks of component
> definitions (owner decisions of 2026-12-24). These are the C2P decode, the
> OSCAL 1.1.3 schema and the `Framework_Short_Name` of a named baseline.

Konstapel converts mappings to an assessment plan and assessment results
with C2P. The conversion has no built-in framework, catalog or identifier
convention. It uses only the content set of the assessed content:

- `Catalog` is the catalog. The `source` of each control implementation
  must be this catalog. The control source of the plan links to it.
- `Profile` is the profile. It selects the controls of the catalog that a
  mapping can use. The generated system context imports it.
- The C2P framework is the `Framework_Short_Name` property of the assessed
  control implementations.

Format v1 bundles and historical trees of the vendored content have a fixed
closure. It is the NIST SP 800-53 Rev 5 catalog and the Moderate profile at
their `content/` paths (`assessment.V1Catalog` and `assessment.V1Profile`).
The export of this content does not change. Format v2 content and the
vendored content use the catalog and profile of their named baseline.

Konstapel supports these OSCAL versions:

| Document | Supported versions | Use |
| --- | --- | --- |
| Component definition | `1.1.3` | C2P reads only this version. |
| Catalog and profile | Each version with a schema in `content/schemas` (`1.1.3` and `1.2.3`) | Konstapel reads the structure. C2P does not read these documents. |
| Plan, results and system context | `1.1.3` | Konstapel writes these documents. |

Konstapel does not drop an OSCAL field silently. It refuses the document
instead. This error shows a member that the C2P model does not keep:

```text
oscal/component-definition.json: the C2P OSCAL 1.1.3 model does not keep /component-definition/metadata/x-review: Konstapel does not drop fields silently
```

These rules apply:

- A component definition must state OSCAL `1.1.3`. C2P decodes it with the
  OSCAL 1.1.3 model. Each member and each array element must stay after the
  decode. Otherwise the validation stops with an error that gives the JSON
  path of the member. A time stamp can change its format, but not its
  time.
- A component definition must agree with the OSCAL 1.1.3 JSON schema. A
  document that C2P decodes without loss can still disagree with the
  schema, for example with an incorrect `uuid`. The error gives the JSON path
  of the most specific violation. This is the deepest violation in the
  document.
- For format v2 content, one function does each check. The mapping
  validation of each baseline runs the checks on the component definitions
  of that baseline. Thus `konstapel bundle validate`, `konstapel bundle build`
  and the runtime reader of the bundle refuse the document. No flag stops
  the checks. The export runs the same checks again in the same order. The
  two errors give the same text and the same JSON path.
- The validation uses a copy of `content/schemas/oscal-1.1.3.json` in the
  program. A test makes sure that the two files are equal. The validation
  reads no schema file and uses no network. The export uses the schema in
  the trusted root of the controller.
- If the C2P model does not keep more than one member, the error gives the
  first member. The order is the order of the member names and of the array
  elements. Konstapel does not remove a member to make a document valid.
- These rules apply only to component definitions. C2P does not read
  catalogs and profiles. Thus a catalog or a profile of OSCAL `1.2.3` stays
  valid.
- Konstapel puts each source document into the package with its bytes. The
  plan and the results contain only the data that the conversion makes, and
  they link to the source documents.
- A statement of a mapping must be the part named `statement` of its
  control, or a part in that part. Konstapel uses the structure of the
  catalog, not the identifier. Thus `XWS-01_stm.1` and `ac-6_smt` are both
  valid statements. A guidance part and a part of a nested control are not
  statements of the control.
- Each identifier in the catalog must be unique.
- The profile must import only the catalog. It can select controls with
  `include-all`, or with `include-controls` and `exclude-controls` by
  `with-ids`, with `with-child-controls`. It can contain `merge` and
  `modify` `set-parameters`. The validation stops with an error for each
  other construct, for example `matching` or `alters`. To tailor a
  catalog, use a format v2 baseline. The pinned resolver resolves it at
  build time.
- Each assessed control implementation must state the same
  `Framework_Short_Name`. C2P converts only the control implementations of
  one framework. Thus Konstapel refuses an implementation without the
  property or with a different framework.
- C2P gives a finding the target `<control>_smt`. Konstapel replaces this
  target. A control with one mapped statement gets that statement. A control
  with more mapped statements gets its statement part in the catalog. If a
  target names no mapped control, the export stops with an error.
- One package contains one baseline. A package with parts that use a
  different catalog, profile or framework stops with the reason
  `ContentIncompatible`.

For format v2 content, the export converts one named baseline. These rules
apply:

- The baseline is the baseline that the contributions from the bundle
  record. If no contribution came from the bundle, the export uses the
  baseline that the profile selected when the run started.
- For a reporting-only check, the export also uses the baseline that the
  profile selected when the run started. A Trivy capture and the capture of
  a registered provider do not record a baseline. If such a capture records
  a different baseline, the package is a diagnostic with the reason
  `ContentMismatch`.
- If the contributions from one bundle record more than one baseline, or if
  the run has no baseline, the package is a diagnostic. Its reason is
  `ContentIncompatible`. Konstapel does not guess a baseline.
- `Catalog` is the resolved catalog of the baseline. `Profile` is its source
  profile. The mappings are the mappings that the baseline verifier verified
  again ([Named baselines](#named-baselines)).
- The C2P framework is the baseline name. Konstapel converts only the control
  implementations that apply to the baseline. It gives each of them the
  `Framework_Short_Name` property with the baseline name.
- If a control implementation of the baseline states a different
  `Framework_Short_Name`, the export stops with an error. The validation of
  format v2 content does the same check for each baseline of the bundle.
  The error gives the JSON path of the property value.
- Konstapel compares the two names exactly. It does not infer that two
  framework names or two catalogs are equivalent. Thus the name of a
  different baseline of the bundle is also an error.
- The baseline verifier reads `Rule_Id`, `Rule_Description`, `Check_Id` and
  `Check_Description` by their names. C2P reads them only in the trestle
  namespace. Thus the conversion puts these properties in that namespace.
- These changes apply only to the input of the conversion. The package
  contains the authored documents with their bytes.
- After the conversion, the controls of each assessed rule must be the
  controls of its verified mappings. If they are different, the export stops
  with an error.
- A `Rule_Id` on an implemented requirement maps the whole control. The
  generated system context gives its rationale in the remarks of the
  requirement, without a statement. A finding of the control gets its
  statement part.
- Two parts of a package use the same baseline when their baseline names,
  resolved catalog bytes and source profile bytes are equal.
- The export checks the component definitions of format v2 content against
  the OSCAL schemas of the controller.

The framework name selects control implementations only. It does not select
a provider or a plugin. The provider comes from the provider contract of the
content.

### OSCAL control parameters and policy parameters

An OSCAL control parameter and a policy parameter are two different things:

- An OSCAL control parameter is a value of a control in the catalog. For
  example, a profile can use `set-parameters` to set a review period. The
  resolver writes the value into the resolved catalog. The value describes
  the control. It does not change a policy.
- A policy parameter is a value that the policy uses when the engine
  examines a resource. Only the parameter schema of the policy and the
  `spec.policies[].parameters` of a ComplianceProfile give its value
  ([Effective parameters](integration/targeting-api.md#effective-parameters)).

Konstapel does not connect the two models. It does not copy an OSCAL value
into a policy parameter, and it does not copy a policy parameter into the
catalog. A policy parameter and an OSCAL parameter with the same name stay
two values. A change of one does not change the other, and it does not
change the enforcement. Only an edit of the profile `parameters` or of the
pinned bundle changes the effective parameters.

If a policy parameter and a control parameter have a relation, explain the
relation in the mapping. Write it in the rationale (the `description`) of the
control or the statement. For example, write which policy parameter an
administrator must set to agree with the organization value of the control.
Do not write that the same name makes the two values equal. The mapping
does not set or check the relation. The review of the content and the
administrator who writes the profile are responsible for it.

### Verification of a built baseline

A reader of a built bundle checks the record without the resolver. The check
fails in these conditions:

- The resolved catalog has a different size, SHA-256 or `uuid` than the
  record.
- The `source-profile` link of the catalog is not the profile of the record.
- A source document has different bytes or a different model.
- The controls of the catalog, or their source identities, are not the
  controls of the record.

This check does not show that the resolver made the catalog from the
sources. A changed catalog with a changed record passes it. Thus the native
validator also resolves the profile again and compares the bytes. A different catalog or record fails
with the name of the baseline. A different resolver version also gives
different bytes.

The SHA-256 values prove the identity of the bytes. They do not prove the
statements of a mapping. The review of the build and the trust in the publisher
are responsible for the mappings.

### Baseline selection at runtime

> **Status.** Implemented. The runtime reads format v2 content and applies
> `spec.baseline` in targeting (task 3.2 of
> `enable-independent-bundle-authoring`). The CRD schema makes
> `spec.baseline` necessary, and content without named baselines does not
> resolve (task 6.1). No release contains this function.

> **Assessments.** Coverage uses the selected baseline (task 4.2). An
> assessment run freezes format v2 content and exports the selected baseline
> (tasks 4.1 and 4.3). The capture records the baseline of each contribution
> and each subject (task 4.3). The contributions, the revisions and the
> policy-change preview include the baseline name (task 3.3). No release
> contains these functions.

The manifest of a format v2 bundle has the artifact type
`application/vnd.konstapel.policy.bundle.v2+json`. The runtime refuses a
manifest with an artifact type that is not the artifact type of the
descriptor format. Thus a reader of format v1 refuses format v2 content
before it reads the descriptor.

The archive keeps the OSCAL closure below `content/`. A closure path is
relative to the project root. The archive path of a document starts with
`content/`, and its closure path comes next. For example, the project file
`oscal/ccm/profile.json` is `content/oscal/ccm/profile.json` in the archive.
The paths of a resolution record, the `source-profile` link of a resolved
catalog and the `source` of a control implementation are closure paths. The
profile and the mappings of each baseline in `bundle.json` must be below
`content/`.

Before the cache adds format v2 content, it verifies each named baseline
without the resolver:

1. The resolution record is the record of the baseline, and it names the
   profile of the baseline.
2. The resolved catalog and each source document have the bytes of the
   record ([Verification of a built baseline](#verification-of-a-built-baseline)).
3. The mappings agree with the resolved catalog
   ([Mappings](#mappings)). Each check of the bundle has a mapping in one or
   more baselines.

Content that fails this verification is not available. The content source
reads the baselines again from the same bytes, one time for each digest.
Targeting gets each baseline name and the policies that it maps.

The verifier keeps the result of each catalog and source document that it
accepted in memory, with limits on their number and total size. The key of a
result is the SHA-256 and the size of the bytes and the version of the
verifier. Before the verifier uses a kept result, it calculates the SHA-256
of the bytes that it read. It compares this value with the resolution record
or the file inventory. The verifier keeps no failure. The record checks, the
mappings, the bundle trust, the signatures, the baseline selection and the
authorization do not use the kept results.

Each cache keeps a maximum of 64 results and a maximum of 128 MiB of catalog
bytes. The 128 MiB limit applies to the bytes of the documents. It does not
limit the memory of the process. The parsed objects and the verifications
that run at the same time use more memory. The cache does not keep a document
that is larger than 128 MiB, but the verifier verifies that document each
time. When the cache is full, it removes the least recently used results
until it is in the two limits.

Each ComplianceProfile must name one of these baselines in
`spec.baseline`. These conditions give `InvalidConfiguration`:

| Condition | Result |
| --- | --- |
| The profile has no `spec.baseline`. | No policy of the profile resolves. Konstapel does not select a first, single or NIST baseline. |
| The bundle does not declare the baseline. | No policy of the profile resolves. |
| A selected policy has no mapping in the baseline. | That policy does not resolve. The other policies resolve. |
| The content has no named baselines (format v1, or a vendored tree before task 6.1). | No policy of the profile resolves. The message tells you to pin format v2 content and to name one of its baselines. |

The API server rejects a new profile without `spec.baseline`. A profile from
a release before 0.7.0 can have no `spec.baseline`. For a binding-level
problem in this table, the binding applies no new policy. It keeps the
engine policies that it applied before
([Profile migration for 0.7.0](#profile-migration-for-070)).

The selection of a baseline does not change the namespaces of a binding or
the exception eligibility. Each contribution records the selected baseline,
and its revision includes it (targeting contract version 2). The engine
policy records it in the annotation `compliance.erenius.io/baseline`.

A change of `spec.baseline` is a new profile generation. Thus each contribution gets a
new revision, the engine policies get new names, and earlier exception
acceptances do not apply. A change back to the earlier baseline also gets a
new revision. The policy-change preview shows a change of the baseline as
`baseline-changed`.

### Profile migration for 0.7.0

> **Status.** Implemented. No release contains this change. 0.7.0 is the
> first release that can contain it.

0.7.0 breaks compatibility one time. The owner allows this break. These are
the changes:

- The CRD schema makes `spec.baseline` necessary.
- Content without named baselines does not resolve. This content is bundle
  format v1 content and a vendored tree before task 6.1. Examples are the
  released `konstapel-privileged-containers` 0.1.0, the released
  `konstapel-linux-hardening` 0.1.0 and each third-party format v1 bundle.
- The vendored content declares the named baseline
  `nist-800-53-rev5-moderate`. Its digest changed to
  `sha256:7fa297e74fad6a49ea4f638ea4be7437c2d6984cd0184b8985fcce6f354fd245`.

A profile of content without named baselines gives `InvalidConfiguration`
for the profile and for each binding. This is the message:

```text
bundle NAME@DIGEST declares no named baselines (bundle format v1), and content without named baselines no longer resolves; pin bundle content that declares baselines (format v2) and name one of them in spec.baseline
```

A profile without `spec.baseline` also gives `InvalidConfiguration`.

The vendored content of a release before 0.7.0 gives `ContentUnavailable`,
not `InvalidConfiguration`. 0.7.0 does not serve the vendored digest of an
earlier release. The profile message is `content unavailable: ... is not
served here`, and the binding message is `bundle ... is not available`.

In each of these cases, a binding of the profile applies no new policy. It
keeps the engine policies that it applied before, and it does not change
them. The controller does not maintain these
policies. A run of such a binding ends `UnsupportedContent`
([Upgrade procedure for 0.7.0](#upgrade-procedure-for-070)).

Do the upgrade in the order of
[Upgrade procedure for 0.7.0](#upgrade-procedure-for-070). Do these steps for
each ComplianceProfile:

1. Select content that declares named baselines (format v2).
2. For the vendored content, use the digest
   `sha256:7fa297e74fad6a49ea4f638ea4be7437c2d6984cd0184b8985fcce6f354fd245`.
3. For an official bundle, use the digest of its format v2 release.
4. For a third-party format v1 bundle, get or build a format v2 version
   ([Build a bundle](#build-a-bundle)).
5. Set `spec.baseline` to one baseline that this content declares.
6. For the official content and the vendored content, use
   `nist-800-53-rev5-moderate`.
7. Remove each policy that the baseline does not map. Put it in a second
   profile with a baseline that maps it.
8. Create the new profile with a new name.
9. Create a new binding beside each old binding, with the same selector and
   mode.
10. Make sure that each new binding reports `Resolved=True` and
    `EngineReady=True`.
11. Remove the old bindings. Then remove the old profile.

No release contains a format v2 version of an official bundle. Until such a
release exists, move a profile of an official format v1 bundle to the
vendored content. For the vendored policies, refer to
[Official definitions in format v2](#official-definitions-in-format-v2). The
staged order is the order of
[Migrating to 0.2.0](integration/linux-hardening.md#migrating-to-020). The
new profile gives new revisions. Thus earlier exception acceptances do not
apply to the new engine policies.

Konstapel does not change a profile for you, and it does not remove cluster
data. These are the limits of an older reader and of a rollback:

- A release before 0.7.0 does not know `spec.baseline`. It does not read the
  baseline of a profile.
- The CRD of 0.7.0 makes `spec.baseline` necessary. A rollback needs the CRDs
  of the earlier release and the profiles of `backup.yaml`.
- A release before 0.7.0 cannot read format v2 bundles. A rollback to an
  earlier release is not supported while a profile selects format v2 content
  ([The 0.7.0 exception and rollback](#the-070-exception-and-rollback)).
- A release before 0.7.0 does not serve the new vendored digest. Its
  vendored content has the digest
  `sha256:39dcd9f643a36ab2302f1959c8fa5089e91c11977f427359aa315606354bba71`.
- 0.7.0 reads each retained package of an earlier release. It does not
  interpret a retained package again with a baseline.

These tests show the baseline selection without a cluster:

- `internal/targeting/baseline_test.go`: missing and unknown baselines, a
  policy without a mapping, and content without named baselines. Also the same result for a baseline that maps all policies, and
  new revisions after a change of the baseline.
- `internal/bundle/baselinecheck/content_test.go`: the verification of the
  baselines and its failures.
- `internal/bundle/content/v2_test.go`: format v2 content in a real cache, a
  manifest with the wrong artifact type, and no assessment of format v2
  content.
- `internal/controller/baseline_status_test.go`: the same problems in the
  profile status and the binding status, and no applied policy.

### Upgrade procedure for 0.7.0

> **Status.** Implemented. No release contains this change. The owner
> decided this procedure on 2026-12-24 (decisions 11 and 12). The owner
> accepts the interruption for the test deployment in this breaking
> transition.

The upgrade to 0.7.0 does not keep continuous enforcement. It also stops
assessments until you migrate each profile. Do the steps in this order.

#### Affected profiles and bindings

A ComplianceProfile of 0.6.0 cannot have `spec.baseline`, and 0.6.0 cannot
resolve format v2 content. Thus each profile and each binding of 0.6.0 is
affected. Do not add a baseline to format v1 content before the upgrade.
0.7.0 refuses that combination.

List the profiles and their pins before the upgrade:

```sh
kubectl get complianceprofiles -o custom-columns='NAME:.metadata.name,BUNDLE:.spec.bundle.name,DIGEST:.spec.bundle.digest'
```

List the bindings, their mode and their schedule:

```sh
kubectl get compliancebindings -o custom-columns='NAME:.metadata.name,PROFILE:.spec.profileRef.name,MODE:.spec.mode,NEXT:.status.assessment.schedule.nextDue,ACTIVE:.status.assessment.schedule.activeRun.name'
```

List the bindings in Deny mode. They need the most care:

```sh
kubectl get compliancebindings -o jsonpath='{range .items[?(@.spec.mode=="Deny")]}{.metadata.name}{"\t"}{.spec.profileRef.name}{"\n"}{end}'
```

List the engine policies of one binding:

```sh
BINDING_UID=$(kubectl get compliancebinding <binding> -o jsonpath='{.metadata.uid}')
kubectl get validatingpolicies.policies.kyverno.io \
  -l "app.kubernetes.io/managed-by=konstapel,compliance.erenius.io/binding-uid=${BINDING_UID}" \
  -o custom-columns='NAME:.metadata.name,ACTIONS:.spec.validationActions'
```

#### Step 1: stop new runs and let the runs finish

Konstapel has no control that pauses scheduled runs or requested runs. These
steps do not give a guaranteed pause. A check for active runs is not
sufficient. The scheduler of 0.6.0 starts a new scheduled run at each
`nextDue`. A namespace team can create an AssessmentRequest at each time.

Do not use the removal of RBAC permissions as a pause. It is not a complete
pause. A user can get a permission from more than one grant. The removal
also does not stop the scheduler.

Do these steps:

1. Tell the namespace teams to create no AssessmentRequest until step 4.
2. Do not create a manual AssessmentRun until step 4.
3. Find the earliest `nextDue` in the binding list. Do the upgrade before
   that time.
4. Make sure that no run is active. Each run must show `Completed` or
   `Failed`:

   ```sh
   kubectl get assessmentruns -o custom-columns='NAME:.metadata.name,BINDING:.spec.bindingRef.name,PHASE:.status.phase'
   ```

5. Make sure that no request shows `Pending` or `Running`:

   ```sh
   kubectl get assessmentrequests -A
   ```

6. Export the configuration:

   ```sh
   kubectl get complianceprofiles,compliancebindings -o yaml > backup.yaml
   kubectl get complianceexceptions -A -o yaml > exceptions-backup.yaml
   ```

7. Keep the packages in the destination. 0.7.0 reads the packages of
   earlier releases, and it does not write them again.
8. Immediately before step 2, do steps 3, 4 and 5 again.
9. Do not do step 2 if a run is active or if the earliest `nextDue` is too
   near.
10. In that case, wait for a different time window. Then do steps 8 and 9
    again.

A run can start during the transition, also when you do these steps. The
run then ends `Failed` with `UnsupportedContent`, because its content has
no named baselines (format v1). The run stops, and 0.7.0 does not try it
again (refer to [Step 2: upgrade the charts](#step-2-upgrade-the-charts)).
Issue [#820](https://github.com/backend-bunny/Konstapel/issues/820) records
a control that suspends scheduled and requested runs as later work. That
control will let the active runs finish.

#### Step 2: upgrade the charts

Upgrade the CRD release first (refer to [CRD chart](charts.md#crd-chart)).
Then upgrade the runtime release immediately (refer to
[Runtime chart](charts.md#runtime-chart)). Between the two upgrades, the
0.6.0 controller continues to schedule runs.

0.7.0 does these things with the runs and the policies of 0.6.0:

- **A run that 0.6.0 did not finish.** The staging volume of each controller
  pod is an `emptyDir`. The runtime upgrade replaces the pods. Thus a run in
  `Collecting` ends `Failed` with `CaptureLost`. A run in `Publishing` either
  commits the package that 0.6.0 staged in the destination without a change,
  or ends `CaptureLost`. 0.7.0 does not assess such a run again.
- **A run of old content.** 0.7.0 ends each run of content that it does not
  assess with the reason `UnsupportedContent`. Examples are a run that starts
  after the upgrade on a binding of a 0.6.0 profile, and a run whose staged
  capture survives the upgrade. The run gets `Failed` and `Published=False`
  before it freezes or publishes anything. 0.7.0 does not assess the run
  against the new content or a baseline, and it does not try the run again.
  A request of such a run gets `Failed` with the same reason.
- **A binding of a 0.6.0 profile.** The binding reports `Resolved=False`
  and `EngineReady=False` with `StaleRevision`. The `EngineReady` message
  names the kept engine policies. For the vendored content of 0.6.0, the
  reason of `Resolved` is `ContentUnavailable`, because 0.7.0 does not serve
  its digest. For a format v1 bundle from a registry, the reason is
  `InvalidConfiguration`. The profile reports the same reason.
- **The delivered engine policies.** The policies stay in the cluster
  without a change. A policy in Deny mode continues to deny admissions. But
  the controller does not maintain these policies. It does not restore a
  changed or removed policy. It does not apply a change of the old binding or
  its profile. The policies stay until you remove the old binding.
- **The scheduler.** The scheduler continues to start scheduled runs on the
  old bindings. It starts one run in each assessment interval of an old
  binding until you migrate or remove the binding. Each of these runs ends
  `Failed` with `UnsupportedContent`. This is a new run in each interval. It
  is not a retry of a failed run. 0.7.0 does not start a failed run again,
  and it starts no other run before the next `nextDue`.
- **The status of an old binding.** The binding continues to show the
  reason of its `Resolved` condition. The reason is `ContentUnavailable` for
  the vendored content of 0.6.0, and `InvalidConfiguration` for a format v1
  bundle from a registry. Each failed run shows
  `UnsupportedContent` in its `Published` condition. A failed run is not
  fresh or passing evidence. It publishes no package, and it has no
  summary. It does not replace the coverage report in
  `status.assessment.current.coverage`, and it does not clear
  `status.assessment.schedule.outstandingSince`.

Konstapel does not add a baseline to a profile, and it does not select a
baseline for a profile. A profile without `spec.baseline` stays invalid.
The migration in step 3 is the remedy. 0.7.0 has no control that stops the
scheduled runs of an old binding. Issue
[#821](https://github.com/backend-bunny/Konstapel/issues/821) records this
control as later work.

#### Step 3: migrate each profile

Make a new profile and a new binding beside each old pair. Do not edit the
old profile or the old binding in place. Use the content of
[Profile migration for 0.7.0](#profile-migration-for-070).

Each released
official bundle (`konstapel-privileged-containers` 0.1.0 and
`konstapel-linux-hardening` 0.1.0) is format v1. No release contains a
format v2 version of them. Thus move such a profile to the vendored content.
The vendored content has the same five policies, and its baseline
`nist-800-53-rev5-moderate` maps each of them.

This example migrates the profile `hardening` and the Deny binding
`hardening-deny`. Copy `policies`, with their `parameters` and `exceptions`,
from the old profile. Copy `namespaceSelector`, `mode` and `assessment` from
the old binding:

```yaml
apiVersion: compliance.erenius.io/v1alpha1
kind: ComplianceProfile
metadata:
  name: hardening-v2
spec:
  bundle:
    name: konstapel-vendored
    digest: sha256:7fa297e74fad6a49ea4f638ea4be7437c2d6984cd0184b8985fcce6f354fd245
  baseline: nist-800-53-rev5-moderate
  policies:
    - name: disallow-privileged-containers
    - name: disallow-privilege-escalation
    - name: disallow-capabilities-strict
    - name: require-run-as-nonroot
    - name: restrict-seccomp-strict
---
apiVersion: compliance.erenius.io/v1alpha1
kind: ComplianceBinding
metadata:
  name: hardening-deny-v2
spec:
  profileRef:
    name: hardening-v2
  namespaceSelector:
    matchLabels:
      environment: production
  mode: Deny
```

The example has no `assessment`, because the example old binding has none.
If the old binding has `spec.assessment`, copy it to the new binding. A
binding without `spec.assessment` uses the central default destination. If
no default destination is configured, the binding has no schedule. The
scheduler then starts no run, and a manual run stays `Pending`.

Apply the manifest. Then do these steps for each new binding:

1. Make sure that the binding resolves:

   ```sh
   kubectl wait compliancebinding/hardening-deny-v2 --for=condition=Resolved --timeout=5m
   ```

2. Make sure that the engine policies are ready:

   ```sh
   kubectl wait compliancebinding/hardening-deny-v2 --for=condition=EngineReady --timeout=5m
   ```

3. List the engine policies of the new binding (refer to
   [Affected profiles and bindings](#affected-profiles-and-bindings)). Make
   sure that each policy has the annotation
   `compliance.erenius.io/baseline: nist-800-53-rev5-moderate`.
4. Remove the old binding. The garbage collector removes its engine
   policies, because each policy has the binding as its controller owner.
5. Remove the old profile.

While both bindings exist, the old and the new policies both apply. The new
policies have new revisions. Thus earlier exception acceptances do not apply
to them. In Deny mode, a workload that had an accepted exception can be
denied. Examine the exceptions before you remove the old binding (refer to
[Policy exceptions](integration/policy-exceptions.md)).

#### The enforcement gap

The upgrade does not keep continuous enforcement. These conditions can
cause a gap:

- You remove an old binding before its new binding reports
  `EngineReady=True`.
- A kept policy of 0.6.0 changes or disappears after the upgrade. The
  controller does not restore it.
- A namespace label changes, or you edit an old binding. The controller
  does not apply the change to the kept policies.
- A policy of the old profile has no mapping in the new baseline, and you
  do not move it to a second profile.
- You roll back to 0.6.0. Refer to
  [The 0.7.0 exception and rollback](#the-070-exception-and-rollback).

Make the time between step 2 and step 3 as short as possible.

#### Step 4: resume the assessments

Resume the assessments only after each new binding reports `Resolved=True`
and `EngineReady=True`. Do these steps:

1. Make sure that no old binding is left. Each binding must show `True` in
   the columns `RESOLVED` and `ENGINEREADY`:

   ```sh
   kubectl get compliancebindings
   ```

2. Make sure that the first scheduled run of each new binding is
   `Completed`. The scheduler starts this run when you create the binding.
   A binding without a schedule gets no run (refer to
   [Step 3: migrate each profile](#step-3-migrate-each-profile)).
3. For each run that ended `CaptureLost` or `UnsupportedContent`, start a
   new assessment of the new binding. An operator creates a manual run:

   ```yaml
   apiVersion: compliance.erenius.io/v1alpha1
   kind: AssessmentRun
   metadata:
     generateName: hardening-deny-v2-manual-
   spec:
     bindingRef: {name: hardening-deny-v2}
     scope: Binding
   ```

4. Tell the namespace teams that they can create AssessmentRequests again.
   Each request must name the new binding in `spec.bindingRef`.

A run that ended `UnsupportedContent` or `CaptureLost` stays `Failed`. 0.7.0
does not finish it later. The packages of 0.6.0 and of earlier releases stay
readable and replayable. 0.7.0 does not write them again
(`TestHistoricalVendoredPackageVerifiesAndReplays`,
`TestLegacyCapturesReadUnchanged`, `TestEarlierCapturesReevaluationUnavailable`,
`TestEarlierPackagesReevaluationUnavailable`).

These tests show the behavior of the upgrade without a cluster
(`internal/controller/upgrade_070_test.go`):

- `TestOldContentRunAfterUpgradeIsUnsupported`: a scheduled run and a
  requested run of a 0.6.0 profile end `UnsupportedContent`. Nothing is
  frozen or published, and the run is not tried again.
- `TestKeptPoliciesWithoutBaselineAreUnsupported`: a run that would assess
  a kept 0.6.0 policy ends `UnsupportedContent`.
- `TestStagedOldCaptureSurvivingUpgradeIsUnsupported`: a staged 0.6.0
  capture that survives the upgrade ends `UnsupportedContent`.
- `TestUnmigratedBindingFailsOncePerInterval`: two assessment intervals of
  an old binding start two scheduled runs. Each run ends
  `UnsupportedContent` one time, and no run starts between the two
  `nextDue` times. The binding keeps `InvalidConfiguration`. The failed runs
  publish nothing, and they do not change the evidence to fresh or passing.
- `TestUpgradeKeepsDeliveredDenyPoliciesUntilMigration`: the kept Deny
  policy does not change, the new binding applies its own policies, and the
  old binding owns the kept policy.
- `TestLostCaptureIsExplicit` and `TestPublisherRecoveryAndCaptureLost`: a
  run without its staging ends `CaptureLost`, or commits its staged package.

A test on a disposable kind cluster on 2026-12-25 did this procedure. It
started with the released 0.6.0 charts. It then used the CRD chart and the
runtime chart of commit `bfb3ad0a`, with an image from the same commit. The
test gave these results:

- The 0.6.0 controller continued on the CRDs of 0.7.0. It wrote the status
  of the profiles and the bindings. Its runs completed and published, and
  its Deny policies denied admissions.
- The API server accepted a status write and a label change on a stored
  profile without `spec.baseline`. It refused a change of the spec of that
  profile with `spec.baseline: Required value`.
- A run in `Collecting` at the runtime upgrade ended `CaptureLost`.
- A scheduled run and a manual run of a 0.6.0 profile ended
  `UnsupportedContent`. They froze nothing, and the controller did not try
  them again.
- The kept Deny policies did not change, and they denied admissions until
  the removal of the old binding.
- The new bindings got `Resolved=True` and `EngineReady=True`. Each new
  policy had the baseline annotation. A new assessment completed and
  published.
- `konstapel replay` of 0.7.0 re-evaluated each package of 0.6.0 without a
  difference.

In the test, the run of an AssessmentRequest of a binding of a 0.6.0
profile stayed `Pending`, and the request stayed `Running`. The removal of
the old binding ended both with `BindingNotFound`. Not verified: a format v1
bundle from a registry.

### Verification of the baseline function

The tests in `internal/bundle/baseline` and `internal/bundle/baselinecheck`
use the pinned resolver and the reference documents of the resolver adapter. They check these items:

- A project with three named baselines. The first profile has two source
  catalogs, an imported profile, `set-parameters` and `alters`. The second
  is a custom profile of one catalog. The third has a locked remote import.
- The records, the source identities and the URL of the locked copy.
- Two builds in different directories give the same bytes.
- Mappings to controls and statements, a statement that an `alters` step
  added or removed, excluded controls, controls of another baseline, nested
  controls and catalog sources.
- Catalog identifier conflicts with and without the selection of both
  controls, and identical copies.
- A changed resolved catalog, a changed record with a matching digest, a
  changed source and a missing baseline.
- The strict reader of the record and each mapping error above.

Not verified: real CCM v4 content (issue #818). Task 7.1 verified the
commands and the runtime use of a baseline with a NIST baseline and a custom
baseline.

## Bundle definitions

A bundle is defined by a small JSON file at `bundles/<name>/definition.json`.
It holds the descriptor fields and an `include` list. The descriptor fields are
name, version, source repository, policy and check inventory, scope,
compatibility and OSCAL entry points. The `include` list selects existing
repository files into archive paths:

```json
{"from": "content/component-definition.json", "to": "content/component-definition.json", "role": "component-definition"}
```

The definition selects content that other owners maintain. It does not copy or
replace that content. It does not rename any C2P `Rule_Id`/`Check_Id`. It
cannot name its own commit, because the build supplies `source.revision` and
the commit time.
`{"generate": "sha256sums", "to": "content/SHA256SUMS", "role": "checksums"}`
makes the builder write a `sha256sum -c` compatible list of every `content/`
file. Upstream test fixtures stay beside the policy they exercise, so their
relative paths keep working when the archive is unpacked and tested.

### Official definitions in format v2

Task 6.1 of `enable-independent-bundle-authoring` changed the four official
definitions `bundles/<name>/definition.json` to the descriptor format
`konstapel.policy.bundle/v2`. Nobody released, tagged, signed or published
them. Each candidate needs a separate release authorization of the owner.

| Bundle | Candidate version | Minimum controller | Released format v1 definition |
| --- | --- | --- | --- |
| `konstapel-host-isolation` | `0.1.0` | `0.7.0` (earlier `0.2.0`) | None |
| `konstapel-image-sources` | `0.1.0` | `0.7.0` | None |
| `konstapel-linux-hardening` | `0.2.0` | `0.7.0` (earlier `0.2.0`) | `bundles/konstapel-linux-hardening/released/0.1.0.json` |
| `konstapel-privileged-containers` | `0.2.0` (new) | `0.7.0` | `bundles/konstapel-privileged-containers/released/0.1.0.json` |

Each definition declares one named baseline, `nist-800-53-rev5-moderate`.
Its profile is the vendored NIST SP 800-53 Rev 5 Moderate profile. Its
resolved catalog is `content/baseline-nist-800-53-rev5-moderate.catalog.json`.
Its resolution record is
`content/baseline-nist-800-53-rev5-moderate.resolution.json`
([Named baselines](#named-baselines)).

The format v2 payload puts each authored and upstream OSCAL document below
`content/oscal/`. Examples are
`content/oscal/host-isolation/component-definition.json` and
`content/oscal/upstream/nist/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline_profile.json`.
The component definitions do not have the `Framework_Short_Name` property,
because the baseline name is the C2P framework
([OSCAL versions and the C2P conversion](#oscal-versions-and-the-c2p-conversion)).
The payload does not contain the `content/schemas/oscal-*.json` files. The
controller checks the OSCAL documents against its own schemas. The scope stays
`os: ["linux"]` for the four bundles.

Format v2 content needs controller 0.7.0 or later. `VERSION` is `0.6.0`, and
0.7.0 is the first release that reads format v2. Until the release 0.7.0
exists, each released controller reports these candidates `Incompatible` and
delivers nothing from them.

A ComplianceProfile that pins a format v2 candidate must set
`spec.baseline: nist-800-53-rev5-moderate`. Without it, Konstapel refuses the
selection
([Baseline selection at runtime](#baseline-selection-at-runtime)). A
profile that pins the vendored content must also set this baseline. A
released format v1 bundle does not resolve
([Profile migration for 0.7.0](#profile-migration-for-070)).

The released definitions do not change. They stay byte-identical and format
v1. The privileged-containers definition moved to its `released/` path with
its bytes unchanged. The released 0.1.0 artifacts of both bundles and their
pins do not change.

**Candidate freeze (2026-12-22).** A local run froze the four candidates at
the `main` commit `876532015650f55c9324a2f3191b8ddd3bbb38aa`. For each
candidate, `bundlerelease verify`, `task bundles:package` and
`bundlerelease freeze` passed in a clean checkout. `freeze` reported the
pinned content digest of each candidate:

| Bundle | Content digest | Test files |
| --- | --- | --- |
| `konstapel-host-isolation` `0.1.0` | `sha256:21b352c5cae2e4a0e1c33d0e8de93ce983fd53b21173058e9ce26dab7aca5790` | 11 |
| `konstapel-image-sources` `0.1.0` | `sha256:0bb2d14ac2877a5fa996d89454c5ae33bf4569bd628683a3c32b70e6d7eca201` | 4 |
| `konstapel-linux-hardening` `0.2.0` | `sha256:c1335ac6fd80684b10198a5baff300ea039365b83cf7e360334351f338290805` | 24 |
| `konstapel-privileged-containers` `0.2.0` | `sha256:912321f5ebae4af844b6febedf37d8e3bebed0cde9659976d4f297e1eb63547e` | 3 |

The manifest digests of these packages are not release pins, because they
depend on the source commit and its time. Nobody tagged, signed or published
the packages. The release checklist of each bundle freezes the content again
on the release commit.

**Image-sources allowlist schema (2026-12-24).** An owner decision changed
the parameter schema of `konstapel-image-sources` `0.1.0`. The schema rejects
exact duplicate entries and entries of more than 253 characters, with the
port included. This change
also changed the content digest to
`sha256:85793df5ef5b41d8b20f0f2bc0a607fb999e9e0b793b7b7c07015f0476f9fa5d`.
Thus the freeze above is not evidence for the current image-sources content.
Steps 5 to 7 of the
[release candidate checklist](#image-sources-release-candidate-010) freeze it
on the release commit.

The policy files did not change, so the Kyverno permission matrix inputs did
not change.

### First bundle: `konstapel-privileged-containers`

The repository keeps the released 0.1.0 definition at
`bundles/konstapel-privileged-containers/released/0.1.0.json`. It packages
the existing Kyverno `disallow-privileged-containers` policy with its upstream tests,
licenses and provenance. It also packages the pinned NIST catalog and Moderate
profile, the OSCAL 1.1.3 and 1.2.3 schemas, and the existing bounded AC-6
component definition. The component definition is partial technical evidence
only. The component definition does not claim AC-6 or Moderate satisfaction.

Tests build the bundle from this repository. On the unpacked payload, the tests
check these points:

- The packaged checksums verify and agree with `content/SHA256SUMS`.
- The AC-6 mapping and descriptor inventory correspond.
- The upstream Kyverno fixtures pass.

The bundle is published as [0.1.0](#first-official-release-konstapel-privileged-containers-010).

**Candidate 0.2.0.** `bundles/konstapel-privileged-containers/definition.json`
is a new format v2 candidate, version `0.2.0`. It packages the same policy
with the named baseline `nist-800-53-rev5-moderate`. Its component definition
is `content/privileged-containers/component-definition.json`. This file is a
copy of the AC-6 component definition without the `Framework_Short_Name`
property.

The minimum controller of the candidate is `0.7.0`. Nobody released, tagged
or signed it. The pin is this:
`konstapel-privileged-containers` 0.2.0 candidate content digest `sha256:912321f5ebae4af844b6febedf37d8e3bebed0cde9659976d4f297e1eb63547e`.

### Second bundle: `konstapel-linux-hardening`

The released 0.1.0 definition is kept at
`bundles/konstapel-linux-hardening/released/0.1.0.json`, byte-identical to the
`bundle/konstapel-linux-hardening/v0.1.0` tag. It assembles the Linux workload
hardening bundle by build-time reference to sources that other changes own. It
adds no policy and copies nothing into `bundles/`.

The bundle ships five logical checks. Each check has one rule ID and one check
ID, and both are equal to its policy name. The five checks are these:

- `disallow-privileged-containers` (the first loop's vendored upstream policy).
- The owned local variants of `disallow-privilege-escalation`,
  `disallow-capabilities-strict`, `require-run-as-nonroot` and
  `restrict-seccomp-strict`. They are under `content/linux-hardening/variants/`.

The unmodified upstream originals, `variants.json`, `sources.json`, licenses and
notices ship as provenance (role `upstream`, never `policy`). Scope is
`os: ["linux"]` only. The reason is that the variants exclude an explicit
`spec.os.name: windows`. They also treat a missing OS with the Linux rules.
This treatment is a configuration convention that does not attest the node OS.

Tests ship beside what they exercise. The retained upstream CLI suites ship
under `content/upstream/kyverno/`. The variant suites from
`testdata/linux-hardening/` ship at `tests/linux-hardening/`. The variant suites
stay at the same depth, so their `../../../content/...` policy references
resolve unchanged. The rendered-binding suite stays with targeting.

Two Component Definitions ship. One is the AC-6 mapping of the first loop. The
other holds the bounded AC-6/CM-6/CM-7 mappings of the hardening change
(partial technical evidence only). Both use the same pinned NIST catalog and
Moderate profile.

`internal/bundle/hardening_test.go` builds the bundle, and its next version,
twice. It checks that the digests are identical. The test runs
`ValidateContent`. The test writes out the accepted inputs of the hardening
change. It compares the policy inventory, rule and check IDs, variant sources
and digests, scope, mappings and shipped suites with these inputs. Therefore the
test fails for an omitted or extra policy, a Windows scope or a mistyped check
ID.

The pinned Kyverno CLI runs every shipped suite on the unpacked payload.
`bundles/official-sources.yaml` carries its own publisher rule, because the
release workflow requires one for each name.

Build and inspect locally from a clean checkout (nothing is published). This
builds the current definition. The current definition is now the next version
([0.2.0](#next-version-020-independently-reported-checks)). 0.1.0 is built
from its tag:

```sh
devbox run -- scripts/bundles/package.sh konstapel-linux-hardening /tmp/hardening-bundle
jq . /tmp/hardening-bundle/package.json
```

#### Next version 0.2.0: independently reported checks

`bundles/konstapel-linux-hardening/definition.json` is now version `0.2.0`. This
version is the single-validation revision from the
`split-hardening-policy-validations` change. Kyverno stops at the first failing
validation of a policy. Therefore 0.1.0 reports nothing for the second
validation of `disallow-capabilities-strict` or `restrict-seccomp-strict` when
the first one fails. 0.2.0 ships seven policies with one validation each,
instead of five policies. The seven policies are these:

- `disallow-privileged-containers`
- `disallow-privilege-escalation`
- `require-drop-all-capabilities`
- `restrict-added-capabilities`
- `require-run-as-nonroot`
- `restrict-pod-seccomp-profile`
- `require-container-seccomp-profile`

The validations themselves are unchanged. The
[identity mapping](integration/linux-hardening.md#independently-reported-revision-oci-020)
lists the old ID behind each new check ID. Its machine-readable source is
`content/linux-hardening/split/variants.json`.

What ships:

- The four split variants (role `policy`), the revision's inventory
  `content/linux-hardening/split/variants.json` and its component definition
  `content/linux-hardening/split/component-definition.json`. That
  component definition replaces the 0.1.0 one as the OSCAL entry point, and
  each new check keeps every statement of its original check.
- The superseded combined variants. They ship with role `upstream`, as
  derivation sources only, never as policies. Every file the split inventory
  references is then in the package.
- The split CLI suites at `tests/linux-hardening/split/`. They run the
  original and both replacements on every resource. Everything 0.1.0 ships
  that is not superseded also ships.
- The definition is format v2 content with the named baseline
  `nist-800-53-rev5-moderate` (task 6.1 of
  `enable-independent-bundle-authoring`). The component definitions are at
  `content/oscal/linux-hardening/split/component-definition.json` and
  `content/oscal/privileged-containers/component-definition.json`. The second
  file is the AC-6 component definition without the `Framework_Short_Name`
  property.
- The minimum Konstapel is `0.7.0`, because 0.7.0 is the first release that
  reads format v2. The earlier candidate declared `0.2.0`. The provider
  `konstapel-kyverno/v1` and the scope `linux` do not change.

**The vendored policies do not change.** The owner decided on 2026-11-27 to
ship the split only through this separately versioned OCI bundle. The
vendored content still ships the original five policies.

Task 6.1 gave the vendored content the named baseline
`nist-800-53-rev5-moderate`. For this baseline, `content/SHA256SUMS` lists
four more files. Thus the vendored digest changed from
`sha256:39dcd9f643a36ab2302f1959c8fa5089e91c11977f427359aa315606354bba71` to
`sha256:7fa297e74fad6a49ea4f638ea4be7437c2d6984cd0184b8985fcce6f354fd245`.
Saved captures pin the earlier digest. The revision's files have their own
`content/linux-hardening/split/SHA256SUMS`.

To get independent outcomes, users must explicitly pin a profile to the 0.2.0
digest. See the example `docs/examples/bundles/linux-hardening-0.2.0.yaml`. A
vendored pin keeps the original identities and their missing sibling results.
A 0.1.0 pin does not resolve on 0.7.0, because 0.1.0 is format v1 content. Retained runs replay only against their own frozen content, never
against current content.

**0.1.0 stays readable.** 0.1.0 is immutable and is not rebuilt or
republished. The retained definition still builds from this tree to the
published content digest
`sha256:fa46e726523e4625a065519da71c6211876cdb860044d4841514aa76657d2542`.
Test coverage:

- `TestHardeningReleasedContentIsUnchanged` checks that content digest.
- `TestHardeningRevisionLeavesVendoredContentUnchanged` pins the vendored
  digest and checks that the saved fixtures still name it.
- The cache round trip stores 0.1.0 and 0.2.0 side by side.
- The frozen-member coverage test and the coverage documentation use the
  released 0.1.0 definition.
- `TestLiveBundlesHardening` uses the released 0.1.0 definition. It checks
  that 0.1.0 does not resolve and that the binding delivers nothing.

**Staged migration (change task 2.1).** Move an enforcing vendored pin to
0.2.0 with a second binding beside the old one. Never edit the enforcing
profile to do this. See
[Migrating to 0.2.0](integration/linux-hardening.md#migrating-to-020). A
0.1.0 pin does not resolve on 0.7.0
([Profile migration for 0.7.0](#profile-migration-for-070)).

`TestLiveBundlesHardeningMigration` (bundles acceptance) builds both
revisions, signs them with a per-run key and runs the procedure against
real Kyverno admission. The live test delivers 0.2.0's seven policies in
`Deny`.

**Outcome matrix (change task 3.1).** `TestLiveBundlesHardeningSplitMatrix`
(bundles acceptance) serves the signed 0.2.0 build and binds all seven
policies in `Deny` and, with assessments, in `Audit`. For each split pair it
covers both pass, first fails, second fails and both fail, on Pods,
Deployments and CronJobs:

- In `Deny`, admission rejects exactly the cases where either half fails,
  and the rejection names exactly the failing policies.
- In `Audit`, every case is admitted. Background reports on pre-existing
  Pods, Deployments and ReplicaSets give one attributable outcome per check
  and subject. Each outcome has its own policy, binding UID, revision, check
  index 0 and report result. No check is missing, so the first-failure gap of
  the original two-validation policies does not apply to 0.2.0.

**C2P export (change task 3.2).** `TestExportSplitHardeningMixedOutcomes`
and `TestExportSplitHardeningIncompleteEvidence` (`internal/collector`)
export the 3.1 outcome matrix from a frozen 0.2.0 member through C2P.

**Signed release rehearsal (change task 3.3).** The
[release rehearsal](#release-rehearsal-konstapel-linux-hardening-010-and-020)
runs the `bundle-release` steps for 0.1.0 and then 0.2.0 against a disposable
registry with a per-run key. Nothing is published. The 0.2.0 manifest digest
depends on the release commit, so the content is pinned instead:
0.2.0 release input: content digest `sha256:c1335ac6fd80684b10198a5baff300ea039365b83cf7e360334351f338290805`.
The real release must report this content digest. Change it only together
with a reviewed change to the files 0.2.0 ships.

Task 6.1 of
`enable-independent-bundle-authoring` changed the shipped files to format v2.
The superseded content digest of the format v1 candidate is
`sha256:9a56a6b48708b7308057681550cda23d15b3ea600e11bae0c592be310c9082f0`.

**Format v2 candidate (task 6.1), supersedes the 2026-12-19 records.** The
candidate reconciliation, the candidate live run and the publication
preparation below examined the format v1 candidate with the superseded
content digest. These records are historical. They are not evidence for the
current content. Do not use their digests or test file counts as release
inputs.

A local run froze the format v2 content at a `main` commit on 2026-12-22
([Official definitions in format v2](#official-definitions-in-format-v2)).
Steps 3 to 6 of the checklist freeze it again on the release commit. Step 7
runs the live checks again on that commit.

**Exception reacceptance (change task 2.2).** Acceptances and exception
settings never carry over to renamed check IDs. See
[Exceptions across the split](integration/linux-hardening.md#exceptions-across-the-split).
Existing `Forbidden` settings on old check IDs do not protect the new IDs.
Therefore the migration stages the 0.2.0 restrictions before any permissive
0.2.0 binding. It retires the old restrictions last.

**Candidate reconciliation (2026-12-19).** Task 1.1 of the
`expand-workload-policy-bundles` change compared this definition with the
evidence of the archived `split-hardening-policy-validations` change. It also
compared the definition with the current release tools. No file that 0.2.0
ships changed. The results are these:

- The definition did not change after #404. The files that 0.2.0 ships did
  not change after the archive commit (#437).
- A local build of `main` at `113d85e` gave the content digest that was the
  pin at that time. `bundlerelease freeze` reported the same content digest
  and 24 test files.
- At that commit, the manifest digest is
  `sha256:9f10f9bc6fa71fdbac3b9c179613932b561751ce1e2d19068f12d1deaca0f49b`.
  A second build is byte-identical. This digest is not a release pin, because
  it depends on the source commit and its time.
- `content/SHA256SUMS`, `content/linux-hardening/split/SHA256SUMS` and the
  packaged `content/SHA256SUMS` verify. The vendored digest does not change.
- `released/0.1.0.json` is byte-identical to the definition at the
  `bundle/konstapel-linux-hardening/v0.1.0` tag.
- The package holds the seven policies with one check each, both component
  definitions, `content/provenance.json`, `LICENSE`, `NOTICE` and the Kyverno
  and NIST licenses. The identity mapping gives one new check for each old
  validation.
- `bundles/official-sources.yaml` has a keyless rule for
  `konstapel-linux-hardening`. The tag `bundle/konstapel-linux-hardening/v0.2.0`
  does not exist.

**Candidate live run (2026-12-19).** Task 1.2 of the
`expand-workload-policy-bundles` change ran the live checks again on the
candidate content. A pull request that changes only documentation does not
run live acceptance. Therefore a manual `test` workflow run on the task branch
ran all acceptance groups.

The run is 50524287218 at commit `96c8f3c`. The tree of that commit is `main`
at `da2e319` with one documentation change. All groups passed. The results
are these:

- The environment was kind with Kubernetes v1.37.0 and Kyverno v1.19.2
  (chart 3.9.2).
- The 0.2.0 build had the content digest that was the pin at that time,
  `sha256:9a56a6b48708b7308057681550cda23d15b3ea600e11bae0c592be310c9082f0`.
  Its manifest digest was
  `sha256:d9acb2ca714cb0a34470a2cc9e0ce0493ddb8438ae2930c2ad448554bd53b6cf`.
  This digest is not a release pin. The 0.1.0 content digest and the vendored
  digest did not change.
- `TestLiveBundlesHardeningSplitMatrix` passed. In `Deny`, admission rejected
  exactly the six failing cases as a Pod, a Deployment and a CronJob. Each
  rejection named only the failing checks. In `Audit`, the background run
  expected 147 results: 123 pass, 24 fail and 0 missing. Each check of a
  split pair failed on 6 subjects and passed on 15. Each result came from its
  own policy, binding, revision and check index.
- `TestLiveBundlesHardeningMigration` passed. The staged replacement, both
  cutovers and the rollback admitted no violation in 32 probe sweeps. The
  probe denied no compliant Pod. The unrelated binding did not change.
- `TestLiveBundlesHardening` and the three vendored hardening tests of the
  `admission` group passed.
- The `checks` job passed the C2P export tests, the incomplete-evidence tests
  and `TestReleaseRehearsalLinuxHardening`. These tests do not use a cluster.
  The live matrix examines the frozen package. It does not replay the
  package without the live policies.

The `main` push run 50523919137 at `da2e319` gave the same content digest and
the same results. The
[blocked native grant cases](integration/linux-hardening.md#blocked-native-grant-cases)
did not run. They wait for upstream Kyverno. The task published nothing.

**Publication is pending.** The owner did not authorize a release of 0.2.0.
This section prepares the release for a review. It does not give the release
authorization. It does not close #362.

**Release manifest.** The table gives the release inputs from the definition.

| Item | Value |
| --- | --- |
| Name and version | `konstapel-linux-hardening` `0.2.0` |
| Tag | `bundle/konstapel-linux-hardening/v0.2.0` (does not exist) |
| Repository | `ghcr.io/backend-bunny/bundles/konstapel-linux-hardening` (public, tag `0.1.0` only) |
| Publisher rule | Keyless, `bundle-release.yml` on `main` (`bundles/official-sources.yaml`) |
| Content digest | The pin above |
| Checks | The seven checks above. Each check has one policy with one validation |
| Parameters | None |
| Provider | `konstapel-kyverno/v1` |
| Format | `konstapel.policy.bundle/v2`, named baseline `nist-800-53-rev5-moderate` |
| Minimum controller | `0.7.0` ([Minimum controller release](#minimum-controller-release)) |
| Scope | Pod, ReplicationController, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job and CronJob. Operating system `linux` |
| OSCAL | `content/oscal/linux-hardening/split/component-definition.json` and `content/oscal/privileged-containers/component-definition.json`, the NIST SP 800-53 Rev. 5 Moderate profile and its resolved catalog |
| Fixtures | 24 Kyverno test files (`kyverno test --require-tests`) |
| Tools | Go `go1.27.3`, Kyverno `v1.19.2` |
| Previous release | `0.1.0` at `sha256:9f7eb0c411a48abac34d6fdf626bd9a7b3deb5fc4874add9e3427109450b27e3`. The release of 0.2.0 does not change it |

**Publication preparation (2026-12-19).** Task 1.3 of the
`expand-workload-policy-bundles` change prepared the commands below. It did a
rehearsal of the release in a disposable local environment. The results are
these:

- A clean checkout of `main` at `4302d81` gave the content digest that was
  the pin at that time.
  `bundlerelease verify` named the tag
  `bundle/konstapel-linux-hardening/v0.2.0`. `bundlerelease freeze` reported
  the same content digest and 24 test files. `verify -package` accepted the
  package.
- At that commit, the manifest digest is
  `sha256:ce280fcaf986d88cfe892c7b3ad2be5011cd14767a40df15d00c603779ecbe88`
  and the layer digest is
  `sha256:e6d69b5d52b19871481347cc42b78579e3025472e3175b4c4b812e0fcf983c21`.
  A second build is byte-identical. These digests are not release pins,
  because they depend on the source commit and its time.
- The SHA-256 of the definition is
  `fbacaeb34be7a93c38216932543a032b84de868a4141ec1e96995527e5c24599`. The
  publication record contains this value.
- `content/SHA256SUMS` and `content/linux-hardening/split/SHA256SUMS` verify.
- An anonymous read of the registry found only the tag `0.1.0`. This tag
  names the published 0.1.0 digest.
- `TestReleaseRehearsalLinuxHardening` passed with the pinned tools. The test
  reads 0.2.0 from the disposable registry without credentials. It examines
  the sources, the licenses, the provenance, the identity mapping, both
  component definitions, the minimum controller, the single-validation
  policies and the official rule.
- The task changed no content file. It published nothing.

**Release candidate checklist.** Do the steps in sequence. Do not start a step
before the previous step passes. The steps with the label **Owner** need the
release authorization of the owner. This document does not give that
authorization.

1. Select the release commit. Use the full 40-character SHA of a reviewed
   commit on `origin/main`.
2. Make sure that the `checks` job passed on that commit. This job runs
   `TestReleaseRehearsalLinuxHardening`.
3. Run `devbox run -- go run ./cmd/bundlerelease verify -name konstapel-linux-hardening -commit <sha>`.
4. Make sure that the output names the tag
   `bundle/konstapel-linux-hardening/v0.2.0`.
5. In a clean checkout at `<sha>`, run
   `devbox run -- task bundles:package NAME=konstapel-linux-hardening OUT=<new directory>`.
6. Run `devbox run -- go run ./cmd/bundlerelease freeze -name konstapel-linux-hardening -commit <sha> -package <new directory>`.
   Make sure that `content=` shows the pinned content digest. If the digest is
   different, stop. Change the pin only with a reviewed change to the shipped
   files.
7. Run the live split-pair matrix, the migration and the C2P export again on
   the candidate (task 1.2). Record the versions and digests.
   A push to `main` runs all acceptance groups. A pull request that changes
   only documentation does not run them. To run them on a branch, run
   `gh workflow run test.yml --ref <branch>`. Make sure that the `checks`,
   `acceptance-live (bundles)` and `acceptance-live (admission)` jobs pass.
   Read the versions and digests in the `published` and `fixtures` steps of
   the `acceptance-evidence-bundles` artifact. The
   [candidate live run](#next-version-020-independently-reported-checks)
   above is the record for `da2e319`. Do this step again for a later commit.
8. **Owner.** Review the release manifest, the
   [identity mapping](integration/linux-hardening.md#independently-reported-revision-oci-020),
   the minimum controller and the
   [items that the release does not cover](#hardening-020-items-not-covered).
   Decide if this release waits for the controller release `0.7.0`.
9. **Owner.** Give the release authorization for this bundle, the commit and
   the content digest.
10. **Owner.** Dispatch the workflow with
    `gh workflow run bundle-release.yml --ref main -f bundle=konstapel-linux-hardening -f commit=<sha>`.
    Only the owner, or a person with the explicit authorization of the owner
    for this bundle, does this step.
11. Make sure that the workflow reports `status=complete`. Record the published
    manifest digest. Then do the steps in
    [Verify the hardening 0.2.0 release](#verify-the-hardening-020-release).
12. Replace the placeholder digest in
    `docs/examples/bundles/linux-hardening-0.2.0.yaml` with the published
    digest. Update this section and the release readiness page in a reviewed
    pull request.
13. Do the [consumer walkthrough](#hardening-020-consumer-walkthrough) with the
    published digest. Then do the
    [migration](integration/linux-hardening.md#migrating-to-020) for each
    binding that enforces the vendored bundle or 0.1.0.
14. Complete the draft closure report for #362 with the results of steps 11
    and 13. The draft is part of the `expand-workload-policy-bundles` change.
15. **Owner.** Review the report. Only the owner posts the report and closes
    #362.

Build it locally with the `bundles:package` command above. Publishing needs
separate release authorization through the `bundle-release` workflow, which
then creates the `bundle/konstapel-linux-hardening/v0.2.0` tag.

##### Verify the hardening 0.2.0 release

Users and the owner run these commands after the release. Set `ref` to the
published manifest digest. The commands need no registry credentials. Run
them in `devbox shell`, which has the pinned Cosign, `jq` and `curl`.

```sh
ref=ghcr.io/backend-bunny/bundles/konstapel-linux-hardening@sha256:<hex>
id=https://github.com/backend-bunny/Konstapel/.github/workflows/bundle-release.yml@refs/heads/main
iss=https://token.actions.githubusercontent.com
cosign verify "$ref" --certificate-identity "$id" --certificate-oidc-issuer "$iss" > signature.json
jq -e --arg digest "${ref#*@}" 'type == "array" and any(.[]; .critical.type == "https://sigstore.dev/cosign/sign/v1" and .critical.image."docker-manifest-digest" == $digest)' signature.json > /dev/null
cosign verify-attestation "$ref" --type slsaprovenance1 --certificate-identity "$id" --certificate-oidc-issuer "$iss" > attestation.json
devbox run -- go run ./cmd/bundlerelease verify-release -name konstapel-linux-hardening -digest "${ref#*@}" | tee verify-release.txt
grep -x -e 'version=0.2.0' -e 'content=sha256:c1335ac6fd80684b10198a5baff300ea039365b83cf7e360334351f338290805' -e 'status=complete' verify-release.txt
```

Make sure that each command passes. The last command must show three lines.

The release must not change 0.1.0. These commands verify the 0.1.0 release
again and read both tags anonymously:

```sh
devbox run -- go run ./cmd/bundlerelease verify-release -name konstapel-linux-hardening -digest sha256:9f7eb0c411a48abac34d6fdf626bd9a7b3deb5fc4874add9e3427109450b27e3 | grep -x 'status=complete'
repo=backend-bunny/bundles/konstapel-linux-hardening
token=$(curl -fsS "https://ghcr.io/token?scope=repository:$repo:pull" | jq -r .token)
for tag in 0.1.0 0.2.0; do
  curl -fsSI -H "Authorization: Bearer $token" -H "Accept: application/vnd.oci.image.manifest.v1+json" \
    "https://ghcr.io/v2/$repo/manifests/$tag" | tr -d '\r' | awk -F': ' -v tag="$tag" 'tolower($1) == "docker-content-digest" {print tag, $2}'
done
```

The tag `0.1.0` must name
`sha256:9f7eb0c411a48abac34d6fdf626bd9a7b3deb5fc4874add9e3427109450b27e3`.
The tag `0.2.0` must name the digest in `ref`.

The owner also compares the release with the publication record of the
release run. The workflow keeps the frozen package for 14 days. Download it
and give its record to `verify-release`:

```sh
gh run download <run-id> -n bundle-konstapel-linux-hardening-0.2.0 -D release-package
devbox run -- go run ./cmd/bundlerelease verify-release -name konstapel-linux-hardening -digest "${ref#*@}" -record release-package/publication-record.json -out verification.json
```

##### Hardening 0.2.0 consumer walkthrough

This walkthrough shows the fix of #362 with the published digest. It adds
`Audit` bindings beside the existing bindings. Thus it does not change
enforcement. A person does it by hand after the release. No CI workflow runs
it.

Before the release, `TestLiveBundlesHardeningSplitMatrix` does these checks
with a disposable registry. `TestLiveBundlesHardeningMigration` does the
migration with a disposable registry. Refer to the
[candidate live run](#next-version-020-independently-reported-checks). The
expected output below comes from these tests. Nobody ran this walkthrough
with a published digest.

You need a cluster with a Konstapel controller at version 0.7.0 or later and
the Kyverno version of `scripts/runtime.env`. The controller must use
`bundles/official-sources.yaml` as its source configuration. An
`EvidenceDestination` must be `Ready`. Steps 2 to 7 of the
[Audit walkthrough](integration/bundle-audit-walkthrough.md) prepare such a
cluster. Run the commands from the repository root in `devbox shell`. Use one
`bash` session.

1. Set the variables. Use the published manifest digest and the name of the
   `EvidenceDestination`.

   ```sh
   source scripts/runtime.env
   W=$PWD/out/hardening-020
   mkdir "$W"
   export DIGEST=sha256:<hex>
   CONTENT=sha256:c1335ac6fd80684b10198a5baff300ea039365b83cf7e360334351f338290805
   DEST=walkthrough
   DEST_UID=$(kubectl get evidencedestination "$DEST" -o jsonpath='{.metadata.uid}')
   ASSESS='{"spec":{"assessment":{"interval":"24h","collectionTimeout":"3m","destinationRef":{"name":"'"$DEST"'","uid":"'"$DEST_UID"'"}}}}'
   ```

2. Do the steps in
   [Verify the hardening 0.2.0 release](#verify-the-hardening-020-release).
3. Create the profile from the example. It selects the seven checks of 0.2.0.

   ```sh
   yq 'select(documentIndex == 0) | .spec.bundle.digest = strenv(DIGEST)' docs/examples/bundles/linux-hardening-0.2.0.yaml > "$W/profile.yaml"
   kubectl apply -f "$W/profile.yaml"
   kubectl wait complianceprofile/linux-hardening-independent --for=condition=Resolved --timeout=5m
   ```

4. Create a namespace and an `Audit` binding that selects only this
   namespace.

   ```sh
   kubectl create namespace hardening-020
   kubectl label namespace hardening-020 walkthrough.konstapel.dev/hardening-020=true
   kubectl apply -f - <<EOF_BINDING
   apiVersion: compliance.erenius.io/v1alpha1
   kind: ComplianceBinding
   metadata:
     name: hardening-020-audit
   spec:
     profileRef:
       name: linux-hardening-independent
     namespaceSelector:
       matchLabels:
         walkthrough.konstapel.dev/hardening-020: "true"
     mode: Audit
   EOF_BINDING
   kubectl wait compliancebinding/hardening-020-audit --for=condition=EngineReady --timeout=5m
   kubectl get compliancebinding hardening-020-audit -o jsonpath='{.status.profile.bundleDigest}{"\n"}'
   kubectl get validatingpolicies -l compliance.erenius.io/binding-uid="$(kubectl get compliancebinding hardening-020-audit -o jsonpath='{.metadata.uid}')" \
     -o custom-columns=NAME:.metadata.name,ACTIONS:.spec.validationActions
   ```

   The binding must show `$DIGEST`. The list must show seven policies, each
   with the action `Audit`.

5. Create a Pod that fails one check of each split pair. It drops `ALL` and
   adds `NET_ADMIN`. It sets no seccomp profile.

   ```sh
   kubectl -n hardening-020 apply -f - <<EOF_POD
   apiVersion: v1
   kind: Pod
   metadata:
     name: one-of-each-pair
   spec:
     restartPolicy: Never
     securityContext:
       runAsNonRoot: true
       runAsUser: 65534
     containers:
       - name: app
         image: $KONSTAPEL_WORKLOAD_IMAGE
         command: ["sleep", "3600"]
         securityContext:
           allowPrivilegeEscalation: false
           capabilities:
             drop: ["ALL"]
             add: ["NET_ADMIN"]
   EOF_POD
   kubectl -n hardening-020 wait pod/one-of-each-pair --for=condition=Ready --timeout=3m
   ```

6. Run the assessment. The evidence must be complete: seven expected results,
   seven attributable results and no missing result. Five checks pass and two
   checks fail.

   ```sh
   kubectl patch compliancebinding hardening-020-audit --type merge -p "$ASSESS"
   until RUN=$(kubectl get compliancebinding hardening-020-audit -o jsonpath='{.status.assessment.latestRun.name}') && [ -n "$RUN" ]; do sleep 3; done
   kubectl wait assessmentrun/"$RUN" --for=jsonpath='{.status.publication.phase}'=Committed --timeout=10m
   kubectl get assessmentrun "$RUN" -o jsonpath='{.status.summary}' | tee "$W/summary-0.2.0.json" | jq -e \
     '.evidence.completeness == "Complete" and .evidence.expected == 7 and .evidence.attributable == 7 and .evidence.missing == 0 and .outcomes.pass == 5 and .outcomes.fail == 2'
   ```

   If the run is `Incomplete`, read
   [If the run is Incomplete](integration/bundle-audit-walkthrough.md#10-run-the-assessment).

7. Get the package of the run as step 11 of the
   [Audit walkthrough](integration/bundle-audit-walkthrough.md#11-read-the-finding-and-the-bundle-identity)
   shows. Extract it to `$W/package`. Then examine the bundle identity and
   the result of each check.

   ```sh
   jq -e --arg d "$DIGEST" --arg c "$CONTENT" '.revisions.content | (.applied | length) == 1
     and (.applied[0] | .bundle == "konstapel-linux-hardening" and .manifestDigest == $d and .contentDigest == $c and .frozen)' "$W/package/descriptor.json"
   jq -r '.["assessment-results"].results[0].observations[] | .title as $check | .subjects[]
     | (.props | map({(.name): .value}) | add) | "\($check) \(.result) \(.["evidence-state"]) \(.["validation-index"])"' \
     "$W/package/assessment-results.json" | sort
   ```

   Expected output of the second command:

   ```text
   disallow-privilege-escalation pass Attributable 0
   disallow-privileged-containers pass Attributable 0
   require-container-seccomp-profile fail Attributable 0
   require-drop-all-capabilities pass Attributable 0
   require-run-as-nonroot pass Attributable 0
   restrict-added-capabilities fail Attributable 0
   restrict-pod-seccomp-profile pass Attributable 0
   ```

8. Compare with the original checks of the vendored content on the same
   Pod. These are the five checks and files of 0.1.0. Released 0.1.0 is
   format v1 content, and it does not resolve on 0.7.0. Kyverno reports
   only the failing validation of `disallow-capabilities-strict` and
   `restrict-seccomp-strict`. Thus the evidence is `Incomplete` with two
   missing results.

   ```sh
   kubectl apply -f - <<EOF_COMPARE
   apiVersion: compliance.erenius.io/v1alpha1
   kind: ComplianceProfile
   metadata:
     name: linux-hardening-vendored-compare
   spec:
     bundle:
       name: konstapel-vendored
       digest: sha256:7fa297e74fad6a49ea4f638ea4be7437c2d6984cd0184b8985fcce6f354fd245
     baseline: nist-800-53-rev5-moderate
     policies:
       - name: disallow-privileged-containers
       - name: disallow-privilege-escalation
       - name: disallow-capabilities-strict
       - name: require-run-as-nonroot
       - name: restrict-seccomp-strict
   ---
   apiVersion: compliance.erenius.io/v1alpha1
   kind: ComplianceBinding
   metadata:
     name: hardening-vendored-compare-audit
   spec:
     profileRef:
       name: linux-hardening-vendored-compare
     namespaceSelector:
       matchLabels:
         walkthrough.konstapel.dev/hardening-020: "true"
     mode: Audit
   EOF_COMPARE
   kubectl wait compliancebinding/hardening-vendored-compare-audit --for=condition=EngineReady --timeout=5m
   kubectl patch compliancebinding hardening-vendored-compare-audit --type merge -p "$ASSESS"
   until RUNVENDORED=$(kubectl get compliancebinding hardening-vendored-compare-audit -o jsonpath='{.status.assessment.latestRun.name}') && [ -n "$RUNVENDORED" ]; do sleep 3; done
   kubectl wait assessmentrun/"$RUNVENDORED" --for=jsonpath='{.status.publication.phase}'=Committed --timeout=10m
   kubectl get assessmentrun "$RUNVENDORED" -o jsonpath='{.status.summary}' | tee "$W/summary-vendored.json" | jq -e \
     '.evidence.completeness == "Incomplete" and .evidence.expected == 7 and .evidence.attributable == 5 and .evidence.missing == 2'
   ```

9. Remove the walkthrough objects.

   ```sh
   kubectl delete compliancebinding hardening-020-audit hardening-vendored-compare-audit
   kubectl delete complianceprofile linux-hardening-independent linux-hardening-vendored-compare
   kubectl delete namespace hardening-020
   ```

Keep `$W` and the names of both runs for the #362 report. Then move each
enforcing binding to 0.2.0 with the staged
[migration](integration/linux-hardening.md#migrating-to-020).

##### Hardening 0.2.0 items not covered

The release does not cover these items. A follow-up change or a decision of
the owner must cover them.

- **Vendored bundle and 0.1.0.** Their policies do not change. A profile
  that pins the vendored content keeps the missing sibling results. Released
  0.1.0 is format v1 content, and it does not resolve on 0.7.0. Only a
  profile that pins 0.2.0 gets independent results.
- **Native exception grants.** Konstapel creates no native exception grant
  for these checks. The
  [blocked native grant cases](integration/linux-hardening.md#blocked-native-grant-cases)
  did not run. They wait for upstream Kyverno (engine expiry, kyverno#18150,
  and namespace UID matching). The change `add-self-service-policy-exceptions`
  owns them.
- **Kyverno engine filters.** The default `resourceFilters` of the Kyverno
  chart exclude `ReplicaSet` and the namespaces `kube-system`, `kube-public`,
  `kube-node-lease` and the Kyverno namespace. Thus `Deny` does not reject a
  ReplicaSet that you create directly. With 0.2.0, it rejects the Pods of that
  ReplicaSet. The excluded admission paths stay limitations, not passes.
  Konstapel does not change these filters. Refer to
  [Kyverno resource filters](charts.md#kyverno-resource-filters).
- **Changed and removed workloads.** An update or a removal of a workload
  during collection can make an observation `Unresolved`. 0.2.0 does not
  change this behavior.
- **Windows.** A workload with `spec.os.name: windows` is not applicable. It
  is not a pass.
- **Control coverage.** The OSCAL mappings are partial. Two checks of a pair
  do not add control credit.
- **Released controllers.** The live tests use the controller of the
  checkout. The one-time check of the released `v0.2.0` controller used the
  0.1.0 bundle only. No released controller reads format v2 content.
- **Keyless signing and release notes.** The release rehearsal signs with a
  key for one run. Only the real release workflow signs keyless and writes
  the release notes.

#### Minimum controller release

The released 0.1.0 definition declares `compatibility.konstapel: "0.2.0"`. Konstapel v0.1.0
(2026-11-09) came before OCI bundle consumption. OCI bundle consumption was
added to `main` on 2026-11-12. Therefore no 0.1.x controller can consume any
bundle. 0.2.0 is the first controller release that will contain it. A lower
minimum would claim a compatibility that no released controller has.

The released `konstapel-privileged-containers` 0.1.0
(`sha256:1a2ca25a4856868170fc0059e0e1c8721c6543d9c28c5f07520ba8cdd91f88f8`)
declares minimum `0.1.0`. That is inaccurate in the same way, because no 0.1.x
controller can consume it. The release is immutable and is not changed. Its
low minimum is harmless, because every controller that can read bundles at
all (0.2.0 and later) also satisfies it.

A controller reports a bundle whose minimum exceeds its own version as
`ContentUnavailable` with class `Incompatible` ("requires Konstapel 0.2.0 or
later; this controller is 0.1.0"). The controller delivers nothing from that
bundle ([Compatibility](#compatibility)).

The controller's version comes from `VERSION` through `-ldflags -X main.version`
(`scripts/build.sh`). A controller with version `dev`, which a plain `go build`
keeps, rejects every OCI bundle as a configuration error. After the 0.2.0
release, `VERSION` on `main` is 0.2.0 or later. Therefore a build of `main`
satisfies the minimum of the released 0.1.0. Each controller release from
0.2.0 also satisfies it.

The format v2 candidate 0.2.0 declares `compatibility.konstapel: "0.7.0"`.
The other format v2 candidates declare the same minimum
([Official definitions in format v2](#official-definitions-in-format-v2)).
0.7.0 is the first release that reads format v2. `VERSION` on `main` is
`0.6.0`. Thus a build of `main` with that version does not satisfy this
minimum. `TestRepositoryBundleMinimums` (`internal/bundle/content`) pins the
outcomes of the released definitions and of the format v2 candidates. It
uses 0.1.0, 0.2.0-rc.1, 0.2.0, a later patch, 0.6.0, 0.7.0-rc.1, 0.7.0 and
0.8.0.

#### Release readiness

Verified for the released 0.1.0 definition:

- Build, reproducibility, content validation, inventory, variant digests,
  mappings and every shipped Kyverno CLI suite (above), and a cache round trip.
- `TestLiveBundlesHardening` in the [bundles acceptance](#bundle-acceptance)
  group. It uses the bundle that the test builds from the checkout. The test
  signs the bundle with a per-run test key and serves it from a disposable TLS
  registry. The bundle goes through the production verifier, the in-process
  controller and the pinned Kyverno. A controller at 0.1.0 reports it
  `Incompatible` and delivers nothing. At 0.2.0, all five policies are
  delivered in `Deny` and `Audit`. Real admission requests are decided for the
  privileged check and all four hardening checks. Since task 6.1 of
  `enable-independent-bundle-authoring`, the test expects
  `InvalidConfiguration` at 0.2.0, because 0.1.0 has no named baselines.

The released bundle (keyless-signed by the `bundle-release` workflow) with
the released 0.2.0 image and charts is covered in
[Verified against the released 0.2.0 controller](#verified-against-the-released-020-controller).

Not verified: the exception lifecycle of the hardening change (its tasks 5.x)
and the combined expanded-assessment acceptance (6.x). Both remain open, for
the vendored and 0.1.0 family and for OCI 0.2.0 alike. Both are blocked upstream on
Kyverno. The released-controller verification below used the 0.1.0 family only.
Old IDs on a 0.2.0 pin fail with `UnknownPolicy` instead of resolving to part
of the split (`TestHardeningPinEditInPlace`).

#### Verified against the released 0.2.0 controller

On 2026-11-13 the released artifacts were run together by hand on a
disposable kind cluster (`scripts/environment.sh`, kind node `v1.37.0`,
Kyverno chart 3.9.2). The run followed the
[Audit walkthrough](integration/bundle-audit-walkthrough.md) with the
released image and charts in place of a local build. No CI workflow repeats
this run.

| Artifact | Digest |
| --- | --- |
| Controller image (release notes v0.2.0; the runtime chart's default) | `ghcr.io/backend-bunny/konstapel@sha256:4312dfd017ea963f23b02146921c8e3649b33b431ce408a51e6dbbfdf894a239` |
| CRD chart 0.2.0 | `ghcr.io/backend-bunny/charts/konstapel-crds@sha256:b919fc9d07aee63559d756724c56dd0e0a33ef2fe87a38673ebad58000ae4a35` |
| Runtime chart 0.2.0 | `ghcr.io/backend-bunny/charts/konstapel@sha256:68c186d6a5a509aff9a7429b3a1ac59b1c288c53322a3b4acc253c5245dd2911` |
| `konstapel-privileged-containers` 0.1.0 | `ghcr.io/backend-bunny/bundles/konstapel-privileged-containers@sha256:1a2ca25a4856868170fc0059e0e1c8721c6543d9c28c5f07520ba8cdd91f88f8` |
| `konstapel-linux-hardening` 0.1.0 (source `c8a4ec8`, content `sha256:fa46e726523e4625a065519da71c6211876cdb860044d4841514aa76657d2542`) | `ghcr.io/backend-bunny/bundles/konstapel-linux-hardening@sha256:9f7eb0c411a48abac34d6fdf626bd9a7b3deb5fc4874add9e3427109450b27e3` |

Passed:

- **Artifacts, read anonymously.** Cosign verified the image signature, and
  both charts' signatures and `chart-inputs/v1` attestations, under the
  release identities in [Releases](releases.md). `helm pull` by digest
  produced archives matching the release notes' SHA-256 values. Cosign and
  `bundlerelease verify-release` (`status=complete`) verified both bundles.
- **Installation.** Both charts were installed from those pulled archives,
  with `docs/examples/charts/development.yaml`, `download.enabled=false` and
  `bundles.sourcesConfigMap` naming a ConfigMap that holds
  `bundles/official-sources.yaml` unchanged. There was no image override:
  the kind node pulled the controller from `ghcr.io` by the chart's default
  digest. The image's `org.opencontainers.image.version` label is `0.2.0`.
- **Resolution and delivery.** Each profile pinned its bundle by name and
  digest and reached `Resolved=True`. The hardening bundle (minimum `0.2.0`)
  was not `Incompatible`. An `Audit` and a `Deny` binding per bundle, each
  selecting its own namespace, reached `EngineReady=True`. The privileged
  bundle delivered 1 policy per binding and the hardening bundle 5. Each
  policy was rendered in its binding's mode and annotated with the bundle
  name and release digest.
- **Admission.** Under `Deny`, a compliant Pod was admitted and a privileged
  Pod was rejected, for both bundles. Under the hardening `Deny` binding,
  each of the four hardening violations was rejected by its own policy
  only. Under `Audit`, every violation was admitted, and a privileged Pod and
  a Pod violating all five checks ran.
- **Assessment.** This used the hardening `Audit` binding. The run reached
  `Completed`, and its publication reached `Committed`. The package matched the
  receipt checksum. All five checks recorded `fail` for the violating Pod.
  The descriptor's `applied` and `desired` bundle, the packaged
  `manifest.json` and the OSCAL `bundle-name`, `bundle-digest` and
  `bundle-content-digest` all equal the release. The findings for
  `ac-6_smt`, `cm-6_smt.b` and `cm-7_smt.b` were `not-satisfied`.
  - Evidence was `Incomplete`: 7 results expected, 5 attributable,
    2 missing. The missing results are the second validations of
    `disallow-capabilities-strict` and `restrict-seccomp-strict`. Kyverno
    reports only the first failing validation of a policy, so this is the
    documented behaviour in
    [Background assessment and rollout](integration/linux-hardening.md#background-assessment-and-rollout-tasks-4446),
    not a defect.
- **Controller.** The controller restarted 0 times. Its log has no version
  line. The version is shown by the image label and by the fact that the
  hardening bundle's `0.2.0` minimum passes.

Not tested:

- `gh attestation verify` without a GitHub login: the CLI exits with
  "gh auth login" before verifying. It passed with an authenticated CLI.
- The download server and `certManager` TLS mode, two replicas, and the
  PodDisruptionBudget.
- An assessment run of the privileged bundle on this controller (the
  [walkthrough](integration/bundle-audit-walkthrough.md) covers it on a
  `main` build).
- A hardening run with `Complete` evidence.
- Private mirrors, upgrades from 0.1.0, and bundle digest upgrades or
  rollbacks.

## Content validation

`bundle.ValidateContent` checks an unpacked payload's declarative content. It
reads only the payload (no network or registry access), never applies or runs
anything in it, and runs during `bundles:package` and `task check`. It checks:

- Only the built-in provider contract (`konstapel-kyverno/v1`) carries Kyverno
  policies. Other contracts carry [reporting-only check
  definitions](#reporting-only-check-content). Bundle data cannot name an
  executable.
- Every declared OSCAL entry point exists, validates against the pinned schema
  for its declared version, and states that version itself. Mixed versions are
  normal: authored component definitions must be C2P-compatible OSCAL 1.1.3,
  and the official NIST catalog and Moderate profile keep 1.2.3. Each declared
  version's schema must be in the archive and self-contained (no external
  `$ref`).
- Every import and control `source` resolves inside the archive. Informational
  `links`/`rlinks` URLs are allowed and never fetched.
- No JSON key (descriptor, OSCAL, parameter schemas) and no YAML key repeats.
- The existing prototype validation runs on the payload unchanged. It checks
  schema validity, catalog and Moderate-profile consistency, and controls
  restricted to the Moderate baseline. It also checks that statements belong to
  their controls. It checks that every rule is described, mapped and given a
  matching `Check_Id`. It also checks that a policy in the bundle backs every
  rule. A bundle must therefore carry the NIST catalog and profile and the
  schemas at their `content/` paths.
- The descriptor's logical checks equal the rules that the component
  definitions map (`checkID` equals `ruleID`, the C2P convention the provider
  matches on). Each policy is a `policies.kyverno.io/v1` `ValidatingPolicy`.
  Its `metadata.name` is the name the descriptor gives it.

`bundle.ValidateParameters` validates a profile's parameters for one policy
against its declared parameter schema. The schema must describe an object and
be self-contained, and a policy that declares no schema accepts no parameters.

## Reporting-only check content

A bundle whose `compatibility.provider` names a contract other than
`konstapel-kyverno/v1` carries reporting-only check definitions instead of
Kyverno policies. It is the same format, payload, signature and verifier: the
differences are the document shape and which contract judges it.

Each `policies[]` entry points at one YAML document with exactly four
top-level fields. The kind is `<group>/<version>/<kind>` taken from the
document's `apiVersion` and `kind`. It must be a check kind that the provider's
descriptor declares. `metadata.name` equals the `policies[].name`.
`spec.resources` lists the resources (`group`, `version`, `resource`) from
which the host derives the run's frozen inventory. The core group is the empty
string.

<!-- verified: reporting-check-definition -->
```yaml
apiVersion: reporting.example.test/v1
kind: Posture
metadata:
  name: image-posture-current
spec:
  resources:
  - group: apps
    version: v1
    resource: deployments
```

<!-- verified: reporting-descriptor -->
```json
{
  "policies": [{
    "name": "image-posture-current",
    "path": "content/checks/image-posture-current.yaml",
    "checks": [{"ruleID": "image-posture-current", "checkID": "image-posture-current"}]
  }],
  "compatibility": {"provider": "example-reporting/v1", "konstapel": "0.1.0"}
}
```

Both blocks are checked against `bundletest.Reporting` and
`bundle.ValidateContent` by `TestDocumentedReportingExampleValidates`, so
they cannot drift. The provider name is a test-only contract. Production
registers none yet.

`bundle.ValidateContent` is strict, because definitions are data. It rejects
all of these:

- Unknown fields (`image`, `command`, `endpoint`, `permissions`,
  `parameters`, annotations).
- A second document.
- A repeated key or resource.
- An empty `spec.resources`.
- A Kyverno group or engine policy kind.
- A `metadata.name` that differs from the descriptor.

Therefore content can never select an executable, endpoint, permission or
engine resource. Parameters follow the parameter schema of the descriptor's
check kind. A check kind that declares none accepts none. Mappings, the OSCAL
closure and the validation component (titled with the contract's provider
name) follow the same rules as for Kyverno bundles. A definition under
`konstapel-kyverno/v1` is rejected. Only ValidatingPolicy is supported there.

### Host-isolation bundle (registered, no release)

`bundles/konstapel-host-isolation/definition.json` is the source definition of
the bundle `konstapel-host-isolation`, version `0.1.0`. It has five
single-validation checks for host namespaces, `hostPath` volumes and host
ports. A keyless rule in `bundles/official-sources.yaml` names the bundle,
and the Kyverno permission matrix covers its policies.

**It has no release.** Nobody published, tagged or signed it. A release needs
a separate dispatch of the release workflow after the owner authorizes it. See [host isolation](integration/host-isolation.md) for
the checks and the partial OSCAL mappings.

The [release rehearsal](#release-rehearsal-konstapel-host-isolation-010)
runs the release steps for 0.1.0 with disposable items only. This page pins
the content:
`konstapel-host-isolation` 0.1.0 release input: content digest `sha256:21b352c5cae2e4a0e1c33d0e8de93ce983fd53b21173058e9ce26dab7aca5790`.
The superseded content digest of the format v1 candidate is
`sha256:057ba88d46413ba0c3d3340feaa0effc032d586dd9b357acbef00f04c36d8749`.
The definition is format v2 content with the named baseline
`nist-800-53-rev5-moderate`. The minimum controller is `0.7.0`
([Release preparation](integration/host-isolation.md#release-preparation)).
The [Audit-to-Deny walkthrough](integration/host-isolation-walkthrough.md)
uses the digest of a disposable build until a release exists.

#### Host-isolation release candidate 0.1.0

**Publication is pending.** The owner did not authorize a release of this
bundle. This section prepares the release for a review. It does not give the
release authorization.

**OSCAL mapping review: decided.** A review compared each OSCAL mapping of
this bundle with the exact statements of the pinned NIST catalog. On
2026-12-20 the owner accepted each mapping and added
`disallow-host-network` to `ac-6_smt` and to `cm-7_smt.b`. The `cm-7_smt.b`
mappings apply only when the organization lists the use in `cm-7_prm_2`.
Refer to the
[OSCAL mapping review](../openspec/changes/expand-workload-policy-bundles/oscal-mapping-review.md)
and to the [OSCAL mappings](integration/host-isolation.md#oscal-mappings).
The changes to the component definition changed the content digest.

**Release manifest.** The table gives the release inputs from the definition.

| Item | Value |
| --- | --- |
| Name and version | `konstapel-host-isolation` `0.1.0` |
| Tag | `bundle/konstapel-host-isolation/v0.1.0` (does not exist) |
| Repository | `ghcr.io/backend-bunny/bundles/konstapel-host-isolation` |
| Publisher rule | Keyless, `bundle-release.yml` on `main` (`bundles/official-sources.yaml`) |
| Content digest | The pin above |
| Checks | `disallow-host-network`, `disallow-host-pid`, `disallow-host-ipc`, `disallow-host-path` and `disallow-host-ports`. Each check has one policy with one validation |
| Parameters | None |
| Provider | `konstapel-kyverno/v1` |
| Format | `konstapel.policy.bundle/v2`, named baseline `nist-800-53-rev5-moderate` |
| Minimum controller | `0.7.0` |
| Scope | Pod, ReplicationController, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job and CronJob. Operating system `linux` |
| OSCAL | `content/oscal/host-isolation/component-definition.json`, the NIST SP 800-53 Rev. 5 Moderate profile and its resolved catalog |
| Fixtures | 11 Kyverno test files (`kyverno test --require-tests`) |
| Tools | Go `go1.27.3`, Kyverno `v1.19.2` |

**Candidate freeze (2026-12-19), superseded.** Task 4.2 of the
`expand-workload-policy-bundles` change froze the earlier content bytes at
`main` `6efce05`. That freeze gave 11 passed test files and these digests:

- content `sha256:0879ce710f8eb9a8ce45e38fefd9811088aed1ee569b634114397fe51b84e67a`
- manifest `sha256:bd654b8ab6bbda10696d99b9c78f00c630f585d378a30a58ff3015c7f18b72a2`
- layer `sha256:44452908dd47793200951b0baabb627e234fe18bb17997307010d2d14bf62e4b`

On 2026-12-20 the OSCAL review changed the component definition. Thus that
freeze is not evidence for the current content. Do not use it as a release
input.

**Content after the OSCAL review (2026-12-20), superseded.** Task 6.1 of
`enable-independent-bundle-authoring` changed the content to format v2. Thus
the record below is historical. It is not evidence for the current content.
The record is this:

- `TestReleaseRehearsalHostIsolation` built the pinned content digest from the
  changed files. This page,
  [host isolation](integration/host-isolation.md#release-preparation) and
  the rehearsal use the same content digest.
- `task bundles:package` on a branch commit of the change built the bundle. The
  manifest digest was
  `sha256:e915c8ed78fd37c23045e649b34040926ebd27226c2edcde890f92e0578a9650`
  and the layer digest was
  `sha256:614b822c1c5bcb08ee359beca014e82d7c645210030c2289479e63e5388520ba`.
  These digests are not release pins, because they depend on the source
  commit and its time.
- `bundlerelease verify` and `freeze` accept only a commit on `main`. Thus
  nobody froze the changed content. Steps 4 to 6 of the checklist freeze it
  on the release commit.
- The definition did not change. Its SHA-256 is
  `22a6cce84d2039f07b1ffd37d9be97e21e3aa2f695d9ff2578900675d95b4b04`.
- `content/SHA256SUMS` and the checksum list of the bundle verify.
- The change published nothing.

**Format v2 content (task 6.1).** The definition is now format v2 content
with the named baseline `nist-800-53-rev5-moderate`. The OSCAL documents are
below `content/oscal/`. The OSCAL mappings and their qualifications do not
change. `TestReleaseRehearsalHostIsolation` builds the pinned content digest
from the changed files. A local run froze the format v2 content at a `main`
commit on 2026-12-22
([Official definitions in format v2](#official-definitions-in-format-v2)).
Steps 4 to 6 of the checklist freeze it again on the release commit.

**Why the minimum controller is `0.7.0`.** The bundle is format v2 content.
0.7.0 is the first controller release that reads format v2. The earlier
format v1 candidate declared `0.2.0`, because no 0.1.x controller can consume
an OCI bundle (see [Minimum controller release](#minimum-controller-release)).

The bundle has no parameter. On 2026-12-18 the code of the released
controller `v0.2.0` read, verified and rendered a layer of the format v1
candidate. It refused the layer for the controller version `0.1.0`. That
check does not apply to the format v2 content. Refer to
[Release preparation](integration/host-isolation.md#release-preparation).

**Release candidate checklist.** Do the steps in sequence. Do not start a
step before the previous step passes. The steps with the label **Owner** need
the release authorization of the owner. This document does not give that
authorization.

1. Select the release commit. Use the full 40-character SHA of a reviewed
   commit on `origin/main`.
2. Make sure that the `checks` job passed on that commit. This job runs
   `TestReleaseRehearsalHostIsolation`.
3. Make sure that the `acceptance-live (bundles)` job passed on that commit.
   This job runs `TestLiveBundlesHostIsolationMatrix`,
   `TestLiveBundlesHostIsolationWalkthrough` and `TestLiveBundlesMixedBindings`.
   A push to `main` runs all acceptance groups. To run them on a branch, run
   `gh workflow run test.yml --ref <branch>`.
4. Run `devbox run -- go run ./cmd/bundlerelease verify -name konstapel-host-isolation -commit <sha>`.
   Make sure that the output names the tag
   `bundle/konstapel-host-isolation/v0.1.0`.
5. In a clean checkout at `<sha>`, run
   `devbox run -- task bundles:package NAME=konstapel-host-isolation OUT=<new directory>`.
6. Run `devbox run -- go run ./cmd/bundlerelease freeze -name konstapel-host-isolation -commit <sha> -package <new directory>`.
   Make sure that `content=` shows the pinned content digest. If the digest is
   different, stop. Change the pin only with a reviewed change to the shipped
   files.
7. **Owner.** Review the release manifest, the
   [OSCAL mappings](integration/host-isolation.md#oscal-mappings), the minimum
   controller and the [items that the release does not cover](#host-isolation-items-not-covered).
   Decide if this release waits for the controller release `0.7.0`.
8. **Owner.** Give the release authorization for this bundle, the commit and
   the content digest.
9. **Owner.** Dispatch the workflow with
   `gh workflow run bundle-release.yml --ref main -f bundle=konstapel-host-isolation -f commit=<sha>`.
   Only the owner, or a person with the explicit authorization of the owner
   for this bundle, does this step.
10. Make sure that the workflow reports `status=complete`. Record the published
    manifest digest. Then do the steps in
    [Verify the host-isolation release](#verify-the-host-isolation-release).
11. In a reviewed pull request, record the published digest in this section.
    Update the status notices of this page, of
    [host isolation](integration/host-isolation.md) and of the
    [walkthrough](integration/host-isolation-walkthrough.md).
12. Do the [walkthrough](integration/host-isolation-walkthrough.md) with the
    published digest. Record the result.

##### Verify the host-isolation release

Users and the owner run these commands after the release. Set `ref` to the
published manifest digest. The commands need no registry credentials. Run
them in `devbox shell`, which has the pinned Cosign and `jq`.

```sh
ref=ghcr.io/backend-bunny/bundles/konstapel-host-isolation@sha256:<hex>
id=https://github.com/backend-bunny/Konstapel/.github/workflows/bundle-release.yml@refs/heads/main
iss=https://token.actions.githubusercontent.com
cosign verify "$ref" --certificate-identity "$id" --certificate-oidc-issuer "$iss" > signature.json
jq -e --arg digest "${ref#*@}" 'type == "array" and any(.[]; .critical.type == "https://sigstore.dev/cosign/sign/v1" and .critical.image."docker-manifest-digest" == $digest)' signature.json > /dev/null
cosign verify-attestation "$ref" --type slsaprovenance1 --certificate-identity "$id" --certificate-oidc-issuer "$iss"
devbox run -- go run ./cmd/bundlerelease verify-release -name konstapel-host-isolation -digest "${ref#*@}"
```

Make sure that each command passes. Make sure that `verify-release` reports
`status=complete` and the pinned content digest.

The owner also compares the release with the publication record of the
release run. The workflow keeps the frozen package for 14 days. Download it
and give its record to `verify-release`:

```sh
gh run download <run-id> -n bundle-konstapel-host-isolation-0.1.0 -D release-package
devbox run -- go run ./cmd/bundlerelease verify-release -name konstapel-host-isolation -digest "${ref#*@}" -record release-package/publication-record.json -out verification.json
```

##### Host-isolation items not covered

The release does not cover these items. A follow-up change or a decision of
the owner must cover them.

- **Native exception grants.** Konstapel creates no native exception grant
  for these checks. Each check keeps the eligibility `Forbidden`. The grants
  wait for upstream Kyverno (engine expiry, kyverno#18150, and namespace UID
  matching). The change `add-self-service-policy-exceptions` owns them.
- **Upstream exception references.** The expressions keep the upstream
  `exceptions.allowedValues` and `exceptions.allowedImages` references. Only
  a Kyverno `PolicyException` that an administrator makes can use them.
  Konstapel does not create or govern such a resource. No test observed its
  effect on admission, a policy report or an assessment. Refer to
  [Scope](integration/host-isolation.md#scope).
- **Kyverno engine filters.** The default `resourceFilters` of the Kyverno
  chart exclude `ReplicaSet` and the namespaces `kube-system`, `kube-public`,
  `kube-node-lease` and the Kyverno namespace. Thus `Deny` does not reject a
  ReplicaSet that you create directly. It rejects the Pods of that ReplicaSet.
  The excluded admission paths stay limitations, not passes. Konstapel does
  not change these filters. Refer to [Scope](integration/host-isolation.md#scope) and
  [Kyverno resource filters](charts.md#kyverno-resource-filters).
- **Windows.** A workload with `spec.os.name: windows` is not applicable. It
  is not a pass. Windows `hostProcess` containers are not in scope.
- **Other host settings.** Sysctls, `procMount` and volume types other than
  `hostPath` are not in scope.
- **Node evidence.** A `pass` shows only the workload spec. It does not show
  the isolation of the running container.
- **Control coverage.** The OSCAL mappings are partial.
- **Released controllers.** A person ran the check of the released `v0.2.0`
  code one time with the format v1 candidate. No CI workflow repeats it. No
  released controller reads format v2 content. The live tests use the
  controller of the checkout.
- **Keyless signing and release notes.** The release rehearsal signs with a
  key for one run. Only the real release workflow signs keyless and writes
  the release notes.

### Image-sources bundle (registered, no release)

`bundles/konstapel-image-sources/definition.json` is the source
definition of the bundle `konstapel-image-sources`, version `0.1.0`. It has
two single-validation checks. One check restricts the registry of container
images to an allowlist. The other check requires a digest in each image
reference.

The registry check has a parameter schema under the generic
parameter contract. The definition is format v2 content with the named
baseline `nist-800-53-rev5-moderate`. The minimum controller version is
`0.7.0`, the first release that reads format v2 and renders the parameter.

A keyless rule in `bundles/official-sources.yaml` names the bundle, and the
Kyverno permission matrix covers its policies.

**It has no release.** Nobody published, tagged or signed it. A release needs
a separate dispatch of the release workflow after the owner authorizes it. See
[image-source checks](integration/image-sources.md) for the checks, the
partial OSCAL mappings and the parameter use.

The [release rehearsal](#release-rehearsal-konstapel-image-sources-010)
runs the release steps for 0.1.0 with disposable items only. This page pins
the content:
`konstapel-image-sources` 0.1.0 release input: content digest `sha256:85793df5ef5b41d8b20f0f2bc0a607fb999e9e0b793b7b7c07015f0476f9fa5d`.
The superseded content digest of the candidate with the typed parameter is
`sha256:3e870ecac49e29b25c9e4deea4ebb5084a8280d73bc93ad732e6cf1ceface951`.
The superseded content digest of the candidate before the allowlist schema
change of 2026-12-24 is
`sha256:0bb2d14ac2877a5fa996d89454c5ae33bf4569bd628683a3c32b70e6d7eca201`.
The minimum controller is `0.7.0`
([Release preparation](integration/image-sources.md#release-preparation)).
The [walkthrough](integration/image-sources-walkthrough.md) uses the digest
of a disposable build until a release exists.

#### Image-sources release candidate 0.1.0

**Publication is pending.** The owner did not authorize a release of this
bundle. This section prepares the release for a review. It does not give the
release authorization.

**OSCAL mapping review: decided.** A review compared each OSCAL mapping of
this bundle with the exact statements of the pinned NIST catalog. On
2026-12-20 the owner accepted each mapping. The `cm-7_smt.b` mapping applies
only when the organization lists software from other registries in
`cm-7_prm_2`. Refer to the
[OSCAL mapping review](../openspec/changes/expand-workload-policy-bundles/oscal-mapping-review.md)
and to the [OSCAL mappings](integration/image-sources.md#oscal-mappings).
The changes to the component definition changed the content digest.

**Release manifest.** The table gives the release inputs from the definition.

| Item | Value |
| --- | --- |
| Name and version | `konstapel-image-sources` `0.1.0` |
| Tag | `bundle/konstapel-image-sources/v0.1.0` (does not exist) |
| Repository | `ghcr.io/backend-bunny/bundles/konstapel-image-sources` |
| Publisher rule | Keyless, `bundle-release.yml` on `main` (`bundles/official-sources.yaml`) |
| Content digest | The pin above |
| Checks | `restrict-image-registries` and `require-image-digest`. Each check has one policy with one validation |
| Parameters | `allowedRegistries` on `restrict-image-registries` only, under the parameter contract `konstapel.policy.parameters/v1`. The schema requires it and gives no default |
| Provider | `konstapel-kyverno/v1` |
| Format | `konstapel.policy.bundle/v2`, named baseline `nist-800-53-rev5-moderate` |
| Minimum controller | `0.7.0` |
| Scope | Pod, ReplicationController, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job and CronJob. Operating system `linux` in `scope.os`. The checks also evaluate Windows workloads ([Scope](integration/image-sources.md#scope)) |
| OSCAL | `content/oscal/image-sources/component-definition.json`, the NIST SP 800-53 Rev. 5 Moderate profile and its resolved catalog |
| Fixtures | 4 Kyverno test files (`kyverno test --require-tests`) |
| Tools | Go `go1.27.3`, Kyverno `v1.19.2` |

**Candidate freeze (2026-12-19), superseded.** Task 4.2 of the
`expand-workload-policy-bundles` change froze the earlier content bytes at
`main` `6efce05`. That freeze gave 4 passed test files and these digests:

- content `sha256:a5043497350ec73887f22dfe1d57c08d28e413dd648d2f1e282539d5ae60257d`
- manifest `sha256:97c3a95d59d62cb45f623892ce45672142edf0832c82c2a1647ae1620a961252`
- layer `sha256:c0e4fe8ead562fd12a86a750641294259d6b9863957020e953b496ff2340a53e`

On 2026-12-20 the OSCAL review changed the component definition. Thus that
freeze is not evidence for the current content. Do not use it as a release
input.

**Content after the OSCAL review (2026-12-20), superseded.** Task 6.1 of
`enable-independent-bundle-authoring` changed the content. Thus the record
below is historical. It is not evidence for the current content. The record
is this:

- `TestReleaseRehearsalImageSources` built the pinned content digest from the
  changed files. This page,
  [image-source checks](integration/image-sources.md#release-preparation)
  and the rehearsal use the same content digest.
- `task bundles:package` on a branch commit of the change built the bundle. The
  manifest digest was
  `sha256:1fd8704dff6e95c4e309eeb8ecf132c262477f22fb271f6d5fb03abe4853077c`
  and the layer digest was
  `sha256:0543d92f13a5160cd381bdf5ad7569cdb9ab505d24ed01dcef59e3cbe4700f62`.
  These digests are not release pins, because they depend on the source
  commit and its time.
- `bundlerelease verify` and `freeze` accept only a commit on `main`. Thus
  nobody froze the changed content. Steps 4 to 6 of the checklist freeze it
  on the release commit.
- The definition did not change. Its SHA-256 is
  `856225024b378673df286411c97f7cd0fae092d3f65d51a7a018567e9cc07cd0`.
- `content/SHA256SUMS` and the checksum list of the bundle verify.
- The change published nothing.

**Format v2 content (task 6.1).** These changes apply to the current
content:

- The definition is format v2 content with the named baseline
  `nist-800-53-rev5-moderate`. The OSCAL documents are below
  `content/oscal/`.
- The registry check uses the generic parameter contract. The typed
  parameter path does not exist now. Refer to
  [Image-registry allowlist](integration/targeting-api.md#image-registry-allowlist).
- The two checks apply to Windows workloads as to Linux workloads. The tests
  evaluate Windows Pod manifests. They do not validate a Windows node at
  runtime.
- `TestReleaseRehearsalImageSources` builds the pinned content digest from
  the changed files. A local run froze the changed content at a `main` commit
  on 2026-12-22
  ([Official definitions in format v2](#official-definitions-in-format-v2)).
  Steps 5 to 7 of the checklist freeze it again on the release commit.
- On 2026-12-24 the allowlist schema changed. It rejects exact duplicate
  entries and entries of more than 253 characters, with the port included.
  Thus the freeze of
  2026-12-22 is not evidence for the current content. Nobody froze the
  current content.

**Why the minimum controller is `0.7.0`.** The bundle is format v2 content,
and the registry check needs the parameter `allowedRegistries` under the
generic parameter contract. The first controller release that reads format v2
and renders the parameter is `0.7.0`. A controller of release `0.6.0` or older
cannot use the bundle.

On 2026-12-19 the code of the
released controller `v0.6.0` refused the bundle for the version `0.6.0`.
Refer to [Bundle](integration/image-sources.md#bundle).

**No controller release `0.7.0` exists.** `VERSION` on `main` is `0.6.0`.
Until the release `0.7.0` exists, each released controller reports this bundle
`Incompatible` and delivers nothing. The live tests use the controller of the
checkout with the version `0.7.0`.

**Release candidate checklist.** Do the steps in sequence. Do not start a
step before the previous step passes. The steps with the label **Owner** need
the release authorization of the owner. This document does not give that
authorization.

1. **Owner.** Decide if this release waits for the controller release
   `0.7.0`. A release before it has no consumer that can use it.
2. Select the release commit. Use the full 40-character SHA of a reviewed
   commit on `origin/main`.
3. Make sure that the `checks` job passed on that commit. This job runs
   `TestReleaseRehearsalImageSources`.
4. Make sure that the `acceptance-live (bundles)` job passed on that commit.
   This job runs `TestLiveBundlesImageSourcesMatrix`,
   `TestLiveBundlesImageSourcesWalkthrough` and `TestLiveBundlesMixedBindings`.
   A push to `main` runs all acceptance groups. To run them on a branch, run
   `gh workflow run test.yml --ref <branch>`.
5. Run `devbox run -- go run ./cmd/bundlerelease verify -name konstapel-image-sources -commit <sha>`.
   Make sure that the output names the tag
   `bundle/konstapel-image-sources/v0.1.0`.
6. In a clean checkout at `<sha>`, run
   `devbox run -- task bundles:package NAME=konstapel-image-sources OUT=<new directory>`.
7. Run `devbox run -- go run ./cmd/bundlerelease freeze -name konstapel-image-sources -commit <sha> -package <new directory>`.
   Make sure that `content=` shows the pinned content digest. If the digest is
   different, stop. Change the pin only with a reviewed change to the shipped
   files.
8. **Owner.** Review the release manifest, the
   [OSCAL mappings](integration/image-sources.md#oscal-mappings), the minimum
   controller and the [items that the release does not cover](#image-sources-items-not-covered).
9. **Owner.** Give the release authorization for this bundle, the commit and
   the content digest.
10. **Owner.** Dispatch the workflow with
    `gh workflow run bundle-release.yml --ref main -f bundle=konstapel-image-sources -f commit=<sha>`.
    Only the owner, or a person with the explicit authorization of the owner
    for this bundle, does this step.
11. Make sure that the workflow reports `status=complete`. Record the published
    manifest digest. Then do the steps in
    [Verify the image-sources release](#verify-the-image-sources-release).
12. In a reviewed pull request, record the published digest in this section.
    Update the status notices of this page, of
    [image-source checks](integration/image-sources.md) and of the
    [walkthrough](integration/image-sources-walkthrough.md).
13. Do the [walkthrough](integration/image-sources-walkthrough.md) with the
    published digest and a controller `0.7.0` or later. Record the result.

##### Verify the image-sources release

Users and the owner run these commands after the release. Set `ref` to the
published manifest digest. The commands need no registry credentials. Run
them in `devbox shell`, which has the pinned Cosign and `jq`.

```sh
ref=ghcr.io/backend-bunny/bundles/konstapel-image-sources@sha256:<hex>
id=https://github.com/backend-bunny/Konstapel/.github/workflows/bundle-release.yml@refs/heads/main
iss=https://token.actions.githubusercontent.com
cosign verify "$ref" --certificate-identity "$id" --certificate-oidc-issuer "$iss" > signature.json
jq -e --arg digest "${ref#*@}" 'type == "array" and any(.[]; .critical.type == "https://sigstore.dev/cosign/sign/v1" and .critical.image."docker-manifest-digest" == $digest)' signature.json > /dev/null
cosign verify-attestation "$ref" --type slsaprovenance1 --certificate-identity "$id" --certificate-oidc-issuer "$iss"
devbox run -- go run ./cmd/bundlerelease verify-release -name konstapel-image-sources -digest "${ref#*@}"
```

Make sure that each command passes. Make sure that `verify-release` reports
`status=complete` and the pinned content digest.

The owner also compares the release with the publication record of the
release run. The workflow keeps the frozen package for 14 days. Download it
and give its record to `verify-release`:

```sh
gh run download <run-id> -n bundle-konstapel-image-sources-0.1.0 -D release-package
devbox run -- go run ./cmd/bundlerelease verify-release -name konstapel-image-sources -digest "${ref#*@}" -record release-package/publication-record.json -out verification.json
```

##### Image-sources items not covered

The release does not cover these items. A follow-up change or a decision of
the owner must cover them.

- **Image authenticity.** The checks do not verify image signatures,
  provenance or attestations.
- **Vulnerabilities.** The checks do not scan images and do not read an SBOM.
- **Digest existence.** The digest check does not show that the digest
  exists in a registry. It does not show that a tag and a digest in one
  reference identify the same image.
- **Registry mirrors.** A registry mirror on the node can pull the image from
  a different host.
- **Digest algorithms and parser differences.** Only `sha256` digests pass.
  The engine and the controller parse some references differently. Refer to
  [Parser versions](integration/image-sources.md#parser-versions).
- **Native exception grants.** Konstapel creates no native exception grant
  for these checks. Each check keeps the eligibility `Forbidden`. The grants
  wait for upstream Kyverno (engine expiry, kyverno#18150, and namespace UID
  matching). The change `add-self-service-policy-exceptions` owns them.
- **Upstream exception reference.** The expressions keep the upstream
  `exceptions.allowedImages` reference. Only a Kyverno `PolicyException` that
  an administrator makes can use it. Konstapel does not create or govern such
  a resource. No test observed its effect on admission, a policy report or an
  assessment. Refer to [Scope](integration/image-sources.md#scope).
- **Kyverno engine filters.** The default `resourceFilters` of the Kyverno
  chart exclude `ReplicaSet` and the namespaces `kube-system`, `kube-public`,
  `kube-node-lease` and the Kyverno namespace. Thus `Deny` does not reject a
  ReplicaSet that you create directly. It rejects the Pods of that ReplicaSet.
  The excluded admission paths stay limitations, not passes. Konstapel does
  not change these filters. Refer to [Scope](integration/image-sources.md#scope) and
  [Kyverno resource filters](charts.md#kyverno-resource-filters).
- **Windows nodes.** The checks apply to Windows workloads. The tests
  evaluate Windows Pod manifests with passing and failing cases. They do not
  validate a Windows node at runtime.
- **Registry entries.** Konstapel does not sort the allowlist. The schema
  rejects exact duplicate entries, a label of more than 63 characters and an
  entry of more than 253 characters, with the port included. The 253-character
  limit is a limitation of the Konstapel image-sources check on the full
  registry authority. It is not the DNS limit for a host name. Thus the
  schema can reject a valid host name with a port.
  Refer to
  [Changes from typed parameters](integration/targeting-api.md#changes-from-typed-parameters).
- **Released controllers.** No released controller reads format v2 content or
  renders the parameter. Capture readers before the parameter change reject a
  capture with contribution `parameters`. Refer to
  [Revisions and replay](integration/targeting-api.md#revisions-and-replay).
- **Control coverage.** The OSCAL mappings are partial.
- **Keyless signing and release notes.** The release rehearsal signs with a
  key for one run. Only the real release workflow signs keyless and writes
  the release notes.

### Trivy check bundle (unreleased)

`bundles/konstapel-trivy-image-checks/definition.unreleased.json` is the source
definition of the first Trivy check bundle, version `0.1.0`. Like every other
bundle, it is versioned independently of the controller, chart and image.
**It is unreleased and Trivy is not supported.**

Nothing is published, tagged or signed for it. No rule in
`bundles/official-sources.yaml` names it. `konstapel-trivy/v1` is not in
`installed.Registry()`. Therefore a controller refuses the bundle as
incompatible. This is true even if the bundle is published and correctly
signed.

The file is deliberately not named `definition.json`. The repository's guards
treat every `bundles/*/definition.json` as a distributable bundle (an
official-sources rule, a built-in production provider, a Kyverno
permission-matrix entry). The packaging script and the `bundle-release`
workflow read only that name, so this bundle cannot be packaged or released by
accident. Releasing renames it together with the registration, the rule and
the freeze support below.

Treat the definition as reviewable source only. Releasing it is also blocked
upstream. The reason is that the pinned Trivy Operator gives no verifiable link
from a report to its scan and to the configuration of that scan. Therefore
`konstapel-trivy/v1` stays unregistered for supported production use (see the
change design's
[scan attribution investigation](../openspec/changes/add-trivy-vulnerability-assessment/design.md#scan-attribution-investigation-owner-2026-12-11)).

It uses the shared reporting-only format described above and nothing else. The
definition is format v2 content with one named baseline,
`nist-800-53-rev5-moderate`. A profile of the bundle must select this baseline
in `spec.baseline`. A Trivy capture does not record a named baseline. The
export uses the baseline that the profile of the run selected when the run
started. The bundle contains these items:

- Two check definitions:
  - `trivy-image-scan-coverage`, kind `ImageScanCoverage`, with no parameters.
  - `trivy-image-vulnerability-exposure`, kind `ImageVulnerabilityExposure`.
    Its `minimumSeverity` is validated against the descriptor that
    `trivy.Descriptor()` declares, never against content.
- A component definition, the mapping of the baseline, at
  `content/oscal/trivy-image-checks/component-definition.json`.
- The pinned NIST catalog and Moderate profile under `content/oscal`.
- The resolved catalog and the resolution record of the baseline. The bundle
  carries no OSCAL schemas.
- `provenance.json`.
- Generated `SHA256SUMS`.
- The license texts (`LICENSE`, `NOTICE`, NIST's `LICENSE.md`).

The bundle carries no scanner, Trivy rule, database, image or executable. Trivy
Operator stays operator-owned software. Konstapel only reads reports from it.
Evaluation semantics belong to `trivy.Evaluate`, which does not exist yet.

**Mappings are partial and deliberately few.** Both checks map to the single
statement `ra-5_smt.a` of control `ra-5`. The statement is in the repository's
pinned NIST SP 800-53 Rev 5 catalog (catalog version 5.2.0, OSCAL 1.2.3, from
`usnistgov/oscal-content` revision `f0de6d8d8c059d374f15e0ae07508d82e370fc1d`).
These are the same bytes that the Kyverno bundles ship and `content/SHA256SUMS`
pins.

The catalog's exact statement text is: "Monitor and scan for vulnerabilities in the
system and hosted applications {{ insert: param, ra-5_prm_1 }} and when new
vulnerabilities potentially affecting the system are identified and reported;".
`ra-5` is in the Moderate baseline. The two checks give different
evidence. The rule descriptions say so:

- Scan coverage (`ImageScanCoverage`): evidence that the expected container
  images have attributable, sufficiently fresh vulnerability reports.
- Vulnerability exposure (`ImageVulnerabilityExposure`): assessment of the
  reported image vulnerabilities against the configured severity policy.

Neither check proves full RA-5 implementation. Excluded are non-image assets,
scan-frequency requirements beyond the configured freshness policy, scanner and
vulnerability-database updates, remediation and organizational analysis. A
passing exposure result does not imply that scanning or analysis satisfies the
whole statement. The scanner-provenance limitation stays. Absence of findings
is unknown while filtering provenance is unverified. Trivy is unregistered and
unsupported. `internal/provider/trivy/bundle_test.go` pins the exact
descriptions, the exclusions, the statement ID and the quoted catalog wording
against the shipped catalog bytes.

The mapping is a copy of
`bundles/konstapel-trivy-image-checks/content/component-definition.json`
without the `Framework_Short_Name` property. The control, the statement and
the rules do not change (`TestTrivyV2MappingIsTheV1Mapping`). In format v2
content, the rationale of a mapping is the statement description. The rule
descriptions stay in the component definition.

Statements `ra-5_smt.b` to `.f`, the remediation workflow and the objectives
(`ra-5_obj`) are not mapped yet. This includes `ra-5_smt.c`, the analysis of
scan reports. A reviewed follow-up with explicit evidence requirements may add
it. Other additional mappings wait for that follow-up. This is a note, not new
scope.

The source definition states **no** `compatibility.konstapel`. The minimum
controller is a planning condition, not a number. It is the first controller
release that supports and registers `konstapel-trivy/v1`. The shared schema
requires a SemVer value, and no placeholder is invented. `bundle.Build`
refuses the definition as it stands. The tests inject a clearly test-only
minimum (`TestTrivyBundleHasNoMinimumControllerYet`). Recording the real
release is a step of publication.

Publication prerequisites, none of them met:

- The scanner-provenance blocker is resolved.
- Trivy support is registered and passes live acceptance.
- The minimum controller version is verified.
- The reporting fixtures and the release validation pass.
- A reviewed official-sources rule covers the intended artifact and publisher.

Signed publication needs separate explicit owner authorization. A rehearsal
that publishes artifacts needs it too. Neither is granted. Local release
preparation and validation may continue.

Same shared pipeline, with one recorded gap. `bundle.Build` builds the bundle
reproducibly. `bundle_test.go` builds and content-checks it, as
`TestAllDefinitionsBuildAndVerify` does every released definition.
`TestTrivyBundleThroughTheStack` verifies it under a disposable test key
through the production stack (signature, provenance, compatibility, expected
resources and scope).

The bundle does **not** yet pass `bundlerelease freeze`. That step now tests
reporting-only content through the evaluator supported for its pinned contract
([Reporting-only content](#reporting-only-content-pinned-evaluator-fixtures)).
The release freeze set has no fixture evaluator for `konstapel-trivy/v1`.
`trivy.Evaluate` exists, but under payload version 1 it gives no attributable
outcome, because the scan time is not proven. Thus a fixture cannot show a
result. The bundle also has no reporting fixtures.
`TestTrivyBundleCannotBeFrozenWithoutItsEvaluatorAndFixtures` pins this
behavior.

Releasing the bundle needs the missing evaluator, meaningful fixtures that
pass, and the `bundles/official-sources.yaml` rule. Each of these is a separate
owner decision, plus the release authorization. The project did not repeat the
release rehearsal of
[`konstapel-linux-hardening`](#release-rehearsal-konstapel-linux-hardening-010-and-020)
for this bundle.

### Selection and readiness

Provider contracts are **not** part of bundle verification. Registrations
(the built-in registry, plus `AssessmentProvider` registrations when the
external-provider extension is enabled) are judged when a binding selects the
bundle, by `Registry.Select` through the targeting resolver:

| Situation | Binding reason |
| --- | --- |
| Contract not registered, or at another version | `ContentUnavailable` (`UnknownProvider`, `IncompatibleVersion`) |
| Check kind not evaluated by the provider | `UnsupportedScope` (`UnsupportedCheck`) |
| Checks span providers | `InvalidConfiguration` (`MixedProviders`) |
| `Deny` on a reporting-only kind | `InvalidConfiguration` (`UnsupportedMode`) |
| Profile parameters on a registered-provider check | `InvalidConfiguration` (`InvalidParameters`) |
| `SelfService` exceptions on a check of a built-in kind without `workloadExceptions` | `InvalidConfiguration` (`IneligibleExceptions`) |
| `SelfService` exceptions on a registered-provider check | `InvalidConfiguration` (`IneligibleExceptions`) |
| Resolver without a selector for the contract | `UnsupportedScope` |

A reporting-only binding that selects successfully reports
`EngineReady=ReportingOnly`: there are no engine policies, so enforcement
readiness does not apply. Because registrations stay out of verification,
registering or removing a provider never reverifies an unrelated Kyverno
bundle. Affected bindings become unavailable and recover when the
`AssessmentProvider` changes (it requeues the bindings whose content names
that provider).

Toggling the external-provider extension changes the acceptance revision
once. This causes one re-acceptance of bundles. Later registration changes
do not.

**External providers in runs.** Assessment runs evaluate a registered external
provider's bindings through the controller's provider client (the
`add-external-assessment-providers` change, archived). Real Trivy and Prowler
providers and cloud scopes are not supported yet. See the
[provider guide](assessment-providers.md#what-a-production-provider-still-needs).

## Resolved-content handle and verification receipt

This is the contract a resolver will publish and that rendering and the
assessment producer will consume (`bundle.ResolvedContent`, `bundle.Receipt`,
`bundle.Lease`). Only the contract exists today: nothing resolves, signs or
caches a bundle yet, and the [signature verifier](#signature-verification) is
not wired into a resolver. Serialized examples are pinned in
`testdata/bundles/contract/` and a drift fails the tests.

Four identities stay separate and are never interchangeable:

| Digest | Meaning |
| --- | --- |
| `revision` | the source commit the content was built from |
| `content` | digest of the canonical file inventory, independent of packaging |
| `archive` | the deterministic layer digest |
| `oci` | the manifest digest: the signed identity and the only one targeting uses |

Rendered engine-policy hashes are recorded per policy by the renderer
(`policies[].rendered`), separately from all four.

- **Targeting compatibility.** `BundleDigest()` is the OCI digest and fills
  `targeting.Contribution.BundleDigest`. The handle's name and policy names fill
  `BundleName` and `Policy`. `targeting.EnforcementRevision` is unchanged and a
  test pins its value. A mirror, re-verification, credential rotation, lease
  change, engine state or rendered hash cannot change it. A new manifest digest
  does.
- **Content versus engine.** `compatibility.content` is the verdict on the
  content alone. `compatibility.engine` (`unknown`, `ready`, `unavailable`) is
  reported separately and starts `unknown`. Neither implies the other.
- **Receipt.** Records these items:
  - The verified subject (name, version, manifest digest).
  - Where the subject was retrieved from (a location, not publisher identity).
  - The source rule and trust input revisions.
  - The signer (keyless issuer and identity, or a public-key fingerprint).
  - The SLSA provenance v1 claims checked against the descriptor (build type,
    source repository and revision, builder, content digest, workflow
    revision).
  - The manifest, bundle and statement digests of the retained signature and
    attestation.

  The receipt is evidence that verification happened under named trust inputs.
  It is not a standing authorization, because a change to those inputs
  invalidates the receipt. The receipt is only ever compared against a fresh
  verification ([receipts and recheck](#receipts-and-recheck)). Version 2 of the
  handle and receipt introduced the per-proof digests and the full provenance claims.
  Version 1 was never persisted and is not accepted.
- **Lease.** An explicit pin on the cache entry by a holder (`profile`,
  `applied` or `assessment`), released when that holder finishes or advances
  ([leases and eviction](#leases-and-eviction)).
- The handle carries no credentials and no payload bytes.

## Central source configuration

A `ComplianceProfile` keeps its existing `spec.bundle` of `name` and `digest`.
A versioned document (`bundle.Sources`) configures, once and centrally, where
the bytes of a name come from and whom to trust for them. The document is stored
under the `sources.yaml` key of a ConfigMap in the controller's namespace. Only
platform administrators write it.

The official configuration is checked in as
[`bundles/official-sources.yaml`](../bundles/official-sources.yaml). It holds
the rules for every bundle that this repository releases. The release workflow
signs for and verifies against these rules (see
[Release a bundle](#release-a-bundle)). An operator stores the file as
`sources.yaml` to consume official bundles. An organization example that the
tests parse is in `testdata/bundles/sources/organization.yaml`. It is a mirror
with a registry credential, custom CA and public key.

```yaml
version: 1
sources:
  - name: konstapel-privileged-containers   # the profile's bundle name, exact match only
    repository: ghcr.io/backend-bunny/bundles/konstapel-privileged-containers
    credentialSecret: {name: registry-creds}     # optional dockerconfigjson Secret
    ca: {kind: ConfigMap, name: registry-ca, key: ca.crt}   # optional extra trusted roots
    tokenRealms: [https://auth.example]          # optional token services on another origin
    publisher:
      type: keyless                              # or public-key
      issuer: https://token.actions.githubusercontent.com
      identity: https://github.com/<org>/<repo>/.github/workflows/bundle-release.yml@refs/heads/main
      provenance:
        sourceRepository: https://github.com/<org>/<repo>
        builder: https://github.com/<org>/<repo>/.github/workflows/bundle-release.yml@refs/heads/main
```

- **One entry per name, exact selection.** Duplicate names are rejected. There
  is no prefix matching and no default registry, so an unconfigured name is
  unresolved. Several registries and bundle families are separate entries.
- **`repository` is `host[:port]/path`** in lowercase OCI form. A scheme, tag or
  embedded digest is rejected. The reason is that the profile's digest alone
  selects the content, and TLS is always verified. A mirror replaces
  `repository` and nothing else. The pinned digest and the publisher rule are
  unchanged.
- **`tokenRealms` lists exact https origins** of bearer token services on
  another origin than the registry. These services may receive the source's
  credential, as token requests for this repository only. See
  [Token realms on another origin](#token-realms-on-another-origin).
- **References, not secrets.** Credentials, the CA, trust roots and public keys
  are references to objects in the controller's namespace. A reference has no
  namespace field. Inline key material or credentials are rejected.
- **Publisher rule.**
  - Keyless fixes the exact OIDC issuer and signing identity (an optional
    `trustRoot` reference replaces the built-in Sigstore public-good root).
  - Public-key fixes a referenced key and its SHA-256 fingerprint.
  - Provenance is required for every publisher. In both cases, provenance fixes
    the exact source repository and builder. The builder also decides which
    build record the provenance carries (see
    [Bundle provenance v1](#bundle-provenance-v1)).
  - The issuer and identity of a keyless rule are required, non-empty exact
    values. A keyless rule with the GitHub Actions issuer must name a GitHub
    Actions workflow builder or the builder ID of `konstapel bundle build`.
    With the builder ID of the build, the identity must be the exact
    identity of a GitHub Actions workflow. The build record of the
    provenance is then the builder record.
  - No wildcards or patterns are accepted (and there is no pattern field).
    Nothing that the bundle itself carries can change the rule.
- **Strict and atomic.** Unknown fields, repeated keys, unsupported versions and
  any invalid entry reject the whole revision. Nothing is partially accepted.
  `BundleSource.CheckPayload` requires the fetched payload's name to equal the
  requested name.

This is the configuration contract and its validation. The registry adapter
and the signature verifier below use it as libraries.
[Central configuration and watches](#central-configuration-and-watches)
describes the component that reads the ConfigMap at run time. The controller
uses this component when bundle sources are enabled (see
[Controller wiring](#controller-wiring)).

## Registry retrieval

[`internal/bundle/registry`](../internal/bundle/registry) retrieves one pinned
bundle and the proofs attached to it, using ORAS Go (`oras.land/oras-go/v2`
v2.7.0) for the OCI distribution protocol and its standard registry
challenge/token handling. The controller uses it when bundle sources are enabled
(see [Controller wiring](#controller-wiring)). It is linked into the controller
image since that change. Its unit
tests use an in-process fake registry that serves real `bundle.Build` bytes.
The compatibility suite (`scripts/registry-compat.sh`, see
[Real-registry compatibility](#real-registry-compatibility)) runs it against
two pinned real registries over TLS, one for each way of listing referrers.

`Client.Fetch(ctx, source, digest)` takes a configured `BundleSource` and the
profile's pinned manifest digest and returns the manifest, the layer and the
proofs, or a typed error. Its contract:

- **By digest only.** The manifest is requested as
  `/v2/<path>/manifests/sha256:<hex>`. No tag is ever resolved to select
  content, so a moved tag has no effect. (The only tag read is the referrers
  tag schema index below, as an untrusted listing.) The manifest bytes' SHA-256
  must equal the pinned digest (a `Docker-Content-Digest` header is not
  trusted). Every blob and referrer is checked against its descriptor's digest
  *and* size.
- **Bundle shape.** Indexes, non-OCI manifests and any manifest rejected by
  `bundle.ValidateManifest` (artifact type, empty config, exactly one tar+gzip
  layer) fail with `ErrUnexpectedDescriptor`. The empty config is not
  downloaded.
- **Referrers API, then the referrers tag schema.** Proofs are listed with
  `GET /v2/<path>/referrers/<digest>`. The registry does not serve the API in
  these cases: 404 other than `NAME_UNKNOWN`, 405, 501, or a body that is not an
  image index. In these cases, the OCI referrers tag schema index is read
  instead. The request is `GET /v2/<path>/manifests/sha256-<hex>`, where
  `<hex>` is the pinned digest's hex. A 404 there means the subject has no
  referrers. `Result.ReferrersSource` records `api`, `tag-schema` or `none`.
  Cosign's legacy `.sig`/`.att` tags and separate signature repositories are
  never read. There is no `ErrReferrersUnsupported`, because an unserved API is
  not an error. A subject with no listing simply has no proofs.
- **The tag index is untrusted.** Anyone who can push to the repository can
  move the tag, so the index is only a hint. It must be served as an image
  index of at most 4 MiB. Its body is charged to the metadata budget. Its body
  must match the size and digest the registry declares for it. Its body must
  parse as JSON with `schemaVersion` 2, the image index `mediaType` and a
  `manifests` list. Violations fail the retrieval (`ErrUnexpectedDescriptor`,
  `ErrIntegrity`, `ErrLimitExceeded`). Its entries then go through exactly
  the checks of an API listing below.
- **Exact subject.** Every listed entry counts toward the 64-referrer limit
  (duplicates included). A listed referrer becomes a proof only if its
  downloaded, digest-checked manifest meets all of these conditions:
  - It names the pinned digest (and its size) as `subject`.
  - It repeats the listed artifact type.
  - It carries a recognized predicate type.
  - It has exactly one Sigstore bundle layer.

  Anything else (another subject, an unrelated artifact or predicate type, a
  non-manifest entry, a duplicate entry, an unexpected layout) is not an error.
  It is reported in `Result.Skipped` with a reason and never used. Integrity and
  limit failures, by contrast, fail the whole retrieval.
- **Proofs are reported, not trusted.** `Result.Missing` and
  `Result.RequireProofs(RequiredProofs...)` name the required kinds
  (`signature`, `provenance`) that were not found (`ErrMissingProofs`).
  Signature and provenance verification are the later verifier's job. The
  predicate-type annotation used for classification is unauthenticated, so the
  verifier must check the signed statement itself.

### Referrer layout

The recognized layout is what the pinned Cosign (v3.1.6, `devbox.json`) writes
by default ("new bundle format", OCI referrers). It was determined from the
Cosign v3.1.3 source (the file `pkg/oci/remote/write.go` with `WriteReferrer`
and `WriteAttestationNewBundleFormat`, the file `cmd/cosign/cli/sign/sign.go`
and the file `pkg/types/predicate.go`) and sigstore-go v1.2.2
`bundle.MediaTypeString("0.3")`.
`cosign sign` and `cosign attest --type slsaprovenance1` each push one image
manifest to the bundle's own repository:

| Field | Value |
| --- | --- |
| `mediaType` | `application/vnd.oci.image.manifest.v1+json` |
| `artifactType` | `application/vnd.dev.sigstore.bundle.v0.3+json` (both kinds) |
| `config` | the OCI empty descriptor (`application/vnd.oci.empty.v1+json`, `{}`) |
| `layers` | exactly one, media type `application/vnd.dev.sigstore.bundle.v0.3+json`: the Sigstore bundle JSON |
| `subject` | the pinned bundle manifest (media type, digest, size) |
| annotation `dev.sigstore.bundle.predicateType` | `https://sigstore.dev/cosign/sign/v1` → signature; `https://slsa.dev/provenance/v1` → provenance |

Cosign also sets `dev.sigstore.bundle.content: dsse-envelope` and
`org.opencontainers.image.created`. They are not used for selection. On a
registry without the referrers API, the referrers are listed in the
`sha256-<hex>` tag schema index. The pushing client maintains this index
(Cosign and ORAS Go both do). For example, GitHub Container Registry answers the referrers
API with `404 MANIFEST_UNKNOWN` and serves this index. Legacy
`.sig`/`.att` tags, the older bundle media type spellings and other predicate
types (for example SLSA v0.2) are not recognized.

### Limits and defaults

The table shows `registry.DefaultLimits()`. Every field is configurable.
Exceeding a size or count limit is an error, never a truncation:

| Limit | Default |
| --- | --- |
| Concurrent retrievals (all sources) | 4 |
| Each HTTP exchange, including its body and token requests | 30 s |
| One retrieval attempt, after it obtains a slot | 2 min |
| Retry backoff (`RetryPolicy.Delay`, jittered) | 5 s to 5 min |
| Subject manifest, each referrers page and the referrers tag index | 4 MiB |
| Referrers listed for the subject (any type) | 64 |
| Verification metadata: listing bodies (API pages or the tag index), referrer manifests and proof layers | 16 MiB in total |
| Compressed bundle layer | 64 MiB |

Declared sizes are checked before a download starts, and reads stop one byte
past the declared size whatever `Content-Length` says. `RetryPolicy.Delay`
draws uniformly from `[ceiling/2, ceiling]` where the ceiling doubles from
10 s per attempt up to 5 min, never below 5 s. The random source is injected.
The retry loop belongs to the resolver. `Classify` sorts errors into three
classes. An error is *canceled* when the caller left. These errors are
*permanent* for this configuration and digest: `ErrIntegrity`,
`ErrUnexpectedDescriptor`, `ErrLimitExceeded` and `ErrInvalidRequest`. These
errors are *retryable*: timeouts, transport errors, `ErrNotFound`,
`ErrUnauthorized`, `ErrUnavailable`, `ErrCredentials`, `ErrTrustConfig` and
`ErrCredentialScope`: a Secret, CA object or registry configuration can be
fixed.

### Concurrency and cancellation

Concurrent `Fetch` calls for the same source, credential reference and digest
share one retrieval. Different digests or credentials never do. A finished
retrieval is not cached (caching is a later group).

The retrieval work runs on its own goroutine, so a reconciler or health handler
bounds only its own wait with `ctx`. A caller that cancels gets its context
error immediately. The shared work continues for the remaining callers. The work
is canceled when its last caller leaves.

### Transport and credentials seam

`Options.Transport` carries the TLS trust. It is an `http.RoundTripper`, and it
defaults to a clone of `http.DefaultTransport` with system roots.
Alternatively, `Options.Transports` carries the TLS trust. It is a
`TransportProvider` that is asked for one transport per source and attempt, so a
custom CA is trusted only for its own source. A transport with
`InsecureSkipVerify` is rejected. A `TransportProvider` error fails the attempt
with `ErrTrustConfig` before any request.

Plain HTTP is possible only with `Options.TestOnlyPlainHTTP`. In-process
fixtures use it. Redirects are limited to five and may not leave HTTPS
(`ErrInsecureRedirect`).

Credential material is confined to the source's registry origin
(scheme, host and port) and the token realm origins listed in the source's
`tokenRealms`. A request that would carry an `Authorization` header or a body
(an OAuth2 token request) to any other origin is not sent, and it fails with
`ErrCredentialScope`. An example of another origin is an unlisted bearer token
`realm` on another host or port. An anonymous token request to such a realm is
allowed. A listed realm receives the credential only as an unredirected token
request for the source's repository (see
[Token realms on another origin](#token-realms-on-another-origin)).

On a redirect the `Authorization` header is dropped unless the target is the
registry's origin *and* a path of the source's repository. Such a path is
`/v2/<path>/...` without dot segments or escapes. Therefore neither another host
nor another repository on the same registry receives the header. Registries
whose token service lives on another host (Docker Hub's `auth.docker.io`,
GitLab.com's `gitlab.com/jwt/auth`) need that origin in `tokenRealms`.

`Options.Credentials` is a `CredentialProvider` that is asked only for the
source's own registry host, never for a token realm or another origin. When a
source references a credential Secret, the credential is obtained before any
request. An error or empty credential fails with `ErrCredentials`. Therefore a
public registry is never read anonymously instead.

Token caches are kept per source and credential reference.
`Client.ResetTokens` discards one after a rotation. Credential values never
appear in returned errors: values the attempt sent, including any echoed back by
the registry, are replaced with `[REDACTED]`, and `Credential` formats as
redacted. A registry that challenges for authentication when no usable
credential is available fails with `ErrUnauthorized`, like a refused
credential. No usable credential means none for an anonymous source, or a
username without a password.

### Real-registry compatibility

`scripts/registry-compat.sh OUTPUT_DIR` (through Devbox, and
`OUTPUT_DIR` must not exist) runs `TestRegistryCompat` (build tag `registrycompat`) against
disposable, test-owned containers of two digest-pinned registries from
`scripts/runtime.env`. All registries use TLS with a throwaway CA and loopback
ports:

| Instance | Image | Referrers listing |
| --- | --- | --- |
| anonymous and htpasswd-protected, plus an anonymous one with another CA | `KONSTAPEL_REGISTRY_IMAGE` (distribution registry 3.1.2) | no `/referrers/` API (404): tag schema |
| anonymous, and one requiring htpasswd credentials to write but allowing anonymous reads (a public `ghcr.io` package's access model) | `KONSTAPEL_REGISTRY_API_IMAGE` (Zot v2.1.23) | OCI 1.1 referrers API |

Random credentials are generated per run. The Go test starts and removes its
containers (with their anonymous volumes) and networks itself. The script also
removes anything still carrying the run's label. The script fails if a container
or network remains or if a Docker volume appeared during the run. Evidence, in
`OUTPUT_DIR/registry-compat.json` and `registry-images.json`, records the
versions and image digests of both registries, the Docker, ORAS Go and Go
versions, and every case. The suite verifies:

- Each registry really behaves as claimed before retrieval is judged. The
  distribution registry answers `/referrers/` with 404 and holds a
  `sha256-<hex>` index that lists the referrers that ORAS Go's pushes created.
  In contrast, Zot answers `/referrers/` with an image index that lists them.
- Retrieval reports `ReferrersSource` `tag-schema` against the distribution
  registry and `api` against Zot. Retrieval also finds the signature and the
  provenance. It skips the unrelated SBOM-style referrer.
- Anonymous retrieval with the custom CA, and authenticated retrieval with
  credentials.
- A wrong password is `ErrUnauthorized` and never echoed. No credential against
  the protected registry is `ErrUnauthorized`. A configured but empty
  credential is `ErrCredentials` without any anonymous request.
- An untrusted CA fails TLS verification.
- A moved tag does not change what the digest returns.
- A bundle with no referrers reports `none`, zero proofs and
  `ErrMissingProofs` from `RequireProofs`.
- An unknown digest is `ErrNotFound`.
- Write-once publication (`internal/bundle/publish`, see
  [Release a bundle](#release-a-bundle)) to two registries. The first is the
  anonymous distribution registry (the publisher maintains the tag schema
  index). The second is the write-authenticated Zot. The cases are these:
  - The first run creates the bundle with the version tag as the last write and
    no deletes. It reads back anonymously and reports both proofs missing.
  - A rerun writes nothing.
  - Other bytes under the version are refused without a write.
  - A proof step adds the signature and provenance without any write to the
    subject. After that, the consumer adapter finds both proofs and skips the
    record.
  - Traffic goes through a fault-injecting TLS proxy in front of each registry.
    The next run completes each of two failures with only the missing pieces: a
    failed manifest push and then a failed tag push.
  - Against the htpasswd distribution registry, the anonymous read-back fails
    with `ErrReadBack` (as a private package does) while an authenticated
    read-back succeeds.
  - A wrong password is `ErrUnauthorized` and never echoed.
- Release signing with the pinned Cosign CLI in key mode runs on both the
  distribution registry and Zot. The setup is `internal/bundle/sign` through
  `publish.Completer`, offline, a fresh test key and outbound HTTP(S) to a closed
  port. On the distribution registry, Cosign maintains the tag schema index
  itself, as on `ghcr.io`. The cases are these:
  - Publication is followed by a signature and a SLSA provenance attestation of
    the digest.
  - The consumer adapter lists both referrers.
  - `release.VerifyRelease` (what `bundlerelease verify-release` runs) accepts
    the release anonymously under a test public-key rule with the source and
    workflow commits recorded apart. It refuses a rule that names another
    builder.
  - A rerun signs and writes nothing.
  - With only the signature present, only the attestation is made.
  - Another subject than the record's is refused.
  - A signed release that anonymous consumers cannot read is not accepted.
- Through `kubeaccess` with an in-memory object reader. The cases are these:
  - Anonymous retrieval with a ConfigMap CA added to the real system roots.
  - A wrong password in the dockerconfigjson Secret is `ErrUnauthorized` and
    never echoed. The same `Client` succeeds after the Secret is rotated and
    invalidated.
  - A missing Secret is `ErrCredentials`, although the registry is anonymous.
  - An invalid CA object is `ErrTrustConfig`.
  - The CA ConfigMap of one registry does not trust a third registry instance
    with its own unrelated CA. That instance succeeds with its own CA object.
- With `KONSTAPEL_NETWORK_INTEROP=1` (otherwise recorded as `skip`). The cases
  are these:
  - The official keyless release, read anonymously from `ghcr.io`, and its
    private mirror, through the production verifier.
  - The mirror refusals.
  - The organization commands.

  See [Official release and its private mirror](#official-release-and-its-private-mirror).
- With `KONSTAPEL_SIGSTORE_STACK=1` (otherwise recorded as `skip`), the suite
  runs real Cosign keyless signing through a disposable Sigstore instance. It
  then verifies the signature under an isolated test root. See
  [Isolated keyless Sigstore stack](#isolated-keyless-sigstore-stack).

Why two registries: the first run of this suite found that neither the
reference registry nor `ghcr.io` (the planned official registry) serves the
referrers API. However, `ghcr.io` stores referrers under the tag-schema tag
(`cosign tree` reads them that way). The fallback exists because of that
finding. Zot keeps the API path covered by a real server.

Not covered: bearer-token (token service) authentication, which neither image
offers without a separate token server. `ghcr.io` is only read, anonymously,
and only by the network-gated official mirror cases. The suite is run on
demand. It is not part of `task check` or CI. `task bundles:acceptance`
(task 8.1) will compose it. It is deliberately not a Taskfile task.

## Registry credentials and custom CAs

[`internal/bundle/registry/kubeaccess`](../internal/bundle/registry/kubeaccess)
turns a source's `credentialSecret` and `ca` references into what the
retrieval adapter consumes: `Provider` implements both
`registry.CredentialProvider` and `registry.TransportProvider`, and
`kubeaccess.NewClient(provider, opts)` builds a `registry.Client` bound to it.
The controller uses it when bundle sources are enabled (see
[Controller wiring](#controller-wiring)). Node
or kubelet pull credentials are never used, and nothing is pulled through image
volumes, loader Jobs or a `docker`/helper process.

### Object access

The provider reads through a narrow `ObjectReader`: `Get(kind, name)` of one
`Secret` or `ConfigMap` in the controller's own namespace, fixed when the reader
is built. References have no namespace field, so no other namespace can be
named. There is no list, watch or cluster-wide access. `NewClientReader` adapts
a controller-runtime `client.Reader`. Use the manager's uncached `APIReader`.
The reason is that a cached client would need `list`/`watch` on every Secret in
the namespace. `MemoryReader` is the in-memory reader for tests and fixtures.

The runtime chart grants this access in a namespaced `Role`. The `Role` allows
`get` by name on exactly the objects listed in its `bundles.referencedSecrets`
and `bundles.referencedConfigMaps` values (see
[RBAC and informers](#rbac-and-informers) and
[Helm charts](charts.md#oci-policy-bundles)). `resourceNames` is possible because every object is fetched by name.
Referenced objects are never listed or watched: changes are noticed by
re-reading them by name (see
[Central configuration and watches](#central-configuration-and-watches)).

### Credential Secret

The Secret must have type `kubernetes.io/dockerconfigjson`. Its data key is
`.dockerconfigjson` unless the reference names another key. The document is
parsed strictly, and every failure is a non-secret error that wraps
`registry.ErrCredentials` (`kubeaccess.ErrMalformedCredentials` or
`kubeaccess.ErrNoCredentialForHost`):

- At most 1 MiB, valid UTF-8, one JSON object, at most 8 levels deep, and no
  repeated key anywhere. A duplicate key could hide a credential from review.
- The only top-level field is `auths`. `credsStore` and `credHelpers` are
  rejected and their programs are never executed. `HttpHeaders` and `proxies`
  are rejected too, as is any other field (a Secret created by
  `kubectl create secret docker-registry` has only `auths`).
- Every entry is validated, not only the one used. Entry fields are `auth`,
  `username`, `password`, `identitytoken`, `registrytoken`, and the ignored
  legacy `email` and `serveraddress`. Values are strings without control
  characters. An entry holds exactly one credential form. The forms are these:
  - `username` with `password`.
  - `auth` (strict, padded base64 of `user:password`, non-empty user and
    password). It must agree with `username`/`password` if both are present.
  - `identitytoken` (optionally with the account name Docker stores next to it,
    but no password).
  - `registrytoken`.

**Host matching.** The entry is chosen by exact equality with the registry
host of the source's `repository` (`host[:port]`). An `auths` key may be written
as `host`, `host:port`, `https://host[:port]`, `https://host[:port]/` or
`https://host[:port]/v1/`. Nothing else is normalized. Comparison is exact.
These rules apply:

- No case folding (repository hosts are lowercase, so `GHCR.IO` does not match
  `ghcr.io`).
- No wildcard, prefix or suffix matching (`evil-ghcr.io` and `sub.ghcr.io` do
  not match `ghcr.io`).
- The port is part of the host. An entry for `registry.example` does not match
  a repository on `registry.example:5000`. `registry.example:443` does not match
  `registry.example`.

Two keys that name the same host are rejected as ambiguous. No matching entry
is an error, never a fallback to another entry or to anonymous access. The
provider only answers for the source's own registry host. The adapter never
asks it for a token realm or another origin.

A source without `credentialSecret` is anonymous. A configured but missing
Secret, a missing key, a wrong type, a malformed document or a missing entry
fails before any request is sent.

### Rotation and invalidation

An object read is reused for at most `Options.CacheFor` (30 seconds by
default, at most 5 minutes). A negative value disables reuse.

The source watcher (`internal/bundle/sources`) calls
`Provider.Invalidate(kind, name)` on every change or deletion of a referenced
object that it observes. It calls `InvalidateAll` after a watch restarts.
Therefore the next retrieval re-reads at once. An invalidation that races with a
read forces another read. Resolution is serialized per source, so a slower,
older read can never replace a newer credential.

The provider remembers a SHA-256 fingerprint of the credential that each source
last resolved to (never logged or returned). When the credential changes, or the
Secret becomes unusable, the provider calls `Client.ResetTokens(source)`
*before* returning. Therefore bearer tokens and cached Basic state obtained
with the old credential are discarded. The next requests authenticate with the
current credential.

The adapter asks for the credential at the start of every retrieval, before it
takes the token cache. Therefore a retrieval that starts after a rotation is
observed never uses a token of the old credential. A retrieval that is already
in flight finishes with what it had. A removed or emptied Secret is a
recoverable `ErrCredentials`: never the old credential, never anonymous. A
provider that is not bound to a client (`Bind`, done by `kubeaccess.NewClient`)
refuses to release credentials, because it could not reset tokens.

### Custom CA

`ca` references a ConfigMap (`data` or `binaryData`) or Secret key, default
`ca.crt`, that holds PEM certificates. The bundle is parsed strictly
(`kubeaccess.ErrMalformedCA`, which wraps `registry.ErrTrustConfig`). Only
`CERTIFICATE` blocks without PEM headers and whitespace between them are
accepted, with at least one and at most 512 certificates and at most 1 MiB. A
private key, any other block type, text outside blocks or a malformed block is
rejected. The certificates are trust anchors and need not be CA certificates.

Each source with a CA gets its own transport. The roots of the transport are
the **system roots plus** the referenced certificates. Extra roots are never
used alone. If the system roots cannot be loaded, the source is unavailable.
Another source never shares that pool, so one source's CA does not vouch for
another source's registry.

The transport requires TLS 1.2 or later and never skips verification. It keeps
`http.DefaultTransport`'s other settings, including `HTTPS_PROXY`/`NO_PROXY`
from the environment (a CONNECT proxy sees no credentials: TLS is end to end).
When the bundle's content changes, the transport is rebuilt and the idle
connections of the old transport are closed. A missing, emptied or invalid CA
object makes the source unavailable (`ErrTrustConfig`), never a silent fall back
to system roots only. Sources without `ca` share one transport with the system
roots.

### Token realms on another origin

Many registries hand out bearer tokens from a service on another origin than
the registry API: the registry answers `401` with
`WWW-Authenticate: Bearer realm="https://<token service>/...",service=...,scope=...`.
By default a source's credential goes only to its registry's own origin.
Therefore such a realm gets an anonymous token request at most. A source with a
credential then fails with `ErrCredentialScope`. `tokenRealms` names, per
source, the token service origins that may receive the credential:

```yaml
  - name: acme-dockerhub
    repository: registry-1.docker.io/acme/policy-bundles
    credentialSecret: {name: dockerhub-reader}
    tokenRealms: [https://auth.docker.io]
    publisher: ...
```

- **Exact origins, checked at load.** Each entry is `https://host[:port]`:
  lowercase DNS host, no path (not even `/`), query, fragment, userinfo,
  wildcard, IP address or `localhost`, port 1-65535 (`:443` is the same as no
  port). At most 4 per source, no duplicates, and not the registry's own
  origin (a same-origin realm needs no entry and behaves as before). An
  invalid entry rejects the whole configuration revision. The adapter checks
  the list again and fails with `ErrInvalidRequest` before any request.
- **Exact match at run time.** The realm that the registry names is compared
  with the list by scheme, host and port only. `x.auth.example`,
  `auth.example.`, another port, `http://` or a realm with userinfo do not
  match. They get no credential (`ErrCredentialScope`, nothing is sent to
  them). ORAS's own realm checks (no `http` realm for an `https` registry, no
  loopback, link-local or similar realm addresses) still apply first.
- **Token requests for this repository only.** A request to a listed realm
  carries the credential only as a token request. This is a `GET` with Basic
  credentials (distribution token) or a form `POST` with the refresh token or
  password (OAuth2). Every `scope` that the request asks for, in the URL query
  or the form, must be `repository:<the source's repository path>:<actions>`.
  The actions are `pull` only when retrieving (`pull` and `push` for the
  publisher's write session). At least one `scope` is required. A challenge or
  realm URL that asks for any of these items makes the attempt fail with
  `ErrCredentialScope` before anything is sent:
  - Another repository.
  - A prefix or parent of the source's repository path.
  - `*` actions.
  - `push` while reading.
  - `registry:catalog:*`.
- **No redirects of credentialed token requests.** A listed realm that
  redirects such a request, to any URL including its own origin, fails the
  attempt with `ErrCredentialScope`. The redirect is not followed. Therefore
  the credential and the token request never reach a third party. They are
  never replayed as an anonymous request. Registry redirects are unchanged. The
  `Authorization` header (the registry token) is dropped unless the target is
  the registry's origin and the source's repository. Therefore a token service
  or blob store reached by a redirect never receives the header.
- **No weaker fallback.** A realm that refuses the credential, times out or
  fails makes the retrieval fail (`ErrUnauthorized`, a timeout or
  `ErrCredentialScope`). The retrieval is never retried anonymously. With a
  configured credential, the registry is never read anonymously instead. The
  credential provider is still asked only for the registry host, never for a
  realm. Every value sent, including to a realm, is redacted from errors.

**Observed challenges.** On 2026-11-12 an unauthenticated, read-only `GET`
(no credentials) of each registry's `/v2/` and of one public repository's
manifest answered:

| Registry | `repository` host | Challenge | `tokenRealms` |
| --- | --- | --- | --- |
| Docker Hub | `registry-1.docker.io` | `Bearer realm="https://auth.docker.io/token",service="registry.docker.io"` (manifest: plus `scope="repository:library/alpine:pull"`) | `https://auth.docker.io` |
| GitLab.com | `registry.gitlab.com` | `Bearer realm="https://gitlab.com/jwt/auth",service="container_registry"` (manifest: plus `scope="repository:gitlab-org/gitlab-runner:pull"`) | `https://gitlab.com` |

`internal/bundle/registry/realm_test.go` records these headers verbatim. It
replays them against local stand-ins named like the real hosts (nothing leaves
the machine). Without the entry, the credential stays home. With the entry, the
retrieval succeeds and the credential reaches only the realm.
`testdata/bundles/sources/token-realms.yaml` is a parsed example of both
sources.

For Docker Hub, write `repository` as
`registry-1.docker.io/<namespace>/<repository>` (the API host). Give the
credential Secret an `auths` entry for `registry-1.docker.io` (the
`https://index.docker.io/v1/` key Docker writes does not match). Docker Hub
aliases (`docker.io`, `index.docker.io`, `registry.hub.docker.com` and similar)
are rejected when the configuration loads, with or without a credential.
Therefore registry identities and credential lookups stay unambiguous, and
nothing is silently rewritten. Alias support may follow as an explicit, tested
compatibility feature.

A self-managed GitLab uses its own registry host and realm origin. Read them
from its `/v2/` challenge.

**Not validated.** No Docker Hub or GitLab credentials were available, so no
authenticated token exchange or pull against either service was performed.
Therefore it is not shown that their token services accept the request forms
above (Basic `GET`, or OAuth2 `POST` for an identity token) for every credential
type. It is also not shown that their tokens then work for referrers or the
referrers tag schema there. Only the challenge text was observed. The realm path
and service value may change without notice, but only the origin is configured.

### Verification

Unit tests use an in-process TLS registry with Basic and bearer-token
authentication and throwaway CAs. They test these cases:

- Strict parsing and every rejection above.
- Exact host matching and its near misses.
- A missing Secret, key or entry, with no request reaching the registry.
- Rotation: the old credential until the change is observed, then the new
  credential.
- `ResetTokens` exactly when the credential changes or is removed.
- A cached bearer token dropped after rotation, although the registry would
  still accept it.
- A realm on another port, a redirect to another host and a redirect to another
  repository: none of them receives a credential.
- Redaction in every `fmt` verb, `slog` and JSON.
- CA rejections.
- CA rotation, which closes idle connections.
- Per-source trust.
- Concurrent rotation under `-race`.

Token realms are tested over real TLS between named in-process hosts
(`realm_test.go`). The cases are these:

- Listed and unlisted realms, and the near misses above.
- Malformed and multiple challenges.
- Scope tampering.
- Token-service and registry redirects (also with a transport that does not
  record the redirect chain).
- Refusal and timeout without an anonymous retry.
- On every recorded request, that the credential reached only the listed realm
  and the registry token only the registry.

The [real-registry suite](#real-registry-compatibility) repeats the essential
cases against real registries.

## Private registry setup

This section describes how to point a bundle name at a private registry. The
manifests below are the files in `testdata/bundles/private-registry/`. The chart
values are in `docs/examples/charts/oci-bundles.yaml`.

`TestPrivateRegistryExamples` parses them with the real code. It parses the
source configuration, the credential document and the CA bundle. It checks that
they agree with each other, including the grants of the chart values.
`TestPrivateRegistryGuideEmbedsTheExamples` fails if this page and those files
differ.

`TestLiveHelmBundles` installs the chart with those values and objects of the
same names against a disposable registry (see
[Helm installation and live acceptance](#helm-installation-and-live-acceptance)).

### What the registry must provide

| Requirement | Detail |
| --- | --- |
| TLS | Always verified, against the system roots plus the CA you configure. Plain HTTP and skipping verification are not possible. |
| Access | Anonymous, or Basic credentials from a `kubernetes.io/dockerconfigjson` Secret. A bearer token service works when its token `realm` is on the registry's own origin (same scheme, host and port). With credentials configured, a realm on another origin (Docker Hub's `auth.docker.io`, GitLab.com's `gitlab.com/jwt/auth`) fails with `ErrCredentialScope`: credentials are never sent to another origin. Anonymous retrieval from a public repository may use any realm. |
| Pull account | Read-only, limited to the bundle repositories. |
| Referrers | The OCI 1.1 referrers API, or the referrers tag schema (`sha256-<hex>` index tag). Signatures and provenance must be Sigstore bundle v0.3 referrers (see [Referrer layout](#referrer-layout)). Cosign's legacy `.sig`/`.att` tags and separate signature repositories are not read. |

Accepting a manifest alone does not make a registry compatible. The
[compatibility suite](#real-registry-compatibility) ran against the Distribution
registry 3.1.2 (tag schema, Basic auth, custom CA) and Zot v2.1.23 (referrers
API). The project checked the tag-schema format of `ghcr.io` with read-only
anonymous requests. Other registries are unverified. Before you rely on another
registry, run the checks of the suite against it. The project tested
bearer-token services only against an in-process fake.

### Steps

All objects live in the controller's namespace (`konstapel-system` here).
References carry no namespace.

1. **Trust the registry's CA.** Skip this step if its certificate chains to the
   system roots. Konstapel adds the roots to the system roots. It never replaces
   the system roots. The roots apply only to sources that reference this object.
   Konstapel rejects private keys and other PEM blocks.

```yaml
# Extra trusted roots for the private registry's TLS (added to the system roots).
# This certificate is an example only: replace it with your registry's CA.
apiVersion: v1
kind: ConfigMap
metadata:
  name: acme-registry-ca
  namespace: konstapel-system
data:
  ca.crt: |
    -----BEGIN CERTIFICATE-----
    MIIBpzCCAU2gAwIBAgIUWqGwlbtMZve0onmxo6HS/dwykRIwCgYIKoZIzj0EAwIw
    KDEmMCQGA1UEAwwdRXhhbXBsZSByZWdpc3RyeSBDQSAocmVwbGFjZSkwIBcNMjYx
    MTEwMTUzMzQxWhgPMjEyNjEwMTcxNTMzNDFaMCgxJjAkBgNVBAMMHUV4YW1wbGUg
    cmVnaXN0cnkgQ0EgKHJlcGxhY2UpMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
    pz2SE5mzCPElOcOo8r767xkHfEFlkRBmQ5iH4hc1xyv/aBotNXuqn5oo0XL+7gPz
    VEYDcnJDK66izey3J1Swi6NTMFEwHQYDVR0OBBYEFFdsJYCijhBWAJqCUiMAl8cV
    RTWPMB8GA1UdIwQYMBaAFFdsJYCijhBWAJqCUiMAl8cVRTWPMA8GA1UdEwEB/wQF
    MAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhAPk+Gda2j/jmYMIk65a3FvXBDDiiA4Gk
    wMvLpd1F44QnAiAmxNU4U/Jh/bHpqWi7OWWjuErPHkBHaAppl2Ixb8BAUw==
    -----END CERTIFICATE-----
```

2. **Store the pull credential.** Create the Secret as below, or with
   `kubectl create secret docker-registry acme-registry --docker-server=registry.acme.internal:5000 --docker-username=... --docker-password=...`.
   This command writes the same document. The entry key must be exactly the host
   of the source's repository, including the port. Use a read-only account. Use
   a Secret of its own. This Secret is not an `imagePullSecret`.

```yaml
# Registry credential, in the controller's namespace. Created like this, or with
# kubectl create secret docker-registry (which writes the same document).
# "reader:change-me" is a placeholder: use a read-only registry account.
apiVersion: v1
kind: Secret
metadata:
  name: acme-registry
  namespace: konstapel-system
type: kubernetes.io/dockerconfigjson
stringData:
  .dockerconfigjson: |
    {"auths":{"registry.acme.internal:5000":{"auth":"cmVhZGVyOmNoYW5nZS1tZQ=="}}}
```

3. **Store the public key** for a public-key publisher rule. For example, use
   `kubectl create secret generic acme-bundle-signing-key --from-file=cosign.pub`.
   Signature verification is a later task. Konstapel validates the reference now.
   It reads the Secret then.
4. **Configure the source.** The ConfigMap holds only references and rules. It
   holds no secret material. Konstapel rejects inline keys or credentials.
   Writing the ConfigMap is a platform-administrator action.

```yaml
# Central bundle source configuration (see "Central source configuration").
apiVersion: v1
kind: ConfigMap
metadata:
  name: konstapel-bundle-sources
  namespace: konstapel-system
data:
  sources.yaml: |
    version: 1
    sources:
      - name: acme-baseline
        repository: registry.acme.internal:5000/security/bundles/acme-baseline
        credentialSecret:
          name: acme-registry
        ca:
          kind: ConfigMap
          name: acme-registry-ca
        publisher:
          type: public-key
          publicKey:
            kind: Secret
            name: acme-bundle-signing-key
            key: cosign.pub
          keyFingerprint: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
          provenance:
            sourceRepository: https://git.acme.internal/security/policies
            builder: https://git.acme.internal/ci/bundle-builder@refs/heads/main
```

5. **Enable it in the chart.** Install or upgrade the runtime chart with the name
   of the sources ConfigMap and every object that it references. The chart then
   passes the `--bundle-*` flags and mounts the cache. It also binds a Role that
   grants `get` on exactly those names, plus `get`, `list` and `watch` on the
   sources ConfigMap alone ([Helm charts](charts.md#oci-policy-bundles)). List
   every reference, including a Secret-held CA or trust root when you use one.
   Upgrade the release when the references change.

```yaml
# Verified OCI policy bundles from a private registry (docs/policy-bundles.md,
# "Private registry setup"). Create the objects first in konstapel-system:
# the sources ConfigMap (data key sources.yaml) and every Secret and
# ConfigMap it references. The chart creates none of them; it grants the
# controller get on exactly these names, plus get, list and watch on the
# sources ConfigMap alone. List every reference here: an unlisted one is
# Forbidden and makes its source unavailable.
bundles:
  sourcesConfigMap: konstapel-bundle-sources
  referencedSecrets: [acme-registry, acme-bundle-signing-key]
  referencedConfigMaps: [acme-registry-ca]
```

### Least privilege

- The loader uses a namespaced Role with `get` and `resourceNames` only. The
  loader uses no `list`, no `watch`, no ClusterRole and no other namespace.
  Only the sources ConfigMap itself is watched, through a single-object
  (field-selected) watch. See [the exact grants](#rbac-and-informers). The
  controller's generated Role also grants `get` on every Secret and ConfigMap in
  its namespace for other features. Therefore, today a reference that the chart
  values omit is still readable ([Helm charts](charts.md#oci-policy-bundles)).
- The setup has one credential Secret for each registry, scoped to the bundle
  repositories. As a result, a leaked or rotated credential has a small blast
  radius.
- Konstapel offers credentials only for the registry host of the source itself.
  It never offers them to a token realm, a redirect target or a repository outside
  the configured one. Credentials never appear in errors, logs or evidence.
- Retrieval fails (`ErrCredentials`) if a configured Secret is missing or
  malformed. Retrieval also fails if the Secret has no entry for the host or
  names a credential helper. There is no anonymous fallback.

### Node and kubelet credentials are not used

Konstapel does **not** inherit node pull credentials. It never reads
kubelet or container-runtime credential configuration, any Pod's
`imagePullSecrets`, a ServiceAccount's pull secrets, or a cloud provider's
credential helper. It also never runs a credential helper program. Therefore, a
registry that your nodes can pull from is not accessible to Konstapel until you
configure a `credentialSecret` as above. Cloud-specific credential providers are
not supported.

### Rotating credentials and CAs

Update the Secret or ConfigMap in place. The loader caches an object for at most
30 seconds (configurable up to five minutes), unless the source watcher
invalidates it sooner. The watcher itself re-reads referenced objects every
30 seconds by default (see [rotation latency](#rbac-and-informers)). When the
credential for a source changes, the loader discards the tokens cached for the
old credential before the next request. Therefore the loader uses a rotated
credential immediately, and it never reuses an old token.

Deleting or emptying the Secret makes retrieval fail with `ErrCredentials`.
Retrieval is recoverable when the Secret returns. A changed CA rebuilds the
trust of that source and closes its idle connections. An invalid or removed CA
fails with `ErrTrustConfig`. In this case, Konstapel never falls back to the
system roots alone.

### What has and has not been verified

These items are verified:

- The parsing and agreement of the examples above (unit test).
- In the real-registry suite, these cases:
  - Secret-backed credentials.
  - A wrong password, then a rotated Secret on the same client.
  - A missing Secret.
  - A ConfigMap-backed CA on top of the system roots.
  - An invalid CA.
  - A case in which the CA of one source does not trust another registry.

In a cluster, `TestLiveHelmBundles` runs the Helm-installed controller with
these values against a disposable htpasswd/TLS registry. The controller reads
the dockerconfigjson Secret, the ConfigMap CA and the public-key Secret by name.
The pods that start after a rotation use the rotated credential. Bearer-token
services other than the in-process fake are not verified.

## Signature verification

[`internal/bundle/verify`](../internal/bundle/verify) checks the proofs that the
registry adapter retrieved. It checks that the publisher that the source rule
names signed them, for exactly the pinned manifest digest. It uses sigstore-go
(`github.com/sigstore/sigstore-go` v1.3.0). It verifies **offline**. It never
contacts a transparency log, Fulcio, a timestamp authority or a TUF repository.
The controller uses it, like the adapter, when bundle sources are enabled
(see [Controller wiring](#controller-wiring)).

`Verifier.VerifyProofs(ctx, source, result)` verifies the required signature
and SLSA provenance of one `registry.Result`. It returns both, or a typed
error. `Verify` and `VerifyProof` check one kind or one proof. The verifier
reads the trust inputs once for each call. Therefore it always judges the
signature and the attestation under the same rule, key or root snapshot. A
signature that is valid under one rule can never be combined with an attestation
that is valid under another.

Within one kind, candidates come from the unauthenticated predicate-type
annotation, in listing order. The verifier uses the first candidate that
verifies. If there is no candidate at all, the error is
`registry.ErrMissingProofs`. If there are only failing candidates, the error is
`ErrNoValidProof`. `ErrNoValidProof` also matches each candidate's own error.

### What is checked

- **Trust only from central configuration.** Keys, trusted roots, issuers and
  identities come from the `publisher` rule of the source. They also come from
  the Secret or ConfigMap that the rule references. The Secret or ConfigMap is
  read by name in the controller namespace (`kubeaccess.ObjectReader`).

  Material in the proof (a key hint, certificates, log or timestamp data) is
  evidence that is checked against that trust. It is never an anchor. These
  rules apply:
  - A key hint that names another key is ignored.
  - A certificate chain in a proof is refused.
  - A certificate, log entry or timestamp from an instance outside the
    configured root fails.

  The rule is validated again. Patterns in an identity are refused. A missing,
  unreadable, oversized or malformed trust object fails with `ErrTrustConfig`.
  Once a `trustRoot` is referenced, there is no fallback to another rule or to
  the public-good root. There is no verification-off switch.
- **Proof format.** The verifier accepts only a Sigstore bundle v0.3
  (`application/vnd.dev.sigstore.bundle.v0.3+json`) with these properties:
  - It is at most 4 MiB.
  - It is valid UTF-8 JSON with no duplicate or unknown keys.
  - Its bytes match the digest that retrieval recorded.
  - It holds a DSSE envelope with exactly one signature over an in-toto
    statement.

  The errors for these checks are `ErrMalformedProof` and `ErrProofTooLarge`.
  The pinned Cosign writes this format for both `cosign sign` and
  `cosign attest`. A `cosign sign` proof is **not** a signature over the
  manifest digest itself. It is a DSSE-signed in-toto statement with predicate
  type `https://sigstore.dev/cosign/sign/v1`. The subject of this statement is
  the manifest digest.
- **Subject binding from the signed statement.** The statement is in-toto
  Statement v1, or v0.1 as `cosign attest` writes it. It is parsed strictly from
  the signed payload. Strict parsing means exact key names, no unknown or
  duplicate keys, and a JSON object predicate (`ErrStatement`).

  The statement must name exactly one subject. The digest set of this subject
  must be exactly one lowercase `sha256` that equals the pinned digest
  (`ErrSubject`). The predicate type of the statement must be the one that the
  requested kind needs (`ErrPredicateType`). The registry annotation is only
  used to choose candidates.

  A subject `name` is ignored, because it is a registry location and not
  identity. It is absent in Cosign's signature statement. A mirror changes it.
  sigstore-go checks the digest binding again in the final, authoritative call.
- **Public-key rules.** The referenced value must be exactly one PEM
  `PUBLIC KEY` block that holds an ECDSA P-256 key. This is the type that
  `cosign generate-key-pair` creates. Other key types are refused
  (`ErrUnsupportedKey`), and they are not verified with a guessed hash. Private
  keys are rejected.

  The SHA-256 of the DER SubjectPublicKeyInfo of the key must equal
  `keyFingerprint` (with or without the `sha256:` prefix). This requirement
  applies even if the signature verifies under the key (`ErrKeyFingerprint`).
  The DSSE signature is verified as ECDSA P-256 with SHA-256 under that key
  only. A proof that carries a certificate instead of a key fails
  (`ErrSigner`).

  Transparency log entries or timestamps in such a proof are not verified or
  reported. The reason is that a public-key rule configures no log or timestamp
  authority. Therefore `SigningTime` is zero, and no evidence is claimed.
- **Keyless rules.** The proof must carry one signing certificate. The
  certificate must be ECDSA P-256 or P-384. Other algorithms are
  `ErrAlgorithm`. The certificate must have exactly one subject alternative name
  that is equal to `identity`. The certificate must also have the Fulcio OIDC
  issuer extension that is equal to `issuer`.

  The comparison of `identity` and `issuer` is an exact string comparison
  (`ErrSigner`). A prefix, suffix or case variant fails. A key-signed proof
  fails (`ErrSigner`).

  The trusted root is the referenced object. This object is a Sigstore
  `trusted_root.json` that is at most 1 MiB, is parsed strictly, and has at
  least one certificate authority and one transparency log. When the rule
  references no object, the trusted root is the embedded Sigstore public-good
  root (`internal/bundle/verify/publicgood`, with its provenance and refresh
  procedure). The SHA-256 of this root is pinned in the code.
- **A root is not a publisher.** Trusting a root (the public-good one or a
  referenced one) only says which certificate authorities, logs and timestamp
  authorities are genuine. It authorizes nobody.

  Every keyless rule names one exact issuer and one exact identity. They are
  validated when the configuration is parsed, and again by the verifier. In
  these cases the result is `ErrTrustConfig`:
  - A value is empty or missing.
  - A value has a wildcard or regular-expression character (`*?[]{}()|^$\`).
  - A value has surrounding space.

  Therefore a rule can never match every identity that a root certifies.
- **Signing time and transparency.** The minimum for a keyless proof is these
  two items:
  - At least one transparency log entry that verifies under a log in the root.
    This is an inclusion proof, as bundle v0.3 requires, and/or a signed entry
    timestamp (`ErrTransparency`).
  - At least one authenticated signing time (`ErrSigningTime`). This is a log's
    integrated time with a verified signed entry timestamp, or an RFC 3161
    timestamp from an authority in the root.

  When the root lists certificate transparency logs, as the public-good root
  does, an embedded SCT that verifies under one of them is also required. The
  leaf must be valid, and chain to the root, at **every** authenticated time. No
  time may lie more than five minutes after the clock of the verifier.

  sigstore-go counts at most one RFC 3161 timestamp for each authority. It counts
  the first one in the bundle that verifies. A later one from the same authority
  is ignored and is not authenticated.

  The present time plays no part. A short-lived certificate that expired after a
  valid signing event verifies. In contrast, a certificate fails when its only
  times are missing, unauthenticated, from an authority outside the root, or
  outside the validity of the certificate. A log's unsigned integrated time
  (inclusion proof only) is not used.
- **Root changes.** Each call reads the current root. A proof that is valid only
  under a replaced root is rejected. The result names the root that was used.

### Result

A `VerifiedProof` carries these items:

- The proof kind that the signed predicate type establishes.
- The subject.
- The signer (`bundle.Signer`), which is the issuer and identity, or the key
  fingerprint.
- The SHA-256 and source of the trusted root (keyless).
- The earliest authenticated signing time and every time evidence with its
  authority.
- The evidence kinds.
- The verification time from an injectable clock.
- The digests of the referrer manifest, the bundle and the signed statement.
- The verified statement, including its raw predicate.

A `VerifiedProof` holds public identifiers and digests only. It holds no key
material or credentials. `Proofs.Provenance.Statement` is the seam for the
provenance stage. The provenance stage can check builder, source repository,
revision, version and materials on the statement that is already verified,
without a second verification.

### Not done yet

- The section [Provenance verification](#provenance-verification) describes the
  provenance policy, receipts and recheck.
- The section
  [Signing, trust roots and rotation](#signing-trust-roots-and-rotation)
  documents signing, trust-root maintenance and publisher rotation. It also
  documents Cosign CLI keyless output that is made through an isolated Sigstore
  stack.
- Public-key rules accept one ECDSA P-256 key. Keyless certificates whose only
  identity is an otherName SAN are not accepted.

### What has and has not been verified

These items are verified by table-driven unit tests without network access (any
HTTP request fails the run):

- Public key. These are real proofs that the Cosign v3.1.3 CLI made (the pin
  until v3.1.6) with generated test keys against a disposable registry
  (`testdata/cosign/README.md`). The cases are:
  - A valid signature and provenance.
  - A wrong key, a rotated key, a fingerprint mismatch, an unreferenced key and
    unacceptable key objects.
  - A tampered payload and signature, unsigned and doubly signed envelopes, and
    truncated, garbled, duplicate-key, unknown-field, oversized and older-format
    proofs.
  - A wrong subject, a wrong predicate type and mislabelled proofs.
  - Key hints and a substituted certificate that are ignored or refused.
  - A strict statement shape.
- Keyless. The tests use isolated Sigstore instances (sigstore-go's
  `VirtualSigstore` and a test CA). The cases are:
  - Valid proofs with each kind of time evidence.
  - Wrong and near-miss identities and issuers.
  - Several SANs.
  - Missing or foreign log entries and timestamps.
  - Leaves that expired after valid signing times, compared with signing times
    that are outside validity, unauthenticated or from a foreign authority.
  - Future times.
  - Swapped and mixed roots, and foreign chains.
  - Missing SCTs.
  - Ed25519 leaves.
  - Malformed or missing roots.
- Real Cosign v3 CI output. The signature and provenance of
  `ghcr.io/backend-bunny/konstapel:0.1.0` verify offline against the embedded
  public-good root, under the identity of the publishing workflow. They verify
  two days after their certificates expired (`testdata/ghcr/README.md`). The same
  proofs fail under these rules (`ErrTrustConfig`):
  - Rules whose identity is empty, `*`, `.*`, a regular expression or a prefix
    glob.
  - Rules whose issuer is empty or a wildcard.
  - A GitHub rule with an empty builder, or with a builder that is not a
    workflow and not the builder ID of `konstapel bundle build`.
- The first official bundle release (`konstapel-privileged-containers` 0.1.0,
  `sha256:1a2ca25a…`). The bundle release workflow signed it keylessly. Its real
  proofs are kept in `internal/bundle/release/testdata/official`. They verify
  offline through the production verifier and release check under
  `bundles/official-sources.yaml`. They fail under another workflow identity,
  ref, fork, issuer, builder or source repository. A reference to a root object
  replaces the embedded root. There is no fallback when the root object is
  missing.
- Public-good interoperability (network, opt-in). The command
  `devbox run -- go test -tags
  publicinterop -count=1 -run '^TestOfficialReleasePublicGood'
  ./internal/bundle/release/` retrieves that release anonymously from `ghcr.io`
  through the registry adapter of the consumer. It verifies the release the same
  way, with the same negatives. The run on 2026-11-12 passed (referrers through
  the tag schema).

- Isolated Sigstore stack (opt-in, Docker). This is Cosign CLI keyless output
  that real Fulcio, Rekor v1 and timestamp-authority servers made under a
  generated test root. The section
  [Isolated keyless Sigstore stack](#isolated-keyless-sigstore-stack) lists the
  cases that the tests verify and refuse.

These items are not verified:

- The trusted root of a production private Sigstore deployment. The tests check
  custom roots with the generated root of the isolated stack and with the
  virtual instance of sigstore-go. They also check them with the public-good root
  that is referenced as an object.
- Signed certificate timestamps from a CT log under a custom root.
- Use from a running controller.

## Provenance verification

[`internal/bundle/verify`](../internal/bundle/verify) also applies the
provenance policy and produces receipts and recheck material. The controller
uses it, like the signature verifier, when bundle sources are enabled
(see [Controller wiring](#controller-wiring)).

`Verifier.Accept(ctx, source, result)` is the whole acceptance check of one
retrieved subject. It runs these steps in this order:

1. `VerifyProofs` (signature and SLSA provenance under the publisher rule, one
   trust snapshot).
2. The check of the layer against the pinned manifest, and of the payload
   against its own inventory (`ErrContent`).
3. `CheckProvenance(source, descriptor, payload, pinned, proofs)`.

`Accept` returns the verified claims (`VerifiedProvenance`), a `bundle.Receipt`
and a `RecheckBundle`. `CheckProvenance` reads only the statement that
`VerifyProofs` already verified. It never parses unverified bytes.

### Bundle provenance v1

The provenance attestation must be an in-toto statement for exactly the pinned
manifest digest. Its predicate type must be `https://slsa.dev/provenance/v1`,
and its predicate must follow this contract.

Field names are SLSA provenance v1's. SLSA leaves the content of the parameters
and dependencies to each build type. Also, `cosign attest --type slsaprovenance1
--predicate <file>` signs whatever predicate the publisher supplies. Therefore
the content below is Konstapel's own contract.

Provenance is required for every publisher. It holds exactly one **build
record**. The builder of the rule chooses the record, and the record is kept
apart from the source commit. These are the two forms:

- A **GitHub Actions workflow builder** has a builder id of the form
  `https://github.com/<owner>/<repo>/.github/workflows/<file>.yml@<ref>` (the
  form of the keyless identity of the workflow). It requires the **workflow
  record** `internalParameters.workflow`. The repository, path and ref of this
  record must be the builder's.
- **Any other builder**, such as an organization's own pipeline that signs with
  its key, requires the **builder record** `internalParameters.builder`, with
  the own `revision` of the builder. It refuses a workflow record, because the
  verifier could not check that record against the builder. No GitHub workflow
  is needed. The builder ID of `konstapel bundle build` is such a builder,
  also when an author signs in a GitHub Actions workflow. The exact identity
  of the rule then identifies the workflow.

The bundle release workflow produces the workflow form
(`publish.BuildProvenance`, see [Release a bundle](#release-a-bundle)). An
organization that publishes with its own key produces whichever form its builder
requires. The organization can generate it with `bundlerelease provenance` (see
[Signing, trust roots and rotation](#signing-trust-roots-and-rotation)).

```json
{
  "buildDefinition": {
    "buildType": "https://github.com/backend-bunny/Konstapel/blob/main/docs/policy-bundles.md#bundle-provenance-v1",
    "externalParameters": {
      "bundle": {"name": "konstapel-privileged-containers", "version": "0.1.0"},
      "source": {"repository": "https://github.com/backend-bunny/Konstapel", "commit": "e30d50760b498cbb17012742c7789a414a1e1d6b"}
    },
    "internalParameters": {
      "workflow": {
        "repository": "https://github.com/backend-bunny/Konstapel",
        "path": ".github/workflows/bundle-release.yml",
        "ref": "refs/heads/main",
        "commit": "591d6fea5e6517bffc906540cec1e94c3def738a"
      }
    },
    "resolvedDependencies": [
      {"name": "source", "uri": "git+https://github.com/backend-bunny/Konstapel",
       "digest": {"gitCommit": "e30d50760b498cbb17012742c7789a414a1e1d6b"}},
      {"name": "bundle-definition",
       "uri": "git+https://github.com/backend-bunny/Konstapel@e30d50760b498cbb17012742c7789a414a1e1d6b#bundles/konstapel-privileged-containers/definition.json",
       "digest": {"sha256": "29f6f901e9818c6186416417122e66aa083e75f352a97e4ed4436b919327eb0b"}},
      {"name": "bundle-content", "uri": "bundle-content:konstapel-privileged-containers@0.1.0",
       "digest": {"sha256": "791b6e4a006101c5dd676e3c005bd4452d14892554d7c7f336171eace33457c8"}},
      {"name": "test", "uri": "bundle-file:content/upstream/kyverno/disallow-privileged-containers/.kyverno-test/kyverno-test.yaml",
       "digest": {"sha256": "f9a80e78f7fd92059a57e1e4640298ad5c99eaf65ce3a42624b16b5be2441160"}},
      {"name": "tool", "uri": "pkg:golang/go@1.27.3"},
      {"name": "tool", "uri": "pkg:github/sigstore/cosign@v3.1.3"}
    ]
  },
  "runDetails": {
    "builder": {"id": "https://github.com/backend-bunny/Konstapel/.github/workflows/bundle-release.yml@refs/heads/main"},
    "metadata": {"invocationId": "https://github.com/backend-bunny/Konstapel/actions/runs/<run>/attempts/<n>"}
  }
}
```

The digests are those of the official bundle built from `e30d507`. The full
conforming predicates are
`internal/bundle/verify/testdata/release/valid.predicate.json` for the workflow
record and `internal/bundle/verify/testdata/provenance/valid.predicate.json` for
the builder record.

An organization builder replaces `internalParameters` and the builder id, and
nothing else:

```json
"internalParameters": {"builder": {"revision": "591d6fea5e6517bffc906540cec1e94c3def738a"}},
…
"runDetails": {"builder": {"id": "https://ci.example.test/konstapel/bundle-release@refs/heads/main"}}
```

| Field | Meaning |
| --- | --- |
| `buildDefinition.buildType` | exactly the URI above |
| `externalParameters.bundle` | the requested release: bundle `name` and SemVer `version` |
| `externalParameters.source` | the requested content source: `repository` (https URL) and full 40-character `commit` |
| `internalParameters` | exactly one build record, never both. `workflow` (GitHub Actions workflow builders): `repository`, `path`, full `commit`, and `ref` (optional in the syntax, required in effect because it must equal the builder's ref). `builder` (any other builder): `revision`, the builder's own revision as a non-empty string. Either is recorded separately from the content source: a retry from a newer pipeline revision packaging an older source commit stays distinguishable. Neither is ever used in place of the source commit. |
| `resolvedDependencies` `source` | exactly one: `git+<repository>`, digest exactly `{"gitCommit": <commit>}` |
| `resolvedDependencies` `bundle-definition` | exactly one: `git+<repository>@<commit>#bundles/<name>/definition.json`, digest exactly `{"sha256": …}` of that file |
| `resolvedDependencies` `bundle-content` | exactly one: `bundle-content:<name>@<version>`, digest exactly `{"sha256": …}` of the payload's canonical inventory (`Descriptor.ContentDigest()`, the handle's `digests.content`) |
| `resolvedDependencies` `test` | zero or more payload test files the release ran: `bundle-file:<archive path>`, digest exactly `{"sha256": …}` |
| `resolvedDependencies` `tool` | at least one build tool, `uri` free-form (a purl is recommended), optional `{"sha256": …}` |
| `runDetails.builder.id` | the builder identity; optional `version` (object of strings) |
| `runDetails.metadata` | optional `invocationId`, `startedOn`, `finishedOn` (RFC 3339) |

Parsing is strict. These rules apply:

- The predicate is at most 1 MiB of valid UTF-8 JSON without duplicate keys.
- Every object has exactly the fields above with exact-case names (no unknown
  fields, no `byproducts`).
- Every value has its exact JSON type, with no null, number-for-string or other
  coercion.
- Strings are non-empty, at most 2048 bytes and free of control characters.
- There are at most 1024 `resolvedDependencies`. Each one has a `name` and a
  `uri` and no other field but `digest`. No entry is repeated.
- Unknown material names are refused.

A violation of one of these rules is `ErrProvenanceContract`.

**Why the content digest is the checkable material.** The consumer can only
check a material against what it holds. `bundle-content` binds the attestation
to the canonical file inventory (sorted path, role, size and sha256 of every
payload file). The verifier recomputes this inventory from the descriptor, after
it checks every file against the unpacked payload.

The canonical file inventory is independent of tar/gzip packaging. The builder
knows it before the archive exists. It is already the `content` identity of the
handle.

The bundle definition is not shipped in the payload. Therefore its digest is
recorded. The consumer checks that its URI names the attested repository,
commit and bundle. The release workflow checks the definition digest against
the source commit.

### Project form

The contract has two forms: the official form above and the project form.
The payload selects the form, not the predicate. A project build is a
payload with the build record `content/build.json` in its inventory with
the role `provenance` (refer to [Build record](#build-record)). The verifier
applies the project form to a project build and the official form to each
other payload. Thus the released attestations of the official bundles
verify without a change. A release before 0.7.0 refuses a format v2 bundle
by its artifact type.

`konstapel bundle build` writes the project form (refer to
[Provenance of a format v2 bundle](#provenance-of-a-format-v2-bundle)).
Example for the project `acme-labels` of the walkthrough:

```json
{
  "buildDefinition": {
    "buildType": "https://github.com/backend-bunny/Konstapel/blob/main/docs/policy-bundles.md#bundle-provenance-v1",
    "externalParameters": {
      "bundle": {
        "name": "acme-labels",
        "version": "0.1.0"
      },
      "source": {
        "repository": "https://git.example.com/acme/policies",
        "commit": "<40-hex commit>"
      },
      "definition": {
        "format": "konstapel.policy.bundle.project/v1",
        "path": "acme-labels/bundle.yaml"
      }
    },
    "internalParameters": {
      "builder": {
        "revision": "0.7.0"
      }
    },
    "resolvedDependencies": [
      {
        "name": "source",
        "uri": "git+https://git.example.com/acme/policies",
        "digest": {
          "gitCommit": "<40-hex commit>"
        }
      },
      {
        "name": "bundle-definition",
        "uri": "git+https://git.example.com/acme/policies@<40-hex commit>#acme-labels/bundle.yaml",
        "digest": {
          "sha256": "<source.definition of the build record>"
        }
      },
      {
        "name": "bundle-content",
        "uri": "bundle-content:acme-labels@0.1.0",
        "digest": {
          "sha256": "<content digest>"
        }
      },
      {
        "name": "test",
        "uri": "bundle-file:content/test-result.json",
        "digest": {
          "sha256": "<sha256 of the file>"
        }
      },
      {
        "name": "test",
        "uri": "bundle-file:content/tests/require-labels/fail.yaml",
        "digest": {
          "sha256": "<sha256 of the file>"
        }
      },
      {
        "name": "tool",
        "uri": "pkg:generic/konstapel@0.7.0"
      },
      {
        "name": "tool",
        "uri": "pkg:github/kyverno/kyverno@1.19.2"
      },
      {
        "name": "tool",
        "uri": "pkg:generic/oscal-cli@3.2.0?library=7.2.0"
      }
    ]
  },
  "runDetails": {
    "builder": {
      "id": "https://github.com/backend-bunny/Konstapel/blob/main/docs/policy-bundles.md#build-a-bundle"
    }
  }
}
```

The example shows one fixture file. A real predicate lists each fixture
file that the test run read. The project form has these rules in addition
to the rules of the official form:

| Field | Rule of the project form |
| --- | --- |
| `externalParameters.definition` | Required, with exactly `format` and `path`. `format` is `konstapel.policy.bundle.project/v1`. The verifier refuses another format by its name. An official payload refuses this field. |
| `externalParameters.definition.path` | The path of `bundle.yaml` in the source repository: `<source.path>/bundle.yaml` of the build record, or `bundle.yaml` for a project at the top. A clean relative path of letters, digits, `.`, `_`, `-` and `/`. No `..`, no `.` element and no absolute path. The character rule is in addition to the checks of paths, symbolic links and submodules of the build (refer to [Source of a build](#source-of-a-build)). |
| `resolvedDependencies` `bundle-definition` | `git+<repository>@<commit>#<definition path>`. The digest is `source.definition` of the build record. |
| `resolvedDependencies` `test` | Exactly the fixture result `content/test-result.json` and each file below `content/tests/` that the fixture result names as an input, with the SHA-256 of the payload file. |
| `resolvedDependencies` `tool` | Exactly `pkg:generic/konstapel@<tools.konstapel>`, `pkg:github/kyverno/kyverno@<tools.kyverno>` and `pkg:generic/<resolver name>@<resolver version>?library=<resolver library>` of the build record, without a digest. |
| `internalParameters` | The builder record. `konstapel bundle build` writes `tools.konstapel` of the build record as `revision`. |
| `runDetails.builder.id` | Equal to `publisher.provenance.builder` of the rule, as in the official form. `konstapel bundle build` writes `https://github.com/backend-bunny/Konstapel/blob/main/docs/policy-bundles.md#build-a-bundle`. This ID identifies the build program, not a publisher or a signer. |

The builder ID does not give trust. The key or the identity of the rule
gives the trust.

The receipt of an accepted project bundle does not contain the definition
path. The attestation records the path, and the recheck material keeps the
attestation. The project form names no closure document as a material
(refer to
[Transitive binding of the OSCAL closure](#transitive-binding-of-the-oscal-closure)).

### What is checked

These checks are in addition to everything in
[Signature verification](#signature-verification):

- **Same publisher for both proofs.** `VerifyProofs` verifies the signature and
  the attestation under one rule and one snapshot of its key or root. Therefore
  these things cannot be combined:
  - A signature by key A and provenance by key B.
  - An identity X signature and an identity Y attestation.
  - Public-key proofs and a keyless rule.

  `CheckProvenance` checks this again. It requires both proofs to report the
  same signer, trusted root and subject, and to be a signature and a provenance
  attestation (`ErrMixedSigner`). If either proof is missing, the error is
  `registry.ErrMissingProofs`.
- **Subject.** Both statements name exactly the pinned manifest digest
  (`ErrSubject`). The signature verifier already enforces this.
- **Builder.** `runDetails.builder.id` equals `publisher.provenance.builder`
  exactly (`ErrProvenanceBuilder`).
- **Build record.** For a GitHub Actions workflow builder, the workflow record
  is required. Its repository, path and ref must be the builder's. For any other
  builder, the builder record is required and a workflow record is refused
  (`ErrProvenanceBuilder`). If both records are present, or neither, the error is
  `ErrProvenanceContract`.

  The workflow commit and builder revision are recorded. They are not checked
  against anything. That is, the workflow claims of the certificate itself are
  not compared with them.
- **Source.** The attested repository equals
  `publisher.provenance.sourceRepository` exactly. The `source.repository` of the
  descriptor must also equal `publisher.provenance.sourceRepository`. No
  normalization is applied. Therefore a trailing `.git` or `/`, another case or a
  `git+` prefix in the rule are different repositories.

  The `source` material is `git+` plus the attested repository. It records the
  same commit as `externalParameters.source.commit`. That commit equals the
  `source.revision` of the descriptor (`ErrProvenanceSource`). The workflow
  commit is never consulted. For this reason, provenance whose only matching
  commit is the workflow revision fails.
- **Release identity.** The name in the descriptor equals the name of the source
  (the bundle name of the profile). The attested name and version equal the name
  and version of the descriptor (`ErrProvenanceRelease`).
- **Materials.** The `bundle-content` digest equals the content digest of the
  payload. The `bundle-content` URI names this bundle and version. The
  `bundle-definition` URI names this repository, commit and bundle. Every `test`
  material is a payload file with role `test` and the same sha256
  (`ErrProvenanceMaterial`).
- **Project materials.** For a project build, the verifier also examines the
  build record and the fixture result against the payload. A build does the
  same examination (refer to
  [Verification of a built layout](#verification-of-a-built-layout)). The
  definition path and digest, the `test` materials and the `tool` materials
  must be exactly those of the project form. Thus the verifier refuses a
  test or a tool that did not run and a failed fixture result. It also
  refuses a `bundle.yaml` digest, path or commit of another build
  (`ErrProvenanceMaterial`).
- **Profile closure.** For a project build, the verifier also examines each
  document of the profile closure of each baseline. This includes the
  profile, each local import and each locked copy. Each document in the
  payload must have the size and the SHA-256 of the resolution record
  (`ErrProvenanceMaterial`). Thus the attested commit applies to each local
  import, not only to `bundle.yaml`.

The result, `VerifiedProvenance`, carries these items:

- The builder and the build type.
- The source repository and revision.
- The bundle name and version.
- The content digest.
- The definition, test and tool materials.
- The workflow or builder revision.
- The invocation ID.

`VerifiedProvenance` holds public identifiers and digests only.

**Limit: generic GitHub provenance is refused.** Generic GitHub provenance is
provenance that the attestation actions of GitHub write. It is also provenance
that a `cosign attest` of the generic Actions workflow build type
(`https://actions.github.io/buildtypes/workflow/v1`) writes. The real CI proofs
of the application image in `internal/bundle/verify/testdata/ghcr` are an
example.

Generic GitHub provenance records the workflow and its trigger commit. It does
not record the bundle, its source commit or its content. It fails with
`ErrProvenanceContract`.

The bundle release workflow gives official bundles conforming provenance. The
first release (`konstapel-privileged-containers` 0.1.0) shows this.

### Receipts and recheck

`Accept` builds the receipt from the verification results only:

| Receipt field | Value |
| --- | --- |
| `subject` | descriptor name and version, pinned manifest digest |
| `retrievedFrom` | the retrieval's repository (a location only) |
| `sourceRule` | `RuleRevision(source)` (below) |
| `trustRevision` | keyless: sha256 of the trusted root bytes used; public key: the key fingerprint |
| `trustRoot` | keyless: where the root came from (`embedded:sigstore-public-good` or `ConfigMap/<name>[<key>]`); public key: `Secret/<name>[<key>]` or `ConfigMap/…` |
| `signer` | the verified signer |
| `proofs.signature`, `proofs.attestation` | referrer manifest, Sigstore bundle and signed statement digests |
| `provenance` | predicate type, build type, repository, revision, builder, content digest, and either `workflow` or `builderRevision` |
| `verifiedAt` | the verifier's injectable clock |

**Rule revision.** `RuleRevision` is `sha256:` plus the SHA-256 of a JSON
encoding. The JSON encoding has these values, in this order:

- `domain` (`konstapel.bundle.source-rule/v1`).
- The source `name`.
- The publisher's `type`, `issuer`, `identity`, `trustRoot` and `publicKey`
  references (`<Kind>/<name>[<key>]` with the default data key filled in, empty
  when absent).
- `keyFingerprint` (with its `sha256:` prefix, empty for keyless).
- `sourceRepository` and `builder`.

The encoding excludes the repository, `credentialSecret` and `ca`. A mirror
changes only the retrieval location. `credentialSecret` and `ca` are for
transport only. Therefore a mirror or a credential rotation does not change the
rule revision.

**Recheck material.** `RecheckBundle` (version 1) holds the receipt and the
subject manifest. For the signature and the attestation, it also holds the
referrer manifest and the Sigstore bundle, exactly as retrieved. The Sigstore
bundle contains the signed statement. `RecheckBundle` holds no credentials and
no payload. The bundle layer is cached separately by digest
([content cache](#safe-materialization-and-the-content-cache)).

These bounds apply:

- At most 64 KiB for each retained manifest.
- At most 4 MiB for each Sigstore bundle.
- At most 16 MiB for the whole serialized material (the metadata budget of the
  registry adapter).

`Encode` is deterministic. `DecodeRecheckBundle` rejects these inputs:

- Oversized input.
- Invalid UTF-8.
- Duplicate, unknown or case-variant keys.
- Trailing data.
- Any version but 1.
- Anything that is not byte-for-byte the canonical encoding.

`Check` runs on decode and before every recheck. It requires these things:

- Every retained byte hashes to the digest that the receipt names (subject
  manifest, referrer manifests, bundles, statements).
- Each referrer names the subject and exactly its retained bundle.
- The receipt is valid.

A failure of one of these checks is `ErrRecheckBundle`.

**Recheck under current trust.** `Verifier.Recheck(ctx, source, material,
layer)` takes the source rule as configured **now** and the cached layer. The
receipt is never authority. The subject digest comes from the retained manifest
bytes. The layer must be the one that the retained manifest names. `Accept`
verifies the signature, attestation, signer, trust and provenance again from
scratch, with the current rule and the objects that the rule references now.
Only then is the fresh receipt compared with the stored one:

| Outcome | Meaning |
| --- | --- |
| `valid` | verifies under current trust with exactly the stored claims (time and location aside) |
| `changed` | verifies, but `Differences` names receipt fields that differ (an edited receipt, a moved key reference, a changed root); use `Current` |
| `invalid` | does not satisfy current trust (`Reason`): another key, identity, builder or source repository required, root replaced or its authority no longer valid at the signing time, source removed (`RecheckSource`) |
| error | the current trust input is unreadable or inconsistent (`ErrTrustConfig`), the material is malformed or fails its digests (`ErrRecheckBundle`), or the layer is not the subject's (`ErrContent`) |

The clock of the verifier has two uses only. It stamps the new receipt, and it
bounds signing times in the future. The validity of a certificate is judged at
the authenticated signing times in the retained evidence. Therefore a recheck
that runs long after a short-lived certificate expired still verifies while the
root still trusts it.

### Not done yet

- Keyless interoperability with the Cosign CLI under isolated test roots (3.5).
  See [Signing, trust roots and rotation](#signing-trust-roots-and-rotation).
- Controller wiring (group 5). Retained `RecheckBundle`s, acceptance records and
  their invalidation, and cache leases now exist in the
  [content cache and resolver](#safe-materialization-and-the-content-cache).
  Nothing watches configuration or calls them yet.

### What has and has not been verified

These items are verified by unit tests without network access. Verification
makes no request. The fetch of the credential test goes to an in-process
loopback registry through an explicit transport:

- Real `cosign attest --key` output of the pinned Cosign v3.1.3 for the real
  official bundle (`testdata/provenance/README.md`). Conforming
  organization-key provenance with the builder record is accepted. These cases
  are rejected:
  - A wrong builder, source repository, source commit, version and name.
  - The builder revision attested as the source.
  - A GitHub workflow record instead of the builder record.
  - A rule that names a GitHub workflow builder.
  - Forged content and test digests.
  - Missing materials.
  - Provenance for another digest.
  - Missing proofs.
  - Mixed keys.
- Contract strictness with runtime-signed predicates. These cases are covered:
  - Both build records, neither build record, and malformed build records.
  - Workflow records of another repository, path or ref, or without a ref.
  - The real GitHub CI provenance, which is refused with
    `ErrProvenanceContract`.
  - Keyless mixed identities.
- The official release's real keyless provenance (workflow record) is accepted
  under `bundles/official-sources.yaml`, offline and against `ghcr.io` (see
  [Signature verification](#signature-verification)).
- Receipts and rechecks. The tests cover these items:
  - Receipt fields.
  - Rule revision stability.
  - Recheck encoding and integrity.
  - Forged receipts.
  - Evidence that does not verify behind a consistent receipt.
  - Changed rules, removed sources and unreadable trust inputs.
  - Keyless root swaps.
  - An authority that expired before the signing time, and rechecks after leaf
    expiry.
  - The absence of planted registry credentials from the receipt and recheck
    material after an authenticated fetch.

Also verified is the generator output of the release tool
(`publish.BuildProvenance` through `bundlerelease provenance`), in these cases:

- The pinned Cosign CLI signs the output with a test key. The release packages
  an older source commit (e30d507) from a newer workflow revision (834c259). The
  output is accepted with both commits recorded apart
  (`testdata/release/README.md`).
- The output for a confused source and workflow commit, another builder, other
  tests and tampered records is refused.

The builder-record output of the generator for an organization builder is signed
at run time. It is accepted only under a rule that names that builder. The
generator refuses to write one of these records:

- A workflow record for such a builder.
- A builder record for a GitHub workflow builder.
- A workflow that is not the builder's.

In the registry-compatibility suite, the pinned Cosign CLI in key mode signs
both forms through the publication path of `bundlerelease`. verify-release
accepts each form only under its own rule.

Keyless provenance that the Cosign CLI made against isolated test roots is not
verified. Use from a running controller is also not verified.

## Signing, trust roots and rotation

This section is a runbook for the two publisher rules, for maintaining the
embedded official trust root, and for rotating a publisher. The verifier that
the runbook relies on is described in
[Signature verification](#signature-verification) and
[Provenance verification](#provenance-verification). The controller does not yet
perform anything that this section describes. The bundle release workflow signs
official releases (see [Release a bundle](#release-a-bundle)). The commands
below are what an organization runs by hand.

### The two signing methods

| | Public key (organizations, offline) | Keyless (official releases) |
| --- | --- | --- |
| Rule fields | `publisher.type: public-key`, `publicKey` reference, `keyFingerprint` | `publisher.type: keyless`, exact `issuer` and `identity`, optional `trustRoot` reference |
| Trust anchor | the referenced public key, checked against the configured fingerprint | the trusted root (the embedded Sigstore public-good root unless the rule references its own) |
| Needs | a key pair you keep private; no Sigstore service | an OIDC identity (GitHub Actions for official releases) and the Sigstore services |
| Evidence the verifier requires | the signature | a transparency-log entry and an authenticated signing time, plus a certificate transparency timestamp when the root lists CT logs; the leaf certificate only has to be valid at that signing time |
| Provenance | required; signed by the same key; builder record unless the builder is a GitHub Actions workflow | required; signed by the same identity; workflow record of the builder's workflow for GitHub publishers |

Both proofs are the signature and the SLSA provenance attestation. They are made
over the **manifest digest** (never a tag). They are stored as Sigstore bundle
v0.3 referrers. The provenance predicate must follow
[Bundle provenance v1](#bundle-provenance-v1).

**Public key.** The test fixtures were made with these commands
(`internal/bundle/verify/testdata/cosign/generate.sh`, Cosign v3.1.3). The flags
that point at a plain-HTTP test registry are not shown:

```sh
cosign generate-key-pair            # keep cosign.key private; cosign.pub is public
ref=<registry>/<repository>@sha256:<manifest digest>
cosign sign   --key cosign.key --tlog-upload=false --use-signing-config=false "$ref"
cosign attest --key cosign.key --tlog-upload=false --use-signing-config=false \
  --type slsaprovenance1 --predicate predicate.json "$ref"
# The fingerprint for the rule: SHA-256 of the key's DER SubjectPublicKeyInfo.
sed '/-----/d' cosign.pub | base64 -d | sha256sum
kubectl -n <controller namespace> create secret generic acme-bundle-signing-key --from-file=cosign.pub
```

Only ECDSA P-256 keys (Cosign's default) are accepted. `--tlog-upload=false`
keeps the key mode independent of any public service. In this mode, the verifier
neither requires nor claims transparency evidence. See
[the private registry guide](#private-registry-setup) for the Secret, the rule
and the Role that lets the controller read the key.

**Generating the predicate.** `bundlerelease provenance` writes the
conforming predicate for a frozen package (`scripts/bundles/package.sh`, then
`bundlerelease freeze`). It takes the builder from the publisher rule. It
records the build record that the builder requires, separately from the source
commit. For an organization builder that is not a GitHub Actions workflow, pass
the builder's own revision (any printable string, such as the pipeline
definition's commit). The `-workflow-*` flags are refused:

```sh
devbox run -- go run ./cmd/bundlerelease provenance -package /path/to/bundle \
  -sources /path/to/sources.yaml -out predicate.json \
  -builder-revision <your pipeline revision>
```

For a GitHub Actions workflow builder outside GitHub Actions, pass the run's
workflow instead (`-workflow-repository https://github.com/<owner>/<repo>
-workflow-path .github/workflows/<file>.yml -workflow-ref <ref>
-workflow-commit <40 hex>`). The repository, path and ref must be the builder's.
`-builder-revision` is refused. Inside GitHub Actions, the environment of the run
is recorded.

`bundlerelease publish -signing key -key /abs/cosign.key -registry <prefix>`
does the publication, signature and attestation in one step. This is for a
repository that follows the release layout of this repository. The command
accepts the same build-record flag. The password is in `COSIGN_PASSWORD`. The
registry credential is in `BUNDLE_REGISTRY_USERNAME`/`BUNDLE_REGISTRY_PASSWORD`.
`bundlerelease verify-release -sources
<file> -public-key-file cosign.pub` checks the result as a consumer would.

**Keyless.** The `publish` job of the bundle release workflow signs official
releases. It is the only job with `id-token: write`. The job signs as the
workflow's own OIDC identity
`https://github.com/backend-bunny/Konstapel/.github/workflows/bundle-release.yml@refs/heads/main`
(issuer `https://token.actions.githubusercontent.com`). The file
`bundles/official-sources.yaml` fixes this identity and this builder.

`bundlerelease` runs exactly `cosign sign --yes <repository>@sha256:<digest>` and
`cosign attest --yes --type
slsaprovenance1 --predicate <file> <repository>@sha256:<digest>`. The invocation
uses the default public-good signing configuration of Cosign (Fulcio, Rekor and
its timestamping). The verified CI proofs of the application image were made with
the same invocation.

Before it signs, `bundlerelease` checks that the identity of the run
(`$GITHUB_SERVER_URL/$GITHUB_WORKFLOW_REF`) equals the identity of the rule and
the builder of the rule. Therefore a run that could only produce proofs that the
rule rejects refuses to sign.

### Maintaining the official trust root

The verifier embeds the Sigstore public-good trusted root
(`internal/bundle/verify/publicgood/`). It never fetches or refreshes this root.
A rule that references its own `trustRoot` object replaces the embedded root
entirely. Such a rule never falls back to the embedded root. This is also how a
private Sigstore deployment is supported.

**Custom roots.** The `trustRoot` of a keyless rule references a ConfigMap or
Secret key in the controller namespace. This object holds a Sigstore
`trusted_root.json` (at most 1 MiB, with at least one certificate authority and
one transparency log). The operator owns that object. Refresh the object from the
own TUF repository of the private instance, or from its operator. Never refresh
it from the bundle.

To rotate a private instance's CA, log or timestamp authority without an outage,
do these steps in this order:

1. Publish a root that lists the old and the new authority, each with its
   validity window. Do this before you sign with the new authority.
2. Drop the old entry once nothing pinned depends on it.

After you drop the old entry, receipts made under the old root bytes recheck as
`changed`. Receipts whose authority left the root recheck as `invalid`.

A referenced root that is missing or unreadable fails closed. There is no
fallback to the embedded root. A root, embedded or custom, never authorizes a
publisher by itself. The exact issuer and identity of the rule authorize the
publisher.

The embedded copy only changes through a reviewed pull request:

1. In a scratch directory, fetch the root with the pinned Cosign. Cosign verifies
   the TUF metadata chain from the root that is embedded in Cosign. Use this
   command:
   `HOME=$(mktemp -d) TUF_ROOT=$HOME/.sigstore/root devbox run -- cosign initialize`
   Then take `trusted_root.json` from the TUF cache.
2. Check the file against the signed targets metadata independently of Cosign.
   The hash must equal the `trusted_root.json` entry in the current
   `targets.json`. Reach `targets.json` through the live `timestamp.json` and
   `snapshot.json` of `https://tuf-repo-cdn.sigstore.dev`:

   ```sh
   cdn=https://tuf-repo-cdn.sigstore.dev
   sv=$(curl -s $cdn/timestamp.json | jq -r '.signed.meta["snapshot.json"].version')
   tv=$(curl -s $cdn/$sv.snapshot.json | jq -r '.signed.meta["targets.json"].version')
   curl -s $cdn/$tv.targets.json | jq -r '.signed.targets["trusted_root.json"].hashes.sha256'
   sha256sum trusted_root.json
   ```

3. Replace the file. Update `PublicGoodTrustRootSHA256` in
   `internal/bundle/verify/trust.go` and the table in the README of the
   directory (TUF versions, hash, contents). Run the verifier tests. The
   real-proof test must still verify. A hash that does not match the constant is
   refused at run time with `ErrTrustConfig`.

Refresh the root when Sigstore rotates a certificate authority, log or timestamp
authority. In any case, refresh it before the TUF root that it was taken from
expires (root v16 expires 2027-04-22). The two failure directions differ. A root
that is too old fails closed for new Sigstore instances. Therefore new proofs
stop verifying.

A key withdrawn upstream stays trusted here until the next refresh. Therefore
treat a Sigstore key-compromise announcement as a trigger to refresh at once.
Let operators who need faster control pin their own `trustRoot` object (and
rotate it themselves).

The embedded root is trusted for the public-good instance only. It says nothing
about which identities are allowed. The exact issuer and identity of the rule
always decide which identities are allowed.

### Rotating a publisher

A source has exactly one publisher rule, so there is no overlap window. Changing
the rule changes its revision. This makes earlier receipts fail a recheck. It
also makes every pinned digest unresolved until a proof that satisfies the **new**
rule exists. Rotate in this order:

1. **Re-sign first.** For every digest that profiles still pin, attach a new
   signature and provenance with the new key (or identity). Referrers are
   additive. The old proofs stay in the registry and are simply never selected,
   because the rule decides the signer. The provenance must also be re-issued,
   because both proofs have to come from the same signer.
2. Check each digest against the new rule. The verifier tests show the shape. The
   same manifest verifies under the new key or identity and fails under the old
   one.
3. **Switch the central rule** in the sources ConfigMap (new `keyFingerprint` and
   key Secret, or new `identity` and `provenance.builder`). A builder change that
   crosses between a GitHub Actions workflow and another builder also changes the
   build record that the provenance must carry. Therefore the re-issued
   provenance has to use the form of the new builder.
4. Retire the old key or workflow identity once nothing pins an unsigned digest.

The same order applies to a keyless identity change, such as renaming the release
workflow or moving it to another branch (`identity` and `provenance.builder` both
change). It also applies to a source repository move
(`provenance.sourceRepository`). Pointing the source at a mirror is not a
rotation, because `repository` is only a location. The `repository` does not
change the rule revision.

Revoking a publisher in an emergency is the same edit without step 1. Change or
remove the rule. Then affected resolution becomes unavailable. Policies that are
already applied stay in place. They are reported as stale, and they are never
silently withdrawn (see the targeting design). Removing enforcement is an
explicit administrator action.

### Isolated keyless Sigstore stack

The keyless method is also exercised end to end without the public instance. The
pinned Cosign signs through a disposable, test-owned Sigstore instance. The
unchanged production verifier checks the result under the generated root of that
instance. This proves **protocol compatibility** (what Cosign v3.1.3 sends to and
receives from Fulcio, Rekor and a timestamp authority, and what the Go verifier
accepts from it).

The isolated stack says nothing about the public-good trust root. The official
release fixtures, the `publicinterop` test and the `KONSTAPEL_NETWORK_INTEROP`
mirror cases check **public trust-root compatibility** (see
[Signature verification](#what-has-and-has-not-been-verified-1)).

Hold no other Docker workload. Run it with this command:

```sh
devbox run -- env KONSTAPEL_SIGSTORE_STACK=1 scripts/registry-compat.sh /tmp/registry-compat-$(date +%s)
```

It is part of the [real-registry compatibility](#real-registry-compatibility)
suite. Therefore the same command also runs the registry cases. The results are
in the output directory. `registry-compat.json` has the cases prefixed
`keyless stack:`. `sigstore-stack.json` has the component versions and the
signing and expiry times. `KONSTAPEL_SIGSTORE_STACK=fast` skips only the expiry
cases.

A full run takes about 12 minutes. Almost all of this time is the wait for the
real Fulcio certificates (10 minutes) to expire. A run with `fast` takes under a
minute after the image pulls.

The run needs Docker on Linux amd64, the pinned Devbox Cosign, about 1.1 GB of
images and about 150 MB of memory for the instance. After the pulls, it needs no
network access. It is opt-in and not run in CI (CI only vets the `registrycompat`
build tag), because it needs Docker and the expiry wait.

The instance uses digest-pinned `KONSTAPEL_SIGSTORE_*` images from
`scripts/runtime.env`, all on one labelled Docker network:

| Component | Image | Configuration |
| --- | --- | --- |
| Fulcio | `ghcr.io/sigstore/fulcio` v1.10.0 | ephemeral in-memory CA; trusts exactly the two test issuers (`email` identities); no CT log |
| Rekor v1 | `ghcr.io/sigstore/rekor/rekor-server` v1.6.1 | in-memory signer, retrieve API off |
| Trillian log server and signer | `ghcr.io/sigstore/scaffolding/trillian_log_{server,signer}` v1.7.3 | PostgreSQL storage; schema from the `github.com/google/trillian` module that `go.sum` pins (`task deps:check` requires the image tags to equal it) |
| Database | `postgres` 17.7-alpine | data on tmpfs |
| Timestamp authority | `ghcr.io/sigstore/timestamp-server` v2.2.0 | in-memory signer, NTP monitoring off |
| Test OIDC issuers | `nginx` 1.31.10-alpine | serves only the discovery documents and JWKS of `https://issuer-a.test` and `https://issuer-b.test` over TLS from a throwaway CA |

The test generates the signing keys of the issuers. It signs their ID tokens
itself. Private keys and tokens never enter a container or the output directory.

The test fetches the Fulcio chain, the Rekor key and the timestamp chain from the
running services. It builds `trusted_root.json` and the signing configuration
with the pinned Cosign (`cosign trusted-root create`, `cosign signing-config create`),
without the defaults of the public instance.

Signing uses `internal/bundle/sign` in keyless mode through `publish.Publish` and
`publish.Completer`, exactly as `bundlerelease` does, with the token in
`SIGSTORE_ID_TOKEN`. The Cosign binary of this signing is a test wrapper. The
wrapper adds `--signing-config` and `--trusted-root` for this instance to `sign`
and `attest`. The non-loopback HTTP(S) of Cosign goes to a closed port, so
nothing reaches the public instance.

The verifier reads the generated root through the `trustRoot` of a rule (a
ConfigMap in an in-memory object reader). It also reads the real clock. No
verifier option or check differs from production.

The resulting proofs have the shape of the official release. They have these
parts:

- A DSSE `cosign sign` statement or SLSA attestation.
- A Rekor v1 `dsse` entry with an inclusion proof and a signed entry timestamp.
- One RFC 3161 timestamp.

All cases run through `release.VerifyRelease` or `CheckRelease`. They run under a
`keyless` rule with the generated root, `https://issuer-a.test` and
`bundle-release@konstapel.example.test`. The cases are:

- **Valid:** On the distribution registry (tag schema) and on Zot (referrers
  API, htpasswd writes, anonymous reads), the release verifies with the
  publication record. The receipt names the keyless signer, the digest and
  ConfigMap of the root, the source and builder revisions, and the evidence kinds
  `log-integrated-time`, `rfc3161-timestamp` and `transparency-log`. The same
  proofs are refused under the embedded public-good root.
- **Wrong issuer:** The result is `ErrSigner` for a real certificate for the same
  identity from the other issuer that Fulcio trusts. The result is also
  `ErrSigner` for rules that name the other issuer or a near miss (trailing
  slash, suffix, prefix, case).
- **Wrong identity:** The result is `ErrSigner` for a real certificate for
  another identity at the same issuer. The result is also `ErrSigner` for rules
  that name a prefix, a suffix, a case variant or another identity.
- **Wrong subject:** The valid proofs are attached unchanged as referrers of
  another bundle digest. They are listed for that digest and refused with
  `ErrSubject`.
- **Signing-time and log evidence:** These are the results:
  - The removal of the signed entry timestamp and the RFC 3161 timestamp
    (inclusion proof kept) is `ErrSigningTime`.
  - No log entry, a changed integrated time, a tampered signed entry timestamp, a
    tampered inclusion proof and a root with another Rekor key are
    `ErrTransparency`.
  - A tampered RFC 3161 timestamp without a signed entry timestamp, and a root
    without the timestamp authority, are `ErrSigningTime`.
  - With the signed entry timestamp removed, the RFC 3161 timestamp alone is
    accepted.
- **Expired certificate:** The test waits until every leaf certificate expires.
  Then the release still verifies with the real clock, because its signing times
  are authenticated and inside the validity of the certificate. The receipt from
  before expiry rechecks as `valid`. The expired certificate is refused in these
  cases:
  - There is no signing-time evidence.
  - There is only a fresh RFC 3161 timestamp that was obtained after expiry.
  - That timestamp precedes the original one.

  A post-expiry timestamp that is placed after the original one is ignored as a
  second timestamp from the same authority.

Each group was checked against a scratch edit of the production verifier that
removes the corresponding check, and the edit was then reverted. The results are:

- Without the issuer comparison (and the identity policy of sigstore-go), every
  wrong-issuer case is accepted.
- Without the identity comparison, every wrong-identity case is accepted.
- With the current time of sigstore-go instead of authenticated signing times,
  every missing or invalid signing-time case is accepted.
- With a check that the certificate is still valid now, the expired-certificate
  release is refused.
- Without the subject binding (statement check, digest check of sigstore-go and
  defensive check of the provenance stage), the moved proofs are still refused.
  They are refused only because the attested source commit is not the other
  bundle's. Therefore the case, which requires `ErrSubject`, fails.

The stack does not show these items:

- A CT log and SCTs. Fulcio runs without a CT log, so the generated root lists
  none and the verifier requires none. SCT checks are covered by the public-good
  proofs and the virtual instance.
- Rekor v2 entries. Cosign v3.1.3 chose Rekor v1 for the official release too.
- An intermediate CA.
- GitHub-style workflow identities. The test issuers certify email identities.
  GitHub identities are covered by the public-good proofs.
- A production private Sigstore deployment.

### What has and has not been verified

Coverage of the two methods (task 3.5):

| Path | Isolated, deterministic | Real public instance |
| --- | --- | --- |
| Public key | pinned Cosign v3.1.3 CLI output with generated test keys, offline, against a disposable registry (`testdata/cosign`, `testdata/provenance`, `testdata/release`), and the CLI driven by `bundlerelease` in the registry-compatibility suite; no verification check disabled | not applicable |
| Keyless | pinned Cosign v3.1.3 CLI output through a disposable Sigstore instance (Fulcio, Rekor v1, timestamp authority, test OIDC issuers) under its generated root, through the release signer and the production verifier ([Isolated keyless Sigstore stack](#isolated-keyless-sigstore-stack)); sigstore-go's virtual Sigstore and a test CA with Go-made proofs (`keyless_test.go`); no check disabled | pinned Cosign CLI output from GitHub Actions against the public-good root: the application image proofs and the official bundle release, offline, and the opt-in live test against `ghcr.io` |

These items are also verified:

- The hash of the embedded root against the live signed TUF targets metadata
  (checked independently on 2026-11-11, targets v14).
- Real Cosign output that verifies after its leaf certificates expired, both
  from the public instance and from the isolated stack with the real clock.

These items are not verified:

- The rotation steps end to end (only their building blocks are tested).
- The limits of the isolated stack listed above.
- Anything that runs in the controller.

## Organization publication and mirroring

An organization publishes its own bundles, or mirrors the official ones into a
private registry. It uses the same format and the same verifier as the official
release. Nothing here is a second trust path.

### Publish your own bundle

Build with `bundle.Build` and package like the official bundles. Then run
`bundlerelease publish` against your repository. Use `-registry HOST/PREFIX`.
The credential is in `BUNDLE_REGISTRY_USERNAME` and `BUNDLE_REGISTRY_PASSWORD`.
Use `-signing key` (your Cosign key) or `-signing keyless` (your CI identity).
Use `-sources FILE` to name your publisher rule.

Consumers reference the bundle through a `BundleSource`. The publisher rule of
this `BundleSource` pins your key fingerprint or issuer and identity. It also
pins the provenance source repository and builder. See
[Signing, trust roots and rotation](#signing-trust-roots-and-rotation).

### Mirror a published bundle

```sh
BUNDLE_REGISTRY_USERNAME=... BUNDLE_REGISTRY_PASSWORD=... \
  bundlerelease mirror -from ghcr.io/backend-bunny/bundles/NAME \
    -to registry.example.org/mirror/NAME -digest sha256:HEX
```

The command reads the source anonymously. It writes the destination with the
credential. The copy is by digest. It never rewrites bytes. The subject
manifest, its layer, and the signature and provenance referrers keep their
digests. Therefore the signature and provenance of the original publisher
verify at the mirror.

Point a `BundleSource` at the mirror with the same `publisher` rule and a
different `repository`. The rule revision excludes the repository. Therefore
only the location changes. A mirror is never a source of trust.

Before any write, the command refuses a source that lacks the required
signature or provenance referrers (`ErrMissingProofs`). After the copy, the
command reads the destination back. It fails if the destination does not return
identical content and proofs. Publication-record referrers and tags are not
copied. The consumer verifies by digest. A subject copied by other tools without
its referrers is refused by verification (`ErrMissingProofs`).

The command uses the system trust store for both registries and has no CA
option. The machine that runs the command must trust a destination with a
private CA. Install the CA in the system store.

Alternatively, add the private CA for the one command with Go's `SSL_CERT_DIR`.
This variable is a directory that holds the PEM file. Go still reads the system bundle file. Therefore `ghcr.io`
stays trusted. The evidence below uses this method.

`SSL_CERT_FILE` instead replaces the system bundle and needs the public roots
in the same file. The command sends the credential only to the `-to` registry
host.

Check the mirror with the same command that consumers rely on. Use a copy of the
central source configuration in which only `repository` differs:

```sh
sed 's|repository: ghcr.io/backend-bunny/bundles/NAME|repository: registry.example.org/mirror/NAME|' \
  bundles/official-sources.yaml > mirror-sources.yaml
bundlerelease verify-release -sources mirror-sources.yaml -name NAME -digest sha256:HEX
```

In the cluster, the `BundleSource` of the mirror keeps the official `publisher`
block. It adds `credentialSecret` and `ca`. These fields give location access
only. Neither is part of the rule revision.

### Official release and its private mirror

This evidence comes from a run on 2026-11-12 of
`KONSTAPEL_NETWORK_INTEROP=1 scripts/registry-compat.sh
OUTPUT_DIR`. The run included the `official mirror` cases, together with the
rest of the suite. All 90 cases passed. The run reads the
[first official release](#first-official-release-konstapel-privileged-containers-010)
anonymously from `ghcr.io`. It writes nothing there. It mirrors the release into
the private registries of the suite, over TLS with a throwaway CA and random
htpasswd credentials:

| | |
| --- | --- |
| Subject | `ghcr.io/backend-bunny/bundles/konstapel-privileged-containers@sha256:1a2ca25a4856868170fc0059e0e1c8721c6543d9c28c5f07520ba8cdd91f88f8` |
| Referrers | signature `sha256:0d2484523fc82bec88b3e5c3cf35b0aaa3d4a3b764134a8bb14559fcc776a2c5`, provenance `sha256:5141de7e7f35faf2fe54c8fa0c5f43514a534fc18c2a07053d842aa054961190` (tag schema on `ghcr.io`) |
| Private registries | Zot v2.1.23 (`ghcr.io/project-zot/zot-linux-amd64@sha256:b68f727fe35c1eb45b2ae91519dfb0e33192d69b5104882c3e7809b7146c4a02`; htpasswd writes, anonymous reads, referrers API) and distribution 3.1.2 (`registry@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c`; htpasswd reads and writes, tag schema) |
| Tools | Go 1.27.3, ORAS Go v2.7.0, Cosign v3.1.3, Docker 29.9.2 |

What it shows:

- The official release verifies directly. `release.VerifyRelease` reads it
  anonymously, with referrers through the tag schema. The production verifier
  accepts it under `bundles/official-sources.yaml` with the embedded
  public-good root. The keyless signer and issuer are as configured. The source
  and workflow commit is `863f4853151bb342a46eefa57c31cb2d46e17cff`.
- `mirror.Mirror` copies the subject and exactly those two referrers into both
  private registries. The reads go through `kubeaccess`, with a ConfigMap CA
  that is added to the system roots and a dockerconfigjson Secret for the
  distribution registry. The mirror returns the identical manifest, layer and
  proof digests. The production verifier (`release.CheckRelease`, which
  `verify-release` runs) accepts the mirror under the official rule with only
  the location changed. The rule revision stays
  `sha256:0812f19fc13d0ff42bba7420c2111c81ca9a87dbe11740be79c7e56f5184dcd8`.
  The receipt equals the direct receipt except `retrievedFrom` and the
  verification time. `VerifyRelease` also accepts the anonymous Zot mirror with
  only `repository` changed.
- These cases are refused:
  - The official subject copied without referrers (`ErrMissingProofs`).
    `mirror` refuses to copy this subject onward before any write.
  - A copy that dropped either the signature or the provenance referrer
    (`ErrMissingProofs`).
  - The official proofs re-pointed at a re-serialized official manifest or at
    another bundle. The result is `ErrNoValidProof`, because the signed
    statement is for the official digest.
  - The mirror under a rule that names the workflow of a fork (`ErrSigner`).
- The organization commands follow. They run with the throwaway CA added through
  `SSL_CERT_DIR` and the credential in `BUNDLE_REGISTRY_*`:

  ```sh
  # MIRROR is the private registry host; id and iss as for the official release
  digest=sha256:1a2ca25a4856868170fc0059e0e1c8721c6543d9c28c5f07520ba8cdd91f88f8
  bundlerelease mirror -from ghcr.io/backend-bunny/bundles/konstapel-privileged-containers \
    -to "$MIRROR/org/konstapel-privileged-containers" -digest "$digest"
  bundlerelease verify-release -sources mirror-sources.yaml -name konstapel-privileged-containers -digest "$digest"
  ref="$MIRROR/org/konstapel-privileged-containers@$digest"
  cosign verify "$ref" --certificate-identity "$id" --certificate-oidc-issuer "$iss" > signature.json
  jq -e --arg digest "${ref#*@}" 'type == "array" and any(.[]; .critical.type == "https://sigstore.dev/cosign/sign/v1" and .critical.image."docker-manifest-digest" == $digest)' signature.json > /dev/null
  cosign verify-attestation "$MIRROR/org/konstapel-privileged-containers@$digest" --type slsaprovenance1 --certificate-identity "$id" --certificate-oidc-issuer "$iss"
  ```

  `mirror` reports `proofs=2`. `verify-release` reports status `complete` with
  the official signer, source and workflow commit and rule revision. Both Cosign
  commands pass against the Zot mirror and the authenticated distribution
  mirror. Cosign fetches the public-good trusted root through the TUF repository
  of Sigstore. A `cosign verify` under the `refs/heads/dev` identity fails.

The case fails if the mirror drops a referrer. It also fails if verification at
the mirror is skipped, or if the rule revision covered the repository. A
deliberately broken run checked each of these conditions.

This evidence does not show these cases:

- A mirror in a production registry product other than Zot and distribution.
- Bearer-token registries.
- The controller that consumes the mirror on a cluster. In the
  [walkthrough](integration/bundle-audit-walkthrough.md), the controller
  consumes `ghcr.io`.

### What has and has not been verified

The registry compatibility suite (`scripts/registry-compat.sh`) copies a signed
bundle from a distribution registry to a Zot with htpasswd writes. These results
are verified:

- The digests and proofs are identical.
- Verification passes anonymously under the same rule with only the repository
  changed.
- A source without proofs is not mirrored and leaves nothing at the destination.
- A subject-only copy fails verification.

The official release and its private mirror are covered
[above](#official-release-and-its-private-mirror). Mirroring from registries
that require credentials for reading is not supported by the command.

## Safe materialization and the content cache

Package `internal/bundle/cache` does these things:

- It turns the digest-verified manifest and layer bytes from the
  [registry adapter](#registry-retrieval) into an extracted, verified, immutable
  tree on local disk. Rendering and the assessment producer will read this tree.
- It retains the verification evidence beside the tree.
- It pins entries with leases.

Package `internal/bundle/resolve` composes retrieval, the cache, the
[verifier](#receipts-and-recheck) and in-memory acceptance records into one
resolution of a pinned digest. The controller builds both when bundle sources
are enabled (see [Controller wiring](#controller-wiring)). The chart does not
mount a cache volume yet.

A cache entry is never an authorization. It proves only these facts:

- The stored bytes are the ones that the manifest digest names.
- The bytes passed the archive policy, the inventory check and the content check
  when the cache stored them.

Trust, source rules and compatibility are evaluated separately, as an
[acceptance](#acceptance-is-separate-from-cached-bytes) under the revisions that
are current when the content is used.

### Layout

| Path under the cache root | Contents |
| --- | --- |
| `blobs/sha256/<hex>` | the raw manifest and layer bytes, named by their digests |
| `content/sha256/<manifest hex>/tree/` | the extracted payload, `bundle.json` included |
| `content/sha256/<manifest hex>/record.json` | the integrity record |
| `proofs/sha256/<manifest hex>` | the retained verification evidence (a header with its SHA-256, then the canonical `RecheckBundle`) |
| `staging/<random>/` | in-flight work; never read as content |
| `.lock` | the owner lock |

Entries are addressed by the OCI manifest digest, the same identity targeting
uses. A layer shared by two manifests is stored once. The integrity record holds
these items:

- The manifest and layer digests and sizes.
- The canonical inventory (`content`) digest.
- The digest of `bundle.json`.
- The name, the version, the file count and the unpacked size.

The record contains no time. Therefore identical content always yields an
identical record.

Files are created read-only (`0444`, never executable, setuid, setgid or
sticky). Directories are `0755` beneath a `0700` root. Archive modes, owners,
times and extended attributes are ignored.

### Limits and defaults

The defaults are `cache.DefaultLimits()`. Every value is configurable.
`Limits.Validate` rejects these values:

- Non-positive values.
- Values beyond what a filesystem can hold (a component above 255 bytes, a path
  above 3072 bytes).
- A descriptor limit above the unpacked limit.
- A capacity that cannot hold one maximal entry while the entry stages.

| Limit | Default |
| --- | --- |
| Manifest | 4 MiB |
| Compressed layer, as stored and as read | 64 MiB |
| Unpacked payload (sum of file sizes) | 256 MiB |
| Regular files, `bundle.json` included; implied directories are bounded by the same number | 4096 |
| `bundle.json` | 4 MiB |
| Path / path component / depth | 1024 bytes / 255 bytes / 32 components |
| Retained verification evidence per entry (`MaxProofBytes`, at most `verify.MaxRecheckBytes`) | 16 MiB |
| Cache capacity, including staging, blobs, records and retained evidence | 1 GiB |

Decompressed tar metadata (headers, PAX records, padding) is bounded at 16 KiB
per entry on top of the unpacked limit. Capacity is charged in whole 4 KiB
blocks per file and directory, at least one block each, to approximate disk
allocation. With the defaults, one maximal entry plus its staging and its
retained evidence needs about 372 MiB. `Validate` requires the capacity to hold
at least this amount.

### Archive policy

Extraction streams the layer and stops at the first violation, before reading
or writing the bytes it governs. It rejects the following:

- **Paths.** Absolute paths, `..`, `.`, empty components and trailing
  slashes, meaning anything that is not exactly its `path.Clean` form. Also
  backslashes, NUL, control characters, DEL and any non-ASCII byte. Paths
  outside `content/`, `tests/`, `licenses/`, `LICENSE`, `NOTICE` and
  `bundle.json` are rejected using the shared `bundle.ValidPayloadPath` rule.
  Over-long paths, over-long components and over-deep paths are rejected too.
- **Entry types.** Symlinks, hardlinks, character and block devices, FIFOs,
  directory entries, contiguous files, PAX global headers and any other
  non-regular type. For directory entries, file paths imply the directories and
  the cache creates them. tar cannot carry sockets.
- **Collisions.** Any two paths that would collide on a case-insensitive
  filesystem. This covers exact duplicates and case variants of a file or of
  any directory component. It also covers a path used both as a file and as a
  directory. Unicode is not admitted at all, so normalization collisions
  (NFC/NFD, the Kelvin sign) are impossible by construction rather than
  detected by tables.
- **Malformed streams.** Data that is not gzip, a truncated or corrupt gzip
  stream, and a bad CRC or length. A second gzip member and bytes after the gzip
  stream. Anything other than zero padding after the tar end-of-archive marker.
  Truncated entries, and entry sizes that lie in either direction. A missing
  end-of-archive marker is tolerated, because the inventory check enforces
  completeness.
- **Limits.** Any limit above. The compressed limit is enforced on bytes read.
  The unpacked limit and the file limit are checked against each header
  before its data is read.
- **Inventory.** A missing or invalid `bundle.json`. An inventoried file that
  is missing, resized or has another digest. Any file that `bundle.json`
  does not inventory.
- **Pairing.** A manifest that is not the bundle shape (`bundle.ValidateManifest`)
  or a layer that is not exactly the digest and size the manifest names.

### Storing an entry

`Cache.Put(ctx, manifest, layer)` runs these steps in order:

1. Check the manifest and pair the layer with it.
2. Run a first pass over the in-memory layer. It applies the whole archive
   policy and the inventory check and writes nothing. A rejected archive
   therefore never touches the disk.
3. Reserve the entry's exact charge plus its staging overhead against capacity
   under a mutex. If it does not fit, return `ErrCapacity` having written
   nothing.
4. Create `staging/<random>/` with 128 random bits, never a name derived from
   the archive. Write and fsync both blobs. Extract in a second pass under the
   same policy. Create every file with `O_CREATE|O_EXCL` inside an `os.Root`
   confined to the cache root. Write exactly the declared size of the file. Then
   fsync and close the file. Sync directories deepest first.
5. Verify the staged tree on disk against the inventory derived from the
   layer. This is the on-disk equivalent of `Descriptor.VerifyPayload`, and it
   also rejects links, special files, unexpected directories and writable or
   executable modes. Each file is opened and compared with its `Lstat` result.
6. Run the content check on the staged tree, by default
   `bundle.ValidateContentDir`. This is `bundle.ValidateContent` reading the
   tree in place: it only reads and parses, and it executes and applies
   nothing.
7. Write and sync the record and the staging directories.
8. Promote under a commit lock. If an intact entry for the digest already
   exists, discard the staged copy. Return the existing entry and never replace
   it. Otherwise do these actions in order:
   - Rename the blobs into `blobs/sha256/`. Keep an intact existing blob.
     Atomically replace a corrupt existing blob with the verified copy.
   - Sync that directory.
   - Rename the entry directory into `content/sha256/`. That rename is the
     commit point.
   - Finally sync `content/`.

Every failure removes the staging directory and releases the reservation on
every exit path, including a panic. Existing entries and anything outside the
cache's own staging are left unchanged. Concurrent `Put`s of one digest
coalesce: one stages and the others wait. If the first caller gives up, the
next one tries. Concurrent `Put`s of different digests are admitted only while
their reservations fit. An `ENOSPC`/`EDQUOT` while staging returns `ErrNoSpace`
after the same rollback.

### Reuse, integrity and recovery

`Cache.Get(ctx, digest)` (and `Verify`) re-verifies an entry from its path
digest down on every call, with no trust in the record. It checks these facts:

- The manifest blob hashes to the digest and has the bundle shape.
- The layer blob hashes to the digest that the manifest names and passes the
  archive policy as it is re-read.
- The record is byte-for-byte the record that those bytes produce.
- The tree is exactly the inventory re-derived from the layer.

A mismatch returns `ErrCorrupt`. The entry is first renamed out of `content/`.
Therefore it disappears atomically. The entry is then deleted. A corrupt entry
is never returned.

`Entry.Layer()` and `Entry.Manifest()` re-read the blobs and check their
digests. The layer is the input `Verifier.Recheck` takes.

Verification detects at-rest corruption. It does not defend against another
writer that changes the tree while it is in use. The reason is that the cache
root belongs to the controller alone. Limits apply on reuse too. Therefore, if
you lower the limits, larger stored entries become unusable.

`Open` takes an exclusive `flock` on `.lock`, so a second owner, in-process or
not, gets `ErrInUse`. Because of the lock, Open can treat all of `staging/` as
abandoned and removes it. It also removes entries whose record or blobs are
missing or inconsistent, unreferenced blobs, and unexpected names inside
`blobs/`, `content/` and `staging/`, and reports all of it in `Recovery()`.
Payload trees are re-hashed lazily on reuse, not at Open. Nothing else in the
root, such as a volume's `lost+found`, is touched. An interruption at any
step of `Put` therefore leaves either no entry or a complete one, plus
staging debris that the next Open removes.

### Retained verification evidence

`Cache.PutProofs(ctx, digest, recheckBundle)` stores the `RecheckBundle` of a
stored entry ([receipts and recheck](#receipts-and-recheck)), replacing any
earlier one. It refuses, before writing anything, material that fails
`RecheckBundle.Check`, is for another subject, or exceeds `MaxProofBytes`.

Its charge (whole blocks of the file) is reserved first. If needed, this
reservation evicts other unleased entries, but never the entry itself. The file
is written in staging, fsynced and renamed over the old one under the commit
lock. Therefore either the old or the new material is in place after a crash.

`Cache.Proofs(digest)` re-reads the file on every call. It checks these items:

- The size of the file.
- The SHA-256 recorded when it was written (in memory, and in the file header
  after a restart).
- The strict canonical decoding (`verify.DecodeRecheckBundle`, which also checks
  every retained digest).
- That the file is for exactly this digest.

Material that fails is removed, and `ErrCorrupt` is returned. The entry itself
is kept. `ErrNoProofs` follows until verified material is stored again. The
material is removed with its entry on every removal path. `Open` removes
material whose entry is gone or whose header is malformed (`Recovery().Proofs`).

The retained material is evidence for a recheck under current trust. It is never
a decision. After a restart, the cache serves a well-formed file that carries
other valid material for the subject. Only the header hash remains to compare
with. The recheck then judges this material like any other evidence.

### Capacity

The charge covers stored blobs, entries, retained evidence and in-flight
reservations. `Stats()` reports the charge with these values:

- The capacity, the used bytes and the reserved bytes.
- The number of leases.
- Per entry: its charge (including its evidence, and its layer blob unless
  shared), the evidence charge, its leases and its last use.

Reservation is the single admission point. Entry removal is a single internal
path (detach from the index, then remove the files, then release the charge).

When the cache indexes a new entry or new evidence, it moves the charge from the
reservation to the used bytes under the mutex. Only the staging overhead stays
in the reservation until the cache removes the staging directory. Thus the cache
does not count the same bytes two times. A concurrent reservation sees the true
free capacity.

### Leases and eviction

`Cache.Acquire(digest, holder, owner)` pins a stored entry and returns a
`bundle.Lease` with a random 128-bit ID. `Release(lease)` ends the lease. Holders
are `profile` (a desired profile references it), `applied` (the last applied
contribution uses it) and `assessment` (an active assessment snapshot needs
it). Several owners can lease one entry, each with its own lease.

Only the exact lease returned can be released. An unknown, already released or
changed lease (another owner, holder, digest or time under a known ID) is
`ErrLease` and releases nothing. `PutLeased` stores content and leases it
atomically. Therefore the content cannot be evicted between these two actions.
Leases live in memory only. After a restart there are none, and owners
re-acquire them from their own state.

When a reservation does not fit, the cache evicts unleased entries in
least-recently-used order. `Get` and `Acquire` count as use. Ties go to the
smaller digest. The cache first computes the shortest such prefix whose removal
frees enough. It counts a shared layer blob only when every entry that uses it
is a victim.

Only if the shortest prefix suffices does the cache detach the victims from the
index and remove them. It does this under the commit lock, so no lease can be
taken on a chosen victim. If the prefix does not suffice, the reservation fails
with `ErrCapacity`, having evicted and written nothing.

Leased entries are never evicted. When leases pin too much of the capacity, new
content fails. The cache does not displace content that is still needed.

Eviction never touches staging. `OnRemove` reports each removed digest (the
resolver drops its acceptances). A `Get` of an entry that was evicted while it
was being read is `ErrNotFound`, never a corrupt read. An entry's files stay
valid only while a lease is held.

A leased entry is removed only when it is found corrupt. Its holders then get
`ErrCorrupt` from `Get`, never the bytes. This lasts until they release it or
the verified bytes are stored again under the same digest. The leases then pin
the new copy.

### Acceptance is separate from cached bytes

An acceptance (`resolve.Acceptance`) is a derived, in-memory decision that a
cached digest may be used. It is keyed by every revision it depends on:

| Key component | Source | Unchanged by |
| --- | --- | --- |
| `Name`, `Digest` | the request | |
| `Rule` | `verify.RuleRevision` of the source as configured now | a mirror (repository), credential Secret or CA change |
| `Trust` | `Revisions.Trust`: the revision of the root or key object the rule references | credential or CA rotation |
| `Compat` | `Revisions.Compatibility`: the controller and provider contract | |

The current revisions are read on every lookup, so a decision under changed
revisions is never found. `Acceptances.InvalidateSource`, `InvalidateDigest`,
`Invalidate(predicate)` and `InvalidateAll` also drop decisions explicitly.
Nothing is persisted: after a restart no acceptance exists until one is
recomputed from retained evidence or a fresh verification.

**Concurrent changes.** A resolution captures invalidation generations (global,
per source and per digest) before it reads the revisions. It records its
acceptance only if those generations and the revisions are unchanged. It checks
both again immediately before adoption. If a generation or a revision differs at
either check, the resolution fails with `ErrStale`. It records and adopts
nothing, and it releases its lease.

Whoever changes configuration must first make `Revisions` return the new value
and then invalidate. Therefore a resolution either sees the new revisions or is
refused. `Resolver.Confirm(handle)` repeats the check of the generations and the
revisions for a caller about to apply an earlier result.

### Resolution and registry outages

`Resolver.Resolve(ctx, {Name, Digest, Holder, Owner})` takes the source
configured now for `Name`, leases the cached entry if there is one (and checks
its integrity). Then it uses the first of these paths that applies:

1. If there is an acceptance under the current revisions, the resolver serves
   the cached content. It makes no registry request and does no verification.
2. Otherwise, if there is cached content with retained evidence, the resolver runs
   `Verifier.Recheck` under the current rule and trust material, offline. Then
   it runs the compatibility check. The receipt in the evidence is never used.
   The handle carries the recomputed receipt. Changed claims replace the stored
   evidence.
3. Otherwise, the resolver retrieves the content by digest through the registry
   adapter. It runs full verification (`Verifier.Accept`) and the compatibility
   check. Then it runs `PutLeased` and `PutProofs`.

It returns a `bundle.ResolvedContent` with a new lease that the caller
releases (`Resolver.Release`), or an error wrapping `ErrUnresolved` with no
lease held. There are no retries. The caller re-runs resolution.

| Situation, registry unavailable | Result |
| --- | --- |
| intact content, complete evidence that satisfies current trust | resolved offline (path 1 or 2) |
| content lost (not cached, or found corrupt) | `ErrContentUnavailable` |
| content cached, evidence missing or corrupt | `ErrProofUnavailable` |
| evidence no longer satisfies the rule (another key, builder or source repository required) | `ErrUntrusted` |
| referenced key or root unreadable or replaced by other material | `ErrUntrusted` (no retrieval is tried) |
| source removed | `ErrConfig` |
| content incompatible with the controller or provider | `ErrIncompatible` |
| configuration changed during resolution | `ErrStale` |
| capacity pinned by leases | `ErrCapacity` |

With the registry reachable, missing or insufficient evidence is replaced by
fresh evidence when that satisfies current trust.

### Restart and persistent storage

The same rules apply to the default `emptyDir` and to an operator-provided
persistent directory. After a restart, these things are true:

- `Open` recovers as described above.
- Entries and evidence are re-verified on use. Anything corrupt is removed and
  never served.
- No acceptance or lease exists. Acceptances are recomputed from retained
  evidence under the configuration that is current at that time. Leases are
  re-acquired by their owners.

Reopening with a lower capacity keeps every entry. The next admission evicts
unleased entries as needed, or fails with `ErrCapacity` if leases pin too much.

### Cache lifetime and outage behavior

This section describes what an operator can rely on. The cache is a performance
and availability aid for bundle content. It is never a source of trust and never
durable storage.

**What survives what.** The default cache directory is a bounded `emptyDir`. The
chart does not mount it yet (see below). An `emptyDir` lives as long as its
Pod, so:

| Event | Cached content and retained evidence | Acceptances and leases |
| --- | --- | --- |
| Container restart inside the same Pod | survive, and are re-verified on use | lost: recomputed from the retained evidence under the current configuration, re-acquired by their owners |
| Pod replacement, node loss, eviction, rollout | lost with the `emptyDir`: the next start has an empty cache | lost, as above |
| Operator-provided persistent volume | survive all of the above, with the same integrity rules (anything corrupt is removed and never served) | lost, as above |
| Lowering the capacity on reopen | every entry is kept; the next admission evicts unleased entries or fails with `ErrCapacity` | lost, as above |

Nothing in the default configuration promises that cached bytes survive a Pod
replacement. Nothing here should be read as durable storage. A persistent
volume is an operator choice that only changes how often content has to be
fetched again. It never changes what is trusted.

**What a cache hit means.** Cached bytes are never authorization. Serving them
needs an acceptance under the current source rule, trust material (root or
key) and compatibility revision. The acceptance is recomputed offline from the
retained evidence when none is held (`Verifier.Recheck`). The stored receipt is
data to compare against, not authority.

Rotating registry credentials or pointing the source at a mirror changes none of
the three revisions of an acceptance (rule, trust and compatibility). Therefore
it invalidates no acceptance. A changed rule, key, root or provider contract
invalidates acceptances. Then the next resolution either re-verifies or fails.

**What operators see, and what to do.** Every failure is `ErrUnresolved`, and no
lease is held. The controller (group 5) turns these failures into status
conditions. Applied policies are never removed because resolution failed.

| Result | Meaning | Action |
| --- | --- | --- |
| `ErrContentUnavailable` | not cached (a fresh or wiped cache, or an entry found corrupt) and not retrievable now | restore access to the registry; the content is fetched again and verified |
| `ErrProofUnavailable` | content cached but the retained verification evidence is missing or corrupt, and the registry cannot supply it | restore registry access; fresh evidence replaces it |
| `ErrUntrusted` | the evidence no longer satisfies the current rule, key or root (rotated, replaced, or unreadable) | publish proofs that satisfy the current rule, or correct the configuration |
| `ErrIncompatible` | the content does not match the controller or provider contract | use a compatible bundle version or upgrade |
| `ErrConfig` | no source is configured for the bundle name | configure it, or restore the removed entry |
| `ErrStale` | the configuration changed while resolving | none: resolve again |
| `ErrCapacity` | leased (pinned) content leaves no room | raise the capacity or use a persistent volume; leases are released when owners advance |

**Registry outages.** With the registry down, a bundle resolves only if its
content and complete evidence are still cached and still satisfy the current
trust configuration. A wiped cache, missing evidence, or changed trust stays
unresolved. There is no stale success, and no verification is skipped.

**Applied policies.** Resolution decides whether content may be newly used. It
does not decide whether already applied policies keep running. When content
becomes unresolved, policies already applied stay in place. They are reported as
stale or unresolved with the applied and desired revisions kept apart. That
reporting is the controller's (group 5) and is not implemented yet.

Content that failed to resolve is never newly installed or reapplied. While
content is unresolved, an exception cannot newly authorize anything. After a
process or cache loss, the controller reconstructs applied ownership through the
targeting contract. Cached status alone never authorizes content.

**Sizing.** The defaults exist to bound hostile content. They are 1 GiB total,
64 MiB compressed and 256 MiB unpacked per entry, and 16 MiB of retained
evidence per entry. The official bundle is well under 1 MiB compressed. Size the volume
for the bundles that you configure plus the worst-case reservation of one entry
(about 372 MiB at the defaults). This worst-case reservation is the minimum that
the configuration validation accepts.

**How the cases are tested.** `TestOutage` in `internal/bundle/resolve` runs
each scenario above with and without a process restart. It runs against a
registry that is down and records whether it was called. The scenarios are:

- Reuse after restart (offline recheck, no registry request).
- A lost cache (the whole directory removed, as on Pod replacement), which gives
  `ErrContentUnavailable`.
- Missing and corrupt evidence, which give `ErrProofUnavailable`.
- Corrupt content.
- Rotated-out or replaced keys and a changed builder, which give `ErrUntrusted`.
- A removed source.
- An incompatible provider.
- Recovery when the registry returns.

The cache package tests cover corruption and capacity after restart. The
stale-applied-policy reporting is verified with the controller wiring, so task
4.5 is not ticked.

### Not done yet

- The cache volume itself. The default bounded `emptyDir` (which does not
  survive Pod replacement) and the optional operator-provided persistent volume
  are described above. Neither is mounted by the chart yet.
- The reporting of stale applied policies by the controller. Task 4.5 stays
  unticked until it is verified with the controller wiring.
- Controller wiring (group 5). It covers these items:
  - Configuration and Secret/ConfigMap watches that feed `Revisions` and the
    invalidation calls.
  - Installation of the compatibility check and the content source ([using
    resolved bundles as a content source](#using-resolved-bundles-as-a-content-source)).
  - Re-acquisition of leases from applied ownership after a restart.
  - Status conditions and retries.
  - The cache volume of the chart.

### What has and has not been verified

Unit tests verify the cache on a real temporary directory with `-race`. A
failure-injecting filesystem wrapper simulates `ENOSPC`, a process crash at
every mutating step of a `Put`, and a panic. The tests cover:

- Every rejection class above. Each class is checked to leave a snapshot of the
  cache root, a sibling directory and a symlink unchanged and to perform no
  write.
- The official bundle round trip, which is equal to `bundle.Unpack`.
- Inventory mismatches.
- Promotion atomicity as a polling observer sees it, and commit ordering.
- The destination-exists race, coalescing, and exact admission under concurrent
  capacity pressure.
- Corruption of every stored component, with and without a restart, and
  recovery.
- Retained evidence:
  - The round trip, replacement and restart.
  - Refusal without writing.
  - Corruption of every part of the file, with and without a restart.
  - Reservation before writing (refused with zero writes and zero evictions,
    and it never evicts its own entry).
  - Removal with its entry.
  - `ENOSPC` while writing the evidence.
  - Concurrent replacement.
  - A crash at every mutating step of `PutProofs`.
- Leases and eviction:
  - Leases (several owners, double, foreign and changed releases).
  - Exact LRU victim order and tie-break.
  - Refusal with zero evictions and writes when leases pin the capacity.
  - All-or-nothing eviction after reopening with a lower capacity.
  - Eviction racing a `Get` at a deterministic point (`ErrNotFound` for an
    unleased entry, untouched when leased).
  - A leased entry found corrupt.
  - A concurrent put/evict/lease stress test, with the accounting recounted from
    disk afterwards.

The resolver is tested with the real Cosign organization-key fixtures of the
official bundle ([provenance verification](#provenance-verification)), a fake
registry and real temporary directories. The tests cover these items:

- The three resolution paths.
- Every acceptance key component. Each change misses. A mirror or credential or
  CA change hits.
- Every outage row above, with and without a restart.
- An edited receipt (replaced by the recomputed one) and a consistent receipt
  over the evidence of another key (no acceptance).
- Invalidation and revision changes that are injected exactly between
  verification and recording and between recording and adoption. The tests
  inject them on both the retrieval path and the recheck path. The result is
  `ErrStale`, nothing recorded and no lease left.
- A concurrent resolve/invalidate stress test.

These items are not verified:

- Behavior on a real full disk or quota (only injected).
- A real power loss. The fsync ordering is checked from the operation log, not
  by cutting power.
- Filesystems other than the test host's.
- Keyless trust-root swaps through the resolver (the verifier's own tests cover
  them).
- Anything in the controller.

## Using resolved bundles as a content source

`internal/bundle/content.OCIContent` implements `targeting.ContentSource`. This
is the seam that the profile, binding and exception-admission code already
consume through `LocalContent`. It owns no transport, trust or caching. The
responsibilities are split as follows:

- `resolve.Resolver` decides whether the pinned digest may be used now.
- The content cache supplies the integrity-checked bytes.
- Targeting keeps rendering, names and revisions.

The controller serves `OCIContent` through a router that keeps the vendored
bundle on `LocalContent` (see [Controller wiring](#controller-wiring)).

### Mapping

`Content(ctx, {Name, Digest})` resolves exactly that name and OCI manifest
digest. A handle or cache entry for any other name or digest is
`DigestMismatch`. Content is never substituted.

| `targeting.Content` field | Value |
| --- | --- |
| `Bundle.Name` | the reference's name (the configured source name, equal to the descriptor's `name`) |
| `Bundle.Digest` | the OCI manifest digest, the only bundle identity `EnforcementRevision` uses; a mirror or credential change cannot alter it |
| `Bundle.Policies[]` | one entry per descriptor `policies[]` entry, by its logical `name` (what profiles reference), with the scope `targeting.PolicyScopeOf` assigns; `Parameters` stays `false` |
| `Policies[name].Manifest` | the policy file named by `policies[].path`, read from the verified cache tree and parsed by `targeting.ParsePolicyManifest`, the same parser `LocalContent` uses |
| `Policies[name].SourceDigest` | `sha256:` and the descriptor's recorded sha256 of that file (the bytes are re-hashed against it on every read) |
| `Policies[name].ParametersValidated`, `ParameterSchema` | `true`, and the bytes of the policy's `parameterSchema` file (`nil` when it declares none) |

For the official bundle, the result equals the `LocalContent` result for the
vendored copy of the same policy file. The name, the parsed manifest, the source
digest and the scope are the same. Only `Bundle.Name` and `Bundle.Digest`
differ. Therefore profile and binding governance is unchanged. This governance
covers rendered names derived from the revision, owner labels and references,
exception settings, mode, namespace selector and untouched rules. The revision
moves only with the manifest digest.

### What is data and what is a policy

Only files that a descriptor `policies[]` entry names, and whose inventory role
is `policy`, are read as policies. Everything else is data and is never
returned, rendered or applied. This includes these items:

- Upstream Kyverno and Chainsaw test fixtures (the official bundle carries Pods,
  RBAC and a PolicyException under `.chainsaw-test/` and `.kyverno-test*/`).
- `tests/`.
- OSCAL documents, schemas and licenses.
- A `policy`-role file that no `policies[]` entry names.

A profile that names a file of one of these kinds gets `UnknownPolicy`.

Scope is reported per policy. Therefore one unsupported policy does not reject
the other policies of the bundle. These are the scope values:

- `Namespaced` for a `policies.kyverno.io/v1` ValidatingPolicy whose every
  matched resource is a known namespaced workload resource.
- `Cluster` for a ValidatingPolicy that matches cluster-scoped or unknown
  resources.
- `Unsupported` (`targeting.ScopeUnsupported`) for another API or kind.

The targeting resolver and the profile reconciler report both non-namespaced
scopes as `UnsupportedScope`. The renderer refuses policies with either of these
scopes.

### Compatibility

`content.Compatibility{Controller, Providers}` implements the resolver's
`Compatible` check (`Check`) and its compatibility revision (`Revision`).
All rules must hold. Each failure is one reason in the verdict. The rules are:

- `compatibility.provider` is in the installed provider allowlist, by default
  exactly `konstapel-kyverno/v1`. A bundle names a provider contract, never an
  executable, and cannot add one.
- `compatibility.konstapel`, a minimum release, is at most the running
  controller's version under SemVer 2.0.0 precedence, ignoring build metadata.
  A pre-release precedes its release. Therefore controller `0.2.0-rc.1` accepts
  minimums up to `0.2.0-rc.1` (and every `0.1.x`) but not `0.2.0`. A
  controller version that is not SemVer is a configuration error. A bundle
  whose minimum exceeds the controller's version is `ContentUnavailable` with
  class `Incompatible` and delivers nothing. The bundles of the repository
  declare the minimums in [Minimum controller release](#minimum-controller-release).
- every declared OSCAL version is supported: `1.1.3` (authored component
  definitions) and `1.2.3` (the NIST documents).
- `scope.os` is exactly `linux`: Konstapel supports only namespaced Linux
  workloads, so a bundle that also or only claims another OS is incompatible.
  An empty, repeated or unrecognized scope is already an invalid descriptor (see
  [Descriptor](#descriptor-bundlejson)).

`Revision` hashes a rules version, the controller version, the sorted and
deduplicated allowlist and the supported OSCAL versions and OS. It changes when
the allowlist or controller version changes, and it does not change otherwise.
A changed `Revision` drops acceptances recorded under the old contract.

### Parameters

The renderer renders parameters only under the generic parameter contract
([Parameter contract v1](#parameter-contract-v1)). Konstapel does not support
typed parameters. A source that sets the annotation
`compliance.erenius.io/parameter-types` or `compliance.erenius.io/parameters`
makes the content unavailable. Refer to
[Effective parameters](integration/targeting-api.md#effective-parameters)
and to
[Image-registry allowlist](integration/targeting-api.md#image-registry-allowlist).

For every other policy, `BundlePolicy.Parameters` stays `false` for OCI content
exactly as for `LocalContent`. The targeting resolver keeps rejecting any
non-empty parameters with `InvalidConfiguration`. It does not drop them.

`content.ValidateParameters(src, policy, raw)` checks parameters against the
declared contract with `bundle.ValidatePolicyParameters`. This function has the
semantics of `bundle.ValidateParameters`. A policy without a schema accepts no
parameters. Otherwise the parameters must be a JSON object that is valid against
the schema. Duplicate keys are rejected. The schema decides whether unknown
properties are allowed.

`content.ValidateParameters` returns `nil` for a source with
`ParametersValidated == false` (`LocalContent`). The parameters of such a source
stay governed by the resolver's gate alone. The code uses the explicit flag and
not a `nil` schema. The flag keeps "declares no parameters" distinct from
"declares no contract". The controller uses `content.ValidateParameters` to give
the rejection a precise reason.

### Errors

Every resolution outcome and every unusable content is a
`*targeting.ContentError` that `errors.Is(err, targeting.ErrContentUnavailable)`,
so existing callers report `ContentUnavailable` unchanged, and that carries a
class for detailed status:

| Class | From |
| --- | --- |
| `Config` | `resolve.ErrConfig`: no source configured, or its trust revision unreadable |
| `ContentUnavailable` | `resolve.ErrContentUnavailable`, or bytes no longer matching their verified digest |
| `ProofUnavailable` | `resolve.ErrProofUnavailable` |
| `Untrusted` | `resolve.ErrUntrusted` |
| `Incompatible` | `resolve.ErrIncompatible`, with the verdict's reasons |
| `Stale` | `resolve.ErrStale`: retry |
| `Capacity` | `resolve.ErrCapacity` |
| `Unresolved` | any other `resolve.ErrUnresolved`, such as a malformed digest |
| `DigestMismatch` | a handle or entry that is not exactly the pinned name and digest |
| `Malformed` | a policy path that is not an inventoried `policy` file, or a policy that is not YAML |

`Detail` is bounded (512 bytes) and credential-free by construction. It holds
the reference, the class sentinel's fixed text and the fixed texts of known
registry, verification and cache sentinels found in the cause. It never holds a
raw cause message. `Unwrap` returns only the class sentinel (for example
`resolve.ErrUntrusted`).

A cancelled or expired caller context is returned as such and is not
`ErrContentUnavailable`. A registry's own timeout is an outage
(`ContentUnavailable`). Errors that are not resolution outcomes, such as a
closed cache, are returned unclassified, so the reconcile fails and retries.

### Leases and pins

`Content` takes a short-lived `profile` lease (owner `content-read/<n>`) and
reads and parses the files. It releases the lease before it returns, on every
path including errors, cancellation and a panic. The result is a deep copy that
references no cache file, so callers hold nothing.

Content that must stay available across reconciles is pinned with
`Pin(ctx, ref, holder, owner)` for `bundle.HolderProfile` (a desired profile),
`HolderApplied` (the last applied contribution) or `HolderAssessment` (an active
assessment). A pin is resolved exactly as `Content` is and fails the same way.
`Pin.Handle` is the resolved handle with its receipt. `Pin.Release` is
idempotent.

Pins live in memory only. After a restart none exists, and each owner
re-establishes its pins from its own state. A pin keeps bytes. It never
authorizes later use. Every `Content` call re-decides that use.

Each `Content` call re-verifies the cache entry twice (once in the resolver,
once to read the files). This costs a full layer scan. The controller's router
memoizes results guarded by `Resolver.Confirm` (see
[Memo](#memo-and-the-adoption-guard)).

### What is wired next

These parts are done:

- `internal/bundle/sources.Watcher` implements `Revisions` from the central
  ConfigMap and the referenced objects.
- The profile and binding reconcilers map `ContentError` classes to detailed
  conditions and requeues, and they accept `content.ValidateParameters`.
- The controller builds the whole stack behind a flag (see
  [Controller wiring](#controller-wiring)).
- The runtime chart enables the stack with live acceptance (see
  [Helm installation and live acceptance](#helm-installation-and-live-acceptance)).

### What has and has not been verified

Unit tests in `internal/bundle/content` (`-race`, repeated, also with `-cpu 1`)
use these things:

- The real Cosign organization-key fixtures of the official bundle.
- The real resolver and cache on temporary directories.
- A fake registry that can be taken down.

The tests cover these items:

- The equality with `LocalContent`.
- The targeting resolver and renderer path:
  - The governance is unchanged.
  - The revision comes from the manifest digest.
  - A mirror and credential change leaves the revision unchanged.
  - Another manifest digest advances the revision.
- Per-policy scopes.
- Unknown policies.
- Fixtures and unnamed `policy`-role files never served.
- Every compatibility rule and the revision.
- Incompatibility through the resolver and its recovery.
- Parameters.
- Offline reuse after a restart.
- A wiped cache with the registry down, and its recovery.
- A rotated-out key and its restoration.
- A removed source.
- Every error class (planted credentials never appear).
- Context cancellation before and during resolution.
- Zero leases after success, failure, cancellation, a panic and concurrent
  calls.
- Pins for each holder.

Crafted bundles (unsupported scopes, fixtures, parameter schemas, a second
digest) cannot carry real signatures. Therefore they are stored in a real cache
and served by a stand-in resolver that takes real leases. Ten safeguards were
removed one at a time to check that a test fails for each. Nothing here runs in
a cluster or in the controller yet.

### Linking into the controller image

Linking this package into `cmd/konstapel` adds 44 Go modules to the shipped
image (sigstore-go, rekor, go-tuf, certificate-transparency-go, go-openapi,
oras-go, go-containerregistry, OpenTelemetry and others). It also adds about
7.3 MiB (+8.9%) to the unstripped linux/amd64 controller binary. The binary
grows from 85,478,075 to 93,120,541 bytes with the resolver, verifier, registry
client, cache and adapter reachable. A throwaway command that was not committed measured these values.

`scripts/image/go-notices.py` would then fail. `go-licenses save` aborts with an
unknown license for `github.com/in-toto/in-toto-golang` v0.11.0,
`github.com/in-toto/attestation` v1.2.0 and
`github.com/cyberphone/json-canonicalization`
v0.0.0-20241213102144-19d51d7fe467. Each module ships a root `LICENSE`. That
file is the Apache-2.0 standard notice ("Licensed under the Apache License,
Version 2.0 ...", 559 to 600 bytes), and it is not the license text. The
classifier does not identify the notice. It is a classification problem, not a
missing license.

Every other added module is identified (Apache-2.0, MIT, BSD-2-Clause or
BSD-3-Clause).

This is now implemented in `scripts/image/go-notices.py` (see
[Container images](images.md#published-evidence) for how to review a version
bump). The implementation has these parts:

- An override table keyed by exact module path and version gives the SPDX
  identifier (`Apache-2.0`), the sha256 of the module's own `LICENSE` and the
  reason.
- Exactly those modules are passed to `go-licenses` with `--ignore`.
- Their `LICENSE` is copied from the module archive after the `h1:` hash of the
  archive is recomputed and compared with `go.sum`.
- The copied `LICENSE` must match the recorded sha256.
- The full Apache-2.0 text (`scripts/image/licenses/Apache-2.0.txt`, itself
  pinned) is shipped beside the `LICENSE` as `LICENSE-Apache-2.0.txt`.
- The bundled-sources entry records the override (`licenseOverride`).

A version bump or a changed file fails the build until the entry is reviewed. A
module that only shares an override's path prefix fails too (`--ignore` matches
prefixes). The script itself fails on any other module whose license
`go-licenses report` lists as unknown or not at all. In that case,
`go-licenses report` exits 0.

The reviewed `LICENSE` hashes (each `h1:` matched `go.sum`):

| Module | Version | `LICENSE` sha256 |
| --- | --- | --- |
| `github.com/in-toto/in-toto-golang` | v0.11.0 | `b5c26c8a2ad6dd7cac6646e470a32ee42d23c36124caac4e66c989b6545b2a44` |
| `github.com/in-toto/attestation` | v1.2.0 | `b3a6ac899861c2c28a1abd5c7ea8733fefaed6938d730e099c42671386032aeb` |
| `github.com/cyberphone/json-canonicalization` | v0.0.0-20241213102144-19d51d7fe467 | `6821faaddedf2d78c95bb6d98b127e9e616097afd2f6bcc34389f000d13ab12d` |

With the controller wiring linked, the unstripped linux/amd64 `konstapel` binary
grew from 85,312,889 to 93,263,248 bytes (+7.6 MiB, +9.3%). The module
dependencies grew from 114 to 158. The local `task image:build` image archive
grew from 69,913,088 to 73,686,528 bytes (+3.6 MiB compressed, +5.4%).

The local image build and `task image:test` pass. The notices list the three
modules as `Apache-2.0` with both files. The Syft SBOM concludes `Apache-2.0`
for the in-toto modules. It adds a `LicenseRef` for json-canonicalization from
its own scan. It declares `NOASSERTION` for all three modules, as for other
modules that it finds no declared license for.

## Controller wiring

`konstapel controller` builds the bundle machinery only when
`--bundle-sources-configmap` is set. **It is off by default**. Without the
flag, the controller creates no cache directory. No informer, watcher, trigger
or pinner runs. The controller reads no Secret or ConfigMap and uses no extra
RBAC. `LocalContent` serves the vendored bundle exactly as before.

### Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `--bundle-sources-configmap` | empty (off) | Name of the [central sources ConfigMap](#central-source-configuration) in the controller namespace (`POD_NAMESPACE`). Setting it enables OCI bundle content. |
| `--bundle-cache-dir` | none; required when enabled | Absolute, writable directory for the [content cache](#safe-materialization-and-the-content-cache), owned by this process only. |
| `--bundle-cache-capacity` | `1Gi` (the cache default) | Cache capacity as a Kubernetes quantity; it must hold at least one maximal entry. |
| `--bundle-refresh-interval` | `30s` | How often referenced Secrets and ConfigMaps are re-read; at most `5m`. |

The namespace comes from `POD_NAMESPACE`, as for the other namespaced
features. Startup fails with a clear error in these cases:

- The feature is enabled without a namespace.
- The feature is enabled without a cache directory.
- The feature is enabled with a relative directory.
- The feature is enabled with an invalid name, capacity or interval.
- You give any of the other bundle flags without `--bundle-sources-configmap`.

Startup also fails when the cache cannot be opened. This happens when the
directory is not writable. It also happens when another process holds its
`.lock`.

The build sets the version of the controller at build time from `VERSION`
(`-ldflags -X main.version`, `scripts/build.sh`). The controller uses it for
the [compatibility check](#compatibility). A development build without it
reports `dev`, which is not SemVer. Startup still succeeds and logs the
problem. Every OCI bundle is then a `Config` content error. The vendored bundle
is unaffected.

### Router

One `stack.Router` instance is `Options.Content` for every consumer. The
consumers are the profile, binding and assessment reconcilers and the exception
admission webhooks.

- `LocalContent` always serves the vendored bundle name (`konstapel-vendored`),
  with or without the feature. Its digest is the sha256 of
  `content/SHA256SUMS`. That name is reserved for the image's own content. The
  controller never consults a source of that name in the ConfigMap. Therefore a
  profile that names the vendored bundle keeps working unchanged. Its digest is
  never confused with an OCI manifest digest. Since task 6.1, such a profile
  must also set `spec.baseline: nist-800-53-rev5-moderate`.
- `OCIContent` resolves every other name (the OCI manifest digest) when the
  feature is enabled. When the feature is not enabled, the result is a
  `*targeting.ContentError` of class `Config` ("no source is configured: OCI
  bundle sources are not enabled in this controller"). This error still
  `Is(ErrContentUnavailable)`. Profiles report `ContentUnavailable` as before,
  now with the class in the message. The controller does not retry the profiles
  on a timer.

### Construction

When the feature is enabled, the controller builds these parts in this order:

1. A `kubeaccess.ClientReader` over the **uncached** API reader of the manager,
   restricted to the controller namespace. The controller reads objects by name
   with `get`.
2. A `kubeaccess.Provider`, with the refresh interval as its object cache
   bound.
3. The registry client from `kubeaccess.NewClient`, with the provider as
   transport and credential source.
4. `verify.New` over the same reader.
5. `resolve.NewAcceptances`.
6. `content.Compatibility{Controller: <version>}` with the default provider
   allowlist.
7. The `sources.Watcher`. It reads the ConfigMap from a dedicated cache
   (`sources.ConfigMapCacheOptions`: that namespace, field selector
   `metadata.name=<name>`) with `ConfigMapHandler` on its informer.
8. The cache (`cache.Open`), with `OnRemove` that drops the acceptances of the
   removed digest.
9. The resolver (`Revisions` = the Watcher, `Compatible` = the compatibility
   check) and `OCIContent`.

The controller opens the cache last. Therefore a configuration error creates
nothing on disk. Both reconcilers get `ValidateParameters`. It is a no-op for
`LocalContent`. Therefore the controller sets it whether or not the feature is
on.

### Runnables and leader election

| Runnable | Runs on | Why |
| --- | --- | --- |
| ConfigMap cache | every replica | the Watcher needs it everywhere (a cache built with per-object options does not declare this itself, so it is wrapped) |
| Watcher | every replica, after the ConfigMap cache synced | admission webhooks resolve content on every replica; until the first sync the configuration is "not loaded yet" and only OCI content is unavailable |
| Trigger | the leader | it feeds the profile controller (`EnqueueRequestForObject`) and the binding controller (the profile-to-bindings map) through `source.Channel`, besides their existing watches |
| Pinner | every replica | each replica has its own cache and serves webhooks, so it pins what it may serve |

If the ConfigMap cannot be listed (the RBAC is missing), the Watcher never
starts. OCI content stays a `Config` error. Nothing else waits for the Watcher.

### Pins

The Pinner keeps cache leases for what cluster state needs. The purpose is that
the cache does not evict content while it is desired, applied or assessed. Each
pass computes the set from cluster objects and applies set semantics per holder
and owner. It acquires missing pins (`OCIContent.Pin`, which resolves under the
current acceptance) and releases stale ones.

| Holder | Owner | From |
| --- | --- | --- |
| `profile` | `profile/<name>` | every ComplianceProfile's `spec.bundle` |
| `applied` | `binding/<binding>` | the `bundle` and `bundle-digest` annotations of the engine policies Konstapel manages (read uncached by label). Binding status records only the last resolved profile digest, not what is applied, so the applied policies are the authority. An engine API that is not served means nothing is applied. |
| `assessment` | `run/<name>` | for every AssessmentRun that may still snapshot (no phase yet, `Pending`, `Collecting`, `Exporting`), its binding's profile `spec.bundle`. A started run does not need this pin for export: it uses its [frozen copy](#assessment-runs-freeze-their-bundle). |

The vendored bundle is never pinned (it is not in the cache). A holder whose
state cannot be read in a pass keeps its pins. A pin that fails (registry down,
no source) is retried on the next pass.

Passes run at startup and every minute. They also run on every profile, binding
and AssessmentRun event. Such an event only kicks a coalescing channel. The
passes run in the own goroutine of the Pinner. Reconciles never wait for the
Pinner.

Leases live in memory. Therefore a restarted process re-pins from cluster state
on its first pass. With retained evidence, this works with the registry down.
Stopping releases every pin. A pin keeps bytes only. `Content` still decides
every use.

### Assessment runs freeze their bundle

An assessment run's content is the set of bundles that its contributions were
*applied* from, keyed by manifest digest. The applied bundle of a contribution
is the `bundle` and `bundle-digest` annotation of its engine policy. Every
engine policy of the binding that is delivered and verifies is assessed. This
includes a previous revision that still enforces while an update rolls out (see
the
[assessment contract](integration/assessment-contract.md#capture-revisions-correlation-and-engine-limits)).

The profile's selection, the *desired* bundle, is recorded separately. It is the
run's content only when nothing was applied (the plan then names every mapping
of it). The controller never substitutes desired or vendored content for
applied content.

When the run starts, the run reconciler freezes each OCI bundle of the set
with `Router.Freeze`:

- The run reconciler reports the vendored bundle as vendored and does not copy
  it. A run whose applied and desired content is only the vendored bundle
  stages nothing. It exports from the runtime's content root exactly as before
  (vendored packages are unchanged). A vendored member of any other run is
  packaged from the runtime's content root when its digest is the digest of
  this image. Otherwise it is `ContentUnavailable` (at start) or `ContentLost`
  (at export).
- Any other name is resolved exactly as `Content` resolves it (current source
  rule, trust and compatibility) under an `assessment` lease (owner
  `assessment-freeze/<n>`). Then `OCIContent.Freeze` copies the digest-checked
  manifest and layer out of the cache with `bundle.WriteFrozen`. The freeze
  holds the lease from resolution until the copy is written. Therefore the
  cache cannot evict the entry during the freeze. The freeze releases the lease
  before `Freeze` returns. The Pinner also pins applied bundles while they are
  applied (the `applied` holder of the [pins](#pins)).

Each copy is staged at `frozen-bundles/<hex digest>/` in the run's staging
area. A copy holds these items:

- `bundle/manifest.json`
- `bundle/layer.tar.gz`
- `bundle/bundle.json`
- `bundle/identity.json` (`bundle.FrozenIdentity`: name, version, the four
  digests, source, compatibility verdict and the verification receipt that the
  content was resolved under)
- The payload of the layer.

`bundle.ReadFrozen` re-derives the layer, descriptor and every `content/` file
from the manifest digest. It rejects any difference. It also rejects any
missing file and any extra file. The staged `content.json` (version 2) records
the desired bundle and every member with its failure, if any. A record of
another version is `ContentLost`.

Export and every replay of an interrupted export read only those copies, after
`ReadFrozen`. Each bundle yields its own OSCAL result. The result is derived
from the own component definitions of the bundle (its declared OSCAL entry
points), policies, catalog and profile. It covers the observations of the
contributions applied from the bundle. The plan joins the plans of the bundles.
Therefore overlapping old and new revisions of a policy in one run are
attributed to their own bundle identities and never collapsed.

The OSCAL schemas of the bundles must be byte-identical to the schemas of the
controller. The schemas of the controller validate every input and output. The
package carries these items:

- The `content/` and `bundle/` proofs of each bundle, under
  `bundles/<hex digest>/`. There is one copy of content for each applied
  bundle. The content of the official bundle is a few hundred kilobytes.
- The schemas of the controller, at `content/schemas/`.
- Results that name each bundle (`bundle-name`, `bundle-version`,
  `bundle-digest`, `bundle-content-digest` and `mapping-sha256` on each result,
  and links to each `identity.json`).

The descriptor records `revisions.content` with `applied`, `desired` and the
explicit `differences` (see the
[assessment contract](integration/assessment-contract.md#package-export)).
`collector.VerifyPackage` and `s3store.ValidatePackage` verify every packaged
bundle. Cache eviction, registry loss or trust revocation after the run started
do not affect its package. The live change still affects evidence that is
collected afterwards. The configuration change is recorded. The observation is
not attributed across the change.

The controller cannot freeze some applied content at start (no source
configured, untrusted, incompatible, missing from cache and registry). This
content is retried once more when the collection window closes. The retry is
always for the members recorded at start. If any applied bundle is still unavailable, the package is a
`Diagnostic` with reason `ContentUnavailable` and the classified detail of each
failed bundle. This is true even when the desired bundle is available.

A frozen copy that is lost or changed before export is `ContentLost`. It is
never re-resolved. A capture that names a bundle that the run did not freeze is
`ContentMismatch`. A bundle that the controller cannot export (different OSCAL
schemas, no component definition, a check without a mapping) is
`ContentIncompatible` or `ExportFailed`. None of these outcomes contains OSCAL.

These tests verify the behavior: `internal/bundle/stack/assessment_export_test.go`
and `internal/bundle/stack/applied_content_test.go`. They run the real binding,
assessment and run reconcilers over the complete stack. They use the signed
revisions A, B (same key, tightened rules) and C (rotated key). The tests cover
these cases:

- An update A→B while A remains applied packages and exports A and records B as
  desired with both differences. This holds after cache eviction with registry
  loss and after trust revocation, with and without a replayed export.
- Unavailable A is a `ContentUnavailable` diagnostic. A is unavailable in these
  cases:
  - A is evicted with the registry down at start and closure.
  - A alone is lost from the registry while B resolves.
  - A is untrusted while C is desired and trusted.
- A restored before closure is exported.
- Overlapping A and B policies are both frozen and packaged, with one result
  per bundle, and they replay after cache and registry loss.
- A removed or edited copy of either is `ContentLost`.
- Vendored runs are unchanged.
- A vendored policy that is still applied while the profile moved to an OCI
  bundle exports the vendored content.

The crafted bundle whose catalog and mapping differ from the vendored content
covers eviction, revocation, every unfrozen-content class and lost or edited
copies. `internal/bundle/content` `TestFreezeLeasesEntryUntilCopied` checks the
freeze lease. Each of these defects fails these tests:

- The code freezes the desired bundle instead of the applied bundle.
- The code collapses overlapping revisions.
- The code substitutes the desired bundle.
- The code drops a failed member.
- The code releases the freeze lease before it copies.

These items are not covered:

- The package does not include the retained signature and attestation bytes.
  The receipt records their digests.
- A policy of a desired bundle that is delivered but never becomes
  engine-ready is assessed as an applied contribution (missing evidence). The
  assessment treats it beside the revision that still enforces.
- The generated context SSP imports only the profile of the first bundle.

### Memo and the adoption guard

**Adoption guard (TOCTOU).** The binding reconciler reads content for
rendering. It later applies the result. Between the read and the apply, trust
can be revoked, the source can be removed or the entry can be evicted.

The router implements `Confirm(ref)` with `Resolver.Confirm`. This check runs in
memory. It checks that an acceptance for exactly that name and digest exists
under the revisions that are current now (nil for the vendored bundle).

The binding reconciler adds `Confirm` to `Delivery.Current`. This is the
snapshot check that `Delivery.Sync` runs before its first write, before each
create and again before any delete. Therefore a withdrawn acceptance stops the Sync as a stale
snapshot.

In this case, nothing new is written and nothing is deleted. Applied policies
stay. The binding resolves again after a second. What remains is the time between
that check and the API write. The snapshot check itself has the same window.

**Memo.** The admission webhook and every reconcile call `Content`. A call
costs two full layer scans (about a second for the official bundle). The router
memoizes successful OCI results per name and digest (at most 16 entries,
deep-copied on store and on every hit). It serves an entry only if `Confirm`
passes at that moment. Otherwise it drops the entry and `Content` runs.

Every invalidation removes or re-keys the acceptance. These events are
invalidations:

- A change of the source, the rule, trust or compatibility.
- The configuration becomes unavailable.
- An entry is removed by eviction or found corrupt, through `OnRemove`.

Therefore the memo cannot serve content past an invalidation. The verified
bytes fully determine the content for a digest.

One difference remains by design. A memo hit does not re-hash the files on disk. Therefore the router
notices on-disk corruption on the next miss and not on that call. The memo only
ever serves the copy that was read from verified bytes. Failed and cancelled
calls are never memoized or served.

### Profile digest upgrades and rollbacks

To upgrade or roll back a bundle, change the digest in `spec.bundle` of the
profile. Each change is a new profile generation. The targeting revision
contract then applies:

- Another digest gives a new enforcement revision and a new engine policy name.
  The policy of the earlier revision continues to enforce until the engine
  reports the new policy as ready. Then the controller deletes the earlier
  policy.
- A rollback to an earlier digest also gives a new revision. The controller
  does not use the earlier revision or its policy name again. The rendered
  rules are the same as the rules of the earlier digest.
- A mirror, a new or rotated registry credential, or a new publisher signature
  on the same digest does not change the revision. The applied policies do not
  change.
- When the new digest does not verify, the applied policies stay. The profile
  reports `ContentUnavailable`.

Exception admission records the contribution revisions of each acceptance. After
a digest upgrade or rollback, no earlier acceptance contains the current
revision. Therefore each new revision needs a new acceptance. A mirror or a
credential change keeps the revision, and the acceptance stays current.

Konstapel does not create native exception grants yet (see
[Helm charts](charts.md#exception-admission-webhooks)). Therefore no acceptance
authorizes an engine policy today. The grant path will need its own test of
this rule.

The tests in `internal/bundle/stack/upgrade_test.go` show this behavior. They
use the real verifier, resolver, cache and router, and the real profile and
binding reconcilers. The tests sign three bundles with keys that exist only in
memory. The tests do not use a cluster.

### What has and has not been verified

Unit tests in `internal/bundle/stack`, `internal/controller` and
`cmd/konstapel` run with `-race`. They are repeated, also with `-cpu 1`. They
use no sleeps for ordering. They cover these areas:

- The flags and their combinations.
- The validation of options.
- Construction failures (nothing on disk for a disabled or invalid
  configuration, a held lock, an unwritable directory).
- A development version.
- The router (vendored content and errors identical to `LocalContent`, OCI
  routing, the disabled `Config` error, the memo and its bound, deep copies,
  cancellation).
- The `OnRemove` wiring.
- The wiring added to the manager:
  - Runnables.
  - Leader semantics.
  - The dedicated ConfigMap cache options.
  - The Trigger that feeds both channels.
  - The Watcher that waits for its cache.
  - Parameter validators.
- The adoption guard of the binding.
- The Pinner (set semantics, unknown holders, retries, restart, events, release
  on stop).
- Pins against a real cache under capacity pressure.
- The cluster-state pin set.

End-to-end tests run the real stack under the real profile and binding
reconcilers. The stack has the Watcher over a fake API server, the real
verifier and cache, and the Cosign-signed fixture bundle behind a fake registry.
The tests cover these cases:

- An OCI profile resolves and renders.
- Trust revocation keeps the applied policy and reports `ContentUnavailable`.
- Recovery creates no duplicate.
- A revocation between the render and the write is refused.
- Pins survive a restart with the registry down.

[Live acceptance](#helm-installation-and-live-acceptance) covers the cluster,
the chart, the real registry client from the controller, and the field-selected
watch against a real API server.

## Central configuration and watches

[`internal/bundle/sources`](../internal/bundle/sources) is the run-time holder of
the [central source configuration](#central-source-configuration). Its
`Watcher` implements the resolver's `Revisions` and keeps them current. The
profile and binding reconcilers report the outcome. The controller builds the `Watcher` from
injected readers when bundle sources are enabled (see
[Controller wiring](#controller-wiring)).

### Atomic revisions

Each `Sync` reads the sources ConfigMap and parses it with
`bundle.ParseConfigMapData` as one revision. `State.Revision` increases by one
whenever what is served changes: availability, the parsed document, or the
reason it is unavailable. An identical re-read (an informer resync) changes
nothing.

The configuration is **unavailable as a whole** in these cases:

- Before the first `Sync`.
- The ConfigMap is missing or deleted.
- `sources.yaml` is missing.
- Any other `data` key or any `binaryData` is present.
- The document is invalid in any way (an unsupported `version`, an invalid
  entry, inline key material).

While the configuration is unavailable, `Source` fails with
`sources.ErrUnavailable` for every name. `Trust` fails too. The previous
revision is **never** served in its place.

`State.Reason` explains it. It is bounded to 512 bytes. The ConfigMap holds no
secrets. A document with key material or credentials is rejected with a fixed
message.

`State.LastGoodRevision` names the last good revision, for diagnostics only.
Fixing the ConfigMap makes the next `Sync` serve the new revision.

A failure to *read* the ConfigMap other than its absence (the informer cache is
not synced, the context is cancelled) is not a configuration change. That
`Sync` fails and changes nothing. The next trigger retries that `Sync`. The
informer reports a deletion as a deletion.

### Trust revision

`Trust(src)` is `<publisher type>:` followed by
`verify.Verifier.TrustRevision`. The last `Sync` computes it from the objects
that the publisher rule references. It reads and parses them exactly as
verification reads them:

- Keyless: the `sha256:` of the bytes of the trusted root. Without a
  `trustRoot` reference, it is the pinned digest of the embedded public-good
  root.
- Public key: the fingerprint of the key (`sha256:` of its DER
  SubjectPublicKeyInfo). This is the same value that a receipt records as
  `TrustRevision`. A re-encoding of the same key (whitespace, line breaks) keeps
  the token. Any other key changes it.

Credentials, CAs and the repository never contribute. `Trust` fails
(`sources.ErrTrustUnavailable`) in these cases:

- An object or key is missing.
- An object is unreadable (including a transient read error).
- The material is malformed or oversized.
- The key type is unsupported.
- The fingerprint of a key is not the fingerprint of the rule.

In these cases, resolution of that source is unavailable (`Config`). The system
serves no earlier token. `Trust` also fails for a source that is not the one
configured now under its name (its `verify.RuleRevision` differs).
`Compatibility` is the injected `content.Compatibility.Revision`.

### What changes invalidate

`Sync` builds the complete new state. It publishes the new state (`Source`,
`Trust` and `Compatibility` answer from it at once). Only then does it
invalidate. This is the protocol of the resolver. A verification that read the
old revisions is refused (`ErrStale`) at record or adoption time. A
verification that starts after publication reads the new revisions.

| Change | Acceptances | Transport (`Provider.Invalidate`) | Profiles requeued |
| --- | --- | --- | --- |
| Configuration becomes unavailable, or available again | all (`InvalidateAll`) | every previously referenced object | every bundle name in the old and the new revision |
| Source added or removed | that source (`InvalidateSource`) | its objects | that name |
| Publisher rule changed (issuer, identity, key or root reference, fingerprint, provenance) | that source | changed references | that name |
| Referenced key or root content changed, removed or unreadable (trust revision changed or unavailable) | that source | that object | every name referencing it |
| Same key re-encoded | none | that object | names referencing it |
| `repository` only (a mirror) | none | none | that name |
| Credential or CA reference changed | none | old and new objects | that name |
| Credential Secret rotated or deleted, CA changed or deleted | none | that object | every name referencing it |
| Anything else (unrelated objects, an unchanged re-read) | none | none | none |

A rotated credential resets the registry tokens through the provider and
keeps every acceptance. Verified content is still reused offline. A deleted
credential makes the next retrieval fail with `ErrCredentials`. However,
content whose acceptance or retained evidence still satisfies current trust is
served without the registry. A CA change rebuilds the transport of that source.

### Events

The `Watcher` records the affected bundle names. Its `Trigger` (a
leader-elected runnable) lists the `ComplianceProfile`s whose
`spec.bundle.name` is affected (`sources.ProfilesFor`). It sends one
`GenericEvent` per profile to each output channel. One channel is for the
profile controller (`handler.EnqueueRequestForObject`). One channel is for the
binding controller (the existing profile-to-bindings map function).

Unrelated objects and profiles of other bundles produce nothing. Names affected
while no trigger runs (a non-leader replica) are kept, at most one entry per
bundle name. They are sent when the trigger starts. The `Watcher` itself runs
on every replica, because admission webhooks resolve content on every replica.

`Predicate()` admits the sources ConfigMap. In the controller namespace only,
it also admits exactly the Secrets and ConfigMaps (by kind) that the current
configuration references. It consults the current configuration on every
event. `ConfigMapHandler()` is the informer handler for the sources ConfigMap.
It only asks for a `Sync`. Therefore the informer is never blocked.

### RBAC and informers

Informers need `list` and `watch`. RBAC `resourceNames` restricts those only
for requests that carry a `metadata.name` field selector. Therefore these rules
apply:

- **The sources ConfigMap** is the only watched object. A dedicated cache holds
  just that object (`sources.ConfigMapCacheOptions(namespace,
  name)`: ConfigMaps of the controller namespace with the field selector
  `metadata.name=<name>`). The `list` and `watch` of this cache carry the
  selector. Therefore RBAC can grant them by name. Changes are noticed at once.
- **Referenced Secrets and ConfigMaps** (credentials, CAs, public keys, trusted
  roots) are never listed or watched. `Sync` reads each by name with `get`,
  through an uncached reader (`kubeaccess.NewClientReader` over the manager's
  API reader), at most once per `Sync`. `Sync` runs on every ConfigMap event and
  every `Options.Interval`. The default interval is `kubeaccess.DefaultCacheFor`
  (30 s). The interval is at most `kubeaccess.MaxCacheFor` (5 min). **A rotation, revocation or removal
  of a referenced object is therefore noticed within one interval**. The
  transport provider's own object cache uses the same bound. Until then, a
  previously accepted digest can still be served under the old key. Any new
  verification reads the objects directly.

Per-object field-selected watchers for referenced objects would notice changes
sooner. But the referenced set changes with the configuration. Also,
controller-runtime cannot stop a watch that it started. In addition, the
`resourceNames` of the chart must be static anyway. Polling by name keeps the
grant to `get`. It also keeps the design to one cache.

The chart adds the grants below (`konstapel-controller-bundles`, rendered only
when `bundles.sourcesConfigMap` is set). They are in the controller namespace
only, in a namespaced `Role`. There is no `ClusterRole` and no namespace-wide
Secret access. The grants are:

```yaml
- apiGroups: [""]
  resources: [configmaps]
  verbs: [get, list, watch]
  resourceNames: [<sources ConfigMap name, default konstapel-bundle-sources>]
- apiGroups: [""]
  resources: [configmaps]
  verbs: [get]
  resourceNames: [<every ConfigMap-held ca, publicKey and trustRoot>]
- apiGroups: [""]
  resources: [secrets]
  verbs: [get]
  resourceNames: [<every credentialSecret and Secret-held ca, publicKey and trustRoot>]
```

Because `resourceNames` are static, the referenced names come from chart
values (`bundles.referencedSecrets`, `bundles.referencedConfigMaps`). An empty
list renders no rule. It does not render an unrestricted rule.

RBAC is additive. The generated `konstapel-controller` Role already grants
`get` on every Secret and ConfigMap in the controller namespace. The Role grants
it for these other features:

- S3 credentials.
- CA trust.
- Snapshots and inventories whose names come from CR specs or are derived at
  runtime.

See
[Controller ServiceAccount boundary](charts.md#controller-serviceaccount-boundary).
Therefore, today, the effective new privilege of the bundle Role is the named
`list`/`watch` of the sources ConfigMap. A reference that is missing from the
values is still readable, and it is not `Forbidden`.

If those broader rules are narrowed, a missing reference becomes `Forbidden`.
This makes its source unavailable. There is never a fallback.

`TestLiveHelmBundles` runs against a real API server and acts as the
ServiceAccount of the controller. It checks these results:

- The field-selected `watch` of the sources ConfigMap is allowed with the
  RoleBinding of the chart. It is forbidden once that RoleBinding is deleted
  (no other grant allows it).
- These requests are all forbidden:
  - An unselected ConfigMap watch.
  - A field-selected watch of another ConfigMap or of a Secret.
  - A Secret `list`.
  - A ConfigMap `update`.
  - The same watch in another namespace.

The same step asserts the effective Secret/ConfigMap boundary of the
controller:

- A Secret that no bundle value lists is readable (the generated Role).
- These requests are forbidden:
  - An unselected ConfigMap `list`.
  - A Secret `watch`.
  - Writes and deletes of either kind.
  - Reads in other namespaces.

### Conditions and requeue

A profile whose content is unavailable keeps the existing boundary. This is
`Resolved=False` with reason `ContentUnavailable` and `observedGeneration` set.
For a classified error, the message is
`bundle content unavailable (<Class>): <detail>`. The detail is the bounded,
credential-free detail of the `ContentError`. The whole message is bounded
(1024 bytes).

Recovery sets `Resolved=True` with reason `Resolved` again. `LocalContent`
errors are reported exactly as before. Bindings report the same message on
their `Resolved` condition. This includes the case in which content resolved
for the snapshot, but did not resolve when it was read for rendering.

| Class | Retried after |
| --- | --- |
| `Stale` | 1 s |
| `ContentUnavailable`, `ProofUnavailable`, `Capacity`, `Unresolved` | 1 min |
| `Untrusted` | 5 min (fresh evidence from the registry can fix it) |
| `Config`, `Incompatible`, `DigestMismatch`, `Malformed`, unclassified | not on a timer |

Configuration, trust and object changes re-trigger the affected profiles and
bindings through events. Profile edits re-trigger through their generation.
Therefore no class loops. A binding uses the shorter of this requeue and its
own engine requeue.

On a failed update or a trust revocation, a binding does these things:

- It retains the policies that it applied.
- It reports `EngineReady=False/StaleRevision` ("last applied policies kept").
- It renders and applies nothing from the rejected content. It does not reapply
  a policy that disappears meanwhile.
- Exception eligibility is `Forbidden` while the binding is unresolved.

Recovery delivers the current revision through the normal create-before-retire
path without duplicates. If the applied policies of the binding cannot be
listed while content is unavailable, the reconcile fails and retries. It does
not hold nothing. If it held nothing, that would let delivery remove applied
policies.

If `ValidateParameters` is set (`content.ValidateParameters`), the controller
rejects parameters of content that declares a parameter contract. It rejects
them with `InvalidConfiguration` and a precise message on the profile and the
binding. These cases are rejected:

- An unknown property.
- A wrong type.
- Parameters for a policy without a schema.
- Valid parameters that the renderer does not render.

Content without a contract (`LocalContent`) keeps the generic rejection of the resolver
on bindings. It has no parameter check on profiles.

### What the manager wiring adds

Done. See [Controller wiring](#controller-wiring). The runtime chart adds the
RBAC above and the cache volume. See
[Helm installation and live acceptance](#helm-installation-and-live-acceptance).

### What has and has not been verified

Unit tests run with `-race`. They are repeated, also with `-cpu 1`. They use no
sleeps for ordering. They cover these areas:

- Atomic configuration (invalid update after a good one, deletion, extra,
  missing and `binaryData` keys, version 2, recovery, revision numbering).
- The trust token (key and root bytes, re-encoding, credential/CA/mirror
  independence, every unusable-material case).
- The full invalidation matrix, including transport invalidations and
  acceptance survival.
- The publish-before-invalidate ordering at a deterministic hook.
- The real resolver, cache and verifier with the signed fixture bundle:
  - A rule change during a retrieval is `ErrStale` and records nothing.
  - Credential rotation and deletion and a mirror keep acceptance and offline
    reuse.
  - Trust revocation is `Untrusted`.
  - A missing key is `Config`.
  - Recovery.
- Predicates and the informer handler.
- The trigger.
- Per-class conditions and requeues with planted secrets.
- The binding scenarios above.

Thirteen safeguards were removed one at a time to check that a test fails for
each. These items are not verified:

- Anything in a cluster.
- The field-selected watch against a real API server.
- The RBAC above.

## Metrics

Bundle resolution (`domain="bundle_resolution"`) is observed only when bundle
sources are enabled. The [metrics guide](integration/metrics.md) has the full
contract.

| Owner state | Metric |
| --- | --- |
| The sources Watcher's latest Sync read its configuration within two refresh intervals plus one read timeout | `konstapel_observation_ready{domain="bundle_resolution"} 1` |
| No Sync yet, a failed read, or an older Sync | readiness `0`; the projection is withdrawn |
| A missing or invalid sources ConfigMap | still a successful read: it shows in profile Conditions, not here |
| Each resolution that rechecks retained evidence, retrieves, or fails before either | `konstapel_operation_attempts_total{operation="bundle_resolution", result}` and `konstapel_operation_duration_seconds` |
| Reuse under a current acceptance, or a malformed request | not counted |

Labels never carry repositories, digests, identities or error text. Counters
are per replica and reset when the process restarts.

The producer tests are `TestObserveAttempts`, `TestLastSync` and
`TestBundleProjection`.

## Helm installation and live acceptance

The runtime chart enables OCI bundle content with `bundles.sourcesConfigMap`.
The value is off by default. This renders exactly the chart without it. When
the value is set, the chart adds these items:

- The four `--bundle-*` flags.
- A per-pod `emptyDir` cache of `bundles.cache.sizeLimit` at
  `/var/lib/konstapel/bundles`.
- `POD_NAMESPACE` from the downward API (already set for other features).
- The `konstapel-controller-bundles` Role and RoleBinding described in
  [RBAC and informers](#rbac-and-informers).

The chart never renders the sources ConfigMap or the objects that it
references. A platform administrator creates them
([Private registry setup](#private-registry-setup)). The administrator also
lists the referenced names in the values
([Helm charts](charts.md#oci-policy-bundles)).

**Cache directory modes.** A pod `fsGroup` makes the `emptyDir` a setgid
directory, and Linux copies that bit to every directory that is created beneath
it. The cache sets the mode of each directory explicitly after it creates the
directory. Therefore its own check that no stored file or directory carries a
setuid, setgid or sticky bit still holds there (`TestPutUnderSetgidRoot`). Live
acceptance found this problem. Before the fix, every OCI bundle in the chart
failed to store.

**Live acceptance.** `TestLiveHelmBundles` installs the chart with
`docs/examples/charts/oci-bundles.yaml` on two replicas of the image built from
the checkout. The test is in the `charts` acceptance group. Therefore it also
runs in release acceptance on the frozen archives.

A disposable distribution registry on the kind network serves an
organization-key fixture under a primary and a mirror repository. The test
builds the official format v2 candidate of `konstapel-privileged-containers`
from the checkout, with the minimum controller `0.1.0`. It signs the
candidate in memory with an organization key.

The registry is `KONSTAPEL_REGISTRY_IMAGE`, with TLS from a throwaway CA and
htpasswd users. It has no referrers API. Therefore the
tag-schema fallback applies. The test pushes the fixture with the session of
the retrieval adapter and the mirror tool. The test verifies these steps, in
order:

1. RBAC against the API server as the ServiceAccount of the controller (see
   [RBAC and informers](#rbac-and-informers)). This includes the check that
   the field-selected watch fails without the RoleBinding of the chart.
2. Each replica's Watcher loads the configuration through that watch (its
   logged revision). Both replicas observe a later change.
3. An Audit binding over a profile that pins the fixture digest is delivered
   from the verified bundle. The policy is annotated with that digest.
4. Both replicas see a mirror (repository change). It changes nothing that is
   applied. The policy UID and the binding revision stay the same.
5. Invalid configuration (`version: 2`) and a deleted ConfigMap report
   `ContentUnavailable (Config)` on the profile. The binding keeps its policy
   (`EngineReady=False/StaleRevision`). Both cases recover with the same
   revision.
6. Trust revocation (the key Secret and rule are moved to another key) reports
   `ContentUnavailable (Untrusted)`. The applied policy stays. A new binding of
   the same profile stays unresolved with no policies. After trust is
   restored, both bindings resolve.
7. Follower pins, and trust rotated during the handover. First, trust is
   rotated to another key (as in step 6) and the registry is paused. Then the
   leader is removed. It is scaled away, so no fresh pod races for the Lease.
   The former follower reconciled nothing and serves no webhook. It holds the
   content and its proofs in its own cache. However, a new binding stays
   unresolved (`ContentUnavailable`) with no policies. The applied policy
   keeps its UID and digest. Then trust is rotated back, and the registry is
   still paused. The former follower delivers that binding from the content
   that its own Pinner fetched and verified.
8. Controller upgrade (a changed value rolls both pods) after the credential
   Secret is rotated to another registry user. The new pods fetch with the new
   credential (seen in the registry log). The applied revision is unchanged.
9. `helm rollback` during a registry outage. The replaced pods cannot fetch.
   The profile reports `ContentUnavailable (ContentUnavailable)`. The binding
   keeps its policy. After the registry returns, the same revision resolves
   again.

These hand-broken checks fail the steps named:

- A chart Role without `watch` fails step 1.
- An image whose Pinner runs only on the leader fails step 7.
- The image without the cache mode fix fails step 3.

**Not covered live:**

- Exception admission webhooks. They are off by default in the chart and this
  test does not enable them. Therefore no admission path on a non-leader exists
  to test.
- A profile digest upgrade to a different, semantically changed signed bundle.
  Only one signed subject exists as a fixture. `internal/bundle/content` has a
  unit test for the revision advance by another manifest digest.
- Keyless signatures on the packaged controller. The fixture is public-key
  signed. The official keyless bundle runs on an in-process controller in the
  [`bundles` group](#bundle-acceptance). It runs on the packaged controller by
  hand in the [Audit walkthrough](integration/bundle-audit-walkthrough.md).
- Bearer-token registries.

Assessment export of an OCI-bundle run uses the frozen content of each bundle
that its contributions were applied from. It does not use the vendored tree of
the image (see
[Assessment runs freeze their bundle](#assessment-runs-freeze-their-bundle)).

## Bundle acceptance

The `add-policy-bundle-distribution` change names a `bundles:acceptance`
workflow. In this repository it is the `bundles` group of the one acceptance
task. It is not a task of its own. The Taskfile keeps one acceptance workflow
with groups (see [development](development.md#commands)). The command is:

```sh
task acceptance GROUP=bundles OUTPUT=/absolute/fresh/path
```

The command does these steps in order:

1. It creates the disposable kind cluster with the pinned Kyverno
   (`scripts/environment.sh`).
2. It runs these tests sequentially:
   - `TestLiveBundlesOfficial`, `TestLiveBundlesOrganization` and
     `TestLiveBundlesHardening` (`internal/controller/bundles_live_test.go`).
   - The external project `TestLiveBundlesExternalProject`
     (`internal/controller/bundles_external_live_test.go`). The test builds
     the example project of `konstapel bundle init` outside the checkout
     with the authoring commands. It pushes the layout with the push
     function of `konstapel bundle push`. The pinned Cosign CLI signs the
     digest and attests `provenance.json` with throwaway keys. The rule
     names the key of the author, the project repository and the builder ID
     of `konstapel bundle build`. The controller is the in-process build of
     the checkout under test, not a release. It gives the minimum release
     of the project, `0.7.0`, to the compatibility check. This version does
     not select a release, an image or another build. The evidence records
     the commit of the checkout.
   - The hardening migration `TestLiveBundlesHardeningMigration`
     (`internal/controller/bundles_migration_live_test.go`).
   - The split outcome matrix `TestLiveBundlesHardeningSplitMatrix`
     (`internal/controller/bundles_split_live_test.go`).
   - The host-isolation matrix and walkthrough
     `TestLiveBundlesHostIsolationMatrix` and
     `TestLiveBundlesHostIsolationWalkthrough`
     ([host isolation](integration/host-isolation.md)).
   - The image-source matrix and walkthrough
     `TestLiveBundlesImageSourcesMatrix` and
     `TestLiveBundlesImageSourcesWalkthrough`
     ([image sources](integration/image-sources.md)).
   - The mixed bindings `TestLiveBundlesMixedBindings`
     (`internal/controller/bundles_mixed_live_test.go`). The hardening 0.2.0,
     host-isolation and image-source bundles each have a profile. A Deny
     binding and an Audit binding of each profile select the same namespaces.
     The test makes sure that each bundle denies and reports only its own
     checks. It also makes sure that each delivered policy uses only the
     selector of its binding. When you remove one binding, only its policies
     go.
3. It runs the policy-change preview cases `TestLivePolicyPreviewPrivateBundle`
   and `TestLivePolicyPreviewCLI`
   ([policy preview](policy-preview.md#local-and-ci-use)).
4. It tears the cluster down.
5. It checks that no cluster and no test-labelled container is left.

CI runs the group as `acceptance-live (bundles)` on every PR that is not
prose-only, and on every main push. The controller runs in-process from the
checkout with bundle sources enabled, exactly as `cmd/konstapel` wires it. The
settings are `--bundle-sources-configmap`, an empty cache directory, a 5 s
refresh interval and the controller version from `VERSION`. The hardening case
sets the controller version explicitly (see below).

Admission is real. Server-side dry-run Pods are sent to the API server, and
Kyverno decides them. `TestLiveHelmBundles` in the `charts` group covers the
packaged image and chart over the same content
([above](#helm-installation-and-live-acceptance)).

The group needs anonymous HTTPS access to `ghcr.io`. It checks this access
first. It fails, and never skips, when the registry cannot be reached.

| Scenario | What the test does | What it proves |
| --- | --- | --- |
| Official content, Deny and Audit | The sources ConfigMap holds [`bundles/official-sources.yaml`](../bundles/official-sources.yaml) verbatim; a profile pins the first official release `sha256:1a2ca25a…f88f8`; a `Deny` and an `Audit` binding select one namespace each | The released keyless bundle verifies in a cluster under the checked-in rule and Sigstore public-good root. The released 0.1.0 is format v1 content without named baselines. Thus the profile and both bindings report `InvalidConfiguration` with "declares no named baselines", and nothing is delivered in `Deny` or `Audit` |
| Official content, wrong signer | The same rule with the identity changed to `@refs/heads/not-main`, before the verbatim rule | A real keyless signature by another identity is `ContentUnavailable (Untrusted)`, delivers nothing, and a privileged Pod is admitted. A change of the rule to the right identity then verifies the content, and the refusal changes to `InvalidConfiguration` |
| Organization content, Deny and Audit | The official format v2 candidate of `konstapel-privileged-containers`, built from the checkout with the minimum controller `0.1.0`. An organization key signs it in memory. A disposable TLS + htpasswd registry serves it to `Deny` and `Audit` bindings | As for official content, for the public-key method and a private authenticated registry |
| Invalid signatures | With an empty cache, a `Deny` binding over: the subject without proofs (unsigned); signed and attested by another key (wrong key); the organization signature with one bit flipped (tampered signature); another subject carrying the valid proofs re-attached (tampered content) | Each is `ContentUnavailable (Untrusted)` on the profile and binding, no policy exists for the binding and a privileged Pod is admitted |
| Rejected content is not kept | After the wrong-key attempt, with the registry paused, the rule is changed to trust that other key | The profile is `ContentUnavailable (ContentUnavailable)`: a rejected fetch left nothing in the cache that a later rule could recheck offline |
| Warm-cache outage | The registry is paused after delivery; a new `Deny` binding is created | Verified cached content keeps serving: the profile stays `Resolved`, existing bindings stay ready with the same policies, and the new binding is delivered and denies |
| Cold-cache failure | The controller restarts with an empty cache while the registry is paused; a new `Deny` binding is created; the registry returns | The profile reports `ContentUnavailable`; kept policies stay but every binding is `EngineReady=False/StaleRevision` (not reported healthy); the new binding gets no policy and a privileged Pod is admitted there; after the registry returns everything resolves with the same policies |
| Credential rotation | The credential Secret's password is revoked and the controller restarts with an empty cache, then the Secret is rotated to another registry user without a restart | A revoked credential fails a cold fetch (`ContentUnavailable`) while applied policies stay (stale); the rotated credential is read within the refresh interval and used (the registry log shows the new user) and the same policies become ready |
| Trust revocation and recovery | The key Secret and rule move to another key, then back | `ContentUnavailable (Untrusted)`, applied policies stay (stale) and keep enforcing, a new binding gets nothing; restoring trust recovers all of them with the same policies |
| Linux hardening bundle, below its minimum | The released `konstapel-linux-hardening` 0.1.0 definition (`bundles/konstapel-linux-hardening/released/0.1.0.json`) built from the checkout at `HEAD`, signed and attested with a per-run in-memory test key (`bundletest.Signer`; no key file) and pushed to a disposable TLS + htpasswd registry; a public-key rule with a provenance rule; the controller version set to `0.1.0`; a profile of all five policies pinned by digest and a `Deny` binding | The verified content is `ContentUnavailable (Incompatible)` with "requires Konstapel 0.2.0 or later"; nothing is delivered and privileged and root Pods are admitted |
| Linux hardening bundle, at its minimum | The controller restarts with an empty cache at the declared minimum of the bundle (`0.2.0`). The same `Deny` binding and an `Audit` binding | The content verifies and is compatible. It is format v1 content without named baselines, so the profile and both bindings report `InvalidConfiguration` with "declares no named baselines". Nothing is delivered, and a root Pod is admitted under `Deny`. `TestLiveBundlesHardeningSplitMatrix` (0.2.0) and `TestLiveHardeningAdmission` (vendored content) cover the delivered hardening checks |
| External project | The project bundle in three repositories of a disposable TLS + htpasswd registry. Another key signs and attests the first copy. The key of the author signs the second copy and attests a changed `bundle.yaml` digest. The key of the author signs and attests the third copy. Each copy has a `Deny` binding | The first two are `ContentUnavailable` (`Untrusted`, and "provenance materials contradict the bundle payload"), deliver nothing and admit a Pod without the label. The third resolves: the binding is `EngineReady=True` with the `Deny` policy of the bundle, which denies a Pod without the `team` label and admits a Pod with it |
| Cleanup | Every test removes its bindings, profiles, namespaces, sources objects and registry container, then asserts that each is gone and no managed policy of its bindings remains; after the cluster is deleted the task asserts that no cluster and no container labelled for it remain | The group leaves nothing behind on success or failure (a leftover fails the run) |

These hand-broken checks ran locally against a disposable cluster. They are not
committed. Each check, applied by hand, made the group fail at the step named.
The checks ran before task 6.1 of `enable-independent-bundle-authoring`. Since
that task, the official case and the hardening case deliver nothing:

- Signature verification is skipped (both sigstore-go checks in
  `internal/bundle/verify` are ignored). The wrong-key bundle resolves, and the
  invalid-signature step times out when it waits for `Untrusted`.
- The code renders `Deny` as `Audit` (`internal/targeting/render.go`). The
  policy of the official `Deny` binding is not the `Deny` rendering. With that
  test check also removed, the admission check fails, because the privileged
  Pod is admitted.
- The code reports kept policies as ready while the configuration does not
  resolve (`engineCondition` in `internal/controller/binding.go`). The
  cold-cache step times out when it waits for `StaleRevision`.
- The minimum-version check is skipped (`compat.go` `Check`). The hardening
  case times out when it waits for `Incompatible` at 0.1.0.
- One of the five policies of the hardening bundle is not delivered (it is
  dropped in the bundle content mapping). The hardening case fails on the
  delivered policy count.
- `Deny` is rendered as `Audit` for this bundle. The hardening case fails on
  the delivered rendering. With that check also removed, it fails on admission
  of the privileged Pod.

The hardening case sets the controller version itself, to the minimum that the
bundle declares (see
[Minimum controller release](#minimum-controller-release)). The case proves the
bundle content and the controller code on `main` at that version. It does not
prove a released controller. A manual run on 2026-11-13 verified the released
0.2.0 controller with the 0.1.0 bundle
([Verified against the released 0.2.0 controller](#verified-against-the-released-020-controller)).
No CI workflow repeats that run.

The "not kept" step proves that no *usable* rejected content stays (bytes
with retained evidence that a later rule could recheck offline). A
resolver that stored rejected bytes without their proofs would still pass this
step. The unit tests of `internal/bundle/resolve` own that ordering.

**What it does not prove.** The controller here is in-process. It is not the
packaged image. The `charts` group covers that path with the organization
fixture, including follower pins, upgrade and rollback. Only one released
official digest exists. Therefore a digest upgrade between official releases is
not exercised.

Registry content is never tampered with in place (a registry refuses bytes that
do not match their digest). Therefore tampering is modeled as a different
subject or a modified proof. A real credential revocation on the registry side
is modeled by a wrong password.

Bearer-token registries, keyless signatures under a private trust root and the
`Audit` assessment path of these bindings are not part of this group. The
hardening case covers delivery and admission only. Its exception lifecycle,
background assessment and OSCAL export through the OCI path, and keyless
release signing for that bundle are not part of this group.

## Create and package a bundle

1. Add `bundles/<name>/definition.json` (the name is a DNS label and must equal
   the directory). Start from `bundles/konstapel-privileged-containers/` and
   edit the policies, checks, scope, compatibility and `include` list. Every
   included source must already be in the repository. Keep upstream licenses,
   provenance, the NIST catalog and profile, and the OSCAL schemas in the
   bundle. Keep `Rule_Id`/`Check_Id` values from the existing C2P mapping.
2. Commit it. Packaging reads the committed tree and records `HEAD` as the
   source. Therefore it refuses a dirty tracked tree.
3. Package it:

   ```sh
   devbox run -- task bundles:package NAME=<name> OUT=/fresh/dir
   ```

   `OUT` must not exist. It receives an OCI image layout (`oci-layout`,
   `index.json`, `blobs/sha256/…`). The layout holds the exact manifest and
   layer bytes that would be pushed. `OUT` also receives `package.json`. This
   file records the name, version, source revision and time, both digests and
   the Go version.

   After the layout is written, it is verified. The verification covers blob
   digests and sizes, manifest shape, descriptor, and every inventoried file.
   Packaging the same commit again gives the same digests.
4. `task check` builds and verifies every `bundles/*/definition.json`.
   Therefore a malformed definition fails there. It does not fail at release
   time.

Any OCI tool can inspect the produced layout. A locally packaged layout is
neither signed nor published. The controller consumes only bundles that it
retrieves by digest from a registry and verifies under a publisher rule (see
[Release a bundle](#release-a-bundle)).

## Release a bundle

Bundles are released independently of the application, the controller image
and the Helm charts. A bundle release needs no release-please release. It does
not read the application `VERSION` file. It never runs the image or chart
publishers.

- **Version.** The `version` in `bundles/<name>/definition.json` is the bundle's
  own SemVer, written bare (`1.2.0`, not `v1.2.0`). Pre-release versions such as
  `1.2.0-rc.1` are allowed. Build metadata (`1.2.0+x`) is rejected, because
  SemVer ignores it for precedence and OCI tags cannot contain `+`. Bump the
  version in a reviewed PR before you release changed content.
- **Tag.** The release is marked by the Git tag `bundle/<name>/v<version>`, for
  example `bundle/konstapel-privileged-containers/v0.1.0`. Application releases
  use bare `vX.Y.Z` tags. Therefore the namespaces never overlap. A bundle tag
  is created once. It is never moved or deleted.
- **Source.** The release is built from one reviewed commit. This commit is a
  full 40-character SHA that is an ancestor of `origin/main`. The version is
  read from that commit, and not from the current tip of `main`. Therefore an
  older reviewed commit can be released or retried later.

To release, dispatch the `bundle-release` workflow on `main` (Actions →
bundle-release → Run workflow, or
`gh workflow run bundle-release.yml --ref main -f bundle=<name> -f commit=<sha>`).
Runs for the same bundle are serialized (one concurrency group per bundle).
They are never cancelled. The workflow has four jobs:

1. **package** (`contents: read`) validates the request with
   `cmd/bundlerelease verify`. The validation checks these conditions:
   - The name is a DNS label with a `bundles/<name>/definition.json` at that
     commit whose `name` matches the directory.
   - The commit is on reviewed `main` history.
   - The version is valid.
   - Any fetched tag for that version marks the same commit.

   The job packages exactly that commit with `scripts/bundles/package.sh` from a
   detached worktree. Then it **freezes** the package (`bundlerelease freeze`,
   below). The declarative policy fixtures of the bundle run against the
   unpacked frozen layer. A publication record that is bound to those bytes is
   written next to the layout. The job re-verifies the layout, `package.json`
   and the record against the request. It uploads them as the workflow artifact
   `bundle-<name>-<version>`.
2. **tag** (`contents: write`, the only job that may write to the repository)
   re-validates the request and runs `cmd/bundlerelease tag`. The command pushes
   the tag when it is absent (never forced). Otherwise it verifies that the
   existing tag marks exactly that commit. A tag at any other commit, or a ref
   that blocks the `bundle/<name>/` namespace, fails the run.
3. **publish** (`contents: read`, `packages: write`, `id-token: write`) is the
   only job that may write to the registry or request an OIDC token. It runs
   after the tag job. Therefore a registry version is only ever published for a
   version whose Git tag marks the source commit. The job downloads the
   artifact. It re-verifies the artifact. It requires the release tag at the
   source commit. Then it runs `cmd/bundlerelease publish -signing keyless`. The
   command does these actions in order:
   - A write-once publication to `ghcr.io/backend-bunny/bundles/<name>:<version>`.
   - An anonymous read-back (below).
   - [Signing](#signing-and-provenance-of-the-published-digest) of exactly the
     published digest for the proofs that are still missing.

   The job writes two files. `publication.json` is a bounded record of the run.
   It holds the outcome, digests, pushed and existing pieces, read-back, missing
   and added proofs, and the workflow repository, ref, commit, run and attempt.
   The job records the workflow data separately from the source commit.
   `record.json` is the publication record in effect.

   A separate step then runs `cmd/bundlerelease verify-release` on the published
   digest, with no credential in its environment. Only that step reports
   `status=complete`. Both steps write to the step summary and to the artifact
   `bundle-<name>-<version>-publication-<attempt>` (`verification.json` holds
   the receipt).

   Signing happens in this job because proofs are registry writes too. A
   separate signing job would also need `packages: write`. It would also leave
   an unsigned publication that is reported between jobs. GitHub exposes the
   OIDC request variables to every step of a job with `id-token: write`.
   Besides the tool, the only steps in this job are the pinned first-party
   checkout, upload/download-artifact actions and the repository's own setup
   action.
4. **release-notes** (`contents: write`, no packages, no OIDC) runs only after
   publish succeeded. This means after `verify-release` reported the release
   complete. The job downloads the frozen package and the verification record of
   the same run attempt. It renders the notes. It creates or updates the GitHub
   release for the bundle tag ([below](#release-notes-and-the-github-release)).

The same checks run locally against any full-history checkout:

```sh
devbox run -- go run ./cmd/bundlerelease verify -name <name> -commit <sha>
```

`cmd/bundlerelease` is a build tool. It is not part of the controller image.
The packages that it uses for publication, signing and release verification
(`internal/bundle/publish`, `internal/bundle/sign`, `internal/bundle/release`)
are not linked into the shipped binaries. The controller links only the
consumer side (`internal/bundle/registry`, `internal/bundle/verify` and the
packages in [Controller wiring](#controller-wiring)). `internal/bundle/sign` is
the only code that executes Cosign.

### Signing and provenance of the published digest

After the anonymous read-back, `publish` hands the subject (repository,
digest, size and the publication record in effect) to `publish.Completer`. It
also gives the proof kinds that the consumer adapter reported missing.
These rules apply:

1. **Rule first.** The publisher rule for the bundle is read from
   `bundles/official-sources.yaml` in the main checkout of the workflow. It is
   never read from the packaged source or the artifact. Signing is refused unless
   all of these conditions are true (`ErrSigningRule`):
   - The rule names the repository that is published.
   - The rule allows the source repository of the record.
   - For keyless, the issuer of the rule is GitHub's.
   - For keyless, the identity of the rule is both the certificate identity of
     this run (`$GITHUB_SERVER_URL/$GITHUB_WORKFLOW_REF`) and the provenance
     builder of the rule.
2. **The subject is re-read.** The completer fetches the digest anonymously
   through the consumer's adapter. It requires the manifest and layer to be
   exactly the bytes that the publication record is bound to. Another digest,
   other bytes or an unbound record is `ErrProofSubject`. In that case, nothing
   is signed.
3. **Only missing kinds.** Kinds that the adapter now finds are skipped.
   Therefore a rerun never makes a second signature or attestation.
4. **Provenance** follows [Bundle provenance v1](#bundle-provenance-v1). It is
   built from the record alone (`publish.BuildProvenance`). It holds these
   items:
   - The bundle name and version.
   - The source repository and commit.
   - The definition digest, read from Git at the source commit.
   - The content digest.
   - The fixtures that `freeze` ran, as `test` materials.
   - The tools of the record plus the Cosign version, as `tool` materials.

   The workflow repository, path, ref and commit go to
   `internalParameters.workflow`. The commit is `GITHUB_SHA`, the revision that
   runs. A retry may make this revision newer than the source commit. The run
   goes to `runDetails.metadata`. `runDetails.builder.id` is the builder of the
   rule.
5. **Signature, then attestation, by digest.** `cosign sign` and `cosign attest
   --type slsaprovenance1` run on `<repository>@sha256:<digest>`. They never run
   on a tag (see [Signing, trust roots and rotation](#signing-trust-roots-and-rotation)
   for the exact invocations). Cosign is executed without a shell. It inherits
   only an allowlist of environment variables. These are the OIDC request
   variables for keyless, `COSIGN_PASSWORD` for key mode, and proxy and
   certificate settings. It gets the registry token only through a private temporary Docker config that
   is removed after each call. Its output is bounded and redacted.

`publish` then reads back again and reports the added proofs. It never reports
`complete`. `bundlerelease verify-release` reports it.

### Verifying a release

`verify-release` verifies a published digest exactly as a consumer of the
official source would. Therefore a maintainer can run the same check by hand
against any published digest. The command is:

```sh
devbox run -- go run ./cmd/bundlerelease verify-release -name <name> -digest sha256:<hex>
# optionally: -record publication-record.json -out verification.json
```

The command does these steps:

- It selects the rule for `<name>` from `bundles/official-sources.yaml` (or from
  `-sources`). `-public-key-file` and `-trust-root-file` supply what a
  non-official rule references.
- It retrieves the digest **anonymously** with `registry.Client.Fetch` (a source
  that requires a credential is refused).
- It runs `Verifier.Accept`. This checks these items:
  - The signature and provenance under that one rule with the embedded Sigstore
    public-good root.
  - The layer against the manifest.
  - The payload against its inventory.
  - `CheckProvenance` against the unpacked descriptor.
  - Then `bundle.ValidateContent`.

With `-record`, the provenance must also attest exactly the source, definition,
content and tests of that record (`ErrReleaseRecord`). The command prints the
digests, signer, signing time, trusted root and its revision, rule revision,
source and workflow commits, builder and proof digests, and `status=complete`.
Any failure makes the command print `status=incomplete: verification failed`.
The command then fails.

### Freezing: tests and the publication record

`bundlerelease freeze` (`publish.Freeze`) does these steps:

1. It verifies the layout end to end (`bundle.VerifyLayout`: blob digests and
   sizes, manifest shape, descriptor and every inventoried file). Packaging
   already ran `ValidateContent`.
2. It unpacks the **frozen layer** into a temporary directory.
3. It runs `kyverno test --require-tests` (the pinned Devbox CLI) in every
   payload directory that holds a `kyverno-test.yaml` with role `test`.

Each run must report at least one passed and zero failed tests. A bundle
without such fixtures is refused. Only then does the command write
`publication-record.json`. The command never replaces this file. Its content
is:

```json
{"format":"konstapel.policy.bundle.publication/v1","name":"konstapel-privileged-containers","version":"0.1.0",
 "source":{"repository":"https://github.com/backend-bunny/Konstapel","commit":"<40 hex>"},
 "definition":{"path":"bundles/konstapel-privileged-containers/definition.json","sha256":"<hex>"},
 "manifestDigest":"sha256:…","layerDigest":"sha256:…","contentDigest":"sha256:…",
 "tools":[{"name":"go","version":"go1.27.3"},{"name":"kyverno","version":"v1.19.2"}],
 "tests":{"runner":"kyverno test --require-tests","result":"passed",
          "files":[{"path":"content/upstream/kyverno/disallow-privileged-containers/.kyverno-test/kyverno-test.yaml","sha256":"<hex>"}]}}
```

The record holds only frozen facts (no run identifiers), in one canonical
serialization. Therefore identical frozen inputs always give byte-identical
records. `contentDigest` is `Descriptor.ContentDigest()`, the provenance
contract's `bundle-content` material. The definition digest is read from Git at
the source commit. The test files are the provenance `test` materials.

When `publish.Load` loads a frozen bundle, it refuses a missing, non-canonical
or unbound record. The name, version, source, all three digests and each test
file (present, role `test`, same sha256) must match the verified bytes.

#### Reporting-only content: pinned evaluator fixtures

The descriptor's `compatibility.provider` chooses the fixtures. The engine
contract (`konstapel-kyverno/v1`) runs the Kyverno fixtures above, unchanged.
Its record has no `reporting` field. A bundle under any other contract is
tested only by the evaluator that `bundlerelease` explicitly supports for
exactly that `name/vN` contract. There is no default, no other version and no
fallback to Kyverno or another evaluator.

**No reporting contract is supported yet**. Therefore freeze refuses every
reporting-only bundle, including the [Trivy bundle](#trivy-check-bundle-unreleased).

Each fixture is a `reporting-fixture.json` with role `test`. It contains data
only. It is decoded strictly. Therefore a command, endpoint or unknown field is
refused. The format is:

```json
{"format":"konstapel.policy.bundle.reporting-fixture/v1","contract":"<name>/v<N>",
 "description":"…","evaluationTime":"2026-12-01T12:00:00Z",
 "input":{ "…the provider's frozen input payload…" },
 "expected":{"observations":[{"subject":"…","check":"…","state":"Attributable",
                              "raw":"Passed","outcome":"pass","evaluated":"…"}],
             "evidence":{"completeness":"Complete","expected":1,"attributable":1,"missing":0,"rejected":0,"unresolved":0},
             "outcomes":{"pass":1,"fail":0,"error":0,"skip":0,"acceptedRisk":0,"notApplicable":0,"unknown":0}}}
```

The evaluator is a pure function of the input and the evaluation time. It has
no cluster, scanner, registry or clock access. It runs twice to prove that it is
deterministic. Freeze writes no record when any of these is true:

- The contract has no supported evaluator.
- The bundle has no reporting fixtures, or it has another test file that
  nothing would run, such as a `kyverno-test.yaml`.
- A fixture names another contract or a check that the bundle does not declare.
- The evaluator refuses a fixture's input as incompatible.
- The observations, evidence summary or outcome counts differ from the
  expected result.
- Some check lacks expected passing, failing or incomplete evidence across its
  fixtures.
- No fixture expects `Complete` evidence, or no fixture expects `Incomplete`
  evidence.

The record names the fixtures in `tests`, with the evaluator as `runner` and
as a tool. It adds
`"reporting":{"contract":…,"evaluator":{"name":…,"version":…},"results":[{"path":…,"sha256":…,"evidence":{…},"outcomes":{…}}]}`.
`publish.Load` requires that section for a non-engine contract. It refuses the
section for the engine contract. It binds the results of the section to the test
files of the payload.

The shared mechanism is tested with the test-only reporting provider
(`internal/bundle/stack/release_fixtures_test.go`, synthetic fixtures in
`internal/provider/reporttest/testdata/release-fixtures`). Those fixtures cover
these areas:

- Passing, failing and incomplete evidence.
- Attribution (tag-only images, conflicting verdicts, another digest).
- Provenance (untimed, stale and future evaluations, and the age boundary).

These fixtures prove evaluator behavior. They do not prove what a real producer
reports.

A test-only evaluator freezes only when the caller sets
`FreezeInput.AllowTestOnly`. `bundlerelease` never does this. The record is
then marked `testOnly`. `publish.Publish`, `BuildProvenance`,
`release.VerifyRelease` and `bundlerelease` refuse that record. `bundlerelease`
also refuses a record whose evaluator, identity or version is not one that it
supports.

The Chainsaw tests in the payload need a cluster. They are **not** run here. The
fixtures establish that the packaged policy evaluates its declarative cases.
They are not live acceptance evidence. An official compatibility claim also
needs the live acceptance evidence of the owning content for these exact source
and variant inputs. This workflow does not produce or claim this evidence.

### Write-once publication

`publish.Publish` pushes with ORAS Go through the same transport, TLS,
credential scope, redirect rules and redaction as the consumer's adapter
(`registry.Client.Open`). The writer's source always references a credential.
Therefore the writer never writes anonymously. The token has these properties:

- It reaches the tool only through the environment of the publish step
  (`BUNDLE_REGISTRY_USERNAME`, `BUNDLE_REGISTRY_PASSWORD`).
- It is removed from the environment once it is read.
- It never appears on a command line.
- It is redacted from every error, including an error that a registry echoes
  back.

Within a process, publishers of one repository and tag are serialized. Across
runs, the concurrency group of the workflow serializes them.

The tests check the order against every request that is sent. The order is:

1. The publisher pushes the empty config blob and the layer blob. It pushes
   each only if `HEAD` does not find it.
2. The publisher pushes the bundle manifest **by digest**, only if it is absent.
3. The publisher pushes the publication record as an OCI referrer of the
   manifest. The referrer has the artifact type
   `application/vnd.konstapel.policy.bundle.publication.v1+json`, an empty
   config, one layer that holds the record, and `subject` = the manifest. The
   publisher does not push the record if a valid record that is bound to the
   subject is already listed. On registries without the referrers API (such as
   `ghcr.io`), the publisher also maintains the `sha256-<hex>` referrers tag
   schema index. It adds the entry of the record to this index. It keeps a
   superseded index and never deletes it.
4. The publisher pushes the version tag **last**. It re-reads the tag
   immediately before the push.

A tag therefore never names a subject that lacks a blob or its record. The
version tag means "this version is these bytes". It is written once. It does not
mean "complete".

Then the tag is read again with the credential of the writer. It must name the
frozen digest. The publication is then read back **anonymously**:

- The tag.
- Then `registry.Client.Fetch` by digest (the consumer adapter). Its manifest
  and layer must equal the frozen bytes. Its referrer listing must include the
  record.

If a registry does not make a push visible yet, the publisher retries with
backoff (six attempts by default). Other bytes, an integrity failure or a
refused anonymous read fail at once. The result lists the required proofs
(`signature`, `provenance`) that the consumer adapter did not find. The
[signer](#signing-and-provenance-of-the-published-digest) adds exactly those.
Then the subject is read back again.

`publish.Publish` sets `Complete` when the read-back verified and no proof is
missing. The command reports that only as
`proofs attached; unverified until verify-release passes`. A release is
**complete** only when `verify-release` accepts it.

Missing proofs without `-signing` fail the command. `-defer-proofs`, for
publishers who sign separately, makes the command succeed as `incomplete`. A
read-back failure fails the step.

Nothing is ever deleted, re-uploaded or replaced. Existing blobs and manifests
are left as they are. The only tag ever moved is the referrers tag schema index.
The OCI distribution specification defines this index as a client-maintained
listing (entries are only added).

The one exception to "never push an existing manifest again" is a record
manifest that exists but is missing from that listing. This is the case when an
index update failed after the manifest was stored. This manifest is pushed
again, byte-identical under the same digest. Therefore the listing includes it (`relisted`).

**Conflicts.** A version tag that names other bytes is compared before anything
is written. Different content (another descriptor: version, source commit,
policies or file inventory) is `ErrConflict`. In this case, nothing is written
and the tag is never moved or deleted.

The re-check catches a tag that another publisher creates between the first
check and the push. The re-check accepts identical bytes. Other bytes are
`ErrConflict` without a write.

A tag moved by someone else right after this run pushed it is reported as
`ErrConflict`. It is not moved back. Resolve this conflict by hand. OCI
registries offer no conditional tag update. Therefore this last window can only
be detected, and not prevented. The per-bundle concurrency group and the
`packages: write` permission, held only by this job, keep other writers out.

**Errors.** These errors exist:

- `ErrConflict` (other bytes under the version).
- `ErrIncompleteRemote` (a registry request or the proof step failed). Rerun
  with the same frozen inputs. The error wraps the class of the registry, a
  timeout or a cancellation.
- `ErrReadBack` (the remote does not read back as frozen, or does not read back
  anonymously). The release is not complete.
- `ErrFrozenInputs` (the frozen layout or record is invalid or unbound, or
  recovery cannot establish the original inputs).

The outcome of a successful run is one of these:

- `created` (this run wrote the version tag).
- `completed` (the tag already named the subject and only missing pieces or
  proofs were added).
- `already-published` (nothing was written).

### Retries and partial publication

This paragraph describes where the frozen inputs live. The frozen bytes are
content-addressed. Therefore, once a subject is in the registry, the registry
itself is their durable copy. The publication record referrer keeps the facts
(source, definition, content digest, tools, tests) that a later run needs to
attest or recover exactly those bytes. Until the version tag exists, nothing is
published. During this period, the frozen inputs are the artifact of the run (14
days) and, after that, the reviewed source commit.

- **Re-run failed jobs** of the same run reuses the artifact of that run.
  Therefore it pushes exactly the same bytes. It runs the original workflow
  revision.
- **A new dispatch** for the same version packages the same commit again.
  Packaging is deterministic. Therefore, with the same tools, the digest is the
  same and the run continues where the last one stopped. A toolchain
  change can produce different bytes for the same content (identical descriptor
  and inventory). If this happens and the tag already names the original subject,
  the original bytes and their record are adopted from the registry
  (`recovered`). Nothing local is pushed. Without a bound record, the original
  inputs cannot be established. In this case, the run fails with
  `ErrFrozenInputs`. It does not replace anything.

| Found in the registry | A run |
| --- | --- |
| nothing | pushes everything, tag last: `created` |
| some blobs (an upload failed or the connection dropped) | pushes only the missing blobs, then the manifest, record and tag: `created` |
| blobs and manifest, no record or tag | pushes the record and the tag: `created` |
| record manifest stored but not in the tag schema listing | pushes it again, identical, to repair the listing, then the tag |
| tag at the frozen digest, record missing | adds the record: `completed` |
| tag at the frozen digest, everything present, proofs missing | writes nothing to the subject; signs and attests only the missing kinds (a signature from a run that failed before attesting is kept, and only the attestation is added) |
| everything present, both proofs present | writes and signs nothing; `verify-release` decides completeness |
| tag at other bytes with other content | `ErrConflict`, nothing written |
| tag at the same release repackaged by other tools, with its record | adopts the remote bytes: `already-published`, `recovered` |
| the same without a record bound to it | `ErrFrozenInputs`, nothing written |
| anonymous read-back refused or mismatching | `ErrReadBack`; the run fails and is not complete |

An earlier failed run of different bytes can leave an untagged manifest (only
possible with a toolchain change after the artifact expired). This manifest was
never published. It stays in the registry untagged. It is not deleted.

### One-time owner steps on `ghcr.io`

The workflow can push a package with its job token. But it cannot change the
visibility or access of a package. There is no way to create the package before
its first push.

The first push to `ghcr.io/backend-bunny/bundles/<name>` creates the package
with the default visibility of the organization, which is private. A private
package refuses the anonymous read-back. Therefore
**the first release run of every new bundle name fails at read-back by design**.
The run is not reported complete. An organization owner (or package admin) then
does these steps, once per bundle name:

1. Check that the organization allows public packages (Organization settings →
   Packages → package creation: public).
2. Open the package (organization → Packages → `bundles/<name>`) → Package
   settings:
   - Under **Manage Actions access**, make sure that `backend-bunny/Konstapel`
     is listed with the **Write** role (needed for later runs to push new
     versions or proofs). Connect the repository if it is not linked.
   - Under **Danger Zone → Change visibility**, make the package **Public**.
     GitHub does not let a public package become private again.
3. Re-run the failed `publish` job (Re-run failed jobs). The subject is
   already there. Therefore the run writes nothing to it. The anonymous
   read-back now passes. The job signs and attests the digest (the first run
   stopped before signing). `verify-release` reports the release complete.

Before the first release of a new bundle name, a maintainer also adds its rule
to `bundles/official-sources.yaml` in a reviewed pull request. A test requires
an entry for every `bundles/<name>/`. Without this rule, the publish job
refuses to sign.

No other owner step is needed for signing. The workflow itself grants
`id-token: write`. Keyless signing needs no secret. The proofs are pushed with
the same job token and package Write role as the bundle.

Never delete a package version or tag to "fix" a run. The reason is that
versions are write-once and consumers pin digests.

### Release notes and the GitHub release

`bundlerelease release-notes` renders the notes of a release. With `-announce`,
it also makes the GitHub release for its tag match them. The notes are a pure
function of two inputs of the same run. These inputs are the frozen package
(descriptor and publication record) and the verification record that
`verify-release` wrote (`verification.json`). The notes contain these items:

- The bundle name and version.
- The registry, the manifest digest and the exact `spec.bundle` pin.
- The source repository and commit and, separately, the revision of the release
  workflow.
- The content and archive digests.
- The builder, signer, signing time and trust root.
- The declared compatibility (provider contract, minimum Konstapel, OSCAL
  versions, workload kinds, operating systems). The notes state that this is
  not a claim about a particular cluster.
- The policy inventory with rule and check IDs.
- The fixtures that passed against the frozen bytes, with their digests.
- The license and notice files.
- The build tools.
- Copyable verification commands for the exact digest.

The verification commands are:

```sh
cosign verify "$ref" --certificate-identity '<workflow identity>' --certificate-oidc-issuer '<issuer>' > signature.json
jq -e --arg digest "${ref#*@}" 'type == "array" and any(.[]; .critical.type == "https://sigstore.dev/cosign/sign/v1" and .critical.image."docker-manifest-digest" == $digest)' signature.json > /dev/null
cosign verify-attestation "$ref" --type slsaprovenance1 --certificate-identity '<workflow identity>' --certificate-oidc-issuer '<issuer>'
```

The two Cosign commands were run with the pinned Cosign v3.1.3 against the real
signed `ghcr.io/backend-bunny/konstapel` image under its workflow identity. They
pass. A different identity fails.

Cosign checks who signed. It does not check
what the provenance says. Therefore the notes also give the `verify-release`
command. This command checks the attested builder, source, name, version and
materials as well.

- **Not announced unless complete.** Rendering refuses these inputs:
  - A verification whose status is not `complete` (`ErrNotComplete`).
  - A missing record.
  - Any disagreement between the receipt, the publication record and the frozen
    descriptor on digest, name, version, content digest, source commit or
    repository (`ErrNotesInput`).
  - A public-key signer (`ErrNotesUnsupported`). The notes describe keyless
    official releases. Organizations publish by hand.
  - Values that would not survive when they are pasted into a shell command.

  The workflow job also runs only after publish succeeded.
- **Idempotent.** The output contains no clock. Therefore a later
  re-verification (a new verification time) renders the same bytes.
  `EnsureRelease` creates the release when it is absent. It updates the release
  only when its title, notes or pre-release flag differ. It does nothing when
  they match. Therefore a retry or a re-run writes nothing. A draft release is
  refused. It is never edited or published.
- **Never the latest release.** Creation uses `--verify-tag` (the tag must
  already exist). The release never creates the tag. Creation also uses
  `--latest=false`. Therefore a bundle release cannot take the "latest" marker
  from the releases of the application. Versions with a pre-release part are
  marked as pre-releases.
- **Credentials.** The token reaches only the announce step, through
  `GH_TOKEN`. The tool drops everything else from the environment of the GitHub
  CLI. The notes travel in a private temporary file. They never travel on the
  command line. Errors never include the token.
- The notes are also appended to the run's step summary.

### Release rehearsal: `konstapel-linux-hardening` 0.1.0 and 0.2.0

`TestReleaseRehearsalLinuxHardening` (`cmd/bundlerelease`) runs the
`bundle-release` workflow's steps without publishing anything. It runs in
`task test`. Therefore the `checks` CI job runs it through `task check`.

The test needs the pinned Git, Go, Kyverno and Cosign from Devbox. Outside CI, it is
skipped when one is missing. In CI, a missing tool fails it. It does not need
Docker or a cluster.

The steps and tools are the workflow's own:

- `bundlerelease verify`.
- `scripts/bundles/package.sh` from a detached worktree of the source commit.
- `freeze` (Kyverno on the frozen layer).
- `verify -package`.
- `tag`.
- `publish
  -signing key` with the pinned Cosign CLI.
- `verify-release`.

The rehearsal runs 0.1.0 first, then 0.2.0. Only the environment is disposable:

- **Source.** A throwaway Git repository copies this checkout's tracked
  files. Its first commit uses the retained `released/0.1.0.json` as the
  definition, and the second commit uses the 0.2.0 definition. Tags go to a
  local bare `origin`. Git runs without user or system configuration.
- **Registry.** An in-process TLS registry on loopback, not `ghcr.io`.
  Reads are anonymous. Writes need a credential. There is no referrers API.
  Therefore proofs use the OCI tag schema, as on `ghcr.io`.
- **Signing.** A per-run Cosign key pair in a temporary directory, verified
  under a public-key rule that names the official builder and source
  repository. Nothing uploads to a transparency log. Outbound HTTP(S) goes to a
  closed port. The variables of GitHub Actions are removed. Therefore no OIDC
  token can be requested. Keys never leave the test's temporary directory.

The test verifies these items:

- **Provenance.** The test reads the attestation back from the registry. It is
  a SLSA provenance v1 statement. The test checks that the statement is over the
  exact digest. It also checks that the statement holds the official builder,
  the source commit, the workflow record (a newer commit) and these materials:
  - The `source` commit.
  - `bundle-definition` with the SHA-256 of the definition at that commit.
  - `bundle-content`.
  - Every test file of the publication record.
  - The Go and Cosign tools.

  The test also checks the verification record.
- **Signatures.** `verify-release` passes, including its payload check. The
  `cosign sign` statement (`sign/v1`) names exactly the digest. Another
  public key, or the other version's publication record, is refused.
- **Digests.** 0.1.0 and 0.2.0 differ in manifest digest, content digest
  and checks. Repackaging either commit gives a byte-identical layout.
- **Documented pins.** The 0.1.0 content digest matches the published
  content digest. The build of the retained definition with the commit and time
  of the published tag reproduces the published manifest digest
  (`sha256:9f7eb0c4…` in
  [the release table](#verified-against-the-released-020-controller)). The
  pinned 0.2.0 content digest above matches the build. The example
  `docs/examples/bundles/linux-hardening-0.2.0.yaml` keeps the all-zero
  placeholder digest. It names the same content digest. It selects exactly the
  built checks.
- **Replay of a retained 0.1.0 package.** 0.1.0 is frozen from the verified
  registry bytes before 0.2.0 exists. After 0.2.0 is published to the same
  repository, the frozen package still reads back with its five original
  checks. The 0.1.0 digest and tag serve the same bytes. `verify-release` still
  passes. A rerun of the 0.1.0 publication writes nothing. A 0.2.0 manifest or
  layer substituted into the retained package is refused.

The rehearsal does not cover keyless signing or release notes, which
support only keyless releases. `ghcr.io` and the GitHub release are not
touched. Publishing 0.2.0 still needs separate release authorization through
the `bundle-release` workflow.

### Release rehearsal: `konstapel-host-isolation` 0.1.0

`TestReleaseRehearsalHostIsolation` (`cmd/bundlerelease`) runs the same
steps and tools for `konstapel-host-isolation` 0.1.0. It runs in `task test`.
Both rehearsals use one shared disposable environment,
`cmd/bundlerelease/rehearsal_fixture_test.go`. The environment has a source
repository, a registry, a key for one run and one public-key rule for each
bundle. The source repository has one commit with this checkout.

The test reads the bundle back from the registry without credentials. It
verifies these items:

- **Provenance and signatures.** The checks are the same as for the
  hardening bundle. `verify-release` refuses another public key.
- **Second build.** A second package of the same commit has the same bytes.
- **Content pin.** The content digest is equal to the pin in
  [Host-isolation bundle](#host-isolation-bundle-registered-no-release) and
  in [host isolation](integration/host-isolation.md#release-preparation).
- **Sources and licenses.** Each file that the definition copies has the
  same bytes as the file at the release commit. The license files are
  present. `sources.json` names `kyverno/policies` at the reviewed revision,
  with Apache-2.0. Each upstream policy has the recorded checksum.
- **Compatibility.** The descriptor names `konstapel-kyverno/v1` and the
  minimum controller `0.7.0`. The current code refuses the bundle for
  `0.2.0`, `0.6.0` and `0.7.0-rc.1`. It accepts the bundle for `0.7.0` and
  `0.8.0`.
- **No exception.** Each of the five policies is a `ValidatingPolicy` with
  one validation and no parameters. A `PolicyException` occurs only in test
  files.

The rehearsal publishes nothing. Publishing 0.1.0 needs separate release
authorization through the `bundle-release` workflow.

### Release rehearsal: `konstapel-image-sources` 0.1.0

`TestReleaseRehearsalImageSources` (`cmd/bundlerelease`) runs the same
steps and tools for `konstapel-image-sources` 0.1.0 in the shared disposable
environment. It runs in `task test`. It verifies these items:

- **Provenance, signatures and second build.** The checks are the same as
  for the host-isolation bundle.
- **Content pin.** The content digest is equal to the pin in
  [Image-sources bundle](#image-sources-bundle-registered-no-release) and in
  [image-source checks](integration/image-sources.md#release-preparation).
- **Sources and licenses.** Each file that the definition copies has the
  same bytes as the file at the release commit. The license files are
  present. `sources.json` names `kyverno/policies` at the reviewed revision,
  with Apache-2.0. The upstream policy has the recorded checksum. The record
  states that the digest test has no upstream source.
- **Compatibility.** The descriptor names `konstapel-kyverno/v1` and the
  minimum controller `0.7.0`. The current code refuses the bundle for
  `0.2.0`, `0.6.0` and `0.7.0-rc.1`. It accepts the bundle for `0.7.0` and
  `0.8.0`.
- **Parameter.** The descriptor names the parameter contract
  `konstapel.policy.parameters/v1`. The registry check has the shipped
  schema, and its `allowedRegistries` variable reads `variables.params`. The
  digest check has no parameter.
- **No exception.** Each of the two policies is a `ValidatingPolicy` with
  one validation. A `PolicyException` occurs only in test files.

The rehearsal publishes nothing. Publishing 0.1.0 needs separate release
authorization through the `bundle-release` workflow.

### First official release: `konstapel-privileged-containers` 0.1.0

The `bundle-release` workflow released the bundle on 2026-11-12 from commit
`863f4853151bb342a46eefa57c31cb2d46e17cff`. The workflow was dispatched on
`main` with the bundle name and the full commit. No application, image or chart
release was involved. The tag is `bundle/konstapel-privileged-containers/v0.1.0`.
The GitHub release carries the rendered notes.

| | |
| --- | --- |
| Repository | `ghcr.io/backend-bunny/bundles/konstapel-privileged-containers` |
| Manifest digest | `sha256:1a2ca25a4856868170fc0059e0e1c8721c6543d9c28c5f07520ba8cdd91f88f8` |
| Content digest | `sha256:791b6e4a006101c5dd676e3c005bd4452d14892554d7c7f336171eace33457c8` |
| Signer | `https://github.com/backend-bunny/Konstapel/.github/workflows/bundle-release.yml@refs/heads/main` (issuer `https://token.actions.githubusercontent.com`) |
| Trust root | embedded public-good root, revision `sha256:6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66` |

The check was run anonymously after the release, from a machine with no registry
credentials, with the pinned Cosign v3.1.3 and the production verifier. The
commands are:

```sh
ref=ghcr.io/backend-bunny/bundles/konstapel-privileged-containers@sha256:1a2ca25a4856868170fc0059e0e1c8721c6543d9c28c5f07520ba8cdd91f88f8
id=https://github.com/backend-bunny/Konstapel/.github/workflows/bundle-release.yml@refs/heads/main
iss=https://token.actions.githubusercontent.com
cosign verify "$ref" --certificate-identity "$id" --certificate-oidc-issuer "$iss" > signature.json
jq -e --arg digest "${ref#*@}" 'type == "array" and any(.[]; .critical.type == "https://sigstore.dev/cosign/sign/v1" and .critical.image."docker-manifest-digest" == $digest)' signature.json > /dev/null
cosign verify-attestation "$ref" --type slsaprovenance1 --certificate-identity "$id" --certificate-oidc-issuer "$iss"
bundlerelease verify-release -name konstapel-privileged-containers -digest sha256:1a2ca25a4856868170fc0059e0e1c8721c6543d9c28c5f07520ba8cdd91f88f8
```

Both Cosign commands pass. The same signature checked against another identity
is refused. `cosign tree` lists the signature, the provenance and the
publication record as referrers.

`verify-release` reports status `complete`. The report shows these items:

- The referrers, retrieved through the OCI tag-schema fallback (ghcr.io does
  not serve the referrers API).
- The source and workflow commit, both
  `863f4853151bb342a46eefa57c31cb2d46e17cff`.
- The source rule revision
  `sha256:0812f19fc13d0ff42bba7420c2111c81ca9a87dbe11740be79c7e56f5184dcd8`.

The first dispatch with an abbreviated commit was refused by validation before
any tag or upload, as designed.

[Walkthrough: audit with the official signed bundle](integration/bundle-audit-walkthrough.md)
uses this release end to end on a disposable cluster. It starts with the
sources ConfigMap and ends with an assessment package that names this digest.
The released 0.2.0
controller and charts consume it too. See
[Verified against the released 0.2.0 controller](#verified-against-the-released-020-controller).

Its private mirror is verified through the production verifier in
[Official release and its private mirror](#official-release-and-its-private-mirror).
Live runtime acceptance (`bundles:acceptance`) is still outstanding for this
release.

### What has and has not been verified

These items are verified locally:

- Every publication safeguard above against an in-process registry with fault
  injection, in both referrer listing modes. The fault injection covers these
  cases:
  - Failed, dropped, throttled and hung requests.
  - Partial states.
  - Concurrent and moved tags.
  - Eventual and mismatching read-back.
  - Private packages.
  - Echoed credentials.
  - Racing publishers.
- The happy path, idempotent rerun, conflict refusal and proof completion. Also
  recovery through a fault-injecting TLS proxy and the anonymous read-back
  failure. These checks ran against the real registries of the
  [compatibility suite](#real-registry-compatibility).

The real `kyverno test` runs the fixtures of the official bundle against the
frozen layer.

These items for signing and release verification are verified locally:

- `publish.Completer` against the in-process registry:
  - Only missing kinds are signed.
  - The signature comes before the attestation, by digest.
  - A rerun after a failed attestation adds only the attestation.
  - Nothing is signed twice.
  - These inputs are refused before anything is signed:
    - Another digest.
    - Bytes of another repository.
    - A tampered record.
    - A wrong size.
    - A tag.
    - A repository with a tag.
- The real Cosign CLI in key mode against both real registries (see
  [Real-registry compatibility](#real-registry-compatibility)), followed by
  `release.VerifyRelease`. These cases are covered:
  - Publish, sign and attest.
  - Anonymous verification under a test rule.
  - Recovery of a missing attestation.
  - Refusal of another subject.
  - Refusal of a release that anonymous consumers cannot read.
- The output of the provenance generator is signed by Cosign and accepted by
  the verifier. It records an older source commit and a newer workflow commit
  apart. The verifier refuses wrong builders, tests, records and a confused
  source (`internal/bundle/verify/testdata/release`).
- The Cosign wrapper with a fake executable. The tests cover these items:
  - The exact argv (digest only, fixed flags, key reference never key
    material).
  - The environment allowlist:
    - No `COSIGN_REPOSITORY`, `GITHUB_TOKEN` or registry token.
    - OIDC variables only for keyless.
    - The key password only for key mode.
  - The temporary Docker config (mode 0600, removed).
  - The redaction of tokens and passwords from errors and logs.
  - Timeouts.
  - Refusals before anything runs.
- Keyless argument construction.
- The run identity derived from the GitHub environment.
- The pre-signing rule check.
- The equality of `bundles/official-sources.yaml` with the identity and builder
  of the workflow.
- The check of `verify-release` refuses real keyless Cosign proofs that another
  workflow of this repository (`publish.yml`) made. It refuses them under the
  official rule.
- The structure of the workflow:
  - Permissions per job.
  - `id-token` only on the publish job.
  - Step order.
  - No secrets on command lines.
  - Independence from the application release workflows.

These items are not verified, because only a real GitHub run can verify them:

- Keyless signing itself (the OIDC token exchange, a Fulcio certificate whose
  identity is the workflow on `main`, Rekor and timestamp evidence from the
  public-good instance).
- The acceptance of those proofs by `verify-release` with the embedded root.
- The workflow on GitHub (it was not dispatched).
- The `ghcr.io` package creation, permissions and visibility steps above.
- The writes of Cosign to `ghcr.io` with the job token.
- Artifact download across re-run attempts.
- Any write to `ghcr.io`.
- The creation or editing of the release by the GitHub CLI with the job token
  (including that `--verify-tag` and `--latest=false` behave as documented).

Keyless proofs that the other workflow of this repository made with the same
Cosign version verify offline (`internal/bundle/verify/testdata/ghcr`). This
offline verification is the closest local evidence.

**Not implemented yet.** Live acceptance evidence for official compatibility
claims beyond the [Audit walkthrough](integration/bundle-audit-walkthrough.md).
The first official bundle is released (see
[First official release](#first-official-release-konstapel-privileged-containers-010)).
