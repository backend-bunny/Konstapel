# Image-source checks

This page tracks the image-source part (track 3) of the OpenSpec change
`expand-workload-policy-bundles`. The status is partial. Task 3.1 adds the
typed registry parameter. Task 3.2 adds the vendored upstream source, two
local checks and their tests.

Packaging, OSCAL mappings, live Audit and Deny tests and the release have the
status planned (tasks 3.3 to 3.5). No bundle, profile or binding can select
these checks yet. See the
[implementation tasks](../../openspec/changes/expand-workload-policy-bundles/tasks.md).

## Checks

| Check | Parameter | Result `fail` when |
| --- | --- | --- |
| `restrict-image-registries` | `allowedRegistries`, required | The registry of a container image is not an entry of the allowlist, or the image reference cannot be parsed. |
| `require-image-digest` | None | The image reference of a container has no `sha256` digest, or the image reference cannot be parsed. |

Each check is one `ValidatingPolicy` with one validation. Thus the engine
reports the outcome of each check independently. A profile can select one of
the two checks or both. The registry result and the digest result of one image
are two separate outcomes.

Neither check reads image signatures, provenance or vulnerability data. Refer
to [Limits](#limits).

## Registry rule

The check reads each image reference with the engine function
`parseImageReference`. It compares the value of `registry()` with the entries of
`allowedRegistries`. The two strings must be equal. There is no prefix match,
suffix match or wildcard. Thus the entry `trusted.example` does not match
`trusted.example.evil`, `evil.trusted.example` or `evil.example/trusted.example`.

**Ports.** A port is part of the registry. The entry `registry.example.com:5000`
matches only images from that port. It does not match `registry.example.com` or
`registry.example.com:5001`. The entry `trusted.example` does not match
`trusted.example:443`.

**Docker Hub.** An image without a registry has the registry `index.docker.io`.
Examples are `nginx`, `nginx:1.27`, `library/nginx` and `team/app:1`. To allow
these images, put `docker.io` or `index.docker.io` in the allowlist. The entry
`registry-1.docker.io` is a different registry.

A first part without a dot, a port or the name `localhost` is a Docker Hub
repository. Thus the image `trusted.example:5000` is the Docker Hub repository
`library/trusted.example` with the tag `5000`.

**Case.** The parser does not change the case of a registry. Allowlist entries
are lowercase. Thus an image from `TRUSTED.EXAMPLE` does not match the entry
`trusted.example`.

**Unparsable references.** The check calls `isImage` before the parse. A
reference that the engine cannot parse gives the result `fail`, not an
evaluation error.

The [targeting API](targeting-api.md#registry-authorities) gives the syntax and
the canonical form of the allowlist entries. The source policy has an empty
allowlist. Thus the check allows no registry until Konstapel renders the
profile value. The content has no default registry and no example registry.

A change of the allowlist gives a new revision of the registry check. The
revision of the digest check does not change. Refer to
[Revisions and replay](targeting-api.md#revisions-and-replay).

## Digest rule

The digest of the parsed reference must match `^sha256:[0-9a-f]{64}$`.

- A tag without a digest fails. This applies to `latest` and to version tags.
- A tag with a digest, for example `app:1.0@sha256:<digest>`, passes.
- A digest with too few or too many hexadecimal characters fails.
- A digest with uppercase hexadecimal characters or an uppercase algorithm name
  fails.
- A digest with a different algorithm, for example `sha512`, fails.
- A reference with two digests fails.

The check has no parameter. The resolver reports `InvalidConfiguration` when a
profile sets parameters for this check.

## Parser versions

The engine is Kyverno 1.19.2. It parses image references with
`go-containerregistry` v0.21.8. The controller uses `go-containerregistry`
v0.22.1 for the canonical form of allowlist entries. The two versions do not
parse these references in the same way:

| Reference | Kyverno 1.19.2 | Result |
| --- | --- | --- |
| A `sha384` or `sha512` digest | The engine cannot parse the reference. | Both checks fail. |
| A URL scheme, for example `https://trusted.example/app@sha256:<digest>` | The engine reads the registry `https:`. | The registry check fails. The digest check can pass. |

The tests in `internal/imagesources` record these differences. A Kyverno update
with a different parser makes the Kyverno CLI tests fail.

## Scope

**Workload forms.** The checks apply to Pod, ReplicationController,
Deployment, StatefulSet, DaemonSet, ReplicaSet, Job and CronJob. They read the
Pod spec or the Pod template of the workload.

**Operations.** The checks match CREATE and UPDATE of these kinds, and UPDATE
of `pods/ephemeralcontainers`. The engine evaluates an update of the ephemeral
containers against the full Pod. Thus each container image of that Pod counts.

**Containers.** Both checks read all regular, init and ephemeral containers.
Pod templates cannot have ephemeral containers.

**Linux and Windows.** A Pod or template with `spec.os.name: windows` is
outside the Linux scope. Each check then gives a raw `pass`. An assessment must
record this result as not applicable, not as Linux coverage. The registration
of the checks (task 3.3) must apply this rule.

A Pod or template without `spec.os.name` gets the Linux rules. This is a configuration convention. It
does not attest the operating system of the node.

**Namespaces.** The content has no namespace exclusion. No check has a
`namespaceSelector`, an `objectSelector`, `matchConditions` or a namespace test
in an expression. Only the selector of a `ComplianceBinding` selects the
targets. A platform namespace, for example `kube-system`, gets the same checks
when a binding selects it.

**Exception references.** Both expressions keep the upstream
`exceptions.allowedImages` reference without change. Only a Kyverno
`PolicyException` can use it. The content itself allows no image, registry or
namespace. Konstapel does not render this reference. Konstapel does not create
native exception grants yet, as for the [Linux hardening checks](linux-hardening.md).

**Network.** The checks read only the text of the workload spec. They do not
query a registry, and they use no credentials.

## Source layout

| Path | Content |
| --- | --- |
| `content/upstream/kyverno/restrict-image-registries/` | The upstream directory, byte for byte: the policy, `artifacthub-pkg.yml`, the hidden `.kyverno-test*` CLI suites and the `.chainsaw-test` fixtures. |
| `content/upstream/kyverno/LICENSE` | The Apache-2.0 license. The file at this revision has the same bytes as the file at the hardening revision. There is no upstream NOTICE file. |
| `content/image-sources/sources.json` | The source repository, revision, URLs, license, policy checksum and the checks that come from the source. |
| `content/image-sources/variants.json` | The local changes to the source, with the changed paths, the scope conventions and the rules of each check. |
| `content/image-sources/variants/` | The two checks. The annotations `compliance.erenius.io/variant-of` and `compliance.erenius.io/source-sha256` identify the source of each check. |
| `content/image-sources/SHA256SUMS` | The checksums of all the preceding files. |

The source comes from
[`kyverno/policies` at `39ad3cebdfcd9da4cd8129f36ae9b0f4016d5d27`](https://github.com/kyverno/policies/tree/39ad3cebdfcd9da4cd8129f36ae9b0f4016d5d27/best-practices-vpol/restrict-image-registries),
path `best-practices-vpol/restrict-image-registries`. The upstream policy
compares the image text with two example prefixes. Thus Konstapel does not ship
it without change.

Both checks come from this one source. The registry check replaces the two
prefix tests with the parsed-registry test. At this revision, `kyverno/policies`
has no `ValidatingPolicy` that requires a digest. Thus the digest check keeps the
scope, the variables and the exception reference of the source. Its digest test
is local. `sources.json` records this in `unsourcedSemantics`.

Each local check differs from its source only at the paths that
`variants.json` declares. The local changes are the Windows guard, the parse
guard, the registry or digest test, the parameter declaration and the policy
name. Some titles, descriptions and messages also change.

`content/SHA256SUMS` does not list the image-source files. Its sha256 is the
identity of the vendored bundle, and that bundle does not include these checks.

The image notices (`bundled-sources.json`) attribute the vendored directory to
its upstream revision. `scripts/image/go-notices.py` reads the revision from
`content/image-sources/sources.json`.

### Update the source

1. Get the new revision of `kyverno/policies` with `git fetch`.
2. Copy `best-practices-vpol/restrict-image-registries` without change.
3. Update the revision, URLs and checksum in `sources.json`.
4. Apply the declared changes to the two checks again.
5. Update the checksums in `variants.json`.
6. Make the checksum list again with the command that follows.
7. Run the tests in the next section.

```sh
{ echo content/upstream/kyverno/LICENSE
  find content/upstream/kyverno/restrict-image-registries -type f | LC_ALL=C sort
  echo content/image-sources/sources.json
  echo content/image-sources/variants.json
  find content/image-sources/variants -type f | LC_ALL=C sort
} | xargs sha256sum > content/image-sources/SHA256SUMS
sha256sum -c content/image-sources/SHA256SUMS
```

## Tests

`go test ./internal/imagesources` does these checks:

- The checksum list covers exactly the image-source files, and each checksum
  is correct. `content/SHA256SUMS` lists no image-source file.
- The source record agrees with the vendored files and the pinned revision.
- Each check is a `policies.kyverno.io/v1` `ValidatingPolicy` with one
  validation. Each check differs from its source only as declared.
- The registry check declares the parameter `allowedRegistries`. The digest
  check declares no parameter.
- The match rules are the same as in the source. No check has a namespace,
  object or condition filter.
- A table of image references agrees with `go-containerregistry`, except for
  the recorded differences.
- The resolver accepts a profile with the digest check only. It reports
  `InvalidConfiguration` for a missing, empty or malformed allowlist and for an
  injection attempt. The digest check of the same profile still applies.
- The generated CLI fixtures are current. Each subject has one expected result
  for each policy.

`task policies:test` runs the upstream CLI suites and the generated suites in
`testdata/image-sources`. The suites use engine policies that the resolver and
the renderer make for three bindings.

- `references`: one Pod for each image reference of the table. The suite uses
  an allowlist with Docker Hub, an allowlist without Docker Hub, the digest
  check of two bindings and the two source policies. The cases include
  deceptive hosts, ports, Docker Hub references, tags, digests and malformed
  references.
- `forms`: all eight workload forms with an omitted, a Linux and a Windows OS.
  The suite puts the image in a regular, init or ephemeral container. The cases
  are both checks pass, each check as the only failure and both checks fail.
  The suite also has subjects in `kube-system`.

Go models in `internal/imagesources` give the expected results. To make the
fixtures again after a change, run this command:

```sh
go test ./internal/imagesources -run TestCLIFixtures -update
```

The live Audit and Deny tests and the background reports have the status
planned (task 3.4).

## Limits

- The checks do not read image signatures, provenance or attestations.
- The checks do not scan images for vulnerabilities and do not read an SBOM.
- The digest check does not show that the digest exists in a registry. It
  does not show that a tag and a digest in one reference identify the same
  image.
- A `pass` of the registry check shows the reference in the spec. A registry
  mirror on the node can pull the image from a different host.
- The checks do not give full control coverage. The OSCAL mappings (task 3.3)
  are partial.
