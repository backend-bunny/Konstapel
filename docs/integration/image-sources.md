# Image-source checks

This page tracks the image-source part (track 3) of the OpenSpec change
`expand-workload-policy-bundles`. The status is partial. Task 3.1 added a
typed registry parameter. Task 6.1 of `enable-independent-bundle-authoring`
replaced it with the generic parameter contract. Task 3.2 adds the vendored upstream source, two
local checks and their tests. Task 3.3 packages the checks as the bundle
`konstapel-image-sources` and adds the partial OSCAL mappings.

Task 3.4 adds the live Audit and Deny tests. Task 3.5 adds the
[walkthrough with allowlist changes](image-sources-walkthrough.md) and the
release rehearsal. The release has the status planned. Nobody published the
bundle, so no profile can pin a released digest yet. See the
[implementation tasks](../../openspec/changes/expand-workload-policy-bundles/tasks.md).

Task 6.1 of `enable-independent-bundle-authoring` changed the bundle to
format v2 content with the named baseline `nist-800-53-rev5-moderate`. The
two checks now also apply to Windows workloads. The bundle needs controller
0.7.0 or later.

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
these images, put `docker.io` in the allowlist. `docker.io` is the preferred
spelling. The entry `index.docker.io` also allows these images. A CEL
expression of the policy changes the entry `docker.io` to `index.docker.io`.
The entry `registry-1.docker.io` is a different registry.

A first part without a dot, a port or the name `localhost` is a Docker Hub
repository. Thus the image `trusted.example:5000` is the Docker Hub repository
`library/trusted.example` with the tag `5000`.

**Case.** The parser does not change the case of a registry. Allowlist entries
are lowercase. Thus an image from `TRUSTED.EXAMPLE` does not match the entry
`trusted.example`.

**Unparsable references.** The check calls `isImage` before the parse. A
reference that the engine cannot parse gives the result `fail`, not an
evaluation error.

The [targeting API](targeting-api.md#registry-authorities) gives the syntax of
the allowlist entries. The parameter schema
`content/image-sources/schemas/restrict-image-registries.json` checks them.
The source policy has the reserved variable `params` with the expression
`"{}"`, so an unrendered policy allows no registry. Konstapel renders the
effective parameters of the profile into `params`. The content has no default
registry and no example registry.

Konstapel does not sort the entries. The entries as written are part of the
configuration identity. Thus a different order gives a new configuration
digest and a new revision, also when the check allows the same images. This
is acceptable for the release `0.7.0`. The schema rejects exact duplicate
entries. It does not remove them. The entries `docker.io` and
`index.docker.io` are not duplicates. Refer to
[Changes from typed parameters](targeting-api.md#changes-from-typed-parameters).

**Length limit.** An entry has at most 253 characters, with the port
included. Each label of the host name has at most 63 characters. The
253-character limit is a limitation of the Konstapel image-sources check on
the full registry authority. It is not the DNS limit for a host name. Thus
the schema can reject a valid host name with a port. For example, it rejects
a host name of 250 characters with `:5000`.

A change of the allowlist gives a new configuration digest and a new
revision of the registry check. The configuration digest of the digest check
does not change.

But a change of the allowlist is a change of the profile. Each revision includes the profile generation. Thus the digest check of the
same profile also gets a new revision. A rollback to an earlier allowlist
gives the earlier configuration digest again, but a new revision. Exception
acceptances of an earlier revision do not apply to a new revision. Refer to
[Revisions and replay](targeting-api.md#revisions-and-replay) and to the
[walkthrough](image-sources-walkthrough.md).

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
`go-containerregistry` v0.21.8. The tests in `internal/imagesources` compare
it with `go-containerregistry` v0.22.1. The controller does not parse
allowlist entries. The parameter schema checks them. The two parser
versions do not parse these references in the same way:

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

**Engine filters.** Kyverno does not evaluate the admission of a kind or a
namespace that its `resourceFilters` configuration excludes. This is a
configuration of Kyverno, not of the content.

The default values of the Kyverno chart exclude `ReplicaSet` in all
namespaces. Thus `Deny` does not reject a ReplicaSet that you create directly.
This is a limitation, not a pass. Kyverno still evaluates the admission of
each Pod of that ReplicaSet. In the live test, `Deny` rejected each Pod, and
the ReplicaSet reported `FailedCreate`. The background results show the
ReplicaSet as `fail`, but they do not show admission enforcement.

The default values also exclude the namespaces `kube-system`, `kube-public`,
`kube-node-lease` and the Kyverno namespace. The selector of a binding does
not override these filters. The live tests do not examine these namespaces.
Konstapel does not change the configuration of Kyverno. For the verified
results, the risks and an optional, tested configuration that enables
ReplicaSet admission, see
[Kyverno resource filters](../charts.md#kyverno-resource-filters).

**Containers.** Both checks read all regular, init and ephemeral containers.
Pod templates cannot have ephemeral containers.

**Linux and Windows.** The two checks apply to Windows workloads as to Linux
workloads, because an image reference does not depend on the operating
system. A Pod or template with `spec.os.name: windows`, with
`spec.os.name: linux` or without `spec.os.name` gets the same rules. No check
reads `spec.os`. Task 6.1 of `enable-independent-bundle-authoring` removed
the earlier `isWindowsPod` guard.

An assessment records the outcome of a Windows subject as applicable
evidence. A test in `internal/collector` keeps this true. The Kyverno CLI
suites and the unit tests evaluate Windows Pod manifests with passing and
failing cases. These tests are manifest tests. They do not validate a
Windows node at runtime.

The bundle keeps `scope.os` `["linux"]`. The
[host-isolation checks](host-isolation.md) stay Linux only.

**Namespaces.** The content has no namespace exclusion. No check has a
`namespaceSelector`, an `objectSelector`, `matchConditions` or a namespace test
in an expression. Only the selector of a `ComplianceBinding` selects the
targets. A platform namespace, for example `kube-system`, gets the same checks
when a binding selects it. The engine filters of Kyverno can still prevent the
evaluation in that namespace (see the engine filters above).

**Evidence and enforcement.** The OSCAL result of a check comes from the
Kyverno background policy report in the frozen capture of an assessment run.
Only the namespaces that the binding selects are in scope.

The mode `Deny`
enforces the binding at admission, but a rejection is not evidence. A
background result does not show that admission rejected a workload or will
reject it. The engine filters above apply to admission. The live tests do not
examine the namespaces that the default filters exclude.

**Exception references.** Both expressions keep the upstream
`exceptions.allowedImages` reference without change. Only a Kyverno
`PolicyException` that an administrator creates outside Konstapel can supply
images for it. The content itself allows no image, registry or namespace.

Konstapel does not render this reference and does not create a
`PolicyException`. The native exception grants of Konstapel are not available
for these checks. They wait for upstream Kyverno, as for the
[Linux hardening checks](linux-hardening.md), and each check keeps the
eligibility `Forbidden`.

No test observed the effect of `exceptions.allowedImages`. The upstream
source has no exception suite. No test examined admission, the policy report
of a cluster or a Konstapel assessment with a `PolicyException`. The
assessment counts the result that the policy report gives. No test examined
if an assessment can identify a result that an exception changed.

**Network.** The checks read only the text of the workload spec. They do not
query a registry, and they use no credentials.

## Bundle

`bundles/konstapel-image-sources/definition.json` is the source
definition of the bundle `konstapel-image-sources`, version `0.1.0`. It uses
the provider contract `konstapel-kyverno/v1`. It has two policies with one
check each. The rule ID and the check ID of a policy are the name of the policy.
Only the registry check has a parameter schema. The bundle carries the
unchanged upstream source, the licenses, the local CLI suites, the OSCAL
component definition and the pinned NIST catalog and Moderate profile.

The definition is format v2 content (`konstapel.policy.bundle/v2`). It
declares one named baseline, `nist-800-53-rev5-moderate`. The payload puts
the OSCAL documents below `content/oscal/`, for example
`content/oscal/image-sources/component-definition.json`. The component
definition has no `Framework_Short_Name` property, because the baseline name
is the C2P framework. A profile that pins this bundle must set
`spec.baseline: nist-800-53-rev5-moderate`.

**Minimum controller version.** The bundle declares the minimum Konstapel
version `0.7.0`. This is the first release that reads format v2 content and
renders the parameter `allowedRegistries` under the generic parameter
contract. Release 0.6.0 does not contain these changes.

A controller of release 0.6.0 or older cannot use the bundle. Thus the bundle
must not declare an older version.

On 2026-12-19 the code of the released controller `v0.6.0` (commit
`8f26032`) read a layer of the earlier candidate with the typed parameter.
That code verified the layer and its content.

It refused the compatibility for the controller
version `0.6.0` ("requires Konstapel 0.7.0 or later"). The same code rejected
the allowlist parameter, and it rendered the registry check with the empty
allowlist `[]` when the profile set no parameter. A person ran this check one
time. No CI workflow repeats it. That check does not apply to the format v2
content.

No release `0.7.0` exists yet. Thus no
released controller renders the parameter. The live tests run the controller
of this checkout with the version `0.7.0`.

A keyless rule in `bundles/official-sources.yaml` names the bundle. The
[permission matrix](kyverno-permission-matrix.json) covers its two policies.
A live run of `scripts/kyverno-permission-matrix.sh` on 2026-12-18 made that
matrix. A test pins this state.

Task 6.1 changed the two policy files after that run. It removed the Windows
variables and changed the CEL variables and the descriptions. The match rules
did not change. A second live run of the probe on 2026-12-22 used the changed
files. Each scenario gave the same result as the first run.

In that run, the probe set `allowedRegistries` to the registry of its own
image, and the image has a digest. Thus the image checks pass on the probe
Pods. The matrix shows the permission and readiness behavior of the policies.
It does not show the result of each check.

**The bundle has no release.** Nobody published, tagged or signed it. A release
needs a separate dispatch of the release workflow after the owner authorizes it.

### Release preparation

`TestReleaseRehearsalImageSources` (`cmd/bundlerelease`) runs the steps of
the release workflow for version `0.1.0` with disposable items only. It uses
the shared fixture of the host-isolation rehearsal. See
[Release rehearsal](../policy-bundles.md#release-rehearsal-konstapel-image-sources-010).

The manifest digest depends on the release commit. Thus the release input
is the content digest:
`konstapel-image-sources` 0.1.0 release input: content digest `sha256:85793df5ef5b41d8b20f0f2bc0a607fb999e9e0b793b7b7c07015f0476f9fa5d`.
The real release must report this content digest. Change it only together
with a reviewed change to the files that the bundle ships.

The superseded content digest of the candidate with the typed parameter is
`sha256:3e870ecac49e29b25c9e4deea4ebb5084a8280d73bc93ad732e6cf1ceface951`.
The superseded content digest of the candidate before the allowlist schema
change of 2026-12-24 is
`sha256:0bb2d14ac2877a5fa996d89454c5ae33bf4569bd628683a3c32b70e6d7eca201`.

The [release candidate](../policy-bundles.md#image-sources-release-candidate-010) gives the release
manifest, the freeze results, the checklist and the verification commands.
Publication is pending until the owner authorizes it.

**Exceptions.** The release does not enable native exceptions. The
upstream `PolicyException` files are only test input of the Kyverno CLI
suites. The bundle delivers only the two policies.

A profile keeps the default eligibility `Forbidden`. The
[walkthrough](image-sources-walkthrough.md) does not change it.
Konstapel does not create native exception grants for these checks.

A `ComplianceException` records an acceptance for one revision of one check.
`go test ./internal/exception -run ImageSources` shows that an acceptance
does not apply after a change or a rollback of the allowlist. Each new
revision needs an explicit renewal. An acceptance of one check never applies
to the other check. With an invalid allowlist, no acceptance of the registry
check is possible.

These tests examine the acceptance records only. They do not examine the enforcement of a native grant, because Konstapel creates no
native grant.

The vendored bundle does not change. `content/SHA256SUMS` and the files that
the released `konstapel-linux-hardening` versions pin keep their bytes.

## OSCAL mappings

The component definition maps each check to statements of the pinned NIST
SP 800-53 Rev 5.2.0 catalog. Each control is in the Moderate baseline that
the bundle selects. A check never maps to a whole control. Each mapping is
partial, configuration level evidence.

On 2026-12-20 the owner accepted
each mapping after a review of the exact statement text. Refer to the
[OSCAL mapping review](../../openspec/changes/expand-workload-policy-bundles/oscal-mapping-review.md).
A test compares each mapped statement with the reviewed catalog text.

| Check | `cm-6_smt.b` | `cm-7_smt.b` |
| --- | --- | --- |
| `restrict-image-registries` | yes | yes, with a condition |
| `require-image-digest` | yes |  |

The reasons for the mappings are:

- `cm-6_smt.b` (implement the configuration settings): the registry check
  reads the approved origin of an image. The digest check reads the immutable
  reference of an image. Each is one selected configuration setting of the
  workload. This is evidence that the workload implements the setting. It
  does not prove that the organization established an adequate baseline
  (`cm-6_smt.a`).
- `cm-7_smt.b` (restrict the use of software): the registry check restricts
  the use of images to approved registries. The mapping applies only when the
  organization lists software from other registries in its value of the
  parameter `cm-7_prm_2`. The check does not read that value, and it does
  not show that the organization assigned it. An allowed registry does not
  show that the organization authorized each image in it. A digest does not
  restrict which software the organization allows. Thus the digest check
  has no mapping to this statement.

A digest gives an immutable reference. It is not a signature verification,
it does not show that you can trust the publisher, and it does not give the
vulnerability status.

The component definition sets no organization-defined parameter. The
component definition does not map a check to AC-6, SI-7, SI-7(1), CM-7(2),
CM-7(5) or SR-11. The review found no supported reason for these mappings
from these checks.

The review also found no supported reason for SI-7(6),
SI-7(15), CM-14 or CM-7(4). These four controls are also outside the
Moderate baseline that this bundle selects. That fact applies to this
baseline only. It does not prohibit a mapping in a different baseline that
an administrator selects.

Each rationale in the component definition states these limits:

- The check reads image references in the configuration of the workload. It
  does not observe running containers.
- The checks do not prove authenticity, publisher trust, vulnerability
  safety or a full software inventory.
- The evidence is the result of the background policy report for the
  namespaces that the binding selects. Kyverno `resourceFilters` can exclude
  kinds and namespaces from admission. A background result does not show
  admission enforcement (see [Scope](#scope)).
- The check keeps the upstream exception reference. Konstapel creates no
  `PolicyException`, and no test observed one.
- The check applies to Windows workloads as to Linux workloads, because an
  image reference does not depend on the operating system. The tests
  evaluate Windows Pod manifests and do not validate a Windows node at
  runtime.
- The check does not establish a full control or the Moderate baseline.

The number of checks is not control credit. Each check keeps its own result.

## Binding and parameter use

A profile selects each check by name. A profile that selects the registry check
must set the parameter `allowedRegistries`. A profile that selects only the
digest check sets no parameter. The bundle has no default registry and no
example registry. Replace `<registry>` in the example with registries that you
approve.

```yaml
apiVersion: compliance.erenius.io/v1alpha1
kind: ComplianceProfile
metadata:
  name: image-sources
spec:
  bundle:
    name: konstapel-image-sources
    digest: <digest of a released bundle>
  baseline: nist-800-53-rev5-moderate
  policies:
    - name: restrict-image-registries
      parameters:
        allowedRegistries:
          - <registry>
    - name: require-image-digest
```

A `ComplianceBinding` selects the namespaces and sets the mode. Start with the
mode `Audit`. Change the mode to `Deny` after you review the evidence. A
missing, empty or malformed allowlist makes the registry check invalid. The
binding reports the error. It does not allow all registries.

The errors are the generic messages of the schema validation, for example
`does not match the pattern`.

## Source layout

| Path | Content |
| --- | --- |
| `content/upstream/kyverno/restrict-image-registries/` | The upstream directory, byte for byte: the policy, `artifacthub-pkg.yml`, the hidden `.kyverno-test*` CLI suites and the `.chainsaw-test` fixtures. |
| `content/upstream/kyverno/LICENSE` | The Apache-2.0 license. The file at this revision has the same bytes as the file at the hardening revision. There is no upstream NOTICE file. |
| `content/image-sources/sources.json` | The source repository, revision, URLs, license, policy checksum and the checks that come from the source. |
| `content/image-sources/variants.json` | The local changes to the source, with the changed paths, the scope conventions and the rules of each check. |
| `content/image-sources/variants/` | The two checks. The annotations `compliance.erenius.io/variant-of` and `compliance.erenius.io/source-sha256` identify the source of each check. |
| `content/image-sources/schemas/restrict-image-registries.json` | The parameter schema of the registry check under the parameter contract `konstapel.policy.parameters/v1`. |
| `content/image-sources/component-definition.json` | The OSCAL component definition with the partial mappings. |
| `content/image-sources/provenance.json` | The provenance record of the bundle. |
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
`variants.json` declares. The local changes are the parse guard, the
registry or digest test, the `params` variable and the policy name. Some titles, descriptions and messages also change.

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
  echo content/image-sources/component-definition.json
  echo content/image-sources/provenance.json
  echo content/image-sources/schemas/restrict-image-registries.json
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
- The bundle builds again to the same digests. It passes the shared content
  validation, which resolves each control and statement in the packaged
  catalog and Moderate profile.
- The packaged parameter schema is the shipped schema. A missing, empty or
  malformed allowlist gives an error. The digest check accepts no
  parameter.
- Each mapped statement ID is a part of the pinned catalog. It belongs to
  the mapped control and has the text that the owner accepted. Each mapped
  control is in the Moderate profile. The mapping set equals the approved
  set. The rationales state the limits of the evidence.
- The mappings equal the reviewed table. The shared validation rejects six
  broken documents.
- The bundle carries the files that `content/image-sources/SHA256SUMS` pins
  with the same bytes. The digest of the vendored bundle does not change.
- The bundle has a `definition.json` and a rule in the official sources. The
  permission matrix covers its two policies.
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
  A Windows manifest passes and fails as a Linux manifest. The suite also has
  subjects in `kube-system`. These suites do not validate a Windows node at
  runtime.

Go models in `internal/imagesources` give the expected results. To make the
fixtures again after a change, run this command:

```sh
go test ./internal/imagesources -run TestCLIFixtures -update
```

`TestLiveBundlesImageSourcesMatrix` in the `bundles` acceptance group runs
the checks with Kyverno in a disposable cluster:

- The test builds and signs the bundle and serves it from a disposable
  registry. One profile selects the two checks. The profile writes
  `allowedRegistries` as `trusted.example`, `registry.example.com:5000` and
  `trusted.example` again. Docker Hub is not in the allowlist. A Deny binding
  selects one namespace. An Audit binding with assessments selects another
  namespace.
- The cases are both checks pass, each check as the only failure and both
  checks fail. Other cases put the failing image in a second regular
  container, an init container or an ephemeral container. A Windows workload
  is also a case. No node matches the node selector of the Pods. Each
  controller has no replicas, has the `suspend` setting or selects no node.
  Thus no node pulls an image.
- Admission cases add deceptive hosts, other ports, Docker Hub references,
  tags without a digest and malformed digests. The test sends these images
  only as dry-run requests. The API server stores no object with these
  images.
- Deny: the API server rejects each of the eight workload forms of a case
  when a check fails. The rejection names exactly the failing checks. An
  update of the ephemeral containers of an existing Pod gets the same result.
  An ephemeral container with each image of the matrix fails exactly the
  checks of that image.
- The test reads the `resourceFilters` of the installed Kyverno. When they
  exclude a workload form, the test expects that Deny accepts this form and
  records it as a limit, not as a pass. The test fails when they exclude
  Pods. The Pod form and the background results stay necessary.
- Audit: the API server accepts all cases and all ephemeral container
  updates. Each case exists as each workload form before the policies. An
  ephemeral case exists as a Pod. The test makes sure that Audit does not
  remove or change these objects.
- Each rendered registry policy has the effective parameters of the profile
  in `variables.params` and records them. The digest policies have no
  parameter. Each check has its own revision.
- The scheduled run attributes each check on each subject to its own report
  result, policy, binding and revision. The run is complete, and the counts
  are exact.
- The package freezes the effective parameters with the registry check. Each
  engine policy renders again from the packaged content. The test changes the
  frozen allowlist in a copy of the capture, and Konstapel rejects that copy.
  The package replays to the same
  evaluation. Its OSCAL subjects and findings agree with the results. Each
  mapped statement has one finding.
- The test removes a sibling result, a report or fresh evidence from the
  frozen capture of the run. The affected results then become missing or
  rejected, and the run becomes incomplete. The other check keeps its result.
  A missing result is never a pass.

`TestLiveBundlesImageSourcesWalkthrough` in the `bundles` acceptance group
runs each command block of the
[walkthrough](image-sources-walkthrough.md) as written and compares the
output. Between the blocks, it examines these items:

- Each change of the profile gives both checks new revisions and new engine
  policy names. The rollback gives the first configuration digest again.
- During the rollback in `Deny` mode, the API server denies each request
  with an image that fails both checks. Each old engine policy stays until
  the new policy of its check is ready.
- The packages of the first run, the run after the change and the run after
  the rollback each keep their own allowlist and revisions. The later
  changes do not change the package of the first run.

`TestImageSourcesWalkthroughDocumentIsRunnable` keeps the page and the live
test in step without a cluster.

`TestReleaseRehearsalImageSources` runs the release steps with a
disposable registry and a key for one run only. It checks the provenance,
the signatures, a second build, the content pin, the sources and the
licenses. It also checks the controller compatibility, the parameter
contract, the shipped parameter schema and the absence of exception settings.

`go test ./internal/collector -run ImageSources` exports the same outcomes
without a cluster. The packages record their evaluation inputs and the frozen
allowlist, and they replay to the same evaluation. Missing and stale results
stay in the OSCAL subjects without an outcome. When both checks pass, no
finding claims a statement.

## Limits

- The checks do not read image signatures, provenance or attestations.
- The checks do not scan images for vulnerabilities and do not read an SBOM.
- The digest check does not show that the digest exists in a registry. It
  does not show that a tag and a digest in one reference identify the same
  image.
- A `pass` of the registry check shows the reference in the spec. A registry
  mirror on the node can pull the image from a different host.
- The checks do not give full control coverage. The OSCAL mappings are
  partial.
