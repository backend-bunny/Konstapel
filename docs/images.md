# Container images

Konstapel uses melange to build an APK and apko to assemble a non-root Linux
amd64 image. The image packages the controller and assessment runner, C2P
provider and manifests, reviewed policy/OSCAL content, and CA certificates.
The second manifest is the Trivy package reader. It converts retained Trivy
packages only ([Trivy package reader](assessment-providers.md#trivy-package-reader)).
Cluster operations use Kubernetes Go clients. The image has no kubectl,
shell, or package manager.

The image `konstapel` program is the service build `cmd/konstapel-service`.
It is not the native CLI. It keeps the `controller`, `download-server`,
prototype and user commands.

The controller excludes interactive CLI functionality. The image has no
command tree, completion files, completion adapter, native CLI or kubectl
plugin. It has no bundle authoring commands. Kubernetes libraries link Cobra into the controller through one
reviewed path. The image test accepts Cobra only through that path. See the
[service build boundary](development.md#service-build-boundary).

## Build and test

Enter the [development environment](development.md), then run:

```sh
task image:build
task image:test
task image:publish-dry-run
```

melange uses bubblewrap and requires unprivileged user namespaces. The setup
action enables these on disposable Ubuntu CI runners. Docker is required only
for container smoke tests and the publish digest lookup. Builds download APKs,
Go modules, upstream source archives and license metadata. Keep network access
available. Caches are in `.cache/image`.

The build exports the working tree, verifies Go module checksums, collects
licenses and vendors dependencies into a temporary directory. melange compiles
the two commands with CGO disabled and module network access disabled. Its
Wolfi Go package follows the major/minor version from `go.mod`. The patch version
of the Wolfi compiler can differ from the locally pinned Devbox compiler. The
build records the exact build environment packages in
`out/image/build-dependencies.json.x86_64`. The image includes the compiler
version. This is not a fully locked or independently reproduced build
environment.

Each build generates a temporary APK signing key and deletes the private key
after signing. Only the public key reaches apko. The committed `apko.lock.json`
pins the Wolfi runtime packages and their checksums. The build merges the freshly
built local APK into a temporary build lock. Configuration and package-set drift
fail the build. Image trust comes from the keyless signature of the published
digest.

The tests run real policy generation and the provider handshake. They check
saved-evidence conversion, absence of kubectl, non-root UID 65532, a read-only
root filesystem, no network, dropped capabilities, and embedded C2P dependencies
in the SBOM. The tests remove the test containers and the temporary Docker image
afterwards. Build artifacts and evidence remain under `out/image`. `task clean`
preserves them.

The tests also check the entrypoint, the version, the help of each command
and the build information of each Go executable.

The default working directory is `/usr/share/konstapel`. Supply an explicit
writable output path. For example, with a published digest:

```sh
docker run --rm --read-only --network none --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp \
  ghcr.io/backend-bunny/konstapel@sha256:... generate --output /tmp/generated
```

The assessment `deliver` and `acceptance` commands need an explicitly mounted
kubeconfig, an explicit context, and network access. They ignore ambient cluster
configuration. They use server-side apply with field manager
`konstapel-assessment` and do not force field conflicts. Kubeconfigs that use an
external credential helper still require that helper to be available. The
`controller` command uses standard Kubernetes client configuration, including
in-cluster credentials. The image bundles no cluster credentials.

## Published evidence

Pull requests build and test with read-only repository permissions. Pushes to
`main` run checks and full live acceptance. Successful completion triggers
publication from that exact tested commit. The publisher rebuilds and tests, then
publishes `ghcr.io/backend-bunny/konstapel:sha-<full-commit>`.

When you merge a release-please PR, the workflow also publishes
`ghcr.io/backend-bunny/konstapel:X.Y.Z` from its `vX.Y.Z` tag. It adds the
verified digest to the GitHub Release. Both tags use the same version from
`VERSION` in the image metadata. There is no mutable `latest` tag.

Only the workflow on `main` can publish manually. A requested release tag must
identify a published GitHub Release and a commit in the history of `main`. Every
publishing path requires successful full main-branch acceptance for its
checked-out commit, including release and manual retries. See the
[release guide](releases.md) for the review and retry workflow.

Every published digest receives:

- A keyless cosign signature that uses the GitHub Actions OIDC identity.
- Two SPDX SBOM attestations: the APK/source inventory of apko and the image scan
  of Syft. They include Go modules embedded in both Konstapel commands.
- A source manifest. It links APKs to recipes and pinned upstream sources. It
  also links the Go modules that the Konstapel commands link to checksum-verified
  module archives.
- A license notices attestation. It contains deduplicated full texts. It includes
  the `LICENSE`/`NOTICE` of Konstapel, Go module license files, the license of Go
  and shipped policy/NIST licenses. It also includes APK source notices and
  notices from vendored Go sources in upstream APK archives. The original dependency texts of Konstapel
  also ship under `/usr/share/doc/konstapel`, together with source files that
  `go-licenses` collects.
- GitHub build provenance bound to the published digest.

`go-licenses` identifies licenses in the packages that the two commands use.
Ambiguous multiple matches retain their texts and `NOASSERTION`. `go-licenses`
does not invent a combined license expression for them. Syft also searches module sources for license
metadata. Unknown fields remain visible.

Missing collected Go license texts, unpinned sources, or a package with no notice
or canonical license text fail the build. The build reports canonical-only APK
notices explicitly in the build log and `out/image/notices.md`.

The controller links the bundle resolver (see
[controller wiring](policy-bundles.md#controller-wiring)). The resolver adds about
44 Go modules (sigstore-go, rekor, go-tuf, certificate-transparency-go,
go-openapi, oras-go, go-containerregistry, OpenTelemetry and others). Three of
them ship a root `LICENSE` that is only the Apache-2.0 standard notice. `go-licenses`
cannot classify this notice. The three modules are `github.com/in-toto/in-toto-golang`
v0.11.0, `github.com/in-toto/attestation` v1.2.0 and
`github.com/cyberphone/json-canonicalization`
v0.0.0-20241213102144-19d51d7fe467.

`scripts/image/go-notices.py` handles exactly those versions through its
`LICENSE_OVERRIDES` table. It passes them to `go-licenses` with `--ignore`. It
copies their notice from the module archive. It recomputes the `h1:` hash of the
archive and compares it with `go.sum`. The notice must match the pinned sha256.
The full Apache-2.0 text ships beside it as `LICENSE-Apache-2.0.txt`.
`bundled-sources.json` records the override and its reason under
`licenseOverride`.

The script fails in these cases:

- A module that has an unknown or unreported license, other than the three modules.
- A listed module at another version.
- A changed `LICENSE`.
- A module that merely shares the path prefix of an override.

To review a version bump of an overridden module, do these steps:

1. Download the new version (`go mod download -json <module>@<version>`).
2. Read its `LICENSE`, `NOTICE` and any other license files in the archive.
3. Check that the license is still Apache-2.0 and that no NOTICE needs shipping.
4. Update the version and the `LICENSE` sha256 in `LICENSE_OVERRIDES` in one
   reviewed change.

If the new version ships the full license text, `go-licenses` identifies it. You should then remove the
entry instead. `task test` runs `scripts/ci/test_go_notices.py`. This
test covers the table and the failure cases.

The image also ships the vendored policy and OSCAL content in `content/`.
`scripts/image/go-notices.py` writes one `bundled-sources.json` entry for each
upstream repository revision of that content. It reads the revisions from
`content/provenance.json` and from each `content/*/sources.json`. Each entry
names its license file and the vendored directories in `contentPaths`. The
script fails when a file in `content/upstream` has no provenance record. It
also fails when a record has no commit, no license file or an empty directory.

The OCI license label describes Konstapel's own Apache-2.0 code. It does not
relicense the bundled dependencies or NIST content. See [LICENSE](../LICENSE),
[NOTICE](../NOTICE), and the published per-package evidence.

## Verify

Both image workflows show expandable dependency/license inventories, pinned
sources and license notices in the GitHub Actions job summary. The publishing
summary also reports verification status and provides commands that contain the
actual published digest. Downloadable evidence remains available as an artifact.

Use the digest that the publishing job summary shows:

```sh
IMAGE=ghcr.io/backend-bunny/konstapel@sha256:...
IDENTITY='^https://github.com/backend-bunny/Konstapel/\.github/workflows/(publish|release-please)\.yml@refs/heads/main$'
cosign verify "$IMAGE" --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com > signature.json
jq -e --arg digest "${IMAGE#*@}" 'type == "array" and any(.[]; .critical.type == "https://sigstore.dev/cosign/sign/v1" and .critical.image."docker-manifest-digest" == $digest)' signature.json
cosign verify-attestation "$IMAGE" --type spdxjson \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify-attestation "$IMAGE" \
  --type https://github.com/backend-bunny/Konstapel/notices/v1 \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify "oci://$IMAGE" --repo backend-bunny/Konstapel
```

`cosign verify` alone is not enough. Cosign up to 3.1.3 also verified the
attestations of the publisher (SBOMs, sources, notices, build provenance) as
signatures. It printed every verified payload. An image that carried only
attestations therefore passed it. The pinned 3.1.6 rejects such an image. The
check below stays for older Cosign versions that you may run.

The `jq` check requires the `cosign sign` signature itself. It requires a
verified payload whose type is `https://sigstore.dev/cosign/sign/v1` and whose
subject is exactly the digest of `$IMAGE`. `cosign verify-attestation` and
`gh attestation verify` verify attestations separately.

The publish workflow runs these verification checks itself, including the source
manifest attestation. It uses the same `jq` filter in
`scripts/image/verify-signature-payload.sh`. The chart release workflow
(`charts.yml`) applies the filter to the controller image that the charts pin.
Through `scripts/charts/attest.py`, it also applies the filter to the OCI subject
of each chart. The chart release notes quote the filter after the `cosign verify`
of each chart.

Signing and OIDC attestations require GitHub Actions. A local dry
run does not emulate them.

## Dependency refresh

Renovate updates Devbox tools, Go modules and GitHub Actions. A separate Monday
workflow updates the runtime APK locks. This workflow matches
container-dropshipping. It runs `task image:lock`, tests, and opens or updates
`chore/image-lock-refresh`.

The workflow opens the PR with the [automation App](releases.md#automation-app)
token when the App is configured. The required checks of the PR then run normally.

Without the App it falls back to `GITHUB_TOKEN` and dispatches both check
workflows. The own runs of the PR then wait for maintainer approval. The
dispatched `test` run reports the required checks on the PR. Refer to
[bot pull requests](releases.md#bot-pull-requests). The repository must allow
GitHub Actions to create PRs. If you merge the reviewed
refresh PR, the workflows publish the updated image.

For a manual refresh, do these steps:

1. Run `task image:lock` and `task image:test`.
2. Review the `apko.lock.json` diff and the resulting evidence.
3. Include the lock in a PR.

The lock refresh never publishes directly.

## Tooling provenance

The project adapted the scripts from these Apache-2.0 sources:

- `scripts/image/lockfile.py` and the build/publish pattern:
  [talos-nyckelpiga](https://github.com/backend-bunny/talos-nyckelpiga/tree/3505994c1009ac01f5f0cc526b82468c94e3ab4c).
- `scripts/image/sources.py` and `scripts/image/notices.py`:
  [container-dropshipping](https://github.com/backend-bunny/container-dropshipping/tree/fb70fff1db04661077001c7bee1253921897b93a).
  Konstapel adds notices that Go modules ship. It also harvests upstream vendored
  Go notices and the root notices of the source archive.
- `scripts/image/licenses/GO-LICENSE` is the unmodified
  [Go license at go1.25.12](https://github.com/golang/go/blob/go1.25.12/LICENSE).
