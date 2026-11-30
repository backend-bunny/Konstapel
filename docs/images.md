# Container images

Konstapel uses melange to build an APK and apko to assemble a non-root Linux
amd64 image. The image packages the controller and assessment runner, C2P
provider and manifest, reviewed policy/OSCAL content, and CA certificates.
Cluster operations use Kubernetes Go clients; the image has no kubectl,
shell, or package manager.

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
Go modules, upstream source archives and license metadata; keep network access
available. Caches live under `.cache/image`.

The build exports the working tree, verifies Go module checksums, collects
licenses and vendors dependencies into a temporary directory. melange compiles
the two commands with CGO disabled and module network access disabled. Its
Wolfi Go package follows the major/minor version from `go.mod`; Wolfi's compiler
patch version can differ from the locally pinned Devbox compiler. Exact build
environment packages are recorded in `out/image/build-dependencies.json.x86_64`,
and the compiler version is included in the image. This is not a fully locked
or independently reproduced build environment.

Each build generates a temporary APK signing key and deletes the private key
after signing. Only the public key reaches apko. The committed `apko.lock.json`
pins the Wolfi runtime packages and their checksums. The freshly built local
APK is merged into a temporary build lock; configuration and package-set drift
fail the build. Image trust comes from the published digest's keyless signature.

Tests exercise real policy generation and the provider handshake, saved-evidence
conversion, absence of kubectl, non-root UID 65532, a read-only root filesystem,
no network, dropped capabilities, and embedded C2P dependencies in the SBOM.
Test containers and the temporary Docker image are removed afterwards. Build
artifacts and evidence remain under `out/image`; `task clean` preserves them.

The default working directory is `/usr/share/konstapel`. Supply an explicit
writable output path. For example, using a published digest:

```sh
docker run --rm --read-only --network none --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp \
  ghcr.io/backend-bunny/konstapel@sha256:... generate --output /tmp/generated
```

The assessment `deliver` and `acceptance` commands need an explicitly mounted
kubeconfig, an explicit context, and network access. They ignore ambient cluster
configuration and use server-side apply with field manager `konstapel-assessment`,
without forcing field conflicts. Kubeconfigs that use an external credential
helper still require that helper to be available. The `controller` command uses
standard Kubernetes client configuration, including in-cluster credentials.
No cluster credentials are bundled in the image.

## Published evidence

Pull requests build and test with read-only repository permissions. Pushes to
`main` run checks and full live acceptance; successful completion triggers
publication from that exact tested commit. The publisher rebuilds and tests,
then publishes
`ghcr.io/backend-bunny/konstapel:sha-<full-commit>`. Merging a release-please PR
also publishes `ghcr.io/backend-bunny/konstapel:X.Y.Z` from its `vX.Y.Z` tag and
adds the verified digest to the GitHub Release. Both tags use the same version
from `VERSION` in the image metadata. There is no mutable `latest` tag.
Manual publishing is restricted to the workflow on `main`; a requested release
tag must identify a published GitHub Release and a commit in `main`'s history.
Every publishing path requires successful full main-branch acceptance for its
checked-out commit, including release and manual retries.
See the [release guide](releases.md) for the review and retry workflow.

Every published digest receives:

- A keyless cosign signature using the GitHub Actions OIDC identity.
- Two SPDX SBOM attestations: apko's APK/source inventory and Syft's image scan,
  including Go modules embedded in both Konstapel commands.
- A source manifest linking APKs to recipes and pinned upstream sources, and
  Konstapel's linked Go modules to checksum-verified module archives.
- A license notices attestation containing deduplicated full texts. It includes
  Konstapel's `LICENSE`/`NOTICE`, Go module license files, Go's license, shipped
  policy/NIST licenses, APK source notices, and notices from vendored Go sources
  in upstream APK archives. Original Konstapel dependency texts also ship under
  `/usr/share/doc/konstapel`, alongside source files collected by `go-licenses`.
- GitHub build provenance bound to the published digest.

`go-licenses` identifies licenses in the packages used by the two commands;
ambiguous multiple matches retain their texts and `NOASSERTION` rather than
inventing a combined license expression. Syft also searches module sources for
license metadata. Unknown fields remain visible. Missing collected Go license
texts, unpinned sources, or a package with no notice or canonical license text
fail the build. Canonical-only APK notices are explicitly reported in the build
log and `out/image/notices.md`.

The controller links the bundle resolver (see
[controller wiring](policy-bundles.md#controller-wiring)), which adds about
44 Go modules (sigstore-go, rekor, go-tuf, certificate-transparency-go,
go-openapi, oras-go, go-containerregistry, OpenTelemetry and others). Three of
them ship a root `LICENSE` that is only the Apache-2.0 standard notice, which
`go-licenses` cannot classify: `github.com/in-toto/in-toto-golang` v0.11.0,
`github.com/in-toto/attestation` v1.2.0 and
`github.com/cyberphone/json-canonicalization`
v0.0.0-20241213102144-19d51d7fe467. `scripts/image/go-notices.py` handles
exactly those versions through its `LICENSE_OVERRIDES` table: they are passed
to `go-licenses` with `--ignore`, their notice is copied from the module
archive (whose `h1:` hash is recomputed and compared with `go.sum`) and must
match the pinned sha256, the full Apache-2.0 text ships beside it as
`LICENSE-Apache-2.0.txt`, and `bundled-sources.json` records the override and
its reason under `licenseOverride`. The script fails for every other module
whose license is unknown or unreported, for a listed module at another
version, for a changed `LICENSE`, and for a module that merely shares an
override's path prefix.

To review a version bump of an overridden module: download the new version
(`go mod download -json <module>@<version>`), read its `LICENSE`, `NOTICE` and
any other license files in the archive, confirm the license is still
Apache-2.0 (and that no NOTICE needs shipping), then update the version and the
`LICENSE` sha256 in `LICENSE_OVERRIDES` in one reviewed change. If the new
version ships the full license text, `go-licenses` identifies it and the entry
should be removed instead. `scripts/ci/test_go_notices.py` (run by
`task test`) covers the table and the failure cases.

The OCI license label describes Konstapel's own Apache-2.0 code. It does not
relicense the bundled dependencies or NIST content. See [LICENSE](../LICENSE),
[NOTICE](../NOTICE), and the published per-package evidence.

## Verify

Both image workflows show expandable dependency/license inventories, pinned
sources and license notices in the GitHub Actions job summary. The publishing
summary also reports verification status and provides commands containing the
actual published digest. Downloadable evidence remains available as an artifact.

Use the digest printed in the publishing job summary:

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

`cosign verify` alone is not enough: Cosign up to 3.1.3 also verified the publisher's
attestations (SBOMs, sources, notices, build provenance) as signatures and
printed every verified payload, so an image carrying only attestations passed
it; the pinned 3.1.6 rejects such an image, and the check below stays for
older Cosign versions you may run. The `jq` check requires the `cosign sign` signature itself: a verified
payload whose type is `https://sigstore.dev/cosign/sign/v1` and whose subject is
exactly `$IMAGE`'s digest. Attestations are verified separately by
`cosign verify-attestation` and `gh attestation verify`.

The publish workflow runs these verification checks itself, including the source
manifest attestation, with the same `jq` filter in
`scripts/image/verify-signature-payload.sh`; the chart release workflow
(`charts.yml`) applies it to the controller image the charts pin and, through
`scripts/charts/attest.py`, to each chart's own OCI subject; the chart release
notes quote it after each chart's `cosign verify`. Signing and OIDC
attestations require GitHub Actions and are not emulated by a local dry run.

## Dependency refresh

Renovate updates Devbox tools, Go modules and GitHub Actions. Runtime APK locks
use a separate Monday workflow, matching container-dropshipping: it runs
`task image:lock`, tests, and opens or updates `chore/image-lock-refresh`.
It opens the PR with the [automation App](releases.md#automation-app) token
when the App is configured, so the PR's required checks run normally. Without
the App it falls back to `GITHUB_TOKEN` and dispatches both check workflows.
The PR's own runs then wait for maintainer approval, and the repository must
allow GitHub Actions to create PRs.
Merging the reviewed refresh PR publishes the updated image.

For a manual refresh, run `task image:lock` and `task image:test`, review the
`apko.lock.json` diff and resulting evidence, then include the lock in a PR.
The lock refresh never publishes directly.

## Tooling provenance

The scripts are adapted from these Apache-2.0 sources:

- `scripts/image/lockfile.py` and the build/publish pattern:
  [talos-nyckelpiga](https://github.com/backend-bunny/talos-nyckelpiga/tree/3505994c1009ac01f5f0cc526b82468c94e3ab4c).
- `scripts/image/sources.py` and `scripts/image/notices.py`:
  [container-dropshipping](https://github.com/backend-bunny/container-dropshipping/tree/fb70fff1db04661077001c7bee1253921897b93a).
  Konstapel adds notices shipped by Go modules and harvests upstream vendored Go
  notices as well as the source archive's root notices.
- `scripts/image/licenses/GO-LICENSE` is the unmodified
  [Go license at go1.25.12](https://github.com/golang/go/blob/go1.25.12/LICENSE).
