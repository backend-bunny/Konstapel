# Releases

Release-please maintains one `chore: release X.Y.Z` pull request from Conventional
Commits on `main`. It follows the workflow of talos-nyckelpiga. The release PR
updates `VERSION`, `CHANGELOG.md`, the melange package version, the `version` and
`appVersion` of both Helm charts, and the manifest of release-please. Review and
merge that PR when a version is ready to ship. When release-please creates or
updates the release PR, it does not publish a version tag.

The `simple` release strategy keeps the application version of Konstapel in
`VERSION`. The Go version in `go.mod` remains the compiler requirement. Local
builds and image builds check that `VERSION` matches `melange.yaml` and both
charts (`charts/konstapel-crds`, `charts/konstapel`). See [Helm charts](charts.md)
for the charts. The generated C2P provider manifest and OCI version annotation
read `VERSION` as well.

The initial application version is `0.1.0`. The release-please manifest starts at
`0.0.0` because no versioned release exists yet. Release-please owns subsequent
manifest changes. Do not manually synchronize that historical baseline with
`VERSION` before the first release PR. The bootstrap commit marks the fresh start
of the project. The initial changelog therefore excludes work from the previous
codebase.

A dispatched workflow releases policy bundles separately. Each bundle has its own
versions and `bundle/<name>/vX.Y.Z` tags. The workflow does not involve
release-please, `VERSION`, the image or the charts. It publishes write-once to
`ghcr.io/backend-bunny/bundles/<name>`. See
[Release a bundle](policy-bundles.md#release-a-bundle). That section includes the
one-time package visibility steps for owners, retries and conflicts.

## Commit conventions

PR titles must use Conventional Commits because the repository normally squash
merges them. Use `feat:` for features, `fix:` for fixes, and `!` or a
`BREAKING CHANGE:` footer for breaking changes. While the version is below 1.0,
features and breaking changes advance the minor version. Fixes advance the
patch version. Build/image changes and dependency changes appear in the
changelog. The changelog hides documentation, CI and housekeeping changes.

## Publishing

After the maintainer merges the release PR, release-please creates the `vX.Y.Z`
tag and GitHub Release. It calls the reusable publishing workflow directly. This
workflow waits for full main-branch acceptance of the tagged commit. Then it
builds, tests, publishes the commit and `X.Y.Z` image tags, signs and attests the
image, and verifies its evidence. A final job adds the digest to the GitHub
Release. It does not replace the generated changelog or user-written notes.

Ordinary pushes to `main` publish commit-tagged images after the `test` workflow
completes successfully. The publisher checks out the exact commit of that run,
even if a newer commit is on `main`. Automatic, release, and manual publishing all
verify that `checks`, `acceptance`, and every `acceptance-live (<group>)` job
declared in `scripts/acceptance-groups.json` succeeded in the matching main-branch
run. Missing, duplicate, failed, cancelled, or skipped group jobs block
publication, even if the aggregate gate passed. PR runs cannot authorize
publication.

Release/manual publishing waits up to 90 minutes for that existing run instead of
starting another acceptance cluster. A release merge can therefore build the same
commit in both workflows. Publication is serialized. Consumers should pin the
digest that the release notes or job summary show. See the
[image guide](images.md) for SBOMs, license notices and verification commands. The
trusted signing identities cover the publishing workflow and its release-please
caller on `main`.

Publishing uses `GITHUB_TOKEN`. It needs no personal access token or signing
secret. Release-please invokes publishing, and it does not depend on a tag-push
event. Release PR updates use the [automation App](#automation-app) token when
it is configured. Otherwise release-please falls back to `GITHUB_TOKEN`, and the
repository must allow GitHub Actions to create PRs.

With the `GITHUB_TOKEN` fallback, GitHub holds the `pull_request` runs of the
release PR at **Approval required** (`action_required`). Release-please also
dispatches `test` and `image` on the release branch. Those dispatched runs report
on the PR head commit.

GitHub does not count `workflow_dispatch` runs toward the required `checks` and
`acceptance` gates of the PR. The release PR therefore shows no checks and stays
blocked until a maintainer approves the held `test` and `image` runs for the
current head commit. Merge only once their checks pass. Do not substitute
main-branch runs or the dispatched runs for them.

To retry image publication for an existing release, run the `publish` workflow
on `main` with its `tag` input set to `vX.Y.Z`. The workflow verifies the version,
release existence and ancestry of the tag before publishing. If acceptance
failed, rerun the failed main-branch `test` workflow first, then retry
publication. An old tag without the current full-acceptance job evidence cannot
be published through this gate.

If you re-run the failed jobs in the original release-please workflow, you also
retry the release notes update. If you re-run release-please from scratch after a
release already exists, it may only update the next release PR.

## Automation App

GitHub holds the `pull_request` runs at approval required for PRs that a
workflow creates or updates with `GITHUB_TOKEN`. Release-please and the image
lock refresh (`lock-refresh`) therefore open their PRs with an installation token
from a repository-owned GitHub App. Runs for the same-repository branches of the
App start normally and report the required checks on the PR head commit. Both
workflows use the App only when the `KONSTAPEL_AUTOMATION_APP_CLIENT_ID`
repository variable is set. Without it they keep the `GITHUB_TOKEN` fallback
described above.

The repository owner enables it with these steps:

1. Create a GitHub App owned by the repository owner account. Disable the
   webhook. Limit the installation to this account.
2. Grant it these repository permissions only: **Contents** read and write,
   **Pull requests** read and write, and **Metadata** read (mandatory). It needs
   no organization or account permissions, no **Workflows** permission and no
   event subscriptions.
3. Install it on **only** `backend-bunny/Konstapel`.
4. Generate a private key. Store it as the Actions repository secret
   `KONSTAPEL_AUTOMATION_APP_PRIVATE_KEY`. Then delete the downloaded copy.
5. Set the client ID of the App as the Actions repository variable
   `KONSTAPEL_AUTOMATION_APP_CLIENT_ID`.

The job requests a token limited to `contents: write` and
`pull-requests: write` for this repository. The token is revoked when the job
ends. The App has no bypass on the `main` ruleset, so its PRs need the same
`checks` and `acceptance` gates as any other. Without the **Workflows**
permission it cannot change files under `.github/workflows`.

Runs already held for an existing release PR still need one approval. Once
release-please next updates the PR with the App token, check that its
`pull_request` runs start without approval. To roll back, delete the variable. To
rotate the key, generate a new one, replace the secret and delete the old key in
the App settings.

Renovate PRs come from the hosted Renovate GitHub App, so their runs already
start without approval and need no change.

## Chart publication

After the workflow publishes and verifies the image, release-please calls the
reusable `charts` workflow (`.github/workflows/charts.yml`) with the tag and the
image digest. Its three jobs run in order. Any failure stops the publication:

1. **freeze** first checks the release target in the same way as image
   publishing. It also verifies the signature of the image under the image
   identity. It then packages both charts with `charts:package`. It attaches
   `konstapel-crds-X.Y.Z.tgz`, `konstapel-X.Y.Z.tgz` and `publication.json` to the
   GitHub Release. A retry downloads those assets and verifies them instead of
   packaging again.
2. **acceptance** requires the full main-branch acceptance for the tagged commit
   (`scripts/ci/require-acceptance.py`). Image publishing does the same. This
   covers the groups that install no chart. It then runs `charts:acceptance` on
   the downloaded frozen archives. It uses the released image, pulled by digest.
   It runs every release-required group (`charts` and `availability`, as listed
   at the tag) on its own disposable cluster. The job summary lists the result of
   each group. The job uploads sanitized evidence (no kubeconfigs, test binaries,
   rendered chart manifests or node logs) even on failure. Only a
   `chart-acceptance.json` in which every required test passed for exactly those
   inputs lets the next job run.
3. **publish**:
   1. pushes the archives write-once (`scripts/charts/publish.py`).
   2. signs each OCI subject and attaches a chart-inputs attestation. The
      attestation records `publication.json` and the acceptance record
      (`scripts/charts/attest.py sign`).
   3. adds GitHub build provenance for each subject.
   4. verifies everything remotely. The remote verification covers these items:
      - The signatures. The `cosign verify` output of each subject must include
        a `cosign sign` payload for its digest
        (`scripts/image/verify-signature-payload.sh`).
      - The attestation predicate. It has the source commit, tag, image digest,
        archive checksum, and an acceptance record. The acceptance record passes
        the checks of the publisher against the release-required groups and
        tests at the source commit.
      - The provenance.
      - The image signature.
      - A pull of each subject by digest yields the frozen archive bytes.
   5. attaches `charts-release.json` to the release.

The release-notes job then adds a chart block next to the image block. The block
shows both OCI subjects with their digests and archive checksums. It also shows
copyable commands.

The commands verify the signature and the payload of each
subject. They verify the chart-inputs attestation. They pull the subject by
digest, check the archive checksum and install that file. If you rerun the job, it replaces
only that block.

Ordinary pushes to `main` publish no charts. Pull requests run the same
`charts`, `monitoring`, `availability` and `external-providers` acceptance groups
(with an image built from the pull request). They never sign or write to the chart
registry.

**Trust identities.**

| Subject | Signed by (certificate identity) | Issuer |
| --- | --- | --- |
| `ghcr.io/backend-bunny/konstapel@sha256:…` (image) | `https://github.com/backend-bunny/Konstapel/.github/workflows/(publish\|release-please).yml@refs/heads/main` | `https://token.actions.githubusercontent.com` |
| `ghcr.io/backend-bunny/charts/konstapel-crds@sha256:…`, `ghcr.io/backend-bunny/charts/konstapel@sha256:…` | `https://github.com/backend-bunny/Konstapel/.github/workflows/(charts\|release-please).yml@refs/heads/main` | `https://token.actions.githubusercontent.com` |

A valid signature by any other identity does not satisfy verification. An
attestation alone does not satisfy it either. `cosign verify` up to Cosign 3.1.3
also accepted the attestations of the publisher as signatures (the pinned 3.1.6
rejects them). Chart and image verification therefore require a verified payload
of type `https://sigstore.dev/cosign/sign/v1` for the digest of the subject
([images](images.md#verify)). This keeps them safe for older Cosign versions.

The chart-inputs attestation (`https://github.com/backend-bunny/Konstapel/chart-inputs/v1`)
must name the released source commit, image digest and archive checksum. It must
also carry the release acceptance record with a `pass` for every test of every
release-required group at that commit. `attest.py sign` refuses a record that the
publisher would refuse, and `attest.py verify` checks it again. Provenance for
the archive file alone is not accepted. The subject is the OCI manifest digest.

**Retries and partial publication.** The two registries cannot be written
atomically, so each step is safe to repeat. To resume, run the `charts`
workflow on `main` with the release tag:

| Interrupted after | A retry |
| --- | --- |
| freezing (assets attached) | reuses the attached archives and manifest. It never repackages |
| a partial asset upload, with nothing published | discards the incomplete assets and freezes again |
| pushing one chart | finds that version byte-identical and pushes only the other |
| signing or attesting one subject | skips what already verifies under the release identity and adds the rest |
| publishing, with different bytes already at that version | stops. A released version is never replaced |
| publishing, with frozen assets missing | stops with a diagnostic instead of rebuilding a replacement |

A release is complete only when `charts-release.json` is attached and the
notes show the chart block. If acceptance failed, fix the cause, rerun the
failed main-branch `test` workflow if needed, and run `charts` again with
the tag. The frozen inputs and the image stay the same.

**Image and CRD provenance.** The image keeps its own SBOMs, notices,
signature and provenance (see [Images](images.md#verify)). The runtime chart
references the image only by digest. The templates of the CRD chart are generated
from `config/crd/bases`. `publication.json` records their content identity
(`crdContent`). The acceptance record and the chart-inputs attestation repeat it.

## Tooling provenance

The release configuration and workflow follow the Apache-2.0 implementation in
[talos-nyckelpiga](https://github.com/backend-bunny/talos-nyckelpiga/tree/3505994c1009ac01f5f0cc526b82468c94e3ab4c).

The project adapted that implementation to Go and to the existing image
publishing pipeline of Konstapel.

### Chart signing authentication failures

The registry login of Helm and the credential store of Docker are separate. The
chart publisher authenticates Helm for chart uploads. It uses `docker/login-action`
with the package-write token of the job for Cosign and OCI provenance uploads.
A successful Helm push does not prove that signing clients are authenticated.

If publication stops at signing, keep the frozen release assets and existing
OCI subjects. After you merge a workflow authentication fix, dispatch `charts`
on **main** with the existing release tag. If you rerun an old failed workflow,
it uses its original workflow revision. It will not include the fix.

The new
run reuses the frozen inputs of the release. It repeats their acceptance. It adds
missing signatures and attestations without replacing the charts. Verify both
subjects and the attached `charts-release.json` before you report completion.

The original release-please notes job will remain skipped after a separate
chart retry. Update the release notes with the verified chart record and the
existing release-note helper. Preserve the changelog and user text.
