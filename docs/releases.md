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
release PR at **Approval required** (`action_required`). Release-please then
dispatches `test` and `image` on the release branch. The dispatched `test` run
reports the required `checks` and `acceptance` checks on the head commit of the
PR. Refer to [bot pull requests](#bot-pull-requests). Merge only when both checks
pass. Do not use main-branch runs in place of them.

To retry image publication for an existing release, run the `publish` workflow
on `main` with its `tag` input set to `vX.Y.Z`. The workflow verifies the version,
release existence and ancestry of the tag before publishing. If acceptance
failed, rerun the failed main-branch `test` workflow first, then retry
publication. An old tag without the current full-acceptance job evidence cannot
be published through this gate.

If you re-run the failed jobs in the original release-please workflow, you also
retry the release notes update. If you re-run release-please from scratch after a
release already exists, it may only update the next release PR.

## Bot pull requests

Three workflows open PRs: `release-please`, `lock-refresh` and
`nix-vendor-hash`. Without the [automation App](#automation-app), they use
`GITHUB_TOKEN`. GitHub then holds the `pull_request` runs of the PR at
**Approval required**. Each workflow dispatches `test` on its PR branch. But
GitHub ignores the check runs of a `workflow_dispatch` run for the required
checks of a PR. Thus the dispatched run alone does not attach the required
checks.

The last job of the `test` workflow, `bot-pr-checks`, attaches them. It runs only
for a `workflow_dispatch` run on one of these branches:

- `release-please--branches--main--*`
- `chore/image-lock-refresh`
- `chore/nix-vendor-hash`

The job runs `scripts/ci/bot-pr-checks.py`. The script reports only when all of
these conditions are true:

- Exactly one open PR goes from the branch into `main`.
- The PR comes from this repository, not from a fork.
- `github-actions[bot]` opened the PR.
- The head commit of the PR is the tested commit.
- The PR has no approved `test` run of its own for that commit.

The script then sets the commit statuses `checks` and `acceptance` on the tested
commit. Each status gets the result of the job with the same name in the
dispatched run. Only `success` passes. A failed, cancelled or skipped job gives a
status that does not pass. The script also does the two steps of `checks` that
run only for pull requests: the Conventional Commit title check and the strict
documentation lint. If one of these steps fails, the `checks` status fails.

A commit status belongs to the commit and not to a check suite. Thus GitHub
counts it for the PR, independent of the run that sets it. The script does not
use check runs. A check run that a job creates with `GITHUB_TOKEN` goes into a
check suite that GitHub selects. GitHub counts it only in the suite of a held
`pull_request` run, and the selection is not deterministic.

The ruleset requires `checks` and `acceptance` from GitHub Actions. A status
that a job sets with `GITHUB_TOKEN` comes from GitHub Actions. Before the script
sets a status, it reads the rules of `main`. If a rule requires one of the two
checks from a different app, the job fails.

After the script sets the statuses, it reads the checks of the PR head. Each
status must be a required check of the PR, with the result and the run address
of this run. If not, the job fails. A maintainer must then approve the held
runs.

When the bot pushes a new head commit, the bot workflow dispatches `test` again.
The new run reports on the new commit. A dispatched run for an old head commit
reports nothing. GitHub uses the most recent status of a name, so a later run
replaces the result of an earlier run on the same commit.

The held `pull_request` runs stay unapproved. To try a failed result again,
rerun the failed jobs of the dispatched `test` run. The new attempt sets new
statuses. GitHub marks a run that waits for approval for more than 30 days as
failed. The script then stops the reports until the bot updates the PR again.

A maintainer can approve the held runs. The `test` run of the PR then reports
check runs with the same names. GitHub uses the check run and the status of a
name, and both must pass. A passed status does not hide a failed check run. A
failed status also blocks the PR when the check run passes.

A dispatched run that ends after the approval does not report. Thus do not
approve the held runs after a failed report, because the failed status stays
until the bot pushes a new commit.

Only a user with write access can dispatch a workflow or push to these branches.
A fork cannot do either. No workflow uses `pull_request_target`. The
`bot-pr-checks` job has `statuses: write` and no other write permission.

A user with write access can change the workflows on a branch. This is also true for an
ordinary PR. Thus the job gives no new permission to a user.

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

## Command-line archives

The release-please workflow also publishes the native archives of `konstapel`
and `kubectl-konstapel`. It publishes them only after release-please creates
the release. Pull requests and ordinary pushes to `main` do not publish
archives. The [native smoke checks](development.md#native-smoke-checks) on pull
requests and on `main` publish nothing.

Three jobs of the release-please workflow publish the archives:

1. **cli-archives** checks that the tagged commit is on `main` and that the
   GitHub Release is published. It waits for the full main-branch acceptance of
   the commit, as image publication does. It builds the four archives and
   `konstapel_X.Y.Z_checksums.txt` with `task build -- archives`. Then
   `scripts/cli-release.sh check-source` binds the archives to the release.
2. **cli-smoke** runs `scripts/native-smoke.sh check` on these archives. It
   uses one runner for each of the four platforms. If a target fails or does
   not run, the workflow publishes no archive.
3. **publish-cli** checks the binding again. It makes one GitHub artifact
   attestation (SLSA build provenance) for the four archives and the checksums
   file. It verifies the archives with the procedure in
   [Verify the command-line archives](#verify-the-command-line-archives). Then
   it attaches the assets to the GitHub Release.

The binding check stops the release if one of these conditions is false:

- The tag is `vX.Y.Z`, and `VERSION` contains `X.Y.Z`.
- The tag, the checkout and the workflow run have the same commit. The
  provenance records the commit of the workflow run.
- The checkout has no changes to tracked files.
- The directory contains only the four archives and the checksums file. The
  checksums match the archives.
- Go recorded the tagged commit and an unmodified tree in each program
  (`go version -m`). Each program contains the version. On the build runner,
  the `linux/amd64` programs print `konstapel version X.Y.Z`.

| Release asset | Content |
| --- | --- |
| `konstapel_X.Y.Z_<os>_<arch>.tar.gz` | The archive for one platform: linux or darwin, amd64 or arm64. See [Native archives](development.md#native-archives). |
| `konstapel_X.Y.Z_checksums.txt` | The SHA-256 of the four archives, in the format of `sha256sum -c` |
| `konstapel_X.Y.Z_provenance.sigstore.json` | The Sigstore bundle of the attestation for the four archives and the checksums file |

The attachment is write-once. An asset that is already attached must have the
same bytes, and a retry does not replace it. An attached provenance bundle must
verify the archives. A retry uploads only the assets that are missing. The
release-notes job then adds a block with the archive names and a link to the
verification procedure.

To retry, rerun the failed jobs of the original release-please run. Do not
start a new run for the release. A new run on `main` can have a different
commit, and its provenance records that commit. The binding check stops a run
whose commit is not the commit of the tag.

The publish job uses the same `id-token: write` and `attestations: write`
permissions as image publication. It needs no other repository setting and no
secret. Only the merge of the release PR by a maintainer starts the
publication. No other workflow, event or script attaches the archives or makes
their attestations.

The test `scripts/ci/test_cli_release.py` checks these conditions without a
release. It uses a clean clone with a temporary tag. In `task check`, it makes
the four archives from one build for the host, because eight builds take
minutes. The build job of the `native-smoke` workflow runs the test on the
real archives.

A disposable certificate authority and timestamp authority in
`internal/clirelease` sign test attestations. The test runs `gh attestation
verify` offline with `--custom-trusted-root`. Changed archives, a changed
checksums file and incorrect identities must fail. The test publishes nothing
and does not connect to GitHub or Sigstore.

### Verify the command-line archives

A checksum alone does not show who published an archive. Verify the checksums
and the attestation before you install an archive. You need `sha256sum`
(`shasum -a 256` on macOS), `git` and the GitHub CLI (`gh`).

1. Download your archive, `konstapel_X.Y.Z_checksums.txt` and
   `konstapel_X.Y.Z_provenance.sigstore.json` from the GitHub Release. Put
   them in an empty directory.
2. Set the version and the name of your archive. Get the commit of the tag:

   ```sh
   VERSION=X.Y.Z
   ARCHIVE=konstapel_${VERSION}_linux_amd64.tar.gz
   commit=$(git ls-remote https://github.com/backend-bunny/Konstapel "refs/tags/v$VERSION" | cut -f1)
   ```

3. Verify the checksum of the archive. On macOS, use `shasum -a 256 -c`.

   ```sh
   grep "  $ARCHIVE\$" konstapel_${VERSION}_checksums.txt | sha256sum --strict -c
   ```

4. Verify the attestation of the archive:

   ```sh
   gh attestation verify "$ARCHIVE" \
     --bundle konstapel_${VERSION}_provenance.sigstore.json \
     --repo backend-bunny/Konstapel \
     --signer-workflow github.com/backend-bunny/Konstapel/.github/workflows/release-please.yml@refs/heads/main \
     --source-ref refs/heads/main \
     --source-digest "$commit" \
     --deny-self-hosted-runners
   ```

The command exits with status 0 only if all of these conditions are true:

- The attestation contains the SHA-256 of the archive.
- A Sigstore certificate for the GitHub Actions identity signed the attestation.
- The `release-please` workflow on `main` of `backend-bunny/Konstapel` made the
  attestation on a GitHub-hosted runner.
- The source commit is the commit of the tag.

With `--bundle`, `gh` does not need a GitHub login. It gets the Sigstore trust
root from the public Sigstore TUF repository. Without `--bundle`, `gh` gets the
attestation from GitHub, and you must run `gh auth login` first. You can also
verify the checksums file with the same `gh attestation verify` command.

If a step fails, do not install the archive. If all steps pass, install the
archive as [Installation layout](policy-preview.md#installation-layout-and-vendored-content)
shows.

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
