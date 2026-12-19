#!/usr/bin/env bash
# Release integration of the native command-line archives (add-kubectl-plugin
# task 4.1). Only the release-please workflow publishes them, after
# release-please creates the release. See docs/releases.md.
#
#   scripts/cli-release.sh check-source TAG DIR
#       Bind the archives in DIR to the release: TAG is vVERSION, TAG, HEAD
#       and GITHUB_SHA (the commit that the provenance records) are one
#       commit, and the tracked tree is clean. DIR holds exactly the four
#       archives and the checksums file from scripts/package-archives.sh, the
#       checksums match, and every program records that commit, an unmodified
#       tree and VERSION.
#
#   scripts/cli-release.sh verify TAG DIR [BUNDLE]
#       The verification that docs/releases.md tells users to do: the
#       checksums, then `gh attestation verify` of each archive and of the
#       checksums file. The attestation must come from the release-please
#       workflow on main of backend-bunny/Konstapel, at the commit of TAG, on
#       a GitHub-hosted runner. With BUNDLE, gh reads that attestation bundle
#       and does not need a GitHub login. KONSTAPEL_ATTESTATION_TRUSTED_ROOT
#       (rehearsal tests only) replaces the Sigstore trust root.
#
#   scripts/cli-release.sh attach TAG DIR BUNDLE
#       Attach the archives, the checksums file and the provenance bundle to
#       the published GitHub Release, write-once. An asset that is already
#       attached must have the same bytes. An attached bundle must verify the
#       archives. A retry uploads only what is missing.
#
#   scripts/cli-release.sh notes TAG NOTES_FILE
#       Replace the command-line block of the release notes in NOTES_FILE.
set -euo pipefail
cd "$(dirname "$0")/.."

repo=backend-bunny/Konstapel
signer=github.com/backend-bunny/Konstapel/.github/workflows/release-please.yml@refs/heads/main
source_ref=refs/heads/main
targets="linux/amd64 linux/arm64 darwin/amd64 darwin/arm64"

fail() { echo "cli-release: $*" >&2; exit 1; }
tmp=$(mktemp -d "${TMPDIR:-/tmp}/konstapel-cli-release.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT

version_of() {
  [[ $1 =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || fail "not a release tag: $1"
  printf '%s' "${1#v}"
}

# The asset names of one version: four archives, then the checksums file.
assets() {
  local t
  for t in $targets; do printf 'konstapel_%s_%s_%s.tar.gz\n' "$1" "${t%/*}" "${t#*/}"; done
  printf 'konstapel_%s_checksums.txt\n' "$1"
}

check_source() {
  local tag=${1:?usage: check-source TAG DIR} dir=${2:?usage: check-source TAG DIR}
  local version commit head
  version=$(version_of "$tag")
  [ "$(cat VERSION)" = "$version" ] || fail "VERSION is $(cat VERSION), the tag is $tag"
  commit=$(git rev-parse --verify --quiet "refs/tags/$tag^{commit}") || fail "no tag $tag"
  head=$(git rev-parse HEAD)
  [ "$head" = "$commit" ] || fail "the checkout $head is not the commit $commit of $tag"
  # The provenance records the commit of the workflow run, not the checkout.
  [ "${GITHUB_SHA:?GITHUB_SHA must name the commit of the workflow run}" = "$commit" ] \
    || fail "the workflow runs for $GITHUB_SHA, but $tag is $commit; rerun the release run of $tag"
  git diff --quiet HEAD -- || fail "the checkout has changes to tracked files"

  local want got
  want=$(assets "$version" | sort)
  got=$(ls -A "$dir" | sort)
  [ "$got" = "$want" ] || fail "$dir must hold exactly: $(echo $want)"
  local sums=konstapel_${version}_checksums.txt
  [ "$(awk '{print $2}' "$dir/$sums")" = "$(assets "$version" | sed '$d')" ] \
    || fail "$sums does not list the four archives"
  (cd "$dir" && sha256sum --strict --quiet -c "$sums") || fail "an archive does not match $sums"

  local work host name cmd info
  work=$tmp/source
  mkdir "$work"
  host="$(go env GOOS)_$(go env GOARCH)"
  for name in $(assets "$version" | sed '$d'); do
    name=${name%.tar.gz}
    mkdir "$work/$name"
    tar -C "$work/$name" -xzf "$dir/$name.tar.gz"
    [ "$(ls -A "$work/$name")" = "$name" ] || fail "$name.tar.gz must hold only the directory $name"
    for cmd in konstapel kubectl-konstapel; do
      info=$(go version -m "$work/$name/$name/bin/$cmd") || fail "$name: no Go build information in $cmd"
      grep -qxF $'\tbuild\tvcs.revision='"$commit" <<<"$info" || fail "$name: $cmd is not built from $commit"
      grep -qxF $'\tbuild\tvcs.modified=false' <<<"$info" || fail "$name: $cmd is built from a modified tree"
      grep -aqF "$version" "$work/$name/$name/bin/$cmd" || fail "$name: $cmd does not embed version $version"
      if [ "$name" = "konstapel_${version}_$host" ]; then
        [ "$("$work/$name/$name/bin/$cmd" version)" = "konstapel version $version" ] || fail "$name: $cmd does not report $version"
      fi
    done
  done
  echo "The archives in $dir are version $version from $commit ($tag)"
}

verify() {
  local tag=${1:?usage: verify TAG DIR [BUNDLE]} dir=${2:?usage: verify TAG DIR [BUNDLE]} bundle=${3:-}
  local version commit f
  version=$(version_of "$tag")
  commit=$(git rev-parse --verify --quiet "refs/tags/$tag^{commit}") || fail "no tag $tag"
  (cd "$dir" && sha256sum --strict --quiet -c "konstapel_${version}_checksums.txt") \
    || fail "an archive does not match konstapel_${version}_checksums.txt"
  local args=(--repo "$repo" --signer-workflow "$signer" --source-ref "$source_ref" --source-digest "$commit" --deny-self-hosted-runners)
  [ -z "$bundle" ] || args+=(--bundle "$bundle")
  [ -z "${KONSTAPEL_ATTESTATION_TRUSTED_ROOT:-}" ] || args+=(--custom-trusted-root "$KONSTAPEL_ATTESTATION_TRUSTED_ROOT")
  for f in $(assets "$version"); do
    gh attestation verify "$dir/$f" "${args[@]}" >/dev/null || fail "$f: the provenance does not verify"
    echo "verified $f"
  done
}

attach() {
  local tag=${1:?usage: attach TAG DIR BUNDLE} dir=${2:?usage: attach TAG DIR BUNDLE} bundle=${3:?usage: attach TAG DIR BUNDLE}
  local version release attached existing f upload=()
  version=$(version_of "$tag")
  release=$(gh release view "$tag" --json isDraft,assets)
  [ "$(jq -r .isDraft <<<"$release")" = false ] || fail "$tag is not a published release"
  attached=$(jq -r '.assets[].name' <<<"$release")
  existing=$tmp/attached
  mkdir "$existing"
  for f in $(assets "$version"); do
    if grep -Fxq "$f" <<<"$attached"; then
      gh release download "$tag" --pattern "$f" --dir "$existing"
      cmp -s "$existing/$f" "$dir/$f" || fail "$tag already has a different $f; a released asset is never replaced"
      echo "$f already attached"
    else
      upload+=("$dir/$f")
    fi
  done
  local name=konstapel_${version}_provenance.sigstore.json
  if grep -Fxq "$name" <<<"$attached"; then
    gh release download "$tag" --pattern "$name" --dir "$existing"
    (verify "$tag" "$dir" "$existing/$name") >/dev/null || fail "the attached $name does not verify these archives"
    echo "$name already attached"
  else
    cp -- "$bundle" "$existing/$name"
    upload+=("$existing/$name")
  fi
  if [ ${#upload[@]} -gt 0 ]; then
    gh release upload "$tag" "${upload[@]}"
  fi
  echo "The command-line archives of $tag are attached"
}

notes() {
  local tag=${1:?usage: notes TAG FILE} file=${2:?usage: notes TAG FILE}
  local version
  version=$(version_of "$tag")
  python3 - "$file" "$version" "$repo" <<'PY'
import re, sys
from pathlib import Path
path, version, repo = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
start, end = "<!-- konstapel-cli:start -->", "<!-- konstapel-cli:end -->"
archives = [f"konstapel_{version}_{t.replace('/', '_')}.tar.gz"
            for t in ("linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64")]
block = [start, "## Command-line archives", "",
         "`konstapel` and the kubectl plugin `kubectl-konstapel` for linux and darwin on amd64 and arm64:", ""]
block += [f"- `{a}`" for a in archives]
block += ["", f"Verify `konstapel_{version}_checksums.txt` and the build provenance in "
          f"`konstapel_{version}_provenance.sigstore.json` before you install the programs.", "",
          f"[Verification instructions](https://github.com/{repo}/blob/main/docs/releases.md#verify-the-command-line-archives)", end]
body = re.sub(re.escape(start) + r".*?" + re.escape(end), "", path.read_text(), flags=re.S).rstrip()
path.write_text(body + "\n\n" + "\n".join(block) + "\n")
PY
}

cmd=${1:-}
shift || true
case "$cmd" in
  check-source) check_source "$@" ;;
  verify) verify "$@" ;;
  attach) attach "$@" ;;
  notes) notes "$@" ;;
  *) fail "usage: cli-release.sh check-source|verify|attach|notes ..." ;;
esac
