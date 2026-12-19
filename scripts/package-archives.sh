#!/usr/bin/env bash
# Builds the native archives of the two command-line programs and checks them.
#
#   scripts/package-archives.sh [OUTPUT_DIR]     (default: bin/archives)
#
# One archive for each target: linux and darwin, amd64 and arm64. Each archive
# has one top-level directory with the same name as the archive and the
# relocatable layout that `konstapel preview` discovers (design Decision 4):
#
#   bin/konstapel  bin/kubectl-konstapel  bin/kubectl_complete-konstapel
#   share/konstapel/content/  LICENSE  NOTICE
#   share/bash-completion/completions/konstapel  share/zsh/site-functions/_konstapel
#
# The completion scripts are the output of `konstapel completion bash|zsh` in
# the standard prefix locations, and bin/kubectl_complete-konstapel is the
# kubectl plugin completion adapter (task 5.5). The scripts do not depend on
# the target, so a program built for the host writes them.
#
# The content tree is the vendored content with its SHA256SUMS. The build uses
# CGO_ENABLED=0, so it needs no C toolchain for any target. The script also
# writes konstapel_<version>_checksums.txt, the SHA-256 of the four archives
# in `sha256sum -c` format. Attestations are made only by the release
# workflow (scripts/cli-release.sh).
set -euo pipefail
cd "$(dirname "$0")/.."
sh scripts/check-version.sh
version=$(cat VERSION)
out=${1:-bin/archives}
targets="linux/amd64 linux/arm64 darwin/amd64 darwin/arm64"

# Same mtime for every file, so that one commit gives the same archives.
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
  SOURCE_DATE_EPOCH=$(git log -1 --format=%ct 2>/dev/null || echo 0)
fi
mtime="@$SOURCE_DATE_EPOCH"

(cd content && sha256sum --quiet -c <(sed 's# content/# #' SHA256SUMS)) \
  || { echo "content does not match SHA256SUMS" >&2; exit 1; }

mkdir -p "$out"
checksums="$out/konstapel_${version}_checksums.txt"
rm -f -- "$checksums"
work=$(mktemp -d "${TMPDIR:-/tmp}/konstapel-archives.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
host="$(go env GOOS)/$(go env GOARCH)"

# The completion scripts, written once by a program built for the host.
mkdir -p "$work/completion"
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$version" \
  -o "$work/completion/konstapel" ./cmd/konstapel
for shell in bash zsh; do
  "$work/completion/konstapel" completion "$shell" > "$work/completion/$shell"
  [ -s "$work/completion/$shell" ] || { echo "empty $shell completion script" >&2; exit 1; }
done
bash_dest=share/bash-completion/completions/konstapel
zsh_dest=share/zsh/site-functions/_konstapel
adapter=kubectl_complete-konstapel

for target in $targets; do
  goos=${target%/*}
  goarch=${target#*/}
  name="konstapel_${version}_${goos}_${goarch}"
  root="$work/$name"
  mkdir -p "$root/bin" "$root/share/konstapel"
  for cmd in konstapel kubectl-konstapel; do
    CGO_ENABLED=0 GOOS=$goos GOARCH=$goarch go build -trimpath \
      -ldflags "-s -w -X main.version=$version" -o "$root/bin/$cmd" "./cmd/$cmd"
  done
  cp -R content "$root/share/konstapel/content"
  mkdir -p "$root/$(dirname "$bash_dest")" "$root/$(dirname "$zsh_dest")"
  cp "$work/completion/bash" "$root/$bash_dest"
  cp "$work/completion/zsh" "$root/$zsh_dest"
  cp "cmd/kubectl-konstapel/$adapter" "$root/bin/$adapter"
  chmod 755 "$root/bin/$adapter"
  cp LICENSE NOTICE "$root/"
  chmod -R u+rwX,go+rX,go-w "$root"
  archive="$out/$name.tar.gz"
  tar --sort=name --mtime="$mtime" --owner=0 --group=0 --numeric-owner \
    -C "$work" -cf - "$name" | gzip -n -9 > "$archive"

  # Verify the archive as a user receives it.
  check="$work/check-$name"
  mkdir "$check"
  tar -C "$check" -xzf "$archive"
  top=$(ls "$check")
  [ "$top" = "$name" ] || { echo "$archive: unexpected top-level entry $top" >&2; exit 1; }
  for f in bin/konstapel bin/kubectl-konstapel "bin/$adapter" "$bash_dest" "$zsh_dest" share/konstapel/content/SHA256SUMS LICENSE NOTICE; do
    [ -f "$check/$name/$f" ] || { echo "$archive: missing $f" >&2; exit 1; }
  done
  [ -x "$check/$name/bin/konstapel" ] && [ -x "$check/$name/bin/kubectl-konstapel" ] && [ -x "$check/$name/bin/$adapter" ] \
    || { echo "$archive: a program is not executable" >&2; exit 1; }
  cmp -s "$work/completion/bash" "$check/$name/$bash_dest" && cmp -s "$work/completion/zsh" "$check/$name/$zsh_dest" \
    || { echo "$archive: a completion script differs from the generated script" >&2; exit 1; }
  cmp -s "cmd/kubectl-konstapel/$adapter" "$check/$name/bin/$adapter" \
    || { echo "$archive: the adapter differs from the repository" >&2; exit 1; }
  head -n 1 "$check/$name/$zsh_dest" | grep -qx '#compdef konstapel' \
    || { echo "$archive: the Zsh script has no #compdef line" >&2; exit 1; }
  diff -r content "$check/$name/share/konstapel/content" >/dev/null \
    || { echo "$archive: content differs from the repository" >&2; exit 1; }
  (cd "$check/$name/share/konstapel/content" && sha256sum --quiet -c <(sed 's# content/# #' SHA256SUMS)) \
    || { echo "$archive: content does not match SHA256SUMS" >&2; exit 1; }
  for cmd in konstapel kubectl-konstapel; do
    # The embedded version string proves that both programs have one release.
    grep -aqF "$version" "$check/$name/bin/$cmd" \
      || { echo "$archive: $cmd does not embed version $version" >&2; exit 1; }
  done
  if [ "$target" = "$host" ]; then
    for cmd in konstapel kubectl-konstapel; do
      got=$("$check/$name/bin/$cmd" version)
      case "$got" in *"$version"*) ;; *) echo "$archive: $cmd reports '$got'" >&2; exit 1 ;; esac
    done
    [ "$("$check/$name/bin/konstapel" version)" = "$("$check/$name/bin/kubectl-konstapel" version)" ] \
      || { echo "$archive: the programs report different versions" >&2; exit 1; }
  fi
  echo "$archive ok"
done

# One line for each archive, in target order, as `sha256sum` writes it.
(cd "$out" && for target in $targets; do
  sha256sum "konstapel_${version}_${target%/*}_${target#*/}.tar.gz"
done) > "$checksums"
echo "$checksums ok"
