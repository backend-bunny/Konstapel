#!/usr/bin/env bash
# Native smoke checks for the installed command-line programs (task 3.3 of the
# add-kubectl-plugin change). Two modes:
#
#   scripts/native-smoke.sh package DIR
#       Write a frozen replay package to the new directory DIR. Needs Go and
#       the source tree, so run it where the archives are built.
#
#   scripts/native-smoke.sh check [ARCHIVE_DIR [PACKAGE_DIR]]
#       Check the archive for the platform of this host. ARCHIVE_DIR defaults
#       to bin/archives (see `scripts/build.sh archives`). PACKAGE_DIR is a
#       package from the `package` mode. Without it, the script writes one
#       first. The check needs only a POSIX shell, tar and a SHA-256 tool, so
#       it runs on a runner without the development tools.
#
# The check extracts the archive to a relocated prefix (a path with a space),
# empties PATH so that kubectl is absent, and then runs both programs by
# absolute path: version (the two outputs must match), help, the content
# checksums and an offline replay of the frozen package.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD

fail() { echo "native-smoke: $*" >&2; exit 1; }

write_package() {
  case "$1" in /*) ;; *) fail "package directory must be absolute: $1" ;; esac
  [ ! -e "$1" ] || fail "package directory exists: $1"
  KONSTAPEL_SMOKE_PACKAGE_OUT=$1 go test -mod=readonly -count=1 -run '^TestWriteReplaySmokePackage$' ./cmd/konstapel >/dev/null \
    || fail "cannot write the replay package"
  [ -f "$1/descriptor.json" ] || fail "no package at $1"
}

sha_check() { # run in the content directory
  if command -v sha256sum >/dev/null 2>&1; then
    sed 's# content/# #' SHA256SUMS | sha256sum --quiet -c -
  else
    sed 's# content/# #' SHA256SUMS | shasum -a 256 --quiet -c -
  fi
}

check() {
  local archives=${1:-bin/archives} package=${2:-}
  case "$archives" in /*) ;; *) archives=$repo/$archives ;; esac
  local version os arch name archive
  version=$(cat VERSION)
  case "$(uname -s)" in Linux) os=linux ;; Darwin) os=darwin ;; *) fail "unsupported OS $(uname -s)" ;; esac
  case "$(uname -m)" in x86_64|amd64) arch=amd64 ;; arm64|aarch64) arch=arm64 ;; *) fail "unsupported CPU $(uname -m)" ;; esac
  name=konstapel_${version}_${os}_${arch}
  archive=$archives/$name.tar.gz
  [ -f "$archive" ] || fail "no archive $archive"

  local work
  work=$(mktemp -d "${TMPDIR:-/tmp}/konstapel-smoke.XXXXXX")
  trap "rm -rf -- '$work'" EXIT
  if [ -z "$package" ]; then
    package=$work/package
    write_package "$package"
  fi
  [ -f "$package/descriptor.json" ] || fail "not a replay package: $package"

  # The installation: a relocated prefix whose name has a space.
  local prefix="$work/relocated prefix"
  mkdir -p "$prefix" "$work/empty-path" "$work/home" "$work/elsewhere"
  tar -C "$prefix" -xzf "$archive"
  local root="$prefix/$name"
  local k="$root/bin/konstapel" p="$root/bin/kubectl-konstapel"
  [ -x "$k" ] && [ -x "$p" ] || fail "$name: a program is missing or not executable"

  # Standalone: no kubectl and no tools on PATH, no kubeconfig, no source tree.
  run() { (cd "$work/elsewhere" && env -i PATH="$work/empty-path" HOME="$work/home" "$@"); }
  if PATH="$work/empty-path" command -v kubectl >/dev/null 2>&1; then fail "kubectl is on the test PATH"; fi

  # Version: both programs, matching each other and VERSION.
  local kv pv
  kv=$(run "$k" version) || fail "konstapel version failed"
  pv=$(run "$p" version) || fail "kubectl-konstapel version failed"
  [ "$kv" = "$pv" ] || fail "version differs: '$kv' and '$pv'"
  case "$kv" in *"$version"*) ;; *) fail "version '$kv' does not contain $version" ;; esac

  # Help: a usage text for every user command of both programs. The exit
  # status of -h differs between commands (replay exits 1), so it is not checked.
  local out cmd
  out=$(run "$p" --help 2>&1) || fail "kubectl-konstapel --help failed"
  for cmd in preview evidence replay status version; do
    case "$out" in *"$cmd"*) ;; *) fail "kubectl-konstapel --help does not list $cmd" ;; esac
  done
  for cmd in preview evidence replay status; do
    for bin in "$k" "$p"; do
      out=$(run "$bin" "$cmd" -h 2>&1) || true
      case "$out" in *[Uu]sage*) ;; *) fail "$(basename "$bin") $cmd -h prints no usage" ;; esac
    done
  done
  if run "$p" bogus >/dev/null 2>&1; then fail "kubectl-konstapel accepts an unknown command"; fi

  # The packaged content is complete and unchanged.
  (cd "$root/share/konstapel/content" && sha_check) || fail "$name: packaged content does not match SHA256SUMS"

  # Offline replay of the frozen package: exit 0 (recomputed, equivalent),
  # and the same report from both programs.
  local rk rp
  rk=$(run "$k" replay --package "$package") || fail "konstapel replay exit $?, want 0"
  rp=$(run "$p" replay --package "$package") || fail "kubectl-konstapel replay exit $?, want 0"
  case "$rk" in *'"status": "Recomputed"'*) ;; *) fail "replay is not Recomputed" ;; esac
  case "$rk" in *'"equivalent": true'*) ;; *) fail "replay is not equivalent to the stored evaluation" ;; esac
  [ "$rk" = "$rp" ] || fail "the two programs print different replay reports"

  echo "native-smoke: $os/$arch OK ($name)"
}

case "${1:-}" in
  package) [ $# -eq 2 ] || fail "usage: $0 package DIR"; write_package "$2" ;;
  check) shift; check "$@" ;;
  *) fail "usage: $0 package DIR | check [ARCHIVE_DIR [PACKAGE_DIR]]" ;;
esac
