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
# absolute path: version (the two outputs must match), help, evidence and
# status exit status and compact status text without a cluster, the content
# checksums, the completion files and the adapter (also through a link) and an
# offline replay of the frozen package.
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
  case "$out" in *completion*|*controller*) fail "kubectl-konstapel --help lists a standalone or service command" ;; esac
  # The standalone root help of the command tree (task 5.2): exit 0, the user
  # commands with completion, and the service commands. An unknown command
  # exits 1 with an error and starts nothing.
  out=$(run "$k" --help 2>&1) || fail "konstapel --help exit $?, want 0"
  for cmd in preview evidence replay status version completion controller download-server; do
    case "$out" in *"$cmd"*) ;; *) fail "konstapel --help does not list $cmd" ;; esac
  done
  if out=$(run "$k" bogus 2>&1); then fail "konstapel accepts an unknown command"; fi
  case "$out" in *'unknown command "bogus"'*) ;; *) fail "konstapel bogus prints no error: $out" ;; esac

  # Evidence exit status without a cluster (task 1.1): help exits 0, and a
  # missing or unknown command or a missing name exits 1.
  for bin in "$k" "$p"; do
    run "$bin" evidence -h >/dev/null 2>&1 || fail "$(basename "$bin") evidence -h exit $?, want 0"
    for args in "evidence" "evidence bogus" "evidence status"; do
      # shellcheck disable=SC2086 # the words of args are separate arguments
      if run "$bin" $args >/dev/null 2>&1; then fail "$(basename "$bin") $args exit 0, want 1"; fi
    done
  done

  # Status (tasks 2.2, 5.3) against an API server that refuses connections
  # (a closed local port, so no network). Every view is incomplete with exit
  # 1. The compact text has no read time, so both programs print the same
  # text. --verbose adds the read time, --format json writes the versioned
  # report, and an invalid --limit exits 1.
  cat >"$work/home/kubeconfig" <<'EOF'
apiVersion: v1
kind: Config
clusters: [{name: closed, cluster: {server: "https://127.0.0.1:1", insecure-skip-tls-verify: true}}]
users: [{name: smoke, user: {token: smoke}}]
contexts: [{name: closed, context: {cluster: closed, user: smoke}}]
current-context: closed
EOF
  local kc="$work/home/kubeconfig" sk sp view
  for view in "" "binding smoke" "run smoke"; do
    # shellcheck disable=SC2086
    if sk=$(run "$k" status $view --kubeconfig "$kc" --request-timeout 10s 2>/dev/null); then fail "konstapel status $view exit 0, want 1"; fi
    # shellcheck disable=SC2086
    if sp=$(run "$p" status $view --kubeconfig "$kc" --request-timeout 10s 2>/dev/null); then fail "kubectl-konstapel status $view exit 0, want 1"; fi
    case "$sk" in *"Query: INCOMPLETE"*) ;; *) fail "status $view is not incomplete: $sk" ;; esac
    case "$sk" in *"Read at:"*) fail "the compact status $view shows the read time" ;; esac
    [ "$sk" = "$sp" ] || fail "the two programs print different compact status $view"
  done
  if sk=$(run "$p" status --verbose --kubeconfig "$kc" --request-timeout 10s 2>/dev/null); then fail "status --verbose exit 0, want 1"; fi
  case "$sk" in *"Read at:"*"Query: INCOMPLETE"*) ;; *) fail "status --verbose has no read time: $sk" ;; esac
  if sk=$(run "$k" status --format json --kubeconfig "$kc" --request-timeout 10s 2>/dev/null); then fail "status --format json exit 0, want 1"; fi
  case "$sk" in *'"kind": "KonstapelStatusReport"'*'"complete": false'*) ;; *) fail "status --format json is not an incomplete report: $sk" ;; esac
  if run "$p" status --limit 0 --kubeconfig "$kc" >/dev/null 2>&1; then fail "status --limit 0 exit 0, want 1"; fi

  # Completion assets (task 5.5): the Bash and Zsh scripts in the standard
  # prefix locations, and the kubectl plugin adapter next to the plugin.
  local bashc="$root/share/bash-completion/completions/konstapel"
  local zshc="$root/share/zsh/site-functions/_konstapel"
  local ad="$root/bin/kubectl_complete-konstapel"
  [ -s "$bashc" ] || fail "$name: no Bash completion script"
  [ -s "$zshc" ] || fail "$name: no Zsh completion script"
  [ -x "$ad" ] || fail "$name: the completion adapter is missing or not executable"
  [ "$(head -n 1 "$zshc")" = "#compdef konstapel" ] || fail "$name: the Zsh script has no #compdef line"
  grep -q '__start_konstapel' "$bashc" || fail "$name: the Bash script does not define __start_konstapel"
  grep -q '__complete' "$bashc" && grep -q '__complete' "$zshc" || fail "$name: a script does not call __complete"
  # Where the program runs (same platform): the files are what it writes.
  [ "$(run "$k" completion bash)" = "$(cat "$bashc")" ] || fail "$name: the Bash script differs from 'konstapel completion bash'"
  [ "$(run "$k" completion zsh)" = "$(cat "$zshc")" ] || fail "$name: the Zsh script differs from 'konstapel completion zsh'"
  # The adapter runs the plugin next to it (empty PATH), and through a link
  # in another directory with the plugin in PATH. Both answer as the plugin.
  local want got
  want=$(run "$p" __complete status --format "") || fail "kubectl-konstapel __complete failed"
  case "$want" in *json*) ;; *) fail "the plugin completes no --format value: $want" ;; esac
  got=$(run "$ad" status --format "") || fail "the adapter failed"
  [ "$got" = "$want" ] || fail "the adapter answers '$got', the plugin '$want'"
  mkdir -p "$work/links/bin" "$work/plugin-path"
  ln -s "$ad" "$work/links/bin/kubectl_complete-konstapel"
  ln -s "$p" "$work/plugin-path/kubectl-konstapel"
  got=$(cd "$work/elsewhere" && env -i PATH="$work/plugin-path" HOME="$work/home" "$work/links/bin/kubectl_complete-konstapel" status --format "") \
    || fail "the adapter fails through a link"
  [ "$got" = "$want" ] || fail "the linked adapter answers '$got', the plugin '$want'"
  # Static completion of the standalone program (task 5.4): the same values,
  # with no kubeconfig and no request.
  got=$(run "$k" __complete status --format "") || fail "konstapel __complete failed"
  [ "$got" = "$want" ] || fail "konstapel completes '$got', the plugin '$want'"
  # The Cobra completion command is not in the plugin.
  if run "$p" completion bash >/dev/null 2>&1; then fail "kubectl-konstapel has a completion command"; fi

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
