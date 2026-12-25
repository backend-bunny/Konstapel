#!/usr/bin/env bash
# Native smoke checks for the installed command-line programs (task 3.3 of the
# add-kubectl-plugin change). Four modes:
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
# offline replay of the frozen package. It also checks the bundle authoring
# commands (enable-independent-bundle-authoring task 5.4): they are in the
# standalone program and not in the plugin, and a missing tool gives an error
# that names it. With KONSTAPEL_SMOKE_TOOL_PATH set, it also runs the offline
# authoring workflow init, lock, validate, test, build (two times, same
# digest) and profile with the installed program.
#
#   scripts/native-smoke.sh tools DIR
#       Download the external authoring tools for the platform of this host
#       to the new directory DIR, as docs/policy-bundles.md describes: the
#       Kyverno CLI and the OSCAL CLI, each checked against its pinned
#       SHA-256. It writes DIR/bin/kyverno and DIR/bin/oscal-cli. The OSCAL
#       CLI needs a Java runtime, which this mode does not install. Needs
#       curl, tar, unzip (or python3) and a SHA-256 tool.
#
#   scripts/native-smoke.sh authoring PREFIX
#       Run only the authoring checks on an installed prefix with
#       PREFIX/bin/konstapel and PREFIX/bin/kubectl-konstapel, for example the
#       result of `nix build .#konstapel`.
#
# KONSTAPEL_SMOKE_TOOL_PATH is the PATH of the authoring workflow. It must
# give kyverno, oscal-cli, a Java runtime for oscal-cli (or set JAVA_HOME),
# git and the POSIX utilities. Without it, the authoring workflow does not run
# and the script says so.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD

fail() { echo "native-smoke: $*" >&2; exit 1; }

# The external authoring tools. Keep equal to fixtures.KyvernoVersion,
# oscalresolve.SupportedVersion and docs/policy-bundles.md (Go tests in
# internal/bundle/fixtures and internal/bundle/oscalresolve compare them).
kyverno_version=1.19.2
oscal_cli_version=3.2.0
oscal_cli_sha256=e001b353ee245da6f4ff0ad930c4dfaa88083c63243ca004bd5f5bcef44e8ec8
kyverno_sha256() { # the SHA-256 of the Kyverno CLI release archive for $1
  case "$1" in
    linux_x86_64) echo 357eaf1df8bc24ddd5a73979fadeaae6a032e8710f11af264229756e4956bf4a ;;
    linux_arm64) echo 250f2a02f143d5c6425e686b13c130d3a3ba7372dba6a7210d599d1b0dd12e92 ;;
    darwin_x86_64) echo b645654ab8e65bd4aa64de9228e274b388bab19b3404a4e9af70174b3d5ad230 ;;
    darwin_arm64) echo 7915c03c613c22363a100adb3da8d06f2e2626d9d21a98b97f921795ffdc536f ;;
    *) fail "no Kyverno CLI archive for $1" ;;
  esac
}

host_platform() { # sets os (linux|darwin) and arch (amd64|arm64)
  case "$(uname -s)" in Linux) os=linux ;; Darwin) os=darwin ;; *) fail "unsupported OS $(uname -s)" ;; esac
  case "$(uname -m)" in x86_64|amd64) arch=amd64 ;; arm64|aarch64) arch=arm64 ;; *) fail "unsupported CPU $(uname -m)" ;; esac
}

sha_file() { # FILE SHA256
  local got
  if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum "$1"); else got=$(shasum -a 256 "$1"); fi
  [ "${got%% *}" = "$2" ] || fail "$(basename "$1"): SHA-256 ${got%% *}, want $2"
}

write_tools() {
  local dir=$1 os arch karch kname oname
  case "$dir" in /*) ;; *) fail "tools directory must be absolute: $dir" ;; esac
  [ ! -e "$dir" ] || fail "tools directory exists: $dir"
  host_platform
  case "$arch" in amd64) karch=x86_64 ;; *) karch=arm64 ;; esac
  mkdir -p "$dir/bin" "$dir/download" "$dir/kyverno"
  kname=kyverno-cli_v${kyverno_version}_${os}_${karch}.tar.gz
  curl -fsSL --retry 3 -o "$dir/download/$kname" "https://github.com/kyverno/kyverno/releases/download/v$kyverno_version/$kname"
  sha_file "$dir/download/$kname" "$(kyverno_sha256 "${os}_${karch}")"
  tar -C "$dir/kyverno" -xzf "$dir/download/$kname" kyverno
  ln -s ../kyverno/kyverno "$dir/bin/kyverno"
  oname=oscal-cli-enhanced-$oscal_cli_version-oscal-cli.zip
  curl -fsSL --retry 3 -o "$dir/download/$oname" \
    "https://repo1.maven.org/maven2/dev/metaschema/oscal/oscal-cli-enhanced/$oscal_cli_version/$oname"
  sha_file "$dir/download/$oname" "$oscal_cli_sha256"
  if command -v unzip >/dev/null 2>&1; then
    unzip -q "$dir/download/$oname" -d "$dir/oscal-cli"
  else
    python3 -I -m zipfile -e "$dir/download/$oname" "$dir/oscal-cli"
  fi
  chmod +x "$dir/oscal-cli/bin/oscal-cli"
  ln -s ../oscal-cli/bin/oscal-cli "$dir/bin/oscal-cli"
  rm -rf -- "$dir/download"
  echo "native-smoke: tools in $dir/bin (kyverno $kyverno_version, oscal-cli $oscal_cli_version; oscal-cli needs a Java runtime)"
}

# resolve_mapping DIR: replace the mapping placeholder of a generated
# project with a mapping to the control example-1, as an author does. The
# scaffold writes indented JSON with one member on each line, so a line
# edit is sufficient.
resolve_mapping() {
  local cd=$1/oscal/component-definition.json
  awk '
    { line[NR] = $0 }
    /"name": "mapping-placeholder"/ { p = NR }
    END {
      if (!p) exit 1
      for (i = 1; i <= NR; i++) {
        if (i >= p - 1 && i <= p + 3) continue
        l = line[i]
        if (i == p - 2) sub(/},$/, "}", l)
        sub(/"control-id": "replace-with-a-control-id"/, "\"control-id\": \"example-1\"", l)
        if (l ~ /"description": "Unresolved mapping\./) sub(/"description": ".*"/, "\"description\": \"The check covers the labels of the example control completely.\"", l)
        print l
      }
    }' "$cd" >"$cd.new" || fail "no mapping placeholder in $cd"
  mv "$cd.new" "$cd"
}

# authoring K P WORK: the bundle authoring commands of the installed
# programs K (standalone) and P (plugin). run() must be defined, and
# WORK/home/kubeconfig must name a closed port.
authoring() {
  local k=$1 p=$2 work=$3 out out2 cmd
  # Help: the standalone program lists every authoring command. The plugin
  # has no bundle command and creates nothing.
  out=$(run "$k" --help 2>&1) || fail "konstapel --help failed"
  case "$out" in *"bundle"*) ;; *) fail "konstapel --help does not list bundle" ;; esac
  out=$(run "$k" bundle --help 2>&1) || fail "konstapel bundle --help exit $?, want 0"
  for cmd in init lock validate test build push profile; do
    case "$out" in *"  $cmd "*) ;; *) fail "konstapel bundle --help does not list $cmd" ;; esac
    out2=$(run "$k" bundle "$cmd" -h 2>&1) || true
    case "$out2" in *"Usage: konstapel bundle $cmd"*) ;; *) fail "konstapel bundle $cmd -h prints no usage" ;; esac
  done
  out=$(run "$p" --help 2>&1) || fail "kubectl-konstapel --help failed"
  case "$out" in *bundle*) fail "kubectl-konstapel --help lists bundle" ;; esac
  for cmd in "bundle" "bundle --help" "bundle init --repository https://git.example.com/acme/policies acme"; do
    # shellcheck disable=SC2086 # the words of cmd are separate arguments
    if out=$(run "$p" $cmd 2>&1); then fail "kubectl-konstapel $cmd exit 0, want 1"; fi
    case "$out" in *'unknown command "bundle"'*) ;; *) fail "kubectl-konstapel $cmd: $out" ;; esac
  done
  [ ! -e "$work/elsewhere/acme" ] || fail "kubectl-konstapel created a bundle project"

  # Missing tools (empty PATH): the commands name the tool and its version
  # and download nothing.
  run "$k" bundle init --repository https://git.example.com/acme/policies notools >/dev/null || fail "bundle init failed"
  if out=$(run "$k" bundle test notools 2>&1); then fail "bundle test without Kyverno exit 0, want 1"; fi
  case "$out" in *"install exactly the Kyverno CLI $kyverno_version"*"not download"*) ;; *) fail "bundle test without Kyverno: $out" ;; esac
  resolve_mapping "$work/elsewhere/notools"
  if out=$(run "$k" bundle validate notools 2>&1); then fail "bundle validate without oscal-cli exit 0, want 1"; fi
  case "$out" in *"oscal-cli"*"$oscal_cli_version"*) ;; *) fail "bundle validate without oscal-cli: $out" ;; esac
  rm -rf -- "$work/elsewhere/notools"

  if [ -z "${KONSTAPEL_SMOKE_TOOL_PATH:-}" ]; then
    echo "native-smoke: KONSTAPEL_SMOKE_TOOL_PATH is not set; the offline authoring workflow did not run"
    return 0
  fi
  # The offline workflow. Every proxy is a closed local port, the
  # kubeconfig names a closed port, and the project has only local OSCAL
  # documents. Git uses no global or system configuration.
  local closed=http://127.0.0.1:1 a="$work/elsewhere/acme" d1 d2
  arun() {
    (cd "$work/elsewhere" && env -i PATH="$KONSTAPEL_SMOKE_TOOL_PATH" HOME="$work/home" ${JAVA_HOME:+JAVA_HOME="$JAVA_HOME"} \
      HTTPS_PROXY=$closed HTTP_PROXY=$closed ALL_PROXY=$closed https_proxy=$closed http_proxy=$closed all_proxy=$closed \
      KUBECONFIG="$work/home/kubeconfig" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
      GIT_AUTHOR_NAME=Smoke GIT_AUTHOR_EMAIL=smoke@example.com GIT_COMMITTER_NAME=Smoke GIT_COMMITTER_EMAIL=smoke@example.com \
      GIT_AUTHOR_DATE=2026-01-02T03:04:05Z GIT_COMMITTER_DATE=2026-01-02T03:04:05Z "$@")
  }
  out=$(arun kyverno version 2>&1) || fail "kyverno version failed: $out"
  case "$out" in *"$kyverno_version"*) ;; *) fail "the tool PATH has another Kyverno CLI: $out" ;; esac
  out=$(arun oscal-cli --version 2>&1) || fail "oscal-cli --version failed: $out"
  case "$out" in *oscal-cli*"$oscal_cli_version"*) ;; *) fail "the tool PATH has another OSCAL CLI: $out" ;; esac

  out=$(arun "$k" bundle init --repository https://git.example.com/acme/policies acme 2>&1) || fail "bundle init: $out"
  out=$(arun "$k" bundle lock acme 2>&1) || fail "bundle lock: $out"
  case "$out" in *"The project needs no bundle.lock."*) ;; *) fail "bundle lock: $out" ;; esac
  if out=$(arun "$k" bundle validate acme 2>&1); then fail "bundle validate accepts a mapping placeholder"; fi
  case "$out" in *"unresolved mapping placeholder"*) ;; *) fail "bundle validate with a placeholder: $out" ;; esac
  resolve_mapping "$a"
  printf 'Example license\n' >"$a/LICENSE"
  out=$(arun "$k" bundle validate acme 2>&1) || fail "bundle validate: $out"
  out=$(arun "$k" bundle test acme 2>&1) || fail "bundle test: $out"
  [ -f "$a/test-result.json" ] || fail "bundle test wrote no test-result.json"
  arun git init -q --object-format=sha1 acme || fail "git init failed"
  arun git -C acme add -A || fail "git add failed"
  arun git -C acme commit -q -m acme || fail "git commit failed"
  out=$(arun "$k" bundle build --out out1 acme 2>&1) || fail "bundle build: $out"
  case "$out" in *"The bundle is not pushed and not signed. The provenance is not attested."*) ;; *) fail "bundle build: $out" ;; esac
  d1=$(printf '%s\n' "$out" | sed -n 's/^Manifest digest: //p')
  case "$d1" in sha256:????????????????????????????????????????????????????????????????) ;; *) fail "bundle build prints no digest: $out" ;; esac
  out=$(arun "$k" bundle build --out out2 acme 2>&1) || fail "second bundle build: $out"
  d2=$(printf '%s\n' "$out" | sed -n 's/^Manifest digest: //p')
  [ "$d1" = "$d2" ] || fail "two builds give different digests: $d1 and $d2"
  p1=$(cat "$work/elsewhere/out1/provenance.json" 2>/dev/null) || fail "bundle build wrote no provenance.json"
  [ "$p1" = "$(cat "$work/elsewhere/out2/provenance.json")" ] || fail "two builds give different provenance.json"
  case "$p1" in *'"path": "bundle.yaml"'*'"gitCommit": "'*) ;; *) fail "provenance.json does not name bundle.yaml and the commit: $p1" ;; esac
  printf 'require-labels:\n  labels:\n    - key: team\n' >"$work/elsewhere/values.yaml"
  out=$(arun "$k" bundle profile --digest "$d1" --baseline custom --values values.yaml --out profile.yaml out1 2>&1) || fail "bundle profile: $out"
  grep -q '^kind: ComplianceProfile$' "$work/elsewhere/profile.yaml" || fail "the profile is not a ComplianceProfile"
  grep -q "digest: $d1\$" "$work/elsewhere/profile.yaml" || fail "the profile does not name the digest $d1"
  grep -q 'baseline: custom$' "$work/elsewhere/profile.yaml" || fail "the profile does not select the baseline custom"
  echo "native-smoke: offline authoring workflow OK (bundle $d1)"
}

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
  host_platform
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

  # Bundle authoring (task 5.4). The kubeconfig above names a closed port.
  authoring "$k" "$p" "$work"

  echo "native-smoke: $os/$arch OK ($name)"
}

# authoring_prefix PREFIX: the authoring checks of an installed prefix.
authoring_prefix() {
  local prefix=$1 work
  case "$prefix" in /*) ;; *) prefix=$repo/$prefix ;; esac
  local k="$prefix/bin/konstapel" p="$prefix/bin/kubectl-konstapel"
  [ -x "$k" ] && [ -x "$p" ] || fail "$prefix: a program is missing or not executable"
  work=$(mktemp -d "${TMPDIR:-/tmp}/konstapel-smoke.XXXXXX")
  trap "rm -rf -- '$work'" EXIT
  mkdir -p "$work/empty-path" "$work/home" "$work/elsewhere"
  run() { (cd "$work/elsewhere" && env -i PATH="$work/empty-path" HOME="$work/home" "$@"); }
  cat >"$work/home/kubeconfig" <<'EOF'
apiVersion: v1
kind: Config
clusters: [{name: closed, cluster: {server: "https://127.0.0.1:1", insecure-skip-tls-verify: true}}]
users: [{name: smoke, user: {token: smoke}}]
contexts: [{name: closed, context: {cluster: closed, user: smoke}}]
current-context: closed
EOF
  authoring "$k" "$p" "$work"
  echo "native-smoke: authoring OK ($prefix)"
}

case "${1:-}" in
  package) [ $# -eq 2 ] || fail "usage: $0 package DIR"; write_package "$2" ;;
  check) shift; check "$@" ;;
  tools) [ $# -eq 2 ] || fail "usage: $0 tools DIR"; write_tools "$2" ;;
  authoring) [ $# -eq 2 ] || fail "usage: $0 authoring PREFIX"; authoring_prefix "$2" ;;
  *) fail "usage: $0 package DIR | check [ARCHIVE_DIR [PACKAGE_DIR]] | tools DIR | authoring PREFIX" ;;
esac
