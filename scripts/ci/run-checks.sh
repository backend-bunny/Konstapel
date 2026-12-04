#!/usr/bin/env bash
# Run the `checks` job's steps that the PR classifier selected, in `task check`
# order (scripts/ci/test_scope.py keeps the two lists identical).
#
#   SCOPE_STEPS         JSON from scripts/ci/classify.py; unset or empty runs
#                       every step, which is `task check`
#   SCOPE_GO_PACKAGES   packages for the Go tests (default ./...)
#   SCOPE_STEP_LOG      file that receives "<step> pass|fail|skipped" lines
#   SCOPE_TEST_LOG      file that receives the Go test output
set -euo pipefail

steps=${SCOPE_STEPS:-}
packages=${SCOPE_GO_PACKAGES:-./...}
step_log=${SCOPE_STEP_LOG:-/dev/null}
test_log=${SCOPE_TEST_LOG:-/dev/null}

selected() {
  [[ -z $steps ]] || jq -e --arg step "$1" '.[$step] == true' <<<"$steps" >/dev/null
}

run() {
  local name=$1
  shift
  if ! selected "$name"; then
    echo "skipped: $name (not selected by the PR classifier)"
    echo "$name skipped" >>"$step_log"
    return 0
  fi
  if "$@"; then
    echo "$name pass" >>"$step_log"
  else
    echo "$name fail" >>"$step_log"
    return 1
  fi
}

run_go_tests() {
  # `task test` word-splits the package list on purpose; tee keeps the output for the report.
  task test PARTS=go PACKAGES="$packages" 2>&1 | tee "$test_log"
}

run deps task deps:check
run content task content:check
run build task build
run lint task lint
run go run_go_tests
for part in example python promtool; do
  run "$part" task test PARTS="$part"
done
run policies task policies:test
