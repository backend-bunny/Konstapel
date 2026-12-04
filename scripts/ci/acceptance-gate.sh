#!/usr/bin/env bash
set -euo pipefail
printf 'Acceptance: %s\n' "${ACCEPTANCE_REASON:-No valid decision recorded.}"
[[ ${SCOPE_RESULT:-} == success && ${CHECKS_RESULT:-} == success ]]

# The classifier's mode must be consistent with the event. Selection is applied
# only to pull requests and only when the maintainer set SCOPE_ENFORCE; in
# shadow mode the applied acceptance decision is the legacy prose allowlist.
enforce=${SCOPE_ENFORCE_ACTIVE:-}
case "$enforce" in
  true | false) ;;
  *) echo 'Missing classifier mode; refusing to pass.' >&2; exit 1 ;;
esac
if [[ $enforce == true ]]; then
  [[ ${GITHUB_EVENT_NAME:-} == pull_request ]] || { echo 'Selection enforced outside a pull request; refusing to pass.' >&2; exit 1; }
  jq -e 'type == "object" and ([.[]] | length > 0 and all(type == "boolean"))' <<<"${SCOPE_STEPS:-}" >/dev/null ||
    { echo 'Enforced selection has no valid step decision; refusing to pass.' >&2; exit 1; }
elif [[ ${GITHUB_EVENT_NAME:-} == pull_request ]]; then
  [[ ${ACCEPTANCE_REQUIRED:-} == "${LEGACY_REQUIRED:-}" ]] ||
    { echo 'Shadow mode applied a decision other than the legacy allowlist; refusing to pass.' >&2; exit 1; }
fi

if [[ ${ACCEPTANCE_REQUIRED:-} == true ]]; then
  # GitHub aggregates the matrix result: any failed/cancelled group fails this
  # gate. The matrix and publishing verifier use acceptance-groups.json.
  [[ ${LIVE_RESULT:-} == success ]]
elif [[ ${ACCEPTANCE_REQUIRED:-} == false && ${GITHUB_EVENT_NAME:-} == pull_request ]]; then
  [[ ${LIVE_RESULT:-} == skipped ]]
  echo 'Full acceptance skipped for a PR whose changes cannot affect it.'
else
  echo 'Invalid acceptance decision; refusing to pass.' >&2
  exit 1
fi
