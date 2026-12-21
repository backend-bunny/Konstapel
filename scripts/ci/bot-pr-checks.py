#!/usr/bin/env python3
"""Report a dispatched `test` run as the required checks of a bot-opened PR.

A PR that a workflow opens or updates with GITHUB_TOKEN gets `pull_request`
runs held at approval required, so its required `checks` and `acceptance`
contexts never report. The bot workflow dispatches `test` on the PR branch
instead, but GitHub ignores check runs of a `workflow_dispatch` run for the
PR's required checks. This script runs as the last job of that dispatched run.
It sets the commit statuses `checks` and `acceptance` on the tested commit with
the results of the jobs of the same names. A commit status belongs to the
commit, not to a check suite, so GitHub counts it for the PR whatever run made
it. (Check runs made with GITHUB_TOKEN join a check suite that GitHub picks;
it counts them only in a held `pull_request` suite, and the pick is not
deterministic.) The ruleset requires both contexts from GitHub Actions; a
status set with GITHUB_TOKEN comes from GitHub Actions. The script checks the
ruleset before it reports and verifies afterwards that the PR counts each
status as its required context, and fails otherwise. It also runs the two
steps of `checks` that run only for pull_request events, the Conventional
Commit title check and the strict documentation lint, and reports `checks` as
failed when one of them fails.

It reports nothing unless every condition holds: a `workflow_dispatch` event on
a trusted bot branch, exactly one open same-repository PR into main from that
branch, opened by `github-actions[bot]`, whose head is the tested commit, and
no `test` run of the PR itself that is approved (the PR's own run reports
then). See docs/releases.md#bot-pull-requests.
"""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time


BOT_LOGIN = "github-actions[bot]"
# Branches that only the bot workflows write. Keep in step with the dispatch
# steps of release-please.yml, lock-refresh.yml and nix-vendor-hash.yml.
EXACT_BRANCHES = ("chore/image-lock-refresh", "chore/nix-vendor-hash", "exp/botpr-status-e2e")
RELEASE_PREFIX = "release-please--branches--main--"
WORKFLOW = ".github/workflows/test.yml"
REQUIRED = ("checks", "acceptance")
# The GitHub App behind GITHUB_TOKEN. The ruleset requires the contexts from it.
GITHUB_ACTIONS_APP_ID = 15368
# GitHub shows a commit status description of at most 140 characters.
DESCRIPTION_LIMIT = 140
ROLLUP = """
query($owner: String!, $name: String!, $number: Int!) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      headRefOid
      commits(last: 1) { nodes { commit { oid statusCheckRollup { contexts(first: 100) {
        pageInfo { hasNextPage }
        nodes { __typename ... on StatusContext { context state targetUrl isRequired(pullRequestNumber: $number) } }
      } } } } }
    }
  }
}
"""
# The same pattern as the PR title step of the `checks` job in test.yml.
TITLE = re.compile(r"^(feat|fix|perf|revert|build|deps|docs|ci|chore|test|refactor|style)(\([^)]+\))?!?: .+")
SHA = re.compile(r"^[0-9a-f]{40}$")
ROOT = Path(__file__).resolve().parents[2]
# The `checks` job runs this strict lint only for pull_request events.
DOCS_LINT = ("scripts/docs-lint/docs_lint.py", "--strict", "scripts/docs-lint/exceptions.json", "--base", "origin/main")


class ReportError(Exception):
    pass


def gh(method, endpoint, body=None):
    command = ["gh", "api", "-X", method, endpoint]
    if body is not None:
        command += ["--input", "-"]
    result = subprocess.run(command, input=json.dumps(body) if body is not None else None,
                            text=True, capture_output=True, timeout=60, check=False)
    if result.returncode:
        raise ReportError(f"GitHub API {method} {endpoint} failed: {result.stderr.strip()}")
    return json.loads(result.stdout or "null")


def trusted_branch(branch):
    return branch in EXACT_BRANCHES or (branch.startswith(RELEASE_PREFIX) and "/" not in branch)


def docs_lint_passes():
    result = subprocess.run([sys.executable, "-I", *DOCS_LINT], cwd=ROOT, timeout=600, check=False)
    return result.returncode == 0


def state(result):
    """Map a job result to a commit status state. Only success passes."""
    return {"success": "success", "cancelled": "error"}.get(result, "failure")


def check_ruleset(api, repository):
    """Fail unless a GITHUB_TOKEN status can satisfy each required context on main."""
    rules = api("GET", f"repos/{repository}/rules/branches/main?per_page=100")
    sources = {}
    for rule in rules:
        if rule.get("type") != "required_status_checks":
            continue
        for check in rule.get("parameters", {}).get("required_status_checks", []):
            sources.setdefault(check["context"], set()).add(check.get("integration_id"))
    for name in REQUIRED:
        wrong = sources.get(name, set()) - {None, GITHUB_ACTIONS_APP_ID}
        if wrong:
            raise ReportError(f"main requires {name} from the GitHub App {sorted(wrong)}, not from GitHub Actions "
                              f"({GITHUB_ACTIONS_APP_ID}); a status set with GITHUB_TOKEN would not count. "
                              "A maintainer must approve the held runs.")


def counted(api, repository, number, commit):
    """Return the PR's required status contexts on its head commit, by name."""
    owner, name = repository.split("/")
    data = api("POST", "graphql", {"query": ROLLUP, "variables": {"owner": owner, "name": name, "number": number}})
    if data.get("errors"):
        raise ReportError(f"GitHub GraphQL query for PR #{number} failed: {data['errors']}")
    pull = data["data"]["repository"]["pullRequest"]
    nodes = pull["commits"]["nodes"]
    if pull["headRefOid"] != commit or not nodes or nodes[0]["commit"]["oid"] != commit:
        raise ReportError(f"PR #{number} head moved from {commit} while reporting; its own dispatch reports it")
    contexts = (nodes[0]["commit"]["statusCheckRollup"] or {}).get("contexts") or {"nodes": [], "pageInfo": {}}
    found = {n["context"]: n for n in contexts["nodes"]
             if n.get("__typename") == "StatusContext" and n.get("isRequired")}
    return found, bool(contexts["pageInfo"].get("hasNextPage"))


def verify(api, repository, number, commit, expected, target, sleep, attempts=5):
    """Fail unless the PR counts every reported status as its required context."""
    missing = []
    for attempt in range(attempts):
        found, more = counted(api, repository, number, commit)
        missing = [f"{name}={want}" for name, want in expected.items()
                   if (found.get(name) or {}).get("state") != want.upper()
                   or (found.get(name) or {}).get("targetUrl") != target]
        if not missing:
            return
        if attempt + 1 < attempts:
            sleep(5)
    more_note = " (the PR has more than 100 contexts)" if more else ""
    raise ReportError(f"PR #{number} does not count " + ", ".join(missing) + f" from {target} as required "
                      f"status{more_note}. A maintainer must approve the held runs.")


def find_pull_request(api, repository, branch, commit):
    """Return (PR, None) for the PR to report on, or (None, reason) to report nothing."""
    owner = repository.split("/")[0]
    pulls = api("GET", f"repos/{repository}/pulls?state=open&base=main&head={owner}:{branch}&per_page=100")
    pulls = [p for p in pulls if p["head"]["ref"] == branch and p["base"]["ref"] == "main"]
    if len(pulls) != 1:
        return None, f"found {len(pulls)} open PRs from {branch} into main, need exactly one"
    pr = pulls[0]
    if (pr["head"].get("repo") or {}).get("full_name") != repository:
        return None, f"PR #{pr['number']} does not come from {repository}"
    if pr["user"]["login"] != BOT_LOGIN:
        return None, f"PR #{pr['number']} was opened by {pr['user']['login']}, not {BOT_LOGIN}"
    if pr["head"]["sha"] != commit:
        return None, f"PR #{pr['number']} head is now {pr['head']['sha']}; its own dispatch reports it"
    return pr, None


def pull_request_runs(api, repository, commit):
    runs = api("GET", f"repos/{repository}/actions/runs?head_sha={commit}&event=pull_request&per_page=100")
    return [r for r in runs["workflow_runs"] if r["head_sha"] == commit]


def report(env, api=gh, out=print, lint=docs_lint_passes, sleep=time.sleep):
    repository = env["GITHUB_REPOSITORY"]
    commit = env["GITHUB_SHA"]
    branch = env.get("GITHUB_REF_NAME", "")
    if env.get("GITHUB_EVENT_NAME") != "workflow_dispatch" or env.get("GITHUB_REF_TYPE", "branch") != "branch":
        out("Not a dispatched branch run; nothing to report.")
        return 0
    if not trusted_branch(branch):
        out(f"{branch} is not a bot PR branch; nothing to report.")
        return 0
    if not SHA.match(commit):
        raise ReportError(f"invalid commit {commit!r}")
    pr, reason = find_pull_request(api, repository, branch, commit)
    if pr is None:
        out(f"Nothing to report: {reason}.")
        return 0
    runs = pull_request_runs(api, repository, commit)
    own = [r for r in runs if r["path"] == WORKFLOW and r["conclusion"] != "action_required"]
    if own:
        out(f"PR #{pr['number']} has its own test run {own[0]['id']} for {commit}; it reports the checks.")
        return 0
    if not any(r["conclusion"] == "action_required" for r in runs):
        raise ReportError(f"PR #{pr['number']} has no held pull_request run for {commit}; "
                          "it is not a held bot PR. Approve or rerun its checks instead.")
    check_ruleset(api, repository)

    results = {name: state(env.get(f"{name.upper()}_RESULT", "")) for name in REQUIRED}
    # The two steps of `checks` that run only for pull_request events.
    problems = []
    if not TITLE.match(pr["title"]):
        problems.append("The PR title is not a Conventional Commit title.")
    if not lint():
        problems.append("The strict documentation lint failed for the changes against main.")
    if problems:
        results["checks"] = "failure"
        for problem in problems:
            out(problem)
    attempt = env.get("GITHUB_RUN_ATTEMPT", "1")
    target = (f"{env.get('GITHUB_SERVER_URL', 'https://github.com')}/{repository}/actions/runs/"
              f"{env['GITHUB_RUN_ID']}/attempts/{attempt}")
    for name in REQUIRED:
        description = f"{results[name]} in dispatched test run {env['GITHUB_RUN_ID']} attempt {attempt}"
        if name == "checks" and problems:
            description += ": PR title or docs lint failed"
        status = api("POST", f"repos/{repository}/statuses/{commit}", {
            "state": results[name],
            "context": name,
            "target_url": target,
            "description": description[:DESCRIPTION_LIMIT],
        })
        out(f"Reported {name}={results[name]} on {commit} for PR #{pr['number']} (status {status['id']}).")
    verify(api, repository, pr["number"], commit, results, target, sleep)
    out(f"PR #{pr['number']} counts both statuses as its required checks.")
    return 0


def main():
    try:
        return report(os.environ)
    except (ReportError, KeyError) as error:
        print(f"bot-pr-checks: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
