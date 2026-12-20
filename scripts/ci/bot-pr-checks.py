#!/usr/bin/env python3
"""Report a dispatched `test` run as the required checks of a bot-opened PR.

A PR that a workflow opens or updates with GITHUB_TOKEN gets `pull_request`
runs held at approval required, so its required `checks` and `acceptance`
contexts never report. The bot workflow dispatches `test` on the PR branch
instead, but GitHub ignores check runs of a `workflow_dispatch` run for the
PR's required checks. This script runs as the last job of that dispatched run.
It creates `checks` and `acceptance` check runs on the tested commit with the
results of the jobs of the same names. A check run made with GITHUB_TOKEN joins
an existing GitHub Actions check suite of the commit; when that suite belongs
to a `pull_request` run, GitHub counts it. The script verifies this and fails
when GitHub put the check runs anywhere else. It also runs the two steps of
`checks` that run only for pull_request events, the Conventional Commit title
check and the strict documentation lint, and reports `checks` as failed when
one of them fails.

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


BOT_LOGIN = "github-actions[bot]"
# Branches that only the bot workflows write. Keep in step with the dispatch
# steps of release-please.yml, lock-refresh.yml and nix-vendor-hash.yml.
EXACT_BRANCHES = ("chore/image-lock-refresh", "chore/nix-vendor-hash")
RELEASE_PREFIX = "release-please--branches--main--"
WORKFLOW = ".github/workflows/test.yml"
REQUIRED = ("checks", "acceptance")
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


def conclusion(result):
    """Map a job result to a check conclusion. Only success passes."""
    return {"success": "success", "cancelled": "cancelled"}.get(result, "failure")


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


def report(env, api=gh, out=print, lint=docs_lint_passes):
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
    held_suites = {r["check_suite_id"] for r in runs if r["conclusion"] == "action_required"}
    if not held_suites:
        raise ReportError(f"PR #{pr['number']} has no held pull_request run for {commit}; "
                          "GitHub would not count a reported check. Approve or rerun its checks instead.")

    results = {name: conclusion(env.get(f"{name.upper()}_RESULT", "")) for name in REQUIRED}
    # The two steps of `checks` that run only for pull_request events.
    problems = []
    if not TITLE.match(pr["title"]):
        problems.append("The PR title is not a Conventional Commit title.")
    if not lint():
        problems.append("The strict documentation lint failed for the changes against main.")
    if problems:
        results["checks"] = "failure"
    run_url = f"{env.get('GITHUB_SERVER_URL', 'https://github.com')}/{repository}/actions/runs/{env['GITHUB_RUN_ID']}"
    misplaced = []
    for name in REQUIRED:
        summary = (f"Result of the `{name}` job of the dispatched `test` run {env['GITHUB_RUN_ID']} "
                   f"(attempt {env.get('GITHUB_RUN_ATTEMPT', '1')}) for {commit}. "
                   f"GitHub holds the pull_request runs of PR #{pr['number']} because GITHUB_TOKEN updated it.")
        if name == "checks" and problems:
            summary += " " + " ".join(problems)
        check = api("POST", f"repos/{repository}/check-runs", {
            "name": name,
            "head_sha": commit,
            "status": "completed",
            "conclusion": results[name],
            "details_url": run_url,
            "external_id": env["GITHUB_RUN_ID"],
            "output": {"title": f"{name}: {results[name]} (dispatched run)", "summary": summary},
        })
        suite = check["check_suite"]["id"]
        out(f"Reported {name}={results[name]} on {commit} for PR #{pr['number']} (check run {check['id']}, suite {suite}).")
        if suite not in held_suites:
            misplaced.append(f"{name} (suite {suite})")
    if misplaced:
        raise ReportError("GitHub attached " + ", ".join(misplaced) + " to a check suite that is not a held "
                          f"pull_request run of PR #{pr['number']}, so the PR does not count it. "
                          "A maintainer must approve the held runs.")
    return 0


def main():
    try:
        return report(os.environ)
    except (ReportError, KeyError) as error:
        print(f"bot-pr-checks: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
