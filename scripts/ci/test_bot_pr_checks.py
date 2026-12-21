"""The required checks of a bot-opened PR come from its dispatched `test` run.

helm-oci 6.5.1: see scripts/ci/bot-pr-checks.py and docs/releases.md.
"""

import importlib.util
from pathlib import Path
import re
import unittest


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
spec = importlib.util.spec_from_file_location("bot_pr_checks", HERE / "bot-pr-checks.py")
bot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bot)

REPO = "backend-bunny/Konstapel"
SHA = "a" * 40
OTHER = "b" * 40
RELEASE = "release-please--branches--main--components--konstapel"
HELD = 101
TARGET = f"https://github.com/{REPO}/actions/runs/42/attempts/1"


def required_rule(*checks):
    return {"type": "required_status_checks",
            "parameters": {"required_status_checks": [{"context": c, "integration_id": i} for c, i in checks]}}


RULES = [{"type": "pull_request"}, required_rule(("checks", 15368), ("acceptance", 15368))]


def job(workflow, name):
    text = (WORKFLOWS / workflow).read_text()
    found = re.search(rf"(?ms)^  {re.escape(name)}:\n(.*?)(?=^  \S|\Z)", text)
    assert found, f"{workflow} has no job {name}"
    return found.group(1)


def pr(**changes):
    value = {"number": 559, "title": "chore: release 0.7.0", "user": {"login": "github-actions[bot]"},
             "base": {"ref": "main"},
             "head": {"ref": RELEASE, "sha": SHA, "repo": {"full_name": REPO}}}
    for key, item in changes.items():
        if key in ("ref", "sha", "repo"):
            value["head"][key] = item
        else:
            value[key] = item
    return value


def run(path=".github/workflows/test.yml", conclusion="action_required", suite=HELD, sha=SHA):
    return {"id": suite * 10, "path": path, "conclusion": conclusion, "check_suite_id": suite, "head_sha": sha}


class FakeGitHub:
    """Commit statuses on SHA; the GraphQL rollup shows the latest one per context."""

    def __init__(self, pulls=None, runs=None, rules=None, required=bot.REQUIRED, head=SHA, counts=True):
        self.pulls = [pr()] if pulls is None else pulls
        self.runs = [run(), run(".github/workflows/image.yml", suite=HELD + 1)] if runs is None else runs
        self.rules = RULES if rules is None else rules
        self.required = set(required)
        self.head = head
        self.counts = counts
        self.calls = []
        self.created = []
        self.statuses = {}

    def __call__(self, method, endpoint, body=None):
        self.calls.append((method, endpoint))
        if method == "GET" and "/pulls?" in endpoint:
            return self.pulls
        if method == "GET" and "/actions/runs?" in endpoint:
            return {"workflow_runs": self.runs}
        if method == "GET" and endpoint == f"repos/{REPO}/rules/branches/main?per_page=100":
            return self.rules
        if method == "POST" and endpoint == f"repos/{REPO}/statuses/{SHA}":
            self.created.append(body)
            if self.counts:
                self.statuses[body["context"]] = body
            return {"id": len(self.created), "context": body["context"], "state": body["state"]}
        if method == "POST" and endpoint == "graphql":
            assert body["variables"] == {"owner": "backend-bunny", "name": "Konstapel", "number": 559}
            nodes = [{"__typename": "CheckRun"}] + [
                {"__typename": "StatusContext", "context": c, "state": b["state"].upper(),
                 "targetUrl": b["target_url"], "isRequired": c in self.required}
                for c, b in self.statuses.items()]
            return {"data": {"repository": {"pullRequest": {
                "headRefOid": self.head,
                "commits": {"nodes": [{"commit": {"oid": self.head, "statusCheckRollup": {
                    "contexts": {"pageInfo": {"hasNextPage": False}, "nodes": nodes}}}}]}}}}}
        raise AssertionError(f"unexpected call {method} {endpoint}")


def env(**changes):
    value = {"GITHUB_REPOSITORY": REPO, "GITHUB_SHA": SHA, "GITHUB_REF_NAME": RELEASE, "GITHUB_REF_TYPE": "branch",
             "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ID": "42", "GITHUB_RUN_ATTEMPT": "1",
             "GITHUB_SERVER_URL": "https://github.com", "CHECKS_RESULT": "success", "ACCEPTANCE_RESULT": "success"}
    value.update(changes)
    return value


def report(api, lint=True, **changes):
    lines = []
    code = bot.report(env(**changes), api=api, out=lines.append, lint=lambda: lint, sleep=lambda _: None)
    return code, lines


class ReportTests(unittest.TestCase):
    def test_reports_both_results_on_the_tested_commit(self):
        api = FakeGitHub()
        code, lines = report(api)
        self.assertEqual(code, 0)
        self.assertEqual([(c["context"], c["state"]) for c in api.created],
                         [("checks", "success"), ("acceptance", "success")])
        self.assertTrue(all(c["target_url"] == TARGET for c in api.created))
        self.assertTrue(all(len(c["description"]) <= 140 for c in api.created))
        self.assertIn("counts both statuses", lines[-1])
        self.assertIn(("GET", f"repos/{REPO}/pulls?state=open&base=main&head=backend-bunny:{RELEASE}&per_page=100"),
                      api.calls)

    def test_only_success_passes(self):
        for result, expected in (("failure", "failure"), ("cancelled", "error"), ("skipped", "failure"),
                                 ("", "failure"), ("neutral", "failure"), ("pending", "failure")):
            with self.subTest(result=result):
                api = FakeGitHub()
                report(api, CHECKS_RESULT=result, ACCEPTANCE_RESULT=result)
                self.assertEqual([c["state"] for c in api.created], [expected, expected])

    def test_failed_title_or_documentation_lint_fails_checks_only(self):
        for title, lint in (("release 0.7.0", True), ("chore: release 0.7.0", False)):
            with self.subTest(title=title, lint=lint):
                api = FakeGitHub(pulls=[pr(title=title)])
                report(api, lint=lint)
                self.assertEqual([(c["context"], c["state"]) for c in api.created],
                                 [("checks", "failure"), ("acceptance", "success")])

    def test_other_events_and_branches_report_nothing_without_api_calls(self):
        cases = [
            {"GITHUB_EVENT_NAME": "pull_request"},
            {"GITHUB_EVENT_NAME": "push", "GITHUB_REF_NAME": "main"},
            {"GITHUB_REF_TYPE": "tag"},
            {"GITHUB_REF_NAME": "main"},
            {"GITHUB_REF_NAME": "feature/x"},
            {"GITHUB_REF_NAME": "release-please--branches--main--x/y"},
            {"GITHUB_REF_NAME": "chore/nix-vendor-hash-2"},
            {"GITHUB_REF_NAME": "release-please--branches--other--components--konstapel"},
        ]
        for case in cases:
            with self.subTest(case=case):
                api = FakeGitHub()
                code, lines = report(api, **case)
                self.assertEqual(code, 0)
                self.assertEqual(api.calls, [])
                self.assertIn("nothing to report", lines[0])

    def test_every_bot_branch_is_trusted(self):
        for branch in (RELEASE, "chore/image-lock-refresh", "chore/nix-vendor-hash"):
            with self.subTest(branch=branch):
                api = FakeGitHub(pulls=[pr(ref=branch, title="build(nix): update flake vendorHash for go.sum")])
                report(api, GITHUB_REF_NAME=branch)
                self.assertEqual(len(api.created), 2)

    def test_untrusted_pull_requests_get_nothing(self):
        cases = {
            "no PR": [],
            "two PRs": [pr(), pr(number=560)],
            "fork": [pr(repo={"full_name": "someone/Konstapel"})],
            "deleted fork": [pr(repo=None)],
            "human author": [pr(user={"login": "someone"})],
            "app author": [pr(user={"login": "konstapel-automation[bot]"})],
            "head moved": [pr(sha=OTHER)],
            "other branch": [pr(ref="feature/x")],
            "other base": [dict(pr(), base={"ref": "release"})],
        }
        for label, pulls in cases.items():
            with self.subTest(case=label):
                api = FakeGitHub(pulls=pulls)
                code, lines = report(api)
                self.assertEqual(code, 0)
                self.assertEqual(api.created, [])
                self.assertTrue(lines[0].startswith("Nothing to report"), lines)

    def test_the_prs_own_test_run_reports_instead(self):
        # A maintainer approved the held run: its newer results must not be
        # replaced by the dispatched run's results.
        for conclusion in (None, "success", "failure"):
            with self.subTest(conclusion=conclusion):
                api = FakeGitHub(runs=[run(conclusion=conclusion), run(".github/workflows/image.yml", suite=HELD + 1)])
                code, lines = report(api)
                self.assertEqual(code, 0)
                self.assertEqual(api.created, [])
                self.assertIn("own test run", lines[0])

    def test_without_a_held_pull_request_run_nothing_can_count(self):
        api = FakeGitHub(runs=[run(".github/workflows/image.yml", conclusion="success")])
        with self.assertRaisesRegex(bot.ReportError, "no held pull_request run"):
            report(api)
        self.assertEqual(api.created, [])

    def test_runs_of_another_commit_are_ignored(self):
        api = FakeGitHub(runs=[run(sha=OTHER)])
        with self.assertRaisesRegex(bot.ReportError, "no held pull_request run"):
            report(api)

    def test_a_rule_that_requires_another_app_stops_before_reporting(self):
        for rules in ([required_rule(("checks", 999), ("acceptance", 15368))],
                      [required_rule(("checks", 15368)), required_rule(("acceptance", 999))]):
            with self.subTest(rules=rules):
                api = FakeGitHub(rules=rules)
                with self.assertRaisesRegex(bot.ReportError, "would not count"):
                    report(api)
                self.assertEqual(api.created, [])

    def test_a_rule_without_a_source_or_without_the_contexts_is_accepted(self):
        for rules in ([required_rule(("checks", None), ("acceptance", None))], []):
            with self.subTest(rules=rules):
                api = FakeGitHub(rules=rules)
                self.assertEqual(report(api)[0], 0)

    def test_a_status_that_the_pr_does_not_count_fails_visibly(self):
        cases = {
            "not required": {"required": ("checks",)},
            "not stored": {"counts": False},
            "head moved": {"head": OTHER},
        }
        for label, changes in cases.items():
            with self.subTest(case=label):
                api = FakeGitHub(**changes)
                with self.assertRaises(bot.ReportError):
                    report(api)
                self.assertEqual(len(api.created), 2)

    def test_a_newer_status_of_another_run_fails_the_verification(self):
        class Overwritten(FakeGitHub):
            def __call__(self, method, endpoint, body=None):
                result = super().__call__(method, endpoint, body)
                if endpoint.endswith(f"/statuses/{SHA}") and body["context"] == "acceptance":
                    self.statuses["acceptance"] = dict(body, target_url=f"https://github.com/{REPO}/actions/runs/43/attempts/1")
                return result
        api = Overwritten()
        with self.assertRaisesRegex(bot.ReportError, "does not count acceptance=success"):
            report(api)

    def test_the_verification_waits_for_the_rollup(self):
        class Late(FakeGitHub):
            def __init__(self):
                super().__init__()
                self.queries = 0

            def __call__(self, method, endpoint, body=None):
                if endpoint == "graphql":
                    self.queries += 1
                    if self.queries < 3:
                        return {"data": {"repository": {"pullRequest": {"headRefOid": SHA, "commits": {"nodes": [
                            {"commit": {"oid": SHA, "statusCheckRollup": None}}]}}}}}
                return super().__call__(method, endpoint, body)
        api = Late()
        self.assertEqual(report(api)[0], 0)
        self.assertEqual(api.queries, 3)

    def test_invalid_commit_is_refused(self):
        with self.assertRaises(bot.ReportError):
            report(FakeGitHub(), GITHUB_SHA="main")


class WorkflowTests(unittest.TestCase):
    def test_the_job_runs_last_and_only_for_dispatched_bot_branches(self):
        body = job("test.yml", "bot-pr-checks")
        self.assertIn("needs: [checks, acceptance]\n", body)
        condition = re.search(r"if: >-\n((?:      .*\n)+)", body).group(1)
        condition = " ".join(condition.split())
        self.assertEqual(condition,
                         "always() && github.event_name == 'workflow_dispatch' && "
                         f"(startsWith(github.ref, 'refs/heads/{bot.RELEASE_PREFIX}') || "
                         + " || ".join(f"github.ref == 'refs/heads/{b}'" for b in bot.EXACT_BRANCHES) + ")")
        self.assertIn("run: python3 -I scripts/ci/bot-pr-checks.py\n", body)
        self.assertIn("CHECKS_RESULT: ${{ needs.checks.result }}\n", body)
        self.assertIn("ACCEPTANCE_RESULT: ${{ needs.acceptance.result }}\n", body)
        self.assertIn("persist-credentials: false", body)
        self.assertIn("fetch-depth: 0", body)

    def test_only_this_job_can_write_commit_statuses(self):
        body = job("test.yml", "bot-pr-checks")
        permissions = re.search(r"\n    permissions:\n((?:      .*\n)+)", body).group(1)
        self.assertEqual(sorted(re.findall(r"(\S+): (\S+)", permissions)),
                         [("actions", "read"), ("contents", "read"), ("pull-requests", "read"), ("statuses", "write")])
        text = (WORKFLOWS / "test.yml").read_text()
        self.assertEqual(text.split("\njobs:", 1)[0].count("permissions:\n  contents: read\n"), 1)
        for path in sorted(WORKFLOWS.glob("*.yml")):
            with self.subTest(workflow=path.name):
                content = path.read_text()
                self.assertNotIn("pull_request_target", content)
                self.assertNotIn("write-all", content)
                self.assertNotRegex(content, r"(?m)^\s+checks: write$")
                expected = 1 if path.name == "test.yml" else 0
                self.assertEqual(len(re.findall(r"(?m)^\s+statuses: write$", content)), expected)

    def test_the_required_job_names_stay_reserved(self):
        # The reported names are the required contexts and the jobs they mirror.
        self.assertEqual(bot.REQUIRED, ("checks", "acceptance"))
        for name in bot.REQUIRED:
            self.assertNotRegex(job("test.yml", name), r"(?m)^    name:")
        self.assertNotRegex(job("test.yml", "bot-pr-checks"), r"(?m)^    name:")

    def test_title_pattern_matches_the_checks_job(self):
        step = re.search(r"pattern='([^']+)'", job("test.yml", "checks")).group(1)
        self.assertEqual(bot.TITLE.pattern, step)

    def test_documentation_lint_matches_the_checks_job(self):
        step = re.search(r"run: python3 -I (scripts/docs-lint/docs_lint\.py .*) --base", job("test.yml", "checks")).group(1)
        self.assertEqual(" ".join(bot.DOCS_LINT[:-2]), step)
        self.assertEqual(bot.DOCS_LINT[-2:], ("--base", "origin/main"))

    def test_every_dispatched_bot_branch_is_trusted_and_no_other(self):
        dispatched = set()
        for path in sorted(WORKFLOWS.glob("*.yml")):
            for ref in re.findall(r"gh workflow run test\.yml [^\n]*--ref (\S+)", path.read_text()):
                dispatched.add((path.name, ref))
        self.assertEqual(dispatched, {("release-please.yml", '"$branch"'),
                                      ("lock-refresh.yml", "chore/image-lock-refresh"),
                                      ("nix-vendor-hash.yml", "chore/nix-vendor-hash")})
        self.assertEqual(set(bot.EXACT_BRANCHES), {ref for _, ref in dispatched if not ref.startswith('"')})
        release = (WORKFLOWS / "release-please.yml").read_text()
        self.assertIn('jq -r \'.[].headBranchName\'', release)
        # release-please names its branch release-please--branches--<target>--components--<name>.
        self.assertTrue(bot.trusted_branch("release-please--branches--main--components--konstapel"))


if __name__ == "__main__":
    unittest.main()
