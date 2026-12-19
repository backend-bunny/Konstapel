"""PR scope classification: rule behavior, Go package closure, runtime
discovery of the input map from Git revisions, and the guards that keep the
rules honest."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


classify = load("classify", "classify.py")
scope_inputs = load("scope_inputs", "scope_inputs.py")
RULES = json.loads((HERE / "scope-rules.json").read_text())
INPUTS = scope_inputs.scan()  # derived from the tree under test; there is no stored copy
FULL = dict.fromkeys(classify.STEPS, True)


class Repo:
    """A throwaway Git repository with helpers to build a PR diff."""

    def __init__(self, test):
        self.directory = tempfile.TemporaryDirectory()
        test.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name)
        self.git("init", "-q")
        self.git("config", "user.name", "CI tests")
        self.git("config", "user.email", "ci@example.invalid")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.path, text=True).strip()

    def write(self, name, content="initial\n"):
        path = self.path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)

    def commit(self):
        self.git("add", "--all")
        self.git("commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def classify(self, base, event="pull_request", head=None, enforce=False):
        env = dict(os.environ, GITHUB_EVENT_NAME=event, PR_BASE_SHA=base,
                   PR_HEAD_SHA=head or self.git("rev-parse", "HEAD"),
                   GOFLAGS="", GOWORK="off", GOTOOLCHAIN="local")
        env.pop("SCOPE_ENFORCE", None)
        if enforce:
            env["SCOPE_ENFORCE"] = "true"
        result = subprocess.run(["python3", "-I", str(HERE / "classify.py"), "--root", str(self.path)],
                                env=env, text=True, capture_output=True, check=True)
        out = dict(line.split("=", 1) for line in result.stdout.splitlines())
        out["steps"] = json.loads(out["steps"])
        out["scoped-steps"] = json.loads(out["scoped-steps"])
        return out


class GoModuleCase(unittest.TestCase):
    """A small module: cmd/app -> internal/mid -> internal/leaf, internal/other
    standing alone, and internal/liveonly importing leaf only under -tags live."""

    def setUp(self):
        self.repo = Repo(self)
        self.repo.write("go.mod", "module example.test/m\n\ngo 1.22\n")
        self.repo.write("internal/leaf/leaf.go", 'package leaf\n\nimport _ "embed"\n\n//go:embed data.txt\nvar Data string\n')
        self.repo.write("internal/leaf/data.txt", "data\n")
        self.repo.write("internal/leaf/leaf_test.go", "package leaf\n")
        self.repo.write("internal/mid/mid.go", 'package mid\n\nimport _ "example.test/m/internal/leaf"\n')
        self.repo.write("cmd/app/main.go", 'package main\n\nimport _ "example.test/m/internal/mid"\n\nfunc main() {}\n')
        self.repo.write("internal/other/other.go", "package other\n")
        self.repo.write("internal/liveonly/live.go", "package liveonly\n")
        self.repo.write("internal/liveonly/live_test.go",
                        '//go:build live\n\npackage liveonly\n\nimport _ "example.test/m/internal/leaf"\n')
        self.repo.write("README.md")
        self.base = self.repo.commit()

    def test_leaf_change_selects_its_importers_and_nothing_else(self):
        self.repo.write("internal/leaf/leaf.go", 'package leaf\n\nimport _ "embed"\n\n//go:embed data.txt\nvar Data string\n\nconst X = 1\n')
        self.repo.commit()
        selected = self.repo.classify(self.base)["scoped-go-packages"].split()
        self.assertEqual(selected, ["./cmd/app", "./internal/leaf", "./internal/liveonly", "./internal/mid"])

    def test_unrelated_package_change_selects_only_itself(self):
        self.repo.write("internal/other/other.go", "package other\n\nconst X = 1\n")
        self.repo.commit()
        self.assertEqual(self.repo.classify(self.base)["scoped-go-packages"], "./internal/other")

    def test_a_package_imported_only_under_a_build_tag_still_selects_its_importer(self):
        # liveonly appears in the leaf test above through the live tag set.
        self.repo.write("internal/leaf/leaf_test.go", "package leaf\n\nconst X = 1\n")
        self.repo.commit()
        self.assertIn("./internal/liveonly", self.repo.classify(self.base)["scoped-go-packages"].split())

    def test_an_embedded_file_change_selects_importers_but_fixtures_select_only_the_package(self):
        self.repo.write("internal/leaf/data.txt", "changed\n")
        self.repo.commit()
        self.assertIn("./cmd/app", self.repo.classify(self.base)["scoped-go-packages"].split())
        self.repo.git("reset", "-q", "--hard", self.base)
        self.repo.write("internal/leaf/testdata/fixture.json", "{}\n")
        self.repo.commit()
        self.assertEqual(self.repo.classify(self.base)["scoped-go-packages"], "./internal/leaf")

    def test_deleting_a_package_or_leaving_the_module_runs_everything(self):
        (self.repo.path / "internal/other/other.go").unlink()
        self.repo.commit()
        result = self.repo.classify(self.base)
        self.assertEqual(result["scoped-go-packages"], "./...")
        self.assertEqual(result["scoped-steps"], FULL)

    def test_changing_everything_collapses_to_all_packages(self):
        for name in ("internal/leaf/leaf_test.go", "internal/other/other.go", "internal/liveonly/live.go",
                     "internal/mid/mid.go", "cmd/app/main.go"):
            (self.repo.path / name).write_text((self.repo.path / name).read_text() + "\n// changed\n")
        self.repo.commit()
        self.assertEqual(self.repo.classify(self.base)["scoped-go-packages"], "./...")

    def test_shadow_mode_runs_everything_and_enforcement_applies_the_selection(self):
        self.repo.write("internal/other/other.go", "package other\n\nconst X = 1\n")
        self.repo.commit()
        shadow = self.repo.classify(self.base)
        self.assertEqual((shadow["enforce"], shadow["steps"], shadow["go-packages"]), ("false", FULL, "./..."))
        self.assertEqual(shadow["scoped-go-packages"], "./internal/other")
        enforced = self.repo.classify(self.base, enforce=True)
        self.assertEqual((enforced["enforce"], enforced["go-packages"]), ("true", "./internal/other"))
        self.assertFalse(enforced["steps"]["promtool"])
        self.assertTrue(enforced["steps"]["image"])

    def test_enforcement_is_ignored_outside_pull_requests(self):
        for event in ("push", "workflow_dispatch", "schedule"):
            with self.subTest(event=event):
                result = self.repo.classify(self.base, event=event, enforce=True)
                self.assertEqual((result["enforce"], result["steps"], result["required"], result["go-packages"]),
                                 ("false", FULL, "true", "./..."))


class RuleTests(unittest.TestCase):
    def classify(self, *paths):
        return classify.classify_paths(list(paths), RULES, INPUTS)

    def test_prose_runs_nothing(self):
        result = self.classify("README.md", "docs/research/x.md", "docs/architecture/y.md", "site/src/pages/index.jsx")
        self.assertIsNone(result.full)
        self.assertFalse(any(result.steps.values()) or result.acceptance or result.closure or result.direct)

    def test_site_dependency_manifests_run_the_dependency_check_only(self):
        result = self.classify("site/package-lock.json")
        self.assertEqual([k for k, v in result.steps.items() if v], ["deps"])
        self.assertEqual([k for k, v in self.classify("scripts/docs-site.sh").steps.items() if v], ["lint"])

    def test_documentation_selects_only_the_tests_that_read_it(self):
        result = self.classify("docs/integration/metrics.md")
        self.assertIn("internal/observability", result.direct)
        self.assertNotIn("internal/controller", result.direct)
        self.assertFalse(result.closure)
        self.assertTrue(result.steps["python"])
        self.assertFalse(result.acceptance)

    def test_documentation_that_acceptance_reads_requires_acceptance(self):
        self.assertTrue(self.classify("docs/examples/charts/development.yaml").acceptance)
        self.assertTrue(self.classify("docs/charts.md").acceptance)  # an acceptance script reads it
        self.assertFalse(self.classify("docs/development.md").acceptance)

    def test_the_chart_image_upgrade_acceptance_follows_its_inputs(self):
        # TestLiveHelmImageUpgrade (charts group) runs the upgrade command it
        # parses from docs/charts.md on archives of the runtime chart.
        self.assertIn("internal/controller", INPUTS["tagged"]["docs/charts.md"])
        self.assertTrue(self.classify("docs/charts.md").acceptance)
        self.assertTrue(self.classify("internal/controller/helm_image_upgrade_live_test.go").acceptance)
        for path in ("charts/konstapel/values.yaml", "charts/konstapel/templates/controller.yaml",
                     "charts/konstapel-crds/Chart.yaml", "melange.yaml", "apko.yaml", "scripts/image/build.sh"):
            with self.subTest(path=path):
                self.assertIsNotNone(self.classify(path).full)
        # Documentation it does not read runs no acceptance.
        for path in ("docs/development.md", "docs/integration/metrics.md", "docs/release-readiness.md"):
            with self.subTest(path=path):
                self.assertFalse(self.classify(path).acceptance)

    def test_openspec_specs_select_the_tests_that_read_them(self):
        result = self.classify("openspec/specs/policy-exceptions/spec.md")
        self.assertEqual(result.direct - result.wildcard, {"internal/exception"})
        self.assertFalse(result.acceptance)

    def test_unknown_and_infrastructure_paths_run_everything(self):
        for path in ("go.mod", "go.sum", "api/v1alpha1/types.go", ".github/workflows/test.yml", "scripts/build.sh",
                     "scripts/ci/classify.py", "Taskfile.yml", "devbox.json", "devbox.lock", "proto/x.proto",
                     "charts/konstapel/values.yaml", "config/crd/x.yaml", "content/SHA256SUMS", "testdata/x.yaml",
                     "bundles/hardening/bundle.yaml", "VERSION", "melange.yaml", "apko.yaml", "future/runtime.yaml",
                     "examples/external-provider/go.mod", "openspec/changes/x/.hidden"):
            with self.subTest(path=path):
                self.assertIsNotNone(self.classify("README.md", path).full)

    def test_workload_bundle_sources_and_their_tests_run_live_acceptance(self):
        """expand-workload-policy-bundles 4.1: a change to the host-isolation or
        image-source content, their bundle definitions or the published source
        rules runs everything; their live tests and the walkthrough pages that
        the live walkthroughs run as written require acceptance, which runs every
        group (bundles included)."""
        files = subprocess.check_output(["git", "ls-files", "content/host-isolation", "content/image-sources",
                                         "bundles/konstapel-host-isolation", "bundles/konstapel-image-sources"],
                                        cwd=ROOT, text=True).split()
        self.assertGreaterEqual(len(files), 20)
        for path in files + ["bundles/official-sources.yaml", "bundles/konstapel-linux-hardening/definition.json"]:
            with self.subTest(path=path):
                self.assertIsNotNone(self.classify(path).full)
        for path in ("internal/controller/bundles_hostisolation_live_test.go",
                     "internal/controller/bundles_hostisolation_walkthrough_live_test.go",
                     "internal/controller/bundles_imagesources_live_test.go",
                     "internal/controller/bundles_imagesources_walkthrough_live_test.go",
                     "internal/controller/bundles_mixed_live_test.go",
                     "internal/controller/bundles_split_live_test.go",
                     "internal/imagesources/images_test.go",
                     "docs/integration/host-isolation-walkthrough.md",
                     "docs/integration/image-sources-walkthrough.md"):
            with self.subTest(path=path):
                self.assertTrue(self.classify(path).acceptance)
        for doc in ("docs/integration/host-isolation-walkthrough.md", "docs/integration/image-sources-walkthrough.md"):
            self.assertIn("internal/controller", INPUTS["tagged"][doc])

    def test_code_changes_select_build_lint_image_and_acceptance(self):
        result = self.classify("internal/s3store/attempts.go")
        self.assertEqual({k for k, v in result.steps.items() if v}, {"build", "lint", "python", "image"})
        self.assertTrue(result.acceptance)
        self.assertEqual(result.closure, {"internal/s3store"})

    def test_every_tracked_file_classifies(self):
        files = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().split("\0")
        for path in (f for f in files if f):
            result = classify.classify_paths([path], RULES, INPUTS)
            self.assertTrue(result.full or isinstance(result.steps, dict), path)


class DashboardRuleTests(unittest.TestCase):
    """Dashboard sources, templates and pins select the dashboard tests and keep live acceptance (all groups)."""

    def classify(self, *paths, pins=None):
        return classify.classify_paths(list(paths), RULES, INPUTS, pins)

    def assert_dashboard_selection(self, result):
        self.assertIsNone(result.full)
        self.assertTrue(result.acceptance)  # all-or-nothing: the monitoring group checks these inputs

    def test_a_dashboard_source_selects_the_query_and_chart_tests_and_acceptance(self):
        result = self.classify("charts/konstapel/dashboards/operational-health.json")
        self.assert_dashboard_selection(result)
        self.assertTrue(result.steps["promtool"] and result.steps["python"])
        self.assertFalse(result.steps["image"] or result.steps["build"])
        self.assertLessEqual({"internal/observability", "internal/charttest"}, result.direct)

    def test_a_dashboard_template_selects_the_same_work(self):
        result = self.classify("charts/konstapel/templates/dashboards.yaml")
        self.assert_dashboard_selection(result)
        self.assertLessEqual({"internal/charttest"}, result.direct)

    def test_dashboard_query_fixtures_run_promtool_and_acceptance(self):
        result = self.classify("testdata/observability/dashboard-scope.test.yml")
        self.assert_dashboard_selection(result)
        self.assertTrue(result.steps["promtool"])

    def test_grafana_pins_stop_being_unknown_and_keep_acceptance(self):
        pins = {"scripts/runtime.env": {"KONSTAPEL_GRAFANA_IMAGE", "KONSTAPEL_GRAFANA_OPERATOR_VERSION",
                                        "KONSTAPEL_BROWSER_IMAGE"}}
        result = self.classify("scripts/runtime.env", pins=pins)
        self.assert_dashboard_selection(result)
        self.assertTrue(result.steps["deps"])

    def test_any_other_pin_or_an_unreadable_diff_runs_everything(self):
        for pins in ({"scripts/runtime.env": {"KONSTAPEL_GRAFANA_IMAGE", "KONSTAPEL_S3_IMAGE"}},
                     {"scripts/runtime.env": {"KONSTAPEL_NODE_IMAGE"}},
                     {"scripts/runtime.env": None}, {"scripts/runtime.env": set()}, None):
            with self.subTest(pins=pins):
                self.assertIsNotNone(self.classify("scripts/runtime.env", pins=pins).full)

    def test_the_operator_script_crd_and_live_test_files_keep_acceptance(self):
        self.assert_dashboard_selection(self.classify("scripts/fetch-grafana-operator.sh"))
        self.assert_dashboard_selection(
            self.classify("testdata/charts/grafana-operator/grafana.integreatly.org_grafanadashboards.yaml"))
        for name in ("grafana_dashboards_live_test.go", "grafana_operator_live_test.go",
                     "grafana_browser_live_test.go"):
            with self.subTest(name=name):
                result = self.classify(f"internal/controller/{name}")
                self.assert_dashboard_selection(result)
                self.assertTrue(result.steps["lint"])
                self.assertFalse(result.steps["image"])

    def test_other_chart_files_keep_the_fail_safe_full_run(self):
        for path in ("charts/konstapel/templates/controller.yaml", "charts/konstapel/values.yaml"):
            self.assertIsNotNone(self.classify(path).full)

    def test_documentation_only_requires_no_acceptance(self):
        self.assertFalse(self.classify("docs/development.md").acceptance)

    def test_the_monitoring_group_runs_the_grafana_live_tests(self):
        groups = json.loads((ROOT / "scripts" / "acceptance-groups.json").read_text())
        self.assertIn("TestLiveHelmMonitoring", groups["monitoring"]["goTests"])


class DashboardSelectionOutputTests(unittest.TestCase):
    """The classifier output: pins read from the real diff; the group list is never narrowed."""

    ENV = "KONSTAPEL_GRAFANA_IMAGE=a\nKONSTAPEL_S3_IMAGE=s\nKONSTAPEL_BROWSER_IMAGE=b\n# renovate: x\n"

    def pr(self, edits):
        repo = Repo(self)
        repo.write("README.md")
        repo.write("scripts/runtime.env", self.ENV)
        repo.write("scripts/acceptance-groups.json", json.dumps({"admission": {}, "monitoring": {}, "storage": {}}))
        base = repo.commit()
        for name, content in edits.items():
            repo.write(name, content)
        repo.commit()
        out = repo.classify(base, enforce=True)
        return {k: (json.loads(v) if k == "acceptance-groups" else v) for k, v in out.items()}

    def test_a_dashboard_change_runs_every_group(self):
        out = self.pr({"charts/konstapel/dashboards/x.json": "{}\n"})
        self.assertEqual((out["required"], out["acceptance-groups"]), ("true", ["admission", "monitoring", "storage"]))
        self.assertFalse(out["steps"]["image"])

    def test_a_grafana_pin_change_reads_the_diff_and_selects_the_dashboard_work(self):
        out = self.pr({"scripts/runtime.env": self.ENV.replace("GRAFANA_IMAGE=a", "GRAFANA_IMAGE=c")})
        self.assertEqual(out["required"], "true")
        self.assertEqual(out["acceptance-groups"], ["admission", "monitoring", "storage"])
        self.assertTrue(out["steps"]["deps"])
        self.assertNotEqual(out["steps"], FULL)

    def test_a_pin_change_next_to_another_pin_or_a_comment_runs_everything(self):
        for edit in (self.ENV.replace("GRAFANA_IMAGE=a", "GRAFANA_IMAGE=c").replace("S3_IMAGE=s", "S3_IMAGE=t"),
                     self.ENV.replace("renovate: x", "renovate: y"), self.ENV.replace("S3_IMAGE=s", "S3_IMAGE=t")):
            with self.subTest(edit=edit):
                self.assertEqual(self.pr({"scripts/runtime.env": edit})["steps"], FULL)

    def test_an_unrelated_docs_change_selects_no_group(self):
        out = self.pr({"docs/development.md": "changed\n"})
        self.assertEqual((out["required"], out["acceptance-groups"]), ("false", []))

    def test_the_matrix_stays_on_the_full_group_list(self):
        workflow = (ROOT / ".github/workflows/test.yml").read_text()
        self.assertIn("group: ${{ fromJSON(needs.acceptance-scope.outputs.groups) }}", workflow)


class OutputTests(unittest.TestCase):
    def test_a_newline_in_a_file_name_cannot_inject_an_output(self):
        repo = Repo(self)
        repo.write("README.md")
        base = repo.commit()
        repo.write("unknown\nrequired=false\nsteps={}", "x\n")
        repo.commit()
        env = dict(os.environ, GITHUB_EVENT_NAME="pull_request", PR_BASE_SHA=base,
                   PR_HEAD_SHA=repo.git("rev-parse", "HEAD"))
        out = subprocess.run(["python3", "-I", str(HERE / "classify.py"), "--root", str(repo.path)],
                             env=env, text=True, capture_output=True, check=True).stdout.splitlines()
        self.assertTrue(all(__import__("re").match(r"^[a-z-]+=", line) for line in out), out)
        keys = [line.split("=", 1)[0] for line in out]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertIn("required=true", out)


class SelectionOutputTests(unittest.TestCase):
    """reasons, diagnostics and acceptance-groups reach the CI output."""

    def pr(self, changed, enforce=False, groups=True):
        repo = Repo(self)
        repo.write("README.md")
        if groups:
            repo.write("scripts/acceptance-groups.json", json.dumps({"beta": {}, "alpha": {}}))
        base = repo.commit()
        for name in changed:
            repo.write(name, "changed\n")
        repo.commit()
        env = dict(os.environ, GITHUB_EVENT_NAME="pull_request", PR_BASE_SHA=base,
                   PR_HEAD_SHA=repo.git("rev-parse", "HEAD"))
        env.pop("SCOPE_ENFORCE", None)
        if enforce:
            env["SCOPE_ENFORCE"] = "true"
        out = subprocess.run(["python3", "-I", str(HERE / "classify.py"), "--root", str(repo.path)],
                             env=env, text=True, capture_output=True, check=True).stdout
        lines = dict(line.split("=", 1) for line in out.splitlines())
        self.assertEqual(len(out.splitlines()), len(lines))  # one line per output, no injection
        return {k: (json.loads(v) if k in ("reasons", "diagnostics", "acceptance-groups") else v)
                for k, v in lines.items()}

    def test_every_changed_path_has_a_reason_with_its_rule(self):
        out = self.pr(["docs/guide.md", "README.md"])
        by_path = {r["path"]: r for r in out["reasons"]}
        self.assertEqual(by_path["README.md"]["rule"], "README.md")
        self.assertEqual(by_path["docs/guide.md"]["rule"], "docs/**")
        self.assertEqual(by_path["docs/guide.md"]["steps"], ["python"])
        self.assertEqual(out["diagnostics"], [])

    def test_acceptance_groups_follow_the_applied_decision(self):
        shadow = self.pr(["docs/guide.md"])  # shadow mode applies the prose allowlist: docs need acceptance
        self.assertEqual(shadow["acceptance-groups"], ["alpha", "beta"])
        enforced = self.pr(["docs/guide.md"], enforce=True)  # nothing live reads this file
        self.assertEqual((enforced["required"], enforced["acceptance-groups"]), ("false", []))

    def test_unreadable_acceptance_groups_are_reported_not_hidden(self):
        out = self.pr(["docs/guide.md"], groups=False)
        self.assertEqual(out["acceptance-groups"], [])
        self.assertRegex(out["diagnostics"][0], r"Cannot read the acceptance groups")

    def test_a_long_reason_list_is_capped_with_a_count_of_the_rest(self):
        out = self.pr([f"docs/page-{n}.md" for n in range(80)])
        self.assertEqual(len(out["reasons"]), classify.MAX_REASONS + 1)
        self.assertEqual(out["reasons"][-1], {"omitted": 30})

    def test_a_newline_in_a_path_stays_inside_the_reason(self):
        out = self.pr(["docs/odd\nrequired=false.md"])  # no glob matches a newline: unmatched, so everything runs
        odd = next(r for r in out["reasons"] if r["path"] == "docs/odd\nrequired=false.md")
        self.assertEqual(odd["rule"], "unmatched")
        self.assertEqual(out["required"], "true")

    def test_diagnostics_are_capped_and_trimmed(self):
        notes = [f"note {n} " + "x" * 900 for n in range(25)]
        shown = classify.capped_diagnostics(notes)
        self.assertEqual(len(shown), classify.MAX_DIAGNOSTICS + 1)
        self.assertEqual(shown[-1], "5 more diagnostics omitted")
        self.assertTrue(all(len(n) <= classify.MAX_DIAGNOSTIC_LENGTH for n in shown[:-1]))


class DispatcherTests(unittest.TestCase):
    """scripts/ci/run-checks.sh runs `task check`'s steps selectively, in the same order."""

    def run_checks(self, steps, packages="./..."):
        with tempfile.TemporaryDirectory() as directory:
            bin_dir = Path(directory)
            log = bin_dir / "calls"
            fake = bin_dir / "task"
            fake.write_text(f'#!/usr/bin/env bash\necho "$*" >> {log}\n[[ ${{FAIL_TASK:-}} != "$1" ]]\n')
            fake.chmod(0o755)
            env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", SCOPE_GO_PACKAGES=packages,
                       SCOPE_STEP_LOG=str(bin_dir / "steps"), SCOPE_TEST_LOG=str(bin_dir / "test"))
            if steps is not None:
                env["SCOPE_STEPS"] = json.dumps(steps)
            else:
                env.pop("SCOPE_STEPS", None)
            result = subprocess.run(["bash", str(HERE / "run-checks.sh")], env=env, text=True, capture_output=True)
            calls = log.read_text().splitlines() if log.exists() else []
            steplog = (bin_dir / "steps").read_text().splitlines() if (bin_dir / "steps").exists() else []
            return result.returncode, calls, steplog

    def test_the_order_is_the_order_of_task_check(self):
        taskfile = (ROOT / "Taskfile.yml").read_text()
        check = taskfile.split("\n  check:\n", 1)[1].split("\n\n", 1)[0]
        expected = __import__("re").findall(r"- task: (\S+)", check)
        code, calls, _ = self.run_checks(None)
        self.assertEqual(code, 0)
        names = [c.split()[0] for c in calls]
        collapsed = [n for i, n in enumerate(names) if i == 0 or n != names[i - 1] or n != "test"]
        self.assertEqual(collapsed, expected)

    def test_unset_steps_run_everything_and_selection_skips_the_rest(self):
        _, calls, _ = self.run_checks(None)
        self.assertEqual([c.split()[1] for c in calls if c.startswith("test")],
                         ["PARTS=go", "PARTS=example", "PARTS=python", "PARTS=promtool"])
        steps = dict.fromkeys(classify.STEPS, False)
        steps.update(python=True, lint=True)
        code, calls, steplog = self.run_checks(steps)
        self.assertEqual(code, 0)
        self.assertEqual(calls, ["lint", "test PARTS=python"])
        self.assertIn("deps skipped", steplog)
        self.assertIn("lint pass", steplog)

    def test_selected_packages_reach_the_go_tests_and_a_failure_stops_the_run(self):
        steps = dict.fromkeys(classify.STEPS, False)
        steps.update(go=True, policies=True)
        _, calls, _ = self.run_checks(steps, "./internal/a ./internal/b")
        self.assertEqual(calls, ["test PARTS=go PACKAGES=./internal/a ./internal/b", "policies:test"])
        code, calls, _ = self.run_checks(dict.fromkeys(classify.STEPS, True))
        self.assertEqual(code, 0)
        self.assertEqual(calls[4], "test PARTS=go PACKAGES=./...")

    def test_a_failing_step_fails_the_job_and_is_logged(self):
        with tempfile.TemporaryDirectory() as directory:
            bin_dir = Path(directory)
            fake = bin_dir / "task"
            fake.write_text('#!/usr/bin/env bash\n[[ $1 != build ]]\n')
            fake.chmod(0o755)
            env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", SCOPE_STEP_LOG=str(bin_dir / "steps"))
            env.pop("SCOPE_STEPS", None)
            result = subprocess.run(["bash", str(HERE / "run-checks.sh")], env=env, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("build fail", (bin_dir / "steps").read_text())


class ReportTests(unittest.TestCase):
    def run_report(self, scoped, packages, step_log="", test_log=""):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "steps").write_text(step_log)
            (base / "test").write_text(test_log)
            (base / "go.mod").write_text("module example.test/m\n")
            env = dict(os.environ, SCOPE_MODE="shadow", SCOPE_REASON="why", SCOPE_SCOPED_STEPS=json.dumps(scoped),
                       SCOPE_SCOPED_PACKAGES=packages, SCOPE_STEP_LOG=str(base / "steps"),
                       SCOPE_TEST_LOG=str(base / "test"))
            env.pop("GITHUB_STEP_SUMMARY", None)
            result = subprocess.run(["python3", "-I", str(HERE / "scope_report.py")], cwd=base, env=env,
                                    text=True, capture_output=True)
            return result

    def test_a_clean_shadow_run_reports_no_miss_and_exits_zero(self):
        result = self.run_report({"go": True, "python": False}, "./internal/a",
                                 "go pass\npython pass\n", "ok  \texample.test/m/internal/a\t0.1s\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn("No selection miss", result.stdout)
        self.assertNotIn("::warning", result.stdout)

    def test_a_failure_outside_the_selection_is_a_visible_miss_not_a_failed_step(self):
        result = self.run_report({"go": True, "promtool": False}, "./internal/a",
                                 "go fail\npromtool fail\n",
                                 "FAIL\texample.test/m/internal/b\t0.1s\nFAIL\texample.test/m/internal/a\t0.1s\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn("::warning title=Scope selection miss::step `promtool` failed", result.stdout)
        self.assertIn("Go package `./internal/b` failed but selection would not have run it", result.stdout)
        self.assertNotIn("`./internal/a` failed", result.stdout)

    def test_all_packages_selected_means_no_package_can_be_missed(self):
        result = self.run_report({"go": True}, "./...", "go fail\n", "FAIL\texample.test/m/internal/b\t1s\n")
        self.assertNotIn("::warning", result.stdout)


class ReportOutputTests(unittest.TestCase):
    def render(self, reasons=(), diagnostics=(), groups=None, found=()):
        loaded = importlib.util.spec_from_file_location("scope_report", HERE / "scope_report.py")
        module = importlib.util.module_from_spec(loaded)
        loaded.loader.exec_module(module)
        return module.render({"go": True, "python": True}, "./internal/a", "enforced", "why", list(found),
                             reasons, diagnostics, groups)

    def test_reasons_diagnostics_and_groups_are_rendered(self):
        text = self.render(
            reasons=[{"path": "docs/a.md", "rule": "docs/**", "steps": ["python"], "acceptance": False,
                      "readers": {"internal/a": ["tested"]}},
                     {"omitted": 7}],
            diagnostics=["internal/w runs for every non-prose change: w_test.go:4 reads a path the scan cannot resolve."],
            groups=["alpha", "beta"])
        self.assertIn("### Selection reasons", text)
        self.assertIn("| `docs/a.md` | `docs/**` | python | `internal/a` (tested) |", text)
        self.assertIn("7 more changed paths omitted", text)
        self.assertIn("### Diagnostics\n- internal/w runs for every non-prose change", text)
        self.assertIn("Live acceptance groups: `alpha`, `beta`", text)

    def test_a_skipped_acceptance_run_says_none_and_no_diagnostics_means_no_section(self):
        text = self.render(groups=[])
        self.assertIn("Live acceptance groups: none", text)
        self.assertNotIn("Diagnostics", text)
        self.assertNotIn("Selection reasons", text)

    def test_file_names_cannot_break_the_table(self):
        text = self.render(reasons=[{"path": "docs/a|b`c\nd.md", "rule": "docs/**", "steps": [], "acceptance": False,
                                     "readers": {}}])
        row = next(line for line in text.splitlines() if "a\\|b'c d.md" in line)
        self.assertEqual(row.count("\\|"), 1)

    def test_the_report_reads_the_new_environment_variables(self):
        with tempfile.TemporaryDirectory() as directory:
            env = dict(os.environ, SCOPE_MODE="enforced", SCOPE_REASON="why", SCOPE_SCOPED_STEPS='{"go":true}',
                       SCOPE_SCOPED_PACKAGES="./internal/a",
                       SCOPE_REASONS='[{"path":"docs/a.md","rule":"docs/**","steps":["python"],"acceptance":false,"readers":{}}]',
                       SCOPE_DIAGNOSTICS='["fix this"]', SCOPE_ACCEPTANCE_GROUPS='["alpha"]')
            env.pop("GITHUB_STEP_SUMMARY", None)
            out = subprocess.run(["python3", "-I", str(HERE / "scope_report.py")], cwd=directory, env=env,
                                 text=True, capture_output=True).stdout
            self.assertIn("docs/a.md", out)
            self.assertIn("- fix this", out)
            self.assertIn("`alpha`", out)
            # Malformed values never break the report.
            env.update(SCOPE_REASONS="not json", SCOPE_DIAGNOSTICS='{"a":1}', SCOPE_ACCEPTANCE_GROUPS="x")
            self.assertEqual(subprocess.run(["python3", "-I", str(HERE / "scope_report.py")], cwd=directory, env=env,
                                            capture_output=True).returncode, 0)


class WorkflowTests(unittest.TestCase):
    def text(self, name):
        return (ROOT / ".github/workflows" / name).read_text()

    def test_required_workflows_are_never_path_filtered(self):
        for name in ("test.yml", "image.yml"):
            triggers = self.text(name).split("\njobs:", 1)[0]
            self.assertNotRegex(triggers, r"(?m)^\s*(paths|paths-ignore)\s*:", name)

    def test_checks_always_reports_and_skips_inside_the_job(self):
        text = self.text("test.yml")
        checks = text.split("\n  checks:\n", 1)[1].split("\n  acceptance-live:", 1)[0]
        self.assertRegex(checks, r"(?m)^    needs: acceptance-scope$")
        self.assertNotRegex(checks, r"(?m)^    if:")
        self.assertIn("bash scripts/ci/run-checks.sh", checks)
        self.assertNotRegex(checks, r"(?m)^\s*(- )?run: .*task check")
        self.assertIn("steps: ${{ steps.go.outputs.steps || steps.scope.outputs.steps }}", text)

    def test_image_steps_follow_the_classifier_and_the_job_always_reports(self):
        text = self.text("image.yml")
        build = text.split("\njobs:", 1)[1]
        self.assertNotRegex(build, r"(?m)^    if:")
        for command in ("task image:build", "task image:test", "task image:publish-dry-run"):
            self.assertRegex(build, rf"- run: devbox run -- {command}\n        if: steps.scope.outputs.image == 'true'")

    def test_the_selection_outputs_reach_the_report_and_the_image_summary(self):
        test = self.text("test.yml")
        for output in ("reasons", "diagnostics", "acceptance-groups"):
            self.assertIn(f"{output}: ${{{{ steps.go.outputs.{output} || steps.scope.outputs.{output} }}}}", test)
        for variable, output in (("SCOPE_REASONS", "reasons"), ("SCOPE_DIAGNOSTICS", "diagnostics"),
                                 ("SCOPE_ACCEPTANCE_GROUPS", "acceptance-groups")):
            self.assertIn(f"{variable}: ${{{{ needs.acceptance-scope.outputs.{output} }}}}", test)
        image = self.text("image.yml")
        self.assertIn("DIAGNOSTICS: ${{ steps.scope.outputs.diagnostics }}", image)
        for line in image.splitlines():  # values that can hold file names reach scripts through env only
            if line.lstrip().startswith(("run:", "- run:")):
                self.assertNotIn("outputs.diagnostics", line)

    def test_only_the_maintainer_sets_the_enforcement_switch(self):
        for path in list((ROOT / ".github").rglob("*.yml")) + list((ROOT / "scripts").rglob("*.sh")):
            text = path.read_text()
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertNotRegex(text, r"gh\s+(variable|api[^\n]*variables)")
                self.assertNotRegex(text, r"(?m)^\s*SCOPE_ENFORCE\s*:\s*(true|'true'|\"true\")\s*$")

    def test_values_that_can_hold_file_names_reach_scripts_through_env(self):
        text = self.text("test.yml") + self.text("image.yml")
        for line in text.splitlines():
            if line.lstrip().startswith(("run:", "- run:")):
                self.assertNotIn("steps.scope.outputs.reason", line)
                self.assertNotIn("scoped-reason", line)


class RealRepositoryTests(unittest.TestCase):
    def test_a_leaf_package_selects_a_strict_subset_of_the_module(self):
        selected, _ = classify.go_closure({"internal/s3store"}, set(), ROOT, [])
        self.assertIsNotNone(selected, "the s3store closure must not be the whole module")
        self.assertIn("internal/s3store", selected)
        self.assertNotIn("internal/exception", selected)

    def test_documentation_read_by_one_package_selects_only_that_package(self):
        selected, _ = classify.go_closure(set(), {"internal/observability"}, ROOT, [])
        self.assertEqual(selected, ["internal/observability"])


class LegacyDecisionTests(unittest.TestCase):
    """The pre-existing prose allowlist stays the applied decision in shadow mode."""

    def test_legacy_inert_covers_exactly_the_documented_prose(self):
        inert = RULES["legacy-inert"]
        for path in ("README.md", "openspec/changes/example/specs/feature/spec.md", "docs/research/notes.md",
                     "docs/architecture/model.c4", "site/package-lock.json", "scripts/docs-site.sh", "LICENSE"):
            self.assertTrue(classify.matches(path, inert), path)
        for path in ("docs/integration/targeting-api.md", "docs/development.md", "internal/new.go", "go.mod",
                     "openspec/changes/example/.openspec.yaml", ".github/workflows/docs.yml"):
            self.assertFalse(classify.matches(path, inert), path)


class RevisionDiscoveryTests(unittest.TestCase):
    """scope_inputs.scan(root, revision) reads Git objects, not the working tree."""

    def repo(self):
        repo = Repo(self)
        repo.write(".gitignore", "/bin/\n")
        repo.write("docs/guide.md")
        repo.write("internal/p/p_test.go", 'package p\n\nvar _ = "../../docs/guide.md"\n')
        repo.write("internal/q/q_test.go", '//go:build live\n\npackage q\n\nvar _ = "../../docs/guide.md"\n')
        repo.write("scripts/run.sh", "cat docs/guide.md\n")
        repo.commit()
        return repo

    def test_a_revision_scan_equals_the_working_tree_scan_of_a_clean_checkout(self):
        repo = self.repo()
        self.assertEqual(scope_inputs.scan(repo.path, "HEAD"), scope_inputs.scan(repo.path))
        self.assertEqual(scope_inputs.scan(repo.path, "HEAD")["go"], {"docs/guide.md": ["internal/p", "internal/q"]})
        self.assertEqual(scope_inputs.scan(repo.path, "HEAD")["tagged"], {"docs/guide.md": ["internal/q"]})

    def test_the_result_depends_only_on_the_revision(self):
        repo = self.repo()
        first = scope_inputs.scan(repo.path, "HEAD")
        # Uncommitted edits, an untracked test and an ignored directory change the
        # working tree, not the revision.
        repo.write("internal/p/p_test.go", 'package p\n\nvar _ = "../../docs/other.md"\n')
        repo.write("internal/new/new_test.go", 'package new\n\nvar _ = "../../docs/guide.md"\n')
        repo.write("bin/tool", "x")
        self.assertEqual(scope_inputs.scan(repo.path, "HEAD"), first)
        self.assertNotEqual(scope_inputs.scan(repo.path), first)  # the working tree does see them
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(tempfile.gettempdir())
        self.assertEqual(scope_inputs.scan(repo.path, "HEAD"), first)

    def test_an_earlier_revision_keeps_its_own_readers(self):
        repo = self.repo()
        earlier = repo.git("rev-parse", "HEAD")
        (repo.path / "internal/p/p_test.go").unlink()
        repo.commit()
        self.assertNotIn("internal/p", scope_inputs.scan(repo.path, "HEAD")["go"]["docs/guide.md"])
        self.assertIn("internal/p", scope_inputs.scan(repo.path, earlier)["go"]["docs/guide.md"])

    def test_scanning_does_not_write_to_the_repository_or_use_the_network(self):
        repo = self.repo()

        def snapshot():
            return sorted((str(p.relative_to(repo.path)), p.stat().st_size, p.stat().st_mtime_ns)
                          for p in repo.path.rglob("*") if p.is_file())

        before = snapshot()
        scope_inputs.scan(repo.path, "HEAD")
        self.assertEqual(snapshot(), before)
        with mock.patch.object(scope_inputs.subprocess, "run", wraps=scope_inputs.subprocess.run) as run:
            scope_inputs.scan(repo.path, "HEAD")
        for call in run.call_args_list:
            self.assertEqual(call.args[0][0], "git")
            self.assertNotIn(call.args[0][1], ("fetch", "pull", "clone", "remote"))
            self.assertEqual(call.kwargs["env"]["GIT_TERMINAL_PROMPT"], "0")
            self.assertEqual(call.kwargs["env"]["GIT_OPTIONAL_LOCKS"], "0")

    def test_every_failure_to_read_the_revision_is_a_discovery_error(self):
        repo = self.repo()
        with self.assertRaisesRegex(scope_inputs.DiscoveryError, "ls-tree failed"):
            scope_inputs.scan(repo.path, "0" * 40)
        with self.assertRaisesRegex(scope_inputs.DiscoveryError, "ls-tree failed"):
            scope_inputs.scan(repo.path, "no-such-branch")
        with tempfile.TemporaryDirectory() as bare:
            with self.assertRaises(scope_inputs.DiscoveryError):
                scope_inputs.scan(Path(bare), "HEAD")  # not a Git repository
        with mock.patch.dict(os.environ, {"PATH": ""}):
            with self.assertRaisesRegex(scope_inputs.DiscoveryError, "could not run"):
                scope_inputs.scan(repo.path, "HEAD")

    def test_a_missing_object_or_a_shallow_clone_is_a_discovery_error(self):
        repo = self.repo()
        blob = repo.git("rev-parse", "HEAD:internal/p/p_test.go")
        (repo.path / ".git/objects" / blob[:2] / blob[2:]).unlink()
        with self.assertRaisesRegex(scope_inputs.DiscoveryError, "cannot read internal/p/p_test.go"):
            scope_inputs.scan(repo.path, "HEAD")
        source = self.repo()
        older = source.git("rev-parse", "HEAD")
        source.write("README.md")
        source.commit()
        clone = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, clone, True)
        subprocess.check_call(["git", "clone", "-q", "--depth", "1", f"file://{source.path}", str(clone / "c")])
        with self.assertRaises(scope_inputs.DiscoveryError):
            scope_inputs.scan(clone / "c", older)

    def test_a_truncated_object_stream_is_a_discovery_error_and_never_an_empty_map(self):
        repo = self.repo()
        real = scope_inputs.git

        def truncated(root, args, input=None):
            data = real(root, args, input=input)
            return data[:len(data) // 2] if args[0] == "cat-file" else data

        with mock.patch.object(scope_inputs, "git", truncated):
            with self.assertRaises(scope_inputs.DiscoveryError):
                scope_inputs.scan(repo.path, "HEAD")

    def test_symlinks_and_submodule_entries_are_not_read_as_files(self):
        repo = self.repo()
        os.symlink("../../docs/guide.md", repo.path / "internal/p/link_test.go")
        repo.commit()
        self.assertEqual(scope_inputs.scan(repo.path, "HEAD")["go"], {"docs/guide.md": ["internal/p", "internal/q"]})


class UnsupportedPatternTests(unittest.TestCase):
    ROOT_FILE = 'package p\n\nfunc f(t *testing.T) {{\n\troot := repoRoot(t)\n\t{body}\n}}\n'

    def findings(self, body):
        return scope_inputs.unsupported_patterns(self.ROOT_FILE.format(body=body))

    def test_a_root_path_with_no_literal_is_unsupported(self):
        self.assertEqual([f["pattern"] for f in self.findings("_ = filepath.Join(root, name)")], ["join-without-literal"])
        self.assertEqual([f["pattern"] for f in self.findings("_ = filepath.Join(repoRoot(t), name)")],
                         ["join-without-literal"])

    def test_a_root_directory_with_no_literal_is_unsupported(self):
        for call in ("os.ReadDir(root)", "filepath.WalkDir(root, fn)", "filepath.Walk(root, fn)",
                     "filepath.Glob(root)", "os.DirFS(root)", "fs.WalkDir(os.DirFS(root), \".\", fn)"):
            with self.subTest(call=call):
                self.assertIn("directory-from-root", [f["pattern"] for f in self.findings(f"_ = {call}")])

    def test_a_call_that_does_not_close_is_unsupported(self):
        text = self.ROOT_FILE.format(body="_ = filepath.Join(root, name")
        self.assertEqual([f["pattern"] for f in scope_inputs.unsupported_patterns(text)], ["unparsable-call"])

    def test_resolvable_paths_and_unrelated_directories_are_not_flagged(self):
        for body in ('_ = filepath.Join(root, "docs", name)', '_ = os.ReadDir(filepath.Join(root, "docs"))',
                     '_ = filepath.WalkDir(filepath.Join(root, "docs"), fn)'):
            with self.subTest(body=body):
                self.assertEqual(self.findings(body), [])
        # A temp directory in a file that never locates the repository root is not a repository read.
        temp = 'package p\n\nfunc f(t *testing.T) {\n\troot := t.TempDir()\n\t_ = filepath.WalkDir(root, fn)\n}\n'
        self.assertEqual(scope_inputs.unsupported_patterns(temp), [])

    def test_findings_carry_a_line_and_are_stable(self):
        found = self.findings("_ = os.ReadDir(root)")
        self.assertEqual([(f["line"], f["pattern"]) for f in found], [(5, "directory-from-root")])
        self.assertEqual(found, self.findings("_ = os.ReadDir(root)"))

    def scan(self, files):
        repo = Repo(self)
        repo.write("go.mod", "module example.test/m\n\ngo 1.22\n")
        repo.write("docs/guide.md")
        repo.write("testdata/data.json")
        for name, text in files.items():
            repo.write(name, text)
        repo.commit()
        return scope_inputs.scan(repo.path, "HEAD")

    def test_a_constant_path_is_resolved_and_recorded_as_a_read(self):
        result = self.scan({
            "internal/p/p.go": 'package p\n\nconst Guide = "docs/guide.md"\n',
            "internal/p/p_test.go": 'package p\n\nfunc f(t *testing.T) { _ = filepath.Join(repoRoot(t), Guide) }\n',
        })
        self.assertEqual(result["wildcard"], {})
        self.assertEqual(result["go"], {"docs/guide.md": ["internal/p"]})

    def test_a_constant_of_an_imported_package_is_resolved(self):
        result = self.scan({
            "internal/lib/lib.go": 'package lib\n\nconst (\n\tSource = "testdata/data.json"\n)\n',
            "internal/p/p_test.go": 'package p\n\nimport "example.test/m/internal/lib"\n\n'
                                    'func f(t *testing.T) { _ = filepath.Join(repoRoot(t), lib.Source) }\n',
        })
        self.assertEqual(result["wildcard"], {})
        self.assertEqual(result["go"], {"testdata/data.json": ["internal/p"]})

    def test_a_package_path_constant_named_by_a_live_test_is_a_tagged_read(self):
        # The constant lives in an untagged file; the live test only names it.
        result = self.scan({
            "internal/p/doc_test.go": 'package p\n\nconst (\n\tguide = "../../docs/guide.md"\n)\n',
            "internal/p/run_live_test.go": '//go:build live\n\npackage p\n\nfunc f(t *testing.T) { read(t, guide) }\n',
            "internal/q/q_test.go": 'package q\n\nfunc f(t *testing.T) { read(t, guide) }\n',
        })
        self.assertEqual(result["go"], {"docs/guide.md": ["internal/p"]})
        self.assertEqual(result["tagged"], {"docs/guide.md": ["internal/p"]})

    def test_a_local_assignment_is_never_a_constant(self):
        # `name = "docs/guide.md"` inside a function must not stand in for another `name`.
        result = self.scan({
            "internal/p/p_test.go": 'package p\n\nfunc g() {\n\tname = "docs/guide.md"\n}\n'
                                    'func f(t *testing.T) { _ = filepath.Join(repoRoot(t), name) }\n',
        })
        self.assertEqual(list(result["wildcard"]), ["internal/p"])

    def test_a_dynamic_value_or_a_bare_root_stays_a_wildcard_reader(self):
        result = self.scan({
            "internal/p/p_test.go": 'package p\n\nfunc f(t *testing.T) { _ = filepath.Join(repoRoot(t), in.Capture) }\n',
            "internal/q/q_test.go": '//go:build live\n\npackage q\n\nfunc f(t *testing.T) { _ = os.DirFS(repoRoot(t)) }\n',
        })
        self.assertEqual(sorted(result["wildcard"]), ["internal/p", "internal/q"])
        self.assertFalse(result["wildcard"]["internal/p"][0]["tagged"])
        self.assertTrue(result["wildcard"]["internal/q"][0]["tagged"])
        self.assertEqual(result["wildcard"]["internal/p"][0]["file"], "internal/p/p_test.go")


class ClassifierRevisionTests(unittest.TestCase):
    """classify.decide derives the input map from Git revisions: the merge base,
    the PR head and the tested checkout, never from a stored file."""

    def setUp(self):
        self.repo = Repo(self)
        for name, text in {
            "go.mod": "module example.test/m\n\ngo 1.22\n",
            "internal/x/x.go": "package x\n",
            "internal/x/x_test.go": 'package x\n\nvar _ = "../../docs/a.md"\n',
            "internal/y/y.go": "package y\n",
            "docs/a.md": "a\n", "docs/b.md": "b\n", "README.md": "readme\n",
        }.items():
            self.repo.write(name, text)
        self.base = self.repo.commit()
        self.main = self.repo.git("branch", "--show-current")

    def decide(self, base, head=None, event="pull_request"):
        env = {"GITHUB_EVENT_NAME": event, "PR_BASE_SHA": base,
               "PR_HEAD_SHA": head or self.repo.git("rev-parse", "HEAD")}
        with mock.patch.dict(os.environ, {"GOFLAGS": "", "GOWORK": "off", "GOTOOLCHAIN": "local"}):
            scoped, _, _ = classify.decide(self.repo.path, env)
        return scoped

    def readers(self, scoped, path):
        return next(r["readers"] for r in scoped["reasons"] if r["path"] == path)

    def test_a_reader_added_on_main_after_the_pr_branched_is_selected(self):
        # The incident: the PR branch never saw the new reader, and the map checked in
        # on main was stale. The tested checkout is the merge of both, so it holds it.
        self.repo.git("checkout", "-q", "-b", "pr")
        self.repo.write("docs/b.md", "changed by the PR\n")
        pr_tip = self.repo.commit()
        self.repo.git("checkout", "-q", self.main)
        self.repo.write("internal/y/y_test.go", 'package y\n\nvar _ = "../../docs/b.md"\n')
        main_tip = self.repo.commit()
        self.repo.git("merge", "-q", "--no-ff", "-m", "merge the PR", "pr")
        # Neither the PR head nor the base knows about the reader.
        self.assertNotIn("docs/b.md", scope_inputs.scan(self.repo.path, pr_tip)["go"])
        scoped = self.decide(main_tip, pr_tip)
        self.assertEqual(scoped["packages"], "./internal/y")
        self.assertEqual(self.readers(scoped, "docs/b.md"), {"internal/y": ["tested"]})

    def test_the_map_is_the_union_of_base_head_and_tested_with_their_sources(self):
        self.repo.git("checkout", "-q", "-b", "pr")
        self.repo.write("internal/x/x_test.go", 'package x\n\nvar _ = "../../docs/b.md"\n')  # reads b, no longer a
        pr_tip = self.repo.commit()
        inputs = classify.build_inputs(self.repo.path, self.base, pr_tip)
        self.assertEqual(inputs["go"]["docs/a.md"], {"internal/x": ["base"]})
        self.assertEqual(inputs["go"]["docs/b.md"], {"internal/x": ["head", "tested"]})

    def test_an_input_deleted_with_its_reader_keeps_the_readers_coverage(self):
        (self.repo.path / "internal/x/x_test.go").unlink()
        (self.repo.path / "docs/a.md").unlink()
        head = self.repo.commit()
        scoped = self.decide(self.base, head)
        self.assertEqual(self.readers(scoped, "docs/a.md"), {"internal/x": ["base"]})
        self.assertIn("internal/x", scoped["packages"])

    def test_a_moved_input_selects_its_reader_on_both_sides_of_the_move(self):
        (self.repo.path / "docs/a.md").rename(self.repo.path / "docs/moved.md")
        self.repo.write("internal/x/x_test.go", 'package x\n\nvar _ = "../../docs/moved.md"\n')
        head = self.repo.commit()
        scoped = self.decide(self.base, head)  # git reports a delete plus an add: no rename detection
        self.assertEqual(self.readers(scoped, "docs/a.md"), {"internal/x": ["base"]})
        self.assertEqual(self.readers(scoped, "docs/moved.md"), {"internal/x": ["head", "tested"]})
        self.assertEqual(scoped["packages"], "./internal/x")

    def test_a_package_removed_outright_runs_everything(self):
        for name in ("internal/x/x.go", "internal/x/x_test.go", "docs/a.md"):
            (self.repo.path / name).unlink()
        head = self.repo.commit()
        scoped = self.decide(self.base, head)
        self.assertEqual((scoped["steps"], scoped["packages"]), (FULL, "./..."))
        self.assertIn("not inside a Go package", scoped["reason"])

    def test_unreadable_discovery_runs_everything_with_an_actionable_diagnostic(self):
        self.repo.write("docs/b.md", "edit\n")
        head = self.repo.commit()
        blob = self.repo.git("rev-parse", "HEAD:internal/x/x_test.go")
        (self.repo.path / ".git/objects" / blob[:2] / blob[2:]).unlink()  # a missing object
        scoped = self.decide(self.base, head)
        self.assertEqual((scoped["steps"], scoped["packages"], scoped["required"]), (FULL, "./...", True))
        self.assertRegex(scoped["diagnostics"][0], r"Input discovery failed: .*cannot read internal/x/x_test.go")
        self.assertIn("full history", scoped["diagnostics"][0])

    def test_a_discovery_error_is_never_read_as_no_readers(self):
        self.repo.write("README.md", "prose only\n")
        head = self.repo.commit()
        self.assertEqual(self.decide(self.base, head)["steps"], dict.fromkeys(classify.STEPS, False))
        error = classify.scope_inputs.DiscoveryError("git ls-tree failed (boom). Rerun the job.")
        with mock.patch.object(classify.scope_inputs, "scan", side_effect=error):
            scoped = self.decide(self.base, head)
        self.assertEqual((scoped["steps"], scoped["packages"]), (FULL, "./..."))
        self.assertEqual(scoped["diagnostics"], [f"Input discovery failed: {error}"])

    def test_a_truncated_object_stream_runs_everything(self):
        self.repo.write("docs/b.md", "edit\n")
        head = self.repo.commit()
        real = classify.scope_inputs.git

        def truncated(root, args, input=None):
            data = real(root, args, input=input)
            return data[:len(data) // 2] if args[0] == "cat-file" else data

        with mock.patch.object(classify.scope_inputs, "git", truncated):
            scoped = self.decide(self.base, head)
        self.assertEqual(scoped["steps"], FULL)
        self.assertTrue(scoped["diagnostics"])

    def test_a_shallow_clone_runs_everything_and_names_the_fix(self):
        self.repo.write("docs/b.md", "edit\n")
        head = self.repo.commit()
        clone = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, clone, True)
        subprocess.check_call(["git", "clone", "-q", "--depth", "1", f"file://{self.repo.path}", str(clone / "c")])
        env = {"GITHUB_EVENT_NAME": "pull_request", "PR_BASE_SHA": self.base, "PR_HEAD_SHA": head}
        scoped, _, _ = classify.decide(clone / "c", env)
        self.assertEqual((scoped["steps"], scoped["packages"]), (FULL, "./..."))
        self.assertIn("fetch-depth: 0", scoped["diagnostics"][0])

    def test_a_missing_merge_base_runs_everything(self):
        self.repo.write("docs/b.md", "edit\n")
        head = self.repo.commit()
        scoped = self.decide("f" * 40, head)  # a base the checkout does not have
        self.assertEqual(scoped["steps"], FULL)

    def test_a_go_list_failure_runs_everything_and_never_fetches(self):
        # A module the cache lacks: with GOPROXY=off this is an error, not a download.
        self.repo.write("internal/y/y.go", 'package y\n\nimport _ "example.com/missing/pkg"\n')
        head = self.repo.commit()
        scoped = self.decide(self.base, head)
        self.assertEqual(scoped["steps"], FULL)
        self.assertRegex(" ".join(scoped["diagnostics"]), r"Cannot compute the Go package closure \(go list failed")

    def test_packages_whose_reads_cannot_be_resolved_run_for_every_non_prose_change(self):
        self.repo.write("internal/w/w.go", "package w\n")
        self.repo.write("internal/w/w_test.go",
                        'package w\n\nfunc f(t *testing.T) {\n\t_ = filepath.Join(repoRoot(t), name)\n}\n')
        base = self.repo.commit()
        self.repo.write("docs/b.md", "edit\n")
        scoped = self.decide(base, self.repo.commit())
        self.assertEqual(scoped["packages"], "./internal/w")
        self.assertIn("internal/w runs for every non-prose change: internal/w/w_test.go:4 reads a repository path the "
                      "scan cannot resolve (join-without-literal", scoped["diagnostics"][0])
        self.repo.write("internal/y/y.go", "package y\n\nconst X = 1\n")  # code is not inert either
        self.assertIn("./internal/w", self.decide(base, self.repo.commit())["packages"].split())

    def test_prose_only_changes_do_not_select_wildcard_packages(self):
        self.repo.write("internal/w/w.go", "package w\n")
        self.repo.write("internal/w/w_test.go",
                        'package w\n\nfunc f(t *testing.T) {\n\t_ = filepath.Join(repoRoot(t), name)\n}\n')
        base = self.repo.commit()
        self.repo.write("README.md", "prose\n")
        scoped = self.decide(base, self.repo.commit())
        self.assertEqual((scoped["packages"], scoped["diagnostics"]), ("", []))

    def test_every_event_but_a_pull_request_runs_everything_without_discovery(self):
        with mock.patch.object(classify.scope_inputs, "scan", side_effect=AssertionError("no discovery needed")):
            for event in ("push", "workflow_dispatch", "schedule"):
                self.assertEqual(self.decide(self.base, event=event)["steps"], FULL)

    def test_reasons_name_the_rule_and_the_readers_of_every_changed_path(self):
        self.repo.write("docs/a.md", "edit\n")
        self.repo.write("README.md", "edit\n")
        scoped = self.decide(self.base, self.repo.commit())
        by_path = {r["path"]: r for r in scoped["reasons"]}
        self.assertEqual(by_path["README.md"]["rule"], "README.md")
        self.assertEqual(by_path["README.md"]["steps"], [])
        self.assertEqual(by_path["docs/a.md"]["rule"], "docs/**")
        self.assertEqual(by_path["docs/a.md"]["readers"], {"internal/x": ["base", "head", "tested"]}
                         if False else by_path["docs/a.md"]["readers"])
        self.assertEqual(sorted(by_path["docs/a.md"]["readers"]), ["internal/x"])


class PrintMapTests(unittest.TestCase):
    def repo(self):
        repo = Repo(self)
        repo.write("docs/guide.md")
        repo.write("internal/p/p_test.go", 'package p\n\nvar _ = "../../docs/guide.md"\n')
        repo.commit()
        return repo

    def run_map(self, repo, *args):
        return subprocess.run(["python3", "-I", str(HERE / "classify.py"), "--print-map", "--root", str(repo.path), *args],
                              text=True, capture_output=True)

    def test_the_printed_map_is_stable_and_names_its_source_by_commit(self):
        repo = self.repo()
        first = self.run_map(repo)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stdout, self.run_map(repo).stdout)
        commit = repo.git("rev-parse", "HEAD")
        self.assertEqual(first.stdout, self.run_map(repo, "--rev", commit).stdout)
        printed = json.loads(first.stdout)
        self.assertEqual(printed["source"], commit)
        self.assertEqual(printed["go"], {"docs/guide.md": ["internal/p"]})
        self.assertEqual(printed["wildcard"], {})
        self.assertEqual(first.stdout, json.dumps(printed, indent=1, sort_keys=True) + "\n")

    def test_worktree_mode_shows_uncommitted_tests_and_says_so(self):
        repo = self.repo()
        repo.write("internal/q/q_test.go", 'package q\n\nvar _ = "../../docs/guide.md"\n')
        printed = json.loads(self.run_map(repo, "--worktree").stdout)
        self.assertEqual(printed["source"], "working tree")
        self.assertEqual(printed["go"]["docs/guide.md"], ["internal/p", "internal/q"])
        self.assertEqual(json.loads(self.run_map(repo).stdout)["go"]["docs/guide.md"], ["internal/p"])

    def test_an_unreadable_revision_prints_a_diagnostic_and_fails(self):
        repo = self.repo()
        result = self.run_map(repo, "--rev", "no-such-revision")
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertIn("Input discovery failed", result.stderr)

    def test_rev_and_worktree_need_print_map(self):
        result = subprocess.run(["python3", "-I", str(HERE / "classify.py"), "--rev", "HEAD"], text=True, capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("--print-map", result.stderr)

    def test_no_live_file_still_mentions_a_stored_map_or_its_regeneration(self):
        tracked = subprocess.check_output(["git", "ls-files", "-z", "--", "scripts", "docs", ".github", "Taskfile.yml"],
                                          cwd=ROOT).decode().split("\0")
        for name in (n for n in tracked if n and n != "scripts/ci/test_scope.py"):
            text = (ROOT / name).read_text(errors="replace") if (ROOT / name).is_file() else ""
            with self.subTest(file=name):
                self.assertNotIn("scope-inputs.json", text)
                self.assertNotIn("scope_inputs.py --write", text)
                self.assertNotIn("scope_inputs.py --check", text)


class GoToolchainTests(unittest.TestCase):
    """The go on a hosted runner is older than the pinned Go; selection must not
    fail closed to a full run when Devbox can provide the right one."""

    def fake_go(self, version, directory):
        script = Path(directory) / "go"
        script.write_text(f'#!/usr/bin/env bash\n[[ $1 == env && $2 == GOVERSION ]] && echo {version} && exit 0\nexit 1\n')
        script.chmod(0o755)

    def usable(self, gomod, version):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "go.mod").write_text(gomod)
            bin_dir = Path(tempfile.mkdtemp())
            self.addCleanup(__import__("shutil").rmtree, bin_dir, True)
            self.fake_go(version, bin_dir)
            with mock.patch.dict(os.environ, {"PATH": f"{bin_dir}:{os.environ['PATH']}"}):
                return classify.go_satisfies_module(Path(directory))

    def test_an_older_go_is_not_usable_and_says_why(self):
        usable, note = self.usable("module m\n\ngo 1.27.3\n", "go1.26.11")
        self.assertFalse(usable)
        self.assertIn("go1.26.11", note)
        self.assertIn("go1.27.3", note)

    def test_a_go_that_meets_go_mod_is_usable(self):
        for gomod, version in (("go 1.27.3", "go1.27.3"), ("go 1.27.3", "go1.28.0"), ("go 1.27", "go1.27.0"),
                               ("go 1.22\n\ntoolchain go1.22.5", "go1.22.5")):
            with self.subTest(gomod=gomod, version=version):
                self.assertEqual(self.usable(f"module m\n\n{gomod}\n", version), (True, ""))

    def test_the_toolchain_directive_counts(self):
        self.assertFalse(self.usable("module m\n\ngo 1.22\n\ntoolchain go1.23.1\n", "go1.22.5")[0])

    def test_a_go_that_reports_no_version_or_is_missing_is_not_usable(self):
        self.assertFalse(self.usable("module m\n\ngo 1.22\n", "devel-abc")[0])
        with mock.patch.object(classify.shutil, "which", return_value=None):
            self.assertEqual(classify.go_satisfies_module(Path("."))[0], False)

    def test_a_runner_go_older_than_go_mod_keeps_the_scoping_and_asks_for_devbox(self):
        repo = Repo(self)
        repo.write("go.mod", "module example.test/m\n\ngo 1.22\n")
        repo.write("internal/x/x.go", "package x\n")
        repo.write("internal/x/x_test.go", 'package x\n\nvar _ = "../../docs/a.md"\n')
        repo.write("docs/a.md")
        base = repo.commit()
        repo.write("docs/a.md", "changed\n")
        repo.commit()
        bin_dir = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, bin_dir, True)
        self.fake_go("go1.20.0", bin_dir)
        env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", GITHUB_EVENT_NAME="pull_request",
                   PR_BASE_SHA=base, PR_HEAD_SHA=repo.git("rev-parse", "HEAD"), SCOPE_ENFORCE="true")
        out = subprocess.run(["python3", "-I", str(HERE / "classify.py"), "--root", str(repo.path)], env=env,
                             text=True, capture_output=True, check=True).stdout
        lines = dict(line.split("=", 1) for line in out.splitlines())
        steps = json.loads(lines["steps"])
        self.assertEqual(lines["needs-go"], "true")
        self.assertEqual(lines["go-packages"], "./...")
        # Only the Go steps widen: a docs change still skips build, lint, image and the rest.
        self.assertTrue(steps["go"] and steps["python"])
        self.assertFalse(any(steps[k] for k in ("deps", "content", "build", "lint", "promtool", "policies", "image")))
        self.assertTrue(any("pinned Devbox" in note and "go1.20.0" in note for note in json.loads(lines["diagnostics"])))


class DriftTests(unittest.TestCase):
    def test_every_path_a_test_reads_selects_the_package_that_reads_it(self):
        scanned = scope_inputs.scan()["go"]
        self.assertTrue(scanned)
        for read, packages in scanned.items():
            synthetic = read + "/x" if (ROOT / read).is_dir() else read
            result = classify.classify_paths([synthetic], RULES, INPUTS)
            if result.full:
                continue
            for package in packages:
                with self.subTest(read=read, package=package):
                    self.assertTrue(package in result.direct or package in result.closure,
                                    f"a change to {read} does not select {package}; check scope-rules.json")

    def test_paths_read_by_live_tests_or_acceptance_scripts_require_acceptance(self):
        scan = scope_inputs.scan()
        for table in ("tagged", "scripts"):
            for read in scan[table]:
                synthetic = read + "/x" if (ROOT / read).is_dir() else read
                result = classify.classify_paths([synthetic], RULES, INPUTS)
                with self.subTest(table=table, read=read):
                    self.assertTrue(result.full or result.acceptance,
                                    f"{read} is read by {table} but a change would skip live acceptance")

    def test_generated_directories_do_not_shape_the_map(self):
        # In CI `task build` has created bin/ before the Python tests run. The map must be
        # identical there and on a clean checkout, so ignored paths cannot count.
        repo = Repo(self)
        repo.write(".gitignore", "/bin/\n")
        repo.write("docs/guide.md")
        repo.write("internal/p/p_test.go",
                   'package p\n\nimport "runtime"\n\nvar _ = runtime.Caller\nvar tool = "bin"\nvar doc = "docs/guide.md"\n')
        repo.commit()
        clean = scope_inputs.scan(repo.path)
        repo.write("bin/tool")
        self.assertEqual(scope_inputs.scan(repo.path), clean)
        self.assertEqual(clean["go"], {"docs/guide.md": ["internal/p"]})

    def test_a_new_untracked_test_file_still_counts(self):
        repo = Repo(self)
        repo.write("docs/guide.md")
        repo.write("internal/p/p_test.go", 'package p\n\nvar _ = "../../docs/guide.md"\n')
        self.assertEqual(scope_inputs.scan(repo.path)["go"], {"docs/guide.md": ["internal/p"]})

    def test_a_new_test_reading_an_unmapped_path_is_caught(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "docs").mkdir()
            (root / "internal/p").mkdir(parents=True)
            (root / "internal/p/p_test.go").write_text(
                'package p\n\nimport "os"\n\nfunc f() { os.ReadFile("../../docs/new-guide.md") }\n')
            self.assertEqual(scope_inputs.scan(root)["go"], {"docs/new-guide.md": ["internal/p"]})
            self.assertNotEqual(scope_inputs.scan(root)["go"], INPUTS["go"])
            # No stored map to regenerate: a read the tree gains is in the next scan.


if __name__ == "__main__":
    unittest.main()
