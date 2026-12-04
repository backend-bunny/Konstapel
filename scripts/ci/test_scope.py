"""PR scope classification: rule behavior, Go package closure, and the drift
guards that keep the generated input map and the rules honest."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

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
INPUTS = json.loads((HERE / "scope-inputs.json").read_text())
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

    def test_openspec_specs_select_the_tests_that_read_them(self):
        result = self.classify("openspec/specs/policy-exceptions/spec.md")
        self.assertEqual(result.direct, {"internal/exception"})
        self.assertFalse(result.acceptance)

    def test_unknown_and_infrastructure_paths_run_everything(self):
        for path in ("go.mod", "go.sum", "api/v1alpha1/types.go", ".github/workflows/test.yml", "scripts/build.sh",
                     "scripts/ci/classify.py", "Taskfile.yml", "devbox.json", "devbox.lock", "proto/x.proto",
                     "charts/konstapel/values.yaml", "config/crd/x.yaml", "content/SHA256SUMS", "testdata/x.yaml",
                     "bundles/hardening/bundle.yaml", "VERSION", "melange.yaml", "apko.yaml", "future/runtime.yaml",
                     "examples/external-provider/go.mod", "openspec/changes/x/.hidden"):
            with self.subTest(path=path):
                self.assertIsNotNone(self.classify("README.md", path).full)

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


class DriftTests(unittest.TestCase):
    def test_the_generated_input_map_is_current(self):
        self.assertEqual((HERE / "scope-inputs.json").read_text(), scope_inputs.render(),
                         "run: python3 scripts/ci/scope_inputs.py --write")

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


if __name__ == "__main__":
    unittest.main()
