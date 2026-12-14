"""Tests of the documentation lint wrapper (scripts/docs-lint/docs_lint.py)."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("docs_lint", ROOT / "scripts/docs-lint/docs_lint.py")
docs_lint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(docs_lint)
VENDORED = docs_lint.load_vendored()


def lint(text, wordlist=None):
    findings, words = docs_lint.lint_text(text, "t.md", VENDORED, wordlist)
    return findings, words


def rules(text, wordlist=None):
    return [f["rule"] for f in lint(text, wordlist)[0]]


def words(n):
    return " ".join(["word"] * n)


class ScopeTests(unittest.TestCase):
    def test_the_in_scope_files_are_the_root_documents_and_the_allowlist(self):
        files = docs_lint.in_scope_files()
        self.assertEqual(files[:3], ["README.md", "vision.md", "ARCHITECTURE.md"])
        listed = [l.strip() for l in (ROOT / "site/publish-allowlist.txt").read_text().splitlines()
                  if l.strip() and not l.startswith("#")]
        self.assertEqual(sorted(set(files)), sorted(set(listed) | {"README.md", "vision.md", "ARCHITECTURE.md"}))
        self.assertEqual(len(files), len(set(files)))
        for rel in files:
            self.assertTrue((ROOT / rel).is_file(), rel)


class GeneratedBlockTests(unittest.TestCase):
    def test_a_generated_block_is_removed_and_line_numbers_stay(self):
        text = "Intro.\n<!-- BEGIN GENERATED: rpcs -->\nA; b; c.\n<!-- END GENERATED: rpcs -->\nAfter; this.\n"
        stripped = docs_lint.strip_generated(text)
        self.assertEqual(stripped.count("\n"), text.count("\n"))
        self.assertNotIn("A; b; c.", stripped)
        found = [(f["line"], f["rule"]) for f in lint(text)[0]]
        self.assertEqual(found, [(5, "semicolon")])

    def test_a_mention_of_the_marker_in_prose_or_code_is_not_a_marker(self):
        text = "A block starts with `<!-- BEGIN GENERATED: rpcs -->` in a file.\nWrite <!-- END GENERATED --> here.\n"
        self.assertEqual(docs_lint.strip_generated(text), text)

    def test_an_unbalanced_generated_block_is_an_error(self):
        for text in ("<!-- BEGIN GENERATED: x -->\nA.\n", "A.\n<!-- END GENERATED: x -->\n",
                     "<!-- BEGIN GENERATED: a -->\n<!-- BEGIN GENERATED: b -->\n"):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    docs_lint.strip_generated(text)


class ProceduralLimitTests(unittest.TestCase):
    def test_an_ordered_list_item_over_twenty_words_is_flagged(self):
        self.assertIn("procedural-long", rules(f"1. Open {words(20)}.\n"))
        self.assertNotIn("procedural-long", rules(f"1. Open {words(18)}.\n"))

    def test_a_sentence_that_starts_with_an_imperative_is_flagged(self):
        self.assertIn("procedural-long", rules(f"Run the command {words(19)}.\n"))

    def test_a_descriptive_sentence_between_twenty_one_and_twenty_five_words_is_not_flagged(self):
        found = rules(f"The controller reads {words(18)} now.\n")
        self.assertNotIn("procedural-long", found)
        self.assertNotIn("long-sentence", found)

    def test_inline_code_and_link_targets_are_not_words(self):
        text = "1. Run `" + "x " * 40 + "` and open [the guide](https://example.com/" + "a" * 100 + ").\n"
        self.assertEqual(rules(text), [])


class ParagraphTests(unittest.TestCase):
    def test_a_paragraph_of_seven_sentences_is_flagged_and_six_is_not(self):
        six = " ".join(["The tool reads a file."] * 6)
        self.assertNotIn("paragraph-long", rules(six + "\n"))
        self.assertIn("paragraph-long", rules(six + " It stops.\n"))

    def test_a_wrapped_paragraph_counts_once(self):
        text = "The tool reads a file.\nIt writes a file.\nIt stops.\n"
        self.assertNotIn("paragraph-long", rules(text))

    def test_list_items_are_not_paragraphs(self):
        item = "- " + " ".join(["The tool reads a file."] * 8) + "\n"
        self.assertNotIn("paragraph-long", rules(item))


class ContractionTests(unittest.TestCase):
    def test_a_contraction_in_authored_prose_is_flagged(self):
        for text in ("The tool doesn't stop.\n", "It's a file.\n", "We'll stop.\n", "They're ready.\n",
                     "- The service can't start.\n", "1. Don't edit the file.\n"):
            with self.subTest(text=text):
                self.assertIn("contraction", rules(text))

    def test_possessives_are_not_contractions(self):
        for text in ("The user's file is open.\n", "Its name is fixed.\n", "The Kubernetes' API is open.\n",
                     "A team's namespace is its own.\n"):
            with self.subTest(text=text):
                self.assertNotIn("contraction", rules(text))

    def test_code_commands_urls_and_literal_output_are_not_checked(self):
        text = ("Use `don't` in the file.\n\n```\ndon't stop\n$ echo \"can't\"\n```\n\n"
                "See [the guide](https://example.com/it's-here) and https://example.com/can't.\n")
        self.assertNotIn("contraction", rules(text))

    def test_text_in_double_quotes_is_not_checked(self):
        self.assertNotIn("contraction", rules('The error says "the file can\'t be read" and stops.\n'))
        self.assertIn("contraction", rules('The error says "the file is bad" and it can\'t continue.\n'))

    def test_a_quotation_in_a_block_quote_is_skipped_but_an_authored_callout_is_checked(self):
        self.assertNotIn("contraction", rules("> The source says that it can't be done.\n"))
        self.assertIn("contraction", rules("> **Status.** The service can't start.\n"))
        self.assertIn("contraction", rules("> [!NOTE]\n> The service can't start.\n"))


WRAPPER_RULES = {"procedural-long", "paragraph-long", "contraction"}


class SkippedConstructTests(unittest.TestCase):
    def test_code_fences_are_skipped_by_every_rule(self):
        long = f"1. Open {words(40)}; don't stop.\n"
        self.assertEqual(rules("```\n" + long + "```\n"), [])

    def test_the_added_rules_skip_tables_headings_comments_and_front_matter(self):
        # The vendored linter checks table cells, headings and the front-matter
        # description with its own rules. The wrapper's added rules do not.
        long = f"1. Open {words(40)}, don't stop. " + " ".join(["It reads a file."] * 8)
        for text in ("| a |\n| --- |\n| " + long + " |\n", "# " + long + "\n",
                     "<!-- " + long + " -->\n", "---\ndescription: " + long + "\n---\nText.\n"):
            with self.subTest(text=text[:20]):
                self.assertEqual([r for r in rules(text) if r in WRAPPER_RULES], [])

    def test_the_vendored_rules_are_merged(self):
        self.assertIn("semicolon", rules("Stop here; start there.\n"))
        self.assertIn("passive-voice", rules("The file is written by the tool.\n"))
        self.assertIn("semicolon", rules("| a; b |\n| --- |\n"), "a semicolon in a table cell is a finding")


class SummaryTests(unittest.TestCase):
    def test_the_summary_separates_hard_and_advisory_findings(self):
        text = "Stop here; start there. The file is written by the tool.\n"
        findings, _ = lint(text)
        counts = docs_lint.counts_of(findings)
        advisory = sum(n for rule, n in counts.items() if rule in docs_lint.ADVISORY_RULES)
        self.assertEqual(advisory, 1)
        self.assertEqual(len(findings) - advisory, 1)
        self.assertEqual({"passive-voice", "present-perfect"}, set(docs_lint.ADVISORY_RULES))


class StrictTests(unittest.TestCase):
    TEXT = "# Sample\n\nThe controller reads a file; it stops.\n\n| a | b |\n| --- | --- |\n| Cell; one | Cell; two |\n"
    LINES = TEXT.split("\n")

    def current(self, text=None):
        text = self.TEXT if text is None else text
        findings, words_ = lint(text)
        counts = docs_lint.counts_of(findings)
        return {"t.md": {"words": words_, "total": len(findings), "counts": counts, "findings": findings}}, text.split("\n")

    def entry(self, **kw):
        base = {"file": "t.md", "rule": "semicolon", "line_starts_with": "The controller reads", "count": 1, "reason": "r"}
        base.update(kw)
        return base

    def failures(self, entries, text=None):
        current, lines = self.current(text)
        return docs_lint.strict_failures(current, entries, ["t.md"], {"t.md": lines})

    def test_an_unexcepted_hard_finding_fails(self):
        failures = self.failures([self.entry()])
        self.assertEqual(len(failures), 2, failures)
        self.assertTrue(all("no recorded exception" in f for f in failures))

    def test_every_finding_with_an_exception_passes(self):
        entries = [self.entry(), self.entry(line_starts_with="| Cell; one", count=2)]
        self.assertEqual(self.failures(entries), [])

    def test_an_exception_survives_an_unrelated_edit_but_not_a_change_of_its_line(self):
        entries = [self.entry(), self.entry(line_starts_with="| Cell; one", count=2)]
        self.assertEqual(self.failures(entries, "# Sample\n\nNew first paragraph.\n\n" + self.TEXT.split("\n\n", 1)[1]), [])
        self.assertTrue(self.failures(entries, self.TEXT.replace("The controller reads a file; it stops.", "It stops.")))

    def test_a_stale_exception_fails(self):
        entries = [self.entry(), self.entry(line_starts_with="| Cell; one", count=2),
                   self.entry(line_starts_with="A line that no longer exists")]
        failures = self.failures(entries)
        self.assertEqual(len(failures), 1)
        self.assertIn("stale exception", failures[0])

    def test_a_count_that_is_too_high_is_stale_and_too_low_is_a_new_finding(self):
        entries = [self.entry(count=2), self.entry(line_starts_with="| Cell; one", count=1)]
        failures = self.failures(entries)
        self.assertEqual(len([f for f in failures if "stale exception" in f]), 2)

    def test_an_exception_for_another_rule_does_not_match(self):
        failures = self.failures([self.entry(rule="long-sentence")])
        self.assertTrue(any("stale exception" in f for f in failures))

    def test_advisory_findings_never_fail(self):
        text = "The file is written by the tool.\n"
        self.assertEqual(self.failures([], text), [])

    def test_exceptions_of_files_that_are_not_checked_are_not_matched(self):
        current, lines = self.current()
        failures = docs_lint.strict_failures(current, [self.entry(file="other.md")], ["t.md"], {"t.md": lines})
        self.assertFalse(any("stale" in f for f in failures))


class ExceptionFileTests(unittest.TestCase):
    path = ROOT / "scripts/docs-lint/exceptions.json"

    def load(self, data):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "exceptions.json"
            path.write_text(json.dumps(data))
            return docs_lint.load_exceptions(path)

    def entry(self, **kw):
        base = {"file": "vision.md", "rule": "semicolon", "line_starts_with": "x", "count": 1, "reason": "r"}
        base.update(kw)
        return base

    def test_the_committed_file_is_well_formed_and_every_entry_has_a_reason(self):
        entries, problems = docs_lint.load_exceptions(self.path)
        self.assertEqual(problems, [])
        reasons = json.loads(self.path.read_text())["reasons"]
        self.assertTrue(entries)
        for entry in entries:
            self.assertTrue(reasons[entry["reason"]].strip())
        self.assertEqual(set(reasons), {e["reason"] for e in entries}, "a reason that no entry uses is dead text")

    def test_malformed_entries_are_reported(self):
        for entry, text in ((self.entry(reason="none"), "no text"), (self.entry(file="no-such.md"), "not an in-scope"),
                            (self.entry(rule="passive-voice"), "never fails"), (self.entry(count=0), "count"),
                            (self.entry(line_starts_with=" "), "empty")):
            with self.subTest(text=text):
                _, problems = self.load({"reasons": {"r": "A reason."}, "exceptions": [entry]})
                self.assertTrue(any(text in p for p in problems), problems)
        _, problems = self.load({"reasons": {"r": "A reason."}, "exceptions": [{"file": "vision.md"}]})
        self.assertTrue(any("missing" in p for p in problems))
        _, problems = self.load({"reasons": {"r": "A reason."}, "exceptions": [self.entry(), self.entry()]})
        self.assertTrue(any("duplicate" in p for p in problems))


class CommandLineTests(unittest.TestCase):
    def run_cli(self, *args, env=None):
        return subprocess.run([sys.executable, str(ROOT / "scripts/docs-lint/docs_lint.py"), *args],
                              capture_output=True, text=True, cwd=ROOT, env=env, timeout=300)

    def test_report_mode_never_fails_and_says_it_is_not_proof(self):
        result = self.run_cli("vision.md")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("not proof of ASD-STE100 compliance", result.stdout)

    def test_json_report_has_counts_for_each_file(self):
        data = json.loads(self.run_cli("--json", "vision.md").stdout)
        self.assertIn("vision.md", data["files"])
        self.assertEqual(sum(data["files"]["vision.md"]["counts"].values()), data["files"]["vision.md"]["total"])

    def test_two_runs_give_the_same_numbers(self):
        self.assertEqual(self.run_cli("--json", "vision.md").stdout, self.run_cli("--json", "vision.md").stdout)

    def test_an_unknown_file_is_a_usage_error(self):
        self.assertEqual(self.run_cli("no-such-file.md").returncode, 2)


class StrictCommandTests(unittest.TestCase):
    run_cli = CommandLineTests.run_cli
    exceptions = str(ROOT / "scripts/docs-lint/exceptions.json")

    def test_the_baseline_is_gone(self):
        self.assertFalse((ROOT / "scripts/docs-lint/baseline.json").exists())

    def test_every_in_scope_file_has_no_unexcepted_hard_finding_and_no_stale_exception(self):
        result = self.run_cli("--strict", self.exceptions)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{len(docs_lint.in_scope_files())} in-scope file(s)", result.stdout)
        self.assertIn("not proof of ASD-STE100 compliance", result.stdout)

    def test_an_unknown_base_fails_closed_and_checks_all_files(self):
        result = self.run_cli("--strict", self.exceptions, "--base", "no-such-revision")
        self.assertIn("checking all in-scope files", result.stderr)
        self.assertIn(f"{len(docs_lint.in_scope_files())} in-scope file(s)", result.stdout)

    def test_a_missing_exception_and_a_stale_exception_fail_the_command(self):
        data = json.loads(Path(self.exceptions).read_text())
        victim = data["exceptions"].pop(0)
        stale = dict(victim, line_starts_with="This line is not in the document")
        data["exceptions"].append(stale)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "e.json"
            path.write_text(json.dumps(data))
            result = self.run_cli("--strict", str(path), victim["file"])
        self.assertEqual(result.returncode, 1)
        self.assertIn("no recorded exception", result.stderr)
        self.assertIn("stale exception", result.stderr)


class WordListTests(unittest.TestCase):
    def test_without_a_list_no_word_is_checked(self):
        self.assertNotIn("unapproved-word", rules("The controller reads a zzyzx.\n"))

    def test_words_that_are_not_in_the_list_are_flagged_but_glossary_terms_are_not(self):
        wordlist = {"the", "reads", "a", "stop"}
        with tempfile.TemporaryDirectory() as tmp:
            glossary = Path(tmp) / "glossary.md"
            glossary.write_text("| `ComplianceBinding` | A resource. |\n| Kyverno | The policy engine. |\n")
            with mock.patch.object(docs_lint, "GLOSSARY", glossary):
                found = [f["match"] for f in lint("The Kyverno ComplianceBinding reads a zzyzx.\n", wordlist)[0]
                         if f["rule"] == "unapproved-word"]
        self.assertEqual(found, ["zzyzx"])

    def test_every_report_says_whether_the_dictionary_check_ran(self):
        env = {k: v for k, v in os.environ.items() if k != "STE_WORDLIST"}
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        text = subprocess.run([sys.executable, str(ROOT / "scripts/docs-lint/docs_lint.py"), "vision.md"],
                              capture_output=True, text=True, cwd=ROOT, env=env, timeout=300).stdout
        self.assertIn("Dictionary check: not performed", text)
        self.assertIn("not proof of ASD-STE100 compliance", text)
        for forbidden in ("passed", "compliant", "approved words were", "words were checked against the dictionary"):
            self.assertNotIn(forbidden, text)
        data = json.loads(subprocess.run([sys.executable, str(ROOT / "scripts/docs-lint/docs_lint.py"), "--json", "vision.md"],
                                          capture_output=True, text=True, cwd=ROOT, env=env, timeout=300).stdout)
        self.assertFalse(data["dictionary_check"]["performed"])

    def test_with_a_list_the_report_does_not_call_it_the_official_dictionary(self):
        status = docs_lint.dictionary_status({"the", "stop"})
        self.assertTrue(status["performed"])
        self.assertIn("did not verify that the list is the official", status["message"])

    def test_the_word_list_rule_never_fails_the_strict_check(self):
        text = "The controller reads a zzyzx.\n"
        findings, words_ = docs_lint.lint_text(text, "t.md", VENDORED, {"the"})
        current = {"t.md": {"words": words_, "total": len(findings), "counts": docs_lint.counts_of(findings),
                            "findings": findings}}
        self.assertIn("unapproved-word", current["t.md"]["counts"])
        self.assertEqual(docs_lint.strict_failures(current, [], ["t.md"], {"t.md": text.split("\n")}), [])

    def test_the_list_comes_from_the_environment_and_is_not_in_the_repository(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "words.txt"
            path.write_text("# approved words\nthe\nstop\n")
            old = os.environ.get("STE_WORDLIST")
            os.environ["STE_WORDLIST"] = str(path)
            try:
                self.assertEqual(docs_lint.load_wordlist(), {"the", "stop"})
            finally:
                if old is None:
                    del os.environ["STE_WORDLIST"]
                else:
                    os.environ["STE_WORDLIST"] = old
        self.assertIsNone(docs_lint.load_wordlist())


if __name__ == "__main__":
    unittest.main()
