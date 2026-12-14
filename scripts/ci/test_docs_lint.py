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


class RatchetTests(unittest.TestCase):
    baseline = {"files": {"a.md": {"counts": {"semicolon": 2, "contraction": 0}}}}

    def current(self, counts):
        return {"a.md": {"counts": counts, "total": sum(counts.values())}}

    def test_no_rise_passes(self):
        self.assertEqual(docs_lint.ratchet_failures(self.current({"semicolon": 2}), self.baseline, ["a.md"]), [])
        self.assertEqual(docs_lint.ratchet_failures(self.current({"semicolon": 1}), self.baseline, ["a.md"]), [])

    def test_a_rise_of_one_rule_fails_even_if_another_falls(self):
        failures = docs_lint.ratchet_failures(self.current({"semicolon": 1, "contraction": 1}), self.baseline, ["a.md"])
        self.assertEqual(len(failures), 1)
        self.assertIn("contraction", failures[0])

    def test_advisory_rules_never_fail_the_ratchet(self):
        self.assertEqual(docs_lint.ratchet_failures(self.current({"passive-voice": 9, "present-perfect": 3}),
                                                    self.baseline, ["a.md"]), [])
        self.assertEqual({"passive-voice", "present-perfect"}, set(docs_lint.ADVISORY_RULES))

    def test_the_summary_separates_hard_and_advisory_findings(self):
        text = "Stop here; start there. The file is written by the tool.\n"
        findings, _ = lint(text)
        counts = docs_lint.counts_of(findings)
        advisory = sum(n for rule, n in counts.items() if rule in docs_lint.ADVISORY_RULES)
        self.assertEqual(advisory, 1)
        self.assertEqual(len(findings) - advisory, 1)

    def test_a_file_that_is_not_in_the_baseline_may_have_no_findings(self):
        current = {"new.md": {"counts": {"semicolon": 1}, "total": 1}}
        self.assertEqual(len(docs_lint.ratchet_failures(current, self.baseline, ["new.md"])), 1)
        self.assertEqual(docs_lint.ratchet_failures({"new.md": {"counts": {}, "total": 0}}, self.baseline, ["new.md"]), [])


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

    def test_write_baseline_and_ratchet_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.md"
            sample.write_text("# Sample\n\nThe controller reads a file; it stops.\n")
            name = str(sample)
            baseline = Path(tmp) / "baseline.json"
            self.assertEqual(self.run_cli("--write-baseline", str(baseline), name).returncode, 0)
            data = json.loads(baseline.read_text())
            self.assertIn(name, data["files"])
            current = docs_lint.summarize([name])
            self.assertEqual(docs_lint.ratchet_failures(current, data, [name]), [])
            data["files"][name]["counts"]["semicolon"] -= 1
            self.assertEqual(len(docs_lint.ratchet_failures(current, data, [name])), 1)


class RatchetCommandTests(unittest.TestCase):
    run_cli = CommandLineTests.run_cli

    def test_the_committed_baseline_covers_every_in_scope_file(self):
        data = json.loads((ROOT / "scripts/docs-lint/baseline.json").read_text())
        self.assertEqual(set(data["files"]), set(docs_lint.in_scope_files()))

    def test_an_unknown_base_fails_closed_and_checks_all_files(self):
        result = self.run_cli("--ratchet", str(ROOT / "scripts/docs-lint/baseline.json"), "--base", "no-such-revision")
        self.assertIn("checking all in-scope files", result.stderr)
        self.assertIn(f"{len(docs_lint.in_scope_files())} changed in-scope file(s)", result.stdout)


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

    def test_a_baseline_is_never_written_with_a_word_list_and_the_rule_never_fails_the_ratchet(self):
        with tempfile.TemporaryDirectory() as tmp:
            words = Path(tmp) / "words.txt"
            words.write_text("the\n")
            env = dict(os.environ, STE_WORDLIST=str(words))
            result = subprocess.run([sys.executable, str(ROOT / "scripts/docs-lint/docs_lint.py"), "--write-baseline",
                                     str(Path(tmp) / "b.json"), "vision.md"], capture_output=True, text=True,
                                    cwd=ROOT, env=env, timeout=300)
            self.assertEqual(result.returncode, 2)
            self.assertFalse((Path(tmp) / "b.json").exists())
        current = {"a.md": {"counts": {"unapproved-word": 40}, "total": 40}}
        self.assertEqual(docs_lint.ratchet_failures(current, {"files": {}}, ["a.md"]), [])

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
