#!/usr/bin/env python3
"""Documentation lint for the ASD-STE100 rule in AGENTS.md.

It reports the measurable rules only. A finding is a warning for a reviewer.
A document with zero findings is not proven to comply with ASD-STE100: the
approved words, the one meaning of a word and the meaning of the text need a
reviewer who uses the official specification and dictionary.

It calls the vendored structural linter (scripts/docs-lint/ste-lint.py, unchanged)
and adds what that linter does not check:
  - a 20-word limit for procedural sentences (ordered-list items and sentences
    that start with an imperative verb). The vendored linter has one 25-word limit.
  - a limit of six sentences in a paragraph;
  - contractions. This is a project convention, not a rule that this project attributes
    to ASD-STE100. The check reads authored prose only. It skips code, commands, literal
    output, URLs, text in double quotes, and block quotes that are quotations (a block
    quote that starts with a bold label or an alert, such as **Status.**, is authored text);
  - generated blocks (<!-- BEGIN GENERATED ... --> to <!-- END GENERATED ... -->)
    are removed before the check;
  - a strict mode: every hard finding must match a recorded exception with a reason
    (scripts/docs-lint/exceptions.json), and every exception must match its findings;
  - an optional check against a local word list (never committed), set with the
    environment variable STE_WORDLIST. Every report says whether this dictionary check
    ran. When it did not run, nothing in the report says that the words were checked.

Usage:
  docs_lint.py [--json] [FILE ...]            report; exit 0
  docs_lint.py --strict FILE                  check all in-scope files against the exceptions FILE;
                                              fail on an unexcepted hard finding or a stale exception
  docs_lint.py --strict FILE --base REV       the same, for the in-scope files that changed since REV
"""
import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VENDORED = ROOT / "scripts/docs-lint/ste-lint.py"
ALLOWLIST = ROOT / "site/publish-allowlist.txt"
GLOSSARY = ROOT / "docs/glossary.md"
ROOT_DOCS = ["README.md", "vision.md", "ARCHITECTURE.md"]

# Findings of these rules are heuristics. The vendored linter calls them advisory.
# They are reported and reviewed, and they never fail the strict check. All other
# findings are hard: they must reach zero, or have a recorded reason.
ADVISORY_RULES = frozenset({"passive-voice", "present-perfect"})
# This rule exists only when a local word list is set. It never enters the shared exceptions.
LOCAL_ONLY_RULES = frozenset({"unapproved-word"})

PROCEDURAL_LIMIT = 20
PARAGRAPH_LIMIT = 6

# Verbs that start an instruction. A heuristic: a sentence that starts with one
# of these words is treated as a procedural sentence.
IMPERATIVES = frozenset("""
add ask build call change check choose click close commit configure confirm
connect copy create define delete deploy describe do download edit enable
ensure enter execute follow install keep make name open pass pick print push
put read record remove rename replace report request restart review run save
select send set show start stop store take test try turn type update upload
use verify write
""".split())

CONTRACTION = re.compile(
    r"\b(?:\w+n't|(?:it|that|there|here|what|who|let|he|she|how|where)'s|\w+'(?:re|ve|ll|d|m))\b", re.I)
HEADING = re.compile(r"^ {0,3}#{1,6}(?:\s|$)")
LIST_ITEM = re.compile(r"^(\s*)(?:([-*+])|(\d{1,9})[.)])\s+(.*)$")
FENCE = re.compile(r"^\s*(`{3,}|~{3,})")
# A marker is a whole line. A mention in prose or in a code span is not a marker.
GENERATED = re.compile(r"^\s*<!--\s*(BEGIN|END)\s+GENERATED\b[^>]*-->\s*$", re.I)
ABBREVIATIONS = ("e.g.", "i.e.", "etc.", "vs.", "cf.")
# A block quote that starts with a bold label or an alert is authored text of the project.
AUTHORED_QUOTE = re.compile(r"^\s*>\s*(?:\*\*[^*]+\*\*|\[!\w+\])")
DOUBLE_QUOTED = re.compile(r'"[^"\n]*"|\u201c[^\u201d\n]*\u201d')
DICTIONARY_NOT_PERFORMED = ("Dictionary check: not performed (the environment variable STE_WORDLIST is not set). "
                            "The words were not checked against any approved-word list.")


def load_vendored():
    spec = importlib.util.spec_from_file_location("ste_lint_vendored", VENDORED)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def in_scope_files():
    """README.md, vision.md, ARCHITECTURE.md and the published documents."""
    files = list(ROOT_DOCS)
    for line in ALLOWLIST.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and line not in files:
            files.append(line)
    return files


def strip_generated(text):
    """Blank the generated blocks and keep every line number."""
    out, inside, start = [], False, 0
    for number, line in enumerate(text.split("\n"), 1):
        marker = GENERATED.match(line)
        if marker and marker.group(1).upper() == "BEGIN":
            if inside:
                raise ValueError(f"line {number}: BEGIN GENERATED inside a generated block (opened at line {start})")
            inside, start = True, number
            out.append("")
        elif marker and marker.group(1).upper() == "END":
            if not inside:
                raise ValueError(f"line {number}: END GENERATED without BEGIN GENERATED")
            inside = False
            out.append("")
        else:
            out.append("" if inside else line)
    if inside:
        raise ValueError(f"line {start}: BEGIN GENERATED without END GENERATED")
    return "\n".join(out)


def clean_inline(text):
    """Remove what is not prose: code spans, link targets, HTML and emphasis marks."""
    text = re.sub(r"`+[^`]*`+", " ", text)
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"\[([^\]]*)\]\[[^\]]*\]", r"\1", text)
    text = re.sub(r"<[^>]*>", " ", text)
    text = re.sub(r"(?:https?://|www\.)\S+", " ", text)
    text = re.sub(r"\[!(?:NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]", " ", text, flags=re.I)
    text = re.sub(r"[*_]{1,3}", "", text)
    return re.sub(r"\s+", " ", text).strip()


def split_sentences(text):
    for abbreviation in ABBREVIATIONS:
        text = text.replace(abbreviation, abbreviation.replace(".", "\x00"))
    parts = re.split(r"(?<=[.!?])[\"')\]]*\s+(?=[A-Z0-9\"'(\[])", text)
    return [p.replace("\x00", ".").strip() for p in parts if p.strip()]


def count_words(sentence):
    return len(re.findall(r"\S*[A-Za-z0-9]\S*", sentence))


def is_quotation(lines, number):
    """A block quote that is not authored text of the project (a bold label or an alert)."""
    line = lines[number - 1]
    if not line.lstrip().startswith(">"):
        return False
    first = number - 1
    while first > 0 and lines[first - 1].lstrip().startswith(">"):
        first -= 1
    return not AUTHORED_QUOTE.match(lines[first])


def prose_blocks(text):
    """Return (first line, ordered list item?, list item?, text, quotation?) for each paragraph and list item.

    Skipped: front matter, code fences, headings, tables, HTML comments, block quotes of
    alerts only through clean_inline, and blank-line separators.
    """
    lines = text.split("\n")
    n = len(lines)
    i = 0
    if n and lines[0].strip() == "---":
        j = 1
        while j < n and lines[j].strip() != "---":
            j += 1
        i = j + 1 if j < n else 0
    fence = None
    comment = False
    block = None  # [start, ordered, is_item, [lines], quotation]
    blocks = []

    def flush():
        nonlocal block
        if block:
            blocks.append((block[0], block[1], block[2], " ".join(block[3]), block[4]))
        block = None

    while i < n:
        line = lines[i]
        number = i + 1
        i += 1
        if fence:
            if re.match(r"^\s*" + re.escape(fence[0]) + "{" + str(len(fence)) + r",}\s*$", line):
                fence = None
            continue
        opened = FENCE.match(line)
        if opened:
            flush()
            fence = opened.group(1)
            continue
        if comment:
            if "-->" in line:
                comment = False
            continue
        if line.lstrip().startswith("<!--"):
            flush()
            if "-->" not in line:
                comment = True
            continue
        stripped = line.strip()
        if not stripped:
            flush()
            continue
        if HEADING.match(line) or stripped.startswith("|") or re.match(r"^ {0,3}(?:[-*_=] *){3,}$", line):
            flush()
            continue
        item = LIST_ITEM.match(line)
        if item:
            flush()
            block = [number, item.group(3) is not None, True, [item.group(4)], is_quotation(lines, number)]
            continue
        if line.startswith("    ") and block is None:
            continue  # indented code
        if block is None:
            block = [number, False, False, [stripped.lstrip("> ").strip()], is_quotation(lines, number)]
        else:
            block[3].append(stripped.lstrip("> ").strip())
    flush()
    return blocks


def own_findings(text, filename):
    findings = []
    for line, ordered, is_item, raw, quotation in prose_blocks(text):
        cleaned = clean_inline(raw)
        if not cleaned:
            continue
        sentences = split_sentences(cleaned)
        for sentence in sentences:
            first = re.match(r"[A-Za-z]+", sentence)
            procedural = ordered or (first is not None and first.group(0).lower() in IMPERATIVES)
            words = count_words(sentence)
            if procedural and words > PROCEDURAL_LIMIT:
                findings.append({"file": filename, "line": line, "col": 1, "rule": "procedural-long",
                                 "level": "wrapper", "match": sentence[:50],
                                 "message": f"Procedural sentence has {words} words (limit {PROCEDURAL_LIMIT}). Split it."})
        if not is_item and len(sentences) > PARAGRAPH_LIMIT:
            findings.append({"file": filename, "line": line, "col": 1, "rule": "paragraph-long",
                             "level": "wrapper", "match": cleaned[:50],
                             "message": f"Paragraph has {len(sentences)} sentences (limit {PARAGRAPH_LIMIT}). Split it."})
        authored = "" if quotation else DOUBLE_QUOTED.sub(" ", cleaned)
        for m in CONTRACTION.finditer(authored):
            findings.append({"file": filename, "line": line, "col": 1, "rule": "contraction",
                             "level": "wrapper", "match": m.group(0),
                             "message": "Contraction. Write the full words."})
    return findings


def glossary_tokens():
    if not GLOSSARY.exists():
        return set()
    return {t.lower() for t in re.findall(r"[A-Za-z][A-Za-z0-9-]*", GLOSSARY.read_text())}


def wordlist_findings(text, filename, wordlist):
    """Words that are not in the local approved-word list. The list is never committed."""
    known = wordlist | glossary_tokens()
    findings = []
    for line, _ordered, _item, raw, _quotation in prose_blocks(text):
        for word in re.findall(r"\b[A-Za-z][A-Za-z'-]*\b", clean_inline(raw)):
            low = word.lower().strip("'-")
            if len(low) < 2 or word.isupper() or low in known:
                continue
            findings.append({"file": filename, "line": line, "col": 1, "rule": "unapproved-word",
                             "level": "wordlist", "match": word,
                             "message": "Word is not in the local approved-word list."})
    return findings


def load_wordlist():
    path = os.environ.get("STE_WORDLIST")
    if not path:
        return None
    return {w.strip().lower() for w in Path(path).read_text().splitlines() if w.strip() and not w.startswith("#")}


def dictionary_status(wordlist):
    """Say whether the optional word-list check ran. A list is the local list of the maintainer.
    It is not shown to be the official dictionary."""
    if wordlist is None:
        return {"performed": False, "message": DICTIONARY_NOT_PERFORMED}
    return {"performed": True, "words_in_list": len(wordlist),
            "message": "Dictionary check: performed against the local word list (STE_WORDLIST). "
                       "The project did not verify that the list is the official ASD-STE100 dictionary."}


def lint_text(text, filename, vendored=None, wordlist=None):
    vendored = vendored or load_vendored()
    text = strip_generated(text)
    findings, words = vendored.lint(text, filename=filename)
    findings = list(findings) + own_findings(text, filename)
    if wordlist is not None:
        findings += wordlist_findings(text, filename, wordlist)
    findings.sort(key=lambda f: (f["line"], f["col"], f["rule"]))
    return findings, words


def counts_of(findings):
    counts = {}
    for f in findings:
        counts[f["rule"]] = counts.get(f["rule"], 0) + 1
    return dict(sorted(counts.items()))


def summarize(paths):
    vendored, wordlist = load_vendored(), load_wordlist()
    result = {}
    for rel in paths:
        text = (ROOT / rel).read_text(encoding="utf-8")
        findings, words = lint_text(text, rel, vendored, wordlist)
        counts = counts_of(findings)
        advisory = sum(n for rule, n in counts.items() if rule in ADVISORY_RULES)
        result[rel] = {"words": words, "total": len(findings), "hard": len(findings) - advisory,
                       "advisory": advisory, "counts": counts, "findings": findings}
    return result


EXCEPTIONS = ROOT / "scripts/docs-lint/exceptions.json"
LOCATOR_LENGTH = 70


def load_exceptions(path):
    """Read the recorded exceptions. Return (entries, problems). A problem is a malformed entry."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    reasons = data.get("reasons", {})
    scope = set(in_scope_files())
    problems, seen = [], set()
    for number, entry in enumerate(data.get("exceptions", []), 1):
        where = f"exception {number}"
        missing = [k for k in ("file", "rule", "line_starts_with", "count", "reason") if k not in entry]
        if missing:
            problems.append(f"{where}: missing {', '.join(missing)}")
            continue
        if entry["file"] not in scope:
            problems.append(f"{where}: {entry['file']} is not an in-scope file")
        if entry["rule"] in ADVISORY_RULES or entry["rule"] in LOCAL_ONLY_RULES:
            problems.append(f"{where}: rule {entry['rule']} never fails the check, so it needs no exception")
        if not isinstance(entry["count"], int) or entry["count"] < 1:
            problems.append(f"{where}: count must be a positive integer")
        if not entry["line_starts_with"].strip():
            problems.append(f"{where}: line_starts_with is empty")
        if not str(reasons.get(entry["reason"], "")).strip():
            problems.append(f"{where}: reason {entry['reason']!r} has no text in reasons")
        key = (entry["file"], entry["rule"], entry["line_starts_with"])
        if key in seen:
            problems.append(f"{where}: duplicate of an earlier exception ({entry['file']}, {entry['rule']})")
        seen.add(key)
    return data.get("exceptions", []), problems


def strict_failures(current, entries, files, source_lines=None):
    """Hard findings without an exception, and exceptions that do not match exactly.

    An exception names a file, a rule and the start of the source line. Its count is the
    number of findings of the rule on lines that start with that text. A different count
    means a new finding or a stale exception. Advisory rules and the local word-list rule
    never fail. Only the exceptions of the checked files are matched.
    """
    failures = []
    lines_of = {}
    for rel in files:
        if rel not in current:
            continue
        if source_lines is not None and rel in source_lines:
            lines_of[rel] = source_lines[rel]
        else:
            lines_of[rel] = (ROOT / rel).read_text(encoding="utf-8").split("\n")
        mine = [e for e in entries if e.get("file") == rel]
        found = {id(e): 0 for e in mine}
        for f in current[rel]["findings"]:
            if f["rule"] in ADVISORY_RULES or f["rule"] in LOCAL_ONLY_RULES:
                continue
            text = lines_of[rel][f["line"] - 1].strip() if 0 < f["line"] <= len(lines_of[rel]) else ""
            hits = [e for e in mine if e["rule"] == f["rule"] and text.startswith(e["line_starts_with"])]
            if hits:
                found[id(max(hits, key=lambda e: len(e["line_starts_with"])))] += 1
            else:
                failures.append(f"{rel}:{f['line']} {f['rule']}: {f['message']} [{f['match']}] has no recorded exception")
        for e in mine:
            if found[id(e)] != e["count"]:
                failures.append(f"{rel}: stale exception for {e['rule']} at {e['line_starts_with']!r}: "
                                f"it records {e['count']} finding(s) and the lint finds {found[id(e)]}")
    return failures


def changed_files(base):
    out = subprocess.run(["git", "diff", "--name-only", "--no-renames", f"{base}...HEAD", "--"],
                         cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return [line for line in out.splitlines() if line]


def print_report(result, as_json):
    if as_json:
        print(json.dumps({"advisory_rules": sorted(ADVISORY_RULES), "dictionary_check": dictionary_status(load_wordlist()),
                          "files": {k: {kk: vv for kk, vv in v.items() if kk != "findings"} for k, v in result.items()},
                          "findings": [f for v in result.values() for f in v["findings"]]}, indent=2))
        return
    for rel, data in result.items():
        for f in data["findings"]:
            print(f"{rel}:{f['line']} {f['rule']}: {f['message']} [{f['match']}]")
    hard = sum(v["hard"] for v in result.values())
    advisory = sum(v["advisory"] for v in result.values())
    words = sum(v["words"] for v in result.values())
    print(f"\n{'file':60} {'words':>7} {'hard':>6} {'advisory':>9}")
    for rel, data in sorted(result.items(), key=lambda kv: -kv[1]["hard"]):
        print(f"{rel:60} {data['words']:>7} {data['hard']:>6} {data['advisory']:>9}")
    print(f"{'total':60} {words:>7} {hard:>6} {advisory:>9}")
    print("Hard findings must reach zero or have a recorded reason. Advisory findings (passive voice,")
    print("present perfect) are reviewed and never fail the strict check.")
    print(dictionary_status(load_wordlist())["message"])
    print("These findings are warnings. A report with none is not proof of ASD-STE100 compliance.")


def main(argv):
    parser = argparse.ArgumentParser(description="ASD-STE100 documentation lint.")
    parser.add_argument("files", nargs="*", help="files to check (default: all in-scope files)")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--strict", metavar="EXCEPTIONS",
                        help="fail on a hard finding without a recorded exception and on a stale exception")
    parser.add_argument("--base", metavar="REV", help="with --strict: check only the in-scope files changed since REV")
    args = parser.parse_args(argv)
    scope = in_scope_files()
    if args.strict:
        entries, problems = load_exceptions(args.strict)
        if args.base:
            try:
                files = [f for f in changed_files(args.base) if f in scope and (ROOT / f).exists()]
            except (subprocess.CalledProcessError, OSError) as exc:
                # Fail closed: when the diff cannot be computed, check every in-scope file.
                print(f"strict: cannot compute the diff against {args.base} ({exc}); checking all in-scope files",
                      file=sys.stderr)
                files = [f for f in scope if (ROOT / f).exists()]
        else:
            files = [f for f in (args.files or scope) if (ROOT / f).exists()]
        failures = problems + (strict_failures(summarize(files), entries, files) if files else [])
        for failure in failures:
            print(f"strict: {failure}", file=sys.stderr)
        print(f"strict: {len(files)} in-scope file(s), {len(entries)} recorded exception(s), {len(failures)} failure(s)")
        print("strict: " + dictionary_status(load_wordlist())["message"])
        print("strict: A pass is not proof of ASD-STE100 compliance.")
        return 1 if failures else 0
    paths = args.files or scope
    unknown = [p for p in paths if not (ROOT / p).is_file()]
    if unknown:
        parser.error("not a file: " + ", ".join(unknown))
    print_report(summarize(paths), args.json)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
