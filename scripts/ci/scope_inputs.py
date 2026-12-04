"""Find the repository paths that tests and scripts read, for the PR scope map.

`python3 scripts/ci/scope_inputs.py --write` regenerates scripts/ci/scope-inputs.json;
the drift test (test_scope.py) fails when the checked-in file is stale, like the
generated-files check does for the API types. The scan is a static, deliberately
over-approximating heuristic:

* In *_test.go files, a string literal (or the leading literals of a
  filepath.Join call) that starts with ../ is resolved against the test's
  directory. In a file that locates the repository root or uses ../ paths, a
  literal whose first segment names a top-level repository entry is read as a
  path below that entry. Format verbs, wildcards and prose after the first
  space are cut, so "docs/x.md does not list %s" records docs/x.md.
* A test file whose //go:build line names live, registrycompat, publicinterop or
  s3compat is "tagged": the plain `go test ./...` never runs it, live acceptance
  does.
* Shell scripts and the Taskfile that mention a repository path read it.

Paths built entirely at run time are not found; shadow mode reports those.
"""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = Path(__file__).with_name("scope-inputs.json")
# Directories holding the Go module's packages; a package's own files are
# handled by package directory, not by this scan.
CODE_ROOTS = ("cmd", "internal", "pkg", "api")
STRING = re.compile(r'"((?:[^"\\\n]|\\.)*)"|`([^`]*)`')
ROOT_HELPERS = re.compile(r"runtime\.Caller|repoRoot|RepoRoot|moduleRoot|findRoot|projectRoot|rootDir|\.\./")
JOIN = re.compile(r"\b(?:filepath|path)\.Join\(([^()]*)\)")
TAGS = re.compile(r"^//go:build .*\b(live|registrycompat|publicinterop|s3compat)\b", re.MULTILINE)
SCRIPT_PATH = re.compile(r"\b(?:docs|openspec|charts|config|content|testdata|bundles|examples|proto)/[A-Za-z0-9_./*{}$-]*")
# Reads that do not feed any test or acceptance run: the site build, and the
# CI classifier and gate, which name paths as rules rather than reading them.
IGNORED_SCRIPTS = {"scripts/docs-site.sh"}
IGNORED_PREFIXES = ("scripts/ci/",)


def repository_files(root):
    """Tracked files plus new files Git does not ignore, relative to root.

    Generated directories (bin/, out/, site/node_modules) must not shape the
    map: it has to be identical on a developer's machine and in CI, where the
    build has already run. Outside a Git checkout (test fixtures) every file counts."""
    try:
        listing = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                                 cwd=root, capture_output=True, check=True).stdout
        names = [n for n in listing.decode("utf-8", "surrogateescape").split("\0") if n]
    except (OSError, subprocess.CalledProcessError):
        names = [str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()]
    return sorted(n for n in names if (root / n).is_file())


def clean(value):
    """Reduce a literal to the repository path it names, or None.

    Prose after the first space is dropped ("docs/x.md does not list %s" names
    docs/x.md); a format verb, wildcard or variable cuts the path to its
    directory ("docs/examples/charts/%s" names docs/examples/charts)."""
    cut = re.search(r"[%*{$\s]", value)
    if cut:
        value = value[:cut.start()]
        if not cut.group().isspace():
            value = value[:value.rfind("/")] if "/" in value else ""
        elif "/" not in value and "." not in value:
            value = ""  # prose such as "docs cite %s", not a path
    value = value.strip("/")
    return value or None


def literals(text):
    for match in STRING.finditer(text):
        value = match.group(1) if match.group(1) is not None else match.group(2)
        if value:
            yield value


def join_runs(text):
    """Return (runs, rest): the leading run of string literals of every
    filepath.Join call, as one slash-joined path each, and the text with the
    calls removed so their pieces are not read again as bare literals."""
    runs = []

    def take(match):
        run = []
        for arg in (a.strip() for a in match.group(1).split(",")):
            quoted = STRING.fullmatch(arg)
            if quoted:
                run.append(quoted.group(1) if quoted.group(1) is not None else quoted.group(2))
            elif run:
                break
        if run:
            runs.append("/".join(piece.strip("/") for piece in run if piece))
        return " "

    return runs, JOIN.sub(take, text)


def test_reads(path, rel, tops):
    text = path.read_text(errors="replace")
    helper = bool(ROOT_HELPERS.search(text))
    runs, rest = join_runs(text)
    found = set()
    for value in runs + list(literals(rest)):
        if value.startswith("../"):
            resolved = os.path.normpath(os.path.join(rel.parent, clean_keep_dots(value)))
            # A bare root ("../..", "internal") is a path-escape fixture, not a read.
            if not resolved.startswith("..") and resolved != "." and resolved not in CODE_ROOTS:
                found.add(resolved)
        elif helper:
            value = clean(value)
            if value and value.split("/", 1)[0] in tops and value.split("/", 1)[0] not in CODE_ROOTS:
                found.add(value)
    # A path inside the package's own tree is covered by package-directory
    # classification.
    return {p for p in found if not (p == str(rel.parent) or p.startswith(f"{rel.parent}/"))}


def clean_keep_dots(value):
    """clean() for ../-relative literals: keep the leading dots."""
    cut = re.search(r"[%*{$\s]", value)
    if cut:
        value = value[:cut.start()]
        if not cut.group().isspace():
            value = value[:value.rfind("/")] if "/" in value else ""
    return value or "."


def scan(root=ROOT):
    files = repository_files(root)
    tops = {name.split("/", 1)[0] for name in files if not name.startswith(".")}
    go, tagged, scripts = {}, {}, {}
    for name in files:
        rel = Path(name)
        if not name.endswith("_test.go") or rel.parts[0] not in CODE_ROOTS + ("examples",):
            continue
        path = root / rel
        is_tagged = bool(TAGS.search(path.read_text(errors="replace")))
        for read in test_reads(path, rel, tops):
            go.setdefault(read, set()).add(str(rel.parent))
            if is_tagged:
                tagged.setdefault(read, set()).add(str(rel.parent))
    for name in files:
        is_script = name.startswith("scripts/") and name.endswith(".sh")
        if not (is_script or name == "Taskfile.yml") or name in IGNORED_SCRIPTS or name.startswith(IGNORED_PREFIXES):
            continue
        for token in SCRIPT_PATH.findall((root / name).read_text(errors="replace")):
            read = clean(token)
            if read and "/" in read or read in tops:
                scripts.setdefault(read, set()).add(name)
    return {name: {k: sorted(v) for k, v in sorted(table.items())}
            for name, table in (("go", go), ("tagged", tagged), ("scripts", scripts))}


def render(root=ROOT):
    return json.dumps(scan(root), indent=1, sort_keys=True) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="regenerate scripts/ci/scope-inputs.json")
    mode.add_argument("--check", action="store_true", help="fail if scripts/ci/scope-inputs.json is stale")
    args = parser.parse_args()
    text = render()
    if args.write:
        OUTPUT.write_text(text)
    elif OUTPUT.read_text() != text:
        sys.exit("scripts/ci/scope-inputs.json is stale; run python3 scripts/ci/scope_inputs.py --write")


if __name__ == "__main__":
    main()
