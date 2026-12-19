"""Find the repository paths that tests and scripts read, for the PR scope map.

`scan(root, revision)` derives the map from the files of one Git revision, read
through Git plumbing (`git ls-tree`, `git cat-file --batch`): no working-tree
read, no fetch, no network and no write to the repository, and the result
depends only on the revision. `scan(root)` without a revision reads the working
tree (tracked and non-ignored files), for local inspection only.

Any failure to read the revision raises DiscoveryError; callers must treat it as
"run everything", never as "no readers". The scan is a static, deliberately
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
* A test file that names a top-level string constant of its own package whose
  value starts with ../ reads that path too, so a live test that uses a path
  constant of an untagged file is a tagged reader of it.
* Shell scripts and the Taskfile that mention a repository path read it.

Paths built entirely at run time are not found by the tables. A test file that
locates the repository root and builds a path from it with no literal part is
reported as a wildcard reader (see `unsupported_patterns`), so its package can be
selected conservatively instead of being silently missed.
"""

import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]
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


class DiscoveryError(Exception):
    """The map could not be derived. The message says what to do about it."""


GIT_TIMEOUT = 120
FULL_HISTORY_HINT = "Rerun the job; if it repeats, check that the checkout has full history (fetch-depth: 0)."


def git(root, args, input=None):
    """Run read-only Git plumbing in root, with no network, prompts or locks."""
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0",
               GIT_NO_REPLACE_OBJECTS="1", LC_ALL="C")
    try:
        done = subprocess.run(["git", *args], cwd=root, env=env, input=input, capture_output=True,
                              timeout=GIT_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise DiscoveryError(f"git {args[0]} could not run ({error}). {FULL_HISTORY_HINT}") from error
    if done.returncode != 0:
        detail = done.stderr.decode("utf-8", "replace").strip().splitlines()
        raise DiscoveryError(f"git {args[0]} failed ({detail[-1] if detail else 'no message'}). {FULL_HISTORY_HINT}")
    return done.stdout


def wanted(name):
    """Whether the scan reads this file: a Go test, a script or the Taskfile."""
    rel = Path(name)
    if name.endswith("_test.go") and rel.parts[0] in CODE_ROOTS + ("examples",):
        return True
    is_script = name.startswith("scripts/") and name.endswith(".sh")
    return (is_script or name == "Taskfile.yml") and name not in IGNORED_SCRIPTS \
        and not name.startswith(IGNORED_PREFIXES)


class TreeSource:
    """The regular files of one Git revision, read from the object database."""

    def __init__(self, root, revision):
        self.label = revision
        listing = git(root, ["ls-tree", "-r", "-z", "--full-tree", revision])
        self.root = root
        self.blobs = {}
        for entry in listing.decode("utf-8", "surrogateescape").split("\0"):
            if not entry:
                continue
            meta, _, name = entry.partition("\t")
            mode, kind, sha = meta.split(" ")
            if kind == "blob" and mode in ("100644", "100755"):  # not symlinks or submodules
                self.blobs[name] = sha

    def files(self):
        return sorted(self.blobs)

    def read(self, names):
        names = sorted(names)
        if not names:
            return {}
        request = "".join(f"{self.blobs[n]}\n" for n in names).encode()
        data = git(self.root, ["cat-file", "--batch"], input=request)
        texts, position = {}, 0
        for name in names:
            end = data.find(b"\n", position)
            header = data[position:end].split(b" ") if end >= 0 else []
            if len(header) != 3 or header[1] != b"blob":
                detail = b" ".join(header).decode("utf-8", "replace") or "truncated output"
                raise DiscoveryError(f"{self.label}: cannot read {name} ({detail}). {FULL_HISTORY_HINT}")
            size = int(header[2])
            texts[name] = data[end + 1:end + 1 + size].decode("utf-8", "replace")
            position = end + 1 + size + 1
        return texts


class WorktreeSource:
    """Tracked and non-ignored files on disk, for local inspection only."""

    def __init__(self, root):
        self.label = "working tree"
        self.root = root

    def files(self):
        return repository_files(self.root)

    def read(self, names):
        return {n: (self.root / n).read_text(errors="replace") for n in names}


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
    return test_reads_text(path.read_text(errors="replace"), rel, tops)


def clean_keep_dots(value):
    """clean() for ../-relative literals: keep the leading dots."""
    cut = re.search(r"[%*{$\s]", value)
    if cut:
        value = value[:cut.start()]
        if not cut.group().isspace():
            value = value[:value.rfind("/")] if "/" in value else ""
    return value or "."


# A test file "locates the repository root" when it uses one of these helpers.
# Only such files can reach tracked files through a computed path; the ../ forms
# are literals the scan already resolves.
ROOT_LOCATORS = re.compile(r"runtime\.Caller|\brepoRoot\b|\bRepoRoot\b|\bmoduleRoot\b|\bfindRoot\b|\bprojectRoot\b|\brootDir\b")
ROOT_DERIVED = re.compile(r"\b(?:root|Root|repoRoot|RepoRoot|moduleRoot|projectRoot|rootDir|repo|repository)\b|runtime\.Caller")
CALL = re.compile(r"\b(filepath\.Join|path\.Join|filepath\.Walk|filepath\.WalkDir|filepath\.Glob|os\.ReadDir|os\.DirFS"
                  r"|fs\.WalkDir|fs\.Glob|fs\.ReadDir)\(")
DIRECTORY_CALLS = {"filepath.Walk", "filepath.WalkDir", "filepath.Glob", "os.ReadDir", "os.DirFS",
                   "fs.WalkDir", "fs.Glob", "fs.ReadDir"}


def call_arguments(text, start):
    """Split the arguments of the call whose "(" precedes `start`, honoring
    nesting and string, raw-string and rune literals. Return None if the call
    does not close or its brackets do not match, which the caller treats as
    unsupported."""
    args, stack, begin, i = [], [")"], start, start
    pairs = {"(": ")", "[": "]", "{": "}"}
    while i < len(text):
        char = text[i]
        if char in "\"`'":
            quote = char
            i += 1
            while i < len(text) and text[i] != quote:
                i += 2 if quote != "`" and text[i] == "\\" else 1
            if i >= len(text):
                return None
        elif char in pairs:
            stack.append(pairs[char])
        elif char in ")]}":
            if char != stack.pop():
                return None
            if not stack:
                args.append(text[begin:i].strip())
                return [a for a in args if a]
        elif char == "," and len(stack) == 1:
            args.append(text[begin:i].strip())
            begin = i + 1
        i += 1
    return None


def unsupported_patterns(text):
    """Return the reads of repository paths this scan cannot resolve, as
    findings {line, pattern}: in a file that locates the repository root, a
    path joined from the root with no string literal in it, and a directory
    handed to Walk/WalkDir/Glob/ReadDir/DirFS that derives from the root with
    no literal in it. Both name a path only known at run time."""
    if not ROOT_LOCATORS.search(text):
        return []
    found = {}
    for match in CALL.finditer(text):
        line = text.count("\n", 0, match.start()) + 1
        name = match.group(1)
        args = call_arguments(text, match.end())
        if args is None:
            found[(line, "unparsable-call")] = (f"{name}(...) does not close; the scan cannot read it", [])
            continue
        if name.endswith("Join"):
            if any(ROOT_DERIVED.search(a) for a in args) and not any(STRING.search(a) for a in args):
                found[(line, "join-without-literal")] = (f"{name}({', '.join(args)})", args)
        elif args and ROOT_DERIVED.search(args[0]) and not STRING.search(args[0]):
            found[(line, "directory-from-root")] = (f"{name}({args[0]}, ...)", [args[0]])
    return [{"line": line, "pattern": pattern, "call": call, "args": args}
            for (line, pattern), (call, args) in sorted(found.items())]


TOP_LEVEL_CONST = re.compile(r'^(?:const|var)\s+([A-Za-z_]\w*)\s*(?:string\s*)?=\s*("(?:[^"\\\n]|\\.)*"|`[^`]*`)\s*$')
BLOCK_CONST = re.compile(r'^\t([A-Za-z_]\w*)\s*(?:string\s*)?=\s*("(?:[^"\\\n]|\\.)*"|`[^`]*`)\s*(?://.*)?$')


def string_constants(text):
    """Top-level string constants and variables of one Go file (gofmt layout).
    Assignments inside functions are never constants and are not read."""
    found, block = {}, False
    for line in text.split("\n"):
        if block:
            if line.startswith(")"):
                block = False
                continue
            match = BLOCK_CONST.match(line)
        elif re.match(r"^(?:const|var)\s*\($", line):
            block = True
            continue
        else:
            match = TOP_LEVEL_CONST.match(line)
        if match:
            found[match.group(1)] = match.group(2)[1:-1]
    return found


def import_directories(text, module):
    """Map each imported package's name to its repository directory, for
    imports below this module."""
    found = {}
    if not module:
        return found
    for match in re.finditer(r'(?m)^\s*(?:import\s+)?(?:([A-Za-z_]\w*)\s+)?"([^"]+)"', text):
        alias, path = match.group(1), match.group(2)
        if path.startswith(module + "/"):
            found[alias or path.rsplit("/", 1)[1]] = path[len(module) + 1:]
    return found


class ConstantResolver:
    """Resolves identifiers in a Go test to string constants of its own package
    or of an imported package of this module, reading only the packages asked."""

    def __init__(self, source, files):
        self.source, self.files = source, files
        self.cache = {}
        self.module = None
        if "go.mod" in files:
            match = re.search(r"(?m)^module\s+(\S+)", source.read(["go.mod"])["go.mod"])
            self.module = match.group(1) if match else None

    def constants(self, directory):
        if directory not in self.cache:
            names = [f for f in self.files if f.endswith(".go") and str(Path(f).parent) == directory]
            merged = {}
            for text in self.source.read(names).values():
                merged.update(string_constants(text))
            self.cache[directory] = merged
        return self.cache[directory]

    def value(self, argument, directory, imports):
        if re.fullmatch(r"[A-Za-z_]\w*", argument):
            return self.constants(directory).get(argument)
        match = re.fullmatch(r"([A-Za-z_]\w*)\.([A-Za-z_]\w*)", argument)
        if match and match.group(1) in imports:
            return self.constants(imports[match.group(1)]).get(match.group(2))
        return None

    def leading_path(self, finding, directory, imports):
        """The path a Join call names through its leading constants, or None."""
        args = finding["args"]
        if finding["pattern"] == "directory-from-root":
            nested = CALL.match(args[0]) if args else None
            if not (nested and nested.group(1).endswith("Join")):
                return None  # a bare root-derived directory: nothing to resolve
            args = call_arguments(args[0], nested.end()) or []
        run = []
        for argument in args:
            if not run and ROOT_DERIVED.search(argument):
                continue
            value = self.value(argument, directory, imports)
            if value is None:
                break
            run.append(value.strip("/"))
        return "/".join(piece for piece in run if piece) or None


IDENTIFIER = re.compile(r"\b[A-Za-z_]\w*\b")


def constant_reads(text, rel, constants):
    """The ../-relative paths that text reaches through the package's string
    constants: every identifier that names one, comments included, so the scan
    over-approximates rather than misses a reader."""
    found = set()
    for name in set(IDENTIFIER.findall(text)):
        value = constants.get(name)
        if value and value.startswith("../"):
            resolved = os.path.normpath(os.path.join(rel.parent, clean_keep_dots(value)))
            if not resolved.startswith("..") and resolved != "." and resolved not in CODE_ROOTS:
                found.add(resolved)
    return {p for p in found if not (p == str(rel.parent) or p.startswith(f"{rel.parent}/"))}


def test_reads_text(text, rel, tops):
    """test_reads for a file already in memory."""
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


def scan(root=ROOT, revision=None):
    """Return the input map: {go, tagged, scripts} tables of path -> readers,
    and wildcard, {package: [findings]} for packages with unresolvable reads.

    With a revision the files come from that Git revision (DiscoveryError on any
    failure); without one, from the working tree."""
    source = TreeSource(root, revision) if revision else WorktreeSource(root)
    files = source.files()
    tops = {name.split("/", 1)[0] for name in files if not name.startswith(".")}
    texts = source.read([name for name in files if wanted(name)])
    go, tagged, scripts, wildcard = {}, {}, {}, {}
    resolver = None

    def record(read, package, is_tagged):
        go.setdefault(read, set()).add(package)
        if is_tagged:
            tagged.setdefault(read, set()).add(package)

    for name, text in texts.items():
        rel = Path(name)
        if name.endswith("_test.go"):
            is_tagged = bool(TAGS.search(text))
            for read in test_reads_text(text, rel, tops):
                record(read, str(rel.parent), is_tagged)
            resolver = resolver or ConstantResolver(source, files)
            for read in constant_reads(text, rel, resolver.constants(str(rel.parent))):
                record(read, str(rel.parent), is_tagged)
            for finding in unsupported_patterns(text):
                resolver = resolver or ConstantResolver(source, files)
                directory = str(rel.parent)
                resolved = resolver.leading_path(finding, directory, import_directories(text, resolver.module))
                first = resolved.split("/", 1)[0] if resolved else ""
                if first in tops and first not in CODE_ROOTS:
                    record(resolved, directory, is_tagged)  # a constant path, now a literal read
                    continue
                wildcard.setdefault(directory, []).append(
                    {k: v for k, v in finding.items() if k != "args"} | {"file": name, "tagged": is_tagged})
        else:
            for token in SCRIPT_PATH.findall(text):
                read = clean(token)
                if read and "/" in read or read in tops:
                    scripts.setdefault(read, set()).add(name)
    tables = {name: {k: sorted(v) for k, v in sorted(table.items())}
              for name, table in (("go", go), ("tagged", tagged), ("scripts", scripts))}
    tables["wildcard"] = {pkg: sorted(found, key=lambda f: (f["file"], f["line"], f["pattern"]))
                          for pkg, found in sorted(wildcard.items())}
    return tables
