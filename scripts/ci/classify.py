#!/usr/bin/env python3
"""Classify a pull request's complete diff into the CI work it can affect.

Replaces the prose-only allowlist of acceptance-scope.sh. Standard library and
Git only for the path rules; the reverse-dependency closure of changed Go
packages needs the pinned `go`, and without it the answer is "run everything".

Writes key=value lines for $GITHUB_OUTPUT:

  required          live acceptance decision actually applied
  reason            why
  steps             JSON of the checks-job steps to run (deps, content, build,
                    lint, go, python, example, promtool, policies, image)
  go-packages       ./... or the space-separated packages `go test` should run
  image             whether image.yml has work (same as steps.image)
  reasons           per changed path: the rule that matched, the steps it feeds
                    and the readers selected (with the revision that named each)
  diagnostics       why the run was widened, and how to fix it
  acceptance-groups the live acceptance groups that will run (all, a rule's
                    narrower list when selection is enforced, or none)
  scoped-acceptance-groups the groups the rules selected, whatever the mode
  scoped-*          the selection the rules computed, whatever the mode
  enforce           true when selection is applied; otherwise (shadow) the
                    legacy decision is applied and everything still runs
  needs-go          true when the Go closure could not run here (no `go`); rerun
                    inside the pinned Devbox environment

`--print-map [--rev REV | --worktree]` prints the derived input map instead.

A rule may name `groups`: then a change it matches requires only those live groups,
and only when the rule itself demands acceptance. A change that needs acceptance for
any other reason (code, a reader found in the input map, an unresolved read), a path
that needs no rule groups, or a group name that does not exist selects every group.
A rule may also name `variables`: it then applies to a KEY=value file only when every
changed line sets a variable that one of the patterns matches. Any other line, or a
diff that cannot be read, leaves the rule unmatched, so the full run follows.

Fails closed: an unreadable or empty diff, missing revisions, any event but a
pull request, a path that no rule covers, and any error computing the Go closure
all select the full run. See docs/development.md.
"""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))  # `python3 -I` keeps the script directory off the import path
import scope_inputs  # noqa: E402
STEPS = ("deps", "content", "build", "lint", "go", "python", "example", "promtool", "policies", "image")
TAG_SETS = (None, "live", "registrycompat", "publicinterop", "s3compat")
SHA = re.compile(r"^[0-9a-f]{40}$")


def glob_regex(pattern):
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out) + r"\Z")


def matches(path, patterns):
    return any(glob_regex(p).match(path) for p in patterns)


def under(path, prefix):
    return path == prefix or path.startswith(prefix + "/")


class Result:
    """The aggregate needs of a set of changed paths."""

    def __init__(self):
        self.full = None  # reason, when everything must run
        self.steps = dict.fromkeys(STEPS, False)
        self.acceptance = False
        self.groups = set()  # live groups named by the rules that alone demanded acceptance
        self.all_groups = False  # acceptance was needed for a reason no rule narrows
        self.closure = set()  # code changed here: these packages and everything importing them
        self.direct = set()  # data read here: only these packages' own tests are affected
        self.wildcard = set()  # packages selected because their reads cannot be resolved
        self.reasons = []  # one entry per changed path, for the CI output


def readers(path, table):
    found = set()
    for read, packages in table.items():
        if under(path, read):
            found.update(packages)
    return found


def findings_of(entry):
    """The findings of a wildcard entry, from a merged map or a plain scan."""
    return entry["findings"] if isinstance(entry, dict) else entry


def reader_sources(path, table):
    """{package: revisions} for the readers of path; plain lists carry no revision."""
    found = {}
    for read, packages in table.items():
        if under(path, read):
            pairs = packages.items() if isinstance(packages, dict) else ((p, ()) for p in packages)
            for package, sources in pairs:
                found.setdefault(package, set()).update(sources)
    return found


def matching_pattern(path, patterns):
    return next((p for p in patterns if glob_regex(p).match(path)), None)


def rule_applies(rule, path, pins):
    """Whether a rule covers the path. A `variables` rule also needs the diff of the
    path to touch only variables its patterns match (`pins`: path -> names, or None)."""
    if rule.get("also") or not matches(path, rule["match"]):
        return False
    allowed = rule.get("variables")
    if allowed is None:
        return True
    names = (pins or {}).get(path)
    return bool(names) and all(any(re.fullmatch(p, n) for p in allowed) for n in names)


def classify_paths(paths, rules, inputs, pins=None):
    result = Result()
    code = rules["code"]
    for path in paths:
        matched = next((r for r in rules["rules"] if rule_applies(r, path, pins)), None)
        needs = {}
        if matched:
            needs = dict(matched["needs"])
        elif any(under(path, root) for root in code["roots"]):
            needs = dict(code["needs"])
        else:
            result.full = f"No scope rule covers {path!r}."
            result.reasons.append({"path": path, "rule": "unmatched", "steps": list(STEPS), "acceptance": True,
                                   "readers": {}})
            return result
        for rule in rules["rules"]:
            if rule.get("also") and matches(path, rule["match"]):
                for key, value in rule["needs"].items():
                    needs.setdefault(key, value)
        for step in STEPS:
            if needs.get(step) is True:
                result.steps[step] = True
        if needs.get("go") == "package":
            directory = os.path.dirname(path)
            fixtures = re.sub(r"(?:^|/)testdata(?:/.*)?$", "", directory)
            if fixtures != directory:
                result.direct.add(fixtures)  # a package's own test fixtures
            else:
                result.closure.add(directory)
        direct = reader_sources(path, inputs["go"])
        result.direct.update(direct)
        acceptance_needed = needs.get("acceptance") is True or (needs.get("acceptance") == "inputs" and (
            readers(path, inputs["tagged"]) or readers(path, inputs["scripts"])))
        # A change that no step or acceptance run needs is inert prose. Every other
        # change also selects the packages whose reads the scan cannot resolve.
        non_inert = (any(needs.get(step) is True for step in STEPS) or acceptance_needed
                     or needs.get("go") == "package")
        wildcard = inputs.get("wildcard", {}) if non_inert else {}
        result.direct.update(wildcard)
        result.wildcard.update(wildcard)
        wildcard_tagged = any(f["tagged"] for entry in wildcard.values() for f in findings_of(entry))
        if wildcard_tagged:
            acceptance_needed = True  # a live test may read the changed path
        if acceptance_needed:
            result.acceptance = True
            rule_groups = matched.get("groups") if matched else None
            if rule_groups and needs.get("acceptance") is True and not wildcard_tagged:
                result.groups.update(rule_groups)
            else:
                result.all_groups = True
        result.reasons.append({
            "path": path,
            "rule": (matching_pattern(path, matched["match"]) if matched
                     else f"code:{next(r for r in code['roots'] if under(path, r))}"),
            "steps": sorted(step for step in STEPS if needs.get(step) is True),
            "acceptance": bool(acceptance_needed),
            "readers": {package: sorted(sources) for package, sources in sorted(direct.items())},
        })
    return result


def go_closure(closure, direct, root, example_roots):
    """Return (packages, example) for the reverse-dependency closure of the
    candidate package directories, packages being None for "run everything"."""
    fmt = '{{.Dir}}\t{{.ImportPath}}\t{{join .Imports " "}}\t{{join .TestImports " "}}\t{{join .XTestImports " "}}'
    dirs, importers = {}, {}
    for tags in TAG_SETS:
        command = ["go", "list", "-mod=readonly", *(["-tags", tags] if tags else []), "-f", fmt, "./..."]
        # Offline on purpose: a module that is not in the cache is a closure error, not a download.
        env = dict(os.environ, GOFLAGS="-mod=readonly", GOPROXY="off", GOTOOLCHAIN="local")
        listing = subprocess.run(command, cwd=root, env=env, text=True, capture_output=True, timeout=600)
        if listing.returncode != 0:
            raise RuntimeError(f"go list failed: {' '.join(listing.stderr.split())[:200]}")
        for line in listing.stdout.splitlines():
            directory, name, *imports = line.split("\t")
            dirs[os.path.relpath(directory, root)] = name
            for group in imports:
                for imported in group.split():
                    importers.setdefault(imported, set()).add(name)
    by_name = {name: directory for directory, name in dirs.items()}
    def package_of(candidate):
        directory = candidate
        while directory and directory not in dirs:
            directory = os.path.dirname(directory)
        return dirs[directory] if directory else None

    pending, selected, seen = [], set(), set()
    for candidate in sorted(closure | direct):
        name = package_of(candidate)
        if name is None:
            raise RuntimeError(f"{candidate} is not inside a Go package (deleted or moved?)")
        if candidate in direct:
            selected.add(name)  # its own tests only
        if candidate in closure:
            pending.append(name)
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        selected.add(name)
        pending.extend(importers.get(name, ()))
    selected_dirs = sorted(by_name[n] for n in selected)
    example = any(d in selected_dirs for d in example_roots)
    if len(selected_dirs) >= len(dirs):
        return None, example
    return selected_dirs, example


def version_tuple(text):
    """(1, 27, 3) from "1.27.3" or "go1.27"; None if it is not a plain version."""
    match = re.fullmatch(r"(?:go)?(\d+(?:\.\d+)*)", text.strip())
    if not match:
        return None
    parts = [int(part) for part in match.group(1).split(".")]
    return tuple(parts + [0] * (3 - len(parts)))


def go_satisfies_module(root):
    """Whether the `go` on PATH can read this module's go.mod without fetching a
    toolchain. Hosted runners ship their own, older Go and the pinned Go comes
    from Devbox, so "a go exists" is not enough. Returns (usable, note)."""
    if shutil.which("go") is None:
        return False, "No go is on the PATH."
    try:
        gomod = (root / "go.mod").read_text()
    except OSError:
        return True, ""  # let go list report a missing or unreadable go.mod
    needed = [version_tuple(m) for m in re.findall(r"(?m)^(?:go|toolchain)\s+(?:go)?(\d[\d.]*)", gomod)]
    needed = max((v for v in needed if v), default=None)
    try:
        done = subprocess.run(["go", "env", "GOVERSION"], cwd=root, capture_output=True, text=True, timeout=60,
                              env=dict(os.environ, GOTOOLCHAIN="local", GOFLAGS=""))
    except (OSError, subprocess.TimeoutExpired) as error:
        return False, f"go could not run ({error})."
    have = version_tuple(done.stdout) if done.returncode == 0 else None
    if have is None:
        return False, f"The go on the PATH reports no usable version ({done.stdout.strip() or done.stderr.strip()!r})."
    if needed and have < needed:
        return False, (f"The go on the PATH is {done.stdout.strip()}, older than go.mod requires "
                       f"(go{'.'.join(map(str, needed))}); it would need to download a toolchain.")
    return True, ""


def changed_paths(base, head, root):
    listing = subprocess.run(["git", "diff", "--no-ext-diff", "--no-renames", "--name-only", "-z",
                              f"{base}...{head}", "--"], cwd=root, capture_output=True)
    if listing.returncode != 0:
        return None
    return [p.decode("utf-8", "surrogateescape") for p in listing.stdout.split(b"\0") if p]


def full_selection(reason, diagnostics=(), reasons=()):
    return {"required": True, "reason": reason, "steps": dict.fromkeys(STEPS, True), "packages": "./...",
            "reasons": list(reasons), "diagnostics": list(diagnostics), "groups": None}


def pin_changes(root, base, head, paths, rules):
    """{path: changed variable names, or None} for the paths of `variables` rules.
    None (unreadable diff, a comment, a blank or any line that is not NAME=value)
    never matches a rule, so the path stays unmatched and the full run follows."""
    wanted = [p for p in paths if any(r.get("variables") is not None and matches(p, r["match"])
                                      for r in rules["rules"])]
    found = {}
    for path in wanted:
        diff = subprocess.run(["git", "diff", "--no-ext-diff", "--no-renames", "-U0", f"{base}...{head}", "--", path],
                              cwd=root, capture_output=True)
        if diff.returncode != 0:
            found[path] = None
            continue
        names = set()
        for raw in diff.stdout.decode("utf-8", "surrogateescape").splitlines():
            if raw.startswith(("+++", "---")) or raw[:1] not in ("+", "-"):
                continue
            name = re.fullmatch(r"[+-]([A-Z][A-Z0-9_]*)=.*", raw)
            if not name:
                names = None
                break
            names.add(name.group(1))
        found[path] = names
    return found


def scoped_groups(result):
    """The live groups the rules selected: a list, or None for every group."""
    return sorted(result.groups) if result.acceptance and not result.all_groups and result.groups else None


REVISION_PRIORITY = {"tested": 0, "head": 1, "base": 2}


def build_inputs(root, base, head):
    """The input map for this PR: the union of the maps of the merge base, the PR
    head and the tested checkout (HEAD; the merge result in Actions), each
    derived from its own Git revision. A deleted or moved input is visible in
    the base map, a reader added on main after the PR branched in the tested
    one. Raises scope_inputs.DiscoveryError on any failure."""
    git = scope_inputs.git
    revisions = {"base": git(root, ["merge-base", base, head]).decode().strip(), "head": head, "tested": "HEAD"}
    trees = {}
    for label, revision in revisions.items():
        tree = git(root, ["rev-parse", "--verify", "-q", f"{revision}^{{tree}}"]).decode().strip()
        trees.setdefault(tree, []).append((label, revision))
    merged = {"go": {}, "tagged": {}, "scripts": {}, "wildcard": {}}
    for labelled in sorted(trees.values(), key=lambda group: min(REVISION_PRIORITY[label] for label, _ in group)):
        labels = sorted(label for label, _ in labelled)  # identical trees are scanned once
        scanned = scope_inputs.scan(root, labelled[0][1])
        for table in ("go", "tagged", "scripts"):
            for path, packages in scanned[table].items():
                entry = merged[table].setdefault(path, {})
                for package in packages:
                    entry.setdefault(package, set()).update(labels)
        for package, findings in scanned["wildcard"].items():
            entry = merged["wildcard"].setdefault(package, {"findings": findings, "sources": set()})
            entry["sources"].update(labels)
    for table in ("go", "tagged", "scripts"):
        merged[table] = {path: {p: sorted(s) for p, s in sorted(packages.items())}
                         for path, packages in sorted(merged[table].items())}
    merged["wildcard"] = {p: {"findings": e["findings"], "sources": sorted(e["sources"])}
                          for p, e in sorted(merged["wildcard"].items())}
    return merged


def wildcard_diagnostics(result, wildcard):
    notes = []
    for package in sorted(result.wildcard):
        findings = findings_of(wildcard[package])
        first = findings[0]
        more = f" (+{len(findings) - 1} more)" if len(findings) > 1 else ""
        notes.append(f"{package} runs for every non-prose change: {first['file']}:{first['line']} reads a repository "
                     f"path the scan cannot resolve ({first['pattern']}: {first['call']}){more}. "
                     "Make the path a literal or a package-level constant so the scan can follow it.")
    return notes


def decide(root, env):
    rules = json.loads((HERE / "scope-rules.json").read_text())
    legacy = None
    needs_go = False

    def conservative(reason, diagnose=True):
        # Not knowing the diff is a failure to learn the truth: widen, and say how to fix it.
        notes = [f"{reason} {scope_inputs.FULL_HISTORY_HINT}"] if diagnose else []
        return full_selection(reason, notes), {"required": True, "reason": reason}, False

    if env.get("GITHUB_EVENT_NAME") != "pull_request":
        return conservative("Main pushes and manual runs require full acceptance.", diagnose=False)
    base, head = env.get("PR_BASE_SHA", ""), env.get("PR_HEAD_SHA", "")
    if not (SHA.match(base) and SHA.match(head)):
        return conservative("Missing or invalid PR revisions; run everything conservatively.")
    paths = changed_paths(base, head, root)
    if paths is None:
        return conservative("Cannot establish the complete PR diff; run everything conservatively.")
    if not paths:
        return conservative("Empty diff; run everything conservatively.")

    for path in paths:
        if not matches(path, rules["legacy-inert"]):
            print(f"Acceptance input changed: {path!r}", file=sys.stderr)
            legacy = {"required": True, "reason": "Runtime, integration documentation, tooling, or unknown paths changed."}
            break
    else:
        legacy = {"required": False, "reason": "Only explicitly allowlisted prose and OpenSpec files changed."}

    # Never read a failed discovery as "no readers": any failure runs everything.
    try:
        inputs = build_inputs(root, base, head)
    except scope_inputs.DiscoveryError as error:
        note = f"Input discovery failed: {error}"
        return full_selection(note, [note]), legacy, False

    result = classify_paths(paths, rules, inputs, pin_changes(root, base, head, paths, rules))
    diagnostics = wildcard_diagnostics(result, inputs["wildcard"])
    if result.full:
        scoped = full_selection(result.full, diagnostics, result.reasons)
        return scoped, legacy, False
    steps, packages = dict(result.steps), "./..."
    if result.closure or result.direct:
        usable, go_note = go_satisfies_module(root)
        if not usable:
            # Only the Go tests need the closure; the other flags stand. The workflow reruns this
            # classifier in the pinned Devbox environment when needs-go is true.
            steps["go"] = steps["example"] = needs_go = True
            note = f"{go_note} Run all Go tests here; run the classifier in the pinned Devbox environment to select packages."
            return {"required": result.acceptance, "reason": "No usable Go to select packages; run all Go tests.",
                    "steps": steps, "packages": "./...", "reasons": result.reasons,
                    "diagnostics": [*diagnostics, note], "groups": scoped_groups(result)}, legacy, needs_go
        try:
            selected, example = go_closure(result.closure, result.direct, root, rules["code"]["example-when-selected"])
        except (RuntimeError, subprocess.TimeoutExpired, OSError) as error:
            note = f"Cannot compute the Go package closure ({error}); run everything."
            return full_selection(note, [*diagnostics, note], result.reasons), legacy, False
        if selected is None:
            packages = "./..."
        else:
            packages = " ".join(f"./{d}" for d in selected)
        steps["go"] = True
        steps["example"] = example or packages == "./..."
    else:
        packages = ""
    reason = "Selected by path rules: " + (", ".join(k for k, v in steps.items() if v) or "no checks")
    return {"required": result.acceptance, "reason": reason, "steps": steps, "packages": packages,
            "reasons": result.reasons, "diagnostics": diagnostics, "groups": scoped_groups(result)}, legacy, needs_go


MAX_REASONS, MAX_DIAGNOSTICS, MAX_DIAGNOSTIC_LENGTH = 50, 20, 600


def acceptance_groups(root):
    """The live acceptance groups, from the checkout; a note if they cannot be read."""
    try:
        return sorted(json.loads((root / "scripts" / "acceptance-groups.json").read_text())), None
    except (OSError, ValueError) as error:
        return [], f"Cannot read the acceptance groups ({error}); the matrix reads the same file."


def capped_reasons(reasons):
    shown = list(reasons[:MAX_REASONS])
    if len(reasons) > MAX_REASONS:
        shown.append({"omitted": len(reasons) - MAX_REASONS})
    return shown


def capped_diagnostics(diagnostics):
    shown = [" ".join(str(note).split())[:MAX_DIAGNOSTIC_LENGTH] for note in diagnostics[:MAX_DIAGNOSTICS]]
    if len(diagnostics) > MAX_DIAGNOSTICS:
        shown.append(f"{len(diagnostics) - MAX_DIAGNOSTICS} more diagnostics omitted")
    return shown


def narrowed_groups(scoped, groups):
    """(groups the selection names, note). A name that is not a known group, or no
    name at all, selects every group."""
    named = scoped.get("groups")
    if not named:
        return list(groups), None
    unknown = sorted(set(named) - set(groups))
    if unknown:
        return list(groups), f"Unknown acceptance group {', '.join(unknown)} in the scope rules; every group runs."
    return list(named), None


def emit(scoped, legacy, needs_go, enforce, groups=(), groups_note=None):
    chosen, narrow_note = narrowed_groups(scoped, groups)
    groups_note = groups_note or narrow_note
    # In shadow mode everything still runs and acceptance follows the legacy rule.
    effective_steps = scoped["steps"] if enforce else dict.fromkeys(STEPS, True)
    effective_packages = scoped["packages"] if enforce else "./..."
    required = scoped["required"] if enforce else legacy["required"]
    reason = scoped["reason"] if enforce else legacy["reason"]
    lines = {
        "required": str(required).lower(),
        "reason": reason,
        "steps": json.dumps(effective_steps, separators=(",", ":")),
        "go-packages": effective_packages,
        "image": str(effective_steps["image"]).lower(),
        "enforce": str(enforce).lower(),
        "needs-go": str(needs_go).lower(),
        "scoped-required": str(scoped["required"]).lower(),
        "scoped-reason": scoped["reason"],
        "scoped-steps": json.dumps(scoped["steps"], separators=(",", ":")),
        "scoped-go-packages": scoped["packages"],
        "legacy-required": str(legacy["required"]).lower(),
        # What the selection decided and why; in shadow mode everything still runs.
        "reasons": json.dumps(capped_reasons(scoped.get("reasons", [])), separators=(",", ":")),
        "diagnostics": json.dumps(capped_diagnostics([*scoped.get("diagnostics", []),
                                                       *([groups_note] if groups_note else [])]), separators=(",", ":")),
        # Shadow mode runs every group; only an enforced selection narrows the matrix.
        "acceptance-groups": json.dumps((chosen if enforce else list(groups)) if required else [],
                                        separators=(",", ":")),
        "scoped-acceptance-groups": json.dumps(chosen if scoped["required"] else [], separators=(",", ":")),
    }
    for key, value in lines.items():
        # $GITHUB_OUTPUT is line-based and file names may hold newlines: one line per output.
        print(f"{key}={' '.join(str(value).split())}")


def print_map(root, revision, worktree):
    """Print the input map derived from one revision (default HEAD) or from the
    working tree, as sorted JSON. The source is named by commit id, so the output
    is identical for HEAD and for the commit HEAD names."""
    try:
        if worktree:
            label, tables = "working tree", scope_inputs.scan(root)
        else:
            commit = scope_inputs.git(root, ["rev-parse", "--verify", "-q", f"{revision or 'HEAD'}^{{commit}}"])
            label = commit.decode().strip()
            tables = scope_inputs.scan(root, label)
    except scope_inputs.DiscoveryError as error:
        print(f"Input discovery failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps({"source": label, **tables}, indent=1, sort_keys=True))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--root", default=".", help="repository checkout (default: current directory)")
    parser.add_argument("--print-map", action="store_true",
                        help="print the derived input map (readers of each path) and exit")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--rev", help="with --print-map: the revision to read (default HEAD)")
    source.add_argument("--worktree", action="store_true",
                        help="with --print-map: read the working tree, for local inspection only")
    args = parser.parse_args()
    if args.print_map:
        sys.exit(print_map(Path(args.root).resolve(), args.rev, args.worktree))
    if args.rev or args.worktree:
        parser.error("--rev and --worktree need --print-map")
    env = os.environ
    enforce = env.get("SCOPE_ENFORCE") == "true" and env.get("GITHUB_EVENT_NAME") == "pull_request"
    root = Path(args.root).resolve()
    scoped, legacy, needs_go = decide(root, env)
    groups, groups_note = acceptance_groups(root)
    emit(scoped, legacy, needs_go, enforce, groups, groups_note)


if __name__ == "__main__":
    main()
