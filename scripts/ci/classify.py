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
  scoped-*          the selection the rules computed, whatever the mode
  enforce           true when selection is applied; otherwise (shadow) the
                    legacy decision is applied and everything still runs
  needs-go          true when the Go closure could not run here (no `go`); rerun
                    inside the pinned Devbox environment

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
        self.closure = set()  # code changed here: these packages and everything importing them
        self.direct = set()  # data read here: only these packages' own tests are affected


def readers(path, table):
    found = set()
    for read, packages in table.items():
        if under(path, read):
            found.update(packages)
    return found


def classify_paths(paths, rules, inputs):
    result = Result()
    code = rules["code"]
    for path in paths:
        matched = next((r for r in rules["rules"] if not r.get("also") and matches(path, r["match"])), None)
        needs = {}
        if matched:
            needs = dict(matched["needs"])
        elif any(under(path, root) for root in code["roots"]):
            needs = dict(code["needs"])
        else:
            result.full = f"No scope rule covers {path!r}."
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
        result.direct.update(readers(path, inputs["go"]))
        acceptance = needs.get("acceptance")
        if acceptance is True or (acceptance == "inputs" and (
                readers(path, inputs["tagged"]) or readers(path, inputs["scripts"]))):
            result.acceptance = True
    return result


def go_closure(closure, direct, root, example_roots):
    """Return (packages, example) for the reverse-dependency closure of the
    candidate package directories, packages being None for "run everything"."""
    fmt = '{{.Dir}}\t{{.ImportPath}}\t{{join .Imports " "}}\t{{join .TestImports " "}}\t{{join .XTestImports " "}}'
    dirs, importers = {}, {}
    for tags in TAG_SETS:
        command = ["go", "list", "-mod=readonly", *(["-tags", tags] if tags else []), "-f", fmt, "./..."]
        listing = subprocess.run(command, cwd=root, text=True, capture_output=True, timeout=600)
        if listing.returncode != 0:
            raise RuntimeError(f"go list failed: {listing.stderr.strip()[:200]}")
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


def changed_paths(base, head, root):
    listing = subprocess.run(["git", "diff", "--no-ext-diff", "--no-renames", "--name-only", "-z",
                              f"{base}...{head}", "--"], cwd=root, capture_output=True)
    if listing.returncode != 0:
        return None
    return [p.decode("utf-8", "surrogateescape") for p in listing.stdout.split(b"\0") if p]


def full_selection(reason):
    return {"required": True, "reason": reason, "steps": dict.fromkeys(STEPS, True), "packages": "./..."}


def decide(root, env):
    rules = json.loads((HERE / "scope-rules.json").read_text())
    inputs = json.loads((HERE / "scope-inputs.json").read_text())
    legacy = None
    needs_go = False

    def conservative(reason):
        full = full_selection(reason)
        return full, {"required": True, "reason": reason}, False

    if env.get("GITHUB_EVENT_NAME") != "pull_request":
        return conservative("Main pushes and manual runs require full acceptance.")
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

    result = classify_paths(paths, rules, inputs)
    if result.full:
        scoped = full_selection(result.full)
        scoped["required"] = True
        return scoped, legacy, False
    steps, packages = dict(result.steps), "./..."
    if result.closure or result.direct:
        if shutil.which("go") is None:
            # Only the Go tests need the closure; the other flags stand.
            steps["go"] = steps["example"] = needs_go = True
            return {"required": result.acceptance, "reason": "Go is not available to select packages; run all Go tests.",
                    "steps": steps, "packages": "./..."}, legacy, needs_go
        try:
            selected, example = go_closure(result.closure, result.direct, root, rules["code"]["example-when-selected"])
        except (RuntimeError, subprocess.TimeoutExpired, OSError) as error:
            return full_selection(f"Cannot compute the Go package closure ({error}); run everything."), legacy, False
        if selected is None:
            packages = "./..."
        else:
            packages = " ".join(f"./{d}" for d in selected)
        steps["go"] = True
        steps["example"] = example or packages == "./..."
    else:
        packages = ""
    reason = "Selected by path rules: " + (", ".join(k for k, v in steps.items() if v) or "no checks")
    return {"required": result.acceptance, "reason": reason, "steps": steps, "packages": packages}, legacy, needs_go


def emit(scoped, legacy, needs_go, enforce):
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
    }
    for key, value in lines.items():
        # $GITHUB_OUTPUT is line-based and file names may hold newlines: one line per output.
        print(f"{key}={' '.join(str(value).split())}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--root", default=".", help="repository checkout (default: current directory)")
    args = parser.parse_args()
    env = os.environ
    enforce = env.get("SCOPE_ENFORCE") == "true" and env.get("GITHUB_EVENT_NAME") == "pull_request"
    scoped, legacy, needs_go = decide(Path(args.root).resolve(), env)
    emit(scoped, legacy, needs_go, enforce)


if __name__ == "__main__":
    main()
