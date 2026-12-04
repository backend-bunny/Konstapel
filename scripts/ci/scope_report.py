#!/usr/bin/env python3
"""Report what the PR classifier selected, and whether a full run would have
failed somewhere the selection skips ("selection miss").

Reads the environment, writes Markdown to $GITHUB_STEP_SUMMARY (or stdout) and
prints ::warning:: annotations for misses. Always exits 0: the report must not
turn a passing required check red, and the workflow forbids continue-on-error.

  SCOPE_MODE            enforced | shadow
  SCOPE_REASON          the classifier's reason
  SCOPE_SCOPED_STEPS    JSON of the selection the rules computed
  SCOPE_SCOPED_PACKAGES the Go packages that selection runs (./... or a list)
  SCOPE_REASONS         JSON list: why each changed path selected what it did
  SCOPE_DIAGNOSTICS     JSON list: why the run was widened, and how to fix it
  SCOPE_ACCEPTANCE_GROUPS JSON list of the live acceptance groups that run
  SCOPE_STEP_LOG        "<step> pass|fail|skipped" lines from run-checks.sh
  SCOPE_TEST_LOG        Go test output of the full run
"""

import json
import os
from pathlib import Path
import re
import sys

STEPS = ("deps", "content", "build", "lint", "go", "example", "python", "promtool", "policies", "image")


def read(name):
    path = os.environ.get(name, "")
    return Path(path).read_text(errors="replace") if path and Path(path).is_file() else ""


def module_prefix():
    gomod = Path("go.mod")
    match = re.search(r"(?m)^module\s+(\S+)", gomod.read_text()) if gomod.is_file() else None
    return match.group(1) if match else ""


def failed_packages(log, prefix):
    packages = []
    for match in re.finditer(r"(?m)^FAIL\s+(\S+)", log):
        name = match.group(1)
        if prefix and name.startswith(prefix + "/"):
            name = "./" + name[len(prefix) + 1:]
        packages.append(name)
    return packages


def misses(scoped, packages, step_log, test_log, prefix):
    found = []
    for line in step_log.splitlines():
        name, _, status = line.partition(" ")
        if status == "fail" and name in scoped and not scoped[name]:
            found.append(f"step `{name}` failed but selection would have skipped it")
    selection = packages.split()
    for package in failed_packages(test_log, prefix):
        if not scoped.get("go") or (selection != ["./..."] and package not in selection):
            found.append(f"Go package `{package}` failed but selection would not have run it")
    return found


def cell(text):
    """One Markdown table cell from text that may hold file names."""
    return " ".join(str(text).split()).replace("|", "\\|").replace("`", "'")


def load_list(name):
    try:
        value = json.loads(os.environ.get(name, "[]"))
    except json.JSONDecodeError:
        return []
    return value if isinstance(value, list) else []


def render_reasons(reasons):
    if not reasons:
        return []
    lines = ["", "### Selection reasons", "", "| Path | Rule | Runs | Readers |", "| --- | --- | --- | --- |"]
    for reason in reasons:
        if "omitted" in reason:
            lines.append(f"| ... | | | {reason['omitted']} more changed paths omitted |")
            continue
        readers = ", ".join(f"`{cell(package)}` ({'+'.join(sources) or 'scan'})"
                            for package, sources in reason.get("readers", {}).items()) or "none"
        runs = ", ".join(reason.get("steps", [])) + (" + acceptance" if reason.get("acceptance") else "")
        lines.append(f"| `{cell(reason.get('path', ''))}` | `{cell(reason.get('rule', ''))}` | {runs or 'nothing'} | {readers} |")
    return lines


def render(scoped, packages, mode, reason, found, reasons=(), diagnostics=(), groups=None):
    lines = ["## PR scope", f"Mode: **{mode}**. {reason}", "", "| Step | Selected |", "| --- | --- |"]
    lines += [f"| {step} | {'run' if scoped.get(step) else 'skip'} |" for step in STEPS if step in scoped]
    shown = packages if packages else "none"
    lines += ["", f"Go packages: `{shown}`"]
    if groups is not None:
        lines += [f"Live acceptance groups: {', '.join(f'`{g}`' for g in groups) if groups else 'none'}"]
    lines += render_reasons(list(reasons))
    if diagnostics:
        lines += ["", "### Diagnostics", *[f"- {cell(note)}" for note in diagnostics]]
    if found:
        lines += ["", "### Selection misses", *[f"- {miss}" for miss in found]]
    elif mode == "shadow":
        lines += ["", "No selection miss: the full run passed everywhere the selection would have run."]
    return "\n".join(lines) + "\n"


def main():
    try:
        scoped = json.loads(os.environ.get("SCOPE_SCOPED_STEPS", "{}"))
    except json.JSONDecodeError:
        scoped = {}
    packages = os.environ.get("SCOPE_SCOPED_PACKAGES", "")
    found = misses(scoped, packages, read("SCOPE_STEP_LOG"), read("SCOPE_TEST_LOG"), module_prefix())
    groups = load_list("SCOPE_ACCEPTANCE_GROUPS") if "SCOPE_ACCEPTANCE_GROUPS" in os.environ else None
    report = render(scoped, packages, os.environ.get("SCOPE_MODE", "shadow"),
                    os.environ.get("SCOPE_REASON", ""), found, load_list("SCOPE_REASONS"),
                    load_list("SCOPE_DIAGNOSTICS"), groups)
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if target:
        with open(target, "a") as out:
            out.write(report)
    else:
        sys.stdout.write(report)
    for miss in found:
        print(f"::warning title=Scope selection miss::{miss}")


if __name__ == "__main__":
    main()
