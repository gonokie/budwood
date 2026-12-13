#!/usr/bin/env python3
"""Quality gates on the code a pull request adds, as SonarCloud's default
gate has them: at least 80% of the new coverable lines covered by tests,
and at most 3% of the new lines duplicated. Both are skipped when there are
fewer than 20 new lines, as SonarCloud does.

New lines are the lines added since the merge base with BASE, in core
code: test code (`tests/` and `benches/` directories, `test_*` files, and
Rust's inline `#[cfg(test)]` modules, which come last in a file) is not
counted.

    new_code.py coverage --lcov lcov.info --base origin/main [--path crates/lx/src]
    new_code.py duplication --jscpd jscpd-report.json --base origin/main

Uses only the standard library.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

MIN_COVERAGE = 80.0
MAX_DUPLICATION = 3.0
MIN_NEW_LINES = 20
# Uncovered or duplicated lines reported as annotations, at most.
MAX_ANNOTATIONS = 50

HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
TEST_MODULE = re.compile(r"^#\[cfg\(test\)\]")
CORE_SUFFIXES = (".rs", ".c", ".h", ".py", ".sh")
COMMENT_PREFIXES = ("//", "#", "/*", "*")


def added_lines(diff: str) -> dict[str, set[int]]:
    """The lines each file gains in a `git diff --unified=0`."""
    added: dict[str, set[int]] = {}
    path = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            target = line[4:]
            path = None if target == "/dev/null" else target.removeprefix("b/")
        elif path is not None and (hunk := HUNK.match(line)):
            start, count = int(hunk[1]), int(hunk[2] or 1)
            added.setdefault(path, set()).update(range(start, start + count))
    return {path: lines for path, lines in added.items() if lines}


def is_core_file(path: str) -> bool:
    parts = Path(path).parts
    return (
        path.endswith(CORE_SUFFIXES)
        and "tests" not in parts
        and "benches" not in parts
        and not parts[-1].startswith("test_")
    )


def first_test_line(text: str) -> int | None:
    """The line where a Rust file's inline test module starts, if any."""
    for number, line in enumerate(text.splitlines(), 1):
        if TEST_MODULE.match(line):
            return number
    return None


def is_code(line: str) -> bool:
    """Whether a line counts as code: not blank, not only a comment."""
    stripped = line.strip()
    return bool(stripped) and not stripped.startswith(COMMENT_PREFIXES)


@dataclass
class NewCode:
    """The core lines a change adds, per file."""

    lines: dict[str, set[int]] = field(default_factory=dict)

    @classmethod
    def from_diff(
        cls, diff: str, read: Callable[[str], str], prefixes: Iterable[str] = ()
    ) -> NewCode:
        """Core code lines added by `diff`; `read(path)` gives a file's text
        after the change. With `prefixes`, only files under them count."""
        prefixes = tuple(prefixes)
        lines = {}
        for path, added in added_lines(diff).items():
            if not is_core_file(path) or (prefixes and not path.startswith(prefixes)):
                continue
            text = read(path).splitlines()
            tests = first_test_line("\n".join(text)) if path.endswith(".rs") else None
            kept = {
                n
                for n in added
                if n <= len(text) and is_code(text[n - 1]) and (tests is None or n < tests)
            }
            if kept:
                lines[path] = kept
        return cls(lines)

    def count(self) -> int:
        return sum(len(lines) for lines in self.lines.values())


def lcov_lines(text: str, root: Path) -> dict[str, dict[int, bool]]:
    """Per file (relative to `root`), each instrumented line and whether a
    test ran it."""
    files: dict[str, dict[int, bool]] = {}
    current = None
    for line in text.splitlines():
        if line.startswith("SF:"):
            path = Path(line[3:])
            if path.is_absolute():
                path = Path(os.path.relpath(path, root))
            current = files.setdefault(path.as_posix(), {})
        elif line.startswith("DA:") and current is not None:
            number, hits = line[3:].split(",")[:2]
            current[int(number)] = current.get(int(number), False) or int(hits) > 0
        elif line == "end_of_record":
            current = None
    return files


@dataclass
class Result:
    """A gate's verdict and the lines behind it."""

    passed: bool
    summary: str
    lines: list[tuple[str, int]]
    annotation: str


def coverage_gate(new: NewCode, covered: dict[str, dict[int, bool]]) -> Result:
    coverable = [
        (path, n)
        for path, lines in sorted(new.lines.items())
        for n in sorted(lines)
        if n in covered.get(path, {})
    ]
    uncovered = [(path, n) for path, n in coverable if not covered[path][n]]
    if not coverable:
        return Result(True, "No new coverable lines.", [], "")
    percent = 100.0 * (len(coverable) - len(uncovered)) / len(coverable)
    summary = (
        f"Coverage on new code: {percent:.1f}% of {len(coverable)} coverable lines "
        f"(required: {MIN_COVERAGE:.0f}%)."
    )
    if len(coverable) < MIN_NEW_LINES:
        return Result(True, f"{summary} Fewer than {MIN_NEW_LINES} lines: not gated.", [], "")
    return Result(percent >= MIN_COVERAGE, summary, uncovered, "Not covered by a test")


def jscpd_ranges(report: dict) -> dict[str, list[tuple[int, int]]]:
    """Per file, the line ranges jscpd found duplicated."""
    ranges: dict[str, list[tuple[int, int]]] = {}
    for clone in report.get("duplicates", []):
        for side in ("firstFile", "secondFile"):
            fragment = clone[side]
            path = Path(fragment["name"]).as_posix().removeprefix("./")
            ranges.setdefault(path, []).append((fragment["start"], fragment["end"]))
    return ranges


def duplication_gate(new: NewCode, ranges: dict[str, list[tuple[int, int]]]) -> Result:
    total = new.count()
    duplicated = [
        (path, n)
        for path, lines in sorted(new.lines.items())
        for n in sorted(lines)
        if any(start <= n <= end for start, end in ranges.get(path, []))
    ]
    if total == 0:
        return Result(True, "No new lines.", [], "")
    percent = 100.0 * len(duplicated) / total
    summary = (
        f"Duplication on new code: {percent:.1f}% of {total} lines "
        f"(allowed: {MAX_DUPLICATION:.0f}%)."
    )
    if total < MIN_NEW_LINES:
        return Result(True, f"{summary} Fewer than {MIN_NEW_LINES} lines: not gated.", [], "")
    return Result(percent <= MAX_DUPLICATION, summary, duplicated, "Duplicated elsewhere")


def report(result: Result, out=sys.stdout) -> None:
    """Prints the verdict, with GitHub annotations for the lines behind a
    failure, and adds it to the job summary when run in GitHub Actions."""
    print(result.summary, file=out)
    if not result.passed:
        for path, n in result.lines[:MAX_ANNOTATIONS]:
            print(f"::error file={path},line={n}::{result.annotation}", file=out)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(f"{'✅' if result.passed else '❌'} {result.summary}\n")


def git(*args: str) -> str:
    return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    gates = parser.add_subparsers(dest="gate", required=True)
    coverage = gates.add_parser("coverage", help="coverage of the new lines")
    coverage.add_argument("--lcov", required=True, type=Path)
    duplication = gates.add_parser("duplication", help="duplication in the new lines")
    duplication.add_argument("--jscpd", required=True, type=Path)
    for gate in (coverage, duplication):
        gate.add_argument("--base", required=True, help="the branch the change merges into")
        gate.add_argument(
            "--path", action="append", default=[], help="count only files under this path"
        )
    args = parser.parse_args(argv)

    root = Path(git("rev-parse", "--show-toplevel").strip())
    diff = git("diff", "--unified=0", "--no-color", "--no-ext-diff", f"{args.base}...HEAD")
    new = NewCode.from_diff(diff, lambda p: (root / p).read_text(encoding="utf-8"), args.path)
    if args.gate == "coverage":
        result = coverage_gate(new, lcov_lines(args.lcov.read_text(encoding="utf-8"), root))
    else:
        result = duplication_gate(new, jscpd_ranges(json.loads(args.jscpd.read_text())))
    report(result)
    return 0 if result.passed else 1


if __name__ == "__main__":
    sys.exit(main())
