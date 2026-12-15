#!/usr/bin/env python3
"""Run every scripts/tests case from one entry point.

Cases are the tracked files under scripts/tests that end in .test.sh,
.test.py or .bats. Each runs in its own process from the repository root and
reports a terminal result; the runner exits non-zero when any case fails.

    run-script-tests.py              run every case
    run-script-tests.py --unwired    run only the cases no other gate runs
    run-script-tests.py --list       print the selected cases and exit
    run-script-tests.py NAME ...     run only the named cases (basename)

A case is wired when a workflow, the Makefile, package.json, xtask, ci-gates
or a non-test script names it, or when a wired case names it. CI runs this
script with --unwired, so a new test is exercised even before a dedicated
gate lists it, and no case goes unrun.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS = "scripts/tests"
SUFFIXES = (".test.sh", ".test.py", ".bats")
BATS_VERSION = "1.11.1"
# Referrers outside scripts/tests that make a case wired.
WIRED_PATHSPECS = (
    ".github",
    "Makefile",
    "package.json",
    "xtask",
    "ci-gates",
    ":(glob)scripts/**",
    f":(exclude){TESTS}/**",
    ":(exclude)scripts/run-script-tests.py",
)


def git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout


def cases() -> list[str]:
    return sorted(
        path
        for path in git("ls-files", "--", TESTS).splitlines()
        if path.endswith(SUFFIXES)
    )


def referrers(name: str, pathspecs: tuple[str, ...]) -> set[str]:
    result = subprocess.run(
        ["git", "grep", "-l", "-F", name, "--", *pathspecs],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if result.returncode not in (0, 1):
        raise SystemExit(f"git grep failed: {result.stderr.strip()}")
    return set(result.stdout.splitlines())


def wired(all_cases: list[str]) -> set[str]:
    done = {case for case in all_cases if referrers(Path(case).name, WIRED_PATHSPECS)}
    # A case run by a wired case is wired too.
    changed = True
    while changed:
        changed = False
        for case in all_cases:
            if case in done:
                continue
            users = referrers(Path(case).name, (TESTS,)) - {case}
            if users & done:
                done.add(case)
                changed = True
    return done


def command(case: str) -> list[str]:
    if case.endswith(".test.py"):
        return [sys.executable, case]
    if case.endswith(".bats"):
        if shutil.which("bats") is not None:
            return ["bats", case]
        # Hosted runners ship Node but not bats-core; use the pinned package.
        return ["npx", "--yes", f"bats@{BATS_VERSION}", case]
    return ["bash", case]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--unwired", action="store_true")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("names", nargs="*")
    args = parser.parse_args()

    selected = cases()
    if args.unwired:
        covered = wired(selected)
        selected = [case for case in selected if case not in covered]
    if args.names:
        wanted = set(args.names)
        selected = [case for case in selected if Path(case).name in wanted]
        missing = wanted - {Path(case).name for case in selected}
        if missing:
            raise SystemExit(f"unknown case(s): {', '.join(sorted(missing))}")
    if args.list:
        print("\n".join(selected))
        return 0

    failures = []
    for case in selected:
        started = time.monotonic()
        print(f"::group::{case}", flush=True)
        status = subprocess.run(command(case), cwd=ROOT).returncode
        print("::endgroup::", flush=True)
        print(f"case exit={status} ({time.monotonic() - started:.1f}s): {case}", flush=True)
        if status != 0:
            failures.append(case)
    print(f"{len(selected)} cases, {len(failures)} failures")
    for case in failures:
        print(f"FAILED {case}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
