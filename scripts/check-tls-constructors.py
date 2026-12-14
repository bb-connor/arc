#!/usr/bin/env python3
"""Fail when production Rust code builds a TLS configuration outside chio-tls.

`chio-tls` is the only builder of rustls configurations (master plan 5.4).
Outside it, a tracked `.rs` file may not build a rustls `ClientConfig` or
`ServerConfig`, take a stock crypto provider, install a process default
provider, or open rustls's `dangerous()` builder. The method names are
matched whatever the type is imported as, so an alias does not hide a call.

Test code is exempt, because a refusal test has to hand-build the stock or
classical peer it refuses: a path with a `tests` or `benches` directory, a
file named `tests.rs` or ending in `_tests.rs`, and the body of a
module opened under `#[cfg(test)]` or `#[cfg(all(.., test, ..))]`. Comment lines are ignored.
There is no allowlist.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

SCAN_ROOTS = ("crates", "xtask", "tests", "bench", "examples", "sdks", "fuzz")

PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "rustls-config",
        re.compile(
            r"::builder_with_(?:provider|protocol_versions)\s*\("
            r"|\b(?:Client|Server)Config::builder\s*\(\s*\)"
        ),
    ),
    ("rustls-provider", re.compile(r"\bdefault_provider\s*\(\s*\)|\binstall_default\s*\(")),
    ("tls-opt-out", re.compile(r"\.dangerous\s*\(\s*\)")),
)

# `#[cfg(test)]`, or `#[cfg(all(..))]` with `test` among its terms.
TEST_CFG = re.compile(r"^#\[cfg\((?:test\)|all\((?:[^()]*,\s*)?test\s*[,)])")
TEST_MODULE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+")


def exempt_path(path: str) -> bool:
    parts = path.split("/")
    if "chio-tls" in parts:
        return True
    if "tests" in parts[:-1] or "benches" in parts[:-1]:
        return True
    name = parts[-1]
    return name == "tests.rs" or name.endswith("_tests.rs")


def findings_in(text: str) -> list[tuple[str, int, str]]:
    found: list[tuple[str, int, str]] = []
    pending_cfg_test = False
    test_depth = 0
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if test_depth:
            test_depth += line.count("{") - line.count("}")
            continue
        if TEST_CFG.match(stripped):
            pending_cfg_test = True
            continue
        if pending_cfg_test:
            if TEST_MODULE.match(line) and "{" in line:
                test_depth = line.count("{") - line.count("}")
                pending_cfg_test = False
                continue
            if not stripped.startswith("#["):
                pending_cfg_test = False
        if stripped.startswith("//"):
            continue
        for kind, pattern in PATTERNS:
            if pattern.search(line):
                found.append((kind, number, stripped))
    return found


def tracked_files(root: Path) -> list[str]:
    output = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--", *(f"{d}/*.rs" for d in SCAN_ROOTS)],
        check=True,
        capture_output=True,
    ).stdout
    return [entry.decode() for entry in output.split(b"\0") if entry]


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)

    failures = 0
    for path in tracked_files(args.root):
        if exempt_path(path):
            continue
        text = (args.root / path).read_text(encoding="utf-8", errors="replace")
        for kind, number, line in findings_in(text):
            print(f"{path}:{number}: {kind}: {line}")
            failures += 1
    if failures:
        print(
            f"check-tls-constructors: {failures} TLS construction(s) outside chio-tls; "
            "build the configuration with a chio-tls profile function",
            file=sys.stderr,
        )
        return 1
    print("check-tls-constructors: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
