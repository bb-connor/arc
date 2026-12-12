#!/usr/bin/env python3
"""Exercise the C9/C11 line and tag contract only. No signing or release operations."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess

LINE = r"(binaries|cpp|(npm|pypi):[a-z0-9]+(-[a-z0-9]+)*)"
NUMBER = r"(0|[1-9][0-9]*)"
IDENTIFIERS = r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*"
VERSION = re.compile(
    rf"{NUMBER}\.{NUMBER}\.{NUMBER}(?:-(?P<pre>{IDENTIFIERS}))?(?:\+{IDENTIFIERS})?"
)


def valid_tag(line, tag, version):
    match = VERSION.fullmatch(version)
    if not match or any(re.fullmatch(r"0[0-9]+", part)
                        for part in (match["pre"] or "").split(".")):
        return False
    family, _, slug = line.partition(":")
    prefix = {"binaries": "", "cpp": "cpp/", "npm": "ts/", "pypi": "py/"}[family]
    if slug and slug != "fleet":
        prefix += slug + "-"
    return tag == prefix + "v" + version


def shell_line(line):
    # grep is line based. Reject control bytes before handing it a single record.
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in line):
        return False
    result = subprocess.run(["grep", "-Exq", LINE], input=(line + "\n").encode(),
                            env={**os.environ, "LC_ALL": "C"})
    if result.returncode not in (0, 1):
        raise RuntimeError("POSIX grammar check failed")
    return result.returncode == 0


def check(path, counts):
    rows = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(rows, list):
        raise ValueError("expected a list of identity cases")
    seen = set()
    accepted = 0
    for row in rows:
        if (not isinstance(row, list) or len(row) != 4 or type(row[3]) is not bool
                or not all(isinstance(value, str) for value in row[:3])):
            raise ValueError(f"invalid identity case: {row!r}")
        line, tag, version, expected = row
        triple = line, tag, version
        if triple in seen:
            raise ValueError(f"duplicate case {triple!r}")
        seen.add(triple)
        valid = re.fullmatch(LINE, line, re.ASCII) is not None
        if valid != shell_line(line):
            raise ValueError(f"line grammars disagree on {line!r}")
        if (valid and valid_tag(*triple)) != expected:
            raise ValueError(f"unexpected result for {triple!r}")
        accepted += int(expected)
    rejected = len(seen) - accepted
    if (accepted, rejected) != counts:
        raise ValueError(f"unexpected case inventory for {path}")
    print(f"PASS {path.name}: {accepted} accepted and {rejected} refused")
    return seen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", type=Path, help="also check the e33ed46e4b identity cases")
    args = parser.parse_args()
    local = check(Path(__file__).with_name("release-line-cases.json"), (8, 32))
    if args.spec:
        spec = check(args.spec, (6, 12))
        print(f"{len(local | spec)} distinct line/tag/version combinations")
    print("Python and POSIX ERE line checks only. No production verifier or signature checks.")


if __name__ == "__main__":
    main()
