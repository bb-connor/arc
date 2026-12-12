#!/usr/bin/env python3
"""Exercise the C9/C11 line and tag contract only. No signing or release operations."""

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


def main():
    cases = json.loads(Path(__file__).with_name("release-line-cases.json").read_text(encoding="utf-8"))
    if set(cases) != {"accept", "reject"} or [len(cases[k]) for k in ("accept", "reject")] != [8, 32]:
        raise ValueError("unexpected case inventory")
    seen = set()
    for verdict, triples in cases.items():
        for line, tag, version in triples:
            triple = line, tag, version
            if triple in seen:
                raise ValueError(f"duplicate case {triple!r}")
            seen.add(triple)
            valid = re.fullmatch(LINE, line, re.ASCII) is not None
            if valid != shell_line(line):
                raise ValueError(f"line grammars disagree on {line!r}")
            if (valid and valid_tag(*triple)) != (verdict == "accept"):
                raise ValueError(f"unexpected result for {triple!r}")
    print("PASS 8 accepted and 32 refused synthetic line/tag/version triples")
    print("Python and POSIX ERE line checks only. No production verifier or signature checks.")


if __name__ == "__main__":
    main()
