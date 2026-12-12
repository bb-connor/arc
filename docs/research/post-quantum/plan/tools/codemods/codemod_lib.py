"""Shared helpers for the PQ cutover codemods.

Every codemod in this folder follows the same contract:

* It reads only the files git tracks under the paths it is given
  (`git ls-files -- <path>`). It never walks a directory tree.
* It is idempotent: a second run over its own output changes nothing.
* It prints one `changed <path> (<n> edits)` line for every file it writes.
* It prints one `REFUSE <path>:<line>: <reason>: <text>` line for every site
  it found but cannot rewrite with certainty, and then exits with status 2.
  A refused site is left byte-for-byte unchanged for a human.
* `--check` computes everything and writes nothing. It exits 1 when a file
  would change and there are no refusals.

Exit status: 0 nothing to do, 1 `--check` found work, 2 at least one refusal,
3 usage or input error.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable


@dataclass(frozen=True)
class Edit:
    start: int
    end: int
    text: str


@dataclass(frozen=True)
class Refusal:
    path: str
    line: int
    reason: str
    snippet: str


@dataclass
class FileResult:
    edits: list[Edit] = field(default_factory=list)
    refusals: list[Refusal] = field(default_factory=list)


def line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def line_text(text: str, offset: int) -> str:
    start = text.rfind("\n", 0, offset) + 1
    end = text.find("\n", offset)
    if end == -1:
        end = len(text)
    return text[start:end].strip()


def tracked_rust_files(repo: Path, paths: Iterable[str]) -> list[Path]:
    """Rust files git tracks under `paths`. No directory walk."""
    result = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z", "--", *paths],
        check=True,
        capture_output=True,
    )
    files = []
    for raw in result.stdout.split(b"\0"):
        if not raw:
            continue
        name = raw.decode()
        if name.endswith(".rs") and "/_generated/" not in name:
            files.append(repo / name)
    return sorted(files)


# ---------------------------------------------------------------------------
# Lexical scanning. Enough of Rust's lexer to find balanced brackets while
# skipping strings, raw strings, char literals and comments.
# ---------------------------------------------------------------------------

_OPEN = {"(": ")", "[": "]", "{": "}"}
_CLOSE = {")", "]", "}"}


def _skip_string(text: str, i: int) -> int:
    """`text[i]` is `"`. Return the index after the closing quote."""
    i += 1
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == '"':
            return i + 1
        i += 1
    raise ValueError("unterminated string literal")


def _skip_raw_string(text: str, i: int) -> int | None:
    """`text[i]` is `r` (or `b` of `br`). Return the end, or None if not raw."""
    j = i
    if text[j] == "b":
        j += 1
    if j >= len(text) or text[j] != "r":
        return None
    j += 1
    hashes = 0
    while j < len(text) and text[j] == "#":
        hashes += 1
        j += 1
    if j >= len(text) or text[j] != '"':
        return None
    terminator = '"' + "#" * hashes
    end = text.find(terminator, j + 1)
    if end == -1:
        raise ValueError("unterminated raw string literal")
    return end + len(terminator)


_CHAR_LITERAL = re.compile(r"'(?:\\u\{[0-9a-fA-F]{1,6}\}|\\x[0-9a-fA-F]{2}|\\.|[^\\'\n])'")


def _skip_comment(text: str, i: int) -> int | None:
    if text.startswith("//", i):
        end = text.find("\n", i)
        return len(text) if end == -1 else end
    if text.startswith("/*", i):
        depth = 0
        j = i
        while j < len(text):
            if text.startswith("/*", j):
                depth += 1
                j += 2
            elif text.startswith("*/", j):
                depth -= 1
                j += 2
                if depth == 0:
                    return j
            else:
                j += 1
        raise ValueError("unterminated block comment")
    return None


def _ident_char(c: str) -> bool:
    return c.isalnum() or c == "_"


def skip_trivia_or_literal(text: str, i: int) -> int | None:
    """If a comment or literal starts at `i`, return the index after it."""
    end = _skip_comment(text, i)
    if end is not None:
        return end
    c = text[i]
    if c == '"':
        return _skip_string(text, i)
    if c in "rb" and (i == 0 or not _ident_char(text[i - 1])):
        end = _skip_raw_string(text, i)
        if end is not None:
            return end
        if c == "b" and i + 1 < len(text) and text[i + 1] == '"':
            return _skip_string(text, i + 1)
    if c == "'":
        m = _CHAR_LITERAL.match(text, i)
        if m:
            return m.end()
        return i + 1  # lifetime or label
    return None


def matching_close(text: str, open_index: int) -> int:
    """Index of the bracket that closes `text[open_index]`. Raises ValueError."""
    if text[open_index] not in _OPEN:
        raise ValueError("not an opening bracket")
    stack = [_OPEN[text[open_index]]]
    i = open_index + 1
    while i < len(text):
        skipped = skip_trivia_or_literal(text, i)
        if skipped is not None:
            i = skipped
            continue
        c = text[i]
        if c in _OPEN:
            stack.append(_OPEN[c])
        elif c in _CLOSE:
            if c != stack[-1]:
                raise ValueError("mismatched bracket")
            stack.pop()
            if not stack:
                return i
        i += 1
    raise ValueError("unbalanced brackets")


def postfix_start(text: str, end: int) -> int:
    """Start of the postfix expression that ends at `end` (exclusive)."""
    i = end
    while i > 0:
        c = text[i - 1]
        if c.isalnum() or c in "_.":
            i -= 1
        elif c == ":" and i >= 2 and text[i - 2] == ":":
            i -= 2
        elif c in ")]":
            depth = 0
            j = i - 1
            while j >= 0:
                if text[j] in ")]":
                    depth += 1
                elif text[j] in "([":
                    depth -= 1
                    if depth == 0:
                        break
                j -= 1
            if j < 0:
                raise ValueError("unbalanced brackets before predicate")
            i = j
        else:
            break
    while i > 0 and text[i - 1] in "&*":
        i -= 1
    return i


def postfix_end(text: str, start: int) -> int:
    """End of the postfix expression that starts at `start`."""
    i = start
    while i < len(text) and text[i] in "&*":
        i += 1
    while i < len(text):
        c = text[i]
        if c.isalnum() or c in "_.":
            i += 1
        elif text.startswith("::", i):
            i += 2
        elif c in "([":
            i = matching_close(text, i) + 1
        else:
            break
    return i


def code_mask(text: str) -> list[bool]:
    """True for every byte that is code, False inside comments and literals."""
    mask = [True] * len(text)
    i = 0
    while i < len(text):
        skipped = skip_trivia_or_literal(text, i)
        if skipped is not None and skipped > i + (1 if text[i] == "'" else 0):
            for k in range(i, skipped):
                mask[k] = False
            i = skipped
            continue
        i += 1
    return mask


def apply_edits(text: str, edits: list[Edit]) -> str:
    edits = sorted(edits, key=lambda e: e.start)
    for a, b in zip(edits, edits[1:]):
        if a.end > b.start:
            raise ValueError(f"overlapping edits at {a.start} and {b.start}")
    out = []
    last = 0
    for e in edits:
        out.append(text[last : e.start])
        out.append(e.text)
        last = e.end
    out.append(text[last:])
    return "".join(out)


# ---------------------------------------------------------------------------
# `use` lists
# ---------------------------------------------------------------------------

USE_STATEMENT = re.compile(r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?use[ \t]+[^;]*;[ \t]*\n?")


def rewrite_use_names(text: str, rename: dict[str, str | None], mask: list[bool]) -> list[Edit]:
    """Rename or drop single names inside `use` declarations.

    `rename[name] = None` drops the name. A `use` that ends up importing
    nothing is deleted with its line. Nested groups are handled one level
    deep, which covers every form in the crates this targets; a deeper form
    is left untouched (the compiler reports it).
    """
    edits = []
    for m in USE_STATEMENT.finditer(text):
        if not mask[m.start() + len(m.group(0)) - len(m.group(0).lstrip())]:
            continue
        stmt = m.group(0)
        new = stmt
        for old, repl in rename.items():
            pattern = re.compile(rf"(?<![\w:])((?:[\w]+::)*){re.escape(old)}\b(?!\s*::)")
            if not pattern.search(new):
                continue
            if repl is None:
                new = _drop_use_name(new, old)
            else:
                new = pattern.sub(lambda mm: mm.group(1) + repl, new)
                new = _dedupe_group(new)
        if new != stmt:
            edits.append(Edit(m.start(), m.end(), new))
    return edits


def _drop_use_name(stmt: str, name: str) -> str:
    # Single import: `use a::b::Name;`
    single = re.compile(rf"^([ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?use[ \t]+)(?:[\w]+::)*{re.escape(name)}[ \t]*;[ \t]*\n?$")
    if single.match(stmt):
        return ""
    # In a group: remove `Name,` or `, Name` (path-qualified forms too).
    stmt = re.sub(rf"(?<![\w:])(?:[\w]+::)*{re.escape(name)}\b[ \t]*,[ \t]*", "", stmt, count=1)
    stmt = re.sub(rf",[ \t\n]*(?:[\w]+::)*{re.escape(name)}\b(?=[ \t\n]*[}},])", "", stmt, count=1)
    stmt = re.sub(rf"(?<![\w:])(?:[\w]+::)*{re.escape(name)}\b", "", stmt, count=1)
    # `use a::{};` or `use a::{ };`
    if re.search(r"::\{[\s,]*\}[ \t]*;", stmt):
        return ""
    # `use a::{Only};` becomes `use a::Only;`
    stmt = re.sub(r"::\{[ \t\n]*([\w]+)[ \t\n]*,?[ \t\n]*\}", r"::\1", stmt)
    # No trailing blanks and no line left holding only indentation.
    stmt = re.sub(r"[ \t]+\n", "\n", stmt)
    stmt = re.sub(r"\n\n+", "\n", stmt)
    return stmt


def _dedupe_group(stmt: str) -> str:
    m = re.search(r"\{([^{}]*)\}", stmt)
    if not m:
        return stmt
    items = [x.strip() for x in m.group(1).split(",")]
    seen = []
    for item in items:
        if item and item not in seen:
            seen.append(item)
    if len(seen) == 1:
        # `use a::{Only};` is written `use a::Only;`
        return stmt[: m.start()] + seen[0] + stmt[m.end() :]
    if len(seen) == len([x for x in items if x]):
        return stmt
    return stmt[: m.start(1)] + ", ".join(seen) + stmt[m.end(1) :]


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------

Transform = Callable[[Path, str], FileResult]


def run(description: str, transform: Transform, argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--repo", default=".", help="git work tree (default: current directory)")
    parser.add_argument("--check", action="store_true", help="write nothing; exit 1 if a file would change")
    parser.add_argument("paths", nargs="+", help="crate directories or files, relative to --repo")
    try:
        args, extra = parser.parse_known_args(argv)
    except SystemExit as stop:
        # argparse exits 2 on a usage error; 2 means refusals here.
        return 0 if stop.code == 0 else 3
    if extra:
        print(f"unknown arguments: {' '.join(extra)}", file=sys.stderr)
        return 3
    repo = Path(args.repo).resolve()
    try:
        files = tracked_rust_files(repo, args.paths)
    except subprocess.CalledProcessError as error:
        print(f"git ls-files failed: {error.stderr.decode().strip()}", file=sys.stderr)
        return 3
    if not files:
        print("no tracked .rs files under the given paths", file=sys.stderr)
        return 3
    changed = 0
    refusals: list[Refusal] = []
    for path in files:
        text = path.read_text()
        try:
            result = transform(path.relative_to(repo), text)
        except ValueError as error:
            refusals.append(Refusal(str(path.relative_to(repo)), 1, f"cannot scan file: {error}", ""))
            continue
        refusals.extend(result.refusals)
        if not result.edits:
            continue
        new = apply_edits(text, result.edits)
        if new == text:
            continue
        changed += 1
        print(f"changed {path.relative_to(repo)} ({len(result.edits)} edits)")
        if not args.check:
            path.write_text(new)
    for r in refusals:
        print(f"REFUSE {r.path}:{r.line}: {r.reason}: {r.snippet}")
    print(f"summary: {changed} files {'would change' if args.check else 'changed'}, {len(refusals)} refusals")
    if refusals:
        return 2
    if args.check and changed:
        return 1
    return 0
