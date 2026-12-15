#!/usr/bin/env python3
"""Codemod 2 of the PQ cutover: delete the Ed25519-only predicates.

w1a left one signature scheme. `SigningAlgorithm`, `PublicKey::algorithm`,
`Signature::algorithm`, `SigningOutcome.algorithm` and
`PublicKey::is_weak_ed25519` are deleted. Every predicate built on them now
has a constant value:

  term                                              value
  <k>.algorithm() != <path>SigningAlgorithm::Ed25519   false
  <k>.algorithm() == <path>SigningAlgorithm::Ed25519   true
  <k>.algorithm() != <j>.algorithm()                  false
  <o>.algorithm != <j>.algorithm()                    false   (SigningOutcome field)
  <k>.is_weak_ed25519()                               false   (ML-DSA-87 has no weak-key class)
  <it>.any(<path>PublicKey::is_weak_ed25519)          false

The codemod removes a term only where the result is provably the same:

  * a false term joined by `||` is removed with one adjacent `||`;
  * a true term joined by `&&` is removed with one adjacent `&&`;
  * `if <false term> { .. }` with no `else` is removed with its block
    (the block was unreachable);
  * `assert_eq!(<k>.algorithm(), <path>SigningAlgorithm::Ed25519);` is removed.

Anything else (a false term under `&&`, a true term under `||`, a term that is
the whole condition of an `if` with an `else`, a term inside a larger
expression) is refused for a human. After the terms are gone, `use` lists
lose `SigningAlgorithm` when the file no longer names it.

The codemod repeats until nothing changes, so an `if a || b {` whose two
terms are both false ends as a removed `if`. It is idempotent.

String literals and comments are not touched; the card's grep gate lists the
error texts and docs that still say "Ed25519" for a human.
"""

from __future__ import annotations

import re
import sys

from codemod_lib import Edit, FileResult, Refusal, apply_edits, code_mask, line_of, line_text, matching_close, postfix_end, postfix_start, run, rewrite_use_names

ALG_PATH = r"(?:[\w]+::)*SigningAlgorithm::Ed25519"

ANCHORS = re.compile(
    r"\.algorithm\(\)|\.algorithm\b(?!\s*\()|\.is_weak_ed25519\(\)|\.any\(\s*(?:[\w]+::)*PublicKey::is_weak_ed25519\s*\)"
)


def classify(text: str, anchor: re.Match) -> tuple[int, int, bool | None, str] | None:
    """Return (term_start, term_end, value, kind), or None if not a known term."""
    a = anchor.group(0)
    start = postfix_start(text, anchor.start())
    if a.startswith(".is_weak_ed25519") or a.startswith(".any("):
        return start, anchor.end(), False, "weak"
    rest = text[anchor.end() :]
    m = re.match(rf"\s*(!=|==)\s*{ALG_PATH}\b", rest)
    if m:
        return start, anchor.end() + m.end(), m.group(1) == "==", "alg"
    m = re.match(r"\s*(!=|==)\s*", rest)
    if m:
        rhs_start = anchor.end() + m.end()
        rhs_end = postfix_end(text, rhs_start)
        if text[rhs_start:rhs_end].endswith(".algorithm()"):
            return start, rhs_end, m.group(1) == "==", "alg-pair"
    m = re.match(rf"\s*,\s*{ALG_PATH}\s*\)\s*;", rest)
    if m and re.search(r"assert_eq!\(\s*$", text[:start]):
        return start, anchor.end() + m.end(), None, "assert"
    return None


def one_pass(path, text: str) -> tuple[str, list[Refusal]]:
    mask = code_mask(text)
    refusals: list[Refusal] = []
    for anchor in ANCHORS.finditer(text):
        if not mask[anchor.start()]:
            continue
        try:
            found = classify(text, anchor)
        except ValueError as error:
            refusals.append(Refusal(str(path), line_of(text, anchor.start()), str(error), line_text(text, anchor.start())))
            continue
        if found is None:
            refusals.append(Refusal(str(path), line_of(text, anchor.start()), "algorithm or weak-key use that is not a known predicate", line_text(text, anchor.start())))
            continue
        start, end, value, kind = found
        if kind == "assert":
            line_start = text.rfind("\n", 0, start) + 1
            stmt_start = text.rfind("assert_eq!", 0, start)
            if text[line_start:stmt_start].strip():
                refusals.append(Refusal(str(path), line_of(text, start), "assert_eq! not alone on its line", line_text(text, start)))
                continue
            line_end = text.find("\n", end)
            return apply_edits(text, [Edit(line_start, len(text) if line_end == -1 else line_end + 1, "")]), refusals
        op = "||" if value is False else "&&"
        before = text[:start].rstrip()
        after_index = end + (len(text[end:]) - len(text[end:].lstrip()))
        if text.startswith(op, after_index):
            cut_end = after_index + 2
            cut_end += len(text[cut_end:]) - len(text[cut_end:].lstrip(" \t"))
            return apply_edits(text, [Edit(start, cut_end, "")]), refusals
        if before.endswith(op):
            # Cut `<ws> || term`, so the line holding the term goes with it.
            cut_start = len(before[:-2].rstrip())
            return apply_edits(text, [Edit(cut_start, end, "")]), refusals
        # The term stands alone. Only `if <false> { .. }` without else is safe.
        if value is False and re.search(r"(?:^|[\s;{}])if\s*$", before) and text[after_index : after_index + 1] == "{":
            if_index = before.rfind("if")
            if re.search(r"else\s*$", text[:if_index]):
                refusals.append(Refusal(str(path), line_of(text, start), "`else if` on a constant-false predicate", line_text(text, start)))
                continue
            close = matching_close(text, after_index)
            tail = text[close + 1 :]
            if re.match(r"\s*else\b", tail):
                refusals.append(Refusal(str(path), line_of(text, start), "`if` with `else` on a constant-false predicate", line_text(text, start)))
                continue
            line_start = text.rfind("\n", 0, if_index) + 1
            if text[line_start:if_index].strip():
                refusals.append(Refusal(str(path), line_of(text, start), "`if` not at the start of its line", line_text(text, start)))
                continue
            line_end = text.find("\n", close)
            return apply_edits(text, [Edit(line_start, len(text) if line_end == -1 else line_end + 1, "")]), refusals
        refusals.append(Refusal(str(path), line_of(text, start), f"constant-{str(value).lower()} predicate in a context that is not a plain {op} chain", line_text(text, start)))
    return text, refusals


def transform(path, text: str) -> FileResult:
    original = text
    refusals: list[Refusal] = []
    for _ in range(1000):
        new, refusals = one_pass(path, text)
        if new == text:
            break
        text = new
    else:
        raise ValueError("predicate rewrite did not converge")
    mask = code_mask(text)
    uses = rewrite_use_names(text, {"SigningAlgorithm": None}, mask)
    if uses:
        code_names = [m for m in re.finditer(r"\bSigningAlgorithm\b", text) if mask[m.start()]]
        in_use = sum(1 for m in code_names for e in uses if e.start <= m.start() < e.end)
        if in_use == len(code_names):
            text = apply_edits(text, uses)
    result = FileResult(refusals=refusals)
    if text != original:
        result.edits.append(Edit(0, len(original), text))
    return result


if __name__ == "__main__":
    sys.exit(run(__doc__.splitlines()[0], transform))
