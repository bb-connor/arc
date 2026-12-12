#!/usr/bin/env python3
"""Codemod 3 of the PQ cutover: hex text of keys and signatures.

w1a deleted `PublicKey::{to_hex, from_hex}` and `Signature::{to_hex,
from_hex}`. A key now has two text forms with different jobs:

  * `key.id().to_hex()`: 64 lowercase hex of the `KeyId`. An identifier. It
    names a key; nothing can parse a key back out of it. w2c decision 5 makes
    `agent_id` this form, and w3a uses it for `kernel:<KeyId>`.
  * `key.to_text()` / `PublicKey::from_text`: the `pk1.` form. The key
    itself, for anything that is parsed back into a `PublicKey`.

A signature has one: `sig.to_text()` / `Signature::from_text` (`sig1.`).

Which form a `.to_hex()` site needs is a decision about what the string is
for, so this codemod rewrites only where the context decides it:

  key receiver, identifier context            -> `.id().to_hex()`
  signature receiver                          -> `.to_text()`
  key receiver, any other context             -> REFUSE (human picks)
  `PublicKey::from_hex(` / `Signature::from_hex(`   -> REFUSE (human picks)

A key receiver is a postfix expression ending in `public_key()`,
`.public_key`, or a field named in KEY_FIELDS. With `--rustc-json FILE`
(the output of `cargo check --message-format=json` on the lane), every span
where rustc reports "no method named `to_hex` found for ... `PublicKey`" or
"... `Signature`" is typed exactly, whatever the receiver looks like. Any
other `.to_hex()` (on `Hash`, `KeyId`, digests) is left alone: if it was a
key after all, the compiler reports it and the next run with `--rustc-json`
picks it up.

Identifier contexts (IDENTITY_*): the string is an argument of a session or
subject-binding call, the value of an `agent_id` / `subject_id` /
`root_budget_holder` field, a `format!`/`tracing` argument, an operand of
`==`/`!=` whose other operand names `agent_id`, `subject_id` or
`principal_id`, the whole closure body of a `.map(|k| k.to_hex())`, or the
argument of `.insert(` / `.contains(`. Every other context is
refused, because the string may be stored, signed, or parsed back.

Pairing rule for the human: the default for every refused site is
`.id().to_hex()`. Use `to_text()` only where the same string reaches a
`PublicKey::from_hex` (refused, so listed) and is parsed back. Two sites
that compare or share one string must use the same form; a mismatch fails
closed (a set miss or an inequality refuses), and the tests show it.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from codemod_lib import Edit, FileResult, Refusal, code_mask, line_of, line_text, postfix_start, run

KEY_FIELDS = (
    "subject",
    "issuer",
    "approver",
    "delegator",
    "delegatee",
    "kernel_key",
    "kernel_public_key",
    "signer_public_key",
    "agent_key",
    "subject_key",
    "submitter",
)

KEY_RECEIVER = re.compile(r"(?:public_key\(\)|\.public_key|(?:^|\.)(?:" + "|".join(KEY_FIELDS) + r"))$")
SIGNATURE_RECEIVER = re.compile(r"(?:^|\.)signature$")

IDENTITY_CALLS = {
    "open_session",
    "subscribe_session_resource",
    "make_operation_context",
    "check_subject_binding",
    "new",  # only as PrincipalId::new / AdmissionIdentifier::try_new, see IDENTITY_CONSTRUCTORS
    "insert",
    "contains",
}
IDENTITY_FIELDS = re.compile(
    r"(?:^|[\s,{(.])\"?(\w*agent_id|subject_id|principal_id|root_budget_holder)\"?\s*(?::|=(?!=))\s*(?:Some\(\s*)?&?\s*$"
)
IDENTITY_OPERAND = re.compile(r"\b(agent_id|subject_id|principal_id)\b")
DISPLAY_MACROS = {"format", "println", "eprintln", "panic", "write", "writeln", "trace", "debug", "info", "warn", "error", "unreachable", "todo"}

RUSTC_METHOD = re.compile(r"no method named `to_hex` found for (?:struct|reference|enum)? ?`&?(?:[\w:]+::)?(PublicKey|Signature)`")

TYPED: dict[tuple[str, int, int], str] = {}


def load_rustc_json(path: Path, repo_prefix: str = "") -> None:
    for raw in path.read_text().splitlines():
        try:
            message = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if message.get("reason") != "compiler-message":
            continue
        diagnostic = message.get("message") or {}
        code = (diagnostic.get("code") or {}).get("code")
        if code != "E0599":
            continue
        m = RUSTC_METHOD.search(diagnostic.get("message", ""))
        if not m:
            continue
        for span in diagnostic.get("spans", []):
            if span.get("is_primary"):
                TYPED[(span["file_name"], span["line_start"], span["column_start"])] = m.group(1)


def enclosing_call(text: str, start: int, mask: list[bool]) -> tuple[str | None, int]:
    """Name of the innermost call or macro whose argument list holds `start`."""
    depth = 0
    i = start - 1
    while i >= 0:
        if not mask[i]:
            i -= 1
            continue
        c = text[i]
        if c in ")]}":
            depth += 1
        elif c in "([{":
            if depth == 0:
                if c != "(":
                    return None, i
                j = i
                while j > 0 and text[j - 1] in " \t":
                    j -= 1
                bang = j > 0 and text[j - 1] == "!"
                if bang:
                    j -= 1
                k = j
                while k > 0 and (text[k - 1].isalnum() or text[k - 1] == "_"):
                    k -= 1
                name = text[k:j]
                return (name + "!" if bang else name) or None, i
            depth -= 1
        elif c == ";" and depth == 0:
            return None, i
        i -= 1
    return None, 0


def identity_context(text: str, start: int, end: int, mask: list[bool]) -> bool:
    before = text[max(0, start - 200) : start]
    after = text[end : end + 200]
    # agent_id: <expr>.to_hex()   "agent_id": ...   .agent_id = ...
    if IDENTITY_FIELDS.search(before):
        return True
    call, open_index = enclosing_call(text, start, mask)
    if call:
        bare = call.rstrip("!")
        if call.endswith("!") and bare in DISPLAY_MACROS:
            return True
        if not call.endswith("!") and bare in IDENTITY_CALLS:
            if bare != "new" or re.search(r"\b(PrincipalId|AdmissionIdentifier)::\s*$", text[max(0, open_index - 60) : open_index - 3]):
                return True
        if call == "try_new" and re.search(r"\bAdmissionIdentifier::\s*$", text[max(0, open_index - 60) : open_index - 7]):
            return True
    # `.map(|k| k.to_hex())`: a projection of a key to its name, used for
    # set membership, de-duplication or comparison. Never parsed back: a
    # parse site would be a `from_hex`, which is always refused.
    if re.search(r"\.map\(\s*\|\s*\(?[\w, ]+\)?\s*\|\s*$", before) and re.match(r"\s*\)", after):
        return True
    # comparisons with an agent_id
    m = re.match(r"\s*(==|!=)\s*([^;{\n]*)", after)
    if m and IDENTITY_OPERAND.search(m.group(2)):
        return True
    m = re.search(r"([^;{\n]*)\s(==|!=)\s*$", before)
    if m and IDENTITY_OPERAND.search(m.group(1)):
        return True
    return False


def transform(path, text: str) -> FileResult:
    result = FileResult()
    mask = code_mask(text)

    def refuse(offset: int, reason: str) -> None:
        result.refusals.append(Refusal(str(path), line_of(text, offset), reason, line_text(text, offset)))

    for m in re.finditer(r"\b(PublicKey|Signature)::from_hex\(", text):
        if mask[m.start()]:
            refuse(m.start(), f"{m.group(1)}::from_hex is deleted: decide from_text (a stored key) or a KeyId lookup")

    for m in re.finditer(r"\.to_hex\(\)", text):
        if not mask[m.start()]:
            continue
        try:
            start = postfix_start(text, m.start())
        except ValueError:
            refuse(m.start(), "cannot find the receiver of .to_hex()")
            continue
        receiver = re.sub(r"\s+", "", text[start : m.start()]).lstrip("&*")
        if receiver.endswith("id()") or receiver.endswith(".id"):
            continue  # already a KeyId
        line = line_of(text, m.start())
        column = m.start() - (text.rfind("\n", 0, m.start()) + 1) + 2  # 1-based column of `to_hex`
        typed = TYPED.get((str(path), line, column))
        if typed == "Signature" or (typed is None and SIGNATURE_RECEIVER.search(receiver)):
            result.edits.append(Edit(m.start(), m.end(), ".to_text()"))
            continue
        if typed == "PublicKey" or (typed is None and KEY_RECEIVER.search(receiver)):
            if identity_context(text, start, m.end(), mask):
                result.edits.append(Edit(m.start(), m.end(), ".id().to_hex()"))
            else:
                refuse(m.start(), "key rendered as hex in a context that may store, sign or parse it: pick id().to_hex() or to_text()")
    return result


def main() -> int:
    argv = sys.argv[1:]
    if "--rustc-json" in argv:
        i = argv.index("--rustc-json")
        if i + 1 >= len(argv):
            print("--rustc-json needs a file", file=sys.stderr)
            return 3
        load_rustc_json(Path(argv[i + 1]))
        del argv[i : i + 2]
    return run(__doc__.splitlines()[0], transform, argv)


if __name__ == "__main__":
    sys.exit(main())
