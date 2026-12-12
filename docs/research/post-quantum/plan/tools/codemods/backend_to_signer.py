#!/usr/bin/env python3
"""Codemod 1 of the PQ cutover: `SigningBackend` and `Ed25519Backend` to `Signer`.

w1a deleted `SigningBackend`, `Ed25519Backend` and every `*_with_backend`
signing function in `chio-core-types`; `Keypair` implements the new `Signer`
trait and every core signing function takes `&dyn Signer`. This codemod does
the rewrites whose meaning does not depend on types the text cannot see:

  1. `Ed25519Backend::new(<expr>)`              -> `<expr>`
     (any path prefix; `<expr>` is a balanced expression)
  2. `Ed25519Backend` as a type                 -> `Keypair`
  3. `SigningBackend` as a name or path segment -> `Signer`
     (`dyn SigningBackend`, `Arc<dyn SigningBackend>`, `use` lists, doc links)
  4. `<CoreType>::sign_with_backend(`           -> `<CoreType>::sign(`
     for the core types in CORE_SIGNERS, whose `sign` now takes `&dyn Signer`
     with the same argument order (checked on the stack ref named in the card).
  5. The five renamed capability token signers and the receipt handle signer:
     `sign_with_security_binding_backend` -> `sign_with_security_binding`,
     `sign_aggregate_family_root_with_backend` -> `sign_aggregate_family_root`,
     `sign_cumulative_approval_family_root_with_backend_at_epoch`
         -> `sign_cumulative_approval_family_root_at_epoch`,
     `sign_cumulative_approval_family_root_with_backend`
         -> `sign_cumulative_approval_family_root`,
     `sign_with_backend_using_handle` -> `sign_with_handle`.

It refuses, and leaves for a human:

  * every `impl ... SigningBackend for <T>` block (the method set changed:
    `sign_bytes` returns a `Signature`, `Signer::sign` returns a
    `SigningOutcome`; the provided `sign_bytes_with_identity`,
    `sign_bytes_for_identity`, `sign_wrapped`, `sign_wrapped_for_identity`
    methods are gone);
  * every call of `.sign_bytes(`, `.sign_bytes_with_identity(`,
    `.sign_bytes_for_identity(` and `.sign_wrapped_for_identity(` as a method;
  * `<T>::sign_with_backend(` where `<T>` is not a core type (a type of the
    crate being migrated: its own `sign` / `sign_with_backend` pair must be
    collapsed by hand first, then rerun with `--also <T>`);
  * an `Ed25519Backend::new(` whose argument is not one balanced expression.

`.sign_wrapped(` on a backend is not touched: on a `Keypair` it is an inherent
method that still exists, on a `&dyn Signer` it is a compile error the
compiler reports. The card says how to rewrite each reported site.
"""

from __future__ import annotations

import re
import sys

from codemod_lib import USE_STATEMENT, Edit, FileResult, Refusal, code_mask, line_of, line_text, matching_close, run, rewrite_use_names

CORE_SIGNERS = {
    # chio-core-types types whose `sign_with_backend` w1a folded into `sign`
    # (a1a `0ce57e0a90` has `pub fn sign_with_backend` on exactly these, plus
    # the `Signed*` types below).
    "AggregateBudgetRootBinding",
    "CumulativeApprovalRootBinding",
    "CapabilityToken",
    "ThresholdApprovalProposal",
    "GovernedApprovalToken",
    "ChioReceipt",
    "ChildRequestReceipt",
}
# SignedDeclassificationGrant, SignedSecurityEvent, SignedExportEnvelope and the
# 19 `signed_authority!` recovery types (SignedRecoveryGrant, Signed*V1, ...).
CORE_SIGNED_PATTERN = re.compile(r"^Signed[A-Z]\w*$")

RENAMES = [
    ("sign_cumulative_approval_family_root_with_backend_at_epoch", "sign_cumulative_approval_family_root_at_epoch"),
    ("sign_cumulative_approval_family_root_with_backend", "sign_cumulative_approval_family_root"),
    ("sign_aggregate_family_root_with_backend", "sign_aggregate_family_root"),
    ("sign_with_security_binding_backend", "sign_with_security_binding"),
    ("sign_with_backend_using_handle", "sign_with_handle"),
]

REFUSED_METHODS = ("sign_bytes", "sign_bytes_with_identity", "sign_bytes_for_identity", "sign_wrapped_for_identity")

EXTRA_TYPES: set[str] = set()


def transform(path, text: str) -> FileResult:
    result = FileResult()
    mask = code_mask(text)
    uses = _use_spans(text)
    taken: list[tuple[int, int]] = []

    def free(a: int, b: int) -> bool:
        return all(b <= s or a >= e for s, e in taken)

    def add(edit: Edit) -> None:
        if free(edit.start, edit.end):
            taken.append((edit.start, edit.end))
            result.edits.append(edit)

    def refuse(offset: int, reason: str) -> None:
        result.refusals.append(Refusal(str(path), line_of(text, offset), reason, line_text(text, offset)))

    # impl blocks first, so their spans are left alone.
    for m in re.finditer(r"\bimpl\b[^{;]*?\bSigningBackend\s+for\b[^{]*\{", text):
        if not mask[m.start()]:
            continue
        close = matching_close(text, m.end() - 1)
        refuse(m.start(), "impl of the deleted SigningBackend trait: rewrite as `impl Signer` by hand")
        taken.append((m.start(), close + 1))

    # 1. Ed25519Backend::new(<expr>) -> <expr>
    for m in re.finditer(r"(?:\b[\w]+::)*Ed25519Backend::new\(", text):
        if not mask[m.start()] or not free(m.start(), m.end()):
            continue
        open_index = m.end() - 1
        try:
            close = matching_close(text, open_index)
        except ValueError:
            refuse(m.start(), "unbalanced Ed25519Backend::new argument")
            continue
        inner = text[open_index + 1 : close].strip().rstrip(",").strip()
        if not inner or _top_level_comma(inner):
            refuse(m.start(), "Ed25519Backend::new argument is not one expression")
            continue
        add(Edit(m.start(), close + 1, inner))

    # 2. Ed25519Backend as a type (after constructor calls are consumed).
    bare_type_use = False
    for m in re.finditer(r"(?:\b[\w]+::)*\bEd25519Backend\b(?!::new\()", text):
        if not mask[m.start()] or not free(m.start(), m.end()):
            continue
        if _inside(uses, m.start()):
            continue
        prefix = m.group(0)[: -len("Ed25519Backend")]
        bare_type_use = bare_type_use or not prefix
        add(Edit(m.start(), m.end(), prefix + "Keypair"))

    # 3. SigningBackend -> Signer outside `use` statements.
    for m in re.finditer(r"\bSigningBackend\b", text):
        if not free(m.start(), m.end()) or _inside(uses, m.start()):
            continue
        add(Edit(m.start(), m.end(), "Signer"))

    # 4. <CoreType>::sign_with_backend( -> <CoreType>::sign(
    for m in re.finditer(r"\b(\w+)::sign_with_backend\(", text):
        if not mask[m.start()] or not free(m.start(), m.end()):
            continue
        owner = m.group(1)
        if owner in CORE_SIGNERS or CORE_SIGNED_PATTERN.match(owner) or owner in EXTRA_TYPES:
            name_start = m.start() + len(owner) + 2
            add(Edit(name_start, name_start + len("sign_with_backend"), "sign"))
        else:
            refuse(m.start(), f"{owner}::sign_with_backend is not a core signer: collapse its sign pair by hand, then rerun with --also {owner}")

    # 5. Renamed core signers.
    for old, new in RENAMES:
        for m in re.finditer(rf"\b{old}\b", text):
            if not mask[m.start()] or not free(m.start(), m.end()):
                continue
            add(Edit(m.start(), m.end(), new))

    # Refused method calls.
    for name in REFUSED_METHODS:
        for m in re.finditer(rf"\.{name}\(", text):
            if not mask[m.start()] or not free(m.start(), m.end()):
                continue
            refuse(m.start(), f".{name}( no longer exists on a signer: see the card's mapping table")

    # `use` lists: SigningBackend becomes Signer. Ed25519Backend is dropped,
    # unless an unqualified `Ed25519Backend` type was rewritten to `Keypair`
    # above, in which case the import becomes `Keypair` (deduplicated within
    # its list; a second `use` of `Keypair` elsewhere is a compile error the
    # lane reports, never a silent change).
    backend_import = "Keypair" if bare_type_use else None
    for edit in rewrite_use_names(text, {"Ed25519Backend": backend_import, "SigningBackend": "Signer"}, mask):
        add(edit)
    return result


def _top_level_comma(expr: str) -> bool:
    depth = 0
    for c in expr:
        if c in "([{<":
            depth += 1
        elif c in ")]}>":
            depth -= 1
        elif c == "," and depth == 0:
            return True
    return False


def _use_spans(text: str) -> list[tuple[int, int]]:
    return [(m.start(), m.end()) for m in USE_STATEMENT.finditer(text)]


def _inside(spans: list[tuple[int, int]], offset: int) -> bool:
    return any(a <= offset < b for a, b in spans)


def main() -> int:
    argv = sys.argv[1:]
    while "--also" in argv:
        i = argv.index("--also")
        if i + 1 >= len(argv):
            print("--also needs a type name", file=sys.stderr)
            return 3
        EXTRA_TYPES.update(t for t in argv[i + 1].split(",") if t)
        del argv[i : i + 2]
    return run(__doc__.splitlines()[0], transform, argv)


if __name__ == "__main__":
    sys.exit(main())
