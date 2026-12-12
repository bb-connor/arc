#!/usr/bin/env python3
"""Check that every registered signed-artifact schema has signing vectors.

Inputs: spec/schemas/registry.json (`artifacts[].schema`) and
tests/bindings/vectors/signing/wrapper/v1.json. Levels per registry id:

- wrapper: the id is the `schema_id` of an entry in `wrapper_cases`.
- signature: the id is the `signed_schema_id` of a `signature_cases` entry
  with `expected_verify` true and `verify_schema_id` equal to it.

A vector id that is not in the registry is reported under level
`unregistered`. Signature cases with `expected_verify` false are negative
vectors and may name an unregistered id on purpose, so they are not counted.

Allowlist: scripts/signed-artifact-vectors-allowlist.tsv, `level schema_id`.
Every row is cutover work; `enforce` requires an empty allowlist.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "pq_gate_common", Path(__file__).resolve().with_name("pq_gate_common.py")
)
if _SPEC is None or _SPEC.loader is None:
    raise SystemExit("check-signed-artifact-vectors: cannot load pq_gate_common.py")
common = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = common
_SPEC.loader.exec_module(common)

GATE = "check-signed-artifact-vectors"
ALLOWLIST = "scripts/signed-artifact-vectors-allowlist.tsv"
REGISTRY = "spec/schemas/registry.json"
VECTORS = "tests/bindings/vectors/signing/wrapper/v1.json"
HEADER = ["level", "schema_id"]
LEVELS = ("signature", "unregistered", "wrapper")


def load_json(root: Path, path: str) -> object:
    try:
        return json.loads((root / path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise common.GateError(f"{path}: unreadable: {error}") from error


def string_field(path: str, entry: object, field: str) -> str:
    if not isinstance(entry, dict) or not isinstance(entry.get(field), str) or not entry[field]:
        raise common.GateError(f"{path}: entry without a string {field}")
    return entry[field]


def registry_ids(root: Path) -> set[str]:
    document = load_json(root, REGISTRY)
    artifacts = document.get("artifacts") if isinstance(document, dict) else None
    if not isinstance(artifacts, list) or not artifacts:
        raise common.GateError(f"{REGISTRY}: no artifacts list")
    ids = [string_field(REGISTRY, entry, "schema") for entry in artifacts]
    if len(set(ids)) != len(ids):
        raise common.GateError(f"{REGISTRY}: duplicate schema ids")
    return set(ids)


def observe(root: Path) -> set[tuple[str, str]]:
    registered = registry_ids(root)
    document = load_json(root, VECTORS)
    if not isinstance(document, dict):
        raise common.GateError(f"{VECTORS}: not an object")
    wrapper_cases = document.get("wrapper_cases")
    signature_cases = document.get("signature_cases")
    if not isinstance(wrapper_cases, list) or not isinstance(signature_cases, list):
        raise common.GateError(f"{VECTORS}: wrapper_cases and signature_cases must be lists")

    wrapped = {string_field(VECTORS, case, "schema_id") for case in wrapper_cases}
    signed: set[str] = set()
    vector_ids = set(wrapped)
    for case in signature_cases:
        signed_id = string_field(VECTORS, case, "signed_schema_id")
        verify_id = string_field(VECTORS, case, "verify_schema_id")
        expected = case.get("expected_verify")
        if not isinstance(expected, bool):
            raise common.GateError(f"{VECTORS}: signature case without a boolean expected_verify")
        if expected:
            # A negative case may name an unregistered id on purpose (the
            # verifier must refuse it), so only positive cases count here.
            vector_ids.update((signed_id, verify_id))
            if verify_id == signed_id:
                signed.add(signed_id)

    found = {("wrapper", schema) for schema in registered - wrapped}
    found |= {("signature", schema) for schema in registered - signed}
    found |= {("unregistered", schema) for schema in vector_ids - registered}
    return found


def load_allowlist(root: Path) -> set[tuple[str, str]]:
    path = root / ALLOWLIST
    allowed: set[tuple[str, str]] = set()
    for level, schema in common.read_tsv(path, 2, key=2):
        if level not in LEVELS:
            raise common.GateError(f"{path.name}: unknown level {level!r}")
        allowed.add((level, schema))
    return allowed


def main() -> int:
    args = common.parser(__doc__ or GATE).parse_args()
    root = args.root.resolve()

    def body() -> int:
        common.load_register(root)
        allowed = load_allowlist(root)
        observed = observe(root)
        new, stale = common.compare_keys(observed, allowed)
        stream = None
        if args.print_allowlist:
            sys.stdout.write(common.render_tsv(HEADER, sorted(observed)))
            stream = sys.stderr
        return common.finish(GATE, args.mode, new, stale, len(allowed), stream=stream)

    return common.run(GATE, body)


if __name__ == "__main__":
    raise SystemExit(main())
