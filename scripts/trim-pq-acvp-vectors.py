#!/usr/bin/env python3
"""Trim a NIST ACVP-Server ML-DSA or SLH-DSA vector file to the Chio suite.

The input is an upstream `gen-val/json-files/<name>/internalProjection.json`
file, fetched by hand. Its source and sha256 are recorded in
`crates/tooling/chio-pq-crosscheck/vectors/SOURCES.md`. This script does no
network access.

Kept: test groups for the one parameter set the suite uses (ML-DSA-87 or
SLH-DSA-SHA2-256s). For sigGen and sigVer, a kept group must also use the
external interface, pure signing (no pre-hash) and no external mu. keyGen
groups have no interface field and keep every group of the parameter set.

Everything else in the file is kept as it is, in its upstream key order. The
output is written with `json.dumps(obj, indent=1, sort_keys=False)` and a
trailing newline, so a rerun gives the same bytes.

`--check` trims again and compares the result with `--out`. It exits 1 when
they differ and changes nothing.

An unknown `--kind`, a file whose algorithm or mode does not match the kind,
a group without the fields the rule reads, or a trim that keeps nothing is an
error.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import OrderedDict
from pathlib import Path


KINDS: dict[str, dict[str, object]] = {
    "mldsa-keygen": {"algorithm": "ML-DSA", "mode": "keyGen", "parameter_set": "ML-DSA-87", "signature": False},
    "mldsa-siggen": {"algorithm": "ML-DSA", "mode": "sigGen", "parameter_set": "ML-DSA-87", "signature": True},
    "mldsa-sigver": {"algorithm": "ML-DSA", "mode": "sigVer", "parameter_set": "ML-DSA-87", "signature": True},
    "slhdsa-keygen": {"algorithm": "SLH-DSA", "mode": "keyGen", "parameter_set": "SLH-DSA-SHA2-256s", "signature": False},
    "slhdsa-siggen": {"algorithm": "SLH-DSA", "mode": "sigGen", "parameter_set": "SLH-DSA-SHA2-256s", "signature": True},
    "slhdsa-sigver": {"algorithm": "SLH-DSA", "mode": "sigVer", "parameter_set": "SLH-DSA-SHA2-256s", "signature": True},
}

# Drop reasons, in the order they are tested. A group is counted under the
# first reason that applies.
REASON_PARAMETER_SET = "other parameter set"
REASON_INTERNAL = "internal interface"
REASON_PREHASH = "pre-hash"
REASON_EXTERNAL_MU = "external mu"
REASONS = (REASON_PARAMETER_SET, REASON_INTERNAL, REASON_PREHASH, REASON_EXTERNAL_MU)


class TrimError(Exception):
    """The input does not have the shape the trimming rule needs."""


def drop_reason(group: dict, spec: dict[str, object]) -> str | None:
    """Return why a group is dropped, or None when it is kept."""
    if "parameterSet" not in group:
        raise TrimError(f"test group {group.get('tgId')!r} has no parameterSet")
    if group["parameterSet"] != spec["parameter_set"]:
        return REASON_PARAMETER_SET
    if not spec["signature"]:
        return None
    for field in ("signatureInterface", "preHash"):
        if field not in group:
            raise TrimError(f"test group {group.get('tgId')!r} has no {field}")
    if group["signatureInterface"] != "external":
        return REASON_INTERNAL
    if group["preHash"] != "pure":
        return REASON_PREHASH
    external_mu = group.get("externalMu", False)
    if not isinstance(external_mu, bool):
        raise TrimError(f"test group {group.get('tgId')!r} has a non-boolean externalMu")
    if external_mu:
        return REASON_EXTERNAL_MU
    return None


def trim(document: OrderedDict, kind: str) -> tuple[OrderedDict, dict[str, object]]:
    """Return the trimmed document and a summary of what was kept and dropped."""
    if kind not in KINDS:
        raise TrimError(f"unknown kind {kind!r}")
    spec = KINDS[kind]
    if document.get("algorithm") != spec["algorithm"]:
        raise TrimError(f"algorithm {document.get('algorithm')!r} does not match kind {kind}")
    if document.get("mode") != spec["mode"]:
        raise TrimError(f"mode {document.get('mode')!r} does not match kind {kind}")
    groups = document.get("testGroups")
    if not isinstance(groups, list):
        raise TrimError("testGroups is missing or not a list")

    kept = []
    dropped = {reason: 0 for reason in REASONS}
    for group in groups:
        if not isinstance(group, dict):
            raise TrimError("a test group is not an object")
        reason = drop_reason(group, spec)
        if reason is None:
            kept.append(group)
        else:
            dropped[reason] += 1
    if not kept:
        raise TrimError(f"no test group of {spec['parameter_set']} survives the trim")

    out = OrderedDict()
    for key, value in document.items():
        out[key] = kept if key == "testGroups" else value
    summary = {
        "kind": kind,
        "groups_kept": len(kept),
        "cases_kept": sum(len(group.get("tests", [])) for group in kept),
        "groups_dropped": dropped,
    }
    return out, summary


def render(document: OrderedDict) -> str:
    return json.dumps(document, indent=1, sort_keys=False) + "\n"


def load(path: Path) -> OrderedDict:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle, object_pairs_hook=OrderedDict)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--in", dest="input", required=True, type=Path, help="upstream internalProjection.json")
    parser.add_argument("--kind", required=True, choices=sorted(KINDS))
    parser.add_argument("--out", required=True, type=Path, help="trimmed file to write or check")
    parser.add_argument("--check", action="store_true", help="compare instead of writing")
    args = parser.parse_args(argv)

    try:
        trimmed, summary = trim(load(args.input), args.kind)
    except (OSError, ValueError, TrimError) as error:
        print(f"trim-pq-acvp-vectors: {error}", file=sys.stderr)
        return 2
    text = render(trimmed)

    if args.check:
        try:
            current = args.out.read_text(encoding="utf-8")
        except OSError as error:
            print(f"trim-pq-acvp-vectors: {error}", file=sys.stderr)
            return 1
        if current != text:
            print(f"trim-pq-acvp-vectors: {args.out} differs from a fresh trim of {args.input}", file=sys.stderr)
            return 1
        print(f"trim-pq-acvp-vectors: {args.out} is up to date")
        return 0

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text, encoding="utf-8")
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
