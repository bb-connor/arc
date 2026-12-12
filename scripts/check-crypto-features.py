#!/usr/bin/env python3
"""Find Cargo features that keep a classical or deterministic path alive.

Reads every tracked Cargo.toml outside third_party/ with tomllib; it does not
call cargo. Kinds:

- banned-feature-decl: a [features] key named pq, pq-kat, fips or tls-ring.
- banned-feature-ref: a feature value, or a dependency `features` entry, that
  names one of those features directly or as `<dep>/<name>` or `<dep>?/<name>`.
- kat-outside-dev: feature `kat` enabled from a dependency table other than
  [dev-dependencies], or forwarded by the `default` feature.

Allowlist: scripts/crypto-features-allowlist.tsv, `path kind name count`.
Every row is cutover work; `enforce` requires an empty allowlist.
"""

from __future__ import annotations

import importlib.util
import sys
import tomllib
from collections.abc import Iterator
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "pq_gate_common", Path(__file__).resolve().with_name("pq_gate_common.py")
)
if _SPEC is None or _SPEC.loader is None:
    raise SystemExit("check-crypto-features: cannot load pq_gate_common.py")
common = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = common
_SPEC.loader.exec_module(common)

GATE = "check-crypto-features"
ALLOWLIST = "scripts/crypto-features-allowlist.tsv"
HEADER = ["path", "kind", "name", "count"]
KINDS = ("banned-feature-decl", "banned-feature-ref", "kat-outside-dev")
BANNED = frozenset({"pq", "pq-kat", "fips", "tls-ring"})
KAT = "kat"
DEPENDENCY_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")


def feature_target(value: str) -> str:
    """The feature a feature-list entry names: `a/b` and `a?/b` give `b`."""
    return value.rsplit("/", 1)[-1] if "/" in value else value


def dependency_tables(manifest: dict) -> Iterator[tuple[str, dict]]:
    """(table label, table) for every dependency table in a manifest."""
    for table in DEPENDENCY_TABLES:
        value = manifest.get(table)
        if isinstance(value, dict):
            yield table, value
    workspace = manifest.get("workspace")
    if isinstance(workspace, dict) and isinstance(workspace.get("dependencies"), dict):
        yield "workspace.dependencies", workspace["dependencies"]
    targets = manifest.get("target")
    if isinstance(targets, dict):
        for target, body in targets.items():
            if not isinstance(body, dict):
                continue
            for table in DEPENDENCY_TABLES:
                value = body.get(table)
                if isinstance(value, dict):
                    yield f"target.{target}.{table}", value


def string_list(path: str, where: str, value: object) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise common.GateError(f"{path}: {where} is not a list of strings")
    return value


def scan_manifest(path: str, manifest: dict) -> dict[tuple[str, str, str], int]:
    found: dict[tuple[str, str, str], int] = {}

    def add(kind: str, name: str) -> None:
        found[(path, kind, name)] = found.get((path, kind, name), 0) + 1

    features = manifest.get("features", {})
    if not isinstance(features, dict):
        raise common.GateError(f"{path}: [features] is not a table")
    for feature, values in features.items():
        if feature in BANNED:
            add("banned-feature-decl", feature)
        for value in string_list(path, f"feature {feature}", values):
            if feature_target(value) in BANNED and not value.startswith("dep:"):
                add("banned-feature-ref", value)
            if feature == "default" and feature_target(value) == KAT and not value.startswith("dep:"):
                add("kat-outside-dev", value)

    for table, dependencies in dependency_tables(manifest):
        for dependency, spec in dependencies.items():
            if not isinstance(spec, dict) or "features" not in spec:
                continue
            for value in string_list(path, f"[{table}] {dependency} features", spec["features"]):
                if feature_target(value) in BANNED:
                    add("banned-feature-ref", f"{dependency}/{value}")
                if feature_target(value) == KAT and not table.endswith("dev-dependencies"):
                    add("kat-outside-dev", f"{dependency}/{value}")
    return found


def observe(root: Path) -> dict[tuple[str, str, str], int]:
    observed: dict[tuple[str, str, str], int] = {}
    for path in common.tracked_files(root, "Cargo.toml", "**/Cargo.toml"):
        if common.has_segment(path, "third_party") or Path(path).name != "Cargo.toml":
            continue
        text = common.read_text(root, path)
        if text is None:
            raise common.GateError(f"{path}: not readable as UTF-8")
        try:
            manifest = tomllib.loads(text)
        except tomllib.TOMLDecodeError as error:
            raise common.GateError(f"{path}: invalid TOML: {error}") from error
        observed.update(scan_manifest(path, manifest))
    return observed


def load_allowlist(root: Path) -> dict[tuple[str, str, str], int]:
    path = root / ALLOWLIST
    allowed: dict[tuple[str, str, str], int] = {}
    for file_path, kind, name, count in common.read_tsv(path, 4, key=3):
        if kind not in KINDS:
            raise common.GateError(f"{path.name}: unknown kind {kind!r} for {file_path}")
        allowed[(file_path, kind, name)] = common.parse_count(path, count)
    return allowed


def main() -> int:
    args = common.parser(__doc__ or GATE).parse_args()
    root = args.root.resolve()

    def body() -> int:
        common.load_register(root)
        allowed = load_allowlist(root)
        observed = observe(root)
        new, stale = common.compare_counts(observed, allowed)
        stream = None
        if args.print_allowlist:
            rows = [(*key, str(count)) for key, count in observed.items()]
            sys.stdout.write(common.render_tsv(HEADER, rows))
            stream = sys.stderr
        return common.finish(GATE, args.mode, new, stale, len(allowed), stream=stream)

    return common.run(GATE, body)


if __name__ == "__main__":
    raise SystemExit(main())
