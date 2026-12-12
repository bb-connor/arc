"""Shared helpers for the post-quantum migration gates.

The gates (scripts/check-classical-crypto.py, check-crypto-features.py,
check-sdk-crypto-deps.py, check-signed-artifact-vectors.py,
check-tls-constructors.py, check-pq-bans.py and check-pq-signer-trait.py)
load this module by path, so it works under `python3 -I`.

Mode rules shared by the allowlist gates:

- A finding is covered when the allowlist has a row with the same key and a
  count at least as large as the observed count. An uncovered finding, or the
  excess over the allowlisted count, is `new`.
- An allowlist row whose observed count is lower, or whose path no longer
  exists, is `stale`. Stale rows never fail a mode.
- A row tagged `cutover` is work the cutover must remove. `enforce` fails
  while one remains.
- A malformed register or allowlist, an unknown tag, or a row whose class is
  not in its tag's classes is exit 2 in every mode, including `report`.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import subprocess
import sys
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from types import ModuleType
from typing import TextIO

REPO_ROOT = Path(__file__).resolve().parents[1]
REGISTER_PATH = "spec/security/chio-classical-boundary-register.v1.json"
REGISTER_SCHEMA = "chio.classical_boundary_register.v1"
REGISTER_ROWS = 19
CUTOVER_TAG = "cutover"
MODES = ("report", "ratchet", "enforce")

# Classes the classical-crypto gate detects. The register may only name these.
KNOWN_CLASSES = frozenset(
    {
        "hybrid-kex",
        "ed25519",
        "classical-dh",
        "ecdsa-nist",
        "secp256k1",
        "rsa",
        "frost",
        "bls-pairing",
    }
)

# Files added by the post-quantum gate card. The classical-crypto gate does not
# scan its own patterns.
GATE_FILES = frozenset(
    {
        "scripts/pq_gate_common.py",
        "scripts/check-classical-crypto.py",
        "scripts/check-crypto-features.py",
        "scripts/check-pq-bans.py",
        "scripts/check-pq-signer-trait.py",
        "scripts/check-sdk-crypto-deps.py",
        "scripts/check-signed-artifact-vectors.py",
        "scripts/check-tls-constructors.py",
        "scripts/classical-crypto-allowlist.tsv",
        "scripts/crypto-features-allowlist.tsv",
        "scripts/sdk-crypto-deps-allowlist.tsv",
        "scripts/signed-artifact-vectors-allowlist.tsv",
        "scripts/tls-constructors-allowlist.tsv",
        "scripts/tests/check-classical-crypto.test.py",
        "scripts/tests/check-crypto-features.test.py",
        "scripts/tests/check-pq-bans.test.py",
        "scripts/tests/check-pq-signer-trait.test.py",
        "scripts/tests/check-sdk-crypto-deps.test.py",
        "scripts/tests/check-signed-artifact-vectors.test.py",
        "scripts/tests/check-tls-constructors.test.py",
        ".github/workflows/pq-gates.yml",
        "ci-gates/pq-bans.toml",
        REGISTER_PATH,
    }
)

_TAG_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_REGISTER_KEYS = {"schema", "rows", "residuals"}
_ROW_KEYS = {"row", "tag", "dependency", "controlled_by", "classes"}
_RESIDUAL_KEYS = {"id", "statement"}


class GateError(Exception):
    """Malformed input. Exit 2 in every mode."""


def load_by_path(name: str, path: Path) -> ModuleType:
    """Import a sibling script whose file name is not a module name."""
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise GateError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _non_empty_string(value: object) -> bool:
    return isinstance(value, str) and value.strip() != ""


def load_register(root: Path) -> dict[str, frozenset[str]]:
    """tag -> classes. Raises GateError unless there are exactly 19 rows,
    row numbers 1..19 in order, unique tags, and only known classes."""
    path = root / REGISTER_PATH
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise GateError(f"{REGISTER_PATH}: unreadable register: {error}") from error
    if not isinstance(document, dict) or set(document) != _REGISTER_KEYS:
        raise GateError(f"{REGISTER_PATH}: top-level keys must be {sorted(_REGISTER_KEYS)}")
    if document["schema"] != REGISTER_SCHEMA:
        raise GateError(f"{REGISTER_PATH}: schema must be {REGISTER_SCHEMA}")
    rows = document["rows"]
    if not isinstance(rows, list) or len(rows) != REGISTER_ROWS:
        raise GateError(f"{REGISTER_PATH}: expected exactly {REGISTER_ROWS} rows")
    register: dict[str, frozenset[str]] = {}
    for index, row in enumerate(rows, start=1):
        if not isinstance(row, dict) or set(row) != _ROW_KEYS:
            raise GateError(f"{REGISTER_PATH}: row {index} keys must be {sorted(_ROW_KEYS)}")
        if type(row["row"]) is not int or row["row"] != index:
            raise GateError(f"{REGISTER_PATH}: row {index} is out of order")
        tag = row["tag"]
        if not isinstance(tag, str) or not _TAG_RE.fullmatch(tag) or tag == CUTOVER_TAG:
            raise GateError(f"{REGISTER_PATH}: row {index} has an invalid tag {tag!r}")
        if tag in register:
            raise GateError(f"{REGISTER_PATH}: duplicate tag {tag}")
        if not _non_empty_string(row["dependency"]):
            raise GateError(f"{REGISTER_PATH}: row {index} has no dependency")
        controlled = row["controlled_by"]
        if (
            not isinstance(controlled, list)
            or not controlled
            or not all(_non_empty_string(item) for item in controlled)
        ):
            raise GateError(f"{REGISTER_PATH}: row {index} has no controlled_by list")
        classes = row["classes"]
        if not isinstance(classes, list) or len(set(map(str, classes))) != len(classes):
            raise GateError(f"{REGISTER_PATH}: row {index} classes must be a list of unique names")
        unknown = [item for item in classes if item not in KNOWN_CLASSES]
        if unknown:
            raise GateError(f"{REGISTER_PATH}: row {index} has unknown classes {unknown}")
        register[tag] = frozenset(classes)
    residuals = document["residuals"]
    if not isinstance(residuals, list):
        raise GateError(f"{REGISTER_PATH}: residuals must be a list")
    for residual in residuals:
        if (
            not isinstance(residual, dict)
            or set(residual) != _RESIDUAL_KEYS
            or not _non_empty_string(residual["id"])
            or not _non_empty_string(residual["statement"])
        ):
            raise GateError(f"{REGISTER_PATH}: malformed residual")
    return register


def tracked_files(root: Path, *pathspecs: str) -> list[str]:
    """`git ls-files -z -- <pathspecs>` run in root; sorted repo-relative paths."""
    try:
        result = subprocess.run(
            ["git", "ls-files", "-z", "--", *pathspecs],
            cwd=root,
            capture_output=True,
            check=False,
        )
    except OSError as error:
        raise GateError(f"git ls-files failed: {error}") from error
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", "replace").strip()
        raise GateError(f"git ls-files failed: {message}")
    try:
        names = result.stdout.decode("utf-8").split("\0")
    except UnicodeError as error:
        raise GateError(f"git ls-files returned a path that is not UTF-8: {error}") from error
    return sorted(name for name in names if name)


def has_segment(path: str, *segments: str) -> bool:
    parts = path.split("/")
    return any(segment in parts for segment in segments)


def read_text(root: Path, path: str) -> str | None:
    """File text, or None when the file is not valid UTF-8 or not a file."""
    try:
        return (root / path).read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return None
    except (FileNotFoundError, IsADirectoryError):
        return None
    except OSError as error:
        raise GateError(f"{path}: unreadable: {error}") from error


def read_tsv(path: Path, columns: int, key: int | None = None) -> list[tuple[str, ...]]:
    """Skips blank lines and lines starting with '#'. GateError on a wrong
    column count, a duplicate key or unsorted rows.

    `key` is the number of leading columns that form the row key; it defaults
    to all columns but the last."""
    key_width = columns - 1 if key is None else key
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise GateError(f"{path.name}: unreadable allowlist: {error}") from error
    rows: list[tuple[str, ...]] = []
    seen: set[tuple[str, ...]] = set()
    previous: tuple[str, ...] | None = None
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = tuple(line.split("\t"))
        if len(fields) != columns or any(field == "" or field != field.strip() for field in fields):
            raise GateError(f"{path.name}:{number}: expected {columns} non-empty tab-separated columns")
        row_key = fields[:key_width]
        if row_key in seen:
            raise GateError(f"{path.name}:{number}: duplicate key {' '.join(row_key)}")
        if previous is not None and row_key < previous:
            raise GateError(f"{path.name}:{number}: rows are not sorted")
        seen.add(row_key)
        previous = row_key
        rows.append(fields)
    return rows


def render_tsv(header: list[str], rows: list[tuple[str, ...]]) -> str:
    lines = ["# " + "\t".join(header)]
    lines.extend("\t".join(row) for row in sorted(rows))
    return "\n".join(lines) + "\n"


def parse_count(path: Path, value: str) -> int:
    if not re.fullmatch(r"[1-9][0-9]*", value):
        raise GateError(f"{path.name}: count {value!r} is not a positive integer")
    return int(value)


def check_tag(path: Path, tag: str, register: Mapping[str, frozenset[str]], extra: Iterable[str] = ()) -> None:
    if tag != CUTOVER_TAG and tag not in register and tag not in set(extra):
        raise GateError(f"{path.name}: unknown tag {tag!r}")


def compare_counts(
    observed: Mapping[tuple[str, ...], int],
    allowed: Mapping[tuple[str, ...], int],
) -> tuple[list[str], list[str]]:
    """Return (new, stale) finding lines for count-keyed allowlists."""
    new: list[str] = []
    stale: list[str] = []
    for key in sorted(observed):
        count = observed[key]
        limit = allowed.get(key, 0)
        label = " ".join(key)
        if key not in allowed:
            new.append(f"{label} count={count} (not in allowlist)")
        elif count > limit:
            new.append(f"{label} count={count} allowlisted={limit} (+{count - limit})")
        elif count < limit:
            stale.append(f"{label} count={count} allowlisted={limit}")
    for key in sorted(set(allowed) - set(observed)):
        stale.append(f"{' '.join(key)} count=0 allowlisted={allowed[key]}")
    return new, stale


def compare_keys(
    observed: Iterable[tuple[str, ...]],
    allowed: Iterable[tuple[str, ...]],
) -> tuple[list[str], list[str]]:
    """Return (new, stale) finding lines for presence-keyed allowlists."""
    seen = set(observed)
    listed = set(allowed)
    new = [f"{' '.join(key)} (not in allowlist)" for key in sorted(seen - listed)]
    stale = [f"{' '.join(key)} (no longer observed)" for key in sorted(listed - seen)]
    return new, stale


def parser(description: str) -> argparse.ArgumentParser:
    """--mode {report,ratchet,enforce} (required, no default), --print, --root."""
    result = argparse.ArgumentParser(description=description)
    result.add_argument("--mode", choices=MODES, required=True)
    result.add_argument(
        "--print",
        dest="print_allowlist",
        action="store_true",
        help="write a fresh allowlist to stdout; findings go to stderr",
    )
    result.add_argument("--root", type=Path, default=REPO_ROOT)
    return result


def finish(
    gate: str,
    mode: str,
    new: list[str],
    stale: list[str],
    cutover: int,
    *,
    stale_fails: bool = False,
    stream: TextIO | None = None,
) -> int:
    """Prints one line per new and stale finding and a last line
    `<gate>: mode=<mode> new=<n> stale=<n> cutover=<n>`.
    report: returns 0. ratchet: returns 1 if new. enforce: returns 1 if new or
    cutover > 0. With stale_fails, ratchet and enforce also fail on stale."""
    if mode not in MODES:
        raise GateError(f"unknown mode {mode!r}")
    out = sys.stdout if stream is None else stream
    for line in new:
        print(f"{gate}: new: {line}", file=out)
    for line in stale:
        print(f"{gate}: stale: {line}", file=out)
    print(f"{gate}: mode={mode} new={len(new)} stale={len(stale)} cutover={cutover}", file=out)
    if mode == "report":
        return 0
    failed = bool(new) or (stale_fails and bool(stale))
    if mode == "enforce" and cutover > 0:
        failed = True
    return 1 if failed else 0


def run(gate: str, body: Callable[[], int]) -> int:
    """Run a gate body; GateError becomes exit 2 in every mode."""
    try:
        return body()
    except GateError as error:
        print(f"{gate}: error: {error}", file=sys.stderr)
        return 2
