#!/usr/bin/env python3
"""Report the post-quantum dependency bans in ci-gates/pq-bans.toml.

Runs cargo-deny twice with the bans configuration, once over all edges and
once with --exclude-dev, or reads the saved JSON output of both passes:

    cargo deny --format json --manifest-path Cargo.toml check --config ci-gates/pq-bans.toml bans
    cargo deny --format json --manifest-path Cargo.toml --exclude-dev check --config ci-gates/pq-bans.toml bans

Pass 1: an `unused-wrapper` diagnostic is a stale finding (the wrapper no
longer reaches the banned crate). A `banned` error, and the
`unmatched-wrapper` diagnostic naming the direct parent that is not a
wrapper, are new findings.

Pass 2: the wrappers unused without dev-dependencies but used in pass 1 must
equal the wrappers tagged `dev-only`. Each difference is a stale finding.

Every wrapper line carries a `# cutover` or `# <register tag>` comment, with
` dev-only` appended for a dev-dependency edge. `report` exits 0;
`ratchet` and `enforce` exit 1 on any new or stale finding; `enforce` also
fails while a wrapper is tagged cutover. A malformed configuration is exit 2.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "pq_gate_common", Path(__file__).resolve().with_name("pq_gate_common.py")
)
if _SPEC is None or _SPEC.loader is None:
    raise SystemExit("check-pq-bans: cannot load pq_gate_common.py")
common = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = common
_SPEC.loader.exec_module(common)

GATE = "check-pq-bans"
DEFAULT_CONFIG = "ci-gates/pq-bans.toml"
DEV_ONLY = "dev-only"
BANNED_NAMES = frozenset(
    {
        "ed25519-dalek",
        "p256",
        "p384",
        "frost-ed25519",
        "frost-core",
        "frost-rerandomized",
        "ring",
        "openssl",
        "bls12_381_plus",
        "x25519-dalek",
        "bls12_381",
        "hpke",
        "ml-kem",
    }
)
# deny.toml skips these crates, so cargo-deny only accepts versioned bans.
VERSION_REQUIRED = frozenset({"ed25519-dalek", "p256"})
WRAPPER_LINE = re.compile(r'\s*"([^"]+)",?\s*#\s*([a-z0-9-]+)( dev-only)?\s*')


@dataclass(frozen=True)
class Wrapper:
    line: int
    crate: str
    version: str
    name: str
    tag: str
    dev_only: bool

    def label(self) -> str:
        version = f" {self.version}" if self.version else ""
        return f"{self.crate}{version} wrapper {self.name} ({self.tag}, line {self.line})"


def load_config(root: Path, config: str, register: dict[str, frozenset[str]]) -> dict[int, Wrapper]:
    """Wrapper lines keyed by 1-based line number in the configuration."""
    path = root / config
    try:
        text = path.read_text(encoding="utf-8")
        document = tomllib.loads(text)
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as error:
        raise common.GateError(f"{config}: unreadable: {error}") from error
    bans = document.get("bans")
    entries = bans.get("deny") if isinstance(bans, dict) else None
    if not isinstance(entries, list) or not entries:
        raise common.GateError(f"{config}: no [[bans.deny]] entries")
    if bans.get("skip") or bans.get("skip-tree"):
        raise common.GateError(f"{config}: skips belong in deny.toml, not here")

    names: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            raise common.GateError(f"{config}: a [[bans.deny]] entry has no name")
        if "crate" in entry:
            raise common.GateError(f"{config}: use name and version, not crate, in {entry['name']}")
        version = entry.get("version")
        if version is not None and (not isinstance(version, str) or version.strip() in {"*", ""}):
            raise common.GateError(f"{config}: {entry['name']} has version {version!r}; never use '*'")
        if entry["name"] in VERSION_REQUIRED and version is None:
            raise common.GateError(f"{config}: {entry['name']} needs a version (deny.toml skips it)")
        names.add(entry["name"])
    if names != BANNED_NAMES:
        missing = sorted(BANNED_NAMES - names)
        extra = sorted(names - BANNED_NAMES)
        raise common.GateError(f"{config}: banned names differ (missing {missing}, extra {extra})")

    wrappers: dict[int, Wrapper] = {}
    by_entry: dict[int, list[str]] = {}
    index = -1
    in_wrappers = False
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped == "[[bans.deny]]":
            index += 1
            in_wrappers = False
            continue
        if stripped.startswith("wrappers"):
            if index < 0 or not re.fullmatch(r"wrappers\s*=\s*\[", stripped):
                raise common.GateError(f"{config}:{number}: write one wrapper per line after 'wrappers = ['")
            in_wrappers = True
            continue
        if not in_wrappers:
            continue
        if stripped == "]":
            in_wrappers = False
            continue
        match = WRAPPER_LINE.fullmatch(line)
        if match is None:
            raise common.GateError(f"{config}:{number}: wrapper line needs a '# cutover' or '# <register tag>' comment")
        name, tag, dev = match.groups()
        common.check_tag(path, tag, register)
        entry = entries[index]
        wrappers[number] = Wrapper(number, entry["name"], entry.get("version", ""), name, tag, dev is not None)
        by_entry.setdefault(index, []).append(name)

    if index != len(entries) - 1:
        raise common.GateError(f"{config}: write each ban as a [[bans.deny]] table")
    for position, entry in enumerate(entries):
        if entry.get("wrappers", []) != by_entry.get(position, []):
            raise common.GateError(f"{config}: wrappers of {entry['name']} do not match their tagged lines")
    return wrappers


def run_cargo_deny(root: Path, config: str, exclude_dev: bool) -> str:
    command = ["cargo", "deny", "--format", "json", "--manifest-path", "Cargo.toml"]
    if exclude_dev:
        command.append("--exclude-dev")
    command += ["check", "--config", config, "bans"]
    try:
        result = subprocess.run(command, cwd=root, capture_output=True, text=True, check=False)
    except OSError as error:
        raise common.GateError(f"cannot run cargo deny: {error}") from error
    return result.stderr


def read_saved(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise common.GateError(f"{path}: unreadable cargo-deny output: {error}") from error


@dataclass
class Pass:
    unused: set[int]
    new: list[str]


def parse_pass(label: str, output: str, wrappers: dict[int, Wrapper]) -> Pass:
    result = Pass(set(), [])
    summary = False
    for raw in output.splitlines():
        line = raw.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as error:
            raise common.GateError(f"{label}: malformed cargo-deny JSON: {error}") from error
        fields = item.get("fields") if isinstance(item, dict) else None
        if not isinstance(fields, dict):
            raise common.GateError(f"{label}: cargo-deny JSON without fields")
        if item.get("type") == "summary":
            if not isinstance(fields.get("bans"), dict):
                raise common.GateError(f"{label}: cargo-deny summary has no bans section")
            summary = True
            continue
        if item.get("type") != "diagnostic":
            continue
        code = fields.get("code")
        severity = fields.get("severity")
        message = fields.get("message", "")
        if code == "unused-wrapper":
            labels = fields.get("labels") or []
            numbers = [entry.get("line") for entry in labels if isinstance(entry, dict)]
            if len(numbers) != 1 or numbers[0] not in wrappers:
                raise common.GateError(f"{label}: unused-wrapper diagnostic does not name a wrapper line")
            result.unused.add(numbers[0])
        elif code in {"banned", "unmatched-wrapper"}:
            result.new.append(f"{label}: {code}: {message}")
        elif severity == "error":
            raise common.GateError(f"{label}: unexpected cargo-deny error {code}: {message}")
    if not summary:
        tail = " | ".join(output.strip().splitlines()[-3:])
        raise common.GateError(f"{label}: cargo-deny produced no bans summary: {tail}")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=common.MODES, required=True)
    parser.add_argument("--config", default=DEFAULT_CONFIG)
    parser.add_argument("--all-json", type=Path)
    parser.add_argument("--runtime-json", type=Path)
    parser.add_argument("--root", type=Path, default=common.REPO_ROOT)
    args = parser.parse_args()
    if (args.all_json is None) != (args.runtime_json is None):
        parser.error("--all-json and --runtime-json go together")
    root = args.root.resolve()

    def body() -> int:
        register = common.load_register(root)
        wrappers = load_config(root, args.config, register)
        if args.all_json is not None:
            all_output = read_saved(args.all_json)
            runtime_output = read_saved(args.runtime_json)
        else:
            all_output = run_cargo_deny(root, args.config, exclude_dev=False)
            runtime_output = run_cargo_deny(root, args.config, exclude_dev=True)
        first = parse_pass("all-edges", all_output, wrappers)
        second = parse_pass("exclude-dev", runtime_output, wrappers)

        new = first.new + second.new
        stale = [f"unused-wrapper: {wrappers[number].label()}" for number in sorted(first.unused)]
        dev_unused = second.unused - first.unused
        tagged = {number for number, wrapper in wrappers.items() if wrapper.dev_only}
        for number in sorted(dev_unused - tagged):
            stale.append(f"dev-only edge not tagged dev-only: {wrappers[number].label()}")
        for number in sorted(tagged - dev_unused):
            stale.append(f"tagged dev-only but not a dev-only edge: {wrappers[number].label()}")
        cutover = sum(1 for wrapper in wrappers.values() if wrapper.tag == common.CUTOVER_TAG)
        return common.finish(GATE, args.mode, new, stale, cutover, stale_fails=True)

    return common.run(GATE, body)


if __name__ == "__main__":
    raise SystemExit(main())
