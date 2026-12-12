#!/usr/bin/env python3
"""Check the post-quantum cutover frontier on project/pq-cutover and project/pq-contracts.

The frontier file lists the workspace packages the cutover has finished.
`run` fails when one of their commands fails; `beyond` and the marker
counts report on everything else. See ci-gates/pq-cutover-frontier.toml.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

SCHEMA = "chio.pq_cutover_frontier.v1"
DEFAULT_FRONTIER = "ci-gates/pq-cutover-frontier.toml"
KANI_MANIFEST = ".kani/harnesses.toml"
KANI_RUNNER = "scripts/run-kani-manifest.sh"
BASELINE = "scripts/pq-cutover-ignore-baseline.tsv"

TOP_LEVEL_KEYS = {"schema", "crate"}
ROW_KEYS = {"name", "wave", "commands"}
REQUIRED_ROW_KEYS = {"name", "wave"}
CARGO_VERBS = ("test", "check", "build", "clippy")
WAVE_PATTERN = re.compile(r"[a-z0-9][a-z0-9.-]*")

MARKER_ROOTS = ("crates", "xtask", "tests", "formal", "fuzz", "bench", "examples", "sdks")
WAVE_8 = "pq-cutover-wave-8"
FREEZE = "pq-cutover-freeze"
MARKER = re.compile(
    r'#\[ignore\s*=\s*"(' + WAVE_8 + "|" + FREEZE + r'): [^"]+"\]'
)
IGNORE_START = re.compile(r"#\[ignore\b")
NO_PACKAGE = "(no package)"


class FrontierError(Exception):
    """The frontier file or the workspace cannot be read or is invalid."""


class CargoUnavailable(Exception):
    """cargo could not be started or did not answer."""


@dataclass(frozen=True)
class Row:
    name: str
    wave: str
    commands: tuple[str, ...]


# ---------------------------------------------------------------------------
# Frontier file


def command_errors(name: str, index: int, command: object) -> list[str]:
    where = f"crate {name!r} command {index}"
    if not isinstance(command, str):
        return [f"{where}: must be a string"]
    if not any(command.startswith(f"cargo {verb} ") for verb in CARGO_VERBS):
        allowed = ", ".join(f"'cargo {verb} '" for verb in CARGO_VERBS)
        return [f"{where}: must start with one of {allowed}: {command!r}"]
    try:
        argv = shlex.split(command)
    except ValueError as error:
        return [f"{where}: cannot be split: {error}"]
    errors = []
    names_crate = False
    position = 2
    # Arguments after `--` belong to the test binary, not to cargo.
    while position < len(argv) and argv[position] != "--":
        token = argv[position]
        if token == "-p" and position + 1 < len(argv) and argv[position + 1] == name:
            names_crate = True
            position += 2
            continue
        if token in ("-p", "--package") or token.startswith("--package=") or (
            token.startswith("-p") and token != "-p"
        ):
            errors.append(f"{where}: selects a package other than -p {name}: {command!r}")
        elif token in ("--workspace", "--all"):
            errors.append(f"{where}: must not build the whole workspace: {command!r}")
        position += 1
    if not names_crate:
        errors.append(f"{where}: must name the row's crate with -p {name}: {command!r}")
    return errors


def parse_frontier(path: Path) -> tuple[list[Row], list[str]]:
    """Parse the frontier file and check every rule that needs no cargo."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return [], [f"{path}: missing"]
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as error:
        return [], [f"{path}: unreadable: {error}"]

    errors: list[str] = []
    unknown = sorted(set(data) - TOP_LEVEL_KEYS)
    if unknown:
        errors.append(f"unknown top-level keys: {unknown}")
    if data.get("schema") != SCHEMA:
        errors.append(f"schema must be {SCHEMA!r}, found {data.get('schema')!r}")
    raw_rows = data.get("crate", [])
    if not isinstance(raw_rows, list):
        return [], errors + ["`crate` must be an array of tables"]

    rows: list[Row] = []
    for index, raw in enumerate(raw_rows):
        if not isinstance(raw, dict):
            errors.append(f"crate row {index}: must be a table")
            continue
        unknown = sorted(set(raw) - ROW_KEYS)
        if unknown:
            errors.append(f"crate row {index}: unknown keys: {unknown}")
        missing = sorted(REQUIRED_ROW_KEYS - set(raw))
        if missing:
            errors.append(f"crate row {index}: missing keys: {missing}")
            continue
        name = raw["name"]
        wave = raw["wave"]
        if not isinstance(name, str) or not name:
            errors.append(f"crate row {index}: name must be a non-empty string")
            continue
        if not isinstance(wave, str) or not WAVE_PATTERN.fullmatch(wave):
            errors.append(f"crate {name!r}: wave must be a non-empty card id like 'w1a'")
        if "commands" in raw:
            commands = raw["commands"]
            if not isinstance(commands, list) or not commands:
                errors.append(f"crate {name!r}: commands must be a non-empty array")
                commands = []
            elif len(set(map(str, commands))) != len(commands):
                errors.append(f"crate {name!r}: duplicate command")
            for position, command in enumerate(commands):
                errors.extend(command_errors(name, position, command))
            row_commands = tuple(c for c in commands if isinstance(c, str))
        else:
            row_commands = (f"cargo test -p {name}",)
        rows.append(Row(name=name, wave=wave if isinstance(wave, str) else "", commands=row_commands))

    seen: set[str] = set()
    for row in rows:
        if row.name in seen:
            errors.append(f"duplicate crate row: {row.name!r}")
        seen.add(row.name)
    names = [row.name for row in rows]
    for before, after in zip(names, names[1:]):
        if before > after:
            errors.append(f"rows are not sorted by name: {before!r} comes before {after!r}")
    return rows, errors


def workspace_packages(root: Path) -> dict[str, str]:
    """Map each workspace member's package id to its name."""
    try:
        result = subprocess.run(
            ["cargo", "metadata", "--no-deps", "--format-version", "1"],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as error:
        raise CargoUnavailable(f"cargo metadata could not start: {error}") from error
    if result.returncode != 0:
        raise CargoUnavailable(f"cargo metadata failed: {result.stderr.strip()}")
    try:
        metadata = json.loads(result.stdout)
        return {package["id"]: package["name"] for package in metadata["packages"]}
    except (ValueError, KeyError, TypeError) as error:
        raise CargoUnavailable(f"cargo metadata output unreadable: {error}") from error


def workspace_members(root: Path) -> list[str]:
    return sorted(set(workspace_packages(root).values()))


def load_frontier(args: argparse.Namespace, *, members: list[str] | None) -> list[Row]:
    rows, errors = parse_frontier(frontier_path(args))
    if members is not None:
        known = set(members)
        errors.extend(
            f"crate {row.name!r} is not a workspace member" for row in rows if row.name not in known
        )
    if errors:
        raise FrontierError("\n".join(errors))
    return rows


def frontier_path(args: argparse.Namespace) -> Path:
    path = Path(args.frontier)
    return path if path.is_absolute() else args.root / path


# ---------------------------------------------------------------------------
# Subcommands


def cmd_validate(args: argparse.Namespace) -> int:
    rows = load_frontier(args, members=workspace_members(args.root))
    print(f"frontier: valid rows={len(rows)}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    rows = load_frontier(args, members=workspace_members(args.root))
    if not rows:
        print("frontier: empty")
        return 0
    commands = 0
    failed = 0
    for row in rows:
        for command in row.commands:
            commands += 1
            print(f"RUN {row.name}: {command}", flush=True)
            try:
                code = subprocess.run(shlex.split(command), cwd=args.root, check=False).returncode
            except OSError as error:
                print(f"error: {command}: {error}", file=sys.stderr, flush=True)
                code = 1
            verdict = "PASS" if code == 0 else "FAIL"
            failed += code != 0
            print(f"{verdict} {row.name}: {command}", flush=True)
    print(f"frontier: crates={len(rows)} commands={commands} failed={failed}")
    return 1 if failed else 0


COULD_NOT_COMPILE = re.compile(r"error: could not compile `([^`]+)`")
BUILD_SCRIPT_FAILED = re.compile(r"error: failed to run custom build command for `(\S+) v")


def cmd_beyond(args: argparse.Namespace) -> int:
    ids = workspace_packages(args.root)
    rows = load_frontier(args, members=sorted(set(ids.values())))

    try:
        check = subprocess.run(
            [
                "cargo", "check", "--workspace", "--all-targets", "--keep-going",
                "--message-format", "json",
            ],
            cwd=args.root,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as error:
        raise CargoUnavailable(f"cargo check could not start: {error}") from error

    built: set[str] = set()
    broken: set[str] = set()
    for line in check.stdout.splitlines():
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if not isinstance(message, dict):
            continue
        name = ids.get(message.get("package_id", ""))
        if name is None:
            continue
        reason = message.get("reason")
        if reason == "compiler-artifact":
            built.add(name)
        elif reason == "compiler-message":
            body = message.get("message")
            if isinstance(body, dict) and body.get("level") == "error":
                broken.add(name)
    members = set(ids.values())
    for pattern in (COULD_NOT_COMPILE, BUILD_SCRIPT_FAILED):
        broken.update(name for name in pattern.findall(check.stderr) if name in members)

    def status(name: str) -> str:
        if name in broken:
            return "broken"
        if name in built:
            return "compiles"
        return "blocked"

    frontier = {row.name for row in rows}
    counts = {"compiles": 0, "broken": 0, "blocked": 0}
    for name in sorted(members):
        state = status(name)
        if name in frontier:
            if state != "compiles":
                print(f"FRONTIER-{state.upper()} {name}")
            continue
        counts[state] += 1
        print(f"{state} {name}")
    print(
        f"beyond: compiles={counts['compiles']} broken={counts['broken']} "
        f"blocked={counts['blocked']}"
    )
    return 0


# ---------------------------------------------------------------------------
# Ignore markers


@dataclass(frozen=True)
class Ignore:
    line: int
    text: str
    marker: str | None
    malformed: bool


ATTRIBUTE_LIMIT = 1000


def attribute_text(source: str, start: int) -> str:
    """Return the `#[ignore ...]` attribute that begins at `start`.

    The closing bracket is the first `]` outside a string literal. Without
    one nearby, the rest of the line stands in for the attribute.
    """
    end = min(len(source), start + ATTRIBUTE_LIMIT)
    position = start + len("#[ignore")
    in_string = False
    while position < end:
        char = source[position]
        if in_string and char == "\\":
            position += 2
            continue
        if char == '"':
            in_string = not in_string
        elif char == "]" and not in_string:
            return source[start : position + 1]
        position += 1
    line_end = source.find("\n", start)
    return source[start : line_end if line_end != -1 else len(source)]


def scan_ignores(source: str) -> list[Ignore]:
    found = []
    for match in IGNORE_START.finditer(source):
        text = attribute_text(source, match.start())
        line = source.count("\n", 0, match.start()) + 1
        marked = MARKER.fullmatch(text)
        if marked:
            found.append(Ignore(line, text, marked.group(1), False))
        else:
            found.append(Ignore(line, text, None, "pq-cutover" in text))
    return found


def package_name(manifest: Path) -> str | None:
    try:
        text = manifest.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None
    try:
        package = tomllib.loads(text).get("package")
    except tomllib.TOMLDecodeError:
        # Template manifests may not parse; fall back to the table header.
        if not re.search(r"^\s*\[package\]\s*$", text, re.M):
            return None
        name = re.search(r'^\s*name\s*=\s*"([^"]+)"', text.split("[package]", 1)[1], re.M)
        return name.group(1) if name else manifest.parent.name
    if not isinstance(package, dict):
        return None
    name = package.get("name")
    return name if isinstance(name, str) else manifest.parent.name


def tracked_rust_files(root: Path) -> list[str]:
    try:
        result = subprocess.run(
            ["git", "ls-files", "-z", "--", *MARKER_ROOTS],
            cwd=root,
            capture_output=True,
            check=False,
        )
    except OSError as error:
        raise FrontierError(f"git ls-files could not start: {error}") from error
    if result.returncode != 0:
        raise FrontierError(f"git ls-files failed: {result.stderr.decode(errors='replace').strip()}")
    names = result.stdout.decode("utf-8").split("\0")
    return sorted(name for name in names if name.endswith(".rs"))


def owner_of(root: Path, rel: str, cache: dict[Path, str | None]) -> str:
    directory = (root / rel).parent
    chain = []
    while True:
        if directory in cache:
            owner = cache[directory]
            break
        chain.append(directory)
        manifest = directory / "Cargo.toml"
        owner = package_name(manifest) if manifest.is_file() else None
        if owner is not None or directory == root or root not in directory.parents:
            break
        directory = directory.parent
    for visited in chain:
        cache[visited] = owner
    return owner or NO_PACKAGE


def read_baseline(path: Path) -> dict[str, int]:
    baseline: dict[str, int] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        raise FrontierError(f"{path}: missing") from None
    for number, line in enumerate(lines, 1):
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) != 2 or not parts[1].isdigit() or parts[0] in baseline:
            raise FrontierError(f"{path}:{number}: expected one 'path<TAB>count' row per file")
        baseline[parts[0]] = int(parts[1])
    return baseline


def cmd_markers(args: argparse.Namespace) -> int:
    root = args.root
    per_crate: dict[str, dict[str, int]] = {}
    unmarked: dict[str, int] = {}
    malformed: list[str] = []
    cache: dict[Path, str | None] = {}
    for rel in tracked_rust_files(root):
        try:
            source = (root / rel).read_text(encoding="utf-8")
        except (OSError, UnicodeError) as error:
            raise FrontierError(f"{rel}: unreadable: {error}") from error
        for ignore in scan_ignores(source):
            if ignore.malformed:
                malformed.append(f"MALFORMED {rel}:{ignore.line}: {ignore.text}")
            elif ignore.marker is None:
                unmarked[rel] = unmarked.get(rel, 0) + 1
            else:
                counts = per_crate.setdefault(owner_of(root, rel, cache), {WAVE_8: 0, FREEZE: 0})
                counts[ignore.marker] += 1

    for line in malformed:
        print(line, file=sys.stderr)

    if args.print_baseline:
        print("# path<TAB>count of #[ignore] attributes without a pq-cutover marker,")
        print("# taken at the first commit of project/pq-cutover. Written once; not regenerated.")
        for rel in sorted(unmarked):
            print(f"{rel}\t{unmarked[rel]}")
        return 1 if malformed else 0

    baseline = read_baseline(root / BASELINE)
    above = []
    for rel in sorted(unmarked):
        allowed = baseline.get(rel, 0)
        if unmarked[rel] > allowed:
            above.append(f"ABOVE-BASELINE {rel}: unmarked={unmarked[rel]} baseline={allowed}")
    for line in above:
        print(line, file=sys.stderr)

    wave_8 = sum(counts[WAVE_8] for counts in per_crate.values())
    freeze = sum(counts[FREEZE] for counts in per_crate.values())
    for crate in sorted(per_crate):
        counts = per_crate[crate]
        print(f"{crate} wave-8={counts[WAVE_8]} freeze={counts[FREEZE]}")
    print(f"markers: wave-8={wave_8} freeze={freeze} crates={len(per_crate)}")
    if malformed or above:
        return 1
    if args.require_zero and (wave_8 or freeze):
        return 1
    return 0


# ---------------------------------------------------------------------------
# Kani


def pr_harnesses(root: Path) -> list[tuple[str, str]]:
    path = root / KANI_MANIFEST
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as error:
        raise FrontierError(f"{path}: unreadable: {error}") from error
    entries = data.get("harness", [])
    if not isinstance(entries, list):
        raise FrontierError(f"{path}: `harness` must be an array of tables")
    found = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or not isinstance(entry.get("crate"), str) or not isinstance(
            entry.get("harness"), str
        ):
            raise FrontierError(f"{path}: harness {index} lacks a crate or harness name")
        if entry.get("lane") == "pr":
            found.append((entry["crate"], entry["harness"]))
    return found


def cmd_kani(args: argparse.Namespace) -> int:
    rows = load_frontier(args, members=None)
    frontier = [row.name for row in rows]
    harnesses = pr_harnesses(args.root)
    on_frontier = 0
    for crate, harness in harnesses:
        state = "frontier" if crate in frontier else "pending"
        on_frontier += state == "frontier"
        print(f"{state} {crate}::{harness}")
    print(f"kani: frontier={on_frontier} pending={len(harnesses) - on_frontier}", flush=True)
    if args.mode == "list":
        return 0

    crates = [name for name in frontier if any(crate == name for crate, _ in harnesses)]
    if not crates:
        print("kani: nothing on the frontier")
        return 0
    failed = 0
    for crate in crates:
        command = ["bash", KANI_RUNNER, "--lane", "pr", "--crate", crate]
        try:
            code = subprocess.run(command, cwd=args.root, check=False).returncode
        except OSError as error:
            print(f"error: {' '.join(command)}: {error}", file=sys.stderr, flush=True)
            code = 1
        failed += code != 0
        print(f"{'PASS' if code == 0 else 'FAIL'} kani {crate}", flush=True)
    print(f"kani: crates={len(crates)} failed={failed}")
    return 1 if failed else 0


def cmd_complete(args: argparse.Namespace) -> int:
    members = workspace_members(args.root)
    rows = load_frontier(args, members=members)
    frontier = {row.name for row in rows}
    missing = [name for name in members if name not in frontier]
    for name in missing:
        print(f"missing {name}")
    print(f"complete: members={len(members)} frontier={len(frontier)} missing={len(missing)}")
    return 1 if missing else 0


# ---------------------------------------------------------------------------


def parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--frontier", default=DEFAULT_FRONTIER)
    common.add_argument("--root", type=Path, default=Path.cwd())

    top = argparse.ArgumentParser(description=__doc__)
    commands = top.add_subparsers(dest="command", required=True)
    commands.add_parser("validate", parents=[common]).set_defaults(handler=cmd_validate)
    commands.add_parser("run", parents=[common]).set_defaults(handler=cmd_run)
    commands.add_parser("beyond", parents=[common]).set_defaults(handler=cmd_beyond)
    markers = commands.add_parser("markers", parents=[common])
    markers.add_argument("--require-zero", action="store_true")
    markers.add_argument("--print-baseline", action="store_true")
    markers.set_defaults(handler=cmd_markers)
    kani = commands.add_parser("kani", parents=[common])
    mode = kani.add_mutually_exclusive_group(required=True)
    mode.add_argument("--list", dest="mode", action="store_const", const="list")
    mode.add_argument("--run", dest="mode", action="store_const", const="run")
    kani.set_defaults(handler=cmd_kani)
    commands.add_parser("complete", parents=[common]).set_defaults(handler=cmd_complete)
    return top


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    args.root = args.root.resolve()
    try:
        return args.handler(args)
    except FrontierError as error:
        for line in str(error).splitlines():
            print(f"frontier: {line}", file=sys.stderr)
        # An invalid frontier file or an unreadable input is exit 2.
        return 2
    except CargoUnavailable as error:
        print(f"frontier: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
