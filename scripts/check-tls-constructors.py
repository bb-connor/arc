#!/usr/bin/env python3
"""Find TLS configuration built outside chio-tls.

Scan set: tracked *.rs under crates, xtask, tests, bench, examples, sdks and
fuzz. A path with a segment named chio-tls is exempt. Each matching line
counts once per kind.

sqlx is the one third-party crate allowlisted by name (master plan D1,
register row 17): `sqlx-tls` rows print with profile `external`. In exchange
every sqlx dependency entry must select the aws-lc-rs rustls provider; each
manifest that does not is a `sqlx-provider` finding.

Allowlist: scripts/tls-constructors-allowlist.tsv, `path kind count profile`.
Profile is `chio`, `external`, `test` or `cutover`; `enforce` fails on any
cutover row.
"""

from __future__ import annotations

import importlib.util
import re
import sys
import tomllib
from collections.abc import Iterator
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "pq_gate_common", Path(__file__).resolve().with_name("pq_gate_common.py")
)
if _SPEC is None or _SPEC.loader is None:
    raise SystemExit("check-tls-constructors: cannot load pq_gate_common.py")
common = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = common
_SPEC.loader.exec_module(common)

GATE = "check-tls-constructors"
ALLOWLIST = "scripts/tls-constructors-allowlist.tsv"
HEADER = ["path", "kind", "count", "profile"]
SCAN_ROOTS = ("crates", "xtask", "tests", "bench", "examples", "sdks", "fuzz")
EXEMPT_SEGMENT = "chio-tls"
PROFILES = ("chio", "external", "test", common.CUTOVER_TAG)

KINDS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (kind, re.compile(pattern))
    for kind, pattern in (
        (
            "rustls-config",
            r"(Client|Server)Config::(builder|builder_with_provider|builder_with_protocol_versions|new)\b",
        ),
        ("rustls-provider", r"CryptoProvider::|default_provider\(|install_default\("),
        (
            "reqwest-client",
            r"reqwest::(blocking::)?Client(Builder)?::(new|builder)\(|\bClient::builder\(\)|\bClientBuilder::new\(\)",
        ),
        (
            "ureq-agent",
            r"ureq::(Agent|AgentBuilder|agent|builder)\b|\bAgentBuilder::new|Agent::config_builder|Agent::new_with",
        ),
        ("tokio-rustls", r"Tls(Connector|Acceptor)::from"),
        ("quic-endpoint", r"Endpoint::builder|Quic(Client|Server)Config"),
        ("sqlx-tls", r"PgConnectOptions|PgSslMode|MySqlSslMode|\bssl_mode\("),
        ("native-tls", r"native_tls::|openssl::ssl::"),
        (
            "tls-opt-out",
            r"danger_accept_invalid|\.dangerous\(\)|use_preconfigured_tls|use_rustls_tls|use_native_tls",
        ),
    )
)
SQLX_PROVIDER = "sqlx-provider"
ALL_KINDS = frozenset({kind for kind, _ in KINDS} | {SQLX_PROVIDER})
SQLX_REQUIRED = "tls-rustls-aws-lc-rs"
SQLX_FORBIDDEN = "runtime-tokio-rustls"
DEPENDENCY_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")


def scan_source(path: str, text: str) -> dict[tuple[str, str], int]:
    found: dict[tuple[str, str], int] = {}
    for line in text.splitlines():
        for kind, pattern in KINDS:
            if pattern.search(line):
                found[(path, kind)] = found.get((path, kind), 0) + 1
    return found


def sqlx_entries(manifest: dict) -> Iterator[tuple[str, object]]:
    """(table label, sqlx dependency spec) for every sqlx entry."""
    tables: list[tuple[str, object]] = [(table, manifest.get(table)) for table in DEPENDENCY_TABLES]
    workspace = manifest.get("workspace")
    if isinstance(workspace, dict):
        tables.append(("workspace.dependencies", workspace.get("dependencies")))
    targets = manifest.get("target")
    if isinstance(targets, dict):
        for target, body in targets.items():
            if isinstance(body, dict):
                tables.extend((f"target.{target}.{table}", body.get(table)) for table in DEPENDENCY_TABLES)
    for label, table in tables:
        if not isinstance(table, dict):
            continue
        for key, spec in table.items():
            package = spec.get("package") if isinstance(spec, dict) else None
            if (package if isinstance(package, str) else key) == "sqlx":
                yield label, spec


def sqlx_provider_ok(path: str, spec: object) -> bool:
    """A full entry must select the aws-lc-rs provider and nothing else. A
    `workspace = true` entry inherits the root entry and may only add
    features that select no other TLS backend."""
    if isinstance(spec, str):
        return False
    if not isinstance(spec, dict):
        raise common.GateError(f"{path}: malformed sqlx dependency")
    features = spec.get("features", [])
    if not isinstance(features, list) or not all(isinstance(item, str) for item in features):
        raise common.GateError(f"{path}: sqlx features is not a list of strings")
    other_tls = [item for item in features if item.startswith("tls-") and item != SQLX_REQUIRED]
    if other_tls or SQLX_FORBIDDEN in features:
        return False
    return spec.get("workspace") is True or SQLX_REQUIRED in features


def observe(root: Path) -> dict[tuple[str, str], int]:
    observed: dict[tuple[str, str], int] = {}
    for path in common.tracked_files(root, *SCAN_ROOTS):
        if not path.endswith(".rs") or common.has_segment(path, EXEMPT_SEGMENT, "third_party"):
            continue
        text = common.read_text(root, path)
        if text is None:
            continue
        observed.update(scan_source(path, text))
    for path in common.tracked_files(root, "Cargo.toml", "**/Cargo.toml"):
        if Path(path).name != "Cargo.toml" or common.has_segment(path, "third_party"):
            continue
        text = common.read_text(root, path)
        if text is None:
            raise common.GateError(f"{path}: not readable as UTF-8")
        try:
            manifest = tomllib.loads(text)
        except tomllib.TOMLDecodeError as error:
            raise common.GateError(f"{path}: invalid TOML: {error}") from error
        if any(not sqlx_provider_ok(path, spec) for _, spec in sqlx_entries(manifest)):
            observed[(path, SQLX_PROVIDER)] = 1
    return observed


def is_test_path(path: str) -> bool:
    rooted = "/" + path
    return (
        "/tests/" in rooted
        or "/benches/" in rooted
        or rooted.endswith("_tests.rs")
        or rooted.endswith("/tests.rs")
    )


def default_profile(path: str, kind: str) -> str:
    if kind == "sqlx-tls":
        return "external"
    if kind != SQLX_PROVIDER and is_test_path(path):
        return "test"
    return common.CUTOVER_TAG


def load_allowlist(root: Path) -> dict[tuple[str, str], tuple[int, str]]:
    path = root / ALLOWLIST
    allowed: dict[tuple[str, str], tuple[int, str]] = {}
    for file_path, kind, count, profile in common.read_tsv(path, 4, key=2):
        if kind not in ALL_KINDS:
            raise common.GateError(f"{path.name}: unknown kind {kind!r} for {file_path}")
        if profile not in PROFILES:
            raise common.GateError(f"{path.name}: unknown profile {profile!r} for {file_path}")
        allowed[(file_path, kind)] = (common.parse_count(path, count), profile)
    return allowed


def main() -> int:
    args = common.parser(__doc__ or GATE).parse_args()
    root = args.root.resolve()

    def body() -> int:
        common.load_register(root)
        allowed = load_allowlist(root)
        observed = observe(root)
        new, stale = common.compare_counts(observed, {key: value[0] for key, value in allowed.items()})
        cutover = sum(1 for _, profile in allowed.values() if profile == common.CUTOVER_TAG)
        stream = None
        if args.print_allowlist:
            rows = [
                (path, kind, str(count), allowed[(path, kind)][1] if (path, kind) in allowed else default_profile(path, kind))
                for (path, kind), count in observed.items()
            ]
            sys.stdout.write(common.render_tsv(HEADER, rows))
            stream = sys.stderr
        return common.finish(GATE, args.mode, new, stale, cutover, stream=stream)

    return common.run(GATE, body)


if __name__ == "__main__":
    raise SystemExit(main())
