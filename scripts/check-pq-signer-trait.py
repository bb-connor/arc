#!/usr/bin/env python3
"""Keep the deterministic `signature::Signer` trait out of non-KAT code.

RustCrypto `signature::Signer` on `ml-dsa` and `slh-dsa` keys signs
deterministically (master plan D3). Production code calls the hedged entry
points (`RandomizedSigner`, `try_sign_with_context`, `sign_randomized`).

Scan set: tracked *.rs under crates, xtask, tests, bench, examples, sdks and
fuzz. A file is in scope when it mentions `ml_dsa` or `slh_dsa`. Exempt: any
path with a segment named `kat` or `chio-pq-crosscheck`, and files named
`kat.rs` or `*_kat.rs`.

There is no allowlist. `report` prints findings and exits 0; `ratchet` and
`enforce` exit 1 on any finding.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "pq_gate_common", Path(__file__).resolve().with_name("pq_gate_common.py")
)
if _SPEC is None or _SPEC.loader is None:
    raise SystemExit("check-pq-signer-trait: cannot load pq_gate_common.py")
common = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = common
_SPEC.loader.exec_module(common)

GATE = "check-pq-signer-trait"
SCAN_ROOTS = ("crates", "xtask", "tests", "bench", "examples", "sdks", "fuzz")
SCOPE = re.compile(r"\b(ml_dsa|slh_dsa)\b")
KINDS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "signer-trait-import",
        re.compile(r"\bsignature::(\{[^}]*)?\b(Signer|DigestSigner|MultipartSigner)\b"),
    ),
    ("signer-trait-bound", re.compile(r"\b(impl|dyn)\s+Signer\s*<|:\s*Signer\s*<")),
    ("signer-method-call", re.compile(r"\.(try_)?sign\(")),
)


def exempt(path: str) -> bool:
    name = Path(path).name
    return (
        common.has_segment(path, "kat", "chio-pq-crosscheck", "third_party")
        or name == "kat.rs"
        or name.endswith("_kat.rs")
    )


def scan(path: str, text: str) -> list[str]:
    if not SCOPE.search(text):
        return []
    findings: list[str] = []
    for number, line in enumerate(text.splitlines(), start=1):
        for kind, pattern in KINDS:
            if pattern.search(line):
                findings.append(f"{path}:{number} {kind}: {line.strip()}")
    return findings


def main() -> int:
    parser = common.parser(__doc__ or GATE)
    args = parser.parse_args()
    if args.print_allowlist:
        parser.error("this gate has no allowlist")
    root = args.root.resolve()

    def body() -> int:
        findings: list[str] = []
        for path in common.tracked_files(root, *SCAN_ROOTS):
            if not path.endswith(".rs") or exempt(path):
                continue
            text = common.read_text(root, path)
            if text is not None:
                findings.extend(scan(path, text))
        return common.finish(GATE, args.mode, findings, [], 0)

    return common.run(GATE, body)


if __name__ == "__main__":
    raise SystemExit(main())
