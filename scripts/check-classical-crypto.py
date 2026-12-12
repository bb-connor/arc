#!/usr/bin/env python3
"""Count classical-crypto references per file against the boundary register.

Allowlist: scripts/classical-crypto-allowlist.tsv, `path class count tag`.
The tag is `cutover` (work the cutover removes) or a tag from
spec/security/chio-classical-boundary-register.v1.json whose classes include
the row's class. Specifications, schemas, vectors and prose are out of scope.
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
    raise SystemExit("check-classical-crypto: cannot load pq_gate_common.py")
common = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = common
_SPEC.loader.exec_module(common)

GATE = "check-classical-crypto"
ALLOWLIST = "scripts/classical-crypto-allowlist.tsv"
HEADER = ["path", "class", "count", "tag"]

SCAN_ROOTS = (
    "crates",
    "sdks",
    "xtask",
    "tests",
    "formal",
    "fuzz",
    "bench",
    "examples",
    "tools",
    "integrations",
    "contracts",
    "labs",
    "arena",
    "scripts",
    ".github",
)
SKIPPED_SUFFIXES = frozenset(
    {
        ".json",
        ".jsonl",
        ".ndjson",
        ".md",
        ".mdx",
        ".lock",
        ".snap",
        ".txt",
        ".svg",
        ".png",
        ".hex",
        ".bin",
        ".pem",
        ".der",
        ".wasm",
        ".sum",
    }
)


def _bounded(term: str) -> str:
    return rf"(?<![A-Za-z0-9])(?:{term})(?![A-Za-z0-9])"


HYBRID = re.compile(r"x25519mlkem768|secp256r1mlkem768|secp384r1mlkem1024", re.IGNORECASE)
CLASSES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(pattern, re.IGNORECASE))
    for name, pattern in (
        ("ed25519", r"ed25519|eddsa|curve25519|ed448"),
        ("classical-dh", r"x25519|x448|ecdh|diffie|ffdhe|" + _bounded("hpke")),
        (
            "ecdsa-nist",
            r"ecdsa|"
            + _bounded(r"p-?(?:256|384|521)")
            + r"|secp(?:256|384|521)r1|prime256v1|"
            + _bounded(r"es(?:256|384|512)"),
        ),
        ("secp256k1", r"secp256k1|" + _bounded("k256") + "|" + _bounded("es256k") + "|ecrecover"),
        (
            "rsa",
            _bounded("rsa") + "|" + _bounded(r"rs(?:256|384|512)") + "|" + _bounded(r"ps(?:256|384|512)"),
        ),
        ("frost", r"frost"),
        ("bls-pairing", r"bls12|" + _bounded("blst") + "|" + _bounded("bbs") + "|" + _bounded("kzg")),
    )
)

# Lowercase substrings that every class pattern needs. A file or line without
# any of them cannot match, which keeps the scan fast.
LITERALS = (
    "mlkem", "ed25519", "eddsa", "curve25519", "ed448", "x25519", "x448", "ecdh",
    "diffie", "ffdhe", "hpke", "ecdsa", "p256", "p-256", "p384", "p-384", "p521",
    "p-521", "secp", "prime256v1", "es256", "es384", "es512", "k256", "ecrecover",
    "rsa", "rs256", "rs384", "rs512", "ps256", "ps384", "ps512", "frost", "bls12",
    "blst", "bbs", "kzg",
)


def may_match(text: str) -> bool:
    lowered = text.lower()
    return any(literal in lowered for literal in LITERALS)


# Seed tags for keys not yet in the allowlist. A prefix is a directory or one
# exact file. First match wins; everything else is `cutover`. The owner moves
# rows to register tags by hand, and --print keeps a tag once it is committed.
#
# The seeds are narrow on purpose (second-reviewer ruling):
# - Sigstore verification in chio-attest-verify is not a TEE quote chain, and
#   Rekor is deleted in the cutover, so it stays cutover.
# - In chio-custody-hw only the App Attest and Play Integrity verifiers are a
#   boundary (register row 7), and only the passkey verifier is WebAuthn
#   (row 6). Capability minting with classical backends is deleted.
# - In chio-federation-transport-iroh the Ed25519 key may only be the endpoint
#   address (D2(d)), so only identity.rs is seeded. Admission, catch-up, the
#   lanes and the examples move to PeerAuthV1 and ExemptDsse.
SEEDS: tuple[tuple[tuple[str, ...], frozenset[str], str], ...] = (
    (
        (
            "contracts/",
            "crates/economy/chio-settle/",
            "crates/economy/chio-anchor/",
            "crates/economy/chio-web3/",
            "crates/economy/chio-web3-bindings/",
        ),
        frozenset({"secp256k1"}),
        "chain-account-secp256k1",
    ),
    (("crates/economy/chio-link/",), frozenset({"secp256k1"}), "oracle-price-feed"),
    (
        ("crates/trust/chio-attest-verify/src/sigstore/",),
        frozenset({"ecdsa-nist", "rsa"}),
        common.CUTOVER_TAG,
    ),
    (
        (
            "crates/trust/chio-attest-verify/",
            "crates/trust/chio-tee/",
            "crates/trust/chio-tee-frame/",
        ),
        frozenset({"ecdsa-nist", "rsa"}),
        "tee-quote-chain",
    ),
    (
        (
            "crates/trust/chio-custody-hw/src/attestation/app_attest.rs",
            "crates/trust/chio-custody-hw/src/attestation/google_root.rs",
            "crates/trust/chio-custody-hw/src/attestation/play_integrity.rs",
            "crates/trust/chio-custody-hw/tests/attestation_app_attest.rs",
            "crates/trust/chio-custody-hw/tests/attestation_play_integrity.rs",
        ),
        frozenset({"ecdsa-nist", "rsa"}),
        "mobile-app-attest",
    ),
    (("crates/trust/chio-custody-hw/src/verifier.rs",), frozenset({"ecdsa-nist"}), "webauthn-es256"),
    (
        ("crates/trust/chio-federation-transport-iroh/src/identity.rs",),
        frozenset({"ed25519"}),
        "iroh-endpoint-ed25519",
    ),
)


def line_classes(line: str) -> list[str]:
    """Classes one line matches. The hybrid group names are matched first and
    removed so that `X25519MLKEM768` does not also count as classical DH."""
    found: list[str] = []
    if HYBRID.search(line):
        found.append("hybrid-kex")
        line = HYBRID.sub(" ", line)
    found.extend(name for name, pattern in CLASSES if pattern.search(line))
    return found


def in_scan_set(path: str) -> bool:
    if common.has_segment(path, "third_party") or path in common.GATE_FILES:
        return False
    return Path(path).suffix.lower() not in SKIPPED_SUFFIXES


def observe(root: Path) -> dict[tuple[str, str], int]:
    observed: dict[tuple[str, str], int] = {}
    for path in common.tracked_files(root, *SCAN_ROOTS):
        if not in_scan_set(path):
            continue
        text = common.read_text(root, path)
        if text is None or not may_match(text):
            continue
        for line in text.splitlines():
            if not may_match(line):
                continue
            for name in line_classes(line):
                observed[(path, name)] = observed.get((path, name), 0) + 1
    return observed


def seed_tag(path: str, name: str) -> str:
    for prefixes, classes, tag in SEEDS:
        if path.startswith(prefixes) and name in classes:
            return tag
    return common.CUTOVER_TAG


def load_allowlist(root: Path, register: dict[str, frozenset[str]]) -> dict[tuple[str, str], tuple[int, str]]:
    path = root / ALLOWLIST
    allowed: dict[tuple[str, str], tuple[int, str]] = {}
    known = {name for name, _ in CLASSES} | {"hybrid-kex"}
    for file_path, name, count, tag in common.read_tsv(path, 4, key=2):
        if name not in known:
            raise common.GateError(f"{path.name}: unknown class {name!r} for {file_path}")
        common.check_tag(path, tag, register)
        if tag != common.CUTOVER_TAG and name not in register[tag]:
            raise common.GateError(f"{path.name}: class {name} of {file_path} is not in the classes of {tag}")
        allowed[(file_path, name)] = (common.parse_count(path, count), tag)
    return allowed


def main() -> int:
    args = common.parser(__doc__ or GATE).parse_args()
    root = args.root.resolve()

    def body() -> int:
        register = common.load_register(root)
        allowed = load_allowlist(root, register)
        observed = observe(root)
        new, stale = common.compare_counts(observed, {key: value[0] for key, value in allowed.items()})
        cutover = sum(1 for _, tag in allowed.values() if tag == common.CUTOVER_TAG)
        stream = None
        if args.print_allowlist:
            rows = [
                (path, name, str(count), allowed[(path, name)][1] if (path, name) in allowed else seed_tag(path, name))
                for (path, name), count in observed.items()
            ]
            sys.stdout.write(common.render_tsv(HEADER, rows))
            stream = sys.stderr
        return common.finish(GATE, args.mode, new, stale, cutover, stream=stream)

    return common.run(GATE, body)


if __name__ == "__main__":
    raise SystemExit(main())
