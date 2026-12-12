#!/usr/bin/env python3
"""Self-test for scripts/check-classical-crypto.py."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = "scripts/check-classical-crypto.py"
SUPPORT = (
    SCRIPT,
    "scripts/pq_gate_common.py",
    "spec/security/chio-classical-boundary-register.v1.json",
)
ALLOWLIST = "scripts/classical-crypto-allowlist.tsv"
HEADER = "# path\tclass\tcount\ttag\n"


class ClassicalCryptoGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="chio-classical-crypto-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for rel in SUPPORT:
            target = self.root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / rel, target)
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        self.allow([])

    def write(self, rel: str, text: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def allow(self, rows: list[tuple[str, str, int, str]]) -> None:
        body = "".join(f"{path}\t{name}\t{count}\t{tag}\n" for path, name, count, tag in sorted(rows))
        self.write(ALLOWLIST, HEADER + body)

    def run_gate(self, *args: str) -> subprocess.CompletedProcess[str]:
        subprocess.run(["git", "add", "-A"], cwd=self.root, check=True)
        return subprocess.run(
            [sys.executable, "-I", SCRIPT, *args],
            cwd=self.root,
            capture_output=True,
            text=True,
            check=False,
        )

    def printed(self) -> list[list[str]]:
        result = self.run_gate("--mode", "report", "--print")
        self.assertEqual(result.returncode, 0, result.stderr)
        return [line.split("\t") for line in result.stdout.splitlines() if not line.startswith("#")]

    def summary(self, result: subprocess.CompletedProcess[str]) -> str:
        return result.stdout.strip().splitlines()[-1]

    def test_report_mode_exits_zero_with_new_findings(self) -> None:
        self.write("crates/demo/src/lib.rs", "use ed25519_dalek::SigningKey;\n")
        result = self.run_gate("--mode", "report")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("new: crates/demo/src/lib.rs ed25519 count=1", result.stdout)
        self.assertEqual(
            self.summary(result), "check-classical-crypto: mode=report new=1 stale=0 cutover=0"
        )

    def test_ratchet_fails_on_new_file_and_on_count_increase(self) -> None:
        self.write("crates/demo/src/lib.rs", "use ed25519_dalek::SigningKey;\n")
        self.allow([("crates/demo/src/lib.rs", "ed25519", 1, "cutover")])
        self.assertEqual(self.run_gate("--mode", "ratchet").returncode, 0)

        self.write("crates/other/src/lib.rs", "let alg = \"RS256\";\n")
        result = self.run_gate("--mode", "ratchet")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("new: crates/other/src/lib.rs rsa count=1 (not in allowlist)", result.stdout)

        (self.root / "crates/other/src/lib.rs").unlink()
        self.write("crates/demo/src/lib.rs", "use ed25519_dalek::SigningKey;\nlet k: Ed25519Key;\n")
        result = self.run_gate("--mode", "ratchet")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("crates/demo/src/lib.rs ed25519 count=2 allowlisted=1 (+1)", result.stdout)

    def test_ratchet_passes_on_lower_count_and_prints_stale(self) -> None:
        self.write("crates/demo/src/lib.rs", "use ed25519_dalek::SigningKey;\n")
        self.allow(
            [
                ("crates/demo/src/lib.rs", "ed25519", 3, "cutover"),
                ("crates/gone/src/lib.rs", "rsa", 1, "cutover"),
            ]
        )
        result = self.run_gate("--mode", "ratchet")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("stale: crates/demo/src/lib.rs ed25519 count=1 allowlisted=3", result.stdout)
        self.assertIn("stale: crates/gone/src/lib.rs rsa count=0 allowlisted=1", result.stdout)
        self.assertIn("new=0 stale=2", self.summary(result))

    def test_enforce_fails_while_a_cutover_row_remains(self) -> None:
        self.write("crates/demo/src/lib.rs", "use ed25519_dalek::SigningKey;\n")
        self.allow([("crates/demo/src/lib.rs", "ed25519", 1, "cutover")])
        self.assertEqual(self.run_gate("--mode", "ratchet").returncode, 0)
        result = self.run_gate("--mode", "enforce")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("cutover=1", self.summary(result))

    def test_enforce_passes_with_only_register_tagged_rows(self) -> None:
        path = "crates/trust/chio-federation-transport-iroh/src/lib.rs"
        self.write(path, "// iroh endpoint key is Ed25519, an addressing label\n")
        self.allow([(path, "ed25519", 1, "iroh-endpoint-ed25519")])
        result = self.run_gate("--mode", "enforce")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_unknown_tag_is_exit_2_in_report_mode(self) -> None:
        self.write("crates/demo/src/lib.rs", "use ed25519_dalek::SigningKey;\n")
        self.allow([("crates/demo/src/lib.rs", "ed25519", 1, "not-a-register-tag")])
        result = self.run_gate("--mode", "report")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("unknown tag", result.stderr)

    def test_class_outside_tag_classes_is_exit_2(self) -> None:
        self.write("crates/demo/src/lib.rs", "let alg = \"RS256\";\n")
        self.allow([("crates/demo/src/lib.rs", "rsa", 1, "iroh-endpoint-ed25519")])
        result = self.run_gate("--mode", "report")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("not in the classes of iroh-endpoint-ed25519", result.stderr)

    def test_register_must_have_nineteen_ordered_rows(self) -> None:
        register_path = self.root / "spec/security/chio-classical-boundary-register.v1.json"
        original = json.loads(register_path.read_text(encoding="utf-8"))
        self.assertEqual(self.run_gate("--mode", "report").returncode, 0)

        short = dict(original, rows=original["rows"][:-1])
        register_path.write_text(json.dumps(short), encoding="utf-8")
        result = self.run_gate("--mode", "report")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("exactly 19 rows", result.stderr)

        rows = list(original["rows"])
        rows[0], rows[1] = rows[1], rows[0]
        register_path.write_text(json.dumps(dict(original, rows=rows)), encoding="utf-8")
        result = self.run_gate("--mode", "report")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("out of order", result.stderr)

        rows = [dict(row) for row in original["rows"]]
        rows[3]["classes"] = ["md5"]
        register_path.write_text(json.dumps(dict(original, rows=rows)), encoding="utf-8")
        self.assertEqual(self.run_gate("--mode", "report").returncode, 2)

    def test_hybrid_group_name_is_not_counted_as_classical_dh(self) -> None:
        self.write("crates/hybrid/src/lib.rs", "const GROUP: NamedGroup = NamedGroup::X25519MLKEM768;\n")
        self.write("crates/both/src/lib.rs", "offer(X25519MLKEM768, X25519);\n")
        rows = {(row[0], row[1]): row[2] for row in self.printed()}
        self.assertEqual(rows, {
            ("crates/hybrid/src/lib.rs", "hybrid-kex"): "1",
            ("crates/both/src/lib.rs", "hybrid-kex"): "1",
            ("crates/both/src/lib.rs", "classical-dh"): "1",
        })

    def test_short_terms_need_word_boundaries(self) -> None:
        self.write(
            "crates/demo/src/lib.rs",
            "let s = String::new();\n"
            "// the header is parsable\n"
            "const ALG: &str = \"ES256K\";\n"
            "let caps = Caps::new(); // bbsized? no: abbs\n",
        )
        rows = {(row[0], row[1]): row[2] for row in self.printed()}
        self.assertEqual(rows, {("crates/demo/src/lib.rs", "secp256k1"): "1"})

        self.write("crates/demo/src/lib.rs", "const ALG: &str = \"ES256\";\nuse p256::ecdsa;\n")
        rows = {(row[0], row[1]): row[2] for row in self.printed()}
        self.assertEqual(rows, {("crates/demo/src/lib.rs", "ecdsa-nist"): "2"})

    def test_print_keeps_existing_tags_and_seeds_new_rows(self) -> None:
        self.write("crates/registry/src/lib.rs", "verify_ecdsa(sig);\nverify_ecdsa(other);\n")
        self.write("crates/trust/chio-custody-hw/src/verifier.rs", "use p256::PublicKey;\n")
        self.write("crates/economy/chio-link/src/feed.rs", "ecrecover(digest, sig)\n")
        self.write("crates/plain/src/lib.rs", "let alg = \"RS256\";\n")
        self.write("crates/trust/chio-custody-hw/src/attestation/app_attest.rs", "verify_es256(x5c)\n")
        self.write("crates/trust/chio-custody-hw/src/mint.rs", "// P-256 backend\n")
        self.write("crates/trust/chio-attest-verify/src/sigstore/tests.rs", "PKCS_ECDSA_P256_SHA256\n")
        self.write("crates/trust/chio-attest-verify/src/tdx.rs", "ecdsa quote\n")
        self.write("crates/trust/chio-federation-transport-iroh/src/identity.rs", "Ed25519 endpoint id\n")
        self.write("crates/trust/chio-federation-transport-iroh/src/admission.rs", "Ed25519 admission\n")
        self.allow([("crates/registry/src/lib.rs", "ecdsa-nist", 1, "registry-provenance")])
        printed = {(row[0], row[1]): (row[2], row[3]) for row in self.printed()}
        self.assertEqual(printed, {
            ("crates/trust/chio-custody-hw/src/attestation/app_attest.rs", "ecdsa-nist"): ("1", "mobile-app-attest"),
            ("crates/trust/chio-custody-hw/src/mint.rs", "ecdsa-nist"): ("1", "cutover"),
            ("crates/trust/chio-attest-verify/src/sigstore/tests.rs", "ecdsa-nist"): ("1", "cutover"),
            ("crates/trust/chio-attest-verify/src/tdx.rs", "ecdsa-nist"): ("1", "tee-quote-chain"),
            ("crates/trust/chio-federation-transport-iroh/src/identity.rs", "ed25519"): ("1", "iroh-endpoint-ed25519"),
            ("crates/trust/chio-federation-transport-iroh/src/admission.rs", "ed25519"): ("1", "cutover"),
            ("crates/registry/src/lib.rs", "ecdsa-nist"): ("2", "registry-provenance"),
            ("crates/trust/chio-custody-hw/src/verifier.rs", "ecdsa-nist"): ("1", "webauthn-es256"),
            ("crates/economy/chio-link/src/feed.rs", "secp256k1"): ("1", "oracle-price-feed"),
            ("crates/plain/src/lib.rs", "rsa"): ("1", "cutover"),
        })

    def test_scan_set_skips_prose_third_party_and_gate_files(self) -> None:
        self.write("crates/demo/README.md", "Ed25519 everywhere\n")
        self.write("crates/demo/vectors.json", "{\"alg\": \"ed25519\"}\n")
        self.write("crates/third_party/x/src/lib.rs", "ed25519\n")
        self.write("docs/notes.rs", "ed25519\n")
        (self.root / "crates/demo/blob.rs").write_bytes(b"\xff\xfe ed25519\n")
        self.assertEqual(self.printed(), [])


if __name__ == "__main__":
    unittest.main()
