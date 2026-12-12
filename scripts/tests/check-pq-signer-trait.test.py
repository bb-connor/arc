#!/usr/bin/env python3
"""Self-test for scripts/check-pq-signer-trait.py."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = "scripts/check-pq-signer-trait.py"
SUPPORT = (SCRIPT, "scripts/pq_gate_common.py")
SCOPE = "use ml_dsa::MlDsa87;\n"


class SignerTraitGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="chio-pq-signer-trait-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for rel in SUPPORT:
            target = self.root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / rel, target)
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)

    def write(self, rel: str, text: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def run_gate(self, mode: str = "report") -> subprocess.CompletedProcess[str]:
        subprocess.run(["git", "add", "-A"], cwd=self.root, check=True)
        return subprocess.run(
            [sys.executable, "-I", SCRIPT, "--mode", mode],
            cwd=self.root,
            capture_output=True,
            text=True,
            check=False,
        )

    def findings(self) -> list[str]:
        result = self.run_gate("report")
        self.assertEqual(result.returncode, 0, result.stderr)
        prefix = "check-pq-signer-trait: new: "
        return [line[len(prefix):] for line in result.stdout.splitlines() if line.startswith(prefix)]

    def kinds(self) -> list[str]:
        return [finding.split(" ")[1].rstrip(":") for finding in self.findings()]

    def test_file_without_ml_dsa_or_slh_dsa_is_out_of_scope(self) -> None:
        self.write("crates/demo/src/lib.rs", "use signature::Signer;\nlet s = key.sign(msg);\n// ml-dsa in prose\n")
        self.assertEqual(self.findings(), [])
        self.assertEqual(self.run_gate("enforce").returncode, 0)

    def test_signer_import_is_found_in_brace_and_path_forms(self) -> None:
        self.write(
            "crates/demo/src/lib.rs",
            SCOPE
            + "use ml_dsa::signature::Signer;\n"
            + "use signature::{Keypair, Signer};\n"
            + "use slh_dsa::signature::{DigestSigner, Verifier};\n"
            + "use signature::MultipartSigner;\n",
        )
        self.assertEqual(self.kinds(), ["signer-trait-import"] * 4)
        self.assertTrue(self.findings()[0].startswith("crates/demo/src/lib.rs:2 "))

    def test_signer_bound_is_found(self) -> None:
        self.write(
            "crates/demo/src/lib.rs",
            SCOPE
            + "fn a(key: &impl Signer<Signature>) {}\n"
            + "fn b(key: Box<dyn Signer<Signature>>) {}\n"
            + "fn c<K>(key: K) where K: Signer<Signature> {}\n",
        )
        self.assertEqual(self.kinds(), ["signer-trait-bound"] * 3)

    def test_sign_and_try_sign_calls_are_found(self) -> None:
        self.write(
            "crates/demo/src/lib.rs",
            SCOPE + "let a = key.sign(msg);\nlet b = key.try_sign(msg)?;\n",
        )
        self.assertEqual(self.kinds(), ["signer-method-call"] * 2)

    def test_hedged_entry_points_do_not_match(self) -> None:
        self.write(
            "crates/demo/src/lib.rs",
            SCOPE
            + "use signature::RandomizedSigner;\n"
            + "use ml_dsa::signature::{RandomizedSigner, Verifier};\n"
            + "fn a(key: &impl RandomizedSigner<Signature>) {}\n"
            + "let a = key.try_sign_with_context(msg, ctx, &mut rng)?;\n"
            + "let b = key.sign_randomized(msg, &mut rng);\n"
            + "let c = key.try_sign_with_rng(&mut rng, msg)?;\n",
        )
        self.assertEqual(self.findings(), [])

    def test_kat_paths_and_crosscheck_crate_are_exempt(self) -> None:
        body = SCOPE + "use signature::Signer;\nlet s = key.sign(msg);\n"
        for rel in (
            "crates/demo/src/kat/mod.rs",
            "crates/demo/src/kat.rs",
            "crates/demo/tests/ml_dsa_kat.rs",
            "crates/tooling/chio-pq-crosscheck/src/lib.rs",
            "docs/examples/not_scanned.rs",
        ):
            self.write(rel, body)
        self.assertEqual(self.findings(), [])
        self.write("crates/demo/src/katalog.rs", body)
        self.assertEqual(len(self.findings()), 2)

    def test_report_exits_zero_and_enforce_exits_one(self) -> None:
        self.write("crates/demo/src/lib.rs", SCOPE + "let s = key.sign(msg);\n")
        report = self.run_gate("report")
        self.assertEqual(report.returncode, 0, report.stderr)
        self.assertIn("mode=report new=1", report.stdout)
        self.assertEqual(self.run_gate("ratchet").returncode, 1)
        enforce = self.run_gate("enforce")
        self.assertEqual(enforce.returncode, 1)
        self.assertIn("crates/demo/src/lib.rs:2 signer-method-call: let s = key.sign(msg);", enforce.stdout)


if __name__ == "__main__":
    unittest.main()
