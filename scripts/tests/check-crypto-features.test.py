#!/usr/bin/env python3
"""Self-test for scripts/check-crypto-features.py."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = "scripts/check-crypto-features.py"
SUPPORT = (
    SCRIPT,
    "scripts/pq_gate_common.py",
    "spec/security/chio-classical-boundary-register.v1.json",
)
ALLOWLIST = "scripts/crypto-features-allowlist.tsv"
HEADER = "# path\tkind\tname\tcount\n"
MANIFEST = "crates/demo/Cargo.toml"
PACKAGE = '[package]\nname = "demo"\nversion = "0.1.0"\n\n'


class CryptoFeaturesGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="chio-crypto-features-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for rel in SUPPORT:
            target = self.root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / rel, target)
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        self.write(ALLOWLIST, HEADER)

    def write(self, rel: str, text: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def run_gate(self, *args: str) -> subprocess.CompletedProcess[str]:
        subprocess.run(["git", "add", "-A"], cwd=self.root, check=True)
        return subprocess.run(
            [sys.executable, "-I", SCRIPT, *args],
            cwd=self.root,
            capture_output=True,
            text=True,
            check=False,
        )

    def rows(self, manifest: str) -> set[tuple[str, str, str]]:
        self.write(MANIFEST, PACKAGE + manifest)
        result = self.run_gate("--mode", "report", "--print")
        self.assertEqual(result.returncode, 0, result.stderr)
        found = set()
        for line in result.stdout.splitlines():
            if line.startswith("#"):
                continue
            path, kind, name, count = line.split("\t")
            self.assertEqual(path, MANIFEST)
            found.add((kind, name, count))
        return found

    def test_declared_pq_fips_and_tls_ring_features_are_found(self) -> None:
        rows = self.rows('[features]\npq = []\npq-kat = []\nfips = []\ntls-ring = []\nstd = []\n')
        self.assertEqual(rows, {
            ("banned-feature-decl", "pq", "1"),
            ("banned-feature-decl", "pq-kat", "1"),
            ("banned-feature-decl", "fips", "1"),
            ("banned-feature-decl", "tls-ring", "1"),
        })

    def test_forwarded_feature_reference_is_found(self) -> None:
        rows = self.rows(
            '[features]\nfull = ["chio-core-types/pq-kat", "dep?/fips", "serde/std", "dep:pq"]\n'
        )
        self.assertEqual(rows, {
            ("banned-feature-ref", "chio-core-types/pq-kat", "1"),
            ("banned-feature-ref", "dep?/fips", "1"),
        })

    def test_dependency_features_list_reference_is_found(self) -> None:
        rows = self.rows(
            '[dependencies]\niroh = { version = "1", features = ["tls-ring"] }\n'
            '[target.\'cfg(unix)\'.dependencies]\nlc = { version = "1", features = ["fips"] }\n'
            '[workspace.dependencies]\ncore = { version = "1", features = ["pq", "std"] }\n'
            '[dev-dependencies]\nother = { version = "1", features = ["pq-kat"] }\n'
        )
        self.assertEqual(rows, {
            ("banned-feature-ref", "iroh/tls-ring", "1"),
            ("banned-feature-ref", "lc/fips", "1"),
            ("banned-feature-ref", "core/pq", "1"),
            ("banned-feature-ref", "other/pq-kat", "1"),
        })

    def test_kat_in_dev_dependencies_is_allowed(self) -> None:
        rows = self.rows(
            '[dev-dependencies]\nchio-core = { path = "../core", features = ["kat"] }\n'
            '[target.\'cfg(unix)\'.dev-dependencies]\nchio-core-types = { path = "../t", features = ["kat"] }\n'
            '[features]\nkat-tests = ["chio-core/kat"]\n'
        )
        self.assertEqual(rows, set())

    def test_kat_in_dependencies_or_default_is_a_finding(self) -> None:
        rows = self.rows(
            '[dependencies]\nchio-core = { path = "../core", features = ["kat"] }\n'
            '[build-dependencies]\nchio-gen = { path = "../gen", features = ["kat"] }\n'
            '[features]\ndefault = ["chio-core-types/kat"]\n'
        )
        self.assertEqual(rows, {
            ("kat-outside-dev", "chio-core/kat", "1"),
            ("kat-outside-dev", "chio-gen/kat", "1"),
            ("kat-outside-dev", "chio-core-types/kat", "1"),
        })

    def test_enforce_requires_an_empty_allowlist(self) -> None:
        self.write(MANIFEST, PACKAGE + "[features]\nstd = []\n")
        self.assertEqual(self.run_gate("--mode", "enforce").returncode, 0)

        self.write(MANIFEST, PACKAGE + "[features]\npq = []\n")
        self.assertEqual(self.run_gate("--mode", "report").returncode, 0)
        self.assertEqual(self.run_gate("--mode", "ratchet").returncode, 1)
        self.write(ALLOWLIST, HEADER + f"{MANIFEST}\tbanned-feature-decl\tpq\t1\n")
        self.assertEqual(self.run_gate("--mode", "ratchet").returncode, 0)
        result = self.run_gate("--mode", "enforce")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("cutover=1", result.stdout)

    def test_malformed_allowlist_is_exit_2(self) -> None:
        self.write(MANIFEST, PACKAGE)
        self.write(ALLOWLIST, HEADER + f"{MANIFEST}\tbanned-feature-decl\tpq\n")
        self.assertEqual(self.run_gate("--mode", "report").returncode, 2)
        self.write(ALLOWLIST, HEADER + f"{MANIFEST}\tsomething-else\tpq\t1\n")
        self.assertEqual(self.run_gate("--mode", "report").returncode, 2)


if __name__ == "__main__":
    unittest.main()
