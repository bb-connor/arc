#!/usr/bin/env python3
"""Self-test for scripts/check-tls-constructors.py."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "scripts" / "check-tls-constructors.py"


class TlsConstructorGate(unittest.TestCase):
    def run_gate(self, files: dict[str, str]) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            for path, text in files.items():
                target = root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text, encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            return subprocess.run(
                [sys.executable, "-I", str(GATE), "--root", str(root)],
                capture_output=True,
                text=True,
            )

    def assert_finds(self, line: str, kind: str) -> None:
        result = self.run_gate({"crates/x/chio-x/src/lib.rs": f"fn f() {{\n    {line}\n}}\n"})
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(f"crates/x/chio-x/src/lib.rs:2: {kind}:", result.stdout)

    def test_finds_client_and_server_builders(self) -> None:
        self.assert_finds("let c = rustls::ClientConfig::builder();", "rustls-config")
        self.assert_finds("let s = ServerConfig::builder_with_provider(p);", "rustls-config")
        self.assert_finds("let s = X::builder_with_protocol_versions(&[]);", "rustls-config")

    def test_finds_an_aliased_builder(self) -> None:
        self.assert_finds("let c = StockClient::builder_with_provider(p);", "rustls-config")

    def test_finds_stock_and_default_providers(self) -> None:
        self.assert_finds("let p = aws_lc_rs::default_provider();", "rustls-provider")
        self.assert_finds("let _ = provider.install_default();", "rustls-provider")

    def test_finds_dangerous(self) -> None:
        self.assert_finds("let c = b.dangerous().with_custom_certificate_verifier(v);", "tls-opt-out")

    def test_chio_tls_directory_is_exempt(self) -> None:
        result = self.run_gate(
            {"crates/security/chio-tls/src/client.rs": "fn f() { ClientConfig::builder(); }\n"}
        )
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_test_paths_are_exempt(self) -> None:
        line = "fn f() { ClientConfig::builder(); }\n"
        for path in (
            "crates/x/chio-x/tests/refusal.rs",
            "crates/x/chio-x/src/tests.rs",
            "crates/x/chio-x/src/transport_tests.rs",
        ):
            result = self.run_gate({path: line})
            self.assertEqual(result.returncode, 0, f"{path}: {result.stdout}")

    def test_cfg_test_module_is_exempt_and_code_after_it_is_not(self) -> None:
        text = (
            "#[cfg(all(test, unix))]\n"
            "mod tests {\n"
            "    fn f() { ClientConfig::builder(); }\n"
            "}\n"
            "fn g() { ServerConfig::builder(); }\n"
        )
        result = self.run_gate({"crates/x/chio-x/src/lib.rs": text})
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("lib.rs:5: rustls-config:", result.stdout)
        self.assertNotIn("lib.rs:3:", result.stdout)

    def test_test_module_declaration_does_not_hide_later_code(self) -> None:
        text = "#[cfg(test)]\nmod tests;\nfn g() { ServerConfig::builder(); }\n"
        result = self.run_gate({"crates/x/chio-x/src/lib.rs": text})
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("lib.rs:3: rustls-config:", result.stdout)

    def test_comments_are_ignored(self) -> None:
        result = self.run_gate(
            {"crates/x/chio-x/src/lib.rs": "// ClientConfig::builder() lives in chio-tls\n"}
        )
        self.assertEqual(result.returncode, 0, result.stdout)


if __name__ == "__main__":
    unittest.main()
