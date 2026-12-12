#!/usr/bin/env python3
"""Self-test for scripts/check-tls-constructors.py."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = "scripts/check-tls-constructors.py"
SUPPORT = (
    SCRIPT,
    "scripts/pq_gate_common.py",
    "spec/security/chio-classical-boundary-register.v1.json",
)
ALLOWLIST = "scripts/tls-constructors-allowlist.tsv"
HEADER = "# path\tkind\tcount\tprofile\n"
SOURCE = "crates/demo/src/lib.rs"
GOOD_SQLX = 'sqlx = { version = "0.8.6", default-features = false, features = ["tls-rustls-aws-lc-rs", "postgres"] }\n'


class TlsConstructorsGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="chio-tls-constructors-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for rel in SUPPORT:
            target = self.root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / rel, target)
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        self.write(ALLOWLIST, HEADER)
        self.write("Cargo.toml", "[workspace]\nmembers = []\n[workspace.dependencies]\n" + GOOD_SQLX)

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

    def printed(self) -> set[tuple[str, str, str, str]]:
        result = self.run_gate("--mode", "report", "--print")
        self.assertEqual(result.returncode, 0, result.stderr)
        return {tuple(line.split("\t")) for line in result.stdout.splitlines() if not line.startswith("#")}

    def assert_kind(self, kind: str, *lines: str) -> None:
        self.write(SOURCE, "".join(line + "\n" for line in lines) + "let unrelated = 1;\n")
        self.assertEqual(self.printed(), {(SOURCE, kind, str(len(lines)), "cutover")})

    def test_finds_rustls_config(self) -> None:
        self.assert_kind(
            "rustls-config",
            "let c = rustls::ClientConfig::builder()",
            "let s = ServerConfig::builder_with_provider(provider)",
            "ClientConfig::builder_with_protocol_versions(&[&TLS13])",
        )

    def test_finds_rustls_provider(self) -> None:
        self.assert_kind(
            "rustls-provider",
            "let p = CryptoProvider::get_default();",
            "let p = aws_lc_rs::default_provider();",
            "provider.install_default().ok();",
        )

    def test_finds_reqwest_client(self) -> None:
        self.assert_kind(
            "reqwest-client",
            "let c = reqwest::Client::new();",
            "let c = reqwest::blocking::ClientBuilder::new()",
            "let c = Client::builder()",
            "let c = ClientBuilder::new()",
        )

    def test_finds_ureq_agent(self) -> None:
        self.assert_kind(
            "ureq-agent",
            "let a = ureq::Agent::new_with_defaults();",
            "let a = AgentBuilder::new().build();",
            "let a = Agent::config_builder().build();",
        )

    def test_finds_tokio_rustls(self) -> None:
        self.assert_kind(
            "tokio-rustls",
            "let c = TlsConnector::from(Arc::new(config));",
            "let a = TlsAcceptor::from(Arc::new(config));",
        )

    def test_finds_quic_endpoint(self) -> None:
        self.assert_kind(
            "quic-endpoint",
            "let ep = Endpoint::builder().bind().await?;",
            "let q = QuicClientConfig::try_from(tls)?;",
        )

    def test_finds_sqlx_tls(self) -> None:
        self.write(SOURCE, "let o = PgConnectOptions::new().ssl_mode(PgSslMode::Require);\nlet m = MySqlSslMode::Required;\n")
        self.assertEqual(self.printed(), {(SOURCE, "sqlx-tls", "2", "external")})

    def test_finds_native_tls(self) -> None:
        self.assert_kind(
            "native-tls",
            "let c = native_tls::TlsConnector::new()?;",
            "use openssl::ssl::SslConnector;",
        )

    def test_finds_tls_opt_out(self) -> None:
        self.assert_kind(
            "tls-opt-out",
            ".danger_accept_invalid_certs(true)",
            "config.dangerous().set_certificate_verifier(v);",
            ".use_preconfigured_tls(cfg)",
            ".use_rustls_tls()",
        )

    def test_chio_tls_directory_is_exempt(self) -> None:
        self.write("crates/net/chio-tls/src/lib.rs", "let c = rustls::ClientConfig::builder();\n")
        self.write("crates/chio-tls/tests/handshake.rs", "let p = aws_lc_rs::default_provider();\n")
        self.write("docs/example.rs", "let c = reqwest::Client::new();\n")
        self.assertEqual(self.printed(), set())

    def test_print_marks_test_paths_as_test(self) -> None:
        line = "let c = reqwest::Client::new();\n"
        for rel in ("crates/a/tests/it.rs", "crates/a/benches/b.rs", "crates/a/src/client_tests.rs",
                    "crates/a/src/tests.rs", "tests/e2e.rs", "crates/a/src/lib.rs"):
            self.write(rel, line)
        profiles = {row[0]: row[3] for row in self.printed()}
        self.assertEqual(profiles, {
            "crates/a/tests/it.rs": "test",
            "crates/a/benches/b.rs": "test",
            "crates/a/src/client_tests.rs": "test",
            "crates/a/src/tests.rs": "test",
            "tests/e2e.rs": "test",
            "crates/a/src/lib.rs": "cutover",
        })

    def test_enforce_fails_on_cutover_rows_only(self) -> None:
        self.write(SOURCE, "let c = reqwest::Client::new();\n")
        for profile, code in (("chio", 0), ("external", 0), ("test", 0), ("cutover", 1)):
            self.write(ALLOWLIST, HEADER + f"{SOURCE}\treqwest-client\t1\t{profile}\n")
            result = self.run_gate("--mode", "enforce")
            self.assertEqual(result.returncode, code, f"{profile}: {result.stdout}{result.stderr}")
        self.write(ALLOWLIST, HEADER + f"{SOURCE}\treqwest-client\t1\tbrowser\n")
        self.assertEqual(self.run_gate("--mode", "report").returncode, 2)

    def test_sqlx_tls_rows_print_as_external_and_pass_enforce(self) -> None:
        rel = "crates/store/src/tests.rs"
        self.write(rel, "let o = PgConnectOptions::new();\n")
        rows = self.printed()
        self.assertEqual(rows, {(rel, "sqlx-tls", "1", "external")})
        self.write(ALLOWLIST, HEADER + f"{rel}\tsqlx-tls\t1\texternal\n")
        result = self.run_gate("--mode", "enforce")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_sqlx_without_aws_lc_provider_feature_is_a_finding(self) -> None:
        self.write("Cargo.toml", '[workspace.dependencies]\nsqlx = { version = "0.8.6", features = ["postgres"] }\n')
        self.write("crates/store/Cargo.toml", '[package]\nname = "store"\n[dependencies]\nsqlx = { workspace = true }\n')
        self.write("crates/other/Cargo.toml", '[package]\nname = "other"\n[dependencies]\nsqlx = "0.8.6"\n')
        self.write("crates/core/Cargo.toml", '[package]\nname = "core"\n[dependencies]\n'
                   'sqlx = { package = "sqlx-core", version = "0.8.6", features = ["migrate"] }\n')
        self.assertEqual(self.printed(), {
            ("Cargo.toml", "sqlx-provider", "1", "cutover"),
            ("crates/other/Cargo.toml", "sqlx-provider", "1", "cutover"),
        })

    def test_sqlx_with_a_second_tls_feature_is_a_finding(self) -> None:
        self.write("Cargo.toml", '[workspace.dependencies]\nsqlx = { version = "0.8.6", features = '
                   '["runtime-tokio-rustls", "tls-rustls-aws-lc-rs", "postgres"] }\n')
        self.write("crates/store/Cargo.toml", '[package]\nname = "store"\n[dependencies]\n'
                   'sqlx = { workspace = true, features = ["tls-rustls-ring-webpki"] }\n')
        self.write("crates/fine/Cargo.toml", '[package]\nname = "fine"\n[dependencies]\n'
                   'sqlx = { workspace = true, features = ["macros"] }\n')
        self.assertEqual(self.printed(), {
            ("Cargo.toml", "sqlx-provider", "1", "cutover"),
            ("crates/store/Cargo.toml", "sqlx-provider", "1", "cutover"),
        })


if __name__ == "__main__":
    unittest.main()
