#!/usr/bin/env python3
"""Self-test for scripts/check-sdk-crypto-deps.py."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = "scripts/check-sdk-crypto-deps.py"
SUPPORT = (
    SCRIPT,
    "scripts/pq_gate_common.py",
    "spec/security/chio-classical-boundary-register.v1.json",
)
ALLOWLIST = "scripts/sdk-crypto-deps-allowlist.tsv"
HEADER = "# path\tecosystem\tpackage\tclass\ttag\n"


class SdkCryptoDepsGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="chio-sdk-crypto-deps-")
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

    def rows(self, rel: str, text: str) -> set[tuple[str, str, str, str]]:
        self.write(rel, text)
        result = self.run_gate("--mode", "report", "--print")
        self.assertEqual(result.returncode, 0, result.stderr)
        found = set()
        for line in result.stdout.splitlines():
            if line.startswith("#"):
                continue
            path, ecosystem, package, found_class, tag = line.split("\t")
            self.assertEqual(path, rel)
            self.assertEqual(tag, "cutover")
            found.add((ecosystem, package, found_class, tag))
        return {(e, p, c) for e, p, c, _ in found}

    def test_extracts_package_json(self) -> None:
        rows = self.rows(
            "sdks/ts/package.json",
            '{"dependencies": {"tweetnacl": "1"}, "devDependencies": {"jose": "5"},'
            ' "peerDependencies": {"@noble/curves": "1"}, "optionalDependencies": {"left-pad": "1"}}',
        )
        self.assertEqual(rows, {("npm", "tweetnacl", "denied"), ("npm", "jose", "review"),
                                ("npm", "@noble/curves", "denied")})

    def test_extracts_pyproject(self) -> None:
        rows = self.rows(
            "sdks/py/pyproject.toml",
            '[project]\nname = "demo"\ndependencies = ["PyNaCl>=1.5", "httpx"]\n'
            '[project.optional-dependencies]\njwt = ["PyJWT[crypto]>=2"]\n'
            '[dependency-groups]\ndev = ["ecdsa==0.19", {include-group = "jwt"}]\n',
        )
        self.assertEqual(rows, {("pypi", "pynacl", "denied"), ("pypi", "pyjwt", "review"),
                                ("pypi", "ecdsa", "denied")})

    def test_extracts_go_mod(self) -> None:
        rows = self.rows(
            "sdks/go/go.mod",
            "module example.com/demo\n\ngo 1.22\n\nrequire filippo.io/edwards25519 v1.1.0\n"
            "require (\n\tgolang.org/x/crypto v0.30.0\n\tgithub.com/golang-jwt/jwt/v5 v5.2.1\n"
            "\tgithub.com/go-jose/go-jose/v4 v4.0.0 // indirect\n)\n",
        )
        self.assertEqual(rows, {("go", "filippo.io/edwards25519", "denied"),
                                ("go", "golang.org/x/crypto", "review"),
                                ("go", "github.com/golang-jwt/jwt/v5", "review")})

    def test_extracts_cargo_toml(self) -> None:
        rows = self.rows(
            "sdks/rs/Cargo.toml",
            '[package]\nname = "demo"\n[dependencies]\nssl = { package = "openssl", version = "0.10" }\n'
            '[dev-dependencies]\njsonwebtoken = "9"\n',
        )
        self.assertEqual(rows, {("cargo", "openssl", "review"), ("cargo", "jsonwebtoken", "review")})

    def test_extracts_gradle_kts(self) -> None:
        rows = self.rows(
            "sdks/jvm/build.gradle.kts",
            'dependencies {\n    implementation("net.i2p.crypto:eddsa:0.3.0")\n'
            '    implementation("org.bouncycastle:bcprov-jdk18on:1.78")\n'
            '    testImplementation("org.junit.jupiter:junit-jupiter:5.10.0")\n}\n',
        )
        self.assertEqual(rows, {("maven", "net.i2p.crypto:eddsa", "denied"),
                                ("maven", "org.bouncycastle:bcprov-jdk18on", "review")})

    def test_extracts_csproj(self) -> None:
        rows = self.rows(
            "sdks/dotnet/Demo.csproj",
            '<Project>\n  <ItemGroup>\n    <PackageReference Include="NSec.Cryptography" Version="24.4.0" />\n'
            '    <PackageReference Version="2.4.0" Include="BouncyCastle.Cryptography" />\n'
            '  </ItemGroup>\n</Project>\n',
        )
        self.assertEqual(rows, {("nuget", "NSec.Cryptography", "denied"),
                                ("nuget", "BouncyCastle.Cryptography", "review")})

    def test_extracts_package_swift(self) -> None:
        rows = self.rows(
            "sdks/swift/Package.swift",
            'let package = Package(\n  dependencies: [\n'
            '    .package(url: "https://github.com/jedisct1/swift-sodium.git", from: "0.9.1"),\n'
            '    .package(url: "https://github.com/apple/swift-crypto", from: "3.0.0"),\n  ]\n)\n',
        )
        self.assertEqual(rows, {("swift", "swift-sodium", "denied"), ("swift", "swift-crypto", "review")})

    def test_extracts_conanfile(self) -> None:
        rows = self.rows(
            "sdks/cpp/conanfile.py",
            'class Demo(ConanFile):\n    def requirements(self):\n'
            '        self.requires("libsodium/1.0.20")\n        self.requires("openssl/3.3.2")\n'
            '        self.requires("fmt/10.2.1")\n',
        )
        self.assertEqual(rows, {("conan", "libsodium", "denied"), ("conan", "openssl", "review")})

    def test_extracts_vcpkg(self) -> None:
        rows = self.rows(
            "sdks/cpp/vcpkg.json",
            '{"name": "demo", "dependencies": ["mbedtls", {"name": "botan"}, "fmt"]}',
        )
        self.assertEqual(rows, {("vcpkg", "mbedtls", "denied"), ("vcpkg", "botan", "review")})

    def test_extracts_cmake(self) -> None:
        rows = self.rows(
            "sdks/cpp/CMakeLists.txt",
            "cmake_minimum_required(VERSION 3.20)\nfind_package(OpenSSL REQUIRED)\n"
            "find_package( wolfssl CONFIG)\nfind_package(fmt)\n",
        )
        self.assertEqual(rows, {("cmake", "OpenSSL", "review"), ("cmake", "wolfssl", "denied")})

    def test_npm_overrides_are_read(self) -> None:
        rows = self.rows(
            "sdks/ts/package.json",
            '{"overrides": {"node-forge": "$node-forge", "parent": {"elliptic": "6.6.1"}},'
            ' "resolutions": {"jsrsasign@11": "11.1.0"}}',
        )
        self.assertEqual(rows, {("npm", "node-forge", "denied"), ("npm", "elliptic", "denied"),
                                ("npm", "jsrsasign", "denied")})

    def test_denied_row_fails_enforce_even_with_register_tag(self) -> None:
        self.write("sdks/py/pyproject.toml", '[project]\nname = "d"\ndependencies = ["pure25519"]\n')
        self.write(ALLOWLIST, HEADER + "sdks/py/pyproject.toml\tpypi\tpure25519\tdenied\tidp-jwt\n")
        self.assertEqual(self.run_gate("--mode", "ratchet").returncode, 0)
        result = self.run_gate("--mode", "enforce")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("cutover=1", result.stdout)

    def test_review_row_needs_suite_or_register_tag_in_enforce(self) -> None:
        rel = "sdks/py/pyproject.toml"
        self.write(rel, '[project]\nname = "d"\ndependencies = ["cryptography>=44"]\n')
        for tag, code in (("cutover", 1), ("suite", 0), ("kms-vault-transport", 0)):
            self.write(ALLOWLIST, HEADER + f"{rel}\tpypi\tcryptography\treview\t{tag}\n")
            result = self.run_gate("--mode", "enforce")
            self.assertEqual(result.returncode, code, f"{tag}: {result.stdout}{result.stderr}")
        self.write(ALLOWLIST, HEADER + f"{rel}\tpypi\tcryptography\treview\tpasskeys\n")
        self.assertEqual(self.run_gate("--mode", "report").returncode, 2)
        self.write(ALLOWLIST, HEADER + f"{rel}\tpypi\tcryptography\tdenied\tsuite\n")
        self.assertEqual(self.run_gate("--mode", "report").returncode, 2)


if __name__ == "__main__":
    unittest.main()
