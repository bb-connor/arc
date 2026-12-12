#!/usr/bin/env python3
"""Self-test for scripts/check-signed-artifact-vectors.py."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = "scripts/check-signed-artifact-vectors.py"
SUPPORT = (
    SCRIPT,
    "scripts/pq_gate_common.py",
    "spec/security/chio-classical-boundary-register.v1.json",
)
ALLOWLIST = "scripts/signed-artifact-vectors-allowlist.tsv"
HEADER = "# level\tschema_id\n"
REGISTRY = "spec/schemas/registry.json"
VECTORS = "tests/bindings/vectors/signing/wrapper/v1.json"


def signature_case(signed: str, verify: str | None = None, expected: bool = True) -> dict:
    return {
        "id": f"case/{signed}",
        "signed_schema_id": signed,
        "verify_schema_id": verify or signed,
        "expected_verify": expected,
    }


class SignedArtifactVectorsGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="chio-signed-artifact-vectors-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for rel in SUPPORT:
            target = self.root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / rel, target)
        self.allow([])

    def write(self, rel: str, text: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def allow(self, rows: list[tuple[str, str]]) -> None:
        self.write(ALLOWLIST, HEADER + "".join(f"{level}\t{schema}\n" for level, schema in sorted(rows)))

    def inputs(self, registry: list[str], wrapped: list[str], signed: list[dict]) -> None:
        self.write(REGISTRY, json.dumps({"artifacts": [{"schema": schema} for schema in registry]}))
        self.write(VECTORS, json.dumps({
            "wrapper_cases": [{"id": schema, "schema_id": schema} for schema in wrapped],
            "signature_cases": signed,
        }))

    def run_gate(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", SCRIPT, *args],
            cwd=self.root,
            capture_output=True,
            text=True,
            check=False,
        )

    def printed(self) -> set[tuple[str, str]]:
        result = self.run_gate("--mode", "report", "--print")
        self.assertEqual(result.returncode, 0, result.stderr)
        return {tuple(line.split("\t")) for line in result.stdout.splitlines() if not line.startswith("#")}

    def test_missing_wrapper_case_is_new(self) -> None:
        self.inputs(["chio.a.v1", "chio.b.v1"], ["chio.a.v1"],
                    [signature_case("chio.a.v1"), signature_case("chio.b.v1")])
        self.assertEqual(self.printed(), {("wrapper", "chio.b.v1")})
        result = self.run_gate("--mode", "ratchet")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("new: wrapper chio.b.v1 (not in allowlist)", result.stdout)

    def test_negative_signature_case_does_not_cover(self) -> None:
        self.inputs(["chio.a.v1", "chio.b.v1"], ["chio.a.v1", "chio.b.v1"],
                    [signature_case("chio.a.v1", expected=False),
                     signature_case("chio.b.v1", verify="chio.a.v1")])
        self.assertEqual(self.printed(), {("signature", "chio.a.v1"), ("signature", "chio.b.v1")})

    def test_unregistered_vector_id_is_new(self) -> None:
        self.inputs(["chio.a.v1"], ["chio.a.v1", "chio.ghost.v1"],
                    [signature_case("chio.a.v1"), signature_case("chio.phantom.v1")])
        self.assertEqual(self.printed(), {("unregistered", "chio.ghost.v1"),
                                          ("unregistered", "chio.phantom.v1")})

    def test_negative_case_may_name_an_unregistered_id(self) -> None:
        self.inputs(["chio.a.v1"], ["chio.a.v1"],
                    [signature_case("chio.a.v1"), signature_case("chio.unregistered.v1", expected=False)])
        self.assertEqual(self.printed(), set())

    def test_covered_allowlist_row_is_stale(self) -> None:
        self.inputs(["chio.a.v1"], ["chio.a.v1"], [signature_case("chio.a.v1")])
        self.allow([("signature", "chio.a.v1"), ("wrapper", "chio.removed.v1")])
        result = self.run_gate("--mode", "ratchet")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("stale: signature chio.a.v1 (no longer observed)", result.stdout)
        self.assertIn("stale: wrapper chio.removed.v1 (no longer observed)", result.stdout)

    def test_enforce_requires_an_empty_allowlist(self) -> None:
        self.inputs(["chio.a.v1", "chio.b.v1"], ["chio.a.v1", "chio.b.v1"], [signature_case("chio.a.v1")])
        self.allow([("signature", "chio.b.v1")])
        self.assertEqual(self.run_gate("--mode", "ratchet").returncode, 0)
        self.assertEqual(self.run_gate("--mode", "enforce").returncode, 1)
        self.inputs(["chio.a.v1", "chio.b.v1"], ["chio.a.v1", "chio.b.v1"],
                    [signature_case("chio.a.v1"), signature_case("chio.b.v1")])
        self.allow([])
        self.assertEqual(self.run_gate("--mode", "enforce").returncode, 0)

    def test_malformed_inputs_are_exit_2(self) -> None:
        self.inputs(["chio.a.v1"], ["chio.a.v1"], [{"signed_schema_id": "chio.a.v1"}])
        self.assertEqual(self.run_gate("--mode", "report").returncode, 2)
        self.inputs(["chio.a.v1"], ["chio.a.v1"], [signature_case("chio.a.v1")])
        self.allow([("signature-ish", "chio.a.v1")])
        self.assertEqual(self.run_gate("--mode", "report").returncode, 2)


if __name__ == "__main__":
    unittest.main()
