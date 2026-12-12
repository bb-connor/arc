#!/usr/bin/env python3
"""Tests for scripts/trim-pq-acvp-vectors.py."""

from __future__ import annotations

import importlib.util
import io
import json
import tempfile
import unittest
from collections import OrderedDict
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "trim-pq-acvp-vectors.py"
SPEC = importlib.util.spec_from_file_location("trim_pq_acvp_vectors", SCRIPT)
TRIM = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TRIM)


def group(tg_id: int, parameter_set: str, interface: str | None = None, pre_hash: str | None = None,
          external_mu: bool | None = None, cases: int = 1) -> OrderedDict:
    out = OrderedDict()
    out["tgId"] = tg_id
    out["testType"] = "AFT"
    out["parameterSet"] = parameter_set
    if interface is not None:
        out["signatureInterface"] = interface
    if pre_hash is not None:
        out["preHash"] = pre_hash
    if external_mu is not None:
        out["externalMu"] = external_mu
    out["tests"] = [OrderedDict([("tcId", tg_id * 100 + i), ("message", "00")]) for i in range(cases)]
    return out


def document(mode: str, groups: list, algorithm: str = "ML-DSA") -> OrderedDict:
    out = OrderedDict()
    out["vsId"] = 42
    out["algorithm"] = algorithm
    out["mode"] = mode
    out["revision"] = "FIPS204"
    out["isSample"] = False
    out["testGroups"] = groups
    return out


def siggen_fixture() -> OrderedDict:
    return document("sigGen", [
        group(1, "ML-DSA-44", "external", "pure", False),
        group(2, "ML-DSA-87", "external", "pure", False, cases=3),
        group(3, "ML-DSA-87", "external", "preHash", False),
        group(4, "ML-DSA-87", "internal", "none", True),
        group(5, "ML-DSA-87", "internal", "none", False),
        group(6, "ML-DSA-87", "external", "pure", True),
        group(7, "ML-DSA-65", "internal", "none", True),
    ])


class TrimTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory(prefix="chio-trim-pq-acvp-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def write_input(self, doc: OrderedDict) -> Path:
        path = self.root / "internalProjection.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path

    def run_main(self, *args: str) -> int:
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return TRIM.main(list(args))

    def test_keeps_only_the_named_parameter_set(self) -> None:
        doc = document("keyGen", [
            group(1, "ML-DSA-44"),
            group(2, "ML-DSA-87", cases=2),
            group(3, "ML-DSA-65"),
        ])
        trimmed, summary = TRIM.trim(doc, "mldsa-keygen")
        self.assertEqual([g["tgId"] for g in trimmed["testGroups"]], [2])
        self.assertEqual(summary["cases_kept"], 2)
        self.assertEqual(summary["groups_dropped"][TRIM.REASON_PARAMETER_SET], 2)
        # Top-level keys keep their upstream order and values.
        self.assertEqual(list(trimmed.keys()), list(doc.keys()))
        self.assertEqual(trimmed["vsId"], 42)

        slh = document("keyGen", [group(1, "SLH-DSA-SHA2-256s"), group(2, "SLH-DSA-SHAKE-256s")],
                       algorithm="SLH-DSA")
        trimmed, _ = TRIM.trim(slh, "slhdsa-keygen")
        self.assertEqual([g["parameterSet"] for g in trimmed["testGroups"]], ["SLH-DSA-SHA2-256s"])

    def test_drops_internal_and_prehash_groups(self) -> None:
        trimmed, summary = TRIM.trim(siggen_fixture(), "mldsa-siggen")
        self.assertEqual([g["tgId"] for g in trimmed["testGroups"]], [2])
        self.assertEqual(summary["groups_kept"], 1)
        self.assertEqual(summary["cases_kept"], 3)
        self.assertEqual(summary["groups_dropped"], {
            TRIM.REASON_PARAMETER_SET: 2,
            TRIM.REASON_INTERNAL: 2,
            TRIM.REASON_PREHASH: 1,
            TRIM.REASON_EXTERNAL_MU: 1,
        })

    def test_refuses_a_mismatched_kind_or_an_empty_result(self) -> None:
        with self.assertRaises(TRIM.TrimError):
            TRIM.trim(siggen_fixture(), "mldsa-sigver")
        with self.assertRaises(TRIM.TrimError):
            TRIM.trim(siggen_fixture(), "no-such-kind")
        with self.assertRaises(TRIM.TrimError):
            TRIM.trim(document("sigGen", [group(1, "ML-DSA-44", "external", "pure", False)]),
                      "mldsa-siggen")
        with self.assertRaises(TRIM.TrimError):
            TRIM.trim(document("sigGen", [group(1, "ML-DSA-87")]), "mldsa-siggen")

    def test_output_is_byte_stable(self) -> None:
        source = self.write_input(siggen_fixture())
        first = self.root / "first.json"
        second = self.root / "second.json"
        self.assertEqual(self.run_main("--in", str(source), "--kind", "mldsa-siggen", "--out", str(first)), 0)
        self.assertEqual(self.run_main("--in", str(source), "--kind", "mldsa-siggen", "--out", str(second)), 0)
        first_bytes = first.read_bytes()
        self.assertEqual(first_bytes, second.read_bytes())
        self.assertTrue(first_bytes.endswith(b"}\n"))
        # The written form is exactly json.dumps(indent=1) plus a newline.
        reparsed = json.loads(first_bytes, object_pairs_hook=OrderedDict)
        self.assertEqual(first_bytes.decode("utf-8"), json.dumps(reparsed, indent=1) + "\n")
        self.assertEqual(self.run_main("--in", str(source), "--kind", "mldsa-siggen", "--out", str(first), "--check"), 0)

    def test_check_mode_detects_a_changed_file(self) -> None:
        source = self.write_input(siggen_fixture())
        out = self.root / "trimmed.json"
        self.assertEqual(self.run_main("--in", str(source), "--kind", "mldsa-siggen", "--out", str(out)), 0)
        original = out.read_bytes()
        out.write_bytes(original.replace(b'"ML-DSA-87"', b'"ML-DSA-65"', 1))
        self.assertEqual(self.run_main("--in", str(source), "--kind", "mldsa-siggen", "--out", str(out), "--check"), 1)
        # --check never rewrites the file.
        self.assertNotEqual(out.read_bytes(), original)
        out.unlink()
        self.assertEqual(self.run_main("--in", str(source), "--kind", "mldsa-siggen", "--out", str(out), "--check"), 1)
        self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
