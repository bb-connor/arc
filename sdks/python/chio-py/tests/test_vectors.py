"""Cross-language vectors: chio-py against the Rust-generated corpora."""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path
from typing import Any

from chio.errors import ChioInvariantError
from chio.invariants import (
    NO_MAX_DELEGATION_DEPTH,
    TrustedKeys,
    canonicalize_json,
    canonicalize_json_string,
    generate_seed,
    key_id,
    parse_capability_json,
    public_key_from_seed,
    sha256_hex_utf8,
    sign_wrapped_json,
    verify_capability,
    verify_receipt,
    verify_wrapped_json,
    zeroize_seed,
)

REPO_ROOT = Path(__file__).resolve().parents[4]
VECTORS_ROOT = REPO_ROOT / "tests" / "bindings" / "vectors"


def load_vector(name: str) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads((VECTORS_ROOT / name / "v1.json").read_text())
    return loaded


def allow_receipt(fixture: dict[str, Any]) -> dict[str, Any]:
    case = next(item for item in fixture["cases"] if item["id"] == "allow_receipt")
    receipt: dict[str, Any] = copy.deepcopy(case["receipt"])
    return receipt


class VectorTests(unittest.TestCase):
    def assert_outcome(self, run: Any, expected: dict[str, Any], label: str) -> None:
        if "evidence" in expected:
            self.assertEqual(run(), expected["evidence"], label)
            return
        with self.assertRaises(ChioInvariantError, msg=label) as raised:
            run()
        self.assertEqual(raised.exception.code, expected["error"], label)

    def test_canonical_vectors(self) -> None:
        for case in load_vector("canonical")["cases"]:
            self.assertEqual(
                canonicalize_json_string(case["input_json"]), case["canonical_json"], case["id"]
            )

    def test_canonical_strings_pass_del_and_c1_controls_through(self) -> None:
        controls = "\u007f\u009f"
        self.assertEqual(canonicalize_json(controls), f'"{controls}"')
        self.assertEqual(
            canonicalize_json({controls: controls}), f'{{"{controls}":"{controls}"}}'
        )

    def test_hashing_vectors(self) -> None:
        for case in load_vector("hashing")["cases"]:
            self.assertEqual(sha256_hex_utf8(case["input_utf8"]), case["sha256_hex"], case["id"])

    def test_signing_vectors(self) -> None:
        fixture = load_vector("signing")
        trust = TrustedKeys.from_json(fixture["trust"])
        seed = bytearray.fromhex(fixture["signing_key_seed_hex"])
        try:
            for case in fixture["json_cases"]:
                self.assertEqual(
                    canonicalize_json_string(case["input_json"]), case["canonical_json"], case["id"]
                )
                self.assertEqual(key_id(case["public_key"]), case["key_id"], case["id"])
                verify = lambda: verify_wrapped_json(  # noqa: E731
                    case["schema_id"],
                    case["input_json"],
                    case["role"],
                    case["key_id"],
                    trust,
                    case["signature"],
                )
                if not case["expected_verify"]:
                    with self.assertRaises(ChioInvariantError, msg=case["id"]):
                        verify()
                    continue
                verify()
                # Production signing is hedged: compare identity and verify,
                # never signature bytes.
                signed = sign_wrapped_json(case["schema_id"], case["input_json"], case["role"], seed)
                self.assertEqual(signed["canonical_json"], case["canonical_json"], case["id"])
                self.assertEqual(signed["key_id"], case["key_id"], case["id"])
                verify_wrapped_json(
                    case["schema_id"],
                    case["input_json"],
                    case["role"],
                    case["key_id"],
                    trust,
                    signed["signature"],
                )
        finally:
            zeroize_seed(seed)

    def test_unregistered_or_substituted_schema_is_refused(self) -> None:
        seed = generate_seed()
        try:
            trust = TrustedKeys.pinned("receipt", [public_key_from_seed(seed)])
            with self.assertRaises(ChioInvariantError) as raised:
                sign_wrapped_json("chio.unregistered-fixture.v1", '{"a":1}', "receipt", seed)
            self.assertEqual(raised.exception.code, "unregistered_schema_id")
            signed = sign_wrapped_json("chio.receipt.v1", '{"a":1}', "receipt", seed)
            with self.assertRaises(ChioInvariantError) as raised:
                verify_wrapped_json(
                    "chio.http-receipt.v1",
                    '{"a":1}',
                    "receipt",
                    signed["key_id"],
                    trust,
                    signed["signature"],
                )
            self.assertEqual(raised.exception.code, "signature_rejected")
        finally:
            zeroize_seed(seed)

    def test_receipt_vectors(self) -> None:
        fixture = load_vector("receipt")
        trust = TrustedKeys.from_json(fixture["trust"])
        for case in fixture["cases"]:
            self.assert_outcome(
                lambda: verify_receipt(case["receipt"], trust), case["expected"], case["id"]
            )

    def test_receipt_verification_needs_a_pinned_signer(self) -> None:
        fixture = load_vector("receipt")
        receipt = allow_receipt(fixture)
        seed = generate_seed()
        try:
            untrusted = TrustedKeys.pinned("receipt", [public_key_from_seed(seed)])
        finally:
            zeroize_seed(seed)
        trust = TrustedKeys.from_json(fixture["trust"])
        wrong_role = TrustedKeys(keys=trust.keys, pins=(("capability", trust.pins[0][1]),))
        for policy in (untrusted, wrong_role):
            with self.assertRaises(ChioInvariantError) as raised:
                verify_receipt(receipt, policy)
            self.assertEqual(raised.exception.code, "unresolved_signer")

    def test_trust_policy_refuses_malformed_tables(self) -> None:
        fixture = load_vector("receipt")
        receipt = allow_receipt(fixture)
        trust = TrustedKeys.from_json(fixture["trust"])
        entry = trust.keys[0]
        cases = [
            (TrustedKeys(keys=(entry,), pins=()), "invalid_key_id"),
            (TrustedKeys(keys=(entry, entry), pins=trust.pins), "invalid_key_id"),
            (TrustedKeys(keys=(("0" * 64, entry[1]),), pins=trust.pins), "invalid_key_id"),
            (TrustedKeys(keys=(), pins=trust.pins), "unresolved_signer"),
            (
                TrustedKeys(keys=(entry,), pins=(trust.pins[0], ("capability", entry[0]))),
                "invalid_key_id",
            ),
        ]
        for index, (policy, code) in enumerate(cases):
            with self.assertRaises(ChioInvariantError, msg=str(index)) as raised:
                verify_receipt(receipt, policy)
            self.assertEqual(raised.exception.code, code, index)

    def test_receipt_semantics_ignore_legacy_metadata_payloads(self) -> None:
        fixture = load_vector("receipt")
        receipt = allow_receipt(fixture)
        receipt["metadata"] = {
            "receipt_semantics": {
                "receiptKind": "trace_observation",
                "boundaryClass": "detect_only",
            }
        }
        with self.assertRaises(ChioInvariantError) as raised:
            verify_receipt(receipt, TrustedKeys.from_json(fixture["trust"]))
        self.assertEqual(raised.exception.code, "signature_rejected")

    def test_capability_vectors(self) -> None:
        fixture = load_vector("capability")
        trust = TrustedKeys.from_json(fixture["trust"])
        for case in fixture["cases"]:
            self.assert_outcome(
                lambda: verify_capability(
                    case["capability"], trust, case["verify_at"], NO_MAX_DELEGATION_DEPTH
                ),
                case["expected"],
                case["id"],
            )

    def test_capability_refuses_a_repeated_member(self) -> None:
        capability = load_vector("capability")["cases"][0]["capability"]
        encoded = json.dumps(capability).replace("{", '{"id": "cap-duplicate", ', 1)
        with self.assertRaises(ChioInvariantError) as raised:
            parse_capability_json(encoded)
        self.assertEqual(raised.exception.code, "json")
        self.assertEqual(str(raised.exception), "input contains duplicate object key: id")

    def test_capability_with_an_unknown_member_is_refused(self) -> None:
        fixture = load_vector("capability")
        trust = TrustedKeys.from_json(fixture["trust"])
        case = fixture["cases"][0]
        for member in ("algorithm", "root_anchor"):
            capability = copy.deepcopy(case["capability"])
            capability[member] = "x"
            with self.assertRaises(ChioInvariantError, msg=member):
                verify_capability(capability, trust, case["verify_at"])


if __name__ == "__main__":
    unittest.main()
