"""ML-DSA-87 parity with the Rust signer over spec/vectors/signing/mldsa87-sdk.v1.json."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from typing import Any

from chio.errors import ChioInvariantError
from chio.invariants import (
    SIGNING_WRAPPER_PREFIX,
    TrustedKeys,
    is_valid_key_id,
    is_valid_public_key,
    is_valid_signature,
    key_id,
    public_key_from_seed,
    signing_wrapper,
    verify_wrapped_json,
)

REPO_ROOT = Path(__file__).resolve().parents[4]
PARITY = json.loads(
    (REPO_ROOT / "spec" / "vectors" / "signing" / "mldsa87-sdk.v1.json").read_text()
)

# The role each vector schema is registered under in the schema-to-role table.
SCHEMA_ROLES = {
    "chio.receipt.v1": "receipt",
    "chio.capability.v1": "capability",
    "chio.dpop_proof.v1": "subject",
}


def verified(case: dict[str, Any], key: str) -> bool:
    identifier = key_id(key)
    role = SCHEMA_ROLES[case["schema_id"]]
    trust = TrustedKeys(keys=((identifier, key),), pins=((role, identifier),))
    try:
        verify_wrapped_json(
            case["schema_id"], case["canonical_json"], role, identifier, trust, case["signature"]
        )
    except ChioInvariantError:
        return False
    return True


class MlDsaParityTests(unittest.TestCase):
    def test_header(self) -> None:
        self.assertEqual(PARITY["algorithm"], "ML-DSA-87")
        self.assertEqual(bytes.fromhex(PARITY["signing_wrapper_prefix_hex"]), SIGNING_WRAPPER_PREFIX)

    def test_keys_from_seed(self) -> None:
        for case in PARITY["keys"]:
            seed = bytearray.fromhex(case["seed_hex"])
            self.assertEqual(public_key_from_seed(seed), case["public_key"], case["id"])
            self.assertEqual(key_id(case["public_key"]), case["key_id"], case["id"])

    def test_wrappers(self) -> None:
        for case in PARITY["wrappers"]:
            wrapper = signing_wrapper(case["schema_id"], case["input_json"])
            self.assertEqual(wrapper.hex(), case["wrapper_hex"], case["id"])
            self.assertEqual(
                signing_wrapper(case["schema_id"], case["canonical_json"]), wrapper, case["id"]
            )

    def test_deterministic_signatures_verify(self) -> None:
        # Python signs hedged through the Rust signer, so the deterministic
        # KAT signatures are checked by verification only.
        for case in PARITY["deterministic_signatures"]:
            key = public_key_from_seed(bytearray.fromhex(case["seed_hex"]))
            self.assertEqual(key_id(key), case["key_id"], case["id"])
            self.assertTrue(verified(case, key), case["id"])

    def test_verify_cases(self) -> None:
        for case in PARITY["verify_cases"]:
            self.assertEqual(
                verified(case, case["public_key"]), case["expected_verify"], case["id"]
            )

    def test_text_forms(self) -> None:
        checks = {
            "public_key": is_valid_public_key,
            "signature": is_valid_signature,
            "key_id": is_valid_key_id,
        }
        for case in PARITY["text_cases"]:
            self.assertEqual(checks[case["kind"]](case["text"]), case["valid"], case["id"])


if __name__ == "__main__":
    unittest.main()
