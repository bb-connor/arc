from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from chio.errors import ChioInvariantError
from chio.invariants import TrustedKeys, verify_receipt

REPO_ROOT = Path(__file__).resolve().parents[4]


def _load(relative: str) -> dict:
    return json.loads((REPO_ROOT / relative).read_text(encoding="utf-8"))


def _corpus() -> dict:
    return _load("tests/bindings/vectors/receipt/v1.json")


def _receipt(case_id: str) -> dict:
    cases = _corpus()["cases"]
    return copy.deepcopy(next(case for case in cases if case["id"] == case_id)["receipt"])


def _padded(case_id: str, pointer: str) -> dict:
    receipt = _receipt(case_id)
    if pointer == "/actor_chain/0":
        receipt["actor_chain"] = [{"actor_id": "agent-1", "pad": 0}]
        return receipt
    target = receipt
    for part in pointer.split("/")[1:]:
        target = target[int(part)] if isinstance(target, list) else target[part]
    target["pad"] = 0
    return receipt


class ReceiptUnknownMemberTests(unittest.TestCase):
    def assert_refused(self, receipt: dict) -> None:
        with self.assertRaises(ChioInvariantError) as raised:
            verify_receipt(receipt, TrustedKeys.from_json(_corpus()["trust"]))
        self.assertEqual(raised.exception.code, "untrusted_input")

    def test_every_receipt_record_refuses_an_unknown_member(self) -> None:
        for case_id, pointer in (
            ("allow_receipt", ""),
            ("allow_receipt", "/action"),
            ("allow_receipt", "/decision"),
            ("deny_receipt", "/decision"),
            ("allow_receipt", "/evidence/0"),
            ("allow_receipt", "/actor_chain/0"),
        ):
            with self.subTest(case_id=case_id, pointer=pointer):
                self.assert_refused(_padded(case_id, pointer))

    def test_unsigned_schema_member_is_refused(self) -> None:
        receipt = _receipt("allow_receipt")
        receipt["schema"] = "chio.receipt.v1"
        self.assert_refused(receipt)

    def test_protocol_primitives_unknown_field_case_is_refused(self) -> None:
        corpus = _load("tests/bindings/fixtures/protocol-primitives-v1.json")
        case = next(case for case in corpus["cases"] if case["name"] == "receipt-unknown-field")
        self.assertFalse(case["valid"])
        if "kernel_key" in case["instance"]:
            # Same rule as WAVE8_PENDING in chio-binding-helpers: this corpus
            # stays in the pre-PQ wire form until wave 8 regenerates it.
            self.skipTest("protocol-primitives corpus is pre-PQ until wave 8 regenerates it")
        self.assert_refused(case["instance"])


if __name__ == "__main__":
    unittest.main()
