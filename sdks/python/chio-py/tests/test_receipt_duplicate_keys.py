from __future__ import annotations

import json
import unittest
from pathlib import Path

from chio.errors import ChioInvariantError
from chio.invariants import TrustedKeys, parse_receipt_json, verify_receipt_json

REPO_ROOT = Path(__file__).resolve().parents[4]


def _load(relative: str) -> dict:
    return json.loads((REPO_ROOT / relative).read_text(encoding="utf-8"))


def _receipt_corpus() -> dict:
    return _load("tests/bindings/vectors/receipt/v1.json")


def _trust() -> TrustedKeys:
    return TrustedKeys.from_json(_receipt_corpus()["trust"])


def _receipt_vector(case_id: str) -> dict:
    return next(case for case in _receipt_corpus()["cases"] if case["id"] == case_id)


def _inject_once(text: str, anchor: str, inserted: str) -> str:
    assert text.count(anchor) == 1, anchor
    return text.replace(anchor, anchor + inserted, 1)


def _forgeries(compact: str) -> list[tuple[str, str]]:
    return [
        (
            "nested action.parameters",
            _inject_once(compact, '"parameters":{', '"path":"/etc/shadow",'),
        ),
        ("nested metadata", _inject_once(compact, '"metadata":{', '"surface":"forged",')),
        (
            "nested evidence entry",
            _inject_once(compact, '"evidence":[{', '"details":"forged",'),
        ),
        ("top-level tool_name", compact.replace("{", '{"tool_name":"shell_exec",', 1)),
    ]


class ReceiptDuplicateKeyTests(unittest.TestCase):
    def assert_rejected(self, text: str, label: str) -> None:
        try:
            verification = verify_receipt_json(text, _trust())
        except ChioInvariantError as error:
            self.assertEqual(error.code, "json", label)
        else:
            self.fail(f"duplicate keys in {label} were accepted: {verification}")

    def test_signed_receipt_with_duplicate_keys_rejects_at_original_text(self) -> None:
        case = _receipt_vector("allow_receipt")
        compact = json.dumps(case["receipt"], separators=(",", ":"))
        verification = verify_receipt_json(compact, _trust())
        self.assertEqual(verification, case["expected"]["evidence"])
        for label, forged in _forgeries(compact):
            self.assertEqual(json.loads(forged), case["receipt"], f"{label} collapses last-wins")
            self.assert_rejected(forged, label)

    def test_protocol_primitives_raw_cases_reject_at_original_text(self) -> None:
        # A repeated key is refused before any field is read, so the pre-PQ
        # wire form of this corpus does not matter here.
        corpus = _load("tests/bindings/fixtures/protocol-primitives-v1.json")
        names = []
        for case in corpus["raw_cases"]:
            if case["schema_file"] != "receipt/record.schema.json":
                continue
            self.assert_rejected(case["instance_text"], case["name"])
            names.append(case["name"])
        self.assertEqual(names, ["receipt-duplicate-id", "receipt-duplicate-parameter"])

    def test_receipt_vectors_verify_identically_compact_and_pretty(self) -> None:
        trust = _trust()
        for case in _receipt_corpus()["cases"]:
            for text in (
                json.dumps(case["receipt"], separators=(",", ":")),
                json.dumps(case["receipt"], indent=2, ensure_ascii=False),
                json.dumps(case["receipt"], indent=2, ensure_ascii=True),
            ):
                if "evidence" in case["expected"]:
                    self.assertEqual(
                        verify_receipt_json(text, trust), case["expected"]["evidence"], case["id"]
                    )
                    continue
                with self.assertRaises(ChioInvariantError, msg=case["id"]) as raised:
                    verify_receipt_json(text, trust)
                self.assertEqual(raised.exception.code, case["expected"]["error"], case["id"])

    def test_number_and_string_tokens_parse_exactly_as_json_loads(self) -> None:
        for text in (
            '{"max":18446744073709551615,"min":-9223372036854775808,"wide":1180591620717411303424}',
            '{"zero":-0,"float_zero":-0.0,"exp":1e2,"padded":0.10,"small":1.5e-7,"big":1E+21}',
            '{"nested":[{"a":1.0},[2,[3.25]],{"b":{"c":null,"d":true}}]}',
            '{"text":"caf\\u00e9 \\u2028 \\ud83d\\ude00 tab\\t","raw":"café"}',
            '{"same":"a","\\u0073ame2":"b"}',
        ):
            self.assertEqual(repr(parse_receipt_json(text)), repr(json.loads(text)), text)


if __name__ == "__main__":
    unittest.main()
