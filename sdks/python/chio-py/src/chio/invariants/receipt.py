"""Kernel receipt verification under operator-pinned Receipt keys.

Verification runs in ``chio-bindings-ffi``: the receipt's ``signer`` must
resolve under the ``receipt`` role in ``trust``, the signature must verify
over the receipt signing body, and the content-addressed id and parameter
hash must match. Any failure raises ``ChioInvariantError``; there is no
partial report.
"""

from __future__ import annotations

import json
from typing import Any

from .. import _ffi
from ..errors import parse_json_text_unique_keys
from .signing import TrustedKeys

RECEIPT_SCHEMA = "chio.receipt.v1"


def parse_receipt_json(input_text: str) -> dict[str, Any]:
    """Decode signed receipt text. A repeated object key at any depth raises
    ``ChioInvariantError`` with code ``json`` before any field is read."""
    return parse_json_text_unique_keys(input_text)


def verify_receipt_json(input_text: str, trust: TrustedKeys) -> dict[str, Any]:
    """Verify receipt text. Returns the Rust evidence: ``signer``,
    ``decision``, ``receipt_kind``, ``boundary_class``, ``trust_level`` and
    ``result``. A verified receipt may record a denial."""

    parse_receipt_json(input_text)
    evidence: dict[str, Any] = json.loads(
        _ffi.call_text(
            "chio_verify_receipt_json",
            _ffi.c_text(input_text),
            trust.keys_json(),
            trust.pins_json(),
        )
    )
    return evidence


def verify_receipt(receipt: dict[str, Any], trust: TrustedKeys) -> dict[str, Any]:
    """``verify_receipt_json`` over an already decoded receipt."""

    return verify_receipt_json(json.dumps(receipt, separators=(",", ":")), trust)
