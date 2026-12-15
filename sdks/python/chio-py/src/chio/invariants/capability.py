"""Capability verification under operator-pinned Capability keys.

Verification runs in ``chio-bindings-ffi`` and covers direct issuance: the
issuer must resolve under the ``capability`` role in ``trust``, the signature
must verify, and ``now`` must fall inside the validity window. Delegated
capabilities need independent parent evidence and are refused. Any failure
raises ``ChioInvariantError``.
"""

from __future__ import annotations

import json
from typing import Any

from .. import _ffi
from ..errors import parse_json_text_unique_keys
from .signing import TrustedKeys

CAPABILITY_SCHEMA = "chio.capability.v1"
NO_MAX_DELEGATION_DEPTH = 2**32 - 1


def parse_capability_json(input_text: str) -> dict[str, Any]:
    """Decode capability text, refusing a repeated object key at any depth."""
    return parse_json_text_unique_keys(input_text)


def verify_capability_json(
    input_text: str,
    trust: TrustedKeys,
    now: int,
    max_delegation_depth: int = NO_MAX_DELEGATION_DEPTH,
) -> dict[str, Any]:
    """Verify capability text at ``now`` (Unix seconds). Returns the Rust
    evidence: ``issuer``, ``subject`` and ``checked_at``."""

    parse_capability_json(input_text)
    evidence: dict[str, Any] = json.loads(
        _ffi.call_text(
            "chio_verify_capability_json",
            _ffi.c_text(input_text),
            trust.keys_json(),
            trust.pins_json(),
            now,
            max_delegation_depth,
        )
    )
    return evidence


def verify_capability(
    capability: dict[str, Any],
    trust: TrustedKeys,
    now: int,
    max_delegation_depth: int = NO_MAX_DELEGATION_DEPTH,
) -> dict[str, Any]:
    """``verify_capability_json`` over an already decoded capability."""

    return verify_capability_json(
        json.dumps(capability, separators=(",", ":")), trust, now, max_delegation_depth
    )
