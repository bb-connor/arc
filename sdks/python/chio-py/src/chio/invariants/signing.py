"""ML-DSA-87 keys, the signing wrapper, signing and pinned verification.

Every operation calls ``chio-bindings-ffi``: the same Rust signer, wrapper
and ``KeyId`` the kernel uses. Keys and signatures are ``pk1.`` and ``sig1.``
text, and a signer is named by its 64-hex ``KeyId``. Signing is hedged, so
the same key and body give a different signature on every call.

Seeds are 32 bytes. Pass a ``bytearray`` (or the buffer from
``generate_seed``) and wipe it with ``zeroize_seed`` when done; Python
``bytes`` cannot be wiped.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from .. import _ffi
from ..errors import ChioInvariantError

SEED_LEN = _ffi.SEED_LEN
SIGNING_WRAPPER_PREFIX = b"chio.signing-wrapper.v2\x00"


def generate_seed() -> bytearray:
    """A fresh seed from the operating system's random source."""

    buffer = _ffi.new_seed_buffer()
    try:
        _ffi.call_bytes("chio_generate_seed", buffer, SEED_LEN)
        return _ffi.seed_copy(buffer)
    finally:
        _ffi.zeroize(buffer)


def zeroize_seed(seed: bytearray) -> None:
    """Overwrite a seed in place."""

    _ffi.zeroize(seed)


def public_key_from_seed(seed: bytes | bytearray) -> str:
    """The ``pk1.`` text of the key ``seed`` expands to (FIPS 204 KeyGen)."""

    pointer, length = _ffi.seed_view(seed)
    return _ffi.call_text("chio_public_key_from_seed", pointer, length)


def key_id(public_key: str) -> str:
    """The 64-hex ``KeyId`` of ``pk1.`` text."""

    return _ffi.call_text("chio_key_id", _ffi.c_text(public_key))


def _text_check(name: str, text: str) -> bool:
    if "\x00" in text:
        return False
    return _ffi.call_text(name, _ffi.c_text(text)) == "true"


def is_valid_public_key(text: str) -> bool:
    return _text_check("chio_is_valid_public_key", text)


def is_valid_signature(text: str) -> bool:
    return _text_check("chio_is_valid_signature", text)


def is_valid_key_id(text: str) -> bool:
    return _text_check("chio_is_valid_key_id", text)


def signing_wrapper(schema_id: str, input_text: str) -> bytes:
    """The 152 bytes a signature covers for the canonical form of ``input_text``.

    Refuses an unregistered schema id and non-I-JSON input.
    """

    return _ffi.call_bytes(
        "chio_signing_input", _ffi.c_text(schema_id), _ffi.c_text(input_text)
    )


def sign_wrapped_json(
    schema_id: str,
    input_text: str,
    role: str,
    seed: bytes | bytearray,
) -> dict[str, str]:
    """Sign under ``role`` (a snake_case authority role name).

    A schema registered to another role raises ``role_refused_schema`` before
    any signing. Returns ``schema_id``, ``canonical_json``, ``key_id`` and
    ``signature``.
    """

    pointer, length = _ffi.seed_view(seed)
    signed: dict[str, str] = json.loads(
        _ffi.call_text(
            "chio_sign_json",
            _ffi.c_text(schema_id),
            _ffi.c_text(input_text),
            _ffi.c_text(role),
            pointer,
            length,
        )
    )
    return signed


@dataclass(frozen=True)
class TrustedKeys:
    """Operator-pinned keys: a ``KeyId`` to ``pk1.`` table and role pins.

    Pins come from configuration, never from the artifact being verified.
    """

    keys: tuple[tuple[str, str], ...]
    pins: tuple[tuple[str, str], ...]

    @classmethod
    def pinned(cls, role: str, public_keys: list[str]) -> TrustedKeys:
        """Pin each ``pk1.`` key under ``role``. Refuses an empty list."""

        if not public_keys:
            raise ChioInvariantError("unresolved_signer", "pin at least one key")
        keys = tuple((key_id(key), key) for key in public_keys)
        return cls(keys=keys, pins=tuple((role, identifier) for identifier, _ in keys))

    @classmethod
    def from_json(cls, value: dict[str, Any]) -> TrustedKeys:
        """Read ``{"keys": [[key_id, pk1], ...], "pins": [[role, key_id], ...]}``."""

        return cls(
            keys=tuple((str(a), str(b)) for a, b in value["keys"]),
            pins=tuple((str(a), str(b)) for a, b in value["pins"]),
        )

    def keys_json(self) -> bytes:
        return _ffi.c_text(json.dumps([list(pair) for pair in self.keys]))

    def pins_json(self) -> bytes:
        return _ffi.c_text(json.dumps([list(pair) for pair in self.pins]))


def verify_wrapped_json(
    schema_id: str,
    input_text: str,
    role: str,
    signer: str,
    trust: TrustedKeys,
    signature: str,
) -> None:
    """Verify ``signature`` by ``signer`` (a ``KeyId``) resolved under ``role``.

    The caller supplies schema, role and signer independently of the JSON.
    A key that is not pinned for ``role`` raises before any signature check.
    """

    _ffi.call_text(
        "chio_verify_json",
        _ffi.c_text(schema_id),
        _ffi.c_text(input_text),
        _ffi.c_text(role),
        _ffi.c_text(signer),
        trust.keys_json(),
        trust.pins_json(),
        _ffi.c_text(signature),
    )
