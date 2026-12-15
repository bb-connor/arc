"""The C ABI of ``chio-bindings-ffi``, loaded with cffi in ABI mode.

Every signing, key, wrapper and verification operation in this SDK calls the
same Rust code the kernel runs. The library is found at ``CHIO_FFI_LIBRARY``
when set, otherwise next to this module as ``_lib/<platform library name>``.
"""

from __future__ import annotations

import os
import sys
import threading
from pathlib import Path
from typing import Any

from cffi import FFI

from .errors import ChioInvariantError

ABI_VERSION = 2
SEED_LEN = 32

_CDEF = """
typedef struct { uint8_t *ptr; size_t len; } ChioFfiBuffer;
typedef struct { int32_t status; int32_t error_code; ChioFfiBuffer data; } ChioFfiResult;
void chio_buffer_free(ChioFfiBuffer buffer);
uint32_t chio_ffi_abi_version(void);
ChioFfiResult chio_canonicalize_json(const char *input_json);
ChioFfiResult chio_sha256_hex_utf8(const char *input_utf8);
ChioFfiResult chio_sha256_hex_bytes(const uint8_t *input, size_t input_len);
ChioFfiResult chio_verify_json(const char *schema_id, const char *input_json,
    const char *role, const char *signer, const char *keys_json,
    const char *pins_json, const char *signature);
ChioFfiResult chio_verify_capability_json(const char *input_json,
    const char *keys_json, const char *pins_json, uint64_t now, uint32_t max_depth);
ChioFfiResult chio_verify_receipt_json(const char *input_json,
    const char *keys_json, const char *pins_json);
ChioFfiResult chio_generate_seed(uint8_t *seed_out, size_t seed_out_len);
ChioFfiResult chio_public_key_from_seed(const uint8_t *seed, size_t seed_len);
ChioFfiResult chio_key_id(const char *public_key);
ChioFfiResult chio_signing_input(const char *schema_id, const char *input_json);
ChioFfiResult chio_sign_json(const char *schema_id, const char *input_json,
    const char *role, const uint8_t *seed, size_t seed_len);
ChioFfiResult chio_is_valid_public_key(const char *text);
ChioFfiResult chio_is_valid_signature(const char *text);
ChioFfiResult chio_is_valid_key_id(const char *text);
"""

# ``ChioFfiResult.status`` values.
_STATUS_OK = 0
_STATUS_NAMES = {1: "error", 2: "panic", 3: "null_argument"}

# ``ChioFfiResult.error_code`` values, named as chio-binding-helpers names
# them (``ErrorCode``, snake_case).
ERROR_CODES: dict[int, str] = {
    1: "invalid_public_key",
    2: "invalid_hex",
    3: "invalid_signature",
    4: "json",
    5: "canonical_json",
    6: "capability_expired",
    7: "capability_not_yet_valid",
    8: "capability_revoked",
    9: "delegation_chain_broken",
    10: "attenuation_violation",
    11: "scope_mismatch",
    12: "signature_verification_failed",
    13: "delegation_depth_exceeded",
    14: "invalid_hash_length",
    15: "merkle_proof_failed",
    16: "empty_tree",
    17: "invalid_proof_index",
    18: "empty_manifest",
    19: "duplicate_tool_name",
    20: "unsupported_schema",
    21: "manifest_verification_failed",
    22: "duplicate_server_tool",
    23: "invalid_tool_name",
    24: "invalid_input_schema",
    25: "invalid_output_schema",
    26: "invalid_manifest_field",
    27: "invalid_required_permission",
    28: "duplicate_required_permission",
    29: "untrusted_input",
    30: "unregistered_schema_id",
    32: "signature_rejected",
    33: "signer_key_mismatch",
    34: "role_refused_schema",
    35: "not_own_custody_schema",
    36: "signing_failed",
    37: "entropy_unavailable",
    38: "invalid_key_id",
    39: "exempt_format_rejected",
    40: "threshold_approval_refused",
    41: "unresolved_signer",
    42: "invalid_seed",
    43: "buffer_too_small",
    255: "internal",
}

_ffi = FFI()
_ffi.cdef(_CDEF)
_lock = threading.Lock()
_lib: Any = None


def _library_name() -> str:
    if sys.platform == "darwin":
        return "libchio_bindings_ffi.dylib"
    if sys.platform == "win32":
        return "chio_bindings_ffi.dll"
    return "libchio_bindings_ffi.so"


def _library_path() -> str:
    configured = os.environ.get("CHIO_FFI_LIBRARY")
    if configured:
        return configured
    return str(Path(__file__).resolve().parent / "_lib" / _library_name())


def lib() -> Any:
    """The loaded library. Refuses a library built for another ABI."""

    global _lib
    with _lock:
        if _lib is None:
            path = _library_path()
            try:
                loaded = _ffi.dlopen(path)
            except OSError as exc:
                raise ChioInvariantError(
                    "ffi_unavailable", f"cannot load chio-bindings-ffi from {path}"
                ) from exc
            version = loaded.chio_ffi_abi_version()
            if version != ABI_VERSION:
                raise ChioInvariantError(
                    "ffi_unavailable",
                    f"chio-bindings-ffi ABI {version} is not the supported ABI {ABI_VERSION}",
                )
            _lib = loaded
        return _lib


def _take(result: Any) -> bytes:
    """Copy and free a result buffer; raise its refusal as ``ChioInvariantError``."""

    data = result.data
    try:
        payload = bytes(_ffi.buffer(data.ptr, data.len)) if data.len else b""
    finally:
        lib().chio_buffer_free(data)
    if result.status != _STATUS_OK:
        code = ERROR_CODES.get(result.error_code, _STATUS_NAMES.get(result.status, "internal"))
        message = payload.decode("utf-8", errors="replace")
        raise ChioInvariantError(code, message)  # type: ignore[arg-type]
    return payload


def call_text(name: str, *args: Any) -> str:
    return _take(getattr(lib(), name)(*args)).decode("utf-8")


def call_bytes(name: str, *args: Any) -> bytes:
    return _take(getattr(lib(), name)(*args))


def c_text(value: str) -> bytes:
    if "\x00" in value:
        raise ChioInvariantError("json", "text must not contain NUL")
    return value.encode("utf-8")


def new_seed_buffer() -> Any:
    """A zeroed 32-byte buffer owned by the caller."""

    return _ffi.new("uint8_t[]", SEED_LEN)


def seed_copy(buffer: Any) -> bytearray:
    """Copy a seed buffer into a caller-owned ``bytearray``."""

    return bytearray(_ffi.buffer(buffer, SEED_LEN))


def seed_view(seed: Any) -> tuple[Any, int]:
    """Borrow a caller seed for one call without copying it into Python bytes."""

    if isinstance(seed, (bytes, bytearray)):
        return _ffi.from_buffer("uint8_t[]", seed), len(seed)
    return seed, _ffi.sizeof(seed)


def zeroize(seed: Any) -> None:
    """Overwrite a caller seed buffer in place."""

    if isinstance(seed, bytearray):
        seed[:] = bytes(len(seed))
        return
    _ffi.memmove(seed, bytes(_ffi.sizeof(seed)), _ffi.sizeof(seed))
