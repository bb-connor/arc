# chio-bindings-ffi

`chio-bindings-ffi` exposes `chio-binding-helpers` through a synchronous C ABI
for SDKs such as `sdks/cpp/chio-cpp`. It accepts UTF-8 C strings or explicit byte
ranges and returns Rust-allocated UTF-8 buffers. The library builds as a
`staticlib`, `cdylib`, and `rlib`; its checked-in C declarations are in
[chio_ffi.h](include/chio/chio_ffi.h).

## Usage

Rust callers can exercise the same exported canonicalization entrypoint:

```rust
use std::ffi::CString;
use chio_bindings_ffi::{
    chio_buffer_free, chio_canonicalize_json, chio_ffi_abi_version,
    CHIO_FFI_STATUS_OK,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(chio_ffi_abi_version(), 2);
    let input = CString::new(r#"{"z":1,"a":2}"#)?;
    let result = chio_canonicalize_json(input.as_ptr());
    // SAFETY: this live Rust-owned result contains result.data.len bytes.
    let output = unsafe {
        std::slice::from_raw_parts(result.data.ptr, result.data.len).to_vec()
    };
    chio_buffer_free(result.data);
    assert_eq!(result.status, CHIO_FFI_STATUS_OK);
    assert_eq!(String::from_utf8(output)?, r#"{"a":2,"z":1}"#);
    Ok(())
}
```

This example runs offline using the `rlib`. Foreign callers include
`include/chio/chio_ffi.h`, link the library for their target, and check
`chio_ffi_abi_version()` before calling the ABI.

## Guarantees

`read_c_str` rejects null arguments and invalid UTF-8. The caller must supply a
live, readable NUL-terminated string and prevent mutation while it is borrowed.
`read_bytes` accepts a null pointer only when length is zero; otherwise the whole
range must be readable and valid for a Rust slice. These checks cannot validate
arbitrary pointer addresses.

`ChioFfiResult` carries status `0` (success), `1` (error), `2` (caught panic), or
`3` (null argument), plus a numeric error code and data buffer. Success data may
be canonical text, a hex digest, a boolean string, or a JSON report. A verified
receipt may carry a denial. Inspect its decision before using the evidence.

Every returned nonempty buffer, including an error message, must be released
exactly once with `chio_buffer_free`, retaining the original pointer and length.
Buffers have no NUL terminator. Callers must coordinate access and deallocation
across threads; the ABI owns no shared session or callback state.

`run_ffi` catches unwinding panics in wrapped helper calls. String reads, buffer
release, and the two hash functions execute outside that wrapper; invalid pointer
use and aborting panics remain outside its containment guarantee.

## ABI 2 verification inputs

Pass each key table as a JSON array of two-string arrays
`[[key_id, public_key_text], ...]`. Pass independent pins separately as
`[[role, key_id], ...]`. Both inputs have a 1 MiB limit each. Use the closed
snake_case role names, 64 lowercase hex digits per KeyId, and canonical
`pk1.` and `sig1.` text. Scope manifest pins to the configured server.
Do not derive pins, expected role, signer, schema or server from the artifact.

- `chio_verify_json` verifies detached single-role wrapper evidence. It
  refuses generic custody statements. It does not validate application fields.
- `chio_verify_capability_json` checks direct issuer and time evidence.
  Delegated inputs require independent parent evidence and currently fail.
- `chio_verify_receipt_json` checks signature and body integrity. It supplies
  no sealed history, replay permission or execution authority.
- `chio_verify_signed_manifest_json` checks a pinned manifest for the expected server.

## Seeds and signing

SDKs that sign (Python today) use these ML-DSA-87 exports. Each is a thin
wrapper over the Rust signer in `chio-binding-helpers`.

- `chio_generate_seed(seed_out, seed_out_len)` fills a caller-owned buffer of
  exactly `CHIO_FFI_SEED_LEN` (32) bytes from the operating system's random
  source. A shorter buffer is refused with `CHIO_FFI_ERROR_BUFFER_TOO_SMALL`,
  and a longer one with `CHIO_FFI_ERROR_INVALID_SEED`. Every refusal leaves the
  whole buffer zeroed, except a length above `isize::MAX`, which is not a
  valid buffer and is refused without being touched. If the operating
  system's random source fails, the call ends the process (fail closed; no
  weaker source is used), so it never returns an unseeded buffer. The caller
  owns the seed and must zeroize it after use.
- `chio_public_key_from_seed(seed, seed_len)` returns the `pk1.` text.
- `chio_key_id(public_key)` returns the 64-hex KeyId.
- `chio_signing_input(schema_id, input_json)` returns the 152 wrapper bytes.
  This is the one export whose data is raw bytes, not UTF-8 text: read
  exactly `data.len` bytes; it is not a C string.
- `chio_sign_json(schema_id, input_json, role, seed, seed_len)` signs under
  `role` (a closed snake_case role name). A schema whose registered role is
  not `role` is refused with `CHIO_FFI_ERROR_ROLE_REFUSED_SCHEMA` before any
  signing. It returns the JSON `{schema_id, canonical_json, key_id,
  signature}`. Signing is hedged, so signature bytes differ on every call.

- `chio_is_valid_public_key`, `chio_is_valid_signature` and
  `chio_is_valid_key_id` return `"true"` or `"false"` for the exact canonical
  `pk1.`, `sig1.` and lowercase-hex KeyId text.

A seed is read in place and never copied into a returned buffer. There is no
custody issuance export.

## Related

- [Architecture](ARCHITECTURE.md)
- [Canonical JSON contract](../../../spec/PROTOCOL.md#41-canonical-json)
- [Invariant helpers](../chio-binding-helpers/README.md)
- [Offline kernel ABI](../chio-cpp-kernel-ffi/README.md)
- [C++ consumer](../../../sdks/cpp/chio-cpp/README.md)
- [License](../../../LICENSE)
