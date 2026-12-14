# chio-cpp-kernel-ffi

This internal crate exposes offline Chio evaluation, capability inspection and
receipt signing through **C ABI 2**. It builds a static library, a dynamic
library and an rlib. Pair the library with the header generated from the same
source and check `chio_kernel_ffi_abi_version() == 2` before using other symbols.

## Usage

Create a kernel once from authenticated host configuration. The host pins
`capability_issuers` as a nonempty array of `pk1.` public keys. Use a distinct
replay authority for each deployment. A configuration template follows.
Replace the placeholders before use.

```json
{
  "capability_issuers": ["<trusted issuer pk1 text>"],
  "proof_replay_authority": {
    "destination_store_uuid": "<unique replay store>",
    "dpop_authority_id": "<authority>",
    "expectation_id": "<expectation>",
    "proof_ttl_secs": 300,
    "max_clock_skew_secs": 30
  },
  "proof_nonce_capacity": 4096
}
```

The following C++ example shows handle ownership and the two checks required
before accepting an invocation. The host provides `consume_allow`, which must
parse the complete length-delimited JSON response and return true only for an
explicit `"verdict":"allow"`. Keep the handle across calls so the replay store
remains effective.

```cpp
#include <chio/chio_kernel_ffi.h>
#include <memory>

using Kernel = std::unique_ptr<ChioKernel, decltype(&chio_kernel_free)>;

Kernel open_kernel(const char* config_json) {
    ChioKernel* raw = nullptr;
    if (chio_kernel_ffi_abi_version() != 2) {
        return Kernel(nullptr, &chio_kernel_free);
    }
    auto result = chio_kernel_new(config_json, &raw);
    chio_kernel_buffer_free(result.data);
    return Kernel(result.status == CHIO_KERNEL_FFI_STATUS_OK ? raw : nullptr,
                  &chio_kernel_free);
}

bool evaluate(const Kernel& kernel, const char* input_json,
              bool (*consume_allow)(const uint8_t*, size_t) noexcept) {
    if (!kernel || !consume_allow) return false;
    auto result = chio_kernel_evaluate_json(kernel.get(), input_json);
    const bool allowed = result.status == CHIO_KERNEL_FFI_STATUS_OK &&
                         result.data.len != 0 &&
                         consume_allow(result.data.ptr, result.data.len);
    chio_kernel_buffer_free(result.data);
    return allowed;
}
```

A successful construction writes the output pointer. Free a handle once, after
all callers finish. Concurrent calls on a live handle serialize. The library
refuses a second live handle for the same destination store. The nonce store
is in memory. A process restart or freed handle loses that state. Maintain one
owner per replay authority across library copies, processes and devices.

## Requests and guarantees

- `chio_kernel_evaluate_json` takes a handle and a JSON object containing
  `capability`, `request`, `subject_key`, `caller_proof` and
  `capability_trust_roots`. The host supplies authenticated scope hashes indexed
  by issuer KeyId, plus optional peer policy, direct root and parent budgets.
  Derive these from trusted policy independently of the submitted token.
- `request` carries `request_id`, `server_id`, `tool_name` and `arguments`.
  The kernel derives the acting subject from a signature under `subject_key`.
  Caller-specified identity, issuer lists and clock overrides are rejected.
- `caller_proof` is unpadded base64url of the signed `chio.dpop_proof.v1` JSON
  envelope. It binds the subject KeyId, capability ID, server, tool, hash of
  canonical arguments, replay authority, nonce and issuance time. Issue it
  strictly after the kernel's startup second. A valid proof consumes a nonce
  even if a later scope or budget check denies the request.
- `chio_kernel_verify_capability_json` inspects an issuer signature and validity
  window. `chio_kernel_verify_capability_with_context_json` also checks negotiated
  features, scope roots and sibling budgets. Both take a handle and emit KeyIds.
  Neither operation admits an invocation or consumes a proof.

Every string argument must be a stable NUL-terminated C string. Always release
`result.data` once with `chio_kernel_buffer_free`, including for errors. Output
is UTF-8 with an explicit byte length and no trailing NUL. An unwinding panic
returns status 2 and error code 255. Discard a poisoned kernel.

## Receipt signing

`chio_kernel_sign_receipt_json(body, content_hex, seed, len)` checks the signer
KeyId and recomputes the body's content hash over the decoded preimage. Paths
holding evaluated content must use this entry point. Use
`chio_kernel_sign_receipt_relaying_trusted_body_json(body, seed, len)` only to
forward an authenticated upstream body when the preimage is unavailable.
The relay trusts the claimed hash. Neither signer accepts a subject-bearing
receipt because neither receives a verified admission.

Supply a fresh writable, non-overlapping copy of the 32-byte seed. The library
wipes the supplied buffer in place on return, including on a bad length, invalid
JSON or an all-zero seed. The host owns the protection and erasure of any other
copies.

## Status

The host controls dispatch, revocation, guards, persistent accounting and
receipt storage. Budget snapshots apply to one call. A completed evaluation
can deny even when the ABI status is OK. Unsupported approval extensions fail
closed. Grants requiring mediated authorization cannot produce offline allows.

## Related

- [Architecture](ARCHITECTURE.md)
- [Capability verification contract](../../../spec/PROTOCOL.md#53-verification-rules)
- [WYSIWYS signing contract](../../../spec/PROTOCOL.md#wysiwys-signing-invariant)
- [Portable kernel core](../../kernel/chio-kernel-core/README.md)
- [Invariant C ABI](../chio-bindings-ffi/README.md)
- [C++ kernel consumer](../../../sdks/cpp/chio-cpp-kernel/README.md)
- [License](../../../LICENSE)
