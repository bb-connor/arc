# chio-kernel-mobile

Synchronous Rust and UniFFI entry points for embedding Chio's portable kernel
in an iOS or Android application. JSON carries capabilities, requests, and
receipts across the language boundary. The library emits static, shared, and
Rust library artifacts.

## Usage

Construct a `PortableKernel` from the host's pinned configuration. Reuse that
instance for every request in the replay domain. Read [the bindings guide](bindings/README.md)
for the configuration and proof fields.

```rust
use chio_kernel_mobile::{ChioMobileError, PortableKernel};

fn open(config_json: String) -> Result<PortableKernel, ChioMobileError> {
    PortableKernel::new(config_json)
}

fn check(kernel: &PortableKernel, request_json: String) -> Result<String, ChioMobileError> {
    kernel.evaluate(request_json)
}
```

Generate Swift or Kotlin bindings using the workspace-locked UniFFI example:

```bash
cargo run --locked -p chio-kernel-mobile --example bindgen -- --help
```

Follow the [bindings guide](bindings/README.md) for language generation and
linking. iOS builds need an Apple SDK on Darwin and the matching Rust target;
Android builds need the matching Rust target, Android NDK, and linker setup.
The target-backed script covers `aarch64-apple-ios`,
`aarch64-apple-ios-sim`, and `aarch64-linux-android` when provisioned.

## Admission and signing

- `verify_capability` checks the issuer, signature and time window.
  `verify_capability_with_context` also checks independent scope roots,
  negotiated family evidence and delegated budget snapshots.
- `evaluate` requires a fresh `chio.dpop_proof.v1` signed by the verified
  subject for the capability ID, server, tool, arguments and replay domain.
  Unsupported authorization extensions fail before proof consumption.
  A grant requiring mediated enforcement still yields a deny verdict.
- `sign_receipt` checks the supplied content bytes against the receipt hash.
  `sign_receipt_relaying_trusted_body` requires a separately trusted body.
  Neither API accepts a receipt with a supplied subject.
- Pass a nonzero 32-byte seed as Swift `Data` or Kotlin `ByteArray`.
  Rust wipes its copy. The host must wipe its own copies even on errors.
- UniFFI reports an unwinding panic as an unexpected error. Discard an
  instance with poisoned state. Later calls on it return `Internal`.

## Status

Evaluation uses
an empty guard pipeline and a caller-seeded in-memory budget registry per call.
The app owns revocation, durable accounting, transport, and receipt storage.
`attest_app_attest` and `attest_play_integrity` produce challenge envelopes;
the host obtains the platform evidence. `inspect_mobile_receipt_envelopes`
returns a non-authoritative shape inspection. Production Play Integrity
verification currently fails closed: the pinned Google root is a synthetic
fixture, and this mobile API disables caller-supplied JWKS. Host tests alone do not establish
iOS or Android behavior; validate each platform on its provisioned target.

## Related

- [Architecture](ARCHITECTURE.md)
- [Capability contract](../../../spec/PROTOCOL.md#5-capability-contract)
- [Portable kernel](../chio-kernel-core/README.md)
- [License](../../../LICENSE)
