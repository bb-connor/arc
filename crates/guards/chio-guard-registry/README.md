# chio-guard-registry

Distributes Chio guard artifacts through OCI registries and a digest-addressed
local cache. It validates artifact packaging and admits modules through the one
guard module verifier in `chio-wasm-guards` (ML-DSA-87 under the GuardModule
role, host-pinned keys). Kernel guard execution also belongs to
`chio-wasm-guards`.

## Usage

Parse a pull reference without network or filesystem operations:

```rust
use chio_guard_registry::GuardOciRef;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let reference: GuardOciRef = format!(
        "oci://registry.example.com/team/guard@sha256:{}", "a".repeat(64)
    ).parse()?;
    assert_eq!(reference.registry(), "registry.example.com");
    assert_eq!(reference.repository(), "team/guard");
    Ok(())
}
```

The sample uses default features and the crate's public reference parser.
For retrieval, call `GuardRegistryClient::pull_guard_to_cache` with a cache,
credentials and a `GuardModuleExpectation` (name, version, signer pin and host
`TrustedGuardModuleKeys`). Then call `load_guard_with_policy` with the same
expectation on every load and build the backend from the returned admission.

## Features

| Feature | Default | Effect |
| --- | --- | --- |
| `default` | Yes | Empty; transport, cache, and verification APIs are available. |
| `marketplace` | No | Adds marketplace price/reputation metadata and discovery helpers. |

## Guarantees

- `GuardOciRef::from_str` requires `oci://`, an explicit registry, and a lowercase
  SHA-256 digest. Pull references reject tags accompanying a digest.
- Artifact validation checks the pinned OCI manifest and descriptor bytes,
  sizes, media types, and WIT/module/guard-manifest layer order.
- The config blob is the closed `chio.guard.config.v2` object. It carries the
  publisher `signer` and the exact signed module statement (`module_signature`).
  Unknown members, a missing signature and mismatched signers are refused.
- The cache layout is closed: a directory holding any other file fails
  validation.
- Pull verifies the module before any cache write. `load_guard_with_policy`
  checks completeness and integrity, then verifies the cached bytes on every
  load, including a cache hit. Offline misses deny.
- `GuardModuleAdmission` is built only from a verified module. Its digest must
  equal the module layer descriptor digest
  (`guard_module_admission_digest_mismatch` otherwise).

## Status

OCI publication, pull, cache validation and offline load admission are
implemented. Registry paths do not grant host-function capabilities.
The ignored Zot integration test requires Docker and downloads a registry image.
Marketplace metadata does not perform payment or runtime policy activation.

## Related

- [Architecture](ARCHITECTURE.md)
- [Protocol trust boundaries](../../../spec/PROTOCOL.md#3-components-and-trust-boundaries)
- [WASM guards](../chio-wasm-guards/README.md)

[License](../../../LICENSE)
