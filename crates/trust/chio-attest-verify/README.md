# chio-attest-verify

TEE quote verification for Chio kernels. A `QuoteVerifier` backend checks a
TDX, SEV-SNP or Nitro quote against caller-supplied collateral and binds its
64-byte `report_data` slot to the kernel `KeyId` and a receipt root.

## Usage

```rust
use chio_attest_verify::{expect_report_data, QuoteVerificationContext};
use chio_core_types::crypto::KeyId;

let kernel = KeyId::from_bytes([7; 32]);
let receipt_root = [9; 32];
let expected = expect_report_data(&kernel, &receipt_root);
assert_eq!(
    QuoteVerificationContext::new(&kernel, &receipt_root).expected_report_data(),
    expected
);
```

## Features

| Feature | Default | Effect |
| --- | --- | --- |
| `default` | Yes | Empty; the report-data binding and quote types only. |
| `tee-quotes` | No | Enables TDX, SEV-SNP, Nitro, and ECDSA quote dependencies. |
| `kani` | No | Selects software SHA-256 and core Kani support; harnesses require `cfg(kani)`. |
| `kani-research` | No | Includes `kani` and opt-in unproved crypto research harnesses. |

## Guarantees

- `expect_report_data` returns `SHA-256(chio.tee.report-data.v1\0 ||
  KeyId || receipt_root)` followed by 32 zero bytes. Backends compare all
  64 bytes.
- Every backend is fail-closed: a partial verification returns an
  `AttestError`, never `Ok`.

## Status

Optional quote backends verify signatures, report bindings, and selected
measurements against supplied collateral.
Their chain helpers check byte shape/root equality without verifying X.509
chain signatures; real vendor collateral and hardware acceptance require
additional validation. TDX has no explicit measurement expectation.

## Related

- [Architecture](ARCHITECTURE.md)
- [Protocol contract](../../../spec/PROTOCOL.md#41-canonical-json)

[License](../../../LICENSE)
