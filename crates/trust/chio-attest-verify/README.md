# chio-attest-verify

Verification of third-party TEE quotes for Chio. The crate checks a SEV-SNP,
TDX or Nitro quote against vendor collateral. It then checks that the quote
binds a Chio kernel key and a receipt root.

Vendors sign these quotes with classical keys. The crate is a boundary crate:
it reads third-party evidence and is never a Chio signing authority.

## What this crate does not do

- Guard modules. `chio-guard-registry` verifies the publisher's ML-DSA-87
  signature under the `GuardModule` role.
- Operator configuration. A file that the operator writes is a Chio-signed
  artifact under the `OperatorConfig` role. The crate that reads the file
  verifies it against its configured trusted signer keys. An empty trusted set
  refuses every file. The Bedrock adapter does this for its IAM principals
  file (card a8s).
- Tenant policy. The tenant policy surface is deleted (card a8s).

## Usage

```rust
use chio_attest_verify::{expect_report_data, QuoteVerificationContext};
let context = QuoteVerificationContext::new(&kernel_pk, &receipt_root);
let report_data: [u8; 64] = context.expected_report_data();
assert_eq!(report_data, expect_report_data(&kernel_pk, &receipt_root));
```

The quote backends compare all 64 bytes of the quote's report data with
this value.

## Features

| Feature | Default | Effect |
| --- | --- | --- |
| `default` | Yes | Empty. Report-data binding and quote types only. |
| `tee-quotes` | No | Enables the TDX, SEV-SNP and Nitro backends and their ECDSA dependencies. |
| `kani` | No | Selects software SHA-256 and core Kani support. Harnesses require `cfg(kani)`. |
| `kani-research` | No | Includes `kani` and opt-in unproved research harnesses. |

## Guarantees

- `expect_report_data` hashes the kernel key and the 32-byte receipt root,
  then zero-pads the result to 64 bytes.
- SEV-SNP also pins a 48-byte launch digest. Nitro also checks PCR0 and a
  five-minute timestamp skew. TDX checks the header vendor, the key type and
  the TCB recovery id.
- A quote is freshness-bounded evidence. It never gates loading a key.

## Status

The quote backends verify signatures, report bindings and selected
measurements against collateral that the caller supplies. The chain helpers
compare root bytes only. They do not verify the certificate signatures in the
chain. Real vendor collateral needs more checks. TDX has no explicit
measurement expectation.

Planned work (plan WS6):

- Real chain validation for SEV-SNP, TDX and Nitro.
- Report data that binds the kernel's `KeyId`.
  `TODO(pq-code)`: the new binding function name is open (card a8s leaves it open).
- An ML-DSA-87 verification receipt for each verified quote.
  `TODO(pq-code)`: the receipt type and schema id in code are open (card a8s leaves them open).

## Related

- [Architecture](ARCHITECTURE.md)
- [Protocol contract](../../../spec/PROTOCOL.md#41-canonical-json)
- [chio-guard-registry](../../guards/chio-guard-registry/README.md)

[License](../../../LICENSE)
