# chio-anchor

`chio-anchor` normalizes checkpoint proofs across the EVM anchor registry,
Bitcoin OTS, and Solana memo records. It consumes kernel checkpoints and
evidence exports, with separate APIs for local proof checks and EVM
publication.

## Usage

Verify a proof bundle under the operator keys from your own configuration:

```rust,ignore
use chio_anchor::verify_proof_bundle;
use chio_core::web3::anchors::Web3OperatorPins;

// `pins` holds the operator's Subject, Receipt and Checkpoint key ids and
// `keys` resolves each role to its enrolled key. Neither comes from the
// bundle.
let report = verify_proof_bundle(&bundle, &pins, &keys)?;
assert!(report.verified);
```

## Features

| Feature | Default | Effect |
| --- | --- | --- |
| `default` | Yes | Enables `web3`. |
| `web3` | Yes | Enables the entire crate API and its cryptographic, HTTP, kernel, and contract-binding dependencies. Disabling it leaves no public items. |
| `fuzz` | No | Enables `web3`, `arbitrary`, and the public verifier fuzz entry point. |
| `kani` | No | Enables `web3`; harness code additionally requires the Kani toolchain's `cfg(kani)`. |

## Guarantees

Every verifier takes the operator's role keys from the caller: a
`Web3OperatorPins` (Subject, Receipt and Checkpoint key ids) and a
`RoleKeyResolver`. Key ids are compared before any signature is checked, so a
self-consistent proof from another key is refused. The inclusion proof and
proof bundle containers are unsigned.

`confirm_root_publication` checks the chain id, the transaction receipt, any
matching `Anchored` event, and `anchoredAt` for the checkpoint's anchor id at
a canonical finalized block. `verify_proof_bundle` checks carried proof
material locally and reads no chain state.

## Status

EVM RPC dispatch is implemented. The signed checkpoint-ID batch and its
witness clients were deleted (#2054); Bitcoin OTS proofs are prepared and
checked against caller-supplied calendar output.
The Chainlink Functions lane prepares audit requests but refuses every verified
response: no Functions consumer verifies ML-DSA-87 receipt signatures.
Solana support prepares memo data and validates records supplied by the caller.
The application owns durable checkpoint storage, scheduling, and key trust.

## Related

- [Architecture](ARCHITECTURE.md)
- [Contract bindings](../chio-web3-bindings/README.md)
- [License](../../../LICENSE)
