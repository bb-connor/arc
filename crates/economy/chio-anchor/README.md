# chio-anchor

`chio-anchor` builds signed checkpoint-ID batches and normalizes checkpoint
proofs across the EVM anchor registry, Bitcoin OTS, and Solana memo records.
It consumes kernel checkpoints and evidence exports, with separate APIs for
local proof checks, EVM publication, and public-witness verification.

## Usage

Build and verify a local batch without contacting a witness service:

```rust
use chio_anchor::{
    build_anchor_batch, verify_anchor_batch, AnchorBatchWitness,
    AnchorBatchWitnessKind, WitnessState,
};
use chio_core::{hashing::Hash, Keypair};

fn main() -> Result<(), chio_anchor::AnchorError> {
    let signer = Keypair::from_seed(&[7; 32]);
    let batch = build_anchor_batch(
        vec!["checkpoint-1".into(), "checkpoint-2".into()],
        AnchorBatchWitness {
            kind: AnchorBatchWitnessKind::Ots,
            witness_id: "local-pending".into(),
            root: Hash::zero(),
            observed_at: None,
        },
        1_700_000_000,
        &signer,
    )?;
    // The verifier's key comes from its own configuration.
    verify_anchor_batch(&batch, &signer.public_key())?;
    assert_eq!(batch.body.witness_state, WitnessState::Pending);
    Ok(())
}
```

The builder replaces the supplied witness root with the computed Merkle root.
The pending descriptor records an intended lane; public-witness acceptance
requires the asynchronous policy verifier and a trusted lane client.

## Features

| Feature | Default | Effect |
| --- | --- | --- |
| `default` | Yes | Enables `web3`. |
| `web3` | Yes | Enables the entire crate API and its cryptographic, HTTP, kernel, and contract-binding dependencies. Disabling it leaves no public items. |
| `fuzz` | No | Enables `web3`, `arbitrary`, and the public verifier fuzz entry point. |
| `kani` | No | Enables `web3`; harness code additionally requires the Kani toolchain's `cfg(kani)`. |

## Guarantees

`verify_anchor_batch` reconstructs the Merkle root, checks ordered inclusions
and witness-root binding, and verifies the canonical body signature under the
key the caller pins. A batch naming any other signer is refused first.
`verify_anchor_batch_with_witness_policy` rejects required public-witness
policies; use `verify_anchor_batch_with_witness_policy_async` for that route.
Its stale fallback uses verifier-owned cache times keyed by `batch_body_hash`.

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

EVM RPC dispatch and the OTS calendar client are implemented.
`OtsClient` yields advisory receipts and rejects required-witness verification.
The Chainlink Functions lane prepares audit requests but refuses every verified
response: no Functions consumer verifies ML-DSA-87 receipt signatures.
Solana support prepares memo data and validates records supplied by the caller.
The application owns durable checkpoint storage, scheduling, and key trust.

## Related

- [Architecture](ARCHITECTURE.md)
- [Protocol anchor batches](../../../spec/PROTOCOL.md#651-anchor-batch-v1)
- [Contract bindings](../chio-web3-bindings/README.md)
- [License](../../../LICENSE)
