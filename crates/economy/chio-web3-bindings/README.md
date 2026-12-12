# chio-web3-bindings

`chio-web3-bindings` packages Alloy call/event types and compiled artifacts for
Chio's anchor registry, escrow, bond vault, price resolver, and LM-OTS verifier
library. `TODO(pq-code)`: specified, not built. Card c7 replaces the root
registry with the anchor registry and deletes the identity registry. The
bindings are generated from bundled interface JSON at compile time.
Anchor and settlement runtimes use them to encode and decode contract data.

## Usage

Encode an anchor-registry call locally with the default `web3` feature
(`TODO(pq-code)`: card c7 adds `IChioAnchorRegistry`):

```rust
use alloy::{primitives::B256, sol_types::SolCall};
use chio_web3_bindings::IChioAnchorRegistry;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let call = IChioAnchorRegistry::anchorCall {
        operatorKeyId: B256::from([0x11; 32]),
        checkpointSeq: 42,
        merkleRoot: B256::from([0x22; 32]),
        treeSize: 7,
    };
    let encoded = call.abi_encode();
    let decoded = IChioAnchorRegistry::anchorCall::abi_decode(&encoded)?;
    assert_eq!(decoded.checkpointSeq, 42);
    assert_eq!(decoded.operatorKeyId, call.operatorKeyId);
    Ok(())
}
```

This produces calldata; the application supplies a reviewed contract address,
provider, and chain configuration for an actual call.

## Features

| Feature | Default | Effect |
| --- | --- | --- |
| `default` | Yes | Enables `web3`. |
| `web3` | Yes | Enables Alloy and `serde_json` and the whole crate API. Without it the crate exposes no public items. |

## Guarantees

`interfaces` derives function/event shapes from the interface artifacts. No
contract takes a Merkle proof, so the crate has no proof conversion. Inclusion
proofs are checked off chain. `TODO(pq-code)`: cards c3 and c7 delete
`ChioMerkleProof`.

Artifact tests check nonempty implementation bytecode and recompute its hashes.
Parity tests compare generated signatures/selectors with interface JSON and
check that implementations cover the interface surface. Those tests do not
query deployed contract code.

## Status

Compiled interface and implementation artifacts are embedded as string
constants. Bundled local-devnet deployment and qualification JSON serve as test
fixtures. Applications must collect current deployment/codehash evidence and
verify trust before dispatch. This crate provides no signer, RPC transport,
transaction submission, or runtime persistence.

## Related

- [Architecture](ARCHITECTURE.md)
- [Protocol trust-control contract](../../../spec/PROTOCOL.md#9-trust-control-contract)
- [Solidity contracts](../../../contracts/README.md)
- [Anchor runtime](../chio-anchor/README.md)
- [License](../../../LICENSE)
