# chio-web3-bindings

The default `web3` feature exposes Alloy bindings for
`ChioAnchorRegistry`, `ChioEscrow`, `ChioBondVault`, and `ChioPriceResolver`.
Disabling it removes the public API.

## Encode a timestamp lookup

This example encodes and decodes an `anchoredAt` call locally with a sample ID.

```rust
use alloy::{primitives::B256, sol_types::SolCall};
use chio_web3_bindings::IChioAnchorRegistry;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let id = B256::from([0x11; 32]);
    let encoded = IChioAnchorRegistry::anchoredAtCall { id }.abi_encode();
    let decoded = IChioAnchorRegistry::anchoredAtCall::abi_decode(&encoded)?;
    assert_eq!(decoded.id, id);
    Ok(())
}
```

Anyone can submit an anchor. Verify the signed checkpoint independently and
derive the anchor ID from its fields with `anchorId`. Query `anchoredAt` at a
finalized block using your own provider and verified contract address. Zero
means the registry has no record of that ID. A positive value is the first
recorded block timestamp.

[Architecture](ARCHITECTURE.md) · [Solidity contracts](../../../contracts/README.md) ·
[Anchor runtime](../chio-anchor/README.md) · [Trust control](../../../spec/PROTOCOL.md#9-trust-control-contract) ·
[License](../../../LICENSE)
