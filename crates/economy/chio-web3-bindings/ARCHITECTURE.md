# chio-web3-bindings architecture

## Build inputs

`src/interfaces.rs` runs `alloy::sol!` on the bundled interface JSON for each
contract. `src/lib.rs` re-exports the generated modules and embeds each pair
of interface and implementation artifacts with `include_str!`.

| Contract | Rust interface |
| --- | --- |
| `ChioAnchorRegistry` | `IChioAnchorRegistry` |
| `ChioEscrow` | `IChioEscrow` |
| `ChioBondVault` | `IChioBondVault` |
| `ChioPriceResolver` | `IChioPriceResolver` |

Unit tests check artifact names, nonempty ABIs, implementation bytecode and
its hashes, and empty bytecode and hash fields for interfaces. The embedded
local devnet deployment and qualification files are historical test fixtures.

## Verification

Callers supply transport and verify chain identity, deployed code and finality.
The permissionless anchor registry records the first timestamp for each tuple
of operator key ID, checkpoint sequence, Merkle root and tree size. Different
roots at the same sequence can both be recorded. Verifiers authenticate the
checkpoint under the `Checkpoint` role and check inclusion off chain.

[Usage](README.md) · [Solidity package](../../../contracts/README.md)
