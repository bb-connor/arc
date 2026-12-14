# chio-anchor architecture

## Responsibility and boundary

The crate owns checkpoint-proof projection, signed checkpoint-ID batches,
publication preparation, EVM RPC helpers, and witness-policy evaluation.
`AnchorServiceConfig` describes targets; it creates no scheduler or durable
store. Public lane APIs are re-exported from private modules at the root.
`metrics` is public, and `fuzz` is public under its feature.

Kernel checkpoints and receipt exports arrive from `chio-kernel-core` types.
Applications provide role signers, the operator's pinned role keys, RPC policy,
and external observations. Durable receipt storage and kernel-signed checkpoint
issuance are prerequisites when the surrounding runtime claims anchor readiness.

## Structure

| Module | Responsibility |
| --- | --- |
| `lib` | Binds Web3 statements to kernel checkpoints; projects evidence exports. |
| `batch` | Builds/signs ID Merkle trees and verifies local batch structure. |
| `witness` | Stable batch hash, witness lifecycle, async clients, verifier cache policy. |
| `witness/ots` | Calendar submission and advisory OTS receipts. |
| `evm` | Splits preparation, RPC, publication confirmation, validation, hashing, and records. |
| `bitcoin`, `solana` | Super-root/OTS linkage and canonical memo-record checks. |
| `bundle`, `discovery` | Lane composition, publication records, service/freshness policy. |
| `functions`, `automation` | Functions request assessment and publication-job assessment. |
| `ops`, `metrics` | Emergency controls, lane/indexer reports, counters and latency export. |

## Data and control flow

`build_anchor_inclusion_proof` takes a Web3 checkpoint statement signed by the
Checkpoint role, compares every key id with the caller's `Web3OperatorPins`,
then validates and verifies the proof under the caller's `RoleKeyResolver`.
The evidence-export variant finds the requested receipt and its checkpoint,
verifies the kernel checkpoint under the pinned Checkpoint key, and requires the
statement to cover every signed kernel field. A kernel signature never stands in
for a statement signature: the signed bodies differ.

`prepare_root_publication` checks the target, the pinned operator key ids,
binding purpose and chain scope, and verifies the checkpoint and binding under
the pinned keys before encoding the permissionless
`anchor(operatorKeyId, checkpointSeq, merkleRoot, treeSize)` call. Any sender
may submit it. `publish_root` estimates gas and uses `eth_sendTransaction`; the
provider must authorize the publisher account. It does not invoke the
readiness preflight itself.

`confirm_root_publication` checks the served chain id, receipt success and
target, any `Anchored` event for the anchor id, and reads `anchoredAt(id)` at
the latest finalized block through an EIP-1898 canonical block-hash call (with
a narrowly matched Ganache fallback to block number). The transaction block
must be finalized and still canonical. A repeat `anchor` call emits no event
and keeps the earlier time. RPC results remain observations from the
configured endpoint.

## Trust and invariants

`build_anchor_batch` canonicalizes each ID, constructs ordered inclusions,
overwrites the descriptor root, signs the body, and starts in `Pending`.
`verify_anchor_batch` reconstructs the tree and checks leaf hashes, inclusion
order, witness-root equality, and the signature under the caller's pinned key,
after refusing any other signer id. ID membership
alone supplies no verification of the underlying checkpoint objects.

The sync witness-policy wrapper rejects `require_public_witness=true` before
structural checks. The async wrapper requires live witness validation for
`Witnessed`; `Stale` requires a verifier-owned cache time for the stable
`batch_body_hash`, within policy age and never in the verifier's future.
The stable hash excludes lane-assigned IDs and witness lifecycle timestamps.

OTS witness verification
fails closed because marker-only timestamp material cannot establish trusted
Bitcoin publication. Witness clients currently use direct reqwest clients;
EVM RPC helpers separately enforce `HttpEgressContract`.

`verify_proof_bundle` compares the proof's key ids with the caller's
`Web3OperatorPins` before any signature, verifies the receipt, checkpoint
statement and binding under the pinned role keys, and checks declared lane
material. Bundles require a primary chain record. Bitcoin linkage checks digest and
attestation-height markers, and Solana checks canonical memo/root/sequence;
neither path independently fetches trusted chain state. Discovery-aware checks
also verify the discovery binding under the pinned Subject key and enforce
identity agreement, lane inventory, and supplied freshness state. Only the
binding inside a discovery artifact is authenticated.

## Dependencies

`chio-core` supplies canonical signing, role keys, Merkle hashing, receipts, and
web3 types; `chio-kernel-core` verifies kernel checkpoints under role keys. `chio-web3-bindings` and Alloy
encode/decode EVM calls. `reqwest` provides HTTP transport, `opentimestamps`
parses OTS documents.
`chio-egress-contract` constrains EVM RPC dispatch; `chio-metrics-spec` provides
metric names and support. `arbitrary` is enabled only by `fuzz`.

## Verification

Use `cargo test -p chio-anchor` with default `web3` enabled.
`batch` tests cover round trips and forged roots; `witness` tests cover pending,
self-asserted witnessed states, stale cache binding, and policy routing.
Pinning tests cover attacker-key proofs, empty trust sets, and key-id refusal
before any signature.
EVM tests use loopback JSON-RPC servers and may skip when loopback binding is
unavailable. Integration tests cover statement and kernel agreement, discovery, Functions
response binding, emergency operations, OTS continuity, and memo validation.
Kani harnesses require the Kani toolchain; ordinary feature activation does
not execute a proof campaign.

[README](README.md) · [Protocol checkpoints](../../../spec/PROTOCOL.md#65-checkpoints)
