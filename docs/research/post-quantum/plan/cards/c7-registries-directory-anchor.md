# C7: the two registries go; one permissionless anchor registry remains

Paths marked [V] were checked on arc `origin/main` at `2949907fc5`. Nothing was built or run. **[U]** marks what was not read.

Size M. Owner WS6. Commissioned by the steward on 2026-12-12.

**No operator directory (steward ruling 2026-12-12, decided by evidence; section 4).** An earlier draft of this card replaced the identity registry with a `ChioOperatorDirectory`. Nothing off chain needs it, so the identity registry is deleted and nothing replaces it. The file name of this card keeps the word for the index only.

## 1. Goal

No Solidity file under `contracts/src` contains `ecrecover`, an ERC-1271 call or EIP-712 code. `ChioIdentityRegistry` is deleted and not replaced. `ChioRootRegistry` is replaced by `ChioAnchorRegistry`, which records when a checkpoint root was first seen and authenticates nobody. Delegates, entity records, on-chain sequencing and on-chain Merkle verification are deleted.

**What authenticates whom after this card.**

| Actor | Authenticated by | What that authority can do | What it cannot do |
|---|---|---|---|
| Operator identity | Nothing on chain. No Chio contract holds an operator table, and no contract has an admin that writes one. | Nothing: there is no entry to write. | Nothing. An operator's key is trusted because the verifier holds its `KeyId` in configuration or reads `operatorKeyId` from the escrow or bond terms it agreed to, and then verifies an ML-DSA-87 signature under that key. |
| Root publisher | Nobody. `anchor` is permissionless. | Record "this tuple was on chain by time T". The first write fixes T. | Give a root any authority. A root is authentic only when a verifier holds the ML-DSA-87 signed checkpoint for it (`Checkpoint` role) and the anchor id computed from that checkpoint is on chain. |

On main a root is accepted because `msg.sender` is the operator's account or its delegate (`contracts/src/ChioRootRegistry.sol:133-176, 297` [V]), and the identity registry accepts a binding on an `ecrecover` or ERC-1271 check of the admin's EIP-712 signature (`contracts/src/ChioIdentityRegistry.sol:208-256` [V]).

## 2. Branch

`pq/c7`, from `project/pq-contracts`, after c3.

Needs from wave 1: nothing by type. `operatorKeyId` is the 32 bytes of `chio_core_types::crypto::KeyId` (w1a); the contracts store it and never recompute it.

## 3. Files and crates

### 3.1 (removed: there is no operator directory)

### 3.2 `contracts/src/interfaces/IChioAnchorRegistry.sol` and `contracts/src/ChioAnchorRegistry.sol` (new)

```solidity
interface IChioAnchorRegistry {
    event Anchored(
        bytes32 indexed anchorId,
        bytes32 indexed operatorKeyId,
        uint64 indexed checkpointSeq,
        bytes32 merkleRoot,
        uint64 treeSize,
        uint64 anchoredAt
    );

    function anchorId(bytes32 operatorKeyId, uint64 checkpointSeq, bytes32 merkleRoot, uint64 treeSize)
        external pure returns (bytes32);
    function anchor(bytes32 operatorKeyId, uint64 checkpointSeq, bytes32 merkleRoot, uint64 treeSize)
        external returns (bytes32 id, uint64 anchoredAt);
    function anchoredAt(bytes32 id) external view returns (uint64);   // 0: never anchored
}
```

- `ANCHOR_TYPEHASH = keccak256("ChioAnchor(bytes32 operatorKeyId,uint64 checkpointSeq,bytes32 merkleRoot,uint64 treeSize)")`; `anchorId = keccak256(abi.encode(ANCHOR_TYPEHASH, operatorKeyId, checkpointSeq, merkleRoot, treeSize))`.
- `anchor`: callable by anyone, no constructor argument, no admin, no pause. Zero key id, zero root or zero tree size reverts `InvalidAnchor`. If the id is not stored: store `uint64(block.timestamp)` and emit `Anchored`. If it is stored: change nothing, emit nothing, and return the stored time. It never reverts on a repeat, so a third party that anchors the same tuple first cannot make the operator's transaction fail; it can only make the time earlier, which is true.
- Storage is one mapping `bytes32 => uint64`. No per-operator latest sequence, no batch range checks, no root-to-tree-size map.
- Two different roots for the same `(operatorKeyId, checkpointSeq)` are two anchors. The contract does not judge between them; an equivocation is visible to anyone who reads the events, and a verifier follows the signed checkpoint it holds.
- No batch entry point. Main has `publishRootBatch` (up to 32) [V]; it is not carried over. If the build lane's gas report shows a need, that is a later card.

### 3.3 Deleted Solidity

| Path | Reason |
|---|---|
| `contracts/src/ChioIdentityRegistry.sol`, `contracts/src/interfaces/IChioIdentityRegistry.sol` | Deleted, not replaced (section 4). |
| `contracts/src/ChioRootRegistry.sol`, `contracts/src/interfaces/IChioRootRegistry.sol` | Replaced by 3.2. |
| `contracts/src/lib/ChioMerkle.sol` | Its last user was the root registry. Inclusion proofs are checked off chain with SHA-256. |
| `contracts/src/mocks/Mock1271Admin.sol` | ERC-1271 test double with `ecrecover` (`:47` [V]). No ERC-1271 path remains. |

`ChioPriceResolver.sol` is not touched. Its admin is an EVM account compared with `msg.sender` (`:36` [V]); it holds no signature check.

### 3.4 Tests and scripts

| Path | Content |
|---|---|
| `contracts/test/anchor.test.mjs` (new) | Section 7. |
| `contracts/test/support/registries.mjs` (new) | `anchorId(...)` computed with `ethers.AbiCoder` and `ethers.keccak256`, independently of the contract. |
| `contracts/test/no-classical-auth.test.mjs` (new) | Reads every `.sol` file under `contracts/src` and fails if any contains `ecrecover`, `isValidSignature`, `EIP712`, `\x19\x01`, `permit(` or `SECP256K1`. Reads every compiled ABI under `contracts/artifacts` outside `mocks/` and fails if any function has a parameter named `signature`, `bindingProof` or `proof` other than `ChioEscrow.release` and `ChioBondVault.settleBond`. Fails if `contracts/artifacts` holds a production artifact outside the exact set `ChioAnchorRegistry`, `ChioEscrow`, `ChioBondVault`, `ChioPriceResolver`, `lib/ChioLmots` and their interfaces. |
| `contracts/scripts/measure-release-gas.mjs` | Add `anchor` (first write and repeat) to the report; no threshold. |

### 3.5 Artifacts and the bindings crate

| Path | Change |
|---|---|
| `contracts/artifacts/**` | Regenerated on the build lane. Delete by hand what `compile.mjs` no longer writes (it never removes a stale file [V]): `ChioIdentityRegistry.json`, `ChioRootRegistry.json`, `interfaces/IChioIdentityRegistry.json`, `interfaces/IChioRootRegistry.json`, `lib/ChioMerkle.json`, `mocks/Mock1271Admin.json`. New: `ChioAnchorRegistry.json` and its interface file. If `lib/` is then empty apart from `ChioLmots.json`, that is expected. |
| `crates/economy/chio-web3-bindings/artifacts/**` | `rsync -a --delete contracts/artifacts/ crates/economy/chio-web3-bindings/artifacts/`. |
| `crates/economy/chio-web3-bindings/src/interfaces.rs` | Replace `root_registry_bindings` and `identity_registry_bindings` (`:5-27` [V]) with `anchor_registry_bindings` (`IChioAnchorRegistry`); `identity_registry_bindings` is deleted with nothing in its place. Delete `ChioMerkleProof` and the two remaining `impl From<..> for root_registry_bindings::ChioMerkle::Proof` blocks (`:68-92` [V]). Re-export the new interface. |
| `crates/economy/chio-web3-bindings/src/lib.rs` | Rename the two root-registry constants at `:20-23, 31-33` [V] to `CHIO_ANCHOR_REGISTRY_*` with the new file names and delete the two identity-registry constants; update the `pub use` at `:15-18` and the test assertions at `:157-158, 175-178` [V]. |
| `crates/economy/chio-web3-bindings/README.md`, `ARCHITECTURE.md` | Name the new contract set. |

**Frontier file.** `ci-gates/pq-cutover-frontier.toml` lists finished crates only; a crate with no row is reported and never fails the check (card w0). This card keeps the row `chio-web3-bindings` (`wave = "c3"`, `cargo check -p chio-web3-bindings`) unchanged and adds no row. It extends the comment block that c3 wrote above that row with one line: `# c7: chio-anchor's EVM module does not compile from c7 until wave 4. chio-anchor has no row until then.` No row for `chio-anchor`, `chio-settle` or `chio-web3` may be added before the wave that rewires them; a reviewer who sees one in a contracts pull request rejects it.

### 3.6 Wave 4 paragraph: `chio-anchor`'s EVM module

`chio-anchor` depends on `chio-core` and `chio-web3` [V], so it does not compile on `project/pq-contracts` and this card cannot change it there. The text below goes into the wave 4 card that holds `chio-anchor`. From the merge of c7 into the cutover until that wave, `chio-anchor`'s EVM module is red.

> **chio-anchor, EVM lane.** The bindings crate now exposes `IChioAnchorRegistry`; `IChioRootRegistry` and `IChioIdentityRegistry` are gone.
> - `src/evm/hashing.rs`: `operator_key_hash` returns the operator's `KeyId` bytes (`binding.certificate.chio_public_key.id()`), not `keccak256` of an Ed25519 key. Delete the Ed25519 guard at `:8-16` [V]. Rename to `operator_key_id` and `operator_key_id_hex`.
> - `src/evm/preparation.rs`: `prepare_root_publication` builds `IChioAnchorRegistry::anchorCall { operatorKeyId, checkpointSeq, merkleRoot, treeSize }` (`:52` builds `publishRootCall` on main [V]). Delete `prepare_delegate_registration` (`:79-110` [V]), `PreparedDelegateRegistration` and `requires_delegate_authorization`.
> - `src/evm/publication.rs`: `confirm_root_publication` calls `anchorId` locally, reads `anchoredAt(id)` and requires it non-zero; it no longer decodes a `RootEntry` (`:68-85` [V]). `inspect_publication_guard` and `ensure_publication_ready` lose the `isAuthorizedPublisherForKeyHash`, `getLatestSeq` and `getLatestRoot` calls (`:357-425, 429-545` [V the first, U the second]); what remains is the RPC reachability check and "already anchored" detection. Sequencing is the checkpoint log's job, not the chain's.
> - `src/evm/verification.rs`: delete the on-chain `verifyInclusionDetailedForKeyHash` call [U lines]. Inclusion is verified locally with the SHA-256 Merkle code and the anchor gives only the time.
> - `src/evm/types.rs`: `EvmAnchorTarget` loses the operator account; the sending account is only a transaction sender. `EvmPublicationGuard` loses the delegate member.
> - `src/evm.rs`: the delegate tests (`:203, 550-576, 1072-1246` [V]) are deleted, #2054; the root-entry tests are rewritten against `anchoredAt`.
> - `chio-web3/src/anchors.rs:136-151` (the matching key-hash check [V in the WS6 file, not re-read]) takes the `KeyId`.
> - `src/discovery.rs` does not read either registry on main [V by grep]. `validate_binding_covers_targets` (`:275-298` [V]) compares the binding's settlement address with the target's operator address; with no operator account on the target it compares the binding's `KeyId` with the configured operator `KeyId` instead.
> - The anchor proof that a verifier accepts is: an ML-DSA-87 signed checkpoint under `Checkpoint`, the anchor id recomputed from it, `anchoredAt(id) > 0` read at a finalized block, and the block time. A registry event without the signed checkpoint proves nothing.

## 4. Plan corrections that apply

- Master plan 5.5: `ecrecover` and EIP-712 are deleted from Chio's contracts.
- `ws6-third-party-boundary.md` section 2.1 said "Identity registry becomes `ChioOperatorDirectory`". That is withdrawn; the file now says the registry is deleted. "Root publication becomes `ChioAnchorRegistry`, permissionless" stands.
- **Why no directory: who reads the identity registry on main, and what each reader needs afterwards** [V by grep of each folder on `origin/main`].
  - `crates/economy/chio-anchor/src`: no reader. `discovery.rs` carries the operator's binding inline in the discovery artifact (`:128`).
  - `crates/economy/chio-settle/src`: `config.rs:222, 292` (the contract address), `channel/funding.rs:199-215, 367-438` (`ChannelIdentityRegistryObservationV1`: operator account, `active`, `operator_key_hash` at a block), `observe.rs` [by count, not read]. Every one mirrors the on-chain operator gate, which ruling 2 removed from `createEscrow` and `lockBond`. After the cutover the escrow terms carry `operatorKeyId` and the service pins the operator `KeyId` from configuration.
  - `crates/economy/chio-web3/src`: `settlement.rs:100-137, 434` (`Web3SettlementIdentityRegistryEvidence`: operator account to key hash, settlement key, epoch, `active`), `chain.rs:45, 273, 298` and `contracts.rs:16, 126` (address and contract kind). The same gate, as evidence. The c5 paragraph deletes them.
  - `crates/products/chio-cli/src/cli/dispatch/proof`: `env.rs:1119`, `fixture.rs:2538-2653` build proof fixtures with the registry address and codehash. They follow the proof-bundle body at the freeze.
  - `sdks`: only generated types in `sdks/go/chio-go-http/types.go`; no hand-written reader and no web3 folder that calls a contract.
  - No reader looks up a binding by key id. A directory entry would also be written by an EVM account, so no reader could trust it without the configured `KeyId` it already needs. It would be a contract nobody reads.
- Boundary register row 1 (EVM account signatures): the directory admin is no longer named there (edited in `ws6-third-party-boundary.md` section 3).
- Boundary register row 2: "root was on chain at time T" rests on chain consensus.

## 5. Dependencies and overlaps

- Must merge first: c3. c3 leaves both registries, `ChioMerkle.sol` and `Mock1271Admin.sol` byte-identical and requires their artifacts unchanged; this card ends that.
- c4 does not use either registry.
- c6 (devnet qualification and parity) merges after this card: the deployment manifests, the qualification script and the contract package file all name the two old registries [V `crates/economy/chio-web3-bindings/deployments/local-devnet.json`, 4 mentions]. They stay stale between c7 and c6. `lib.rs` embeds the old deployment and report files with `include_str!`; they still compile.
- Shared files: `contracts/scripts/measure-release-gas.mjs` (c3 creates it), both artifact trees, `interfaces.rs` and `lib.rs` in the bindings crate (c3 edits `interfaces.rs` first).
- Red after this card until their own cards: everything c3 lists, plus `chio-anchor`'s EVM module (3.6) and every reader of identity-registry evidence in `chio-web3/src/settlement_proof*.rs`, `chio-settle/src/observe.rs` and `chio-settle/src/config.rs` [V by grep count; not read]. Those belong to the waves that hold `chio-web3` and `chio-settle`; the c5 paragraph names them.

## 6. Must not change

- `ChioEscrow.sol`, `ChioBondVault.sol`, `ChioLmots.sol`, their interfaces, tests and artifacts (c2, c3). Their artifact files must come out byte-identical.
- `ChioPriceResolver.sol` and its interface and mocks.
- No signature argument, no account allowlist and no admin on the anchor registry. No upgrade proxy on either contract.
- No operator table, allowlist or directory contract is added under any name.
- `contracts/scripts/*.mjs` other than the gas script; `docs/standards/*`; `contracts/deployments/*`; `contracts/release/*` (c6).

## 7. Tests

`contracts/test/anchor.test.mjs`
- `anchor id matches the independent computation and changes with every argument` (four sub-cases)
- `first anchor stores the block time and emits`
- `anchor can be sent by any account`
- `repeat anchor keeps the first time, emits nothing and does not revert` (advance the chain time between the two calls)
- `repeat anchor from a different account keeps the first time`
- `anchor rejects a zero key id, a zero root and a zero tree size`
- `two roots for the same key id and sequence are both recorded under different ids`
- `anchoredAt of an unknown id is zero`
- `the abi has exactly anchorId, anchor and anchoredAt`

`contracts/test/no-classical-auth.test.mjs`
- `no source file contains signature-recovery or typed-data code`
- `no production abi takes a signature or proof outside release and settleBond`
- `the production artifact set is exactly the four contracts and the verifier library`

Delete: none in `contracts/` (there were no Solidity test files on main [V]). The Rust tests deleted in 3.6 are deleted by the wave 4 card.

## 8. Acceptance evidence

Run by the build lane on `pq/c7`.

| Command | Must print |
|---|---|
| `pnpm --dir contracts install --frozen-lockfile` | Exit 0, lockfile unchanged. |
| `pnpm --dir contracts test` | `# fail 0`; `anchor.test.mjs` at least 9 passing, `no-classical-auth.test.mjs` 3. |
| `pnpm --dir contracts test:gas` | The lines from c2 and c3, exit 0; `contracts/reports/release-gas.json` has the `anchor` entries. |
| `git grep -nE 'ecrecover\|isValidSignature\|EIP712\|ERC1271\|ChioMerkle\|delegate\|Delegate\|edKeyHash\|settlementKey' HEAD -- contracts/src` | Nothing. |
| `git grep -n 'msg\.sender' HEAD -- contracts/src/ChioAnchorRegistry.sol` | Nothing. |
| `git ls-files contracts/src | grep -ci 'identity\|directory'` | `0`. |
| `git grep -nE 'IChioAnchorRegistry\|IdentityRegistry' HEAD -- contracts/src/ChioEscrow.sol contracts/src/ChioBondVault.sol` | Nothing. |
| `diff -qr contracts/artifacts crates/economy/chio-web3-bindings/artifacts` | Nothing. |
| `git diff --stat origin/project/pq-contracts -- contracts/artifacts/ChioEscrow.json contracts/artifacts/ChioBondVault.json contracts/artifacts/ChioPriceResolver.json contracts/artifacts/lib/ChioLmots.json` | Nothing. |
| `cargo check -p chio-web3-bindings` | No errors. |
| `python3 scripts/check-pq-cutover-frontier.py run` | `failed=0`. |

Measured gas, filled in by the build lane from the report: `anchor` first write and repeat. The card is done without a threshold for these; the numbers go into c6's deployment policy.

## 9. Unverified

- Nothing was compiled or run.
- `chio-anchor/src/evm/publication.rs` was read by grep only (function names and the registry calls), not line by line; `verification.rs`, `types.rs`, `validation.rs` and `records.rs` were not read. The wave 4 author re-derives the line ranges in 3.6.
- Whether anything outside `chio-anchor`, `chio-settle`, `chio-web3`, `chio-finding` and `chio-cli`'s proof fixtures reads the two registries. The grep covered `crates/economy`, `crates/platform` and `crates/products/chio-cli/src` only.
- `chio-settle/src/observe.rs` and `chio-settle/src/finding_enforcement` were counted, not read, for the directory decision; if the wave 3 author finds a reader there that needs an on-chain operator table for a reason other than the removed gate, that is a change request, not a reason to add a contract quietly.
- Whether `sol!` in the bindings crate needs anything beyond the two interface artifacts (for example a struct that only the deleted interfaces defined and another module names). The `cargo check` row decides.
- Open for the steward, with my recommendation in each case:
  1. **No operator directory.** Ruled by evidence on 2026-12-12 (section 4).
  2. **No batch anchoring.** Dropped as unneeded until measured.
  3. **A repeat anchor does not revert.** Chosen so a front-runner cannot fail the operator's transaction.
