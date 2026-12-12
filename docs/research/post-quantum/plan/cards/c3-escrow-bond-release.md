# C3: escrow and bond settle once, on an LM-OTS signature (Solidity)

Paths marked [V] were checked on arc `origin/main` at `2949907fc5`. Nothing was built or run.

Scope note. The orchestrator's outline put the Rust side in this card. It is card c4, for the reason in section 5. This card is the Solidity change, its tests, and the one Rust edit without which the bindings crate stops compiling.

## 1. Goal

`ChioEscrow` and `ChioBondVault` move funds on exactly two grounds: a valid LM-OTS signature under the key fixed in the terms, or the deadline passing. Each escrow and each bond settles once. Their terms carry the operator key id, the LM-OTS key and `releaseKeyOfferDigest`, so the id commits to the exact offer. Neither contract contains `ecrecover`, EIP-712, `permit`, a Merkle proof, or a caller check that decides where funds go, and neither depends on the root registry or the identity registry.

## 2. Branch

`pq/c3`, started from `project/pq-contracts` after c2 has merged.

Needs from wave 1: nothing by type in Solidity. `operatorKeyId` is the 32 bytes of `chio_core_types::crypto::KeyId` (wave 1a); the contracts store it and never recompute it.

## 3. Files and crates

### 3.1 `contracts/src/interfaces/IChioEscrow.sol` (rewrite) [V]

```solidity
interface IChioEscrow {
    struct EscrowTerms {
        bytes32 capabilityId;
        address depositor;
        address beneficiary;
        address token;
        uint256 maxAmount;
        uint256 deadline;
        bytes32 operatorKeyId;          // KeyId of the operator's ML-DSA-87 key
        bytes16 releaseKeyIdentifier;   // LM-OTS I
        bytes32 releaseKey;             // LM-OTS K (q is always 0)
        bytes32 releaseKeyOfferDigest;  // SHA-256 of the offer's 152-byte signing wrapper (card c4)
    }

    event EscrowCreated(
        bytes32 indexed escrowId, bytes32 indexed capabilityId, address indexed depositor,
        address beneficiary, address token, uint256 maxAmount, uint256 deadline,
        bytes32 operatorKeyId, bytes16 releaseKeyIdentifier, bytes32 releaseKey, bytes32 releaseKeyOfferDigest
    );
    event EscrowSettled(bytes32 indexed escrowId, bytes32 indexed receiptHash, uint256 amount, uint256 remainder);
    event EscrowRefunded(bytes32 indexed escrowId, uint256 amount);
    event TokenAllowedSet(address indexed token, bool allowed);
    event PausedSet(address indexed admin, bool paused);
    event AdminTransferStarted(address indexed currentAdmin, address indexed pendingAdmin);
    event AdminTransferred(address indexed previousAdmin, address indexed newAdmin);

    function admin() external view returns (address);
    function pendingAdmin() external view returns (address);
    function paused() external view returns (bool);
    function transferAdmin(address newAdmin) external;
    function acceptAdmin() external;
    function setPaused(bool paused_) external;
    function setTokenAllowed(address token, bool allowed) external;
    function tokenAllowed(address token) external view returns (bool);

    function deriveEscrowId(EscrowTerms calldata terms) external view returns (bytes32 escrowId);
    function releaseDigest(bytes32 escrowId, bytes32 receiptHash, uint256 amount) external view returns (bytes32);
    function createEscrow(EscrowTerms calldata terms) external returns (bytes32 escrowId);
    function release(bytes32 escrowId, bytes32 receiptHash, uint256 amount, bytes calldata signature) external;
    function refund(bytes32 escrowId) external;
    function getEscrow(bytes32 escrowId)
        external view
        returns (EscrowTerms memory terms, uint256 deposited, uint256 released, bool settled, bool refunded);
}
```

Deleted from the interface: `EscrowPartialRelease`, `createEscrowWithPermit`, `releaseWithProof`, `releaseWithProofDetailed`, `releaseWithSignature`, `partialReleaseWithProof`, `partialReleaseWithProofDetailed`, the `operator` and `operatorKeyHash` members, and the `ChioMerkle` import.

### 3.2 `contracts/src/ChioEscrow.sol` (rewrite; 512 lines on main [V])

- Constructor: `constructor(address admin_)`. `rootRegistry` and `identityRegistry` are gone.
- Constants:
  - `ESCROW_ID_TYPEHASH = keccak256("ChioEscrowTerms(uint256 chainId,address escrow,bytes32 capabilityId,address depositor,address beneficiary,address token,uint256 maxAmount,uint256 deadline,bytes32 operatorKeyId,bytes16 releaseKeyIdentifier,bytes32 releaseKey,bytes32 releaseKeyOfferDigest)")`
  - `ESCROW_RELEASE_TYPEHASH = keccak256("ChioEscrowRelease(uint256 chainId,address escrow,bytes32 escrowId,bytes32 receiptHash,uint256 amount)")`
- `escrowId = keccak256(abi.encode(ESCROW_ID_TYPEHASH, block.chainid, address(this), <the ten terms fields in struct order>))`.
- `releaseDigest = keccak256(abi.encode(ESCROW_RELEASE_TYPEHASH, block.chainid, address(this), escrowId, receiptHash, amount))`.
- `createEscrow`: `nonReentrant whenNotPaused`; `terms.depositor == msg.sender` (this decides whose tokens are pulled, not where escrowed funds go). Reverts `InvalidTerms` if `capabilityId`, `beneficiary`, `token`, `operatorKeyId`, `releaseKeyIdentifier`, `releaseKey` or `releaseKeyOfferDigest` is zero, if `maxAmount == 0`, or if `deadline <= block.timestamp`. Token must be allowed. Pulls `maxAmount` with the existing exact-amount check.
- `release`: `nonReentrant`, **not** `whenNotPaused`, callable by anyone. Order:
  1. escrow exists; not `settled`; not `refunded`; `block.timestamp <= deadline`, else `EscrowExpired`;
  2. `receiptHash != 0`; `0 < amount <= deposited`, else `InvalidReleaseAmount`;
  3. `consumedReceiptHashes[receiptHash]` is false, else `ReceiptAlreadyUsed` (kept from main: one receipt settles at most one escrow of this contract);
  4. `ChioLmots.verify(terms.releaseKeyIdentifier, 0, terms.releaseKey, abi.encodePacked(releaseDigest(...)), signature)`, else `InvalidSignature`;
  5. effects: `settled = true`, `released = amount`, mark the receipt hash;
  6. interaction: transfer `amount` to `terms.beneficiary`;
  7. `emit EscrowSettled(escrowId, receiptHash, amount, deposited - amount)`.
  The remainder is not pushed to the depositor in the same call: a depositor that cannot receive tokens must not be able to block the beneficiary's payment.
- `refund`: `nonReentrant`, never paused, callable by anyone, pays `terms.depositor` only. Allowed when `settled` (any time, pays `deposited - released`) or when not settled and `block.timestamp > deadline` (pays `deposited`). Sets `refunded = true`; a second call reverts `EscrowAlreadyRefunded`. An unsettled escrow that is refunded can no longer be released.
- `setPaused` gates `createEscrow` only. On main, pause also blocks release [V lines 174, 207, 247] but not refund [V line 264], so a forged admin signature could hold every release until the deadline and send the funds back to the depositor. After this card the admin account (secp256k1, boundary register row 1) can stop new escrows and nothing else.
- Deleted: `rootRegistry`, `identityRegistry`, `consumedReceipts` (per-escrow map, redundant once an escrow settles once), `ESCROW_PROOF_LEAF_TYPEHASH`, `EIP712_*`, `SECP256K1_HALF_ORDER`, `_recoverSigner`, `_releaseDigest` (EIP-712 form), `_proofLeaf`, `_permitOrAllowance`, `_requireBeneficiary`, `_requireCurrentOperatorKey`, `_ensureOperatorActive`, and the errors `ProofMetadataRequired`, `OperatorKeyHashMismatch`, `OperatorNotActive`, `PermitFailed` and `InvalidRegistry`. `UnauthorizedCaller` stays (the depositor check in `createEscrow`). Add `EscrowAlreadySettled`.
- Kept as they are: admin transfer, `setTokenAllowed`, the reentrancy guard, `_transferFromToken`, `_transferToken`, `_callOptionalReturn`.

### 3.3 `contracts/src/interfaces/IChioBondVault.sol` and `contracts/src/ChioBondVault.sol` (rewrite; 419 lines on main [V])

```solidity
struct BondTerms {
    bytes32 bondId;
    bytes32 facilityId;
    address principal;
    address token;
    uint256 collateralAmount;
    uint256 reserveRequirementAmount;
    uint256 expiresAt;
    uint16 reserveRequirementRatioBps;
    bytes32 operatorKeyId;
    bytes16 releaseKeyIdentifier;
    bytes32 releaseKey;
    bytes32 releaseKeyOfferDigest;
}

event BondLocked(bytes32 indexed vaultId, bytes32 indexed bondId, bytes32 indexed facilityId,
    address principal, address token, uint256 collateralAmount, uint256 expiresAt,
    bytes32 operatorKeyId, bytes16 releaseKeyIdentifier, bytes32 releaseKey, bytes32 releaseKeyOfferDigest);
event BondSettled(bytes32 indexed vaultId, bytes32 indexed bondId, bytes32 indexed evidenceHash,
    uint256 slashedAmount, uint256 remainder);
event BondWithdrawn(bytes32 indexed vaultId, bytes32 indexed bondId, uint256 returnedAmount);

function deriveVaultId(BondTerms calldata terms) external view returns (bytes32 vaultId);
function settlementDigest(bytes32 vaultId, bytes32 evidenceHash, uint256 slashAmount,
    address[] calldata beneficiaries, uint256[] calldata shares) external view returns (bytes32);
function lockBond(BondTerms calldata terms) external returns (bytes32 vaultId);
function settleBond(bytes32 vaultId, bytes32 evidenceHash, uint256 slashAmount,
    address[] calldata beneficiaries, uint256[] calldata shares, bytes calldata signature) external;
function withdraw(bytes32 vaultId) external;
function getBond(bytes32 vaultId) external view
    returns (BondTerms memory terms, uint256 lockedAmount, uint256 slashedAmount, bool settled, bool withdrawn);
```

- Constructor `constructor(address admin_)`.
- `BOND_ID_TYPEHASH = keccak256("ChioBondTerms(uint256 chainId,address vault,bytes32 bondId,bytes32 facilityId,address principal,address token,uint256 collateralAmount,uint256 reserveRequirementAmount,uint256 expiresAt,uint16 reserveRequirementRatioBps,bytes32 operatorKeyId,bytes16 releaseKeyIdentifier,bytes32 releaseKey,bytes32 releaseKeyOfferDigest)")`; `vaultId` is the hash of that typehash, chain id, vault address and the twelve fields.
- `BOND_SETTLEMENT_TYPEHASH = keccak256("ChioBondSettlement(uint256 chainId,address vault,bytes32 vaultId,bytes32 evidenceHash,uint256 slashAmount,bytes32 distributionHash)")`, with `distributionHash = keccak256(abi.encode(beneficiaries, shares))`.
- `settleBond`: one call replaces `releaseBondDetailed` and `impairBondDetailed`. `nonReentrant`, not paused, callable by anyone. Requires: bond exists, not settled, not withdrawn, `block.timestamp <= expiresAt` (else `BondNoLongerLive`), `evidenceHash != 0` and unused, `slashAmount <= lockedAmount`, `beneficiaries.length == shares.length`, at most 16 beneficiaries, no zero beneficiary, shares sum to `slashAmount`; `slashAmount == 0` requires empty arrays (a plain release). Then the LM-OTS check over `abi.encodePacked(settlementDigest)`. Effects first (`settled = true`, `slashedAmount = slashAmount`), then pays each share. The remainder stays for `withdraw`.
- `withdraw`: `nonReentrant`, never paused, callable by anyone, pays `terms.principal` only. Allowed when settled (pays `lockedAmount - slashedAmount`) or when not settled and `block.timestamp > expiresAt` (pays `lockedAmount`). It replaces `expireRelease`.
- Deleted: `releaseBond`, `releaseBondDetailed`, `impairBond`, `impairBondDetailed`, `expireRelease`, `BondReleased`, `BondImpaired`, `BondExpired`, the `operator` and `operatorKeyHash` members, both registries, `BOND_PROOF_LEAF_TYPEHASH`, the action constants, `msg.sender == operator` checks [V lines 177, 225], and the errors tied to them. `setPaused` gates `lockBond` only.

### 3.4 Other Solidity files

| Path | Change |
|---|---|
| `contracts/src/interfaces/IERC20Permit.sol` | Delete. `ChioEscrow.sol` was its only user [V]. |
| `contracts/src/mocks/ReentrantBondToken.sol` | Delete. It is written against `releaseBondDetailed`, `impairBondDetailed` and `publishRoot` [V]. |
| `contracts/src/mocks/ReentrantToken.sol` (new) | An ERC-20 mock that, when armed with `arm(address target, bytes calldata data)`, calls `target` with `data` once during the next transfer out of `target` and records whether the inner call reverted. Used for the reentrancy tests of both contracts. |
| `contracts/src/lib/ChioMerkle.sol`, `ChioRootRegistry.sol`, `ChioIdentityRegistry.sol`, `ChioPriceResolver.sol`, their interfaces, `Mock1271Admin.sol` | Not touched. See section 6. |

### 3.5 Tests

| Path | Content |
|---|---|
| `contracts/test/escrow.test.mjs` (new) | Section 7. |
| `contracts/test/bond.test.mjs` (new) | Section 7. |
| `contracts/test/support/release.mjs` (new) | `escrowId(chainId, address, terms)`, `escrowReleaseDigest(...)`, `vaultId(...)`, `bondSettlementDigest(...)` computed with `ethers.AbiCoder` independently of the contract, and `releaseKey(seed, identifier)` / `signDigest(...)` on top of `lmots-reference.mjs` from c2. |
| `contracts/scripts/measure-release-gas.mjs` (new), `contracts/reports/release-gas.json` (written by the build lane) | Gas of `createEscrow`, `release`, `refund`, `lockBond`, `settleBond` with 0, 1 and 16 beneficiaries, `withdraw`; 64 runs each; `min`, `mean`, `max`. Exits 1 if `release.max > 500000` or `settleBond` with 16 beneficiaries `max > 1200000`. |
| `contracts/package.json` | `"test:gas"` becomes `pnpm compile && node ./scripts/measure-lmots-gas.mjs && node ./scripts/measure-release-gas.mjs`. |
| `.github/workflows/pq-contracts.yml` | The last step also checks `contracts/reports/release-gas.json`. |

### 3.6 Artifacts and the bindings crate

| Path | Change |
|---|---|
| `contracts/artifacts/**` | Regenerated by `pnpm --dir contracts compile` on the build lane. Then delete by hand the files `compile.mjs` no longer writes (it never removes a stale file [V]): `interfaces/IERC20Permit.json`, `mocks/ReentrantBondToken.json`, `mocks/IReentrantBondVault.json`, `mocks/IReentrantRootRegistry.json`. New: `mocks/ReentrantToken.json`. |
| `crates/economy/chio-web3-bindings/artifacts/**` | Mirror with `rsync -a --delete contracts/artifacts/ crates/economy/chio-web3-bindings/artifacts/`. |
| `crates/economy/chio-web3-bindings/src/interfaces.rs` | Delete the four `impl From<...ChioMerkleProof> for escrow_bindings::ChioMerkle::Proof` and `for bond_vault_bindings::ChioMerkle::Proof` blocks (the four `impl` blocks that follow the two `root_registry_bindings` ones [V]): those generated types no longer exist. Keep `ChioMerkleProof` and the two `root_registry_bindings` impls. |
| `ci-gates/pq-cutover-frontier.toml` | Add `[[crate]]` `name = "chio-web3-bindings"`, `wave = "c3"`, `commands = ["cargo check -p chio-web3-bindings"]`. Check only: the crate's tests need `chio-core` and `chio-link` as dev-dependencies [V], which are not on the frontier yet. |

## 4. Plan corrections that apply

- Master plan 5.5: release authorised by an LM-OTS signature; `EscrowTerms` gains `releaseKeyOfferDigest` so `escrowId` commits to the exact offer; on-chain messages are Keccak digests carrying type hash, chain id and contract address; `ecrecover`, EIP-712 release signing and `permit` are deleted.
- Owner decision 2: one settlement per escrow, remainder refunded; partial release [V `ChioEscrow.sol:230-262`] is removed.
- Section 12, row `ws6-third-party-boundary.md`: single LM-OTS key; offer digest in terms. The `usedLeaves` bitmap and the 32-release limit in that file's section 2.1 are superseded.
- That file's section 2.1, kept: release is permissionless and pays the fixed beneficiary; pause gates creation only; `operatorKeyId` replaces `edKeyHash` and `operatorKeyHash` and is `KeyId` adopted as is.
- That file's residual, restated for a single key: the contract's `settled` flag does not prevent the off-chain leak. If the signer signs two different digests under one key, an observer of both can forge a third and land it first. The bound is one settlement, at most the escrow's balance, to its fixed beneficiary. The control is card c1's persist-before-release store.
- Release authorisation rests on SHA-256 (LM-OTS) and Keccak-256 (ids and digests).

## 5. Dependencies and overlaps

- Must merge first: c2 (`ChioLmots.sol`, `contracts/test/support/*`, the workflow).
- **Why the Rust side is c4.** `chio-settle` cannot compile on `project/pq-contracts` right after wave 1: it depends on `chio-core`, `chio-web3`, `chio-credit`, `chio-finding`, `chio-open-market` and `chio-federation` [V its `Cargo.toml`], none of which is on the frontier then. Its EVM module is also large (`src/evm/prepare.rs` is 1,873 lines [V]) and its Merkle and dual-signature paths reach `channel/rail.rs`, `finding_enforcement/` and `chio-store-sqlite`. So c4 puts the release authorisation in a small new crate that compiles on wave 1 types, and the rewiring of `chio-settle` is a later card when that crate reaches the frontier.
- After this card these are red on `project/pq-contracts` and stay red until their own cards: `contracts/scripts/qualify-devnet.mjs` (4,058 lines against the old ABI [V]), `start-runtime-devnet.mjs`, `smoke-base-sepolia.mjs`, `qualify-promotion.mjs`, `deploy-base-sepolia-dependencies.mjs`; `crates/economy/chio-settle` and its `tests/runtime_devnet.rs`; `scripts/check-web3-contract-parity.sh` (it pins bytecode hashes in `docs/standards/CHIO_WEB3_CONTRACT_PACKAGE.json` and gas keys `merkle_partial_release` and `dual_sign_release` in `CHIO_WEB3_DEPLOYMENT_POLICY.json` [V]). `pq-contracts.yml` does not run them. They must be green before wave 9; see the reply that accompanies these cards for the cards still to be written.
- The registries (`ChioIdentityRegistry` holds the remaining `ecrecover` and ERC-1271 code [V lines 208-256]; `ChioRootRegistry` publisher authentication) are a separate card. After this card neither escrow nor bond vault calls them.
- Shared files: `contracts/package.json`, `.github/workflows/pq-contracts.yml`, both artifact trees (c2 first, then this card); `ci-gates/pq-cutover-frontier.toml` (rows only).

## 6. Must not change

- `ChioLmots.sol` and its tests (c2).
- `ChioRootRegistry.sol`, `ChioIdentityRegistry.sol`, `ChioPriceResolver.sol`, `ChioMerkle.sol`, their interfaces and `Mock1271Admin.sol`. Their artifacts must come out byte-identical.
- Token handling: the exact-amount transfer checks and the optional-return handling stay as on main, so fee-on-transfer tokens are still refused and no-return tokens still work.
- No upgrade proxy, no owner-controlled address for funds, no fee, no new admin power. The admin can pause creation, allow tokens and hand over the admin role; nothing else.
- No on-chain check of the ML-DSA offer, of `operatorKeyId` or of `releaseKeyOfferDigest`. They are commitments. The depositor's client verifies the offer before funding and the beneficiary before performing (c4).
- `contracts/scripts/*.mjs` other than the two gas scripts; `docs/standards/*`; `contracts/deployments/*`; `contracts/release/*`; `contracts/reports/local-devnet-qualification.json` and the two older reports.
- No Rust file other than `interfaces.rs`.

## 7. Tests

Add. Signatures are made by the JavaScript reference; ids and digests are computed in JavaScript and compared with the contract's views.

`contracts/test/escrow.test.mjs`
- `escrow id matches the independent computation and changes with every terms field` (ten sub-cases)
- `escrow id differs across chain id and contract address` (two deployments)
- `release digest matches the independent computation`
- `create pulls the exact amount and stores the terms`
- `create rejects each zero field, a past deadline, a disallowed token and a caller that is not the depositor`
- `create is blocked while paused`
- `release with a valid signature pays the beneficiary from any caller`
- `release of less than the deposit leaves the remainder for the depositor`
- `release is not blocked by pause`
- `release rejects a signature over another amount`, `... another receipt hash`, `... another escrow id`
- `release rejects a signature made for the same terms on another chain id or contract address`
- `release rejects a signature under another key`
- `release rejects one flipped bit in the typecode, the randomizer and a chain element`
- `release rejects wrong signature lengths`
- `release rejects amount zero and amount above the deposit`
- `release rejects a zero receipt hash and a receipt hash already used by another escrow`
- `second release with the same signature is rejected`
- `second release with a second valid signature is rejected` (the test signs a second digest with the same key on purpose; the contract answers `EscrowAlreadySettled`). This is the reused-key case the contract tracks.
- `release after the deadline is rejected`
- `refund before the deadline is rejected while unsettled`
- `refund after the deadline returns the full deposit and blocks release`
- `refund after settlement pays the remainder once, before the deadline`
- `refund is not blocked by pause` and `second refund is rejected`
- `a depositor that cannot receive tokens does not block release`
- `reentrant token cannot release or refund twice`
- `fee-on-transfer token is refused at create` and `no-return token works` (existing mocks `FeeOnTransferERC20`, `NoReturnERC20` [V])
- `only the admin can pause, allow tokens and start an admin transfer`
- `the abi has no permit, proof, partial-release or signature-recovery function` (reads the compiled ABI and asserts the exact function name set)

`contracts/test/bond.test.mjs`
- `vault id and settlement digest match the independent computation`
- `lock pulls collateral and rejects bad terms, a disallowed token and a caller that is not the principal`
- `settle with slash zero and empty arrays returns everything through withdraw`
- `settle with one and with sixteen beneficiaries pays the shares and leaves the remainder`
- `settle rejects seventeen beneficiaries, a zero beneficiary, mismatched lengths, shares that do not sum, slash above the locked amount, and slash zero with non-empty arrays`
- `settle rejects a signature over another distribution, slash amount, evidence hash, vault id, chain id or contract address`
- `settle rejects flipped bits and wrong lengths`
- `settle is not blocked by pause and can be sent by any caller`
- `second settle with the same or with a second valid signature is rejected`
- `settle after expiry is rejected`
- `withdraw before expiry is rejected while unsettled; after expiry it returns everything and blocks settle`
- `withdraw after settlement pays the remainder once`
- `a principal that cannot receive tokens does not block the beneficiaries`
- `reentrant token cannot settle or withdraw twice`
- `the abi has no release, impair, expire or proof function from before`

Delete: none. There were no Solidity test files on main [V].

## 8. Acceptance evidence

Run by the build lane on `pq/c3`.

| Command | Must print |
|---|---|
| `pnpm --dir contracts install --frozen-lockfile` | Exit 0, lockfile unchanged. |
| `pnpm --dir contracts test` | `# fail 0`; the escrow and bond files each report at least 15 passing tests. |
| `pnpm --dir contracts test:gas` | One `lmots-gas:` line and one `release-gas:` line; exit 0. |
| `diff -qr contracts/artifacts crates/economy/chio-web3-bindings/artifacts` | Nothing. |
| `git diff --stat origin/project/pq-contracts -- contracts/artifacts/ChioRootRegistry.json contracts/artifacts/ChioIdentityRegistry.json contracts/artifacts/ChioPriceResolver.json contracts/artifacts/lib` | Nothing. |
| `cargo check -p chio-web3-bindings` | No errors. |
| `python3 scripts/check-pq-cutover-frontier.py run` | `failed=0`. |
| `git grep -nE 'ecrecover|ERC1271|EIP712|permit|Permit|ChioMerkle|rootRegistry|identityRegistry|operatorKeyHash|operatorEpoch|isPartial' HEAD -- contracts/src/ChioEscrow.sol contracts/src/ChioBondVault.sol contracts/src/interfaces/IChioEscrow.sol contracts/src/interfaces/IChioBondVault.sol` | Nothing. |
| `git grep -nE 'msg\.sender' HEAD -- contracts/src/ChioEscrow.sol contracts/src/ChioBondVault.sol` | Only lines in `createEscrow`, `lockBond`, the admin functions and their modifiers. None in `release`, `refund`, `settleBond` or `withdraw`. |
| `git grep -n 'whenNotPaused' HEAD -- contracts/src/ChioEscrow.sol contracts/src/ChioBondVault.sol` | The modifier definition, `createEscrow` and `lockBond` only. |
| `git ls-files contracts/src/interfaces/IERC20Permit.sol contracts/src/mocks/ReentrantBondToken.sol` | Nothing. |

Measured gas (filled in by the build lane from `contracts/reports/release-gas.json`): `release` mean and max; `settleBond` with 0 and with 16 beneficiaries, mean and max. The card is not done until the numbers are written here.

On GitHub: the check `pq-contracts / contract tests` is green on the pull request.

## 9. Unverified

- Nothing was compiled or run. No gas number is measured.
- Design points that change behaviour beyond what the master plan states, each of which needs the steward's confirmation:
  1. **Bonds settle once.** On main a bond can be impaired several times and then released [V `ChioBondVault.sol:215-250`]. With one LM-OTS key there is one signed settlement, which carries the whole slash distribution. Owner decision 2 names escrows only.
  2. **The on-chain operator gate is removed.** On main `createEscrow` and `lockBond` require `identityRegistry.isOperator(terms.operator)` and a matching key hash [V]. Here the contracts know no registry; the depositor checks the operator through the ML-DSA offer and its key set. The WS6 file kept an `active` flag in a directory as a gate on new escrows; this card drops it so that escrow and bond have no dependency on a contract whose authority is a secp256k1 admin. `paused` remains as the admin's stop on new business.
  3. **Remainder by pull.** The depositor (escrow) and principal (bond) collect the remainder with `refund` / `withdraw` in place of a push in the settling call.
  4. **Pause no longer blocks release.** From the WS6 file; restated because it reverses main's behaviour.
- Whether `abi.encodePacked(bytes32)` passed as `bytes memory` to an internal library function costs a copy worth removing; the gas script will show it.
- Whether `sol!` in `chio-web3-bindings` accepts `bytes16` struct members from the JSON ABI (it should; not checked), and whether anything else in `interfaces.rs` or `lib.rs` names a removed generated item. The `cargo check` row decides.
- Whether the existing mocks `FeeOnTransferERC20` and `NoReturnERC20` have the mint and approve helpers the tests need; not read.
- The gas thresholds (500,000 and 1,200,000) are placeholders derived from the c2 bound plus transfers; the steward sets final budgets in `CHIO_WEB3_DEPLOYMENT_POLICY.json` in the devnet card.
- `git diff ... origin/project/pq-contracts` assumes the build lane has that ref.
