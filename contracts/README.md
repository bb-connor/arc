# Chio Web3 contracts

Chio uses four contracts for settlement, anchoring and price checks. The
compiled interfaces under `artifacts/interfaces/` also supply the Alloy
bindings in `crates/economy/chio-web3-bindings`.

| Contract | What it records |
| --- | --- |
| `ChioAnchorRegistry` | The first block time for an operator key ID, checkpoint sequence, Merkle root and tree size. Repeating a tuple returns the original time. |
| `ChioEscrow` | A deposit, the beneficiary's settlement credit and the amount returnable to the depositor. |
| `ChioBondVault` | Collateral, a single distribution of up to 16 shares and the principal's remaining balance. Reserve requirements stay in the signed terms. |
| `ChioPriceResolver` | Registered feeds and their freshness checks. Use the off-chain `chio-link` evidence for runtime FX decisions. |

Anyone can publish an anchor. Verify the signed checkpoint independently
against the configured operator identity. Two roots at the same sequence
produce two distinct anchors. An anchor alone establishes neither the
operator's identity nor a right to move funds.

## How funds move

The depositor or principal funds a position with an allowed token before
its deadline. Before funding, verify the signed key offer off chain against
the expected operator, the chain, the deployed contract and the exact terms.
Each position needs a fresh one-time release key. Keep its identifier,
public key and offer digest bound to those terms.

There are two ways to close a position.

1. **Signed settlement.** Through the deadline, anyone can submit one valid
   release or bond settlement. The contract verifies the digest with
   `ChioLmots` and records the result. An escrow release binds the position,
   receipt hash and amount. A bond settlement binds the position, evidence
   hash, slash amount and ordered distribution. Both digests include the
   chain and contract. A release for less than the deposit still settles the
   position in full. Each beneficiary can claim its credit independently.
   The depositor can refund the remainder and the principal can withdraw
   remaining collateral without waiting for the claims.
2. **Expiry without settlement.** After the deadline the full deposit can
   return to its depositor or the full bond to its principal. The caller
   cannot redirect a claim, refund or withdrawal.

Pausing blocks new deposits and locks. Existing positions retain settlement,
claim and return rights. The on-chain library checks a single 2,180-byte
`LMOTS_SHA256_N32_W4` signature. The off-chain issuer must prevent key reuse
across positions. Never use the public test seeds or the reference contract
in `src/mocks/` for a live position.

## Local checks

Use Node 22 and pnpm from the repository root. The following commands use
local fixtures. They require no funded account or external RPC endpoint.

```sh
pnpm --dir contracts install --frozen-lockfile
pnpm --dir contracts test
pnpm --dir contracts test:gas
pnpm --dir contracts devnet:smoke
pnpm --dir contracts parity
```

Compilation replaces `contracts/artifacts` with a fresh build. Keep the
Solidity artifacts and their Rust copies byte-identical. The tests compare
the Solidity verifier with an independent reference implementation, the
RFC 8554 case and the Rust vectors. The gas run writes two reports.

| Output in `contracts/reports/` | Checks |
| --- | --- |
| `lmots-gas.json` | A 400,000 gas ceiling per measured verification and a 600,000 gas ceiling on the fitted bound for 1,005 chain hashes. The fit uses 256 signatures. |
| `release-gas.json` | Mined transaction costs for escrow, bonds and anchors. The provisional limits are 500,000 for release and 1,200,000 for a 16-share settlement. |

The local smoke run starts Ganache on port 8545, checks deployed code
against the package, exercises settlement and expiry, and writes
`contracts/deployments/local-devnet.json` and
`contracts/reports/local-devnet-qualification.json`. Repeat the run and
compare both files byte for byte. Parity checks the package hashes, gas
estimates, policy budgets and the verifier report. The repository-wide
`scripts/check-web3-contract-parity.sh` also checks the Rust copies, crate
tests and schema registry.

## Rehearsal and release

Regenerate the local CREATE2 review input from its template with the
designated public devnet admin address. This command writes only a manifest.

```sh
pnpm --dir contracts prepare:reviewed \
  --template contracts/deployments/local-devnet.template.json \
  --output contracts/deployments/local-devnet.reviewed.json \
  --environment local-devnet \
  --role-address 0x9C7BC14e8a4B054e98C6DB99B9f1Ea2797BAee7B
```

`./scripts/qualify-web3-promotion.sh` checks local address reproducibility,
approval handling and rollback evidence. `./scripts/qualify-web3-local.sh`
also covers the runtime, end-to-end and operator checks. A manifest or
pending review scaffold grants no deployment authority.

Base Sepolia rehearsal sends public transactions. Use only a dedicated
test deployment, independently approved test inputs and faucet tokens.
The smoke command requires `--smoke-input`, its independently supplied
`--smoke-input-sha256` and explicit `--confirm-dedicated-pause` consent.
The test custodian supplies four fresh offers and two pre-authorized
actions bound to the reviewed deployment. Reconcile any interrupted run
against its transaction records and current pause state before proceeding.
Never replay a one-time authorization.

For promotion, the review must bind the exact manifest hash, release ID,
policy ID, CREATE2 factory and salt namespace. Verify the deployed runtime
code hashes before configuration or custody movement. Base attribution
applies only to the intended factory calls. Keep constructor input and
strict ABI calls unchanged.

**Non-testnet deployment, custody and promotion remain blocked.** The
[deployment policy](../docs/standards/CHIO_WEB3_DEPLOYMENT_POLICY.json)
requires an independent external audit with zero unresolved critical or
high findings, four weeks of testnet soak evidence, artifact freshness,
runtime code verification and a security-owner signed minimum-bar
checklist. Keep the detached assurance and owner signature checks in place.
The local reports and public rehearsal results cannot authorize release.
