# Chio Settle Operator Runbook

## Purpose

This runbook covers the supported operator actions for the shipped
`chio-settle` runtime originally tracked under internal milestone `v2.37`.

> Version posture: this is a pre-release operator runbook. Internal `v2.x`
> milestone labels are historical planning labels, not Chio-owned protocol,
> schema, SDK, or runtime versions. Current protocol posture is v1-only.

`chio-settle` is the bounded on-chain settlement surface. It does not discover
new rails permissionlessly, hold agent private keys, bridge funds between
chains, or automate dispute resolution without explicit operator review.

## Routine Checks

Before enabling a live settlement lane for an operator deployment:

1. Review the bounded runtime profile in
   `docs/standards/CHIO_SETTLE_PROFILE.md`.
2. Confirm the chain config pins the intended escrow, bond-vault, and
   anchor-registry contract addresses. There is no operator directory or
   identity registry.
3. Confirm the operator binding certificate still covers `settle` purpose and
   the intended chain scope.
4. Confirm the settlement token minor-unit decimals and the Chio
   amount-scaling policy still match the deployed token.
5. Confirm `chio-anchor` is publishing and verifying the same operator
   `KeyId` and anchor registry, so settled receipts have anchored inclusion
   evidence.
6. Run the local qualification commands:
   - `CARGO_TARGET_DIR=target/chio-settle-verify CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 cargo test -p chio-settle -- --test-threads=1`
   - `CARGO_TARGET_DIR=target/chio-settle-runtime CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 cargo test -p chio-settle --test runtime_devnet -- --nocapture`
   - `pnpm --dir contracts devnet:smoke`

## EVM Dispatch Lane

Use the EVM lane when the official escrow or bond-vault contracts are the
authoritative settlement rail.

Expected behavior:

- ERC-20 approval or equivalent allowance must exist before escrow or bond
  lock submission
- the runtime refuses dispatch when the capital instruction rail, destination,
  jurisdiction, or authority chain does not match the configured settlement
  lane
- the runtime estimates gas before submission and confirms the receipt instead
  of trusting the RPC send result alone

Recovery:

1. If approval or funding is missing, restore token allowance or source
   balance before retrying.
2. If static validation passes but the transaction fails on-chain, inspect the
   receipt, rebuild the preconditions, and only then retry submission.
3. If the runtime rejects the dispatch before submission, fix the authority,
   binding, or rail mismatch rather than bypassing the guard.

## Release

Escrow release is authorised on chain by one LM-OTS signature
(`LMOTS_SHA256_N32_W4`, RFC 8554) under the release key fixed in the escrow's
terms. Each escrow settles once; a remainder is refunded
([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 14). The release key is bound
off chain by an ML-DSA-87-signed offer, and the escrow terms commit to the
offer digest. No release step uses `ecrecover`, EIP-712 or `permit`, and no
operator account or registry entry can redirect escrowed funds.

Expected behavior:

- the beneficiary verifies the ML-DSA-87-signed release-key offer before
  performing
- the release message is a Keccak digest carrying the type hash, chain id and
  contract address
- the contract accepts exactly one valid LM-OTS signature under the escrow's
  release key and pays only the fixed beneficiary
- a used release key cannot be re-armed by a restored database file: the
  release secret store is keyed to the master secret's identity and refuses an
  earlier copy. A whole-volume snapshot restore is not detected, and after any
  restore every issued and unsigned key is abandoned
- receipt inclusion under an anchored checkpoint remains Chio evidence for the
  settlement; it is not a second on-chain release path

Recovery:

1. If the release-key offer fails ML-DSA-87 verification, or its digest does
   not match the escrow terms, treat the release as denied. Do not create a
   new offer for an existing escrow; let it time out and refund.
2. If the release secret store refuses to sign because the key is used,
   do not restore an older backup to retry. Reconcile the escrow state first.
3. If the transaction confirms but finality is still pending, wait for the
   configured confirmations and dispute window instead of treating the release
   as final immediately.
4. If canonical-chain block hash drift indicates a reorg, rebuild the release
   transaction against the current canonical chain before resubmission. The
   LM-OTS signature covers the same message and may be resubmitted unchanged.

`TODO(pq-code)`: the release lane name, the evidence fields
(`release_authorization`) and the release secret store commands, from the WS6
contracts branch and release runbook.

## Timeout, Refund, And Reorg Recovery

Expected behavior:

- expired escrows can be refunded by anyone after the deadline
- finality reports distinguish confirmation wait, dispute-window wait,
  finalized state, and reorg
- timeout and failure projections emit explicit Chio-side recovery actions

Recovery:

1. If an escrow expires unreleased, trigger the refund path and project the
   timeout state back into Chio truth.
2. If finality remains `awaiting_confirmations` or
   `awaiting_dispute_window`, do not mark the settlement complete yet.
3. If status becomes `reorged`, rebuild the settlement state against the new
   canonical chain and decide whether to resubmit or hold for manual review.

## Bond Lifecycle

Expected behavior:

- each bond settles once. One LM-OTS-signed settlement carries the whole slash
  distribution, for up to 16 beneficiaries
- settlement moves no tokens. Each beneficiary collects its share by a separate
  claim call, and the principal collects the remainder by withdraw. Anyone may
  send these calls; each pays only the recorded payee
- pause blocks bond lock only. Settlement, claims and withdraw always work
- an unsettled bond returns all collateral to the principal through withdraw
  after it expires

Recovery:

1. If a bond is settled with a slash, stop treating the slashed amount as
   healthy collateral and move the case into manual review.
2. If a beneficiary's claim reverts, its credit stays recorded. It does not
   block the other beneficiaries or the principal. Retry the claim once the
   beneficiary can receive tokens.
3. If a bond expires unsettled, close it through withdraw rather than
   mutating local reserve state off-chain.

`TODO(pq-code)`: specified, not built, cards c3 and c4.

## Custody And Regulated-Role Notes

- The operator does not hold agent private keys. Agents or custodial
  counterparties remain responsible for wallet control.
- The escrow and bond-vault contracts are the fund-custody mechanism for this
  bounded lane; Chio remains the dispatch and reconciliation runtime, not the
  regulated custodian or insurer of record.
- Cross-currency conversion, if needed, comes from `chio-link`. Root
  publication comes from `chio-anchor`. `chio-settle` does not silently absorb
  those roles.
- Sanctions screening, legal review, and production wallet controls remain
  operator obligations outside this local qualification lane.
