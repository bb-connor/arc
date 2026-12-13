# Chio release authorizations

The chain cannot check the offer. The depositor verifies it before funding and the beneficiary before performing.

## Issue and verify an offer

The operator signs one of two offer bodies with its enrolled Subject key.

| Schema | Issuer | Verifier |
| --- | --- | --- |
| `chio.web3-escrow-release-key-offer.v1` | `issue_escrow_offer` | `verify_escrow_offer` |
| `chio.web3-bond-release-key-offer.v1` | `issue_bond_offer` | `verify_bond_offer` |

1. Select the chain and contract. Supply the terms, issuance time and a fresh 32-byte derivation nonce. Preserve the one-time key store across retries and restarts. Issuance records the key before returning a signed offer.
2. Choose the expected operator from independent configuration. Supply that exact key ID and a resolver for trusted Subject keys. Pass the signed offer to the verifier. The verifier checks the schema, canonical field representations, operator identity and signature. The SHA-256 digest of the signed wrapper commits the deposit to that offer.
3. Fund the exact verified terms. Before performing, read the deposit on the expected chain at the expected contract. Check the on-chain operator ID, verify the offer against that ID, and call `ensure_matches_chain` on the verified offer with all recorded terms and the actual deposit or collateral. Check the deadline against trusted time.

## Authorize one outcome

For escrow, call `authorize_escrow_release` with the receipt hash and the release amount. For a bond, call `authorize_bond_settlement` with the evidence hash, slash amount and ordered distribution. Keep repeated beneficiaries in their original positions. An empty distribution represents a zero slash.

The issuing store signs one 32-byte digest. An identical retry returns the recorded signature. A different digest is refused. An unknown key cannot be issued by the authorization call. Check the resulting signature and calldata with `verify_escrow_release_authorization` or `verify_bond_settlement_authorization` before submitting the transaction.

Callers provide time, nonce generation, durable storage and transaction transport. Test vectors use fixed public inputs and must never be used for live funds.
