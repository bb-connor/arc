//! Fixture trust pins derived from named fixture seeds.
//!
//! Every committed proof fixture is signed with keys whose seed is one byte
//! repeated 32 times. A pin is the `pk1.` text of such a key, so each pin
//! names the seed it trusts instead of carrying an opaque key.

use chio_core_types::Keypair;

/// The `pk1.` public keys of fixture seeds (each seed is 32 copies of one
/// byte), comma separated.
pub(crate) fn seed_keys(seeds: &[u8]) -> String {
    seeds
        .iter()
        .map(|&seed| Keypair::from_seed(&[seed; 32]).public_key().to_text())
        .collect::<Vec<_>>()
        .join(",")
}

// The public settlement fixture roles, one seed per role, as the chio-web3
// fixture keypairs name them.
/// Web3 operator `Subject` key (the anchor key binding certificate).
const SETTLEMENT_OPERATOR_SUBJECT_SEED: u8 = 7;
/// Treasury `Capability` key that signs the capital instruction.
const SETTLEMENT_CAPITAL_SIGNER_SEED: u8 = 9;
/// Custodian principal in the capital instruction authority chain.
const SETTLEMENT_CUSTODIAN_SEED: u8 = 11;
/// Beneficiary identity `Subject` key.
const SETTLEMENT_BENEFICIARY_SEED: u8 = 13;
/// Operator `Receipt` key that signs the anchored settlement receipt.
const SETTLEMENT_OPERATOR_RECEIPT_SEED: u8 = 17;
/// Operator `Checkpoint` key that signs the anchor checkpoint statement.
const SETTLEMENT_OPERATOR_CHECKPOINT_SEED: u8 = 19;

/// The public settlement key pins of the shipped settlement fixtures.
pub(crate) fn public_settlement_key_env() -> [(&'static str, String); 5] {
    [
        (
            "CHIO_PUBLIC_SETTLEMENT_TRUSTED_CAPITAL_SIGNER_KEYS",
            seed_keys(&[SETTLEMENT_CAPITAL_SIGNER_SEED]),
        ),
        (
            "CHIO_PUBLIC_SETTLEMENT_TRUSTED_CAPITAL_AUTHORITY_KEYS",
            seed_keys(&[SETTLEMENT_CAPITAL_SIGNER_SEED, SETTLEMENT_CUSTODIAN_SEED]),
        ),
        (
            "CHIO_PUBLIC_SETTLEMENT_TRUSTED_ANCHOR_KERNEL_KEYS",
            seed_keys(&[SETTLEMENT_OPERATOR_CHECKPOINT_SEED]),
        ),
        (
            "CHIO_PUBLIC_SETTLEMENT_TRUSTED_BENEFICIARY_IDENTITY_KEYS",
            seed_keys(&[SETTLEMENT_BENEFICIARY_SEED]),
        ),
        (
            "CHIO_PUBLIC_SETTLEMENT_TRUSTED_OPERATORS",
            [
                SETTLEMENT_OPERATOR_SUBJECT_SEED,
                SETTLEMENT_OPERATOR_RECEIPT_SEED,
                SETTLEMENT_OPERATOR_CHECKPOINT_SEED,
            ]
            .iter()
            .map(|&seed| seed_keys(&[seed]))
            .collect::<Vec<_>>()
            .join(";"),
        ),
    ]
}
