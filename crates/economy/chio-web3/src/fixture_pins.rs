//! The host pins of the checked-in web3 fixtures, from their one seed set.
//!
//! The fixtures under `fixtures/proof-room/public-settlement` and
//! `docs/standards` are signed by these keys. A verifier trusts them only
//! through the pins below; no fixture supplies its own trust.

use crate::anchors::Web3OperatorPins;
use crate::credit::{CapitalAuthorityTrustError, TrustedCapitalAuthority};
use crate::crypto::{AuthorityRole, DisjointRoleKeys, Keypair};

/// The operator's Subject key.
#[must_use]
pub fn operator_keypair() -> Keypair {
    Keypair::from_seed(&[7u8; 32])
}

/// The treasury's Capability key, which signs capital instructions.
#[must_use]
pub fn treasury_keypair() -> Keypair {
    Keypair::from_seed(&[9u8; 32])
}

/// The custodian's key, one of the two capital authority principals.
#[must_use]
pub fn custodian_keypair() -> Keypair {
    Keypair::from_seed(&[11u8; 32])
}

/// The beneficiary's Subject key.
#[must_use]
pub fn beneficiary_keypair() -> Keypair {
    Keypair::from_seed(&[13u8; 32])
}

/// The operator kernel's Receipt key.
#[must_use]
pub fn receipt_keypair() -> Keypair {
    Keypair::from_seed(&[17; 32])
}

/// The operator kernel's Checkpoint key.
#[must_use]
pub fn checkpoint_keypair() -> Keypair {
    Keypair::from_seed(&[19; 32])
}

/// The bond's TrustServiceAttestation key.
#[must_use]
pub fn bond_keypair() -> Keypair {
    Keypair::from_seed(&[21; 32])
}

/// The treasury principal, the other capital authority principal.
#[must_use]
pub fn treasury_principal() -> Keypair {
    Keypair::from_seed(&[23; 32])
}

/// The operator pins the host holds for the fixtures.
#[must_use]
pub fn operator_pins() -> Web3OperatorPins {
    Web3OperatorPins {
        subject: operator_keypair().public_key().id(),
        receipt: receipt_keypair().public_key().id(),
        checkpoint: checkpoint_keypair().public_key().id(),
    }
}

/// The role keys the fixtures' signatures resolve under.
pub fn fixture_keys() -> chio_core_types::Result<DisjointRoleKeys> {
    DisjointRoleKeys::from_pins([
        (AuthorityRole::Subject, operator_keypair().public_key()),
        (AuthorityRole::Subject, beneficiary_keypair().public_key()),
        (AuthorityRole::Receipt, receipt_keypair().public_key()),
        (AuthorityRole::Checkpoint, checkpoint_keypair().public_key()),
        (AuthorityRole::Capability, treasury_keypair().public_key()),
        (
            AuthorityRole::TrustServiceAttestation,
            bond_keypair().public_key(),
        ),
    ])
}

/// Only the treasury principal and custodian may approve capital steps.
pub fn fixture_capital_authority() -> Result<TrustedCapitalAuthority, CapitalAuthorityTrustError> {
    TrustedCapitalAuthority::new(vec![
        treasury_principal().public_key(),
        custodian_keypair().public_key(),
    ])
}
