//! Custodial escrow ledger for commerce orders.
//!
//! The signed acceptance, reservation and release paths were removed under
//! D1 (f2-commerce-finding 5.2: `chio.commerce.reservation-receipt.v1`,
//! `chio.commerce.escrow-acceptance.v1` and the escrow signer of
//! `chio.commerce.settlement-packet.v1` had no production caller). The
//! unsigned ledger and its verifier remain.
//!
//! Custody invariants, enforced by [`CommerceEscrowLedger::validate`] on every
//! ledger the verifier touches:
//!
//! - the custody account is [`COMMERCE_ESCROW_CUSTODY_ACCOUNT`];
//! - depositor, beneficiary, and custody accounts are pairwise distinct;
//! - the legs are exactly the canonical lock leg (depositor to custody) and,
//!   once released, the canonical release leg (custody to beneficiary), each
//!   for the full ledger amount.
//!
//! Together these make value conservation an identity: a locked ledger holds
//! the full amount in custody and a released ledger credits it to the
//! beneficiary and leaves custody empty.

use serde::{Deserialize, Serialize};

use crate::error::{CommerceEscrowError, CommerceOrderError};
use crate::ids::COMMERCE_ESCROW_LEDGER_SCHEMA_ID;
use crate::types::CommerceOrderContext;

/// The single account every escrow leg flows through.
pub const COMMERCE_ESCROW_CUSTODY_ACCOUNT: &str = "chio:commerce:escrow:custody";

/// Direction of one escrow ledger leg.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CommerceEscrowLegKind {
    /// Debits the depositor and credits custody.
    Lock,
    /// Debits custody and credits the beneficiary.
    Release,
}

/// Lifecycle status of an escrow ledger.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CommerceEscrowStatus {
    /// Custody holds the full amount; only the lock leg exists.
    Locked,
    /// Custody is drained to the beneficiary; both legs exist.
    Released,
}

/// One atomic transfer of `amount_minor` from `from_account` to `to_account`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CommerceEscrowLeg {
    pub kind: CommerceEscrowLegKind,
    pub from_account: String,
    pub to_account: String,
    pub amount_minor: u64,
}

/// The custodial ledger backing one commerce order.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CommerceEscrowLedger {
    pub schema: String,
    pub order_id: String,
    pub currency: String,
    /// Equals the order `buyer_subject`.
    pub depositor_account: String,
    /// Equals the order `merchant_subject`.
    pub beneficiary_account: String,
    /// Equals [`COMMERCE_ESCROW_CUSTODY_ACCOUNT`].
    pub custody_account: String,
    /// Equals the order `quote_amount_minor`.
    pub amount_minor: u64,
    pub legs: Vec<CommerceEscrowLeg>,
    pub status: CommerceEscrowStatus,
}

impl CommerceEscrowLedger {
    fn canonical_legs(&self) -> Vec<CommerceEscrowLeg> {
        let lock = CommerceEscrowLeg {
            kind: CommerceEscrowLegKind::Lock,
            from_account: self.depositor_account.clone(),
            to_account: self.custody_account.clone(),
            amount_minor: self.amount_minor,
        };
        match self.status {
            CommerceEscrowStatus::Locked => vec![lock],
            CommerceEscrowStatus::Released => vec![
                lock,
                CommerceEscrowLeg {
                    kind: CommerceEscrowLegKind::Release,
                    from_account: self.custody_account.clone(),
                    to_account: self.beneficiary_account.clone(),
                    amount_minor: self.amount_minor,
                },
            ],
        }
    }

    /// Checks the custody invariants listed in the module documentation.
    pub fn validate(&self) -> Result<(), CommerceEscrowError> {
        if self.schema != COMMERCE_ESCROW_LEDGER_SCHEMA_ID {
            return Err(CommerceEscrowError::LedgerSchemaUnsupported(
                self.schema.clone(),
            ));
        }
        if self.amount_minor == 0 {
            return Err(CommerceEscrowError::LedgerZeroAmount);
        }
        if self.custody_account != COMMERCE_ESCROW_CUSTODY_ACCOUNT {
            return Err(CommerceEscrowError::LedgerCustodyAccount(
                self.custody_account.clone(),
            ));
        }
        if self.depositor_account == self.beneficiary_account
            || self.depositor_account == self.custody_account
            || self.beneficiary_account == self.custody_account
        {
            return Err(CommerceEscrowError::LedgerAccountsNotDistinct);
        }
        if self.legs != self.canonical_legs() {
            return Err(CommerceEscrowError::LedgerLegsNotCanonical);
        }
        Ok(())
    }

    /// sha256 hex over the canonical JSON of the ledger. This is the value
    /// pinned in `CommerceOrderContext::escrow_digest`.
    pub fn digest(&self) -> Result<String, CommerceEscrowError> {
        canonical_sha256(self)
    }

    fn bind_to_order(&self, context: &CommerceOrderContext) -> Result<(), CommerceEscrowError> {
        let bindings = [
            ("order_id", self.order_id == context.order_id),
            (
                "amount_minor",
                self.amount_minor == context.quote_amount_minor,
            ),
            ("currency", self.currency == context.quote_currency),
            (
                "depositor_account",
                self.depositor_account == context.buyer_subject,
            ),
            (
                "beneficiary_account",
                self.beneficiary_account == context.merchant_subject,
            ),
        ];
        match bindings.iter().find(|(_, bound)| !bound) {
            Some((field, _)) => Err(CommerceEscrowError::LedgerOrderBinding(field)),
            None => Ok(()),
        }
    }
}

/// Proves `context.escrow_digest` against the bundled escrow ledger bytes.
///
/// A pinned digest requires ledger bytes and unpinned ledger bytes are
/// rejected. The ledger must pass [`CommerceEscrowLedger::validate`], recompute
/// to the pinned digest, bind to the order, and carry the status the order
/// state requires.
pub(crate) fn verify_escrow_ledger(
    context: &CommerceOrderContext,
    ledger_bytes: Option<&[u8]>,
) -> Result<(), CommerceOrderError> {
    let (expected, bytes) = match (context.escrow_digest.as_deref(), ledger_bytes) {
        (None, None) => return Ok(()),
        (None, Some(_)) => return Err(CommerceEscrowError::LedgerUnpinned.into()),
        (Some(_), None) => return Err(CommerceEscrowError::LedgerMissing.into()),
        (Some(expected), Some(bytes)) => (expected, bytes),
    };
    let ledger: CommerceEscrowLedger = crate::input::decode(bytes)?;
    ledger.validate()?;
    let actual = ledger.digest()?;
    if actual != expected {
        return Err(CommerceOrderError::DigestMismatch {
            field: "escrow ledger".to_string(),
            expected: expected.to_string(),
            actual,
        });
    }
    ledger.bind_to_order(context)?;
    let required = required_escrow_status(&context.current_state)?;
    if let Some(required) = required {
        if ledger.status != required {
            return Err(CommerceEscrowError::LedgerStatusMismatch {
                state: context.current_state.clone(),
                required,
            }
            .into());
        }
    }
    Ok(())
}

/// The ledger status an order state requires once an escrow digest is pinned.
/// `failed_closed` is reachable before and after release, so it constrains
/// nothing; states before settlement-packet assembly cannot carry a digest.
fn required_escrow_status(
    state: &str,
) -> Result<Option<CommerceEscrowStatus>, CommerceEscrowError> {
    match state {
        "settlement_packet_assembled" | "settlement_dispatched" | "settlement_observed" => {
            Ok(Some(CommerceEscrowStatus::Locked))
        }
        "settlement_reconciled" | "completed" | "disputed" | "refunded" => {
            Ok(Some(CommerceEscrowStatus::Released))
        }
        "failed_closed" => Ok(None),
        other => Err(CommerceEscrowError::LedgerPinnedBeforeAccept(
            other.to_string(),
        )),
    }
}

pub(crate) fn canonical_sha256<T: Serialize>(value: &T) -> Result<String, CommerceEscrowError> {
    let canonical = chio_core_types::canonical_json_bytes(value)
        .map_err(|error| CommerceEscrowError::Canonicalization(error.to_string()))?;
    Ok(crate::sha256_hex(&canonical))
}

#[cfg(test)]
#[path = "escrow_tests.rs"]
mod tests;
