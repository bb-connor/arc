//! Chio web3 settlement, anchoring, and official-chain contract types.
//!
//! These types freeze the first official web3 execution surface on top of the
//! Chio extension substrate. They define identity bindings, trust profiles,
//! contract packages, chain configuration, anchoring proofs, oracle evidence,
//! settlement lifecycle artifacts, and qualification matrices that later
//! live-money work must honor.

#![forbid(unsafe_code)]

pub use chio_core_types::{canonical, capability, crypto, hashing, merkle, receipt};
pub use chio_credit as credit;

pub mod anchors;
pub mod chain;
pub mod contracts;
pub mod error;
pub mod identity;
pub mod qualification;
pub mod settlement;
pub mod settlement_proof;
pub mod trust_profile;
pub(crate) mod validation;

/// Check the selected key even for a resolver implemented by a host.
pub(crate) fn resolve_role_key(
    keys: &dyn crypto::RoleKeyResolver,
    role: crypto::AuthorityRole,
    expected: &crypto::KeyId,
) -> Result<crypto::PublicKey, error::Web3ContractError> {
    let key = keys
        .resolve(role, expected)
        .ok_or(error::Web3ContractError::UnresolvedSigner { role })?;
    if key.id() != *expected {
        return Err(error::Web3ContractError::SignerKeyMismatch);
    }
    Ok(key)
}

#[cfg(kani)]
mod kani_public_harnesses;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod review_thread_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod settlement_identity_evidence_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod settlement_proof_event_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod settlement_proof_tool_call_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
