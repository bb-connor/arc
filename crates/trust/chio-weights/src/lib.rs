//! Signed model cards and binding checks.
//!
//! Configure [`TrustedModelCardKeys`] with independent publisher keys
//! before reading the single canonical envelope. A service that already
//! owns the trusted evaluation time calls [`verify_signed_model_card_at`].
//! Native callers can use [`verify_signed_model_card`] with the fallible
//! system clock. Both paths require the registered OperatorConfig role.
//!
//! A [`VerifiedModelCard`] authenticates the publisher statement. Consumers
//! must also bind the loaded model with [`VerifiedModelCard::verify_weights`]
//! and enforce the declared capability and tool constraints. Historical
//! lineage records cannot authenticate a publisher.

#![forbid(unsafe_code)]
#![forbid(clippy::unwrap_used)]
#![forbid(clippy::expect_used)]

pub mod bundle;
pub mod card;
pub mod error;
pub mod lineage;

#[cfg(kani)]
mod kani_public_harnesses;

pub use bundle::{
    verify_signed_model_card, verify_signed_model_card_at, TrustedModelCardKeys, VerifiedModelCard,
    MODEL_CARD_SCHEMA,
};
pub use card::{weights_hash_of, ModelCard, StringSet, CARD_VERSION_V1};
pub use error::WeightsError;
pub use lineage::{
    anchor_model_card, verify_model_card_anchor, ModelCardLineageAnchor, MODEL_CARD_ANCHOR_SCHEMA,
};

// Unproved research obligations are opt-in and never part of mandatory enrollment.
#[cfg(all(kani, feature = "kani-research"))]
mod kani_crypto_research;
