//! LM-OTS `LMOTS_SHA256_N32_W4` (RFC 8554 section 4) single-use release keys
//! for Chio's on-chain escrow and bond settlement.
//!
//! On-chain only. Never used for a Chio-native artifact.
//!
//! One key signs at most one message. The only signing path is
//! [`OneTimeSigner`], which records the message in a [`OneTimeStateStore`]
//! durably before the signature is returned. [`verify`] and
//! [`public_key_candidate`] are RFC 8554 Algorithms 4a and 4b.

#![forbid(unsafe_code)]

mod derive;
mod error;
mod key;
mod lmots;
mod params;
mod signer;
mod store;
#[cfg(feature = "sqlite-store")]
mod store_sqlite;

pub use derive::{
    derive_release_key, MasterId, MasterSecret, ReleaseKeyContext, ReleasePurpose, CONTEXT_INFO_LEN,
};
pub use error::LmsError;
pub use key::{LmotsIdentifier, LmotsPublicKey, LmotsSecret, LmotsSignature};
pub use lmots::{public_key_candidate, verify};
pub use params::{IDENTIFIER_LEN, LMOTS_SHA256_N32_W4, N, P, PUBLIC_KEY_LEN, SIGNATURE_LEN};
pub use signer::OneTimeSigner;
pub use store::{
    CommitOutcome, IssuedKey, KeyState, KeyTag, MemoryStateStore, OneTimeStateStore,
    RollbackReason, StoreError,
};
#[cfg(feature = "sqlite-store")]
pub use store_sqlite::SqliteStateStore;
