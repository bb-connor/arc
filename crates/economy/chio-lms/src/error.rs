//! Errors of the LM-OTS primitive and of the one-time signer.

use crate::store::StoreError;

/// Every way an LM-OTS operation in this crate can fail. Each one denies.
#[derive(Debug, thiserror::Error)]
pub enum LmsError {
    /// A signature or public key encoding has the wrong length.
    #[error("{what} must be exactly {expected} bytes, found {actual}")]
    Length {
        /// What was being parsed.
        what: &'static str,
        /// The one accepted length.
        expected: usize,
        /// The length that was supplied.
        actual: usize,
    },

    /// The typecode is not `LMOTS_SHA256_N32_W4`, the only parameter set
    /// this crate accepts.
    #[error("unsupported LM-OTS typecode {found:#010x}")]
    UnsupportedTypecode {
        /// The typecode that was found.
        found: u32,
    },

    /// The signature does not verify under the public key.
    #[error("LM-OTS signature does not verify")]
    InvalidSignature,

    /// HKDF refused an output length. Not reachable with the fixed lengths
    /// this crate requests; kept so the derivation fails closed.
    #[error("HKDF-SHA-512 key derivation failed")]
    KeyDerivation,

    /// The state store belongs to a different master secret.
    #[error("the state store is bound to a different master secret")]
    WrongMaster,

    /// The key was not issued by this store, so it may not sign here.
    #[error("the release key was not issued by this state store")]
    KeyNotIssuedHere,

    /// The key was abandoned after a restore and never signs again.
    #[error("the release key is abandoned")]
    KeyAbandoned,

    /// The key already signed a different message.
    #[error("the release key already signed a different message")]
    KeyAlreadyUsed,

    /// A freshly computed signature failed verification under its own
    /// public key. It is dropped and never committed.
    #[error("internal self-check of a fresh LM-OTS signature failed")]
    SelfCheckFailed,

    /// The state store failed.
    #[error("state store: {0}")]
    Store(#[from] StoreError),
}
