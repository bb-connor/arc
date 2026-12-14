//! Error surface exposed across the UniFFI boundary.
//!
//! Every variant carries a human-readable `message: String` so the
//! generated Swift / Kotlin code renders a usable error to the host
//! app without a second lookup. Keeping the payload flat (single
//! `String` per variant) also keeps the UDL `[Error]` interface
//! simple.

#![forbid(unsafe_code)]

use core::fmt;

/// Errors raised by the mobile FFI.
///
/// The variant names in this enum match the `[Error]` interface in
/// `chio_kernel_mobile.udl` exactly; UniFFI relies on the name match
/// to produce the right Swift/Kotlin case for each variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChioMobileError {
    /// A JSON argument failed strict decoding.
    InvalidJson { message: String },
    /// Hex-encoded content or attestation data failed to decode.
    InvalidHex { message: String },
    /// A public key failed to decode.
    InvalidKey { message: String },
    /// The signing seed has the wrong length.
    InvalidSeed { message: String },
    /// The trust or replay configuration is invalid.
    InvalidConfig { message: String },
    /// An all-zero signing seed was supplied.
    WeakEntropy { message: String },
    /// A capability failed verification.
    InvalidCapability { message: String },
    /// The request failed to prove possession of the subject key.
    SubjectProofRefused { message: String },
    /// The proof replay store cannot safely accept a new nonce.
    ProofStoreUnavailable { message: String },
    /// The platform has no attestation provider.
    AttestationUnavailable { message: String },
    /// The platform rejected attestation evidence.
    AttestationRejected { message: String },
    /// The signer key ID does not match the supplied signing seed.
    SignerKeyMismatch { message: String },
    /// The receipt could not be signed.
    SigningFailed { message: String },
    /// The kernel refused the request.
    EvaluationDenied { message: String },
    /// An internal invariant failed.
    Internal { message: String },
}

impl ChioMobileError {
    /// Return the message exposed by the binding.
    pub fn message(&self) -> &str {
        match self {
            Self::InvalidJson { message }
            | Self::InvalidHex { message }
            | Self::InvalidKey { message }
            | Self::InvalidSeed { message }
            | Self::InvalidConfig { message }
            | Self::WeakEntropy { message }
            | Self::InvalidCapability { message }
            | Self::SubjectProofRefused { message }
            | Self::ProofStoreUnavailable { message }
            | Self::AttestationUnavailable { message }
            | Self::AttestationRejected { message }
            | Self::SignerKeyMismatch { message }
            | Self::SigningFailed { message }
            | Self::EvaluationDenied { message }
            | Self::Internal { message } => message.as_str(),
        }
    }
}

impl fmt::Display for ChioMobileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tag = match self {
            Self::InvalidJson { .. } => "invalid json",
            Self::InvalidHex { .. } => "invalid hex",
            Self::InvalidKey { .. } => "invalid key",
            Self::InvalidSeed { .. } => "invalid seed",
            Self::InvalidConfig { .. } => "invalid config",
            Self::WeakEntropy { .. } => "weak entropy",
            Self::InvalidCapability { .. } => "invalid capability",
            Self::SubjectProofRefused { .. } => "subject proof refused",
            Self::ProofStoreUnavailable { .. } => "proof store unavailable",
            Self::AttestationUnavailable { .. } => "attestation unavailable",
            Self::AttestationRejected { .. } => "attestation rejected",
            Self::SignerKeyMismatch { .. } => "signer key mismatch",
            Self::SigningFailed { .. } => "signing failed",
            Self::EvaluationDenied { .. } => "evaluation denied",
            Self::Internal { .. } => "internal",
        };
        write!(f, "{tag}: {}", self.message())
    }
}

impl std::error::Error for ChioMobileError {}
