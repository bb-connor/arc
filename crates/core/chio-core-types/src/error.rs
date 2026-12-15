//! Error types for chio-core.
//!
//! Under the default `std` feature the `Error` enum is a normal
//! [`thiserror::Error`] deriving `std::error::Error`. Under `no_std`, the
//! crate provides equivalent `core::fmt::Display` + `core::error::Error`
//! impls so the enum remains usable in portable consumers (wasm32 edge,
//! embedded kernels). The variants, payload shapes, and serde behaviour
//! are bit-identical on both feature paths.

use alloc::string::String;

/// All errors produced by chio-core.
#[cfg_attr(feature = "std", derive(thiserror::Error))]
pub enum Error {
    #[cfg_attr(feature = "std", error(transparent))]
    UntrustedInput(crate::canonical::SharedUntrustedJsonError),
    #[cfg_attr(feature = "std", error("invalid public key: {0}"))]
    InvalidPublicKey(String),

    #[cfg_attr(feature = "std", error("invalid hex: {0}"))]
    InvalidHex(String),

    #[cfg_attr(feature = "std", error("invalid signature: {0}"))]
    InvalidSignature(String),

    #[cfg_attr(feature = "std", error("json serialization error: {0}"))]
    Json(#[cfg_attr(feature = "std", from)] serde_json::Error),

    #[cfg_attr(feature = "std", error("canonical JSON error: {0}"))]
    CanonicalJson(String),

    #[cfg_attr(feature = "std", error("capability expired at {expires_at}"))]
    CapabilityExpired { expires_at: u64 },

    #[cfg_attr(
        feature = "std",
        error("capability not yet valid (not_before: {not_before})")
    )]
    CapabilityNotYetValid { not_before: u64 },

    #[cfg_attr(feature = "std", error("capability revoked: {id}"))]
    CapabilityRevoked { id: String },

    #[cfg_attr(feature = "std", error("delegation chain broken: {reason}"))]
    DelegationChainBroken { reason: String },

    #[cfg_attr(feature = "std", error("attenuation violation: {reason}"))]
    AttenuationViolation { reason: String },

    #[cfg_attr(feature = "std", error("scope mismatch: {reason}"))]
    ScopeMismatch { reason: String },

    #[cfg_attr(feature = "std", error("signature verification failed"))]
    SignatureVerificationFailed,

    #[cfg_attr(
        feature = "std",
        error("delegation depth {depth} exceeds maximum {max}")
    )]
    DelegationDepthExceeded { depth: u32, max: u32 },

    #[cfg_attr(
        feature = "std",
        error("invalid hash length: expected {expected}, got {actual}")
    )]
    InvalidHashLength { expected: usize, actual: usize },

    #[cfg_attr(feature = "std", error("merkle proof verification failed"))]
    MerkleProofFailed,

    #[cfg_attr(feature = "std", error("empty tree: cannot compute root"))]
    EmptyTree,

    #[cfg_attr(
        feature = "std",
        error("invalid proof: leaf index {index} out of bounds for tree with {leaves} leaves")
    )]
    InvalidProofIndex { index: usize, leaves: usize },

    #[cfg_attr(feature = "std", error("unregistered signed-artifact schema id: {0}"))]
    UnregisteredSchemaId(String),

    #[cfg_attr(feature = "std", error("signing failed: {0}"))]
    SigningFailed(String),

    #[cfg_attr(feature = "std", error("entropy unavailable"))]
    EntropyUnavailable,

    #[cfg_attr(feature = "std", error("invalid key id: {0}"))]
    InvalidKeyId(String),

    #[cfg_attr(feature = "std", error("exempt format rejected: {0}"))]
    ExemptFormatRejected(&'static str),

    #[cfg_attr(feature = "std", error("signature rejected"))]
    SignatureRejected,

    #[cfg_attr(feature = "std", error("signer key does not match the pinned key"))]
    SignerKeyMismatch,

    /// A receipt's `action.parameter_hash` is not the hash of the
    /// parameters it carries. The signature binds the hash, not the
    /// parameters, so the receipt does not attest to what it shows.
    #[cfg_attr(
        feature = "std",
        error("receipt parameter hash does not match its parameters")
    )]
    ReceiptParameterHashMismatch,

    #[cfg_attr(feature = "std", error("threshold approval refused: {0}"))]
    ThresholdApprovalRefused(crate::capability::threshold_approval::ThresholdApprovalRefusal),

    /// The role may not sign, or be trusted for, this schema id or exempt
    /// format.
    #[cfg_attr(feature = "std", error("role {role} may not sign this schema"))]
    RoleRefusedSchema { role: crate::crypto::AuthorityRole },

    /// The own-custody check was asked about a schema id outside the two
    /// any-role key-custody schemas.
    #[cfg_attr(
        feature = "std",
        error("schema id {schema_id} is not an own-custody statement schema")
    )]
    NotOwnCustodySchema { schema_id: String },

    /// No key is enrolled for `role` under the signer's key id: the id is
    /// unknown, or it is enrolled only under another role.
    #[cfg_attr(
        feature = "std",
        error("no key is enrolled for role {role} under the signer's key id")
    )]
    UnresolvedSigner { role: crate::crypto::AuthorityRole },

    /// A remote signing service could not be reached, or the exchange broke
    /// off. Never a verdict on a signature.
    #[cfg_attr(feature = "std", error("signing service transport failed"))]
    Transport(&'static str),

    /// A remote signing service answered with a non-success HTTP status. Never a
    /// verdict on a signature.
    #[cfg_attr(feature = "std", error("signing service refused the request"))]
    ServiceRefused { status: u16 },
}

// Preserve derived formatting for local errors. Remote payloads remain available
// for typed handling, but must never appear in diagnostics, even with {:#?}.
impl core::fmt::Debug for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UntrustedInput(value) => f.debug_tuple("UntrustedInput").field(value).finish(),
            Self::InvalidPublicKey(value) => {
                f.debug_tuple("InvalidPublicKey").field(value).finish()
            }
            Self::InvalidHex(value) => f.debug_tuple("InvalidHex").field(value).finish(),
            Self::InvalidSignature(value) => {
                f.debug_tuple("InvalidSignature").field(value).finish()
            }
            Self::Json(value) => f.debug_tuple("Json").field(value).finish(),
            Self::CanonicalJson(value) => f.debug_tuple("CanonicalJson").field(value).finish(),
            Self::CapabilityExpired { expires_at } => f
                .debug_struct("CapabilityExpired")
                .field("expires_at", expires_at)
                .finish(),
            Self::CapabilityNotYetValid { not_before } => f
                .debug_struct("CapabilityNotYetValid")
                .field("not_before", not_before)
                .finish(),
            Self::CapabilityRevoked { id } => {
                f.debug_struct("CapabilityRevoked").field("id", id).finish()
            }
            Self::DelegationChainBroken { reason } => f
                .debug_struct("DelegationChainBroken")
                .field("reason", reason)
                .finish(),
            Self::AttenuationViolation { reason } => f
                .debug_struct("AttenuationViolation")
                .field("reason", reason)
                .finish(),
            Self::ScopeMismatch { reason } => f
                .debug_struct("ScopeMismatch")
                .field("reason", reason)
                .finish(),
            Self::SignatureVerificationFailed => f.write_str("SignatureVerificationFailed"),
            Self::DelegationDepthExceeded { depth, max } => f
                .debug_struct("DelegationDepthExceeded")
                .field("depth", depth)
                .field("max", max)
                .finish(),
            Self::InvalidHashLength { expected, actual } => f
                .debug_struct("InvalidHashLength")
                .field("expected", expected)
                .field("actual", actual)
                .finish(),
            Self::MerkleProofFailed => f.write_str("MerkleProofFailed"),
            Self::EmptyTree => f.write_str("EmptyTree"),
            Self::InvalidProofIndex { index, leaves } => f
                .debug_struct("InvalidProofIndex")
                .field("index", index)
                .field("leaves", leaves)
                .finish(),
            Self::UnregisteredSchemaId(value) => {
                f.debug_tuple("UnregisteredSchemaId").field(value).finish()
            }
            Self::SigningFailed(value) => f.debug_tuple("SigningFailed").field(value).finish(),
            Self::EntropyUnavailable => f.write_str("EntropyUnavailable"),
            Self::InvalidKeyId(value) => f.debug_tuple("InvalidKeyId").field(value).finish(),
            Self::ExemptFormatRejected(value) => {
                f.debug_tuple("ExemptFormatRejected").field(value).finish()
            }
            Self::SignatureRejected => f.write_str("SignatureRejected"),
            Self::SignerKeyMismatch => f.write_str("SignerKeyMismatch"),
            Self::ReceiptParameterHashMismatch => f.write_str("ReceiptParameterHashMismatch"),
            Self::ThresholdApprovalRefused(value) => f
                .debug_tuple("ThresholdApprovalRefused")
                .field(value)
                .finish(),
            Self::RoleRefusedSchema { role } => f
                .debug_struct("RoleRefusedSchema")
                .field("role", role)
                .finish(),
            Self::NotOwnCustodySchema { schema_id } => f
                .debug_struct("NotOwnCustodySchema")
                .field("schema_id", schema_id)
                .finish(),
            Self::UnresolvedSigner { role } => f
                .debug_struct("UnresolvedSigner")
                .field("role", role)
                .finish(),
            Self::Transport(_) => f.write_str("signing service transport failed"),
            Self::ServiceRefused { .. } => f.write_str("signing service refused the request"),
        }
    }
}

// `From<serde_json::Error>` is emitted by `#[from]` under the `std` feature.
// Provide an equivalent impl for the `no_std` path so callers can still use
// `?` on serde_json results.
#[cfg(not(feature = "std"))]
impl From<serde_json::Error> for Error {
    fn from(err: serde_json::Error) -> Self {
        Error::Json(err)
    }
}

#[cfg(not(feature = "std"))]
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::UntrustedInput(error) => core::fmt::Display::fmt(error, f),
            Error::InvalidPublicKey(m) => write!(f, "invalid public key: {m}"),
            Error::InvalidHex(m) => write!(f, "invalid hex: {m}"),
            Error::InvalidSignature(m) => write!(f, "invalid signature: {m}"),
            Error::Json(m) => write!(f, "json serialization error: {m}"),
            Error::CanonicalJson(m) => write!(f, "canonical JSON error: {m}"),
            Error::CapabilityExpired { expires_at } => {
                write!(f, "capability expired at {expires_at}")
            }
            Error::CapabilityNotYetValid { not_before } => {
                write!(f, "capability not yet valid (not_before: {not_before})")
            }
            Error::CapabilityRevoked { id } => write!(f, "capability revoked: {id}"),
            Error::DelegationChainBroken { reason } => {
                write!(f, "delegation chain broken: {reason}")
            }
            Error::AttenuationViolation { reason } => {
                write!(f, "attenuation violation: {reason}")
            }
            Error::ScopeMismatch { reason } => write!(f, "scope mismatch: {reason}"),
            Error::SignatureVerificationFailed => write!(f, "signature verification failed"),
            Error::DelegationDepthExceeded { depth, max } => {
                write!(f, "delegation depth {depth} exceeds maximum {max}")
            }
            Error::InvalidHashLength { expected, actual } => {
                write!(f, "invalid hash length: expected {expected}, got {actual}")
            }
            Error::MerkleProofFailed => write!(f, "merkle proof verification failed"),
            Error::EmptyTree => write!(f, "empty tree: cannot compute root"),
            Error::InvalidProofIndex { index, leaves } => write!(
                f,
                "invalid proof: leaf index {index} out of bounds for tree with {leaves} leaves"
            ),
            Error::UnregisteredSchemaId(id) => {
                write!(f, "unregistered signed-artifact schema id: {id}")
            }
            Error::SigningFailed(m) => write!(f, "signing failed: {m}"),
            Error::EntropyUnavailable => write!(f, "entropy unavailable"),
            Error::InvalidKeyId(m) => write!(f, "invalid key id: {m}"),
            Error::ExemptFormatRejected(m) => write!(f, "exempt format rejected: {m}"),
            Error::SignatureRejected => write!(f, "signature rejected"),
            Error::SignerKeyMismatch => write!(f, "signer key does not match the pinned key"),
            Error::ReceiptParameterHashMismatch => {
                write!(f, "receipt parameter hash does not match its parameters")
            }
            Error::ThresholdApprovalRefused(refusal) => {
                write!(f, "threshold approval refused: {refusal}")
            }
            Error::RoleRefusedSchema { role } => write!(f, "role {role} may not sign this schema"),
            Error::NotOwnCustodySchema { schema_id } => {
                write!(
                    f,
                    "schema id {schema_id} is not an own-custody statement schema"
                )
            }
            Error::UnresolvedSigner { role } => write!(
                f,
                "no key is enrolled for role {role} under the signer's key id"
            ),
            Error::Transport(_) => f.write_str("signing service transport failed"),
            Error::ServiceRefused { .. } => f.write_str("signing service refused the request"),
        }
    }
}

#[cfg(not(feature = "std"))]
impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Error::UntrustedInput(error) => Some(error),
            Error::Json(err) => Some(err),
            Error::InvalidPublicKey(_)
            | Error::InvalidHex(_)
            | Error::InvalidSignature(_)
            | Error::CanonicalJson(_)
            | Error::CapabilityExpired { .. }
            | Error::CapabilityNotYetValid { .. }
            | Error::CapabilityRevoked { .. }
            | Error::DelegationChainBroken { .. }
            | Error::AttenuationViolation { .. }
            | Error::ScopeMismatch { .. }
            | Error::SignatureVerificationFailed
            | Error::DelegationDepthExceeded { .. }
            | Error::InvalidHashLength { .. }
            | Error::MerkleProofFailed
            | Error::EmptyTree
            | Error::InvalidProofIndex { .. }
            | Error::UnregisteredSchemaId(_)
            | Error::SigningFailed(_)
            | Error::EntropyUnavailable
            | Error::InvalidKeyId(_)
            | Error::ExemptFormatRejected(_)
            | Error::SignatureRejected
            | Error::SignerKeyMismatch
            | Error::ReceiptParameterHashMismatch
            | Error::ThresholdApprovalRefused(_)
            | Error::RoleRefusedSchema { .. }
            | Error::NotOwnCustodySchema { .. }
            | Error::UnresolvedSigner { .. }
            | Error::Transport(_)
            | Error::ServiceRefused { .. } => None,
        }
    }
}

/// Convenience alias.
pub type Result<T> = core::result::Result<T, Error>;
