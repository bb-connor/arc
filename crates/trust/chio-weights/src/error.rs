//! Typed model-card surface errors.
//!
//! Stable refusal classes are retained during the publisher-key migration.
//! Clock and bounded-input errors forward their own registered codes.

/// Model card validation, publisher verification and binding failures.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WeightsError {
    /// Rejected bounded original JSON, retaining its local cause.
    #[error(transparent)]
    Input(#[from] chio_core_types::canonical::UntrustedJsonError),
    /// Canonical-JSON encoding or decoding failed. Fatal: do not retry until
    /// the encoding bug is resolved.
    #[error("model card canonical-json encode/decode failed: {0}")]
    Encoding(String),

    /// Required field is missing from the model card structure.
    #[error("model card missing required field: {0}")]
    MissingField(&'static str),

    /// Schema-level invariant rejected (e.g. weights_hash not 64 hex chars).
    #[error("model card schema rejected: {0}")]
    SchemaRejected(String),

    /// Card expired before the verifier evaluated it.
    #[error("model card expired at {expires_at}, now is {now}")]
    Expired {
        /// Card's `expires_at` field.
        expires_at: chrono::DateTime<chrono::Utc>,
        /// Verifier-side now.
        now: chrono::DateTime<chrono::Utc>,
    },

    /// No publisher key was supplied by the operator.
    #[error("model_card_trusted_signers_unconfigured configure at least one model publisher key")]
    TrustedSignersUnconfigured,

    /// The supplied publisher key set contains invalid or duplicate entries.
    #[error("model_card_trusted_signers_invalid invalid publisher key set")]
    InvalidTrustedSigners,

    /// The signer ID is absent from the independent publisher configuration.
    #[error("model_card_signer_untrusted model publisher is not pinned")]
    SignerUntrusted,

    /// The coordinated schema and role registration has not landed.
    #[error("model card signing schema is unavailable")]
    SchemaUnavailable,

    /// The envelope could not be authenticated under the required role.
    #[error("model card signature rejected")]
    SignatureRejected,

    /// A historical lineage record provides no publisher authorization.
    #[error("legacy model card anchor cannot establish publisher authority")]
    LegacyAnchorUnsupported,

    /// The supplied authority time precedes issuance.
    #[error("model card is not yet valid")]
    NotYetValid,

    /// The trusted clock could not provide a valid instant.
    #[error(transparent)]
    Clock(#[from] chio_security_types::clock::ClockError),

    /// Loaded `weights_hash` does not match the card's `weights_hash`.
    /// Maps to `urn:chio:error:weights:card-mismatch`.
    #[error("weights_hash mismatch: card declares {expected}, runtime loaded {found}")]
    CardMismatch {
        /// Card's declared `weights_hash` (lowercase hex sha-256).
        expected: String,
        /// Runtime-loaded hash (lowercase hex sha-256).
        found: String,
    },

    /// Requested capability scope is not in the card's
    /// `allowed_capability_set`. Maps to
    /// `urn:chio:error:weights:scope-not-subset`.
    #[error("requested capability scope {scope:?} is not in card's allowed_capability_set")]
    ScopeNotSubset {
        /// First scope that violated subset containment.
        scope: String,
    },

    /// Requested tool is in the card's `banned_tools`. Maps to
    /// `urn:chio:error:weights:tool-banned`.
    #[error("requested tool {tool:?} is in card's banned_tools")]
    ToolBanned {
        /// Tool identifier that intersected `banned_tools`.
        tool: String,
    },
}

impl WeightsError {
    /// Stable URN for this error. Consumed by the LSP-driven typed-enum
    /// codegen and audit log surfaces.
    #[must_use]
    pub fn urn(&self) -> &'static str {
        match self {
            Self::Input(error) => error.code(),
            Self::Encoding(_) => "urn:chio:error:weights:internal-encoding",
            Self::MissingField(_) | Self::SchemaRejected(_) => {
                "urn:chio:error:weights:schema-rejected"
            }
            Self::Expired { .. } => "urn:chio:error:weights:card-expired",
            // Keep the existing verification refusal code until the registry
            // owner updates the deprecated certificate-specific description.
            Self::TrustedSignersUnconfigured
            | Self::InvalidTrustedSigners
            | Self::SignerUntrusted
            | Self::SignatureRejected
            | Self::LegacyAnchorUnsupported => "urn:chio:error:weights:bundle-rejected",
            Self::SchemaUnavailable => "urn:chio:error:weights:schema-rejected",
            Self::NotYetValid => chio_security_types::clock::ClockError::NotYetValid.code(),
            Self::Clock(error) => error.code(),
            Self::CardMismatch { .. } => "urn:chio:error:weights:card-mismatch",
            Self::ScopeNotSubset { .. } => "urn:chio:error:weights:scope-not-subset",
            Self::ToolBanned { .. } => "urn:chio:error:weights:tool-banned",
        }
    }
}
