use thiserror::Error;

pub type Result<T> = std::result::Result<T, KeyringError>;

#[derive(Debug, Error)]
pub enum KeyringError {
    #[error(transparent)]
    UntrustedInput(#[from] chio_core_types::canonical::UntrustedJsonError),
    #[error(transparent)]
    Clock(#[from] chio_security_types::clock::ClockError),
    #[error("invalid {kind}: {reason}")]
    InvalidIdentifier {
        kind: &'static str,
        reason: &'static str,
    },
    #[error("unsupported schema `{0}`")]
    UnsupportedSchema(String),
    #[error("derived key identifier does not match event key")]
    KeyIdMismatch,
    #[error("event sequence mismatch: expected {expected}, received {actual}")]
    SequenceMismatch { expected: u64, actual: u64 },
    #[error("event predecessor hash mismatch")]
    PredecessorMismatch,
    #[error("event log or authority identity mismatch")]
    IdentityMismatch,
    #[error("invalid event time ordering")]
    InvalidTimeOrdering,
    #[error("invalid authorization set for operation")]
    InvalidAuthorizationSet,
    #[error("event authorization signature is invalid")]
    InvalidSignature,
    #[error("duplicate event or key identifier")]
    DuplicateIdentifier,
    #[error("key-log state invariant failed: {0}")]
    StateInvariant(&'static str),
    #[error("unknown key identifier")]
    UnknownKey,
    #[error("trusted artifact-time evidence is invalid")]
    InvalidArtifactTimeEvidence,
    #[error("witness threshold or checkpoint binding is invalid")]
    InvalidWitnessActivation,
    #[error("durable checkpoint equivocation detected")]
    EquivocationDetected,
    /// A sealed head's branch leaves the retained log before the sealed
    /// sequence. Dropping only the suffix would keep part of the other
    /// branch, so the verifier halts as for an equivocation.
    #[error("a sealed head diverges from the retained key log before its own sequence")]
    SealedBranchDivergesEarlier,
    #[error("witness storage identity or retained pin contradicts the auditor's durable record")]
    WitnessIdentityChanged,
    #[error("checkpoint validation failed: {0}")]
    InvalidCheckpoint(&'static str),
    #[error("numeric value is outside the supported range")]
    NumericRange,
    #[error("canonical encoding failed: {0}")]
    Canonical(String),
    #[error("storage operation failed: {0}")]
    Storage(String),
    #[error("filesystem operation failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("keyring synchronization primitive is unavailable")]
    Synchronization,
    #[error("the current key is suspended until a sealed recovery")]
    Suspended,
    #[error("verification is signature-verified only; no sealed key-log head covers it")]
    NotArchiveVerified,
    #[error("key-log seal is invalid: {0}")]
    SealRejected(&'static str),
    #[error("authority role refused for this schema or signer")]
    RoleRefused,
}

impl From<chio_core_types::Error> for KeyringError {
    fn from(error: chio_core_types::Error) -> Self {
        match error {
            chio_core_types::Error::RoleRefusedSchema { .. }
            | chio_core_types::Error::NotOwnCustodySchema { .. } => Self::RoleRefused,
            chio_core_types::Error::SignatureRejected
            | chio_core_types::Error::SignerKeyMismatch => Self::InvalidSignature,
            other => Self::Canonical(other.to_string()),
        }
    }
}

impl From<serde_json::Error> for KeyringError {
    fn from(error: serde_json::Error) -> Self {
        Self::Canonical(error.to_string())
    }
}

impl From<rusqlite::Error> for KeyringError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Storage(error.to_string())
    }
}
