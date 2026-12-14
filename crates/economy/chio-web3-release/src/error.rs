/// A release refusal. Errors never carry private keys or offer contents.
#[derive(Debug, thiserror::Error)]
pub enum ReleaseError {
    #[error("invalid release field {0}")]
    InvalidField(&'static str),
    #[error("unexpected release offer schema")]
    WrongSchema,
    #[error("a release offer requires a Subject signer")]
    WrongRole,
    #[error("the offer does not match the pinned operator")]
    OperatorKeyMismatch,
    #[error("the operator is unavailable under the Subject role")]
    UnknownOperatorKey,
    #[error("release offer signature rejected")]
    SignatureRejected,
    #[error("the recorded on-chain terms differ from the offer")]
    ChainMismatch,
    #[error("the issued one-time key differs from the offer")]
    ReleaseKeyMismatch,
    #[error("invalid bond distribution")]
    InvalidDistribution,
    #[error("invalid release authorization")]
    InvalidAuthorization,
    #[error("invalid canonical release encoding")]
    Encoding,
    #[error(transparent)]
    Core(#[from] chio_core_types::Error),
    #[error(transparent)]
    Lms(#[from] chio_lms::LmsError),
}
