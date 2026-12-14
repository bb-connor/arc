/// Every way issuing or writing a certificate can fail.
///
/// No variant carries key bytes, certificate bytes or a path.
#[derive(Debug, thiserror::Error)]
pub enum PkiError {
    #[error("certificate generation failed")]
    Generate(#[source] rcgen::Error),
    #[error("the root private key is not an ML-DSA-87 key")]
    RootKeyNotMlDsa87,
    #[error("the root certificate or key could not be read")]
    RootUnreadable(#[source] rcgen::Error),
    #[error("the root private key does not match the root certificate")]
    RootKeyMismatch,
    #[error("the root certificate is not allowed to sign certificates")]
    RootNotCa,
    #[error("leaf validity of {requested_secs} seconds is outside 60 to 604800")]
    LeafValidity { requested_secs: u64 },
    #[error(
        "pinned self-signed leaf validity of {requested_secs} seconds is outside 60 to 7776000"
    )]
    PinnedLeafValidity { requested_secs: u64 },
    #[error("root validity of {requested_secs} seconds is outside 86400 to 63072000")]
    RootValidity { requested_secs: u64 },
    #[error("a leaf needs at least one DNS name or IP address")]
    NoSubjectName,
    #[error("subject name is not a valid DNS name")]
    InvalidDnsName,
    #[error("common name is empty, longer than 64 characters, or has a control character")]
    InvalidCommonName,
    #[error("time value is out of range")]
    Time,
    #[error("refusing to overwrite an existing file")]
    Exists,
    #[error("i/o error")]
    Io(#[source] std::io::Error),
}
