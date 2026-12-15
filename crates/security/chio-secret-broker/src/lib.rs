#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::dbg_macro,
        clippy::print_stdout,
        clippy::print_stderr,
        clippy::as_conversions,
    )
)]
#![deny(unsafe_code)]

pub mod audit;
pub mod authority_ipc;
pub mod budget;
pub mod capability;
pub mod daemon;
pub mod daemon_runtime;
#[cfg(target_os = "linux")]
pub mod docker_adapter;
pub mod generic_https;
#[cfg(target_os = "linux")]
pub mod host_https;
pub mod host_resource;
pub mod inherited_fd;
pub mod ipc_client;
#[cfg(feature = "kernel-admission")]
pub mod kernel_admission;
pub mod migration;
#[cfg(all(feature = "native-mcp", target_os = "linux"))]
pub mod native_mcp;
#[cfg(unix)]
pub mod prepared_mcp;
pub mod privileged_audit;
pub mod proof;
pub mod protocol;
pub mod provider;
pub mod provision;
pub mod receipt;
pub mod reconcile;
pub mod registration;
#[cfg(target_os = "linux")]
pub mod repository_adapter;
pub mod revocation;
pub mod service;
pub mod sqlite;
pub mod store;

#[cfg(all(test, target_os = "linux"))]
mod adapter_cause_tests;
mod adapter_error;
#[cfg(unix)]
mod authority_replay;
mod backend;
mod encrypted_blob_backend;
mod private_request_wire;
#[cfg(all(test, target_os = "linux"))]
mod process_boundary_tests;
#[cfg(all(test, feature = "kernel-admission"))]
mod test_kernel;

pub use adapter_error::AdapterErrorCause;
pub use encrypted_blob_backend::{
    CredentialStoreError, EncryptedBlobSecretBackend, SealedKeyFd, SealedSigningKeyFd,
};

#[derive(Debug, thiserror::Error)]
pub enum BrokerError {
    #[error(transparent)]
    UntrustedInput(#[from] chio_core_types::canonical::UntrustedJsonError),
    #[error("{0}")]
    AuditInput(#[from] crate::privileged_audit::AuditInputError),
    #[error(transparent)]
    Clock(#[from] chio_security_types::clock::ClockError),
    #[error("broker request is invalid: {0}")]
    InvalidRequest(String),
    #[error("broker authorization denied: {0}")]
    AuthorizationDenied(String),
    #[error("broker authorization denied: authorization_denied")]
    AdapterAuthorizationDenied(#[source] AdapterErrorCause),
    #[error("broker authorization denied: authorization_denied")]
    CredentialUnavailable(#[source] CredentialStoreError),
    #[error("broker authority is unavailable: {0}")]
    AuthorityUnavailable(String),
    #[error("broker state conflict: {0}")]
    Conflict(String),
    #[error("broker state invariant failed: {0}")]
    Invariant(String),
    #[error("broker storage failed: {0}")]
    Storage(String),
    #[error("broker store layout is unsupported: {0}")]
    UnsupportedStoreLayout(String),
    #[error("broker storage failed: storage")]
    CredentialStorage(#[source] CredentialStoreError),
    #[error("broker upstream request failed: {0}")]
    Upstream(String),
    #[error("broker upstream request failed: upstream")]
    AdapterUpstream(#[source] AdapterErrorCause),
    #[error("broker response was rejected: {0}")]
    ResponseRejected(String),
    #[error("broker custody failed: {0}")]
    Custody(String),
}

impl BrokerError {
    /// Faults that end a serving endpoint because the broker can no longer
    /// trust its own state. Every other error is contained to its request or
    /// session.
    #[must_use]
    pub(crate) const fn is_service_fault(&self) -> bool {
        matches!(
            self,
            Self::Invariant(_)
                | Self::Storage(_)
                | Self::UnsupportedStoreLayout(_)
                | Self::CredentialStorage(_)
                | Self::Custody(_)
        )
    }

    /// Bounded broker wire reason. Typed error sources retain their registered
    /// URNs; each one has a distinct wire spelling accepted by the IPC grammar.
    #[must_use]
    pub const fn diagnostic_code(&self) -> &'static str {
        use chio_core_types::canonical::UntrustedJsonError;
        use chio_security_types::clock::ClockError;
        match self {
            Self::UntrustedInput(error) => match error {
                UntrustedJsonError::TooLarge { .. } => "signed_json_too_large",
                UntrustedJsonError::NotUtf8(_) => "signed_json_not_utf8",
                UntrustedJsonError::SignedInput(_) => "signed_json_invalid_input",
                UntrustedJsonError::Decode(_) => "signed_json_invalid_shape",
                UntrustedJsonError::Canonicalization(_) => "signed_json_canonicalization",
                UntrustedJsonError::NonCanonical => "signed_json_noncanonical",
            },
            Self::AuditInput(_) => "signed_json_invalid_shape",
            Self::Clock(error) => match error {
                ClockError::Unavailable => "clock_unavailable",
                ClockError::BeforeEpoch => "clock_before_epoch",
                ClockError::Overflow => "clock_overflow",
                ClockError::WallClockRegression => "clock_wall_clock_regression",
                ClockError::MonotonicRegression => "clock_monotonic_regression",
                ClockError::Expired => "clock_expired",
                ClockError::NotYetValid => "clock_not_yet_valid",
                ClockError::InvalidWindow => "clock_invalid_window",
            },
            Self::InvalidRequest(_) => "invalid_request",
            Self::AuthorizationDenied(_)
            | Self::AdapterAuthorizationDenied(_)
            | Self::CredentialUnavailable(_) => "authorization_denied",
            Self::AuthorityUnavailable(_) => "authority_unavailable",
            Self::Conflict(_) => "conflict",
            Self::Invariant(_) => "invariant",
            Self::Storage(_) | Self::CredentialStorage(_) => "storage",
            Self::Upstream(_) | Self::AdapterUpstream(_) => "upstream",
            Self::ResponseRejected(_) => "response_rejected",
            Self::Custody(_) => "custody",
            Self::UnsupportedStoreLayout(_) => "store_layout",
        }
    }

    pub(crate) fn redacted(self) -> Self {
        let code = self.diagnostic_code().to_string();
        match self {
            Self::UntrustedInput(error) => Self::UntrustedInput(error),
            Self::AuditInput(error) => Self::AuditInput(error),
            Self::Clock(error) => Self::Clock(error),
            Self::AdapterAuthorizationDenied(source) => Self::AdapterAuthorizationDenied(source),
            Self::AdapterUpstream(source) => Self::AdapterUpstream(source),
            Self::CredentialUnavailable(source) => Self::CredentialUnavailable(source),
            Self::CredentialStorage(source) => Self::CredentialStorage(source),
            Self::InvalidRequest(_) => Self::InvalidRequest(code),
            Self::AuthorizationDenied(_) => Self::AuthorizationDenied(code),
            Self::AuthorityUnavailable(_) => Self::AuthorityUnavailable(code),
            Self::Conflict(_) => Self::Conflict(code),
            Self::Invariant(_) => Self::Invariant(code),
            Self::Storage(_) => Self::Storage(code),
            Self::Upstream(_) => Self::Upstream(code),
            Self::ResponseRejected(_) => Self::ResponseRejected(code),
            Self::Custody(_) => Self::Custody(code),
            Self::UnsupportedStoreLayout(_) => Self::UnsupportedStoreLayout(code),
        }
    }
}

pub type Result<T> = std::result::Result<T, BrokerError>;

#[cfg(test)]
pub(crate) fn private_tempdir() -> std::io::Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder.tempdir()
}

pub(crate) fn validate_identifier(value: &str, label: &str, maximum: usize) -> Result<()> {
    if value.is_empty()
        || value.len() > maximum
        || value.trim() != value
        || value
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
    {
        return Err(BrokerError::InvalidRequest(format!(
            "{label} is empty, oversized, padded, or contains a control byte"
        )));
    }
    Ok(())
}

/// Body identity of a broker artifact: SHA-256 of `domain` (which ends in
/// one zero byte) followed by the RFC 8785 canonical body. Signature bytes
/// never enter an identity. Callers verify the artifact before relying on it.
pub(crate) fn body_identity<T: serde::Serialize>(domain: &[u8], body: &T) -> Result<String> {
    use sha2::Digest as _;
    let canonical = chio_core_types::canonical_json_bytes(body).map_err(|error| {
        BrokerError::Invariant(format!("body identity encoding failed: {error}"))
    })?;
    let mut hasher = sha2::Sha256::new();
    hasher.update(domain);
    hasher.update(canonical);
    Ok(hex::encode(hasher.finalize()))
}

/// The pinned verify every signed broker artifact uses. In order, before
/// any signature check: the schema's registered role (an unregistered id is
/// `UnregisteredSchemaId`); the key `keys` pins for that role under the
/// carried signer's id (none is `UnresolvedSigner`); the carried key must
/// equal it (else `SignerKeyMismatch`). Then the signature verifies under
/// the pinned key (else `SignatureRejected`). The carried key never selects
/// itself.
pub(crate) fn verify_pinned(
    schema: &str,
    carried: &chio_core_types::PublicKey,
    canonical: &chio_core_types::CanonicalBytes,
    signature: &chio_core_types::Signature,
    keys: &dyn chio_core_types::crypto::RoleKeyResolver,
) -> Result<()> {
    let refused = |error: chio_core_types::Error| {
        BrokerError::AuthorizationDenied(format!("{schema} is refused: {error}"))
    };
    let role =
        chio_core_types::crypto::registered_wrapper_schema_role(schema).ok_or_else(|| {
            refused(chio_core_types::Error::UnregisteredSchemaId(
                schema.to_string(),
            ))
        })?;
    let pinned = keys
        .resolve(role, &carried.id())
        .ok_or_else(|| refused(chio_core_types::Error::UnresolvedSigner { role }))?;
    if &pinned != carried {
        return Err(refused(chio_core_types::Error::SignerKeyMismatch));
    }
    chio_core_types::crypto::verify_wrapped_bytes(&pinned, schema, canonical, signature)
        .map_err(|_| refused(chio_core_types::Error::SignatureRejected))
}

/// The pins for one trusted key under the role `schema` registers, for a
/// caller configured with a single trusted signer.
pub(crate) fn pin_for_schema(
    schema: &str,
    key: &chio_core_types::PublicKey,
) -> Result<chio_core_types::crypto::DisjointRoleKeys> {
    let role =
        chio_core_types::crypto::registered_wrapper_schema_role(schema).ok_or_else(|| {
            BrokerError::Invariant(format!("{schema} has no registered signing role"))
        })?;
    chio_core_types::crypto::DisjointRoleKeys::from_pins([(role, key.clone())])
        .map_err(|error| BrokerError::Invariant(format!("{schema} pin is invalid: {error}")))
}

pub(crate) fn validate_digest(value: &str, label: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return Err(BrokerError::InvalidRequest(format!(
            "{label} must be lowercase SHA-256 hex"
        )));
    }
    Ok(())
}
