//! Receipt admission pins the enrolled kernel key set.
//!
//! The append routes and cluster replication accept a receipt only when its
//! `kernel_key` is enrolled through `--trusted-kernel-key` and its signature
//! verifies under the enrolled key. Stored-receipt consumers read the same set
//! at query time.

use super::*;

pub(crate) use chio_kernel::{ReceiptTrustError, TrustedKernelKeys};

/// Startup refusal when a receipt write path is enabled with nothing enrolled.
pub const TRUSTED_KERNEL_KEYS_REQUIRED: &str =
    "receipt admission and cluster replication require at least one --trusted-kernel-key";

/// Fixed append refusal body. It never echoes the presented key.
pub const UNENROLLED_KERNEL_RECEIPT: &str = "receipt is not signed by an enrolled kernel key";

/// Refusal for a local command that reads stored receipts without an
/// enrolled kernel key.
pub const LOCAL_READ_REQUIRES_KERNEL_KEYS: &str =
    "reading stored receipts requires at least one --trusted-kernel-key";

/// Parse `--trusted-kernel-key` values (hex public keys). No values is the
/// empty set, `None`. Nothing is added implicitly: the authority key counts
/// only when it is listed.
pub fn parse_trusted_kernel_keys(keys: &[String]) -> Result<Option<TrustedKernelKeys>, CliError> {
    if keys.is_empty() {
        return Ok(None);
    }
    let parsed = keys
        .iter()
        .map(|key| {
            PublicKey::from_hex(key).map_err(|error| {
                CliError::cli_other_error(format!("invalid --trusted-kernel-key: {error}"))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    TrustedKernelKeys::new(parsed)
        .map(Some)
        .map_err(|error| CliError::cli_other_error(error.to_string()))
}

/// A local command that reads stored receipts into a report or signed
/// artifact requires the set before any read.
pub fn require_trusted_kernel_keys(keys: &[String]) -> Result<TrustedKernelKeys, CliError> {
    parse_trusted_kernel_keys(keys)?
        .ok_or_else(|| CliError::cli_other_error(LOCAL_READ_REQUIRES_KERNEL_KEYS))
}

impl TrustServiceConfig {
    /// Whether this service stores receipts from callers or peers: the append
    /// routes need a receipt store, and replication pulls from peers.
    #[must_use]
    pub fn admits_receipts(&self) -> bool {
        self.receipt_db_path.is_some() || self.is_clustered()
    }

    /// The enrolled kernel key set. With nothing enrolled every consumer gets
    /// an explicit error, never an empty result.
    pub(crate) fn enrolled_kernel_keys(&self) -> Result<&TrustedKernelKeys, ReceiptTrustError> {
        self.trusted_kernel_keys
            .as_ref()
            .ok_or(ReceiptTrustError::TrustedKernelSetEmpty)
    }
}

impl TrustServiceState {
    /// The enrolled set, read once for one query or signing operation and
    /// used for both its stored-row filter and its re-verification.
    pub(crate) fn enrolled_kernel_keys(&self) -> Result<TrustedKernelKeys, Response> {
        self.config
            .enrolled_kernel_keys()
            .cloned()
            .map_err(|error| receipt_trust_http_error(error).into_response())
    }
}

/// A stored-receipt consumer that failed. Trust refusals keep their own
/// status; any other store failure stays a 500.
pub(crate) fn receipt_consumer_http_error(error: ReceiptStoreError) -> TrustHttpError {
    match error {
        ReceiptStoreError::ReceiptTrust(error) => receipt_trust_http_error(error),
        other => TrustHttpError::internal(other.to_string()),
    }
}

/// [`receipt_consumer_http_error`] as a response.
pub(crate) fn receipt_consumer_error(error: ReceiptStoreError) -> Response {
    receipt_consumer_http_error(error).into_response()
}

/// Admit one tool receipt from an append caller or a replication peer.
pub(crate) fn admit_tool_receipt(
    config: &TrustServiceConfig,
    receipt: &ChioReceipt,
) -> Result<(), ReceiptTrustError> {
    config.enrolled_kernel_keys()?.verify_tool_receipt(receipt)
}

/// Admit one child receipt from an append caller or a replication peer.
pub(crate) fn admit_child_receipt(
    config: &TrustServiceConfig,
    receipt: &ChildRequestReceipt,
) -> Result<(), ReceiptTrustError> {
    config.enrolled_kernel_keys()?.verify_child_receipt(receipt)
}

/// The append route's refusal. A receipt outside the enrolled set is
/// forbidden with a fixed body. An empty set is a service configuration
/// conflict, which startup validation already refuses.
pub(crate) fn admission_refusal(error: &ReceiptTrustError) -> Response {
    match error {
        ReceiptTrustError::TrustedKernelSetEmpty => {
            plain_http_error(StatusCode::CONFLICT, TRUSTED_KERNEL_KEYS_REQUIRED)
        }
        ReceiptTrustError::UnenrolledKernelKey { .. }
        | ReceiptTrustError::InvalidSignature { .. }
        | ReceiptTrustError::UnverifiedReceiptInSignedArtifact { .. } => {
            plain_http_error(StatusCode::FORBIDDEN, UNENROLLED_KERNEL_RECEIPT)
        }
    }
}

/// HTTP mapping for a consumer that reads stored receipts under the set.
pub(crate) fn receipt_trust_http_error(error: ReceiptTrustError) -> TrustHttpError {
    match error {
        ReceiptTrustError::TrustedKernelSetEmpty => {
            TrustHttpError::new(StatusCode::CONFLICT, TRUSTED_KERNEL_KEYS_REQUIRED)
        }
        ReceiptTrustError::UnenrolledKernelKey { .. } => {
            TrustHttpError::new(StatusCode::FORBIDDEN, error.to_string())
        }
        ReceiptTrustError::InvalidSignature { .. }
        | ReceiptTrustError::UnverifiedReceiptInSignedArtifact { .. } => {
            TrustHttpError::internal(error.to_string())
        }
    }
}

#[cfg(test)]
#[path = "receipt_admission_tests.rs"]
pub(crate) mod tests;
