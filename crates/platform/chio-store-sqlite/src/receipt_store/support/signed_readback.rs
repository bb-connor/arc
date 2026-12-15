use chio_core::receipt::lineage::{
    ReceiptLineageStatement, SignedExportEnvelope, SignedExportPayload,
};
use chio_core::crypto::{AuthorityRole, RoleKeyResolver};
use chio_kernel::receipt_store::{ReceiptTrustError, TrustedKernelKeys};
use serde::de::DeserializeOwned;

use super::*;

/// Decode native signed formats without losing duplicate keys or numeric precision.
/// Signature verification and row binding remain the caller's responsibility.
fn decode_signed_json<T: DeserializeOwned>(raw: &str) -> Result<T, ReceiptStoreError> {
    chio_core::canonical::UntrustedJsonText::new(raw)
        .decode_signed()
        .map_err(ReceiptStoreError::from)
}

/// Verify a signed export under the service's role-scoped keys. The schema
/// table names the role; a key the artifact carries is never trusted.
pub(crate) fn verify_signed_export<T>(
    envelope: &SignedExportEnvelope<T>,
    keys: &dyn RoleKeyResolver,
) -> Result<(), ReceiptStoreError>
where
    T: SignedExportPayload + Clone,
{
    envelope
        .clone()
        .verify(keys)
        .map(|_| ())
        .map_err(|error| {
            ReceiptStoreError::Conflict(format!("signed export verification failed: {error}"))
        })
}

/// Recheck persisted economy artifacts before reports or workflow comparisons
/// consume them.
pub(crate) fn decode_verified_signed_export<T>(
    raw: &str,
    keys: &dyn RoleKeyResolver,
) -> Result<SignedExportEnvelope<T>, ReceiptStoreError>
where
    T: DeserializeOwned + SignedExportPayload + Clone,
{
    let envelope: SignedExportEnvelope<T> = decode_signed_json(raw)?;
    verify_signed_export(&envelope, keys)?;
    Ok(envelope)
}

impl SqliteReceiptStore {
    /// Pin the service's role-scoped keys for signed export artifacts
    /// (market, claim, underwriting and credit records).
    ///
    /// Fail closed: a store opened without this builder refuses every signed
    /// export write and every signed export read, so no artifact is accepted
    /// or returned on the strength of a key it carries. Each artifact is
    /// verified under the key these resolve for the role the schema table
    /// names.
    ///
    /// The same resolver pins the trusted `Capability` issuers for capability
    /// lineage. Without it, every lineage write and lineage read refuses, so
    /// no snapshot's signed token is accepted on the strength of the issuer
    /// key it names.
    #[must_use]
    pub fn with_export_signer_keys(
        mut self,
        keys: Arc<dyn RoleKeyResolver + Send + Sync>,
    ) -> Self {
        self.export_signer_keys = Some(keys);
        self
    }

    pub(crate) fn export_signer_keys(
        &self,
    ) -> Result<Arc<dyn RoleKeyResolver + Send + Sync>, ReceiptStoreError> {
        self.export_signer_keys.clone().ok_or_else(|| {
            ReceiptStoreError::Conflict("signed export signer keys are not configured".to_owned())
        })
    }

    /// The trusted `Capability` issuer resolver for lineage snapshots, pinned
    /// by [`Self::with_export_signer_keys`].
    pub(crate) fn capability_issuer_keys(
        &self,
    ) -> Result<Arc<dyn RoleKeyResolver + Send + Sync>, ReceiptStoreError> {
        self.export_signer_keys.clone().ok_or_else(|| {
            ReceiptStoreError::Conflict(
                "capability lineage issuer keys are not configured".to_owned(),
            )
        })
    }

    /// Pin the service's trusted `Checkpoint` role keys for kernel
    /// checkpoints. The writer actor shares them.
    ///
    /// Fail closed: a store opened without this builder refuses every
    /// checkpoint write, every checkpoint read and every checkpoint
    /// verification, so no checkpoint is accepted or returned on the strength
    /// of a key it names. Each checkpoint is verified under the key these
    /// resolve for the `Checkpoint` role. A signer id that also resolves as a
    /// `Receipt` key in the trusted kernel keys is refused: a checkpoint
    /// signature never establishes receipt authority.
    ///
    /// The writer re-verifies its head under the new keys before it serves
    /// the next queued command. Until that reseed succeeds the head stays
    /// poisoned and every append refuses.
    #[must_use]
    pub fn with_checkpoint_signer_keys(self, keys: Arc<dyn RoleKeyResolver + Send + Sync>) -> Self {
        self.checkpoint_signer_keys.install(keys);
        let (response, _result) = std::sync::mpsc::sync_channel(1);
        // A refused enqueue leaves the head as the writer last seeded it,
        // which refuses every checkpoint while it was seeded without keys.
        let _ = self
            .receipt_commit_actor
            .sender
            .try_send(ReceiptCommitCommand::ReseedHead(response));
        self
    }

    /// The pinned `Checkpoint` keys, scoped to `trusted` receipt keys.
    pub(crate) fn checkpoint_signer_keys(&self) -> Option<Arc<dyn RoleKeyResolver + Send + Sync>> {
        self.checkpoint_signer_keys.get()
    }
}

pub(crate) fn decode_verified_lineage_statement(
    raw: &str,
    receipt_id: &str,
    trusted: &TrustedKernelKeys,
) -> Result<ReceiptLineageStatement, ReceiptStoreError> {
    let statement: ReceiptLineageStatement = decode_signed_json(raw)?;
    if statement.child_receipt_id != receipt_id {
        return Err(ReceiptStoreError::Conflict(
            "persisted lineage statement does not match the requested child receipt".to_owned(),
        ));
    }
    verify_pinned_lineage_statement(&statement, trusted)?;
    Ok(statement)
}

/// Verify a lineage statement under the pinned `Receipt` key its signer id
/// resolves to. The key the statement carries never selects itself: an
/// unpinned signer is refused before the signature check.
pub(crate) fn verify_pinned_lineage_statement(
    statement: &ReceiptLineageStatement,
    trusted: &TrustedKernelKeys,
) -> Result<(), ReceiptStoreError> {
    let refused = || {
        ReceiptStoreError::ReceiptTrust(ReceiptTrustError::UnenrolledKernelKey {
            receipt_id: statement.child_receipt_id.clone(),
        })
    };
    let pinned = trusted
        .resolve(AuthorityRole::Receipt, &statement.kernel_key.id())
        .ok_or_else(refused)?;
    if !statement
        .verify_signature(&pinned)
        .map_err(|error| ReceiptStoreError::Canonical(error.to_string()))?
    {
        return Err(ReceiptStoreError::ReceiptTrust(
            ReceiptTrustError::InvalidSignature {
                receipt_id: statement.child_receipt_id.clone(),
            },
        ));
    }
    Ok(())
}
