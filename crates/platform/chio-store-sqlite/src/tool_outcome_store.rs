use std::sync::Arc;

use chio_core::canonical::canonical_json_bytes;
use chio_core::sha256_hex;
use chio_kernel::admission_operation::{
    AdmissionDigest, AdmissionOperationId, AdmissionOperationState, AdmissionOperationStoreError,
    AdmissionOperationV1, AdmissionRecoveryLease, ClaimedLease, OriginalAdmissionAuthorities,
    QualifiedAdmissionOperationStore, RecoveryClaimRequest, StoreMutationFence,
};
use chio_kernel::tool_outcome::{
    AcknowledgedSecurityReleaseV1, CanonicalInvocationBlobV1, CanonicalResolvedOutputBlobV1,
    PersistedPostReturnEvaluationRecordV1, PersistedRawInvocationOutcomeV1,
    PersistedToolOutcomeRecordV1, PostReturnEvaluationRecordV1, QualifiedToolOutcomeStore,
    RawInvocationOutcomeV1, SecurityReleaseRecordV1, ToolOutcomeInsertResultV1,
    ToolOutcomeRecordV1, ToolOutcomeStore, ToolOutcomeStoreError,
};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::Serialize;

use crate::admission_operation_store::{
    advance_tool_outcome_tx, append_participant_update_tx, load_operation_for_participant_tx,
    resolve_recovery_authority, verify_active_owner, verify_trusted_time, RecoveryAuthority,
};
use crate::serving_owner::SqliteServingOwner;
use crate::store_connection::{StoreConnection, StoreGuard};

const TOOL_OUTCOME_SCHEMA_KEY: &str = "tool_outcome";
pub(crate) const TOOL_OUTCOME_SUPPORTED_SCHEMA_VERSION: i32 = 1;
const TOOL_OUTCOME_SCHEMA: &str = include_str!("tool_outcome_store.sql");
#[path = "tool_outcome_native_output.rs"]
mod native_output;
#[path = "tool_outcome_projection.rs"]
mod projection;
use projection::verify_outcome_projection;
#[path = "tool_outcome_security_release.rs"]
mod security_release;
pub(crate) use native_output::verify_native_output_artifacts;
pub(crate) use security_release::require_terminal_release;
const MAX_OUTCOME_RECORD_BYTES: usize = 1024 * 1024;
const MAX_EVALUATION_RECORD_BYTES: usize = 64 * 1024 * 1024;

#[path = "tool_outcome_store/payload_compaction.rs"]
mod payload_compaction;
pub use payload_compaction::{ToolOutcomeCompactionLimits, ToolOutcomeCompactionPage};

/// A stored raw invocation blob, or a marker that its payload was compacted away
/// under retention while the digest and size were preserved.
enum StoredInvocationBlob {
    Present(CanonicalInvocationBlobV1),
    Compacted { size_bytes: u64 },
}

/// Checked local submissions retain their in-memory proof. A transported caller
/// report supplies bytes only. The store authenticates them against the original
/// dispatch, nonce and request under the same transaction as the insert.
#[derive(Clone, Copy)]
enum ReturnInput<'a> {
    Checked(&'a CanonicalInvocationBlobV1),
    CallerWire(&'a [u8]),
}

struct VerifiedReturn<'a> {
    raw: RawInvocationOutcomeV1,
    blob: std::borrow::Cow<'a, CanonicalInvocationBlobV1>,
    // Keep permission for this new write alive through commit and anchor sync.
    _caller_grant: Option<chio_kernel::admission_operation::OriginalAdmissionAuthority>,
}

impl<'a> ReturnInput<'a> {
    fn authenticate(
        self,
        transaction: &Transaction<'_>,
        operation: &AdmissionOperationV1,
        record: &ToolOutcomeRecordV1,
        authorities: &dyn OriginalAdmissionAuthorities,
        active_fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<VerifiedReturn<'a>, ToolOutcomeStoreError> {
        // Authenticate even a checked in-memory return against the physical
        // admission. Only a new write needs a live grant, held through commit.
        crate::admission_operation_store::with_caller_history(
            transaction,
            operation,
            authorities,
            |history| {
                if matches!(self, ReturnInput::CallerWire(_)) && history.is_none() {
                    return Err(AdmissionOperationStoreError::Invariant(
                        "remote caller return lacks original history".into(),
                    ));
                }
                let raw = decode_bound_return(operation, record, self.bytes(), history)?;
                let blob = match self {
                    ReturnInput::Checked(blob) => std::borrow::Cow::Borrowed(blob),
                    ReturnInput::CallerWire(_) => {
                        std::borrow::Cow::Owned(raw.canonical_blob().map_err(|error| {
                            AdmissionOperationStoreError::Invariant(error.to_string())
                        })?)
                    }
                };
                record
                    .validate_for_store_insert(operation, &blob, active_fence, trusted_now_unix_ms)
                    .map_err(|error| AdmissionOperationStoreError::Invariant(error.to_string()))?;
                let grant = history
                    .map(crate::admission_operation_store::fresh_caller_authority)
                    .transpose()?;
                Ok(VerifiedReturn {
                    raw,
                    blob,
                    _caller_grant: grant,
                })
            },
        )
        .map_err(admission_error)
    }

    fn bytes(self) -> &'a [u8] {
        match self {
            Self::Checked(blob) => blob.bytes(),
            Self::CallerWire(bytes) => bytes,
        }
    }

    fn matches(self, stored: &StoredInvocationBlob, existing: &ToolOutcomeRecordV1) -> bool {
        match (self, stored) {
            (_, StoredInvocationBlob::Present(blob)) => blob.bytes() == self.bytes(),
            // Only non-caller payloads may have been compacted. A remote
            // caller report always needs the exact original signed bytes.
            (Self::Checked(blob), StoredInvocationBlob::Compacted { .. }) => {
                existing.raw_output_digest() == blob.blob_ref().digest()
            }
            (Self::CallerWire(_), StoredInvocationBlob::Compacted { .. }) => false,
        }
    }
}

#[derive(Clone)]
pub struct SqliteToolOutcomeStore {
    connection: Arc<StoreConnection>,
    serving_owner: Arc<SqliteServingOwner>,
}

impl SqliteToolOutcomeStore {
    pub(crate) fn open_alongside(
        connection: Arc<StoreConnection>,
        serving_owner: Arc<SqliteServingOwner>,
    ) -> Self {
        Self {
            connection,
            serving_owner,
        }
    }

    fn connection(&self) -> Result<StoreGuard<'_>, ToolOutcomeStoreError> {
        self.connection
            .lock()
            .map_err(|fenced| ToolOutcomeStoreError::Unavailable(fenced.to_string()))
    }

    fn begin_read<'a>(
        &self,
        connection: &'a mut Connection,
    ) -> Result<Transaction<'a>, ToolOutcomeStoreError> {
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(sqlite_error)?;
        verify_active_owner(&transaction, &self.serving_owner, None).map_err(admission_error)?;
        self.serving_owner
            .verify_authority_anchor(&transaction)
            .map_err(|error| ToolOutcomeStoreError::Unavailable(error.to_string()))?;
        Ok(transaction)
    }

    fn begin_write<'a>(
        &self,
        connection: &'a mut Connection,
        fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<Transaction<'a>, ToolOutcomeStoreError> {
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;
        verify_active_owner(&transaction, &self.serving_owner, Some(fence))
            .map_err(admission_error)?;
        self.serving_owner
            .verify_authority_anchor(&transaction)
            .map_err(|error| ToolOutcomeStoreError::Unavailable(error.to_string()))?;
        verify_trusted_time(&transaction, trusted_now_unix_ms, &self.serving_owner)
            .map_err(admission_error)?;
        Ok(transaction)
    }

    fn commit_write(&self, transaction: Transaction<'_>) -> Result<(), ToolOutcomeStoreError> {
        transaction.commit().map_err(|error| {
            ToolOutcomeStoreError::Unavailable(
                self.serving_owner
                    .outcome_unknown(format!("sqlite tool outcome commit is unknown: {error}"))
                    .to_string(),
            )
        })
    }

    fn sync_after_write(&self, connection: &Connection) -> Result<(), ToolOutcomeStoreError> {
        self.serving_owner
            .sync_authority_anchor(connection)
            .map_err(|error| ToolOutcomeStoreError::Unavailable(error.to_string()))
    }
}

impl SqliteToolOutcomeStore {
    /// Record a remote caller report using a previously qualified recovery lease.
    /// No signing or caller authority is imported from the wire representation.
    ///
    /// # Errors
    /// Refuse mismatched caller evidence, absent originals, or an unqualified write.
    pub fn record_caller_returned_from_wire(
        &self,
        operation: &AdmissionOperationV1,
        recovery_lease: &AdmissionRecoveryLease,
        raw: &PersistedRawInvocationOutcomeV1,
        record: &ToolOutcomeRecordV1,
        active_fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<ToolOutcomeInsertResultV1, ToolOutcomeStoreError> {
        if !raw.provider_attempt.is_caller_report()
            || operation.provider_attempt() != Some(&raw.provider_attempt)
            || raw.caller_delivery_evidence.is_none()
        {
            return Err(invariant(
                "remote caller return lacks its registered attempt",
            ));
        }
        record
            .validate_against(operation)
            .map_err(|error| invariant(error.to_string()))?;
        let bytes = canonical_json_bytes(raw).map_err(|error| invariant(error.to_string()))?;
        self.record_tool_returned_under(
            RecoveryAuthority::Lease(recovery_lease),
            operation,
            ReturnInput::CallerWire(&bytes),
            record,
            active_fence,
            trusted_now_unix_ms,
        )
    }

    fn record_tool_returned_under(
        &self,
        recovery: RecoveryAuthority<'_, '_>,
        operation: &AdmissionOperationV1,
        input: ReturnInput<'_>,
        record: &ToolOutcomeRecordV1,
        active_fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<ToolOutcomeInsertResultV1, ToolOutcomeStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection, active_fence, trusted_now_unix_ms)?;
        let stored_operation = load_operation_for_participant_tx(
            &transaction,
            operation.binding().operation_id(),
            self.serving_owner.original_authorities(),
        )
        .map_err(admission_error)?
        .ok_or(ToolOutcomeStoreError::NotFound)?;
        if let Some(existing) = load_outcome_tx(&transaction, operation.binding().operation_id())? {
            let stored_blob = load_blob_state_connection(
                &transaction,
                &stored_operation,
                &existing,
                self.serving_owner.original_authorities(),
            )?
            .ok_or_else(|| invariant("tool outcome lost its canonical blob"))?;
            if stored_operation.binding() != operation.binding()
                || !existing.same_immutable_outcome(record)
                || !input.matches(&stored_blob, &existing)
                || stored_operation.tool_outcome_id() != Some(existing.outcome_id())
                || !matches!(
                    stored_operation.state(),
                    AdmissionOperationState::Finalizing | AdmissionOperationState::Completed
                )
            {
                return Err(ToolOutcomeStoreError::Conflict);
            }
            if let StoredInvocationBlob::Present(existing_blob) = &stored_blob {
                existing
                    .validate_canonical_blob(&stored_operation, existing_blob)
                    .map_err(|error| invariant(error.to_string()))?;
            }
            transaction.commit().map_err(sqlite_error)?;
            return Ok(ToolOutcomeInsertResultV1::ExactReplay {
                outcome: existing,
                operation: stored_operation,
            });
        }
        if stored_operation != *operation {
            return Err(ToolOutcomeStoreError::CasConflict);
        }
        let verified = input.authenticate(
            &transaction,
            &stored_operation,
            record,
            self.serving_owner.original_authorities(),
            active_fence,
            trusted_now_unix_ms,
        )?;
        crate::SqliteAdmissionOperationStore::verify_original_native_return_tx(
            &transaction,
            operation,
            &verified.raw,
            true,
        )
        .map_err(admission_error)?;
        let outcome_json = encode_outcome(record)?;
        let participant_digest = returned_participant_digest(
            record,
            record.raw_output_digest().as_str(),
            &outcome_json,
        )?;
        insert_blob_tx(
            &transaction,
            &verified.blob,
            active_fence,
            trusted_now_unix_ms,
        )?;
        insert_outcome_tx(
            &transaction,
            record,
            &outcome_json,
            &participant_digest,
            active_fence,
            trusted_now_unix_ms,
        )?;
        let recovery_lease = resolve_recovery_authority(
            &transaction,
            &self.serving_owner,
            recovery,
            trusted_now_unix_ms,
        )
        .map_err(admission_error)?;
        let finalizing = advance_tool_outcome_tx(
            &transaction,
            &self.serving_owner,
            operation,
            &recovery_lease,
            record.outcome_id().clone(),
            &participant_digest,
            trusted_now_unix_ms,
        )
        .map_err(admission_error)?;
        self.commit_write(transaction)?;
        self.sync_after_write(&connection)?;
        Ok(ToolOutcomeInsertResultV1::Inserted {
            outcome: record.clone(),
            operation: finalizing,
        })
    }

    fn begin_post_return_evaluation_under(
        &self,
        recovery: RecoveryAuthority<'_, '_>,
        record: &PostReturnEvaluationRecordV1,
        active_fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<(PostReturnEvaluationRecordV1, AdmissionRecoveryLease), ToolOutcomeStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection, active_fence, trusted_now_unix_ms)?;
        let operation = load_operation_for_participant_tx(
            &transaction,
            record.operation_id(),
            self.serving_owner.original_authorities(),
        )
        .map_err(admission_error)?
        .ok_or(ToolOutcomeStoreError::NotFound)?;
        let outcome = load_outcome_tx(&transaction, record.operation_id())?
            .ok_or(ToolOutcomeStoreError::NotFound)?;
        require_finalizing_operation(&operation, &outcome)?;
        record
            .validate_against(&operation, &outcome)
            .and_then(|_| record.validate_for_store_mutation(trusted_now_unix_ms))
            .map_err(|error| invariant(error.to_string()))?;
        let recovery_lease = resolve_recovery_authority(
            &transaction,
            &self.serving_owner,
            recovery,
            trusted_now_unix_ms,
        )
        .map_err(admission_error)?;
        if let Some(existing) = load_evaluation_tx(&transaction, record.operation_id())? {
            if existing != *record {
                return Err(ToolOutcomeStoreError::Conflict);
            }
            // Replaying the evaluation can still persist a renewed recovery
            // claim. Publish that write to the rollback anchor before returning.
            self.commit_write(transaction)?;
            self.sync_after_write(&connection)?;
            return Ok((existing, recovery_lease.into_owned()));
        }
        let evaluation_json = encode_evaluation(record)?;
        let participant_digest = evaluation_participant_digest(record, &evaluation_json)?;
        insert_evaluation_tx(
            &transaction,
            record,
            outcome.outcome_id().as_str(),
            &evaluation_json,
            &participant_digest,
            active_fence,
            trusted_now_unix_ms,
        )?;
        append_participant_update_tx(
            &transaction,
            &self.serving_owner,
            &operation,
            &recovery_lease,
            &participant_digest,
            trusted_now_unix_ms,
        )
        .map_err(admission_error)?;
        self.commit_write(transaction)?;
        self.sync_after_write(&connection)?;
        Ok((record.clone(), recovery_lease.into_owned()))
    }
}

impl ToolOutcomeStore for SqliteToolOutcomeStore {
    fn require_security_release_checkpoint_support(&self) -> Result<(), ToolOutcomeStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_read(&mut connection)?;
        let _: i64 = transaction
            .query_row(
                "SELECT COUNT(*) FROM tool_outcome_security_releases WHERE 0",
                [],
                |row| row.get(0),
            )
            .map_err(sqlite_error)?;
        transaction.commit().map_err(sqlite_error)
    }

    fn record_security_release(
        &self,
        release: &AcknowledgedSecurityReleaseV1,
        recovery_lease: &AdmissionRecoveryLease,
    ) -> Result<SecurityReleaseRecordV1, ToolOutcomeStoreError> {
        self.persist_security_release(release, recovery_lease)
    }

    fn lookup_security_release(
        &self,
        operation_id: &AdmissionOperationId,
    ) -> Result<Option<SecurityReleaseRecordV1>, ToolOutcomeStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_read(&mut connection)?;
        let record = security_release::load(&transaction, operation_id.as_str())?;
        if load_outcome_tx(&transaction, operation_id)?.is_some() {
            verify_outcome_projection(
                &transaction,
                operation_id.as_str(),
                self.serving_owner.original_authorities(),
            )?;
        }
        transaction.commit().map_err(sqlite_error)?;
        Ok(record)
    }

    fn record_tool_returned(
        &self,
        operation: &AdmissionOperationV1,
        recovery_lease: &AdmissionRecoveryLease,
        blob: &CanonicalInvocationBlobV1,
        record: &ToolOutcomeRecordV1,
        active_fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<ToolOutcomeInsertResultV1, ToolOutcomeStoreError> {
        self.record_tool_returned_under(
            RecoveryAuthority::Lease(recovery_lease),
            operation,
            ReturnInput::Checked(blob),
            record,
            active_fence,
            trusted_now_unix_ms,
        )
    }

    fn claim_and_record_tool_returned(
        &self,
        _admission: &dyn QualifiedAdmissionOperationStore,
        claim: RecoveryClaimRequest<'_>,
        lease: &mut ClaimedLease<'_>,
        operation: &AdmissionOperationV1,
        blob: &CanonicalInvocationBlobV1,
        record: &ToolOutcomeRecordV1,
        active_fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<ToolOutcomeInsertResultV1, ToolOutcomeStoreError> {
        self.record_tool_returned_under(
            RecoveryAuthority::Claim {
                request: claim,
                lease,
            },
            operation,
            ReturnInput::Checked(blob),
            record,
            active_fence,
            trusted_now_unix_ms,
        )
    }

    fn claim_and_begin_post_return_evaluation(
        &self,
        _admission: &dyn QualifiedAdmissionOperationStore,
        claim: RecoveryClaimRequest<'_>,
        lease: &mut ClaimedLease<'_>,
        record: &PostReturnEvaluationRecordV1,
        active_fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<(PostReturnEvaluationRecordV1, AdmissionRecoveryLease), ToolOutcomeStoreError> {
        self.begin_post_return_evaluation_under(
            RecoveryAuthority::Claim {
                request: claim,
                lease,
            },
            record,
            active_fence,
            trusted_now_unix_ms,
        )
    }

    fn lookup_by_operation(
        &self,
        operation_id: &AdmissionOperationId,
    ) -> Result<Option<ToolOutcomeRecordV1>, ToolOutcomeStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_read(&mut connection)?;
        let outcome = load_outcome_tx(&transaction, operation_id)?;
        transaction.commit().map_err(sqlite_error)?;
        Ok(outcome)
    }

    fn load_raw_invocation_by_operation(
        &self,
        operation_id: &AdmissionOperationId,
    ) -> Result<Option<RawInvocationOutcomeV1>, ToolOutcomeStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_read(&mut connection)?;
        let raw = match load_outcome_tx(&transaction, operation_id)? {
            Some(outcome) => {
                let authorities = self.serving_owner.original_authorities();
                let operation =
                    load_operation_for_participant_tx(&transaction, operation_id, authorities)
                        .map_err(admission_error)?
                        .ok_or_else(|| invariant("tool outcome lost its admission"))?;
                if operation.tool_outcome_id() != Some(outcome.outcome_id()) {
                    return Err(invariant(
                        "tool outcome differs from the retained admission",
                    ));
                }
                load_blob_tx(&transaction, &operation, &outcome, authorities)?
                    .map(|blob| blob.decode())
                    .transpose()
                    .map_err(|error| invariant(error.to_string()))?
            }
            None => None,
        };
        transaction.commit().map_err(sqlite_error)?;
        Ok(raw)
    }

    fn lookup_post_return_evaluation(
        &self,
        operation_id: &AdmissionOperationId,
    ) -> Result<Option<PostReturnEvaluationRecordV1>, ToolOutcomeStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_read(&mut connection)?;
        let evaluation = load_evaluation_tx(&transaction, operation_id)?;
        transaction.commit().map_err(sqlite_error)?;
        Ok(evaluation)
    }

    fn begin_post_return_evaluation(
        &self,
        recovery_lease: &AdmissionRecoveryLease,
        record: &PostReturnEvaluationRecordV1,
        active_fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<PostReturnEvaluationRecordV1, ToolOutcomeStoreError> {
        self.begin_post_return_evaluation_under(
            RecoveryAuthority::Lease(recovery_lease),
            record,
            active_fence,
            trusted_now_unix_ms,
        )
        .map(|(evaluation, _)| evaluation)
    }

    fn stage_post_return_evaluation(
        &self,
        operation_id: &AdmissionOperationId,
        expected_version: u64,
        recovery_lease: &AdmissionRecoveryLease,
        next: &PostReturnEvaluationRecordV1,
        active_fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<PostReturnEvaluationRecordV1, ToolOutcomeStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection, active_fence, trusted_now_unix_ms)?;
        let next = self.stage_post_return_evaluation_tx(
            &transaction,
            operation_id,
            expected_version,
            recovery_lease,
            next,
            active_fence,
            trusted_now_unix_ms,
        )?;
        self.commit_write(transaction)?;
        self.sync_after_write(&connection)?;
        Ok(next)
    }

    fn finalize_post_return(
        &self,
        operation_id: &AdmissionOperationId,
        expected_evaluation_version: u64,
        recovery_lease: &AdmissionRecoveryLease,
        terminal_evaluation: &PostReturnEvaluationRecordV1,
        expected_outcome_version: u64,
        terminal_outcome: &ToolOutcomeRecordV1,
        resolved_output: Option<&CanonicalResolvedOutputBlobV1>,
        active_fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<(PostReturnEvaluationRecordV1, ToolOutcomeRecordV1), ToolOutcomeStoreError> {
        self.finalize_post_return_with_pure_results(
            operation_id,
            expected_evaluation_version,
            &[],
            recovery_lease,
            terminal_evaluation,
            expected_outcome_version,
            terminal_outcome,
            resolved_output,
            active_fence,
            trusted_now_unix_ms,
        )
    }

    fn finalize_post_return_with_pure_results(
        &self,
        operation_id: &AdmissionOperationId,
        expected_evaluation_version: u64,
        pure_result_digests: &[AdmissionDigest],
        recovery_lease: &AdmissionRecoveryLease,
        terminal_evaluation: &PostReturnEvaluationRecordV1,
        expected_outcome_version: u64,
        terminal_outcome: &ToolOutcomeRecordV1,
        resolved_output: Option<&CanonicalResolvedOutputBlobV1>,
        active_fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<(PostReturnEvaluationRecordV1, ToolOutcomeRecordV1), ToolOutcomeStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection, active_fence, trusted_now_unix_ms)?;
        let mut version = expected_evaluation_version;
        if !pure_result_digests.is_empty() {
            let mut current = load_evaluation_tx(&transaction, operation_id)?
                .ok_or(ToolOutcomeStoreError::NotFound)?;
            if current.version() != version {
                return Err(ToolOutcomeStoreError::CasConflict);
            }
            for digest in pure_result_digests {
                let next = current
                    .record_next_pure_result(digest.clone())
                    .map_err(|error| invariant(error.to_string()))?;
                current = self.stage_post_return_evaluation_tx(
                    &transaction,
                    operation_id,
                    version,
                    recovery_lease,
                    &next,
                    active_fence,
                    trusted_now_unix_ms,
                )?;
                version = current.version();
            }
        }
        let terminal = self.finalize_post_return_tx(
            &transaction,
            operation_id,
            version,
            recovery_lease,
            terminal_evaluation,
            expected_outcome_version,
            terminal_outcome,
            resolved_output,
            active_fence,
            trusted_now_unix_ms,
        )?;
        // No pure prefix or terminal result is published until all ordinary
        // step and terminal checks pass and the anchor covers their commit.
        self.commit_write(transaction)?;
        self.sync_after_write(&connection)?;
        Ok(terminal)
    }

    fn load_resolved_output_by_operation(
        &self,
        operation_id: &AdmissionOperationId,
    ) -> Result<Option<CanonicalResolvedOutputBlobV1>, ToolOutcomeStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_read(&mut connection)?;
        let outcome = load_outcome_tx(&transaction, operation_id)?;
        let resolved = outcome
            .as_ref()
            .map(|outcome| load_resolved_blob_connection(&transaction, outcome))
            .transpose()?
            .flatten();
        transaction.commit().map_err(sqlite_error)?;
        Ok(resolved)
    }
}

impl SqliteToolOutcomeStore {
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
    )]
    fn stage_post_return_evaluation_tx(
        &self,
        transaction: &Transaction<'_>,
        operation_id: &AdmissionOperationId,
        expected_version: u64,
        recovery_lease: &AdmissionRecoveryLease,
        next: &PostReturnEvaluationRecordV1,
        active_fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<PostReturnEvaluationRecordV1, ToolOutcomeStoreError> {
        let operation = load_operation_for_participant_tx(
            transaction,
            operation_id,
            self.serving_owner.original_authorities(),
        )
        .map_err(admission_error)?
        .ok_or(ToolOutcomeStoreError::NotFound)?;
        let outcome =
            load_outcome_tx(transaction, operation_id)?.ok_or(ToolOutcomeStoreError::NotFound)?;
        require_finalizing_operation(&operation, &outcome)?;
        let current = load_evaluation_tx(transaction, operation_id)?
            .ok_or(ToolOutcomeStoreError::NotFound)?;
        if current.version() != expected_version {
            return Err(ToolOutcomeStoreError::CasConflict);
        }
        chio_kernel::tool_outcome::validate_evaluation_store_successor(&current, next)
            .and_then(|_| next.validate_against(&operation, &outcome))
            .and_then(|_| next.validate_for_store_mutation(trusted_now_unix_ms))
            .map_err(|error| invariant(error.to_string()))?;
        let evaluation_json = encode_evaluation(next)?;
        let participant_digest = evaluation_participant_digest(next, &evaluation_json)?;
        update_evaluation_tx(
            transaction,
            operation_id,
            expected_version,
            next,
            &evaluation_json,
            &participant_digest,
            active_fence,
            trusted_now_unix_ms,
        )?;
        append_participant_update_tx(
            transaction,
            &self.serving_owner,
            &operation,
            recovery_lease,
            &participant_digest,
            trusted_now_unix_ms,
        )
        .map_err(admission_error)?;
        Ok(next.clone())
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
    )]
    fn finalize_post_return_tx(
        &self,
        transaction: &Transaction<'_>,
        operation_id: &AdmissionOperationId,
        expected_evaluation_version: u64,
        recovery_lease: &AdmissionRecoveryLease,
        terminal_evaluation: &PostReturnEvaluationRecordV1,
        expected_outcome_version: u64,
        terminal_outcome: &ToolOutcomeRecordV1,
        resolved_output: Option<&CanonicalResolvedOutputBlobV1>,
        active_fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<(PostReturnEvaluationRecordV1, ToolOutcomeRecordV1), ToolOutcomeStoreError> {
        let operation = load_operation_for_participant_tx(
            transaction,
            operation_id,
            self.serving_owner.original_authorities(),
        )
        .map_err(admission_error)?
        .ok_or(ToolOutcomeStoreError::NotFound)?;
        let current_outcome =
            load_outcome_tx(transaction, operation_id)?.ok_or(ToolOutcomeStoreError::NotFound)?;
        require_finalizing_operation(&operation, &current_outcome)?;
        let current_evaluation = load_evaluation_tx(transaction, operation_id)?
            .ok_or(ToolOutcomeStoreError::NotFound)?;
        if current_evaluation.version() != expected_evaluation_version
            || current_outcome.version() != expected_outcome_version
        {
            return Err(ToolOutcomeStoreError::CasConflict);
        }
        chio_kernel::tool_outcome::validate_terminal_store_pair(
            &operation,
            &current_outcome,
            &current_evaluation,
            terminal_evaluation,
            terminal_outcome,
            resolved_output,
        )
        .and_then(|_| terminal_evaluation.validate_for_store_mutation(trusted_now_unix_ms))
        .map_err(|error| invariant(error.to_string()))?;
        let outcome_json = encode_outcome(terminal_outcome)?;
        let evaluation_json = encode_evaluation(terminal_evaluation)?;
        let participant_digest = finalization_participant_digest(
            terminal_outcome,
            terminal_evaluation,
            &outcome_json,
            &evaluation_json,
        )?;
        if let Some(blob) = resolved_output {
            insert_blob_bytes_tx(
                transaction,
                blob.blob_ref().digest().as_str(),
                blob.bytes(),
                active_fence,
                trusted_now_unix_ms,
            )?;
        }
        update_outcome_tx(
            transaction,
            operation_id,
            expected_outcome_version,
            terminal_outcome,
            &outcome_json,
            &participant_digest,
            active_fence,
            trusted_now_unix_ms,
        )?;
        update_evaluation_tx(
            transaction,
            operation_id,
            expected_evaluation_version,
            terminal_evaluation,
            &evaluation_json,
            &participant_digest,
            active_fence,
            trusted_now_unix_ms,
        )?;
        append_participant_update_tx(
            transaction,
            &self.serving_owner,
            &operation,
            recovery_lease,
            &participant_digest,
            trusted_now_unix_ms,
        )
        .map_err(admission_error)?;
        Ok((terminal_evaluation.clone(), terminal_outcome.clone()))
    }
}

impl QualifiedToolOutcomeStore for SqliteToolOutcomeStore {}

pub(crate) fn preflight_tool_outcome_schema(
    connection: &Connection,
    allow_empty: bool,
) -> Result<(), ToolOutcomeStoreError> {
    security_release::verify_unstamped_source(connection)?;
    let version =
        crate::schema_version::read_store_schema_version(connection, TOOL_OUTCOME_SCHEMA_KEY)
            .map_err(|error| invariant(error.to_string()))?;
    let Some(found) = version else {
        if !allow_empty {
            return Err(invariant("provisioned tool outcome schema is missing"));
        }
        if !tool_outcome_schema_catalog(connection)?.is_empty() {
            return Err(invariant("unstamped tool outcome schema cannot be adopted"));
        }
        return Ok(());
    };
    let application_id = connection
        .pragma_query_value(None, "application_id", |row| row.get::<_, i32>(0))
        .map_err(sqlite_error)?;
    if application_id != crate::CHIO_SQLITE_APPLICATION_ID {
        return Err(invariant(
            crate::SchemaVersionError::ForeignDatabase {
                found: application_id,
                expected: crate::CHIO_SQLITE_APPLICATION_ID,
            }
            .to_string(),
        ));
    }
    if found != TOOL_OUTCOME_SUPPORTED_SCHEMA_VERSION {
        return Err(ToolOutcomeStoreError::NoncurrentSchema {
            found,
            current: TOOL_OUTCOME_SUPPORTED_SCHEMA_VERSION,
        });
    }
    verify_tool_outcome_schema_catalog(connection)
}

pub(crate) fn initialize_tool_outcome_schema(
    schema: &crate::schema_version::SchemaTransaction<'_>,
    authorities: &dyn OriginalAdmissionAuthorities,
) -> std::result::Result<(), ToolOutcomeStoreError> {
    let transaction = schema.connection();

    if schema.is_fresh() {
        transaction
            .execute_batch(TOOL_OUTCOME_SCHEMA)
            .map_err(sqlite_error)?;

        schema
            .stamp(TOOL_OUTCOME_SCHEMA_KEY)
            .map_err(|error| invariant(error.to_string()))?;
    }
    verify_tool_outcome_invariants(transaction, authorities)
}

pub(crate) fn verify_tool_outcome_invariants(
    connection: &Connection,
    authorities: &dyn OriginalAdmissionAuthorities,
) -> Result<(), ToolOutcomeStoreError> {
    verify_tool_outcome_schema_catalog(connection)?;
    verify_tool_outcome_data_invariants(connection, authorities)
}

fn verify_tool_outcome_schema_catalog(
    connection: &Connection,
) -> Result<(), ToolOutcomeStoreError> {
    let expected = Connection::open_in_memory().map_err(sqlite_error)?;
    expected
        .execute_batch(TOOL_OUTCOME_SCHEMA)
        .map_err(sqlite_error)?;
    if tool_outcome_schema_catalog(connection)? != tool_outcome_schema_catalog(&expected)? {
        return Err(invariant(
            "tool outcome schema differs from the canonical definition",
        ));
    }
    Ok(())
}

fn verify_tool_outcome_data_invariants(
    connection: &Connection,
    authorities: &dyn OriginalAdmissionAuthorities,
) -> Result<(), ToolOutcomeStoreError> {
    let mut blob_statement = connection
        .prepare(
            "SELECT digest, blob_size_bytes, canonical_bytes FROM tool_outcome_blobs ORDER BY digest",
        )
        .map_err(sqlite_error)?;
    let mut blob_rows = blob_statement.query([]).map_err(sqlite_error)?;
    while let Some(row) = blob_rows.next().map_err(sqlite_error)? {
        let digest: String = row.get(0).map_err(sqlite_error)?;
        let size: i64 = row.get(1).map_err(sqlite_error)?;
        let bytes: Option<Vec<u8>> = row.get(2).map_err(sqlite_error)?;
        // A compacted blob keeps its digest and size but holds no payload, so
        // there are no bytes to re-hash; the triggers freeze the retained
        // columns against tampering.
        if let Some(bytes) = bytes {
            if usize::try_from(size).ok() != Some(bytes.len()) || sha256_hex(&bytes) != digest {
                return Err(invariant("tool outcome blob digest is invalid"));
            }
        }
    }
    drop(blob_rows);
    drop(blob_statement);
    let mut statement = connection
        .prepare("SELECT operation_id FROM tool_outcomes ORDER BY operation_id")
        .map_err(sqlite_error)?;
    let operation_ids = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(sqlite_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sqlite_error)?;
    drop(statement);
    for operation_id in operation_ids {
        verify_outcome_projection(connection, &operation_id, authorities)?;
    }
    let orphan: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM tool_outcome_security_releases AS release LEFT JOIN tool_outcomes AS outcome USING(operation_id) WHERE outcome.operation_id IS NULL)",
        [], |row| row.get(0),
    ).map_err(sqlite_error)?;
    if orphan {
        return Err(invariant(
            "security release is not owned by a retained tool outcome",
        ));
    }
    Ok(())
}

fn require_finalizing_operation(
    operation: &AdmissionOperationV1,
    outcome: &ToolOutcomeRecordV1,
) -> Result<(), ToolOutcomeStoreError> {
    if operation.state() != AdmissionOperationState::Finalizing
        || operation.tool_outcome_id() != Some(outcome.outcome_id())
    {
        return Err(invariant(
            "post-return evaluation requires the attached finalizing operation",
        ));
    }
    Ok(())
}

fn insert_blob_tx(
    transaction: &Transaction<'_>,
    blob: &CanonicalInvocationBlobV1,
    fence: &StoreMutationFence,
    recorded_at_unix_ms: u64,
) -> Result<(), ToolOutcomeStoreError> {
    insert_blob_bytes_tx(
        transaction,
        blob.blob_ref().digest().as_str(),
        blob.bytes(),
        fence,
        recorded_at_unix_ms,
    )
}

fn insert_blob_bytes_tx(
    transaction: &Transaction<'_>,
    digest: &str,
    bytes: &[u8],
    fence: &StoreMutationFence,
    recorded_at_unix_ms: u64,
) -> Result<(), ToolOutcomeStoreError> {
    if sha256_hex(bytes) != digest {
        return Err(invariant(
            "content-addressed blob digest does not match its bytes",
        ));
    }
    let size = i64::try_from(bytes.len())
        .map_err(|_| invariant("tool outcome blob size overflowed SQLite"))?;
    transaction
        .execute(
            r#"
            INSERT INTO tool_outcome_blobs (
                digest, blob_size_bytes, canonical_bytes, recorded_at_unix_ms,
                store_uuid, store_lease_id, store_owner_epoch
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT(digest) DO UPDATE SET
                canonical_bytes = excluded.canonical_bytes
            WHERE tool_outcome_blobs.canonical_bytes IS NULL
              AND tool_outcome_blobs.blob_size_bytes = excluded.blob_size_bytes
            "#,
            params![
                digest,
                size,
                bytes,
                sqlite_u64(recorded_at_unix_ms, "recorded_at_unix_ms")?,
                &fence.store_uuid,
                &fence.lease_id,
                sqlite_u64(fence.owner_epoch, "store_owner_epoch")?,
            ],
        )
        .map_err(sqlite_error)?;
    let (stored_size, stored): (i64, Option<Vec<u8>>) = transaction
        .query_row(
            "SELECT blob_size_bytes, canonical_bytes
             FROM tool_outcome_blobs WHERE digest = ?1",
            [digest],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(sqlite_error)?;
    if stored_size != size {
        return Err(invariant(
            "content-addressed blob size does not match its digest",
        ));
    }
    match stored {
        Some(stored) if stored == bytes => Ok(()),
        Some(_) => Err(invariant("content-addressed blob digest collision")),
        None => Err(invariant(
            "content-addressed blob remained compacted after verified rehydration",
        )),
    }
}

fn load_resolved_blob_connection(
    connection: &Connection,
    outcome: &ToolOutcomeRecordV1,
) -> Result<Option<CanonicalResolvedOutputBlobV1>, ToolOutcomeStoreError> {
    let Some((expected, expected_size)) = outcome.resolved_output_ref() else {
        return Ok(None);
    };
    let bytes = connection
        .query_row(
            "SELECT canonical_bytes FROM tool_outcome_blobs WHERE digest = ?1",
            [expected.digest().as_str()],
            |row| row.get::<_, Option<Vec<u8>>>(0),
        )
        .optional()
        .map_err(sqlite_error)?
        .flatten()
        .ok_or_else(|| invariant("resolved tool output blob is absent"))?;
    let blob = CanonicalResolvedOutputBlobV1::from_signing_preimage(bytes)
        .map_err(|error| invariant(error.to_string()))?;
    if blob.blob_ref() != expected || u64::try_from(blob.bytes().len()).ok() != Some(expected_size)
    {
        return Err(invariant(
            "resolved tool output blob does not match its terminal record",
        ));
    }
    Ok(Some(blob))
}

fn insert_outcome_tx(
    transaction: &Transaction<'_>,
    record: &ToolOutcomeRecordV1,
    encoded: &[u8],
    participant_digest: &str,
    fence: &StoreMutationFence,
    trusted_now_unix_ms: u64,
) -> Result<(), ToolOutcomeStoreError> {
    let persisted = record.to_persisted();
    let inserted = transaction
        .execute(
            r#"
            INSERT INTO tool_outcomes (
                operation_id, outcome_id, request_id, raw_output_digest,
                outcome_version, lifecycle_digest, participant_digest, outcome_json,
                recorded_at_unix_ms, updated_at_unix_ms,
                store_uuid, store_lease_id, store_owner_epoch
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
            "#,
            params![
                record.operation_id().as_str(),
                record.outcome_id().as_str(),
                persisted.request_id.as_str(),
                record.raw_output_digest().as_str(),
                sqlite_u64(record.version(), "outcome_version")?,
                record.lifecycle_digest().as_str(),
                participant_digest,
                encoded,
                sqlite_u64(record.recorded_at_unix_ms(), "recorded_at_unix_ms")?,
                sqlite_u64(trusted_now_unix_ms, "trusted_now_unix_ms")?,
                &fence.store_uuid,
                &fence.lease_id,
                sqlite_u64(fence.owner_epoch, "store_owner_epoch")?,
            ],
        )
        .map_err(sqlite_error)?;
    if inserted != 1 {
        return Err(invariant("tool outcome insert did not affect one row"));
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
)]
fn update_outcome_tx(
    transaction: &Transaction<'_>,
    operation_id: &AdmissionOperationId,
    expected_version: u64,
    next: &ToolOutcomeRecordV1,
    encoded: &[u8],
    participant_digest: &str,
    fence: &StoreMutationFence,
    trusted_now_unix_ms: u64,
) -> Result<(), ToolOutcomeStoreError> {
    let changed = transaction
        .execute(
            r#"
            UPDATE tool_outcomes
            SET outcome_version = ?1, lifecycle_digest = ?2,
                participant_digest = ?3, outcome_json = ?4,
                updated_at_unix_ms = ?5, store_uuid = ?6,
                store_lease_id = ?7, store_owner_epoch = ?8
            WHERE operation_id = ?9 AND outcome_version = ?10
            "#,
            params![
                sqlite_u64(next.version(), "outcome_version")?,
                next.lifecycle_digest().as_str(),
                participant_digest,
                encoded,
                sqlite_u64(trusted_now_unix_ms, "trusted_now_unix_ms")?,
                &fence.store_uuid,
                &fence.lease_id,
                sqlite_u64(fence.owner_epoch, "store_owner_epoch")?,
                operation_id.as_str(),
                sqlite_u64(expected_version, "expected_outcome_version")?,
            ],
        )
        .map_err(sqlite_error)?;
    if changed != 1 {
        return Err(ToolOutcomeStoreError::CasConflict);
    }
    Ok(())
}

fn insert_evaluation_tx(
    transaction: &Transaction<'_>,
    record: &PostReturnEvaluationRecordV1,
    outcome_id: &str,
    encoded: &[u8],
    participant_digest: &str,
    fence: &StoreMutationFence,
    trusted_now_unix_ms: u64,
) -> Result<(), ToolOutcomeStoreError> {
    let persisted = record.to_persisted();
    let inserted = transaction
        .execute(
            r#"
            INSERT INTO post_return_evaluations (
                operation_id, evaluation_id, outcome_id, evaluation_version,
                lifecycle_digest, participant_digest, evaluation_json,
                created_at_unix_ms, updated_at_unix_ms,
                store_uuid, store_lease_id, store_owner_epoch
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            "#,
            params![
                record.operation_id().as_str(),
                record.evaluation_id().as_str(),
                outcome_id,
                sqlite_u64(record.version(), "evaluation_version")?,
                persisted.lifecycle_digest.as_str(),
                participant_digest,
                encoded,
                sqlite_u64(persisted.trusted_time_unix_ms, "evaluation_trusted_time")?,
                sqlite_u64(trusted_now_unix_ms, "trusted_now_unix_ms")?,
                &fence.store_uuid,
                &fence.lease_id,
                sqlite_u64(fence.owner_epoch, "store_owner_epoch")?,
            ],
        )
        .map_err(sqlite_error)?;
    if inserted != 1 {
        return Err(invariant(
            "post-return evaluation insert did not affect one row",
        ));
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
)]
fn update_evaluation_tx(
    transaction: &Transaction<'_>,
    operation_id: &AdmissionOperationId,
    expected_version: u64,
    next: &PostReturnEvaluationRecordV1,
    encoded: &[u8],
    participant_digest: &str,
    fence: &StoreMutationFence,
    trusted_now_unix_ms: u64,
) -> Result<(), ToolOutcomeStoreError> {
    let persisted = next.to_persisted();
    let changed = transaction
        .execute(
            r#"
            UPDATE post_return_evaluations
            SET evaluation_version = ?1, lifecycle_digest = ?2,
                participant_digest = ?3, evaluation_json = ?4,
                updated_at_unix_ms = ?5, store_uuid = ?6,
                store_lease_id = ?7, store_owner_epoch = ?8
            WHERE operation_id = ?9 AND evaluation_version = ?10
            "#,
            params![
                sqlite_u64(next.version(), "evaluation_version")?,
                persisted.lifecycle_digest.as_str(),
                participant_digest,
                encoded,
                sqlite_u64(trusted_now_unix_ms, "trusted_now_unix_ms")?,
                &fence.store_uuid,
                &fence.lease_id,
                sqlite_u64(fence.owner_epoch, "store_owner_epoch")?,
                operation_id.as_str(),
                sqlite_u64(expected_version, "expected_evaluation_version")?,
            ],
        )
        .map_err(sqlite_error)?;
    if changed != 1 {
        return Err(ToolOutcomeStoreError::CasConflict);
    }
    Ok(())
}

fn load_outcome_tx(
    transaction: &Transaction<'_>,
    operation_id: &AdmissionOperationId,
) -> Result<Option<ToolOutcomeRecordV1>, ToolOutcomeStoreError> {
    load_outcome_connection(transaction, operation_id.as_str())
}

fn load_outcome_connection(
    connection: &Connection,
    operation_id: &str,
) -> Result<Option<ToolOutcomeRecordV1>, ToolOutcomeStoreError> {
    let row = connection
        .query_row(
            r#"
            SELECT outcome_id, request_id, raw_output_digest, outcome_version,
                   lifecycle_digest, outcome_json, recorded_at_unix_ms
            FROM tool_outcomes WHERE operation_id = ?1
            "#,
            [operation_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            },
        )
        .optional()
        .map_err(sqlite_error)?;
    let Some((outcome_id, request_id, raw_digest, version, lifecycle, encoded, recorded_at)) = row
    else {
        return Ok(None);
    };
    let persisted: PersistedToolOutcomeRecordV1 =
        chio_core::canonical::UntrustedJsonText::from_wire(&encoded, MAX_OUTCOME_RECORD_BYTES)
            .and_then(|input| input.decode_canonical())
            .map_err(|error| invariant(format!("tool outcome decode failed: {error}")))?;
    let record = ToolOutcomeRecordV1::from_persisted(persisted)
        .map_err(|error| invariant(error.to_string()))?;
    if record.operation_id().as_str() != operation_id
        || record.outcome_id().as_str() != outcome_id
        || record.to_persisted().request_id.as_str() != request_id
        || record.raw_output_digest().as_str() != raw_digest
        || sqlite_u64(record.version(), "outcome_version")? != version
        || record.lifecycle_digest().as_str() != lifecycle
        || sqlite_u64(record.recorded_at_unix_ms(), "recorded_at_unix_ms")? != recorded_at
        || encode_outcome(&record)? != encoded
    {
        return Err(invariant(
            "tool outcome columns do not match canonical record",
        ));
    }
    Ok(Some(record))
}

fn load_evaluation_tx(
    transaction: &Transaction<'_>,
    operation_id: &AdmissionOperationId,
) -> Result<Option<PostReturnEvaluationRecordV1>, ToolOutcomeStoreError> {
    load_evaluation_connection(transaction, operation_id.as_str())
}

fn load_evaluation_connection(
    connection: &Connection,
    operation_id: &str,
) -> Result<Option<PostReturnEvaluationRecordV1>, ToolOutcomeStoreError> {
    let row = connection
        .query_row(
            r#"
            SELECT evaluation_id, outcome_id, evaluation_version,
                   lifecycle_digest, evaluation_json
            FROM post_return_evaluations WHERE operation_id = ?1
            "#,
            [operation_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                ))
            },
        )
        .optional()
        .map_err(sqlite_error)?;
    let Some((evaluation_id, outcome_id, version, lifecycle, encoded)) = row else {
        return Ok(None);
    };
    let persisted: PersistedPostReturnEvaluationRecordV1 =
        chio_core::canonical::UntrustedJsonText::from_wire(&encoded, MAX_EVALUATION_RECORD_BYTES)
            .and_then(|input| input.decode_canonical())
            .map_err(|error| invariant(format!("post-return evaluation decode failed: {error}")))?;
    let record = PostReturnEvaluationRecordV1::from_persisted(persisted)
        .map_err(|error| invariant(error.to_string()))?;
    let canonical = record.to_persisted();
    if record.operation_id().as_str() != operation_id
        || record.evaluation_id().as_str() != evaluation_id
        || canonical.tool_outcome_id.as_str() != outcome_id
        || sqlite_u64(record.version(), "evaluation_version")? != version
        || canonical.lifecycle_digest.as_str() != lifecycle
        || encode_evaluation(&record)? != encoded
    {
        return Err(invariant(
            "post-return evaluation columns do not match canonical record",
        ));
    }
    Ok(Some(record))
}

fn decode_bound_return(
    operation: &AdmissionOperationV1,
    outcome: &ToolOutcomeRecordV1,
    bytes: &[u8],
    history: Option<&chio_kernel::caller_delivery::CallerDeliveryHistory<'_>>,
) -> Result<RawInvocationOutcomeV1, AdmissionOperationStoreError> {
    match history {
        Some(history) => outcome.decode_canonical_bytes_with_history(history, bytes),
        None => outcome.decode_canonical_bytes(operation, bytes),
    }
    .map_err(|error| AdmissionOperationStoreError::Invariant(error.to_string()))
}

fn decode_original_return(
    connection: &Connection,
    operation: &AdmissionOperationV1,
    outcome: &ToolOutcomeRecordV1,
    bytes: &[u8],
    authorities: &dyn OriginalAdmissionAuthorities,
) -> Result<RawInvocationOutcomeV1, ToolOutcomeStoreError> {
    crate::admission_operation_store::with_caller_history(
        connection,
        operation,
        authorities,
        |history| decode_bound_return(operation, outcome, bytes, history),
    )
    .map_err(admission_error)
}

fn load_blob_tx(
    transaction: &Transaction<'_>,
    operation: &AdmissionOperationV1,
    outcome: &ToolOutcomeRecordV1,
    authorities: &dyn OriginalAdmissionAuthorities,
) -> Result<Option<CanonicalInvocationBlobV1>, ToolOutcomeStoreError> {
    match load_blob_state_connection(transaction, operation, outcome, authorities)? {
        None => Ok(None),
        Some(StoredInvocationBlob::Present(blob)) => Ok(Some(blob)),
        Some(StoredInvocationBlob::Compacted { size_bytes }) => Err(compacted_blob_error(
            outcome.raw_output_digest(),
            size_bytes,
        )),
    }
}

fn load_blob_state_connection(
    connection: &Connection,
    operation: &AdmissionOperationV1,
    outcome: &ToolOutcomeRecordV1,
    authorities: &dyn OriginalAdmissionAuthorities,
) -> Result<Option<StoredInvocationBlob>, ToolOutcomeStoreError> {
    let digest = outcome.raw_output_digest();
    match load_blob_bytes_connection(connection, digest)? {
        None => Ok(None),
        Some(None) => {
            if operation
                .provider_attempt()
                .is_some_and(|a| a.is_caller_report())
            {
                return Err(invariant(
                    "caller output requires the original signed payload",
                ));
            }
            let size: i64 = connection
                .query_row(
                    "SELECT blob_size_bytes FROM tool_outcome_blobs WHERE digest = ?1",
                    [digest.as_str()],
                    |row| row.get(0),
                )
                .map_err(sqlite_error)?;
            let size_bytes =
                u64::try_from(size).map_err(|_| invariant("compacted blob size is invalid"))?;
            if size_bytes == 0 || size_bytes > 269_484_032 {
                return Err(invariant("compacted blob size is outside its bound"));
            }
            Ok(Some(StoredInvocationBlob::Compacted { size_bytes }))
        }
        Some(Some(bytes)) => {
            let blob = decode_original_return(connection, operation, outcome, &bytes, authorities)?
                .canonical_blob()
                .map_err(|error| invariant(error.to_string()))?;
            Ok(Some(StoredInvocationBlob::Present(blob)))
        }
    }
}

fn load_blob_bytes_connection(
    connection: &Connection,
    digest: &chio_kernel::admission_operation::AdmissionDigest,
) -> Result<Option<Option<Vec<u8>>>, ToolOutcomeStoreError> {
    connection
        .query_row(
            "SELECT canonical_bytes FROM tool_outcome_blobs WHERE digest = ?1",
            [digest.as_str()],
            |row| row.get::<_, Option<Vec<u8>>>(0),
        )
        .optional()
        .map_err(sqlite_error)
}

fn compacted_blob_error(digest: &AdmissionDigest, size_bytes: u64) -> ToolOutcomeStoreError {
    ToolOutcomeStoreError::Compacted {
        raw_output_digest: digest.clone(),
        raw_output_size_bytes: size_bytes,
    }
}

fn encode_outcome(record: &ToolOutcomeRecordV1) -> Result<Vec<u8>, ToolOutcomeStoreError> {
    encode_bounded(
        "tool outcome",
        &record.to_persisted(),
        MAX_OUTCOME_RECORD_BYTES,
    )
}

fn encode_evaluation(
    record: &PostReturnEvaluationRecordV1,
) -> Result<Vec<u8>, ToolOutcomeStoreError> {
    encode_bounded(
        "post-return evaluation",
        &record.to_persisted(),
        MAX_EVALUATION_RECORD_BYTES,
    )
}

fn encode_bounded(
    label: &str,
    value: &impl Serialize,
    maximum: usize,
) -> Result<Vec<u8>, ToolOutcomeStoreError> {
    let encoded = canonical_json_bytes(value)
        .map_err(|error| invariant(format!("{label} encoding failed: {error}")))?;
    if encoded.is_empty() || encoded.len() > maximum {
        return Err(invariant(format!("{label} exceeds its storage bound")));
    }
    Ok(encoded)
}

#[derive(Serialize)]
struct ParticipantCommitment<'a> {
    schema: &'static str,
    mutation: &'static str,
    operation_id: &'a str,
    outcome_id: &'a str,
    outcome_record_digest: Option<String>,
    raw_output_digest: Option<&'a str>,
    evaluation_id: Option<&'a str>,
    evaluation_record_digest: Option<String>,
}

fn returned_participant_digest(
    record: &ToolOutcomeRecordV1,
    raw_output_digest: &str,
    outcome_json: &[u8],
) -> Result<String, ToolOutcomeStoreError> {
    participant_digest(&ParticipantCommitment {
        schema: "chio.tool-outcome-participant-commitment.v1",
        mutation: "record_tool_returned",
        operation_id: record.operation_id().as_str(),
        outcome_id: record.outcome_id().as_str(),
        outcome_record_digest: Some(sha256_hex(outcome_json)),
        raw_output_digest: Some(raw_output_digest),
        evaluation_id: None,
        evaluation_record_digest: None,
    })
}

fn evaluation_participant_digest(
    record: &PostReturnEvaluationRecordV1,
    evaluation_json: &[u8],
) -> Result<String, ToolOutcomeStoreError> {
    let persisted = record.to_persisted();
    participant_digest(&ParticipantCommitment {
        schema: "chio.tool-outcome-participant-commitment.v1",
        mutation: "stage_post_return_evaluation",
        operation_id: record.operation_id().as_str(),
        outcome_id: persisted.tool_outcome_id.as_str(),
        outcome_record_digest: None,
        raw_output_digest: Some(persisted.raw_output_digest.as_str()),
        evaluation_id: Some(record.evaluation_id().as_str()),
        evaluation_record_digest: Some(sha256_hex(evaluation_json)),
    })
}

fn finalization_participant_digest(
    outcome: &ToolOutcomeRecordV1,
    evaluation: &PostReturnEvaluationRecordV1,
    outcome_json: &[u8],
    evaluation_json: &[u8],
) -> Result<String, ToolOutcomeStoreError> {
    participant_digest(&ParticipantCommitment {
        schema: "chio.tool-outcome-participant-commitment.v1",
        mutation: "finalize_post_return",
        operation_id: outcome.operation_id().as_str(),
        outcome_id: outcome.outcome_id().as_str(),
        outcome_record_digest: Some(sha256_hex(outcome_json)),
        raw_output_digest: Some(outcome.raw_output_digest().as_str()),
        evaluation_id: Some(evaluation.evaluation_id().as_str()),
        evaluation_record_digest: Some(sha256_hex(evaluation_json)),
    })
}

fn participant_digest(value: &impl Serialize) -> Result<String, ToolOutcomeStoreError> {
    canonical_json_bytes(value)
        .map(|bytes| sha256_hex(&bytes))
        .map_err(|error| invariant(format!("participant commitment encoding failed: {error}")))
}

type SchemaCatalogEntry = (String, String, String, Option<String>);

fn tool_outcome_schema_catalog(
    connection: &Connection,
) -> Result<Vec<SchemaCatalogEntry>, ToolOutcomeStoreError> {
    let mut statement = connection
        .prepare(
            r#"
            SELECT type, name, tbl_name, sql
            FROM sqlite_schema
            WHERE lower(name) GLOB 'tool_outcome*'
               OR lower(tbl_name) GLOB 'tool_outcome*'
               OR lower(name) GLOB 'post_return_evaluation*'
               OR lower(tbl_name) GLOB 'post_return_evaluation*'
            ORDER BY type, name, tbl_name
            "#,
        )
        .map_err(sqlite_error)?;
    let entries = statement
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .map_err(sqlite_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sqlite_error)?;
    Ok(entries)
}

fn sqlite_u64(value: u64, field: &str) -> Result<i64, ToolOutcomeStoreError> {
    i64::try_from(value).map_err(|_| invariant(format!("{field} exceeds SQLite INTEGER")))
}

fn admission_error(error: AdmissionOperationStoreError) -> ToolOutcomeStoreError {
    match error {
        AdmissionOperationStoreError::KernelStopped => {
            invariant("durable output release is withheld while the kernel is stopped")
        }
        AdmissionOperationStoreError::Fenced => ToolOutcomeStoreError::Fenced,
        AdmissionOperationStoreError::NotFound => ToolOutcomeStoreError::NotFound,
        AdmissionOperationStoreError::Unavailable(detail)
        | AdmissionOperationStoreError::OutcomeUnknown(detail) => {
            ToolOutcomeStoreError::Unavailable(detail)
        }
        AdmissionOperationStoreError::Invariant(detail) => ToolOutcomeStoreError::Invariant(detail),
        AdmissionOperationStoreError::Operation(error) => invariant(error.to_string()),
    }
}

fn sqlite_error(error: rusqlite::Error) -> ToolOutcomeStoreError {
    ToolOutcomeStoreError::Unavailable(error.to_string())
}

fn invariant(detail: impl Into<String>) -> ToolOutcomeStoreError {
    ToolOutcomeStoreError::Invariant(detail.into())
}

#[cfg(test)]
#[path = "tool_outcome_store_tests.rs"]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "Test and proof fixtures deliberately fail on violated setup invariants."
)]
mod tests;
