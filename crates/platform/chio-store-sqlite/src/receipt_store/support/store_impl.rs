use super::*;
use chio_core::crypto::{AuthorityRole, RoleKeyResolver};
use chio_kernel::receipt_store::TrustedKernelKeys;

#[path = "store_impl/retained_lineage.rs"]
mod retained_lineage;
#[path = "store_impl/validation.rs"]
mod validation;
use validation::{
    load_archived_security_receipt, load_checkpointed_tool_receipt, load_chio_receipt_row,
};

impl SqliteReceiptStore {
    /// Point lookup for user-facing reads. The read context comes from the
    /// authenticated adapter; a receipt ID or tenant hint grants no authority.
    pub fn load_chio_receipt_with_context(
        &self,
        receipt_id: &str,
        read_context: &chio_kernel::receipt_query::ReceiptReadContext,
    ) -> Result<Option<ChioReceipt>, ReceiptStoreError> {
        let scope = chio_kernel::ReceiptQuery::default()
            .with_read_context(read_context.clone())
            .effective_read_scope()?;
        self.with_retained_snapshot(|snapshot| {
            snapshot.receipt(receipt_id, scope.tenant.as_deref())
        })
    }
}

/// Flatten a capability-lineage error into the receipt-store error the
/// `ReceiptStore` trait surface speaks.
pub(crate) fn capability_lineage_store_error(
    error: chio_kernel::CapabilityLineageError,
) -> ReceiptStoreError {
    match error {
        chio_kernel::CapabilityLineageError::ReceiptStore(error) => error,
        chio_kernel::CapabilityLineageError::Sqlite(error) => ReceiptStoreError::Sqlite(error),
        chio_kernel::CapabilityLineageError::Json(error) => ReceiptStoreError::Json(error),
    }
}

/// Open the archive recorded by the live retention ledger only after the
/// archive has authenticated the entire deleted prefix. Returning an archived
/// point lookup on the strength of the ledger path alone would let a replaced
/// or incomplete archive supply governed provenance.
fn trusted_retention_archive(
    store: &SqliteReceiptStore,
    trusted: &TrustedKernelKeys,
) -> Result<Option<Connection>, ReceiptStoreError> {
    let checkpoint_resolver = store.checkpoint_signer_keys();
    let checkpoints = CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), trusted);
    let connection = store.connection()?;
    trusted_retention_archive_for_connection(&connection, trusted, &checkpoints)
}

pub(crate) fn trusted_retention_archive_for_connection(
    connection: &Connection,
    trusted: &TrustedKernelKeys,
    checkpoints: &CheckpointKeys<'_>,
) -> Result<Option<Connection>, ReceiptStoreError> {
    trusted_retention_archive_for_connection_with_preflight(
        connection,
        |_, _| Ok(()),
        trusted,
        checkpoints,
    )
}

/// Inspect original archive bytes in the very transaction subsequently
/// authenticated and served. A preflight never establishes archive trust.
pub(crate) fn trusted_retention_archive_for_connection_with_preflight(
    connection: &Connection,
    mut preflight: impl FnMut(&Connection, u64) -> Result<(), ReceiptStoreError>,
    trusted: &TrustedKernelKeys,
    checkpoints: &CheckpointKeys<'_>,
) -> Result<Option<Connection>, ReceiptStoreError> {
    let recorded = retention_watermark(connection)?.unwrap_or(0);
    if recorded == 0 {
        return Ok(None);
    }
    let archive_path = latest_watermark_archive_path(connection)?.ok_or_else(|| {
        ReceiptStoreError::ReadBoundary(
            "retention watermark does not name an authenticated archive".to_owned(),
        )
    })?;
    let mut archive = open_retention_archive(&archive_path)?;
    // Keep validation and subsequent point reads in one snapshot, including
    // when another connection can modify the same archive inode.
    archive.execute_batch("BEGIN DEFERRED TRANSACTION")?;
    preflight(&archive, recorded)?;
    if !retention_archive_connection_is_trusted(
        connection,
        &mut archive,
        recorded,
        trusted,
        checkpoints,
    )? {
        return Err(ReceiptStoreError::ReadBoundary(
            "configured retention archive does not authenticate the recorded prefix".to_owned(),
        ));
    }
    Ok(Some(archive))
}

fn open_retention_archive(path: &str) -> Result<Connection, ReceiptStoreError> {
    Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(ReceiptStoreError::from)
}

fn load_retained_chio_receipt_with_archive_hook<F>(
    store: &SqliteReceiptStore,
    receipt_id: &str,
    after_archive_trusted: F,
) -> Result<Option<ChioReceipt>, ReceiptStoreError>
where
    F: FnOnce() -> Result<(), ReceiptStoreError>,
{
    store.with_retained_snapshot(|snapshot| {
        after_archive_trusted()?;
        snapshot.receipt(receipt_id, None)
    })
}

#[cfg(test)]
pub(crate) fn load_retained_chio_receipt_after_archive_trust_for_test<F>(
    store: &SqliteReceiptStore,
    receipt_id: &str,
    after_archive_trusted: F,
) -> Result<Option<ChioReceipt>, ReceiptStoreError>
where
    F: FnOnce() -> Result<(), ReceiptStoreError>,
{
    load_retained_chio_receipt_with_archive_hook(store, receipt_id, after_archive_trusted)
}

pub(crate) fn load_chio_receipt_batch_with_snapshot_hook(
    store: &SqliteReceiptStore,
    receipt_ids: &[&str],
    after_verification: impl FnOnce() -> Result<(), ReceiptStoreError>,
) -> Result<Vec<Option<ChioReceipt>>, ReceiptStoreError> {
    if receipt_ids.len() > 256 {
        return Err(ReceiptStoreError::Unsupported(
            "receipt lookup batch exceeds 256 entries".to_owned(),
        ));
    }
    let trusted = store.trusted_kernel_keys()?;
    if receipt_ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut connection = store.connection()?;
    let guard_count: i64 = connection.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE type = 'trigger' AND name IN (
            'kernel_checkpoints_reject_update',
            'kernel_checkpoints_reject_delete',
            'kernel_checkpoints_enforce_append_only')",
        [],
        |row| row.get(0),
    )?;
    if guard_count != 3 {
        // Restoring missing immutability guards is a write. Preserve the point
        // lookup's repair behavior, but route it through the single writer;
        // healthy batches must also work with a query-only reader pool.
        drop(connection);
        store
            .writer_handle_with_trust(&trusted)
            .run_write(|connection| ensure_checkpoint_transparency_guards(connection))?;
        connection = store.connection()?;
    }
    // Verification and every lookup share a read snapshot. A writer cannot
    // substitute receipt or checkpoint bytes between verification and reads.
    // The next batch starts a new transaction and verifies again.
    let checkpoint_resolver = store.checkpoint_signer_keys();
    let checkpoints = CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), &trusted);
    let transaction = connection.transaction()?;
    verify_latest_checkpoint_integrity(&transaction, &trusted, &checkpoints)?;
    after_verification()?;
    let receipts = receipt_ids
        .iter()
        .map(|receipt_id| {
            load_chio_receipt_row(
                &transaction,
                receipt_id,
                "persisted tool receipt batch",
                &trusted,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    transaction.commit()?;
    Ok(receipts)
}

fn load_receipt_lineage_statement_row(
    connection: &Connection,
    receipt_id: &str,
    trusted: &TrustedKernelKeys,
) -> Result<Option<chio_core::receipt::lineage::ReceiptLineageStatement>, ReceiptStoreError> {
    connection
        .query_row(
            "SELECT raw_json FROM receipt_lineage_statements WHERE receipt_id = ?1",
            params![receipt_id],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .map(|raw| decode_verified_lineage_statement(&raw, receipt_id, trusted))
        .transpose()
}

impl SqliteReceiptStore {
    pub fn record_session_anchor_record(
        &self,
        session_id: &str,
        anchor_id: &str,
        auth_context_fingerprint: &str,
        issued_at: u64,
        supersedes_anchor_id: Option<&str>,
        anchor_json: &serde_json::Value,
    ) -> Result<(), ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let session_id = session_id.to_string();
        let anchor_id = anchor_id.to_string();
        let auth_context_fingerprint = auth_context_fingerprint.to_string();
        let supersedes_anchor_id = supersedes_anchor_id.map(ToString::to_string);
        let anchor_json = anchor_json.clone();
        let writer = self.writer_handle_with_trust(&trusted);
        writer.run_write(move |connection| {
            let tx =
                connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            persist_session_anchor_tx(
                &tx,
                &session_id,
                &anchor_id,
                &auth_context_fingerprint,
                issued_at,
                supersedes_anchor_id.as_deref(),
                SESSION_ANCHOR_SOURCE_KIND,
                &anchor_json,
                &trusted,
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
    )]
    pub fn record_request_lineage_record(
        &self,
        session_id: &str,
        request_id: &str,
        parent_request_id: Option<&str>,
        session_anchor_id: Option<&str>,
        recorded_at: u64,
        request_fingerprint: Option<&str>,
        lineage_json: &serde_json::Value,
    ) -> Result<(), ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let session_id = session_id.to_string();
        let request_id = request_id.to_string();
        let parent_request_id = parent_request_id.map(ToString::to_string);
        let session_anchor_id = session_anchor_id.map(ToString::to_string);
        let request_fingerprint = request_fingerprint.map(ToString::to_string);
        let lineage_json = lineage_json.clone();
        let writer = self.writer_handle_with_trust(&trusted);
        writer.run_write(move |connection| {
            let tx =
                connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            persist_request_lineage_tx(
                &tx,
                &session_id,
                &request_id,
                parent_request_id.as_deref(),
                session_anchor_id.as_deref(),
                recorded_at,
                request_fingerprint.as_deref(),
                REQUEST_LINEAGE_SOURCE_KIND,
                &lineage_json,
                &trusted,
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
    )]
    pub fn record_receipt_lineage_statement_record(
        &self,
        child_receipt_id: &str,
        request_id: Option<&str>,
        session_id: Option<&str>,
        session_anchor_id: Option<&str>,
        parent_request_id: Option<&str>,
        parent_receipt_id: Option<&str>,
        chain_id: Option<&str>,
        recorded_at: u64,
        statement_json: &serde_json::Value,
    ) -> Result<(), ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let child_receipt_id = child_receipt_id.to_string();
        let request_id = request_id.map(ToString::to_string);
        let session_id = session_id.map(ToString::to_string);
        let session_anchor_id = session_anchor_id.map(ToString::to_string);
        let parent_request_id = parent_request_id.map(ToString::to_string);
        let parent_receipt_id = parent_receipt_id.map(ToString::to_string);
        let chain_id = chain_id.map(ToString::to_string);
        let statement_json = statement_json.clone();
        let writer = self.writer_handle_with_trust(&trusted);
        writer.run_write_anchored_metadata(move |tx| {
            persist_receipt_lineage_statement_tx(
                tx,
                &child_receipt_id,
                request_id.as_deref(),
                session_id.as_deref(),
                session_anchor_id.as_deref(),
                parent_request_id.as_deref(),
                parent_receipt_id.as_deref(),
                chain_id.as_deref(),
                recorded_at,
                RECEIPT_LINEAGE_SOURCE_KIND,
                &statement_json,
                &trusted,
            )?;
            Ok(())
        })
    }

    pub fn list_receipt_lineage_statement_links(
        &self,
        receipt_id: &str,
    ) -> Result<Vec<ReceiptLineageStatementLink>, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let receipt_id = receipt_id.to_string();
        let writer = self.writer_handle_with_trust(&trusted);
        writer.run_write_anchored_metadata(move |tx| {
            ensure_receipt_lineage_statement_for_receipt_id_tx(tx, &receipt_id, &trusted)?;
            refresh_receipt_lineage_rows_for_parent_receipt_tx(tx, &receipt_id, &trusted)?;
            let links = load_receipt_lineage_statement_links(tx, &receipt_id)?;
            Ok(links)
        })
    }

    pub fn receipt_lineage_statement(
        &self,
        receipt_id: &str,
    ) -> Result<Option<chio_core::receipt::lineage::ReceiptLineageStatement>, ReceiptStoreError>
    {
        self.read_receipt_lineage(receipt_id, false, load_receipt_lineage_statement_row)
    }

    pub fn receipt_lineage_verification(
        &self,
        receipt_id: &str,
    ) -> Result<Option<ReceiptLineageVerification>, ReceiptStoreError> {
        self.read_receipt_lineage(receipt_id, false, |connection, receipt_id, _| {
            load_receipt_lineage_verification(connection, receipt_id)
        })
    }

    fn read_receipt_lineage<T: Send + 'static>(
        &self,
        receipt_id: &str,
        retained: bool,
        read: fn(&Connection, &str, &TrustedKernelKeys) -> Result<Option<T>, ReceiptStoreError>,
    ) -> Result<Option<T>, ReceiptStoreError> {
        // Pin before checking the archive. A fallback to the live writer must
        // not switch enrollment between the first lookup and the refresh.
        let trusted = self.trusted_kernel_keys()?;
        if retained {
            if let Some(archive) = trusted_retention_archive(self, &trusted)? {
                let connection = self.connection()?;
                if let Some(row) = read(&connection, receipt_id, &trusted)? {
                    return Ok(Some(row));
                }
                drop(connection);
                return read(&archive, receipt_id, &trusted);
            }
        }
        let receipt_id = receipt_id.to_string();
        let writer = self.writer_handle_with_trust(&trusted);
        writer.run_write_anchored_metadata(move |tx| {
            ensure_receipt_lineage_statement_for_receipt_id_tx(tx, &receipt_id, &trusted)?;
            read(tx, &receipt_id, &trusted)
        })
    }

    /// Append under the same enrolled keys the caller used to admit this operation.
    pub fn append_enrolled_chio_receipt(
        &self,
        receipt: &ChioReceipt,
        selected: &Arc<TrustedKernelKeys>,
    ) -> Result<(), ReceiptStoreError> {
        self.require_current_receipt_trust(selected)?;
        let raw_json = serde_json::to_string(receipt)?;
        self.append_receipt_under(receipt, &raw_json, true, Arc::clone(selected))
            .map(|_| ())
    }

    /// Keep the caller's enrollment through child verification and writer admission.
    pub fn append_enrolled_child_receipt(
        &self,
        receipt: &ChildRequestReceipt,
        selected: &Arc<TrustedKernelKeys>,
    ) -> Result<(), ReceiptStoreError> {
        self.require_current_receipt_trust(selected)?;
        self.append_child_receipt_under(receipt, selected)
            .map(|_| ())
    }

    pub fn append_child_receipt_record(
        &self,
        receipt: &ChildRequestReceipt,
    ) -> Result<u64, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        self.append_child_receipt_under(receipt, &trusted)
    }

    fn append_child_receipt_under(
        &self,
        receipt: &ChildRequestReceipt,
        selected: &Arc<TrustedKernelKeys>,
    ) -> Result<u64, ReceiptStoreError> {
        ensure_child_receipt_verified(receipt, selected)?;
        let job = Self::build_child_receipt_write_job(receipt, Arc::clone(selected))?;
        self.writer_handle_with_trust(selected)
            .run_write_receipt(job)
    }

    /// Deadline-bounded variant of [`append_child_receipt_record`]. Fails closed
    /// with `ReceiptStoreError::Timeout` if the commit round trip exceeds
    /// `budget`, so a wedged writer cannot pin the kernel-wide receipt write lock
    /// while nested-flow child receipts drain.
    pub fn append_child_receipt_record_with_timeout(
        &self,
        receipt: &ChildRequestReceipt,
        budget: std::time::Duration,
    ) -> Result<u64, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        ensure_child_receipt_verified(receipt, &trusted)?;
        let job = Self::build_child_receipt_write_job(receipt, Arc::clone(&trusted))?;
        self.writer_handle_with_trust(&trusted)
            .run_write_receipt_with_timeout(job, budget)
    }

    /// Build the single-writer transaction that inserts one child receipt and
    /// its request-lineage row, returning the assigned claim-log entry seq. The
    /// job owns cloned receipt data so it can run bounded or unbounded on the
    /// commit actor.
    fn build_child_receipt_write_job(
        receipt: &ChildRequestReceipt,
        trusted: Arc<TrustedKernelKeys>,
    ) -> Result<
        impl FnOnce(&rusqlite::Transaction<'_>) -> Result<u64, ReceiptStoreError> + Send + 'static,
        ReceiptStoreError,
    > {
        let raw_json = serde_json::to_string(receipt)?;
        let lineage_json = child_receipt_request_lineage_json(receipt)?;
        let receipt = receipt.clone();
        Ok(move |connection: &rusqlite::Transaction<'_>| {
            ensure_checkpoint_transparency_guards(connection)?;
            let inserted = connection.execute(
                r#"
                INSERT INTO chio_child_receipts (
                    receipt_id,
                    timestamp,
                    session_id,
                    parent_request_id,
                    request_id,
                    operation_kind,
                    terminal_state,
                    policy_hash,
                    outcome_hash,
                    raw_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(receipt_id) DO NOTHING
                "#,
                params![
                    receipt.id,
                    sqlite_i64(receipt.timestamp, "child receipt timestamp")?,
                    receipt.session_id.as_str(),
                    receipt.parent_request_id.as_str(),
                    receipt.request_id.as_str(),
                    receipt.operation_kind.as_str(),
                    terminal_state_kind(&receipt.terminal_state),
                    receipt.policy_hash,
                    receipt.outcome_hash,
                    &raw_json,
                ],
            )?;
            // On a retry the exact stored bytes must be the ones verified before
            // queueing. Compare the row's own ID as well as its signed content.
            let (source_seq, stored_id, stored_json) = connection.query_row(
                "SELECT seq, receipt_id, raw_json FROM chio_child_receipts WHERE receipt_id = ?1",
                params![receipt.id.as_str()],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )?;
            if stored_id != receipt.id || stored_json != raw_json {
                return Err(ReceiptStoreError::Conflict(format!(
                    "child receipt `{}` already exists with different content",
                    receipt.id
                )));
            }
            let source_seq = sqlite_positive_u64(source_seq, "child receipt source_seq")?;
            let entry_seq =
                claim_log_entry_seq_for_source_tx(connection, "child_receipt", source_seq)?;
            if inserted == 0 {
                return Ok(entry_seq);
            }
            persist_request_lineage_tx(
                connection,
                receipt.session_id.as_str(),
                receipt.request_id.as_str(),
                Some(receipt.parent_request_id.as_str()),
                None,
                receipt.timestamp,
                None,
                CHILD_RECEIPT_BACKFILL_SOURCE_KIND,
                &lineage_json,
                &trusted,
            )?;
            Ok(entry_seq)
        })
    }

    fn build_pending_observation_write_job(
        receipt: &ChioReceipt,
        pending: &PendingSettlementObservation,
        trusted: Arc<TrustedKernelKeys>,
    ) -> Result<
        impl FnOnce(&rusqlite::Transaction<'_>) -> Result<u64, ReceiptStoreError> + Send + 'static,
        ReceiptStoreError,
    > {
        ensure_chio_receipt_verified(receipt, &trusted)?;
        sqlite_i64(receipt.timestamp, "receipt timestamp")?;
        sqlite_i64(
            pending.next_visible_at_ms,
            "settlement attempt visibility deadline",
        )?;
        let raw_json = serde_json::to_string(receipt)?;
        let receipt = receipt.clone();
        let next_visible_at_ms = pending.next_visible_at_ms;
        Ok(move |connection: &rusqlite::Transaction<'_>| {
            ensure_checkpoint_transparency_guards(connection)?;
            let (seq, inserted) = append_chio_receipt_tx_with_insert_status(
                connection, &receipt, &raw_json, &trusted,
            )?;
            ensure_receipt_lineage_statement_for_receipt_id_tx(connection, &receipt.id, &trusted)?;
            if inserted {
                crate::settle_attempts::insert_attempt_zero_tx(
                    connection,
                    &receipt.id,
                    receipt.timestamp,
                    next_visible_at_ms,
                )?;
            } else {
                let settlement_obligation_exists = connection.query_row(
                    "SELECT EXISTS(SELECT 1 FROM settle_attempts WHERE receipt_id = ?1 \
                     UNION ALL SELECT 1 FROM settle_dead_letters WHERE receipt_id = ?1)",
                    [receipt.id.as_str()],
                    |row| row.get::<_, bool>(0),
                )?;
                if !settlement_obligation_exists {
                    return Err(ReceiptStoreError::Conflict(format!(
                        "receipt `{}` exists without a settlement obligation",
                        receipt.id
                    )));
                }
            }
            Ok(seq)
        })
    }
}

impl ReceiptStore for SqliteReceiptStore {
    fn opening_status(
        &self,
        receipt_id: &str,
    ) -> Result<chio_kernel::receipt_store::OpeningStatus, ReceiptStoreError> {
        let connection = self.connection()?;
        crate::receipt_store::openings::opening_status(&connection, receipt_id)
    }

    fn read_openings(
        &self,
        receipt_id: &str,
        scope: &chio_kernel::receipt_store::OpeningReadScope,
    ) -> Result<chio_kernel::receipt_store::OpeningState, ReceiptStoreError> {
        let connection = self.connection()?;
        crate::receipt_store::openings::read_openings(&connection, receipt_id, scope)
    }

    fn erase_openings(&self, receipt_id: &str, erased_at: u64) -> Result<(), ReceiptStoreError> {
        let recorded_at = self.clock.unix_millis()?.get();
        let receipt_id = receipt_id.to_owned();
        self.writer_handle()
            .run_write_anchored_metadata(move |transaction| {
                crate::receipt_store::openings::erase_openings(
                    transaction,
                    &receipt_id,
                    erased_at,
                    recorded_at,
                )
            })
    }

    fn append_chio_receipt(&self, receipt: &ChioReceipt) -> Result<(), ReceiptStoreError> {
        self.append_chio_receipt_returning_seq(receipt).map(|_| ())
    }

    fn supports_native_security_receipts(&self) -> bool {
        self.durable_sink_id.is_some()
    }

    fn durable_sink_id(&self) -> Option<&str> {
        self.durable_sink_id.as_deref()
    }

    fn settlement_store_binding(&self) -> Option<chio_settle::SettlementStoreBinding> {
        self.settlement_store_binding
    }

    fn atomic_receipt_projection(&self) -> AtomicReceiptProjection {
        if self.settlement_store_binding.is_some() {
            AtomicReceiptProjection::SettlementObservationV1
        } else {
            AtomicReceiptProjection::Unsupported
        }
    }

    fn supports_atomic_receipt_projection_with_timeout(&self) -> bool {
        self.settlement_store_binding.is_some()
    }

    fn supports_settlement_reconciliation(&self) -> bool {
        true
    }

    fn record_settlement_reconciliation(
        &self,
        receipt_id: &str,
        state: SettlementReconciliationState,
        note: Option<&str>,
    ) -> Result<bool, ReceiptStoreError> {
        self.insert_settlement_reconciliation_if_absent(receipt_id, state, note)
    }

    fn append_chio_receipt_with_pending_observation_and_timeout(
        &self,
        receipt: &ChioReceipt,
        pending: &PendingSettlementObservation,
        budget: std::time::Duration,
    ) -> Result<Option<u64>, ReceiptStoreError> {
        if self.settlement_store_binding.is_none() {
            return Err(ReceiptStoreError::Unsupported(
                "atomic settlement observation projection".to_string(),
            ));
        }
        let trusted = self.trusted_kernel_keys()?;
        let job =
            Self::build_pending_observation_write_job(receipt, pending, Arc::clone(&trusted))?;
        self.writer_handle_with_trust(&trusted)
            .run_critical_receipt_write_with_timeout(job, budget)
            .map(Some)
    }

    fn load_chio_receipt(
        &self,
        receipt_id: &str,
    ) -> Result<Option<ChioReceipt>, ReceiptStoreError> {
        self.with_verified_receipt_read(|connection, trusted| {
            load_chio_receipt_row(connection, receipt_id, "persisted tool receipt", trusted)
        })
    }

    fn load_retained_chio_receipt(
        &self,
        receipt_id: &str,
    ) -> Result<Option<ChioReceipt>, ReceiptStoreError> {
        load_retained_chio_receipt_with_archive_hook(self, receipt_id, || Ok(()))
    }

    fn load_chio_receipts(
        &self,
        receipt_ids: &[&str],
    ) -> Result<Vec<Option<ChioReceipt>>, ReceiptStoreError> {
        load_chio_receipt_batch_with_snapshot_hook(self, receipt_ids, || Ok(()))
    }

    fn load_retained_chio_receipt_commitment(
        &self,
        receipt_id: &str,
    ) -> Result<Option<RetainedReceiptCommitment>, ReceiptStoreError> {
        self.with_verified_receipt_read(|connection, trusted| {
            let live = load_checkpointed_tool_receipt(
                connection,
                receipt_id,
                "retained live claim-log tool receipt",
                None,
                trusted,
            )?;
            let (entry_seq, receipt) = match live {
                Some(row) => row,
                None => {
                    let checkpoint_resolver = self.checkpoint_signer_keys();
                    let checkpoints =
                        CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), trusted);
                    let Some(archive) = trusted_retention_archive_for_connection(
                        connection,
                        trusted,
                        &checkpoints,
                    )?
                    else {
                        return Ok(None);
                    };
                    let watermark = retention_watermark(connection)?.unwrap_or(0);
                    let Some(row) = load_checkpointed_tool_receipt(
                        &archive,
                        receipt_id,
                        "retained archived claim-log tool receipt",
                        Some(watermark),
                        trusted,
                    )?
                    else {
                        return Ok(None);
                    };
                    row
                }
            };
            let kernel_key = trusted
                .resolve(AuthorityRole::Receipt, &receipt.signer)
                .ok_or_else(|| {
                    ReceiptStoreError::Conflict(
                        "retained receipt signer is not enrolled for Receipt".to_owned(),
                    )
                })?;
            let canonical = chio_core::canonical::canonical_json_bytes(&receipt)
                .map_err(|error| ReceiptStoreError::Canonical(error.to_string()))?;
            Ok(Some(RetainedReceiptCommitment {
                entry_seq,
                receipt_id: receipt.id,
                receipt_sha256: chio_core::crypto::sha256_hex(&canonical),
                kernel_key,
            }))
        })
    }

    fn load_child_receipt(
        &self,
        receipt_id: &str,
    ) -> Result<Option<ChildRequestReceipt>, ReceiptStoreError> {
        self.with_verified_receipt_read(|connection, trusted| {
            let row = connection
                .query_row(
                    "SELECT seq, receipt_id, raw_json FROM chio_child_receipts WHERE receipt_id = ?1",
                    params![receipt_id],
                    |row| Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    )),
                )
                .optional()?;
            let Some((seq, stored_id, raw_json)) = row else {
                return Ok(None);
            };
            let receipt = decode_verified_child_receipt(
                &raw_json,
                "persisted child receipt",
                Some(sqlite_positive_u64(seq, "child receipt seq")?),
                trusted,
            )?;
            if stored_id != receipt_id || receipt.id != stored_id {
                return Err(ReceiptStoreError::Conflict(
                    "persisted child receipt id differs from the requested receipt".to_owned(),
                ));
            }
            Ok(Some(receipt))
        })
    }

    fn load_retained_child_receipt(
        &self,
        receipt_id: &str,
    ) -> Result<Option<ChildRequestReceipt>, ReceiptStoreError> {
        self.with_retained_snapshot(|snapshot| snapshot.child_receipt(receipt_id))
    }

    fn append_chio_receipt_canonical(
        &self,
        _receipt: &ChioReceipt,
        canonical: &CanonicalBytes,
    ) -> Result<(), ReceiptStoreError> {
        let decoded = decode_canonical_chio_receipt(canonical)?;
        let raw_json = canonical_receipt_json(canonical)?;
        self.append_verified_chio_receipt_record(&decoded, raw_json, true)?;
        Ok(())
    }

    fn append_chio_receipt_returning_seq(
        &self,
        receipt: &ChioReceipt,
    ) -> Result<Option<u64>, ReceiptStoreError> {
        let raw_json = serde_json::to_string(receipt)?;
        let seq = self.append_verified_chio_receipt_record(receipt, &raw_json, true)?;
        Ok(Some(seq))
    }

    fn append_chio_receipt_with_timeout(
        &self,
        receipt: &ChioReceipt,
        budget: std::time::Duration,
    ) -> Result<Option<u64>, ReceiptStoreError> {
        let raw_json = serde_json::to_string(receipt)?;
        let seq = self
            .append_verified_chio_receipt_record_with_timeout(receipt, &raw_json, true, budget)?;
        Ok(Some(seq))
    }

    fn writer_liveness(
        &self,
        stall_threshold: std::time::Duration,
    ) -> chio_kernel::ReceiptWriterLiveness {
        SqliteReceiptStore::writer_liveness(self, stall_threshold)
    }

    fn append_chio_receipt_consuming_authorization(
        &self,
        receipt: &ChioReceipt,
        consumption: &AuthorizationReceiptConsumption,
    ) -> Result<(), ReceiptStoreError> {
        SqliteReceiptStore::append_chio_receipt_consuming_authorization(self, receipt, consumption)
    }

    fn receipts_canonical_bytes_range(
        &self,
        start_seq: u64,
        end_seq: u64,
    ) -> Result<Vec<(u64, Vec<u8>)>, ReceiptStoreError> {
        SqliteReceiptStore::receipts_canonical_bytes_range(self, start_seq, end_seq)
    }

    fn flush_receipt_writes(&self) -> Result<ReceiptFlushReport, ReceiptStoreError> {
        SqliteReceiptStore::flush_receipt_writes(self)
    }

    fn flush_receipt_writes_with_timeout(
        &self,
        timeout: std::time::Duration,
    ) -> Result<ReceiptFlushReport, ReceiptStoreError> {
        SqliteReceiptStore::flush_receipt_writes_with_timeout(self, timeout)
    }

    fn receipt_store_health(&self) -> Result<ReceiptStoreHealthReport, ReceiptStoreError> {
        SqliteReceiptStore::receipt_store_health(self)
    }

    fn writer_serving_closed(&self) -> bool {
        SqliteReceiptStore::writer_serving_closed(self)
    }

    fn latest_committed_entry_seq(&self) -> Result<u64, ReceiptStoreError> {
        SqliteReceiptStore::latest_committed_entry_seq(self)
    }

    fn latest_checkpointed_entry_seq(&self) -> Result<u64, ReceiptStoreError> {
        SqliteReceiptStore::latest_checkpointed_entry_seq(self)
    }

    fn next_checkpoint_range(
        &self,
        max_batch: u64,
    ) -> Result<Option<ReceiptCheckpointRange>, ReceiptStoreError> {
        SqliteReceiptStore::next_checkpoint_range(self, max_batch)
    }

    fn receipt_checkpoint_status(
        &self,
        max_batch: Option<u64>,
    ) -> Result<ReceiptCheckpointStatusReport, ReceiptStoreError> {
        SqliteReceiptStore::receipt_checkpoint_status(self, max_batch)
    }

    fn store_checkpoint(&self, checkpoint: &KernelCheckpoint) -> Result<(), ReceiptStoreError> {
        SqliteReceiptStore::store_checkpoint(self, checkpoint)
    }

    fn create_next_receipt_checkpoint(
        &self,
        max_batch: u64,
        signer: chio_kernel_core::evidence_verify::CheckpointSigner<'_>,
    ) -> Result<ReceiptCheckpointCreateReport, ReceiptStoreError> {
        SqliteReceiptStore::create_next_receipt_checkpoint(self, max_batch, signer)
    }

    fn load_checkpoint_by_seq(
        &self,
        checkpoint_seq: u64,
    ) -> Result<Option<KernelCheckpoint>, ReceiptStoreError> {
        SqliteReceiptStore::load_checkpoint_by_seq(self, checkpoint_seq)
    }

    fn load_latest_checkpoint(&self) -> Result<Option<KernelCheckpoint>, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let checkpoint_resolver = self.checkpoint_signer_keys();
        let checkpoints = CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), &trusted);
        let mut connection = self.connection()?;
        ensure_checkpoint_transparency_guards(&connection)?;
        let transaction = connection.transaction()?;
        let latest = verify_checkpoint_chain_integrity(&transaction, &trusted, &checkpoints)?;
        transaction.commit()?;
        Ok(latest)
    }

    fn supports_kernel_signed_checkpoints(&self) -> bool {
        true
    }

    fn enable_background_checkpoints(
        &self,
        signer: chio_core::crypto::RoleSigner,
        max_batch: u64,
    ) -> Result<bool, ReceiptStoreError> {
        SqliteReceiptStore::enable_background_checkpoints(
            self,
            crate::receipt_store::BackgroundCheckpointSigner {
                signer: std::sync::Arc::new(signer),
                max_batch,
            },
        )
        .map(|()| true)
    }

    fn supports_retention(&self) -> bool {
        true
    }

    fn rotate_receipts(&self, config: &RetentionConfig) -> Result<u64, ReceiptStoreError> {
        self.rotate_if_needed(config)
    }

    fn record_retention_rotation_outcome(&self, failure: Option<&str>) {
        SqliteReceiptStore::record_retention_rotation_outcome(self, failure)
    }

    fn record_capability_snapshot(
        &self,
        token: &CapabilityToken,
        parent_capability_id: Option<&str>,
    ) -> Result<(), ReceiptStoreError> {
        SqliteReceiptStore::record_capability_snapshot(self, token, parent_capability_id)
            .map_err(capability_lineage_store_error)
    }

    fn record_capability_snapshot_with_timeout(
        &self,
        token: &CapabilityToken,
        parent_capability_id: Option<&str>,
        budget: std::time::Duration,
    ) -> Result<(), ReceiptStoreError> {
        SqliteReceiptStore::record_capability_snapshot_with_timeout(
            self,
            token,
            parent_capability_id,
            budget,
        )
        .map_err(capability_lineage_store_error)
    }

    fn get_capability_snapshot(
        &self,
        capability_id: &str,
    ) -> Result<Option<chio_core::receipt::evidence::CapabilitySnapshot>, ReceiptStoreError> {
        // Admission resolves only exact signed-token projections. Synthetic
        // federation anchors, legacy rows, and imported evidence remain
        // available through explicit lineage/reporting APIs but are not roots
        // of authority for a live kernel evaluation.
        let snapshot =
            SqliteReceiptStore::get_lineage(self, capability_id).map_err(|error| match error {
                chio_kernel::CapabilityLineageError::ReceiptStore(error) => error,
                chio_kernel::CapabilityLineageError::Sqlite(error) => {
                    ReceiptStoreError::Sqlite(error)
                }
                chio_kernel::CapabilityLineageError::Json(error) => ReceiptStoreError::Json(error),
            })?;
        Ok(snapshot.filter(|snapshot| {
            snapshot.provenance
                == chio_core::receipt::evidence::CapabilitySnapshotProvenance::SignedToken
        }))
    }

    fn get_capability_delegation_chain(
        &self,
        capability_id: &str,
    ) -> Result<Vec<chio_core::receipt::evidence::CapabilitySnapshot>, ReceiptStoreError> {
        let chain =
            SqliteReceiptStore::get_delegation_chain(self, capability_id).map_err(|error| {
                match error {
                    chio_kernel::CapabilityLineageError::ReceiptStore(error) => error,
                    chio_kernel::CapabilityLineageError::Sqlite(error) => {
                        ReceiptStoreError::Sqlite(error)
                    }
                    chio_kernel::CapabilityLineageError::Json(error) => {
                        ReceiptStoreError::Json(error)
                    }
                }
            })?;
        let complete_signed_chain = chain.is_empty()
            || (chain.first().is_some_and(|root| {
                root.provenance
                    == chio_core::receipt::evidence::CapabilitySnapshotProvenance::SignedToken
                    && root.parent_capability_id.is_none()
                    && root.delegation_depth == 0
            }) && chain.array_windows::<2>().all(|pair| {
                let parent = &pair[0];
                let child = &pair[1];
                child.provenance
                    == chio_core::receipt::evidence::CapabilitySnapshotProvenance::SignedToken
                    && child.parent_capability_id.as_deref() == Some(parent.capability_id.as_str())
                    && parent
                        .delegation_depth
                        .checked_add(1)
                        .is_some_and(|depth| child.delegation_depth == depth)
            }) && chain
                .last()
                .is_some_and(|leaf| leaf.capability_id == capability_id));
        if complete_signed_chain {
            Ok(chain)
        } else {
            Ok(Vec::new())
        }
    }

    fn record_session_anchor(
        &self,
        session_id: &str,
        anchor_id: &str,
        auth_context_fingerprint: &str,
        issued_at: u64,
        supersedes_anchor_id: Option<&str>,
        anchor_json: &serde_json::Value,
    ) -> Result<(), ReceiptStoreError> {
        self.record_session_anchor_record(
            session_id,
            anchor_id,
            auth_context_fingerprint,
            issued_at,
            supersedes_anchor_id,
            anchor_json,
        )
    }

    fn record_request_lineage(
        &self,
        session_id: &str,
        request_id: &str,
        parent_request_id: Option<&str>,
        session_anchor_id: Option<&str>,
        recorded_at: u64,
        request_fingerprint: Option<&str>,
        lineage_json: &serde_json::Value,
    ) -> Result<(), ReceiptStoreError> {
        self.record_request_lineage_record(
            session_id,
            request_id,
            parent_request_id,
            session_anchor_id,
            recorded_at,
            request_fingerprint,
            lineage_json,
        )
    }

    fn record_receipt_lineage_statement(
        &self,
        child_receipt_id: &str,
        request_id: Option<&str>,
        session_id: Option<&str>,
        session_anchor_id: Option<&str>,
        parent_request_id: Option<&str>,
        parent_receipt_id: Option<&str>,
        chain_id: Option<&str>,
        recorded_at: u64,
        statement_json: &serde_json::Value,
    ) -> Result<(), ReceiptStoreError> {
        self.record_receipt_lineage_statement_record(
            child_receipt_id,
            request_id,
            session_id,
            session_anchor_id,
            parent_request_id,
            parent_receipt_id,
            chain_id,
            recorded_at,
            statement_json,
        )
    }

    fn get_receipt_lineage_verification(
        &self,
        receipt_id: &str,
    ) -> Result<Option<ReceiptLineageVerification>, ReceiptStoreError> {
        self.receipt_lineage_verification(receipt_id)
    }

    fn get_retained_receipt_lineage_verification(
        &self,
        receipt_id: &str,
    ) -> Result<Option<ReceiptLineageVerification>, ReceiptStoreError> {
        self.verified_retained_lineage(receipt_id)
    }

    fn list_receipt_lineage_statement_links(
        &self,
        receipt_id: &str,
    ) -> Result<Vec<ReceiptLineageStatementLink>, ReceiptStoreError> {
        SqliteReceiptStore::list_receipt_lineage_statement_links(self, receipt_id)
    }

    fn load_receipt_lineage_statement(
        &self,
        receipt_id: &str,
    ) -> Result<Option<chio_core::receipt::lineage::ReceiptLineageStatement>, ReceiptStoreError>
    {
        self.receipt_lineage_statement(receipt_id)
    }

    fn load_retained_receipt_lineage_statement(
        &self,
        receipt_id: &str,
    ) -> Result<Option<chio_core::receipt::lineage::ReceiptLineageStatement>, ReceiptStoreError>
    {
        self.read_receipt_lineage(receipt_id, true, load_receipt_lineage_statement_row)
    }

    fn as_any_mut(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    fn resolve_credit_bond(
        &self,
        bond_id: &str,
    ) -> Result<Option<CreditBondRow>, ReceiptStoreError> {
        self.query_credit_bonds(&CreditBondListQuery {
            bond_id: Some(bond_id.to_string()),
            facility_id: None,
            capability_id: None,
            agent_subject: None,
            tool_server: None,
            tool_name: None,
            disposition: None,
            lifecycle_state: None,
            limit: Some(1),
        })
        .map(|report| report.bonds.into_iter().next())
    }

    fn append_child_receipt(&self, receipt: &ChildRequestReceipt) -> Result<(), ReceiptStoreError> {
        SqliteReceiptStore::append_child_receipt_record(self, receipt).map(|_| ())
    }

    fn append_child_receipt_returning_seq(
        &self,
        receipt: &ChildRequestReceipt,
    ) -> Result<Option<u64>, ReceiptStoreError> {
        SqliteReceiptStore::append_child_receipt_record(self, receipt).map(Some)
    }

    fn append_child_receipt_with_timeout(
        &self,
        receipt: &ChildRequestReceipt,
        budget: std::time::Duration,
    ) -> Result<Option<u64>, ReceiptStoreError> {
        SqliteReceiptStore::append_child_receipt_record_with_timeout(self, receipt, budget)
            .map(Some)
    }
}

impl IndexedSecurityEvidenceStore for SqliteReceiptStore {
    fn ensure_indexed_security_evidence_ready(&self) -> Result<(), ReceiptStoreError> {
        SqliteReceiptStore::ensure_indexed_security_evidence_ready(self)
    }

    fn append_indexed_security_evidence(
        &self,
        evidence_id: &OpaqueReceiptRef,
        receipt: &ChioReceipt,
    ) -> Result<ChioReceipt, ReceiptStoreError> {
        SqliteReceiptStore::append_indexed_security_evidence(self, evidence_id, receipt)
    }

    fn load_indexed_security_evidence(
        &self,
        evidence_id: &OpaqueReceiptRef,
    ) -> Result<Option<ChioReceipt>, ReceiptStoreError> {
        SqliteReceiptStore::load_indexed_security_evidence(self, evidence_id)
    }
}

fn load_retained_indexed_security_evidence(
    connection: &Connection,
    evidence_id: &OpaqueReceiptRef,
    trusted: &TrustedKernelKeys,
    checkpoints: &CheckpointKeys<'_>,
) -> Result<Option<ChioReceipt>, ReceiptStoreError> {
    let receipt_id: Option<String> = connection
        .query_row(
            "SELECT receipt_id FROM chio_security_evidence_index WHERE evidence_id = ?1",
            params![evidence_id.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    let Some(receipt_id) = receipt_id else {
        return Ok(None);
    };
    let receipt = match load_chio_receipt_row(
        connection,
        &receipt_id,
        "indexed live security receipt",
        trusted,
    )? {
        Some(receipt) => receipt,
        None => load_archived_security_receipt(connection, &receipt_id, trusted, checkpoints)?,
    };
    validate_indexed_security_receipt(evidence_id, &receipt)?;
    Ok(Some(receipt))
}

impl SqliteReceiptStore {
    pub fn append_indexed_security_evidence(
        &self,
        evidence_id: &OpaqueReceiptRef,
        receipt: &ChioReceipt,
    ) -> Result<ChioReceipt, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        ensure_chio_receipt_verified(receipt, &trusted)?;
        validate_indexed_security_receipt(evidence_id, receipt)?;
        let raw_json = serde_json::to_string(receipt)?;
        let logical_evidence_id = evidence_id.clone();
        let evidence_id = evidence_id.as_str().to_string();
        let receipt = receipt.clone();
        let checkpoint_resolver = self.checkpoint_signer_keys();
        let writer = self.writer_handle_with_trust(&trusted);
        writer.run_write_receipt(move |connection| {
            ensure_checkpoint_transparency_guards(connection)?;
            let checkpoints = CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), &trusted);
            if let Some(existing) = load_retained_indexed_security_evidence(connection, &logical_evidence_id, &trusted, &checkpoints)? {
                if !same_verified_receipt_body(&existing, &receipt)? {
                    return Err(ReceiptStoreError::Conflict(format!(
                        "active-defense evidence `{evidence_id}` is already mapped to a different receipt"
                    )));
                }
                return Ok(existing);
            }

            let existing_for_receipt = load_chio_receipt_row(
                connection,
                &receipt.id,
                "preexisting active-defense receipt",
                &trusted,
            )?;
            let persisted = match existing_for_receipt {
                Some(existing) => {
                    validate_indexed_security_receipt(&logical_evidence_id, &existing)?;
                    if !same_verified_receipt_body(&existing, &receipt)? {
                        return Err(ReceiptStoreError::Conflict(format!(
                            "active-defense receipt `{}` already exists with a different signed body",
                            receipt.id
                        )));
                    }
                    existing
                }
                None => {
                    append_chio_receipt_tx(connection, &receipt, &raw_json, &trusted)?;
                    ensure_receipt_lineage_statement_for_receipt_id_tx(connection, &receipt.id, &trusted)?;
                    receipt
                }
            };
            if let Some(existing_evidence_id) = connection
                .query_row(
                    "SELECT evidence_id FROM chio_security_evidence_index WHERE receipt_id = ?1",
                    params![persisted.id.as_str()],
                    |row| row.get::<_, String>(0),
                )
                .optional()?
            {
                return Err(ReceiptStoreError::Conflict(format!(
                    "active-defense receipt `{}` is already mapped to evidence `{existing_evidence_id}`",
                    persisted.id
                )));
            }
            connection.execute(
                "INSERT INTO chio_security_evidence_index (evidence_id, receipt_id) VALUES (?1, ?2)",
                params![evidence_id.as_str(), persisted.id.as_str()],
            )?;
            Ok(persisted)
        })
    }

    pub fn load_indexed_security_evidence(
        &self,
        evidence_id: &OpaqueReceiptRef,
    ) -> Result<Option<ChioReceipt>, ReceiptStoreError> {
        let checkpoint_resolver = self.checkpoint_signer_keys();
        self.with_verified_receipt_read(|connection, trusted| {
            let checkpoints = CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), trusted);
            load_retained_indexed_security_evidence(connection, evidence_id, trusted, &checkpoints)
        })
    }

    pub fn ensure_indexed_security_evidence_ready(&self) -> Result<(), ReceiptStoreError> {
        let _trusted = self.trusted_kernel_keys()?;
        self.wait_for_writer_ready(std::time::Duration::from_secs(5))?;
        let health = self.receipt_store_health()?;
        if !health.healthy {
            return Err(ReceiptStoreError::Conflict(
                "indexed security evidence store is not healthy".to_string(),
            ));
        }
        let connection = self.connection()?;
        validate_indexed_security_evidence_schema(&connection)
    }

    pub fn record_checkpoint_publication_trust_anchor_binding(
        &self,
        checkpoint_seq: u64,
        binding: &chio_core::receipt::checkpoint::CheckpointPublicationTrustAnchorBinding,
    ) -> Result<(), ReceiptStoreError> {
        binding
            .validate()
            .map_err(|error| ReceiptStoreError::Conflict(error.to_string()))?;
        let checkpoint = self
            .load_checkpoint_by_seq(checkpoint_seq)?
            .ok_or_else(|| {
                ReceiptStoreError::NotFound(format!(
                    "checkpoint {} does not exist for publication binding",
                    checkpoint_seq
                ))
            })?;
        let trusted = self.trusted_kernel_keys()?;
        let checkpoint_resolver = self.checkpoint_signer_keys();
        let checkpoints = CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), &trusted);
        let publication =
            chio_kernel_core::evidence_verify::build_trust_anchored_checkpoint_publication(
                &checkpoint,
                binding.clone(),
                &checkpoints,
            )
            .map_err(checkpoint_error_to_receipt_store)?;
        let normalized_binding = publication.trust_anchor_binding.ok_or_else(|| {
            ReceiptStoreError::Conflict(format!(
                "checkpoint {} trust-anchor binding was not preserved during validation",
                checkpoint_seq
            ))
        })?;

        self.writer_handle().run_write_anchored_metadata(move |tx| {
            ensure_checkpoint_transparency_guards(tx)?;
            ensure_transparency_projection_guards(tx)?;

            let existing = tx
                .query_row(
                    r#"
                SELECT binding_json
                FROM checkpoint_publication_trust_anchor_bindings
                WHERE checkpoint_seq = ?1
                "#,
                    params![sqlite_i64(checkpoint_seq, "checkpoint_seq")?],
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
            match existing {
                Some(binding_json) => {
                    let existing_binding: chio_core::receipt::checkpoint::CheckpointPublicationTrustAnchorBinding =
                        chio_core::canonical::UntrustedJsonText::from_wire(binding_json.as_bytes(), 64 * 1024 * 1024)
.and_then(|input| input.decode_signed())?;
                    if existing_binding == normalized_binding {
                        return Ok(());
                    }
                    Err(ReceiptStoreError::Conflict(format!(
                        "checkpoint {} already has a different trust-anchor publication binding",
                        checkpoint_seq
                    )))
                }
                None => {
                    tx.execute(
                        r#"
                    INSERT INTO checkpoint_publication_trust_anchor_bindings (
                        checkpoint_seq,
                        binding_json
                    ) VALUES (?1, ?2)
                    "#,
                        params![
                            sqlite_i64(checkpoint_seq, "checkpoint_seq")?,
                            serde_json::to_string(&normalized_binding)?,
                        ],
                    )?;
                    Ok(())
                }
            }
        })
    }
}

pub(crate) fn decision_kind(decision: Option<&Decision>) -> &'static str {
    match decision {
        Some(Decision::Allow) => "allow",
        Some(Decision::Deny { .. }) => "deny",
        Some(Decision::Cancelled { .. }) => "cancelled",
        Some(Decision::Incomplete { .. }) => "incomplete",
        None => "none",
    }
}

pub(crate) fn receipt_decision_kind(receipt: &ChioReceipt) -> &'static str {
    let semantics = receipt.semantic_fields();
    if !semantics.is_authorized(receipt.decision.as_ref())
        && matches!(&receipt.decision, Some(Decision::Allow))
    {
        return semantics.receipt_kind.as_str();
    }
    match receipt.decision.as_ref() {
        Some(decision) => decision_kind(Some(decision)),
        None => semantics.receipt_kind.as_str(),
    }
}

pub(crate) fn terminal_state_kind(state: &OperationTerminalState) -> &'static str {
    match state {
        OperationTerminalState::Completed => "completed",
        OperationTerminalState::Cancelled { .. } => "cancelled",
        OperationTerminalState::Incomplete { .. } => "incomplete",
    }
}
