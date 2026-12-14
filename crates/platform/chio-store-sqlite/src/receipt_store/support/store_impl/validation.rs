//! Keep receipt verification, checkpoint coverage and the returned rows on
//! the same read snapshot. The archive can authenticate only a bounded prefix.
use super::*;

impl SqliteReceiptStore {
    pub(super) fn with_verified_receipt_read<T>(
        &self,
        read: impl FnOnce(&Connection, &TrustedKernelKeys) -> Result<T, ReceiptStoreError>,
    ) -> Result<T, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let checkpoint_resolver = self.checkpoint_signer_keys();
        let checkpoints = CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), &trusted);
        let mut connection = self.connection()?;
        ensure_checkpoint_transparency_guards(&connection)?;
        let transaction = connection.transaction()?;
        verify_latest_checkpoint_integrity(&transaction, &trusted, &checkpoints)?;
        let result = read(&transaction, &trusted)?;
        transaction.commit()?;
        Ok(result)
    }
}

pub(super) fn load_chio_receipt_row(
    connection: &Connection,
    receipt_id: &str,
    context: &str,
    trusted: &TrustedKernelKeys,
) -> Result<Option<ChioReceipt>, ReceiptStoreError> {
    let row = connection
        .query_row(
            "SELECT seq, receipt_id, kernel_key_id, raw_json
             FROM chio_tool_receipts WHERE receipt_id = ?1",
            params![receipt_id],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((seq, stored_id, indexed_signer, raw_json)) = row else {
        return Ok(None);
    };
    if stored_id != receipt_id {
        return Err(ReceiptStoreError::Conflict(format!(
            "{context} id differs from the requested receipt"
        )));
    }
    decode_indexed_chio_receipt(
        &raw_json,
        context,
        Some(sqlite_positive_u64(seq, "tool receipt seq")?),
        &stored_id,
        &indexed_signer,
        trusted,
    )
    .map(Some)
}

pub(super) fn load_archived_security_receipt(
    connection: &Connection,
    receipt_id: &str,
    trusted: &TrustedKernelKeys,
    checkpoints: &CheckpointKeys<'_>,
) -> Result<ChioReceipt, ReceiptStoreError> {
    let archive = trusted_retention_archive_for_connection(connection, trusted, checkpoints)?
        .ok_or_else(|| {
            ReceiptStoreError::ReadBoundary(
                "indexed security receipt is missing without an archive".to_string(),
            )
        })?;
    let receipt = load_chio_receipt_row(
        &archive,
        receipt_id,
        "indexed archived security receipt",
        trusted,
    )?
    .ok_or_else(|| {
        ReceiptStoreError::ReadBoundary(
            "indexed security receipt is absent from its authenticated archive".to_string(),
        )
    })?;
    // The archive can contain later rows. Require the exact verified bytes
    // in the prefix authenticated by the live ledger, on this same snapshot.
    let watermark = retention_watermark(connection)?.unwrap_or(0);
    let anchored: bool = archive.query_row(
        "SELECT EXISTS(SELECT 1 FROM claim_receipt_log_entries e
         JOIN chio_tool_receipts r ON r.seq = e.source_seq AND r.receipt_id = e.receipt_id
         WHERE e.receipt_id = ?1 AND e.receipt_kind = 'tool_receipt'
           AND e.entry_seq BETWEEN 1 AND ?2 AND r.raw_json = e.raw_json COLLATE BINARY)",
        params![
            receipt_id,
            sqlite_i64(watermark, "archive receipt watermark")?
        ],
        |row| row.get(0),
    )?;
    if !anchored {
        return Err(ReceiptStoreError::ReadBoundary(
            "indexed security receipt differs from its authenticated claim".to_owned(),
        ));
    }
    Ok(receipt)
}

pub(super) fn load_checkpointed_tool_receipt(
    connection: &Connection,
    receipt_id: &str,
    context: &str,
    upper: Option<u64>,
    trusted: &TrustedKernelKeys,
) -> Result<Option<(u64, ChioReceipt)>, ReceiptStoreError> {
    // The claim carries no signer index. Require the exact source row, including
    // its original stored bytes. A missing projection must not look like a miss.
    let row = connection
        .query_row(
            "SELECT e.entry_seq, e.receipt_id, e.raw_json, r.receipt_id, r.kernel_key_id
             FROM claim_receipt_log_entries e
             LEFT JOIN chio_tool_receipts r ON r.seq = e.source_seq
               AND r.raw_json = e.raw_json COLLATE BINARY
             WHERE e.receipt_id = ?1 AND e.receipt_kind = 'tool_receipt'",
            params![receipt_id],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                ))
            },
        )
        .optional()?;
    let Some((entry_seq_i64, claim_id, raw_json, stored_id, indexed_signer)) = row else {
        return Ok(None);
    };
    let entry_seq = sqlite_positive_u64(entry_seq_i64, "claim log entry_seq")?;
    if upper.is_some_and(|watermark| entry_seq > watermark) {
        return Err(ReceiptStoreError::ReadBoundary(format!(
            "{context} exceeds the authenticated archive prefix"
        )));
    }
    let checkpoint_covers_entry: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM kernel_checkpoints \
         WHERE batch_start_seq <= ?1 AND batch_end_seq >= ?1)",
        params![entry_seq_i64],
        |row| row.get(0),
    )?;
    if !checkpoint_covers_entry {
        return Err(ReceiptStoreError::ReadBoundary(format!(
            "{context} is not covered by an authenticated checkpoint"
        )));
    }
    let (Some(stored_id), Some(indexed_signer)) = (stored_id, indexed_signer) else {
        return Err(ReceiptStoreError::Conflict(format!(
            "{context} has no matching indexed receipt"
        )));
    };
    if claim_id != receipt_id || stored_id != claim_id {
        return Err(ReceiptStoreError::Conflict(format!(
            "{context} id differs from the requested receipt"
        )));
    }
    let receipt = decode_indexed_chio_receipt(
        &raw_json,
        context,
        Some(entry_seq),
        &stored_id,
        &indexed_signer,
        trusted,
    )?;
    Ok(Some((entry_seq, receipt)))
}
