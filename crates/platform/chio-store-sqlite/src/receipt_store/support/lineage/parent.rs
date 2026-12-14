use super::*;

pub(super) fn load_lineage_tool_receipt_tx(
    tx: &rusqlite::Transaction<'_>,
    receipt_id: &str,
    trusted: &TrustedKernelKeys,
) -> Result<Option<(u64, ChioReceipt)>, ReceiptStoreError> {
    let mut statement = tx.prepare(
        "SELECT seq, receipt_id, kernel_key_id, tenant_id, raw_json \
         FROM chio_tool_receipts WHERE receipt_id = ?1 LIMIT 2",
    )?;
    let mut rows = statement.query(params![receipt_id])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let seq = sqlite_positive_u64(row.get("seq")?, "tool receipt source_seq")?;
    let stored_id: String = row.get("receipt_id")?;
    let indexed_signer: String = row.get("kernel_key_id")?;
    let tenant_id: Option<String> = row.get("tenant_id")?;
    let raw_json: String = row.get("raw_json")?;
    if stored_id != receipt_id || rows.next()?.is_some() {
        return Err(ReceiptStoreError::Conflict(
            "persisted tool receipt id differs from the requested lineage receipt or is ambiguous"
                .to_owned(),
        ));
    }
    let receipt = decode_indexed_chio_receipt(
        &raw_json,
        "persisted tool receipt",
        Some(seq),
        &stored_id,
        &indexed_signer,
        trusted,
    )?;
    if receipt.tenant_id != tenant_id {
        return Err(chio_kernel::receipt_query::ReceiptReadError::TenantProjectionMismatch.into());
    }
    Ok(Some((seq, receipt)))
}

/// A missing parent can arrive later. A present one must identify exactly one
/// verified source and the same signed envelope in the claim log.
pub(super) fn receipt_id_exists_tx(
    tx: &rusqlite::Transaction<'_>,
    receipt_id: &str,
    trusted: &TrustedKernelKeys,
) -> Result<bool, ReceiptStoreError> {
    let tool = load_lineage_tool_receipt_tx(tx, receipt_id, trusted)?;
    let mut statement = tx.prepare(
        "SELECT seq, receipt_id, timestamp, session_id, parent_request_id, request_id, \
                operation_kind, terminal_state, policy_hash, outcome_hash, raw_json \
         FROM chio_child_receipts WHERE receipt_id = ?1 LIMIT 2",
    )?;
    let mut rows = statement.query(params![receipt_id])?;
    let Some(row) = rows.next()? else {
        let Some((seq, _)) = tool else {
            return Ok(false);
        };
        claim_log_entry_seq_for_source_tx(tx, "tool_receipt", seq)?;
        return Ok(true);
    };
    let seq = sqlite_positive_u64(row.get("seq")?, "child receipt source_seq")?;
    let stored_id: String = row.get("receipt_id")?;
    let raw_json: String = row.get("raw_json")?;
    let child =
        decode_verified_child_receipt(&raw_json, "persisted child receipt", Some(seq), trusted)?;
    if stored_id != receipt_id
        || child.id != stored_id
        || row.get::<_, i64>("timestamp")?
            != sqlite_i64(child.timestamp, "child receipt timestamp")?
        || row.get::<_, String>("session_id")? != child.session_id.as_str()
        || row.get::<_, String>("parent_request_id")? != child.parent_request_id.as_str()
        || row.get::<_, String>("request_id")? != child.request_id.as_str()
        || row.get::<_, String>("operation_kind")? != child.operation_kind.as_str()
        || row.get::<_, String>("terminal_state")? != terminal_state_kind(&child.terminal_state)
        || row.get::<_, String>("policy_hash")? != child.policy_hash
        || row.get::<_, String>("outcome_hash")? != child.outcome_hash
    {
        return Err(ReceiptStoreError::Conflict(
            "persisted child receipt differs from its lineage projection".to_owned(),
        ));
    }
    if tool.is_some() || rows.next()?.is_some() {
        return Err(ReceiptStoreError::Conflict(
            "ambiguous parent receipt id in receipt lineage".to_owned(),
        ));
    }
    claim_log_entry_seq_for_source_tx(tx, "child_receipt", seq)?;
    Ok(true)
}
