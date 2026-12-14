#[path = "strict_append.rs"]
mod strict_append;

#[cfg(test)]
#[path = "append/verification_tests.rs"]
mod verification_tests;

use super::*;
use chio_kernel::receipt_store::TrustedKernelKeys;

fn verify_append_input(
    receipt: &ChioReceipt,
    raw_json: &str,
    trusted: &TrustedKernelKeys,
) -> Result<(), ReceiptStoreError> {
    ensure_chio_receipt_verified(receipt, trusted)?;
    // Both writers bind the complete signed envelope. Compare the original
    // bytes so the signature and full-width unsigned amounts survive intact.
    if serde_json::to_string(receipt)? == raw_json {
        return Ok(());
    }
    let canonical = canonical_json_bytes(receipt)
        .map_err(|error| ReceiptStoreError::Canonical(error.to_string()))?;
    if canonical.as_slice() != raw_json.as_bytes() {
        return Err(ReceiptStoreError::Conflict(format!(
            "tool receipt `{}` raw JSON does not match the verified receipt",
            receipt.id
        )));
    }
    Ok(())
}

pub(super) fn append_chio_receipt_tx(
    tx: &rusqlite::Transaction<'_>,
    receipt: &ChioReceipt,
    raw_json: &str,
    trusted: &TrustedKernelKeys,
) -> Result<u64, ReceiptStoreError> {
    append_chio_receipt_tx_with_insert_status(tx, receipt, raw_json, trusted).map(|(seq, _)| seq)
}

pub(super) fn append_chio_receipt_tx_with_insert_status(
    tx: &rusqlite::Transaction<'_>,
    receipt: &ChioReceipt,
    raw_json: &str,
    trusted: &TrustedKernelKeys,
) -> Result<(u64, bool), ReceiptStoreError> {
    verify_append_input(receipt, raw_json, trusted)?;
    // Canonical appends can defer lineage, but every stored receipt must
    // have decodable governed evidence before the insert and its triggers.
    let _ = extract_governed_transaction_metadata(receipt.metadata.as_ref())?;
    let cost = receipt_cost_projection(receipt)?;
    let attribution = extract_receipt_attribution(receipt);
    let mut subject_key = attribution.subject_key;
    let mut issuer_key = attribution.issuer_key;
    if subject_key.is_none() || issuer_key.is_none() {
        if let Some((lineage_subject_key, lineage_issuer_key)) = tx
            .query_row(
                "SELECT subject_key, issuer_key FROM capability_lineage WHERE capability_id = ?1",
                params![receipt.capability_id.as_str()],
                |row| {
                    Ok((
                        row.get::<_, Option<String>>(0)?,
                        row.get::<_, Option<String>>(1)?,
                    ))
                },
            )
            .optional()?
        {
            if subject_key.is_none() {
                subject_key = lineage_subject_key;
            }
            if issuer_key.is_none() {
                issuer_key = lineage_issuer_key;
            }
        }
    }
    let source_seq = tx
        .query_row(
            r#"
        INSERT INTO chio_tool_receipts (receipt_id, timestamp, capability_id, subject_key, issuer_key, grant_index, tool_server, tool_name, decision_kind, policy_hash, content_hash, tenant_id, raw_json, cost_currency, cost_charged_be, attempted_cost_be, kernel_key_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(receipt_id) DO NOTHING RETURNING seq
        "#,
            params![
                receipt.id.as_str(),
                sqlite_i64(receipt.timestamp, "receipt timestamp")?,
                receipt.capability_id.as_str(),
                subject_key,
                issuer_key,
                attribution.grant_index.map(i64::from),
                receipt.tool_server.as_str(),
                receipt.tool_name.as_str(),
                receipt_decision_kind(receipt),
                receipt.policy_hash.as_str(),
                receipt.content_hash.as_str(),
                receipt.tenant_id.as_deref(),
                raw_json,
                cost.currency.as_deref(),
                cost.charged.as_deref(),
                cost.attempted.as_deref(),
                receipt.signer.to_hex(),
            ],
            |row| row.get::<_, i64>(0),
        )
        .optional()?;
    let Some(source_seq) = source_seq else {
        let (existing_source_seq, existing_raw_json, existing_currency, existing_key, existing_attempted, indexed_signer) = tx.query_row(
            "SELECT seq, raw_json, cost_currency, cost_charged_be, attempted_cost_be, kernel_key_id FROM chio_tool_receipts WHERE receipt_id = ?1",
            params![receipt.id.as_str()],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                    row.get::<_, Option<Vec<u8>>>(4)?,
                    row.get::<_, String>(5)?,
                ))
            },
        )?;
        let existing_source_seq =
            sqlite_positive_u64(existing_source_seq, "tool receipt source_seq")?;
        if existing_raw_json != raw_json {
            return Err(ReceiptStoreError::Conflict(format!(
                "tool receipt `{}` already exists with different content",
                receipt.id
            )));
        }
        if existing_currency != cost.currency
            || existing_key != cost.charged
            || existing_attempted != cost.attempted
        {
            return Err(ReceiptStoreError::Conflict(format!(
                "tool receipt `{}` already exists with different cost projection",
                receipt.id
            )));
        }
        decode_indexed_chio_receipt(
            &existing_raw_json,
            "persisted duplicate tool receipt",
            Some(existing_source_seq),
            &receipt.id,
            &indexed_signer,
            trusted,
        )?;
        return claim_log_entry_seq_for_source_tx(tx, "tool_receipt", existing_source_seq)
            .map(|seq| (seq, false));
    };
    let source_seq = sqlite_positive_u64(source_seq, "tool receipt source_seq")?;
    claim_log_entry_seq_for_source_tx(tx, "tool_receipt", source_seq).map(|seq| (seq, true))
}
