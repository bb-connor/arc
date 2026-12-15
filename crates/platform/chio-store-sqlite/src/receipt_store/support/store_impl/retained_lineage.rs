//! Recompute the parent link from authenticated receipts on one retained snapshot.
use super::*;
use crate::receipt_query_snapshot::project::{
    child_source_matches, SignedToolProjection, CHILD_SOURCE_PROJECTION_SQL,
    TOOL_SOURCE_PROJECTION_SQL,
};
use crate::receipt_store::retained_read::{with_retained_connection_snapshot, RetainedSnapshot};
use chio_core::capability::governance::GovernedCallChainProvenance;
use chio_core::receipt::lineage::{
    ReceiptLineageStatement, ReceiptLineageStatementBody, CHIO_RECEIPT_LINEAGE_STATEMENT_SCHEMA,
};
use chio_kernel::receipt_store::ReceiptTrustError;

impl SqliteReceiptStore {
    pub(super) fn verified_retained_lineage(
        &self,
        receipt_id: &str,
    ) -> Result<Option<ReceiptLineageVerification>, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let checkpoint_resolver = self.checkpoint_signer_keys();
        let checkpoints = CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), &trusted);
        let capability_keys = self.capability_issuer_keys()?;
        let mut connection = self.connection()?;
        // The hint selects the read path only. The serving transaction must
        // authenticate its own watermark, archive prefix and checkpoint chain.
        if retention_watermark(&connection)?.unwrap_or(0) > 0 {
            return with_retained_connection_snapshot(
                &mut connection,
                |_, _| Ok(()),
                |snapshot| {
                    if snapshot.archive.is_none() {
                        return Err(rotation_error());
                    }
                    verified_lineage(snapshot, receipt_id)
                },
                &trusted,
                &checkpoints,
                &*capability_keys,
            );
        }
        drop(connection);

        // Preserve live backfill in the writer's checked transaction. A
        // concurrent rotation cannot convert this into a live-only answer.
        let receipt_id = receipt_id.to_owned();
        let writer = self.writer_handle_with_trust(&trusted);
        writer.run_write_anchored_metadata(move |tx| {
            if retention_watermark(tx)?.unwrap_or(0) != 0 {
                return Err(rotation_error());
            }
            ensure_receipt_lineage_statement_for_receipt_id_tx(tx, &receipt_id, &trusted)?;
            verified_lineage(
                &RetainedSnapshot {
                    live: tx,
                    archive: None,
                    watermark: 0,
                    trusted: &trusted,
                    capability_keys: &*capability_keys,
                },
                &receipt_id,
            )
        })
    }
}

fn rotation_error() -> ReceiptStoreError {
    ReceiptStoreError::ReadBoundary("retention changed during lineage lookup".into())
}

fn mismatch(receipt_id: &str) -> ReceiptStoreError {
    ReceiptTrustError::StoredReceiptIdMismatch {
        receipt_id: receipt_id.to_owned(),
    }
    .into()
}

struct Record {
    verification: ReceiptLineageVerification,
    statement_id: Option<String>,
    parent_id: Option<String>,
    source_kind: String,
    json_sha256: String,
    raw: String,
}

fn load_record(
    connection: &Connection,
    receipt_id: &str,
) -> Result<Option<Record>, ReceiptStoreError> {
    let mut statement = connection.prepare(
        "SELECT receipt_id, request_id, session_id, session_anchor_id, verified_session_anchor,
                verified_parent_request, replay_protected, statement_id, parent_receipt_id,
                source_kind, json_sha256, raw_json
         FROM receipt_lineage_statements WHERE receipt_id = ?1 LIMIT 2",
    )?;
    let mut rows = statement.query([receipt_id])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let record = Record {
        verification: ReceiptLineageVerification {
            receipt_id: row.get("receipt_id")?,
            request_id: row.get("request_id")?,
            session_id: row.get("session_id")?,
            session_anchor_id: row.get("session_anchor_id")?,
            session_anchor_verified: row.get::<_, i64>("verified_session_anchor")? != 0,
            parent_request_verified: row.get::<_, i64>("verified_parent_request")? != 0,
            replay_protected: row.get::<_, i64>("replay_protected")? != 0,
            parent_receipt_verified: false,
        },
        statement_id: row.get("statement_id")?,
        parent_id: row.get("parent_receipt_id")?,
        source_kind: row.get("source_kind")?,
        json_sha256: row.get("json_sha256")?,
        raw: row.get("raw_json")?,
    };
    if record.verification.receipt_id != receipt_id || rows.next()?.is_some() {
        return Err(mismatch(receipt_id));
    }
    Ok(Some(record))
}

fn verified_lineage(
    snapshot: &RetainedSnapshot<'_>,
    receipt_id: &str,
) -> Result<Option<ReceiptLineageVerification>, ReceiptStoreError> {
    let live = load_record(snapshot.live, receipt_id)?;
    let archived = snapshot
        .archive
        .map(|archive| load_record(archive, receipt_id))
        .transpose()?
        .flatten();
    let (mut record, from_archive) = match (live, archived) {
        (None, None) => return Ok(None),
        (Some(record), None) => (record, false),
        (None, Some(record)) => (record, true),
        (Some(_), Some(_)) => return Err(mismatch(receipt_id)),
    };
    let child = checked_claim(snapshot, receipt_id)?.ok_or_else(|| mismatch(receipt_id))?;
    if child.archived != from_archive {
        return Err(mismatch(receipt_id));
    }
    let bound = verified_link(&record, &child, snapshot.trusted)?;
    record.verification.parent_receipt_verified = match record.parent_id.as_deref() {
        Some(parent) if parent.trim().is_empty() || parent == receipt_id => {
            return Err(mismatch(receipt_id));
        }
        Some(parent) => bound && checked_claim(snapshot, parent)?.is_some(),
        None => false,
    };
    Ok(Some(record.verification))
}

struct CheckedClaim {
    archived: bool,
    chain: Option<GovernedCallChainProvenance>,
}

fn checked_claim(
    snapshot: &RetainedSnapshot<'_>,
    receipt_id: &str,
) -> Result<Option<CheckedClaim>, ReceiptStoreError> {
    let mut found = None;
    let watermark = sqlite_i64(snapshot.watermark, "lineage retention watermark")?;
    for (connection, archived, lower, upper) in [
        (Some(snapshot.live), false, watermark, i64::MAX),
        (snapshot.archive, true, 0, watermark),
    ] {
        let Some(connection) = connection else {
            continue;
        };
        // Check both source tables independently. A missing projection, an
        // orphan, or two rows sharing a logical ID cannot look like a miss.
        let sources: i64 = connection.query_row(
            "SELECT COUNT(*) FROM (
                SELECT 1 FROM chio_tool_receipts WHERE receipt_id = ?1
                UNION ALL SELECT 1 FROM chio_child_receipts WHERE receipt_id = ?1 LIMIT 2
            )",
            [receipt_id],
            |row| row.get(0),
        )?;
        let mut statement = connection.prepare(
            "SELECT e.receipt_kind, e.entry_seq, e.source_seq, e.receipt_id, e.raw_json,
                    r.receipt_id AS stored_id, r.kernel_key_id
             FROM claim_receipt_log_entries e
             LEFT JOIN chio_tool_receipts r
                ON e.receipt_kind = 'tool_receipt' AND r.seq = e.source_seq
             WHERE e.receipt_id = ?1 AND e.entry_seq > ?2 AND e.entry_seq <= ?3 LIMIT 2",
        )?;
        let mut rows = statement.query(params![receipt_id, lower, upper])?;
        let Some(row) = rows.next()? else {
            if sources != 0 {
                return Err(mismatch(receipt_id));
            }
            continue;
        };
        if sources != 1 || found.is_some() || row.get::<_, String>("receipt_id")? != receipt_id {
            return Err(mismatch(receipt_id));
        }
        let entry = sqlite_positive_u64(row.get("entry_seq")?, "lineage claim sequence")?;
        let source: i64 = row.get("source_seq")?;
        sqlite_positive_u64(source, "lineage source sequence")?;
        let raw: String = row.get("raw_json")?;
        let chain = match row.get::<_, String>("receipt_kind")?.as_str() {
            "tool_receipt" => {
                let stored_id: Option<String> = row.get("stored_id")?;
                let signer: Option<String> = row.get("kernel_key_id")?;
                let receipt = decode_indexed_chio_receipt(
                    &raw,
                    "retained lineage tool",
                    Some(entry),
                    stored_id.as_deref().ok_or_else(|| mismatch(receipt_id))?,
                    signer.as_deref().ok_or_else(|| mismatch(receipt_id))?,
                    snapshot.trusted,
                )?;
                if receipt.id != receipt_id
                    || !SignedToolProjection::derive(
                        &receipt,
                        snapshot.live,
                        snapshot.capability_keys,
                    )?
                    .source_matches(
                        &mut connection.prepare(TOOL_SOURCE_PROJECTION_SQL)?,
                        source,
                        &raw,
                        archived,
                    )?
                {
                    return Err(mismatch(receipt_id));
                }
                extract_governed_transaction_metadata(receipt.metadata.as_ref())?
                    .and_then(|stored| stored.transaction.call_chain)
            }
            "child_receipt" => {
                let child = decode_verified_child_receipt(
                    &raw,
                    "retained lineage child",
                    Some(entry),
                    snapshot.trusted,
                )?;
                if child.id != receipt_id
                    || !child_source_matches(
                        &mut connection.prepare(CHILD_SOURCE_PROJECTION_SQL)?,
                        source,
                        &raw,
                        &child,
                    )?
                {
                    return Err(mismatch(receipt_id));
                }
                None
            }
            _ => return Err(mismatch(receipt_id)),
        };
        if rows.next()?.is_some() {
            return Err(mismatch(receipt_id));
        }
        found = Some(CheckedClaim { archived, chain });
    }
    Ok(found)
}

fn verified_link(
    record: &Record,
    child: &CheckedClaim,
    trusted: &TrustedKernelKeys,
) -> Result<bool, ReceiptStoreError> {
    let receipt_id = record.verification.receipt_id.as_str();
    let invalid = || ReceiptTrustError::InvalidSignature {
        receipt_id: receipt_id.to_owned(),
    };
    let raw: serde_json::Value = chio_core::canonical::UntrustedJsonText::new(&record.raw)
        .decode_signed()
        .map_err(|_| invalid())?;
    let bytes = canonical_json_bytes(&raw).map_err(|_| invalid())?;
    if sha256_hex(&bytes) != record.json_sha256 {
        return Err(mismatch(receipt_id));
    }
    if record.source_kind == "governed_receipt_backfill" {
        // The call chain must be part of the verified child receipt itself.
        let chain = child.chain.as_ref().ok_or_else(|| mismatch(receipt_id))?;
        if serde_json::to_value(chain)? != raw
            || record.parent_id != chain.context.parent_receipt_id
        {
            return Err(mismatch(receipt_id));
        }
        return Ok(chain.is_verified());
    }
    if raw.get("signature").is_none() {
        // Historical unsigned statements and opaque hints grant no authority.
        for (name, expected) in [
            ("childReceiptId", Some(receipt_id)),
            ("child_receipt_id", Some(receipt_id)),
            ("parentReceiptId", record.parent_id.as_deref()),
            ("parent_receipt_id", record.parent_id.as_deref()),
        ] {
            if raw
                .get(name)
                .is_some_and(|claimed| claimed.as_str().is_none() || claimed.as_str() != expected)
            {
                return Err(mismatch(receipt_id));
            }
        }
        if raw.get("schema").and_then(serde_json::Value::as_str)
            == Some(CHIO_RECEIPT_LINEAGE_STATEMENT_SCHEMA)
        {
            let body: ReceiptLineageStatementBody =
                serde_json::from_value(raw).map_err(|_| invalid())?;
            if body.child_receipt_id != receipt_id
                || record.parent_id.as_deref() != Some(body.parent_receipt_id.as_str())
                || record.statement_id.as_deref() != Some(body.id.as_str())
            {
                return Err(mismatch(receipt_id));
            }
        }
        return Ok(false);
    }

    let statement: ReceiptLineageStatement =
        serde_json::from_value(raw.clone()).map_err(|_| invalid())?;
    if statement.schema != CHIO_RECEIPT_LINEAGE_STATEMENT_SCHEMA
        || chio_core::crypto::ensure_schema_role(&statement.schema, AuthorityRole::Receipt).is_err()
    {
        return Err(ReceiptTrustError::WrongReceiptPurpose {
            receipt_id: receipt_id.to_owned(),
        }
        .into());
    }
    let signer = &statement.kernel_key;
    let pinned = trusted
        .resolve(AuthorityRole::Receipt, &signer.id())
        .filter(|key| key.id() == signer.id() && key.as_bytes() == signer.as_bytes())
        .ok_or_else(|| ReceiptTrustError::UnenrolledKernelKey {
            receipt_id: receipt_id.to_owned(),
        })?;
    if !matches!(statement.verify_signature(&pinned), Ok(true)) {
        return Err(invalid().into());
    }
    if record.source_kind != RECEIPT_LINEAGE_SOURCE_KIND
        || serde_json::to_value(&statement)? != raw
        || statement.child_receipt_id != receipt_id
        || record.parent_id.as_deref() != Some(statement.parent_receipt_id.as_str())
        || record.statement_id.as_deref() != Some(statement.id.as_str())
    {
        return Err(mismatch(receipt_id));
    }
    Ok(statement.is_verified())
}
