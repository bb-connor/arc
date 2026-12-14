//! Leaf-bound payload fetch. Selected rows name their claim entry and the
//! leaf the snapshot authenticated; the receipt bytes are re-read from the
//! mutable store and accepted only when their signature verifies and their
//! canonical leaf equals the owned leaf.
use chio_core::receipt::body::ChioReceipt;
use chio_kernel::receipt_query::ReceiptQuerySnapshotError;
use chio_kernel::{ReceiptStoreError, StoredToolReceipt};
use rusqlite::{Connection, OptionalExtension};

use super::boundary::Boundary;
use super::project::indexed_tool_signer;
use super::query::SelectedRow;
use super::service::Published;
use super::walk::{owned_checkpoint, WalkError};
use crate::receipt_store::support::{
    decode_indexed_chio_receipt, latest_watermark_archive_path, parse_persisted_checkpoint_row,
    CheckpointKeys, PersistedCheckpointRow, SqlWorkBudget,
};
use crate::receipt_store::SqliteReceiptStore;

/// Per-request fetch limits.
#[derive(Debug, Clone, Copy)]
pub(super) struct FetchLimits {
    pub(super) page_bytes: u64,
    pub(super) max_receipt_bytes: u64,
    pub(super) sql_steps: u64,
}

/// Why a fetch produced no page.
#[derive(Debug)]
pub(super) enum FetchError {
    /// The stored bytes no longer match what the snapshot authenticated.
    Mismatch(String),
    /// The fetch exhausted its SQL budget: a resource outcome.
    Budget,
    /// Measure before allocation; callers distinguish their request byte
    /// allowance from the largest row accepted by the authenticated walker.
    RowCap { entry_seq: i64, bytes: u64 },
    /// Any other store error, returned to the caller unchanged.
    Store(ReceiptStoreError),
}

/// A fetched page. `short` is true when the byte limit ended it early.
pub(super) struct FetchedPage {
    pub(super) receipts: Vec<StoredToolReceipt>,
    pub(super) short: bool,
}

struct CopiedTool {
    row: SelectedRow,
    raw_json: String,
    receipt_id: String,
    indexed_signer: String,
}

enum Copied {
    Rows(Vec<CopiedTool>, bool),
    Missing(i64),
}

pub(super) fn fetch(
    store: &SqliteReceiptStore,
    rows: &[SelectedRow],
    tenant: Option<&str>,
    limits: FetchLimits,
    published: &Published,
) -> Result<FetchedPage, FetchError> {
    let trusted = &published.trusted;
    store
        .require_current_receipt_trust(trusted)
        .map_err(FetchError::Store)?;
    if rows.is_empty() {
        return Ok(FetchedPage {
            receipts: Vec::new(),
            short: false,
        });
    }
    // A row absent from both stores may have moved between them during a
    // rotation; one fresh attempt distinguishes that from loss.
    let (copied, boundary) = match copy(store, rows, limits)? {
        (Copied::Missing(_), _) => copy(store, rows, limits)?,
        copied => copied,
    };
    let (copied, short) = match copied {
        Copied::Rows(copied, short) => (copied, short),
        Copied::Missing(entry_seq) => {
            return Err(FetchError::Mismatch(format!(
                "authenticated claim entry {entry_seq} is missing from the receipt store"
            )))
        }
    };
    if let Some(boundary) = boundary {
        let checkpoint_resolver = store.checkpoint_signer_keys();
        let checkpoints = CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), trusted);
        check_boundary(published, boundary, &checkpoints)?;
    }
    let mut receipts = Vec::with_capacity(copied.len());
    for CopiedTool {
        row,
        raw_json,
        receipt_id,
        indexed_signer,
    } in copied
    {
        let receipt: ChioReceipt = decode_indexed_chio_receipt(
            &raw_json,
            "snapshot receipt fetch",
            Some(row.seq),
            &receipt_id,
            &indexed_signer,
            trusted,
        )
        .map_err(|error| match error {
            ReceiptStoreError::ReceiptTrust(_) => FetchError::Store(error),
            other => FetchError::Mismatch(other.to_string()),
        })?;
        let bytes = chio_core::canonical::canonical_json_bytes(&receipt)
            .map_err(|error| FetchError::Mismatch(error.to_string()))?;
        if *chio_core::merkle::leaf_hash(&bytes).as_bytes() != row.leaf_hash {
            return Err(FetchError::Mismatch(format!(
                "claim entry {} no longer holds the receipt the snapshot authenticated",
                row.entry_seq
            )));
        }
        // The receipt is the one the snapshot authenticated, so a tenant
        // other than the one it was selected under means the owned
        // projection is wrong. The reason names no tenant.
        if tenant.is_some_and(|tenant| receipt.tenant_id.as_deref() != Some(tenant)) {
            return Err(FetchError::Mismatch(format!(
                "claim entry {} is projected to another tenant than its receipt names",
                row.entry_seq
            )));
        }
        receipts.push(StoredToolReceipt {
            seq: row.seq,
            receipt,
        });
    }
    Ok(FetchedPage { receipts, short })
}

/// Check the signed row and its canonical digest against the exact checkpoint
/// whose signer, predecessors and Merkle leaves this lineage authenticated.
fn check_boundary(
    published: &Published,
    row: PersistedCheckpointRow,
    checkpoints: &CheckpointKeys<'_>,
) -> Result<(), FetchError> {
    let checkpoint = parse_persisted_checkpoint_row(row, checkpoints)
        .map_err(|error| FetchError::Mismatch(error.to_string()))?;
    let expected =
        owned_checkpoint(&checkpoint).map_err(|error| FetchError::Mismatch(error.to_string()))?;
    let owned = published
        .with_db(|db| db.load_checkpoint(expected.seq))
        .map_err(|error| match error {
            WalkError::WalkerBudget => FetchError::Budget,
            WalkError::Integrity(reason) => FetchError::Mismatch(reason),
            other => {
                FetchError::Store(ReceiptQuerySnapshotError::Unavailable(other.to_string()).into())
            }
        })?;
    match owned {
        Some(row) if row == expected => Ok(()),
        Some(_) => Err(FetchError::Mismatch(
            "archived checkpoint differs from the authenticated boundary".into(),
        )),
        None => Err(FetchError::Store(ReceiptQuerySnapshotError::Stale.into())),
    }
}

fn copy(
    store: &SqliteReceiptStore,
    rows: &[SelectedRow],
    limits: FetchLimits,
) -> Result<(Copied, Option<PersistedCheckpointRow>), FetchError> {
    let mut live = store.connection().map_err(FetchError::Store)?;
    let live_tx = live
        .transaction()
        .map_err(|error| FetchError::Store(error.into()))?;
    let budget = SqlWorkBudget::new_for(&live_tx, limits.sql_steps, "receipt query fetch")
        .map_err(FetchError::Store)?;
    let result = copy_in(&live_tx, rows, limits);
    let exhausted = budget.exhausted();
    drop(budget);
    let _ = live_tx.commit();
    if exhausted {
        return Err(FetchError::Budget);
    }
    result
}

fn copy_in(
    live: &Connection,
    rows: &[SelectedRow],
    limits: FetchLimits,
) -> Result<(Copied, Option<PersistedCheckpointRow>), FetchError> {
    let store_error = |error: ReceiptStoreError| match error {
        ReceiptStoreError::QuerySnapshot(ReceiptQuerySnapshotError::Invalid(reason))
        | ReceiptStoreError::Conflict(reason) => FetchError::Mismatch(reason),
        other => FetchError::Store(other),
    };
    let boundary = Boundary::read(live).map_err(store_error)?;
    let watermark = boundary.end;
    let archive = if rows.iter().any(|row| row.entry_seq <= watermark) {
        let path = latest_watermark_archive_path(live)
            .map_err(store_error)?
            .ok_or_else(|| {
                FetchError::Mismatch("retention watermark names no archive".to_string())
            })?;
        let archive = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|error| FetchError::Store(error.into()))?;
        let _ = archive.busy_timeout(std::time::Duration::from_millis(5_000));
        archive
            .execute_batch("BEGIN DEFERRED")
            .map_err(|error| FetchError::Store(error.into()))?;
        Some(archive)
    } else {
        None
    };
    let archive_budget = archive
        .as_ref()
        .map(|archive| SqlWorkBudget::new_for(archive, limits.sql_steps, "receipt query fetch"))
        .transpose()
        .map_err(FetchError::Store)?;
    let copied = archive
        .as_ref()
        .map(|archive| boundary.copy_pair(live, archive, limits.max_receipt_bytes))
        .transpose()
        .map_err(store_error)
        .and_then(|pair| {
            copy_rows(live, archive.as_ref(), watermark, rows, limits).map(|copied| (copied, pair))
        });
    let exhausted = archive_budget
        .as_ref()
        .is_some_and(|budget| budget.exhausted());
    drop(archive_budget);
    if let Some(archive) = archive.as_ref() {
        let _ = archive.execute_batch("COMMIT");
    }
    if exhausted {
        return Err(FetchError::Budget);
    }
    copied
}

fn copy_rows(
    live: &Connection,
    archive: Option<&Connection>,
    watermark: i64,
    rows: &[SelectedRow],
    limits: FetchLimits,
) -> Result<Copied, FetchError> {
    let mut copied = Vec::with_capacity(rows.len());
    let mut bytes = 0_u64;
    let mut short = false;
    for row in rows {
        let source = match (row.entry_seq <= watermark, archive) {
            (true, Some(archive)) => archive,
            _ => live,
        };
        // The kind is compared in SQL and the payload measured before either
        // is allocated.
        let found: Option<(bool, i64, i64, i64)> = source
            .prepare_cached(
                "SELECT receipt_kind = 'tool_receipt' COLLATE BINARY, source_seq,
                        octet_length(raw_json), octet_length(receipt_id)
                 FROM claim_receipt_log_entries WHERE entry_seq = ?1",
            )
            .and_then(|mut statement| {
                statement
                    .query_row([row.entry_seq], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                    })
                    .optional()
            })
            .map_err(|error| FetchError::Store(error.into()))?;
        let Some((tool, source_seq, length, id_length)) = found else {
            return Ok(Copied::Missing(row.entry_seq));
        };
        let length = u64::try_from(length).unwrap_or(u64::MAX);
        if !tool || u64::try_from(source_seq).ok() != Some(row.seq) {
            return Err(FetchError::Mismatch(format!(
                "claim entry {} no longer holds the receipt the snapshot authenticated",
                row.entry_seq
            )));
        }
        let stored_bytes = length.saturating_add(u64::try_from(id_length).unwrap_or(u64::MAX));
        if stored_bytes > limits.max_receipt_bytes {
            return Err(FetchError::RowCap {
                entry_seq: row.entry_seq,
                bytes: stored_bytes,
            });
        }
        if !copied.is_empty() && bytes.saturating_add(length) > limits.page_bytes {
            short = true;
            break;
        }
        let (raw_json, receipt_id): (String, String) = source
            .prepare_cached(
                "SELECT raw_json, receipt_id FROM claim_receipt_log_entries WHERE entry_seq = ?1",
            )
            .and_then(|mut statement| {
                statement.query_row([row.entry_seq], |r| Ok((r.get(0)?, r.get(1)?)))
            })
            .map_err(|error| FetchError::Store(error.into()))?;
        let indexed_signer = indexed_tool_signer(source, source_seq, &receipt_id, &raw_json)
            .map_err(|error| match error {
                ReceiptStoreError::Conflict(reason) => FetchError::Mismatch(reason),
                other => FetchError::Store(other),
            })?;
        bytes = bytes.saturating_add(length);
        copied.push(CopiedTool {
            row: row.clone(),
            raw_json,
            receipt_id,
            indexed_signer,
        });
    }
    Ok(Copied::Rows(copied, short))
}
