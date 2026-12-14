//! Check the exact archive attachment before a destructive retention step.
use super::*;
use crate::receipt_store::support::validate_attached_checkpoint_against_claim_log;

/// `m` is the live checkpoint. Compare every persisted column both after
/// INSERT OR IGNORE and while authenticating the attachment under the lock.
pub(super) const MATCHING_CHECKPOINT: &str = "
    EXISTS (SELECT 1 FROM archive.kernel_checkpoints a
            WHERE a.checkpoint_seq = m.checkpoint_seq
              AND a.id IS m.id AND a.batch_start_seq IS m.batch_start_seq
              AND a.batch_end_seq IS m.batch_end_seq AND a.tree_size IS m.tree_size
              AND a.merkle_root IS m.merkle_root AND a.issued_at IS m.issued_at
              AND a.statement_json IS m.statement_json AND a.signature IS m.signature
              AND a.kernel_key IS m.kernel_key
              AND a.previous_checkpoint_sha256 IS m.previous_checkpoint_sha256)";

/// The path check can open a different file from the writer's attachment.
/// Require each signed batch in the attached prefix to cover its exact range,
/// with the same enrolled keys that authorized the original rotation or repair.
pub(super) fn verify_prefix(
    transaction: &rusqlite::Transaction<'_>,
    watermark: u64,
    trusted: &TrustedKernelKeys,
    checkpoint_keys: &CheckpointKeys<'_>,
) -> Result<(), ReceiptStoreError> {
    let boundary = sqlite_i64(watermark, "archive verification watermark")?;
    let count: i64 = transaction.query_row(
        "SELECT COUNT(*) FROM archive.claim_receipt_log_entries WHERE entry_seq <= ?1",
        [boundary],
        |row| row.get(0),
    )?;
    if boundary == 0 || count != boundary {
        return Err(ReceiptStoreError::RetentionArchiveIncomplete {
            table: "claim_receipt_log_entries",
            live: watermark,
            archived: sqlite_u64(count, "archive verification count")?,
        });
    }
    let mut checkpoints = transaction.prepare(&format!(
        "SELECT m.checkpoint_seq, {MATCHING_CHECKPOINT}
         FROM main.kernel_checkpoints m
         WHERE m.batch_end_seq <= ?1 ORDER BY m.checkpoint_seq"
    ))?;
    let mut rows = checkpoints.query([boundary])?;
    let mut covered = 0;
    let mut expected_checkpoint = 1;
    let incomplete = || {
        ReceiptStoreError::Conflict(
            "attached archive does not cover the exact signed checkpoint prefix".into(),
        )
    };
    while let Some(row) = rows.next()? {
        let seq = sqlite_positive_u64(row.get(0)?, "archive checkpoint sequence")?;
        if seq != expected_checkpoint || !row.get::<_, bool>(1)? {
            return Err(incomplete());
        }
        let persisted = load_persisted_checkpoint_row(transaction, seq)?.ok_or_else(incomplete)?;
        let checkpoint = parse_persisted_checkpoint_row(persisted, checkpoint_keys)?;
        if checkpoint.body.batch_start_seq != covered + 1
            || checkpoint.body.batch_end_seq < checkpoint.body.batch_start_seq
        {
            return Err(incomplete());
        }
        validate_attached_checkpoint_against_claim_log(transaction, &checkpoint, trusted)?;
        // Both sequence domains are bounded by positive SQLite INTEGERs.
        covered = checkpoint.body.batch_end_seq;
        expected_checkpoint += 1;
    }
    if covered != watermark {
        return Err(incomplete());
    }
    Ok(())
}
