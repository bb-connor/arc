//! A watermark selects storage. The signed checkpoint and its verified
//! Merkle range in the process-owned snapshot authorize the boundary.
use chio_kernel::receipt_query::ReceiptQuerySnapshotError;
use chio_kernel::ReceiptStoreError;
use rusqlite::Connection;

use super::db::OwnedCheckpoint;
use super::walk::{
    checkpoint_row_sizes, copy_checkpoints, owned_checkpoint, WalkContext, WalkError,
};
use crate::receipt_store::support::{
    load_persisted_checkpoint_row, parse_persisted_checkpoint_row, retention_watermark,
    ArchiveCheckpointReader, CheckpointKeys, PersistedCheckpointRow,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Boundary {
    pub(super) end: i64,
    pub(super) checkpoint: Option<i64>,
}

fn invalid() -> ReceiptStoreError {
    ReceiptQuerySnapshotError::Invalid(
        "retention requires an exact checkpoint boundary and an absent live prefix".into(),
    )
    .into()
}

impl Boundary {
    /// Run inside the caller's live read transaction and SQL budget.
    pub(super) fn read(live: &Connection) -> Result<Self, ReceiptStoreError> {
        let end = crate::integer::checked::<_, i64>(retention_watermark(live)?.unwrap_or(0))?;
        if end == 0 {
            return Ok(Self {
                end,
                checkpoint: None,
            });
        }
        let (unique, checkpoint, absent): (bool, Option<i64>, bool) = live.query_row(
            "SELECT COUNT(*) = 1, MIN(checkpoint_seq),
                    NOT EXISTS(SELECT 1 FROM claim_receipt_log_entries WHERE entry_seq <= ?1)
             FROM kernel_checkpoints WHERE batch_end_seq = ?1",
            [end],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        if !unique || !absent || checkpoint.is_none_or(|seq| seq <= 0) {
            return Err(invalid());
        }
        Ok(Self { end, checkpoint })
    }

    /// Confirm the exact live/archive pair after the pass verified the Merkle
    /// range. A rotation can cover checkpoints that were previously live.
    pub(super) fn require_owned(
        self,
        ctx: &WalkContext<'_>,
        load: impl FnOnce(i64) -> Result<Option<OwnedCheckpoint>, WalkError>,
    ) -> Result<(), WalkError> {
        let Some(seq) = self.checkpoint else {
            return Ok(());
        };
        let refused = || WalkError::Integrity(invalid().to_string());
        let Some((row, Some(archived))) = copy_checkpoints(ctx, seq, seq)?.pop() else {
            return Err(refused());
        };
        if archived != row {
            return Err(refused());
        }
        let checkpoint_resolver = ctx.store.checkpoint_signer_keys();
        let checkpoints = CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), &ctx.trusted);
        let signed = parse_persisted_checkpoint_row(row, &checkpoints)
            .map_err(|error| WalkError::Integrity(error.to_string()))?;
        let expected = owned_checkpoint(&signed)?;
        if expected.seq != seq
            || expected.batch_end != self.end
            || load(seq)?.as_ref() != Some(&expected)
        {
            return Err(refused());
        }
        Ok(())
    }

    /// Rotation may have occurred since publication. Copy one exact boundary
    /// under the same live/archive transactions as the payload. The caller
    /// checks its signature and owned digest after releasing both.
    pub(super) fn copy_pair(
        self,
        live: &Connection,
        archive: &Connection,
        max_bytes: u64,
    ) -> Result<PersistedCheckpointRow, ReceiptStoreError> {
        let seq = self.checkpoint.ok_or_else(invalid)?;
        let reader = ArchiveCheckpointReader::new(archive)?;
        for connection in [live, archive] {
            let sizes = checkpoint_row_sizes(connection, seq, seq)?;
            let [(actual, end, bytes)] = sizes.as_slice() else {
                return Err(invalid());
            };
            if *actual != seq || *end != self.end || *bytes > max_bytes {
                return Err(invalid());
            }
        }
        let seq = crate::integer::checked::<_, u64>(seq)?;
        let live_row = load_persisted_checkpoint_row(live, seq)?.ok_or_else(invalid)?;
        let archived = reader.load(seq)?.ok_or_else(invalid)?;
        if archived != live_row {
            return Err(invalid());
        }
        Ok(live_row)
    }
}
