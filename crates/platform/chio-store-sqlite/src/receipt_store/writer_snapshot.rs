//! Verify and refresh the single writer's cached head under one enrollment.

use super::*;

/// Seed the verified head by running the existing FULL verification exactly
/// once (the startup path for the O(N) check; also the audit-repair path).
pub(super) fn seed_verified_head(
    connection: &Connection,
    trusted: &Arc<TrustedKernelKeys>,
    checkpoints: &CheckpointKeys<'_>,
) -> Result<VerifiedHead, ReceiptStoreError> {
    if !connection.is_autocommit() {
        return seed_verified_head_in_transaction(connection, trusted, checkpoints);
    }
    let tx = connection.unchecked_transaction()?;
    let verified = seed_verified_head_in_transaction(&tx, trusted, checkpoints)?;
    tx.commit()?;
    Ok(verified)
}

fn seed_verified_head_in_transaction(
    connection: &Connection,
    trusted: &Arc<TrustedKernelKeys>,
    checkpoints: &CheckpointKeys<'_>,
) -> Result<VerifiedHead, ReceiptStoreError> {
    validate_claim_receipt_log_entries_in_transaction(connection)?;
    let (latest_checkpoint, chain_frontier) =
        verify_checkpoint_chain_integrity_with_frontier(connection, trusted, checkpoints)?;
    let (claim_log_count, claim_log_max_seq) = claim_log_delta_count_and_max_seq(connection, 0)?;
    Ok(VerifiedHead {
        verified_under: Arc::downgrade(trusted),
        latest_checkpoint,
        chain_frontier: Some(chain_frontier),
        claim_log_count,
        claim_log_max_seq,
    })
}

/// Cheap head snapshot for `incremental_verification = false` stores: the
/// full per-append verification still runs on that path, so seeding only
/// parses the single latest checkpoint row (one signature check) plus two
/// aggregates. This keeps a suspect database openable for A/B verification.
pub(super) fn seed_head_snapshot(
    connection: &Connection,
    checkpoints: &CheckpointKeys<'_>,
) -> Result<VerifiedHead, ReceiptStoreError> {
    let latest_checkpoint = load_latest_persisted_checkpoint_row(connection)?
        .map(|row| parse_persisted_checkpoint_row(row, checkpoints))
        .transpose()?;
    let (claim_log_count, claim_log_max_seq) = claim_log_delta_count_and_max_seq(connection, 0)?;
    Ok(VerifiedHead {
        verified_under: std::sync::Weak::new(),
        latest_checkpoint,
        chain_frontier: None,
        claim_log_count,
        claim_log_max_seq,
    })
}

/// COUNT/MAX over `entry_seq > floor_entry_seq`: an indexed range scan over
/// the delta only (O(b)). An unscoped COUNT(*) would rescan the whole index
/// and reintroduce O(N). Returns `(delta_count, max_entry_seq)` where the max
/// falls back to `floor_entry_seq` for an empty delta.
pub(super) fn claim_log_delta_count_and_max_seq(
    connection: &Connection,
    floor_entry_seq: u64,
) -> Result<(u64, u64), ReceiptStoreError> {
    let floor = sqlite_i64(floor_entry_seq, "claim log delta floor entry_seq")?;
    let (count, max_seq) = connection.query_row(
        "SELECT COUNT(*), COALESCE(MAX(entry_seq), ?1) FROM claim_receipt_log_entries WHERE entry_seq > ?1",
        params![floor],
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
    )?;
    Ok((
        sqlite_u64(count, "claim log delta count")?,
        sqlite_u64(max_seq, "claim log delta max entry_seq")?,
    ))
}

/// Fail-closed pre-job guard for a RECEIPT-APPENDING writer-routed job (child
/// receipts, authorization-consuming appends). The
/// incremental writer pre-check only re-verified the checkpoint HEAD; it did
/// NOT validate the `claim_receipt_log_entries` rows an out-of-band writer (a
/// second store instance, an operator repair) may have committed AHEAD of this
/// actor's head. Without this guard the job would DURABLY insert its receipt
/// and only afterwards, in `resync_head_after_write`, discover the bad/orphan
/// adopted row and poison the head - a fail-OPEN durable write. Validate the
/// ADOPTED delta (head.claim_log_max_seq, current_max] with the SAME bounded
/// `validate_adopted_claim_log_delta` the append path runs, BEFORE the job
/// commits, so a stale/invalid baseline denies the write with no durable
/// insert. Delta-bounded: single-writer no-stale-head case has an EMPTY delta
/// (pre_delta = 0) and is a no-op, and the full-log validator is NEVER called,
/// so the flat per-append cost holds. Metadata-only writes insert no
/// claim-log rows, so they skip this (appends_receipts = false).
pub(super) fn validate_writer_adopted_claim_log_baseline(
    connection: &Connection,
    head: &VerifiedHead,
    appends_receipts: bool,
    trusted: &TrustedKernelKeys,
    checkpoints: &CheckpointKeys<'_>,
) -> Result<(), ReceiptStoreError> {
    if !appends_receipts {
        return Ok(());
    }
    let (pre_delta, baseline_max) =
        claim_log_delta_count_and_max_seq(connection, head.claim_log_max_seq)?;
    if pre_delta > 0 {
        validate_adopted_claim_log_delta(
            connection,
            head.claim_log_max_seq,
            baseline_max,
            trusted,
            checkpoints,
        )?;
    }
    Ok(())
}

/// O(1) predecessor check: the persisted latest checkpoint must still match
/// the verified head (one indexed row read + RFC 8785 canonical body digest
/// compare). When the persisted chain has moved FORWARD, verify only the new
/// checkpoints (bounded catch-up); every other divergence is a fail-closed
/// `Conflict` pointing at `chio receipt audit`.
pub(super) fn verify_head_against_latest_checkpoint(
    connection: &Connection,
    head: &mut VerifiedHead,
    trusted: &Arc<TrustedKernelKeys>,
    checkpoints: &CheckpointKeys<'_>,
) -> Result<(), ReceiptStoreError> {
    if head.verified_under.ptr_eq(&Arc::downgrade(trusted)) {
        return verify_persisted_head(connection, head, trusted, checkpoints);
    }

    // Check continuity against the old head before accepting a replacement.
    // Both comparisons and the full audit use one SQLite snapshot.
    if connection.is_autocommit() {
        let tx = connection.unchecked_transaction()?;
        let replacement = requalify_head(&tx, head, trusted, checkpoints)?;
        tx.commit()?;
        *head = replacement;
    } else {
        *head = requalify_head(connection, head, trusted, checkpoints)?;
    }
    Ok(())
}

fn requalify_head(
    connection: &Connection,
    head: &VerifiedHead,
    trusted: &Arc<TrustedKernelKeys>,
    checkpoints: &CheckpointKeys<'_>,
) -> Result<VerifiedHead, ReceiptStoreError> {
    let mut prior = head.clone();
    verify_persisted_head(connection, &mut prior, trusted, checkpoints)?;
    let fresh = seed_verified_head_in_transaction(connection, trusted, checkpoints)?;
    if fresh.latest_checkpoint != prior.latest_checkpoint {
        return Err(ReceiptStoreError::Conflict(
            "checkpoint changed during receipt enrollment verification".to_owned(),
        ));
    }
    Ok(fresh)
}

fn verify_persisted_head(
    connection: &Connection,
    head: &mut VerifiedHead,
    trusted: &TrustedKernelKeys,
    checkpoints: &CheckpointKeys<'_>,
) -> Result<(), ReceiptStoreError> {
    let persisted = load_latest_persisted_checkpoint_row(connection)?;
    let cached_seq = head.checkpoint_seq();
    match persisted {
        None if head.latest_checkpoint.is_none() => Ok(()),
        None => Err(ReceiptStoreError::Conflict(
            "latest checkpoint disappeared behind the verified head; run `chio receipt audit`"
                .to_string(),
        )),
        Some(row) if row.checkpoint_seq < cached_seq => Err(ReceiptStoreError::Conflict(format!(
            "checkpoint chain regressed from verified head {cached_seq} to {}; run `chio receipt audit`",
            row.checkpoint_seq
        ))),
        Some(row) if row.checkpoint_seq == cached_seq => {
            let Some(cached) = head.latest_checkpoint.as_ref() else {
                return Err(ReceiptStoreError::Conflict(
                    "checkpoint presence diverged from verified head; run `chio receipt audit`"
                        .to_string(),
                ));
            };
            // Parse only the body. The cached head was signature-checked at
            // seed time, and we compare the exact signature text below.
            let persisted_body: KernelCheckpointBody = serde_json::from_str(&row.statement_json)?;
            let persisted_digest = chio_kernel_core::evidence_verify::checkpoint_body_sha256(&persisted_body)
                .map_err(checkpoint_error_to_receipt_store)?;
            let cached_digest = chio_kernel_core::evidence_verify::checkpoint_body_sha256(&cached.body)
                .map_err(checkpoint_error_to_receipt_store)?;
            if persisted_digest != cached_digest {
                return Err(ReceiptStoreError::Conflict(
                    "latest checkpoint diverged from verified head; run `chio receipt audit`"
                        .to_string(),
                ));
            }
            // Full-column tamper catch: the body digest above covers ONLY what
            // statement_json serializes. The kernel_checkpoints row also stores
            // batch_start_seq/batch_end_seq/tree_size/merkle_root/issued_at/
            // the signer key id as their own columns; any one of them corrupted out of
            // band (immutability trigger bypassed) while statement_json is
            // untouched would pass the digest check yet leave a signed-body-bound
            // column diverged. `ensure_checkpoint_columns_match_body` reconciles
            // every such column against the (signature-verified) signed body it
            // is meant to mirror. This is O(1) int/string equality over the one
            // already-read row without repeating signature verification.
            ensure_checkpoint_columns_match_body(&row, &persisted_body)?;
            // The `signature` column is the signature OVER the body, not a body
            // field, so it is not covered above; compare it against the cached
            // head, which was signature-verified at seed/catch-up time (O(1)
            // string equality, no crypto).
            if row.signature_hex != cached.signature.to_text() {
                return Err(ReceiptStoreError::Conflict(
                    "latest checkpoint signature column diverged from verified head; run `chio receipt audit`"
                        .to_string(),
                ));
            }
            // Recheck the latest checkpoint's transparency projection rows.
            // The body-digest / column / signature
            // checks above re-verify the `kernel_checkpoints` row on every
            // append, but the projection rows (`checkpoint_tree_heads`,
            // `checkpoint_predecessor_witnesses`,
            // `checkpoint_publication_metadata`) were validated only when this
            // checkpoint was first adopted (seed or catch-up). A projection row
            // tampered out of band (immutability guards momentarily absent, then
            // restored) while the checkpoint seq is UNCHANGED would otherwise be
            // trusted as verified until the next open/health/audit. Rechecking it
            // here closes that gap symmetrically with the per-append column
            // recheck: O(1) (three indexed single-row projection lookups plus an
            // O(1) derivation from the already-parsed checkpoint body, NO
            // batch/leaf scan and NO full-history walk), so the incremental
            // hot path stays flat per append. Fail-closed on any divergence.
            validate_checkpoint_projection_rows(connection, &row, cached, checkpoints)?;
            Ok(())
        }
        Some(row) => {
            catch_up_verified_head_to(connection, head, row.checkpoint_seq, trusted, checkpoints)
        }
    }
}

/// Verify and adopt checkpoints `head.checkpoint_seq()+1 ..= latest_seq`.
/// O(new checkpoints): each row is parsed (one signature check), predecessor-
/// linked to the cached head, range-checked against the claim log, AND its
/// transparency projection rows validated before it
/// advances the head. Used when another writer instance (second kernel on the
/// same file, operator CLI) legitimately extended the chain. In the single-
/// writer hot path the head is never behind, so this loop body does not run
/// (zero added per-append cost); each caught-up checkpoint is O(b) for its own
/// batch, never a full-history walk.
pub(super) fn catch_up_verified_head_to(
    connection: &Connection,
    head: &mut VerifiedHead,
    latest_seq: u64,
    trusted: &TrustedKernelKeys,
    checkpoints: &CheckpointKeys<'_>,
) -> Result<(), ReceiptStoreError> {
    let mut cursor = head.checkpoint_seq();
    // A checkpoint fully covered by a trusted archival watermark has had its
    // claim-log rows co-archived and deleted, so its Merkle range is served from
    // the archive exactly as the full chain walk exempts it. Without this the
    // incremental catch-up path would rebuild the deleted prefix from the live
    // claim log and fail: a stale writer that had not yet adopted a checkpoint
    // another handle archived could never catch up across the boundary, and its
    // next append would poison the head. Computed once for the caught-up span.
    let watermark = trusted_retention_watermark(connection, trusted, checkpoints)?;
    while cursor < latest_seq {
        let next_seq = cursor.checked_add(1).ok_or_else(|| {
            ReceiptStoreError::Conflict("claim-log sequence exhausted".to_owned())
        })?;
        let Some(row) = load_persisted_checkpoint_row(connection, next_seq)? else {
            return Err(ReceiptStoreError::Conflict(format!(
                "checkpoint chain gap at {next_seq} behind latest {latest_seq}; run `chio receipt audit`"
            )));
        };
        let checkpoint = parse_persisted_checkpoint_row(row.clone(), checkpoints)?;
        match head.latest_checkpoint.as_ref() {
            Some(predecessor) => {
                verify_trusted_checkpoint_predecessor(predecessor, &checkpoint, checkpoints)?;
            }
            None => validate_checkpoint_base(&checkpoint)?,
        }
        if checkpoint.body.batch_end_seq > watermark {
            validate_checkpoint_against_claim_log(connection, &checkpoint, trusted)?;
        }
        // Projection validation before adoption: the
        // catch-up path verified signature + predecessor + claim-log range but
        // not the transparency projection rows that full
        // `verify_checkpoint_chain_integrity` rejects. Adopting a checkpoint with
        // missing/divergent projection rows would advance `head.latest_checkpoint`
        // and let subsequent appends build on an audit-invalid chain. Validate ONLY
        // this adopted checkpoint's projection rows (O(b) for its batch, not full
        // history), fail closed on any divergence.
        validate_checkpoint_projection_rows(connection, &row, &checkpoint, checkpoints)?;
        // The adopted checkpoint's signed chain root must extend the verified
        // frontier before it becomes the head.
        head.chain_frontier = Some(advance_verified_checkpoint_chain_frontier(
            connection,
            head.chain_frontier.as_ref(),
            head.latest_checkpoint.as_ref(),
            &checkpoint,
            trusted,
            checkpoints,
        )?);
        head.latest_checkpoint = Some(checkpoint);
        cursor = next_seq;
    }
    Ok(())
}

pub(super) fn verified_next_range(
    connection: &rusqlite::Transaction<'_>,
    max_batch: u64,
    trusted: &TrustedKernelKeys,
    checkpoints: &CheckpointKeys<'_>,
) -> Result<Option<ReceiptCheckpointRange>, ReceiptStoreError> {
    let range = next_checkpoint_range_for_connection(connection, max_batch, trusted, checkpoints)?;
    if let Some(next) = &range {
        verify_reported_claim_range(connection, next.start_seq, next.end_seq, trusted)?;
    }
    Ok(range)
}

// Keep memory bounded even when the requested limit spans the full log.
// The caller's read transaction fixes the database snapshot across pages.
pub(super) fn verify_reported_claim_range(
    connection: &rusqlite::Transaction<'_>,
    start: u64,
    end: u64,
    trusted: &TrustedKernelKeys,
) -> Result<(), ReceiptStoreError> {
    const PAGE: u64 = 64;
    let mut first = start;
    loop {
        let last = end.min(first.saturating_add(PAGE - 1));
        load_claim_tree_canonical_bytes_range(connection, first, last, trusted)?;
        if last == end {
            return Ok(());
        }
        // last < end <= u64::MAX
        first = last + 1;
    }
}
