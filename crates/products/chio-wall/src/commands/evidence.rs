//! Receipt store and signed evidence package production.

use std::sync::Arc;

use super::*;
use chio_control_plane::evidence_export::EvidenceExportAuthorities;
use chio_kernel_core::evidence_verify::CheckpointSigner;

pub(super) fn create_chio_wall_receipt_db(
    receipt_db_path: &Path,
    authorities: &ExportAuthorities,
    authorization_context: &ChioWallAuthorizationContext,
    guard_outcome: &ChioWallGuardOutcome,
    denied_access_record: &ChioWallDeniedAccessRecord,
    policy_snapshot: &ChioWallPolicySnapshot,
) -> Result<(), CliError> {
    let store = SqliteReceiptStore::open(receipt_db_path, authorities.receipt_trust.clone())?;
    let capability = chio_wall_capability_with_id(
        "cap-chio-wall-1",
        &authorities.subject,
        &authorities.capability,
    )?;
    let receipt = chio_wall_receipt(
        authorization_context,
        guard_outcome,
        denied_access_record,
        policy_snapshot,
        &capability.body().id,
        &authorities.receipt,
    )?;
    let seq = store.append_chio_receipt_returning_seq(&receipt)?;
    let canonical = store.receipts_canonical_bytes_range(seq, seq)?;
    let checkpoint = build_checkpoint(
        1,
        seq,
        seq,
        &canonical
            .into_iter()
            .map(|(_, bytes)| bytes)
            .collect::<Vec<_>>(),
        CheckpointSigner::new(&authorities.checkpoint)?,
    )?;
    store.store_checkpoint(&checkpoint)?;
    Ok(())
}

pub(super) fn write_chio_evidence_package(
    output: &Path,
    authorities: &ExportAuthorities,
    authorization_context: &ChioWallAuthorizationContext,
    guard_outcome: &ChioWallGuardOutcome,
    denied_access_record: &ChioWallDeniedAccessRecord,
    policy_snapshot: &ChioWallPolicySnapshot,
) -> Result<(), CliError> {
    let receipt_staging = tempfile::tempdir()?;
    let receipt_db_path = receipt_staging.path().join("chio-wall-receipts.sqlite3");
    let chio_evidence_dir = output.join("chio-evidence");

    create_chio_wall_receipt_db(
        &receipt_db_path,
        authorities,
        authorization_context,
        guard_outcome,
        denied_access_record,
        policy_snapshot,
    )?;

    // Stored receipts and checkpoints verify against the registered pins. The
    // commitment signer must separately match its own registered Receipt pin.
    evidence_export::cmd_evidence_export(
        &chio_evidence_dir,
        None,
        None,
        None,
        None,
        None,
        true,
        None,
        None,
        false,
        Some(&receipt_db_path),
        None,
        None,
        EvidenceExportAuthorities {
            signer: Arc::clone(&authorities.receipt),
            signer_pin: &authorities.receipt_pin,
            receipt_trust: &authorities.receipt_trust,
            checkpoint_keys: std::slice::from_ref(&authorities.checkpoint_pin),
        },
    )?;

    let _ = fs::remove_file(receipt_db_path);
    Ok(())
}
