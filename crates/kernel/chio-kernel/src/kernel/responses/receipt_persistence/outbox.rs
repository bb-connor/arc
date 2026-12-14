//! Publish the signed envelope retained by a terminal cleanup claim.

use super::*;
use chio_core_types::crypto::PublicKey;

#[cfg(test)]
mod tests;

fn conflict() -> KernelError {
    KernelError::DurableAdmission(
        "terminal outbox receipt conflicts with retained signed evidence".into(),
    )
}

/// Select from the original installation, never from the outbox payload.
fn verify_original<'a>(
    original: &'a KernelAuthoritySnapshot,
    receipt: &ChioReceipt,
) -> Result<&'a PublicKey, KernelError> {
    let slots = original.authorities();
    let frozen = slots
        .freeze(AuthorityRole::Receipt)
        .map_err(|error| KernelError::ReceiptSigningFailed(error.to_string()))?;
    let key = frozen.original_receipt_key(slots).ok_or_else(conflict)?;
    if receipt.signer != frozen.key_id()
        || !original.matches_active_key(AuthorityRole::Receipt, key)
        || !receipt
            .verify_signature(key)
            .map_err(|error| KernelError::ReceiptSigningFailed(error.to_string()))?
    {
        return Err(KernelError::ReceiptSigningFailed(
            "terminal outbox receipt does not verify under the original Receipt slot".into(),
        ));
    }
    Ok(key)
}

/// Before submitting, absence and exact replay both need corroboration from
/// the append-only log. A lookup miss alone cannot authorize another append.
fn retained_outbox_receipt_present(
    store: &dyn ReceiptStore,
    receipt: &ChioReceipt,
    key: &PublicKey,
) -> Result<bool, KernelError> {
    let row = store.load_retained_chio_receipt(&receipt.id)?;
    let commitment = store.load_retained_chio_receipt_commitment(&receipt.id)?;
    match (row, commitment) {
        (None, None) => Ok(false),
        (Some(row), Some(commitment)) => {
            let canonical = chio_core::canonical::canonical_json_bytes(receipt)
                .map_err(|error| KernelError::DurableAdmission(error.to_string()))?;
            if !receipts_match(&row, receipt)?
                || commitment.receipt_id != receipt.id
                || commitment.kernel_key.id() != key.id()
                || commitment.kernel_key.as_bytes() != key.as_bytes()
                || commitment.receipt_sha256 != chio_core::crypto::sha256_hex(&canonical)
            {
                return Err(conflict());
            }
            Ok(true)
        }
        _ => Err(conflict()),
    }
}

impl ChioKernel {
    /// The caller holds the original-use permit and the authenticated cleanup
    /// claim through publication and acknowledgement. Never sign on replay.
    pub(in crate::kernel) fn record_terminal_outbox_receipt(
        &self,
        original: &KernelAuthoritySnapshot,
        receipt: &ChioReceipt,
        check_claim: &mut dyn FnMut() -> Result<(), KernelError>,
    ) -> Result<(), KernelError> {
        if !std::ptr::eq(self.authority_snapshot().as_ref(), original) {
            return Err(KernelError::DurableAdmission(
                "terminal outbox authority is not the installed original".into(),
            ));
        }
        let key = verify_original(original, receipt)?;
        let mut check = PublicationCheck::Outbox(check_claim);
        check.recheck()?;
        // Rank 1 (revocation) then rank 2 (exclusive receipt barrier).
        // Keep absence and append serialized. Recursive publication on this
        // kernel is refused by rank. A check must not publish on another kernel.
        let transition = self.lock_receipt_publication(true)?;
        check.recheck()?;
        let present = match self.receipt_store.as_deref() {
            Some(store) => read_history(|| {
                // A previous timeout can still own a queued write. Flush the
                // store directly under this barrier before deciding absence.
                store.flush_receipt_writes_with_timeout(
                    self.config.deadlines.receipt_append_budget(),
                )?;
                retained_outbox_receipt_present(store, receipt, key)
            })?,
            None => {
                if !self.config.allow_ephemeral_receipt_log
                    || self.requires_web3_evidence()
                    || self.settlement_observer.is_some()
                {
                    return Err(KernelError::DurableAdmission(
                        "terminal outbox requires a durable receipt store".into(),
                    ));
                }
                self.local_outbox_receipt_present(receipt)?
            }
        };
        if present {
            drop(transition);
            check.recheck()?;
            // Neither the signed row nor its log commitment proves a previous
            // trace delivery or settlement seed. Keep the claim pending.
            if self.runtime_trace_observer.is_some() || self.settlement_observer.is_some() {
                return Err(KernelError::DurableAdmission(
                    "terminal outbox lacks proof of previous receipt delivery".into(),
                ));
            }
            return Ok(());
        }

        // Keep an entered append failure as ReceiptAppendOutcomeUnknown.
        // Only a positive acknowledgement can reach projection and delivery.
        let committed = self.append_checked_receipt_during_trace_transition(
            receipt,
            &transition,
            true,
            false,
            &mut check,
        )?;
        // The acknowledged commit is independent of this retained-row
        // readback. Its checkpoint may only become available later.
        let exact = match self.receipt_store.as_deref() {
            Some(store) => read_history(|| {
                let row = store
                    .load_retained_chio_receipt(&receipt.id)?
                    .ok_or_else(conflict)?;
                receipts_match(&row, receipt)
            })?,
            None => self.local_outbox_receipt_present(receipt)?,
        };
        if !exact {
            return Err(conflict());
        }
        // The append and independent readback can both outlive the claim.
        // Never enter the projection mutex with an unchecked owner.
        check.recheck()?;
        let committed = self.project_checked_receipt_during_trace_transition(
            receipt,
            committed,
            &transition,
            &check,
        );
        drop(transition);
        self.finish_checked_receipt_delivery(original, receipt, committed, &mut check)
    }

    fn local_outbox_receipt_present(&self, receipt: &ChioReceipt) -> Result<bool, KernelError> {
        let log = self.receipt_log.lock().map_err(|_| conflict())?;
        self.inspect_local_outbox_receipt(&log, receipt)
    }

    // No callbacks under this lock. A writer or reader that wins the lock
    // after our claim check leaves the attempt pending for a later retry.
    pub(super) fn append_unseen_local_outbox_receipt(
        &self,
        receipt: &ChioReceipt,
    ) -> Result<(), KernelError> {
        let mut log = self.receipt_log.try_lock().map_err(|_| conflict())?;
        if self.inspect_local_outbox_receipt(&log, receipt)? {
            return Err(conflict());
        }
        log.append(receipt.clone());
        Ok(())
    }

    fn inspect_local_outbox_receipt(
        &self,
        log: &crate::kernel::ReceiptLog,
        receipt: &ChioReceipt,
    ) -> Result<bool, KernelError> {
        let capacity = log.ring.capacity();
        if capacity != self.config.memory_budget.receipt_mirror_capacity {
            return Err(conflict());
        }
        let mut matching = log.iter().filter(|row| row.id == receipt.id);
        let Some(row) = matching.next() else {
            // Append-only rings never shrink. Once full, a miss cannot
            // distinguish a fresh receipt from an evicted prior append.
            if log.len() >= capacity {
                return Err(KernelError::DurableAdmission(
                    "terminal outbox cannot prove absence in a full local receipt log".into(),
                ));
            }
            return Ok(false);
        };
        if matching.next().is_some() || !receipts_match(row, receipt)? {
            return Err(conflict());
        }
        Ok(true)
    }
}

// Catch inside the publication guard so a failed store read cannot poison it.
fn read_history(read: impl FnOnce() -> Result<bool, KernelError>) -> Result<bool, KernelError> {
    catch_unwind(AssertUnwindSafe(read))
        .map_err(|_| KernelError::Internal("terminal outbox receipt readback panicked".into()))?
}
