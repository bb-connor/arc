//! Revalidate a terminal claim at the boundaries of publication and delivery.

use super::*;

/// Direct publishers retain their existing semantics. Only the outbox has
/// a cleanup claim, supplied by its original owner for this attempt.
pub(super) enum PublicationCheck<'a> {
    Direct,
    Outbox(&'a mut dyn FnMut() -> Result<(), KernelError>),
}

impl PublicationCheck<'_> {
    /// Invoke only outside clock, projection and local log mutexes. A panic
    /// must not poison the receipt barrier or be mistaken for a store write.
    pub(super) fn recheck(&mut self) -> Result<(), KernelError> {
        match self {
            Self::Direct => Ok(()),
            Self::Outbox(check) => catch_unwind(AssertUnwindSafe(check)).map_err(|_| {
                KernelError::Internal("terminal outbox claim check panicked".into())
            })?,
        }
    }
}

impl ChioKernel {
    pub(in crate::kernel) fn finish_record_chio_receipt(
        &self,
        original: &KernelAuthoritySnapshot,
        receipt: &ChioReceipt,
        committed: ReceiptCommit,
    ) -> Result<(), KernelError> {
        self.finish_checked_receipt_delivery(
            original,
            receipt,
            committed,
            &mut PublicationCheck::Direct,
        )
    }

    pub(super) fn finish_checked_receipt_delivery(
        &self,
        original: &KernelAuthoritySnapshot,
        receipt: &ChioReceipt,
        committed: ReceiptCommit,
        check: &mut PublicationCheck<'_>,
    ) -> Result<(), KernelError> {
        // The caller has released the publication barrier before any observer.
        check.recheck()?;
        let settlement = self.finish_receipt_trace(receipt, committed)?;
        check.recheck()?;
        let Some((receipt_id, visible_at_ms)) = settlement else {
            return Ok(());
        };
        crate::kernel::security_dispatch::receipt_delivery(
            &receipt_id,
            ReceiptDeliveryStep::Settlement,
            || self.finish_receipt_settlement(original, receipt, visible_at_ms, check),
        )?;
        check.recheck()
    }

    /// Audit publication has no authority to claim a settlement attempt.
    pub(in crate::kernel) fn finish_record_chio_receipt_without_settlement(
        &self,
        receipt: &ChioReceipt,
        committed: ReceiptCommit,
    ) -> Result<(), KernelError> {
        if let Some((receipt_id, _)) = self.finish_receipt_trace(receipt, committed)? {
            return Err(KernelError::DeliveryFailedAfterReceipt {
                receipt_id,
                step: ReceiptDeliveryStep::Settlement,
                source: Box::new(KernelError::Internal(
                    "audit receipt unexpectedly scheduled settlement".into(),
                )),
            });
        }
        Ok(())
    }

    /// Deliver the trace before returning any settlement work seeded by append.
    fn finish_receipt_trace(
        &self,
        receipt: &ChioReceipt,
        committed: ReceiptCommit,
    ) -> Result<Option<(String, u64)>, KernelError> {
        let ReceiptCommit {
            receipt_id,
            projected,
            trace_source_sequence,
            settlement_visible_at_ms,
        } = committed;
        if !projected {
            return Ok(None);
        }
        if let Some(source_sequence) =
            trace_source_sequence.map_err(|source| KernelError::DeliveryFailedAfterReceipt {
                receipt_id: receipt_id.clone(),
                step: ReceiptDeliveryStep::Trace,
                source: Box::new(source),
            })?
        {
            crate::kernel::security_dispatch::receipt_delivery(
                &receipt_id,
                ReceiptDeliveryStep::Trace,
                || {
                    self.observe_runtime_trace(RuntimeTraceEvent::ReceiptAppended {
                        source_sequence,
                        receipt: Box::new(receipt.clone()),
                    });
                    Ok(())
                },
            )?;
        }
        Ok(settlement_visible_at_ms.map(|visible_at_ms| (receipt_id, visible_at_ms)))
    }

    fn finish_receipt_settlement(
        &self,
        original: &KernelAuthoritySnapshot,
        receipt: &ChioReceipt,
        next_visible_at_ms: u64,
        check: &mut PublicationCheck<'_>,
    ) -> Result<(), KernelError> {
        let Some(runtime) = self.settlement_observer.as_ref() else {
            return Ok(());
        };
        let claim_now_ms = self.read_authority_time()?.get().max(next_visible_at_ms);
        check.recheck()?;
        let claim = match runtime.claim_receipt(&receipt.id, receipt.timestamp, claim_now_ms) {
            Ok(Some(claim)) => claim,
            Ok(None) => {
                // The attempt row this transaction seeded is already leased or in
                // an unexpected state. It stays due for a later claim, so surface
                // the miss rather than dropping it silently.
                crate::settlement_routing::record_unresolved_claim_missed(&receipt.id);
                return Ok(());
            }
            Err(error) => {
                crate::settlement_routing::record_unresolved_claim_failure(&receipt.id, &error);
                return Ok(());
            }
        };
        let idempotency_key = chio_settle::SettlementIdempotencyKey {
            receipt_id: claim.receipt_id.clone(),
            row_version: claim.row_version,
        };
        // If the terminal owner changed during the settlement claim, leave
        // the attempt leased for reconciliation without invoking a new hook.
        check.recheck()?;
        let status = self.run_settlement_observer(original, receipt, &idempotency_key);
        // A hook that ran may already have had an effect. Record its actual
        // outcome before the final terminal claim check.
        runtime.record_claimed_status(
            &claim,
            &status,
            self.read_authority_time()?.get().max(claim_now_ms),
        );
        Ok(())
    }
}
