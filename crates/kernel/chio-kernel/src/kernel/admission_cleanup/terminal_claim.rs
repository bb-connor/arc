//! The caller authenticates the signed payload and supplies its original
//! pending action. A store row can corroborate that selection, never make it.
use super::{
    AdmissionCleanupAction, AdmissionCleanupActionCasOutcome, AdmissionCleanupActionClaimOutcome,
    AdmissionCleanupActionKind, AdmissionCleanupActionState, AdmissionOperation,
    AdmissionOperationStore, ChioKernel, KernelError, CLEANUP_CLAIM_LEASE_MS,
};

impl ChioKernel {
    /// Run store and authority checks in `prepare` while holding the claim.
    /// `publish` receives the exact expected ACK and a lease check to call
    /// immediately before writing, after any store or observer callbacks.
    /// A live competing lease leaves both callbacks uncalled.
    pub(in crate::kernel) fn claim_and_publish_terminal_receipt(
        &self,
        store: &dyn AdmissionOperationStore,
        operation: &AdmissionOperation,
        expected: &AdmissionCleanupAction,
        prepare: impl FnOnce() -> Result<(), KernelError>,
        publish: impl FnOnce(
            &AdmissionCleanupAction,
            &mut dyn FnMut() -> Result<(), KernelError>,
        ) -> Result<(), KernelError>,
    ) -> Result<bool, KernelError> {
        TerminalOutbox {
            store,
            operation,
            expected,
        }
        .run(|| Ok(self.read_authority_time()?.get()), prepare, publish)
    }
}

struct TerminalOutbox<'a> {
    store: &'a dyn AdmissionOperationStore,
    operation: &'a AdmissionOperation,
    expected: &'a AdmissionCleanupAction,
}

fn changed() -> KernelError {
    KernelError::Internal("terminal receipt operation, action or claim changed".into())
}

impl TerminalOutbox<'_> {
    fn read(&self) -> Result<AdmissionCleanupAction, KernelError> {
        let id = self.operation.operation_id();
        if self.store.load(id)?.as_ref() != Some(self.operation) {
            return Err(changed());
        }
        let mut actions = self
            .store
            .load_cleanup_actions(id)?
            .into_iter()
            .filter(|item| item.kind() == AdmissionCleanupActionKind::TerminalReceipt);
        let action = actions.next().ok_or_else(changed)?;
        if actions.next().is_some()
            || action.action_id() != self.expected.action_id()
            || action.operation_id() != id
            || action.request_binding_hash() != self.operation.request_binding_hash()
            || action.payload_hash() != self.expected.payload_hash()
            || action.payload_json() != self.expected.payload_json()
            || action.last_error().is_some()
        {
            return Err(changed());
        }
        // Pending starts at zero. Each claim advances once, as does ACK.
        match action.state() {
            AdmissionCleanupActionState::Pending if &action == self.expected => {}
            AdmissionCleanupActionState::Claimed if action.version() >= 1 => {}
            AdmissionCleanupActionState::Completed if action.version() >= 2 => {}
            _ => return Err(changed()),
        }
        Ok(action)
    }

    fn require_retained(&self, expected: &AdmissionCleanupAction) -> Result<(), KernelError> {
        if &self.read()? != expected {
            return Err(changed());
        }
        Ok(())
    }

    fn run(
        &self,
        mut now: impl FnMut() -> Result<u64, KernelError>,
        prepare: impl FnOnce() -> Result<(), KernelError>,
        publish: impl FnOnce(
            &AdmissionCleanupAction,
            &mut dyn FnMut() -> Result<(), KernelError>,
        ) -> Result<(), KernelError>,
    ) -> Result<bool, KernelError> {
        if !self.operation.state().is_terminal()
            || self.expected.kind() != AdmissionCleanupActionKind::TerminalReceipt
            || self.expected.state() != AdmissionCleanupActionState::Pending
            || self.expected.version() != 0
            || self.expected.last_error().is_some()
            || self.expected.operation_id() != self.operation.operation_id()
            || self.expected.request_binding_hash() != self.operation.request_binding_hash()
        {
            return Err(changed());
        }
        let previous = self.read()?;
        if previous.state() == AdmissionCleanupActionState::Completed {
            return Ok(true);
        }
        let start = now()?;
        if previous
            .claim_deadline_unix_ms()
            .is_some_and(|end| start < end)
        {
            self.require_retained(&previous)?;
            return Ok(false);
        }
        let deadline = start.checked_add(CLEANUP_CLAIM_LEASE_MS).ok_or_else(|| {
            KernelError::Internal("terminal receipt claim deadline overflowed".into())
        })?;
        let token = uuid::Uuid::now_v7().to_string();
        let claim = previous.claim_checked(token.clone(), start, deadline)?;
        // Preflight the acknowledgement version before any publication.
        let completed = claim.acknowledge_checked()?;
        match self
            .store
            .claim_cleanup_action(previous.action_id(), &token, start, deadline)?
        {
            AdmissionCleanupActionClaimOutcome::Claimed(row) if row == claim => {}
            AdmissionCleanupActionClaimOutcome::Busy(row)
                if row.state() == AdmissionCleanupActionState::Claimed
                    && row.version() > previous.version()
                    && row.claim_token() != Some(token.as_str())
                    && row.claim_deadline_unix_ms().is_some_and(|end| start < end) =>
            {
                self.require_retained(&row)?;
                return Ok(false);
            }
            AdmissionCleanupActionClaimOutcome::Completed(row)
                if row.state() == AdmissionCleanupActionState::Completed
                    && row.version() > previous.version() =>
            {
                self.require_retained(&row)?;
                return Ok(true);
            }
            _ => return Err(changed()),
        }

        let mut last_sample = Some(start);
        let mut check_live = || {
            // Only a successful observation restores the lower bound. A
            // failed check inside publication must also bar a later ACK.
            let earliest = last_sample.take().ok_or_else(changed)?;
            self.require_retained(&claim)?;
            let sampled = now()?;
            if !(earliest..deadline).contains(&sampled) {
                return Err(KernelError::Internal(
                    "terminal receipt claim expired or clock regressed".into(),
                ));
            }
            last_sample = Some(sampled);
            Ok(())
        };
        check_live()?;
        prepare()?;
        // Preparation may have consumed the lease or let another worker
        // acquire it. Check again before entering publication.
        check_live()?;
        // The durable append may succeed even when its result or a later
        // observer callback is lost. Leave uncertain work leased for recovery.
        publish(&completed, &mut check_live)?;
        check_live()?;
        match self
            .store
            .acknowledge_cleanup_action(claim.action_id(), claim.version(), &token)
        {
            Ok(
                AdmissionCleanupActionCasOutcome::Applied(row)
                | AdmissionCleanupActionCasOutcome::Conflict(row),
            ) if row == completed => {}
            Ok(_) => return Err(changed()),
            // A lost ACK response is resolved only by the exact next row.
            Err(error) => {
                if self.require_retained(&completed).is_err() {
                    return Err(error.into());
                }
                return Ok(true);
            }
        }
        self.require_retained(&completed)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests;
