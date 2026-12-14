//! Compensation may finish a staged denial only. The cancellation must
//! already exist, even when the approval journal records a completed ACK.
use super::{
    bound_approval_action, parse_cleanup_payload, ActiveResponseApprovalCleanupPayload,
    AdmissionCleanupAction as Action, AdmissionCleanupActionCasOutcome as Ack,
    AdmissionCleanupActionClaimOutcome as Claim, AdmissionCleanupActionKind as Kind,
    AdmissionCleanupActionState as State, AdmissionDispatchState, AdmissionOperation,
    AdmissionOperationKind, AdmissionOperationState as Op, AdmissionOperationStore,
    ApprovalCleanupPayload, ApprovalSetReservationInput, ApprovalStore, ChioKernel, KernelError,
    APPROVAL_CLEANUP_SCHEMA, CLEANUP_CLAIM_LEASE_MS,
};
use crate::kernel::approval_cleanup::require_cancelled_governed_approval;

fn changed() -> KernelError {
    KernelError::Internal("governed compensation operation, approval or receipt changed".into())
}

// Only the claim and its acknowledgement can advance. In particular, a
// completed participant retains the complete original pending payload.
fn retains(current: &Action, previous: &Action) -> bool {
    if current == previous {
        return true;
    }
    current.kind() == previous.kind()
        && current.operation_id() == previous.operation_id()
        && current.request_binding_hash() == previous.request_binding_hash()
        && current.action_id() == previous.action_id()
        && current.payload_hash() == previous.payload_hash()
        && current.payload_json() == previous.payload_json()
        && current.last_error().is_none()
        && previous.state() != State::Completed
        && current.version() > previous.version()
        && match current.state() {
            State::Pending => false,
            State::Claimed => current.version() >= 1,
            State::Completed => current.version() >= 2,
        }
}

#[derive(PartialEq, Eq)]
struct Participants {
    approval: Action,
    receipt: Action,
}

impl Participants {
    fn select(operation: &AdmissionOperation, rows: Vec<Action>) -> Result<Self, KernelError> {
        let [mut approval, mut receipt]: [Action; 2] = rows.try_into().map_err(|_| changed())?;
        if approval.kind() == Kind::TerminalReceipt {
            std::mem::swap(&mut approval, &mut receipt);
        }
        if operation.kind() != AdmissionOperationKind::GovernedActiveResponse
            || operation.dispatch_state() != AdmissionDispatchState::NotStarted
            || approval.kind() != Kind::Approval
            || receipt.kind() != Kind::TerminalReceipt
            || [&approval, &receipt].iter().any(|row| {
                row.operation_id() != operation.operation_id()
                    || row.request_binding_hash() != operation.request_binding_hash()
                    || row.last_error().is_some()
                    || match row.state() {
                        State::Pending => row.version() != 0,
                        State::Claimed => row.version() == 0,
                        State::Completed => row.version() < 2,
                    }
            })
        {
            return Err(changed());
        }
        match operation.state() {
            Op::CompensationPending if receipt.state() == State::Pending => {}
            Op::CompensatedBeforeDispatch if approval.state() == State::Completed => {}
            _ => return Err(changed()),
        }
        Ok(Self { approval, receipt })
    }

    fn load(
        store: &dyn AdmissionOperationStore,
        operation: &AdmissionOperation,
    ) -> Result<Self, KernelError> {
        let id = operation.operation_id();
        let rows = store.load_cleanup_actions(id)?;
        if store.load(id)?.as_ref() != Some(operation) {
            return Err(changed());
        }
        Self::select(operation, rows)
    }

    fn approval_set(
        &self,
        operation: &AdmissionOperation,
    ) -> Result<ApprovalSetReservationInput, KernelError> {
        let payload: ActiveResponseApprovalCleanupPayload = parse_cleanup_payload(&self.approval)?;
        // Rebuilding commits the schema, operation ID, full anchor, deadlines
        // and members. A same-hash set alone cannot select an action.
        let expected =
            bound_approval_action(operation, &payload.dispatch_anchor, &payload.approval_set)?;
        if !retains(&self.approval, &expected) {
            return Err(changed());
        }
        Ok(payload.approval_set)
    }
}

struct Compensation<'a> {
    store: &'a dyn AdmissionOperationStore,
    approvals: Option<&'a dyn ApprovalStore>,
    rows: Participants,
    set: ApprovalSetReservationInput,
}

impl<'a> Compensation<'a> {
    fn load(
        store: &'a dyn AdmissionOperationStore,
        approvals: Option<&'a dyn ApprovalStore>,
        operation: &AdmissionOperation,
    ) -> Result<Self, KernelError> {
        let rows = Participants::load(store, operation)?;
        let set = rows.approval_set(operation)?;
        let work = Self {
            store,
            approvals,
            rows,
            set,
        };
        work.check(operation)?;
        Ok(work)
    }

    fn check(&self, operation: &AdmissionOperation) -> Result<(), KernelError> {
        require_cancelled_governed_approval(self.approvals, operation, &self.set)?;
        if Participants::load(self.store, operation)? != self.rows {
            return Err(changed());
        }
        // Journal reads are adapter callbacks too. A changed authority
        // must be caught before this check can authorize a transition.
        require_cancelled_governed_approval(self.approvals, operation, &self.set)
    }

    // This path never abandons an uncertain claim, recreates a reservation
    // or attempts cancellation. Expiry lets another worker recheck the row.
    fn complete_approval(
        &mut self,
        operation: &AdmissionOperation,
        mut now: impl FnMut() -> Result<u64, KernelError>,
        confirm: impl FnOnce(ApprovalCleanupPayload) -> Result<(), KernelError>,
    ) -> Result<bool, KernelError> {
        if self.rows.approval.state() == State::Completed {
            self.check(operation)?;
            return Ok(true);
        }
        let start = now()?;
        self.check(operation)?;
        let previous = &self.rows.approval;
        if previous
            .claim_deadline_unix_ms()
            .is_some_and(|end| start < end)
        {
            return Ok(false);
        }
        let end = start
            .checked_add(CLEANUP_CLAIM_LEASE_MS)
            .ok_or_else(changed)?;
        let token = uuid::Uuid::now_v7().to_string();
        let claim = previous.claim_checked(token.clone(), start, end)?;
        let completed = claim.acknowledge_checked()?;
        match self
            .store
            .claim_cleanup_action(previous.action_id(), &token, start, end)?
        {
            Claim::Claimed(row) if row == claim => self.rows.approval = claim,
            Claim::Busy(row)
                if retains(&row, previous)
                    && row.version() > previous.version()
                    && row.state() == State::Claimed
                    && row.claim_token() != Some(token.as_str())
                    && row
                        .claim_deadline_unix_ms()
                        .is_some_and(|deadline| start < deadline) =>
            {
                self.rows.approval = row;
                self.check(operation)?;
                return Ok(false);
            }
            Claim::Completed(row) if retains(&row, previous) && row.state() == State::Completed => {
                self.rows.approval = row;
                self.check(operation)?;
                return Ok(true);
            }
            _ => return Err(changed()),
        }
        self.check(operation)?;
        confirm(ApprovalCleanupPayload {
            schema: APPROVAL_CLEANUP_SCHEMA.to_owned(),
            operation_id: operation.operation_id().to_owned(),
            approval_set: self.set.clone(),
        })?;
        if !(start..end).contains(&now()?) {
            return Err(changed());
        }
        self.check(operation)?;
        let claim = &self.rows.approval;
        match self
            .store
            .acknowledge_cleanup_action(claim.action_id(), claim.version(), &token)?
        {
            Ack::Applied(row) | Ack::Conflict(row) if row == completed => {}
            _ => return Err(changed()),
        }
        self.rows.approval = completed;
        self.check(operation)?;
        Ok(true)
    }

    fn publication_finished(&mut self, terminal: &AdmissionOperation) -> Result<bool, KernelError> {
        let current = Participants::load(self.store, terminal)?;
        if current.approval != self.rows.approval || !retains(&current.receipt, &self.rows.receipt)
        {
            return Err(changed());
        }
        self.rows = current;
        self.check(terminal)?;
        Ok(self.rows.receipt.state() == State::Completed)
    }
}

impl ChioKernel {
    /// The signed receipt must independently authenticate this exact ID.
    pub(in crate::kernel) fn require_governed_compensation_tombstone(
        &self,
        operation_store: &dyn AdmissionOperationStore,
        approval_store: Option<&dyn ApprovalStore>,
        operation: &AdmissionOperation,
    ) -> Result<String, KernelError> {
        let work = Compensation::load(operation_store, approval_store, operation)?;
        if work.rows.approval.state() != State::Completed {
            return Err(changed());
        }
        Ok(work.rows.approval.action_id().to_owned())
    }

    pub(super) fn recover_governed_compensation(
        &self,
        operation_store: &dyn AdmissionOperationStore,
        approval_store: Option<&dyn ApprovalStore>,
        operation: &AdmissionOperation,
    ) -> Result<bool, KernelError> {
        let mut work = Compensation::load(operation_store, approval_store, operation)?;
        let approval_action_id = work.rows.approval.action_id().to_owned();
        let verify = || {
            self.require_signed_governed_compensation(
                operation_store,
                operation,
                &approval_action_id,
            )
        };
        verify()?;
        work.check(operation)?;
        if operation.state() == Op::CompensatedBeforeDispatch {
            self.recover_terminal_receipt_outboxes_progress(
                operation_store,
                AdmissionOperationKind::GovernedActiveResponse,
                Some(operation.coordinator_authority_id()),
                approval_store,
            )?;
            // The inventory can omit this operation or contain a busy peer.
            // Only this operation's own exact receipt establishes completion.
            return work.publication_finished(operation);
        }
        if !work.complete_approval(
            operation,
            || Ok(self.read_authority_time()?.get()),
            |payload| {
                self.execute_approval_cleanup(approval_store, operation, payload)?;
                verify()
            },
        )? {
            return Ok(false);
        }
        let expected = operation.transition_checked(
            Op::CompensatedBeforeDispatch,
            AdmissionDispatchState::NotStarted,
            operation.coordinator_lease_epoch(),
            operation.last_error().map(ToOwned::to_owned),
        )?;
        work.check(operation)?;
        let terminal = self.finalize_staged_compensation_terminal_receipt(
            operation_store,
            operation,
            approval_store,
        )?;
        if terminal != expected {
            return Err(changed());
        }
        work.publication_finished(&terminal)
    }
}

#[cfg(test)]
mod tests;
