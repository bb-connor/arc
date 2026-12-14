//! Nonce preparation, capture and terminalization inside the owning transaction.

use super::*;

impl SqliteAdmissionOperationStore {
    pub(in crate::admission_operation_store) fn prepare_nonce_capture(
        &self,
        command: &AdmissionOperationCommand,
        now: u64,
    ) -> Result<AdmissionCommandResult, AdmissionOperationStoreError> {
        if command.next_state() != Some(AdmissionOperationState::CapturePending)
            || !command
                .attachments()
                .iter()
                .all(|attachment| matches!(attachment, AdmissionAttachment::DispatchLaunch(_)))
            || command.last_error().is_some()
            || command.terminal_replay().is_some()
        {
            return Err(invariant(
                "nonce capture preparation requires its exact command",
            ));
        }
        let lease = command.recovery_lease();
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection, Some(lease.store_fence()))?;
        verify_trusted_time(&transaction, now, &self.serving_owner)?;
        let stored = load_by_operation_id_tx(
            &transaction,
            command.operation_id(),
            self.original_authorities(),
        )?
        .ok_or(AdmissionOperationStoreError::NotFound)?;
        ensure_no_reserved_terminal_stage(&transaction, command.operation_id())?;
        qualify_generic_channel_command(&transaction, &stored.operation, command)?;
        verify_stored_recovery_claim(
            &transaction,
            &self.serving_owner,
            &stored,
            lease.untrusted_claim(),
            now,
            lease.store_fence(),
        )?;
        let requirements = stored.operation.binding().participant_requirements();
        if !requirements.execution_nonce
            || !requirements.budget_capture
            || !matches!(
                stored.operation.state(),
                AdmissionOperationState::ReadyToDispatch | AdmissionOperationState::CapturePending
            )
        {
            return Err(invariant(
                "nonce capture preparation has no ready nonce participant",
            ));
        }
        let fresh = fresh_nonce(
            &transaction,
            &stored.operation,
            lease,
            now,
            &self.serving_owner,
        )?;
        crate::budget_store::verify_nonce_budget_phase_tx(
            &transaction,
            &stored.operation,
            crate::budget_store::NonceBudgetPhase::Authorized,
        )
        .map_err(|error| invariant(error.to_string()))?;
        let result = stored.operation.apply_command(command, now)?;
        let AdmissionCommandResult::Applied(updated) = result else {
            transaction.commit().map_err(sqlite_error)?;
            drop(fresh);
            return Ok(result);
        };
        let digest = history::preparation_digest(&fresh.nonce, &updated, now)?;
        participant::advance_participant_bound_operation_tx(
            &transaction,
            &self.serving_owner,
            &stored.operation,
            lease,
            &updated,
            &digest,
            now,
        )?;
        history::insert(
            &transaction,
            &updated,
            history::Phase::CapturePending,
            Some(&digest),
            now,
        )?;
        verify_reservation(&transaction, &updated, self.original_authorities())?;
        fresh.check_before_commit(&transaction, &stored.operation, now, &self.serving_owner)?;
        self.commit_write(transaction)?;
        drop(fresh);
        self.sync_after_write(&connection)?;
        Ok(AdmissionCommandResult::Applied(updated))
    }
}

/// Keep the original Dispatch grant and approval together until the physical
/// transaction finishes. Exact historical replay never produces this guard.
pub(in crate::admission_operation_store) struct FreshNonce {
    nonce: AdmissionExecutionNonceReservationV1,
    _dispatch: OriginalAdmissionAuthority,
    threshold: Option<threshold_approval::ReservedThresholdApproval>,
}

impl FreshNonce {
    pub(in crate::admission_operation_store) fn check_before_commit(
        &self,
        transaction: &Transaction<'_>,
        operation: &AdmissionOperationV1,
        now: u64,
        owner: &SqliteServingOwner,
    ) -> Result<(), AdmissionOperationStoreError> {
        check_approval_before_commit(transaction, operation, self.threshold.as_ref(), now, owner)
    }
}

fn fresh_nonce(
    transaction: &Transaction<'_>,
    operation: &AdmissionOperationV1,
    lease: &AdmissionRecoveryLease,
    now: u64,
    owner: &SqliteServingOwner,
) -> Result<FreshNonce, AdmissionOperationStoreError> {
    let validation_time = schema::authority_validation_time(transaction, now, owner)?;
    let authorities = owner.original_authorities();
    let authority = checked_authority(operation, AdmissionAuthorityUse::Fresh, authorities)?;
    require_claimant(&authority, lease.claimant_id())?;
    let nonce = verify_reservation(transaction, operation, authorities)?
        .ok_or_else(|| invariant("nonce capture lost its durable reservation"))?;
    nonce.require_operation_bound_profile()?;
    if issuance::verify(transaction, operation, authorities)?.is_none() {
        return Err(invariant("nonce capture requires durable issuance"));
    }
    super::super::nonce_preflight::verify_issued_cleanup(transaction, operation, None)?;
    let original = retained_request::load_retained_request_tx(transaction, operation)?
        .ok_or_else(|| invariant("nonce capture lost its original request"))?;
    let threshold = threshold_approval::verify_nonce_capture_approval(
        transaction,
        operation,
        validation_time,
        owner,
    )?;
    let verification_time =
        crate::admission_operation_store::threshold_approval::nonce_verification_time_unix_ms(
            transaction,
            operation,
            validation_time,
            authorities,
        )?;
    let nonce = authority.verify_reservation(
        nonce.canonical_bytes(),
        operation,
        &original,
        verification_time,
    )?;
    Ok(FreshNonce {
        nonce,
        _dispatch: authority,
        threshold,
    })
}

pub(in crate::admission_operation_store) fn verify_capture(
    transaction: &Transaction<'_>,
    operation: &AdmissionOperationV1,
    updated: &AdmissionOperationV1,
    lease: &AdmissionRecoveryLease,
    now: u64,
    owner: &SqliteServingOwner,
) -> Result<(bool, Option<FreshNonce>), AdmissionOperationStoreError> {
    if operation
        .binding()
        .participant_requirements()
        .execution_nonce
    {
        if operation.state() != AdmissionOperationState::CapturePending {
            return Err(invariant(
                "nonce capture requires durable capture preparation",
            ));
        }
        let authorities = owner.original_authorities();
        let stored =
            load_by_operation_id_tx(transaction, operation.binding().operation_id(), authorities)?
                .ok_or(AdmissionOperationStoreError::NotFound)?;
        if stored.operation == *updated {
            // An exact replay recovers historical evidence, not fresh authority.
            // The caller still verifies the exact budget participant commitment
            // before returning, and must not append a second nonce phase.
            let (_, authority) =
                verify_reservation_with_authority(transaction, updated, authorities)?
                    .ok_or_else(|| invariant("nonce capture replay lost its reservation"))?;
            require_claimant(&authority, lease.claimant_id())?;
            return Ok((true, None));
        }
        if stored.operation != *operation {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        let fresh = fresh_nonce(transaction, operation, lease, now, owner)?;
        return Ok((false, Some(fresh)));
    }
    Ok((false, None))
}

pub(in crate::admission_operation_store) fn record_capture(
    transaction: &Transaction<'_>,
    updated: &AdmissionOperationV1,
    participant_digest: &str,
    now: u64,
    authorities: &dyn OriginalAdmissionAuthorities,
) -> Result<(), AdmissionOperationStoreError> {
    if updated.binding().participant_requirements().execution_nonce {
        history::insert(
            transaction,
            updated,
            history::Phase::Committed,
            Some(participant_digest),
            now,
        )?;
        verify_reservation(transaction, updated, authorities)?;
    }
    Ok(())
}

pub(in crate::admission_operation_store) fn prepare_terminal(
    transaction: &Transaction<'_>,
    source: &AdmissionOperationV1,
    terminal: &AdmissionOperationV1,
    now: u64,
    authorities: &dyn OriginalAdmissionAuthorities,
) -> Result<(), AdmissionOperationStoreError> {
    if let Some((_, crate::budget_store::NoncePreflightHoldState::Reserved)) =
        super::super::nonce_preflight::verify(transaction, source)?
    {
        return Err(invariant(
            "nonce terminal requires physical preflight reversal",
        ));
    }
    let authority = checked_authority(source, AdmissionAuthorityUse::Fresh, authorities)?;
    authority.require_binding(terminal.binding(), AdmissionAuthorityUse::Fresh)?;
    let stored =
        load_by_operation_id_tx(transaction, source.binding().operation_id(), authorities)?
            .ok_or(AdmissionOperationStoreError::NotFound)?;
    let claim = stored
        .recovery_claim
        .as_ref()
        .ok_or(AdmissionOperationStoreError::Fenced)?;
    require_claimant(&authority, claim.claimant_id())?;
    if stored.operation != *source {
        return Err(AdmissionOperationStoreError::Fenced);
    }
    let Some((_, historical)) =
        verify_reservation_with_authority(transaction, source, authorities)?
    else {
        return Ok(());
    };
    if historical.dispatch_key() != authority.dispatch_key() {
        return Err(AdmissionOperationStoreError::Fenced);
    }
    if terminal.state() == AdmissionOperationState::CompensatedBeforeDispatch {
        if !matches!(
            source.state(),
            AdmissionOperationState::ReadyToDispatch | AdmissionOperationState::CapturePending
        ) {
            return Err(invariant("committed nonce cannot be cancelled or refunded"));
        }
        crate::budget_store::verify_nonce_budget_phase_tx(
            transaction,
            source,
            crate::budget_store::NonceBudgetPhase::Released,
        )
        .map_err(|error| invariant(error.to_string()))?;
        history::insert(transaction, terminal, history::Phase::Cancelled, None, now)?;
    } else if !matches!(
        source.state(),
        AdmissionOperationState::DispatchCommitted | AdmissionOperationState::Finalizing
    ) {
        return Err(invariant(
            "nonce terminal requires a committed dispatch or verified cancellation",
        ));
    }
    Ok(())
}
