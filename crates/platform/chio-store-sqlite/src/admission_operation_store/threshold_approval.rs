use super::*;
use chio_kernel::admission_operation::OriginalThresholdRoute;

mod nonce_capture;
mod qualification;
pub(super) use nonce_capture::{
    nonce_verification_time_unix_ms, reserved_nonce_capture_approval,
    verify_nonce_capture_approval, verify_stored_operation, ReservedThresholdApproval,
};

/// Keep threshold reservations on the atomic writer. A parked request
/// records the original rule and proposal before there are any votes.
pub(super) fn qualify_generic(
    operation: &AdmissionOperationV1,
    command: &AdmissionOperationCommand,
) -> Result<(), AdmissionOperationStoreError> {
    use AdmissionAttachment::{
        ApprovalSetHash, BudgetHoldId, ThresholdApprovalRequirement, ThresholdProposal,
        ThresholdProposalHash,
    };

    let has_approval = command.attachments().iter().any(|a| {
        matches!(
            a,
            ApprovalSetHash(_)
                | ThresholdProposalHash(_)
                | ThresholdProposal(_)
                | ThresholdApprovalRequirement(_)
        )
    });
    match (command.next_state(), command.attachments()) {
        (
            Some(AdmissionOperationState::ApprovalRequired),
            [ThresholdProposalHash(_), BudgetHoldId(_), ThresholdProposal(_), ThresholdApprovalRequirement(_)],
        ) if command.terminal_replay().is_none() && command.last_error().is_none() => Ok(()),
        // The singular approval family uses the same digest in both slots.
        (
            Some(AdmissionOperationState::ApprovalReserved),
            [ThresholdProposalHash(proposal), ApprovalSetHash(set)],
        ) if proposal == set
            && operation.threshold_proposal().is_none()
            && operation.threshold_approval_requirement().is_none() =>
        {
            Ok(())
        }
        (
            Some(
                AdmissionOperationState::ApprovalRequired
                | AdmissionOperationState::ApprovalReserved,
            ),
            _,
        ) => Err(invariant(
            "threshold reservation requires its atomic participant",
        )),
        _ if has_approval => Err(invariant(
            "approval attachment outside its owning transition",
        )),
        _ => Ok(()),
    }
}

/// An operation carrying threshold authority can cross a pre-dispatch
/// boundary only with a currently enrolled policy, even on a non-nonce route.
pub(super) fn authorize_advance(
    transaction: &Transaction<'_>,
    stored: &StoredOperation,
    updated: &AdmissionOperationV1,
    decision_time: u64,
    owner: &SqliteServingOwner,
) -> Result<
    Option<chio_kernel::admission_operation::OriginalThresholdAuthority>,
    AdmissionOperationStoreError,
> {
    use AdmissionOperationState::{
        ApprovalRequired, BudgetAuthorized, CapturePending, DispatchCommitted, ReadyToDispatch,
    };
    let Some(proposal) = updated.threshold_proposal() else {
        return Ok(None);
    };
    if !matches!(
        updated.state(),
        ApprovalRequired | BudgetAuthorized | ReadyToDispatch | CapturePending | DispatchCommitted
    ) {
        return Ok(None);
    }
    let binding = updated.binding();
    let usage = AdmissionAuthorityUse::Fresh;
    let authority = owner
        .original_authorities()
        .resolve_threshold(binding, usage)?;
    let requirement = updated
        .threshold_approval_requirement()
        .ok_or_else(|| invariant("threshold approval lost its original requirement"))?;
    if let Some(original) = &stored.threshold {
        let verified = authority.verify_reservation(
            binding,
            usage,
            proposal.clone(),
            requirement,
            original.tokens().to_vec(),
        )?;
        if !verified.same_verified_set(original) {
            return Err(invariant(
                "threshold dispatch changed its authenticated votes",
            ));
        }
        qualification::verify_window(
            &verified,
            schema::authority_validation_time(transaction, decision_time, owner)?,
        )?;
    } else {
        if authority.route() != OriginalThresholdRoute::CumulativeParked
            || !matches!(updated.state(), ApprovalRequired | BudgetAuthorized)
            || updated.approval_set_hash().is_some()
        {
            return Err(invariant(
                "threshold dispatch requires its verified reservation",
            ));
        }
        authority.verify_proposal(binding, usage, proposal, requirement)?;
        proposal
            .validate_at(
                schema::authority_validation_time(transaction, decision_time, owner)? / 1000,
            )
            .map_err(|_| invariant("threshold proposal is outside its signed window"))?;
    }
    Ok(Some(authority))
}

impl SqliteAdmissionOperationStore {
    pub(crate) fn reserve_threshold_approval_and_commit_admission(
        &self,
        command: &AdmissionOperationCommand,
        reservation: &chio_kernel::ThresholdApprovalReplayReservationV1,
        trusted_now_unix_ms: u64,
    ) -> Result<AdmissionCommandResult, AdmissionOperationStoreError> {
        let (proposal_hash, approval_set_hash) =
            qualification::qualify_command(command, reservation, trusted_now_unix_ms)?;
        let proposal = reservation.proposal();
        let fence = command.recovery_lease().store_fence();
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection, Some(fence))?;
        verify_trusted_time(&transaction, trusted_now_unix_ms, &self.serving_owner)?;
        qualification::verify_window(
            reservation,
            schema::authority_validation_time(
                &transaction,
                trusted_now_unix_ms,
                &self.serving_owner,
            )?,
        )?;
        let stored = load_by_operation_id_tx(
            &transaction,
            command.operation_id(),
            self.original_authorities(),
        )?
        .ok_or(AdmissionOperationStoreError::NotFound)?;
        execution_nonce::qualify_generic_command(&stored.operation, command)?;
        ensure_no_reserved_terminal_stage(&transaction, command.operation_id())?;
        qualify_generic_channel_command(&transaction, &stored.operation, command)?;
        if trusted_now_unix_ms < stored.updated_at_unix_ms {
            return Err(invariant("trusted operation time regressed"));
        }
        verify_stored_recovery_claim(
            &transaction,
            &self.serving_owner,
            &stored,
            command.recovery_lease().untrusted_claim(),
            trusted_now_unix_ms,
            fence,
        )?;
        if proposal.body.request_id != stored.operation.binding().request_id().as_str() {
            return Err(invariant(
                "threshold approval proposal request does not match its admission operation",
            ));
        }
        let result = stored
            .operation
            .apply_command(command, trusted_now_unix_ms)?;
        let binding = stored.operation.binding();
        let usage = match &result {
            AdmissionCommandResult::Applied(_) => AdmissionAuthorityUse::Fresh,
            AdmissionCommandResult::Idempotent(_) => AdmissionAuthorityUse::Historical,
        };
        let authority = self
            .original_authorities()
            .resolve_threshold(binding, usage)?;
        let incoming = authority.verify_reservation(
            binding,
            usage,
            proposal.clone(),
            reservation.requirement(),
            reservation.tokens().to_vec(),
        )?;
        if &incoming != reservation {
            return Err(invariant(
                "threshold reservation does not match its authenticated votes",
            ));
        }

        let AdmissionCommandResult::Applied(updated) = result else {
            // Verify the incoming signatures independently, even on an exact
            // identity retry. The checked row keeps its first signed bytes.
            let original = stored.threshold.as_deref().ok_or_else(|| {
                invariant("threshold replay lost its exact durable proposal reservation")
            })?;
            if original.proposal().body() != proposal.body()
                || original.requirement() != reservation.requirement()
                || !original.same_verified_set(&incoming)
            {
                return Err(invariant(
                    "threshold replay changed the original approval set",
                ));
            }
            transaction.commit().map_err(sqlite_error)?;
            return Ok(result);
        };
        let parked = authority.route() == OriginalThresholdRoute::CumulativeParked;
        if parked != stored.operation.threshold_proposal().is_some()
            || parked != (command.attachments().len() == 2)
            || updated.threshold_proposal() != Some(proposal)
            || updated.threshold_approval_requirement() != Some(reservation.requirement())
            || stored.threshold.is_some()
        {
            return Err(invariant(
                "threshold reservation requires the exact original proposal and requirement",
            ));
        }
        let requirement_json =
            canonical_json_bytes(reservation.requirement()).map_err(|error| {
                invariant(format!("threshold requirement encoding failed: {error}"))
            })?;
        let proposal_json = canonical_json_bytes(proposal)
            .map_err(|error| invariant(format!("threshold proposal encoding failed: {error}")))?;
        transaction
            .execute(
                r#"
                INSERT INTO threshold_approval_proposals (
                    proposal_id, operation_id, request_id, governed_intent_hash,
                    subject_fingerprint, authorizing_capability_digest, policy_hash,
                    threshold, eligible_set_digest, proposal_created_at,
                    proposal_deadline, proposal_hash, approval_set_hash, proposal_json, requirement_json,
                    state, reserved_at_unix_ms, updated_at_unix_ms
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                    ?14, ?15, 'reserved', ?16, ?16
                )
                "#,
                params![
                    &proposal.body.proposal_id,
                    command.operation_id().as_str(),
                    &proposal.body.request_id,
                    &proposal.body.governed_intent_hash,
                    proposal.body.subject.to_hex(),
                    &proposal.body.authorizing_capability_digest,
                    &proposal.body.policy_hash,
                    i64::from(proposal.body.threshold),
                    &proposal.body.eligible_set_digest,
                    sqlite_i64(proposal.body.proposal_created_at, "proposal_created_at")?,
                    sqlite_i64(proposal.body.proposal_deadline, "proposal_deadline")?,
                    proposal_hash,
                    approval_set_hash,
                    proposal_json,
                    requirement_json,
                    sqlite_i64(trusted_now_unix_ms, "trusted_now_unix_ms")?,
                ],
            )
            .map_err(replay_conflict)?;
        for token in reservation.tokens() {
            let token_digest = token
                .artifact_digest()
                .map_err(|error| invariant(error.to_string()))?;
            let token_json = canonical_json_bytes(token).map_err(|error| {
                invariant(format!("threshold approval token encoding failed: {error}"))
            })?;
            transaction
                .execute(
                    r#"
                    INSERT INTO threshold_approval_tokens (
                        token_id, proposal_id, approver_fingerprint,
                        canonical_token_digest, token_json
                    ) VALUES (?1, ?2, ?3, ?4, ?5)
                    "#,
                    params![
                        &token.id,
                        &proposal.body.proposal_id,
                        token.approver.to_hex(),
                        token_digest,
                        token_json,
                    ],
                )
                .map_err(replay_conflict)?;
        }

        let encoded = encode_operation(&updated)?;
        let changed = transaction
            .execute(
                r#"
                UPDATE admission_operations
                SET operation_json = ?1, state = ?2, terminal = ?3,
                    coordinator_lease_epoch = ?4, version = ?5,
                    updated_at_unix_ms = ?6
                WHERE operation_id = ?7 AND version = ?8
                "#,
                params![
                    encoded,
                    state_name(updated.state()),
                    i64::from(updated.state().is_terminal()),
                    sqlite_i64(updated.coordinator_lease_epoch(), "coordinator_lease_epoch")?,
                    sqlite_i64(updated.version(), "version")?,
                    sqlite_i64(trusted_now_unix_ms, "trusted_now_unix_ms")?,
                    updated.binding().operation_id().as_str(),
                    sqlite_i64(stored.operation.version(), "expected_version")?,
                ],
            )
            .map_err(sqlite_error)?;
        if changed != 1 {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        append_operation_commit(
            &transaction,
            &updated,
            &encoded,
            stored.recovery_claim.as_ref(),
            "compare_and_swap",
            &self.serving_owner,
            trusted_now_unix_ms,
        )?;
        qualification::verify_window(
            reservation,
            schema::authority_validation_time(
                &transaction,
                trusted_now_unix_ms,
                &self.serving_owner,
            )?,
        )?;
        self.commit_write(transaction)?;
        drop(authority);
        self.sync_after_write(&connection)?;
        Ok(AdmissionCommandResult::Applied(updated))
    }
}

fn replay_conflict(error: rusqlite::Error) -> AdmissionOperationStoreError {
    if matches!(
        &error,
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error {
                code: rusqlite::ErrorCode::ConstraintViolation,
                ..
            },
            _
        )
    ) {
        AdmissionOperationStoreError::Invariant(format!(
            "threshold approval replay reservation conflicts with a durable tombstone: {error}"
        ))
    } else {
        sqlite_error(error)
    }
}
