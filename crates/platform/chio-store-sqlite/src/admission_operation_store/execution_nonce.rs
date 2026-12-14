//! Atomic nonce reservation and immutable, commit-bound recovery material.

use super::*;
use chio_kernel::admission_operation::{
    AdmissionAuthorityUse, AdmissionExecutionNonceReservationV1, OriginalAdmissionAuthorities,
    OriginalAdmissionAuthority,
};

#[cfg(test)]
mod authority_tests;
mod history;
pub(super) mod issuance;
mod lifecycle;

pub(super) use lifecycle::{prepare_terminal, record_capture, verify_capture, FreshNonce};

pub(super) type CheckedNonce = (
    AdmissionExecutionNonceReservationV1,
    OriginalAdmissionAuthority,
);

/// The operation selects an independently retained authority record. Neither
/// the nonce issuer index nor a projected signer can establish that record.
pub(super) fn checked_authority(
    operation: &AdmissionOperationV1,
    usage: AdmissionAuthorityUse,
    authorities: &dyn OriginalAdmissionAuthorities,
) -> Result<OriginalAdmissionAuthority, AdmissionOperationStoreError> {
    let binding = operation.binding();
    let authority = authorities.resolve(binding, usage)?;
    authority.require_binding(binding, usage)?;
    if authority.dispatch_key().id() == authority.receipt_key().id() {
        return Err(invariant("admission Dispatch and Receipt slots overlap"));
    }
    Ok(authority)
}

pub(super) fn require_claimant(
    authority: &OriginalAdmissionAuthority,
    claimant: &AdmissionIdentifier,
) -> Result<(), AdmissionOperationStoreError> {
    if execution_nonce_coordinator_id(authority.dispatch_key())? != *claimant {
        return Err(AdmissionOperationStoreError::Fenced);
    }
    Ok(())
}

fn require_issuer_index(
    authority: &OriginalAdmissionAuthority,
    stored: &str,
) -> Result<(), AdmissionOperationStoreError> {
    if stored != authority.dispatch_key().id().to_hex() {
        return Err(invariant(
            "nonce issuer index differs from the original Dispatch key",
        ));
    }
    Ok(())
}

/// Approval verification precedes participant writes and original-authority
/// lookups. Recheck the signed window after those callbacks, immediately before
/// commit. The witness binds the operation version that entered the transition.
fn check_approval_before_commit(
    transaction: &Transaction<'_>,
    operation: &AdmissionOperationV1,
    threshold: Option<&threshold_approval::ReservedThresholdApproval>,
    decision_time: u64,
    owner: &SqliteServingOwner,
) -> Result<(), AdmissionOperationStoreError> {
    let Some(threshold) = threshold else {
        if operation.threshold_proposal_hash().is_some() {
            return Err(invariant(
                "nonce transition lost its threshold approval witness",
            ));
        }
        return Ok(());
    };
    if !threshold.binds(operation, owner) {
        return Err(AdmissionOperationStoreError::Fenced);
    }
    threshold.validate_at(schema::authority_validation_time(
        transaction,
        decision_time,
        owner,
    )?)
}

impl SqliteAdmissionOperationStore {
    pub(super) fn reserve_nonce(
        &self,
        command: &AdmissionOperationCommand,
        reservation: &AdmissionExecutionNonceReservationV1,
        trusted_now_unix_ms: u64,
    ) -> Result<AdmissionCommandResult, AdmissionOperationStoreError> {
        if command.next_state() != Some(AdmissionOperationState::ReadyToDispatch)
            || command.attachments()
                != [AdmissionAttachment::ExecutionNonceId(
                    reservation.nonce_id().clone(),
                )]
        {
            return Err(invariant(
                "nonce reservation requires its exact ReadyToDispatch command",
            ));
        }
        let lease = command.recovery_lease();
        let authorities = self.original_authorities();
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection, Some(lease.store_fence()))?;
        verify_trusted_time(&transaction, trusted_now_unix_ms, &self.serving_owner)?;
        let stored = load_by_operation_id_tx(&transaction, command.operation_id(), authorities)?
            .ok_or(AdmissionOperationStoreError::NotFound)?;
        let authority =
            checked_authority(&stored.operation, AdmissionAuthorityUse::Fresh, authorities)?;
        require_claimant(&authority, lease.claimant_id())?;
        ensure_no_reserved_terminal_stage(&transaction, command.operation_id())?;
        qualify_generic_channel_command(&transaction, &stored.operation, command)?;
        verify_stored_recovery_claim(
            &transaction,
            &self.serving_owner,
            &stored,
            lease.untrusted_claim(),
            trusted_now_unix_ms,
            lease.store_fence(),
        )?;
        if trusted_now_unix_ms < stored.updated_at_unix_ms {
            return Err(invariant("nonce reservation trusted time regressed"));
        }
        let original = retained_request::load_retained_request_tx(&transaction, &stored.operation)?
            .ok_or_else(|| invariant("nonce reservation requires the retained original request"))?;
        let verification_time =
            crate::admission_operation_store::threshold_approval::nonce_verification_time_unix_ms(
                &transaction,
                &stored.operation,
                schema::authority_validation_time(
                    &transaction,
                    trusted_now_unix_ms,
                    &self.serving_owner,
                )?,
                authorities,
            )?;
        let checked = authority.verify_reservation(
            reservation.canonical_bytes(),
            &stored.operation,
            &original,
            verification_time,
        )?;
        checked.require_operation_bound_profile()?;
        let issued = issuance::verify(&transaction, &stored.operation, authorities)?
            .ok_or_else(|| invariant("nonce reservation requires durable issuance"))?;
        super::nonce_preflight::verify_issued_cleanup(&transaction, &stored.operation, None)?;
        if issued.canonical_bytes() != checked.canonical_bytes() {
            return Err(invariant("nonce reservation changed its durable issuance"));
        }
        let result = stored
            .operation
            .apply_command(command, trusted_now_unix_ms)?;
        let AdmissionCommandResult::Applied(updated) = result else {
            let retained = verify_reservation(&transaction, &stored.operation, authorities)?
                .ok_or_else(|| invariant("nonce replay lost its original reservation"))?;
            if retained.canonical_bytes() != reservation.canonical_bytes() {
                return Err(invariant("nonce replay changed its immutable reservation"));
            }
            transaction.commit().map_err(sqlite_error)?;
            return Ok(result);
        };
        let requirements = stored.operation.binding().participant_requirements();
        let single_owned_approval = stored.operation.governed_approval_ledger_digest().is_some()
            && stored.operation.threshold_proposal_hash().is_none()
            && stored.operation.approval_set_hash().is_none();
        let threshold = if requirements.approval {
            threshold_approval::verify_nonce_capture_approval(
                &transaction,
                &stored.operation,
                trusted_now_unix_ms,
                &self.serving_owner,
            )?
        } else {
            None
        };
        let required_state = if requirements.approval && !single_owned_approval {
            AdmissionOperationState::ApprovalReserved
        } else {
            AdmissionOperationState::BudgetAuthorized
        };
        if stored.operation.state() != required_state {
            return Err(invariant(
                "nonce reservation precedes its required participants",
            ));
        }
        let ready_json = encode_operation(&updated)?;
        let digest =
            reservation_digest(checked.canonical_bytes(), &ready_json, trusted_now_unix_ms)?;
        participant::advance_participant_bound_operation_tx(
            &transaction,
            &self.serving_owner,
            &stored.operation,
            lease,
            &updated,
            &digest,
            trusted_now_unix_ms,
        )?;
        transaction
            .execute(
                "INSERT INTO admission_execution_nonce_reservations (
                operation_id, nonce_id, issuer, reservation_json, ready_operation_json,
                reserved_at_unix_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    command.operation_id().as_str(),
                    checked.nonce_id().as_str(),
                    authority.dispatch_key().id().to_hex(),
                    checked.canonical_bytes(),
                    ready_json,
                    sqlite_i64(trusted_now_unix_ms, "reserved_at_unix_ms")?,
                ],
            )
            .map_err(sqlite_error)?;
        verify_reservation(&transaction, &updated, authorities)?;
        check_approval_before_commit(
            &transaction,
            &stored.operation,
            threshold.as_ref(),
            trusted_now_unix_ms,
            &self.serving_owner,
        )?;
        self.commit_write(transaction)?;
        drop(threshold);
        self.sync_after_write(&connection)?;
        Ok(AdmissionCommandResult::Applied(updated))
    }
}

/// Generic CAS cannot manufacture a reservation or advance past it without a
/// qualified lifecycle participant. Once reserved, every state or attachment
/// mutation must carry the owning participant's physical evidence atomically.
pub(super) fn qualify_generic_command(
    operation: &AdmissionOperationV1,
    command: &AdmissionOperationCommand,
) -> Result<(), AdmissionOperationStoreError> {
    if command.attachments().iter().any(|attachment| {
        matches!(
            attachment,
            AdmissionAttachment::ExecutionNonceIssuanceDigest(_)
                | AdmissionAttachment::ExecutionNoncePreflightDigest(_)
        )
    }) {
        return Err(invariant("nonce issuance requires its atomic participant"));
    }
    if operation
        .binding()
        .participant_requirements()
        .execution_nonce
        && (operation.execution_nonce_id().is_some()
            || command.next_state() == Some(AdmissionOperationState::ReadyToDispatch)
            || command.next_state() == Some(AdmissionOperationState::CapturePending)
            || command.next_state() == Some(AdmissionOperationState::DispatchCommitted)
            || command
                .attachments()
                .iter()
                .any(|attachment| matches!(attachment, AdmissionAttachment::ExecutionNonceId(_))))
    {
        return Err(invariant(
            "execution nonce transition requires its atomic participant",
        ));
    }
    Ok(())
}

pub(super) fn verify_reservation(
    connection: &Connection,
    operation: &AdmissionOperationV1,
    authorities: &dyn OriginalAdmissionAuthorities,
) -> Result<Option<AdmissionExecutionNonceReservationV1>, AdmissionOperationStoreError> {
    Ok(
        verify_reservation_with_authority(connection, operation, authorities)?
            .map(|(nonce, _)| nonce),
    )
}

/// Historical evidence only. When issuance exists, its independently resolved
/// authority is the one used for the reservation and the caller's evidence.
pub(super) fn verify_reservation_with_authority(
    connection: &Connection,
    operation: &AdmissionOperationV1,
    authorities: &dyn OriginalAdmissionAuthorities,
) -> Result<Option<CheckedNonce>, AdmissionOperationStoreError> {
    super::nonce_preflight::verify(connection, operation)?;
    let issued = issuance::verify_with_authority(connection, operation, authorities)?;
    let row = connection
        .query_row(
            "SELECT CASE WHEN typeof(nonce_id) = 'text' AND length(nonce_id) BETWEEN 1 AND 512 AND octet_length(nonce_id) <= 2048 AND instr(nonce_id, char(0)) = 0 THEN nonce_id END,
                    CASE WHEN typeof(issuer) = 'text' AND octet_length(issuer) = 64 * octet_length('0') AND length(issuer) = 64 AND instr(issuer, char(0)) = 0 AND issuer NOT GLOB '*[^0-9a-f]*' THEN issuer END,
                    CASE WHEN length(reservation_json) BETWEEN 1 AND 16384 THEN reservation_json END,
                    CASE WHEN length(ready_operation_json) BETWEEN 1 AND 262144 THEN ready_operation_json END,
                    reserved_at_unix_ms
         FROM admission_execution_nonce_reservations WHERE operation_id = ?1",
            [operation.binding().operation_id().as_str()],
            |row| {
                Ok((
                    row.get::<_, Option<String>>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            },
        )
        .optional()
        .map_err(sqlite_error)?;
    let attachment = operation.execution_nonce_id();
    let Some((nonce_id, issuer, reservation_json, ready_json, reserved_at)) = row else {
        if attachment.is_some() {
            return Err(invariant(
                "operation nonce attachment has no durable reservation",
            ));
        }
        history::verify_absent(connection, operation)?;
        return Ok(None);
    };
    let (Some(nonce_id), Some(issuer), Some(reservation_json), Some(ready_json)) =
        (nonce_id, issuer, reservation_json, ready_json)
    else {
        return Err(invariant(
            "durable nonce reservation exceeds its storage bound",
        ));
    };
    if attachment.map(AdmissionIdentifier::as_str) != Some(nonce_id.as_str())
        || ready_json.is_empty()
        || ready_json.len() > MAX_PERSISTED_OPERATION_BYTES
    {
        return Err(invariant(
            "durable nonce reservation and operation state disagree",
        ));
    }
    let ready = AdmissionOperationV1::from_persisted(
        chio_core::canonical::UntrustedJsonText::from_wire(&ready_json, 64 * 1024 * 1024)
            .and_then(|input| input.decode_signed::<PersistedAdmissionOperationV1>())
            .map_err(|error| invariant(error.to_string()))?,
    )?;
    if ready.binding() != operation.binding()
        || ready.state() != AdmissionOperationState::ReadyToDispatch
        || !history::preserves_attachments(&ready, operation)
        || ready.version() > operation.version()
        || encode_operation(&ready)? != ready_json
    {
        return Err(invariant(
            "nonce reservation Ready snapshot does not match its operation",
        ));
    }
    let reserved_at = stored_u64(reserved_at, "nonce reserved_at_unix_ms")?;
    let digest = reservation_digest(&reservation_json, &ready_json, reserved_at)?;
    let committed: bool = connection
        .query_row(
            "SELECT COUNT(*) = 1 FROM admission_operation_commits
         WHERE operation_id = ?1 AND operation_version = ?2
           AND mutation_kind = 'compare_and_swap' AND participant_digest = ?3
           AND operation_digest = ?4 AND recorded_at_unix_ms = ?5",
            params![
                operation.binding().operation_id().as_str(),
                sqlite_i64(ready.version(), "reserved_operation_version")?,
                digest,
                sha256_hex(&ready_json),
                sqlite_i64(reserved_at, "nonce reserved_at_unix_ms")?
            ],
            |row| row.get(0),
        )
        .map_err(sqlite_error)?;
    if !committed {
        return Err(invariant(
            "nonce reservation lost its exact admission commit",
        ));
    }
    let original = retained_request::load_retained_request_tx(connection, operation)?
        .ok_or_else(|| invariant("durable nonce reservation lost its original request"))?;
    let authority = match issued {
        Some((issued, authority)) => {
            if issued.canonical_bytes() != reservation_json.as_slice() {
                return Err(invariant(
                    "nonce reservation disagrees with its durable issuance",
                ));
            }
            authority
        }
        None => checked_authority(operation, AdmissionAuthorityUse::Historical, authorities)?,
    };
    require_issuer_index(&authority, &issuer)?;
    let verification_time =
        crate::admission_operation_store::threshold_approval::nonce_verification_time_unix_ms(
            connection,
            operation,
            reserved_at,
            authorities,
        )?;
    let checked =
        authority.verify_reservation(&reservation_json, &ready, &original, verification_time)?;
    if checked.nonce_id().as_str() != nonce_id {
        return Err(invariant("nonce reservation identifier was substituted"));
    }
    history::verify(
        connection,
        operation,
        &ready,
        &checked,
        reserved_at,
        &authority,
        authorities,
    )?;
    Ok(Some((checked, authority)))
}

pub(super) fn verify_ownership(
    connection: &Connection,
) -> Result<(), AdmissionOperationStoreError> {
    issuance::verify_ownership(connection)?;
    super::nonce_preflight::verify_ownership(connection)?;
    let orphan: bool = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM admission_execution_nonce_reservations AS nonce
         WHERE NOT EXISTS(SELECT 1 FROM admission_operations AS operation
                          WHERE operation.operation_id = nonce.operation_id))",
            [],
            |row| row.get(0),
        )
        .map_err(sqlite_error)?;
    if orphan {
        return Err(invariant(
            "execution nonce reservation has no owning operation",
        ));
    }
    history::verify_ownership(connection)?;
    Ok(())
}

fn reservation_digest(
    reservation: &[u8],
    ready: &[u8],
    reserved_at_unix_ms: u64,
) -> Result<String, AdmissionOperationStoreError> {
    #[derive(Serialize)]
    struct Commit {
        schema: &'static str,
        reservation_digest: String,
        ready_operation_digest: String,
        reserved_at_unix_ms: u64,
    }
    canonical_json_bytes(&Commit {
        schema: "chio.admission-execution-nonce-commit.v1",
        reservation_digest: sha256_hex(reservation),
        ready_operation_digest: sha256_hex(ready),
        reserved_at_unix_ms,
    })
    .map(|bytes| sha256_hex(&bytes))
    .map_err(|error| invariant(error.to_string()))
}
