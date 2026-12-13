//! Revalidate operation-owned approval evidence at the nonce capture boundary.

use super::*;
use chio_core::capability::governance::{GovernedApprovalToken, ThresholdApprovalProposal};
use chio_core::capability::threshold_approval::ThresholdApprovalRequirement;
use chio_kernel::admission_operation::OriginalThresholdAuthority;
use chio_kernel::ThresholdApprovalReplayReservationV1;

/// The exact original reserved threshold approval, physically qualified in the
/// native capture write transaction before any budget or admission mutation.
/// It holds no store handle, so its later use performs no database, parsing or
/// signature work, only comparisons against its already verified signed times.
pub(in crate::admission_operation_store) struct ReservedThresholdApproval {
    operation_id: AdmissionOperationId,
    operation_version: u64,
    nonce_id: Option<AdmissionIdentifier>,
    fence: StoreMutationFence,
    proposal_hash: String,
    approval_set_hash: String,
    reservation: ThresholdApprovalReplayReservationV1,
    // Hold the provider’s rotation fence through the caller’s write commit.
    _authority: OriginalThresholdAuthority,
}

impl ReservedThresholdApproval {
    /// Whether this witness was qualified for exactly this operation version,
    /// physical nonce, approval artifacts and serving fence.
    pub(in crate::admission_operation_store) fn binds(
        &self,
        operation: &AdmissionOperationV1,
        owner: &SqliteServingOwner,
    ) -> bool {
        operation.binding().operation_id() == &self.operation_id
            && operation.version() == self.operation_version
            && operation.execution_nonce_id() == self.nonce_id.as_ref()
            && operation
                .threshold_proposal_hash()
                .map(AdmissionDigest::as_str)
                == Some(self.proposal_hash.as_str())
            && operation.approval_set_hash().map(AdmissionDigest::as_str)
                == Some(self.approval_set_hash.as_str())
            && operation.threshold_proposal() == Some(self.reservation.proposal())
            && operation.threshold_approval_requirement() == Some(self.reservation.requirement())
            && owner.fence == self.fence
    }

    /// Bounded comparison of the original signed proposal and token windows.
    pub(in crate::admission_operation_store) fn validate_at(
        &self,
        now_unix_ms: u64,
    ) -> Result<(), AdmissionOperationStoreError> {
        qualification::verify_window(&self.reservation, now_unix_ms)
    }
}

pub(in crate::admission_operation_store) fn verify_nonce_capture_approval(
    transaction: &Transaction<'_>,
    operation: &AdmissionOperationV1,
    now: u64,
    owner: &SqliteServingOwner,
) -> Result<Option<ReservedThresholdApproval>, AdmissionOperationStoreError> {
    reserved_nonce_capture_approval(
        transaction,
        operation,
        now,
        owner,
        operation.execution_nonce_id(),
    )
}

/// Qualify the operation's approval exactly as nonce capture does. A threshold
/// operation returns its strict reserved witness bound to `nonce_id`; a single
/// owned approval or an operation without approval returns no witness.
pub(in crate::admission_operation_store) fn reserved_nonce_capture_approval(
    transaction: &Transaction<'_>,
    operation: &AdmissionOperationV1,
    now: u64,
    owner: &SqliteServingOwner,
    nonce_id: Option<&AdmissionIdentifier>,
) -> Result<Option<ReservedThresholdApproval>, AdmissionOperationStoreError> {
    if !operation.binding().participant_requirements().approval {
        return Ok(None);
    }
    let Some(packet) = load_retained_proposal(transaction, operation)? else {
        if operation.governed_approval_ledger_digest().is_some()
            && operation.threshold_proposal_hash().is_none()
            && operation.approval_set_hash().is_none()
            && operation.threshold_proposal().is_none()
            && operation.threshold_approval_requirement().is_none()
        {
            return super::super::governed_approval_claim::verify_fresh_approval_tx(
                transaction,
                operation,
                now,
                owner,
            )
            .map(|()| None);
        }
        return Err(invariant(
            "nonce capture requires bounded durable threshold approval evidence",
        ));
    };
    if !matches!(
        operation.state(),
        AdmissionOperationState::ApprovalReserved
            | AdmissionOperationState::ReadyToDispatch
            | AdmissionOperationState::CapturePending
    ) {
        return Err(invariant(
            "threshold replay lost its exact durable proposal reservation",
        ));
    }
    let authority = owner
        .original_authorities()
        .resolve_threshold(operation.binding(), AdmissionAuthorityUse::Fresh)?;
    let reservation = verify_packet(
        transaction,
        operation,
        packet,
        now,
        &authority,
        AdmissionAuthorityUse::Fresh,
    )?;
    qualification::verify_window(&reservation, now)?;
    Ok(Some(ReservedThresholdApproval {
        operation_id: operation.binding().operation_id().clone(),
        operation_version: operation.version(),
        nonce_id: nonce_id.cloned(),
        fence: owner.fence.clone(),
        proposal_hash: reservation
            .proposal()
            .artifact_digest()
            .map_err(|error| invariant(error.to_string()))?,
        approval_set_hash: reservation
            .verified_set()
            .approval_set_hash()
            .map_err(|error| invariant(error.to_string()))?,
        reservation,
        _authority: authority,
    }))
}

struct RetainedPacket {
    proposal: ThresholdApprovalProposal,
    requirement: ThresholdApprovalRequirement,
    reserved_at: u64,
}

fn verify_packet(
    transaction: &Transaction<'_>,
    operation: &AdmissionOperationV1,
    packet: RetainedPacket,
    now: u64,
    authority: &OriginalThresholdAuthority,
    usage: AdmissionAuthorityUse,
) -> Result<ThresholdApprovalReplayReservationV1, AdmissionOperationStoreError> {
    if operation.threshold_proposal() != Some(&packet.proposal)
        || operation.threshold_approval_requirement() != Some(&packet.requirement)
    {
        return Err(invariant(
            "threshold proposal differs from its operation attachment",
        ));
    }
    let proposal = packet.proposal;
    let maximum = chio_core::capability::threshold_approval::MAX_THRESHOLD_APPROVAL_TOKENS;
    let mut statement = transaction
        .prepare(
            "SELECT CASE WHEN typeof(token_json) = 'blob' AND length(token_json) BETWEEN 1 AND 262144 THEN token_json END
         FROM threshold_approval_tokens WHERE proposal_id = ?1
         ORDER BY canonical_token_digest LIMIT ?2",
        )
        .map_err(sqlite_error)?;
    let mut rows = statement
        .query(params![
            proposal.body.proposal_id,
            i64::try_from(maximum + 1).map_err(|_| invariant("threshold token bound overflow"))?
        ])
        .map_err(sqlite_error)?;
    let mut tokens = Vec::new();
    while let Some(row) = rows.next().map_err(sqlite_error)? {
        if tokens.len() == maximum {
            return Err(invariant(
                "nonce capture approval token inventory exceeds its bound",
            ));
        }
        let bytes: Option<Vec<u8>> = row.get(0).map_err(sqlite_error)?;
        let bytes = bytes
            .ok_or_else(|| invariant("nonce capture approval token exceeds its storage bound"))?;
        let token: GovernedApprovalToken = chio_core::canonical::UntrustedJsonText::from_wire(
            &bytes,
            MAX_PERSISTED_OPERATION_BYTES,
        )
        .and_then(|input| input.decode_canonical())
        .map_err(|error| invariant(error.to_string()))?;
        tokens.push(token);
    }
    let reservation = authority.verify_reservation(
        operation.binding(),
        usage,
        proposal,
        &packet.requirement,
        tokens,
    )?;
    let proposal_hash = reservation
        .proposal()
        .artifact_digest()
        .map_err(|error| invariant(error.to_string()))?;
    let set_hash = reservation
        .verified_set()
        .approval_set_hash()
        .map_err(|error| invariant(error.to_string()))?;
    if operation
        .threshold_proposal_hash()
        .map(AdmissionDigest::as_str)
        != Some(proposal_hash.as_str())
        || operation.approval_set_hash().map(AdmissionDigest::as_str) != Some(set_hash.as_str())
    {
        return Err(invariant(
            "nonce capture approval changed its operation binding",
        ));
    }
    qualification::verify_window(&reservation, packet.reserved_at)?;
    qualification::verify_exact_replay(
        transaction,
        operation,
        &reservation,
        &proposal_hash,
        &set_hash,
        now,
    )?;
    Ok(reservation)
}

/// Reject oversized or non-BLOB fields in SQLite before allocating them.
fn load_retained_proposal(
    connection: &rusqlite::Connection,
    operation: &AdmissionOperationV1,
) -> Result<Option<RetainedPacket>, AdmissionOperationStoreError> {
    let raw = connection
        .query_row(
            "SELECT CASE WHEN typeof(proposal_json) = 'blob' AND length(proposal_json) BETWEEN 1 AND 262144 THEN proposal_json END,
                    CASE WHEN typeof(requirement_json) = 'blob' AND length(requirement_json) BETWEEN 1 AND 262144 THEN requirement_json END,
                    reserved_at_unix_ms
             FROM threshold_approval_proposals WHERE operation_id = ?1",
            [operation.binding().operation_id().as_str()],
            |row| Ok((row.get::<_,Option<Vec<u8>>>(0)?, row.get::<_,Option<Vec<u8>>>(1)?, row.get::<_,i64>(2)?)),
        )
        .optional()
        .map_err(sqlite_error)?;
    let Some((proposal, rule, reserved_at)) = raw else {
        return Ok(None);
    };
    let proposal = proposal
        .ok_or_else(|| invariant("retained threshold proposal exceeds its storage bound"))?;
    let rule =
        rule.ok_or_else(|| invariant("retained threshold requirement exceeds its storage bound"))?;
    let proposal = chio_core::canonical::UntrustedJsonText::from_wire(
        &proposal,
        MAX_PERSISTED_OPERATION_BYTES,
    )
    .and_then(|input| input.decode_canonical())
    .map_err(|error| invariant(error.to_string()))?;
    let requirement =
        chio_core::canonical::UntrustedJsonText::from_wire(&rule, MAX_PERSISTED_OPERATION_BYTES)
            .and_then(|input| input.decode_canonical())
            .map_err(|error| invariant(error.to_string()))?;
    Ok(Some(RetainedPacket {
        proposal,
        requirement,
        reserved_at: stored_u64(reserved_at, "threshold reservation time")?,
    }))
}

/// A historical read authenticates the prior decision at its recorded
/// reservation time. It does not authorize a new dispatch or spend.
pub(in crate::admission_operation_store) fn verify_stored_operation(
    transaction: &Transaction<'_>,
    operation: &AdmissionOperationV1,
    last_update: u64,
    authorities: &dyn OriginalAdmissionAuthorities,
) -> Result<Option<ThresholdApprovalReplayReservationV1>, AdmissionOperationStoreError> {
    if !operation.binding().participant_requirements().approval {
        return Ok(None);
    }
    let retained = load_retained_proposal(transaction, operation)?;
    let binding = operation.binding();
    let usage = AdmissionAuthorityUse::Historical;
    if let Some(packet) = retained {
        let authority = authorities.resolve_threshold(binding, usage)?;
        return verify_packet(
            transaction,
            operation,
            packet,
            last_update,
            &authority,
            usage,
        )
        .map(Some);
    }
    match (
        operation.threshold_proposal(),
        operation.threshold_approval_requirement(),
    ) {
        (Some(proposal), Some(rule)) if operation.approval_set_hash().is_none() => {
            let authority = authorities.resolve_threshold(binding, usage)?;
            if authority.route() != OriginalThresholdRoute::CumulativeParked {
                return Err(invariant("approval challenge lacks its parked issuance"));
            }
            authority.verify_proposal(binding, usage, proposal, rule)?;
        }
        (None, None) if operation.threshold_proposal_hash() == operation.approval_set_hash() => {}
        _ => {
            return Err(invariant(
                "threshold replay lost its exact durable proposal reservation",
            ))
        }
    }
    Ok(None)
}

/// The time at which an operation-bound nonce is verified for liveness. An
/// operation that parked for cumulative approval bound its nonce when the
/// kernel minted the retained proposal, so its nonce is verified at that
/// creation time rather than at the later reservation, capture or replay;
/// every other operation, and an issuance recorded before any proposal
/// exists, verifies at the recorded time.
pub(in crate::admission_operation_store) fn nonce_verification_time_unix_ms(
    connection: &rusqlite::Connection,
    operation: &AdmissionOperationV1,
    recorded_at_unix_ms: u64,
    authorities: &dyn OriginalAdmissionAuthorities,
) -> Result<u64, AdmissionOperationStoreError> {
    if !operation.binding().participant_requirements().approval {
        return Ok(recorded_at_unix_ms);
    }
    let Some(packet) = load_retained_proposal(connection, operation)? else {
        if operation.threshold_proposal().is_some() && operation.approval_set_hash().is_some() {
            return Err(invariant(
                "threshold replay lost its exact durable proposal reservation",
            ));
        }
        return Ok(recorded_at_unix_ms);
    };
    let binding = operation.binding();
    let usage = AdmissionAuthorityUse::Historical;
    let proposal = &packet.proposal;
    let authority = authorities.resolve_threshold(binding, usage)?;
    authority.verify_proposal(binding, usage, proposal, &packet.requirement)?;
    if operation
        .threshold_proposal()
        .is_some_and(|issued| issued != proposal)
        || operation
            .threshold_approval_requirement()
            .is_some_and(|issued| issued != &packet.requirement)
    {
        return Err(invariant(
            "retained approval proposal does not bind this operation",
        ));
    }
    // A direct vote may predate the nonce. Only a challenge issued by
    // the kernel on this operation binds the nonce at proposal creation.
    if authority.route() == OriginalThresholdRoute::Direct {
        return Ok(recorded_at_unix_ms);
    }
    let created_at_unix_ms = proposal
        .body
        .proposal_created_at
        .checked_mul(1_000)
        .ok_or_else(|| invariant("approval proposal creation time overflows"))?;
    if created_at_unix_ms > recorded_at_unix_ms {
        return Err(invariant(
            "approval proposal was created after its nonce was recorded",
        ));
    }
    Ok(created_at_unix_ms)
}

#[cfg(test)]
#[path = "nonce_capture/witness_tests.rs"]
mod witness_tests;
