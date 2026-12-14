//! Historical caller authentication, with extra custody checks for native output.
use super::*;
use crate::admission_operation::{
    AdmissionCallerDispatchContextV1, AdmissionExecutionNonceReservationV1, AdmissionOperationV1,
    NativeCallerReleaseCustodyV1, OriginalAdmissionAuthorities, OriginalThresholdRoute,
    RetainedToolAdmissionRequestV1,
};
use chio_core::canonical::canonical_json_bytes;

/// A single historical read. The owner must load the operation, request,
/// nonce and frame together, and resolve the original keys independently.
/// None of these references conveys permission to execute or release output.
pub struct CallerDeliveryHistory<'a> {
    pub authority: &'a OriginalAdmissionAuthority,
    pub operation: &'a AdmissionOperationV1,
    pub original: &'a RetainedToolAdmissionRequestV1,
    pub nonce: &'a AdmissionExecutionNonceReservationV1,
    pub frame: &'a AdmissionCallerDispatchContextV1,
    pub authorities: &'a dyn OriginalAdmissionAuthorities,
}

impl CallerDeliveryEvidenceV1 {
    /// All arguments must be independently read from the original fenced
    /// authority. This validates historical delivery, never fresh execution.
    pub fn validate_native_original(
        &self,
        authority: &OriginalAdmissionAuthority,
        operation: &AdmissionOperationV1,
        original: &RetainedToolAdmissionRequestV1,
        nonce: &AdmissionExecutionNonceReservationV1,
        frame: &AdmissionCallerDispatchContextV1,
        authorities: &dyn OriginalAdmissionAuthorities,
    ) -> Result<NativeCallerReleaseCustodyV1, CallerDeliveryError> {
        if !operation
            .provider_attempt()
            .is_some_and(|a| a.is_native_caller_report())
        {
            return Err(CallerDeliveryError::Binding);
        }
        self.validate_original(&CallerDeliveryHistory {
            authority,
            operation,
            original,
            nonce,
            frame,
            authorities,
        })?
        .ok_or(CallerDeliveryError::Binding)
    }

    pub(super) fn validate_original(
        &self,
        history: &CallerDeliveryHistory<'_>,
    ) -> Result<Option<NativeCallerReleaseCustodyV1>, CallerDeliveryError> {
        let CallerDeliveryHistory {
            authority,
            operation,
            original,
            nonce,
            frame,
            authorities,
        } = *history;
        if !operation
            .provider_attempt()
            .is_some_and(|a| a.is_caller_report())
        {
            return Err(CallerDeliveryError::Binding);
        }
        let invalid = |_| CallerDeliveryError::Binding;
        authority
            .require_binding(operation.binding(), AdmissionAuthorityUse::Historical)
            .map_err(|_| CallerDeliveryError::Binding)?;
        // Only the independent original selection supplies verification keys.
        // The retained request and nonce corroborate different roles.
        let receipt = authority.receipt_key();
        let dispatch = authority.dispatch_key();
        if receipt.id() == dispatch.id()
            || !original
                .frozen_receipt_signing_identity()
                .matches_receipt_key(receipt)
            || nonce.issuer() != dispatch
            || nonce.issuer().as_bytes() != dispatch.as_bytes()
            || operation
                .execution_nonce_issuance_digest()
                .is_none_or(|digest| digest.as_str() != sha256_hex(nonce.canonical_bytes()))
            || operation.execution_nonce_id() != Some(nonce.nonce_id())
        {
            return Err(CallerDeliveryError::Binding);
        }
        let frame = AdmissionCallerDispatchContextV1::from_canonical_bytes(
            frame.canonical_bytes(),
            operation,
            original,
        )
        .map_err(invalid)?;
        let custody = frame
            .native_release_custody(operation, original)
            .map_err(invalid)?;
        if custody.is_some()
            != operation
                .provider_attempt()
                .is_some_and(|a| a.is_native_caller_report())
        {
            return Err(CallerDeliveryError::Binding);
        }
        let payload: serde_json::Value = chio_core::canonical::UntrustedJsonText::from_wire(
            frame.kernel_context_json(),
            crate::admission_operation::AdmissionCallerDispatchContextV1::MAX_KERNEL_CONTEXT_BYTES,
        )
        .and_then(|input| input.decode_signed())
        .map_err(|_| CallerDeliveryError::Shape)?;
        let not_before_unix_ms = payload
            .get("frozen_at_unix_ms")
            .and_then(serde_json::Value::as_u64)
            .ok_or(CallerDeliveryError::Binding)?;
        // The original Dispatch signature covers the entire frame digest.
        // Ordinary callers may have a shorter live credential deadline. Native
        // callers must also match the independent custody deadline exactly.
        let start_deadline = payload
            .get("start_valid_until_unix_ms")
            .and_then(serde_json::Value::as_u64)
            .ok_or(CallerDeliveryError::Binding)?;
        if start_deadline <= not_before_unix_ms
            || start_deadline > MAX_SAFE_INTEGER
            || custody
                .as_ref()
                .is_some_and(|c| c.valid_until_unix_ms() != start_deadline)
        {
            return Err(CallerDeliveryError::Binding);
        }
        let request = original.request_for_revalidation();
        let executor = original
            .authority_profile()
            .caller_executor()
            .ok_or(CallerDeliveryError::Binding)?;
        let digest = |field, bytes: &[u8]| {
            AdmissionDigest::try_new(field, sha256_hex(bytes))
                .map_err(|_| CallerDeliveryError::Binding)
        };
        let invocation = CallerInvocationBindingV1 {
            operation_id: operation.binding().operation_id().clone(),
            request_id: operation.binding().request_id().clone(),
            request_binding_hash: operation.binding().request_binding_hash().clone(),
            capability_id: operation.binding().capability_id().clone(),
            capability_digest: digest(
                "capability_digest",
                &canonical_json_bytes(&request.capability)
                    .map_err(|_| CallerDeliveryError::Shape)?,
            )?,
            server_id: AdmissionIdentifier::try_new("server_id", request.server_id.clone())
                .map_err(|_| CallerDeliveryError::Binding)?,
            tool_name: AdmissionIdentifier::try_new("tool_name", request.tool_name.clone())
                .map_err(|_| CallerDeliveryError::Binding)?,
            parameters_digest: operation.binding().action_parameter_hash().clone(),
        };
        self.report.verify_retained(
            &self.authorization,
            authority,
            operation.binding(),
            executor,
            &invocation,
        )?;
        if self.authorization.authorization.not_before_unix_ms != not_before_unix_ms
            || &self
                .authorization
                .authorization
                .committed
                .frozen_context_digest
                != frame.digest()
        {
            return Err(CallerDeliveryError::Binding);
        }
        check_frozen_signers(
            &payload,
            dispatch.id(),
            original.frozen_receipt_signing_identity(),
        )?;
        check_frozen_participants(&payload, operation)?;
        let horizon =
            original_nonce_horizon(operation, original, nonce, authorities, not_before_unix_ms)?;
        authority
            .verify_reservation(
                nonce.canonical_bytes(),
                operation,
                original,
                horizon.verified_at_unix_ms,
            )
            .map_err(invalid)?;
        let expires_at_unix_ms = horizon
            .expires_at
            .min(request.capability.expires_at)
            .checked_mul(1000)
            .ok_or(CallerDeliveryError::Binding)?
            .min(start_deadline);
        let expected = CallerDispatchAuthorizationBodyV1 {
            schema: CALLER_DISPATCH_AUTHORIZATION_SCHEMA.into(),
            signer: dispatch.id(),
            executor: executor.clone(),
            invocation,
            committed: CallerCommittedDispatchV1 {
                execution_nonce_id: operation
                    .execution_nonce_id()
                    .cloned()
                    .ok_or(CallerDeliveryError::Binding)?,
                budget_hold_id: operation
                    .budget_hold_id()
                    .cloned()
                    .ok_or(CallerDeliveryError::Binding)?,
                dispatch_commit: operation
                    .dispatch_commit()
                    .cloned()
                    .ok_or(CallerDeliveryError::Binding)?,
                frozen_context_digest: frame.digest().clone(),
            },
            not_before_unix_ms,
            expires_at_unix_ms,
        };
        if self.authorization.authorization != expected {
            return Err(CallerDeliveryError::Binding);
        }
        Ok(custody)
    }
}

/// The signed frame digest commits to bytes. Check that those bytes name
/// exactly the original Dispatch signer and the independently bound Receipt.
pub(super) fn check_frozen_signers(
    payload: &serde_json::Value,
    dispatch: KeyId,
    receipt: &crate::FrozenSignerIdentityV1,
) -> Result<(), CallerDeliveryError> {
    let field = |name: &str| payload.get(name).ok_or(CallerDeliveryError::Binding);
    let signer = KeyId::deserialize(field("signer")?).map_err(|_| CallerDeliveryError::Binding)?;
    let selection =
        crate::FrozenSignerIdentityV1::deserialize_receipt(field("receipt_signing_identity")?)
            .map_err(|_| CallerDeliveryError::Binding)?;
    if signer != dispatch || selection.key_id() == signer || &selection != receipt {
        return Err(CallerDeliveryError::Binding);
    }
    Ok(())
}

/// Match the dispatch-signed participant commitments before deciding
/// whether the original nonce window is eligible for any extension.
fn check_frozen_participants(
    payload: &serde_json::Value,
    operation: &AdmissionOperationV1,
) -> Result<(), CallerDeliveryError> {
    let participants = payload
        .get("participants")
        .and_then(serde_json::Value::as_object)
        .ok_or(CallerDeliveryError::Binding)?;
    let matches = |field: &str, expected: Option<&str>| match expected {
        Some(digest) => participants.get(field).and_then(serde_json::Value::as_str) == Some(digest),
        None => participants.get(field) == Some(&serde_json::Value::Null),
    };
    fn frozen_digest(value: &impl Serialize) -> Result<String, CallerDeliveryError> {
        canonical_json_bytes(value)
            .map(|bytes| sha256_hex(&bytes))
            .map_err(|_| CallerDeliveryError::Shape)
    }
    let proposal = operation
        .threshold_proposal()
        .map(frozen_digest)
        .transpose()?;
    let requirement = operation
        .threshold_approval_requirement()
        .map(frozen_digest)
        .transpose()?;
    if !matches(
        "execution_nonce_issuance_digest",
        operation
            .execution_nonce_issuance_digest()
            .map(AdmissionDigest::as_str),
    ) || !matches(
        "threshold_proposal_hash",
        operation
            .threshold_proposal_hash()
            .map(AdmissionDigest::as_str),
    ) || !matches(
        "approval_set_hash",
        operation.approval_set_hash().map(AdmissionDigest::as_str),
    ) || !matches("threshold_proposal_body_digest", proposal.as_deref())
        || match requirement {
            Some(digest) => !matches("threshold_requirement_digest", Some(&digest)),
            None => participants.contains_key("threshold_requirement_digest"),
        }
    {
        return Err(CallerDeliveryError::Binding);
    }
    Ok(())
}

struct NonceHorizon {
    verified_at_unix_ms: u64,
    expires_at: u64,
}

/// Reconstruct the original signed window. Only a verified cumulative hold
/// can replace the nonce deadline with the parked proposal deadline.
fn original_nonce_horizon(
    operation: &AdmissionOperationV1,
    original: &RetainedToolAdmissionRequestV1,
    nonce: &AdmissionExecutionNonceReservationV1,
    authorities: &dyn OriginalAdmissionAuthorities,
    frozen_at: u64,
) -> Result<NonceHorizon, CallerDeliveryError> {
    let signed = nonce.signed_nonce();
    let ordinary = NonceHorizon {
        verified_at_unix_ms: frozen_at,
        expires_at: u64::try_from(signed.expires_at()).map_err(|_| CallerDeliveryError::Binding)?,
    };
    let binding = operation.binding();
    let (proposal, requirement) = match (
        operation.threshold_proposal(),
        operation.threshold_approval_requirement(),
        operation.threshold_proposal_hash(),
        operation.approval_set_hash(),
    ) {
        // Neither an unmarked attempt nor a singular digest pair may
        // extend a nonce. No authority is inferred from missing fields.
        (None, None, None, None) => return Ok(ordinary),
        (None, None, Some(proposal), Some(set))
            if binding.participant_requirements().approval && proposal == set =>
        {
            return Ok(ordinary)
        }
        (Some(proposal), Some(requirement), Some(_), Some(_))
            if binding.participant_requirements().approval =>
        {
            (proposal, requirement)
        }
        _ => return Err(CallerDeliveryError::Binding),
    };
    let usage = AdmissionAuthorityUse::Historical;
    let threshold = authorities
        .resolve_threshold(binding, usage)
        .map_err(|_| CallerDeliveryError::Binding)?;
    let set = threshold
        .verify_retained_set(binding, usage, proposal, requirement)
        .map_err(|_| CallerDeliveryError::Binding)?;
    if operation
        .threshold_proposal_hash()
        .map(AdmissionDigest::as_str)
        != Some(set.verified_set().threshold_proposal_hash())
        || operation.approval_set_hash().map(AdmissionDigest::as_str)
            != Some(
                set.verified_set()
                    .approval_set_hash()
                    .map_err(|_| CallerDeliveryError::Binding)?
                    .as_str(),
            )
    {
        return Err(CallerDeliveryError::Binding);
    }
    let request = original.request_for_revalidation();
    let intent = request
        .governed_intent
        .as_ref()
        .ok_or(CallerDeliveryError::Binding)?;
    let body = proposal.body();
    let deadline = body
        .proposal_created_at
        .checked_add(requirement.proposal_timeout_seconds())
        .ok_or(CallerDeliveryError::Binding)?
        .min(request.capability.expires_at)
        .min(intent.governed_operation_expires_at().unwrap_or(u64::MAX));
    if body.subject != request.capability.subject
        || body.governed_intent_hash
            != intent
                .binding_hash()
                .map_err(|_| CallerDeliveryError::Binding)?
        || body.proposal_deadline != deadline
        || body.proposal_created_at > frozen_at / 1000
        || frozen_at / 1000 >= deadline
    {
        return Err(CallerDeliveryError::Binding);
    }
    // Vote lifetime constrains the original authorized start, never the
    // later delivery of a report or the clock at historical verification.
    let mut vote_deadline = deadline;
    for vote in set.tokens() {
        if vote.issued_at < body.proposal_created_at
            || vote.issued_at > frozen_at / 1000
            || vote.expires_at <= frozen_at / 1000
            || vote.expires_at > deadline
        {
            return Err(CallerDeliveryError::Binding);
        }
        vote_deadline = vote_deadline.min(vote.expires_at);
    }
    let route = threshold.route();
    if matches!(route, OriginalThresholdRoute::CumulativeParked)
        && body.proposal_id != binding.operation_id().as_str()
    {
        return Err(CallerDeliveryError::Binding);
    }
    threshold_horizon(
        route,
        ordinary,
        signed.nonce.issued_at,
        body.proposal_created_at,
        vote_deadline,
    )
}

fn threshold_horizon(
    route: OriginalThresholdRoute,
    ordinary: NonceHorizon,
    issued_at: i64,
    proposal_created_at: u64,
    deadline: u64,
) -> Result<NonceHorizon, CallerDeliveryError> {
    match route {
        OriginalThresholdRoute::Direct => Ok(NonceHorizon {
            expires_at: ordinary.expires_at.min(deadline),
            ..ordinary
        }),
        OriginalThresholdRoute::CumulativeParked => {
            let issued_at = u64::try_from(issued_at).map_err(|_| CallerDeliveryError::Binding)?;
            if proposal_created_at < issued_at || proposal_created_at >= ordinary.expires_at {
                return Err(CallerDeliveryError::Binding);
            }
            Ok(NonceHorizon {
                verified_at_unix_ms: proposal_created_at
                    .checked_mul(1000)
                    .ok_or(CallerDeliveryError::Binding)?,
                expires_at: deadline,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_proposal_cannot_extend_the_original_nonce() -> Result<(), CallerDeliveryError> {
        let original = || NonceHorizon {
            verified_at_unix_ms: 14_000,
            expires_at: 15,
        };
        let direct = threshold_horizon(OriginalThresholdRoute::Direct, original(), 10, 12, 30)?;
        assert_eq!(direct.verified_at_unix_ms, 14_000);
        assert_eq!(direct.expires_at, 15);
        let parked = threshold_horizon(
            OriginalThresholdRoute::CumulativeParked,
            original(),
            10,
            12,
            30,
        )?;
        assert_eq!(parked.verified_at_unix_ms, 12_000);
        assert_eq!(parked.expires_at, 30);
        for invalid in [9, 15] {
            assert!(threshold_horizon(
                OriginalThresholdRoute::CumulativeParked,
                original(),
                10,
                invalid,
                30
            )
            .is_err());
        }
        Ok(())
    }
}
