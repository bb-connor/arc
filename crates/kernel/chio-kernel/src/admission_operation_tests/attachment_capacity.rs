use chio_core::canonical::UntrustedJsonText;
use chio_core::capability::governance::{
    verify_approvals, ApprovalSetBody, GovernedApprovalDecision, GovernedApprovalToken,
    GovernedApprovalTokenBody, ThresholdApprovalProposal, ThresholdApprovalProposalBody,
    THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
};
use chio_core::capability::threshold_approval::{
    ThresholdApprovalRequirement, ThresholdApproverIdentity,
};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, RoleSigner};
use std::sync::Arc;

use super::*;

fn apply(
    operation: AdmissionOperationV1,
    attachments: Vec<AdmissionAttachment>,
    next: Option<AdmissionOperationState>,
) -> Result<AdmissionOperationV1, AdmissionOperationError> {
    let command = AdmissionOperationCommand::new(
        operation.binding.operation_id.clone(),
        operation.version,
        lease(&operation, operation.version),
        attachments,
        next,
        None,
        None,
    )?;
    Ok(operation.apply_command(&command, 1_000)?.into_operation())
}

struct ApprovalFixture {
    binding: AdmissionOperationBindingV1,
    proposal: ThresholdApprovalProposal,
    requirement: ThresholdApprovalRequirement,
    approval_set_hash: AdmissionDigest,
}

fn approval_fixture() -> Result<ApprovalFixture, Box<dyn std::error::Error>> {
    // This checks the operation representation, not admission of an unsupported
    // combined caller profile. Participant selection and live custody stay with
    // their existing authorities; a larger attachment set cannot grant them.
    let requirements = AdmissionParticipantRequirements {
        approval: true,
        execution_nonce: true,
        outcome_eligibility: true,
        ..channel_requirements()
    };
    let binding = AdmissionOperationBindingV1::new(AdmissionOperationBindingInputV1 {
        kind: AdmissionOperationKind::ToolDispatch,
        namespace: namespace("tenant-123"),
        request_id: identifier("request_id", "rich-attachments"),
        capability_id: identifier("capability_id", "cap-attachments"),
        authorization_capability_hash: digest("authorization_hash", AUTH_HASH),
        request_binding: AdmissionRequestBindingV1::new(
            digest("immutable_request_hash", REQUEST_HASH),
            requirements,
        )?,
        policy_hash: digest("policy_hash", POLICY_HASH),
        effect_class: SideEffectClass::Monetary,
    })?;
    let policy = Keypair::from_seed(&[74; 32]);
    let approver = Keypair::from_seed(&[75; 32]);
    let subject = Keypair::from_seed(&[76; 32]).public_key().id();
    let policy_id = policy.public_key().id();
    let approver_id = approver.public_key().id();
    let pins = DisjointRoleKeys::from_pins([
        (AuthorityRole::Capability, policy.public_key()),
        (AuthorityRole::Subject, approver.public_key()),
    ])?;
    let requirement = ThresholdApprovalRequirement::new(
        POLICY_HASH.into(),
        1,
        vec![ThresholdApproverIdentity {
            identifier: "attachment-approver".into(),
            public_key: approver.public_key(),
        }],
        "attachment-directory".into(),
        200,
    )?;
    let proposal = ThresholdApprovalProposal::sign(
        ThresholdApprovalProposalBody {
            schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.into(),
            proposal_id: "proposal-attachments".into(),
            request_id: binding.request_id.as_str().into(),
            governed_intent_hash: REQUEST_HASH.into(),
            subject,
            authorizing_capability_digest: AUTH_HASH.into(),
            policy_hash: POLICY_HASH.into(),
            threshold: 1,
            eligible_set_digest: requirement.eligible_set_digest.clone(),
            proposal_created_at: 900,
            proposal_deadline: 1_100,
            policy_authority: policy_id,
        },
        &RoleSigner::new(AuthorityRole::Capability, Arc::new(policy)),
    )?;
    assert!(proposal.verify_signature(&policy_id, &pins)?);
    let proposal_hash = proposal.proposal_hash()?;
    let token = GovernedApprovalToken::sign(
        GovernedApprovalTokenBody {
            id: "approval-attachments".into(),
            approver: approver_id,
            subject,
            governed_intent_hash: REQUEST_HASH.into(),
            request_id: binding.request_id.as_str().into(),
            threshold_proposal_hash: Some(proposal_hash.clone()),
            issued_at: 910,
            expires_at: 1_090,
            decision: GovernedApprovalDecision::Approved,
        },
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(approver)),
    )?;
    let tokens = std::slice::from_ref(&token);
    assert!(verify_approvals(tokens, &proposal, &requirement, &approver_id, &pins).is_err());
    let verified = verify_approvals(tokens, &proposal, &requirement, &policy_id, &pins)?;
    let set = ApprovalSetBody::new(&verified, &proposal)?;
    let approval_set_hash = digest("approval_set_hash", &set.approval_set_hash()?);
    Ok(ApprovalFixture {
        binding,
        proposal,
        requirement,
        approval_set_hash,
    })
}

fn canonical_reload(
    operation: &AdmissionOperationV1,
) -> Result<AdmissionOperationV1, Box<dyn std::error::Error>> {
    // Same full-row bound as chio-store-sqlite's MAX_PERSISTED_OPERATION_BYTES.
    let bytes = canonical_json_bytes(&operation.to_persisted())?;
    let stored = UntrustedJsonText::from_wire(&bytes, 256 * 1024)?.decode_signed()?;
    let restored = AdmissionOperationV1::from_persisted(stored)?;
    assert_eq!(canonical_json_bytes(&restored.to_persisted())?, bytes);
    Ok(restored)
}

#[test]
fn rich_native_caller_attachments_survive_outcome_append_and_persistence(
) -> Result<(), Box<dyn std::error::Error>> {
    let ApprovalFixture {
        binding,
        proposal,
        requirement,
        approval_set_hash,
    } = approval_fixture()?;
    let proposal_hash = proposal.proposal_hash()?;
    let hash = digest("attachment_digest", CONTENT_HASH);
    let mut operation = apply(
        AdmissionOperationV1::prepare(binding, 7)?,
        vec![
            AdmissionAttachment::ThresholdProposalHash(digest(
                "threshold_proposal_hash",
                &proposal_hash,
            )),
            AdmissionAttachment::ThresholdProposal(Box::new(proposal)),
            AdmissionAttachment::ThresholdApprovalRequirement(Box::new(requirement.clone())),
            AdmissionAttachment::SupplementalAuthorizationDigest(hash.clone()),
            AdmissionAttachment::OutcomeEligibilityDigest(hash.clone()),
            AdmissionAttachment::ChannelReservationProposalDigest(hash.clone()),
            AdmissionAttachment::ExecutionNonceIssuanceDigest(hash.clone()),
            AdmissionAttachment::ExecutionNoncePreflightDigest(hash.clone()),
            AdmissionAttachment::RuntimeParticipantLedgerDigest(hash.clone()),
            AdmissionAttachment::GovernedApprovalLedgerDigest(hash.clone()),
            AdmissionAttachment::DpopReplayLedgerDigest(hash.clone()),
        ],
        None,
    )?;
    let mut attempt = provider_attempt(&operation, "attempt-attachments");
    attempt.transport_id = format!(
        "{}server",
        ProviderAttemptBindingV1::NATIVE_CALLER_REPORT_TRANSPORT_PREFIX,
    );
    for (next, attachments) in [
        (
            AdmissionOperationState::BrokerAttemptRegistered,
            vec![AdmissionAttachment::BrokerAttempt(attempt)],
        ),
        (
            AdmissionOperationState::BudgetAuthorized,
            vec![AdmissionAttachment::BudgetHoldId(identifier(
                "budget_hold_id",
                "hold-1",
            ))],
        ),
        (
            AdmissionOperationState::ApprovalReserved,
            vec![
                AdmissionAttachment::ApprovalSetHash(approval_set_hash),
                AdmissionAttachment::ChannelReservationDigest(hash.clone()),
                AdmissionAttachment::ExecutionNonceId(identifier("execution_nonce_id", "nonce-1")),
            ],
        ),
        (AdmissionOperationState::ReadyToDispatch, vec![]),
        (AdmissionOperationState::CapturePending, vec![]),
        (
            AdmissionOperationState::DispatchCommitted,
            vec![
                AdmissionAttachment::CallerDispatchContextDigest(hash.clone()),
                AdmissionAttachment::NativeDispatchLedgerDigest(hash.clone()),
            ],
        ),
    ] {
        operation = apply(operation, attachments, Some(next))?;
    }
    assert_eq!(operation.attachments.as_slice().len(), 18);
    assert_eq!(
        operation.threshold_approval_requirement(),
        Some(&requirement)
    );
    assert_eq!(
        AdmissionOperationV1::from_persisted(operation.to_persisted())?,
        operation
    );
    let finalized = apply(
        operation,
        vec![AdmissionAttachment::ToolOutcomeId(hash.clone())],
        Some(AdmissionOperationState::Finalizing),
    )?;
    assert_eq!(finalized.attachments.as_slice().len(), 19);
    let restored = canonical_reload(&finalized)?;
    assert_eq!(
        restored.threshold_approval_requirement(),
        Some(&requirement)
    );
    assert_eq!(restored, finalized);

    // The requirement stays bound after leaving the pending phase, even
    // when its own eligible-set digest is internally consistent.
    let mut changed = restored.to_persisted();
    for attachment in &mut changed.attachments.0 {
        if let AdmissionAttachment::ThresholdApprovalRequirement(policy) = attachment {
            policy.policy_hash = AUTH_HASH.to_owned();
            policy.validate()?;
        }
    }
    assert_eq!(
        AdmissionOperationV1::from_persisted(changed),
        Err(AdmissionOperationError::ThresholdApprovalRequirementMismatch)
    );

    let mut duplicated = restored.to_persisted();
    duplicated
        .attachments
        .0
        .push(AdmissionAttachment::NativeDispatchLedgerDigest(hash));
    assert_eq!(
        AdmissionOperationV1::from_persisted(duplicated),
        Err(AdmissionOperationError::DuplicateAttachment {
            field: "persisted_attachment_set"
        }),
    );
    Ok(())
}

#[test]
fn pending_threshold_requires_the_original_requirement_on_transition_and_reload(
) -> Result<(), Box<dyn std::error::Error>> {
    let ApprovalFixture {
        binding,
        proposal,
        requirement,
        ..
    } = approval_fixture()?;
    let prepared = AdmissionOperationV1::prepare(binding, 7)?;
    let attempt = provider_attempt(&prepared, "approval-attempt");
    let registered = apply(
        prepared,
        vec![
            AdmissionAttachment::BrokerAttempt(attempt),
            AdmissionAttachment::ChannelReservationProposalDigest(digest("channel", CONTENT_HASH)),
        ],
        Some(AdmissionOperationState::BrokerAttemptRegistered),
    )?;
    let hash = digest("threshold_proposal_hash", &proposal.proposal_hash()?);
    let park = |policy: Option<ThresholdApprovalRequirement>| {
        let mut attachments = vec![
            AdmissionAttachment::ThresholdProposalHash(hash.clone()),
            AdmissionAttachment::ThresholdProposal(Box::new(proposal.clone())),
            AdmissionAttachment::BudgetHoldId(identifier("budget_hold_id", "hold-1")),
        ];
        if let Some(policy) = policy {
            attachments.push(AdmissionAttachment::ThresholdApprovalRequirement(Box::new(
                policy,
            )));
        }
        apply(
            registered.clone(),
            attachments,
            Some(AdmissionOperationState::ApprovalRequired),
        )
    };
    assert_eq!(
        park(None),
        Err(AdmissionOperationError::MissingParticipantAttachment {
            field: "threshold_approval_requirement",
        })
    );
    let mut changed = requirement.clone();
    changed.eligible_approvers[0]
        .identifier
        .push_str("-changed");
    // A stale carried digest fails reconstruction. Recomputing the changed
    // roster's own digest must still fail against the signed proposal.
    assert_eq!(
        park(Some(changed.clone())),
        Err(AdmissionOperationError::ThresholdApprovalRequirementMismatch)
    );
    let replacement = ThresholdApprovalRequirement::new(
        changed.policy_hash,
        changed.threshold,
        changed.eligible_approvers,
        changed.directory_version,
        changed.timeout_seconds,
    )?;
    assert_eq!(
        park(Some(replacement)),
        Err(AdmissionOperationError::ThresholdApprovalRequirementMismatch)
    );
    let mut shortened = requirement.clone();
    shortened.timeout_seconds -= 1;
    assert_eq!(
        park(Some(shortened)),
        Err(AdmissionOperationError::ThresholdApprovalRequirementMismatch)
    );

    let parked = park(Some(requirement.clone()))?;
    let restored = canonical_reload(&parked)?;
    assert_eq!(restored, parked);
    assert_eq!(restored.binding(), registered.binding());
    assert_eq!(
        restored.threshold_approval_requirement(),
        Some(&requirement)
    );
    assert_eq!(
        restored.parked_approval_deadline_unix_ms()?,
        Some(1_100_000)
    );
    let policy = AdmissionAttachment::ThresholdApprovalRequirement(Box::new(requirement.clone()));
    assert_eq!(apply(restored.clone(), vec![policy], None)?, restored);
    let mut rotated = requirement;
    rotated.directory_version.push_str("-next");
    assert_eq!(
        apply(
            restored.clone(),
            vec![AdmissionAttachment::ThresholdApprovalRequirement(Box::new(
                rotated
            ))],
            None
        ),
        Err(AdmissionOperationError::AttachmentConflict {
            field: "threshold_approval_requirement"
        })
    );
    for (kind, field) in [
        (
            AdmissionAttachmentKind::ThresholdProposalBody,
            "threshold_proposal",
        ),
        (
            AdmissionAttachmentKind::ThresholdApprovalRequirement,
            "threshold_approval_requirement",
        ),
    ] {
        let mut missing = restored.to_persisted();
        missing.attachments.0.retain(|a| a.kind() != kind);
        assert_eq!(
            AdmissionOperationV1::from_persisted(missing),
            Err(AdmissionOperationError::MissingParticipantAttachment { field })
        );
    }
    Ok(())
}
