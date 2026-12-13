//! Signed artifacts stamp the identity that produced the signature.
use crate::capability::governance::{
    GovernedApprovalDecision, GovernedApprovalToken, GovernedApprovalTokenBody,
    ThresholdApprovalProposal, ThresholdApprovalProposalBody, THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
};
use crate::crypto::{sha256_hex, Keypair};
use crate::error::Result;
use crate::receipt::lineage::{ChildRequestReceipt, ChildRequestReceiptBody, SignedExportEnvelope};
use crate::session::{OperationKind, OperationTerminalState, RequestId, SessionId};
use alloc::sync::Arc;

#[test]
fn governed_approval_token_stamps_the_signing_identity() -> Result<()> {
    use crate::crypto::{AuthorityRole, DisjointRoleKeys, RoleSigner};

    let signer_key = Keypair::from_seed(&[84; 32]);
    let pin = signer_key.public_key();
    let token = GovernedApprovalToken::sign(
        GovernedApprovalTokenBody {
            id: "approval-rotated".to_string(),
            approver: pin.id(),
            subject: Keypair::from_seed(&[83; 32]).public_key().id(),
            governed_intent_hash: "a".repeat(64),
            request_id: "req-rotated".to_string(),
            threshold_proposal_hash: None,
            issued_at: 100,
            expires_at: 200,
            decision: GovernedApprovalDecision::Approved,
        },
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(signer_key)),
    )?;
    assert_eq!(token.approver, pin.id());
    let keys = DisjointRoleKeys::from_pins([(AuthorityRole::Subject, pin.clone())])?;
    assert!(token.verify_signature(&pin.id(), &keys)?);
    Ok(())
}

#[test]
fn threshold_approval_proposal_stamps_the_signing_identity() -> Result<()> {
    use crate::crypto::{AuthorityRole, DisjointRoleKeys, RoleSigner};

    let signer_key = Keypair::from_seed(&[85; 32]);
    let pin = signer_key.public_key();
    let proposal = ThresholdApprovalProposal::sign(
        ThresholdApprovalProposalBody {
            schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.to_string(),
            proposal_id: "proposal-rotated".to_string(),
            request_id: "req-rotated".to_string(),
            governed_intent_hash: "a".repeat(64),
            subject: Keypair::from_seed(&[83; 32]).public_key().id(),
            authorizing_capability_digest: "b".repeat(64),
            policy_hash: "c".repeat(64),
            threshold: 1,
            eligible_set_digest: "d".repeat(64),
            proposal_created_at: 100,
            proposal_deadline: 200,
            policy_authority: pin.id(),
        },
        &RoleSigner::new(AuthorityRole::Capability, Arc::new(signer_key)),
    )?;
    assert_eq!(proposal.policy_authority(), &pin.id());
    let keys = DisjointRoleKeys::from_pins([(AuthorityRole::Capability, pin.clone())])?;
    assert!(proposal.verify_signature(&pin.id(), &keys)?);
    Ok(())
}

#[test]
fn child_request_receipt_stamps_the_signing_identity() -> Result<()> {
    let signer_key = Keypair::from_seed(&[82; 32]);
    let receipt = ChildRequestReceipt::sign(
        ChildRequestReceiptBody {
            id: "child-rotated".to_string(),
            timestamp: 1_710_000_001,
            session_id: SessionId::new("sess-rotated"),
            parent_request_id: RequestId::new("parent-rotated"),
            request_id: RequestId::new("child-rotated"),
            operation_kind: OperationKind::CreateMessage,
            terminal_state: OperationTerminalState::Completed,
            outcome_hash: sha256_hex(b"rotated"),
            policy_hash: "c".repeat(64),
            metadata: None,
            kernel_key: signer_key.public_key(),
        },
        &signer_key,
    )?;
    assert!(receipt.verify_integrity_embedded_key()?);
    Ok(())
}

#[test]
fn signed_export_envelope_stamps_the_signing_identity() -> Result<()> {
    let signer_key = Keypair::from_seed(&[82; 32]);
    #[derive(Clone, serde::Serialize)]
    struct RotatedExport(&'static str);
    impl crate::receipt::lineage::SignedExportPayload for RotatedExport {
        const SCHEMA_ID: &'static str = crate::receipt::evidence::EVIDENCE_EXPORT_COMMITMENT_SCHEMA;
    }
    use crate::crypto::{AuthorityRole, DisjointRoleKeys, RoleSigner};
    let public = signer_key.public_key();
    let signer = RoleSigner::new(AuthorityRole::Receipt, std::sync::Arc::new(signer_key));
    let envelope = SignedExportEnvelope::sign(RotatedExport("export-rotated"), &signer)?;
    assert_eq!(envelope.signer, public.id());
    let keys = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, public.clone())])?;
    assert_eq!(*envelope.verify(&keys)?.signer(), public.id());
    Ok(())
}

fn other_key() -> crate::crypto::PublicKey {
    Keypair::from_seed(&[0x5a; 32]).public_key()
}

#[test]
fn pinned_verify_refuses_a_foreign_approver_proposer_or_kernel_key() -> Result<()> {
    use crate::crypto::{AuthorityRole, DisjointRoleKeys, RoleSigner};

    let approver = Keypair::from_seed(&[84; 32]);
    let policy = Keypair::from_seed(&[85; 32]);
    let approver_pin = approver.public_key().id();
    let policy_pin = policy.public_key().id();
    let keys = DisjointRoleKeys::from_pins([
        (AuthorityRole::Subject, approver.public_key()),
        (AuthorityRole::Capability, policy.public_key()),
    ])?;
    let token = GovernedApprovalToken::sign(
        GovernedApprovalTokenBody {
            id: "approval-pinned".to_string(),
            approver: approver_pin,
            subject: Keypair::from_seed(&[83; 32]).public_key().id(),
            governed_intent_hash: "a".repeat(64),
            request_id: "req-pinned".to_string(),
            threshold_proposal_hash: None,
            issued_at: 100,
            expires_at: 200,
            decision: GovernedApprovalDecision::Approved,
        },
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(approver)),
    )?;
    assert!(matches!(
        token.verify_signature(&other_key().id(), &keys),
        Err(crate::Error::SignerKeyMismatch)
    ));
    assert!(matches!(
        token.verify_signature_at(&other_key().id(), 150, &keys),
        Err(crate::Error::SignerKeyMismatch)
    ));
    assert!(token.verify_signature_at(&approver_pin, 150, &keys)?);

    let proposal = ThresholdApprovalProposal::sign(
        ThresholdApprovalProposalBody {
            schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.to_string(),
            proposal_id: "proposal-pinned".to_string(),
            request_id: "req-pinned".to_string(),
            governed_intent_hash: "a".repeat(64),
            subject: Keypair::from_seed(&[83; 32]).public_key().id(),
            authorizing_capability_digest: "b".repeat(64),
            policy_hash: "c".repeat(64),
            threshold: 1,
            eligible_set_digest: "d".repeat(64),
            proposal_created_at: 100,
            proposal_deadline: 200,
            policy_authority: policy_pin,
        },
        &RoleSigner::new(AuthorityRole::Capability, Arc::new(policy)),
    )?;
    assert!(matches!(
        proposal.verify_signature(&other_key().id(), &keys),
        Err(crate::Error::SignerKeyMismatch)
    ));
    assert!(proposal.verify_signature(&policy_pin, &keys)?);

    let signer_key = Keypair::from_seed(&[82; 32]);
    let signer = signer_key.public_key();
    let receipt = ChildRequestReceipt::sign(
        ChildRequestReceiptBody {
            id: "child-pinned".to_string(),
            timestamp: 1_710_000_001,
            session_id: SessionId::new("sess-pinned"),
            parent_request_id: RequestId::new("parent-pinned"),
            request_id: RequestId::new("child-pinned"),
            operation_kind: OperationKind::CreateMessage,
            terminal_state: OperationTerminalState::Completed,
            outcome_hash: sha256_hex(b"pinned"),
            policy_hash: "c".repeat(64),
            metadata: None,
            kernel_key: signer.clone(),
        },
        &signer_key,
    )?;
    assert!(matches!(
        receipt.verify_signature(&other_key()),
        Err(crate::Error::SignerKeyMismatch)
    ));
    assert!(receipt.verify_signature(&signer)?);
    Ok(())
}
