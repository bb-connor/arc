use std::sync::Arc;

use chio_core::capability::governance::{
    GovernedApprovalDecision, GovernedApprovalToken, GovernedApprovalTokenBody,
    GovernedTransactionIntent, GovernedTransactionIntentBody,
};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
use chio_security_types::clock::FixedClock;
use chio_test_support::prelude::*;

use super::settle_api::{
    verify_governed_approval, ApprovalBinding, ApprovalWitnessPins, InMemoryApprovalReplayStore,
    VerifiedApproval,
};

pub fn witness(binding: &ApprovalBinding) -> VerifiedApproval {
    let approver = Keypair::from_seed(&[81; 32]);
    let subject = Keypair::from_seed(&[82; 32]);
    let keys = DisjointRoleKeys::from_pins([
        (AuthorityRole::Subject, approver.public_key()),
        (AuthorityRole::Subject, subject.public_key()),
    ])
    .test_unwrap();
    let pins = ApprovalWitnessPins {
        expected_approver: &approver.public_key().id(),
        expected_subject: &subject.public_key().id(),
        keys: &keys,
    };
    let intent = GovernedTransactionIntent {
        id: "approval-binding-intent".to_string(),
        server_id: "settlement".to_string(),
        tool_name: "prepare".to_string(),
        purpose: "approved artifact".to_string(),
        max_amount: None,
        commerce: None,
        metered_billing: None,
        runtime_attestation: None,
        call_chain: None,
        autonomy: None,
        context: Some(serde_json::json!({"chioSettlementBinding": binding})),
        body: GovernedTransactionIntentBody::ToolInvocation,
    };
    let token = GovernedApprovalToken::sign(
        GovernedApprovalTokenBody {
            id: "approval-binding-token".to_string(),
            approver: approver.public_key().id(),
            subject: subject.public_key().id(),
            governed_intent_hash: intent.binding_hash().test_unwrap(),
            request_id: "approval-binding-request".to_string(),
            threshold_proposal_hash: None,
            issued_at: 90,
            expires_at: 200,
            decision: GovernedApprovalDecision::Approved,
        },
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(approver)),
    )
    .test_unwrap();
    verify_governed_approval(
        &token,
        &intent,
        &pins,
        "approval-binding-request",
        Arc::new(FixedClock::new(100)),
        Arc::new(InMemoryApprovalReplayStore::default()),
    )
    .test_unwrap()
}
