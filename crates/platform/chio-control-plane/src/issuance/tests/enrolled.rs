//! Independent fixture identities for issuance gate tests. No signed
//! response or receipt supplies its own verification key.

use super::{
    CapabilityToken, CapabilityTokenBody, ChioReceipt, ChioScope, Constraint, Decision,
    MonetaryAmount, Operation, TierScopeCeiling, ToolGrant,
};
use crate::policy;
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, PublicKey, RoleKeyResolver, RoleSigner};
use chio_core::receipt::{
    body::ChioReceiptBody, decision::ToolCallAction, metadata::ReceiptAttributionMetadata,
};
use chio_kernel::receipt_store::{ReceiptTrustController, ReceiptTrustSource, TrustedKernelKeys};
use chio_test_support::prelude::*;

const RECEIPT: u8 = 41;
const HISTORICAL: u8 = 45;

pub(super) fn receipt_pin() -> PublicKey {
    crate::test_keys::public_key(RECEIPT)
}

pub(super) fn receipt_signer() -> RoleSigner {
    crate::test_keys::role_signer(RECEIPT, AuthorityRole::Receipt)
}

/// The capability issuer named by historical lineage in the receipt store.
pub(super) fn historical_pin() -> PublicKey {
    crate::test_keys::public_key(HISTORICAL)
}

pub(super) fn historical_signer() -> RoleSigner {
    crate::test_keys::capability_signer(HISTORICAL)
}

/// The pinned Capability issuers the receipt store verifies lineage under:
/// the historical issuer only.
pub(super) fn capability_issuers() -> std::sync::Arc<dyn RoleKeyResolver + Send + Sync> {
    std::sync::Arc::new(crate::test_keys::pins(&[(
        AuthorityRole::Capability,
        HISTORICAL,
    )]))
}

/// The independent Receipt enrollment, with the controller that can withdraw it.
pub(super) fn receipt_trust() -> (ReceiptTrustController, ReceiptTrustSource) {
    let pins = DisjointRoleKeys::from_pins([
        (AuthorityRole::Receipt, receipt_pin()),
        (AuthorityRole::Capability, historical_pin()),
    ])
    .test_expect("distinct fixture roles");
    ReceiptTrustController::new(
        TrustedKernelKeys::new([receipt_pin()], &pins).test_expect("independent Receipt key"),
    )
}

pub(super) fn test_policy() -> policy::ReputationIssuancePolicy {
    policy::ReputationIssuancePolicy {
        scoring: chio_reputation::ReputationConfig {
            history_receipt_target: 10,
            history_day_target: 10,
            ..Default::default()
        },
        probationary_receipt_count: 10,
        probationary_min_days: 10,
        probationary_score_ceiling: 0.60,
        tiers: vec![
            policy::ReputationTierPolicy {
                name: "probationary".to_string(),
                score_range: [0.0, 0.50],
                max_scope: TierScopeCeiling {
                    operations: vec![Operation::Read, Operation::Get],
                    max_invocations: Some(50),
                    max_cost_per_invocation: Some(MonetaryAmount {
                        units: 100,
                        currency: "USD".to_string(),
                    }),
                    max_total_cost: Some(MonetaryAmount {
                        units: 1_000,
                        currency: "USD".to_string(),
                    }),
                    max_delegation_depth: Some(0),
                    ttl_seconds: 60,
                    constraints_required: true,
                },
            },
            policy::ReputationTierPolicy {
                name: "trusted".to_string(),
                score_range: [0.50, 1.0],
                max_scope: TierScopeCeiling {
                    operations: vec![
                        Operation::Read,
                        Operation::Get,
                        Operation::Invoke,
                        Operation::ReadResult,
                        Operation::Delegate,
                    ],
                    max_invocations: Some(500),
                    max_cost_per_invocation: Some(MonetaryAmount {
                        units: 1_000,
                        currency: "USD".to_string(),
                    }),
                    max_total_cost: Some(MonetaryAmount {
                        units: 10_000,
                        currency: "USD".to_string(),
                    }),
                    max_delegation_depth: Some(3),
                    ttl_seconds: 300,
                    constraints_required: false,
                },
            },
        ],
    }
}

pub(super) fn make_receipt(id: &str, capability: &CapabilityToken, timestamp: u64) -> ChioReceipt {
    ChioReceipt::sign(
        ChioReceiptBody {
            id: id.to_string(),
            timestamp,
            capability_id: capability.id.clone(),
            tool_server: "filesystem".to_string(),
            tool_name: "read_file".to_string(),
            action: ToolCallAction::from_parameters(serde_json::json!({
                "path": "/workspace/safe/data.txt"
            }))
            .test_expect("action"),
            decision: Some(Decision::Allow),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            content_hash: format!("content-{id}"),
            policy_hash: "policy-hash".to_string(),
            evidence: Vec::new(),
            metadata: Some(serde_json::json!({
                "attribution": ReceiptAttributionMetadata {
                    subject_key: capability.subject.to_hex(),
                    issuer_key: capability.issuer.to_hex(),
                    delegation_depth: 0,
                    grant_index: Some(0),
                }
            })),
            trust_level: chio_core::receipt::kinds::TrustLevel::default(),
            tenant_id: None,
            signer: receipt_pin().id(),
            subject: Some(capability.subject),
        },
        &receipt_signer(),
    )
    .test_expect("sign receipt")
}

pub(super) fn make_subject_capability(
    capability_id: &str,
    subject: &PublicKey,
    issuer: &PublicKey,
    signer: &RoleSigner,
    issued_at: u64,
    max_invocations: Option<u32>,
) -> CapabilityToken {
    let body = CapabilityTokenBody {
        id: capability_id.to_string(),
        issuer: issuer.id(),
        subject: subject.id(),
        scope: ChioScope {
            grants: vec![ToolGrant {
                server_id: "filesystem".to_string(),
                tool_name: "read_file".to_string(),
                operations: vec![Operation::Invoke],
                constraints: vec![Constraint::PathPrefix("/workspace/safe".to_string())],
                max_invocations,
                max_cost_per_invocation: Some(MonetaryAmount {
                    units: 250,
                    currency: "USD".to_string(),
                }),
                max_total_cost: Some(MonetaryAmount {
                    units: 2_500,
                    currency: "USD".to_string(),
                }),
                dpop_required: None,
            }],
            resource_grants: Vec::new(),
            prompt_grants: Vec::new(),
        },
        issued_at,
        expires_at: issued_at + 3_600,
        delegation_chain: Vec::new(),
        aggregate_invocation_budget: None,
    };
    let token = CapabilityToken::sign(body, signer).test_expect("sign capability");
    assert!(token
        .verify_signature(issuer)
        .test_expect("verify capability"));
    token
}
