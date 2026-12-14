use std::sync::Arc;

use chio_core::capability::{
    attenuation::{scope_hash, DelegationLink, DelegationLinkBody},
    scope::{ChioScope, Operation, ToolGrant},
    token::{CapabilityToken, CapabilityTokenBody},
};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, KeySet, Keypair, RoleSigner};
use chio_core::receipt::{
    body::ChioReceipt, body::ChioReceiptBody, decision::Decision, decision::ToolCallAction,
    kinds::TrustLevel,
};
use chio_kernel::{BudgetStore, ReceiptStore, RevocationStore};
use chio_store_sqlite::{SqliteBudgetStore, SqliteReceiptStore, SqliteRevocationStore};

use chio_test_support::prelude::*;

use chio_test_support::temp_sqlite_path;

#[path = "support/receipt_trust.rs"]
mod receipt_trust;

fn kernel_keypair() -> Keypair {
    Keypair::from_seed(&[0x52; 32])
}

fn issuer_keypair() -> Keypair {
    Keypair::from_seed(&[0x61; 32])
}

fn issuer_signer() -> RoleSigner {
    RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer_keypair()))
}

/// Receipt trust pins the kernel key; capability lineage resolves the
/// independently pinned issuer.
fn open_store(path: &std::path::Path) -> SqliteReceiptStore {
    let issuers =
        DisjointRoleKeys::from_pins([(AuthorityRole::Capability, issuer_keypair().public_key())])
            .test_unwrap();
    SqliteReceiptStore::open(
        path,
        receipt_trust::receipt_trust(&kernel_keypair()).test_unwrap(),
    )
    .test_unwrap()
    .with_export_signer_keys(Arc::new(issuers))
}

fn capability(id: &str, subject: &Keypair) -> CapabilityToken {
    let body = CapabilityTokenBody {
        id: id.to_string(),
        issuer: issuer_keypair().public_key().id(),
        subject: subject.public_key().id(),
        scope: ChioScope {
            grants: vec![ToolGrant {
                server_id: "srv".to_string(),
                tool_name: "read".to_string(),
                operations: vec![Operation::Invoke, Operation::Delegate],
                constraints: vec![],
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            ..ChioScope::default()
        },
        issued_at: 1,
        expires_at: 100,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    CapabilityToken::sign(body, &issuer_signer()).test_unwrap()
}

fn delegated_capability(
    id: &str,
    subject: &Keypair,
    delegator: &Keypair,
    parent: &CapabilityToken,
) -> CapabilityToken {
    let mut body = parent.body();
    body.id = id.to_string();
    body.subject = subject.public_key().id();
    body.issued_at = body.issued_at.saturating_add(1);
    body.delegation_chain.push(
        DelegationLink::sign(
            DelegationLinkBody {
                capability_id: parent.id.clone(),
                delegator: delegator.public_key().id(),
                delegatee: subject.public_key().id(),
                attenuations: Vec::new(),
                timestamp: body.issued_at,
                scope_hash: scope_hash(&body.scope).test_unwrap(),
                aggregate_budget: None,
                cumulative_approval: None,
            },
            &RoleSigner::new(AuthorityRole::Subject, Arc::new(delegator.clone())),
        )
        .test_unwrap(),
    );
    CapabilityToken::sign_with_keys(
        body,
        KeySet::from_untrusted_keys([delegator.public_key()]).test_unwrap(),
        &issuer_signer(),
    )
    .test_unwrap()
}

fn receipt(id: &str, capability_id: &str) -> ChioReceipt {
    let keypair = kernel_keypair();
    ChioReceipt::sign(
        ChioReceiptBody {
            id: id.to_string(),
            timestamp: 1,
            capability_id: capability_id.to_string(),
            tool_server: "srv".to_string(),
            tool_name: "read".to_string(),
            action: ToolCallAction::from_parameters(serde_json::json!({"path": "/app/a"}))
                .test_unwrap(),
            decision: Some(Decision::Allow),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            content_hash: "0".repeat(64),
            policy_hash: "policy".to_string(),
            evidence: vec![],
            metadata: None,
            trust_level: TrustLevel::Mediated,
            tenant_id: None,
            signer: keypair.public_key().id(),
            subject: None,
        },
        &RoleSigner::new(AuthorityRole::Receipt, Arc::new(keypair)),
    )
    .test_unwrap()
}

#[test]
fn sqlite_revocation_projection_preserves_token_and_ancestor_membership() {
    let (_path_dir, path) = temp_sqlite_path("formal-revocation-projection");
    {
        let store = SqliteRevocationStore::open(&path).test_unwrap();
        assert!(store.revoke("cap-token").test_unwrap());
        assert!(store.revoke("cap-ancestor").test_unwrap());
    }

    let reopened = SqliteRevocationStore::open(&path).test_unwrap();
    assert!(reopened.is_revoked("cap-token").test_unwrap());
    assert!(reopened.is_revoked("cap-ancestor").test_unwrap());
    assert!(!reopened.is_revoked("cap-other").test_unwrap());
}

#[test]
fn sqlite_budget_projection_atomic_commits_do_not_overspend() {
    let (_path_dir, path) = temp_sqlite_path("formal-budget-projection");
    let store = SqliteBudgetStore::open(&path).test_unwrap();

    assert!(store
        .try_charge_cost("cap-budget", 0, None, 70, Some(100), Some(100))
        .test_unwrap());
    assert!(!store
        .try_charge_cost("cap-budget", 0, None, 40, Some(100), Some(100))
        .test_unwrap());

    let usage = store.get_usage("cap-budget", 0).test_unwrap().test_unwrap();
    assert_eq!(usage.invocation_count, 1);
    assert_eq!(usage.total_cost_exposed, 70);
}

#[test]
fn sqlite_budget_projection_idempotent_retry_does_not_double_charge() {
    let (_path_dir, path) = temp_sqlite_path("formal-budget-idempotent");
    let store = SqliteBudgetStore::open(&path).test_unwrap();

    assert!(store
        .try_charge_cost_with_ids(
            "cap-budget",
            0,
            None,
            25,
            Some(100),
            Some(100),
            Some("hold-1"),
            Some("event-1"),
        )
        .test_unwrap());
    assert!(store
        .try_charge_cost_with_ids(
            "cap-budget",
            0,
            None,
            25,
            Some(100),
            Some(100),
            Some("hold-1"),
            Some("event-1"),
        )
        .test_unwrap());

    let usage = store.get_usage("cap-budget", 0).test_unwrap().test_unwrap();
    assert_eq!(usage.invocation_count, 1);
    assert_eq!(usage.total_cost_exposed, 25);
}

#[test]
fn sqlite_receipt_projection_persists_signed_receipts() {
    let (_path_dir, path) = temp_sqlite_path("formal-receipt-projection");
    let store = open_store(&path);
    let receipt = receipt("rcpt-projection", "cap-projection");

    store.append_chio_receipt(&receipt).test_unwrap();

    let reopened = open_store(&path);
    assert_eq!(reopened.tool_receipt_count().test_unwrap(), 1);
}

#[test]
fn sqlite_lineage_projection_preserves_root_first_chain() {
    let (_path_dir, path) = temp_sqlite_path("formal-lineage-projection");
    let store = open_store(&path);
    let subject = Keypair::generate();
    let root = capability("cap-root", &subject);
    let child = delegated_capability("cap-child", &subject, &subject, &root);

    store.record_capability_snapshot(&root, None).test_unwrap();
    store
        .record_capability_snapshot(&child, Some("cap-root"))
        .test_unwrap();

    let chain = store.get_delegation_chain("cap-child").test_unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0].capability_id, "cap-root");
    assert_eq!(chain[1].capability_id, "cap-child");
    assert_eq!(chain[1].parent_capability_id.as_deref(), Some("cap-root"));
}
