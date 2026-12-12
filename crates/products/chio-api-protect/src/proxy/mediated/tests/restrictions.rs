//! The kernel-mediated `/v1/evaluate` route runs the full kernel, which
//! verifies every delegation link. These tests pin that a forged link is
//! refused here too, so no HTTP entry point admits one.

use super::*;
use chio_core_types::capability::attenuation::{DelegationLink, DelegationLinkBody};
use chio_test_support::prelude::*;

/// A link that names `delegator` but was signed by another key.
fn forged_link(capability_id: &str, delegator: &Keypair, delegatee: &PublicKey) -> DelegationLink {
    let forger = Keypair::generate();
    let mut link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: capability_id.to_string(),
            delegator: forger.public_key(),
            delegatee: delegatee.clone(),
            attenuations: Vec::new(),
            timestamp: chrono::Utc::now().timestamp() as u64 - 30,
            scope_hash: None,
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &forger,
    )
    .test_unwrap();
    link.delegator = delegator.public_key();
    link
}

fn invoke_body(capability: serde_json::Value, request_id: &str) -> serde_json::Value {
    serde_json::json!({
        "capability": capability,
        "tool_server": "cost-srv",
        "tool_name": "compute",
        "parameters": { "invoice": "inv-1" },
        "request_id": request_id,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forged_link_signed_by_a_non_delegator_and_appended_to_a_genuine_token_is_refused_at_v1_evaluate(
) {
    let signer = Keypair::generate();
    let agent = Keypair::generate();
    let delegator = Keypair::generate();
    let budget: Arc<dyn BudgetStore> = Arc::new(InMemoryBudgetStore::new());
    let kernel = issuing_kernel(&signer, Arc::clone(&budget), &[]);
    let genuine = issue_invocation_capability(&kernel, &agent, "cost-srv", "compute", 5);
    let state = mediated_test_state(signer.clone(), Arc::clone(&budget), Vec::new());

    // Control: the genuine token reserves.
    let (_, json) = post_evaluate(
        Arc::clone(&state),
        &invoke_body(
            serde_json::to_value(&genuine).test_unwrap(),
            "forged-control",
        ),
    )
    .await;
    assert_eq!(json["status"], "reserved");

    let link = forged_link("cap-parent", &delegator, &agent.public_key());

    // Appended after issuance.
    let mut appended = serde_json::to_value(&genuine).test_unwrap();
    appended["delegation_chain"] = serde_json::to_value(vec![link.clone()]).test_unwrap();
    let (_, json) = post_evaluate(
        Arc::clone(&state),
        &invoke_body(appended, "forged-appended"),
    )
    .await;
    assert_eq!(json["status"], "deny");
    assert!(json
        .get("execution_nonce")
        .is_none_or(serde_json::Value::is_null));

    // Signed into a token by the trusted issuer.
    let now = chrono::Utc::now().timestamp() as u64;
    let resigned = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "cap-forged-resigned".to_string(),
            issuer: signer.public_key(),
            subject: agent.public_key(),
            scope: genuine.scope.clone(),
            issued_at: now.saturating_sub(60),
            expires_at: now + 3600,
            delegation_chain: vec![link],
            aggregate_invocation_budget: None,
        },
        &signer,
    )
    .test_unwrap();
    let (_, json) = post_evaluate(
        Arc::clone(&state),
        &invoke_body(
            serde_json::to_value(&resigned).test_unwrap(),
            "forged-resigned",
        ),
    )
    .await;
    assert_eq!(json["status"], "deny");
    assert!(json
        .get("execution_nonce")
        .is_none_or(serde_json::Value::is_null));
}
