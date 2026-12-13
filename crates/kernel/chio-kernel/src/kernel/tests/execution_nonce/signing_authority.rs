//! Dispatch signs execution nonces independently of Receipt.

use super::*;
use crate::execution_nonce::SignedExecutionNonce;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use chio_core_types::crypto::{AuthorityRole, PublicKey, RoleKeyResolver};
use chio_core_types::receipt::authoritative_spend::{
    is_authoritative_spend_receipt, PresentedNonceView,
};

fn selected_receipt_key(snapshot: &KernelAuthoritySnapshot) -> PublicKey {
    let id = snapshot
        .authorities()
        .key_id(AuthorityRole::Receipt)
        .expect("installed Receipt slot");
    snapshot
        .resolve(AuthorityRole::Receipt, &id)
        .expect("selected Receipt pin")
}

fn assert_dispatch_only(nonce: &SignedExecutionNonce, snapshot: &KernelAuthoritySnapshot) {
    let receipt = selected_receipt_key(snapshot);
    let dispatch = snapshot.dispatch_key();
    assert_ne!(receipt.id(), snapshot.dispatch_id());
    assert_eq!(dispatch.id(), snapshot.dispatch_id());
    assert!(nonce.verify_signed_by(dispatch));
    assert!(!nonce.verify_signed_by(&receipt));
}

fn reconcile_is_authoritative() {
    let (kernel, agent_kp, cap, _cfg) = reconcile_kernel_and_cap();
    let request = reserve_request("req-signer-reconcile", &cap, &agent_kp);
    let snapshot = kernel.authority_snapshot();
    let receipt_key = selected_receipt_key(&snapshot);
    let authorized = kernel
        .authorize_tool_call_reserving_blocking_with_metadata(&request, None)
        .unwrap();
    assert_eq!(
        authorized.verdict,
        Verdict::Allow,
        "{:?}",
        authorized.reason
    );
    assert_eq!(authorized.receipt.signer, receipt_key.id());
    assert!(authorized.receipt.verify_signature(&receipt_key).unwrap());
    let nonce = *authorized.execution_nonce.clone().unwrap();
    assert_dispatch_only(&nonce, &snapshot);

    let realized = ToolInvocationCost {
        units: 30,
        currency: "USD".to_string(),
        breakdown: None,
    };
    let reconciled = kernel
        .reconcile_reserved_authorization_by_nonce(&nonce, &request.arguments, &realized)
        .unwrap();
    assert_eq!(reconciled.verdict, Verdict::Allow);
    assert_eq!(reconciled.receipt.signer, receipt_key.id());
    assert!(reconciled.receipt.verify_signature(&receipt_key).unwrap());

    assert_eq!(
        is_authoritative_spend_receipt(
            &reconciled.receipt,
            snapshot.as_ref(),
            &snapshot.dispatch_id(),
            &nonce
        ),
        Ok(())
    );
}

fn ordinary_allow_nonce_is_signed() {
    let (kernel, agent_kp, scope, _cfg) = kernel_with_nonce();
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), scope, 3600)
        .unwrap();
    let request = make_request("req-signer-allow", &cap, "read_file", "srv-a");
    let snapshot = kernel.authority_snapshot();
    let receipt_key = selected_receipt_key(&snapshot);
    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    assert_eq!(response.receipt.signer, receipt_key.id());
    assert!(response.receipt.verify_signature(&receipt_key).unwrap());
    let nonce = *response.execution_nonce.clone().unwrap();
    assert_dispatch_only(&nonce, &snapshot);

    let binding = binding_for_request(&cap, &request);
    kernel
        .verify_presented_execution_nonce_with_snapshot(&snapshot, &nonce, &binding)
        .unwrap();
}

fn monetary_completion_nonce_is_signed() {
    let mut kernel = make_kernel(make_monetary_config());
    let agent_kp = Keypair::generate();
    kernel.register_tool_server(Box::new(MonetaryCostServer::new("cost-srv", 75, "USD")));
    let cfg = ExecutionNonceConfig {
        nonce_ttl_secs: 30,
        nonce_store_capacity: 1024,
        require_nonce: false,
    };
    kernel.set_execution_nonce_store(
        cfg.clone(),
        Box::new(InMemoryExecutionNonceStore::from_config(&cfg)),
    );
    let grant = make_monetary_grant("cost-srv", "compute", 100, 1000, "USD");
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();
    let request = reserve_request("req-signer-monetary", &cap, &agent_kp);
    let snapshot = kernel.authority_snapshot();
    let receipt_key = selected_receipt_key(&snapshot);
    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    assert_eq!(response.receipt.signer, receipt_key.id());
    assert!(response.receipt.verify_signature(&receipt_key).unwrap());
    let nonce = response.execution_nonce.as_deref().unwrap();
    assert_dispatch_only(nonce, &snapshot);
}

fn strict_presented_nonce_is_admitted() {
    let (mut kernel, agent_kp, scope, cfg) = kernel_with_nonce();
    install_strict_nonce_store(&mut kernel);
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), scope, 3600)
        .unwrap();
    let mut request = make_request("req-signer-strict", &cap, "read_file", "srv-a");
    let snapshot = kernel.authority_snapshot();
    let nonce = mint_nonce_for_request(&snapshot, &cap, &request, &cfg);
    assert_dispatch_only(&nonce, &snapshot);
    request.execution_nonce = Some(nonce);
    let admitted = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(admitted.verdict, Verdict::Allow, "{:?}", admitted.reason);
}

#[test]
fn execution_nonces_verify_with_dispatch_and_fail_with_receipt() {
    reconcile_is_authoritative();
    ordinary_allow_nonce_is_signed();
    monetary_completion_nonce_is_signed();
    strict_presented_nonce_is_admitted();
}
