//! Execution nonces are signed by the receipt signing authority.

use super::*;
use crate::execution_nonce::SignedExecutionNonce;
use chio_core::PublicKey;
use chio_core_types::receipt::authoritative_spend::{
    is_authoritative_spend_receipt, PresentedNonceView,
};

fn assert_signed_by_receipt_authority(nonce: &SignedExecutionNonce, receipt_key: &PublicKey) {
    assert!(nonce.verify_signed_by(receipt_key));
}

fn reconcile_is_authoritative() {
    let (kernel, agent_kp, cap, _cfg) = reconcile_kernel_and_cap();
    let receipt_key = kernel.receipt_signing_public_key().unwrap();
    let request = reserve_request("req-signer-reconcile", &cap, &agent_kp);
    let authorized = kernel
        .authorize_tool_call_reserving_blocking_with_metadata(&request, None)
        .unwrap();
    assert_eq!(
        authorized.verdict,
        Verdict::Allow,
        "{:?}",
        authorized.reason
    );
    assert_eq!(authorized.receipt.kernel_key, receipt_key);
    let nonce = *authorized.execution_nonce.clone().unwrap();
    assert_signed_by_receipt_authority(&nonce, &receipt_key);

    let realized = ToolInvocationCost {
        units: 30,
        currency: "USD".to_string(),
        breakdown: None,
    };
    let reconciled = kernel
        .reconcile_reserved_authorization_by_nonce(&nonce, &request.arguments, &realized)
        .unwrap();
    assert_eq!(reconciled.verdict, Verdict::Allow);
    assert_eq!(reconciled.receipt.kernel_key, receipt_key);

    let admitted = [receipt_key];
    assert_eq!(
        is_authoritative_spend_receipt(&reconciled.receipt, &admitted, &nonce),
        Ok(())
    );
}

fn ordinary_allow_nonce_is_signed() {
    let (kernel, agent_kp, scope, _cfg) = kernel_with_nonce();
    let receipt_key = kernel.receipt_signing_public_key().unwrap();
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), scope, 3600)
        .unwrap();
    let request = make_request("req-signer-allow", &cap, "read_file", "srv-a");
    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    assert_eq!(response.receipt.kernel_key, receipt_key);
    let nonce = *response.execution_nonce.clone().unwrap();
    assert_signed_by_receipt_authority(&nonce, &receipt_key);

    let binding = binding_for_request(&cap, &request);
    kernel
        .verify_presented_execution_nonce(&nonce, &binding)
        .unwrap();
}

fn monetary_completion_nonce_is_signed() {
    let mut kernel = make_kernel(make_monetary_config());
    let receipt_key = kernel.receipt_signing_public_key().unwrap();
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
    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    assert_eq!(response.receipt.kernel_key, receipt_key);
    let nonce = response.execution_nonce.as_deref().unwrap();
    assert_signed_by_receipt_authority(nonce, &receipt_key);
}

fn strict_presented_nonce_is_admitted() {
    let (mut kernel, agent_kp, scope, cfg) = kernel_with_nonce();
    install_strict_nonce_store(&mut kernel);
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), scope, 3600)
        .unwrap();
    let mut request = make_request("req-signer-strict", &cap, "read_file", "srv-a");
    let nonce = mint_nonce_for_request(&kernel, &cap, &request, &cfg);
    request.execution_nonce = Some(nonce);
    let admitted = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(admitted.verdict, Verdict::Allow, "{:?}", admitted.reason);
}

#[test]
fn classical_floor_signs_execution_nonces_with_the_receipt_authority() {
    reconcile_is_authoritative();
    ordinary_allow_nonce_is_signed();
    monetary_completion_nonce_is_signed();
    strict_presented_nonce_is_admitted();
}
