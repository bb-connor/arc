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
    let authorized = kernel.reserve_local_mediated_call(&request).unwrap();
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
    assert_eq!(reconciled.receipt.subject, Some(cap.subject));
    assert_eq!(reconciled.receipt.subject, authorized.receipt.subject);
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
    set_capability_trust_root_for_scope(&kernel, &scope);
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
    let scope = make_scope(vec![grant]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), scope, 3600)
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
    set_capability_trust_root_for_scope(&kernel, &scope);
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

/// The fixture owns the private keys so a refusal can be tested with a
/// cryptographically valid signature under the wrong role.
struct ReservationKeys {
    dispatch: Keypair,
    receipt: Keypair,
    capability: Keypair,
}

impl ReservationKeys {
    fn fresh() -> Self {
        Self {
            dispatch: make_keypair(),
            receipt: make_keypair(),
            capability: make_keypair(),
        }
    }

    fn install(&self) -> Arc<crate::kernel::authorities::KernelAuthorities> {
        use crate::kernel::authorities::{
            AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec,
        };
        use chio_core_types::crypto::RoleSigner;
        Arc::new(
            KernelAuthorities::new(
                KernelAuthoritiesSpec {
                    dispatch: RoleSigner::new(
                        AuthorityRole::Dispatch,
                        Arc::new(self.dispatch.clone()),
                    ),
                    receipt: RoleSigner::new(
                        AuthorityRole::Receipt,
                        Arc::new(self.receipt.clone()),
                    ),
                    capability: RoleSigner::new(
                        AuthorityRole::Capability,
                        Arc::new(self.capability.clone()),
                    ),
                    checkpoint: None,
                    finding_pool: None,
                    exempt_dsse: None,
                },
                AuthorityProfile::Local,
            )
            .unwrap(),
        )
    }

    fn reserve(&self) -> (ChioKernel, ToolCallRequest, SignedExecutionNonce) {
        let mut config = make_monetary_config();
        config.authorities = self.install();
        config.checkpoint_batch_size = 0;
        let mut kernel = make_kernel(config);
        install_strict_nonce_store(&mut kernel);
        let subject = make_keypair();
        let grant = make_monetary_grant("cost-srv", "compute", 100, 150, "USD");
        let scope = make_scope(vec![grant]);
        set_capability_trust_root_for_scope(&kernel, &scope);
        let cap = kernel
            .issue_capability(&subject.public_key(), scope, 3600)
            .unwrap();
        let request = reserve_request("req-original-reservation", &cap, &subject);
        let response = kernel.reserve_local_mediated_call(&request).unwrap();
        assert_eq!(response.verdict, Verdict::Allow);
        assert_eq!(response.receipt.subject, Some(cap.subject));
        assert!(response
            .receipt
            .verify_signature(&self.receipt.public_key())
            .unwrap());
        let nonce = *response.execution_nonce.unwrap();
        assert!(nonce.verify_signed_by(&self.dispatch.public_key()));
        (kernel, request, nonce)
    }
}

fn measured_cost() -> ToolInvocationCost {
    ToolInvocationCost {
        units: 30,
        currency: "USD".into(),
        breakdown: None,
    }
}

fn assert_unspent(kernel: &ChioKernel, nonce: &SignedExecutionNonce) {
    let hold = kernel
        .budget_store
        .get_budget_hold(nonce.reserved_hold_id().unwrap())
        .unwrap()
        .unwrap();
    assert!(hold.disposition.is_open());
    assert_eq!(hold.remaining_exposure_units, 100);
    assert!(!kernel
        .execution_nonce_store
        .as_deref()
        .unwrap()
        .is_consumed(nonce.nonce_id())
        .unwrap());
}

#[test]
fn reconcile_by_nonce_rejects_receipt_signature_and_substituted_dispatch_body() {
    use crate::execution_nonce::EXECUTION_NONCE_SCHEMA;
    use chio_core_types::crypto::sign_wrapped;

    let keys = ReservationKeys::fresh();
    let (kernel, request, nonce) = keys.reserve();
    let resign = |nonce: &mut SignedExecutionNonce, key: &Keypair| {
        nonce.signature = sign_wrapped(key, EXECUTION_NONCE_SCHEMA, &nonce.nonce)
            .unwrap()
            .0
            .signature;
        assert!(nonce.verify_signed_by(&key.public_key()));
    };
    let mut wrong_role = nonce.clone();
    resign(&mut wrong_role, &keys.receipt);
    let error = kernel
        .reconcile_reserved_authorization_by_nonce(
            &wrong_role,
            &request.arguments,
            &measured_cost(),
        )
        .unwrap_err();
    assert!(error.to_string().contains("signature"), "{error}");
    assert_unspent(&kernel, &nonce);

    let mut substituted = nonce.clone();
    substituted.nonce.bound_to.tool_name = "other".into();
    resign(&mut substituted, &keys.dispatch);
    let error = kernel
        .reconcile_reserved_authorization_by_nonce(
            &substituted,
            &request.arguments,
            &measured_cost(),
        )
        .unwrap_err();
    assert!(
        error.to_string().contains("original mediated reservation"),
        "{error}"
    );
    assert_unspent(&kernel, &nonce);

    // Another hedged signature over the unchanged original body is valid.
    let mut retry = nonce.clone();
    resign(&mut retry, &keys.dispatch);
    let result = kernel
        .reconcile_reserved_authorization_by_nonce(&retry, &request.arguments, &measured_cost())
        .unwrap();
    assert!(result
        .receipt
        .verify_signature(&keys.receipt.public_key())
        .unwrap());
    assert_eq!(result.receipt.subject, Some(request.capability.subject));
    assert!(kernel
        .reconcile_reserved_authorization_by_nonce(&nonce, &request.arguments, &measured_cost())
        .is_err());
}

#[test]
fn reconcile_by_nonce_refuses_rotation_even_when_the_original_is_verify_only() {
    use chio_core_types::crypto::KeySet;
    use std::collections::BTreeMap;
    for role in [AuthorityRole::Dispatch, AuthorityRole::Receipt] {
        let mut keys = ReservationKeys::fresh();
        let (kernel, request, nonce) = keys.reserve();
        let original = kernel.authority_snapshot();
        let previous = if role == AuthorityRole::Dispatch {
            std::mem::replace(&mut keys.dispatch, make_keypair())
        } else {
            std::mem::replace(&mut keys.receipt, make_keypair())
        };
        let history = BTreeMap::from([(
            role,
            KeySet::from_untrusted_keys([previous.public_key()]).unwrap(),
        )]);
        let current = kernel
            .reload_authorities(
                &original,
                keys.install(),
                &history,
                &KeySet::default(),
                &BTreeMap::new(),
            )
            .unwrap();
        assert_eq!(
            current.resolve(role, &previous.public_key().id()),
            Some(previous.public_key())
        );
        assert!(nonce.verify_signed_by(original.dispatch_key()));
        let error = kernel
            .reconcile_reserved_authorization_by_nonce(&nonce, &request.arguments, &measured_cost())
            .unwrap_err();
        assert!(
            matches!(error, KernelError::OperationConflict { operation_id } if operation_id == request.request_id)
        );
        assert_unspent(&kernel, &nonce);
    }
}

#[test]
fn reconcile_by_nonce_capacity_refusal_releases_only_the_unissued_hold() {
    let mut kernel = make_kernel(make_monetary_config());
    let config = ExecutionNonceConfig {
        nonce_store_capacity: 1,
        require_nonce: true,
        ..ExecutionNonceConfig::default()
    };
    kernel.set_execution_nonce_store(
        config.clone(),
        Box::new(InMemoryExecutionNonceStore::from_config(&config)),
    );
    let subject = make_keypair();
    let grant = make_monetary_grant("cost-srv", "compute", 100, 300, "USD");
    let scope = make_scope(vec![grant]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let cap = kernel
        .issue_capability(&subject.public_key(), scope, 3600)
        .unwrap();
    let first = reserve_request("req-capacity-one", &cap, &subject);
    let second = reserve_request("req-capacity-two", &cap, &subject);
    let nonce = *kernel
        .reserve_local_mediated_call(&first)
        .unwrap()
        .execution_nonce
        .unwrap();
    let denied = kernel.reserve_local_mediated_call(&second).unwrap();
    assert_eq!(denied.verdict, Verdict::Deny);
    assert!(denied.execution_nonce.is_none());
    assert_eq!(
        kernel
            .budget_store
            .get_usage(&cap.id, 0)
            .unwrap()
            .unwrap()
            .committed_cost_units()
            .unwrap(),
        100
    );
    assert_unspent(&kernel, &nonce);
    kernel
        .reconcile_reserved_authorization_by_nonce(&nonce, &first.arguments, &measured_cost())
        .unwrap();
    let third = reserve_request("req-capacity-three", &cap, &subject);
    assert_eq!(
        kernel.reserve_local_mediated_call(&third).unwrap().verdict,
        Verdict::Allow
    );
}

#[test]
fn reconcile_by_nonce_concurrent_presentations_settle_exactly_once() {
    let (kernel, request, nonce) = ReservationKeys::fresh().reserve();
    let start = std::sync::Barrier::new(2);
    let reconcile = || {
        start.wait();
        kernel
            .reconcile_reserved_authorization_by_nonce(&nonce, &request.arguments, &measured_cost())
            .is_ok()
    };
    std::thread::scope(|scope| {
        let concurrent = scope.spawn(reconcile);
        let first = reconcile();
        assert_ne!(first, concurrent.join().unwrap());
    });
    assert!(kernel
        .execution_nonce_store
        .as_deref()
        .unwrap()
        .is_consumed(nonce.nonce_id())
        .unwrap());
    let usage = kernel
        .budget_store
        .get_usage(&request.capability.id, 0)
        .unwrap()
        .unwrap();
    assert_eq!(usage.total_cost_realized_spend, 30);
    assert_eq!(usage.committed_cost_units().unwrap(), 30);
}
