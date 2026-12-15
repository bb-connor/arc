//! Layout:

#![allow(clippy::unwrap_used, clippy::expect_used)]

use chio_core::capability::{
    attenuation::{
        compute_attenuation_witness, scope_hash, AttenuationProof, DelegationLink,
        DelegationLinkBody,
    },
    features,
    features::CapabilityNegotiation,
    scope::{ChioScope, Operation, ToolGrant},
    token::{CapabilityToken, CapabilityTokenAttenuationBody, CapabilityTokenBody},
};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, KeySet, Keypair, PublicKey, RoleSigner};
use chio_federation::{
    bilateral::InProcessCoSigner, trust_establishment::ConformanceTier,
    trust_establishment::FederationPeer,
};
use chio_kernel::runtime::{NestedFlowBridge, ToolCallRequest, ToolServerConnection};
use chio_kernel::{ChioKernel, KernelConfig, KernelError, Verdict as HostedVerdict};
use chio_kernel_core::{
    verify_capability_full, BudgetSplitError, CapabilityError, FixedClock, InMemoryBudgetRegistry,
    PortableToolCallRequest, Verdict as PortableVerdict,
};
use std::collections::BTreeMap;
use std::sync::Arc;

mod support;
use support::{
    kernel_config, owned, role_signer, shared_role, signer_key, trusted_receipt_store,
    LocalKernelKeys,
};

fn grant(operations: Vec<Operation>) -> ToolGrant {
    ToolGrant {
        server_id: "srv".to_string(),
        tool_name: "tool".to_string(),
        operations,
        constraints: vec![],
        max_invocations: None,
        max_cost_per_invocation: None,
        max_total_cost: None,
        dpop_required: None,
    }
}

fn scope_with(grants: Vec<ToolGrant>) -> ChioScope {
    ChioScope {
        grants,
        ..ChioScope::default()
    }
}

fn key(signer: &RoleSigner) -> PublicKey {
    signer_key(signer)
}

/// The test issuer, a Capability signer.
fn issuer() -> Arc<RoleSigner> {
    shared_role(AuthorityRole::Capability)
}

/// A delegating holder, a Subject signer.
fn subject() -> RoleSigner {
    role_signer(AuthorityRole::Subject)
}

/// An origin kernel enrolled as a federation peer of the local kernel.
struct FederatedOrigin {
    kernel_id: &'static str,
    identity: PublicKey,
    dsse: Arc<RoleSigner>,
}

/// A kernel whose Capability slot is `issuer`, so the kernel trusts it as
/// its own issuer. With an origin it is federated and pins the origin.
fn make_kernel(
    issuer: &Arc<RoleSigner>,
    origin: Option<&FederatedOrigin>,
) -> (ChioKernel, LocalKernelKeys) {
    let keys = LocalKernelKeys {
        capability: issuer.clone(),
        exempt_dsse: origin.map(|_| shared_role(AuthorityRole::ExemptDsse)),
        ..LocalKernelKeys::generate()
    };
    let mut authorities = keys.authorities();
    let mut verify_only_keys = BTreeMap::new();
    if let Some(origin) = origin {
        let origin_dsse = key(&origin.dsse);
        authorities = authorities
            .with_federation_peer(
                origin.kernel_id.to_string(),
                origin.identity.clone(),
                origin_dsse.clone(),
            )
            .expect("origin peer enrolls");
        for (role, key) in [
            (AuthorityRole::FederationIdentity, origin.identity.clone()),
            (AuthorityRole::ExemptDsse, origin_dsse),
        ] {
            verify_only_keys.insert(role, KeySet::from_untrusted_keys([key]).expect("pin"));
        }
    }
    let config = KernelConfig {
        verify_only_keys,
        ..kernel_config(authorities, "hot-path-test-policy", 5)
    };
    (ChioKernel::new(config).expect("kernel builds"), keys)
}

/// The issuer's Capability key and each delegator's Subject key, as the
/// portable verifier resolves them.
fn verifier_keys(issuer: &RoleSigner, delegators: &[&RoleSigner]) -> DisjointRoleKeys {
    DisjointRoleKeys::from_pins(
        std::iter::once((AuthorityRole::Capability, key(issuer))).chain(
            delegators
                .iter()
                .map(|delegator| (AuthorityRole::Subject, key(delegator))),
        ),
    )
    .unwrap()
}

struct EchoToolServer;

#[async_trait::async_trait]
impl ToolServerConnection for EchoToolServer {
    fn server_id(&self) -> &str {
        "srv"
    }

    fn tool_names(&self) -> Vec<String> {
        vec!["tool".to_string()]
    }

    async fn invoke(
        &self,
        tool_name: &str,
        arguments: serde_json::Value,
        _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        Ok(serde_json::json!({
            "tool": tool_name,
            "echo": arguments,
        }))
    }
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn direct_attenuated_token(
    id: &str,
    issuer: &RoleSigner,
    subject: &PublicKey,
    scope: ChioScope,
    issued_at: u64,
    expires_at: u64,
) -> CapabilityToken {
    let witness = compute_attenuation_witness(&scope, &scope).unwrap();
    let proof = AttenuationProof {
        parent_scope_hash: scope_hash(&scope).unwrap(),
        child_scope_hash: scope_hash(&scope).unwrap(),
        normalized_subset_proof: witness,
    };
    CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body: CapabilityTokenBody {
                id: id.to_string(),
                issuer: key(issuer).id(),
                subject: subject.id(),
                scope,
                issued_at,
                expires_at,
                delegation_chain: vec![],
                aggregate_invocation_budget: None,
            },
            caveats: vec![],
            scope_attenuations: vec![],
            attenuation_proof: proof,
            budget_share_bps: None,
        },
        issuer,
    )
    .expect("attenuated token signs")
}

fn peer(
    kernel_id: &str,
    identity: &PublicKey,
    capabilities: CapabilityNegotiation,
    now: u64,
) -> FederationPeer {
    FederationPeer {
        kernel_id: kernel_id.to_string(),
        public_key: identity.clone(),
        conformance_tier: ConformanceTier::Bronze,
        established_at: now,
        rotation_due: now + 3_600,
        capabilities,
        ladder_manifest_ref: None,
    }
}

fn portable_request(request_id: &str, capability: &CapabilityToken) -> PortableToolCallRequest {
    PortableToolCallRequest {
        request_id: request_id.to_string(),
        tool_name: "tool".to_string(),
        server_id: "srv".to_string(),
        agent_id: capability.subject.to_hex(),
        arguments: serde_json::Value::Null,
    }
}

fn hosted_request(request_id: &str, capability: &CapabilityToken) -> ToolCallRequest {
    ToolCallRequest {
        request_id: request_id.to_string(),
        capability: capability.clone(),
        tool_name: "tool".to_string(),
        server_id: "srv".to_string(),
        agent_id: capability.subject.to_hex(),
        arguments: serde_json::Value::Null,
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: None,
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    }
}

#[test]
fn kernel_hot_path_rejects_inflated_parent_scope() {
    let scope_x = scope_with(vec![grant(vec![Operation::Invoke, Operation::Delegate])]);
    let scope_bigger = scope_with(vec![grant(vec![
        Operation::Invoke,
        Operation::Delegate,
        Operation::ReadResult,
    ])]);
    // child <= scope_bigger but NOT <= scope_x (requires ReadResult).
    let scope_child = scope_with(vec![grant(vec![Operation::Invoke, Operation::ReadResult])]);

    let issuer = issuer();
    let subject = Keypair::generate();

    // Honest witness: child <= scope_bigger. Attacker supplies it; the
    // verifier without chain-binding would accept.
    let witness = compute_attenuation_witness(&scope_bigger, &scope_child).unwrap();
    let proof = AttenuationProof {
        parent_scope_hash: scope_hash(&scope_bigger).unwrap(),
        child_scope_hash: scope_hash(&scope_child).unwrap(),
        normalized_subset_proof: witness,
    };

    let body = CapabilityTokenBody {
        id: "cap-attenuated-inflated-parent-hot-path".to_string(),
        issuer: key(&issuer).id(),
        subject: subject.public_key().id(),
        scope: scope_child,
        issued_at: 100,
        expires_at: 200,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    let token = CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body,
            caveats: vec![],
            scope_attenuations: vec![],
            attenuation_proof: proof,
            budget_share_bps: None,
        },
        &issuer,
    )
    .expect("inflated-parent token signs (verifier must catch this)");

    // Build a kernel whose primary keypair is the issuer (so the
    // issuer is in the trusted set) and whose registered trust-root
    // authority is scope_X (the issuer's TRUE authority).
    let kernel = make_kernel(&issuer, None)
        .0
        .with_capability_trust_roots(vec![(key(&issuer), scope_hash(&scope_x).unwrap())])
        .unwrap();

    let request = portable_request("req-w1.1-inflated", &token);
    let clock = FixedClock::new(150);
    let guards: &[&dyn chio_kernel_core::Guard] = &[];

    let verdict = kernel.evaluate_portable_verdict(&token, &request, guards, &clock, None);

    assert_eq!(
        verdict.verdict,
        PortableVerdict::Deny,
        "chain-binding must DENY the inflated parent_scope_hash attack at the kernel hot path; got verdict {:?} reason {:?}",
        verdict.verdict, verdict.reason
    );
    let reason = verdict.reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("chain")
            || reason.contains("parent_scope_hash")
            || reason.contains("trust-root"),
        "expected chain-binding diagnostic, got: {reason}"
    );
}

#[test]
fn kernel_hot_path_rejects_oversubscribed_siblings() {
    let parent_scope = scope_with(vec![grant(vec![
        Operation::Invoke,
        Operation::Delegate,
        Operation::ReadResult,
    ])]);
    let child_scope = scope_with(vec![grant(vec![Operation::Invoke])]);

    let issuer = issuer();
    let parent_holder = subject();
    let subject_a = Keypair::generate();
    let subject_b = Keypair::generate();

    let parent_id = "cap-parent-w1.2";
    let parent = CapabilityToken::sign(
        CapabilityTokenBody {
            id: parent_id.to_string(),
            issuer: key(&issuer).id(),
            subject: key(&parent_holder).id(),
            scope: parent_scope.clone(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        },
        &issuer,
    )
    .expect("parent token signs");

    let mk_chain = |delegatee: chio_core::PublicKey| {
        let body = DelegationLinkBody {
            capability_id: parent_id.to_string(),
            delegator: key(&parent_holder).id(),
            delegatee: delegatee.id(),
            attenuations: vec![],
            timestamp: 100,
            scope_hash: scope_hash(&parent_scope).unwrap(),
            aggregate_budget: None,
            cumulative_approval: None,
        };
        vec![DelegationLink::sign(body, &parent_holder).expect("delegation link signs")]
    };

    let mk_child = |id: &str, delegatee: chio_core::PublicKey, share: u16| {
        let witness = compute_attenuation_witness(&parent_scope, &child_scope).unwrap();
        let proof = AttenuationProof {
            parent_scope_hash: scope_hash(&parent_scope).unwrap(),
            child_scope_hash: scope_hash(&child_scope).unwrap(),
            normalized_subset_proof: witness,
        };
        let body = CapabilityTokenBody {
            id: id.to_string(),
            issuer: key(&issuer).id(),
            subject: delegatee.id(),
            scope: child_scope.clone(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: mk_chain(delegatee),
            aggregate_invocation_budget: None,
        };
        CapabilityToken::sign_attenuated(
            CapabilityTokenAttenuationBody {
                body,
                caveats: vec![],
                scope_attenuations: vec![],
                attenuation_proof: proof,
                budget_share_bps: Some(share),
            },
            &issuer,
        )
        .expect("child token signs")
    };

    let child_a = mk_child("cap-child-a-w1.2", subject_a.public_key(), 4_000);
    let child_b = mk_child("cap-child-b-w1.2", subject_b.public_key(), 4_000);

    // The issuer is the kernel's Capability slot, so it is trusted. Register
    // the trust root for the chain-binding rule, persist the signed parent,
    // and seed the budget registry with the parent share.
    let (kernel, local) = make_kernel(&issuer, None);
    let receipt_dir = tempfile::tempdir().expect("receipt tempdir");
    let receipt_path = receipt_dir.path().join("receipts.sqlite3");
    let store = trusted_receipt_store(&receipt_path, &local);
    store
        .record_capability_snapshot(&parent, None)
        .expect("parent snapshot records");
    drop(store);

    let mut kernel = kernel
        .with_capability_trust_roots(vec![(key(&issuer), scope_hash(&parent_scope).unwrap())])
        .unwrap();
    kernel
        .set_receipt_store(Box::new(trusted_receipt_store(&receipt_path, &local)))
        .expect("receipt store configures");
    kernel
        .register_budget_parent(parent_id.to_string(), 5_000)
        .expect("register parent");

    let clock = FixedClock::new(150);
    let guards: &[&dyn chio_kernel_core::Guard] = &[];

    // First child: 4000 of 5000 admits.
    let req_a = portable_request("req-w1.2-child-a", &child_a);
    let verdict_a = kernel.evaluate_portable_verdict(&child_a, &req_a, guards, &clock, None);
    assert_eq!(
        verdict_a.verdict,
        PortableVerdict::Allow,
        "first child must be admitted (4000 bps fits 5000 bps parent share); got verdict {:?} reason {:?}",
        verdict_a.verdict, verdict_a.reason
    );

    // Second child: 4000 + 4000 = 8000 > 5000. Must be DENY.
    let req_b = portable_request("req-w1.2-child-b", &child_b);
    let verdict_b = kernel.evaluate_portable_verdict(&child_b, &req_b, guards, &clock, None);
    assert_eq!(
        verdict_b.verdict,
        PortableVerdict::Deny,
        "sibling-sum must DENY oversubscribed second child at the kernel hot path; got verdict {:?} reason {:?}",
        verdict_b.verdict, verdict_b.reason
    );
    let reason = verdict_b.reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("budget")
            || reason.contains("oversubscrib")
            || reason.contains("budget_split"),
        "expected sibling-sum diagnostic, got: {reason}"
    );
}

#[test]
fn delegated_child_without_pre_registered_parent_fails_closed() {
    let parent_scope = scope_with(vec![grant(vec![
        Operation::Invoke,
        Operation::Delegate,
        Operation::ReadResult,
    ])]);
    let child_scope = scope_with(vec![grant(vec![Operation::Invoke])]);

    let issuer = issuer();
    let parent_holder = subject();
    let subject = Keypair::generate();
    let parent_id = "cap-parent-autoreg";

    let chain = {
        let body = DelegationLinkBody {
            capability_id: parent_id.to_string(),
            delegator: key(&parent_holder).id(),
            delegatee: subject.public_key().id(),
            attenuations: vec![],
            timestamp: 100,
            scope_hash: scope_hash(&parent_scope).unwrap(),
            aggregate_budget: None,
            cumulative_approval: None,
        };
        vec![DelegationLink::sign(body, &parent_holder).expect("delegation link signs")]
    };

    let witness = compute_attenuation_witness(&parent_scope, &child_scope).unwrap();
    let proof = AttenuationProof {
        parent_scope_hash: scope_hash(&parent_scope).unwrap(),
        child_scope_hash: scope_hash(&child_scope).unwrap(),
        normalized_subset_proof: witness,
    };
    let body = CapabilityTokenBody {
        id: "cap-child-autoreg".to_string(),
        issuer: key(&issuer).id(),
        subject: subject.public_key().id(),
        scope: child_scope,
        issued_at: 100,
        expires_at: 200,
        delegation_chain: chain,
        aggregate_invocation_budget: None,
    };
    let token = CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body,
            caveats: vec![],
            scope_attenuations: vec![],
            attenuation_proof: proof,
            budget_share_bps: Some(4_000),
        },
        &issuer,
    )
    .expect("child token signs");

    let peer = CapabilityNegotiation::t1_default();
    let trust_resolver =
        |k: &chio_core::crypto::KeyId| -> Option<chio_core::capability::attenuation::ScopeHash> {
            if k == &key(&issuer).id() {
                Some(scope_hash(&parent_scope).unwrap())
            } else {
                None
            }
        };
    let clock = FixedClock::new(150);

    // Fresh per-request registry: no register_parent call before verify.
    // Unknown parents must stay fail-closed so the verifier does not
    // fabricate a parent share.
    let mut budgets = InMemoryBudgetRegistry::new();
    let err = verify_capability_full(
        &token,
        &verifier_keys(&issuer, &[&parent_holder]),
        &clock,
        &peer,
        &trust_resolver,
        &mut budgets,
    )
    .expect_err("unknown parent must fail closed on a fresh registry");
    assert!(
        matches!(
            err,
            CapabilityError::BudgetSplitRejected(BudgetSplitError::UnknownParent { .. })
        ),
        "expected UnknownParent budget split rejection, got: {err:?}"
    );
}

#[test]
fn unregistered_parent_rejects_first_sibling_fail_closed() {
    let parent_scope = scope_with(vec![grant(vec![
        Operation::Invoke,
        Operation::Delegate,
        Operation::ReadResult,
    ])]);
    let child_scope = scope_with(vec![grant(vec![Operation::Invoke])]);

    let issuer = issuer();
    let parent_holder = subject();
    let subject_a = Keypair::generate();
    let parent_id = "cap-parent-autoreg-siblings";

    let mk_chain = |delegatee: chio_core::PublicKey| {
        let body = DelegationLinkBody {
            capability_id: parent_id.to_string(),
            delegator: key(&parent_holder).id(),
            delegatee: delegatee.id(),
            attenuations: vec![],
            timestamp: 100,
            scope_hash: scope_hash(&parent_scope).unwrap(),
            aggregate_budget: None,
            cumulative_approval: None,
        };
        vec![DelegationLink::sign(body, &parent_holder).expect("delegation link signs")]
    };

    let mk_child = |id: &str, delegatee: chio_core::PublicKey, share: u16| {
        let witness = compute_attenuation_witness(&parent_scope, &child_scope).unwrap();
        let proof = AttenuationProof {
            parent_scope_hash: scope_hash(&parent_scope).unwrap(),
            child_scope_hash: scope_hash(&child_scope).unwrap(),
            normalized_subset_proof: witness,
        };
        let body = CapabilityTokenBody {
            id: id.to_string(),
            issuer: key(&issuer).id(),
            subject: delegatee.id(),
            scope: child_scope.clone(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: mk_chain(delegatee),
            aggregate_invocation_budget: None,
        };
        CapabilityToken::sign_attenuated(
            CapabilityTokenAttenuationBody {
                body,
                caveats: vec![],
                scope_attenuations: vec![],
                attenuation_proof: proof,
                budget_share_bps: Some(share),
            },
            &issuer,
        )
        .expect("child token signs")
    };

    // The first sibling would fit under a fabricated 10000-bps parent,
    // but no verifier-owned parent snapshot has been registered. It must
    // fail closed with UnknownParent.
    let child_a = mk_child("cap-child-a-siblings", subject_a.public_key(), 6_000);

    let peer = CapabilityNegotiation::t1_default();
    let trust_resolver =
        |k: &chio_core::crypto::KeyId| -> Option<chio_core::capability::attenuation::ScopeHash> {
            if k == &key(&issuer).id() {
                Some(scope_hash(&parent_scope).unwrap())
            } else {
                None
            }
        };
    let clock = FixedClock::new(150);

    let mut budgets = InMemoryBudgetRegistry::new();
    let err = verify_capability_full(
        &child_a,
        &verifier_keys(&issuer, &[&parent_holder]),
        &clock,
        &peer,
        &trust_resolver,
        &mut budgets,
    )
    .expect_err("unknown parent must reject the first sibling");
    assert!(
        matches!(
            err,
            CapabilityError::BudgetSplitRejected(BudgetSplitError::UnknownParent { .. })
        ),
        "expected UnknownParent, got: {err:?}"
    );
}

#[test]
fn chain_binding_disabled_rejects_attenuated_token() {
    let scope = scope_with(vec![grant(vec![Operation::Invoke])]);
    let issuer = issuer();
    let subject = Keypair::generate();

    let witness = compute_attenuation_witness(&scope, &scope).unwrap();
    let proof = AttenuationProof {
        parent_scope_hash: scope_hash(&scope).unwrap(),
        child_scope_hash: scope_hash(&scope).unwrap(),
        normalized_subset_proof: witness,
    };
    let body = CapabilityTokenBody {
        id: "cap-attenuated-chain-binding-disabled".to_string(),
        issuer: key(&issuer).id(),
        subject: subject.public_key().id(),
        scope: scope.clone(),
        issued_at: 100,
        expires_at: 200,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    let token = CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body,
            caveats: vec![],
            scope_attenuations: vec![],
            attenuation_proof: proof,
            budget_share_bps: None,
        },
        &issuer,
    )
    .expect("attenuated token signs");

    // Peer profile with chain-binding explicitly disabled.
    let mut peer = CapabilityNegotiation::t1_default();
    peer.features
        .insert(features::DELEGATION_CHAIN_BINDING.to_string(), false);

    // Empty trust resolver: no issuer has a registered authority hash.
    // The verifier should reject because the peer explicitly disabled
    // chain binding for attenuated capabilities.
    let trust_resolver =
        |_k: &chio_core::crypto::KeyId| -> Option<chio_core::capability::attenuation::ScopeHash> {
            None
        };
    let clock = FixedClock::new(150);
    let mut budgets = InMemoryBudgetRegistry::new();

    let err = verify_capability_full(
        &token,
        &verifier_keys(&issuer, &[]),
        &clock,
        &peer,
        &trust_resolver,
        &mut budgets,
    )
    .expect_err("disabled chain-binding must reject attenuated token fail-closed");
    match err {
        CapabilityError::AttenuationViolation(message) => assert!(
            message.contains("delegation_chain_binding") || message.contains("disabled"),
            "expected disabled chain-binding diagnostic, got: {message}"
        ),
        other => panic!("expected AttenuationViolation, got: {other:?}"),
    }
}

#[test]
#[allow(deprecated)]
fn hosted_path_rejects_attenuated_when_peer_disables_chain_binding() {
    let receipt_dir = tempfile::tempdir().expect("receipt tempdir");
    let now = now_unix_secs();
    let scope = scope_with(vec![grant(vec![Operation::Invoke])]);
    let issuer = issuer();
    let subject = Keypair::generate();
    let token = direct_attenuated_token(
        "cap-hosted-chain-binding-disabled",
        &issuer,
        &subject.public_key(),
        scope.clone(),
        now.saturating_sub(1),
        now + 300,
    );
    let origin_identity = role_signer(AuthorityRole::FederationIdentity);
    let origin = FederatedOrigin {
        kernel_id: "kernel.no-chain-binding",
        identity: key(&origin_identity),
        dsse: shared_role(AuthorityRole::ExemptDsse),
    };
    let mut capabilities = CapabilityNegotiation::t1_default();
    capabilities
        .features
        .insert(features::DELEGATION_CHAIN_BINDING.to_string(), false);
    let (kernel, local) = make_kernel(&issuer, Some(&origin));
    let mut kernel = kernel
        .with_capability_trust_roots(vec![(key(&issuer), scope_hash(&scope).unwrap())])
        .unwrap()
        .with_federation_peers(vec![peer(
            origin.kernel_id,
            &origin.identity,
            capabilities,
            now,
        )]);
    kernel.set_federation_cosigner(Arc::new(
        InProcessCoSigner::new(
            origin.kernel_id,
            owned(&origin.dsse),
            key(local
                .exempt_dsse
                .as_ref()
                .expect("federated kernel has a DSSE slot")),
            local.receipt_key(),
        )
        .expect("co-signer keys are independent"),
    ));
    kernel.register_tool_server(Box::new(EchoToolServer));

    // The federated hosted path fails closed without durable receipt
    // persistence (ensure_federated_receipt_persistence_ready), so install a
    // receipt store before the chain-binding check can run.
    kernel
        .set_receipt_store(Box::new(trusted_receipt_store(
            &receipt_dir.path().join("receipts.sqlite3"),
            &local,
        )))
        .expect("install receipt store");

    let mut request = hosted_request("req-hosted-chain-binding-disabled", &token);
    request.federated_origin_kernel_id = Some(origin.kernel_id.to_string());

    let response = kernel
        .evaluate_tool_call_blocking(&request)
        .expect("chain-binding denial should return a signed deny response");
    assert_eq!(response.verdict, HostedVerdict::Deny);
    let reason = response.reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("chain") || reason.contains("delegation_chain_binding"),
        "expected chain-binding denial, got: {reason}"
    );
}
