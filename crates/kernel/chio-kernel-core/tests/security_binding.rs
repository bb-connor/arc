//! Portable evaluation has no authoritative security-context bridge.
use std::sync::atomic::{AtomicUsize, Ordering};

use chio_core_types::{
    capability::{
        attenuation::scope_hash,
        caveat::{CapabilitySecurityBinding, CAPABILITY_SECURITY_BINDING_SCHEMA},
        features::CapabilityNegotiation,
        scope::{ChioScope, Operation, ToolGrant},
        token::{CapabilityToken, CapabilityTokenBody},
    },
    crypto::{AuthorityRole, KeyId},
    Keypair,
};
use chio_kernel_core::{
    evaluate, evaluate_full, evaluate_full_with_evidence, evaluate_full_with_root,
    evaluate_with_budgets, verify_capability_full_with_evidence, CapabilityEvidenceContext,
    CapabilityFeatureContext, EvaluateInput, EvaluationVerdict, FixedClock, Guard, GuardContext,
    KernelCoreError, NoopBudgetRegistry, PortableToolCallRequest, Verdict,
};

#[path = "support/role_keys.rs"]
mod role_keys;
use role_keys::{capability_signer, PinnedRoleKeys};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn subject() -> KeyId {
    Keypair::from_seed(&[44; 32]).public_key().id()
}

fn body(issuer: &Keypair) -> CapabilityTokenBody {
    CapabilityTokenBody {
        id: "portable-security-binding".into(),
        issuer: issuer.public_key().id(),
        subject: subject(),
        scope: ChioScope {
            grants: vec![ToolGrant {
                server_id: "workload-server-a".into(),
                tool_name: "inspect".into(),
                operations: vec![Operation::Invoke],
                constraints: Vec::new(),
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            ..ChioScope::default()
        },
        issued_at: 90,
        expires_at: 110,
        delegation_chain: Vec::new(),
        aggregate_invocation_budget: None,
    }
}

fn bound_token(issuer: &Keypair) -> Result<CapabilityToken> {
    let binding = CapabilitySecurityBinding {
        schema: CAPABILITY_SECURITY_BINDING_SCHEMA.into(),
        tenant_id: "tenant-a".into(),
        lineage_id: "lineage-a".into(),
        session_id: "session-a".into(),
        principal_id: subject().to_hex(),
        isolation_epoch_id: "epoch-a".into(),
        context_generation: 1,
        workload_id: "workload-a".into(),
        server_id: "workload-server-a".into(),
        workload_signer_public_key: issuer.public_key().to_text(),
    };
    let token = CapabilityToken::sign_with_security_binding(
        body(issuer),
        binding.clone(),
        &capability_signer(issuer),
    )?;
    assert!(token.verify_signature(&issuer.public_key())?);
    assert_eq!(token.security_binding()?, Some(binding));
    token.validate_time(100)?;
    Ok(token)
}

#[derive(Default)]
struct CountingGuard(AtomicUsize);

impl Guard for CountingGuard {
    fn name(&self) -> &str {
        "counting-allow"
    }

    fn evidence_declaration(&self) -> chio_kernel_core::GuardEvidenceDeclaration {
        chio_kernel_core::GuardEvidenceDeclaration::SAFE
    }

    fn evaluate(&self, _: &GuardContext<'_>) -> std::result::Result<Verdict, KernelCoreError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(Verdict::Allow)
    }
}

fn evaluate_public_entries(
    issuer: &Keypair,
    token: &CapabilityToken,
    guard: &CountingGuard,
) -> Result<Vec<(&'static str, EvaluationVerdict)>> {
    let request = PortableToolCallRequest {
        request_id: "portable-context-projection".into(),
        tool_name: "inspect".into(),
        server_id: "workload-server-a".into(),
        agent_id: subject().to_hex(),
        arguments: serde_json::json!({}),
    };
    let clock = FixedClock::new(100);
    let keys = PinnedRoleKeys::pinned(AuthorityRole::Capability, [issuer.public_key()]);
    let guards: [&dyn Guard; 1] = [guard];
    let input = || EvaluateInput {
        request: &request,
        capability: token,
        keys: &keys,
        clock: &clock,
        guards: &guards,
        session_filesystem_roots: None,
    };
    let peer = CapabilityNegotiation::default();
    let root_hash = scope_hash(&body(issuer).scope)?;
    let issuer_id = issuer.public_key().id();
    let resolver = |id: &KeyId| (*id == issuer_id).then(|| root_hash.clone());
    let mut budgets = NoopBudgetRegistry;
    Ok(vec![
        ("evaluate", evaluate(input())),
        ("budgets", evaluate_with_budgets(input(), &mut budgets)),
        (
            "full",
            evaluate_full(input(), &peer, &resolver, &mut budgets),
        ),
        (
            "full_with_root",
            evaluate_full_with_root(input(), &peer, None, &resolver, &mut budgets),
        ),
        (
            "full_with_evidence",
            evaluate_full_with_evidence(
                input(),
                CapabilityEvidenceContext {
                    features: CapabilityFeatureContext {
                        peer: &peer,
                        direct_root: None,
                    },
                    ancestors: &[],
                },
                &resolver,
                &mut budgets,
            ),
        ),
    ])
}

#[test]
fn security_binding_projection_denies_all_portable_evaluators_before_guards() -> Result {
    let issuer = Keypair::from_seed(&[43; 32]);
    let token = bound_token(&issuer)?;
    let guard = CountingGuard::default();
    let evaluations = evaluate_public_entries(&issuer, &token, &guard)?;
    let unexpected = evaluations
        .iter()
        .filter(|(_, result)| {
            !result.is_deny()
                || !result
                    .reason
                    .as_ref()
                    .is_some_and(|reason| reason.contains("security context"))
                || result.matched_grant_index.is_some()
        })
        .collect::<Vec<_>>();
    assert!(
        unexpected.is_empty(),
        "context-bound capabilities escaped: {unexpected:?}"
    );
    assert_eq!(guard.0.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn security_binding_projection_preserves_unbound_portable_evaluation() -> Result {
    let issuer = Keypair::from_seed(&[43; 32]);
    let token = CapabilityToken::sign(body(&issuer), &capability_signer(&issuer))?;
    assert!(token.verify_signature(&issuer.public_key())?);
    assert!(token.security_binding()?.is_none());
    let guard = CountingGuard::default();
    for (entry, result) in evaluate_public_entries(&issuer, &token, &guard)? {
        assert!(result.is_allow(), "{entry}: {result:?}");
        assert_eq!(result.matched_grant_index, Some(0));
        assert!(result.verified.is_some());
    }
    assert_eq!(guard.0.load(Ordering::SeqCst), 5);
    Ok(())
}

#[test]
fn security_binding_projection_preserves_verification_for_context_aware_native_admission() -> Result
{
    let issuer = Keypair::from_seed(&[43; 32]);
    let token = bound_token(&issuer)?;
    let peer = CapabilityNegotiation::default();
    let root_hash = scope_hash(&body(&issuer).scope)?;
    let issuer_id = issuer.public_key().id();
    let resolver = |id: &KeyId| (*id == issuer_id).then(|| root_hash.clone());
    // Native admission retains the original token and independently verifies its
    // authoritative context. This pure cryptographic result is not an Allow.
    let keys = PinnedRoleKeys::pinned(AuthorityRole::Capability, [issuer.public_key()]);
    let verified = verify_capability_full_with_evidence(
        &token,
        &keys,
        &FixedClock::new(100),
        CapabilityEvidenceContext {
            features: CapabilityFeatureContext {
                peer: &peer,
                direct_root: None,
            },
            ancestors: &[],
        },
        &resolver,
        &mut NoopBudgetRegistry,
    )
    .map_err(|error| format!("native pre-admission verification regressed: {error:?}"))?;
    assert_eq!(verified.id(), token.id);
    Ok(())
}
