#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Integration test exercising the portable kernel core against a
//! realistic capability + guard + request tuple.
//!
//! This test doubles as the "portable build proof": it drives the
//! public API without touching any `std::*` type, and compiles as a
//! regular `cargo test` target. When `chio-core-types` is made
//! `no_std`, this same file will cross-compile to
//! `wasm32-unknown-unknown` unchanged.

use chio_core_types::capability::{
    attenuation::{compute_attenuation_witness, scope_hash, AttenuationProof},
    features::CapabilityNegotiation,
    scope::{ChioScope, Constraint, Operation, ToolGrant},
    token::{CapabilityToken, CapabilityTokenAttenuationBody, CapabilityTokenBody},
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use chio_core_types::crypto::{
    AuthorityRole, KeyId, Keypair, PublicKey, RoleSigner, Signer, SigningMessage, SigningOutcome,
};
use chio_core_types::receipt::signing::ReceiptSigningHandle;
use chio_core_types::receipt::{
    body::ChioReceiptBody, decision::Decision, decision::ToolCallAction, kinds::TrustLevel,
};
use chio_kernel_core::receipts::ReceiptSigner;
use chio_kernel_core::{
    evaluate, evaluate_for_receipt, sign_receipt, sign_receipt_relaying_trusted_body,
    sign_receipt_with_handle, verify_capability, CapabilityError, CapabilityEvidenceContext,
    CapabilityFeatureContext, EvaluateInput, EvaluationVerdict, FixedClock, Guard, GuardContext,
    KernelCoreError, NoopBudgetRegistry, PortableToolCallRequest, ReceiptAdmission,
    ReceiptOperation, ReceiptSigningError, Verdict,
};
use serde_json::json;

#[path = "support/charged.rs"]
mod charged;
#[path = "support/role_keys.rs"]
mod role_keys;
use role_keys::{capability_signer, PinnedRoleKeys};

/// A `Receipt`-role signer over `keypair`.
fn receipt_role_signer(keypair: &Keypair) -> RoleSigner {
    RoleSigner::new(AuthorityRole::Receipt, Arc::new(keypair.clone()))
}

/// The issuer pinned for the `Capability` role.
fn capability_keys(issuer: &Keypair) -> PinnedRoleKeys {
    PinnedRoleKeys::pinned(AuthorityRole::Capability, [issuer.public_key()])
}

const ISSUED_AT: u64 = 1_700_000_000;
const EXPIRES_AT: u64 = 1_700_100_000;

fn make_capability(subject: &Keypair, issuer: &Keypair) -> CapabilityToken {
    make_capability_with_constraints(subject, issuer, vec![])
}

fn make_capability_with_constraints(
    subject: &Keypair,
    issuer: &Keypair,
    constraints: Vec<Constraint>,
) -> CapabilityToken {
    let scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "srv-a".to_string(),
            tool_name: "echo".to_string(),
            operations: vec![Operation::Invoke],
            constraints,
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        resource_grants: vec![],
        prompt_grants: vec![],
    };
    let body = CapabilityTokenBody {
        id: "cap-1".to_string(),
        issuer: issuer.public_key().id(),
        subject: subject.public_key().id(),
        scope,
        issued_at: ISSUED_AT,
        expires_at: EXPIRES_AT,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    CapabilityToken::sign(body, &capability_signer(issuer)).unwrap()
}

fn make_attenuated_capability(subject: &Keypair, issuer: &Keypair) -> CapabilityToken {
    let parent_scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "srv-a".to_string(),
            tool_name: "echo".to_string(),
            operations: vec![Operation::Invoke, Operation::Delegate],
            constraints: vec![],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        resource_grants: vec![],
        prompt_grants: vec![],
    };
    let child_scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "srv-a".to_string(),
            tool_name: "echo".to_string(),
            operations: vec![Operation::Invoke],
            constraints: vec![],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        resource_grants: vec![],
        prompt_grants: vec![],
    };
    let proof = AttenuationProof {
        parent_scope_hash: scope_hash(&parent_scope).unwrap(),
        child_scope_hash: scope_hash(&child_scope).unwrap(),
        normalized_subset_proof: compute_attenuation_witness(&parent_scope, &child_scope).unwrap(),
    };
    let body = CapabilityTokenBody {
        id: "cap-attenuated-evaluate".to_string(),
        issuer: issuer.public_key().id(),
        subject: subject.public_key().id(),
        scope: child_scope,
        issued_at: ISSUED_AT,
        expires_at: EXPIRES_AT,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body,
            caveats: vec![],
            scope_attenuations: vec![],
            attenuation_proof: proof,
            budget_share_bps: None,
        },
        &capability_signer(issuer),
    )
    .unwrap()
}

fn make_request(subject: &Keypair) -> PortableToolCallRequest {
    PortableToolCallRequest {
        request_id: "req-1".to_string(),
        tool_name: "echo".to_string(),
        server_id: "srv-a".to_string(),
        agent_id: subject.public_key().id().to_hex(),
        arguments: serde_json::json!({"msg": "hello"}),
    }
}

struct AllowGuard;

impl Guard for AllowGuard {
    fn name(&self) -> &str {
        "allow-all"
    }
    fn evidence_declaration(&self) -> chio_kernel_core::GuardEvidenceDeclaration {
        chio_kernel_core::GuardEvidenceDeclaration::SAFE
    }
    fn evaluate(&self, _ctx: &GuardContext<'_>) -> Result<Verdict, KernelCoreError> {
        Ok(Verdict::Allow)
    }
}

struct DenyGuard;

impl Guard for DenyGuard {
    fn name(&self) -> &str {
        "deny-all"
    }
    fn evidence_declaration(&self) -> chio_kernel_core::GuardEvidenceDeclaration {
        chio_kernel_core::GuardEvidenceDeclaration::SAFE
    }
    fn evaluate(&self, _ctx: &GuardContext<'_>) -> Result<Verdict, KernelCoreError> {
        Ok(Verdict::Deny)
    }
}

struct ErrorGuard;

impl Guard for ErrorGuard {
    fn name(&self) -> &str {
        "error-all"
    }
    fn evidence_declaration(&self) -> chio_kernel_core::GuardEvidenceDeclaration {
        chio_kernel_core::GuardEvidenceDeclaration::SAFE
    }
    fn evaluate(&self, _ctx: &GuardContext<'_>) -> Result<Verdict, KernelCoreError> {
        Err(KernelCoreError::ConstraintError {
            reason: "guard failed internally".to_string(),
        })
    }
}

#[test]
fn evaluate_allow_path() {
    let subject = Keypair::generate();
    let issuer = Keypair::generate();
    let capability = make_capability(&subject, &issuer);
    let request = make_request(&subject);
    let clock = FixedClock::new(ISSUED_AT + 1);
    let keys = capability_keys(&issuer);
    let allow_guard = AllowGuard;
    let guards: Vec<&dyn Guard> = vec![&allow_guard];

    let verdict = evaluate(EvaluateInput {
        request: &request,
        capability: &capability,
        keys: &keys,
        clock: &clock,
        guards: &guards,
        session_filesystem_roots: None,
    });

    assert!(verdict.is_allow());
    assert_eq!(verdict.matched_grant_index, Some(0));
    assert!(verdict.verified.is_some());
}

#[test]
fn evaluate_rejects_attenuated_capability_without_trust_root_binding() {
    let subject = Keypair::generate();
    let issuer = Keypair::generate();
    let capability = make_attenuated_capability(&subject, &issuer);
    let request = make_request(&subject);
    let clock = FixedClock::new(ISSUED_AT + 1);
    let keys = capability_keys(&issuer);
    let guards: Vec<&dyn Guard> = vec![];

    let verdict = evaluate(EvaluateInput {
        request: &request,
        capability: &capability,
        keys: &keys,
        clock: &clock,
        guards: &guards,
        session_filesystem_roots: None,
    });

    assert!(verdict.is_deny());
    assert!(verdict.verified.is_none());
    let reason = verdict.reason.unwrap();
    assert!(reason.contains("chain-binding"), "reason was: {reason}");
    assert!(reason.contains("trust-root"), "reason was: {reason}");
}

#[test]
fn evaluate_deny_on_guard() {
    let subject = Keypair::generate();
    let issuer = Keypair::generate();
    let capability = make_capability(&subject, &issuer);
    let request = make_request(&subject);
    let clock = FixedClock::new(ISSUED_AT + 1);
    let keys = capability_keys(&issuer);
    let deny_guard = DenyGuard;
    let guards: Vec<&dyn Guard> = vec![&deny_guard];

    let verdict = evaluate(EvaluateInput {
        request: &request,
        capability: &capability,
        keys: &keys,
        clock: &clock,
        guards: &guards,
        session_filesystem_roots: None,
    });

    assert!(verdict.is_deny());
    let reason = verdict.reason.unwrap();
    assert!(reason.contains("deny-all"), "reason was: {reason}");
}

#[test]
fn evaluate_deny_on_guard_error() {
    let subject = Keypair::generate();
    let issuer = Keypair::generate();
    let capability = make_capability(&subject, &issuer);
    let request = make_request(&subject);
    let clock = FixedClock::new(ISSUED_AT + 1);
    let keys = capability_keys(&issuer);
    let error_guard = ErrorGuard;
    let guards: Vec<&dyn Guard> = vec![&error_guard];

    let verdict = evaluate(EvaluateInput {
        request: &request,
        capability: &capability,
        keys: &keys,
        clock: &clock,
        guards: &guards,
        session_filesystem_roots: None,
    });

    assert!(verdict.is_deny());
    let reason = verdict.reason.unwrap();
    assert!(reason.contains("fail-closed"), "reason was: {reason}");
    assert!(reason.contains("error-all"), "reason was: {reason}");
}

#[test]
fn evaluate_out_of_scope() {
    let subject = Keypair::generate();
    let issuer = Keypair::generate();
    let capability = make_capability(&subject, &issuer);
    let mut request = make_request(&subject);
    request.tool_name = "unknown-tool".to_string();
    let clock = FixedClock::new(ISSUED_AT + 1);
    let keys = capability_keys(&issuer);
    let guards: Vec<&dyn Guard> = vec![];

    let verdict = evaluate(EvaluateInput {
        request: &request,
        capability: &capability,
        keys: &keys,
        clock: &clock,
        guards: &guards,
        session_filesystem_roots: None,
    });

    assert!(verdict.is_deny());
    let reason = verdict.reason.unwrap();
    assert!(reason.contains("not in capability scope"));
}

#[test]
fn evaluate_enforces_path_prefix_constraint() {
    let subject = Keypair::generate();
    let issuer = Keypair::generate();
    let capability = make_capability_with_constraints(
        &subject,
        &issuer,
        vec![Constraint::PathPrefix("/workspace/safe".to_string())],
    );
    let mut request = make_request(&subject);
    request.arguments = serde_json::json!({"path": "/workspace/unsafe/file.txt"});
    let clock = FixedClock::new(ISSUED_AT + 1);
    let keys = capability_keys(&issuer);
    let guards: Vec<&dyn Guard> = vec![];

    let verdict = evaluate(EvaluateInput {
        request: &request,
        capability: &capability,
        keys: &keys,
        clock: &clock,
        guards: &guards,
        session_filesystem_roots: None,
    });

    assert!(verdict.is_deny());
    let reason = verdict.reason.unwrap();
    assert!(
        reason.contains("not in capability scope"),
        "reason was: {reason}"
    );
}

#[test]
fn evaluate_rejects_path_traversal_against_path_prefix_constraint() {
    let subject = Keypair::generate();
    let issuer = Keypair::generate();
    let capability = make_capability_with_constraints(
        &subject,
        &issuer,
        vec![Constraint::PathPrefix("/workspace/safe".to_string())],
    );
    let mut request = make_request(&subject);
    request.arguments = serde_json::json!({"path": "/workspace/safe/../secret.txt"});
    let clock = FixedClock::new(ISSUED_AT + 1);
    let keys = capability_keys(&issuer);
    let guards: Vec<&dyn Guard> = vec![];

    let verdict = evaluate(EvaluateInput {
        request: &request,
        capability: &capability,
        keys: &keys,
        clock: &clock,
        guards: &guards,
        session_filesystem_roots: None,
    });

    assert!(verdict.is_deny());
}

#[test]
fn evaluate_rejects_sibling_prefix_match_for_path_constraint() {
    let subject = Keypair::generate();
    let issuer = Keypair::generate();
    let capability = make_capability_with_constraints(
        &subject,
        &issuer,
        vec![Constraint::PathPrefix("/workspace/safe".to_string())],
    );
    let mut request = make_request(&subject);
    request.arguments = serde_json::json!({"path": "/workspace/safeX/file.txt"});
    let clock = FixedClock::new(ISSUED_AT + 1);
    let keys = capability_keys(&issuer);
    let guards: Vec<&dyn Guard> = vec![];

    let verdict = evaluate(EvaluateInput {
        request: &request,
        capability: &capability,
        keys: &keys,
        clock: &clock,
        guards: &guards,
        session_filesystem_roots: None,
    });

    assert!(verdict.is_deny());
}

#[test]
fn evaluate_fails_closed_on_unsupported_constraint() {
    let subject = Keypair::generate();
    let issuer = Keypair::generate();
    let capability = make_capability_with_constraints(
        &subject,
        &issuer,
        vec![Constraint::MinimumRuntimeAssurance(
            chio_core_types::capability::runtime_attestation::RuntimeAssuranceTier::Attested,
        )],
    );
    let request = make_request(&subject);
    let clock = FixedClock::new(ISSUED_AT + 1);
    let keys = capability_keys(&issuer);
    let guards: Vec<&dyn Guard> = vec![];

    let verdict = evaluate(EvaluateInput {
        request: &request,
        capability: &capability,
        keys: &keys,
        clock: &clock,
        guards: &guards,
        session_filesystem_roots: None,
    });

    assert!(verdict.is_deny());
    let reason = verdict.reason.unwrap();
    assert!(
        reason.contains("constraint evaluation failed"),
        "reason was: {reason}"
    );
    assert!(
        reason.contains("minimum_runtime_assurance"),
        "reason was: {reason}"
    );
}

#[test]
fn resolve_matching_grants_fails_closed_when_target_match_has_unsupported_constraint() {
    let subject = Keypair::generate();
    let issuer = Keypair::generate();
    let capability = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "cap-1".to_string(),
            issuer: issuer.public_key().id(),
            subject: subject.public_key().id(),
            scope: ChioScope {
                grants: vec![
                    ToolGrant {
                        server_id: "srv-a".to_string(),
                        tool_name: "echo".to_string(),
                        operations: vec![Operation::Invoke],
                        constraints: vec![Constraint::MinimumRuntimeAssurance(
                            chio_core_types::capability::runtime_attestation::RuntimeAssuranceTier::Attested,
                        )],
                        max_invocations: None,
                        max_cost_per_invocation: None,
                        max_total_cost: None,
                        dpop_required: None,
                    },
                    ToolGrant {
                        server_id: "*".to_string(),
                        tool_name: "*".to_string(),
                        operations: vec![Operation::Invoke],
                        constraints: vec![],
                        max_invocations: None,
                        max_cost_per_invocation: None,
                        max_total_cost: None,
                        dpop_required: None,
                    },
                ],
                resource_grants: vec![],
                prompt_grants: vec![],
            },
            issued_at: ISSUED_AT,
            expires_at: EXPIRES_AT,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        },
        &capability_signer(&issuer),
    )
    .unwrap();

    let error = chio_kernel_core::scope::resolve_matching_grants(
        &capability.scope,
        "echo",
        "srv-a",
        &serde_json::json!({"msg": "hello"}),
    )
    .expect_err("unsupported target-matching constraints must fail closed");

    match error {
        chio_kernel_core::ScopeMatchError::ConstraintError(reason) => {
            assert!(
                reason.contains("minimum_runtime_assurance"),
                "reason was: {reason}"
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn resolve_matching_grants_ignores_unsupported_constraints_on_unrelated_grants() {
    let subject = Keypair::generate();
    let issuer = Keypair::generate();
    let capability = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "cap-1".to_string(),
            issuer: issuer.public_key().id(),
            subject: subject.public_key().id(),
            scope: ChioScope {
                grants: vec![
                    ToolGrant {
                        server_id: "srv-b".to_string(),
                        tool_name: "echo".to_string(),
                        operations: vec![Operation::Invoke],
                        constraints: vec![Constraint::MinimumRuntimeAssurance(
                            chio_core_types::capability::runtime_attestation::RuntimeAssuranceTier::Attested,
                        )],
                        max_invocations: None,
                        max_cost_per_invocation: None,
                        max_total_cost: None,
                        dpop_required: None,
                    },
                    ToolGrant {
                        server_id: "srv-a".to_string(),
                        tool_name: "echo".to_string(),
                        operations: vec![Operation::Invoke],
                        constraints: vec![],
                        max_invocations: None,
                        max_cost_per_invocation: None,
                        max_total_cost: None,
                        dpop_required: None,
                    },
                ],
                resource_grants: vec![],
                prompt_grants: vec![],
            },
            issued_at: ISSUED_AT,
            expires_at: EXPIRES_AT,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        },
        &capability_signer(&issuer),
    )
    .unwrap();

    let matches = chio_kernel_core::scope::resolve_matching_grants(
        &capability.scope,
        "echo",
        "srv-a",
        &serde_json::json!({"msg": "hello"}),
    )
    .expect("unrelated unsupported constraints must not block authorized matches");

    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].grant.server_id, "srv-a");
}

#[test]
fn evaluate_expired_capability() {
    let subject = Keypair::generate();
    let issuer = Keypair::generate();
    let capability = make_capability(&subject, &issuer);
    let request = make_request(&subject);
    let clock = FixedClock::new(EXPIRES_AT + 1);
    let keys = capability_keys(&issuer);
    let guards: Vec<&dyn Guard> = vec![];

    let verdict = evaluate(EvaluateInput {
        request: &request,
        capability: &capability,
        keys: &keys,
        clock: &clock,
        guards: &guards,
        session_filesystem_roots: None,
    });

    assert!(verdict.is_deny());
    let reason = verdict.reason.unwrap();
    assert!(reason.contains("expired"));
}

#[test]
fn evaluate_subject_mismatch() {
    let subject = Keypair::generate();
    let issuer = Keypair::generate();
    let capability = make_capability(&subject, &issuer);
    let mut request = make_request(&subject);
    request.agent_id = Keypair::generate().public_key().id().to_hex();
    let clock = FixedClock::new(ISSUED_AT + 1);
    let keys = capability_keys(&issuer);
    let guards: Vec<&dyn Guard> = vec![];

    let verdict = evaluate(EvaluateInput {
        request: &request,
        capability: &capability,
        keys: &keys,
        clock: &clock,
        guards: &guards,
        session_filesystem_roots: None,
    });

    assert!(verdict.is_deny());
    let reason = verdict.reason.unwrap();
    assert!(reason.contains("does not match capability subject"));
}

#[test]
fn verify_capability_untrusted_issuer() {
    let subject = Keypair::generate();
    let issuer = Keypair::generate();
    let other = Keypair::generate();
    let capability = make_capability(&subject, &issuer);
    let clock = FixedClock::new(ISSUED_AT + 1);

    let keys = capability_keys(&other);
    let err = verify_capability(&capability, &keys, &clock).unwrap_err();
    assert_eq!(err, CapabilityError::UntrustedIssuer);
}

#[test]
fn sign_receipt_with_receipt_role_signer() {
    let keypair = Keypair::generate();
    let role_signer = receipt_role_signer(&keypair);
    let signer = ReceiptSigner::new(&role_signer).unwrap();

    let body = ChioReceiptBody {
        id: "rcpt-1".to_string(),
        timestamp: ISSUED_AT,
        capability_id: "cap-1".to_string(),
        tool_server: "srv-a".to_string(),
        tool_name: "echo".to_string(),
        action: ToolCallAction::from_parameters(serde_json::json!({"msg": "hi"})).unwrap(),
        decision: Some(Decision::Allow),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        content_hash: "0".repeat(64),
        policy_hash: "0".repeat(64),
        evidence: vec![],
        metadata: None,
        trust_level: TrustLevel::Mediated,
        tenant_id: None,
        signer: keypair.public_key().id(),
        subject: None,
    };

    let receipt = sign_receipt_relaying_trusted_body(body, &signer).unwrap();
    assert!(receipt.verify_signature(&keypair.public_key()).unwrap());
}

#[test]
fn sign_receipt_preserves_signed_body_fields() {
    let keypair = Keypair::generate();
    let role_signer = receipt_role_signer(&keypair);
    let signer = ReceiptSigner::new(&role_signer).unwrap();

    let body = ChioReceiptBody {
        id: "rcpt-preserve-1".to_string(),
        timestamp: ISSUED_AT,
        capability_id: "cap-preserve-1".to_string(),
        tool_server: "srv-a".to_string(),
        tool_name: "echo".to_string(),
        action: ToolCallAction::from_parameters(serde_json::json!({"msg": "hi"})).unwrap(),
        decision: Some(Decision::Deny {
            reason: "blocked".to_string(),
            guard: "test-guard".to_string(),
        }),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        content_hash: "3".repeat(64),
        policy_hash: "4".repeat(64),
        evidence: vec![],
        metadata: None,
        trust_level: TrustLevel::Mediated,
        tenant_id: Some("tenant-a".to_string()),
        signer: keypair.public_key().id(),
        subject: None,
    };

    let receipt = sign_receipt_relaying_trusted_body(body.clone(), &signer).unwrap();

    assert!(receipt.verify_signature(&keypair.public_key()).unwrap());
    // body.id is the content-addressed hash assigned by signing (verify_signature
    // re-derives and checks it); the caller-supplied id becomes the signing nonce.
    assert_eq!(receipt.body().capability_id, body.capability_id);
    assert_eq!(receipt.body().tool_server, body.tool_server);
    assert_eq!(receipt.body().tool_name, body.tool_name);
    assert_eq!(receipt.body().decision, body.decision);
    assert_eq!(receipt.body().policy_hash, body.policy_hash);
    assert_eq!(receipt.body().tenant_id, body.tenant_id);
}

#[test]
fn sign_receipt_rejects_signer_key_mismatch() {
    let keypair = Keypair::generate();
    let other_keypair = Keypair::generate();
    let role_signer = receipt_role_signer(&keypair);
    let signer = ReceiptSigner::new(&role_signer).unwrap();

    let body = ChioReceiptBody {
        id: "rcpt-mismatch-1".to_string(),
        timestamp: ISSUED_AT,
        capability_id: "cap-mismatch-1".to_string(),
        tool_server: "srv-a".to_string(),
        tool_name: "echo".to_string(),
        action: ToolCallAction::from_parameters(serde_json::json!({"msg": "hi"})).unwrap(),
        decision: Some(Decision::Allow),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        content_hash: "5".repeat(64),
        policy_hash: "6".repeat(64),
        evidence: vec![],
        metadata: None,
        trust_level: TrustLevel::Mediated,
        tenant_id: None,
        signer: other_keypair.public_key().id(),
        subject: None,
    };

    let error = sign_receipt_relaying_trusted_body(body, &signer).unwrap_err();
    assert_eq!(
        error,
        chio_kernel_core::ReceiptSigningError::SignerKeyMismatch
    );
}

fn economic_body(keypair: &Keypair, cost_charged: u64) -> ChioReceiptBody {
    ChioReceiptBody {
        id: "rcpt-economic-1".to_string(),
        timestamp: ISSUED_AT,
        capability_id: "cap-economic-1".to_string(),
        tool_server: "srv-pay".to_string(),
        tool_name: "charge".to_string(),
        action: ToolCallAction::from_parameters(json!({"invoice_id": "inv-1"})).unwrap(),
        decision: Some(Decision::Allow),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        content_hash: "1".repeat(64),
        policy_hash: "2".repeat(64),
        evidence: vec![],
        metadata: Some(json!({
            "governed_transaction": {
                "economic_authorization": {
                    "version": "v1",
                    "economic_mode": "metered_hold_capture",
                    "budget": {
                        "currency": "USD",
                        "cost_charged": cost_charged,
                        "budget_remaining": 1000 - cost_charged,
                        "budget_total": 1000
                    }
                }
            }
        })),
        trust_level: TrustLevel::Mediated,
        tenant_id: None,
        signer: keypair.public_key().id(),
        subject: None,
    }
}

/// Two receipts that differ only in their economic authorization each verify
/// over their own body, and neither signature verifies over the other body.
#[test]
fn receipt_signature_verifies_only_over_its_own_body() {
    let keypair = Keypair::generate();
    let role_signer = receipt_role_signer(&keypair);
    let signer = ReceiptSigner::new(&role_signer).unwrap();
    let pinned = keypair.public_key();

    let original =
        sign_receipt_relaying_trusted_body(economic_body(&keypair, 230), &signer).unwrap();
    let changed =
        sign_receipt_relaying_trusted_body(economic_body(&keypair, 231), &signer).unwrap();

    assert!(original.verify_signature(&pinned).unwrap());
    assert!(changed.verify_signature(&pinned).unwrap());

    let mut original_body_changed_signature = original.clone();
    original_body_changed_signature.signature = changed.signature.clone();
    assert!(!original_body_changed_signature
        .verify_signature(&pinned)
        .unwrap_or(false));

    let mut changed_body_original_signature = changed.clone();
    changed_body_original_signature.signature = original.signature.clone();
    assert!(!changed_body_original_signature
        .verify_signature(&pinned)
        .unwrap_or(false));
}

/// Build a money-touching receipt body whose `content_hash` field is set
/// independently of any specific content, so a test can assert the signer
/// either accepts (matching hash) or refuses (mismatched hash) it.
fn wysiwys_body(keypair: &Keypair, content_hash: String) -> ChioReceiptBody {
    ChioReceiptBody {
        id: "rcpt-wysiwys-1".to_string(),
        timestamp: ISSUED_AT,
        capability_id: "cap-wysiwys-1".to_string(),
        tool_server: "srv-pay".to_string(),
        tool_name: "charge".to_string(),
        action: ToolCallAction::from_parameters(json!({"invoice_id": "inv-99"})).unwrap(),
        decision: Some(Decision::Allow),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        content_hash,
        policy_hash: "0".repeat(64),
        evidence: vec![],
        metadata: None,
        trust_level: TrustLevel::Mediated,
        tenant_id: None,
        signer: keypair.public_key().id(),
        subject: None,
    }
}

/// The render-A / sign-B forgery is rejected.
///
/// A caller evaluates and renders content `A` to a human (so the human "sees"
/// the hash of `A`), but submits a receipt body claiming the hash of a
/// different content `B`. The signing handle is bound to `A`; the signer must
/// recompute `content_hash` over `A` and refuse, because the body claims `B`.
#[test]
fn sign_receipt_with_handle_rejects_render_a_sign_b() {
    let keypair = Keypair::generate();
    let role_signer = receipt_role_signer(&keypair);
    let signer = ReceiptSigner::new(&role_signer).unwrap();

    // Content A is what was actually evaluated and shown to the human.
    let content_a = json!({"transfer": {"to": "alice", "amount": 5}});
    // Content B is what the attacker wants the signature to silently cover.
    let content_b = json!({"transfer": {"to": "mallory", "amount": 5000}});

    // The handle is bound to A (the trust boundary recomputes its hash).
    let handle = ReceiptSigningHandle::from_content(&content_a).unwrap();

    // The caller submits a body claiming the hash of B (render-A / sign-B).
    let hash_b = chio_core_types::crypto::sha256_hex(
        &chio_core_types::canonical::canonical_json_bytes(&content_b).unwrap(),
    );
    let body = wysiwys_body(&keypair, hash_b.clone());

    let error = sign_receipt_with_handle(body, &signer, handle).unwrap_err();
    match error {
        ReceiptSigningError::ContentHashMismatch {
            recomputed,
            claimed,
        } => {
            // The signer recomputed the hash of A and refused the claimed B.
            let hash_a = chio_core_types::crypto::sha256_hex(
                &chio_core_types::canonical::canonical_json_bytes(&content_a).unwrap(),
            );
            assert_eq!(recomputed, hash_a);
            assert_eq!(claimed, hash_b);
            assert_ne!(recomputed, claimed);
        }
        other => panic!("expected ContentHashMismatch, got {other:?}"),
    }
}

/// WYSIWYS: signing succeeds when the body's claimed `content_hash` matches the
/// hash recomputed over the handle's canonical content, and the signed bytes
/// correspond to that recomputed content.
#[test]
fn sign_receipt_with_handle_accepts_matching_content_and_binds_recomputed_hash() {
    let keypair = Keypair::generate();
    let role_signer = receipt_role_signer(&keypair);
    let signer = ReceiptSigner::new(&role_signer).unwrap();

    let content = json!({"transfer": {"to": "alice", "amount": 5}});
    let handle = ReceiptSigningHandle::from_content(&content).unwrap();
    let recomputed = handle.content_hash().to_string();

    // Honest caller: the body's content_hash is the hash of the real content.
    let body = wysiwys_body(&keypair, recomputed.clone());

    let receipt = sign_receipt_with_handle(body, &signer, handle).unwrap();

    // The signature verifies and the signed receipt carries exactly the
    // recomputed hash -- the signed bytes correspond to the canonical content.
    assert!(receipt.verify_signature(&keypair.public_key()).unwrap());
    assert_eq!(receipt.content_hash, recomputed);
    let expected = chio_core_types::crypto::sha256_hex(
        &chio_core_types::canonical::canonical_json_bytes(&content).unwrap(),
    );
    assert_eq!(receipt.content_hash, expected);
}

/// WYSIWYS: the recompute gate runs before the kernel-key check and before any
/// signing work, so a hash mismatch fails closed even with a valid backend.
#[test]
fn sign_receipt_with_handle_is_fail_closed_on_any_mismatch() {
    let keypair = Keypair::generate();
    let role_signer = receipt_role_signer(&keypair);
    let signer = ReceiptSigner::new(&role_signer).unwrap();

    let content = json!({"ok": true});
    let handle = ReceiptSigningHandle::from_content(&content).unwrap();

    // Body claims an all-zero hash that does not match the real content.
    let body = wysiwys_body(&keypair, "0".repeat(64));

    let error = sign_receipt_with_handle(body, &signer, handle).unwrap_err();
    assert!(matches!(
        error,
        ReceiptSigningError::ContentHashMismatch { .. }
    ));
}

/// Render-A / sign-B on the **production / non-handle** signing path.
///
/// `sign_receipt` is the primitive the production kernel signing path
/// (`build_and_sign_receipt` / the mpsc signing task) calls for every live
/// receipt. It recomputes `content_hash`
/// over the supplied canonical content inside the trust boundary and refuses to
/// sign when the body claims the hash of a *different* content `B`, even though
/// the kernel key matches and the backend is valid.
#[test]
fn sign_receipt_production_path_rejects_render_a_sign_b() {
    let keypair = Keypair::generate();
    let role_signer = receipt_role_signer(&keypair);
    let signer = ReceiptSigner::new(&role_signer).unwrap();

    // Content A is what was actually evaluated/rendered to the human; the
    // production signer is handed the exact canonical bytes of A.
    let content_a = json!({"transfer": {"to": "alice", "amount": 5}});
    let canonical_a = chio_core_types::canonical::canonical_json_bytes(&content_a).unwrap();
    let hash_a = chio_core_types::crypto::sha256_hex(&canonical_a);

    // Content B is what the attacker wants the signature to silently cover.
    let content_b = json!({"transfer": {"to": "mallory", "amount": 5000}});
    let hash_b = chio_core_types::crypto::sha256_hex(
        &chio_core_types::canonical::canonical_json_bytes(&content_b).unwrap(),
    );
    assert_ne!(hash_a, hash_b);

    // Render-A / sign-B: the body claims hash(B) while the signer is given the
    // canonical content of A.
    let body = wysiwys_body(&keypair, hash_b.clone());

    let error = sign_receipt(body, &signer, &canonical_a).unwrap_err();
    match error {
        ReceiptSigningError::ContentHashMismatch {
            recomputed,
            claimed,
        } => {
            // The production signer recomputed hash(A) and refused claimed B.
            assert_eq!(recomputed, hash_a);
            assert_eq!(claimed, hash_b);
            assert_ne!(recomputed, claimed);
        }
        other => panic!("expected ContentHashMismatch on the production path, got {other:?}"),
    }
}

/// The production `sign_receipt` path signs when the body's
/// claimed `content_hash` matches the hash recomputed over the supplied
/// canonical content, and the signed receipt carries exactly that recomputed
/// hash (the signed bytes correspond to the canonical content).
#[test]
fn sign_receipt_production_path_accepts_matching_content() {
    let keypair = Keypair::generate();
    let role_signer = receipt_role_signer(&keypair);
    let signer = ReceiptSigner::new(&role_signer).unwrap();

    let content = json!({"transfer": {"to": "alice", "amount": 5}});
    let canonical = chio_core_types::canonical::canonical_json_bytes(&content).unwrap();
    let recomputed = chio_core_types::crypto::sha256_hex(&canonical);

    // Honest caller: the body's content_hash is the hash of the real content.
    let body = wysiwys_body(&keypair, recomputed.clone());

    let receipt = sign_receipt(body, &signer, &canonical).unwrap();

    assert!(receipt.verify_signature(&keypair.public_key()).unwrap());
    assert_eq!(receipt.content_hash, recomputed);
}

/// A `Signer` double that counts every call and signs with a real key.
struct CountingSigner {
    inner: Keypair,
    public_key_calls: AtomicUsize,
    sign_calls: AtomicUsize,
}

impl CountingSigner {
    fn new(inner: Keypair) -> Arc<Self> {
        Arc::new(Self {
            inner,
            public_key_calls: AtomicUsize::new(0),
            sign_calls: AtomicUsize::new(0),
        })
    }

    fn public_key_calls(&self) -> usize {
        self.public_key_calls.load(Ordering::SeqCst)
    }

    fn sign_calls(&self) -> usize {
        self.sign_calls.load(Ordering::SeqCst)
    }
}

impl Signer for CountingSigner {
    fn public_key(&self) -> chio_core_types::Result<PublicKey> {
        self.public_key_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.inner.public_key())
    }

    fn sign(&self, message: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
        self.sign_calls.fetch_add(1, Ordering::SeqCst);
        Signer::sign(&self.inner, message)
    }
}

#[test]
fn receipt_signer_with_a_non_receipt_role_is_refused_before_signing() {
    for role in [
        AuthorityRole::Dispatch,
        AuthorityRole::Capability,
        AuthorityRole::Checkpoint,
    ] {
        let counting = CountingSigner::new(Keypair::generate());
        let role_signer = RoleSigner::new(role, counting.clone());

        let error = ReceiptSigner::new(&role_signer).unwrap_err();

        assert_eq!(error, ReceiptSigningError::RoleMismatch { role });
        assert_eq!(counting.public_key_calls(), 0, "role {role}");
        assert_eq!(counting.sign_calls(), 0, "role {role}");
    }
}

#[test]
fn receipt_content_mismatch_precedes_key_lookup_on_direct_and_handle_paths() {
    let keypair = Keypair::generate();
    let counting = CountingSigner::new(keypair.clone());
    let role_signer = RoleSigner::new(AuthorityRole::Receipt, counting.clone());
    let signer = ReceiptSigner::new(&role_signer).unwrap();
    let other = Keypair::generate();

    let content = json!({"amount": 5});
    let canonical = chio_core_types::canonical::canonical_json_bytes(&content).unwrap();
    let handle = || ReceiptSigningHandle::from_content(&content).unwrap();
    let hash = chio_core_types::crypto::sha256_hex(&canonical);
    let claimed = chio_core_types::crypto::sha256_hex(br#"{"amount":6}"#);
    let mismatch = ReceiptSigningError::ContentHashMismatch {
        recomputed: hash.clone(),
        claimed: claimed.clone(),
    };

    // Both fields are wrong. Neither entry point may contact the signer.
    let bad_body = || wysiwys_body(&other, claimed.clone());
    assert_eq!(
        sign_receipt(bad_body(), &signer, &canonical).unwrap_err(),
        mismatch
    );
    assert_eq!(
        sign_receipt_with_handle(bad_body(), &signer, handle()).unwrap_err(),
        mismatch
    );
    assert_eq!(counting.public_key_calls(), 0);
    assert_eq!(counting.sign_calls(), 0);

    // Correcting only the hash permits key lookup, but no signature.
    let wrong_key = wysiwys_body(&other, hash.clone());
    assert_eq!(
        sign_receipt_with_handle(wrong_key, &signer, handle()).unwrap_err(),
        ReceiptSigningError::SignerKeyMismatch
    );
    assert!(counting.public_key_calls() > 0);
    assert_eq!(counting.sign_calls(), 0);

    let body = wysiwys_body(&keypair, hash);
    let receipt = sign_receipt_with_handle(body, &signer, handle()).unwrap();
    assert_eq!(counting.sign_calls(), 1);
    assert!(receipt.verify_signature(&keypair.public_key()).unwrap());
}

#[test]
fn receipt_body_naming_another_signer_is_refused_before_signing() {
    let counting = CountingSigner::new(Keypair::generate());
    let role_signer = RoleSigner::new(AuthorityRole::Receipt, counting.clone());
    let signer = ReceiptSigner::new(&role_signer).unwrap();
    let other = Keypair::generate();

    let content = json!({"transfer": {"to": "alice", "amount": 5}});
    let canonical = chio_core_types::canonical::canonical_json_bytes(&content).unwrap();
    let hash = chio_core_types::crypto::sha256_hex(&canonical);

    let error = sign_receipt(wysiwys_body(&other, hash.clone()), &signer, &canonical).unwrap_err();
    assert_eq!(error, ReceiptSigningError::SignerKeyMismatch);

    let error =
        sign_receipt_relaying_trusted_body(wysiwys_body(&other, hash), &signer).unwrap_err();
    assert_eq!(error, ReceiptSigningError::SignerKeyMismatch);

    assert_eq!(counting.sign_calls(), 0);
}

/// The relay path is reachable only through a `ReceiptSigner`, which a
/// non-`Receipt` role cannot become; and the role signer itself refuses the
/// receipt schema for every other role, so the core signing path refuses too.
#[test]
fn relay_path_refuses_a_non_receipt_role() {
    let keypair = Keypair::generate();
    for role in [
        AuthorityRole::Dispatch,
        AuthorityRole::Capability,
        AuthorityRole::Checkpoint,
    ] {
        let counting = CountingSigner::new(keypair.clone());
        let role_signer = RoleSigner::new(role, counting.clone());

        assert_eq!(
            ReceiptSigner::new(&role_signer).unwrap_err(),
            ReceiptSigningError::RoleMismatch { role }
        );

        let body = economic_body(&keypair, 230);
        let error = chio_core_types::receipt::body::ChioReceipt::sign(body, &role_signer)
            .expect_err("a non-receipt role signer must not sign a receipt");
        assert!(
            matches!(
                error,
                chio_core_types::Error::RoleRefusedSchema { role: refused } if refused == role
            ),
            "role {role}: {error:?}"
        );
        assert_eq!(counting.sign_calls(), 0, "role {role}");
    }
}

#[test]
fn sign_receipt_returns_a_signature_that_verifies_under_the_signer() {
    let keypair = Keypair::generate();
    let role_signer = receipt_role_signer(&keypair);
    let signer = ReceiptSigner::new(&role_signer).unwrap();

    let content = json!({"transfer": {"to": "alice", "amount": 5}});
    let canonical = chio_core_types::canonical::canonical_json_bytes(&content).unwrap();
    let hash = chio_core_types::crypto::sha256_hex(&canonical);

    let receipt = sign_receipt(wysiwys_body(&keypair, hash), &signer, &canonical).unwrap();

    assert_eq!(receipt.signer, keypair.public_key().id());
    assert!(receipt.verify_signature(&keypair.public_key()).unwrap());
    let other = Keypair::generate();
    assert!(matches!(
        receipt.verify_signature(&other.public_key()),
        Err(chio_core_types::Error::SignerKeyMismatch)
    ));
}

/// Hedged signing: two signatures over one body are both valid. Identity is
/// the body, never the signature bytes.
#[test]
fn two_signatures_over_one_receipt_body_both_verify() {
    let keypair = Keypair::generate();
    let role_signer = receipt_role_signer(&keypair);
    let signer = ReceiptSigner::new(&role_signer).unwrap();
    let pinned = keypair.public_key();

    let first = sign_receipt_relaying_trusted_body(economic_body(&keypair, 230), &signer).unwrap();
    let second = sign_receipt_relaying_trusted_body(economic_body(&keypair, 230), &signer).unwrap();

    assert!(first.verify_signature(&pinned).unwrap());
    assert!(second.verify_signature(&pinned).unwrap());
    assert_eq!(first.id, second.id);
    assert_eq!(
        chio_core_types::canonical::canonical_json_bytes(&first.body()).unwrap(),
        chio_core_types::canonical::canonical_json_bytes(&second.body()).unwrap()
    );

    // Each signature also verifies over the other copy, because the bodies
    // are the same body.
    let mut swapped = first.clone();
    swapped.signature = second.signature.clone();
    assert!(swapped.verify_signature(&pinned).unwrap());
}

const RECEIPT_OUTPUT: &[u8] = br#"{"echo":"hello"}"#;

struct ReceiptCase {
    issuer: Keypair,
    receipt_key: Keypair,
    trusted_scope: String,
    capability: CapabilityToken,
    request: PortableToolCallRequest,
}

impl ReceiptCase {
    fn new(subject: &Keypair) -> Self {
        let issuer = Keypair::generate();
        let capability = make_capability(subject, &issuer);
        Self {
            issuer,
            receipt_key: Keypair::generate(),
            // Pin the issuer's original grant before changing any test inputs.
            trusted_scope: scope_hash(&capability.scope).unwrap(),
            capability,
            request: make_request(subject),
        }
    }

    fn evaluate(&self, guard: &dyn Guard) -> (EvaluationVerdict, Option<ReceiptAdmission>) {
        let issuer_id = self.issuer.public_key().id();
        let resolver = |id: &KeyId| (*id == issuer_id).then(|| self.trusted_scope.clone());
        evaluate_for_receipt(
            EvaluateInput {
                request: &self.request,
                capability: &self.capability,
                keys: &capability_keys(&self.issuer),
                clock: &FixedClock::new(ISSUED_AT + 1),
                guards: &[guard],
                session_filesystem_roots: None,
            },
            CapabilityEvidenceContext {
                features: CapabilityFeatureContext {
                    peer: &CapabilityNegotiation::v1_default(),
                    direct_root: None,
                },
                ancestors: &[],
            },
            &resolver,
            &mut NoopBudgetRegistry,
            ReceiptOperation {
                request_id: &self.request.request_id,
                tenant_id: Some("tenant-a"),
                operation_id: None,
                signer: self.receipt_key.public_key().id(),
            },
        )
        .unwrap()
    }

    fn admit(&self) -> ReceiptAdmission {
        let (verdict, admission) = self.evaluate(&AllowGuard);
        assert!(verdict.is_allow(), "{:?}", verdict.reason);
        admission.expect("allowed request must have an admission")
    }

    fn body(&self) -> ChioReceiptBody {
        ChioReceiptBody {
            id: "fixed-receipt-nonce".to_string(),
            timestamp: ISSUED_AT + 1,
            capability_id: self.capability.id.clone(),
            tool_server: self.request.server_id.clone(),
            tool_name: self.request.tool_name.clone(),
            action: ToolCallAction::from_parameters(self.request.arguments.clone()).unwrap(),
            decision: Some(Decision::Allow),
            tenant_id: Some("tenant-a".to_string()),
            metadata: Some(json!({"receipt_context": {"request_id": self.request.request_id}})),
            subject: None,
            ..wysiwys_body(
                &self.receipt_key,
                chio_core_types::crypto::sha256_hex(RECEIPT_OUTPUT),
            )
        }
    }

    fn attributed_body(&self) -> ChioReceiptBody {
        let mut body = self.body();
        body.metadata.as_mut().unwrap()["attribution"] = json!({
            "subject_key": self.request.agent_id,
            "issuer_key": self.issuer.public_key().id().to_hex(),
            "delegation_depth": 0,
            "grant_index": 0
        });
        body
    }

    fn assert_refused(&self, body: ChioReceiptBody, key: &Keypair, expected: ReceiptSigningError) {
        let counting = CountingSigner::new(key.clone());
        let role = RoleSigner::new(AuthorityRole::Receipt, counting.clone());
        let signer = ReceiptSigner::new(&role).unwrap();
        assert_eq!(
            self.admit()
                .sign(body.clone(), &signer, RECEIPT_OUTPUT)
                .unwrap_err(),
            expected
        );
        let handle = ReceiptSigningHandle::from_content_preimage(RECEIPT_OUTPUT.to_vec());
        assert_eq!(
            self.admit()
                .sign_with_handle(body, &signer, handle)
                .unwrap_err(),
            expected
        );
        if expected != ReceiptSigningError::SignerKeyMismatch {
            assert_eq!(counting.public_key_calls(), 0);
        }
        assert_eq!(counting.sign_calls(), 0);
    }
}

#[test]
fn receipt_admission_binds_subject_before_id_and_agrees_across_signing_paths() {
    let first = Keypair::generate();
    let second = Keypair::generate();
    let mut case = ReceiptCase::new(&first);
    let pinned = case.receipt_key.public_key();
    let role = receipt_role_signer(&case.receipt_key);
    let signer = ReceiptSigner::new(&role).unwrap();
    let body = case.body();
    let direct = case
        .admit()
        .sign(body.clone(), &signer, RECEIPT_OUTPUT)
        .unwrap();
    let handle = ReceiptSigningHandle::from_content_preimage(RECEIPT_OUTPUT.to_vec());
    let handled = case
        .admit()
        .sign_with_handle(body.clone(), &signer, handle)
        .unwrap();
    assert_eq!(direct.id, handled.id);
    for receipt in [&direct, &handled] {
        assert!(receipt
            .verify_signature_for_subject(&pinned, &first.public_key().id())
            .unwrap());
        assert!(!receipt
            .verify_signature_for_subject(&pinned, &second.public_key().id())
            .unwrap());
    }

    // Change the authenticated subject but reuse the exact unsigned body, nonce and signer.
    case.capability = make_capability(&second, &case.issuer);
    case.request = make_request(&second);
    let other = case.admit().sign(body, &signer, RECEIPT_OUTPUT).unwrap();
    assert!(other
        .verify_signature_for_subject(&pinned, &second.public_key().id())
        .unwrap());
    assert_ne!(direct.id, other.id);
    assert_eq!(direct.metadata, other.metadata);
    assert_eq!(
        direct.metadata.as_ref().unwrap()["chio_receipt_signing_nonce"],
        "fixed-receipt-nonce"
    );
}

#[test]
fn receipt_admission_signs_exact_attribution_and_matching_financial_fallback() {
    let subject = Keypair::generate();
    let case = ReceiptCase::new(&subject);
    let subject_id = subject.public_key().id();
    let pinned = case.receipt_key.public_key();
    let role = receipt_role_signer(&case.receipt_key);
    let signer = ReceiptSigner::new(&role).unwrap();
    for (mut body, financial) in [
        (case.attributed_body(), false),
        (case.body(), true),
        (case.attributed_body(), true),
    ] {
        if financial {
            body.metadata.as_mut().unwrap()["financial"] =
                charged::block(case.issuer.public_key().id(), 0, 0);
        }
        let direct = case
            .admit()
            .sign(body.clone(), &signer, RECEIPT_OUTPUT)
            .unwrap();
        let handle = ReceiptSigningHandle::from_content_preimage(RECEIPT_OUTPUT.to_vec());
        let handled = case
            .admit()
            .sign_with_handle(body.clone(), &signer, handle)
            .unwrap();
        assert_eq!(direct.id, handled.id);
        for receipt in [&direct, &handled] {
            assert!(receipt
                .verify_signature_for_subject(&pinned, &subject_id)
                .unwrap());
            if financial {
                let stored = receipt.financial_metadata().unwrap();
                assert_eq!(
                    stored.root_budget_holder,
                    case.issuer.public_key().id().to_hex()
                );
                assert_eq!((stored.grant_index, stored.delegation_depth), (0, 0));
                assert_eq!(stored.cost_charged, 7);
                assert_eq!(stored.currency, "USD");
            }
            for key in ["attribution", "financial"] {
                assert_eq!(
                    receipt.metadata.as_ref().unwrap().get(key),
                    body.metadata.as_ref().unwrap().get(key)
                );
            }
        }
    }
}

#[test]
fn receipt_admission_rejects_each_contradictory_attribution_field_before_key_lookup() {
    let case = ReceiptCase::new(&Keypair::generate());
    let other = case.receipt_key.public_key().id().to_hex();
    for (field, value) in [
        ("subject_key", json!(other)),
        ("issuer_key", json!(other)),
        ("delegation_depth", json!(1)),
        ("grant_index", json!(1)),
        ("principal_id", json!(other)),
    ] {
        let mut body = case.attributed_body();
        body.metadata.as_mut().unwrap()["attribution"][field] = value;
        case.assert_refused(
            body,
            &case.receipt_key,
            ReceiptSigningError::AdmissionMismatch,
        );
    }
}

#[test]
fn receipt_admission_checks_financial_grant_with_and_without_attribution() {
    let case = ReceiptCase::new(&Keypair::generate());
    for base in [case.body(), case.attributed_body()] {
        for financial in [
            charged::block(case.issuer.public_key().id(), 1, 0),
            json!({"grant_index": 0}),
            json!({"grant_index": 1}),
            json!({"grant_index": "0"}),
            json!({"grant_index": 0.0}),
            json!({}),
        ] {
            let mut body = base.clone();
            body.metadata.as_mut().unwrap()["financial"] = financial;
            case.assert_refused(
                body,
                &case.receipt_key,
                ReceiptSigningError::AdmissionMismatch,
            );
        }
    }
}

#[test]
fn receipt_admission_binds_the_complete_charge_to_the_signed_issuer_and_depth() {
    let case = ReceiptCase::new(&Keypair::generate());
    let issuer = case.issuer.public_key().id();
    for base in [case.body(), case.attributed_body()] {
        for (field, value) in [
            (
                "root_budget_holder",
                json!(case.capability.subject.to_hex()),
            ),
            ("root_budget_holder", json!(format!("{} ", issuer.to_hex()))),
            ("delegation_depth", json!(1)),
            ("delegation_depth", json!("0")),
            ("currency", json!("Usd")),
            ("currency", json!("US")),
            ("additional_field", json!(true)),
            ("cost_charged", json!(null)),
        ] {
            let mut body = base.clone();
            let mut block = charged::block(issuer, 0, 0);
            block[field] = value;
            body.metadata.as_mut().unwrap()["financial"] = block;
            case.assert_refused(
                body,
                &case.receipt_key,
                ReceiptSigningError::AdmissionMismatch,
            );
        }
    }
}

#[test]
fn receipt_admission_rejects_subject_and_operation_substitution() {
    let case = ReceiptCase::new(&Keypair::generate());
    let reject = |body| {
        case.assert_refused(
            body,
            &case.receipt_key,
            ReceiptSigningError::AdmissionMismatch,
        )
    };
    let mut body = case.body();
    body.subject = Some(Keypair::generate().public_key().id());
    reject(body);
    let mut body = case.body();
    body.tenant_id = Some("tenant-b".to_string());
    reject(body);
    let mut body = case.body();
    body.capability_id = "cap-2".to_string();
    reject(body);
    let mut body = case.body();
    body.metadata = Some(json!({"receipt_context": {"request_id": "req-2"}}));
    reject(body);
    let mut body = case.body();
    body.metadata = None;
    reject(body);
    // A portable invocation cannot be upgraded to a durable admission by the body.
    let mut body = case.body();
    body.metadata.as_mut().unwrap()["admission_operation"] = json!({
        "request_id": case.request.request_id, "operation_id": "a".repeat(64)
    });
    reject(body);
    let mut body = case.body();
    body.decision = Some(Decision::Cancelled {
        reason: "cancelled".to_string(),
    });
    reject(body);
    let mut body = case.body();
    body.tool_name = "other".to_string();
    reject(body);
    let mut body = case.body();
    body.tool_server = "srv-b".to_string();
    reject(body);
}

#[test]
fn receipt_admission_rejects_action_and_hash_substitution() {
    let case = ReceiptCase::new(&Keypair::generate());
    let replacement = ToolCallAction::from_parameters(json!({"msg": "different"})).unwrap();
    let mut body = case.body();
    body.action.parameters = replacement.parameters.clone();
    case.assert_refused(
        body,
        &case.receipt_key,
        ReceiptSigningError::AdmissionMismatch,
    );
    let mut body = case.body();
    body.action.parameter_hash = replacement.parameter_hash.clone();
    case.assert_refused(
        body,
        &case.receipt_key,
        ReceiptSigningError::AdmissionMismatch,
    );
    // Even a self-consistent replacement is not the evaluated action.
    let mut body = case.body();
    body.action = replacement;
    case.assert_refused(
        body,
        &case.receipt_key,
        ReceiptSigningError::AdmissionMismatch,
    );

    let mut body = case.body();
    let recomputed = body.content_hash.clone();
    let claimed = chio_core_types::crypto::sha256_hex(b"null");
    body.content_hash = claimed.clone();
    case.assert_refused(
        body,
        &case.receipt_key,
        ReceiptSigningError::ContentHashMismatch {
            recomputed,
            claimed,
        },
    );
}

#[test]
fn receipt_admission_rejects_rotated_signer_even_when_body_follows_rotation() {
    let case = ReceiptCase::new(&Keypair::generate());
    let rotated = Keypair::generate();
    case.assert_refused(
        case.body(),
        &rotated,
        ReceiptSigningError::SignerKeyMismatch,
    );
    let mut body = case.body();
    body.signer = rotated.public_key().id();
    case.assert_refused(body, &rotated, ReceiptSigningError::SignerKeyMismatch);
}

#[test]
fn receipt_admission_is_absent_on_guard_and_subject_denial() {
    let mut case = ReceiptCase::new(&Keypair::generate());
    let (verdict, admission) = case.evaluate(&DenyGuard);
    assert!(verdict.is_deny());
    assert!(verdict.verified.is_some());
    assert!(verdict.reason.unwrap().contains("deny-all"));
    assert!(admission.is_none());

    case.request = make_request(&Keypair::generate());
    let (verdict, admission) = case.evaluate(&AllowGuard);
    assert!(verdict.is_deny());
    assert!(verdict.verified.is_some());
    assert!(verdict
        .reason
        .unwrap()
        .contains("does not match capability subject"));
    assert!(admission.is_none());
}

#[test]
fn receipt_signing_without_admission_refuses_caller_supplied_subject() {
    let subject = Keypair::generate();
    let case = ReceiptCase::new(&subject);
    let counting = CountingSigner::new(case.receipt_key.clone());
    let role = RoleSigner::new(AuthorityRole::Receipt, counting.clone());
    let signer = ReceiptSigner::new(&role).unwrap();
    let mut body = case.body();
    body.subject = Some(subject.public_key().id());
    assert_eq!(
        sign_receipt(body.clone(), &signer, RECEIPT_OUTPUT).unwrap_err(),
        ReceiptSigningError::AdmissionMismatch
    );
    let handle = ReceiptSigningHandle::from_content_preimage(RECEIPT_OUTPUT.to_vec());
    assert_eq!(
        sign_receipt_with_handle(body.clone(), &signer, handle).unwrap_err(),
        ReceiptSigningError::AdmissionMismatch
    );
    assert_eq!(
        sign_receipt_relaying_trusted_body(body, &signer).unwrap_err(),
        ReceiptSigningError::AdmissionMismatch
    );
    assert_eq!(counting.public_key_calls(), 0);
    assert_eq!(counting.sign_calls(), 0);
}
