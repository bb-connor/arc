// Unknown-member refusal for chio-core signed artifacts.
//
// Capability tokens, delegation links, signed manifests, receipts and child
// receipts are closed: an unknown member at any layer fails to decode with
// serde's `unknown field` error.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use chio_core::crypto::sha256_hex;
use chio_core::session::{OperationKind, OperationTerminalState, RequestId, SessionId};
use chio_core::{
    capability::{
        attenuation::{scope_hash, DelegationLink, DelegationLinkBody},
        scope::{ChioScope, Operation, ToolGrant},
        token::{CapabilityToken, CapabilityTokenBody},
    },
    receipt::body::ChioReceipt,
    receipt::body::ChioReceiptBody,
    receipt::decision::Decision,
    receipt::decision::ToolCallAction,
    receipt::lineage::ChildRequestReceipt,
    receipt::lineage::ChildRequestReceiptBody,
    receipt::metadata::GuardEvidence,
    AuthorityRole, KeyId, KeySet, Keypair, PublicKey, RoleSigner, ToolAnnotations, ToolDefinition,
};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn signing_key(role: AuthorityRole) -> (RoleSigner, PublicKey) {
    let key = Keypair::generate();
    let pin = key.public_key();
    (RoleSigner::new(role, Arc::new(key)), pin)
}

fn make_token_body(issuer: KeyId) -> CapabilityTokenBody {
    CapabilityTokenBody {
        id: "cap-fwd-001".to_string(),
        issuer,
        subject: Keypair::generate().public_key().id(),
        scope: ChioScope {
            grants: vec![ToolGrant {
                server_id: "srv-files".to_string(),
                tool_name: "file_read".to_string(),
                operations: vec![Operation::Invoke],
                constraints: vec![],
                max_invocations: Some(10),
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            resource_grants: vec![],
            prompt_grants: vec![],
        },
        issued_at: 1_000_000,
        expires_at: 2_000_000,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    }
}

fn make_receipt_body(signer: KeyId) -> ChioReceiptBody {
    let action = ToolCallAction::from_parameters(serde_json::json!({
        "path": "/app/src/main.rs"
    }))
    .unwrap();
    ChioReceiptBody {
        id: "rcpt-fwd-001".to_string(),
        timestamp: 1_710_000_000,
        capability_id: "cap-fwd-001".to_string(),
        tool_server: "srv-files".to_string(),
        tool_name: "file_read".to_string(),
        action,
        decision: Some(Decision::Allow),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        content_hash: sha256_hex(br#"{"ok":true}"#),
        policy_hash: "deadbeefdeadbeef".to_string(),
        evidence: vec![GuardEvidence {
            guard_name: "ForbiddenPathGuard".to_string(),
            verdict: true,
            details: None,
        }],
        metadata: None,
        trust_level: chio_core::receipt::kinds::TrustLevel::default(),
        tenant_id: None,
        signer,
        subject: None,
    }
}

fn make_tool_definition() -> ToolDefinition {
    ToolDefinition {
        name: "file_read".to_string(),
        description: "Read a file".to_string(),
        input_schema: serde_json::json!({
            "type": "object",
            "properties": {
                "path": { "type": "string" }
            },
            "required": ["path"]
        }),
        output_schema: None,
        pricing: None,
        annotations: ToolAnnotations {
            read_only: true,
            destructive: false,
            idempotent: true,
            requires_approval: false,
        },
        latency_hint: Some(chio_core::manifest::LatencyHint::Fast),
        flow: None,
    }
}

fn make_delegation_link(
    delegator: KeyId,
    signer: &RoleSigner,
    child: &CapabilityTokenBody,
) -> DelegationLink {
    let body = DelegationLinkBody {
        capability_id: "cap-fwd-001".to_string(),
        delegator,
        delegatee: child.subject,
        attenuations: vec![],
        timestamp: child.issued_at,
        scope_hash: scope_hash(&child.scope).unwrap(),
        aggregate_budget: None,
        cumulative_approval: None,
    };
    DelegationLink::sign(body, signer).unwrap()
}

fn make_child_receipt_body(kernel_key: PublicKey) -> ChildRequestReceiptBody {
    ChildRequestReceiptBody {
        id: "child-fwd-001".to_string(),
        timestamp: 1_710_000_001,
        session_id: SessionId::new("sess-fwd-001"),
        parent_request_id: RequestId::new("parent-fwd-001"),
        request_id: RequestId::new("child-req-001"),
        operation_kind: OperationKind::CreateMessage,
        terminal_state: OperationTerminalState::Completed,
        outcome_hash: sha256_hex(br#"{"message":"sampled"}"#),
        policy_hash: "aabbccddaabbccdd".to_string(),
        metadata: None,
        kernel_key,
    }
}

#[test]
fn token_round_trips() {
    let (issuer, pin) = signing_key(AuthorityRole::Capability);
    let token = CapabilityToken::sign(make_token_body(pin.id()), &issuer).unwrap();

    let json = serde_json::to_string(&token).unwrap();
    let restored: CapabilityToken = serde_json::from_str(&json).unwrap();

    assert_eq!(token.id, restored.id);
    assert_eq!(token.issuer, restored.issuer);
    assert_eq!(token.issued_at, restored.issued_at);
    assert_eq!(token.expires_at, restored.expires_at);
    assert_eq!(token.signature, restored.signature);
    assert!(restored.verify_signature(&pin).unwrap());
}

#[test]
fn token_refuses_unknown_members() {
    let (issuer, pin) = signing_key(AuthorityRole::Capability);
    let token = CapabilityToken::sign(make_token_body(pin.id()), &issuer).unwrap();
    assert!(token.verify_signature(&pin).unwrap());
    let value = serde_json::to_value(&token).unwrap();

    let mut envelope = value.clone();
    envelope["future_data"] = serde_json::json!({"nested_key": true});
    assert_unknown_field_refused::<CapabilityToken>(envelope, "future_data");

    let mut scope = value.clone();
    scope["scope"]["future_scope"] = serde_json::json!([]);
    assert_unknown_field_refused::<CapabilityToken>(scope, "future_scope");

    let mut grant = value;
    grant["scope"]["grants"][0]["future_priority"] = serde_json::json!(5);
    assert_unknown_field_refused::<CapabilityToken>(grant, "future_priority");
}

#[test]
fn receipt_refuses_unknown_members() {
    let (signer, pin) = signing_key(AuthorityRole::Receipt);
    let receipt = ChioReceipt::sign(make_receipt_body(pin.id()), &signer).unwrap();
    assert!(receipt.verify_signature(&pin).unwrap());
    let value = serde_json::to_value(&receipt).unwrap();

    let mut envelope = value.clone();
    envelope["billing_ref"] = serde_json::json!("inv-2026-0001");
    assert_unknown_field_refused::<ChioReceipt>(envelope, "billing_ref");

    let mut evidence = value.clone();
    evidence["evidence"][0]["confidence_score"] = serde_json::json!(0.98);
    assert_unknown_field_refused::<ChioReceipt>(evidence, "confidence_score");

    let mut action = value;
    action["action"]["execution_time_ms"] = serde_json::json!(12);
    assert_unknown_field_refused::<ChioReceipt>(action, "execution_time_ms");
}

#[test]
fn tool_definition_refuses_unknown_members_at_every_policy_layer() {
    let value = serde_json::to_value(make_tool_definition()).unwrap();

    let mut definition = value.clone();
    definition["rate_limit"] = serde_json::json!({"per_minute": 60});
    assert_unknown_field_refused::<ToolDefinition>(definition, "rate_limit");

    let mut annotations = value.clone();
    annotations["annotations"]["sandboxed"] = serde_json::json!(true);
    assert_unknown_field_refused::<ToolDefinition>(annotations, "sandboxed");

    let mut pricing = value;
    pricing["pricing"] = serde_json::json!({
        "pricing_model": "flat",
        "future_cost_basis": "compute"
    });
    assert_unknown_field_refused::<ToolDefinition>(pricing, "future_cost_basis");
}

#[test]
fn delegation_link_refuses_unknown_members() {
    let (issuer, issuer_pin) = signing_key(AuthorityRole::Capability);
    let (delegator, delegator_pin) = signing_key(AuthorityRole::Subject);
    let mut child = CapabilityTokenBody {
        id: "cap-fwd-002".to_string(),
        issued_at: 1_000_100,
        ..make_token_body(issuer_pin.id())
    };
    child.scope.grants[0].operations.push(Operation::Delegate);
    let link = make_delegation_link(delegator_pin.id(), &delegator, &child);
    assert!(link.verify_signature(&delegator_pin).unwrap());

    let mut value = serde_json::to_value(&link).unwrap();
    value["expiry_override"] = serde_json::json!(1_999_999);
    assert_unknown_field_refused::<DelegationLink>(value.clone(), "expiry_override");

    child.delegation_chain.push(link);
    let keys = KeySet::from_untrusted_keys([delegator_pin]).unwrap();
    let token = CapabilityToken::sign_with_keys(child, keys, &issuer).unwrap();
    assert!(token.verify_signature(&issuer_pin).unwrap());
    let mut token_value = serde_json::to_value(&token).unwrap();
    token_value["delegation_chain"][0] = value;
    assert_unknown_field_refused::<CapabilityToken>(token_value, "expiry_override");
}

fn assert_unknown_field_refused<T: serde::de::DeserializeOwned>(
    value: serde_json::Value,
    member: &str,
) {
    let error = serde_json::from_value::<T>(value)
        .err()
        .map(|error| error.to_string())
        .unwrap_or_default();
    let expected = format!("unknown field `{member}`, expected");
    assert!(error.starts_with(&expected), "`{member}`: {error}");
}

#[test]
fn child_receipt_refuses_unknown_members() {
    let (signer, pin) = signing_key(AuthorityRole::Receipt);
    let receipt = ChildRequestReceipt::sign(make_child_receipt_body(pin.clone()), &signer).unwrap();
    assert!(receipt.verify_signature(&pin).unwrap());

    let mut value = serde_json::to_value(&receipt).unwrap();
    value["sampling_cost"] = serde_json::json!({"tokens": 512});
    assert_unknown_field_refused::<ChildRequestReceipt>(value, "sampling_cost");
}
