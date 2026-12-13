use super::*;
use crate::test_keys::PinnedRoleKeys;
use crate::{verify_capability, verify_capability_full, FixedClock, NoopBudgetRegistry};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use chio_core_types::capability::{
    attenuation::scope_hash,
    features::CapabilityNegotiation,
    scope::{ChioScope, ToolGrant},
    token::{CapabilityToken, CapabilityTokenBody},
};
use chio_core_types::crypto::{AuthorityRole, KeyId, Keypair};
use chio_core_types::receipt::decision::ToolCallAction;
use serde_json::json;

struct Fixture {
    verified: VerifiedCapability,
    partial: VerifiedCapability,
    signer: Keypair,
    agent: String,
    policy: String,
    namespace: String,
    id: String,
    projection: Value,
    arguments: Value,
    decision: Decision,
    visible: ReceiptSigningHandle,
    delivery: Option<Value>,
}

impl Fixture {
    fn new(deny: bool) -> Self {
        const RESOLVED: &[u8] = b"42";
        let issuer = Keypair::from_seed(&[12; 32]);
        let subject = Keypair::from_seed(&[13; 32]).public_key().id();
        let expected = sha256_hex(b"41");
        let grant = ToolGrant {
            server_id: "documents".into(),
            tool_name: "read".into(),
            operations: vec![Operation::Invoke],
            constraints: if deny {
                vec![Constraint::OutputDigestSha256(expected.clone())]
            } else {
                vec![]
            },
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        };
        let scope = ChioScope {
            grants: vec![grant],
            ..ChioScope::default()
        };
        let root = scope_hash(&scope).unwrap();
        let issuer_id = issuer.public_key().id();
        let keys = PinnedRoleKeys::pinned(AuthorityRole::Capability, [issuer.public_key()]);
        let token = CapabilityToken::sign(
            CapabilityTokenBody {
                id: "terminal-capability".into(),
                issuer: issuer_id,
                subject,
                scope,
                issued_at: 100,
                expires_at: 200,
                delegation_chain: vec![],
                aggregate_invocation_budget: None,
            },
            &RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer)),
        )
        .unwrap();
        let clock = FixedClock::new(150);
        let verified = verify_capability_full(
            &token,
            &keys,
            &clock,
            &CapabilityNegotiation::v1_default(),
            &|id: &KeyId| (*id == issuer_id).then(|| root.clone()),
            &mut NoopBudgetRegistry,
        )
        .unwrap();
        let partial = verify_capability(&token, &keys, &clock).unwrap();
        let id = sha256_hex(b"operation");
        let namespace = sha256_hex(b"namespace");
        let projection = json!({
            "operation_id": id, "request_id": "request",
            "request_namespace_digest": namespace, "trusted_time_unix_ms": 150123,
            "retained_dispatch_commit": { "committed_version": 3 },
            "projected_state": if deny { "denied_after_delivery" } else { "completed" },
        });
        let bytes = if deny {
            [
                b"chio.delivery-mismatch.redacted.v1\0".as_slice(),
                expected.as_bytes(),
            ]
            .concat()
        } else {
            RESOLVED.to_vec()
        };
        let visible = ReceiptSigningHandle::from_content_preimage(bytes);
        let delivery = deny.then(|| {
            json!({
                "schema": "chio.delivery-contract.v1", "expected_digest": expected,
                "observed_digest": visible.content_hash(), "result": "mismatched",
            })
        });
        Self {
            verified,
            partial,
            signer: Keypair::from_seed(&[14; 32]),
            agent: subject.to_hex(),
            policy: sha256_hex(b"policy"),
            namespace,
            id,
            projection,
            arguments: json!({"id": 7}),
            decision: if deny {
                Decision::Deny {
                    guard: "delivery_contract".into(),
                    reason: "delivered output does not match the committed output digest".into(),
                }
            } else {
                Decision::Allow
            },
            visible,
            delivery,
        }
    }

    fn binding(&self) -> DurableTerminalBinding<'_> {
        let signer = self.signer.public_key().id();
        let mut metadata = json!({
            "receipt_context": {"request_id": "request", "request_namespace_digest": self.namespace},
            "attribution": {"grant_index": 0, "delegation_depth": 0, "issuer_key": self.verified.issuer().to_hex(), "subject_key": self.agent},
            "admission_operation": self.projection,
        });
        if let Some(block) = &self.delivery {
            metadata["delivery_contract"] = block.clone();
        }
        DurableTerminalBinding {
            verified: &self.verified,
            selected: MatchedGrant {
                grant: &self.verified.scope().grants[0],
                index: 0,
                specificity: (1, 1, 0),
            },
            agent_id: &self.agent,
            operation: ReceiptOperation {
                request_id: "request",
                tenant_id: Some("tenant"),
                operation_id: Some(&self.id),
                signer,
            },
            namespace: &self.namespace,
            policy_hash: &self.policy,
            server_id: "documents",
            tool_name: "read",
            arguments: &self.arguments,
            projection: &self.projection,
            decision: &self.decision,
            resolved: b"42",
            delivered_value: true,
            visible: ReceiptSigningHandle::from_content_preimage(
                self.visible.canonical_content().to_vec(),
            ),
            body: ChioReceiptBody {
                id: "original-terminal-nonce".into(),
                timestamp: 150,
                capability_id: self.verified.id().into(),
                tool_server: "documents".into(),
                tool_name: "read".into(),
                action: ToolCallAction::from_parameters(self.arguments.clone()).unwrap(),
                decision: Some(self.decision.clone()),
                receipt_kind: ReceiptKind::MediatedDecision,
                boundary_class: BoundaryClass::Prevent,
                observation_outcome: None,
                tool_origin: ToolOrigin::CallerExecuted,
                redaction_mode: RedactionMode::None,
                actor_chain: vec![],
                content_hash: self.visible.content_hash().into(),
                policy_hash: self.policy.clone(),
                evidence: vec![],
                metadata: Some(metadata),
                trust_level: TrustLevel::Mediated,
                tenant_id: Some("tenant".into()),
                signer,
                subject: Some(self.verified.subject()),
            },
        }
    }

    fn sign(
        &self,
        binding: DurableTerminalBinding<'_>,
    ) -> Result<ChioReceipt, ReceiptSigningError> {
        let role = RoleSigner::new(AuthorityRole::Receipt, Arc::new(self.signer.clone()));
        DurableTerminalSigner::new(&role, Ok)?.sign(binding)
    }
}

#[test]
fn original_grant_and_checked_terminal_content_sign_under_the_pinned_key() {
    for denied in [false, true] {
        let fixture = Fixture::new(denied);
        let signed = fixture.sign(fixture.binding()).unwrap();
        assert_eq!(signed.decision.as_ref(), Some(&fixture.decision));
        assert_eq!(signed.content_hash, fixture.visible.content_hash());
        assert!(
            signed
                .verify_signature_for_subject(
                    &fixture.signer.public_key(),
                    &fixture.verified.subject(),
                )
                .unwrap()
        );
    }
}

#[test]
fn terminal_rejects_incomplete_verification_or_a_different_grant_owner() {
    let fixture = Fixture::new(false);
    let mut partial = fixture.binding();
    partial.verified = &fixture.partial;
    partial.selected.grant = &fixture.partial.scope().grants[0];
    assert!(matches!(
        fixture.sign(partial),
        Err(ReceiptSigningError::AdmissionMismatch)
    ));
    let mut crossed = fixture.binding();
    crossed.selected.grant = &fixture.partial.scope().grants[0];
    assert!(matches!(
        fixture.sign(crossed),
        Err(ReceiptSigningError::AdmissionMismatch)
    ));
}

#[test]
fn terminal_rejects_crossed_identity_projection_role_and_content() {
    let fixture = Fixture::new(false);
    for change in 0..11 {
        let mut binding = fixture.binding();
        let body = &mut binding.body;
        match change {
            0 => body.subject = None,
            1 => body.tenant_id = None,
            2 => body.signer = fixture.verified.issuer(),
            3 => {
                body.metadata.as_mut().unwrap()["admission_operation"]["retained_dispatch_commit"]
                    ["committed_version"] = json!(4)
            }
            4 => {
                body.metadata.as_mut().unwrap()["receipt_context"]["request_namespace_digest"] =
                    json!(sha256_hex(b"other"))
            }
            5 => body.metadata.as_mut().unwrap()["attribution"]["grant_index"] = json!(1),
            6 => binding.agent_id = "other",
            7 => binding.operation.operation_id = None,
            8 => {
                body.decision = Some(Decision::Incomplete {
                    reason: "interrupted".into(),
                })
            }
            9 => body.action = ToolCallAction::from_parameters(json!({"id": 8})).unwrap(),
            _ => {
                binding.visible = ReceiptSigningHandle::from_content_preimage(b"43".to_vec());
                body.content_hash = sha256_hex(b"43");
            }
        }
        assert!(fixture.sign(binding).is_err(), "change {change}");
    }
    let wrong = RoleSigner::new(AuthorityRole::Dispatch, Arc::new(fixture.signer.clone()));
    assert!(matches!(
        DurableTerminalSigner::new(&wrong, Ok).and_then(|signer| signer.sign(fixture.binding())),
        Err(ReceiptSigningError::RoleMismatch { .. })
    ));
}

#[test]
fn delivery_denial_refuses_a_matched_digest_or_disclosure_of_actual_output() {
    let fixture = Fixture::new(true);
    let mut matched = fixture.binding();
    matched.resolved = b"41";
    assert!(fixture.sign(matched).is_err());
    let mut exposed = fixture.binding();
    exposed.visible = ReceiptSigningHandle::from_content_preimage(b"42".to_vec());
    exposed.body.content_hash = sha256_hex(b"42");
    exposed.body.metadata.as_mut().unwrap()["delivery_contract"]["observed_digest"] =
        json!(sha256_hex(b"42"));
    assert!(fixture.sign(exposed).is_err());
}
