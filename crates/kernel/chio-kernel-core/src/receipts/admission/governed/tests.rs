use super::*;
use crate::test_keys::PinnedRoleKeys;
use crate::{verify_capability, verify_capability_full, FixedClock, NoopBudgetRegistry};
use alloc::{boxed::Box, format, sync::Arc, vec};
use chio_core_types::capability::{
    attenuation::scope_hash,
    caveat::{CapabilitySecurityBinding, CAPABILITY_SECURITY_BINDING_SCHEMA},
    features::CapabilityNegotiation,
    scope::{ChioScope, Constraint, MonetaryAmount, ToolGrant},
    token::CapabilityTokenBody,
};
use chio_core_types::crypto::{
    AuthorityRole, KeyId, Keypair, Signer, SigningMessage, SigningOutcome,
};
use chio_core_types::receipt::decision::ToolCallAction;
use chio_core_types::receipt::security::{
    ActiveDefenseEffectCommitment, ActiveDefenseEffectOutcome,
    ActiveDefenseEffectOutcomeCommitments, ActiveDefensePolicyBinding, ActiveDefenseReceiptHeader,
    ActiveDefenseResponseBinding, LiftRollbackCompletionReceiptBody, ResponseCompletionReceiptBody,
};
use chio_core_types::receipt::signing::CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY;
use chio_security_types::ports::{
    ActionId, Digest32, EffectId, OpaqueReceiptRef, RecordId, SessionId, TenantId,
    RESPONSE_DISPATCH_AUTHORIZATION_SCHEMA_VERSION,
};
use chio_security_types::{ResponseExecutionDispatchBinding, ResponseState, ResponseTarget};
use core::sync::atomic::{AtomicUsize, Ordering};

type TestResult<T = ()> = Result<T, Box<dyn core::error::Error>>;
const EFFECT: GovernedResponseEffect = GovernedResponseEffect::ThrottleSession;

struct CountedKey {
    key: Keypair,
    signatures: AtomicUsize,
}

impl Signer for CountedKey {
    fn public_key(&self) -> Result<PublicKey, chio_core_types::Error> {
        Ok(self.key.public_key())
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome, chio_core_types::Error> {
        self.signatures.fetch_add(1, Ordering::SeqCst);
        self.key.sign(message)
    }
}

fn grant() -> ToolGrant {
    ToolGrant {
        server_id: ACTIVE_RESPONSE_SERVER_ID.into(),
        tool_name: EFFECT.tool_name().into(),
        operations: vec![Operation::Invoke],
        constraints: vec![],
        max_invocations: None,
        max_cost_per_invocation: None,
        max_total_cost: None,
        dpop_required: None,
    }
}

struct Fixture {
    verified: VerifiedCapability,
    partial: VerifiedCapability,
    token: CapabilityToken,
    backend: Arc<CountedKey>,
    executor_key: PublicKey,
    executor: RoleSigner,
    operation_id: String,
    request_hash: String,
    policy_hash: String,
}

impl Fixture {
    fn new(grant: ToolGrant) -> TestResult<Self> {
        Self::with_binding(grant, false)
    }

    fn with_binding(grant: ToolGrant, bound: bool) -> TestResult<Self> {
        let issuer = Keypair::from_seed(&[21; 32]);
        let executor = Keypair::from_seed(&[22; 32]);
        let issuer_id = issuer.public_key().id();
        let keys = PinnedRoleKeys::pinned(AuthorityRole::Capability, [issuer.public_key()]);
        let scope = ChioScope {
            grants: vec![grant],
            ..ChioScope::default()
        };
        let root = scope_hash(&scope)?;
        let body = CapabilityTokenBody {
            id: "operator".into(),
            issuer: issuer_id,
            subject: executor.public_key().id(),
            scope,
            issued_at: 100,
            expires_at: 200,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        };
        let signer = RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer));
        let token = if bound {
            let binding = CapabilitySecurityBinding {
                schema: CAPABILITY_SECURITY_BINDING_SCHEMA.into(),
                tenant_id: "tenant".into(),
                lineage_id: "lineage".into(),
                session_id: "session".into(),
                principal_id: body.subject.to_hex(),
                isolation_epoch_id: "isolation".into(),
                context_generation: 1,
                workload_id: "workload".into(),
                server_id: ACTIVE_RESPONSE_SERVER_ID.into(),
                workload_signer_public_key: Keypair::from_seed(&[24; 32]).public_key().to_text(),
            };
            CapabilityToken::sign_with_security_binding(body, binding, &signer)?
        } else {
            CapabilityToken::sign(body, &signer)?
        };
        let clock = FixedClock::new(150);
        let verified = verify_capability_full(
            &token,
            &keys,
            &clock,
            &CapabilityNegotiation::v1_default(),
            &|id: &KeyId| (*id == issuer_id).then(|| root.clone()),
            &mut NoopBudgetRegistry,
        )
        .map_err(|err| format!("full verification failed: {err:?}"))?;
        let partial = verify_capability(&token, &keys, &clock)
            .map_err(|err| format!("local verification failed: {err:?}"))?;
        Ok(Self {
            verified,
            partial,
            token,
            backend: Arc::new(CountedKey {
                key: Keypair::from_seed(&[23; 32]),
                signatures: AtomicUsize::new(0),
            }),
            executor_key: executor.public_key(),
            executor: RoleSigner::new(AuthorityRole::Receipt, Arc::new(executor)),
            operation_id: sha256_hex(b"operation"),
            request_hash: sha256_hex(b"request"),
            policy_hash: Hash::from_bytes([1; 32]).to_hex(),
        })
    }

    fn preflight(&self) -> Result<(), ReceiptSigningError> {
        crate::receipts::validate_governed_terminal_operator(
            &self.verified,
            &self.token,
            &[EFFECT],
            &self.executor_key,
            &self.backend.key.public_key(),
        )
    }

    fn completion(&self) -> TestResult<ResponseCompletionReceiptBody> {
        let tenant_id = TenantId::new("tenant")?;
        let action_id = ActionId::new("request")?;
        let plan_hash = Digest32::new([2; 32]);
        Ok(ResponseCompletionReceiptBody {
            header: ActiveDefenseReceiptHeader::new(
                160_123,
                tenant_id.clone(),
                RecordId::new("completion")?,
                vec![OpaqueReceiptRef::new("prior")?],
            )?,
            response: ActiveDefenseResponseBinding {
                policy: ActiveDefensePolicyBinding {
                    policy_version: RecordId::new("policy")?,
                    policy_hash: Digest32::new([1; 32]),
                },
                plan_hash,
                action_id: action_id.clone(),
                trigger_finding_id: RecordId::new("finding")?,
                trigger_finding_hash: Digest32::new([3; 32]),
                trigger_finding_receipt_id: OpaqueReceiptRef::new("trigger")?,
                affected_set_hash: Digest32::new([4; 32]),
                plan_expires_at_unix_ms: 190_000,
            },
            execution_dispatch: Some(ResponseExecutionDispatchBinding {
                schema_version: RESPONSE_DISPATCH_AUTHORIZATION_SCHEMA_VERSION,
                tenant_id,
                action_id,
                plan_hash,
                dispatch_id: RecordId::new("dispatch")?,
                executor_authority_id: RecordId::new("executor")?,
                executor_authority_generation: 1,
                authorization_capability_hash: Digest32::new(
                    *chio_core_types::sha256(&canonical_json_bytes(&self.token)?).as_bytes(),
                ),
                governed_intent_hash: Digest32::new([5; 32]),
                policy_decision_hash: Digest32::new([6; 32]),
                admission_artifact_fingerprint: Digest32::new([7; 32]),
                approval: ResponseDispatchApproval::Governed {
                    admission_operation_id: RecordId::new(self.operation_id.clone())?,
                    admission_operation_version: 3,
                    approval_set_hash: Digest32::new([8; 32]),
                },
                authorized_at_unix_ms: 150_000,
            }),
            dispatch_authorization_hash: Some(Digest32::new([9; 32])),
            response_generation: 4,
            response_body_hash: Digest32::new([10; 32]),
            final_state: ResponseState::Active,
            error_code: None,
            effects: ActiveDefenseEffectOutcomeCommitments::new(vec![
                ActiveDefenseEffectOutcomeCommitment {
                    effect: ActiveDefenseEffectCommitment {
                        effect_id: EffectId::new("effect")?,
                        ordinal: 0,
                        kind: ResponseEffectKind::ThrottleSession,
                        target: ResponseTarget::Session {
                            session_id: SessionId::new("session")?,
                        },
                        contribution_hash: Digest32::new([11; 32]),
                        observed_base_version_hash: Digest32::new([12; 32]),
                    },
                    outcome: ActiveDefenseEffectOutcome::Applied {
                        resulting_version_hash: Digest32::new([13; 32]),
                    },
                },
            ])?,
        })
    }

    fn executor_receipt(&self, evidence: ActiveDefenseReceiptBody) -> TestResult<ChioReceipt> {
        let evidence_id = evidence.evidence_id()?;
        let body = ChioReceiptBody {
            id: String::new(),
            timestamp: 160,
            capability_id: "chio.active-defense.system".into(),
            tool_server: "chio.kernel".into(),
            tool_name: evidence.kind().as_str().into(),
            action: ToolCallAction::from_parameters(json!({
                "evidence_id": evidence_id, "kind": evidence.kind().as_str(),
                "transition_id": "completion",
            }))?,
            decision: None,
            receipt_kind: ReceiptKind::TraceObservation,
            boundary_class: BoundaryClass::DetectOnly,
            observation_outcome: Some(ObservationOutcome::Observed),
            tool_origin: ToolOrigin::ChioInternal,
            redaction_mode: RedactionMode::Redacted,
            actor_chain: vec![],
            content_hash: Hash::from_bytes(*evidence.body_digest()?.as_bytes()).to_hex(),
            policy_hash: self.policy_hash.clone(),
            evidence: vec![],
            metadata: Some(json!({
                "active_defense_body": evidence,
                "active_defense_evidence_id": evidence_id,
                "occurred_at_unix_ms": 160123,
            })),
            trust_level: TrustLevel::Verified,
            tenant_id: Some("tenant".into()),
            signer: self.executor_key.id(),
            subject: None,
        };
        Ok(ChioReceipt::sign(body, &self.executor)?)
    }

    fn receipt(&self) -> TestResult<ChioReceipt> {
        self.executor_receipt(ActiveDefenseReceiptBody::ResponseCompletion(
            self.completion()?,
        ))
    }

    fn binding<'a>(&'a self, receipt: &'a ChioReceipt) -> TestResult<GovernedTerminalBinding<'a>> {
        let signer = self.backend.key.public_key().id();
        let mut preimage = b"chio.kernel.receipt-body-ref.v1\0".to_vec();
        preimage.extend(canonical_json_bytes(&receipt.body())?);
        let reference = receipt_body_ref(receipt)?.to_hex();
        Ok(GovernedTerminalBinding {
            verified: &self.verified,
            operator_token: &self.token,
            operation: ReceiptOperation {
                request_id: "request",
                tenant_id: Some("tenant"),
                operation_id: Some(&self.operation_id),
                signer,
            },
            ordered_effects: &[EFFECT],
            request_binding_hash: &self.request_hash,
            policy_hash: &self.policy_hash,
            terminal_version: 4,
            executor_key: &self.executor_key,
            executor_receipt: receipt,
            visible: ReceiptSigningHandle::from_content_preimage(preimage),
            body: ChioReceiptBody {
                id: "rcpt-attempt".into(),
                timestamp: 161,
                capability_id: self.verified.id().into(),
                tool_server: "chio.kernel".into(),
                tool_name: "governed_active_response".into(),
                action: ToolCallAction::from_parameters(json!({
                    "operation_id": self.operation_id,
                    "request_binding_hash": self.request_hash,
                    "executor_receipt_id": receipt.id,
                }))?,
                decision: Some(Decision::Allow),
                receipt_kind: ReceiptKind::MediatedDecision,
                boundary_class: BoundaryClass::Prevent,
                observation_outcome: None,
                tool_origin: ToolOrigin::CallerExecuted,
                redaction_mode: RedactionMode::None,
                actor_chain: vec![],
                content_hash: reference.clone(),
                policy_hash: self.policy_hash.clone(),
                evidence: vec![],
                trust_level: TrustLevel::Mediated,
                tenant_id: Some("tenant".into()),
                signer,
                subject: Some(self.verified.subject()),
                metadata: Some(json!({
                    "receipt_context": {"request_id": "request"},
                    "protocol_admission": {"admission_operation": {
                        "operation_id": self.operation_id, "state": "completed",
                        "dispatch_state": "effect_completed", "version": 4, "last_error": null,
                    }},
                    "active_response_terminal_evidence": {
                        "executor_receipt_id": receipt.id, "executor_receipt_hash": reference,
                        "executor_receipt_key": receipt.signer.to_hex(),
                    },
                })),
            },
        })
    }

    fn sign(
        &self,
        binding: GovernedTerminalBinding<'_>,
    ) -> Result<ChioReceipt, ReceiptSigningError> {
        let role = RoleSigner::new(AuthorityRole::Receipt, self.backend.clone());
        GovernedTerminalSigner::new(&role, |Attempt(binding)| Ok(binding))?.sign(Attempt(binding))
    }

    fn refuse(&self, binding: GovernedTerminalBinding<'_>) {
        assert!(self.sign(binding).is_err());
        assert_eq!(self.backend.signatures.load(Ordering::SeqCst), 0);
    }
}

struct Attempt<'a>(GovernedTerminalBinding<'a>);

#[test]
fn completed_and_lifted_responses_sign_only_the_authenticated_body_reference() -> TestResult {
    let fixture = Fixture::new(grant())?;
    assert_eq!(fixture.preflight(), Ok(()));
    assert_eq!(fixture.backend.signatures.load(Ordering::SeqCst), 0);
    let completion = fixture.completion()?;
    let mut restored = completion.effects.as_slice().to_vec();
    for effect in &mut restored {
        effect.outcome = ActiveDefenseEffectOutcome::Restored {
            resulting_version_hash: Digest32::new([14; 32]),
        };
    }
    let lift =
        ActiveDefenseReceiptBody::LiftRollbackCompletion(LiftRollbackCompletionReceiptBody {
            header: completion.header,
            response: completion.response,
            execution_dispatch: completion.execution_dispatch,
            dispatch_authorization_hash: completion.dispatch_authorization_hash,
            response_generation: 5,
            response_body_hash: completion.response_body_hash,
            final_state: ResponseState::Lifted,
            effects: ActiveDefenseEffectOutcomeCommitments::new(restored)?,
        });
    for receipt in [fixture.receipt()?, fixture.executor_receipt(lift)?] {
        let signed = fixture
            .sign(fixture.binding(&receipt)?)
            .map_err(|e| format!("valid completion refused: {e:?}"))?;
        assert!(signed.verify_signature_for_subject(
            &fixture.backend.key.public_key(),
            &fixture.verified.subject()
        )?);
        assert_eq!(signed.content_hash, receipt_body_ref(&receipt)?.to_hex());
        assert_eq!(
            signed.metadata.ok_or("missing metadata")?[CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY],
            "rcpt-attempt"
        );
    }
    assert_eq!(fixture.backend.signatures.load(Ordering::SeqCst), 2);
    Ok(())
}

#[test]
fn ordinary_wildcard_or_conditional_grants_cannot_authorize_containment() -> TestResult {
    let price = MonetaryAmount {
        units: 10,
        currency: "USD".into(),
    };
    for invalid in [
        ToolGrant {
            server_id: "ordinary".into(),
            ..grant()
        },
        ToolGrant {
            server_id: "*".into(),
            ..grant()
        },
        ToolGrant {
            tool_name: "*".into(),
            ..grant()
        },
        ToolGrant {
            operations: vec![Operation::Read],
            ..grant()
        },
        ToolGrant {
            constraints: vec![Constraint::MaxArgsSize(4)],
            ..grant()
        },
        ToolGrant {
            max_invocations: Some(1),
            ..grant()
        },
        ToolGrant {
            max_cost_per_invocation: Some(price.clone()),
            ..grant()
        },
        ToolGrant {
            max_total_cost: Some(price),
            ..grant()
        },
        ToolGrant {
            dpop_required: Some(false),
            ..grant()
        },
    ] {
        let fixture = Fixture::new(invalid)?;
        assert_eq!(fixture.preflight(), Err(AdmissionMismatch));
        fixture.refuse(fixture.binding(&fixture.receipt()?)?);
    }
    Ok(())
}

#[test]
fn a_local_check_replacement_token_or_wrong_slot_cannot_issue() -> TestResult {
    let fixture = Fixture::new(grant())?;
    let receipt = fixture.receipt()?;
    let wrong = RoleSigner::new(AuthorityRole::Dispatch, fixture.backend.clone());
    assert!(matches!(
        GovernedTerminalSigner::new(&wrong, |Attempt(binding)| Ok(binding)),
        Err(ReceiptSigningError::RoleMismatch { .. })
    ));
    let mut partial = fixture.binding(&receipt)?;
    partial.verified = &fixture.partial;
    fixture.refuse(partial);
    let mut changed = fixture.token.body();
    changed.expires_at -= 1;
    let replacement = CapabilityToken::sign(
        changed,
        &RoleSigner::new(
            AuthorityRole::Capability,
            Arc::new(Keypair::from_seed(&[21; 32])),
        ),
    )?;
    let mut other = fixture.binding(&receipt)?;
    other.operator_token = &replacement;
    fixture.refuse(other);
    let mut issuer = fixture.binding(&receipt)?;
    issuer.body.signer = fixture.verified.issuer();
    issuer.operation.signer = issuer.body.signer;
    assert!(matches!(issuer.check_wrapper(), Err(AdmissionMismatch)));
    let mut changed_key = fixture.binding(&receipt)?;
    let substitute = fixture.backend.key.public_key();
    changed_key.executor_key = &substitute;
    fixture.refuse(changed_key);
    Ok(())
}

#[test]
fn an_executor_signature_cannot_be_detached_from_the_admitted_dispatch() -> TestResult {
    let fixture = Fixture::new(grant())?;
    let mut altered = fixture.receipt()?;
    altered.timestamp += 1;
    fixture.refuse(fixture.binding(&altered)?);
    let mut attributed = fixture.receipt()?.body();
    attributed.id.clear();
    attributed.subject = Some(fixture.verified.subject());
    let attributed = ChioReceipt::sign(attributed, &fixture.executor)?;
    assert!(attributed.verify_signature(&fixture.executor_key)?);
    fixture.refuse(fixture.binding(&attributed)?);
    let mut changed = fixture.completion()?;
    changed
        .execution_dispatch
        .as_mut()
        .ok_or("missing dispatch")?
        .authorization_capability_hash = Digest32::new([90; 32]);
    let mut automatic = fixture.completion()?;
    automatic
        .execution_dispatch
        .as_mut()
        .ok_or("missing dispatch")?
        .approval = ResponseDispatchApproval::Automatic;
    let mut replaced = fixture.completion()?;
    replaced
        .execution_dispatch
        .as_mut()
        .ok_or("missing dispatch")?
        .approval = ResponseDispatchApproval::Governed {
        admission_operation_id: RecordId::new(sha256_hex(b"other operation"))?,
        admission_operation_version: 3,
        approval_set_hash: Digest32::new([8; 32]),
    };
    for other in [changed, automatic, replaced] {
        let receipt =
            fixture.executor_receipt(ActiveDefenseReceiptBody::ResponseCompletion(other))?;
        assert!(receipt.verify_signature(&fixture.executor_key)?);
        fixture.refuse(fixture.binding(&receipt)?);
    }
    Ok(())
}

#[test]
fn wrapper_cannot_substitute_another_authority_operation_or_content() -> TestResult {
    let fixture = Fixture::new(grant())?;
    let receipt = fixture.receipt()?;
    let mutations: &[fn(&mut GovernedTerminalBinding<'_>)] = &[
        |b| b.body.subject = None,
        |b| b.body.subject = Some(b.body.signer),
        |b| b.body.signer = b.executor_key.id(),
        |b| b.body.tenant_id = Some("other".into()),
        |b| b.operation.tenant_id = None,
        |b| b.operation.operation_id = None,
        |b| b.operation.request_id = "different",
        |b| b.body.capability_id.push('x'),
        |b| b.body.tool_server.push('x'),
        |b| b.body.tool_name.push('x'),
        |b| b.body.policy_hash = sha256_hex(b"changed"),
        |b| b.body.action.parameter_hash = sha256_hex(b"other"),
        |b| b.body.decision = None,
        |b| b.ordered_effects = &[],
        |b| b.ordered_effects = &[EFFECT, EFFECT],
        |b| b.terminal_version = 5,
        |b| b.visible = ReceiptSigningHandle::from_content_preimage(b"other".to_vec()),
    ];
    for mutate in mutations {
        let mut binding = fixture.binding(&receipt)?;
        mutate(&mut binding);
        fixture.refuse(binding);
    }
    let mut other = fixture.binding(&receipt)?;
    let mut parameters = other.body.action.parameters.clone();
    parameters["request_binding_hash"] = json!(sha256_hex(b"another request"));
    other.body.action = ToolCallAction::from_parameters(parameters)?;
    fixture.refuse(other);
    let mut raw = fixture.binding(&receipt)?;
    raw.visible =
        ReceiptSigningHandle::from_content_preimage(canonical_json_bytes(&receipt.body())?);
    raw.body.content_hash = raw.visible.content_hash().into();
    fixture.refuse(raw);
    Ok(())
}

#[test]
fn completion_requires_closed_metadata_and_the_dispatch_successor_version() -> TestResult {
    let fixture = Fixture::new(grant())?;
    let receipt = fixture.receipt()?;
    for (path, value) in [
        ("/receipt_context/request_id", json!("other")),
        (
            "/protocol_admission/admission_operation/state",
            json!("compensated_before_dispatch"),
        ),
        (
            "/protocol_admission/admission_operation/dispatch_state",
            json!("outcome_unknown"),
        ),
        (
            "/protocol_admission/admission_operation/last_error",
            json!("fault"),
        ),
        ("/protocol_admission/admission_operation/version", json!(5)),
        (
            "/active_response_terminal_evidence/executor_receipt_hash",
            json!(sha256_hex(b"other")),
        ),
        (
            "/active_response_terminal_evidence/executor_receipt_key",
            json!(fixture.verified.issuer().to_hex()),
        ),
    ] {
        let mut binding = fixture.binding(&receipt)?;
        let metadata = binding.body.metadata.as_mut().ok_or("missing metadata")?;
        *metadata.pointer_mut(path).ok_or("missing field")? = value;
        fixture.refuse(binding);
    }
    let mut extra = fixture.binding(&receipt)?;
    extra.body.metadata.as_mut().ok_or("missing metadata")?["session_anchor"] = json!({});
    fixture.refuse(extra);
    let mut advanced = fixture.binding(&receipt)?;
    advanced.terminal_version = 5;
    advanced.body.metadata.as_mut().ok_or("missing metadata")?["protocol_admission"]
        ["admission_operation"]["version"] = json!(5);
    fixture.refuse(advanced);
    Ok(())
}

#[test]
fn a_refused_attempt_cannot_fall_back_to_generic_issuance() -> TestResult {
    let fixture = Fixture::new(grant())?;
    let receipt = fixture.receipt()?;
    let role = RoleSigner::new(AuthorityRole::Receipt, fixture.backend.clone());
    let rejected = GovernedTerminalSigner::new(&role, |Attempt(_)| Err(AdmissionMismatch))
        .map_err(|e| format!("failed to install projector: {e:?}"))?;
    assert!(matches!(
        rejected.sign(Attempt(fixture.binding(&receipt)?)),
        Err(AdmissionMismatch)
    ));
    let binding = fixture.binding(&receipt)?;
    let generic = ReceiptSigner::new(&role).map_err(|e| format!("wrong test slot: {e:?}"))?;
    assert!(matches!(
        crate::receipts::sign_receipt_with_handle(binding.body, &generic, binding.visible),
        Err(AdmissionMismatch)
    ));
    assert_eq!(fixture.backend.signatures.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn missing_effects_and_conflicting_pins_fail_before_dispatch_and_at_signing() -> TestResult {
    let fixture = Fixture::new(grant())?;
    let issuer = Keypair::from_seed(&[21; 32]).public_key();
    let receipt_key = fixture.backend.key.public_key();
    for (effects, executor, receipt) in [
        (&[][..], &fixture.executor_key, &receipt_key),
        (&[EFFECT][..], &receipt_key, &receipt_key),
        (&[EFFECT][..], &fixture.executor_key, &issuer),
    ] {
        assert_eq!(
            crate::receipts::validate_governed_terminal_operator(
                &fixture.verified,
                &fixture.token,
                effects,
                executor,
                receipt
            ),
            Err(AdmissionMismatch)
        );
        let statement = fixture.receipt()?;
        let mut binding = fixture.binding(&statement)?;
        binding.ordered_effects = effects;
        binding.executor_key = executor;
        binding.operation.signer = receipt.id();
        binding.body.signer = receipt.id();
        assert!(matches!(fixture.sign(binding), Err(AdmissionMismatch)));
    }
    assert_eq!(fixture.backend.signatures.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn session_bound_and_invalid_operators_fail_preflight_and_signing() -> TestResult {
    let bound = Fixture::with_binding(grant(), true)?;
    assert!(matches!(
        bound.verified.security_binding(),
        SecurityBindingState::Bound(_)
    ));
    let mut invalid = Fixture::new(grant())?;
    invalid
        .verified
        .set_security_binding_for_test(SecurityBindingState::Invalid("malformed binding".into()));
    for fixture in [&bound, &invalid] {
        assert!(fixture.verified.matches_verified_token_body(&fixture.token));
        assert_eq!(fixture.preflight(), Err(AdmissionMismatch));
        let statement = fixture.receipt()?;
        let binding = fixture.binding(&statement)?;
        assert!(matches!(fixture.sign(binding), Err(AdmissionMismatch)));
        assert_eq!(fixture.backend.signatures.load(Ordering::SeqCst), 0);
    }
    Ok(())
}
