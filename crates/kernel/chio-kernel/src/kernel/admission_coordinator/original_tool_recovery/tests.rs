//! The fixture enrolls the signed request independently before presenting a
//! recovery candidate. None of these checks constructs a production provider.

use super::*;
use crate::admission_operation::{
    immutable_tool_request_hash, AdmissionAuthorityProfileV1, AdmissionDigest, AdmissionIdentifier,
    AdmissionOperationBindingInputV1, AdmissionOperationKind, AdmissionParticipantRequirements,
    AdmissionRequestBindingV1, AuthenticatedRequestNamespace, SideEffectClass,
};
use crate::kernel::{
    ChioKernel, GovernedValidationContext, KernelConfig, DEFAULT_MAX_STREAM_DURATION_SECS,
    DEFAULT_MAX_STREAM_TOTAL_BYTES,
};
use crate::request_matching::resolve_required_matching_grants;
use crate::{AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec};
use chio_core_types::capability::attenuation::scope_hash;
use chio_core_types::capability::features::CapabilityNegotiation;
use chio_core_types::capability::governance::{
    GovernedApprovalDecision, GovernedApprovalToken, GovernedApprovalTokenBody,
    GovernedTransactionIntent, GovernedTransactionIntentBody,
};
use chio_core_types::capability::scope::{ChioScope, Operation, ToolGrant};
use chio_core_types::capability::token::{CapabilityToken, CapabilityTokenBody};
use chio_core_types::crypto::{canonical_json_bytes, KeyId, Keypair, RoleSigner};
use chio_core_types::sha256_hex;
use chio_kernel_core::{verify_capability, verify_capability_full, FixedClock, NoopBudgetRegistry};

/// Recovery refused this evidence with a fenced store mutation.
#[track_caller]
fn assert_fenced<T>(result: Result<T, crate::KernelError>) {
    let error = result.err();
    assert!(
        matches!(&error, Some(crate::KernelError::AdmissionRecovery(failure))
        if matches!(
            failure.as_ref(),
            crate::admission_operation::AdmissionRecoveryError::Store(
                AdmissionOperationStoreError::Fenced
            )
        )),
        "{error:?}"
    );
}

/// A store-level refusal before any credential is issued.
#[track_caller]
fn assert_store_fenced<T>(result: Result<T, AdmissionOperationStoreError>) {
    let error = result.err();
    assert!(
        matches!(error, Some(AdmissionOperationStoreError::Fenced)),
        "{error:?}"
    );
}

/// The presented request differs from the retained admission material.
#[track_caller]
fn assert_request_differs<T>(result: Result<T, crate::KernelError>) {
    let error = result.err();
    assert!(
        matches!(&error, Some(crate::KernelError::AdmissionRecovery(failure))
        if matches!(
            failure.as_ref(),
            crate::admission_operation::AdmissionRecoveryError::Store(
                AdmissionOperationStoreError::Invariant(detail)
            ) if detail == "request differs from its retained admission material"
        )),
        "{error:?}"
    );
}

#[track_caller]
fn assert_governed_denied<T>(result: Result<T, crate::KernelError>, expected: &str) {
    let error = result.err();
    assert!(
        matches!(&error, Some(crate::KernelError::GovernedTransactionDenied(detail))
            if detail == expected),
        "expected {expected:?}, got {error:?}"
    );
}

const APPROVAL_MISMATCH: &str = "approval evidence does not match the admitted tool request";
const APPROVAL_BINDING_CHANGED: &str =
    "tool approval policy, tenant, capability or request binding changed";

#[path = "tests/corroboration.rs"]
mod corroboration;
#[path = "tests/enrollment.rs"]
mod enrollment;
#[path = "tests/first_write.rs"]
mod first_write;
#[path = "tests/plain_scope.rs"]
mod plain_scope;
#[path = "tests/rotation.rs"]
mod rotation;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn key(seed: u8) -> Arc<Keypair> {
    Arc::new(Keypair::from_seed(&[seed; 32]))
}

fn policy() -> ChioScope {
    ChioScope {
        grants: vec![ToolGrant {
            server_id: "docs".into(),
            tool_name: "read".into(),
            operations: vec![Operation::Invoke],
            constraints: Vec::new(),
            max_invocations: Some(1),
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    }
}

fn snapshot(receipt: u8, dispatch: u8, issuer: u8) -> TestResult<Arc<KernelAuthoritySnapshot>> {
    snapshot_for_policy(receipt, dispatch, issuer, &policy())
}

fn authorities(receipt: u8, dispatch: u8, issuer: u8) -> TestResult<KernelAuthorities> {
    Ok(KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: RoleSigner::new(AuthorityRole::Receipt, key(receipt)),
            dispatch: RoleSigner::new(AuthorityRole::Dispatch, key(dispatch)),
            capability: RoleSigner::new(AuthorityRole::Capability, key(issuer)),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )?)
}

fn snapshot_for_policy(
    receipt: u8,
    dispatch: u8,
    issuer: u8,
    scope: &ChioScope,
) -> TestResult<Arc<KernelAuthoritySnapshot>> {
    let authorities = authorities(receipt, dispatch, issuer)?;
    let root = (key(issuer).public_key().id(), scope_hash(scope)?);
    Ok(Arc::new(KernelAuthoritySnapshot::new_with_roots(
        Arc::new(authorities),
        &Default::default(),
        &Default::default(),
        &[root].into(),
    )?))
}

fn enroll(
    original: &KernelAuthoritySnapshot,
    request: &ToolCallRequest,
    tenant: &str,
) -> TestResult<(AdmissionOperationBindingV1, RetainedToolAdmissionRequestV1)> {
    enroll_with_validation(original, request, tenant, None)
}

fn enroll_with_validation(
    original: &KernelAuthoritySnapshot,
    request: &ToolCallRequest,
    tenant: &str,
    governed: Option<&ValidatedGovernedAdmission>,
) -> TestResult<(AdmissionOperationBindingV1, RetainedToolAdmissionRequestV1)> {
    let approval =
        ValidatedGovernedAdmission::receipt_approval_evidence(governed, request)?.is_some();
    let matching = resolve_required_matching_grants(
        &request.capability,
        &request.tool_name,
        &request.server_id,
        &request.arguments,
        None,
    )?;
    let profile = AdmissionAuthorityProfileV1::unconfigured_for_test()?;
    let receipt = original.authorities().freeze(AuthorityRole::Receipt)?;
    let retained = RetainedToolAdmissionRequestV1::from_admission(
        request,
        &matching,
        &[],
        None,
        &profile,
        &receipt,
        None,
    )?;
    let immutable =
        immutable_tool_request_hash(request, &matching, &[], None, &profile, &receipt, None)?;
    let binding = AdmissionOperationBindingV1::new(AdmissionOperationBindingInputV1 {
        kind: AdmissionOperationKind::ToolDispatch,
        namespace: AuthenticatedRequestNamespace::from_authentication_context(
            AdmissionIdentifier::try_new("authority", "tool-store")?,
            tenant,
        )?,
        request_id: AdmissionIdentifier::try_new("request_id", &request.request_id)?,
        capability_id: AdmissionIdentifier::try_new("capability_id", &request.capability.id)?,
        authorization_capability_hash: AdmissionDigest::try_new(
            "capability",
            sha256_hex(&canonical_json_bytes(&request.capability)?),
        )?,
        request_binding: AdmissionRequestBindingV1::new_with_action_parameter_hash(
            immutable,
            AdmissionDigest::try_new(
                "action",
                sha256_hex(&canonical_json_bytes(&request.arguments)?),
            )?,
            AdmissionParticipantRequirements {
                broker_attempt: true,
                approval,
                budget_capture: true,
                ..AdmissionParticipantRequirements::NONE
            },
        )?,
        policy_hash: AdmissionDigest::try_new("policy", sha256_hex(b"tool-policy"))?,
        effect_class: SideEffectClass::SideEffecting,
    })?;
    Ok((binding, retained))
}

struct Fixture {
    original: Arc<KernelAuthoritySnapshot>,
    request: ToolCallRequest,
    admission: VerifiedCapability,
    retained: RetainedToolAdmissionRequestV1,
    binding: AdmissionOperationBindingV1,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        Self::with_snapshot(snapshot(11, 12, 13)?)
    }

    fn with_snapshot(original: Arc<KernelAuthoritySnapshot>) -> TestResult<Self> {
        let subject = key(14).public_key().id();
        let capability = CapabilityToken::sign(
            CapabilityTokenBody {
                id: "cap-recovery".into(),
                issuer: key(13).public_key().id(),
                subject,
                scope: policy(),
                issued_at: 100,
                expires_at: 200,
                delegation_chain: Vec::new(),
                aggregate_invocation_budget: None,
            },
            original.authorities().capability(),
        )?;
        let admission = verify_capability_full(
            &capability,
            original.as_ref(),
            &FixedClock::new(110),
            &CapabilityNegotiation::v1_default(),
            &|id: &KeyId| original.trusted_scope_hash(id),
            &mut NoopBudgetRegistry,
        )
        .expect("complete original verification");
        let request = ToolCallRequest {
            request_id: "tool-recovery".into(),
            capability,
            server_id: "docs".into(),
            tool_name: "read".into(),
            agent_id: subject.to_hex(),
            arguments: serde_json::json!({"document": "A"}),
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
        };
        let (binding, retained) = enroll(&original, &request, "tenant-a")?;
        Ok(Self {
            original,
            request,
            admission,
            retained,
            binding,
        })
    }

    fn authority(&self, usage: AdmissionAuthorityUse) -> TestResult<OriginalAdmissionAuthority> {
        Ok(OriginalAdmissionAuthority::for_test(
            &self.binding,
            self.original.clone(),
            usage,
        )?)
    }

    fn recover(&self, usage: AdmissionAuthorityUse) -> TestResult<OriginalToolRecovery> {
        Ok(OriginalToolRecovery::for_test(
            &self.binding,
            self.original.clone(),
            self.admission.clone(),
            key(13).public_key(),
            &self.retained,
            usage,
        )?)
    }

    fn with_attempt(
        &self,
        usage: AdmissionAuthorityUse,
        governed: Option<ValidatedGovernedAdmission>,
    ) -> TestResult<OriginalToolRecovery> {
        // Independent inputs from original admission. Never recover a vote
        // or a validation result from the retained operation.
        let attempt = OriginalToolAttempt {
            binding: self.binding.clone(),
            request: self.request.clone(),
            governed,
        };
        let mut recovery = self.recover(usage)?;
        recovery.attempt = Some(Box::new(attempt));
        Ok(recovery)
    }
}

#[test]
fn tool_recovery_separates_fresh_and_historical_evidence() -> TestResult {
    use AdmissionAuthorityUse::{Fresh, Historical};

    let fixture = Fixture::new()?;
    let fresh = fixture.recover(Fresh)?;
    let historical = fixture.recover(Historical)?;
    let current = fixture.authority(Fresh)?;
    let prior = fixture.authority(Historical)?;
    let binding = &fixture.binding;
    let request = &fixture.request;
    let (original, verified) = fresh.require_original_fresh(binding, request, &current)?;
    assert!(std::ptr::eq(original, fixture.original.as_ref()));
    assert!(verified.same_verified_body(&fixture.admission));
    historical.require_original_historical(binding, request, &prior)?;
    assert_fenced(historical.require_original_fresh(binding, request, &current));
    assert_fenced(fresh.require_original_historical(binding, request, &prior));
    assert_fenced(fresh.require_original_fresh(binding, request, &prior));
    assert_fenced(historical.require_original_historical(binding, request, &current));
    Ok(())
}

#[test]
fn tool_recovery_refuses_crossed_namespace_request_and_authority_slots() -> TestResult {
    use AdmissionAuthorityUse::{Fresh, Historical};

    let fixture = Fixture::new()?;
    let fresh = fixture.recover(Fresh)?;
    let historical = fixture.recover(Historical)?;
    let request = &fixture.request;
    let (other, _) = enroll(&fixture.original, request, "tenant-b")?;
    assert_ne!(other.operation_id(), fixture.binding.operation_id());
    let other_authority =
        OriginalAdmissionAuthority::for_test(&other, fixture.original.clone(), Fresh)?;
    assert_fenced(fresh.require_original_fresh(&other, request, &other_authority));
    let mut changed = request.clone();
    changed.arguments = serde_json::json!({"document": "B"});
    assert_request_differs(fresh.require_original_fresh(
        &fixture.binding,
        &changed,
        &fixture.authority(Fresh)?,
    ));
    assert_request_differs(historical.require_original_historical(
        &fixture.binding,
        &changed,
        &fixture.authority(Historical)?,
    ));
    for other in [snapshot(15, 12, 13)?, snapshot(11, 15, 13)?] {
        let swapped = OriginalAdmissionAuthority::for_test(&fixture.binding, other, Fresh)?;
        assert_fenced(fresh.require_original_fresh(&fixture.binding, request, &swapped));
    }
    Ok(())
}

#[test]
fn tool_recovery_rejects_partial_or_crossed_capability_authority() -> TestResult {
    let fixture = Fixture::new()?;
    let local = verify_capability(
        &fixture.request.capability,
        fixture.original.as_ref(),
        &FixedClock::new(110),
    )
    .expect("local evidence lacks full verification");
    let mut other_policy = policy();
    other_policy.grants[0].max_invocations = Some(2);
    for (original, admission, issuer) in [
        (fixture.original.clone(), local, key(13).public_key()),
        (
            snapshot_for_policy(11, 12, 13, &other_policy)?,
            fixture.admission.clone(),
            key(13).public_key(),
        ),
        (
            fixture.original.clone(),
            fixture.admission.clone(),
            key(16).public_key(),
        ),
        (
            snapshot(11, 12, 16)?,
            fixture.admission.clone(),
            key(13).public_key(),
        ),
    ] {
        assert_store_fenced(OriginalToolRecovery::for_test(
            &fixture.binding,
            original,
            admission,
            issuer,
            &fixture.retained,
            AdmissionAuthorityUse::Fresh,
        ));
    }
    Ok(())
}

#[test]
fn tool_recovery_checks_the_signature_even_with_a_matching_body_and_row() -> TestResult {
    let fixture = Fixture::new()?;
    let mut changed = fixture.request.clone();
    let mut body = changed.capability.body();
    body.expires_at -= 1;
    let other = CapabilityToken::sign(body, fixture.original.authorities().capability())?;
    assert!(other.verify_signature(&key(13).public_key())?);
    changed.capability.signature = other.signature;
    assert!(fixture
        .admission
        .matches_verified_token_body(&changed.capability));
    let (binding, retained) = enroll(&fixture.original, &changed, "tenant-a")?;
    retained.validate_binding(&binding)?;
    assert_store_fenced(OriginalToolRecovery::for_test(
        &binding,
        fixture.original.clone(),
        fixture.admission.clone(),
        key(13).public_key(),
        &retained,
        AdmissionAuthorityUse::Fresh,
    ));
    let fresh = fixture.recover(AdmissionAuthorityUse::Fresh)?;
    let authority = fixture.authority(AdmissionAuthorityUse::Fresh)?;
    assert_request_differs(fresh.require_original_fresh(&fixture.binding, &changed, &authority));
    Ok(())
}

fn approval_kernel(policy_hash: String) -> TestResult<ChioKernel> {
    let config = KernelConfig {
        authorities: Arc::new(authorities(11, 12, 13)?),
        verify_only_keys: Default::default(),
        capability_issuers: Default::default(),
        capability_trust_roots: [(key(13).public_key().id(), scope_hash(&policy())?)].into(),
        max_delegation_depth: 5,
        policy_hash,
        allow_sampling: false,
        allow_sampling_tool_use: false,
        allow_elicitation: false,
        max_stream_duration_secs: DEFAULT_MAX_STREAM_DURATION_SECS,
        max_stream_total_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
        require_web3_evidence: false,
        allow_ephemeral_receipt_log: true,
        allow_ephemeral_revocation_store: true,
        checkpoint_batch_size: 0,
        retention_config: None,
        memory_budget: crate::MemoryBudgetConfig::defaults(),
        deadlines: crate::HotPathDeadlineConfig::default(),
    };
    let mut kernel = ChioKernel::new_with_clock(config, chio_test_support::clock::clock())?;
    kernel.set_governed_approval_policy("tenant-a".into(), vec![key(17).public_key()])?;
    Ok(kernel)
}

fn approve_attempt(
    kernel: &ChioKernel,
    fixture: &mut Fixture,
    vote_id: &str,
) -> TestResult<ValidatedGovernedAdmission> {
    let request = &mut fixture.request;
    let mut intent = GovernedTransactionIntent {
        id: "approval-recovery".into(),
        server_id: request.server_id.clone(),
        tool_name: request.tool_name.clone(),
        purpose: "read document".into(),
        max_amount: None,
        commerce: None,
        metered_billing: None,
        runtime_attestation: None,
        call_chain: None,
        autonomy: None,
        context: None,
        body: GovernedTransactionIntentBody::ToolInvocation,
    };
    ToolApprovalContext::bind(
        &mut intent,
        &request.capability,
        &request.arguments,
        &request.request_id,
        kernel.policy_hash(),
        "tenant-a",
    )?;
    request.approval_token = Some(GovernedApprovalToken::sign(
        GovernedApprovalTokenBody {
            id: vote_id.into(),
            approver: key(17).public_key().id(),
            subject: request.capability.subject,
            governed_intent_hash: intent.binding_hash()?,
            request_id: request.request_id.clone(),
            threshold_proposal_hash: None,
            issued_at: 105,
            expires_at: 175,
            decision: GovernedApprovalDecision::Approved,
        },
        &RoleSigner::new(AuthorityRole::Subject, key(17)),
    )?);
    request.governed_intent = Some(intent);
    let validated = kernel
        .validate_governed_transaction_pure(
            request,
            &request.capability,
            request
                .capability
                .scope
                .grants
                .first()
                .ok_or("missing admitted grant")?,
            GovernedValidationContext {
                snapshot: &fixture.original,
                parent_context: None,
                now: 110,
            },
        )?
        .ok_or("missing governed admission")?;
    (fixture.binding, fixture.retained) =
        enroll_with_validation(&fixture.original, request, "tenant-a", Some(&validated))?;
    Ok(validated)
}

#[test]
fn fresh_attempt_requires_independent_original_even_without_governance() -> TestResult {
    use AdmissionAuthorityUse::{Fresh, Historical};

    let fixture = Fixture::new()?;
    let binding = &fixture.binding;
    let authority = fixture.authority(Fresh)?;
    let stripped = fixture.recover(Fresh)?;
    stripped.require_original_fresh(binding, &fixture.request, &authority)?;
    assert_fenced(stripped.require_original_attempt_fresh(binding, &authority));

    let enrolled = fixture.with_attempt(Fresh, None)?;
    let (request, governed) = enrolled.require_original_attempt_fresh(binding, &authority)?;
    assert!(governed.is_none());
    assert_eq!(
        canonical_json_bytes(request)?,
        canonical_json_bytes(&fixture.request)?
    );
    assert_fenced(
        enrolled.require_original_attempt_fresh(binding, &fixture.authority(Historical)?),
    );
    assert_fenced(
        fixture
            .with_attempt(Historical, None)?
            .require_original_attempt_fresh(binding, &authority),
    );

    let mut crossed = fixture.with_attempt(Fresh, None)?;
    crossed.attempt.as_mut().ok_or("missing attempt")?.binding =
        enroll(&fixture.original, &fixture.request, "tenant-b")?.0;
    assert_fenced(crossed.require_original_attempt_fresh(binding, &authority));
    Ok(())
}

#[test]
fn fresh_attempt_rechecks_the_original_signed_vote_and_governed_admission() -> TestResult {
    use AdmissionAuthorityUse::Fresh;

    let kernel = approval_kernel(sha256_hex(b"tool-policy"))?;
    let mut fixture = Fixture::with_snapshot(kernel.authority_snapshot())?;
    let validated = approve_attempt(&kernel, &mut fixture, "vote-one")?;
    let authority = fixture.authority(Fresh)?;
    let binding = &fixture.binding;
    assert!(fixture
        .retained
        .request_for_revalidation()
        .approval_token
        .is_none());
    assert_fenced(
        fixture
            .recover(Fresh)?
            .require_original_attempt_fresh(binding, &authority),
    );
    assert_governed_denied(
        fixture
            .with_attempt(Fresh, None)?
            .require_original_attempt_fresh(binding, &authority),
        APPROVAL_MISMATCH,
    );

    let enrolled = fixture.with_attempt(Fresh, Some(validated.clone()))?;
    let (request, governed) = enrolled.require_original_attempt_fresh(binding, &authority)?;
    assert_eq!(request.approval_token, fixture.request.approval_token);
    assert!(governed
        .ok_or("missing original proof")?
        .approval_evidence(request)?
        .is_some());

    // The same signed capability, intent and operation can have distinct
    // valid votes. Row equality does not make their proofs interchangeable.
    let second = approve_attempt(&kernel, &mut fixture, "vote-two")?;
    assert_eq!(enrolled.binding, fixture.binding);
    enrolled
        .retained
        .validate_request_material(&fixture.request)?;
    let crossed = fixture.with_attempt(Fresh, Some(validated))?;
    assert_governed_denied(
        crossed.require_original_attempt_fresh(&fixture.binding, &authority),
        APPROVAL_MISMATCH,
    );

    // Preserve the approved body, but attach the first vote's signature.
    fixture
        .request
        .approval_token
        .as_mut()
        .ok_or("missing vote")?
        .signature = request
        .approval_token
        .as_ref()
        .ok_or("missing first vote")?
        .signature
        .clone();
    let invalid = fixture.with_attempt(Fresh, Some(second))?;
    // The second vote's body under the first vote's signature fails its own
    // signature check before any evidence comparison.
    assert_governed_denied(
        invalid.require_original_attempt_fresh(&fixture.binding, &authority),
        "signature verification failed",
    );
    Ok(())
}

#[test]
fn fresh_attempt_refuses_a_signed_vote_bound_to_another_tenant() -> TestResult {
    use AdmissionAuthorityUse::Fresh;

    let kernel = approval_kernel(sha256_hex(b"tool-policy"))?;
    let mut fixture = Fixture::with_snapshot(kernel.authority_snapshot())?;
    let validated = approve_attempt(&kernel, &mut fixture, "tenant-a-vote")?;
    (fixture.binding, fixture.retained) = enroll_with_validation(
        &fixture.original,
        &fixture.request,
        "tenant-b",
        Some(&validated),
    )?;
    let authority = fixture.authority(Fresh)?;
    let recovery = fixture.with_attempt(Fresh, Some(validated))?;
    recovery.require_original_fresh(&fixture.binding, &fixture.request, &authority)?;
    assert_governed_denied(
        recovery.require_original_attempt_fresh(&fixture.binding, &authority),
        APPROVAL_BINDING_CHANGED,
    );
    Ok(())
}

#[test]
fn fresh_attempt_never_returns_a_dispatch_credential() -> TestResult {
    use crate::execution_nonce::{
        mint_execution_nonce, validate_execution_nonce, ExecutionNonceConfig, NonceBinding,
    };
    use AdmissionAuthorityUse::Fresh;

    let mut fixture = Fixture::new()?;
    let request = &fixture.request;
    let binding = NonceBinding {
        subject_id: request.agent_id.clone(),
        request_id: request.request_id.clone(),
        capability_id: request.capability.id.clone(),
        tool_server: request.server_id.clone(),
        tool_name: request.tool_name.clone(),
        parameter_hash: sha256_hex(&canonical_json_bytes(&request.arguments)?),
    };
    let signed = mint_execution_nonce(
        &fixture.original,
        binding.clone(),
        &ExecutionNonceConfig::default(),
        110,
    )?;
    validate_execution_nonce(&signed, &fixture.original, &binding, 111)?;
    fixture.request.execution_nonce = Some(signed);
    let authority = fixture.authority(Fresh)?;
    let recovery = fixture.with_attempt(Fresh, None)?;
    recovery.require_original_fresh(&fixture.binding, &fixture.request, &authority)?;
    // The retained attempt carries an execution nonce, a dispatch credential.
    assert_fenced(recovery.require_original_attempt_fresh(&fixture.binding, &authority));
    Ok(())
}

#[test]
fn fresh_attempt_refuses_a_signed_vote_bound_to_another_policy() -> TestResult {
    use AdmissionAuthorityUse::Fresh;

    let kernel = approval_kernel(sha256_hex(b"other-policy"))?;
    let mut fixture = Fixture::with_snapshot(kernel.authority_snapshot())?;
    let validated = approve_attempt(&kernel, &mut fixture, "another-policy-vote")?;
    assert_ne!(fixture.binding.policy_hash().as_str(), kernel.policy_hash());
    let authority = fixture.authority(Fresh)?;
    let recovery = fixture.with_attempt(Fresh, Some(validated))?;
    recovery.require_original_fresh(&fixture.binding, &fixture.request, &authority)?;
    assert_governed_denied(
        recovery.require_original_attempt_fresh(&fixture.binding, &authority),
        APPROVAL_BINDING_CHANGED,
    );
    Ok(())
}
