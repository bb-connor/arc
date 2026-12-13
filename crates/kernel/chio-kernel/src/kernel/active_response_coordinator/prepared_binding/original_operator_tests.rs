//! Verification and classified-row checks only. No dispatch authority is created.
use super::*;
use chio_core_types::capability::{
    attenuation::scope_hash,
    features::CapabilityNegotiation,
    scope::ChioScope,
    token::{CapabilityToken, CapabilityTokenBody},
};
use chio_core_types::crypto::{
    AuthorityRole, KeyId, Keypair, PublicKey, RoleKeyResolver, RoleSigner,
};
use chio_kernel_core::{verify_capability, verify_capability_full, FixedClock, NoopBudgetRegistry};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Issuer(PublicKey);

impl RoleKeyResolver for Issuer {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        (role == AuthorityRole::Capability && *id == self.0.id()).then(|| self.0.clone())
    }
}

fn prepared(request: &str, authorization: String) -> TestResult<AdmissionOperation> {
    Ok(AdmissionOperation::prepared(PreparedAdmissionOperation {
        kind: AdmissionOperationKind::GovernedActiveResponse,
        coordinator_authority_id: "executor".into(),
        request_id: request.into(),
        capability_id: "operator".into(),
        authorization_capability_hash: authorization,
        request_binding_hash: "11".repeat(32),
        policy_hash: "22".repeat(32),
        broker_attempt_id: None,
        budget_hold_id: None,
        approval_set_hash: Some("33".repeat(32)),
        execution_nonce_id: None,
        coordinator_lease_epoch: ACTIVE_RESPONSE_COORDINATOR_LEASE_EPOCH,
    })?)
}

#[test]
fn operator_requires_full_verification_of_the_exact_admitted_token() -> TestResult {
    let key = Keypair::from_seed(&[0x31; 32]);
    let issuer = Issuer(key.public_key());
    let role = RoleSigner::new(AuthorityRole::Capability, Arc::new(key));
    let scope = ChioScope::default();
    let root = scope_hash(&scope)?;
    let roots = |id: &KeyId| (*id == issuer.0.id()).then(|| root.clone());
    let token = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "operator".into(),
            issuer: issuer.0.id(),
            subject: Keypair::from_seed(&[0x32; 32]).public_key().id(),
            scope,
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        &role,
    )?;
    let operation = prepared(
        "request",
        crate::threshold_approval::authorization_capability_hash(&token)?,
    )?;
    let clock = FixedClock::new(150);
    let local = verify_capability(&token, &issuer, &clock)
        .map_err(|error| format!("local verification failed: {error:?}"))?;
    assert!(require_original_operator(&local, &token, &operation).is_err());
    let verify = |presented: &CapabilityToken| {
        verify_capability_full(
            presented,
            &issuer,
            &clock,
            &CapabilityNegotiation::v1_default(),
            &roots,
            &mut NoopBudgetRegistry,
        )
        .map_err(|error| format!("full verification failed: {error:?}"))
    };
    let original = verify(&token)?;
    require_original_operator(&original, &token, &operation)?;
    assert!(original.same_verified_body(&verify(&token)?));

    // An independently valid signature, same issuer, subject and ID.
    let mut replacement = token.body();
    replacement.expires_at -= 1;
    let other = CapabilityToken::sign(replacement, &role)?;
    let verified_other = verify(&other)?;
    assert!(!original.same_verified_body(&verified_other));
    assert!(require_original_operator(&original, &other, &operation).is_err());
    assert!(require_original_operator(&verified_other, &other, &operation).is_err());
    Ok(())
}

#[test]
fn original_operation_rejects_changed_request_lease_or_error() -> TestResult {
    let first = prepared("request", "44".repeat(32))?;
    let epoch = first.coordinator_lease_epoch();
    let reserve = |lease, reason| {
        first.transition_checked(
            AdmissionOperationState::ApprovalReserved,
            AdmissionDispatchState::NotStarted,
            lease,
            reason,
        )
    };
    let reserved = reserve(epoch, None)?;
    let committed = reserved.transition_checked(
        AdmissionOperationState::DispatchCommitted,
        AdmissionDispatchState::Committed,
        epoch,
        None,
    )?;
    let completed = committed.transition_checked(
        AdmissionOperationState::Completed,
        AdmissionDispatchState::EffectCompleted,
        epoch,
        None,
    )?;
    for row in [&first, &reserved, &committed, &completed] {
        require_original_operation(&first, row)?;
    }
    let other = prepared("another", "44".repeat(32))?;
    assert!(require_original_operation(&first, &other).is_err());
    assert!(require_original_operation(&first, &reserve(epoch + 1, None)?).is_err());
    assert!(require_original_operation(&first, &reserve(epoch, Some("changed".into()))?).is_err());
    assert!(require_original_operation(&first, &reserved.claim_recovery_checked()?).is_err());
    Ok(())
}

fn roster() -> TestResult<ThresholdApprovalRequirement> {
    use chio_core_types::capability::threshold_approval::ThresholdApproverIdentity;
    Ok(ThresholdApprovalRequirement::new(
        "22".repeat(32),
        1,
        [0x37, 0x38]
            .into_iter()
            .map(|seed| ThresholdApproverIdentity {
                identifier: format!("approver-{seed}"),
                public_key: Keypair::from_seed(&[seed; 32]).public_key(),
            })
            .collect(),
        "directory-1".into(),
        60,
    )?)
}

#[test]
fn recheck_keeps_the_original_policy_and_approvers() -> TestResult {
    let original = roster()?;
    assert!(same_threshold(&original, &original.clone()));
    let mut changed = original.clone();
    changed.threshold = 2;
    assert!(!same_threshold(&original, &changed));
    let mut changed = original.clone();
    changed.eligible_approvers[0].public_key = Keypair::from_seed(&[0x39; 32]).public_key();
    assert!(!same_threshold(&original, &changed));
    Ok(())
}
