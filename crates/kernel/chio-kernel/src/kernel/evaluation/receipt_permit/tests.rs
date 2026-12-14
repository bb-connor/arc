//! Private state fixtures test projection only. They do not establish actual
//! possession, host admission, or completion of an effect.
mod signing;

use super::*;
use crate::kernel::authorities::{KernelAuthorities, LocalRootSeed};
use chio_core_types::capability::features::CapabilityNegotiation;
use chio_core_types::capability::scope::{ChioScope, ToolGrant};
use chio_core_types::capability::token::{CapabilityToken, CapabilityTokenBody};
use chio_core_types::crypto::{KeySet, Keypair};
use chio_core_types::receipt::decision::ToolCallAction;
use chio_kernel_core::{verify_capability_full, CapabilityError, FixedClock, NoopBudgetRegistry};
use std::collections::BTreeMap;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub(in crate::kernel) fn fresh_charge(
    issuer: KeyId,
    grant_index: u32,
    delegation_depth: u32,
) -> serde_json::Value {
    use chio_core_types::receipt::{economics::SettlementStatus, metadata::ChargedFinancialBlock};
    serde_json::json!(ChargedFinancialBlock {
        grant_index,
        cost_charged: 7,
        currency: "USD".into(),
        budget_remaining: None,
        budget_total: None,
        delegation_depth,
        root_budget_holder: issuer.to_hex(),
        payment_reference: None,
        settlement_status: SettlementStatus::Settled,
        cost_breakdown: None,
        oracle_evidence: None,
        attempted_cost: None,
        reported_cost_breakdown: None,
    })
}

fn policy_scope(limit: u32) -> ChioScope {
    ChioScope {
        grants: vec![ToolGrant {
            server_id: "docs".into(),
            tool_name: "read".into(),
            operations: vec![Operation::Invoke],
            constraints: vec![],
            max_invocations: Some(limit),
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    }
}

// Policy is installed before issuance. Never derive the pin from a token.
fn policy_snapshot(limit: u32) -> TestResult<Arc<KernelAuthoritySnapshot>> {
    let slots = KernelAuthorities::derive_local(&LocalRootSeed::new([36; 32]))?;
    let issuer = slots
        .key_id(AuthorityRole::Capability)
        .ok_or("missing Capability slot")?;
    let expected = scope_hash(&policy_scope(limit))?;
    Ok(Arc::new(KernelAuthoritySnapshot::new_with_roots(
        Arc::new(slots),
        &BTreeMap::new(),
        &KeySet::default(),
        &BTreeMap::from([(issuer, expected)]),
    )?))
}

fn signed(
    snapshot: &KernelAuthoritySnapshot,
    subject: KeyId,
    limit: u32,
) -> TestResult<CapabilityToken> {
    let issuer = snapshot
        .authorities()
        .key_id(AuthorityRole::Capability)
        .ok_or("missing Capability slot")?;
    let token = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "grant-cap".into(),
            issuer,
            subject,
            scope: policy_scope(limit),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        },
        snapshot.authorities().capability(),
    )?;
    Ok(token)
}

fn verify(
    snapshot: &KernelAuthoritySnapshot,
    token: &CapabilityToken,
    now: u64,
) -> Result<VerifiedCapability, CapabilityError> {
    verify_capability_full(
        token,
        snapshot,
        &FixedClock::new(now),
        &CapabilityNegotiation::t1_default(),
        &|id: &KeyId| snapshot.trusted_scope_hash(id),
        &mut NoopBudgetRegistry,
    )
}

fn full(
    snapshot: &KernelAuthoritySnapshot,
    token: &CapabilityToken,
    now: u64,
) -> TestResult<VerifiedCapability> {
    verify(snapshot, token, now)
        .map_err(|error| format!("full verification failed: {error:?}").into())
}

fn fixture() -> TestResult<(FinalDispatch, DischargeBinding)> {
    let snapshot = policy_snapshot(3)?;
    let subject = Keypair::from_seed(&[37; 32]).public_key().id();
    let coordinator = AdmissionIdentifier::try_new("coordinator_authority_id", "local")?;
    let namespace = AuthenticatedRequestNamespace::from_authentication_context(
        coordinator.clone(),
        "tenant-a",
    )?;
    let parameter_hash =
        ToolCallAction::from_parameters(serde_json::json!({"id": 7}))?.parameter_hash;
    let invocation = Arc::new(Invocation {
        snapshot: Arc::clone(&snapshot),
        session: AuthenticatedSession {
            subject,
            coordinator,
            tenant_id: Some("tenant-a".into()),
            security_binding: None,
        },
        evaluation_id: "evaluation-1".into(),
        request_id: "request-1".into(),
        server_id: "docs".into(),
        tool_name: "read".into(),
        policy_hash: "a".repeat(64),
        parameter_hash: parameter_hash.clone(),
    });
    let token = signed(&snapshot, subject, 3)?;
    let selected = SelectedGrant {
        invocation: Arc::clone(&invocation),
        verified: full(&snapshot, &token, 120)?,
        index: 0,
    };
    let dispatch = FinalDispatch {
        admitted: AdmittedGrant {
            selected,
            budget_grant_index: 0,
        },
        invocation,
        verified: full(&snapshot, &token, 130)?,
    };
    let frozen = DischargeBinding {
        evaluation_id: "evaluation-1".into(),
        request_id: "request-1".into(),
        namespace: namespace.digest().as_str().to_owned(),
        operation_id: None,
        capability_id: "grant-cap".into(),
        server_id: "docs".into(),
        tool_name: "read".into(),
        policy_hash: "a".repeat(64),
        parameter_hash,
        grant_index: 0,
    };
    Ok((dispatch, frozen))
}

#[test]
fn direct_full_verification_requires_an_independent_scope_root() -> TestResult {
    let pinned = policy_snapshot(3)?;
    let slots = KernelAuthorities::derive_local(&LocalRootSeed::new([36; 32]))?;
    let unrooted =
        KernelAuthoritySnapshot::new(Arc::new(slots), &BTreeMap::new(), &KeySet::default())?;
    let subject = Keypair::from_seed(&[37; 32]).public_key().id();
    let token = signed(&pinned, subject, 3)?;
    let verified = full(&pinned, &token, 120)?;
    assert!(unrooted
        .current_capability_issuer(&verified.issuer())
        .is_some());
    assert!(matches!(
        verify(&unrooted, &token, 120),
        Err(CapabilityError::AttenuationViolation(reason))
            if reason == "chain-binding: no trust-root scope hash registered for issuer"
    ));
    Ok(())
}

#[test]
fn permit_uses_final_verification_and_original_snapshot() -> TestResult {
    fn owned<T: Send + 'static>() {}
    owned::<NativeAllowPermit>();
    let (dispatch, frozen) = fixture()?;
    let snapshot = Arc::clone(&dispatch.invocation.snapshot);
    let (other, _) = fixture()?;
    let replacement = &other.invocation.snapshot;
    assert_eq!(
        replacement.authorities().key_id(AuthorityRole::Receipt),
        snapshot.authorities().key_id(AuthorityRole::Receipt)
    );
    let permit = NativeAllowPermit::seal_checked(dispatch, &frozen).map_err(|_| "seal refused")?;
    assert!(permit.belongs_to(&snapshot));
    assert!(!permit.belongs_to(replacement));
    assert!(permit.matches(&frozen));
    let projected = permit.project().map_err(|_| "projection refused")?;
    assert_eq!(projected.verified.evaluated_at(), 130);
    assert_eq!(
        Some(projected.signer),
        snapshot.authorities().key_id(AuthorityRole::Receipt)
    );
    assert_eq!(
        projected.authenticated_subject,
        projected.verified.subject()
    );
    assert_eq!(projected.tenant_id.as_deref(), Some("tenant-a"));
    assert!(projected.security_binding.is_none());
    assert!(projected.operation_id.is_none());
    Ok(())
}

fn refused(dispatch: FinalDispatch, frozen: &DischargeBinding) {
    assert!(matches!(
        NativeAllowPermit::seal_checked(dispatch, frozen),
        Err(ReceiptSigningError::AdmissionMismatch)
    ));
}

#[test]
fn seal_rejects_substituted_dispatch_or_selection() -> TestResult {
    let (mut dispatch, frozen) = fixture()?;
    dispatch.invocation = fixture()?.0.invocation;
    refused(dispatch, &frozen);
    let (mut dispatch, frozen) = fixture()?;
    dispatch.admitted.budget_grant_index = 1;
    refused(dispatch, &frozen);
    let (mut dispatch, frozen) = fixture()?;
    let snapshot = &dispatch.invocation.snapshot;
    let alternate = policy_snapshot(4)?;
    let altered = signed(&alternate, dispatch.verified.subject(), 4)?;
    assert!(matches!(
        verify(snapshot, &altered, 130),
        Err(CapabilityError::AttenuationViolation(reason))
            if reason == "plain capability scope differs from the pinned issuer scope"
    ));
    // Verify the altered token under a distinct decision with the same
    // issuer and a four-invocation ceiling, then substitute only its result.
    dispatch.verified = full(&alternate, &altered, 130)?;
    assert_ne!(
        scope_hash(dispatch.verified.scope())?,
        scope_hash(dispatch.admitted.selected.verified.scope())?
    );
    refused(dispatch, &frozen);
    let (mut dispatch, frozen) = fixture()?;
    let snapshot = &dispatch.invocation.snapshot;
    let other = Keypair::from_seed(&[38; 32]).public_key().id();
    let substituted = signed(snapshot, other, 3)?;
    dispatch.admitted.selected.verified = full(snapshot, &substituted, 120)?;
    dispatch.verified = full(snapshot, &substituted, 130)?;
    refused(dispatch, &frozen);
    Ok(())
}

#[test]
fn rejects_each_frozen_field_change_including_durable_operation() -> TestResult {
    let changes: [fn(&mut DischargeBinding); 10] = [
        |f| f.evaluation_id.push('x'),
        |f| f.namespace = "b".repeat(64),
        |f| f.request_id.push('x'),
        |f| f.operation_id = Some("c".repeat(64)),
        |f| f.capability_id.push('x'),
        |f| f.server_id.push('x'),
        |f| f.tool_name.push('x'),
        |f| f.policy_hash = "d".repeat(64),
        |f| f.parameter_hash = "e".repeat(64),
        |f| f.grant_index = 1,
    ];
    let (dispatch, frozen) = fixture()?;
    let permit = NativeAllowPermit::seal_checked(dispatch, &frozen).map_err(|_| "seal refused")?;
    for change in changes {
        let mut different = frozen.clone();
        change(&mut different);
        assert!(!permit.matches(&different));
    }
    let (dispatch, mut durable) = fixture()?;
    durable.operation_id = Some("c".repeat(64));
    refused(dispatch, &durable);
    Ok(())
}

#[test]
fn seal_requires_two_full_verifications_even_with_identical_inputs() -> TestResult {
    for replace_selection in [false, true] {
        let (mut dispatch, frozen) = fixture()?;
        let snapshot = dispatch.invocation.snapshot.as_ref();
        let token = signed(snapshot, dispatch.verified.subject(), 3)?;
        let local = chio_kernel_core::verify_capability(&token, snapshot, &FixedClock::new(120))
            .map_err(|err| format!("local verification: {err:?}"))?;
        assert!(!local.same_verified_body(&dispatch.verified));
        if replace_selection {
            dispatch.admitted.selected.verified = local;
        } else {
            dispatch.verified = local;
        }
        refused(dispatch, &frozen);
    }
    Ok(())
}

#[test]
fn seal_refuses_a_changed_signed_caveat_even_with_the_same_scope_and_ids() -> TestResult {
    use chio_core_types::capability::caveat::CAPABILITY_SECURITY_BINDING_SCHEMA;
    let (mut dispatch, frozen) = fixture()?;
    let snapshot = dispatch.invocation.snapshot.as_ref();
    let subject = dispatch.verified.subject();
    let plain = signed(snapshot, subject, 3)?;
    let bound = CapabilityToken::sign_with_security_binding(
        plain.body(),
        CapabilitySecurityBinding {
            schema: CAPABILITY_SECURITY_BINDING_SCHEMA.into(),
            tenant_id: "tenant-a".into(),
            lineage_id: "lineage-a".into(),
            session_id: "session-a".into(),
            principal_id: subject.to_hex(),
            isolation_epoch_id: "epoch-a".into(),
            context_generation: 1,
            workload_id: "workload-a".into(),
            server_id: "docs".into(),
            workload_signer_public_key: Keypair::from_seed(&[39; 32]).public_key().to_text(),
        },
        snapshot.authorities().capability(),
    )?;
    // Strip the original binding only at final dispatch. The visible grant,
    // identity, lifetime, selected index and ordinary session all still match.
    let original = full(snapshot, &bound, 120)?;
    assert_eq!(original.id(), dispatch.verified.id());
    assert_eq!(original.subject(), dispatch.verified.subject());
    assert_eq!(original.issuer(), dispatch.verified.issuer());
    assert_eq!(original.issued_at(), dispatch.verified.issued_at());
    assert_eq!(original.expires_at(), dispatch.verified.expires_at());
    assert_eq!(
        scope_hash(original.scope())?,
        scope_hash(dispatch.verified.scope())?
    );
    assert!(!original.same_verified_body(&dispatch.verified));
    dispatch.admitted.selected.verified = original;
    refused(dispatch, &frozen);
    Ok(())
}

#[test]
fn seal_preserves_an_independently_resigned_body_across_verification_clocks() -> TestResult {
    let (mut dispatch, frozen) = fixture()?;
    let snapshot = dispatch.invocation.snapshot.as_ref();
    let again = signed(snapshot, dispatch.verified.subject(), 3)?;
    dispatch.verified = full(snapshot, &again, 150)?;
    let initial = &dispatch.admitted.selected.verified;
    assert_ne!(initial.evaluated_at(), dispatch.verified.evaluated_at());
    assert!(initial.same_verified_body(&dispatch.verified));
    let permit = NativeAllowPermit::seal_checked(dispatch, &frozen)
        .map_err(|err| format!("resigned input refused: {err:?}"))?;
    assert!(permit.matches(&frozen));
    Ok(())
}
