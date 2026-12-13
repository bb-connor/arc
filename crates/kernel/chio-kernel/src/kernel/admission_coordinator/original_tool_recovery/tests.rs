//! The fixture enrolls the signed request independently before presenting a
//! recovery candidate. None of these checks constructs a production provider.

use super::*;
use crate::admission_operation::{
    immutable_tool_request_hash, AdmissionAuthorityProfileV1, AdmissionDigest, AdmissionIdentifier,
    AdmissionOperationBindingInputV1, AdmissionOperationKind, AdmissionParticipantRequirements,
    AdmissionRequestBindingV1, AuthenticatedRequestNamespace, SideEffectClass,
};
use crate::request_matching::resolve_required_matching_grants;
use crate::tool_outcome::FrozenReceiptSigningIdentityV1;
use crate::{AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec};
use chio_core_types::capability::attenuation::scope_hash;
use chio_core_types::capability::features::CapabilityNegotiation;
use chio_core_types::capability::scope::{ChioScope, Operation, ToolGrant};
use chio_core_types::capability::token::{CapabilityToken, CapabilityTokenBody};
use chio_core_types::crypto::{canonical_json_bytes, KeyId, Keypair, RoleSigner};
use chio_core_types::sha256_hex;
use chio_kernel_core::{verify_capability, verify_capability_full, FixedClock, NoopBudgetRegistry};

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

fn snapshot_for_policy(
    receipt: u8,
    dispatch: u8,
    issuer: u8,
    scope: &ChioScope,
) -> TestResult<Arc<KernelAuthoritySnapshot>> {
    let authorities = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: RoleSigner::new(AuthorityRole::Receipt, key(receipt)),
            dispatch: RoleSigner::new(AuthorityRole::Dispatch, key(dispatch)),
            capability: RoleSigner::new(AuthorityRole::Capability, key(issuer)),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )?;
    let root = (key(issuer).public_key().id(), scope_hash(scope)?);
    Ok(Arc::new(KernelAuthoritySnapshot::new_with_roots(
        Arc::new(authorities),
        &Default::default(),
        &Default::default(),
        &[root].into(),
    )?))
}

fn enroll(
    request: &ToolCallRequest,
    tenant: &str,
) -> TestResult<(AdmissionOperationBindingV1, RetainedToolAdmissionRequestV1)> {
    let matching = resolve_required_matching_grants(
        &request.capability,
        &request.tool_name,
        &request.server_id,
        &request.arguments,
        None,
    )?;
    let profile = AdmissionAuthorityProfileV1::unconfigured_for_test()?;
    let receipt = FrozenReceiptSigningIdentityV1::new(key(11).public_key());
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
        let original = snapshot(11, 12, 13)?;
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
        let (binding, retained) = enroll(&request, "tenant-a")?;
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
    assert!(historical
        .require_original_fresh(binding, request, &current)
        .is_err());
    assert!(fresh
        .require_original_historical(binding, request, &prior)
        .is_err());
    assert!(fresh
        .require_original_fresh(binding, request, &prior)
        .is_err());
    assert!(historical
        .require_original_historical(binding, request, &current)
        .is_err());
    Ok(())
}

#[test]
fn tool_recovery_refuses_crossed_namespace_request_and_authority_slots() -> TestResult {
    use AdmissionAuthorityUse::{Fresh, Historical};

    let fixture = Fixture::new()?;
    let fresh = fixture.recover(Fresh)?;
    let historical = fixture.recover(Historical)?;
    let request = &fixture.request;
    let (other, _) = enroll(request, "tenant-b")?;
    assert_ne!(other.operation_id(), fixture.binding.operation_id());
    let other_authority =
        OriginalAdmissionAuthority::for_test(&other, fixture.original.clone(), Fresh)?;
    assert!(fresh
        .require_original_fresh(&other, request, &other_authority)
        .is_err());
    let mut changed = request.clone();
    changed.arguments = serde_json::json!({"document": "B"});
    assert!(fresh
        .require_original_fresh(&fixture.binding, &changed, &fixture.authority(Fresh)?)
        .is_err());
    assert!(historical
        .require_original_historical(&fixture.binding, &changed, &fixture.authority(Historical)?)
        .is_err());
    for other in [snapshot(15, 12, 13)?, snapshot(11, 15, 13)?] {
        let swapped = OriginalAdmissionAuthority::for_test(&fixture.binding, other, Fresh)?;
        assert!(fresh
            .require_original_fresh(&fixture.binding, request, &swapped)
            .is_err());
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
        assert!(OriginalToolRecovery::for_test(
            &fixture.binding,
            original,
            admission,
            issuer,
            &fixture.retained,
            AdmissionAuthorityUse::Fresh,
        )
        .is_err());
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
    let (binding, retained) = enroll(&changed, "tenant-a")?;
    retained.validate_binding(&binding)?;
    assert!(OriginalToolRecovery::for_test(
        &binding,
        fixture.original.clone(),
        fixture.admission.clone(),
        key(13).public_key(),
        &retained,
        AdmissionAuthorityUse::Fresh,
    )
    .is_err());
    let fresh = fixture.recover(AdmissionAuthorityUse::Fresh)?;
    let authority = fixture.authority(AdmissionAuthorityUse::Fresh)?;
    assert!(fresh
        .require_original_fresh(&fixture.binding, &changed, &authority)
        .is_err());
    Ok(())
}
