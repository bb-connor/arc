use super::{require_claimant, require_issuer_index};
use chio_core::{sha256_hex, AuthorityRole, KeySet, Keypair, RoleSigner};
use chio_kernel::admission_operation::{
    execution_nonce_coordinator_id, AdmissionAuthorityUse, AdmissionDigest, AdmissionIdentifier,
    AdmissionOperationBindingInputV1, AdmissionOperationBindingV1, AdmissionOperationKind,
    AdmissionOperationStoreError, AdmissionParticipantRequirements, AdmissionRequestBindingV1,
    AuthenticatedRequestNamespace, OriginalAdmissionAuthority, SideEffectClass,
};
use chio_kernel::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec, KernelAuthoritySnapshot,
};
use std::sync::Arc;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn binding(policy: &[u8]) -> TestResult<AdmissionOperationBindingV1> {
    Ok(AdmissionOperationBindingV1::new(
        AdmissionOperationBindingInputV1 {
            kind: AdmissionOperationKind::ToolDispatch,
            namespace: AuthenticatedRequestNamespace::for_local_system(
                AdmissionIdentifier::try_new("coordinator_authority_id", "nonce-test")?,
            )?,
            request_id: AdmissionIdentifier::try_new("request_id", "nonce-request")?,
            capability_id: AdmissionIdentifier::try_new("capability_id", "nonce-capability")?,
            authorization_capability_hash: AdmissionDigest::try_new(
                "authorization_capability_hash",
                sha256_hex(b"nonce-capability"),
            )?,
            request_binding: AdmissionRequestBindingV1::new(
                AdmissionDigest::try_new("immutable_request_hash", sha256_hex(b"nonce-request"))?,
                AdmissionParticipantRequirements {
                    broker_attempt: true,
                    budget_capture: true,
                    execution_nonce: true,
                    ..AdmissionParticipantRequirements::NONE
                },
            )?,
            policy_hash: AdmissionDigest::try_new("policy_hash", sha256_hex(policy))?,
            effect_class: SideEffectClass::SideEffecting,
        },
    )?)
}

fn historical() -> TestResult<OriginalAdmissionAuthority> {
    let signer = |role, byte| RoleSigner::new(role, Arc::new(Keypair::from_seed(&[byte; 32])));
    let slots = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: signer(AuthorityRole::Receipt, 19),
            dispatch: signer(AuthorityRole::Dispatch, 20),
            capability: signer(AuthorityRole::Capability, 21),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )?;
    let snapshot =
        KernelAuthoritySnapshot::new(Arc::new(slots), &Default::default(), &KeySet::default())?;
    Ok(OriginalAdmissionAuthority::for_test(
        &binding(b"original-policy")?,
        Arc::new(snapshot),
        AdmissionAuthorityUse::Historical,
    )?)
}

#[test]
fn nonce_issuer_index_requires_exact_original_dispatch_fingerprint() -> TestResult {
    let authority = historical()?;
    let dispatch = authority.dispatch_key();
    let id = dispatch.id().to_hex();
    require_issuer_index(&authority, &id)?;
    for other in [
        authority.receipt_key().id().to_hex(),
        dispatch.to_text(),
        execution_nonce_coordinator_id(dispatch)?
            .as_str()
            .to_owned(),
        id.to_ascii_uppercase(),
        format!("{id}\0"),
    ] {
        assert!(require_issuer_index(&authority, &other).is_err());
    }
    Ok(())
}

#[test]
fn nonce_claimant_requires_dispatch_business_id_not_receipt_or_raw_key_id() -> TestResult {
    let authority = historical()?;
    let claimant = execution_nonce_coordinator_id(authority.dispatch_key())?;
    assert!(claimant.as_str().starts_with("kernel:"));
    assert_eq!(claimant.as_str().len(), 71);
    require_claimant(&authority, &claimant)?;
    for other in [
        execution_nonce_coordinator_id(authority.receipt_key())?,
        AdmissionIdentifier::try_new(
            "admission_claimant_id",
            authority.dispatch_key().id().to_hex(),
        )?,
    ] {
        assert!(matches!(
            require_claimant(&authority, &other),
            Err(AdmissionOperationStoreError::Fenced)
        ));
    }
    Ok(())
}

#[test]
fn nonce_history_cannot_authorize_a_fresh_or_different_policy_operation() -> TestResult {
    let authority = historical()?;
    let original = binding(b"original-policy")?;
    authority.require_binding(&original, AdmissionAuthorityUse::Historical)?;
    assert!(authority
        .require_binding(&original, AdmissionAuthorityUse::Fresh)
        .is_err());
    assert!(authority
        .require_binding(
            &binding(b"another-policy")?,
            AdmissionAuthorityUse::Historical
        )
        .is_err());
    Ok(())
}
