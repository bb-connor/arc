use super::*;
use crate::kernel::admission_coordinator::TestAdmissionEnrollment;
use crate::kernel::authorities::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesError, KernelAuthoritiesSpec,
};
use crate::kernel::KernelBuildError;
use chio_core_types::crypto::{AuthorityRole, RoleSigner};
use std::sync::Arc;

fn unreadable_dispatch() -> RoleSigner {
    RoleSigner::new(
        AuthorityRole::Dispatch,
        Arc::new(crate::authority::tests::UnreadableSelectorBackend(
            Keypair::from_seed(&[63; 32]),
        )),
    )
}

fn nonce_authorities(dispatch: RoleSigner) -> Result<KernelAuthorities, KernelAuthoritiesError> {
    let signer = |role, seed| RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32])));
    KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: signer(AuthorityRole::Receipt, 60),
            dispatch,
            capability: signer(AuthorityRole::Capability, 61),
            checkpoint: Some(signer(AuthorityRole::Checkpoint, 62)),
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Checkpointing,
    )
}

#[test]
fn durable_nonce_identity_unreadable_dispatch_refused_before_kernel_construction() {
    assert!(matches!(
        nonce_authorities(unreadable_dispatch()),
        Err(KernelAuthoritiesError::SignerUnavailable {
            role: AuthorityRole::Dispatch,
        })
    ));
}

// A store takes its claimant from an installed Dispatch selection. A failed
// replacement must stop attachment, even with a readable previous selection.
fn install_dispatch(kernel: &ChioKernel, dispatch: RoleSigner) -> Result<(), KernelBuildError> {
    let original = kernel.authority_snapshot();
    let candidate = nonce_authorities(dispatch)?;
    kernel.reload_authorities(
        &original,
        Arc::new(candidate),
        &Default::default(),
        &Default::default(),
        &Default::default(),
    )?;
    Ok(())
}

#[test]
fn durable_nonce_identity_unreadable_signer_refuses_attachment() {
    let mut kernel = make_kernel(make_config());
    let original = kernel.authority_snapshot();
    let fence = admission_test_fence();
    let enrollment = TestAdmissionEnrollment::empty();
    let store = Arc::new(TestAdmissionOperationStore::new(
        fence.clone(),
        enrollment.clone(),
    ));
    let result = install_dispatch(&kernel, unreadable_dispatch()).map(|()| {
        kernel.set_durable_admission_store(
            store.clone(),
            store,
            fence,
            enrollment.clone(),
            enrollment,
        )
    });
    assert!(matches!(
        result,
        Err(KernelBuildError::Authority(
            KernelAuthoritiesError::SignerUnavailable {
                role: AuthorityRole::Dispatch,
            }
        ))
    ));
    assert!(Arc::ptr_eq(&original, &kernel.authority_snapshot()));
    assert!(!kernel.has_durable_admission_store());
}

#[test]
fn durable_nonce_identity_readable_classical_signer_attaches(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut kernel = make_kernel(make_config());
    let dispatch = Keypair::from_seed(&[63; 32]);
    let expected = dispatch.public_key();
    install_dispatch(
        &kernel,
        RoleSigner::new(AuthorityRole::Dispatch, Arc::new(dispatch)),
    )?;
    assert_eq!(
        kernel.authority_snapshot().dispatch_key().as_bytes(),
        expected.as_bytes()
    );
    let fence = admission_test_fence();
    let enrollment = TestAdmissionEnrollment::empty();
    let store = Arc::new(TestAdmissionOperationStore::new(
        fence.clone(),
        enrollment.clone(),
    ));
    kernel.set_durable_admission_store(
        store.clone(),
        store,
        fence,
        enrollment.clone(),
        enrollment,
    )?;
    assert!(kernel.has_durable_admission_store());
    Ok(())
}
