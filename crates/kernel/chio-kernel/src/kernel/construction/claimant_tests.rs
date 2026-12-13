use super::durable_admission_claimant;
use crate::admission_operation::execution_nonce_coordinator_id;
use crate::kernel::authorities::{
    publication::{publish_next, select_request},
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesError, KernelAuthoritiesSpec,
    KernelAuthoritySnapshot,
};
use arc_swap::ArcSwap;
use chio_core_types::crypto::{AuthorityRole, KeySet, Keypair, RoleKeyResolver, RoleSigner};
use std::collections::BTreeMap;
use std::sync::Arc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn slots(
    receipt: &Arc<Keypair>,
    dispatch: &Arc<Keypair>,
) -> Result<Arc<KernelAuthorities>, KernelAuthoritiesError> {
    KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: RoleSigner::new(AuthorityRole::Receipt, receipt.clone()),
            dispatch: RoleSigner::new(AuthorityRole::Dispatch, dispatch.clone()),
            capability: RoleSigner::new(
                AuthorityRole::Capability,
                Arc::new(Keypair::from_seed(&[3; 32])),
            ),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )
    .map(Arc::new)
}

#[test]
fn durable_claimant_uses_dispatch_across_receipt_rotation() -> TestResult {
    let receipt = Arc::new(Keypair::from_seed(&[1; 32]));
    let dispatch = Arc::new(Keypair::from_seed(&[2; 32]));
    let original = KernelAuthoritySnapshot::new(
        slots(&receipt, &dispatch)?,
        &BTreeMap::new(),
        &KeySet::default(),
    )?;
    let claimant = durable_admission_claimant(&original)?;
    assert_eq!(
        claimant,
        execution_nonce_coordinator_id(&dispatch.public_key())?
    );
    assert_ne!(
        claimant,
        execution_nonce_coordinator_id(&receipt.public_key())?
    );
    let replacement = Arc::new(Keypair::from_seed(&[4; 32]));
    let rotated = original.next(
        slots(&replacement, &dispatch)?,
        &BTreeMap::new(),
        &KeySet::default(),
    )?;
    assert_eq!(durable_admission_claimant(&rotated)?, claimant);
    Ok(())
}

#[test]
fn dispatch_rotation_preserves_held_claimant_but_history_cannot_select_it() -> TestResult {
    let receipt = Arc::new(Keypair::from_seed(&[1; 32]));
    let old = Arc::new(Keypair::from_seed(&[2; 32]));
    let new = Arc::new(Keypair::from_seed(&[5; 32]));
    let current = ArcSwap::from_pointee(KernelAuthoritySnapshot::new(
        slots(&receipt, &old)?,
        &BTreeMap::new(),
        &KeySet::default(),
    )?);
    let original = select_request(&current);
    let installed = durable_admission_claimant(&original)?;
    let history = BTreeMap::from([(
        AuthorityRole::Dispatch,
        KeySet::from_untrusted_keys([old.public_key()])?,
    )]);
    publish_next(
        &current,
        &original,
        slots(&receipt, &new)?,
        &history,
        &KeySet::default(),
        &BTreeMap::new(),
    )?;
    let rotated = select_request(&current);
    assert_eq!(
        rotated.resolve(AuthorityRole::Dispatch, &old.public_key().id()),
        Some(old.public_key())
    );
    assert_eq!(durable_admission_claimant(&original)?, installed);
    assert_eq!(
        installed,
        execution_nonce_coordinator_id(&old.public_key())?
    );
    let replacement = durable_admission_claimant(&rotated)?;
    assert_eq!(
        replacement,
        execution_nonce_coordinator_id(&new.public_key())?
    );
    assert_ne!(installed, replacement);
    Ok(())
}
