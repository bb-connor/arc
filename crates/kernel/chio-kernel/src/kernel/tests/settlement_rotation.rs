use super::make_config;
use crate::kernel::authorities::{
    FrozenSignerMismatch, KernelAuthorities, KernelAuthoritySnapshot,
};
use crate::kernel::{ChioKernel, KernelBuildError, KernelConfig, KernelError};
use crate::{SettlementDrainTrust, SettlementRuntimeConfigError};
use chio_core_types::crypto::{AuthorityRole, DisjointRoleKeys, PublicKey, RoleKeyResolver};
use chio_settle::RetryPolicy;
use chio_store_sqlite::{SqliteReceiptStore, SqliteSettlementOutcomeStore};
use std::sync::Arc;

fn receipt_pin(authorities: &KernelAuthorities) -> PublicKey {
    authorities
        .slot_keys()
        .find_map(|(role, key)| (role == AuthorityRole::Receipt).then(|| key.clone()))
        .expect("installed Receipt slot")
}

fn reload(
    kernel: &ChioKernel,
    original: &Arc<KernelAuthoritySnapshot>,
    candidate: &KernelConfig,
) -> Result<Arc<KernelAuthoritySnapshot>, KernelBuildError> {
    kernel.reload_authorities(
        original,
        Arc::clone(&candidate.authorities),
        &candidate.verify_only_keys,
        &candidate.capability_issuers,
        &candidate.capability_trust_roots,
    )
}

#[test]
fn settlement_rotation_requires_drain_overlap_before_publication(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let clock = chio_test_support::clock::clock();
    let config = make_config();
    let old_key = receipt_pin(&config.authorities);
    // The store belongs to the library dependency, so its trust types do too.
    let pins = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, old_key.clone())])?;
    let receipt_trust = chio_kernel::receipt_store::ReceiptTrustSource::fixed(
        chio_kernel::receipt_store::TrustedKernelKeys::new([old_key.clone()], &pins)?,
    );
    let receipts = SqliteReceiptStore::open_with_clock(
        directory.path().join("receipts.sqlite3"),
        Arc::clone(&clock),
        receipt_trust,
    )?;
    let outcomes = Arc::new(SqliteSettlementOutcomeStore::open_alongside(&receipts)?);
    // SQLite implements the receipt-store trait from the library dependency.
    // Cross the unit-test boundary only through the shared chio_settle traits.
    let hook = Arc::new(chio_kernel::KernelSettlementLedgerHook::new(Arc::new(
        receipts,
    )));
    let mut kernel = ChioKernel::new_with_clock(config, clock)?;
    assert_eq!(
        receipt_pin(kernel.authority_snapshot().authorities()),
        old_key
    );
    let candidate = make_config();
    let new_key = receipt_pin(&candidate.authorities);
    assert_ne!(old_key.id(), new_key.id());

    assert!(matches!(
        kernel.set_settlement_observer_runtime(
            hook.clone(),
            outcomes.clone(),
            RetryPolicy::default(),
            SettlementDrainTrust::from(new_key.clone()),
        ),
        Err(KernelError::SettlementConfiguration(
            SettlementRuntimeConfigError::MissingCurrentReceiptKey
        ))
    ));
    assert!(kernel.settlement_observer().is_none());
    kernel.set_settlement_observer_runtime(
        hook.clone(),
        outcomes.clone(),
        RetryPolicy::default(),
        SettlementDrainTrust::from(old_key.clone()),
    )?;
    let installed = kernel.settlement_observer().expect("observer installed");

    let retained = kernel.authority_snapshot();
    let generation = retained.generation();
    let frozen = retained.authorities().freeze(AuthorityRole::Receipt)?;
    assert_eq!(frozen.key_id(), old_key.id());
    assert!(matches!(
        reload(&kernel, &retained, &candidate),
        Err(KernelBuildError::SettlementRuntimeConfig(
            SettlementRuntimeConfigError::MissingCurrentReceiptKey
        ))
    ));
    let unchanged = kernel.authority_snapshot();
    assert!(Arc::ptr_eq(&unchanged, &retained));
    assert_eq!(unchanged.generation(), generation);
    let still_installed = kernel.settlement_observer().expect("observer retained");
    assert!(Arc::ptr_eq(&installed, &still_installed));
    unchanged.authorities().require_frozen(&frozen)?;
    assert_eq!(
        unchanged
            .resolve(AuthorityRole::Receipt, &old_key.id())
            .as_ref(),
        Some(&old_key)
    );
    assert!(unchanged
        .resolve(AuthorityRole::Receipt, &new_key.id())
        .is_none());

    // Retry the same proposal after explicitly admitting both Receipt keys.
    kernel.set_settlement_observer_runtime(
        hook,
        outcomes,
        RetryPolicy::default(),
        SettlementDrainTrust::new(vec![old_key.clone(), new_key.clone()])?,
    )?;
    assert!(Arc::ptr_eq(&kernel.authority_snapshot(), &retained));
    let published = reload(&kernel, &retained, &candidate)?;
    assert!(!Arc::ptr_eq(&published, &retained));
    assert!(Arc::ptr_eq(&kernel.authority_snapshot(), &published));
    assert_eq!(published.generation(), generation + 1);
    assert_eq!(receipt_pin(published.authorities()), new_key);
    assert_eq!(
        published
            .resolve(AuthorityRole::Receipt, &new_key.id())
            .as_ref(),
        Some(&new_key)
    );
    // Drain membership does not enroll a verification key in the new snapshot.
    assert!(published
        .resolve(AuthorityRole::Receipt, &old_key.id())
        .is_none());
    assert_eq!(
        published.authorities().require_frozen(&frozen),
        Err(FrozenSignerMismatch {
            role: AuthorityRole::Receipt
        })
    );
    assert!(matches!(
        reload(&kernel, &retained, &candidate),
        Err(KernelBuildError::Stale)
    ));
    let current = kernel.authority_snapshot();
    assert!(Arc::ptr_eq(&current, &published));
    assert_eq!(current.generation(), generation + 1);
    assert_eq!(retained.generation(), generation);
    retained.authorities().require_frozen(&frozen)?;
    assert_eq!(
        retained
            .resolve(AuthorityRole::Receipt, &old_key.id())
            .as_ref(),
        Some(&old_key)
    );
    assert!(retained
        .resolve(AuthorityRole::Receipt, &new_key.id())
        .is_none());
    Ok(())
}

#[test]
fn rotation_without_settlement_observer_needs_no_drain_membership(
) -> Result<(), Box<dyn std::error::Error>> {
    let kernel = ChioKernel::new_with_clock(make_config(), chio_test_support::clock::clock())?;
    assert!(kernel.settlement_observer().is_none());
    let original = kernel.authority_snapshot();
    let candidate = make_config();
    let replacement = receipt_pin(&candidate.authorities);
    assert_ne!(receipt_pin(original.authorities()), replacement);
    let published = reload(&kernel, &original, &candidate)?;
    assert!(Arc::ptr_eq(&kernel.authority_snapshot(), &published));
    assert_eq!(published.generation(), original.generation() + 1);
    assert_eq!(receipt_pin(published.authorities()), replacement);
    Ok(())
}
