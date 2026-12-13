//! Reload must preserve the installed executor's independent Receipt identity.

use super::{acquire_original_use, KernelAuthoritiesError, KernelAuthoritySnapshot};
use crate::kernel::{
    settlement_test_config, ActiveResponseExecutionEvidence, ActiveResponseExecutionRequest,
    ActiveResponseExecutorAuthority, ActiveResponseExecutorAuthorityIdentity,
    ActiveResponseExecutorError, ChioKernel, KernelBuildError, KernelConfig,
};
use chio_core_types::crypto::{AuthorityRole, KeySet, Keypair, RoleKeyResolver};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Executor {
    identity: ActiveResponseExecutorAuthorityIdentity,
    reads: AtomicUsize,
}

impl ActiveResponseExecutorAuthority for Executor {
    fn identity(&self) -> ActiveResponseExecutorAuthorityIdentity {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.identity.clone()
    }

    fn ensure_ready(&self) -> Result<(), ActiveResponseExecutorError> {
        Ok(())
    }

    fn execute_active_response(
        &self,
        _: &ActiveResponseExecutionRequest,
    ) -> Result<ActiveResponseExecutionEvidence, ActiveResponseExecutorError> {
        Err(ActiveResponseExecutorError::NotReady(
            "authority reload cannot dispatch".into(),
        ))
    }
}

fn reload(
    kernel: &ChioKernel,
    original: &Arc<KernelAuthoritySnapshot>,
    config: &KernelConfig,
) -> Result<Arc<KernelAuthoritySnapshot>, KernelBuildError> {
    kernel.reload_authorities(
        original,
        Arc::clone(&config.authorities),
        &config.verify_only_keys,
        &config.capability_issuers,
        &config.capability_trust_roots,
    )
}

#[test]
fn conflicting_executor_role_rejects_reload_without_retiring_the_original() -> TestResult {
    let clock = chio_test_support::clock::clock();
    let mut kernel = ChioKernel::new_with_clock(settlement_test_config(), clock)?;
    let key = Keypair::from_seed(&[0x7a; 32]).public_key();
    let executor = Arc::new(Executor {
        identity: ActiveResponseExecutorAuthorityIdentity::new(key.clone(), 7)?,
        reads: AtomicUsize::new(0),
    });
    kernel.set_active_response_executor_authority(executor.clone())?;
    let installed_reads = executor.reads.load(Ordering::Relaxed);
    let original = kernel.authority_snapshot();
    let mut candidate = settlement_test_config();
    candidate.capability_issuers = KeySet::from_untrusted_keys([key.clone()])?;

    // The executor key is absent from the original resolver. Only the incoming
    // resolver gives it a conflicting role, even while plan execution is off.
    for role in [AuthorityRole::Capability, AuthorityRole::Subject] {
        if role == AuthorityRole::Subject {
            candidate.capability_issuers = KeySet::default();
            candidate
                .verify_only_keys
                .insert(role, KeySet::from_untrusted_keys([key.clone()])?);
        }
        assert!(original.resolve(role, &key.id()).is_none());
        assert!(matches!(
            reload(&kernel, &original, &candidate),
            Err(KernelBuildError::Authority(
                KernelAuthoritiesError::InvalidResolverKeys
            ))
        ));
        assert!(Arc::ptr_eq(&original, &kernel.authority_snapshot()));
        assert!(acquire_original_use(&original).is_some());
        assert_eq!(kernel.active_response_executor_generation_floor, 7);
        assert_eq!(
            kernel
                .active_response_executor
                .as_ref()
                .map(|installed| &installed.identity),
            Some(&executor.identity)
        );
    }

    // A verifier for this exact Receipt identity is compatible. A live reader
    // still fences the publication and the losing writer must not retry.
    candidate.verify_only_keys.clear();
    candidate.verify_only_keys.insert(
        AuthorityRole::Receipt,
        KeySet::from_untrusted_keys([key.clone()])?,
    );
    let permit = acquire_original_use(&original).ok_or("original was retired")?;
    assert!(matches!(
        reload(&kernel, &original, &candidate),
        Err(KernelBuildError::Stale)
    ));
    assert!(Arc::ptr_eq(&original, &kernel.authority_snapshot()));
    drop(permit);
    let published = reload(&kernel, &original, &candidate)?;
    assert!(Arc::ptr_eq(&published, &kernel.authority_snapshot()));
    assert_eq!(published.generation(), original.generation() + 1);
    assert!(acquire_original_use(&original).is_none());
    assert!(published
        .resolve(AuthorityRole::Receipt, &key.id())
        .is_some_and(|pin| pin.as_bytes() == key.as_bytes()));
    assert!(matches!(
        reload(&kernel, &original, &candidate),
        Err(KernelBuildError::Stale)
    ));
    assert!(Arc::ptr_eq(&published, &kernel.authority_snapshot()));
    assert_eq!(executor.reads.load(Ordering::Relaxed), installed_reads);
    Ok(())
}

#[test]
fn without_executor_reload_accepts_the_independent_issuer() -> TestResult {
    let clock = chio_test_support::clock::clock();
    let kernel = ChioKernel::new_with_clock(settlement_test_config(), clock)?;
    let original = kernel.authority_snapshot();
    let key = Keypair::from_seed(&[0x7a; 32]).public_key();
    let mut candidate = settlement_test_config();
    candidate.capability_issuers = KeySet::from_untrusted_keys([key.clone()])?;
    let published = reload(&kernel, &original, &candidate)?;
    assert!(published
        .current_capability_issuer(&key.id())
        .is_some_and(|pin| pin.as_bytes() == key.as_bytes()));
    assert!(Arc::ptr_eq(&published, &kernel.authority_snapshot()));
    Ok(())
}
