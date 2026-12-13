use super::*;
use chio_core::crypto::{AuthorityRole, Keypair, RoleSigner};
use chio_kernel::{AuthorityProfile, KernelAuthoritiesError, KernelAuthoritiesSpec};

fn slots() -> Result<Arc<KernelAuthorities>, KernelAuthoritiesError> {
    let key = |n| Arc::new(Keypair::from_seed(&[n; 32]));
    Ok(Arc::new(KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: RoleSigner::new(AuthorityRole::Receipt, key(19)),
            dispatch: RoleSigner::new(AuthorityRole::Dispatch, key(20)),
            capability: RoleSigner::new(AuthorityRole::Capability, key(21)),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )?))
}

#[test]
fn equal_keys_cannot_replace_the_installed_generation() -> Result<(), Box<dyn std::error::Error>> {
    let active = slots()?;
    let selected = Installation {
        generation: 7,
        slots: active.clone(),
    };
    selected.require_current(7, &active)?;
    for generation in [6, 8] {
        assert!(matches!(
            selected.require_current(generation, &active),
            Err(AdmissionOperationStoreError::Fenced)
        ));
    }
    let rebuilt = slots()?;
    assert_eq!(
        active.key_id(AuthorityRole::Receipt),
        rebuilt.key_id(AuthorityRole::Receipt)
    );
    assert!(matches!(
        selected.require_current(7, &rebuilt),
        Err(AdmissionOperationStoreError::Fenced)
    ));
    Ok(())
}
