use super::{FrozenSignerMismatch, KernelAuthorities, KernelAuthoritiesError};
use crate::kernel::authorities::{AuthorityProfile, KernelAuthoritiesSpec};
use crate::kernel::key_resolver::KernelKeyResolver;
use chio_core_types::crypto::{
    AuthorityRole as Role, KeySet, Keypair, PublicKey, RoleKeyResolver, RoleSigner, Signer,
    SigningMessage, SigningOutcome,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;

const SLOTS: [Role; 6] = [
    Role::Receipt,
    Role::Dispatch,
    Role::Capability,
    Role::Checkpoint,
    Role::FindingPool,
    Role::ExemptDsse,
];
const ORIGINAL: [u8; 6] = [21, 22, 23, 24, 25, 26];

struct Backend {
    key: Keypair,
    reads: AtomicUsize,
    signs: AtomicUsize,
}

impl Signer for Backend {
    fn public_key(&self) -> chio_core_types::Result<PublicKey> {
        self.reads.fetch_add(1, SeqCst);
        Ok(self.key.public_key())
    }

    fn sign(&self, message: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
        self.signs.fetch_add(1, SeqCst);
        Signer::sign(&self.key, message)
    }
}

struct Installed {
    authorities: KernelAuthorities,
    backends: [Arc<Backend>; 6],
}

impl Installed {
    fn new(seeds: [u8; 6], profile: AuthorityProfile) -> Result<Self, KernelAuthoritiesError> {
        let backends = seeds.map(|seed| {
            Arc::new(Backend {
                key: Keypair::from_seed(&[seed; 32]),
                reads: AtomicUsize::new(0),
                signs: AtomicUsize::new(0),
            })
        });
        let slot = |index: usize| RoleSigner::new(SLOTS[index], backends[index].clone());
        let spec = KernelAuthoritiesSpec {
            receipt: slot(0),
            dispatch: slot(1),
            capability: slot(2),
            checkpoint: profile.requires(Role::Checkpoint).then(|| slot(3)),
            finding_pool: profile.requires(Role::FindingPool).then(|| slot(4)),
            exempt_dsse: profile.requires(Role::ExemptDsse).then(|| slot(5)),
        };
        let authorities = KernelAuthorities::new(spec, profile)?;
        Ok(Self {
            authorities,
            backends,
        })
    }

    fn assert_no_backend_use_after_install(&self, profile: AuthorityProfile) {
        for (role, backend) in SLOTS.into_iter().zip(&self.backends) {
            assert_eq!(
                backend.reads.load(SeqCst),
                usize::from(profile.requires(role)),
                "{role}"
            );
            assert_eq!(backend.signs.load(SeqCst), 0, "{role}");
        }
    }
}

#[test]
fn frozen_wire_keeps_only_role_and_id() -> Result<(), Box<dyn std::error::Error>> {
    let installed = Installed::new(ORIGINAL, AuthorityProfile::All)?;
    for role in SLOTS {
        let frozen = installed.authorities.freeze(role)?;
        let expected = serde_json::json!({"role": role, "key_id": frozen.key_id().to_hex()});
        assert_eq!(serde_json::to_value(frozen)?, expected);
        let receipt = super::FrozenSignerIdentityV1::deserialize_receipt(expected.clone());
        if role == Role::Receipt {
            assert_eq!(receipt?, frozen);
        } else {
            assert!(receipt.is_err());
        }
        let restored: super::FrozenSignerIdentityV1 = serde_json::from_value(expected)?;
        assert_eq!(restored, frozen);
        installed.authorities.require_frozen(&restored)?;
        assert_eq!(
            restored
                .original_receipt_key(&installed.authorities)
                .is_some(),
            role == Role::Receipt
        );
    }
    installed.assert_no_backend_use_after_install(AuthorityProfile::All);
    Ok(())
}

#[test]
fn frozen_identity_tracks_only_the_selected_role_and_key() -> Result<(), KernelAuthoritiesError> {
    let installed = Installed::new(ORIGINAL, AuthorityProfile::All)?;
    let mut changed = ORIGINAL;
    changed[0] = 31;
    let rotated = Installed::new(changed, AuthorityProfile::All)?;

    for (role, backend) in SLOTS.into_iter().zip(&installed.backends) {
        let frozen = installed.authorities.freeze(role)?;
        assert_eq!(frozen.role(), role);
        assert_eq!(frozen.key_id(), backend.key.public_key().id());
        assert_eq!(installed.authorities.require_frozen(&frozen), Ok(()));
        let current = rotated.authorities.freeze(role)?;
        assert_eq!(rotated.authorities.require_frozen(&current), Ok(()));
        if role == Role::Receipt {
            assert_ne!(current.key_id(), frozen.key_id());
            assert_eq!(
                rotated.authorities.require_frozen(&frozen),
                Err(FrozenSignerMismatch { role })
            );
        } else {
            // Independently installed backends with unchanged selected keys.
            assert_eq!(current, frozen);
            assert_eq!(rotated.authorities.require_frozen(&frozen), Ok(()));
        }
    }
    installed.assert_no_backend_use_after_install(AuthorityProfile::All);
    rotated.assert_no_backend_use_after_install(AuthorityProfile::All);
    Ok(())
}

#[test]
fn absent_profile_slots_cannot_be_frozen_or_resumed() -> Result<(), KernelAuthoritiesError> {
    let full = Installed::new(ORIGINAL, AuthorityProfile::All)?;
    let local = Installed::new(ORIGINAL, AuthorityProfile::Local)?;
    for role in [Role::Checkpoint, Role::FindingPool, Role::ExemptDsse] {
        let frozen = full.authorities.freeze(role)?;
        assert_eq!(
            local.authorities.freeze(role),
            Err(KernelAuthoritiesError::MissingSlot { role })
        );
        assert_eq!(
            local.authorities.require_frozen(&frozen),
            Err(FrozenSignerMismatch { role })
        );
    }
    for role in [Role::Receipt, Role::Dispatch, Role::Capability] {
        let frozen = full.authorities.freeze(role)?;
        assert_eq!(local.authorities.require_frozen(&frozen), Ok(()));
    }
    full.assert_no_backend_use_after_install(AuthorityProfile::All);
    local.assert_no_backend_use_after_install(AuthorityProfile::Local);
    Ok(())
}

#[test]
fn moving_an_installed_key_to_another_role_does_not_resume_work(
) -> Result<(), KernelAuthoritiesError> {
    let initial = Installed::new(ORIGINAL, AuthorityProfile::All)?;
    let mut moved = ORIGINAL;
    moved.rotate_left(1);
    let replacement = Installed::new(moved, AuthorityProfile::All)?;
    let mut new_roles = SLOTS;
    new_roles.rotate_right(1);
    for (original_role, new_role) in SLOTS.into_iter().zip(new_roles) {
        let frozen = initial.authorities.freeze(original_role)?;
        let reassigned = replacement.authorities.freeze(new_role)?;
        assert_eq!(reassigned.key_id(), frozen.key_id());
        assert_ne!(reassigned.role(), frozen.role());
        assert_eq!(
            replacement.authorities.require_frozen(&frozen),
            Err(FrozenSignerMismatch {
                role: original_role
            })
        );
        assert_eq!(replacement.authorities.require_frozen(&reassigned), Ok(()));
    }
    initial.assert_no_backend_use_after_install(AuthorityProfile::All);
    replacement.assert_no_backend_use_after_install(AuthorityProfile::All);
    Ok(())
}

#[test]
fn verify_only_keys_cannot_resume_frozen_work() -> Result<(), Box<dyn std::error::Error>> {
    let original = Installed::new(ORIGINAL, AuthorityProfile::All)?;
    let rotated = Installed::new([31, 32, 33, 34, 35, 36], AuthorityProfile::All)?;
    let mut historical = BTreeMap::new();
    for (role, backend) in SLOTS.into_iter().zip(&original.backends) {
        historical.insert(
            role,
            KeySet::from_untrusted_keys([backend.key.public_key()])?,
        );
    }
    let resolver =
        KernelKeyResolver::from_authorities(&rotated.authorities, &historical, &KeySet::default())?;
    for (role, backend) in SLOTS.into_iter().zip(&original.backends) {
        let prior = original.authorities.freeze(role)?;
        assert_eq!(
            resolver.resolve(role, &prior.key_id()),
            Some(backend.key.public_key())
        );
        assert_eq!(
            rotated.authorities.require_frozen(&prior),
            Err(FrozenSignerMismatch { role })
        );
        let current = rotated.authorities.freeze(role)?;
        assert_ne!(current.key_id(), prior.key_id());
        assert_eq!(rotated.authorities.require_frozen(&current), Ok(()));
    }
    original.assert_no_backend_use_after_install(AuthorityProfile::All);
    rotated.assert_no_backend_use_after_install(AuthorityProfile::All);
    Ok(())
}
