//! Installation must freeze distinct identities before any kernel signing.
use super::{
    AuthorityProfile as Profile, AuthoritySeedSource, KernelAuthorities as Authorities,
    KernelAuthoritiesError as BuildError, KernelAuthoritiesSpec as Spec, LocalRootSeed,
    SeedSourceError,
};
use chio_core_types::crypto::{
    sign_wrapped, AuthorityRole as Role, Keypair, PublicKey, RoleSigner, Signer, SigningMessage,
    SigningOutcome,
};
use chio_core_types::error::Error;
use hkdf::Hkdf;
use sha2::Sha512;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;
use zeroize::Zeroizing;

const SLOTS: [Role; 6] = [
    Role::Receipt,
    Role::Dispatch,
    Role::Capability,
    Role::Checkpoint,
    Role::FindingPool,
    Role::ExemptDsse,
];

fn seed(role: Role) -> [u8; 32] {
    [match role {
        Role::Receipt => 11,
        Role::Dispatch => 12,
        Role::Capability => 13,
        Role::Checkpoint => 14,
        Role::FindingPool => 15,
        Role::ExemptDsse => 16,
        _ => panic!("unexpected slot {role:?}"),
    }; 32]
}

struct Probe {
    key: Keypair,
    reads: AtomicUsize,
    signatures: AtomicUsize,
    unavailable: AtomicBool,
    rotated: AtomicBool,
}

impl Probe {
    fn new(role: Role) -> Arc<Self> {
        Arc::new(Self {
            key: Keypair::from_seed(&seed(role)),
            reads: AtomicUsize::new(0),
            signatures: AtomicUsize::new(0),
            unavailable: AtomicBool::new(false),
            rotated: AtomicBool::new(false),
        })
    }
}

impl Signer for Probe {
    fn public_key(&self) -> Result<PublicKey, Error> {
        self.reads.fetch_add(1, SeqCst);
        if self.unavailable.load(SeqCst) {
            return Err(Error::InvalidPublicKey("offline".into()));
        }
        if self.rotated.load(SeqCst) {
            return Ok(Keypair::from_seed(&[97; 32]).public_key());
        }
        Ok(self.key.public_key())
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome, Error> {
        self.signatures.fetch_add(1, SeqCst);
        if self.rotated.load(SeqCst) {
            return Signer::sign(&Keypair::from_seed(&[97; 32]), message);
        }
        Signer::sign(&self.key, message)
    }
}

type Probes = [Arc<Probe>; 6];

fn spec_with(mut signer: impl FnMut(Role) -> RoleSigner) -> Spec {
    Spec {
        receipt: signer(Role::Receipt),
        dispatch: signer(Role::Dispatch),
        capability: signer(Role::Capability),
        checkpoint: Some(signer(Role::Checkpoint)),
        finding_pool: Some(signer(Role::FindingPool)),
        exempt_dsse: Some(signer(Role::ExemptDsse)),
    }
}

fn probe(probes: &Probes, slot: Role) -> Arc<Probe> {
    let index = SLOTS
        .iter()
        .position(|role| *role == slot)
        .unwrap_or_else(|| panic!("unexpected slot {slot:?}"));
    probes[index].clone()
}

fn spec(probes: &Probes) -> Spec {
    spec_with(|slot| RoleSigner::new(slot, probe(probes, slot)))
}

#[test]
fn one_key_in_two_roles_is_refused_at_install() {
    let probes = SLOTS.map(Probe::new);
    let mut pairs = 0;
    for (index, first) in SLOTS.into_iter().enumerate() {
        for second in SLOTS.into_iter().skip(index + 1) {
            // Independently constructed backends with identical seed material.
            let candidate = spec_with(|slot| {
                let backend = if slot == second {
                    Probe::new(first)
                } else {
                    probe(&probes, slot)
                };
                RoleSigner::new(slot, backend)
            });
            assert!(
                matches!(
                    Authorities::new(candidate, Profile::All),
                    Err(BuildError::KeyInTwoRoles { first: a, second: b }) if (a, b) == (first, second)
                ),
                "{first:?} and {second:?}"
            );
            pairs += 1;
        }
    }
    assert_eq!(pairs, 15);
}

#[test]
fn slot_with_wrong_role_is_refused() {
    let probes = SLOTS.map(Probe::new);
    for wrong_slot in SLOTS {
        for wrong_role in SLOTS.into_iter().filter(|role| *role != wrong_slot) {
            let candidate = spec_with(|slot| {
                let role = if slot == wrong_slot { wrong_role } else { slot };
                RoleSigner::new(role, probe(&probes, slot))
            });
            assert!(
                matches!(
                    Authorities::new(candidate, Profile::All),
                    Err(BuildError::SlotRoleMismatch { slot, role }) if (slot, role) == (wrong_slot, wrong_role)
                ),
                "{wrong_slot:?} received {wrong_role:?}"
            );
        }
    }
    for backend in probes {
        assert_eq!(backend.reads.load(SeqCst), 0);
        assert_eq!(backend.signatures.load(SeqCst), 0);
    }
}

#[test]
fn unavailable_signer_never_falls_back_to_another_slot() {
    let probes = SLOTS.map(Probe::new);
    for unavailable in SLOTS {
        let backend = probe(&probes, unavailable);
        backend.unavailable.store(true, SeqCst);
        assert!(matches!(
            Authorities::new(spec(&probes), Profile::All),
            Err(BuildError::SignerUnavailable { role }) if role == unavailable
        ));
        backend.unavailable.store(false, SeqCst);
    }
}

#[test]
fn missing_checkpoint_slot_with_batching_is_refused() {
    let probes = SLOTS.map(Probe::new);
    for (profile, missing) in [
        (Profile::Checkpointing, Role::Checkpoint),
        (Profile::FindingMarket, Role::FindingPool),
        (Profile::Federated, Role::ExemptDsse),
    ] {
        let mut candidate = spec(&probes);
        candidate.checkpoint = None;
        candidate.finding_pool = None;
        candidate.exempt_dsse = None;
        assert!(
            matches!(Authorities::new(candidate, profile), Err(BuildError::MissingSlot { role }) if role == missing)
        );
    }
}

#[test]
fn installed_identities_need_only_one_backend_read() -> Result<(), BuildError> {
    let probes = SLOTS.map(Probe::new);
    let installed = Authorities::new(spec(&probes), Profile::All)?;
    for backend in &probes {
        assert_eq!(backend.reads.load(SeqCst), 1);
        backend.unavailable.store(true, SeqCst);
    }
    for _ in 0..2 {
        assert_eq!(installed.slot_keys().count(), 6);
        for slot in SLOTS {
            let expected = probe(&probes, slot).key.public_key();
            assert_eq!(installed.key_id(slot), Some(expected.id()));
            assert!(installed
                .slot_keys()
                .any(|(role, key)| role == slot && *key == expected));
            let matches_pin = match slot {
                Role::Receipt => installed
                    .receipt()?
                    .public_key()
                    .is_ok_and(|key| key == expected),
                Role::Checkpoint => installed
                    .checkpoint()?
                    .is_some_and(|signer| signer.public_key().is_ok_and(|key| key == expected)),
                Role::Dispatch => installed
                    .dispatch()
                    .public_key()
                    .is_ok_and(|key| key == expected),
                Role::Capability => installed
                    .capability()
                    .public_key()
                    .is_ok_and(|key| key == expected),
                Role::FindingPool => installed
                    .finding_pool()
                    .is_some_and(|signer| signer.public_key().is_ok_and(|key| key == expected)),
                Role::ExemptDsse => installed
                    .exempt_dsse()
                    .is_some_and(|signer| signer.public_key().is_ok_and(|key| key == expected)),
                _ => false,
            };
            assert!(matches_pin, "{slot:?}");
        }
        assert_eq!(installed.key_id(Role::Subject), None);
        assert!(!format!("{installed:?}").is_empty());
    }
    for backend in probes {
        assert_eq!(backend.reads.load(SeqCst), 1);
        assert_eq!(backend.signatures.load(SeqCst), 0);
    }
    Ok(())
}

#[test]
fn role_signer_refuses_schema_of_other_role_in_kernel_path() -> Result<(), BuildError> {
    let probes = SLOTS.map(Probe::new);
    let installed = Authorities::new(spec(&probes), Profile::All)?;
    let backend = probe(&probes, Role::Dispatch);
    let body = serde_json::json!({"test": "role boundary"});
    assert!(matches!(
        sign_wrapped(installed.dispatch(), "chio.receipt.v1", &body),
        Err(Error::RoleRefusedSchema {
            role: Role::Dispatch
        })
    ));
    assert_eq!(backend.signatures.load(SeqCst), 0);
    assert_eq!(backend.reads.load(SeqCst), 1);
    let current = sign_wrapped(installed.dispatch(), "chio.execution_nonce.v1", &body);
    assert!(current.is_ok_and(|(outcome, _)| outcome.public_key == backend.key.public_key()));
    assert_eq!(backend.signatures.load(SeqCst), 1);
    // A replacement may pass the backend’s own post-sign check. It must
    // still fail against the identity selected at installation.
    backend.rotated.store(true, SeqCst);
    assert!(matches!(
        sign_wrapped(installed.dispatch(), "chio.execution_nonce.v1", &body),
        Err(Error::SignerKeyMismatch)
    ));
    assert_eq!(
        installed.key_id(Role::Dispatch),
        Some(backend.key.public_key().id())
    );
    Ok(())
}

#[derive(Default)]
struct Source {
    reads: std::cell::RefCell<Vec<Role>>,
    missing: Option<Role>,
    broken: Option<Role>,
    duplicate_capability: bool,
}

impl AuthoritySeedSource for Source {
    fn seed(&self, role: Role) -> Result<Option<Zeroizing<[u8; 32]>>, SeedSourceError> {
        self.reads.borrow_mut().push(role);
        if self.missing == Some(role) {
            return Ok(None);
        }
        if self.broken == Some(role) {
            return Err(SeedSourceError);
        }
        let material = if self.duplicate_capability && role == Role::Capability {
            seed(Role::Receipt)
        } else {
            seed(role)
        };
        Ok(Some(Zeroizing::new(material)))
    }
}

#[test]
fn missing_role_seed_refuses_to_build_authorities() {
    for (index, slot) in SLOTS.into_iter().enumerate() {
        let source = Source {
            missing: Some(slot),
            ..Source::default()
        };
        assert!(matches!(
            Authorities::from_seeds(&source, Profile::All),
            Err(BuildError::MissingSeed { role }) if role == slot
        ));
        assert_eq!(source.reads.into_inner(), SLOTS[..=index]);
        let source = Source {
            broken: Some(slot),
            ..Source::default()
        };
        assert!(matches!(
            Authorities::from_seeds(&source, Profile::All),
            Err(BuildError::SeedSource { role }) if role == slot
        ));
        assert_eq!(source.reads.into_inner(), SLOTS[..=index]);
    }
    let source = Source {
        duplicate_capability: true,
        ..Source::default()
    };
    assert!(matches!(
        Authorities::from_seeds(&source, Profile::Local),
        Err(BuildError::KeyInTwoRoles {
            first: Role::Receipt,
            second: Role::Capability
        })
    ));
    assert_eq!(source.reads.into_inner(), SLOTS[..3]);
}

#[test]
fn seed_source_is_read_once_per_required_role_only() -> Result<(), BuildError> {
    use Role::{Checkpoint, ExemptDsse, FindingPool};
    let cases: [(Profile, &[Role]); 8] = [
        (Profile::Local, &[]),
        (Profile::Checkpointing, &[Checkpoint]),
        (Profile::FindingMarket, &[FindingPool]),
        (Profile::Federated, &[ExemptDsse]),
        (
            Profile::CheckpointingFindingMarket,
            &[Checkpoint, FindingPool],
        ),
        (Profile::CheckpointingFederated, &[Checkpoint, ExemptDsse]),
        (Profile::FindingMarketFederated, &[FindingPool, ExemptDsse]),
        (Profile::All, &[Checkpoint, FindingPool, ExemptDsse]),
    ];
    for (profile, extras) in cases {
        let source = Source::default();
        let installed = Authorities::from_seeds(&source, profile)?;
        let mut expected = SLOTS[..3].to_vec();
        expected.extend_from_slice(extras);
        for role in SLOTS {
            let id = expected
                .contains(&role)
                .then(|| Keypair::from_seed(&seed(role)).public_key().id());
            assert_eq!(installed.key_id(role), id);
        }
        assert_eq!(source.reads.into_inner(), expected);
    }
    Ok(())
}

#[test]
fn derive_local_gives_distinct_keys_per_role() -> Result<(), BuildError> {
    let root = LocalRootSeed::new([0x5a; 32]);
    let installed = Authorities::derive_local(&root)?;
    let other = Authorities::derive_local(&LocalRootSeed::new([0x5b; 32]))?;
    let mut ids = std::collections::HashSet::new();
    for slot in &SLOTS[..3] {
        let id = installed.key_id(*slot);
        assert!(id.is_some() && ids.insert(id));
        assert_ne!(id, other.key_id(*slot));
    }
    assert!(installed.checkpoint()?.is_none());
    assert!(installed.finding_pool().is_none());
    assert!(installed.exempt_dsse().is_none());
    Ok(())
}

#[test]
fn derive_local_is_domain_separated() -> Result<(), BuildError> {
    let input = [0x5a; 32];
    let installed = Authorities::derive_local(&LocalRootSeed::new(input))?;
    let hkdf = Hkdf::<Sha512>::new(Some(b"chio.authority-seed.v1"), &input);
    // Use literal protocol labels independent of the production role mapping.
    for (slot, label) in [
        (Role::Receipt, "receipt"),
        (Role::Dispatch, "dispatch"),
        (Role::Capability, "capability"),
    ] {
        let mut derived = Zeroizing::new([0u8; 32]);
        assert!(hkdf.expand(label.as_bytes(), derived.as_mut()).is_ok());
        let expected = Keypair::from_seed(&derived).public_key();
        assert_eq!(installed.key_id(slot), Some(expected.id()));
        assert!(installed
            .slot_keys()
            .any(|(role, key)| role == slot && *key == expected));
    }
    Ok(())
}

#[test]
fn authorities_debug_prints_no_secret() -> Result<(), BuildError> {
    use std::fmt::Write;
    let root = LocalRootSeed::new([0xa5; 32]);
    assert_eq!(format!("{root:?}"), "LocalRootSeed(..)");
    assert_eq!(format!("{root:#?}"), "LocalRootSeed(..)");
    let installed = Authorities::from_seeds(&Source::default(), Profile::All)?;
    for debug in [format!("{installed:?}"), format!("{installed:#?}")] {
        for (slot, key) in installed.slot_keys() {
            assert!(debug.contains(slot.as_str()));
            assert!(debug.contains(&key.id().to_hex()));
            assert!(!debug.contains(&key.to_text()));
            let lower = debug.to_ascii_lowercase();
            for bytes in [seed(slot).as_slice(), key.as_bytes().as_slice()] {
                let mut hex = String::new();
                for byte in bytes {
                    assert!(write!(&mut hex, "{byte:02x}").is_ok());
                }
                assert!(!lower.contains(&hex));
                assert!(!debug.contains(&format!("{bytes:?}")));
            }
        }
    }
    Ok(())
}
