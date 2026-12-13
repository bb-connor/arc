use super::*;
use crate::kernel::authorities::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesError, KernelAuthoritiesSpec,
};
use chio_core_types::crypto::{KeySet, Keypair, RoleSigner, Signer};
use std::collections::BTreeMap;
use std::sync::Arc;

const ORIGIN: &str = "kernel.org-a";
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn public(seed: u8) -> PublicKey {
    Keypair::from_seed(&[seed; 32]).public_key()
}

fn peer() -> FederationPeer {
    FederationPeer {
        kernel_id: ORIGIN.into(),
        public_key: public(5),
        conformance_tier: Default::default(),
        established_at: 10,
        rotation_due: 100,
        capabilities: chio_core::capability::features::CapabilityNegotiation::v1_default(),
        ladder_manifest_ref: None,
    }
}

fn slots(receipt: u8, local: Option<u8>) -> TestResult<KernelAuthorities> {
    let signer = |role, seed| RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32])));
    Ok(KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: signer(AuthorityRole::Receipt, receipt),
            dispatch: signer(AuthorityRole::Dispatch, 2),
            capability: signer(AuthorityRole::Capability, 3),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: local.map(|seed| signer(AuthorityRole::ExemptDsse, seed)),
        },
        if local.is_some() {
            AuthorityProfile::Federated
        } else {
            AuthorityProfile::Local
        },
    )?)
}

fn pins(remote: u8) -> TestResult<BTreeMap<AuthorityRole, KeySet>> {
    Ok(BTreeMap::from([
        (
            AuthorityRole::FederationIdentity,
            KeySet::from_untrusted_keys([public(5)])?,
        ),
        (
            AuthorityRole::ExemptDsse,
            KeySet::from_untrusted_keys([public(remote)])?,
        ),
    ]))
}

fn snapshot(receipt: u8, local: u8, remote: u8) -> TestResult<KernelAuthoritySnapshot> {
    let enrolled = slots(receipt, Some(local))?.with_federation_peer(
        ORIGIN.into(),
        public(5),
        public(remote),
    )?;
    Ok(KernelAuthoritySnapshot::new(
        Arc::new(enrolled),
        &pins(remote)?,
        &KeySet::default(),
    )?)
}

#[test]
fn federation_cosign_without_exempt_dsse_slot_is_refused() -> TestResult {
    let local = slots(1, None)?;
    assert!(matches!(
        slots(1, None)?.with_federation_peer(ORIGIN.into(), public(5), public(6)),
        Err(KernelAuthoritiesError::MissingSlot {
            role: AuthorityRole::ExemptDsse
        })
    ));
    let selected = KernelAuthoritySnapshot::new(Arc::new(local), &pins(6)?, &KeySet::default())?;
    assert!(matches!(
        FederationAuthority::request(&selected).signing_keys(&selected, &peer()),
        Err(KernelError::FederationCosignUnavailable)
    ));
    Ok(())
}

#[test]
fn federation_cosign_uses_exempt_dsse_not_receipt_key() -> TestResult {
    let selected = snapshot(1, 4, 6)?;
    let authority = FederationAuthority::request(&selected);
    let host = authority.signing_keys(&selected, &peer())?;
    assert_eq!(host.dsse.role(), AuthorityRole::ExemptDsse);
    assert!(same_key(&host.dsse.public_key()?, &public(4)));
    assert!(same_key(host.receipt, &public(1)));
    assert!(same_key(authority.keys(&peer())?.remote, &public(6)));
    Ok(())
}

#[test]
fn verification_history_and_handshake_do_not_enroll_a_peer() -> TestResult {
    let unbound =
        KernelAuthoritySnapshot::new(Arc::new(slots(1, Some(4))?), &pins(6)?, &KeySet::default())?;
    assert!(FederationAuthority::request(&unbound)
        .keys(&peer())
        .is_err());
    let selected = snapshot(1, 4, 6)?;
    let authority = FederationAuthority::request(&selected);
    let mut changed = peer();
    changed.kernel_id = "other".into();
    assert!(authority.keys(&changed).is_err());
    changed = peer();
    changed.public_key = public(6);
    assert!(authority.keys(&changed).is_err());
    Ok(())
}

#[test]
fn peer_pins_are_disjoint_and_role_checked_on_install_and_reload() -> TestResult {
    for duplicate in [1, 2, 3, 4, 5] {
        assert!(slots(1, Some(4))?
            .with_federation_peer(ORIGIN.into(), public(5), public(duplicate))
            .is_err());
    }
    let enrolled = || -> TestResult<KernelAuthorities> {
        Ok(slots(1, Some(4))?.with_federation_peer(ORIGIN.into(), public(5), public(6))?)
    };
    let configured = enrolled()?;
    assert!(configured
        .with_federation_peer(ORIGIN.into(), public(7), public(8))
        .is_err());
    let configured = enrolled()?;
    assert!(configured
        .with_federation_peer("other".into(), public(7), public(6))
        .is_err());
    let installed = Arc::new(enrolled()?);
    let current = KernelAuthoritySnapshot::new(installed.clone(), &pins(6)?, &KeySet::default())?;
    for missing in [AuthorityRole::FederationIdentity, AuthorityRole::ExemptDsse] {
        let mut remaining = pins(6)?;
        remaining.remove(&missing);
        assert!(current
            .next(installed.clone(), &remaining, &KeySet::default())
            .is_err());
    }
    let reversed = BTreeMap::from([
        (
            AuthorityRole::FederationIdentity,
            KeySet::from_untrusted_keys([public(6)])?,
        ),
        (
            AuthorityRole::ExemptDsse,
            KeySet::from_untrusted_keys([public(5)])?,
        ),
    ]);
    assert!(KernelAuthoritySnapshot::new(installed, &reversed, &KeySet::default()).is_err());
    assert!(FederationAuthority::request(&current).keys(&peer()).is_ok());
    Ok(())
}

#[test]
fn retained_participants_cannot_follow_a_changed_signing_selection() -> TestResult {
    let original = snapshot(1, 4, 6)?;
    let authority = FederationAuthority::request(&original);
    for replacement in [snapshot(7, 4, 6)?, snapshot(1, 7, 6)?, snapshot(1, 4, 7)?] {
        assert!(authority.signing_keys(&replacement, &peer()).is_err());
    }
    assert!(authority.signing_keys(&original, &peer()).is_ok());
    Ok(())
}
