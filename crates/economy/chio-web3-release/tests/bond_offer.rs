//! Bond offers bind a particular operator and a recorded one-time key to every vault term.
#![forbid(unsafe_code)]

#[path = "support/bond.rs"]
mod support;

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use alloy_primitives::{Address, B256, U256};
use chio_core_types::{
    verify_wrapped, verify_wrapper, AuthorityRole, CanonicalBytes, DisjointRoleKeys, Keypair,
    RoleSigner, SigningWrapper,
};
use chio_lms::{
    derive_release_key, CommitOutcome, IssuedKey, KeyState, KeyTag, LmotsSignature, LmsError,
    MasterId, OneTimeSigner, OneTimeStateStore, ReleaseKeyContext, ReleasePurpose, StoreError,
};
use chio_web3_release::{
    issue_bond_offer, verify_bond_offer, ReleaseError, SignedBondReleaseKeyOffer,
    BOND_RELEASE_KEY_OFFER_SCHEMA,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use support::{Fixture, TestResult, ISSUED_AT, NONCE};

#[test]
fn issued_offer_verifies_and_yields_the_requested_terms() -> TestResult {
    let f = Fixture::new(0x81)?;
    let (signed, verified) = f.offered(NONCE)?;
    let request = &f.request;
    let expected_context = ReleaseKeyContext {
        purpose: ReleasePurpose::Bond,
        chain_id: U256::from(request.chain_id).to_be_bytes::<32>(),
        contract: request.vault_contract.into_array(),
        subject: request.bond_id.0,
        party: request.principal.into_array(),
        nonce: NONCE,
    };
    let key = derive_release_key(&f.master, &expected_context)?.public_key();
    assert_eq!(verified.key_context(), expected_context);
    assert_eq!(verified.release_key(), key);
    assert_eq!(key.q(), 0);
    assert_eq!(f.store.state(&f.tag(&verified))?, Some(KeyState::Issued));

    let body = &signed.body;
    assert_eq!(signed.signer, f.public.id());
    assert_eq!(body.operator_key_id, f.public.id());
    assert_eq!(body.schema, "chio.web3-bond-release-key-offer.v1");
    assert_eq!(body.chain_id, "eip155:31337");
    assert_eq!(body.vault_contract, format!("0x{}", "ab".repeat(20)));
    assert_eq!(body.bond_id, format!("0x{}", "bc".repeat(32)));
    assert_eq!(body.facility_id, format!("0x{}", "cd".repeat(32)));
    assert_eq!(body.principal, format!("0x{}", "de".repeat(20)));
    assert_eq!(body.token, format!("0x{}", "ef".repeat(20)));
    assert_eq!(body.collateral_amount, "1000");
    assert_eq!(body.reserve_requirement_amount, "250");
    assert_eq!(body.reserve_requirement_ratio_bps, 2_500);
    assert_eq!(body.expires_at, request.expires_at);
    assert_eq!(body.issued_at, ISSUED_AT);
    assert_eq!(body.derivation_nonce, format!("0x{}", hex::encode(NONCE)));
    assert_eq!(
        body.release_key_identifier,
        hex::encode(key.identifier().as_bytes())
    );
    assert_eq!(body.release_key, format!("0x{}", hex::encode(key.k())));

    let terms = verified.terms();
    assert_eq!(terms.bondId, request.bond_id);
    assert_eq!(terms.facilityId, request.facility_id);
    assert_eq!(terms.principal, request.principal);
    assert_eq!(terms.token, request.token);
    assert_eq!(terms.collateralAmount, request.collateral_amount);
    assert_eq!(
        terms.reserveRequirementAmount,
        request.reserve_requirement_amount
    );
    assert_eq!(terms.expiresAt, U256::from(request.expires_at));
    assert_eq!(
        terms.reserveRequirementRatioBps,
        request.reserve_requirement_ratio_bps
    );
    assert_eq!(terms.operatorKeyId.0, *f.public.id().as_bytes());
    assert_eq!(terms.releaseKeyIdentifier.0, *key.identifier().as_bytes());
    assert_eq!(terms.releaseKey.0, *key.k());
    assert_eq!(terms.releaseKeyOfferDigest.0, verified.offer_digest());
    verified.ensure_matches_chain(&terms, request.collateral_amount)?;
    Ok(())
}

#[test]
fn offer_digest_is_the_sha256_of_the_152_byte_wrapper() -> TestResult {
    let f = Fixture::new(0x82)?;
    let (signed, verified) = f.offered(NONCE)?;
    let canonical = CanonicalBytes::from_serializable(&signed.body)?;
    let wrapper = SigningWrapper::new(BOND_RELEASE_KEY_OFFER_SCHEMA, &canonical)?;
    assert_eq!(wrapper.as_bytes().len(), 152);
    verify_wrapper(&f.public, &wrapper, &signed.signature)?;
    let expected: [u8; 32] = Sha256::digest(wrapper.as_bytes()).into();
    assert_eq!(verified.offer_digest(), expected);
    assert_eq!(verified.terms().releaseKeyOfferDigest.0, expected);
    Ok(())
}

#[test]
fn offer_from_a_key_outside_the_resolver_is_refused() -> TestResult {
    let f = Fixture::new(0x83)?;
    let (signed, _) = f.offered(NONCE)?;
    let other = Keypair::from_seed(&[0x48; 32]).public_key();
    let keys = DisjointRoleKeys::from_pins([(AuthorityRole::Subject, other)])?;
    assert!(matches!(
        verify_bond_offer(&keys, &f.public.id(), &signed),
        Err(ReleaseError::UnknownOperatorKey)
    ));
    Ok(())
}

#[test]
fn offer_signed_under_a_non_subject_role_is_refused() -> TestResult {
    let f = Fixture::new(0x84)?;
    let (signed, _) = f.offered(NONCE)?;
    let keys = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, f.public.clone())])?;
    assert!(matches!(
        verify_bond_offer(&keys, &f.public.id(), &signed),
        Err(ReleaseError::UnknownOperatorKey)
    ));
    let refusing = RefusingStore::new(&f);
    let signer = OneTimeSigner::new(&f.master, &refusing)?;
    let receipt = RoleSigner::new(
        AuthorityRole::Receipt,
        Arc::new(Keypair::from_seed(&[0x49; 32])),
    );
    assert!(matches!(
        issue_bond_offer(&receipt, &signer, &f.request, [0xae; 32], ISSUED_AT),
        Err(ReleaseError::WrongRole)
    ));
    assert_eq!(refusing.attempts.load(Ordering::Relaxed), 0);
    Ok(())
}

#[test]
fn signer_that_differs_from_operator_key_id_is_refused() -> TestResult {
    let f = Fixture::new(0x85)?;
    let (mut signed, _) = f.offered(NONCE)?;
    let other = Keypair::from_seed(&[0x48; 32]).public_key();
    let keys = DisjointRoleKeys::from_pins([
        (AuthorityRole::Subject, f.public.clone()),
        (AuthorityRole::Subject, other.clone()),
    ])?;
    signed.signer = other.id();
    // The outer signer agrees with the caller, but disagrees with the signed body.
    assert!(matches!(
        verify_bond_offer(&keys, &other.id(), &signed),
        Err(ReleaseError::OperatorKeyMismatch)
    ));
    Ok(())
}

#[test]
fn bond_offer_from_a_different_valid_subject_key_is_refused() -> TestResult {
    let f = Fixture::new(0x86)?;
    let second = Keypair::from_seed(&[0x48; 32]);
    let public = second.public_key();
    let keys = DisjointRoleKeys::from_pins([
        (AuthorityRole::Subject, f.public.clone()),
        (AuthorityRole::Subject, public.clone()),
    ])?;
    let operator = RoleSigner::new(AuthorityRole::Subject, Arc::new(second));
    let signed = issue_bond_offer(&operator, &f.signer()?, &f.request, NONCE, ISSUED_AT)?;
    assert_eq!(signed.signer, public.id());
    assert_eq!(signed.body.operator_key_id, public.id());
    verify_bond_offer(&keys, &public.id(), &signed)?;
    assert!(matches!(
        verify_bond_offer(&keys, &f.public.id(), &signed),
        Err(ReleaseError::OperatorKeyMismatch)
    ));
    Ok(())
}

#[test]
fn each_changed_body_field_breaks_the_signature() -> TestResult {
    let f = Fixture::new(0x87)?;
    let (signed, _) = f.offered(NONCE)?;
    verify_wrapped(
        &f.public,
        BOND_RELEASE_KEY_OFFER_SCHEMA,
        &signed.body,
        &signed.signature,
    )?;
    macro_rules! changed {
        ($field:ident, $value:expr, $error:pat) => {{
            let mut changed = signed.clone();
            changed.body.$field = $value;
            assert!(
                verify_wrapped(
                    &f.public,
                    BOND_RELEASE_KEY_OFFER_SCHEMA,
                    &changed.body,
                    &changed.signature
                )
                .is_err(),
                stringify!($field)
            );
            assert!(
                matches!(
                    verify_bond_offer(&f.keys, &f.public.id(), &changed),
                    Err($error)
                ),
                stringify!($field)
            );
        }};
        ($field:ident, $value:expr) => {
            changed!($field, $value, ReleaseError::SignatureRejected)
        };
    }
    changed!(
        schema,
        "chio.web3-escrow-release-key-offer.v1".into(),
        ReleaseError::WrongSchema
    );
    changed!(chain_id, "eip155:1".into());
    changed!(vault_contract, format!("0x{}", "af".repeat(20)));
    changed!(bond_id, format!("0x{}", "af".repeat(32)));
    changed!(facility_id, format!("0x{}", "af".repeat(32)));
    changed!(principal, format!("0x{}", "af".repeat(20)));
    changed!(token, format!("0x{}", "af".repeat(20)));
    changed!(collateral_amount, "1001".into());
    changed!(reserve_requirement_amount, "251".into());
    changed!(expires_at, 1_800_000_601);
    changed!(reserve_requirement_ratio_bps, 2_501);
    changed!(
        operator_key_id,
        Keypair::from_seed(&[0x48; 32]).public_key().id(),
        ReleaseError::OperatorKeyMismatch
    );
    changed!(release_key_identifier, "af".repeat(16));
    changed!(release_key, format!("0x{}", "af".repeat(32)));
    changed!(derivation_nonce, format!("0x{}", "af".repeat(32)));
    changed!(issued_at, 1_800_000_001);
    Ok(())
}

#[test]
fn wrong_schema_string_is_refused() -> TestResult {
    let f = Fixture::new(0x88)?;
    let (mut signed, _) = f.offered(NONCE)?;
    signed.body.schema.push(' ');
    assert!(matches!(
        verify_bond_offer(&f.keys, &f.public.id(), &signed),
        Err(ReleaseError::WrongSchema)
    ));
    Ok(())
}

#[test]
fn unknown_body_member_is_refused() -> TestResult {
    let f = Fixture::new(0x89)?;
    let (signed, _) = f.offered(NONCE)?;
    let wire = serde_json::to_string(&signed)?;
    let decoded = serde_json::from_str::<SignedBondReleaseKeyOffer>(&wire)?;
    assert_eq!(decoded, signed);
    verify_bond_offer(&f.keys, &f.public.id(), &decoded)?;

    let mut outer = serde_json::to_value(&signed)?;
    outer
        .as_object_mut()
        .ok_or("envelope")?
        .insert("extra".into(), json!(null));
    assert!(serde_json::from_value::<SignedBondReleaseKeyOffer>(outer).is_err());
    let mut inner = serde_json::to_value(&signed)?;
    inner
        .get_mut("body")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or("body")?
        .insert("extra".into(), json!(null));
    assert!(serde_json::from_value::<SignedBondReleaseKeyOffer>(inner).is_err());
    Ok(())
}

#[test]
fn duplicate_fields_and_positional_offers_are_refused() -> TestResult {
    let f = Fixture::new(0x8a)?;
    let (signed, _) = f.offered(NONCE)?;
    let wire = serde_json::to_string(&signed)?;
    // Keep the raw text. A JSON map would erase duplicate identical members.
    for (name, value) in [
        ("signer", serde_json::to_string(&signed.signer)?),
        (
            "collateral_amount",
            serde_json::to_string(&signed.body.collateral_amount)?,
        ),
    ] {
        let pair = format!("\"{name}\":{value}");
        let duplicated = wire.replacen(&pair, &format!("{pair},{pair}"), 1);
        assert_ne!(duplicated, wire);
        assert!(serde_json::from_str::<SignedBondReleaseKeyOffer>(&duplicated).is_err());
    }
    let b = &signed.body;
    let outer = json!([b, signed.signer, signed.signature]);
    assert!(serde_json::from_value::<SignedBondReleaseKeyOffer>(outer).is_err());
    let body = json!([
        b.schema,
        b.chain_id,
        b.vault_contract,
        b.bond_id,
        b.facility_id,
        b.principal,
        b.token,
        b.collateral_amount,
        b.reserve_requirement_amount,
        b.expires_at,
        b.reserve_requirement_ratio_bps,
        b.operator_key_id,
        b.release_key_identifier,
        b.release_key,
        b.derivation_nonce,
        b.issued_at
    ]);
    let inner = json!({"body": body, "signer": signed.signer, "signature": signed.signature});
    assert!(serde_json::from_value::<SignedBondReleaseKeyOffer>(inner).is_err());
    Ok(())
}

struct RefusingStore {
    master: MasterId,
    attempts: AtomicUsize,
}

impl RefusingStore {
    fn new(f: &Fixture) -> Self {
        Self {
            master: f.master.id(),
            attempts: AtomicUsize::new(0),
        }
    }
}

impl OneTimeStateStore for RefusingStore {
    fn master(&self) -> Result<MasterId, StoreError> {
        Ok(self.master)
    }
    fn issue(&self, _: &IssuedKey) -> Result<(), StoreError> {
        self.attempts.fetch_add(1, Ordering::Relaxed);
        Err(StoreError::Corrupt("injected issue refusal"))
    }
    fn state(&self, _: &KeyTag) -> Result<Option<KeyState>, StoreError> {
        Err(StoreError::Corrupt("unexpected state lookup"))
    }
    fn commit(
        &self,
        _: &KeyTag,
        _: &[u8; 32],
        _: &LmotsSignature,
    ) -> Result<CommitOutcome, StoreError> {
        Err(StoreError::Corrupt("unexpected commit"))
    }
}

#[test]
fn issue_refuses_bad_requests() -> TestResult {
    let f = Fixture::new(0x8b)?;
    let store = RefusingStore::new(&f);
    let one_time = OneTimeSigner::new(&f.master, &store)?;
    macro_rules! refused {
        ($field:ident, $value:expr) => {{
            let mut request = f.request.clone();
            request.$field = $value;
            assert!(matches!(
                issue_bond_offer(&f.operator, &one_time, &request, NONCE, ISSUED_AT),
                Err(ReleaseError::InvalidField(field)) if field == stringify!($field)
            ), stringify!($field));
            assert_eq!(store.attempts.load(Ordering::Relaxed), 0);
        }};
    }
    refused!(vault_contract, Address::ZERO);
    refused!(principal, Address::ZERO);
    refused!(token, Address::ZERO);
    refused!(bond_id, B256::ZERO);
    refused!(facility_id, B256::ZERO);
    refused!(collateral_amount, U256::ZERO);
    refused!(expires_at, ISSUED_AT);
    refused!(expires_at, ISSUED_AT - 1);
    Ok(())
}

#[test]
fn issue_records_the_key_before_returning() -> TestResult {
    let f = Fixture::new(0x8c)?;
    let store = RefusingStore::new(&f);
    let signer = OneTimeSigner::new(&f.master, &store)?;
    assert!(matches!(
        issue_bond_offer(&f.operator, &signer, &f.request, NONCE, ISSUED_AT),
        Err(ReleaseError::Lms(LmsError::Store(StoreError::Corrupt(
            "injected issue refusal"
        ))))
    ));
    assert_eq!(store.attempts.load(Ordering::Relaxed), 1);
    let (_, verified) = f.offered(NONCE)?;
    assert_eq!(f.store.state(&f.tag(&verified))?, Some(KeyState::Issued));
    Ok(())
}

#[test]
fn two_nonces_give_two_unrelated_release_keys() -> TestResult {
    let f = Fixture::new(0x8d)?;
    let (_, a) = f.offered(NONCE)?;
    let (_, b) = f.offered([0xae; 32])?;
    assert_ne!(a.release_key().identifier(), b.release_key().identifier());
    assert_ne!(a.release_key().k(), b.release_key().k());
    assert_ne!(a.offer_digest(), b.offer_digest());
    assert_ne!(a.vault_id(), b.vault_id());
    for offer in [&a, &b] {
        assert_eq!(f.store.state(&f.tag(offer))?, Some(KeyState::Issued));
    }
    Ok(())
}

#[test]
fn ensure_matches_chain_refuses_any_differing_term_and_a_short_deposit() -> TestResult {
    let f = Fixture::new(0x8e)?;
    let (_, offer) = f.offered(NONCE)?;
    let locked = f.request.collateral_amount;
    offer.ensure_matches_chain(&offer.terms(), locked)?;
    macro_rules! differs {
        ($field:ident, $value:expr) => {{
            let mut terms = offer.terms();
            terms.$field = $value;
            assert!(
                matches!(
                    offer.ensure_matches_chain(&terms, locked),
                    Err(ReleaseError::ChainMismatch)
                ),
                stringify!($field)
            );
        }};
    }
    differs!(bondId, f.request.facility_id);
    differs!(facilityId, f.request.bond_id);
    differs!(principal, f.request.token);
    differs!(token, f.request.principal);
    differs!(collateralAmount, U256::from(999));
    differs!(reserveRequirementAmount, U256::from(251));
    differs!(expiresAt, U256::from(1_800_000_601));
    differs!(reserveRequirementRatioBps, 2_501);
    differs!(operatorKeyId, f.request.bond_id);
    differs!(releaseKeyIdentifier, [0x4c; 16].into());
    differs!(releaseKey, f.request.facility_id);
    differs!(releaseKeyOfferDigest, f.request.bond_id);
    for amount in [U256::from(999), U256::from(1_001)] {
        assert!(matches!(
            offer.ensure_matches_chain(&offer.terms(), amount),
            Err(ReleaseError::ChainMismatch)
        ));
    }
    Ok(())
}

#[test]
fn zero_chain_number_and_zero_reserve_metadata_round_trip() -> TestResult {
    let mut f = Fixture::new(0x8f)?;
    f.request.chain_id = 0;
    f.request.reserve_requirement_amount = U256::ZERO;
    f.request.reserve_requirement_ratio_bps = 0;
    let (signed, offer) = f.offered(NONCE)?;
    assert_eq!(signed.body.chain_id, "eip155:0");
    assert_eq!(offer.key_context().chain_id, [0; 32]);
    assert_eq!(offer.terms().reserveRequirementAmount, U256::ZERO);
    assert_eq!(offer.terms().reserveRequirementRatioBps, 0);
    Ok(())
}

#[test]
fn malformed_text_is_refused_before_resolving_an_operator() -> TestResult {
    use chio_core_types::{KeyId, PublicKey, RoleKeyResolver};

    struct Lookups(AtomicUsize);
    impl RoleKeyResolver for Lookups {
        fn resolve(&self, _: AuthorityRole, _: &KeyId) -> Option<PublicKey> {
            self.0.fetch_add(1, Ordering::Relaxed);
            None
        }
    }
    let f = Fixture::new(0x90)?;
    let (signed, _) = f.offered(NONCE)?;
    let lookups = Lookups(AtomicUsize::new(0));
    macro_rules! malformed {
        ($field:ident, $value:expr) => {{
            let mut changed = signed.clone();
            changed.body.$field = $value;
            assert!(
                matches!(
                    verify_bond_offer(&lookups, &f.public.id(), &changed),
                    Err(ReleaseError::Encoding)
                ),
                stringify!($field)
            );
            assert_eq!(lookups.0.load(Ordering::Relaxed), 0);
        }};
    }
    malformed!(chain_id, "eip155:031337".into());
    malformed!(collateral_amount, "01000".into());
    malformed!(
        release_key_identifier,
        format!("0x{}", signed.body.release_key_identifier)
    );
    malformed!(derivation_nonce, "ad".repeat(32));
    assert!(matches!(
        verify_bond_offer(&lookups, &f.public.id(), &signed),
        Err(ReleaseError::UnknownOperatorKey)
    ));
    assert_eq!(lookups.0.load(Ordering::Relaxed), 1);
    Ok(())
}
