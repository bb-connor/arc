//! Bond settlement must match the vault's exact ABI and spend one recorded key at most once.
#![forbid(unsafe_code)]

#[path = "support/bond.rs"]
mod support;

use alloy_primitives::{keccak256, Address, B256, U256};
use alloy_sol_types::SolCall;
use chio_lms::{
    KeyState, KeyTag, LmsError, MemoryStateStore, OneTimeSigner, OneTimeStateStore,
    SqliteStateStore, SIGNATURE_LEN,
};
use chio_web3_bindings::IChioBondVault;
use chio_web3_release::{
    authorize_bond_settlement, issue_bond_offer, verify_bond_offer,
    verify_bond_settlement_authorization, BondSettlementAuthorization, ReleaseError,
    VerifiedBondOffer,
};
use sha2::{Digest, Sha256};
use support::{Fixture, TestResult, ISSUED_AT, NONCE};

fn evidence() -> B256 {
    B256::from([0x65; 32])
}

fn recipients() -> [Address; 2] {
    [Address::from([0x23; 20]), Address::from([0x12; 20])]
}

fn portions() -> [U256; 2] {
    [U256::from(27), U256::from(13)]
}

fn settle(
    signer: &OneTimeSigner<'_>,
    offer: &VerifiedBondOffer,
) -> Result<BondSettlementAuthorization, ReleaseError> {
    authorize_bond_settlement(
        signer,
        offer,
        evidence(),
        U256::from(40),
        &recipients(),
        &portions(),
    )
}

// Encode Solidity words independently of the production tuple encoder. Addresses
// are left padded, bytes16 is right padded, and a static struct is inlined.
fn address_word(address: Address) -> [u8; 32] {
    U256::from_be_slice(address.as_slice()).to_be_bytes()
}

fn vault_id(f: &Fixture, offer: &VerifiedBondOffer) -> B256 {
    let request = &f.request;
    let key = offer.release_key();
    let mut identifier = [0_u8; 32];
    identifier
        .split_at_mut(16)
        .0
        .copy_from_slice(key.identifier().as_bytes());
    let type_hash = keccak256(b"ChioBondTerms(uint256 chainId,address vault,bytes32 bondId,bytes32 facilityId,address principal,address token,uint256 collateralAmount,uint256 reserveRequirementAmount,uint256 expiresAt,uint16 reserveRequirementRatioBps,bytes32 operatorKeyId,bytes16 releaseKeyIdentifier,bytes32 releaseKey,bytes32 releaseKeyOfferDigest)");
    keccak256(
        [
            type_hash.0,
            U256::from(request.chain_id).to_be_bytes(),
            address_word(request.vault_contract),
            request.bond_id.0,
            request.facility_id.0,
            address_word(request.principal),
            address_word(request.token),
            request.collateral_amount.to_be_bytes(),
            request.reserve_requirement_amount.to_be_bytes(),
            U256::from(request.expires_at).to_be_bytes(),
            U256::from(request.reserve_requirement_ratio_bps).to_be_bytes(),
            *f.public.id().as_bytes(),
            identifier,
            *key.k(),
            offer.offer_digest(),
        ]
        .concat(),
    )
}

// The offsets are relative to the start of the pair of dynamic arrays.
// Each tail begins with its length, even for an empty distribution.
fn settlement_digest(
    f: &Fixture,
    offer: &VerifiedBondOffer,
    evidence_hash: B256,
    slash: U256,
    beneficiaries: &[Address],
    shares: &[U256],
) -> B256 {
    let mut distribution = vec![
        U256::from(64).to_be_bytes::<32>(),
        U256::from(96 + 32 * beneficiaries.len()).to_be_bytes(),
        U256::from(beneficiaries.len()).to_be_bytes(),
    ];
    distribution.extend(beneficiaries.iter().copied().map(address_word));
    distribution.push(U256::from(shares.len()).to_be_bytes());
    distribution.extend(shares.iter().map(|share| share.to_be_bytes::<32>()));
    let type_hash = keccak256(b"ChioBondSettlement(uint256 chainId,address vault,bytes32 vaultId,bytes32 evidenceHash,uint256 slashAmount,bytes32 distributionHash)");
    keccak256(
        [
            type_hash.0,
            U256::from(f.request.chain_id).to_be_bytes(),
            address_word(f.request.vault_contract),
            vault_id(f, offer).0,
            evidence_hash.0,
            slash.to_be_bytes(),
            keccak256(distribution.concat()).0,
        ]
        .concat(),
    )
}

#[test]
fn authorization_verifies_under_the_offer_key_with_chio_lms() -> TestResult {
    let f = Fixture::new(0x91)?;
    let (_, offer) = f.offered(NONCE)?;
    let auth = settle(&f.signer()?, &offer)?;
    let expected = settlement_digest(
        &f,
        &offer,
        evidence(),
        U256::from(40),
        &recipients(),
        &portions(),
    );
    assert_eq!(auth.vault_id, vault_id(&f, &offer));
    assert_eq!(auth.message_digest, expected);
    assert_eq!(auth.signature.len(), 2_180);
    chio_lms::verify(&offer.release_key(), expected.as_slice(), &auth.signature)?;
    verify_bond_settlement_authorization(&offer, &auth)?;
    let Some(KeyState::Signed {
        message_digest,
        signature,
    }) = f.store.state(&f.tag(&offer))?
    else {
        return Err("missing committed settlement".into());
    };
    let recorded: [u8; 32] = Sha256::digest(expected.as_slice()).into();
    assert_eq!(message_digest, recorded);
    assert_eq!(signature.as_bytes().as_slice(), auth.signature.as_slice());
    Ok(())
}

fn check_call(auth: &BondSettlementAuthorization) -> TestResult {
    let call = IChioBondVault::settleBondCall::abi_decode(&auth.calldata)?;
    assert_eq!(call.vaultId, auth.vault_id);
    assert_eq!(call.evidenceHash, auth.evidence_hash);
    assert_eq!(call.slashAmount, auth.slash_amount);
    assert_eq!(call.beneficiaries, auth.beneficiaries);
    assert_eq!(call.shares, auth.shares);
    let bytes: &[u8] = call.signature.as_ref();
    assert_eq!(bytes, auth.signature.as_slice());
    assert_eq!(call.abi_encode(), auth.calldata);
    Ok(())
}

#[test]
fn calldata_decodes_to_the_same_arguments() -> TestResult {
    let f = Fixture::new(0x92)?;
    let (_, offer) = f.offered(NONCE)?;
    let auth = settle(&f.signer()?, &offer)?;
    assert_eq!(auth.vault_id, offer.vault_id());
    assert_eq!(auth.evidence_hash, evidence());
    assert_eq!(auth.slash_amount, U256::from(40));
    assert_eq!(auth.beneficiaries, recipients());
    assert_eq!(auth.shares, portions());
    check_call(&auth)
}

#[test]
fn same_request_returns_identical_bytes() -> TestResult {
    let f = Fixture::new(0x93)?;
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("bond.db");
    let marker = dir.path().join("bond.marker");
    let (signed, first) = {
        let store = SqliteStateStore::open(&db, &marker, &f.master)?;
        let signer = OneTimeSigner::new(&f.master, &store)?;
        let signed = issue_bond_offer(&f.operator, &signer, &f.request, NONCE, ISSUED_AT)?;
        let offer = verify_bond_offer(&f.keys, &f.public.id(), &signed)?;
        let first = settle(&signer, &offer)?;
        assert_eq!(settle(&signer, &offer)?, first);
        (signed, first)
    };
    let store = SqliteStateStore::open(&db, &marker, &f.master)?;
    let signer = OneTimeSigner::new(&f.master, &store)?;
    let offer = verify_bond_offer(&f.keys, &f.public.id(), &signed)?;
    let before = store.state(&f.tag(&offer))?;
    assert!(matches!(before, Some(KeyState::Signed { .. })));
    let replay = settle(&signer, &offer)?;
    assert_eq!(replay, first);
    verify_bond_settlement_authorization(&offer, &replay)?;
    assert_eq!(store.state(&f.tag(&offer))?, before);
    Ok(())
}

#[test]
fn second_evidence_or_amount_is_refused_and_returns_nothing() -> TestResult {
    let f = Fixture::new(0x94)?;
    let (_, offer) = f.offered(NONCE)?;
    let signer = f.signer()?;
    let first = settle(&signer, &offer)?;
    let before = f.store.state(&f.tag(&offer))?;
    // All three requests are otherwise valid, including each sum.
    for (hash, slash, shares) in [
        (B256::from([0x66; 32]), 40, portions()),
        (evidence(), 41, [U256::from(28), U256::from(13)]),
        (evidence(), 40, [U256::from(26), U256::from(14)]),
    ] {
        assert!(matches!(
            authorize_bond_settlement(
                &signer,
                &offer,
                hash,
                U256::from(slash),
                &recipients(),
                &shares
            ),
            Err(ReleaseError::Lms(LmsError::KeyAlreadyUsed))
        ));
        assert_eq!(f.store.state(&f.tag(&offer))?, before);
    }
    assert_eq!(settle(&signer, &offer)?, first);
    Ok(())
}

#[test]
fn authorization_in_a_store_that_did_not_issue_the_key_is_refused() -> TestResult {
    let f = Fixture::new(0x95)?;
    let (_, offer) = f.offered(NONCE)?;
    let empty = MemoryStateStore::new(&f.master);
    let signer = OneTimeSigner::new(&f.master, &empty)?;
    assert_eq!(empty.state(&f.tag(&offer))?, None);
    assert!(matches!(
        settle(&signer, &offer),
        Err(ReleaseError::Lms(LmsError::KeyNotIssuedHere))
    ));
    assert_eq!(empty.state(&f.tag(&offer))?, None);
    assert_eq!(f.store.state(&f.tag(&offer))?, Some(KeyState::Issued));
    Ok(())
}

#[test]
fn wrong_release_key_and_abandoned_key_are_refused() -> TestResult {
    let f = Fixture::new(0x96)?;
    let (_, offer) = f.offered(NONCE)?;
    let other = Fixture::new(0x97)?;
    let other_signer = other.signer()?;
    let key = other_signer.issue(&offer.key_context())?;
    assert_ne!(key, offer.release_key());
    let tag = KeyTag {
        master: other.master.id(),
        identifier: *key.identifier(),
    };
    assert!(matches!(
        settle(&other_signer, &offer),
        Err(ReleaseError::ReleaseKeyMismatch)
    ));
    assert_eq!(other.store.state(&tag)?, Some(KeyState::Issued));
    assert_eq!(f.store.abandon_unsigned()?, 1);
    assert!(matches!(
        settle(&f.signer()?, &offer),
        Err(ReleaseError::Lms(LmsError::KeyAbandoned))
    ));
    assert_eq!(f.store.state(&f.tag(&offer))?, Some(KeyState::Abandoned));
    Ok(())
}

#[test]
fn zero_evidence_and_slash_above_collateral_are_refused_before_signing() -> TestResult {
    let f = Fixture::new(0x98)?;
    let (_, offer) = f.offered(NONCE)?;
    let signer = f.signer()?;
    let tag = f.tag(&offer);
    assert!(matches!(
        authorize_bond_settlement(&signer, &offer, B256::ZERO, U256::ZERO, &[], &[]),
        Err(ReleaseError::InvalidField("evidence_hash"))
    ));
    assert_eq!(f.store.state(&tag)?, Some(KeyState::Issued));
    let excess = U256::from(1_001);
    assert!(matches!(
        authorize_bond_settlement(
            &signer,
            &offer,
            evidence(),
            excess,
            &[f.request.principal],
            &[excess]
        ),
        Err(ReleaseError::InvalidDistribution)
    ));
    assert_eq!(f.store.state(&tag)?, Some(KeyState::Issued));

    // A release with no slash has two empty arrays, unlike a positive distribution.
    let auth = authorize_bond_settlement(&signer, &offer, evidence(), U256::ZERO, &[], &[])?;
    assert_eq!(auth.slash_amount, U256::ZERO);
    assert!(auth.beneficiaries.is_empty() && auth.shares.is_empty());
    assert_eq!(
        auth.message_digest,
        settlement_digest(&f, &offer, evidence(), U256::ZERO, &[], &[])
    );
    verify_bond_settlement_authorization(&offer, &auth)?;
    check_call(&auth)
}

#[test]
fn malformed_distributions_are_refused_before_signing() -> TestResult {
    let f = Fixture::new(0x99)?;
    let (_, offer) = f.offered(NONCE)?;
    let signer = f.signer()?;
    let [a, b] = recipients();
    let one = U256::from(1);
    let zero = U256::ZERO;
    let refused = |amount: U256, to: &[Address], shares: &[U256]| -> TestResult {
        assert!(
            matches!(
                authorize_bond_settlement(&signer, &offer, evidence(), amount, to, shares),
                Err(ReleaseError::InvalidDistribution)
            ),
            "slash {amount}, beneficiaries {to:?}, shares {shares:?}"
        );
        assert_eq!(f.store.state(&f.tag(&offer))?, Some(KeyState::Issued));
        Ok(())
    };
    refused(U256::from(17), &[a; 17], &[one; 17])?;
    refused(one, &[Address::ZERO], &[one])?;
    refused(one, &[a, b], &[one, zero])?;
    refused(one, &[a, b], &[one])?;
    refused(one, &[a], &[one, one])?;
    refused(one, &[], &[])?;
    refused(U256::from(3), &[a, b], &[one, one])?;
    refused(one, &[a, b], &[one, one])?;
    refused(U256::from(1_001), &[a], &[U256::from(1_001)])?;
    refused(zero, &[a], &[one])?;
    refused(zero, &[a], &[zero])?;
    // Exactly sixteen positive entries and a full slash are allowed.
    let mut shares = [U256::from(60); 16];
    *shares.last_mut().ok_or("last share")? = U256::from(100);
    let auth = authorize_bond_settlement(
        &signer,
        &offer,
        evidence(),
        f.request.collateral_amount,
        &[a; 16],
        &shares,
    )?;
    assert_eq!(auth.shares, shares);
    verify_bond_settlement_authorization(&offer, &auth)?;
    check_call(&auth)
}

#[test]
fn overflowing_share_sum_is_refused_even_when_the_wrapped_sum_matches() -> TestResult {
    let mut f = Fixture::new(0x9a)?;
    f.request.collateral_amount = U256::MAX;
    let (_, offer) = f.offered(NONCE)?;
    let signer = f.signer()?;
    let one = U256::from(1);
    let two = U256::from(2);
    for shares in [[U256::MAX, two], [two, U256::MAX]] {
        assert!(matches!(
            authorize_bond_settlement(&signer, &offer, evidence(), one, &recipients(), &shares),
            Err(ReleaseError::InvalidDistribution)
        ));
        assert_eq!(f.store.state(&f.tag(&offer))?, Some(KeyState::Issued));
    }
    let shares = [U256::MAX - one, one];
    let auth = authorize_bond_settlement(
        &signer,
        &offer,
        evidence(),
        U256::MAX,
        &recipients(),
        &shares,
    )?;
    verify_bond_settlement_authorization(&offer, &auth)?;
    Ok(())
}

#[test]
fn duplicate_beneficiary_is_accepted() -> TestResult {
    let f = Fixture::new(0x9b)?;
    let (_, offer) = f.offered(NONCE)?;
    let [a, b] = recipients();
    let to = [a, b, a];
    let shares = [U256::from(12), U256::from(13), U256::from(15)];
    let amount = U256::from(40);
    let auth = authorize_bond_settlement(&f.signer()?, &offer, evidence(), amount, &to, &shares)?;
    assert_eq!(auth.beneficiaries, to);
    assert_eq!(auth.shares, shares);
    assert_eq!(
        auth.message_digest,
        settlement_digest(&f, &offer, evidence(), amount, &to, &shares)
    );
    // The same eventual credit to a and b is a different signed distribution.
    assert_ne!(
        auth.message_digest,
        offer.settlement_digest(evidence(), amount, &[a, b], &portions())
    );
    verify_bond_settlement_authorization(&offer, &auth)?;
    check_call(&auth)
}

#[test]
fn distribution_order_changes_the_digest() -> TestResult {
    let f = Fixture::new(0x9c)?;
    let (_, offer) = f.offered(NONCE)?;
    let signer = f.signer()?;
    let first = settle(&signer, &offer)?;
    let before = f.store.state(&f.tag(&offer))?;
    let [a, b] = recipients();
    let [x, y] = portions();
    for (to, shares) in [([b, a], [y, x]), ([b, a], [x, y]), ([a, b], [y, x])] {
        let digest = offer.settlement_digest(evidence(), first.slash_amount, &to, &shares);
        assert_ne!(digest, first.message_digest);
        assert_eq!(
            digest,
            settlement_digest(&f, &offer, evidence(), first.slash_amount, &to, &shares)
        );
        assert!(matches!(
            authorize_bond_settlement(
                &signer,
                &offer,
                evidence(),
                first.slash_amount,
                &to,
                &shares
            ),
            Err(ReleaseError::Lms(LmsError::KeyAlreadyUsed))
        ));
        assert_eq!(f.store.state(&f.tag(&offer))?, before);
    }
    Ok(())
}

#[test]
fn digest_changes_with_chain_id_contract_vault_id_evidence_and_amount() -> TestResult {
    let mut f = Fixture::new(0x9d)?;
    let (_, offer) = f.offered(NONCE)?;
    let amount = U256::from(40);
    let digest = |offer: &VerifiedBondOffer, hash: B256, amount: U256| {
        offer.settlement_digest(hash, amount, &recipients(), &portions())
    };
    let initial = digest(&offer, evidence(), amount);
    assert_eq!(
        initial,
        settlement_digest(&f, &offer, evidence(), amount, &recipients(), &portions())
    );
    assert_ne!(initial, digest(&offer, B256::from([0x66; 32]), amount));
    // Hold the arrays fixed to test direct inclusion of the slash word.
    assert_ne!(initial, digest(&offer, evidence(), U256::from(41)));

    let request = f.request.clone();
    macro_rules! change {
        ($field:ident, $value:expr) => {{
            f.request = request.clone();
            f.request.$field = $value;
            let (_, other) = f.offered(NONCE)?;
            assert_ne!(other.vault_id(), offer.vault_id());
            assert_eq!(other.vault_id(), vault_id(&f, &other));
            let next = digest(&other, evidence(), amount);
            assert_ne!(next, initial);
            assert_eq!(
                next,
                settlement_digest(&f, &other, evidence(), amount, &recipients(), &portions())
            );
        }};
    }
    change!(chain_id, 1);
    change!(vault_contract, Address::from([0x44; 20]));
    change!(bond_id, B256::from([0x54; 32]));
    Ok(())
}

// Rebuild the public digest and ABI after tampering. Matching unsigned copies
// must never make the original signature valid for different settlement terms.
fn rebuild_public_fields(offer: &VerifiedBondOffer, auth: &mut BondSettlementAuthorization) {
    auth.message_digest = offer.settlement_digest(
        auth.evidence_hash,
        auth.slash_amount,
        &auth.beneficiaries,
        &auth.shares,
    );
    auth.calldata = IChioBondVault::settleBondCall {
        vaultId: auth.vault_id,
        evidenceHash: auth.evidence_hash,
        slashAmount: auth.slash_amount,
        beneficiaries: auth.beneficiaries.clone(),
        shares: auth.shares.clone(),
        signature: auth.signature.clone().into(),
    }
    .abi_encode();
}

#[test]
fn tampered_authorization_fails_verification() -> TestResult {
    let f = Fixture::new(0x9e)?;
    let (_, offer) = f.offered(NONCE)?;
    let auth = settle(&f.signer()?, &offer)?;
    verify_bond_settlement_authorization(&offer, &auth)?;
    let refused = |changed: &BondSettlementAuthorization| {
        assert!(matches!(
            verify_bond_settlement_authorization(&offer, changed),
            Err(ReleaseError::InvalidAuthorization)
        ));
    };
    let mut changed = auth.clone();
    changed.vault_id = B256::from([0x77; 32]);
    refused(&changed);
    let mut changed = auth.clone();
    changed.message_digest = B256::ZERO;
    refused(&changed);
    let mut changed = auth.clone();
    changed.calldata.push(0);
    refused(&changed);
    let mut changed = auth.clone();
    *changed.calldata.first_mut().ok_or("selector")? ^= 1;
    refused(&changed);
    let mut changed = auth.clone();
    changed.signature.truncate(SIGNATURE_LEN - 1);
    refused(&changed);

    let mut changed = auth.clone();
    *changed.signature.last_mut().ok_or("signature")? ^= 1;
    rebuild_public_fields(&offer, &mut changed);
    refused(&changed);
    let mut changed = auth.clone();
    changed.evidence_hash = B256::from([0x66; 32]);
    rebuild_public_fields(&offer, &mut changed);
    refused(&changed);
    let mut changed = auth.clone();
    changed.slash_amount = U256::from(41);
    changed.shares = vec![U256::from(28), U256::from(13)];
    rebuild_public_fields(&offer, &mut changed);
    refused(&changed);
    let mut changed = auth.clone();
    changed.beneficiaries.reverse();
    changed.shares.reverse();
    rebuild_public_fields(&offer, &mut changed);
    refused(&changed);
    let (_, other) = f.offered([0xac; 32])?;
    assert!(matches!(
        verify_bond_settlement_authorization(&other, &auth),
        Err(ReleaseError::InvalidAuthorization)
    ));
    Ok(())
}

#[test]
fn retry_refuses_a_cached_signature_from_another_issued_key() -> TestResult {
    use chio_lms::{CommitOutcome, IssuedKey, LmotsSignature, MasterId, StoreError};

    struct SubstitutedCache<'a> {
        store: &'a MemoryStateStore,
        foreign: LmotsSignature,
    }
    impl OneTimeStateStore for SubstitutedCache<'_> {
        fn master(&self) -> Result<MasterId, StoreError> {
            self.store.master()
        }
        fn issue(&self, _: &IssuedKey) -> Result<(), StoreError> {
            Err(StoreError::Corrupt("unexpected issuance on retry"))
        }
        fn state(&self, tag: &KeyTag) -> Result<Option<KeyState>, StoreError> {
            let mut saved = self.store.state(tag)?;
            if let Some(KeyState::Signed { signature, .. }) = &mut saved {
                signature.clone_from(&self.foreign);
            }
            Ok(saved)
        }
        fn commit(
            &self,
            _: &KeyTag,
            _: &[u8; 32],
            _: &LmotsSignature,
        ) -> Result<CommitOutcome, StoreError> {
            Err(StoreError::Corrupt("unexpected write on retry"))
        }
    }
    let f = Fixture::new(0x9f)?;
    let (_, offer) = f.offered(NONCE)?;
    let (_, other) = f.offered([0xbe; 32])?;
    let original = settle(&f.signer()?, &offer)?;
    let foreign = settle(&f.signer()?, &other)?;
    verify_bond_settlement_authorization(&other, &foreign)?;
    let cache = SubstitutedCache {
        store: &f.store,
        foreign: LmotsSignature::from_bytes(&foreign.signature)?,
    };
    let signer = OneTimeSigner::new(&f.master, &cache)?;
    assert!(matches!(
        settle(&signer, &offer),
        Err(ReleaseError::InvalidAuthorization)
    ));
    assert_eq!(settle(&f.signer()?, &offer)?, original);
    Ok(())
}
