//! Escrow issuer and verifier controls use an operator enrolled before issuance.
#[path = "support/escrow.rs"]
mod escrow;

use std::sync::Arc;

use alloy_primitives::{Address, FixedBytes, B256, U256};
use alloy_sol_types::SolValue;
use chio_core_types::{
    canonical::CanonicalBytes,
    crypto::{
        sign_wrapped_for_identity, verify_wrapped, verify_wrapper, AuthorityRole, DisjointRoleKeys,
        Keypair, RoleSigner, SigningWrapper,
    },
};
use chio_lms::{derive_release_key, IssuedKey, KeyState, LmsError, OneTimeStateStore, StoreError};
use chio_web3_bindings::IChioEscrow;
use chio_web3_release::{
    issue_escrow_offer, verify_escrow_offer, EscrowReleaseKeyOfferBody, ReleaseError,
    SignedEscrowReleaseKeyOffer, ESCROW_RELEASE_KEY_OFFER_SCHEMA,
};
use escrow::{Fixture, TestResult, ISSUED_AT};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const SCHEMA: &str = "chio.web3-escrow-release-key-offer.v1";

fn wrapper(body: &EscrowReleaseKeyOfferBody) -> TestResult<SigningWrapper> {
    let canonical = CanonicalBytes::from_serializable(body)?;
    Ok(SigningWrapper::new(SCHEMA, &canonical)?)
}

// Build the chain observation independently from the original request,
// enrolled operator, and the C1 context derived from the request.
fn chain_terms(
    f: &Fixture,
    body: &EscrowReleaseKeyOfferBody,
) -> TestResult<IChioEscrow::EscrowTerms> {
    let key = derive_release_key(&f.master, &f.context())?.public_key();
    let digest: [u8; 32] = Sha256::digest(wrapper(body)?.as_bytes()).into();
    Ok(IChioEscrow::EscrowTerms {
        capabilityId: f.request.capability_id,
        depositor: f.request.depositor,
        beneficiary: f.request.beneficiary,
        token: f.request.token,
        maxAmount: f.request.max_amount,
        deadline: U256::from(f.request.deadline),
        operatorKeyId: B256::from(*f.pinned.id().as_bytes()),
        releaseKeyIdentifier: FixedBytes::from(*key.identifier().as_bytes()),
        releaseKey: B256::from(*key.k()),
        releaseKeyOfferDigest: B256::from(digest),
    })
}

#[test]
fn issued_offer_verifies_and_yields_the_requested_terms() -> TestResult {
    let f = Fixture::new(1)?;
    let offer = f.issue()?;
    let verified = f.verify(&offer)?;
    let key = f.signer()?.public_key(&f.context())?;
    assert_eq!(verified.release_key(), key);
    assert_eq!(verified.key_context(), f.context());
    assert_eq!(key.q(), 0);
    assert_eq!(ESCROW_RELEASE_KEY_OFFER_SCHEMA, SCHEMA);
    assert_eq!(offer.signer, f.pinned.id());
    assert_eq!(offer.body.operator_key_id, f.pinned.id());
    verify_wrapped(&f.pinned, SCHEMA, &offer.body, &offer.signature)?;
    assert_eq!(
        serde_json::to_value(&offer.body)?,
        json!({
            "schema": SCHEMA,
            "chain_id": "eip155:8453",
            "escrow_contract": format!("0x{}", "ec".repeat(20)),
            "capability_id": format!("0x{}", "ca".repeat(32)),
            "depositor": format!("0x{}", "de".repeat(20)),
            "beneficiary": format!("0x{}", "be".repeat(20)),
            "token": format!("0x{}", "ce".repeat(20)),
            "max_amount": u128::MAX.to_string(),
            "deadline": ISSUED_AT + 86_400,
            "operator_key_id": f.pinned.id().to_hex(),
            "release_key_identifier": hex::encode(key.identifier().as_bytes()),
            "release_key": format!("0x{}", hex::encode(key.k())),
            "derivation_nonce": format!("0x{}", hex::encode(f.nonce)),
            "issued_at": ISSUED_AT,
        })
    );
    let expected = chain_terms(&f, &offer.body)?;
    assert_eq!(verified.terms().abi_encode(), expected.abi_encode());
    verified.ensure_matches_chain(&expected, f.request.max_amount)?;
    Ok(())
}

#[test]
fn offer_digest_is_the_sha256_of_the_152_byte_wrapper() -> TestResult {
    let f = Fixture::new(2)?;
    let mut offer = f.issue()?;
    let signed = wrapper(&offer.body)?;
    assert_eq!(signed.as_bytes().len(), 152);
    verify_wrapper(&f.pinned, &signed, &offer.signature)?;
    let digest: [u8; 32] = Sha256::digest(signed.as_bytes()).into();
    let first = f.verify(&offer)?;
    assert_eq!(first.offer_digest(), digest);
    assert_eq!(first.terms().releaseKeyOfferDigest, B256::from(digest));

    let (outcome, _) = sign_wrapped_for_identity(&f.operator, &f.pinned, SCHEMA, &offer.body)?;
    offer.signature = outcome.signature;
    let again = f.verify(&offer)?;
    assert_eq!(again.offer_digest(), digest);
    assert_eq!(again.escrow_id(), first.escrow_id());
    Ok(())
}

#[test]
fn offer_from_a_key_outside_the_resolver_is_refused() -> TestResult {
    let f = Fixture::new(3)?;
    let offer = f.issue()?;
    let unrelated = Keypair::from_seed(&[0xb2; 32]).public_key();
    let keys = DisjointRoleKeys::from_pins([(AuthorityRole::Subject, unrelated)])?;
    assert!(matches!(
        verify_escrow_offer(&keys, &f.pinned.id(), &offer),
        Err(ReleaseError::UnknownOperatorKey)
    ));
    Ok(())
}

#[test]
fn offer_signed_under_a_non_subject_role_is_refused() -> TestResult {
    let f = Fixture::new(4)?;
    let receipt = RoleSigner::new(
        AuthorityRole::Receipt,
        Arc::new(Keypair::from_seed(&[0xc3; 32])),
    );
    assert!(matches!(
        issue_escrow_offer(&receipt, &f.signer()?, &f.request, f.nonce, ISSUED_AT),
        Err(ReleaseError::WrongRole)
    ));
    assert_eq!(f.store.state(&f.tag()?)?, None);

    let offer = f.issue()?;
    let keys = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, f.pinned.clone())])?;
    assert!(matches!(
        verify_escrow_offer(&keys, &f.pinned.id(), &offer),
        Err(ReleaseError::UnknownOperatorKey)
    ));
    Ok(())
}

#[test]
fn signer_that_differs_from_operator_key_id_is_refused() -> TestResult {
    let f = Fixture::new(5)?;
    let mut offer = f.issue()?;
    let second = Arc::new(Keypair::from_seed(&[0xb2; 32]));
    let pinned = second.public_key();
    let signer = RoleSigner::new(AuthorityRole::Subject, second);
    let keys = DisjointRoleKeys::from_pins([
        (AuthorityRole::Subject, f.pinned.clone()),
        (AuthorityRole::Subject, pinned.clone()),
    ])?;
    // Valid signature by the pinned second operator, but the body names the first.
    offer.signer = pinned.id();
    offer.signature = sign_wrapped_for_identity(&signer, &pinned, SCHEMA, &offer.body)?
        .0
        .signature;
    verify_wrapped(&pinned, SCHEMA, &offer.body, &offer.signature)?;
    assert_ne!(offer.signer, offer.body.operator_key_id);
    assert!(matches!(
        verify_escrow_offer(&keys, &pinned.id(), &offer),
        Err(ReleaseError::OperatorKeyMismatch)
    ));
    Ok(())
}

#[test]
fn offer_from_a_different_valid_subject_key_is_refused() -> TestResult {
    let f = Fixture::new(6)?;
    let second = Arc::new(Keypair::from_seed(&[0xb2; 32]));
    let pinned = second.public_key();
    let signer = RoleSigner::new(AuthorityRole::Subject, second);
    let keys = DisjointRoleKeys::from_pins([
        (AuthorityRole::Subject, f.pinned.clone()),
        (AuthorityRole::Subject, pinned.clone()),
    ])?;
    let offer = issue_escrow_offer(&signer, &f.signer()?, &f.request, f.nonce, ISSUED_AT)?;
    assert_eq!(offer.body.operator_key_id, pinned.id());
    assert_eq!(offer.signer, pinned.id());
    assert!(matches!(
        verify_escrow_offer(&keys, &f.pinned.id(), &offer),
        Err(ReleaseError::OperatorKeyMismatch)
    ));
    let verified = verify_escrow_offer(&keys, &pinned.id(), &offer)?;
    assert_eq!(
        verified.terms().operatorKeyId,
        B256::from(*pinned.id().as_bytes())
    );
    Ok(())
}

#[test]
fn each_changed_body_field_breaks_the_signature() -> TestResult {
    let f = Fixture::new(7)?;
    let offer = f.issue()?;
    let original = serde_json::to_value(&offer.body)?;
    let other = Keypair::from_seed(&[0xb2; 32]).public_key().id();
    let changes = [
        ("schema", json!("chio.web3-bond-release-key-offer.v1")),
        ("chain_id", json!("eip155:8454")),
        ("escrow_contract", json!(offer.body.token)),
        ("capability_id", json!(offer.body.derivation_nonce)),
        ("depositor", json!(offer.body.beneficiary)),
        ("beneficiary", json!(offer.body.depositor)),
        ("token", json!(offer.body.escrow_contract)),
        ("max_amount", json!("200")),
        ("deadline", json!(f.request.deadline + 1)),
        ("operator_key_id", json!(other)),
        ("release_key_identifier", json!("a2".repeat(16))),
        ("release_key", json!(offer.body.capability_id)),
        ("derivation_nonce", json!(offer.body.capability_id)),
        ("issued_at", json!(ISSUED_AT + 1)),
    ];
    let mut unchecked = original.as_object().ok_or("expected offer body")?.clone();
    for (field, replacement) in changes {
        assert_ne!(
            unchecked.remove(field).ok_or("missing or repeated field")?,
            replacement,
            "{field}"
        );
        let mut body = original.clone();
        *body.get_mut(field).ok_or("missing offer member")? = replacement;
        let mut altered = offer.clone();
        altered.body = serde_json::from_value(body)?;
        assert!(
            matches!(
                verify_wrapped(&f.pinned, SCHEMA, &altered.body, &altered.signature),
                Err(chio_core_types::Error::SignatureRejected)
            ),
            "{field}"
        );
        let result = f.verify(&altered);
        match field {
            "schema" => assert!(matches!(result, Err(ReleaseError::WrongSchema))),
            "operator_key_id" => assert!(matches!(result, Err(ReleaseError::OperatorKeyMismatch))),
            _ => assert!(
                matches!(result, Err(ReleaseError::SignatureRejected)),
                "{field}"
            ),
        }
    }
    assert!(unchecked.is_empty());
    Ok(())
}

// Parse the original text directly so duplicate members reach the typed decoder.
fn rejects_shape<T: DeserializeOwned>(raw: &str) -> TestResult {
    serde_json::from_str::<Value>(raw)?;
    assert!(matches!(serde_json::from_str::<T>(raw), Err(error) if error.is_data()));
    Ok(())
}

#[test]
fn unknown_body_member_is_refused() -> TestResult {
    let f = Fixture::new(8)?;
    let offer = f.issue()?;
    let encoded = serde_json::to_string(&offer)?;
    let decoded: SignedEscrowReleaseKeyOffer = serde_json::from_str(&encoded)?;
    assert_eq!(decoded, offer);
    f.verify(&decoded)?;
    let body = serde_json::to_string(&offer.body)?;
    let with_extra = body.replacen('{', r#"{"extra":true,"#, 1);
    rejects_shape::<EscrowReleaseKeyOfferBody>(&with_extra)?;
    rejects_shape::<SignedEscrowReleaseKeyOffer>(&encoded.replacen(body.as_str(), &with_extra, 1))?;
    rejects_shape::<SignedEscrowReleaseKeyOffer>(&encoded.replacen('{', r#"{"extra":null,"#, 1))?;
    assert!(matches!(
        serde_json::from_str::<SignedEscrowReleaseKeyOffer>("{]"),
        Err(error) if error.is_syntax()
    ));
    Ok(())
}

#[test]
fn duplicate_escrow_offer_members_are_refused_even_when_identical() -> TestResult {
    let f = Fixture::new(9)?;
    let offer = f.issue()?;
    let encoded = serde_json::to_string(&offer)?;
    let body = serde_json::to_string(&offer.body)?;
    let body_value = serde_json::to_value(&offer.body)?;
    for (field, value) in body_value.as_object().ok_or("body")? {
        let duplicate = body.replacen('{', &format!("{{\"{field}\":{value},"), 1);
        rejects_shape::<EscrowReleaseKeyOfferBody>(&duplicate)?;
        rejects_shape::<SignedEscrowReleaseKeyOffer>(&encoded.replacen(
            body.as_str(),
            &duplicate,
            1,
        ))?;
    }
    let envelope = serde_json::to_value(&offer)?;
    for (field, value) in envelope.as_object().ok_or("envelope")? {
        let duplicate = encoded.replacen('{', &format!("{{\"{field}\":{value},"), 1);
        rejects_shape::<SignedEscrowReleaseKeyOffer>(&duplicate)?;
    }
    Ok(())
}

#[test]
fn positional_escrow_offer_and_nested_body_are_refused() -> TestResult {
    let f = Fixture::new(10)?;
    let offer = f.issue()?;
    let b = &offer.body;
    let positional = json!([
        b.schema,
        b.chain_id,
        b.escrow_contract,
        b.capability_id,
        b.depositor,
        b.beneficiary,
        b.token,
        b.max_amount,
        b.deadline,
        b.operator_key_id,
        b.release_key_identifier,
        b.release_key,
        b.derivation_nonce,
        b.issued_at
    ]);
    rejects_shape::<EscrowReleaseKeyOfferBody>(&positional.to_string())?;
    rejects_shape::<SignedEscrowReleaseKeyOffer>(
        &json!([b, offer.signer, offer.signature]).to_string(),
    )?;
    rejects_shape::<SignedEscrowReleaseKeyOffer>(
        &json!({"body": positional, "signer": offer.signer, "signature": offer.signature})
            .to_string(),
    )?;
    let mut wrong_type = serde_json::to_value(b)?;
    *wrong_type.get_mut("max_amount").ok_or("amount")? = json!(1);
    rejects_shape::<EscrowReleaseKeyOfferBody>(&wrong_type.to_string())?;
    Ok(())
}

#[test]
fn wrong_schema_string_is_refused() -> TestResult {
    let f = Fixture::new(11)?;
    let mut offer = f.issue()?;
    offer.body.schema = "chio.web3-bond-release-key-offer.v1".into();
    offer.signature = sign_wrapped_for_identity(&f.operator, &f.pinned, SCHEMA, &offer.body)?
        .0
        .signature;
    verify_wrapped(&f.pinned, SCHEMA, &offer.body, &offer.signature)?;
    assert!(matches!(f.verify(&offer), Err(ReleaseError::WrongSchema)));
    Ok(())
}

#[test]
fn valid_operator_signature_cannot_override_invalid_escrow_terms() -> TestResult {
    let f = Fixture::new(18)?;
    let offer = f.issue()?;
    for field in ["release_key_identifier", "release_key", "deadline"] {
        let mut bad = offer.clone();
        match field {
            "release_key_identifier" => bad.body.release_key_identifier = "00".repeat(16),
            "release_key" => bad.body.release_key = format!("0x{}", "00".repeat(32)),
            _ => bad.body.deadline = bad.body.issued_at,
        }
        bad.signature = sign_wrapped_for_identity(&f.operator, &f.pinned, SCHEMA, &bad.body)?
            .0
            .signature;
        verify_wrapped(&f.pinned, SCHEMA, &bad.body, &bad.signature)?;
        assert!(
            matches!(
                f.verify(&bad),
                Err(ReleaseError::InvalidField(reason)) if reason == field
            ),
            "{field}"
        );
    }
    assert_eq!(f.store.state(&f.tag()?)?, Some(KeyState::Issued));
    Ok(())
}

#[test]
fn issue_refuses_bad_requests() -> TestResult {
    use chio_web3_release::EscrowOfferRequest as Request;
    let f = Fixture::new(12)?;
    let valid = &f.request;
    let invalid = [
        (
            "escrow_contract",
            Request {
                escrow_contract: Address::ZERO,
                ..valid.clone()
            },
        ),
        (
            "depositor",
            Request {
                depositor: Address::ZERO,
                ..valid.clone()
            },
        ),
        (
            "beneficiary",
            Request {
                beneficiary: Address::ZERO,
                ..valid.clone()
            },
        ),
        (
            "token",
            Request {
                token: Address::ZERO,
                ..valid.clone()
            },
        ),
        (
            "capability_id",
            Request {
                capability_id: B256::ZERO,
                ..valid.clone()
            },
        ),
        (
            "max_amount",
            Request {
                max_amount: U256::ZERO,
                ..valid.clone()
            },
        ),
        (
            "deadline",
            Request {
                deadline: ISSUED_AT,
                ..valid.clone()
            },
        ),
        (
            "deadline",
            Request {
                deadline: ISSUED_AT - 1,
                ..valid.clone()
            },
        ),
    ];
    for (field, request) in invalid {
        assert!(
            matches!(
                issue_escrow_offer(&f.operator, &f.signer()?, &request, f.nonce, ISSUED_AT),
                Err(ReleaseError::InvalidField(reason)) if reason == field
            ),
            "{field}"
        );
    }
    assert_eq!(f.store.abandon_unsigned()?, 0);
    Ok(())
}

#[test]
fn issue_records_the_key_before_returning() -> TestResult {
    let f = Fixture::new(13)?;
    assert_eq!(f.store.state(&f.tag()?)?, None);
    let offer = f.issue()?;
    assert_eq!(f.store.state(&f.tag()?)?, Some(KeyState::Issued));
    assert_eq!(
        f.verify(&offer)?.release_key(),
        f.signer()?.public_key(&f.context())?
    );

    // A conflicting context for the same identifier makes C1's real
    // issue operation fail. No usable offer may escape that error.
    let blocked = Fixture::new(14)?;
    let context = blocked.context();
    let mut other = context;
    other.nonce = [0xfe; 32];
    let tag = blocked.tag()?;
    blocked.store.issue(&IssuedKey {
        tag,
        public_key: derive_release_key(&blocked.master, &context)?.public_key(),
        context_info: other.to_info(),
    })?;
    assert!(matches!(
        issue_escrow_offer(
            &blocked.operator,
            &blocked.signer()?,
            &blocked.request,
            blocked.nonce,
            ISSUED_AT
        ),
        Err(ReleaseError::Lms(LmsError::Store(
            StoreError::IssueConflict
        )))
    ));
    assert_eq!(blocked.store.state(&tag)?, Some(KeyState::Issued));
    Ok(())
}

#[test]
fn two_nonces_give_two_unrelated_release_keys() -> TestResult {
    let f = Fixture::new(15)?;
    let first = f.verify(&f.issue()?)?;
    let second = f.verify(&issue_escrow_offer(
        &f.operator,
        &f.signer()?,
        &f.request,
        [16; 32],
        ISSUED_AT,
    )?)?;
    assert_ne!(
        first.release_key().identifier(),
        second.release_key().identifier()
    );
    assert_ne!(first.release_key().k(), second.release_key().k());
    assert_ne!(first.offer_digest(), second.offer_digest());
    assert_ne!(first.escrow_id(), second.escrow_id());
    assert_eq!(f.store.abandon_unsigned()?, 2);
    Ok(())
}

#[test]
fn ensure_matches_chain_refuses_any_differing_term_and_a_short_deposit() -> TestResult {
    type TermEdit = (&'static str, fn(&mut IChioEscrow::EscrowTerms));
    let f = Fixture::new(17)?;
    let offer = f.issue()?;
    let chain = chain_terms(&f, &offer.body)?;
    let verified = f.verify(&offer)?;
    let deposit = f.request.max_amount;
    verified.ensure_matches_chain(&chain, deposit)?;
    let edits: [TermEdit; 10] = [
        ("capability", |t| t.capabilityId = B256::from([1; 32])),
        ("depositor", |t| t.depositor = Address::from([1; 20])),
        ("beneficiary", |t| t.beneficiary = Address::from([1; 20])),
        ("token", |t| t.token = Address::from([1; 20])),
        ("amount", |t| t.maxAmount += U256::from(1_u64)),
        ("deadline", |t| t.deadline += U256::from(1_u64)),
        ("operator", |t| t.operatorKeyId = B256::from([1; 32])),
        ("identifier", |t| {
            t.releaseKeyIdentifier = FixedBytes::from([1; 16])
        }),
        ("key", |t| t.releaseKey = B256::from([1; 32])),
        ("offer", |t| t.releaseKeyOfferDigest = B256::from([1; 32])),
    ];
    for (field, change) in edits {
        let mut altered = chain.clone();
        change(&mut altered);
        assert!(
            matches!(
                verified.ensure_matches_chain(&altered, deposit),
                Err(ReleaseError::ChainMismatch)
            ),
            "{field}"
        );
    }
    for incorrect in [deposit - U256::from(1_u64), deposit + U256::from(1_u64)] {
        assert!(matches!(
            verified.ensure_matches_chain(&chain, incorrect),
            Err(ReleaseError::ChainMismatch)
        ));
    }
    Ok(())
}
