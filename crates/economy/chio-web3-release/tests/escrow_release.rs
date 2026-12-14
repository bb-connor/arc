//! End-to-end offer, key custody and calldata checks for escrow releases.
#[path = "support/escrow.rs"]
mod escrow;

use alloy_primitives::{keccak256, Address, B256, U256};
use alloy_sol_types::SolCall;
use chio_lms::{
    KeyState, KeyTag, LmotsSignature, LmsError, MasterSecret, MemoryStateStore, OneTimeSigner,
    OneTimeStateStore, SqliteStateStore,
};
use chio_web3_bindings::IChioEscrow;
use chio_web3_release::{
    authorize_escrow_release, issue_escrow_offer, verify_escrow_release_authorization,
    EscrowReleaseAuthorization, ReleaseError, VerifiedEscrowOffer,
};
use escrow::{Fixture, TestResult, ISSUED_AT};
use sha2::{Digest, Sha256};

fn receipt() -> B256 {
    B256::from([0x97; 32])
}

fn amount() -> U256 {
    U256::from(4_271_u64)
}

#[test]
fn authorization_verifies_under_the_offer_key_with_chio_lms() -> TestResult {
    let f = Fixture::new(31)?;
    let offer = f.verify(&f.issue()?)?;
    let key = f.signer()?.public_key(&f.context())?;
    let authorization = authorize_escrow_release(&f.signer()?, &offer, receipt(), amount())?;
    let message = offer.release_digest(receipt(), amount());
    assert_eq!(authorization.escrow_id, offer.escrow_id());
    assert_eq!(authorization.receipt_hash, receipt());
    assert_eq!(authorization.amount, amount());
    assert_eq!(authorization.message_digest, message);
    assert_eq!(authorization.signature.len(), 2180);
    assert_eq!(offer.release_key(), key);
    chio_lms::verify(&key, message.as_slice(), &authorization.signature)?;
    verify_escrow_release_authorization(&offer, &authorization)?;

    // C1 signs the actual 32-byte digest and separately records its SHA-256.
    let stored_digest: [u8; 32] = Sha256::digest(message.as_slice()).into();
    assert_eq!(
        f.store.state(&f.tag()?)?,
        Some(KeyState::Signed {
            message_digest: stored_digest,
            signature: LmotsSignature::from_bytes(&authorization.signature)?,
        })
    );
    assert!(matches!(
        chio_lms::verify(&key, &stored_digest, &authorization.signature),
        Err(LmsError::InvalidSignature)
    ));
    Ok(())
}

#[test]
fn calldata_decodes_to_the_same_arguments() -> TestResult {
    let f = Fixture::new(32)?;
    let offer = f.verify(&f.issue()?)?;
    let auth = authorize_escrow_release(&f.signer()?, &offer, receipt(), f.request.max_amount)?;
    let call = IChioEscrow::releaseCall::abi_decode(&auth.calldata)?;
    assert_eq!(call.escrowId, offer.escrow_id());
    assert_eq!(call.receiptHash, receipt());
    assert_eq!(call.amount, f.request.max_amount);
    assert_eq!(call.signature.to_vec(), auth.signature);
    assert_eq!(call.abi_encode(), auth.calldata);
    let selector = keccak256(b"release(bytes32,bytes32,uint256,bytes)");
    assert_eq!(
        auth.calldata.first_chunk::<4>(),
        selector.as_slice().first_chunk::<4>()
    );
    Ok(())
}

#[test]
fn same_request_returns_identical_bytes() -> TestResult {
    let f = Fixture::new(33)?;
    let dir = tempfile::tempdir()?;
    let database = dir.path().join("release.db");
    let marker = dir.path().join("release.marker");
    let (signed, original) = {
        let store = SqliteStateStore::open(&database, &marker, &f.master)?;
        let signer = OneTimeSigner::new(&f.master, &store)?;
        let signed = issue_escrow_offer(&f.operator, &signer, &f.request, f.nonce, ISSUED_AT)?;
        let offer = f.verify(&signed)?;
        assert_eq!(store.state(&f.tag()?)?, Some(KeyState::Issued));
        let first = authorize_escrow_release(&signer, &offer, receipt(), amount())?;
        let repeat = authorize_escrow_release(&signer, &offer, receipt(), amount())?;
        assert_eq!(first, repeat);
        (signed, first)
    };

    let reopened = SqliteStateStore::open(&database, &marker, &f.master)?;
    let signer = OneTimeSigner::new(&f.master, &reopened)?;
    let verified = f.verify(&signed)?;
    let replay = authorize_escrow_release(&signer, &verified, receipt(), amount())?;
    assert_eq!(original, replay);
    verify_escrow_release_authorization(&verified, &replay)?;
    Ok(())
}

#[test]
fn second_receipt_or_amount_is_refused_and_returns_nothing() -> TestResult {
    let f = Fixture::new(34)?;
    let offer = f.verify(&f.issue()?)?;
    let signer = f.signer()?;
    let first = authorize_escrow_release(&signer, &offer, receipt(), amount())?;
    let state = f.store.state(&f.tag()?)?;
    assert!(matches!(state, Some(KeyState::Signed { .. })));
    for (hash, value) in [
        (B256::from([0x98; 32]), amount()),
        (receipt(), amount() + U256::from(1_u64)),
    ] {
        assert!(matches!(
            authorize_escrow_release(&signer, &offer, hash, value),
            Err(ReleaseError::Lms(LmsError::KeyAlreadyUsed))
        ));
        assert_eq!(f.store.state(&f.tag()?)?, state);
    }
    assert_eq!(
        authorize_escrow_release(&signer, &offer, receipt(), amount())?,
        first
    );
    Ok(())
}

#[test]
fn authorization_in_a_store_that_did_not_issue_the_key_is_refused() -> TestResult {
    let f = Fixture::new(35)?;
    let offer = f.verify(&f.issue()?)?;
    let empty = MemoryStateStore::new(&f.master);
    let outsider = OneTimeSigner::new(&f.master, &empty)?;
    assert!(matches!(
        authorize_escrow_release(&outsider, &offer, receipt(), amount()),
        Err(ReleaseError::Lms(LmsError::KeyNotIssuedHere))
    ));
    assert_eq!(empty.state(&f.tag()?)?, None);
    assert_eq!(f.store.state(&f.tag()?)?, Some(KeyState::Issued));
    Ok(())
}

#[test]
fn an_abandoned_key_cannot_be_reissued_or_authorize_a_release() -> TestResult {
    let f = Fixture::new(43)?;
    let offer = f.verify(&f.issue()?)?;
    let signer = f.signer()?;
    assert_eq!(f.store.abandon_unsigned()?, 1);
    assert!(matches!(
        issue_escrow_offer(&f.operator, &signer, &f.request, f.nonce, ISSUED_AT),
        Err(ReleaseError::Lms(LmsError::KeyAbandoned))
    ));
    assert!(matches!(
        authorize_escrow_release(&signer, &offer, receipt(), amount()),
        Err(ReleaseError::Lms(LmsError::KeyAbandoned))
    ));
    assert_eq!(f.store.state(&f.tag()?)?, Some(KeyState::Abandoned));
    Ok(())
}

#[test]
fn an_issued_key_under_another_master_is_not_the_offered_key() -> TestResult {
    let f = Fixture::new(36)?;
    let offer = f.verify(&f.issue()?)?;
    let master = MasterSecret::from_bytes([0xb4; 32])?;
    let store = MemoryStateStore::new(&master);
    let signer = OneTimeSigner::new(&master, &store)?;
    let other = signer.issue(&f.context())?;
    assert_ne!(other, offer.release_key());
    let tag = KeyTag {
        master: master.id(),
        identifier: *other.identifier(),
    };
    assert!(matches!(
        authorize_escrow_release(&signer, &offer, receipt(), amount()),
        Err(ReleaseError::ReleaseKeyMismatch)
    ));
    assert_eq!(store.state(&tag)?, Some(KeyState::Issued));
    assert_eq!(f.store.state(&f.tag()?)?, Some(KeyState::Issued));
    Ok(())
}

#[test]
fn amount_zero_and_amount_above_max_are_refused_before_signing() -> TestResult {
    let f = Fixture::new(37)?;
    let offer = f.verify(&f.issue()?)?;
    let signer = f.signer()?;
    let max = f.request.max_amount;
    for (hash, value, field) in [
        (receipt(), U256::ZERO, "amount"),
        (receipt(), max + U256::from(1_u64), "amount"),
        (B256::ZERO, amount(), "receipt_hash"),
    ] {
        assert!(matches!(
            authorize_escrow_release(&signer, &offer, hash, value),
            Err(ReleaseError::InvalidField(name)) if name == field
        ));
        assert_eq!(f.store.state(&f.tag()?)?, Some(KeyState::Issued));
    }
    let valid = authorize_escrow_release(&signer, &offer, receipt(), max)?;
    verify_escrow_release_authorization(&offer, &valid)?;
    Ok(())
}

// Construct C3's static ABI words directly. Addresses are left-padded,
// whereas bytes16 is right-padded. No generated encoder is used here.
fn append_address(words: &mut Vec<u8>, address: Address) {
    words.extend_from_slice(&[0; 12]);
    words.extend_from_slice(address.as_slice());
}

fn domain(kind: &str, chain: u64, contract: Address) -> Vec<u8> {
    let mut words = keccak256(kind.as_bytes()).to_vec();
    words.extend_from_slice(&U256::from(chain).to_be_bytes::<32>());
    append_address(&mut words, contract);
    words
}

fn expected_id(f: &Fixture, offer: &VerifiedEscrowOffer) -> B256 {
    let mut words = domain(
        "ChioEscrowTerms(uint256 chainId,address escrow,bytes32 capabilityId,address depositor,address beneficiary,address token,uint256 maxAmount,uint256 deadline,bytes32 operatorKeyId,bytes16 releaseKeyIdentifier,bytes32 releaseKey,bytes32 releaseKeyOfferDigest)",
        f.request.chain_id,
        f.request.escrow_contract,
    );
    let request = &f.request;
    words.extend_from_slice(request.capability_id.as_slice());
    for account in [request.depositor, request.beneficiary, request.token] {
        append_address(&mut words, account);
    }
    words.extend_from_slice(&request.max_amount.to_be_bytes::<32>());
    words.extend_from_slice(&U256::from(request.deadline).to_be_bytes::<32>());
    words.extend_from_slice(f.pinned.id().as_bytes());
    let key = offer.release_key();
    words.extend_from_slice(key.identifier().as_bytes());
    words.extend_from_slice(&[0; 16]);
    words.extend_from_slice(key.k());
    words.extend_from_slice(&offer.offer_digest());
    assert_eq!(words.len(), 13 * 32);
    keccak256(words)
}

fn expected_release(chain: u64, contract: Address, id: B256, hash: B256, value: U256) -> B256 {
    let mut words = domain(
        "ChioEscrowRelease(uint256 chainId,address escrow,bytes32 escrowId,bytes32 receiptHash,uint256 amount)",
        chain,
        contract,
    );
    words.extend_from_slice(id.as_slice());
    words.extend_from_slice(hash.as_slice());
    words.extend_from_slice(&value.to_be_bytes::<32>());
    assert_eq!(words.len(), 6 * 32);
    keccak256(words)
}

#[test]
fn digest_changes_with_chain_id_contract_escrow_id_receipt_and_amount() -> TestResult {
    let f = Fixture::new(38)?;
    let offer = f.verify(&f.issue()?)?;
    let id = expected_id(&f, &offer);
    assert_eq!(offer.escrow_id(), id);
    let chain = f.request.chain_id;
    let contract = f.request.escrow_contract;
    let digest = offer.release_digest(receipt(), amount());
    assert_eq!(
        digest,
        expected_release(chain, contract, id, receipt(), amount())
    );

    for (hash, value) in [
        (B256::from([0x98; 32]), amount()),
        (receipt(), U256::from(1_u64)),
    ] {
        let changed = offer.release_digest(hash, value);
        assert_eq!(changed, expected_release(chain, contract, id, hash, value));
        assert_ne!(changed, digest);
    }
    for case in [39, 40, 41] {
        let mut changed = Fixture::new(case)?;
        match case {
            39 => changed.request.chain_id += 1,
            40 => changed.request.escrow_contract = Address::from([0x81; 20]),
            _ => changed.request.beneficiary = Address::from([0x82; 20]),
        }
        let other = changed.verify(&changed.issue()?)?;
        let other_id = expected_id(&changed, &other);
        assert_eq!(other.escrow_id(), other_id);
        assert_ne!(other_id, id);
        let other_digest = other.release_digest(receipt(), amount());
        assert_ne!(other_digest, digest);
        assert_eq!(
            other_digest,
            expected_release(
                changed.request.chain_id,
                changed.request.escrow_contract,
                other_id,
                receipt(),
                amount(),
            )
        );
        // Keep this id constant to check the release domain separately
        // from the chain and contract already committed by the escrow id.
        if case != 41 {
            assert_ne!(
                other_digest,
                expected_release(chain, contract, other_id, receipt(), amount())
            );
        }
    }
    Ok(())
}

fn assert_invalid(offer: &VerifiedEscrowOffer, auth: &EscrowReleaseAuthorization) {
    assert!(matches!(
        verify_escrow_release_authorization(offer, auth),
        Err(ReleaseError::InvalidAuthorization)
    ));
}

#[test]
fn tampered_authorization_fails_verification() -> TestResult {
    let f = Fixture::new(42)?;
    let offer = f.verify(&f.issue()?)?;
    let valid = authorize_escrow_release(&f.signer()?, &offer, receipt(), amount())?;
    verify_escrow_release_authorization(&offer, &valid)?;
    for field in ["signature", "receipt_hash", "amount"] {
        let mut bad = valid.clone();
        match field {
            "signature" => *bad.signature.last_mut().ok_or("missing signature")? ^= 1,
            "receipt_hash" => bad.receipt_hash = B256::from([0x98; 32]),
            _ => bad.amount += U256::from(1_u64),
        }
        assert_invalid(&offer, &bad);
        // Also make digest and calldata agree with the tampering. Only
        // the original LM-OTS signature can now distinguish the message.
        bad.message_digest = offer.release_digest(bad.receipt_hash, bad.amount);
        bad.calldata = IChioEscrow::releaseCall {
            escrowId: bad.escrow_id,
            receiptHash: bad.receipt_hash,
            amount: bad.amount,
            signature: bad.signature.clone().into(),
        }
        .abi_encode();
        assert_invalid(&offer, &bad);
    }

    let mut bad = valid.clone();
    bad.escrow_id = B256::ZERO;
    assert_invalid(&offer, &bad);
    let mut bad = valid.clone();
    bad.message_digest = B256::ZERO;
    assert_invalid(&offer, &bad);
    let mut bad = valid.clone();
    *bad.calldata.first_mut().ok_or("missing selector")? ^= 1;
    assert_invalid(&offer, &bad);
    let mut bad = valid.clone();
    bad.calldata.push(0);
    assert_invalid(&offer, &bad);
    let mut bad = valid.clone();
    bad.signature.pop().ok_or("missing signature")?;
    assert_invalid(&offer, &bad);
    verify_escrow_release_authorization(&offer, &valid)?;
    Ok(())
}
