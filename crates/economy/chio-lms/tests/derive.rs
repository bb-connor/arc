//! Release-key derivation: fixed-width HKDF `info`, every field bound, the
//! identifier from the same HKDF output as the seed, and agreement with a
//! reference computed outside the crate.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use chio_lms::{
    derive_release_key, verify, LmotsIdentifier, LmotsSecret, MasterSecret, MemoryStateStore,
    OneTimeSigner, ReleaseKeyContext, ReleasePurpose, CONTEXT_INFO_LEN,
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha512};

/// The master and context of the outside reference: master = 00 01 .. 1f;
/// Escrow; chain id 1; contract 0x11 x 20; subject 0x22 x 32; party
/// 0x33 x 20; nonce 0x44 x 32.
fn reference_master() -> MasterSecret {
    let mut bytes = [0_u8; 32];
    for (slot, value) in bytes.iter_mut().zip(0_u8..) {
        *slot = value;
    }
    MasterSecret::from_bytes(bytes).unwrap()
}

fn reference_context() -> ReleaseKeyContext {
    let mut chain_id = [0_u8; 32];
    chain_id[31] = 1;
    ReleaseKeyContext {
        purpose: ReleasePurpose::Escrow,
        chain_id,
        contract: [0x11; 20],
        subject: [0x22; 32],
        party: [0x33; 20],
        nonce: [0x44; 32],
    }
}

fn distinct_context() -> ReleaseKeyContext {
    ReleaseKeyContext {
        purpose: ReleasePurpose::Bond,
        chain_id: [0xa1; 32],
        contract: [0xa2; 20],
        subject: [0xa3; 32],
        party: [0xa4; 20],
        nonce: [0xa5; 32],
    }
}

fn hex32(text: &str) -> [u8; 32] {
    <[u8; 32]>::try_from(hex::decode(text).unwrap()).unwrap()
}

fn hex16(text: &str) -> [u8; 16] {
    <[u8; 16]>::try_from(hex::decode(text).unwrap()).unwrap()
}

#[test]
fn info_is_137_bytes_with_fixed_offsets() {
    let context = distinct_context();
    let info = context.to_info();
    assert_eq!(info.len(), 137);
    assert_eq!(CONTEXT_INFO_LEN, 137);
    assert_eq!(info[0], 2);
    assert!(info[1..33].iter().all(|&byte| byte == 0xa1));
    assert!(info[33..53].iter().all(|&byte| byte == 0xa2));
    assert!(info[53..85].iter().all(|&byte| byte == 0xa3));
    assert!(info[85..105].iter().all(|&byte| byte == 0xa4));
    assert!(info[105..137].iter().all(|&byte| byte == 0xa5));

    let escrow = ReleaseKeyContext {
        purpose: ReleasePurpose::Escrow,
        ..context
    };
    assert_eq!(escrow.to_info()[0], 1);
    assert_eq!(ReleasePurpose::Escrow.code(), 1);
    assert_eq!(ReleasePurpose::Bond.code(), 2);
}

fn assert_changes_key(changed: &ReleaseKeyContext) {
    let master = reference_master();
    let base = derive_release_key(&master, &reference_context()).unwrap();
    let other = derive_release_key(&master, changed).unwrap();
    assert_ne!(changed.to_info(), reference_context().to_info());
    assert_ne!(base.identifier(), other.identifier());
    assert_ne!(base.public_key().to_bytes(), other.public_key().to_bytes());
}

#[test]
fn each_context_field_changes_the_key_purpose() {
    assert_changes_key(&ReleaseKeyContext {
        purpose: ReleasePurpose::Bond,
        ..reference_context()
    });
}

#[test]
fn each_context_field_changes_the_key_chain_id() {
    let mut chain_id = reference_context().chain_id;
    chain_id[31] = 2;
    assert_changes_key(&ReleaseKeyContext {
        chain_id,
        ..reference_context()
    });
}

#[test]
fn each_context_field_changes_the_key_contract() {
    let mut contract = reference_context().contract;
    contract[19] ^= 1;
    assert_changes_key(&ReleaseKeyContext {
        contract,
        ..reference_context()
    });
}

#[test]
fn each_context_field_changes_the_key_subject() {
    let mut subject = reference_context().subject;
    subject[0] ^= 1;
    assert_changes_key(&ReleaseKeyContext {
        subject,
        ..reference_context()
    });
}

#[test]
fn each_context_field_changes_the_key_party() {
    let mut party = reference_context().party;
    party[10] ^= 1;
    assert_changes_key(&ReleaseKeyContext {
        party,
        ..reference_context()
    });
}

#[test]
fn each_context_field_changes_the_key_nonce() {
    let mut nonce = reference_context().nonce;
    nonce[31] ^= 1;
    assert_changes_key(&ReleaseKeyContext {
        nonce,
        ..reference_context()
    });
}

#[test]
fn each_context_field_changes_the_key_master() {
    let master = reference_master();
    let other_master = MasterSecret::from_bytes([0x77; 32]).unwrap();
    let base = derive_release_key(&master, &reference_context()).unwrap();
    let other = derive_release_key(&other_master, &reference_context()).unwrap();
    assert_ne!(base.public_key().to_bytes(), other.public_key().to_bytes());
}

#[test]
fn identifier_comes_from_the_same_okm_as_the_seed() {
    let mut master_bytes = [0_u8; 32];
    for (slot, value) in master_bytes.iter_mut().zip(0_u8..) {
        *slot = value;
    }
    let context = distinct_context();
    let mut okm = [0_u8; 48];
    Hkdf::<Sha512>::new(Some(&b"chio.lms.release-key.v1"[..]), &master_bytes)
        .expand(&context.to_info(), &mut okm)
        .unwrap();
    let seed = <[u8; 32]>::try_from(&okm[..32]).unwrap();
    let identifier = LmotsIdentifier::from_bytes(<[u8; 16]>::try_from(&okm[32..]).unwrap());

    let derived = derive_release_key(&reference_master(), &context).unwrap();
    assert_eq!(derived.identifier(), &identifier);
    let from_okm = LmotsSecret::from_seed(identifier, 0, seed).public_key();
    assert_eq!(derived.public_key(), from_okm);
    assert_eq!(derived.public_key().q(), 0);
}

// Reference values, computed with the Python standard library only:
//
// python3 -c "import hmac,hashlib as h;H=lambda k,m:hmac.new(k,m,h.sha512).digest();m=bytes(range(32));i=bytes([1])+bytes(31)+b'\x01'+b'\x11'*20+b'\x22'*32+b'\x33'*20+b'\x44'*32;p=H(b'chio.lms.release-key.v1',m);t=H(p,i+b'\x01');o=t[:48];print(o[:32].hex(),o[32:].hex());q=H(b'chio.lms.master-id.v1',m);print(h.sha256(b'chio.lms.master-id.v1\x00'+H(q,b'\x01')[:32]).hexdigest())"
//
// One HMAC block is enough for both: 48 and 32 bytes are under SHA-512's 64.
const REFERENCE_SEED: &str = "5877854be0e13cc379d8a05c8add4c629d86f6f8f7a650156145c5f81fcad30d";
const REFERENCE_IDENTIFIER: &str = "8cf6ae1659fe311e674e36b08dbd546e";
const REFERENCE_MASTER_ID: &str =
    "0df77e183eaedd1fb41939898b39885c40eb5b4cdbaa1c652b595cf74e2fdc96";

#[test]
fn derivation_matches_a_reference_computed_outside_the_crate() {
    let master = reference_master();
    assert_eq!(master.id().as_bytes(), &hex32(REFERENCE_MASTER_ID));

    let derived = derive_release_key(&master, &reference_context()).unwrap();
    let identifier = LmotsIdentifier::from_bytes(hex16(REFERENCE_IDENTIFIER));
    assert_eq!(derived.identifier(), &identifier);
    assert_eq!(
        derived.public_key(),
        LmotsSecret::from_seed(identifier, 0, hex32(REFERENCE_SEED)).public_key()
    );
}

// The public key and a signature for the reference key, computed by an
// independent Python implementation of RFC 8554 Algorithms 1 and 3 with this
// crate's randomizer C = H(I || u32str(0) || u16str(0xfffd) || u8str(0xff) ||
// SEED), over the message "chio-lms derive reference".
const REFERENCE_K: &str = "db9494211deb8fa9ab954140c57122bd27dab42346d96835ab7c1137c77f75e7";
const REFERENCE_C: &str = "78af4a66b2c33cbc335accf388b73d2d8ace14ec0e6b4eee1794f62114296d87";
const REFERENCE_SIGNATURE_SHA256: &str =
    "ee4cc7cfc73c42975bb938c584f5338d5842087db328d6ce99acfe68762eae02";

#[test]
fn release_key_signature_matches_a_reference_computed_outside_the_crate() {
    let master = reference_master();
    let store = MemoryStateStore::new(&master);
    let signer = OneTimeSigner::new(&master, &store).unwrap();
    let context = reference_context();
    let message = b"chio-lms derive reference";

    let public_key = signer.issue(&context).unwrap();
    assert_eq!(public_key.k(), &hex32(REFERENCE_K));
    let signature = signer.sign(&context, message).unwrap();
    assert_eq!(&signature.as_bytes()[4..36], &hex32(REFERENCE_C));
    let digest: [u8; 32] = Sha256::digest(signature.as_bytes()).into();
    assert_eq!(digest, hex32(REFERENCE_SIGNATURE_SHA256));
    verify(&public_key, message, signature.as_bytes()).unwrap();
}

#[test]
fn master_id_does_not_equal_a_plain_hash_of_the_master() {
    let master = reference_master();
    let mut bytes = [0_u8; 32];
    for (slot, value) in bytes.iter_mut().zip(0_u8..) {
        *slot = value;
    }
    let id = *master.id().as_bytes();
    let plain: [u8; 32] = Sha256::digest(bytes).into();
    assert_ne!(id, plain);
    let labelled: [u8; 32] = Sha256::new()
        .chain_update(b"chio.lms.master-id.v1\0")
        .chain_update(bytes)
        .finalize()
        .into();
    assert_ne!(id, labelled);
    assert_ne!(id, bytes);

    // Deterministic, and different for a different master.
    assert_eq!(reference_master().id(), master.id());
    assert_ne!(
        MasterSecret::from_bytes([0x77; 32]).unwrap().id(),
        master.id()
    );
}
