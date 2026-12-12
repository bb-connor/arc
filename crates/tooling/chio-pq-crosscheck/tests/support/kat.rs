//! The deterministic ML-DSA-87 KAT signer. Test-only.
//!
//! This is FIPS 204 `ML-DSA.Sign` (Algorithm 2) in its optional deterministic
//! variant, through the external pure interface: `rnd` is 32 zero bytes, the
//! context is empty, and the signed message representative is built from
//! `0x00 || 0x00 || M` (domain byte 0 for pure signing, then the context
//! length 0). Go `crypto/mldsa` `SignDeterministic`, OpenSSL 3.5 with
//! `deterministic:1`, RustCrypto `ml-dsa` `sign_deterministic` and `fips204`
//! give the same bytes (`a0-results.md` row 17).
//!
//! The signer never formats the message representative itself and never
//! reaches the lower-level signing algorithm that skips the domain and context
//! prefix. Output of that algorithm is not a pure ML-DSA signature, and the
//! pure verifiers refuse it.
//!
//! This file holds the only signing path of the KAT signer and draws no
//! randomness.

use fips204::ml_dsa_87;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};

/// Encoded ML-DSA-87 public key length.
pub const KAT_PUBLIC_KEY_LEN: usize = ml_dsa_87::PK_LEN;
/// Encoded ML-DSA-87 signature length.
pub const KAT_SIGNATURE_LEN: usize = ml_dsa_87::SIG_LEN;

/// FIPS 204 deterministic variant: `rnd` is 32 zero bytes.
const KAT_RND: [u8; 32] = [0u8; 32];
/// The suite signs with the empty context only.
const KAT_CONTEXT: &[u8] = &[];

/// ML-DSA-87 public key for a 32-byte FIPS 204 key generation seed.
pub fn kat_public_key(seed: &[u8; 32]) -> [u8; 2592] {
    let (public_key, _private_key) = ml_dsa_87::KG::keygen_from_seed(seed);
    public_key.into_bytes()
}

/// Deterministic pure ML-DSA-87 signature over `message` with the empty
/// context, by the key generated from `seed`.
pub fn kat_sign(seed: &[u8; 32], message: &[u8]) -> [u8; 4627] {
    let (_public_key, private_key) = ml_dsa_87::KG::keygen_from_seed(seed);
    match private_key.try_sign_with_seed(&KAT_RND, message, KAT_CONTEXT) {
        Ok(signature) => signature,
        Err(error) => panic!("KAT signer: deterministic ML-DSA-87 signing failed: {error}"),
    }
}
