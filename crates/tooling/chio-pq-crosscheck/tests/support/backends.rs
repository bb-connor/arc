//! One thin adapter per pinned post-quantum library.
//!
//! Every ML-DSA-87 adapter has the same three functions:
//! `public_key_from_seed`, `sign_hedged` and `verify`. Hedged signing draws a
//! fresh 32-byte `rnd` from the operating system on every call. The RustCrypto
//! adapters call the hedged entry points by name and never go through the
//! RustCrypto signer traits, which sign deterministically (`a0-results.md`
//! rows 2 and 3). The deterministic KAT signer lives in `kat.rs`, not here.

use std::fmt;

use super::{array, ok};

/// The operating system could not supply randomness.
#[derive(Debug)]
pub struct EntropyFailure;

impl fmt::Display for EntropyFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the operating system random source failed")
    }
}

impl std::error::Error for EntropyFailure {}

/// Fill `out` from the operating system random source.
fn os_random(out: &mut [u8]) -> Result<(), EntropyFailure> {
    rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, out).map_err(|_| EntropyFailure)
}

/// Operating system randomness behind the `rand_core` 0.10 traits that
/// RustCrypto `ml-dsa` takes. A failed draw is an error, never a fallback.
pub struct SystemRng;

impl ml_dsa::signature::rand_core::TryRng for SystemRng {
    type Error = EntropyFailure;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        os_random(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        os_random(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        os_random(dst)
    }
}

impl ml_dsa::signature::rand_core::TryCryptoRng for SystemRng {}

/// `fips204` 0.5.0, ML-DSA-87. Dev-only oracle.
pub mod fips204_backend {
    use fips204::ml_dsa_87;
    use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};

    use super::ok;

    pub fn public_key_from_seed(seed: &[u8; 32]) -> Vec<u8> {
        let (public_key, _private_key) = ml_dsa_87::KG::keygen_from_seed(seed);
        public_key.into_bytes().to_vec()
    }

    pub fn sign_hedged(seed: &[u8; 32], message: &[u8]) -> Vec<u8> {
        let (_public_key, private_key) = ml_dsa_87::KG::keygen_from_seed(seed);
        let signature = private_key.try_sign_with_rng(&mut rand_core::OsRng, message, &[]);
        ok(signature, "fips204 hedged ML-DSA-87 signing").to_vec()
    }

    pub fn verify(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
        let Ok(public_key) = <[u8; ml_dsa_87::PK_LEN]>::try_from(public_key) else {
            return false;
        };
        let Ok(signature) = <[u8; ml_dsa_87::SIG_LEN]>::try_from(signature) else {
            return false;
        };
        let Ok(public_key) = ml_dsa_87::PublicKey::try_from_bytes(public_key) else {
            return false;
        };
        public_key.verify(message, &signature, context)
    }
}

/// RustCrypto `ml-dsa` 0.1.3, ML-DSA-87. The portable implementation.
pub mod ml_dsa_backend {
    use ml_dsa::{EncodedVerifyingKey, MlDsa87, Signature, SigningKey, VerifyingKey, B32};

    use super::{ok, SystemRng};

    pub fn public_key_from_seed(seed: &[u8; 32]) -> Vec<u8> {
        let signing_key = SigningKey::<MlDsa87>::from_seed(&B32::from(*seed));
        signing_key.expanded_key().verifying_key().encode().to_vec()
    }

    pub fn sign_hedged(seed: &[u8; 32], message: &[u8]) -> Vec<u8> {
        let signing_key = SigningKey::<MlDsa87>::from_seed(&B32::from(*seed));
        let signature = signing_key
            .expanded_key()
            .sign_randomized(message, &[], &mut SystemRng);
        ok(signature, "ml-dsa hedged ML-DSA-87 signing")
            .encode()
            .to_vec()
    }

    pub fn verify(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
        let Ok(encoded) = EncodedVerifyingKey::<MlDsa87>::try_from(public_key) else {
            return false;
        };
        let verifying_key = VerifyingKey::<MlDsa87>::decode(&encoded);
        let Ok(signature) = Signature::<MlDsa87>::try_from(signature) else {
            return false;
        };
        verifying_key.verify_with_context(message, context, &signature)
    }
}

/// The vendored `aws-lc-rs` fork, ML-DSA-87. Native targets only.
#[cfg(not(target_arch = "wasm32"))]
pub mod aws_lc_backend {
    use aws_lc_rs::signature::{
        KeyPair as _, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_87, ML_DSA_87_SIGNING,
    };

    use super::ok;

    fn key_pair(seed: &[u8; 32]) -> PqdsaKeyPair {
        ok(
            PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed),
            "aws-lc-rs ML-DSA-87 key from seed",
        )
    }

    pub fn public_key_from_seed(seed: &[u8; 32]) -> Vec<u8> {
        key_pair(seed).public_key().as_ref().to_vec()
    }

    /// aws-lc-rs signs hedged and has no deterministic or `rnd` entry point.
    pub fn sign_hedged(seed: &[u8; 32], message: &[u8]) -> Vec<u8> {
        let key_pair = key_pair(seed);
        let mut signature = vec![0u8; ML_DSA_87_SIGNING.signature_len()];
        let written = ok(
            PqdsaKeyPair::sign(&key_pair, message, &mut signature),
            "aws-lc-rs hedged ML-DSA-87 signing",
        );
        signature.truncate(written);
        signature
    }

    /// aws-lc-rs exposes the empty context only, so a non-empty context is
    /// refused here instead of being verified as if it were empty.
    pub fn verify(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
        if !context.is_empty() {
            return false;
        }
        UnparsedPublicKey::new(&ML_DSA_87, public_key)
            .verify(message, signature)
            .is_ok()
    }
}

/// `fips205` 0.5.0, SLH-DSA-SHA2-256s: key generation, hedged signing and
/// verification. Dev-only oracle.
pub mod fips205_backend {
    use fips205::slh_dsa_sha2_256s as slh;
    use fips205::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};

    use super::{array, ok};

    /// Encoded `(public key, private key)` from the three FIPS 205 seeds.
    pub fn keygen_from_seeds(
        sk_seed: &[u8; 32],
        sk_prf: &[u8; 32],
        pk_seed: &[u8; 32],
    ) -> (Vec<u8>, Vec<u8>) {
        let (public_key, private_key) = slh::KG::keygen_from_seed(sk_seed, sk_prf, pk_seed);
        (
            public_key.into_bytes().to_vec(),
            private_key.into_bytes().to_vec(),
        )
    }

    pub fn sign_hedged(private_key: &[u8], message: &[u8]) -> Vec<u8> {
        let private_key = ok(
            slh::PrivateKey::try_from_bytes(array(private_key, "SLH-DSA private key")),
            "fips205 SLH-DSA private key",
        );
        let signature = private_key.try_sign_with_rng(&mut rand_core::OsRng, message, &[], true);
        ok(signature, "fips205 hedged SLH-DSA signing").to_vec()
    }

    pub fn verify(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
        let Ok(public_key) = <[u8; slh::PK_LEN]>::try_from(public_key) else {
            return false;
        };
        let Ok(signature) = <[u8; slh::SIG_LEN]>::try_from(signature) else {
            return false;
        };
        let Ok(public_key) = slh::PublicKey::try_from_bytes(public_key) else {
            return false;
        };
        public_key.verify(message, &signature, context)
    }
}

/// RustCrypto `slh-dsa` 0.2.0, SLH-DSA-SHA2-256s: verification only.
pub mod slh_dsa_backend {
    use slh_dsa::{Sha2_256s, Signature, VerifyingKey};

    pub fn verify(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
        let Ok(verifying_key) = VerifyingKey::<Sha2_256s>::try_from(public_key) else {
            return false;
        };
        let Ok(signature) = Signature::<Sha2_256s>::try_from(signature) else {
            return false;
        };
        verifying_key
            .try_verify_with_context(message, context, &signature)
            .is_ok()
    }
}
