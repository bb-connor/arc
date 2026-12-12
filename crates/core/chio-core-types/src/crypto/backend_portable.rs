//! ML-DSA-87 through RustCrypto `ml-dsa`: the signer and verifier of
//! `no_std` and wasm32 builds, and the cross-check of hosted test builds.
//!
//! Signing calls `sign_randomized`, which is FIPS 204 `ML-DSA.Sign` with
//! fresh `rnd` from the operating system. A failed draw is an error. The
//! `signature::Signer` trait of this crate signs deterministically and is not
//! used here.

use alloc::boxed::Box;

use ml_dsa::signature::rand_core::{TryCryptoRng, TryRng};
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa87, Signature, VerifyingKey, B32};
use rand_core::RngCore as _;

use super::suite::{PUBLIC_KEY_LEN, SEED_LEN, SIGNATURE_LEN};
use crate::error::{Error, Result};

/// An expanded ML-DSA-87 signing key. Zeroized on drop by `ml-dsa`.
#[derive(Clone)]
pub(super) struct SigningKey(Box<ExpandedSigningKey<MlDsa87>>);

/// Expand `seed`; returns the key and its encoded public key.
pub(super) fn keypair_from_seed(
    seed: &[u8; SEED_LEN],
) -> Result<(SigningKey, [u8; PUBLIC_KEY_LEN])> {
    let key = Box::new(ExpandedSigningKey::<MlDsa87>::from_seed(&B32::from(*seed)));
    let encoded = key.verifying_key().encode();
    let public: [u8; PUBLIC_KEY_LEN] = encoded
        .as_slice()
        .try_into()
        .map_err(|_| Error::SigningFailed("ml-dsa public key has the wrong length".into()))?;
    Ok((SigningKey(key), public))
}

/// Hedged pure ML-DSA-87 signature over `message` with an empty context.
pub(super) fn sign_hedged(key: &SigningKey, message: &[u8]) -> Result<[u8; SIGNATURE_LEN]> {
    let signature = key
        .0
        .sign_randomized(message, &[], &mut OsEntropy)
        .map_err(|_| Error::EntropyUnavailable)?;
    signature
        .encode()
        .as_slice()
        .try_into()
        .map_err(|_| Error::SigningFailed("ml-dsa signature has the wrong length".into()))
}

/// Pure ML-DSA-87 verification with an empty context.
pub(super) fn verify(
    public_key: &[u8; PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> bool {
    let Ok(encoded) = EncodedVerifyingKey::<MlDsa87>::try_from(public_key.as_slice()) else {
        return false;
    };
    let Ok(signature) = Signature::<MlDsa87>::try_from(signature.as_slice()) else {
        return false;
    };
    VerifyingKey::<MlDsa87>::decode(&encoded).verify_with_context(message, &[], &signature)
}

/// The operating system's random source as a fallible `rand_core` 0.10 RNG.
struct OsEntropy;

/// A failed draw from the operating system's random source.
#[derive(Debug)]
struct EntropyError;

impl core::fmt::Display for EntropyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("operating system entropy unavailable")
    }
}

impl core::error::Error for EntropyError {}

impl TryRng for OsEntropy {
    type Error = EntropyError;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Self::Error> {
        rand_core::OsRng
            .try_fill_bytes(dst)
            .map_err(|_| EntropyError)
    }
}

impl TryCryptoRng for OsEntropy {}
