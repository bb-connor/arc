//! ML-DSA-87 through aws-lc-rs: the signer and verifier of hosted builds.
//!
//! `PqdsaKeyPair::sign` is pure ML-DSA with an empty context and hedged
//! randomness drawn inside aws-lc. The key pair is built from the 32-byte
//! seed only; nothing reads key material back out of aws-lc.

use aws_lc_rs::signature::{
    KeyPair as _, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_87, ML_DSA_87_SIGNING,
};

use super::suite::{PUBLIC_KEY_LEN, SEED_LEN, SIGNATURE_LEN};
use crate::error::{Error, Result};

/// An aws-lc ML-DSA-87 key pair built from a seed.
pub(super) struct SigningKey(PqdsaKeyPair);

/// Expand `seed`; returns the key and its encoded public key.
pub(super) fn keypair_from_seed(
    seed: &[u8; SEED_LEN],
) -> Result<(SigningKey, [u8; PUBLIC_KEY_LEN])> {
    let pair = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed)
        .map_err(|error| Error::SigningFailed(alloc::format!("aws-lc key expansion: {error}")))?;
    let public: [u8; PUBLIC_KEY_LEN] = pair
        .public_key()
        .as_ref()
        .try_into()
        .map_err(|_| Error::SigningFailed("aws-lc public key has the wrong length".into()))?;
    Ok((SigningKey(pair), public))
}

/// Hedged pure ML-DSA-87 signature over `message` with an empty context.
pub(super) fn sign_hedged(key: &SigningKey, message: &[u8]) -> Result<[u8; SIGNATURE_LEN]> {
    let mut signature = [0u8; SIGNATURE_LEN];
    let written = key
        .0
        .sign(message, &mut signature)
        .map_err(|_| Error::SigningFailed("aws-lc ML-DSA-87 signing failed".into()))?;
    if written != SIGNATURE_LEN {
        return Err(Error::SigningFailed(
            "aws-lc returned a signature of the wrong length".into(),
        ));
    }
    Ok(signature)
}

/// Pure ML-DSA-87 verification with an empty context.
pub(super) fn verify(
    public_key: &[u8; PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> bool {
    UnparsedPublicKey::new(&ML_DSA_87, public_key.as_slice())
        .verify(message, signature)
        .is_ok()
}
