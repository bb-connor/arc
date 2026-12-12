//! Deterministic ML-DSA-87 signer for known-answer vectors. Built only with
//! the `kat` feature.
//!
//! [`KatSigner`] signs through the external pure interface, FIPS 204
//! `ML-DSA.Sign` with an empty context and `rnd` fixed to 32 zero bytes
//! (the deterministic variant), using RustCrypto `ml-dsa`. It never calls a
//! `Sign_internal` entry point with the bare message. Its output must equal
//! the digests the cross-check crate pins for the same seed and message.

use ml_dsa::{ExpandedSigningKey, MlDsa87, B32};

use super::{
    PublicKey, Result, Signature, Signer, SigningMessage, SigningOutcome, PUBLIC_KEY_LEN,
    SIGNATURE_LEN,
};
use crate::error::Error;

/// Deterministic signer for vector generation. Never use it for a real key.
pub struct KatSigner {
    key: alloc::boxed::Box<ExpandedSigningKey<MlDsa87>>,
    public_key: PublicKey,
}

impl KatSigner {
    /// Expand `seed` with FIPS 204 `ML-DSA.KeyGen_internal`.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let key =
            alloc::boxed::Box::new(ExpandedSigningKey::<MlDsa87>::from_seed(&B32::from(*seed)));
        let encoded = key.verifying_key().encode();
        let mut public = [0u8; PUBLIC_KEY_LEN];
        public.copy_from_slice(encoded.as_slice());
        Self {
            key,
            public_key: PublicKey::from_array(public),
        }
    }

    /// Deterministic signature over raw `message` bytes.
    pub fn sign_message(&self, message: &[u8]) -> Result<Signature> {
        let signature = self
            .key
            .sign_deterministic(message, &[])
            .map_err(|_| Error::SigningFailed("ml-dsa deterministic signing failed".into()))?;
        let encoded = signature.encode();
        let mut bytes = [0u8; SIGNATURE_LEN];
        bytes.copy_from_slice(encoded.as_slice());
        Ok(Signature::from_array(bytes))
    }
}

impl Signer for KatSigner {
    fn public_key(&self) -> Result<PublicKey> {
        Ok(self.public_key.clone())
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome> {
        Ok(SigningOutcome {
            public_key: self.public_key.clone(),
            signature: self.sign_message(message.as_bytes())?,
        })
    }
}
